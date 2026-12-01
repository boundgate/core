<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\PolicyReport\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Log search (read only). Requests are handed to scripts/policylog/query.py, which validates them against its
 * field catalog and only uses bound parameters for values. A request is a JSON object:
 *   table: sessions | security | events | dns
 *   view: forward | local | all (sessions), ips | dnsbl | all (security)
 *   filters: [{field, op: eq|neq|contains|starts|gt|lt|in_subnet, values: [...], negate: bool}, ...]
 *   from, to: epoch seconds
 *   search: offset, limit, sort (field), order (asc|desc)
 *   suggest: field, prefix
 *   aggregate: dimension, metric, limit
 *   details: id
 *   identity: user, ip, time (user hover card: the identity history entry behind a record)
 * @package OPNsense\PolicyReport
 */
class RecordsController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['fields', 'suggest', 'aggregate', 'identity'];

    private const REQUEST_KEYS = [
        'table', 'view', 'filters', 'from', 'to', 'offset', 'limit', 'sort', 'order', 'field', 'prefix',
        'dimension', 'metric', 'id', 'internal', 'user', 'ip', 'time',
    ];

    /**
     * @param string $action query action
     * @param array $input request fields, only known keys are passed on
     * @return string base64 encoded JSON request for query.py
     */
    private function encodeRequest(string $action, array $input): string
    {
        $request = ['action' => $action];
        foreach (self::REQUEST_KEYS as $key) {
            if (isset($input[$key])) {
                $request[$key] = $input[$key];
            }
        }
        return base64_encode(json_encode($request));
    }

    /**
     * @param string $action query action
     * @return array query result
     */
    private function query(string $action): array
    {
        /* fields and the user card (identity) are plain reads, also by GET */
        if (!in_array($action, ['fields', 'identity']) && !$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Use POST for log queries.')];
        }
        $input = $this->request->isPost() ? $this->request->getPost() : $this->request->getQuery();
        $response = (new Backend())->configdpRun('policylog query', [
            $this->encodeRequest($action, is_array($input) ? $input : [])
        ]);
        $result = json_decode($response ?? '', true);
        if (!is_array($result)) {
            return ['status' => 'error', 'message' => gettext('The log query failed, see the backend log.')];
        }
        return $result;
    }

    /**
     * searchable tables with their fields (type, operators), views, top view dimensions and metrics
     */
    public function fieldsAction()
    {
        return $this->query('fields');
    }

    /**
     * a page of records, newest first by default, with the (capped) number of matches
     */
    public function searchAction()
    {
        return $this->query('search');
    }

    /**
     * top values of a field with counts, within the other filters (filter value suggestions)
     */
    public function suggestAction()
    {
        return $this->query('suggest');
    }

    /**
     * top N of a dimension (sources, destinations, services, policies, countries, threats, ...)
     */
    public function aggregateAction()
    {
        return $this->query('aggregate');
    }

    /**
     * one record with raw data and related records
     */
    public function detailsAction()
    {
        return $this->query('details');
    }

    /**
     * the identity store's mapping behind a record's user (groups, source, method, server, signed in since / until)
     */
    public function identityAction()
    {
        return $this->query('identity');
    }

    /**
     * CSV export of a search (up to 50000 records), the request is passed as base64 encoded JSON in "q"
     */
    public function exportAction()
    {
        $encoded = (string)$this->request->get('q', null, '');
        $request = json_decode(base64_decode($encoded, true) ?: '', true);
        return $this->configdStream(
            'policylog export',
            [$this->encodeRequest('search', is_array($request) ? $request : [])],
            [
                'Content-Type: text/csv',
                'Content-Disposition: attachment; filename=report-' . date('Ymd-His') . '.csv',
                'Content-Transfer-Encoding: binary',
                'Pragma: no-cache',
                'Expires: 0'
            ],
            60
        );
    }
}
