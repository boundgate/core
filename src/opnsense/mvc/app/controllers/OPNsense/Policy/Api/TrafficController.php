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

namespace OPNsense\Policy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Policy\TrafficView;

/**
 * Forward Traffic: policy related filter log records, enriched for display (read only)
 * @package OPNsense\Policy
 */
class TrafficController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['filters'];

    /* number of filter log lines inspected per request */
    private const DEFAULT_LIMIT = 2000;
    private const MAX_LIMIT = 20000;

    /**
     * filter choices for the page
     * @return array
     */
    public function filtersAction()
    {
        $view = new TrafficView();
        return [
            'policies' => $view->policyList(),
            'interfaces' => $view->interfaceList(),
            'actions' => [
                ['key' => 'accept', 'name' => gettext('Accept')],
                ['key' => 'deny', 'name' => gettext('Deny')],
            ],
        ];
    }

    /**
     * Search the recent forwarded traffic (bootgrid compatible), newest first by default.
     * Besides the usual grid fields, accepts limit (log lines to read), policy, interface and action.
     * The response carries a "summary" with top services, top destinations and per policy counts over
     * all records matching the filters (not only the current page).
     * @return array
     */
    public function searchAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $limit = $this->request->getPost('limit', 'int', self::DEFAULT_LIMIT);
        $limit = max(100, min(self::MAX_LIMIT, (int)$limit));
        $filters = [
            'policy' => (string)$this->request->getPost('policy', 'string', ''),
            'interface' => (string)$this->request->getPost('interface', 'string', ''),
            'action' => (string)$this->request->getPost('action', 'string', ''),
            'search' => (string)$this->request->getPost('searchPhrase', 'string', ''),
        ];

        $records = TrafficView::filter((new TrafficView())->records($limit), $filters);
        /* log order is newest first, keep it unless the user sorts */
        foreach ($records as $seq => &$record) {
            $record['seq'] = $seq;
        }
        unset($record);
        /* search is already applied by TrafficView::filter(), pass no clauses */
        $result = $this->searchRecordsetBase($records, null, 'seq', null, SORT_NATURAL | SORT_FLAG_CASE, []);
        $result['summary'] = TrafficView::summary($records);
        $result['limit'] = $limit;
        return $result;
    }
}
