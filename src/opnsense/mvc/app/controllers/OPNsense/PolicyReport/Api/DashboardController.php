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
 * Dashboard > Security (read only): counts of the session log for one widget, computed by
 * scripts/policylog/query.py (lib/dashboard.py). POST fields:
 *   widget: kpi | timeline | engines | top | endpoints | ips | web | dns | apps | malware | ssl | feeds | botnet |
 *           countries | sdwan
 *   range: 5m | 1h | 24h | 7d
 *   by: grouping of the widget (endpoints: sources | destinations, ips: signatures | severity,
 *       web: categories | domains, dns: domains | lists, ssl: errors | servers, countries: destinations | sources)
 *   sort: column, limit: rows (max 50), now: end of the window (epoch, defaults to now)
 * @package OPNsense\PolicyReport
 */
class DashboardController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['widget'];

    private const REQUEST_KEYS = ['widget', 'range', 'by', 'sort', 'limit', 'now'];

    /**
     * one widget of the security dashboard
     * @return array widget data, {status: error, message} on failure
     */
    public function widgetAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Use POST for dashboard queries.')];
        }
        $request = ['action' => 'widget'];
        foreach (self::REQUEST_KEYS as $key) {
            $value = $this->request->getPost($key);
            if (is_int($value) || is_float($value)) {
                $value = (string)$value;
            }
            if (is_string($value) && $value !== '' && strlen($value) <= 64) {
                $request[$key] = $value;
            }
        }
        $response = (new Backend())->configdpRun('policylog query', [base64_encode(json_encode($request))]);
        $result = json_decode($response ?? '', true);
        if (!is_array($result)) {
            return ['status' => 'error', 'message' => gettext('The dashboard query failed, see the backend log.')];
        }
        return $result;
    }
}
