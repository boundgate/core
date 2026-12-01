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

namespace OPNsense\PolicyUser\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * User & Authentication > Firewall User Monitor: identities of firewall users (scripts/policy_user/identity.py).
 *
 *   search          GET   {rows: [{id, user, groups, ip, source, method, server, since, duration, expires, ...}]}
 *                         one row per user, source and device (MAC, else address): id "n,m" (its identities),
 *                         ips (every address, IPv4 first), earliest since, latest expiry (identity.py list --devices)
 *   deauth          POST  {ids: "1,2"} end these identities (and the web filter grants of them)
 *   deauth_all      POST  end every identity
 */
class MonitorController extends ApiControllerBase
{
    public static $ospWriteActions = ['deauth', 'deauthAll'];

    /* the monitor is a Dashboard page; ending identities needs User & Authentication Read-Write */
    public static $ospWriteAlso = ['deauth' => 'userauth', 'deauthAll' => 'userauth'];

    public function searchAction()
    {
        $data = json_decode((new Backend())->configdRun('policyuser identity list') ?? '', true);
        $rows = is_array($data['rows'] ?? null) ? $data['rows'] : [];
        foreach ($rows as &$row) {
            $row['uuid'] = (string)$row['id'];
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1];
    }

    public function deauthAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $ids = implode(',', array_filter(array_map('trim', explode(',', (string)$this->request->getPost('ids', null, ''))), 'ctype_digit'));
        if ($ids === '') {
            return ['result' => 'failed'];
        }
        $result = json_decode((new Backend())->configdpRun('policyuser identity deauth', [$ids]) ?? '', true) ?: ['result' => 'failed'];
        $this->getLogger('audit')->notice(sprintf('firewall users deauthenticated by %s: %s', $this->getUserName(),
            implode(', ', $result['users'] ?? []) ?: '-'));
        return $result;
    }

    public function deauthAllAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $result = json_decode((new Backend())->configdRun('policyuser identity deauthall') ?? '', true) ?: ['result' => 'failed'];
        $this->getLogger('audit')->notice(sprintf('all firewall users deauthenticated by %s: %s', $this->getUserName(),
            implode(', ', $result['users'] ?? []) ?: '-'));
        return $result;
    }
}
