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

namespace OPNsense\PolicyOvpn\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Dashboard > OpenVPN Monitor: every managed OpenVPN instance (scripts/policy_ovpn/session.py through configd):
 * servers with their connected users / peers, clients with their connection state; End Session.
 *
 *   list        GET   {now, instances: [{stock, name, role, type, device, enabled, running, state, remote, local,
 *                      address, bytes_received, bytes_sent, since, clients: [{id, user, groups, method, server,
 *                      real_address, address, address6, bytes_received, bytes_sent, since, duration, cipher}]}]}
 *   disconnect  POST  {instance: stock uuid, id: client id}
 */
class MonitorController extends ApiControllerBase
{
    public static $ospReadActions = ['list'];
    public static $ospWriteActions = ['disconnect'];
    /* the monitor is a Dashboard page; disconnecting needs VPN Read-Write */
    public static $ospWriteAlso = ['disconnect' => 'vpn'];

    public function listAction()
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_ovpn status')), true);
        if (!is_array($data)) {
            return ['now' => time(), 'instances' => []];
        }
        $now = (int)($data['now'] ?? time());
        foreach ($data['instances'] as &$inst) {
            $inst['duration'] = !empty($inst['since']) ? max(0, $now - (int)$inst['since']) : 0;
            $inst['clients'] = array_map(fn($c) => array_merge($c, ['duration' => max(0, $now - (int)$c['since'])]),
                $inst['clients'] ?? []);
        }
        unset($inst);
        return $data;
    }

    public function disconnectAction()
    {
        $id = (string)$this->request->getPost('id');
        $instance = (string)$this->request->getPost('instance');
        if (!$this->request->isPost() || !ctype_digit($id) || !preg_match('/^[0-9a-f-]{36}$/', $instance)) {
            return ['result' => 'failed'];
        }
        $res = json_decode(trim((string)(new Backend())->configdpRun('policy_ovpn kill', [$instance, $id])), true);
        if (is_array($res) && ($res['result'] ?? '') === 'ok') {
            $this->getLogger('audit')->notice(sprintf('OpenVPN client %s of %s disconnected by %s', $id, $instance, $this->getUserName()));
        }
        return is_array($res) ? $res : ['result' => 'failed'];
    }
}
