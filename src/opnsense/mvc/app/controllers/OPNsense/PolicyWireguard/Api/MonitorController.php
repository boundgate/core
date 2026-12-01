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

namespace OPNsense\PolicyWireguard\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyWireguard\Status;
use OPNsense\Wireguard\Server;

/**
 * Dashboard > WireGuard Monitor: peers with handshake, endpoint and counters, interfaces with their state
 * (list, no secrets); Bring Up / Bring Down of an interface (POST {instance}) also need VPN Read-Write.
 */
class MonitorController extends ApiControllerBase
{
    public static $ospReadActions = ['list'];
    public static $ospWriteActions = ['up', 'down'];
    /* a Dashboard Read-Write profile alone may not change the VPN (PolicyAdmin\Access) */
    public static $ospWriteAlso = ['up' => 'vpn', 'down' => 'vpn'];

    public function listAction()
    {
        return array_merge(Status::peers(), ['instances' => Status::instances()['rows'], 'now' => time()]);
    }

    public function upAction()
    {
        return $this->upDown('up');
    }

    public function downAction()
    {
        return $this->upDown('down');
    }

    private function upDown(string $what): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $server = (new Server())->getNodeByReference('servers.server.' . (string)$this->request->getPost('instance'));
        if ($server === null || empty((string)$server->enabled)) {
            return ['result' => 'failed', 'message' => gettext('Unknown or disabled interface.')];
        }
        $reply = trim((string)(new Backend())->configdpRun('policy_wireguard link', [(string)$server->interface, $what]));
        if ($reply === 'ok') {
            syslog(LOG_NOTICE, sprintf('wireguard: interface %s brought %s', (string)$server->name, $what));
        }
        return ['result' => $reply === 'ok' ? 'ok' : 'failed', 'message' => $reply];
    }
}
