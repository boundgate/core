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

namespace OPNsense\PolicyWifi\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyNet\DeviceDiscovery;
use OPNsense\PolicyWifi\Controller;

/**
 * WiFi Controller: clients connected to the managed access points
 * @package OPNsense\PolicyWifi
 */
class ClientsController extends ApiControllerBase
{
    /**
     * clients of every access point with the address (device detection by MAC), host name and user
     * (identity store) of the device
     */
    public function searchAction()
    {
        $status = Controller::status((int)$this->request->get('max_age', 'int', 15));
        $devices = [];
        foreach (DeviceDiscovery::devices('', true) as $dev) {
            $devices[strtolower($dev['mac'])] = $dev;
        }
        $users = [];
        $ids = json_decode(trim((string)(new Backend())->configdRun('policyuser identity list')), true);
        foreach ($ids['rows'] ?? [] as $row) {
            foreach (array_merge((array)($row['ips'] ?? []), [(string)($row['ip'] ?? '')]) as $ip) {
                if ($ip !== '' && !empty($row['user'])) {
                    $users[$ip] = $row['user'];
                }
            }
        }
        $rows = [];
        foreach ($status['aps'] ?? [] as $ap) {
            foreach ($ap['clients'] ?? [] as $c) {
                $dev = $devices[$c['mac']] ?? [];
                $addresses = $dev['current'] ?? [];
                $user = '';
                foreach ($addresses as $a) {
                    $user = $user ?: ($users[$a] ?? '');
                }
                $rows[] = array_merge($c, [
                    'name' => $dev['device'] ?? ($dev['hostname'] ?? ''),
                    'hostname' => $dev['hostname'] ?? '',
                    'vendor' => $dev['vendor'] ?? '',
                    'address' => $dev['address'] ?? '',
                    'addresses' => $addresses,
                    'user' => $user,
                ]);
            }
        }
        $phrase = strtolower(trim((string)$this->request->get('searchPhrase', 'string', '')));
        if ($phrase !== '') {
            $rows = array_values(array_filter($rows, fn($r) => str_contains(strtolower(json_encode($r)), $phrase)));
        }
        return ['rows' => $rows, 'total' => count($rows), 'rowCount' => count($rows), 'current' => 1,
            'time' => $status['time'] ?? null];
    }

    /**
     * disconnect a client; POST ap (uuid), mac, block (seconds the access point refuses it, 0 = none)
     */
    public function kickAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $ap = (string)$this->request->getPost('ap', 'string', '');
        $mac = strtolower((string)$this->request->getPost('mac', 'string', ''));
        $block = (int)$this->request->getPost('block', 'int', 0);
        if (!preg_match('/^[0-9a-f-]{36}$/', $ap) || !preg_match('/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/', $mac)) {
            return ['status' => 'failed', 'message' => gettext('invalid client')];
        }
        $result = Controller::backend('kick', [$ap, $mac, (string)max(0, min($block, 86400))], 30);
        @unlink(Controller::STATUS);
        return $result;
    }
}
