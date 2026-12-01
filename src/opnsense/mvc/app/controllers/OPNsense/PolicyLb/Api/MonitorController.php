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

namespace OPNsense\PolicyLb\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyLb\VirtualServers;

/**
 * Dashboard: Load Balance Monitor. Live state of every real server (HAProxy admin socket and the health agent).
 *   GET  state                         virtual servers with their real servers: status, health check, sessions, bytes
 *   POST server/<haproxy server>/<ready|drain|maint>   take a real server out of service (until the next apply)
 */
class MonitorController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['state'];

    /* Mark up / Drain / Maintenance change a server of a Virtual Server: Policy & Objects Read-Write (also when
       the profile has Read-Write on the Dashboard, where the monitor is) */
    public static $ospWriteAlso = ['server' => 'policy'];

    public function stateAction()
    {
        $live = json_decode((string)(new Backend())->configdRun('policy_lb status'), true);
        $live = is_array($live) ? $live : ['running' => false, 'servers' => [], 'frontends' => []];
        $rows = [];
        foreach (VirtualServers::all() as $name => $vs) {
            $servers = [];
            foreach ($live['servers'] ?? [] as $key => $entry) {
                if (($entry['vs'] ?? '') === $name) {
                    $entry['key'] = $key;
                    $servers[] = $entry;
                }
            }
            usort($servers, fn($a, $b) => ($a['index'] ?? 0) <=> ($b['index'] ?? 0));
            $front = $live['frontends'][VirtualServers::PREFIX . $name . '_fe'] ?? null;
            $rows[] = [
                'uuid' => $vs['uuid'],
                'name' => $name,
                'enabled' => $vs['enabled'],
                'type' => $vs['type'],
                'addresses' => $vs['addresses'],
                'port' => $vs['port'],
                'sessions' => $front['sessions'] ?? null,
                'total' => $front['total'] ?? null,
                'bytes_in' => $front['bytes_in'] ?? null,
                'bytes_out' => $front['bytes_out'] ?? null,
                'servers' => $servers,
            ];
        }
        return ['running' => !empty($live['running']), 'time' => $live['time'] ?? time(), 'rows' => $rows];
    }

    public function serverAction($server = null, $state = null)
    {
        if (!$this->request->isPost() || !preg_match('/^lbvs_[A-Za-z0-9_-]+_\d+$/', (string)$server) ||
            !in_array($state, ['ready', 'drain', 'maint'], true)) {
            return ['result' => 'failed'];
        }
        $reply = json_decode((string)(new Backend())->configdpRun('policy_lb server', [$server, $state]), true);
        return is_array($reply) ? $reply : ['result' => 'failed'];
    }
}
