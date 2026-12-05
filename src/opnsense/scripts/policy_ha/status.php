#!/usr/local/bin/php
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

/*
 * Cluster status of this member as JSON (configd: policy_ha status; the cluster account's "status" verb).
 * The members part comes from the daemon (/var/run/policyha/members.json: peers, their last status, sync state).
 */
require_once 'config.inc';
require_once 'util.inc';

use OPNsense\PolicyHa\Cluster;
use OPNsense\PolicyHa\Runtime;

$s = Cluster::settings();
$out = [
    'enabled' => Cluster::enabled(),
    'mode' => $s['mode'],
    'hostname' => php_uname('n'),
    'hostid' => trim(@file_get_contents('/etc/hostid') ?: ''),
    'version' => trim(shell_exec('/usr/local/sbin/opnsense-version -v core 2>/dev/null') ?? ''),
    'priority' => $s['priority'],
    'role' => Cluster::enabled() ? Runtime::role() : 'standalone',
    'joined' => is_file(Cluster::STATE_DIR . '/joined'),
    'demotion' => (int)trim(shell_exec('/sbin/sysctl -n net.inet.carp.demotion') ?? '0'),
    'demotions' => Runtime::demotions(),
    'monitored_down' => array_values(array_filter(explode(',', (string)@file_get_contents(Cluster::RUN_DIR . '/monitored_down')))),
    'groups' => array_map(fn($g) => ['device' => $g[0], 'vhid' => $g[1], 'state' => $g[2]], Runtime::carpStates()),
    'heartbeat' => [],
    'pfsync' => null,
    'received' => json_decode((string)@file_get_contents(Cluster::STATE_DIR . '/receive_status.json'), true),
    'config_sha256' => trim((string)@file_get_contents(Cluster::STATE_DIR . '/received.sha256')),
    'uptime' => (int)time() - (int)(preg_match('/sec = (\d+)/', (string)shell_exec('/sbin/sysctl -n kern.boottime'), $m) ? $m[1] : time()),
];
if (Cluster::enabled()) {
    foreach ($s['hb_ports'] as $port) {
        $info = (string)shell_exec('/sbin/ifconfig ' . escapeshellarg($port) . ' 2>/dev/null');
        $out['heartbeat'][] = ['port' => $port, 'up' => strpos($info, 'status: active') !== false];
    }
    $p = (string)shell_exec('/sbin/ifconfig pfsync0 2>/dev/null');
    $out['pfsync'] = [
        'enabled' => (bool)preg_match('/syncdev: ' . Cluster::HB_DEV . '/', $p),
        'syncok' => (bool)preg_match('/syncok: 1/', $p),
        'states' => (int)trim((string)shell_exec("/sbin/pfctl -si 2>/dev/null | awk '/current entries/ {print \$3}'")),
    ];
    $daemon = json_decode((string)@file_get_contents(Cluster::RUN_DIR . '/members.json'), true) ?: [];
    $out['members'] = $daemon['members'] ?? [];
    $out['neighbours'] = $daemon['neighbours'] ?? [];
    $out['issues'] = $daemon['issues'] ?? [];
    $out['last_push'] = $daemon['last_push'] ?? null;
    $out['linkmon'] = $daemon['linkmon'] ?? null;
    $out['mgmt_interface'] = $s['mgmt_interface'];
}
echo json_encode($out) . "\n";
