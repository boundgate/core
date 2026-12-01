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
 */

/*
 * Management listen interfaces (OPNsense\Policy\ManagementListen), dry run and status. Changes are only
 * made by the Local-In apply (with its rollback timer) and by the interface editor.
 *
 *   management_listen.php plan [--access IFKEY=V4LIST/V6LIST]... [--disable UUID]... [--client IP --server IP]
 *       JSON: listen sets, current and planned settings, lockout check for the given session.
 *       --access simulates an administrative access change (e.g. lan=ping/ping, lists comma separated),
 *       --disable simulates disabling a Local-In policy; nothing is saved.
 *   management_listen.php status
 *       JSON: current settings and the sockets of lighttpd (web GUI) and sshd.
 */

require_once('script/load_phalcon.php');

use OPNsense\Policy\ManagementListen;

$cmd = $argv[1] ?? '';
$opts = ['access' => [], 'disable' => [], 'client' => '', 'server' => ''];
for ($i = 2; $i < count($argv); $i++) {
    $name = ltrim($argv[$i], '-');
    $value = $argv[++$i] ?? '';
    if (in_array($name, ['access', 'disable'], true)) {
        $opts[$name][] = $value;
    } elseif (in_array($name, ['client', 'server'], true)) {
        $opts[$name] = $value;
    }
}

function listeners()
{
    $result = [];
    exec('/usr/bin/sockstat -46l 2>/dev/null', $lines);
    foreach ($lines as $line) {
        $f = preg_split('/\s+/', trim($line));
        if (count($f) >= 6 && in_array($f[1], ['lighttpd', 'sshd'], true) && $f[0] == 'root') {
            $result[$f[1]][] = $f[5];
        }
    }
    foreach ($result as &$list) {
        $list = array_values(array_unique($list));
        sort($list);
    }
    return $result;
}

switch ($cmd) {
    case 'plan':
        $current = ManagementListen::accessMap();
        $access = $current;
        foreach ($opts['access'] as $spec) {
            if (!preg_match('/^([a-z0-9_]+)=([a-z,]*)(?:\/([a-z,]*))?$/', $spec, $m)) {
                fwrite(STDERR, "invalid --access {$spec}\n");
                exit(1);
            }
            $split = fn($v) => array_values(array_filter(explode(',', $v), 'strlen'));
            $access[$m[1]] = ['role' => $access[$m[1]]['role'] ?? '', 'admin_access' => $split($m[2]),
                'admin_access6' => $split($m[3] ?? $m[2])];
        }
        $mdl = ManagementListen::activeModel();
        $before = ManagementListen::activeModel();
        foreach ($opts['disable'] as $uuid) {
            $node = $mdl->getNodeByReference('policies.policy.' . $uuid);
            if ($node === null) {
                fwrite(STDERR, "no Local-In policy {$uuid}\n");
                exit(1);
            }
            $node->enabled = '0';
        }
        $plan = ManagementListen::plan($mdl, $access);
        $session = $opts['client'] !== '' ? ManagementListen::session($opts['client'], $opts['server']) : null;
        $plan['session'] = $session;
        $plan['guard'] = ManagementListen::guard(
            $plan,
            $session,
            ['model' => $before, 'access' => $current, 'listen' => $plan['current']],
            ['model' => $mdl, 'access' => $access]
        );
        echo json_encode($plan, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        break;
    case 'status':
        echo json_encode(['settings' => ManagementListen::settings(), 'listening' => listeners()], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        break;
    default:
        echo "usage: management_listen.php plan [--access IFKEY=V4/V6]... [--disable UUID]... [--client IP --server IP] | status\n";
        exit(1);
}
