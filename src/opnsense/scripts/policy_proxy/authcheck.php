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
 * Credential check of the web filter's login portal (portal.py, Authenticate action and override sign-in).
 * stdin: {"user": "...", "password": "..."};
 * stdout: {"ok": bool, "groups": [user groups], "method": local|ldap|radius, "server": name}
 * Firewall users of User & Authentication (OPNsense\PolicyUser\Authenticator): local users, remote users and the
 * LDAP / RADIUS servers of the user groups. Never the administrator login (stock users, GUI server list).
 */

require_once('script/load_phalcon.php');

use OPNsense\PolicyUser\Authenticator;

$input = json_decode(stream_get_contents(STDIN, 4096), true);
$user = is_array($input) ? trim((string)($input['user'] ?? '')) : '';
$password = is_array($input) ? (string)($input['password'] ?? '') : '';
$result = ['ok' => false, 'groups' => [], 'method' => '', 'server' => ''];
if ($user !== '' && $password !== '' && strlen($user) <= 128) {
    $auth = (new Authenticator())->authenticate($user, $password);
    if ($auth['ok']) {
        $result = ['ok' => true, 'groups' => $auth['groups'], 'method' => $auth['method'], 'server' => $auth['server']];
        syslog(LOG_NOTICE, sprintf('policyuser: firewall user %s authenticated (%s%s), groups: %s', $user, $auth['method'],
            $auth['server'] !== '' ? ' ' . $auth['server'] : '', implode(', ', $auth['groups']) ?: '-'));
    } else {
        syslog(LOG_WARNING, sprintf('policyuser: firewall user %s not authenticated: %s', $user, $auth['reason']));
    }
}
echo json_encode($result) . "\n";
