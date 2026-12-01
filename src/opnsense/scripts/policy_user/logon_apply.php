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
 * Logged-on user detection: write the collector configuration (LogonDetection::export()) and start / reload / stop
 * the collector, and remove the mappings of domain controllers no longer read. Run on every save of an LDAP
 * server (and at boot); user groups and remote users are read then too.
 */

require_once 'script/load_phalcon.php';

$needed = \OPNsense\PolicyUser\LogonDetection::export();
$ctl = '/usr/local/opnsense/scripts/policy_user/logon_ad.sh';
/* mappings of domain controllers no longer read end now, not at their idle timeout */
exec('/usr/local/opnsense/scripts/policy_user/logon_ad.py prune > /dev/null');
if ($needed) {
    exec($ctl . ' status', $out);
    $running = strpos(implode("\n", $out), 'is running') !== false;
    exec($ctl . ($running ? ' reload' : ' start'));
    echo json_encode(['result' => 'ok', 'collector' => $running ? 'reloaded' : 'started']) . "\n";
} else {
    exec($ctl . ' stop');
    echo json_encode(['result' => 'ok', 'collector' => 'stopped']) . "\n";
}
