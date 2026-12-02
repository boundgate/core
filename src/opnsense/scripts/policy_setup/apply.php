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
 * System > Setup Wizard: apply the WAN / LAN / DHCP part of a finished wizard (job written by
 * OPNsense\PolicySetup\Wizard::apply()), detached from the web request and delayed, so the browser gets the answer
 * before an address it is connected to changes. Progress in Wizard::STATUS_FILE.
 */

require_once('script/load_phalcon.php');

use OPNsense\PolicySetup\Wizard;

$fp = fopen('/tmp/policy_setup_apply.lock', 'c');
if ($fp === false || !flock($fp, LOCK_EX | LOCK_NB)) {
    exit(0);
}
if (!is_file(Wizard::JOB_FILE)) {
    exit(0);
}
$job = json_decode((string)file_get_contents(Wizard::JOB_FILE), true);
/* holds the PPPoE password: gone before anything else happens */
@unlink(Wizard::JOB_FILE);
if (!is_array($job)) {
    Wizard::writeStatus(['state' => 'failed', 'time' => time(), 'steps' => [], 'errors' => ['invalid job']]);
    exit(1);
}
Wizard::writeStatus(['state' => 'running', 'time' => time(), 'steps' => [], 'errors' => []]);
sleep(3);
try {
    $result = Wizard::applyNetwork($job);
} catch (\Throwable $e) {
    $result = ['steps' => [], 'errors' => [$e->getMessage()]];
}
Wizard::writeStatus([
    'state' => empty($result['errors']) ? 'done' : 'failed',
    'time' => time(),
    'steps' => $result['steps'],
    'errors' => $result['errors'],
]);
