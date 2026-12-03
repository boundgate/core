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
 * State of the policy engine and of the takeover of the stock rules for the running configuration:
 *   "<on|off> <done|foreign|none>"
 * A takeover counts as done for this configuration when the policies it created are in it ("foreign": takeover
 * runs exist, all of a former configuration that was replaced as a whole: an installed image's configuration
 * replaced by another one, an imported or restored configuration).
 */

require_once('script/load_phalcon.php');

$mdl = new OPNsense\Policy\Policy();
$live = [];
foreach ($mdl->policies->policy->iterateItems() as $uuid => $item) {
    $live[] = $uuid;
}
$done = $foreign = false;
foreach (OPNsense\Policy\Takeover::state()['runs'] as $run) {
    if (($run['status'] ?? '') !== 'done') {
        continue;
    }
    $created = $run['created']['policy'] ?? [];
    if (empty($created) || array_intersect($created, $live)) {
        $done = true;
    } else {
        $foreign = true;
    }
}
echo ((string)$mdl->general->enabled === '1' ? 'on' : 'off') . ($done ? ' done' : ($foreign ? ' foreign' : ' none')) . PHP_EOL;
