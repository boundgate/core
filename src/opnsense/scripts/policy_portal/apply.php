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
 * Interface captive portals (Network > Interfaces, Security mode): bring the managed stock zones in line and restart
 * the services when something changed (\OPNsense\PolicyPortal\Portals::apply()).
 *   apply.php                 apply
 *   apply.php force           apply and restart in any case
 *   apply.php disable <if>    switch the portal of an interface off (console / SSH way out) and apply
 */

require_once 'script/load_phalcon.php';

$cmd = $argv[1] ?? '';
if ($cmd === 'disable') {
    $mdl = new \OPNsense\PolicyPortal\PolicyPortal();
    $node = $mdl->byInterface((string)($argv[2] ?? ''));
    if ($node === null) {
        echo json_encode(['result' => 'failed', 'message' => 'no portal on that interface']) . PHP_EOL;
        exit(1);
    }
    $node->enabled = '0';
    $mdl->serializeToConfig(false, true);
    \OPNsense\Core\Config::getInstance()->save();
    syslog(LOG_NOTICE, sprintf('policyuser: captive portal of %s switched off from the console', (string)$node->ifkey));
}
echo json_encode(\OPNsense\PolicyPortal\Portals::apply($cmd === 'force')) . PHP_EOL;
