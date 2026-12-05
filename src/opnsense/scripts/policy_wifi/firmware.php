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
 * WiFi controller access point firmware from cron:
 *   firmware.php check   daily check of the installed and available OpenWrt releases
 *   firmware.php auto    automatic upgrades (WiFi Controller > Managed APs > Firmware): at the start of the
 *                        maintenance window, rolling over the access points with an available release; no access
 *                        point is started after the end of the window
 */

require_once 'script/load_phalcon.php';

$mdl = new \OPNsense\PolicyWifi\PolicyWifi();
$mode = $argv[1] ?? 'check';
if ($mode === 'auto') {
    if ((string)$mdl->general->fw_auto !== '1') {
        exit(0);
    }
    $result = \OPNsense\PolicyWifi\Controller::firmwareUpgrade('all', 'schedule', (string)$mdl->general->fw_end, $mdl);
} else {
    $result = \OPNsense\PolicyWifi\Controller::firmwareCheck('all', $mdl);
}
echo json_encode($result) . PHP_EOL;
