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
 * Asset Identity Center detection daemon (assetd.py): interfaces with device detection and the settings.
 * JSON {"devices": {device: ifkey}, "enabled": bool, "tcp": bool, "logs": bool, "history_hours": int, "forget_days": int,
 *       "snmp": {"enabled": bool, version / credentials while enabled}} (read by the daemon only, never logged)
 * Also refreshes the address history window file of the MAC address objects (PolicyAssets::writeWindow()).
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\PolicyAssets\PolicyAssets;
use OPNsense\PolicyNet\DeviceDiscovery;

$devices = [];
$detection = DeviceDiscovery::detectionMap();
foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $ifcfg) {
    $device = (string)$ifcfg->if;
    if (!empty($detection[$ifkey]) && $device !== '' && !empty((string)$ifcfg->enable) && preg_match('/^[a-zA-Z0-9_.-]+$/', $device)) {
        $devices[$device] = $ifkey;
    }
}
$general = (new PolicyAssets())->general;
PolicyAssets::writeWindow();
echo json_encode([
    'devices' => (object)$devices,
    'enabled' => (string)$general->enabled === '1',
    'tcp' => (string)$general->tcp === '1',
    'logs' => (string)$general->logs === '1',
    'history_hours' => (int)(string)$general->history_hours,
    'forget_days' => (string)$general->forget_days === '' ? 30 : (int)(string)$general->forget_days,
    /* the optional active SNMP probe; credentials only while it is enabled */
    'snmp' => (string)$general->snmp_probe === '1' ? [
        'enabled' => true,
        'snmp_version' => (string)$general->snmp_version,
        'snmp_community' => (string)$general->snmp_community,
        'snmp_user' => (string)$general->snmp_user,
        'snmp_level' => (string)$general->snmp_level,
        'snmp_auth_proto' => (string)$general->snmp_auth_proto,
        'snmp_auth_pass' => (string)$general->snmp_auth_pass,
        'snmp_priv_proto' => (string)$general->snmp_priv_proto,
        'snmp_priv_pass' => (string)$general->snmp_priv_pass,
    ] : ['enabled' => false],
]) . PHP_EOL;
