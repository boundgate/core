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
 * Apply System > SNMP, second step: write the agent configuration of our model (\OPNsense\PolicySnmp\Snmpd::render())
 * and start snmpd when the agent is enabled. The caller (SettingsController::applyAll()) runs "netsnmp stop" and
 * "template reload OPNsense/Netsnmp" first (configd actions can not call configd): snmpd saves its users into
 * /var/net-snmp/snmpd.conf on stop, the plugin's template then overwrites that file, so no stale SNMPv3 keys survive
 * a password change.
 * Prints JSON: {"applied": bool, "error": text, "running": bool}
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\PolicySnmp\Snmpd;

$result = ['applied' => false, 'error' => '', 'running' => false];
$lock = fopen('/tmp/policy_snmp_apply.lock', 'a+');
if ($lock === false || !flock($lock, LOCK_EX)) {
    echo json_encode(['applied' => false, 'error' => 'apply lock not available']);
    exit(1);
}

if (!Snmpd::installed()) {
    @unlink(Snmpd::CONF);
    echo json_encode(['applied' => false, 'error' => gettext('The SNMP agent (os-net-snmp) is not installed.')]);
    exit(0);
}

$rc = '/usr/local/etc/rc.d/snmpd';
/* detached from our output: snmpd would otherwise hold the pipe of this script open */
mwexecf('%s onestop </dev/null >/dev/null 2>&1', [$rc], true);

$conf = Snmpd::render();
if ($conf === '') {
    @unlink(Snmpd::CONF);
} else {
    /* communities and passwords: root only (snmpd runs as root, the plugin sets snmpd_sugid=NO) */
    $tmp = Snmpd::CONF . '.tmp';
    @unlink($tmp);
    $fh = fopen($tmp, 'x');
    if ($fh === false) {
        echo json_encode(['applied' => false, 'error' => 'can not write ' . Snmpd::CONF]);
        exit(1);
    }
    chmod($tmp, 0600);
    fwrite($fh, $conf);
    fclose($fh);
    rename($tmp, Snmpd::CONF);
}

@chmod('/var/net-snmp/snmpd.conf', 0600);

if (Snmpd::enabled()) {
    mwexecf('%s start </dev/null >/dev/null 2>&1', [$rc]);
    sleep(1);
}
$status = Snmpd::status();
$result['running'] = $status['running'];
$result['applied'] = Snmpd::enabled() ? $status['running'] : true;
if (!$result['applied']) {
    $result['error'] = gettext('The SNMP agent did not start, see the system log (snmpd).');
}
echo json_encode($result);
