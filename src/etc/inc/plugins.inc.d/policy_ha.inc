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
 * High Availability cluster (System > High Availability, module PolicyHa, boundgate/docs-internal/ha-design.md):
 * heartbeat bundle, discovery and join, cluster sshd, failover hook and the cluster daemon (scripts/policy_ha).
 * Shared addresses are configured by interfaces.inc through policy_ha_carp_for(), pfsync through
 * policy_ha_pfsync_configure().
 */

function policy_ha_enabled()
{
    return class_exists('OPNsense\\PolicyHa\\Cluster') && \OPNsense\PolicyHa\Cluster::enabled();
}

/* CARP parameters [vhid, advskew, pass] of a static address of the assigned interface, null when not clustered */
function policy_ha_carp_for($interface)
{
    return policy_ha_enabled() ? \OPNsense\PolicyHa\Cluster::carpFor($interface) : null;
}

/*
 * pfsync on the heartbeat: syncdev hb0, IPv6 multicast peer ff12::f0 (every member), no defer (active-passive).
 * Only reapplied when it differs (every pfsync change starts a bulk update and demotes the unit until it is done).
 * @return bool true when the cluster owns pfsync (the stock settings are ignored)
 */
function policy_ha_pfsync_configure()
{
    if (!policy_ha_enabled()) {
        return false;
    }
    $s = \OPNsense\PolicyHa\Cluster::settings();
    $hb = \OPNsense\PolicyHa\Cluster::HB_DEV;
    /* interfaces.lib.inc parses IPv4 sync peers only: read the pfsync line here */
    $have = [];
    if (preg_match('/syncdev: (\S+)(?: syncpeer: (\S+))? maxupd: \d+ defer: (\w+)/', shell_safe('/sbin/ifconfig pfsync0'), $m)) {
        $have = ['syncdev' => $m[1], 'syncpeer' => $m[2] ?? '', 'defer' => $m[3]];
    }
    if (!$s['session_sync'] || !does_interface_exist($hb)) {
        if (!empty($have['syncdev'])) {
            mwexecf('/sbin/ifconfig pfsync0 -syncdev -syncpeer down');
        }
        return true;
    }
    $want = ['syncdev' => $hb, 'syncpeer' => \OPNsense\PolicyHa\Cluster::PFSYNC_PEER . '%' . $hb, 'defer' => 'off'];
    if (($have['syncdev'] ?? '') !== $want['syncdev'] || ($have['syncpeer'] ?? '') !== $want['syncpeer'] ||
        ($have['defer'] ?? 'off') !== 'off') {
        mwexecf('/sbin/ifconfig pfsync0 syncdev %s syncpeer %s -defer up', [$hb, \OPNsense\PolicyHa\Cluster::PFSYNC_PEER]);
    }
    return true;
}

function policy_ha_services()
{
    if (!policy_ha_enabled()) {
        return [];
    }
    return [[
        'description' => gettext('High Availability cluster'),
        'configd' => [
            'restart' => ['policy_ha apply'],
            'start' => ['policy_ha apply'],
            'stop' => ['policy_ha stop'],
        ],
        'pidfile' => '/var/run/policy_ha.pid',
        'name' => 'policy_ha',
    ]];
}

function policy_ha_configure()
{
    return [
        'early' => ['policy_ha_configure_do'],
        'local' => ['policy_ha_configure_do'],
    ];
}

function policy_ha_configure_do($verbose = false)
{
    if (!class_exists('OPNsense\\PolicyHa\\Cluster')) {
        return;
    }
    service_log('Configuring High Availability...', $verbose);
    mwexecf('/usr/local/opnsense/scripts/policy_ha/setup.php');
    service_log("done.\n", $verbose);
}

function policy_ha_syslog()
{
    return ['policy_ha' => ['facility' => ['policy_ha']]];
}
