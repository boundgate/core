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

/**
 * Flow based inspection instances of the IPS / certificate inspection profiles, see
 * \OPNsense\PolicyIps\Engine. Every instance is an engine process on its own divert port,
 * the core IDS (port 8000) is not affected.
 */

/**
 * TEST HOOK ONLY (development, remove with the policy integration): while scripts/policy_ips/test_divert.sh
 * is installed and active its anchor is evaluated in front of the policy anchor. The package does not ship
 * test_divert.sh, without it nothing is registered. Policies attach profiles in their own rules.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_ips_firewall(\OPNsense\Firewall\Plugin $fw)
{
    if (!is_executable('/usr/local/opnsense/scripts/policy_ips/test_divert.sh')) {
        return;
    }
    $test = @parse_ini_file('/var/run/policy_ips/test_divert.conf');
    if (empty($test['SRC']) || !is_ipaddr($test['SRC'])) {
        return;
    }
    /* priority -1 sorts in front of the anchors registered with priority 0 ("ospolicy") */
    $fw->registerAnchor('policyips_test', 'fw', -1, 'head');
    /*
     * pf tags (pin_<if>: the policy engine's exemption from the stock outbound NAT) do not survive the
     * divert reinjection, the stock NAT and the policy's nat-to would collide (pf drops: PFRES_TRANSLATE).
     * Exempt the diverted source by address instead, in the main ruleset: a "no nat" inside a nat-anchor
     * does not end the evaluation of the main ruleset.
     */
    foreach ($fw->getInterfaceMapping() as $ifname => $ifcfg) {
        if ($ifname == 'lo0' || empty($ifcfg['if'])) {
            continue;
        }
        $fw->registerSourceNatRule(9, [
            'interface' => $ifname,
            'ipprotocol' => strpos($test['SRC'], ':') !== false ? 'inet6' : 'inet',
            'nonat' => true,
            'from' => $test['SRC'],
            'descr' => 'IPS test divert (policy_ips test_divert.sh), not editable',
        ]);
    }
}

function policy_ips_services()
{
    $services = [];
    foreach (\OPNsense\PolicyIps\Engine::instances() as $inst) {
        $services[] = [
            'description' => sprintf(gettext('Intrusion Prevention: %s (port %s)'), $inst['title'], $inst['port']),
            'configd' => [
                'restart' => ["policy_ips restart {$inst['port']}"],
                'start' => ["policy_ips start {$inst['port']}"],
                'stop' => ["policy_ips stop {$inst['port']}"],
            ],
            'pidfile' => "/var/run/policy_ips/i{$inst['port']}.pid",
            'name' => 'policy_ips',
            'id' => (string)$inst['port'],
        ];
    }
    return $services;
}

function policy_ips_cron()
{
    $jobs = [];
    if (count(\OPNsense\PolicyIps\Engine::instances()) > 0) {
        /* restart crashed instances, keep the divert state (fail open / closed) current */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_ips watchdog', '*'];
        /* signature updates, reloaded without interruption (System > Updates schedules them when installed) */
        if (!function_exists('policy_updates_owns') || !policy_updates_owns('ips')) {
            $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_ips update', '17', '3'];
        }
    }
    return $jobs;
}

function policy_ips_configure()
{
    return ['bootup' => ['policy_ips_configure_do']];
}

function policy_ips_configure_do($verbose = false)
{
    /* a boot hook must never stop the others: plugins_configure() only catches \Error */
    try {
        if (count(\OPNsense\PolicyIps\Engine::instances()) == 0) {
            return;
        }
        service_log('Starting intrusion prevention instances...', $verbose);
        /*
         * directly, not through configd: configd is restarted during the boot, a request sent at that moment is lost
         * (lab: no instance started after a reboot). The watchdog (cron, every minute) starts what is still missing.
         */
        /* mwexecfb(): daemon(8) in the background (mwexec_bg() does not exist in this release) */
        mwexecfb('/bin/sh -c %s', [
            '/usr/local/opnsense/scripts/policy_ips/export_config.php > /dev/null; ' .
            '/usr/local/opnsense/scripts/policy_ips/instances.py apply > /dev/null'
        ]);
        service_log("done.\n", $verbose);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'policy_ips_configure_do: ' . $e->getMessage());
    }
}

function policy_ips_syslog()
{
    return ['policy_ips' => ['facility' => ['policy_ips']]];
}

function policy_ips_xmlrpc_sync()
{
    return [[
        'description' => gettext('Intrusion Prevention and Certificate Inspection profiles'),
        'section' => 'OPNsense.PolicyIps',
        'id' => 'policyips',
        'services' => ['policy_ips'],
    ]];
}
