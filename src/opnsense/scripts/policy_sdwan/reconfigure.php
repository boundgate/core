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
 * SD-WAN apply: writes the prober configuration (/var/run/policy_sdwan.conf.json), starts, reloads or stops
 * policy_sdwand and reports whether the member force routes changed (the caller then reloads the filter).
 *   reconfigure.php            apply, JSON {"applied", "running", "filter_reload", "probes"}
 *   reconfigure.php --boot     same, without the filter reload report (the filter is configured at boot anyway)
 */

require_once('script/load_phalcon.php');
require_once('config.inc');
require_once('system.inc');
require_once('util.inc');
require_once('interfaces.inc');

use OPNsense\PolicySdwan\Members;
use OPNsense\PolicySdwan\PolicySdwan;

const CONF_FILE = '/var/run/policy_sdwan.conf.json';
const ROUTES_FILE = '/var/run/policy_sdwan.routes';
const CTL = '/usr/local/opnsense/scripts/policy_sdwan/policy_sdwand.sh';

$mdl = new PolicySdwan();
$members = Members::resolve($mdl);

$conf = [
    'enabled' => !empty((string)$mdl->general->enabled),
    'kill_states' => !empty((string)$mdl->general->kill_states),
    'sla_fail_log_period' => (int)(string)$mdl->general->sla_fail_log_period,
    'sla_pass_log_period' => (int)(string)$mdl->general->sla_pass_log_period,
    'members' => [],
    'checks' => [],
];
foreach ($members as $uuid => $member) {
    $conf['members'][$uuid] = [
        'interface' => $member['interface'],
        'device' => $member['device'],
        'descr' => $member['descr'],
        'enabled' => $member['enabled'],
        'gateways' => $member['gateways'],
    ];
}
/* "System DNS" checks: the system DNS servers (static ones and those learned from the ISP), per IP version;
   reconfigured on newwanip, so servers learned later are picked up */
$system_dns = ['inet' => [], 'inet6' => []];
foreach (get_nameservers() as $server) {
    if (is_ipaddr($server) && !preg_match('/^(127\.|::1$)/', $server)) {
        $system_dns[is_ipaddrv6($server) ? 'inet6' : 'inet'][] = $server;
    }
}
$probes = 0;
foreach ($mdl->checks->check->iterateItems() as $uuid => $check) {
    $participants = PolicySdwan::listOf((string)$check->members);
    if (empty($participants)) {
        /* "All SD-WAN members" */
        $participants = array_keys($members);
    }
    $targets = [];
    foreach (PolicySdwan::parseTargets((string)$check->sla_targets) as $id => $target) {
        $targets[(string)$id] = $target;
    }
    $conf['checks'][$uuid] = [
        'name' => (string)$check->name,
        'enabled' => !empty((string)$check->enabled),
        'family' => (string)$check->family,
        'protocol' => (string)$check->protocol,
        'servers' => PolicySdwan::usesSystemDns($check)
            ? array_values(array_unique($system_dns[(string)$check->family] ?? []))
            : PolicySdwan::listOf((string)$check->servers),
        'port' => (string)$check->port,
        'http_path' => (string)$check->http_path,
        'http_match' => (string)$check->http_match,
        'dns_domain' => (string)$check->dns_domain,
        'dns_match_ip' => (string)$check->dns_match_ip,
        'members' => $participants,
        'interval' => (int)(string)$check->interval,
        'timeout' => (int)(string)$check->timeout,
        'failtime' => (int)(string)$check->failtime,
        'recoverytime' => (int)(string)$check->recoverytime,
        'probe_count' => (int)(string)$check->probe_count,
        'update_routes' => !empty((string)$check->update_routes),
        'targets' => (object)$targets,
    ];
    if ($conf['checks'][$uuid]['enabled'] && !empty($conf['checks'][$uuid]['servers'])) {
        foreach ($participants as $member) {
            if (!empty($members[$member]['enabled']) && !empty($members[$member]['gateways'][(string)$check->family])) {
                $probes++;
            }
        }
    }
}

/* load balancing by measured traffic: decisions every 5 seconds instead of 30 */
$dynamic = in_array((string)$mdl->general->load_balance, ['spillover', 'volume'], true);
foreach ($mdl->rules->rule->iterateItems() as $rule) {
    if (!empty((string)$rule->enabled) && (string)$rule->strategy == 'lowest_cost' && !empty((string)$rule->load_balance) &&
        in_array((string)$rule->hash_mode, ['inbandwidth', 'outbandwidth', 'bibandwidth'], true)) {
        $dynamic = true;
    }
}
$conf['decide_period'] = $dynamic ? 5 : 30;

$tmp = CONF_FILE . '.tmp';
file_put_contents($tmp, json_encode($conf, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
chmod($tmp, 0600);
rename($tmp, CONF_FILE);

$run = $conf['enabled'] && $probes > 0;
$status = trim((string)shell_exec(CTL . ' status'));
$running = strpos($status, 'is running') !== false;
if ($run && $running) {
    shell_exec(CTL . ' reload');
} elseif ($run) {
    shell_exec(CTL . ' start');
} elseif ($running) {
    shell_exec(CTL . ' stop');
}
if (!$run) {
    /* no prober: no stale state, the decisions fall back to "unknown" (members usable) */
    @unlink('/var/run/policy_sdwan.json');
}

/* force routes of the members: policy_sdwan_firewall() records what the loaded filter has */
$routes = json_encode(Members::forceRoutes($members));
$previous = is_file(ROUTES_FILE) ? (string)file_get_contents(ROUTES_FILE) : '[]';
$filter = $routes !== $previous && !in_array('--boot', $argv, true);

echo json_encode(['applied' => true, 'running' => $run, 'probes' => $probes, 'filter_reload' => $filter]) . "\n";
