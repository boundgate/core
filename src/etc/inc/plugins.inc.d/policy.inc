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


/* stock source NAT priorities: 50 Source NAT page and NPTv6, 100 manual outbound, 200 automatic outbound */
const POLICY_NAT_EXEMPT_PRIORITY = 10;

/**
 * Load the firewall policy engine into its own anchors, see \OPNsense\Policy\PolicyCompiler for the layout.
 * Runs before the main ruleset is loaded, anchor contents survive that load.
 *  - disabled: the anchor is flushed and not referenced, stock behaviour.
 *  - enabled: "ospolicy" is referenced at the head of the main filter ruleset, admitted traffic is exempted
 *    from the stock outbound NAT ("no nat on <if> tagged pin_<ifkey>", in front of all source NAT rules).
 *    When compiling or loading fails the filter anchor is loaded with the implicit deny only (fail closed),
 *    an empty anchor would hand forwarded traffic to the stock rules.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_firewall(\OPNsense\Firewall\Plugin $fw)
{
    /* IP versions (System > Settings): a disabled address family is dropped before everything else */
    policy_firewall_family($fw);
    /* Scan protection (policy_scan.inc): blocked scanners first, also before Geo Blocking */
    if (function_exists('policy_scan_anchor')) {
        policy_scan_anchor($fw);
    }
    /* Geo-IP filter of the firewall's own traffic (policy_geo.inc): registered first, evaluated first */
    if (function_exists('policy_geo_anchor')) {
        policy_geo_anchor($fw);
    }
    policy_firewall_forward($fw);
    policy_firewall_local($fw);
}

/**
 * IP versions (System > Settings, \OPNsense\Policy\IpVersions): anchor "ospolicy_family", registered first at the head
 * of the filter ruleset while IPv4 or IPv6 is turned off; in dual stack mode it is emptied and not referenced, so
 * the main ruleset is the same as without the setting. A ruleset pfctl refuses leaves the anchor empty (logged):
 * never fail closed here, the kept interfaces carry the management access.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_firewall_family(\OPNsense\Firewall\Plugin $fw)
{
    global $config;

    $anchor = \OPNsense\Policy\IpVersions::ANCHOR;
    try {
        $rules = \OPNsense\Policy\IpVersions::anchorRules(
            \OPNsense\Policy\IpVersions::settings(),
            iterator_to_array($fw->getInterfaceMapping()),
            !isset($config['syslog']['nologdefaultblock'])
        );
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'ip versions: rules not compiled: ' . $e->getMessage());
        $rules = [];
    }
    if (empty($rules)) {
        mwexecf('/sbin/pfctl -a %s -F rules', [$anchor], true);
        return;
    }
    $fw->registerAnchor($anchor, 'fw', 0, 'head');
    $error = policy_load_anchor($anchor, implode("\n", $rules) . "\n");
    if ($error !== null) {
        syslog(LOG_ERR, "ip versions: anchor refused, the disabled IP version is not dropped: {$error}");
        mwexecf('/sbin/pfctl -a %s -F rules', [$anchor], true);
    }
}

/**
 * Local-In policies (traffic to the firewall itself), anchor "ospolicy_local" right after "ospolicy".
 * A ruleset pfctl refuses is retried without the policies that fail on their own; if it still fails the
 * anchor is emptied, so the traffic falls through to the stock rules (never fail closed on the management
 * path: that could lock the administrator out).
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_firewall_local(\OPNsense\Firewall\Plugin $fw)
{
    global $config;

    $anchor = \OPNsense\Policy\LocalInCompiler::ANCHOR;
    $mdl = new \OPNsense\Policy\LocalIn();
    $active = \OPNsense\Policy\LocalInCompiler::ACTIVE_FILE;
    /* ports of the management services seen, to recognise policies pinned to a former port (AdminPorts) */
    \OPNsense\Policy\AdminPorts::remember();
    $confirmed = null;
    if (\OPNsense\Policy\LocalInCompiler::pending() && !\OPNsense\Policy\LocalInCompiler::rollbackArmed() &&
        is_file(\OPNsense\Policy\LocalInCompiler::CONFIRMED_FILE)) {
        $confirmed = \OPNsense\Policy\ManagementListen::modelFromXml(
            (string)file_get_contents(\OPNsense\Policy\LocalInCompiler::CONFIRMED_FILE)
        );
    }
    if ($confirmed !== null) {
        /*
         * Saved but unapplied Local-In changes (also enabling / disabling it) are only activated by the
         * Local-In apply, which arms the rollback timer: any other reload (Firewall Policy apply, interface
         * changes, a changed GUI / SSH port, ...) compiles the last confirmed policies, with the current
         * environment, so the dynamic services (ADMIN-HTTPS, ADMIN-SSH) follow the management ports.
         */
        syslog(LOG_NOTICE, 'local-in policy: unapplied changes pending, compiling the last confirmed policies');
        $mdl = $confirmed;
    } elseif (\OPNsense\Policy\LocalInCompiler::pending() && !\OPNsense\Policy\LocalInCompiler::rollbackArmed() && is_file($active)) {
        /* no readable confirmed snapshot: keep the last loaded ruleset (empty: Local-In was off) */
        syslog(LOG_NOTICE, 'local-in policy: unapplied changes pending, keeping the active ruleset');
        $text = (string)file_get_contents($active);
        if ($text === '') {
            mwexecf('/sbin/pfctl -a %s -F rules', [$anchor], true);
            return;
        }
        $fw->registerAnchor($anchor, 'fw', 0, 'head');
        if (policy_load_anchor($anchor, $text) === null) {
            return;
        }
        syslog(LOG_ERR, 'local-in policy: active ruleset failed to load, compiling the saved configuration');
    }
    @mkdir(dirname($active), 0750, true);
    /* the Local-In policy is always on (no setting, see LocalIn::serializeToConfig()) */
    $fw->registerAnchor($anchor, 'fw', 0, 'head');

    $ifmap = iterator_to_array($fw->getInterfaceMapping());
    $schedules = [];
    foreach ($config['schedules']['schedule'] ?? [] as $sched) {
        if (is_array($sched) && !empty($sched['name'])) {
            $schedules[$sched['name']] = $sched;
        }
    }
    $schedule = fn($name) => isset($schedules[$name]) && filter_get_time_based_rule_status($schedules[$name]);
    try {
        $env = \OPNsense\Policy\LocalInCompiler::environment($ifmap);
        $env['antilockout'] = filter_core_get_antilockout();
        $env['protect'] = policy_protection_settings();
        $compiled = \OPNsense\Policy\LocalInCompiler::compile($mdl, $ifmap, $env, $schedule);
        $error = policy_load_anchor($anchor, $compiled['filter']);
        if ($error !== null) {
            syslog(LOG_ERR, "local-in policy: ruleset refused, retrying without failing policies: {$error}");
            $skip = [];
            foreach ($compiled['policies'] as $uuid => $lines) {
                if (policy_test_rules($lines) !== null) {
                    syslog(LOG_ERR, "local-in policy: policy {$uuid} can not be loaded, skipped");
                    $skip[] = $uuid;
                }
            }
            $compiled = \OPNsense\Policy\LocalInCompiler::compile($mdl, $ifmap, $env, $schedule, $skip);
            $error = policy_load_anchor($anchor, $compiled['filter']);
        }
    } catch (\Throwable $e) {
        $error = $e->getMessage();
    }
    if ($error !== null && $confirmed !== null && is_file($active) && (string)file_get_contents($active) !== '' &&
        policy_load_anchor($anchor, (string)file_get_contents($active)) === null) {
        syslog(LOG_ERR, "local-in policy: confirmed policies failed to compile, kept the active ruleset: {$error}");
        return;
    }
    if ($error !== null) {
        /* there is no anti-lockout rule: keep at least the administrative access and the system services */
        try {
            $all = array_keys(iterator_to_array($mdl->policies->policy->iterateItems()));
            $compiled = \OPNsense\Policy\LocalInCompiler::compile($mdl, $ifmap, $env ?? [], $schedule, $all);
            $fallback = policy_load_anchor($anchor, $compiled['filter']);
        } catch (\Throwable $e) {
            $fallback = $e->getMessage();
        }
        if ($fallback === null) {
            syslog(LOG_ERR, "local-in policy: failed to load, loaded without the Local-In policies: {$error}");
            return;
        }
        syslog(LOG_ERR, "local-in policy: failed to load, the stock rules decide traffic to the firewall: {$error}");
        mwexecf('/sbin/pfctl -a %s -F rules', [$anchor], true);
        return;
    }
    @file_put_contents($active, $compiled['filter']);
    if (empty($config['system']['schedule_states'])) {
        foreach ($compiled['inactive'] as $uuid) {
            mwexecf('/sbin/pfctl -k label -k %s', [$uuid], true);
        }
    }
}

/**
 * @param array $lines pf rules
 * @return string|null error, null when pfctl parses them
 */
function policy_test_rules(array $lines)
{
    $file = tempnam('/tmp', 'ospolicy_test');
    file_put_contents($file, implode("\n", $lines) . "\n");
    $output = [];
    exec(sprintf('/sbin/pfctl -a ospolicy_test -nf %s 2>&1', escapeshellarg($file)), $output, $rc);
    @unlink($file);
    return $rc == 0 ? null : implode(' ', array_slice($output, 0, 3));
}

/**
 * Forwarded traffic: firewall policies and central SNAT, anchor "ospolicy".
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_firewall_forward(\OPNsense\Firewall\Plugin $fw)
{
    global $config;

    $anchor = \OPNsense\Policy\PolicyCompiler::ANCHOR;
    $mdl = new \OPNsense\Policy\Policy();

    /* security profiles: engines serve what the policies reference (before the rules point at them) */
    $after_load = [];
    try {
        $after_load = \OPNsense\Policy\Inspection::sync($mdl);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'firewall policy: security profile sync failed: ' . $e->getMessage());
    }

    if (empty((string)$mdl->general->enabled)) {
        mwexecf('/sbin/pfctl -a %s -F rules', [$anchor], true);
        mwexecf('/sbin/pfctl -a %s -F nat', [$anchor], true);
        \OPNsense\Policy\PolicyCompiler::recordGeneration(time());
        \OPNsense\Policy\PolicyCompiler::writeIsdbUsage([]);
        if (class_exists('OPNsense\\PolicyUser\\PolicyTables')) {
            \OPNsense\PolicyUser\PolicyTables::loaded([]);
        }
        foreach ($after_load as $call) {
            $call();
        }
        return;
    }

    $fw->registerAnchor($anchor, 'fw', 0, 'head');
    /* proxy / DNS redirects of the security profiles, loaded with the filter rules (one ruleset) */
    $fw->registerAnchor($anchor, 'rdr', 0, 'head');

    $ifmap = iterator_to_array($fw->getInterfaceMapping());
    $schedules = [];
    foreach ($config['schedules']['schedule'] ?? [] as $sched) {
        if (is_array($sched) && !empty($sched['name'])) {
            $schedules[$sched['name']] = $sched;
        }
    }
    $inactive = [];
    $error = null;
    try {
        $compile = fn() => \OPNsense\Policy\PolicyCompiler::compile($mdl, new \OPNsense\Policy\CentralSnat(), $ifmap, [
            'gateway' => function ($name) use ($fw) {
                try {
                    return $fw->getGateway($name);
                } catch (\Throwable $e) {
                    return null;
                }
            },
            /* unknown schedules never activate, like the stock rules */
            'schedule' => fn($name) => isset($schedules[$name]) && filter_get_time_based_rule_status($schedules[$name]),
            'replyto' => empty($config['system']['disablereplyto']),
            'protect' => policy_protection_settings(),
            /* Log & Report (policylog.inc) takes session end records from pflow(4) */
            'pflow' => function_exists('policylog_enabled') && policylog_enabled(),
            'inspection' => \OPNsense\Policy\Inspection::resolver(),
        ]);
        $compiled = $compile();
        /* traffic shaping: dummynet pipes / queues before the rules use them; rules naming a pipe that could not be
           created would drop the traffic, compile again without shaping then */
        if (!empty($compiled['shaping']) && !\OPNsense\PolicyShaper\ShapingCompiler::apply($anchor, $compiled['shaping'])) {
            syslog(LOG_ERR, 'traffic shaping: dummynet objects not created, policies loaded without shaping');
            \OPNsense\PolicyShaper\ShapingCompiler::disable();
            $compiled = $compile();
        }
        $inactive = $compiled['inactive'];
        $loaded = time();
        /* SD-WAN steering sub-anchors first: the policy anchor calls them (policy_sdwan.inc) */
        if (function_exists('policy_sdwan_load_anchors')) {
            policy_sdwan_load_anchors($anchor, $compiled['sdwan'] ?? []);
        }
        /* policy route sub-anchors: a failing one only means no policy routing (the admission rule after it decides) */
        if (class_exists('OPNsense\\PolicyRoute\\PolicyRoutes')) {
            \OPNsense\PolicyRoute\PolicyRoutes::loadAnchors($anchor, $compiled['policy_routes'] ?? []);
        }
        $error = policy_load_anchor($anchor, $compiled['filter']);
    } catch (\Throwable $e) {
        $error = $e->getMessage();
    }

    if ($error !== null) {
        syslog(LOG_ERR, "firewall policy: failed to load the policies, blocking forwarded traffic: {$error}");
        $fallback_error = policy_load_anchor($anchor, \OPNsense\Policy\PolicyCompiler::failClosed($ifmap));
        if ($fallback_error !== null) {
            syslog(LOG_ERR, "firewall policy: failed to load the fail closed ruleset: {$fallback_error}");
        }
        \OPNsense\Policy\PolicyCompiler::recordGeneration(time());
        return;
    }
    \OPNsense\Policy\PolicyCompiler::recordGeneration($loaded);
    if (function_exists('policy_sdwan_loaded')) {
        /* sub-anchors no longer called are flushed, the contexts kept for the prober's route updates */
        policy_sdwan_loaded($anchor, $compiled['sdwan'] ?? [], $compiled['sdwan_af'] ?? []);
    }
    if (class_exists('OPNsense\\PolicyRoute\\PolicyRoutes')) {
        \OPNsense\PolicyRoute\PolicyRoutes::loaded($anchor, $compiled['policy_routes'] ?? []);
    }
    if (!empty($compiled['shaping'])) {
        \OPNsense\PolicyShaper\ShapingCompiler::loaded($anchor, $compiled['shaping']);
    }
    \OPNsense\Policy\Inspection::writeNotes($compiled['notes'] ?? []);
    \OPNsense\Policy\PolicyCompiler::writeIsdbUsage($compiled['isdb'] ?? []);
    if (class_exists('OPNsense\\PolicyUser\\PolicyTables')) {
        /* policies with users / groups: their identity tables (spec for identity.py, filled now) */
        \OPNsense\PolicyUser\PolicyTables::loaded($compiled['user_tables'] ?? []);
    }
    /* ARP reply of the IP pools and virtual IPs in use (proxy ARP entries, see NatObjects) */
    try {
        \OPNsense\Policy\NatObjects::syncProxyArpLocal();
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'firewall policy: ARP reply sync failed: ' . $e->getMessage());
    }
    foreach ($after_load as $call) {
        $call();
    }

    /* diverted packets are reinjected without the admission tag: exempt their sources by address */
    foreach ($compiled['exempt_sources'] ?? [] as $exempt) {
        $fw->registerSourceNatRule(POLICY_NAT_EXEMPT_PRIORITY, [
            'interface' => $exempt['interface'],
            'ipprotocol' => $exempt['family'],
            'nonat' => true,
            'from' => $exempt['from'],
            'descr' => 'Generated by Policy & Objects (not editable): no stock NAT for inspected policy traffic',
        ]);
    }

    /*
     * Policies match and translate the original addresses, keep the stock outbound NAT (automatic, hybrid,
     * manual, Source NAT page) away from admitted traffic. The admission tag is visible to nat rules, these
     * have to be part of the main nat ruleset as a match inside a nat-anchor does not stop the evaluation.
     */
    foreach ($ifmap as $ifname => $ifcfg) {
        if ($ifname == 'lo0' || empty($ifcfg['if'])) {
            continue;
        }
        foreach ($compiled['exempt'] as $srcintf) {
            foreach (['inet', 'inet6'] as $family) {
                $fw->registerSourceNatRule(POLICY_NAT_EXEMPT_PRIORITY, [
                    'interface' => $ifname,
                    'ipprotocol' => $family,
                    'nonat' => true,
                    'tagged' => \OPNsense\Policy\PolicyCompiler::TAG_PREFIX . $srcintf,
                    /* not a configured rule, it is not listed (nor editable) on the Source NAT page */
                    'descr' => 'Generated by Policy & Objects (not editable): no stock NAT for policy traffic',
                ]);
            }
        }
    }

    if (empty($config['system']['schedule_states'])) {
        /* like the stock scheduled rules, end the states of policies whose schedule is over */
        foreach ($inactive as $uuid) {
            mwexecf('/sbin/pfctl -k label -k %s', [$uuid], true);
            mwexecf('/sbin/pfctl -k label -k %s', [\OPNsense\Policy\PolicyCompiler::ADMIT_LABEL_PREFIX . $uuid], true);
        }
    }
}

/**
 * Settings of the stock protections the policy anchor has to repeat for admitted traffic, as used by
 * filter_core_rules_system() (port 0, virusprot, bogons, private networks, IPv6) and
 * filter_rules_legacy() (antispoof, not on bridge members).
 * @return array see \OPNsense\Policy\PolicyCompiler::compile()
 */
function policy_protection_settings()
{
    global $config;

    $bridged = [];
    foreach (config_read_array('bridges', 'bridged', false) as $bridge) {
        $bridged = array_merge($bridged, explode(',', $bridge['members'] ?? ''));
    }

    return [
        'ipv6' => function_exists('is_ipv6_allowed') ? is_ipv6_allowed() : !empty($config['system']['ipv6allow']),
        'port0' => empty($config['system']['no_port0_block']),
        'virusprot' => empty($config['system']['no_virusprot']),
        'log_block' => !isset($config['syslog']['nologdefaultblock']),
        'log_bogons' => !isset($config['syslog']['nologbogons']),
        'log_private' => !isset($config['syslog']['nologprivatenets']),
        'antispoof_skip' => array_values(array_filter($bridged)),
    ];
}

/**
 * check and load a ruleset into an anchor
 * @param string $anchor anchor name
 * @param string $text ruleset
 * @return string|null error, null on success
 */
function policy_load_anchor($anchor, $text)
{
    $file = "/tmp/{$anchor}.pf";
    if (@file_put_contents($file, $text) === false) {
        return "unable to write {$file}";
    }
    @chmod($file, 0600);
    $saved = false;
    $previous = null;
    foreach (['-nf', '-f'] as $mode) {
        if ($mode == '-f') {
            /* loading resets the pf counters, keep them (policy Bytes / Hits survive a reload) */
            $previous = \OPNsense\Policy\PolicyCompiler::preserveCounters($anchor, $text);
            $saved = true;
        }
        $output = [];
        exec(sprintf('/sbin/pfctl -a %s %s %s 2>&1', escapeshellarg($anchor), $mode, escapeshellarg($file)), $output, $rc);
        if ($rc != 0) {
            if ($saved) {
                \OPNsense\Policy\PolicyCompiler::restoreCounters($anchor, $previous);
            }
            return "pfctl {$mode} {$file}: " . implode(' ', array_slice($output, 0, 3));
        }
    }
    return null;
}

/**
 * Login lockout (System > Settings): the configured lockout duration and the never-lock-out list are enforced
 * every minute (scripts/policy/lockout.py sweep), the stock hourly table expiry is switched off by
 * static_aliases/policy_lockout.json.
 */
function policy_cron()
{
    return [['autocron' => ['/usr/local/opnsense/scripts/policy/lockout.py sweep', '*']]];
}

function policy_xmlrpc_sync()
{
    return [[
        'description' => gettext('Firewall Policies'),
        'help' => gettext('Synchronize the firewall policies to the other HA host.'),
        'section' => 'OPNsense.Policy.Policy',
        'id' => 'policies',
        'services' => ['pf'],
    ], [
        /* policies and central SNAT rules reference services by uuid, without them nothing matches */
        'description' => gettext('Policy Services'),
        'help' => gettext('Synchronize the service objects and service groups to the other HA host.'),
        'section' => 'OPNsense.Policy.Service',
        'id' => 'policyservices',
        'services' => ['pf'],
    ], [
        /* policies name virtual IPs and IP pools (policy-based NAT), central NAT applies virtual IPs itself */
        'description' => gettext('Virtual IPs and IP Pools'),
        'help' => gettext('Synchronize the virtual IPs (destination NAT) and IP pools of the firewall policies to the other HA host.'),
        'section' => 'OPNsense.Policy.Vip,OPNsense.Policy.IpPool',
        'id' => 'policynat',
        'services' => ['pf'],
    ], [
        'description' => gettext('Local-In Policies'),
        'help' => gettext('Synchronize the Local-In policies (traffic to the firewall) to the other HA host.'),
        'section' => 'OPNsense.Policy.LocalIn',
        'id' => 'localin',
        'services' => ['pf'],
    ]];
}
