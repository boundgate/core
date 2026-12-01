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
 * Network: SD-WAN (models/OPNsense/PolicySdwan): the health prober service and the member force routes.
 * The steering itself (route-to on the policy admission rules) is part of the policy compiler (phase 1b).
 */

function policy_sdwan_model()
{
    return class_exists('OPNsense\\PolicySdwan\\PolicySdwan') ? new \OPNsense\PolicySdwan\PolicySdwan() : null;
}

function policy_sdwan_enabled()
{
    $mdl = policy_sdwan_model();
    return $mdl !== null && !$mdl->general->enabled->isEmpty() && count(iterator_to_array($mdl->members->member->iterateItems())) > 0;
}

function policy_sdwan_services()
{
    if (!policy_sdwan_enabled()) {
        return [];
    }

    return [[
        'description' => gettext('SD-WAN health prober'),
        'configd' => [
            'restart' => ['policy_sdwan restart'],
            'start' => ['policy_sdwan start'],
            'stop' => ['policy_sdwan stop'],
        ],
        'pidfile' => '/var/run/policy_sdwand.pid',
        'name' => 'policy_sdwand',
    ]];
}

function policy_sdwan_configure()
{
    return [
        'bootup' => ['policy_sdwan_configure_do'],
        /* member addresses / dynamic gateways changed: new prober configuration */
        'newwanip' => ['policy_sdwan_configure_do:2'],
    ];
}

function policy_sdwan_configure_do($verbose = false)
{
    if (!policy_sdwan_enabled()) {
        return;
    }

    service_log('Configuring SD-WAN health prober...', $verbose);
    configd_run('policy_sdwan reconfigure --boot');
    service_log("done.\n", $verbose);
}

/**
 * Traffic sourced from a member address (health probes, services bound to the member) leaves by the member
 * gateway: the routing table would send it by the default route. Like the stock "force gw" rules (disabled
 * on this firewall), but only for SD-WAN members and never for upstream (default route) gateways, so the
 * management path keeps its routing.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_sdwan_firewall($fw)
{
    $routes = [];
    if (policy_sdwan_model() !== null && policy_sdwan_enabled()) {
        try {
            $members = \OPNsense\PolicySdwan\Members::resolve(null, $fw->getGateways());
            $routes = \OPNsense\PolicySdwan\Members::forceRoutes($members);
        } catch (\Throwable $e) {
            syslog(LOG_ERR, 'SD-WAN: member routes not generated: ' . $e->getMessage());
        }
    }
    foreach ($routes as $route) {
        $fw->registerFilterRule(
            10000,
            [
                'from' => "({$route['device']})",
                'direction' => 'out',
                'ipprotocol' => $route['family'],
                'gateway' => $route['gateway'],
                'destination' => ['network' => $route['interface'], 'not' => true],
                'statetype' => 'keep',
                'allowopts' => true,
                'quick' => false,
                '#ref' => 'ui/policy_sdwan',
                'descr' => 'SD-WAN member: traffic from the member address leaves by the member gateway',
            ],
            ['type' => 'pass', 'log' => false, 'disablereplyto' => 1]
        );
    }
    /*
     * The automatic outbound NAT of the other WANs (e.g. "nat on <wan1> from (<member>:network)") would translate
     * member sourced traffic before the filter sees it, leave it untranslated: it is re-routed to its member.
     */
    foreach ($routes as $route) {
        foreach ($fw->getInterfaceMapping() as $ifkey => $ifcfg) {
            if ($ifkey == $route['interface'] || empty($ifcfg['if']) || $ifcfg['if'] == 'lo0') {
                continue;
            }
            $fw->registerSourceNatRule(5, [
                'interface' => $ifkey,
                'ipprotocol' => $route['family'],
                'nonat' => true,
                'from' => "({$route['device']})",
                'descr' => 'Generated by SD-WAN (not editable): member sourced traffic keeps its address',
            ]);
        }
    }
    /* what the loaded filter forces, reconfigure.php compares with it */
    @file_put_contents('/var/run/policy_sdwan.routes', json_encode($routes));
}

/**
 * Load the SD-WAN sub-anchors of a policy compile (PolicyCompiler::compile() 'sdwan') as "<anchor>/<name>",
 * before the policy anchor calling them. A sub-anchor that does not load stays empty: its zone policy then
 * admits nothing (fail closed) and the error is logged.
 * @param string $anchor policy anchor ("ospolicy")
 * @param array $anchors name => context with 'text'
 */
function policy_sdwan_load_anchors($anchor, array $anchors)
{
    foreach ($anchors as $name => $ctx) {
        $error = policy_sdwan_load_text("{$anchor}/{$name}", (string)$ctx['text']);
        if ($error !== null) {
            syslog(LOG_ERR, sprintf('SD-WAN: steering of policy %s not loaded, it admits nothing: %s', $ctx['policy'] ?? '?', $error));
        }
    }
}

/**
 * @param string $path anchor path
 * @param string $text ruleset
 * @return string|null error
 */
function policy_sdwan_load_text($path, $text)
{
    $file = tempnam('/tmp', 'sdwan_');
    if ($file === false || @file_put_contents($file, $text) === false) {
        return 'unable to write a temporary file';
    }
    $output = [];
    /* loading resets the rule counters: keep them for the policy counters */
    \OPNsense\Policy\PolicyCompiler::carrySubAnchorCounters($path);
    exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg($path), escapeshellarg($file)), $output, $rc);
    @unlink($file);
    return $rc == 0 ? null : implode(' ', array_slice($output, 0, 3));
}

/**
 * After the policy anchor loaded: flush the sub-anchors it no longer calls, keep the contexts for decide.php.
 * @param string $anchor policy anchor
 * @param array $anchors name => context
 * @param array $af NAT64 policies through SD-WAN members (PolicyCompiler::compile() 'sdwan_af'): decide.php
 *                  reloads the policies when the member holding the IPv4 default route is another one
 */
function policy_sdwan_loaded($anchor, array $anchors, array $af = [])
{
    $afFile = \OPNsense\PolicySdwan\Compiler::AF_FILE;
    if (empty($af)) {
        @unlink($afFile);
    } else {
        @mkdir(dirname($afFile), 0750, true);
        @file_put_contents($afFile . '.tmp', json_encode(['policies' => $af, 'loaded' => time()]));
        @rename($afFile . '.tmp', $afFile);
    }
    $file = '/var/db/policy_sdwan/anchors.json';
    $previous = is_file($file) ? json_decode((string)@file_get_contents($file), true) : [];
    foreach (array_keys(is_array($previous) ? $previous : []) as $name) {
        if (!isset($anchors[$name]) && preg_match('/^sdwp?_[0-9]+$/', $name)) {
            \OPNsense\Policy\PolicyCompiler::carrySubAnchorCounters("{$anchor}/{$name}");
            mwexecf('/sbin/pfctl -a %s -F all', ["{$anchor}/{$name}"], true);
        }
    }
    @mkdir(dirname($file), 0750, true);
    @file_put_contents($file . '.tmp', json_encode($anchors));
    @rename($file . '.tmp', $file);
}
