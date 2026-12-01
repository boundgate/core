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
 * Scan protection (Policy & Objects > Local-In Policy, Settings): anchor "ospolicy_scan", referenced at the head of
 * the main ruleset before every other policy anchor (policy_firewall() in policy.inc calls this first), and the
 * log watcher scripts/policy/scanwatch.py, see \OPNsense\Policy\ScanProtection. Never fails closed.
 * @param \OPNsense\Firewall\Plugin $fw
 */
function policy_scan_anchor(\OPNsense\Firewall\Plugin $fw)
{
    if (!class_exists('OPNsense\\Policy\\ScanProtection')) {
        return;
    }
    $fw->registerAnchor(\OPNsense\Policy\ScanProtection::ANCHOR, 'fw', 0, 'head');
    try {
        \OPNsense\Policy\ScanProtection::load(iterator_to_array($fw->getInterfaceMapping()));
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'scan protection: firewall rules not loaded: ' . $e->getMessage());
        mwexecf('/sbin/pfctl -a %s -F rules', [\OPNsense\Policy\ScanProtection::ANCHOR], true);
    }
}

function policy_scan_enabled()
{
    return class_exists('OPNsense\\Policy\\ScanProtection') && \OPNsense\Policy\ScanProtection::settings()['enabled'];
}

function policy_scan_services()
{
    if (!policy_scan_enabled()) {
        return [];
    }
    return [[
        'description' => gettext('Scan protection'),
        'configd' => [
            'restart' => ['policy scan restart'],
            'start' => ['policy scan start'],
            'stop' => ['policy scan stop'],
        ],
        'pidfile' => '/var/run/scanwatch.pid',
        'name' => 'scanwatch',
    ]];
}

function policy_scan_syslog()
{
    return ['scanwatch' => ['facility' => ['scanwatch']]];
}
