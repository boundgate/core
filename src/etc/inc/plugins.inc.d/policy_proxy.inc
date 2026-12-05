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
 * Proxy-based inspection (web filter, SSL inspection, antivirus), see \OPNsense\PolicyProxy.
 *  - rdr-anchor "ospolicy_proxy/*": redirects to the proxy listeners are loaded into sub-anchors
 *    (policy integration: ospolicy_proxy/policy, lab test hook: ospolicy_proxy/test)
 *  - services: proxy and antivirus engine while they are in use
 *  - cron: web category and antivirus signature updates
 */

function policy_proxy_settings()
{
    $settings = json_decode((string)@file_get_contents('/usr/local/etc/ospolicy_proxy/settings.json'), true);
    return is_array($settings) ? $settings : [];
}

function policy_proxy_firewall(\OPNsense\Firewall\Plugin $fw)
{
    $fw->registerAnchor('ospolicy_proxy/*', 'rdr', 0, 'head');
}

function policy_proxy_configure()
{
    return [
        'bootup' => ['policy_proxy_configure_do'],
    ];
}

function policy_proxy_configure_do($verbose = false)
{
    /* a boot hook must never stop the others: plugins_configure() only catches \Error */
    try {
        $mdl = new \OPNsense\PolicyProxy\PolicyProxy();
        /* an ArrayField has no value of its own (isEmpty() is always true): count its items */
        if (count(iterator_to_array($mdl->listeners->listener->iterateItems())) == 0) {
            return;
        }
        service_log('Starting proxy-based inspection...', $verbose);
        /*
         * directly in the background: configd restarts during the boot (a request can get lost). The policy
         * ruleset was compiled before (proxy down: web traffic not redirected), "boot" reloads it once the proxy runs.
         */
        mwexecfb('/usr/local/opnsense/scripts/policy_proxy/proxyctl.sh boot');
        service_log("done.\n", $verbose);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'policy_proxy_configure_do: ' . $e->getMessage());
    }
}

function policy_proxy_services()
{
    $services = [];
    $settings = policy_proxy_settings();

    if (!empty($settings['proxy'])) {
        $services[] = [
            'name' => 'ospolicy-proxy',
            'description' => gettext('Proxy-based inspection (web filter, SSL inspection)'),
            'configd' => [
                'start' => ['policy_proxy start'],
                'stop' => ['policy_proxy stop'],
                'restart' => ['policy_proxy restart'],
            ],
            'pidfile' => '/var/run/ospolicy_proxy/squid.pid',
        ];
    }
    if (!empty($settings['av'])) {
        $services[] = [
            'name' => 'ospolicy-av',
            'description' => gettext('Proxy-based inspection (antivirus engine)'),
            'configd' => [
                'start' => ['policy_proxy start'],
                'stop' => ['policy_proxy stop'],
                'restart' => ['policy_proxy restart'],
            ],
            'pidfile' => '/var/run/ospolicy_proxy/clamd/clamd.pid',
        ];
    }

    return $services;
}

function policy_proxy_cron()
{
    $jobs = [];
    $settings = policy_proxy_settings();

    if (!empty($settings['proxy'])) {
        /* restart a crashed / never started proxy, put the web redirects back into the policy ruleset */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_proxy watchdog', '*'];
    }
    /* System > Updates schedules the category and signature updates when installed */
    if (!empty($settings['proxy']) && (!function_exists('policy_updates_owns') || !policy_updates_owns('webcat'))) {
        switch ($settings['categories_update'] ?? 'daily') {
            case 'daily':
                $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_proxy categories', '17', '3'];
                break;
            case 'weekly':
                $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_proxy categories', '17', '3', '*', '*', '0'];
                break;
        }
    }
    if (!empty($settings['av']) && (!function_exists('policy_updates_owns') || !policy_updates_owns('av'))) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_proxy freshclam', '41', '*/4'];
    }

    return $jobs;
}
