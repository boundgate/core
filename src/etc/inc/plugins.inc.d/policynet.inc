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
 * Network: DNS servers. Writes the Unbound include of the DNS database and the per interface DNS service
 * (OPNsense\PolicyNet\DnsServer) with the current interface addresses. The plugins run in name order, so
 * this runs before the Unbound hooks of the same events start Unbound.
 */

function policynet_configure()
{
    return [
        'bootup' => ['policynet_dns_render'],
        'dns' => ['policynet_dns_render'],
        'local' => ['policynet_dns_render'],
        'newwanip' => ['policynet_dns_render'],
        'unbound_start' => ['policynet_dns_render'],
    ];
}

/**
 * Upstream DNS checks (protocol selection / failover), the script exits at once without specified servers
 */
function policynet_cron()
{
    $jobs = [];
    if (class_exists('\OPNsense\PolicyNet\DnsUpstream')) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_net dns_upstream check', '*'];
    }
    return $jobs;
}

/**
 * The DNS over HTTPS proxy of the upstream servers, while HTTPS is one of their protocols
 */
function policynet_services()
{
    $services = [];
    if (!class_exists('\OPNsense\PolicyNet\DnsUpstream')) {
        return $services;
    }
    $settings = \OPNsense\PolicyNet\DnsUpstream::settings();
    if ($settings['enabled'] && in_array('doh', $settings['protocols'])) {
        $services[] = [
            'description' => gettext('Upstream DNS over HTTPS proxy'),
            'configd' => [
                'restart' => ['policy_net doh_proxy restart'],
                'start' => ['policy_net doh_proxy start'],
                'stop' => ['policy_net doh_proxy stop'],
            ],
            'pidfile' => '/var/run/ospolicy_doh.pid',
            'name' => 'ospolicy_doh',
        ];
    }
    return $services;
}

function policynet_dns_render($verbose = false)
{
    if (!class_exists('\OPNsense\PolicyNet\DnsServer')) {
        return;
    }
    try {
        $ifconfig = function_exists('legacy_interfaces_details') ? legacy_interfaces_details() :
            (json_decode((string)configd_run('interface list ifconfig'), true) ?? []);
        if (class_exists('\OPNsense\PolicyNet\DnsUpstream')) {
            $upstream = \OPNsense\PolicyNet\DnsUpstream::render();
            if (($upstream['status'] ?? '') !== 'ok') {
                log_msg('ospolicy dns upstream: ' . ($upstream['error'] ?? 'render failed'), LOG_WARNING);
            }
        }
        $status = \OPNsense\PolicyNet\DnsServer::write($ifconfig);
        if (!$status['ok']) {
            foreach ($status['errors'] as $error) {
                log_msg('ospolicy dns: ' . str_replace("\n", ' ', $error), LOG_WARNING);
            }
        }
    } catch (\Throwable $e) {
        log_msg('ospolicy dns: ' . $e->getMessage(), LOG_ERR);
    }
}
