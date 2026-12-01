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
 * VPN > WireGuard (module PolicyWireguard): the user mapping collector of user-linked peers
 * (scripts/policy_wireguard/wgidentity.py). The WireGuard engine itself is the stock plugin (wireguard.inc).
 */

function policy_wireguard_collector_needed()
{
    $file = '/var/db/ospolicy_wireguard/peers.json';
    if (!is_file($file)) {
        return false;
    }
    /* a peer linked to a user exists (written by the apply, also for suspended peers) */
    return !empty(json_decode((string)@file_get_contents($file), true)['linked']);
}

function policy_wireguard_services()
{
    if (!policy_wireguard_collector_needed()) {
        return [];
    }
    return [[
        'description' => gettext('WireGuard user mapping'),
        'configd' => [
            'restart' => ['policy_wireguard collector restart'],
            'start' => ['policy_wireguard collector start'],
            'stop' => ['policy_wireguard collector stop'],
        ],
        'pidfile' => '/var/run/policy_wireguard_ident.pid',
        'name' => 'policy_wireguard_ident',
    ]];
}

function policy_wireguard_configure()
{
    return [
        'bootup' => ['policy_wireguard_configure_do'],
    ];
}

function policy_wireguard_configure_do($verbose = false)
{
    if (!policy_wireguard_collector_needed()) {
        return;
    }
    service_log('Starting WireGuard user mapping...', $verbose);
    configd_run('policy_wireguard collector start');
    service_log("done.\n", $verbose);
}
