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
 * VPN > OpenVPN: identity rows of the users of remote access instances follow the connected clients
 * (scripts/policy_ovpn/session.py sync, every minute while such an instance is enabled; connect / disconnect events
 * update them at once)
 */
function policy_ovpn_cron()
{
    $jobs = [];
    if (class_exists('OPNsense\\PolicyOvpn\\PolicyOvpn')) {
        foreach ((new \OPNsense\PolicyOvpn\PolicyOvpn())->instancesByUuid() as $inst) {
            if ((string)$inst->enabled === '1' && (string)$inst->role === 'server' && (string)$inst->type === 'remote_access') {
                $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_ovpn sync', '*'];
                break;
            }
        }
    }
    return $jobs;
}

/**
 * VPN > OpenVPN single sign-on: start the openvpn-auth-oauth2 daemons of the SSO instances at boot (after the
 * OpenVPN instances, whose plugins they connect to; the daemons retry until the plugin listens)
 */
function policy_ovpn_configure()
{
    return ['bootup' => ['policy_ovpn_sso_start']];
}

function policy_ovpn_sso_start($verbose = false)
{
    if (class_exists('OPNsense\\PolicyOvpn\\Sso')) {
        \OPNsense\PolicyOvpn\Sso::syncFromConfig();
    }
}
