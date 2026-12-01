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
 * Logged-on user detection of the Windows Active Directory LDAP servers (User & Authentication > LDAP Servers,
 * scripts/policy_user/logon_ad.py) and the refresh of the policy user tables (identity.py sync: expired identities
 * leave the <osp_pu_*> tables).
 */

function policy_user_logon_enabled()
{
    return class_exists('OPNsense\\PolicyUser\\LogonDetection') && \OPNsense\PolicyUser\LogonDetection::enabled();
}

function policy_user_logon_services()
{
    if (!policy_user_logon_enabled()) {
        return [];
    }
    return [[
        'description' => gettext('Logged-on user detection (Windows logon events)'),
        'configd' => [
            'restart' => ['policyuser logon restart'],
            'start' => ['policyuser logon start'],
            'stop' => ['policyuser logon stop'],
        ],
        'pidfile' => '/var/run/policy_user_logon.pid',
        'name' => 'policy_user_logon',
    ]];
}

function policy_user_logon_configure()
{
    return [
        'bootup' => ['policy_user_logon_configure_do'],
    ];
}

function policy_user_logon_configure_do($verbose = false)
{
    if (!policy_user_logon_enabled()) {
        return;
    }
    service_log('Starting logged-on user detection...', $verbose);
    configd_run('policyuser logon apply');
    service_log("done.\n", $verbose);
}

function policy_user_logon_cron()
{
    $jobs = [];
    /* policies with users: identities that expire without a collector tick (web filter sign-ins) leave the tables */
    if (is_file('/var/db/ospolicy_user/policy_tables.json') && !policy_user_logon_enabled()) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policyuser identity sync', '*'];
    }
    return $jobs;
}

function policy_user_logon_xmlrpc_sync()
{
    return [[
        'description' => gettext('Logged-on user detection (Windows Active Directory)'),
        'section' => 'OPNsense.PolicyUserLogon',
        'id' => 'policyuserlogon',
    ]];
}
