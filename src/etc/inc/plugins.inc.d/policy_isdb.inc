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
 * Internet Service Database: hourly update run (every source keeps its own cadence, see catalog.json)
 */
function policy_isdb_cron()
{
    $jobs = [];
    $mdl = new \OPNsense\PolicyIsdb\PolicyIsdb();
    /* System > Updates runs the hourly update when installed (it follows general.enabled as well) */
    if ((string)$mdl->general->enabled === '1' && (!function_exists('policy_updates_owns') || !policy_updates_owns('isdb'))) {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_isdb update', '23'];
    }
    if ((string)$mdl->general->enabled === '1') {
        /* host name sources (format dns, e.g. Windows Update): CDN answers rotate, resolve them often */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_isdb update dns', '*/5'];
    }
    return $jobs;
}

/**
 * pf tables are gone after a reboot: load them again from the last downloaded data (no download at boot)
 */
function policy_isdb_configure()
{
    return ['bootup' => ['policy_isdb_configure_do']];
}

function policy_isdb_configure_do($verbose = false)
{
    /* a boot hook must never stop the others: plugins_configure() only catches \Error */
    try {
        if (!file_exists('/var/db/ospolicy/isdb/index.json')) {
            return;
        }
        service_log('Loading internet service database tables...', $verbose);
        /* directly in the background: configd restarts during boot (a configctl request can get lost) */
        mwexecfb('/usr/local/opnsense/scripts/policy_isdb/isdb.py load');
        service_log("done.\n", $verbose);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'policy_isdb_configure_do: ' . $e->getMessage());
    }
}

function policy_isdb_xmlrpc_sync()
{
    return [[
        'description' => gettext('Internet Service Database'),
        'help' => gettext('Synchronize the internet service database settings, custom internet services and groups to the other HA host.'),
        'section' => 'OPNsense.PolicyIsdb',
        'id' => 'policyisdb',
        'services' => [],
    ]];
}
