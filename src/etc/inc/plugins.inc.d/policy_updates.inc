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
 * System > Updates: one hourly cron job runs the update scheduler (scripts/policy_updates/run.php schedule),
 * which updates the items that are due according to their interval and the global schedule.
 */
function policy_updates_cron()
{
    $jobs = [];
    if (!class_exists('\OPNsense\PolicyUpdates\PolicyUpdates')) {
        return $jobs;
    }
    $mdl = new \OPNsense\PolicyUpdates\PolicyUpdates();
    if ((string)$mdl->general->enabled === '1') {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policy_updates schedule', (string)(int)(string)$mdl->general->minute, '*'];
    }
    return $jobs;
}

/**
 * The update scheduler owns the updates of these items: the cron jobs of their modules step aside, so no
 * item is updated by two schedulers. Modules call this only when it exists (module installed on its own).
 * @param string $item item id (av, ips, webcat, dnsfilter, isdb, ipinfo)
 * @return bool
 */
function policy_updates_owns($item)
{
    return class_exists('\OPNsense\PolicyUpdates\Registry') &&
        in_array($item, \OPNsense\PolicyUpdates\Registry::OWNED, true);
}

function policy_updates_syslog()
{
    return ['policy_updates' => ['facility' => ['policy_updates']]];
}

function policy_updates_xmlrpc_sync()
{
    return [[
        'description' => gettext('Security and Data Updates'),
        'help' => gettext('Synchronize the update schedule to the other HA host.'),
        'section' => 'OPNsense.PolicyUpdates',
        'id' => 'policyupdates',
    ]];
}
