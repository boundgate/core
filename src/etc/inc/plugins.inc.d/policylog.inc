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
 * Log & Report: the session log collector (scripts/policylog/policylogd.py)
 */

function policylog_enabled()
{
    return !(new \OPNsense\PolicyReport\PolicyReport())->general->enabled->isEmpty();
}

function policylog_services()
{
    if (!policylog_enabled()) {
        return [];
    }

    return [[
        'description' => gettext('Session log collector'),
        'configd' => [
            'restart' => ['policylog restart'],
            'start' => ['policylog start'],
            'stop' => ['policylog stop'],
        ],
        'pidfile' => '/var/run/policylogd.pid',
        'name' => 'policylogd',
    ]];
}

function policylog_configure()
{
    return [
        'bootup' => ['policylog_configure_do'],
    ];
}

function policylog_configure_do($verbose = false)
{
    /* a boot hook must never stop the others: plugins_configure() only catches \Error */
    try {
        if (!policylog_enabled()) {
            return;
        }

        service_log('Starting session log collector...', $verbose);
        configd_run('policylog start', true);
        service_log("done.\n", $verbose);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'policylog_configure_do: ' . $e->getMessage());
    }
}

function policylog_syslog()
{
    return ['policylog' => ['facility' => ['policylogd']]];
}

function policylog_cron()
{
    $jobs = [];

    if (policylog_enabled()) {
        /* retention by age and database size */
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d policylog maintenance', '7'];
    }

    return $jobs;
}
