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
 * Asset Identity Center: passive OS / device detection (scripts/policy_assets/assetd.py). It captures only on
 * interfaces with device detection and idles without them.
 */

function policyassets_enabled()
{
    $mdl = new \OPNsense\PolicyAssets\PolicyAssets();
    return (string)$mdl->general->enabled === '1';
}

function policyassets_services()
{
    if (!policyassets_enabled()) {
        return [];
    }

    return [[
        'description' => gettext('Passive device detection'),
        'configd' => [
            'restart' => ['policy_assets restart'],
            'start' => ['policy_assets start'],
            'stop' => ['policy_assets stop'],
        ],
        'pidfile' => '/var/run/policy_assetd.pid',
        'name' => 'policy_assetd',
    ]];
}

function policyassets_configure()
{
    return [
        'bootup' => ['policyassets_configure_do'],
    ];
}

function policyassets_configure_do($verbose = false)
{
    /* a boot hook must never stop the others: plugins_configure() only catches \Error */
    try {
        \OPNsense\PolicyAssets\PolicyAssets::writeWindow();
        if (!policyassets_enabled()) {
            return;
        }

        service_log('Starting passive device detection...', $verbose);
        configd_run('policy_assets start', true);
        service_log("done.\n", $verbose);
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'policyassets_configure_do: ' . $e->getMessage());
    }
}

function policyassets_syslog()
{
    return ['policy_assets' => ['facility' => ['policy_assetd']]];
}
