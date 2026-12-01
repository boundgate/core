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
 * Virtual servers (module PolicyLb): the health agent of the PING / DNS health checks. HAProxy itself is a service of
 * os-haproxy; the client admission is compiled into the Local-In anchor (\OPNsense\PolicyLb\Admission).
 */

function policy_lb_agent_needed()
{
    return is_file('/var/db/ospolicy/lb_agent.json') && trim((string)@file_get_contents('/var/db/ospolicy/lb_agent.json')) !== '[]' &&
        trim((string)@file_get_contents('/var/db/ospolicy/lb_agent.json')) !== '';
}

function policy_lb_services()
{
    if (!policy_lb_agent_needed()) {
        return [];
    }
    return [[
        'description' => gettext('Virtual server health agent'),
        'configd' => [
            'restart' => ['policy_lb agent restart'],
            'start' => ['policy_lb agent start'],
            'stop' => ['policy_lb agent stop'],
        ],
        'pidfile' => '/var/run/policy_lb_agent.pid',
        'name' => 'policy_lb_agent',
    ]];
}

function policy_lb_configure()
{
    return [
        'bootup' => ['policy_lb_configure_do'],
    ];
}

function policy_lb_configure_do($verbose = false)
{
    if (!policy_lb_agent_needed()) {
        return;
    }
    service_log('Starting virtual server health agent...', $verbose);
    configd_run('policy_lb agent start');
    service_log("done.\n", $verbose);
}
