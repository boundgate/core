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
 * Predefined address object Public_IPv4_Ranges (OPNsense\Policy\PredefinedAddresses): its pf table is generated
 * from the bogon list by scripts/policy/public_ranges.py. Loaded before every ruleset load when it is empty or
 * older than the bogon list (boot, filter reloads), and checked hourly, so a bogons update
 * (System: Firmware & Updates, stock cron) is followed within the hour.
 */
function policy_addresses_firewall(\OPNsense\Firewall\Plugin $fw)
{
    /* the script checks that the predefined object exists (a user alias of that name is never touched) */
    mwexecf('/usr/local/opnsense/scripts/policy/public_ranges.py ensure --no-groups');
}

function policy_addresses_cron()
{
    return [['autocron' => ['/usr/local/opnsense/scripts/policy/public_ranges.py ensure', '17']]];
}
