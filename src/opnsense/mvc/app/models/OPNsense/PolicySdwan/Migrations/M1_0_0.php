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

namespace OPNsense\PolicySdwan\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\PolicySdwan\PolicySdwan;

/**
 * Factory content, created once when the SD-WAN configuration is first set up (a new installation):
 * the factory zone (PolicySdwan::DEFAULT_ZONE, always present) and the default performance SLA "Default_DNS",
 * which pings the system DNS servers from every SD-WAN member, with the reference firewall's default timing and
 * SLA target. Existing installations are left alone: on a configuration with members an added SLA would start
 * probing and take dead members out of the routes on an upgrade.
 */
class M1_0_0 extends BaseModelMigration
{
    const DEFAULT_SLA = 'Default_DNS';

    public function run($model)
    {
        if (!in_array(PolicySdwan::DEFAULT_ZONE, $model->zoneNames(), true)) {
            $model->zones->zone->Add()->setNodes(['name' => PolicySdwan::DEFAULT_ZONE]);
        }
        foreach ($model->checks->check->iterateItems() as $check) {
            if ((string)$check->name === self::DEFAULT_SLA) {
                return;
            }
        }
        $model->checks->check->Add()->setNodes([
            'enabled' => '1',
            'name' => self::DEFAULT_SLA,
            'family' => 'inet',
            'protocol' => 'ping',
            'server_source' => 'system_dns',
            'servers' => '',
            'members' => '',            /* all SD-WAN members */
            'interval' => '1000',
            'timeout' => '1000',
            'failtime' => '5',
            'recoverytime' => '10',
            'probe_count' => '30',
            'update_routes' => '1',
            'sla_targets' => '250:50:5', /* latency ms : jitter ms : packet loss % */
        ]);
    }
}
