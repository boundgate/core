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

namespace OPNsense\PolicyNet\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Firewall\Alias;
use OPNsense\PolicyNet\Devices;
use OPNsense\PolicyNet\DhcpSync;
use OPNsense\PolicyNet\InterfaceMeta;

/**
 * InterfaceMeta: administrative access is split per address family, the existing selection applies to both.
 * Devices: address objects only for DHCP reservations; aliases of other devices are removed when nothing
 * references them, referenced ones are kept and reported (syslog).
 */
class M1_0_1 extends BaseModelMigration
{
    public function run($model)
    {
        if ($model instanceof Devices) {
            $aliases = new Alias();
            foreach (DhcpSync::syncAliases($model, $aliases) as $warning) {
                syslog(LOG_WARNING, 'PolicyNet devices migration: ' . $warning);
                echo $warning . "\n";
            }
            $aliases->serializeToConfig(false, true);
            return;
        }
        if (!($model instanceof InterfaceMeta)) {
            return;
        }
        foreach ($model->interface->iterateItems() as $node) {
            if ($node->admin_access6->isEmpty()) {
                $node->admin_access6 = (string)$node->admin_access;
            }
        }
    }
}
