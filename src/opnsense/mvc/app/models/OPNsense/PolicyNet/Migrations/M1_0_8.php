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
use OPNsense\Core\Config;
use OPNsense\PolicyNet\DeviceDiscovery;
use OPNsense\PolicyNet\InterfaceMeta;

/**
 * InterfaceMeta:
 *  - the factory interfaces carry their role: "lan" is the LAN, "wan" the WAN (identifiers, not devices, so the
 *    console / installer interface assignment does not matter). Only set while no role was chosen (none or
 *    Undefined), runs on the first boot of a factory configuration (migrations run at every boot).
 *  - device detection is off on WAN interfaces (WAN role, SD-WAN member, member of a zone with WAN interfaces).
 */
class M1_0_8 extends BaseModelMigration
{
    public function run($model)
    {
        if (!($model instanceof InterfaceMeta)) {
            return;
        }
        $interfaces = Config::getInstance()->object()->interfaces;
        foreach (['lan', 'wan'] as $ifkey) {
            if (!isset($interfaces->$ifkey)) {
                continue;
            }
            $node = $model->getOrAddEntry($ifkey);
            if ($node->role->isEmpty() || $node->role->isEqual('undefined')) {
                $node->role = $ifkey;
            }
        }
        $roles = [];
        foreach ($model->interface->iterateItems() as $node) {
            $roles[(string)$node->ifkey] = (string)$node->role;
        }
        foreach ($model->interface->iterateItems() as $node) {
            if (DeviceDiscovery::wanReason((string)$node->ifkey, (string)$node->role, $roles) !== null) {
                $node->device_detection = '0';
            }
        }
    }
}
