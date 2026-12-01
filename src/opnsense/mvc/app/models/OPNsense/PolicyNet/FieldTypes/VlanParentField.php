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

namespace OPNsense\PolicyNet\FieldTypes;

use OPNsense\Base\FieldTypes\BaseListField;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Devices a VLAN can be stacked on: physical ports, aggregates and VLANs (QinQ).
 * Same selection as the stock VlanInterfaceField, which needs the Vlan model as parent.
 */
class VlanParentField extends BaseListField
{
    private static $parents = null;

    protected function actionPostLoadingEvent()
    {
        if (self::$parents === null) {
            $cfg = Config::getInstance()->object();
            $aliases = [];
            foreach ($cfg->interfaces->children() as $ifkey => $node) {
                $aliases[(string)$node->if] = !empty((string)$node->descr) ? (string)$node->descr : strtoupper($ifkey);
            }
            $devices = [];
            $ifconfig = json_decode((new Backend())->configdRun('interface list ifconfig'), true) ?? [];
            foreach ($ifconfig as $device => $details) {
                if (
                    preg_match('/^(qinq|lo|enc|pflog|pfsync|bridge|wg|ovpn|ipsec|tun|gif|gre)/', $device) ||
                    in_array('pointopoint', $details['flags'] ?? [])
                ) {
                    continue;
                }
                $devices[] = $device;
            }
            /* configured but not yet created VLANs, same as the stock list */
            foreach ($cfg->xpath('/*/vlans/vlan/vlanif') ?: [] as $vlanif) {
                if (strpos((string)$vlanif, 'qinq') !== 0) {
                    $devices[] = (string)$vlanif;
                }
            }
            self::$parents = [];
            $inventory = new \OPNsense\PolicyNet\InterfaceInventory();
            foreach (array_unique($devices) as $device) {
                $name = $inventory->nameOf($device);
                $label = $name !== $device ? sprintf('%s - %s', $name, $device) : $device;
                self::$parents[$device] = isset($aliases[$device]) ? sprintf('%s (%s)', $label, $aliases[$device]) : $label;
            }
            uksort(self::$parents, 'strnatcmp');
        }
        $this->internalOptionList = self::$parents;
        return parent::actionPostLoadingEvent();
    }
}
