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

namespace OPNsense\PolicyNet;

use OPNsense\Base\BaseModel;

/**
 * Per interface settings that have no place in the stock interface configuration:
 * the role (LAN/WAN/DMZ) and the administrative access the Local-In policy will consume.
 * @package OPNsense\PolicyNet
 */
class InterfaceMeta extends BaseModel
{
    /**
     * @param string $ifkey interface identifier (lan, wan, optN)
     * @return \OPNsense\Base\FieldTypes\ContainerField|null
     */
    public function getEntry($ifkey)
    {
        foreach ($this->interface->iterateItems() as $node) {
            if ($node->ifkey->isEqual($ifkey)) {
                return $node;
            }
        }
        return null;
    }

    /**
     * @param string $ifkey interface identifier
     * @return \OPNsense\Base\FieldTypes\ContainerField existing or newly added entry
     */
    public function getOrAddEntry($ifkey)
    {
        $node = $this->getEntry($ifkey);
        if ($node === null) {
            $node = $this->interface->Add();
            $node->ifkey = $ifkey;
        }
        return $node;
    }

    /**
     * @param string $ifkey interface identifier
     */
    public function removeEntry($ifkey)
    {
        foreach ($this->interface->iterateItems() as $uuid => $node) {
            if ($node->ifkey->isEqual($ifkey)) {
                $this->interface->del($uuid);
            }
        }
    }

    /**
     * Public contract for other components (e.g. the Local-In policy compiler).
     * @return array [ifkey => ['role' => 'lan', 'admin_access' => ['https', 'ssh'], 'admin_access6' => ['ping'],
     *               'secondary' => [['address' => '192.0.2.10', 'family' => 'inet', 'admin_access' => ['https']], ...]]]
     */
    public function accessMap()
    {
        $result = [];
        foreach ($this->interface->iterateItems() as $node) {
            $result[(string)$node->ifkey] = [
                'role' => (string)$node->role,
                'admin_access' => $node->admin_access->getValues(),
                'admin_access6' => $node->admin_access6->getValues(),
                'secondary' => [],
            ];
        }
        /* secondary addresses: their own administrative access, opened to that address only */
        foreach ($this->secondary->iterateItems() as $node) {
            $ifkey = (string)$node->ifkey;
            $result[$ifkey] ??= ['role' => 'undefined', 'admin_access' => [], 'admin_access6' => [], 'secondary' => []];
            $address = explode('/', (string)$node->address)[0];
            $result[$ifkey]['secondary'][] = [
                'address' => $address,
                'family' => str_contains($address, ':') ? 'inet6' : 'inet',
                'admin_access' => $node->admin_access->getValues(),
            ];
        }
        return $result;
    }
}
