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
 * Port names of physical interfaces, keyed by hardware address so a name follows the port
 * and never the kernel device name. Names of virtual interfaces live in InterfaceMeta.
 * @package OPNsense\PolicyNet
 */
class InterfaceNames extends BaseModel
{
    /**
     * @param string $mac hardware address
     * @return \OPNsense\Base\FieldTypes\ContainerField|null
     */
    public function getPort($mac)
    {
        foreach ($this->port->iterateItems() as $node) {
            if (strcasecmp((string)$node->mac, $mac) == 0) {
                return $node;
            }
        }
        return null;
    }

    /**
     * @return array lower case mac => ['name' => .., 'device' => ..]
     */
    public function portMap()
    {
        $result = [];
        foreach ($this->port->iterateItems() as $node) {
            $result[strtolower((string)$node->mac)] = ['name' => (string)$node->name, 'device' => (string)$node->device];
        }
        return $result;
    }
}
