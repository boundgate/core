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

namespace OPNsense\PolicyPortal;

use OPNsense\Base\BaseModel;

/**
 * Captive portal per interface ("Security mode: Captive Portal" of Network > Interfaces, like the reference firewall).
 * One entry per interface; \OPNsense\PolicyPortal\Portals maps every enabled entry to one stock captive portal zone
 * (OPNsense/captiveportal) with its own login page template, see boundgate/docs-internal/captive-portal-design.md.
 */
class PolicyPortal extends BaseModel
{
    /**
     * @param string $ifkey interface key
     * @return object|null portal node of the interface
     */
    public function byInterface(string $ifkey)
    {
        foreach ($this->portals->portal->iterateItems() as $node) {
            if ((string)$node->ifkey === $ifkey) {
                return $node;
            }
        }
        return null;
    }

    /**
     * @param object $node portal node
     * @return array exemption entries [['source' => [], 'destination' => [], 'services' => []]]
     */
    public static function exemptions($node): array
    {
        $list = json_decode((string)$node->exemptions, true);
        $result = [];
        foreach (is_array($list) ? $list : [] as $item) {
            if (!is_array($item)) {
                continue;
            }
            $clean = function ($values) {
                return array_values(array_filter(array_map('strval', is_array($values) ? $values : []), fn($v) => $v !== ''));
            };
            $result[] = ['source' => $clean($item['source'] ?? []), 'destination' => $clean($item['destination'] ?? []),
                'services' => $clean($item['services'] ?? [])];
        }
        return $result;
    }

    /**
     * @param object $node portal node
     * @return array user group names
     */
    public static function groupNames($node): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[\n,]/', (string)$node->groups)), 'strlen'));
    }
}
