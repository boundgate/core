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
use OPNsense\Core\Config;
use OPNsense\PolicySdwan\PolicySdwan;

/**
 * The factory zone is called "SD-WAN" (PolicySdwan::DEFAULT_ZONE); configurations made before carry its former name.
 * The zone keeps its uuid (members, SD-WAN rules and health checks refer to it by uuid); everything that refers to
 * it by name ("sdwan:<name>" in the interfaces of firewall policies, central SNAT rules, static and policy routes,
 * traffic shaping policies and any other module) is renamed with it. A configuration that already has a zone
 * with the new name keeps both zones as they are.
 */
class M1_0_4 extends BaseModelMigration
{
    /** former name of the factory zone */
    const FORMER = 'virtual-wan-link';

    /** @var bool the zone was renamed by run(), post() renames the references */
    private $renamed = false;

    public function run($model)
    {
        $names = $model->zoneNames();
        if (in_array(PolicySdwan::DEFAULT_ZONE, $names, true)) {
            return;
        }
        foreach ($model->zones->zone->iterateItems() as $zone) {
            if ((string)$zone->name === self::FORMER) {
                $zone->name = PolicySdwan::DEFAULT_ZONE;
                $this->renamed = true;
            }
        }
    }

    public function post($model)
    {
        if (!$this->renamed) {
            return;
        }
        $from = PolicySdwan::ZONE_PREFIX . self::FORMER;
        $to = PolicySdwan::ZONE_PREFIX . PolicySdwan::DEFAULT_ZONE;
        $count = 0;
        self::rename(Config::getInstance()->object(), $from, $to, $count);
        syslog(LOG_NOTICE, sprintf('SD-WAN: factory zone %s renamed to %s, %d references updated', self::FORMER, PolicySdwan::DEFAULT_ZONE, $count));
    }

    /**
     * Replace the reference in every text value (a single value or an entry of a comma separated list).
     * @param \SimpleXMLElement $node subtree
     * @param string $from former reference
     * @param string $to new reference
     * @param int $count replaced values
     */
    private static function rename(\SimpleXMLElement $node, string $from, string $to, int &$count): void
    {
        $children = $node->children();
        if ($children->count() === 0) {
            $text = (string)$node;
            if (strpos($text, $from) === false) {
                return;
            }
            $items = explode(',', $text);
            $changed = false;
            foreach ($items as $i => $item) {
                if ($item === $from) {
                    $items[$i] = $to;
                    $changed = true;
                }
            }
            if ($changed) {
                $node[0] = implode(',', $items);
                $count++;
            }
            return;
        }
        foreach ($children as $child) {
            self::rename($child, $from, $to, $count);
        }
    }
}
