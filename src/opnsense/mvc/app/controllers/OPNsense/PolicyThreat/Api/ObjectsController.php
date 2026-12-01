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

namespace OPNsense\PolicyThreat\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Firewall\Alias;
use OPNsense\PolicyThreat\FeedCatalog;
use OPNsense\PolicyThreat\ManagedAliases;
use OPNsense\PolicyThreat\PolicyThreat;

/**
 * Threat feeds and geography objects usable as address object (read only), for policy source/destination pickers
 * @package OPNsense\PolicyThreat
 */
class ObjectsController extends ApiControllerBase
{
    /**
     * List the objects with an existing managed alias, the alias name is the value policies store.
     * Disabled objects whose alias is kept for existing references are listed with enabled "0" (empty table).
     * @return array ['rows' => [['name', 'label', 'type' => feed|geo, 'enabled', 'description'], ...]]
     */
    public function listAction()
    {
        $mdl = new PolicyThreat();
        $objects = [];
        foreach ($mdl->feeds->feed->iterateItems() as $feed) {
            $entry = FeedCatalog::get((string)$feed->builtin);
            $objects[ManagedAliases::FEED_PREFIX . $feed->name] = [
                'type' => 'feed',
                'label' => sprintf(gettext('Threat feed: %s'), $entry['name'] ?? ((string)$feed->description ?: (string)$feed->name)),
                'description' => (string)$feed->description,
            ];
        }
        foreach ($mdl->geo->set->iterateItems() as $set) {
            $objects[ManagedAliases::GEO_PREFIX . $set->name] = [
                'type' => 'geo',
                'label' => sprintf(gettext('Geography: %s'), (string)$set->name),
                'description' => (string)$set->description ?: str_replace(',', ', ', (string)$set->countries),
            ];
        }

        $rows = [];
        foreach ((new Alias())->aliases->alias->iterateItems() as $alias) {
            $name = (string)$alias->name;
            if (isset($objects[$name]) && ManagedAliases::isManaged($alias)) {
                $rows[] = ['name' => $name, 'enabled' => (string)$alias->enabled] + $objects[$name];
            }
        }
        usort($rows, fn($left, $right) => [$left['type'], strtolower($left['label'])] <=>
            [$right['type'], strtolower($right['label'])]);
        return ['rows' => $rows];
    }
}
