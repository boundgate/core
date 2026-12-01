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

namespace OPNsense\PolicyNet\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\InterfaceInventory;
use OPNsense\PolicyNet\Zones;

/**
 * Interface zones (Network > Interfaces > Create New > Zone), see \OPNsense\PolicyNet\Zones.
 * Saved changes reload the policy engine (zones are expanded to their members when the policies compile).
 * @package OPNsense\PolicyNet
 */
class ZonesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['memberOptions'];

    use AutoApplyTrait;

    protected static $internalModelName = 'zone';
    protected static $internalModelClass = 'OPNsense\PolicyNet\InterfaceZones';

    public function searchZoneAction()
    {
        return $this->searchBase('zones.zone', null, 'name');
    }

    public function getZoneAction($uuid = null)
    {
        return $this->getBase('zone', 'zones.zone', $uuid);
    }

    public function addZoneAction()
    {
        return $this->addBase('zone', 'zones.zone');
    }

    public function setZoneAction($uuid)
    {
        return $this->setBase('zone', 'zones.zone', $uuid);
    }

    /**
     * Refused while policies, central SNAT rules or traffic shaping policies use the zone (the answer lists them).
     */
    public function delZoneAction($uuid)
    {
        if ($this->request->isPost() && class_exists('OPNsense\\Policy\\References')) {
            foreach (array_filter(explode(',', (string)$uuid)) as $item) {
                $node = $this->getModel()->getNodeByReference('zones.zone.' . $item);
                $refusal = \OPNsense\Policy\References::refusal(
                    'ifzone',
                    $item,
                    gettext('Zone %1$s is still used by: %2$s. Remove these references first.')
                );
                if ($node !== null && $refusal !== null) {
                    return $refusal;
                }
            }
        }
        return $this->delBase('zones.zone', $uuid);
    }

    /**
     * Interfaces a zone can take, lowest port first: assigned interfaces (not lo0, interface groups or dynamic
     * tunnel groups) that are neither SD-WAN members nor members of another zone.
     * ?zone=<uuid> the zone being edited (its own members stay available)
     * @return array ['rows' => [{value, label, type, description, link}]]
     */
    public function memberOptionsAction()
    {
        $own = (string)$this->request->get('zone', 'string', '');
        $taken = Zones::sdwanMembers();
        foreach (Zones::all() as $uuid => $zone) {
            if ($uuid !== $own) {
                foreach ($zone['members'] as $ifkey) {
                    $taken[$ifkey] = $zone['name'];
                }
            }
        }
        $inventory = new InterfaceInventory();
        $links = $inventory->linkStatus();
        $rows = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            $device = (string)$node->if;
            if (
                $device === '' || $device === 'lo0' || (string)$node->virtual === '1' ||
                !empty((string)$node->internal_dynamic) || isset($taken[$ifkey])
            ) {
                continue;
            }
            $name = $inventory->nameOf($device);
            $descr = (string)$node->descr !== '' ? (string)$node->descr : strtoupper($ifkey);
            $link = $links[$device]['link'] ?? 'absent';
            $rows[] = [
                'value' => $ifkey,
                'label' => strcasecmp($name, $descr) === 0 ? $name : sprintf('%s (%s)', $name, $descr),
                'type' => $inventory->kindOf($device),
                'description' => implode(' · ', array_filter([$device, $link === 'up' ? gettext('up') : gettext('down'),
                    empty((string)$node->enable) ? gettext('disabled') : ''])),
                'link' => $link,
                'sortkey' => $name,
            ];
        }
        usort($rows, fn($a, $b) => strnatcasecmp($a['sortkey'], $b['sortkey']));
        return ['rows' => array_map(function ($row) {
            unset($row['sortkey']);
            return $row;
        }, $rows)];
    }
}
