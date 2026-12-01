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

namespace OPNsense\PolicySdwan\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\PolicyNet\Bandwidth;
use OPNsense\PolicySdwan\ApiSupport;
use OPNsense\PolicySdwan\Compiler;
use OPNsense\PolicySdwan\Members;
use OPNsense\PolicySdwan\PolicySdwan;
use OPNsense\PolicySdwan\State;

/**
 * SD-WAN zones and the zone / member tree of the SD-WAN Zones tab.
 * @package OPNsense\PolicySdwan
 */
class ZonesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['tree'];

    use ApiSupport;

    protected static $internalModelName = 'sdwan';
    protected static $internalModelClass = 'OPNsense\PolicySdwan\PolicySdwan';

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
        $node = $this->getModel()->getNodeByReference('zones.zone.' . $uuid);
        $post = $this->request->getPost('zone');
        if (
            $node !== null && (string)$node->name === PolicySdwan::DEFAULT_ZONE && is_array($post) &&
            isset($post['name']) && $post['name'] !== PolicySdwan::DEFAULT_ZONE
        ) {
            throw new UserException(gettext('The factory zone can not be renamed.'), gettext('SD-WAN zone'));
        }
        return $this->setBase('zone', 'zones.zone', $uuid);
    }

    public function delZoneAction($uuid)
    {
        foreach (explode(',', (string)$uuid) as $item) {
            $node = $this->getModel()->getNodeByReference('zones.zone.' . $item);
            if ($node !== null && (string)$node->name === PolicySdwan::DEFAULT_ZONE) {
                throw new UserException(gettext('The factory zone can not be deleted.'), gettext('SD-WAN zone'));
            }
        }
        $this->refuseInUse((string)$uuid, gettext('SD-WAN zone'));
        return $this->delBase('zones.zone', $uuid);
    }

    /**
     * Zones with their members (members nested in "members"), gateways resolved, live state of the prober.
     * @return array ['rows' => [...], 'prober' => ['running', 'updated']]
     */
    public function treeAction()
    {
        $mdl = $this->getModel();
        $members = Members::resolve($mdl);
        $state = State::read();
        $labels = $this->interfaceLabels();
        $rows = [];
        foreach ($mdl->zones->zone->iterateItems() as $zone_uuid => $zone) {
            $row = [
                'uuid' => $zone_uuid,
                'kind' => 'zone',
                'name' => (string)$zone->name,
                'comments' => (string)$zone->comments,
                'factory' => (string)$zone->name === PolicySdwan::DEFAULT_ZONE,
                'members' => [],
            ];
            /* effective shares of the zone's pool (implicit rule): manual, automatic from the estimates, equal */
            $shares = Compiler::sharesSummary(array_keys($members), array_filter($members, fn($m) => $m['zone'] === $zone_uuid));
            $row['weight_basis'] = $shares['weight']['basis'];
            $row['volume_basis'] = $shares['volume']['basis'];
            foreach ($members as $uuid => $member) {
                if ($member['zone'] !== $zone_uuid) {
                    continue;
                }
                $live = $state['members'][$uuid] ?? [];
                $row['members'][] = [
                    'uuid' => $uuid,
                    'kind' => 'member',
                    'zone' => $zone_uuid,
                    'zone_name' => (string)$zone->name,
                    'enabled' => $member['enabled'],
                    'interface' => $member['interface'],
                    'interface_label' => $labels[$member['interface']] ?? $member['interface'],
                    'device' => $member['device'],
                    'gateway' => $member['gateways']['inet'],
                    'gateway6' => $member['gateways']['inet6'],
                    'gateway_raw' => (string)$mdl->getNodeByReference('members.member.' . $uuid)->gateway,
                    'gateway6_raw' => (string)$mdl->getNodeByReference('members.member.' . $uuid)->gateway6,
                    'cost' => $member['cost'],
                    'priority' => $member['priority'],
                    'weight' => $member['weight'],
                    'state' => [
                        'inet' => State::memberState($state, $uuid, 'inet'),
                        'inet6' => State::memberState($state, $uuid, 'inet6'),
                    ],
                    'addresses' => $live['addresses'] ?? [],
                    'rx_bps' => empty($state['stale']) ? ($live['rx_bps'] ?? null) : null,
                    'tx_bps' => empty($state['stale']) ? ($live['tx_bps'] ?? null) : null,
                    /* estimated bandwidth (kbit/s, 0 = none) and utilisation in percent (down = received, up = sent) */
                    'est_up' => $member['est_up'],
                    'est_down' => $member['est_down'],
                    'util_down' => empty($state['stale']) ? Bandwidth::utilisation(
                        isset($live['rx_bps']) ? (float)$live['rx_bps'] : null,
                        $member['est_down']
                    ) : null,
                    'util_up' => empty($state['stale']) ? Bandwidth::utilisation(
                        isset($live['tx_bps']) ? (float)$live['tx_bps'] : null,
                        $member['est_up']
                    ) : null,
                    'weight_effective' => $shares['weight']['shares'][$uuid] ?? null,
                    'volume_effective' => $shares['volume']['shares'][$uuid] ?? null,
                    'volume_ratio' => $member['volume_ratio'],
                    'spillover_up' => $member['spillover_up'],
                    'spillover_down' => $member['spillover_down'],
                    'comments' => (string)$mdl->getNodeByReference('members.member.' . $uuid)->comments,
                ];
            }
            $rows[] = $row;
        }
        return [
            'rows' => $rows,
            'prober' => ['running' => empty($state['stale']), 'updated' => (int)($state['updated'] ?? 0)],
            'enabled' => !$mdl->general->enabled->isEmpty(),
        ];
    }
}
