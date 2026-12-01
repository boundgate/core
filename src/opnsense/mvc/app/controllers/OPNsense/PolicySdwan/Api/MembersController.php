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
use OPNsense\PolicySdwan\ApiSupport;
use OPNsense\PolicySdwan\Compiler;
use OPNsense\PolicySdwan\Exclusivity;
use OPNsense\PolicySdwan\Members;

/**
 * SD-WAN members. Saving a member keeps the gateway entries it needs (Members::syncGateways()).
 * @package OPNsense\PolicySdwan
 */
class MembersController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['conflicts', 'interfaceGateways', 'shares'];

    use ApiSupport;

    protected static $internalModelName = 'sdwan';
    protected static $internalModelClass = 'OPNsense\PolicySdwan\PolicySdwan';

    public function searchMemberAction()
    {
        return $this->searchBase('members.member', null, 'interface');
    }

    public function getMemberAction($uuid = null)
    {
        return $this->getBase('member', 'members.member', $uuid);
    }

    public function addMemberAction()
    {
        $this->refuseReferenced(null);
        return $this->addBase('member', 'members.member');
    }

    public function setMemberAction($uuid)
    {
        $this->refuseReferenced((string)$uuid);
        return $this->setBase('member', 'members.member', $uuid);
    }

    /**
     * Refuse a new member (or a changed interface) while a firewall policy or central SNAT rule uses the interface
     * (incoming or outgoing, like the reference); virtual IPs, static routes and policy routes do not block.
     * @param string|null $uuid member being changed, null for a new one
     */
    private function refuseReferenced(?string $uuid)
    {
        $post = $this->request->getPost('member');
        $intf = is_array($post) ? (string)($post['interface'] ?? '') : '';
        if ($intf === '' || !$this->request->isPost()) {
            return;
        }
        if ($uuid !== null) {
            $node = $this->getModel()->getNodeByReference('members.member.' . $uuid);
            if ($node !== null && (string)$node->interface === $intf) {
                return;
            }
        }
        /* an interface zone member belongs to that zone only (like the reference) */
        $zone = class_exists('OPNsense\\PolicyNet\\Zones') ? \OPNsense\PolicyNet\Zones::memberZone($intf) : null;
        if ($zone !== null) {
            throw new UserException(
                sprintf(gettext('%s is a member of zone %s. Remove it from the zone first.'), Exclusivity::label($intf), $zone),
                gettext('SD-WAN member')
            );
        }
        $refs = Exclusivity::references([$intf]);
        if (!empty($refs)) {
            $lines = array_map(fn($r) => sprintf('%s %s', $r['kind'], $r['name']), array_slice($refs, 0, 10));
            throw new UserException(
                sprintf(
                    gettext('%s is still used by: %s. Use the SD-WAN zone there first (policies and central SNAT rules use a member only through its zone).'),
                    Exclusivity::label($intf),
                    implode('; ', $lines) . (count($refs) > 10 ? sprintf(' (+%d)', count($refs) - 10) : '')
                ),
                gettext('SD-WAN member')
            );
        }
    }

    /**
     * Direct references of member interfaces made before they became members (to be resolved by the user)
     * @return array ['conflicts' => Exclusivity::references()]
     */
    public function conflictsAction()
    {
        $members = [];
        foreach ($this->getModel()->members->member->iterateItems() as $uuid => $member) {
            $members[(string)$member->interface] = $uuid;
        }
        $rows = Exclusivity::references();
        foreach ($rows as &$row) {
            $row['member'] = $members[$row['interface']] ?? '';
        }
        return ['conflicts' => $rows];
    }

    /**
     * "Use the zone instead": replace the member interface by its zone in one policy / central SNAT reference
     * POST model (policy|snat), uuid, field (srcintf|dstintf), interface
     */
    public function convertReferenceAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $error = Exclusivity::convert(
            (string)$this->request->getPost('model'),
            (string)$this->request->getPost('uuid'),
            (string)$this->request->getPost('field'),
            (string)$this->request->getPost('interface')
        );
        if ($error !== null) {
            return ['result' => 'failed', 'message' => $error];
        }
        return ['result' => 'converted'] + \OPNsense\Policy\AutoApply::filter(false);
    }

    public function delMemberAction($uuid)
    {
        $this->refuseInUse((string)$uuid, gettext('SD-WAN member'));
        return $this->delBase('members.member', $uuid);
    }

    public function toggleMemberAction($uuid, $enabled = null)
    {
        return $this->toggleBase('members.member', $uuid, $enabled);
    }

    /**
     * gateways of the interfaces, for the editor (dynamic gateway shown as hint)
     * @return array interface key => [inet => [name, address, addressing], inet6 => ...]
     */
    public function interfaceGatewaysAction()
    {
        $gws = new \OPNsense\Routing\Gateways();
        $result = [];
        $cfg = \OPNsense\Core\Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            $addressing = Members::addressing($key);
            foreach (['inet', 'inet6'] as $family) {
                $name = $gws->getInterfaceGateway($key, $family, false, 'name');
                $result[$key][$family] = [
                    'name' => $name,
                    'address' => $name === null ? null : $gws->getInterfaceGateway($key, $family, false, 'gateway'),
                    /* dynamic: learnt by DHCP / PPPoE / SLAAC / DHCPv6, static: configured address, none */
                    'addressing' => $addressing[$family],
                ];
            }
        }
        return $result;
    }

    /**
     * Effective session weights and volume ratios of a pool (manual, automatic from the estimated bandwidth, equal),
     * for the editors. GET members=<uuid,uuid> (a rule's interface preference) and / or zones=<uuid,uuid>
     * (their members), family=inet|inet6.
     * @return array Compiler::sharesSummary() + ['interfaces' => [uuid => interface key], 'estimates' => [uuid => [up, down]]]
     */
    public function sharesAction()
    {
        $family = $this->request->get('family') === 'inet6' ? 'inet6' : 'inet';
        $valid = fn($v) => preg_match('/^[0-9a-f-]{36}$/', $v);
        $listed = array_values(array_filter(explode(',', (string)$this->request->get('members')), $valid));
        $zones = array_values(array_filter(explode(',', (string)$this->request->get('zones')), $valid));
        $members = Members::resolve($this->getModel());
        $uuids = $listed;
        if (!empty($zones)) {
            foreach (Compiler::zoneMembers($members, $zones, $family) as $uuid) {
                if (!in_array($uuid, $uuids, true)) {
                    $uuids[] = $uuid;
                }
            }
        }
        $result = Compiler::sharesSummary($uuids, $members, $family);
        $result['interfaces'] = [];
        $result['estimates'] = [];
        foreach ($result['members'] as $uuid) {
            $result['interfaces'][$uuid] = $members[$uuid]['interface'];
            $result['estimates'][$uuid] = ['up' => $members[$uuid]['est_up'], 'down' => $members[$uuid]['est_down']];
        }
        foreach (['weight', 'volume'] as $kind) {
            $result[$kind]['shares'] = (object)$result[$kind]['shares'];
        }
        $result['estimates'] = (object)$result['estimates'];
        $result['interfaces'] = (object)$result['interfaces'];
        return $result;
    }

    /**
     * the managed gateway entries follow the members, in the same configuration save
     * @inheritdoc
     */
    protected function save($validateFullModel = false, $disable_validation = false)
    {
        $errors = Members::syncGateways($this->getModel());
        if (!empty($errors)) {
            throw new UserException(
                sprintf(gettext('The gateway of this member could not be created: %s'), implode(' ', $errors)),
                gettext('SD-WAN member')
            );
        }
        return parent::save($validateFullModel, $disable_validation);
    }
}
