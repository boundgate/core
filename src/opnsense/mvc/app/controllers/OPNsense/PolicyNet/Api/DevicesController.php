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
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\DeviceDiscovery;
use OPNsense\PolicyNet\DhcpSync;
use OPNsense\Firewall\Util;
use OPNsense\PolicyNet\Devices;
use OPNsense\PolicyNet\NetServices;

/**
 * Devices: reservations, DNS names and firewall address objects
 * @package OPNsense\PolicyNet
 */
class DevicesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['discovered'];

    /* saved changes are applied right away (see autoApplyRun()) */
    use AutoApplyTrait;

    protected static $internalModelName = 'devices';
    protected static $internalModelClass = 'OPNsense\PolicyNet\Devices';

    /**
     * search devices, optionally only the DHCP clients of one interface (?interface=lan): devices bound to it
     * and devices without interface whose IPv4 address is inside its network
     */
    public function searchDeviceAction()
    {
        $interface = (string)$this->request->get('interface', 'string', '');
        $network = $interface !== '' ? NetServices::staticNetwork4($interface) : null;
        $filter = $interface === '' ? null : function ($node) use ($interface, $network) {
            if ((string)$node->interface === $interface) {
                return true;
            }
            return (string)$node->interface === '' && $network !== null && !$node->ipv4->isEmpty() &&
                Util::isIPInCIDR((string)$node->ipv4, $network);
        };
        $result = $this->searchBase('devices.device', null, 'name', $filter);
        foreach ($result['rows'] as &$row) {
            /* address object only for DHCP reservations (see DhcpSync::syncAliases()) */
            $row['alias'] = $row['mac'] !== '' && $row['ipv4'] !== '' && ($row['dhcp_action'] ?? 'reserve') !== 'block'
                ? Devices::aliasName($row['name']) : '';
        }
        return $result;
    }

    /**
     * Detected devices, one per MAC (see DeviceDiscovery), shared by the device lists of all pages.
     * ?interface=lan only that interface, ?all=1 also interfaces without device detection (never WAN)
     * @return array {rows: [...], total}
     */
    public function discoveredAction()
    {
        $rows = DeviceDiscovery::devices(
            (string)$this->request->get('interface', 'string', ''),
            $this->request->get('all', 'string', '') === '1'
        );
        return ['rows' => $rows, 'total' => count($rows)];
    }

    public function getDeviceAction($uuid = null)
    {
        return $this->getBase('device', 'devices.device', $uuid);
    }

    public function addDeviceAction()
    {
        return $this->addBase('device', 'devices.device');
    }

    public function setDeviceAction($uuid)
    {
        $post = $this->request->getPost('device');
        if (is_array($post)) {
            $refused = $this->reservationInUse((string)$uuid, $post);
            if ($refused !== null) {
                return ['result' => 'failed', 'validations' => ['device.ipv4' => $refused]];
            }
        }
        return $this->setBase('device', 'devices.device', $uuid);
    }

    public function delDeviceAction($uuid)
    {
        if ($this->request->isPost()) {
            $refused = $this->reservationInUse((string)$uuid, null);
            if ($refused !== null) {
                return ['result' => 'failed', 'validations' => ['device.ipv4' => $refused]];
            }
        }
        return $this->delBase('devices.device', $uuid);
    }

    /**
     * The address object of a reservation goes away with it: refused while policies reference it
     * @param string $uuid device uuid
     * @param array|null $post posted device fields, null for a delete
     * @return string|null message when refused
     */
    private function reservationInUse(string $uuid, ?array $post): ?string
    {
        $device = (new Devices())->getNodeByReference('devices.device.' . $uuid);
        if ($device === null || !DhcpSync::isReservation($device)) {
            return null;
        }
        if ($post !== null) {
            $ipv4 = array_key_exists('ipv4', $post) ? trim((string)$post['ipv4']) : (string)$device->ipv4;
            $mac = array_key_exists('mac', $post) ? trim((string)$post['mac']) : (string)$device->mac;
            $action = array_key_exists('dhcp_action', $post) ? (string)$post['dhcp_action'] : (string)$device->dhcp_action;
            $name = array_key_exists('name', $post) ? (string)$post['name'] : (string)$device->name;
            if ($ipv4 !== '' && $mac !== '' && $action !== 'block' && Devices::aliasName($name) === Devices::aliasName((string)$device->name)) {
                return null; /* still a reservation with the same address object */
            }
        }
        $alias = Devices::aliasName((string)$device->name);
        $uses = DhcpSync::aliasUses($alias);
        if (empty($uses)) {
            return null;
        }
        return sprintf(
            gettext('The address object %s of this reservation is still used by: %s. Remove it from these first.'),
            $alias,
            implode(', ', $uses)
        );
    }

    /**
     * write DHCP, DNS and devices into dnsmasq, Unbound and aliases and reconfigure them
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        return DhcpSync::apply();
    }

    /**
     * apply on save: write DHCP, DNS and devices into dnsmasq, Unbound and aliases (as applyAction())
     * @return array
     */
    protected function autoApplyRun(): array
    {
        try {
            $result = DhcpSync::apply();
        } catch (\Throwable $e) {
            return ['applied' => false, 'apply_error' => $e->getMessage()];
        }
        if (($result['status'] ?? '') !== 'ok') {
            return ['applied' => false, 'apply_error' => (string)($result['status_msg'] ?? $result['status'] ?? '')];
        }
        return ['applied' => true, 'apply_warnings' => array_values($result['warnings'] ?? [])];
    }
}
