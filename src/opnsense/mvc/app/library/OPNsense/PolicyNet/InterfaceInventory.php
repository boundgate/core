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

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Read-only view on interfaces: devices from the stock device models and ifconfig, their assignment,
 * addressing, live link state and what in the configuration refers to them.
 * Reads config.xml by path, so optional components (policy plugin, Kea, ...) may be absent.
 * @package OPNsense\PolicyNet
 */
class InterfaceInventory
{
    /* device kinds this module creates and removes */
    const DEVICE_KINDS = ['vlan', 'lagg', 'bridge', 'loopback'];
    /* kinds that take an address configuration from the dialog */
    const ADDRESSABLE_KINDS = ['physical', 'vlan', 'lagg', 'bridge', 'loopback'];
    /* top level ordering in the tree */
    const KIND_ORDER = ['physical', 'lagg', 'vlan', 'bridge', 'loopback', 'tunnel', 'sdwan', 'zone', 'other'];

    private $cfg;
    private $ifconfig = null;
    private $meta = null;
    private $ports = null;
    /* device => interface identifier */
    private $assigned = [];
    /* device => properties of devices defined in the stock device models */
    private $devices = [];
    /* runtime state of the IPsec tunnels (tunnelLink) */
    private $vpnState = null;

    public function __construct()
    {
        $this->cfg = Config::getInstance()->object();
        foreach ($this->cfg->interfaces->children() as $ifkey => $node) {
            if (!empty((string)$node->if) && empty((string)$node->virtual)) {
                $this->assigned[(string)$node->if] = $ifkey;
            }
        }
        foreach ($this->nodes('/*/vlans/vlan') as $vlan) {
            $this->devices[(string)$vlan->vlanif] = [
                'kind' => 'vlan', 'parent' => (string)$vlan->if, 'tag' => (string)$vlan->tag, 'descr' => (string)$vlan->descr,
            ];
        }
        foreach ($this->nodes('/*/laggs/lagg') as $lagg) {
            $this->devices[(string)$lagg->laggif] = [
                'kind' => 'lagg', 'members' => $this->splitList((string)$lagg->members),
                'proto' => (string)$lagg->proto, 'descr' => (string)$lagg->descr,
            ];
        }
        foreach ($this->nodes('/*/bridges/bridged') as $bridge) {
            $this->devices[(string)$bridge->bridgeif] = [
                'kind' => 'bridge', 'members' => $this->splitList((string)$bridge->members), 'descr' => (string)$bridge->descr,
            ];
        }
        foreach ($this->nodes('//OPNsense/Interfaces/loopbacks/loopback') as $loopback) {
            $this->devices['lo' . (string)$loopback->deviceId] = ['kind' => 'loopback', 'descr' => (string)$loopback->description];
        }
        /* IPsec tunnel interfaces (VPN > IPsec Tunnels): nested under their outgoing interface */
        if (class_exists('OPNsense\\PolicyVpn\\Vti')) {
            foreach (\OPNsense\PolicyVpn\Vti::tunnelInterfaces() as $tunnel) {
                $parent = (string)($this->cfg->interfaces->{$tunnel['parent']}->if ?? '');
                $this->devices[$tunnel['device']] = ['kind' => 'tunnel', 'parent' => $parent, 'descr' => $tunnel['name'], 'vpn' => $tunnel['name']];
            }
        }
        /* WireGuard interfaces (VPN > WireGuard): nested under their outgoing interface, named after the instance */
        if (class_exists('OPNsense\\PolicyWireguard\\Interfaces')) {
            foreach (\OPNsense\PolicyWireguard\Interfaces::tunnelInterfaces() as $wg) {
                $parent = $wg['parent'] !== '' ? (string)($this->cfg->interfaces->{$wg['parent']}->if ?? '') : '';
                $this->devices[$wg['device']] = ['kind' => 'tunnel', 'parent' => $parent, 'descr' => $wg['name'], 'wg' => $wg['name']];
            }
        }
        /* OpenVPN instances (VPN > OpenVPN): nested under their listen / outgoing interface, named after the instance */
        if (class_exists('OPNsense\\PolicyOvpn\\PolicyOvpn')) {
            foreach (\OPNsense\PolicyOvpn\PolicyOvpn::tunnelInterfaces() as $ov) {
                $parent = $ov['parent'] !== '' ? (string)($this->cfg->interfaces->{$ov['parent']}->if ?? '') : '';
                $this->devices[$ov['device']] = ['kind' => 'tunnel', 'parent' => $parent, 'descr' => $ov['name'], 'ovpn' => $ov['name']];
            }
        }
    }

    /**
     * IPsec tunnel interfaces: "up" while a phase 2 selector of the tunnel is up (not the always-up if_ipsec link)
     * @param string $device
     * @param string $link link state from ifconfig
     * @return string
     */
    private function tunnelLink($device, $link)
    {
        $name = $this->devices[$device]['vpn'] ?? null;
        if ($name === null || $link === 'absent') {
            return $link;
        }
        if ($this->vpnState === null) {
            $this->vpnState = json_decode((string)(new Backend())->configdRun('policy_vpn status'), true)['tunnels'] ?? [];
        }
        foreach ($this->vpnState[$name]['children'] ?? [] as $child) {
            if (($child['state'] ?? '') === 'up') {
                return 'up';
            }
        }
        return 'down';
    }

    /**
     * @param string $xpath
     * @return \SimpleXMLElement[]
     */
    private function nodes($xpath)
    {
        return $this->cfg->xpath($xpath) ?: [];
    }

    /**
     * @param string $value comma or space separated list, stock lists may carry a "_vip" suffix
     * @return array
     */
    private function splitList($value)
    {
        $result = [];
        foreach (preg_split('/[\s,]+/', $value, -1, PREG_SPLIT_NO_EMPTY) as $item) {
            $result[] = explode('_vip', $item)[0];
        }
        return $result;
    }

    private function ifconfig()
    {
        if ($this->ifconfig === null) {
            $this->ifconfig = json_decode((new Backend())->configdRun('interface list ifconfig'), true) ?? [];
        }
        return $this->ifconfig;
    }

    /**
     * @return array ifkey => InterfaceMeta entry as plain values
     */
    private function meta()
    {
        if ($this->meta === null) {
            $this->meta = [];
            foreach ($this->nodes('//OPNsense/PolicyNet/Interfaces/interface') as $node) {
                $this->meta[(string)$node->ifkey] = [
                    'role' => (string)$node->role,
                    'bw_up' => (string)$node->bw_up,
                    'bw_down' => (string)$node->bw_down,
                    'device_detection' => (string)$node->device_detection,
                    'lldp_rx' => (string)$node->lldp_rx,
                    'lldp_tx' => (string)$node->lldp_tx,
                    'admin_access' => $this->splitList((string)$node->admin_access),
                    'admin_access6' => $this->splitList((string)$node->admin_access6),
                    'ipv6_routed_prefix' => (string)$node->ipv6_routed_prefix,
                    'ipv6_host' => (string)$node->ipv6_host,
                    'name' => (string)$node->name,
                ];
            }
        }
        return $this->meta;
    }

    /**
     * @return array lower case mac => ['name' => .., 'device' => ..] of named physical ports
     */
    private function ports()
    {
        if ($this->ports === null) {
            $this->ports = [];
            foreach ($this->nodes('//OPNsense/PolicyNet/InterfaceNames/port') as $node) {
                $this->ports[strtolower((string)$node->mac)] = ['name' => (string)$node->name, 'device' => (string)$node->device];
            }
        }
        return $this->ports;
    }

    /**
     * @param string $device
     * @return string|null burned in hardware address of a physical port, null for virtual devices
     */
    public function macOf($device)
    {
        $details = $this->ifconfig()[$device] ?? [];
        if (empty($details['is_physical'])) {
            return null;
        }
        /* hwaddr is reported when the active address differs (spoofed, aggregate member) */
        $mac = strtolower((string)(!empty($details['hwaddr']) ? $details['hwaddr'] : ($details['macaddr'] ?? '')));
        return preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac) && $mac !== '00:00:00:00:00:00' ? $mac : null;
    }

    /**
     * @return array device => mac of all present physical ports, in natural device order
     */
    public function physicalPorts()
    {
        $result = [];
        foreach (array_keys($this->ifconfig()) as $device) {
            $mac = $this->macOf((string)$device);
            if ($mac !== null && $this->kindOf((string)$device) == 'physical') {
                $result[(string)$device] = $mac;
            }
        }
        uksort($result, 'strnatcmp');
        return $result;
    }

    /**
     * Name shown for a device: port name (physical, by hardware address), chosen name (virtual) or the device.
     * @param string $device
     * @return string
     */
    public function nameOf($device)
    {
        /* IPsec tunnel interface: named after its tunnel, like the reference */
        if (isset($this->devices[$device]['vpn'])) {
            return $this->devices[$device]['vpn'];
        }
        if (isset($this->devices[$device]['wg'])) {
            return $this->devices[$device]['wg'];
        }
        $mac = $this->macOf($device);
        if ($mac !== null && isset($this->ports()[$mac])) {
            return $this->ports()[$mac]['name'];
        }
        $ifkey = $this->assigned[$device] ?? '';
        if ($ifkey !== '' && ($this->meta()[$ifkey]['name'] ?? '') !== '') {
            return $this->meta()[$ifkey]['name'];
        }
        return $device;
    }

    /**
     * @param string $ifkey interface identifier
     * @return string description as the stock pages show it
     */
    public function aliasOf($ifkey)
    {
        /* VPN tunnel interfaces: the VPN's own name (the stored description is its stock-safe form) */
        $vpn = $this->vpnName((string)($this->cfg->interfaces->$ifkey->if ?? ''));
        if ($vpn !== null) {
            return $vpn;
        }
        $descr = (string)($this->cfg->interfaces->$ifkey->descr ?? '');
        return $descr !== '' ? $descr : strtoupper($ifkey);
    }

    /**
     * @param string $device
     * @return string|null name of the VPN a tunnel interface belongs to (IPsec tunnel, WireGuard, OpenVPN instance)
     */
    public function vpnName($device)
    {
        $props = $this->devices[$device] ?? [];
        return $props['vpn'] ?? ($props['wg'] ?? ($props['ovpn'] ?? null));
    }

    /** @return string interface description as stored (stock-safe) */
    public function storedDescr($ifkey)
    {
        return $ifkey !== '' ? (string)($this->cfg->interfaces->$ifkey->descr ?? '') : '';
    }

    /**
     * Public contract for other pages.
     * @return array ifkey => ['name' => 'port1', 'alias' => 'LAN', 'device' => 'vtnet0']
     */
    public function names()
    {
        $result = [];
        foreach ($this->cfg->interfaces->children() as $ifkey => $node) {
            $device = (string)$node->if;
            $result[$ifkey] = [
                'name' => $device !== '' && empty((string)$node->virtual) ? $this->nameOf($device) : $ifkey,
                'alias' => $this->aliasOf($ifkey),
                'device' => $device,
            ];
        }
        return $result;
    }

    /**
     * @param string $device device to leave out
     * @return array lower case name => device, of every device (names and kernel names)
     */
    public function usedNames($device)
    {
        $result = [];
        foreach ($this->deviceList() as $other) {
            if ($other !== $device) {
                $result[strtolower($this->nameOf($other))] = $other;
                $result[strtolower($other)] = $other;
            }
        }
        foreach ($this->ports() as $port) {
            if ($port['device'] !== $device) {
                $result[strtolower($port['name'])] ??= $port['device'];
            }
        }
        return $result;
    }

    /**
     * @param string $device
     * @return string one of KIND_ORDER
     */
    public function kindOf($device)
    {
        if (isset($this->devices[$device])) {
            return $this->devices[$device]['kind'];
        } elseif (preg_match('/^(wg|ovpn[sc]|ipsec|tun|gif|gre|ppp|pppoe|pptp|l2tp)[0-9]/', $device)) {
            return 'tunnel';
        } elseif (!empty($this->ifconfig()[$device]['is_physical'])) {
            return 'physical';
        }
        return 'other';
    }

    /**
     * @return string|null aggregate the device is a member of
     */
    public function laggOf($device)
    {
        foreach ($this->devices as $name => $props) {
            if ($props['kind'] == 'lagg' && in_array($device, $props['members'])) {
                return $name;
            }
        }
        return null;
    }

    /**
     * @return array devices to show: configured, assigned and present physical / tunnel devices
     */
    private function deviceList()
    {
        $result = array_merge(array_keys($this->devices), array_keys($this->assigned));
        foreach (array_keys($this->ifconfig()) as $device) {
            /* devices the plugin creates for its own plumbing (e.g. ospx0, the inspection hop) are not ports */
            if (strpos((string)$device, 'osp') === 0 && !isset($this->assigned[$device])) {
                continue;
            }
            if (in_array($this->kindOf($device), ['physical', 'tunnel'])) {
                $result[] = (string)$device;
            }
        }
        $result = array_unique($result);
        usort($result, 'strnatcmp');
        return $result;
    }

    /**
     * Locate an interface by identifier (assigned) or device name (not assigned).
     * @param string $id
     * @return array|null ['identifier' => .., 'device' => .., 'kind' => ..]
     */
    public function find($id)
    {
        $device = array_search($id, $this->assigned, true);
        if ($device === false) {
            $device = in_array($id, $this->deviceList(), true) ? $id : null;
        }
        if ($device === null) {
            return null;
        }
        return ['identifier' => $this->assigned[$device] ?? '', 'device' => $device, 'kind' => $this->kindOf($device)];
    }

    /**
     * @return array tree of rows for the interfaces grid, children in "_children"
     */
    public function rows()
    {
        $counts = $this->policyCounts();
        $dhcp = $this->dhcpServers();
        $addresses = json_decode((new Backend())->configdRun('interface address'), true) ?? [];
        $rows = [];
        $parent_of = [];
        foreach ($this->deviceList() as $device) {
            $rows[$device] = $this->row($device, $counts, $dhcp, $addresses);
            $parent = $this->devices[$device]['parent'] ?? $this->laggOf($device);
            if ($parent !== null && $parent !== $device) {
                $parent_of[$device] = $parent;
            }
        }
        $children = [];
        foreach ($parent_of as $device => $parent) {
            if (isset($rows[$parent])) {
                $children[$parent][] = $device;
            } else {
                unset($parent_of[$device]); /* parent not present (yet), show on top level */
            }
        }
        $build = function ($device, $depth) use (&$build, $rows, $children) {
            $row = $rows[$device];
            foreach ($depth < 4 ? ($children[$device] ?? []) : [] as $child) {
                $row['_children'][] = $build($child, $depth + 1);
            }
            return $row;
        };
        $result = [];
        foreach (array_keys($rows) as $device) {
            if (!isset($parent_of[$device])) {
                $result[] = $build($device, 0);
            }
        }
        return $result;
    }

    private function row($device, $counts, $dhcp, $addresses)
    {
        $kind = $this->kindOf($device);
        $ifkey = $this->assigned[$device] ?? '';
        $conf = $ifkey !== '' ? $this->cfg->interfaces->$ifkey : null;
        $details = $this->ifconfig()[$device] ?? [];
        $meta = $this->meta()[$ifkey] ?? [];
        $lagg = $this->laggOf($device);
        if ($lagg !== null) {
            $editable = ''; /* aggregate members carry no configuration of their own */
        } elseif (in_array($kind, self::ADDRESSABLE_KINDS)) {
            $editable = 'full';
        } else {
            $editable = $ifkey !== '' ? 'limited' : '';
        }
        $policies = $counts[$ifkey]['policy'] ?? 0;
        $snat = $counts[$ifkey]['snat'] ?? 0;
        $members = [];
        foreach ($this->devices[$device]['members'] ?? [] as $member) {
            /* bridges list interface identifiers, aggregates devices */
            $member_device = $kind == 'bridge' ? (string)($this->cfg->interfaces->$member->if ?? $member) : $member;
            $members[] = $this->nameOf($member_device);
        }

        return [
            'id' => $ifkey !== '' ? $ifkey : $device,
            'sortkey' => array_search($kind, self::KIND_ORDER) . ':' . $device,
            'device' => $device,
            'name' => $this->nameOf($device),
            'mac' => (string)($this->macOf($device) ?? ($details['macaddr'] ?? '')),
            'members' => $members,
            'parent' => $this->devices[$device]['parent'] ?? ($lagg ?? ''),
            'tag' => $this->devices[$device]['tag'] ?? '',
            'identifier' => $ifkey,
            'descr' => $this->vpnName($device) ?? ($conf !== null ? ((string)$conf->descr ?: strtoupper($ifkey)) : ($this->devices[$device]['descr'] ?? '')),
            'kind' => $kind,
            'type' => $this->typeLabel($device, $kind, $lagg),
            'enabled' => $conf !== null && !empty((string)$conf->enable) ? '1' : '0',
            'ipv4' => $this->addressInfo($conf, $addresses[$ifkey][0] ?? [], $details, 'ipv4'),
            'ipv6' => $this->addressInfo($conf, $addresses[$ifkey][1] ?? [], $details, 'ipv6'),
            'link' => $this->tunnelLink($device, $this->linkState($details)),
            'speed' => $this->speed($details),
            'role' => $meta['role'] ?? '',
            /* estimated bandwidth in kbit/s (0 = not set): utilisation on the dashboard */
            'bw_up' => (int)($meta['bw_up'] ?? 0),
            'bw_down' => (int)($meta['bw_down'] ?? 0),
            'admin_access' => $meta['admin_access'] ?? [],
            'admin_access6' => $meta['admin_access6'] ?? [],
            /* interfaces that must stay enabled (current session, anti-lockout), reason or empty */
            'management' => $ifkey !== '' ? (string)(new InterfaceManager())->managementReason($ifkey) : '',
            'dhcp' => $dhcp[$ifkey] ?? null,
            'policies' => $policies,
            'snat' => $snat,
            'refs' => count($this->referenceEntries($ifkey, $device)),
            'editable' => $editable,
            'deletable' => in_array($kind, self::DEVICE_KINDS) ? '1' : '0',
        ];
    }

    private function typeLabel($device, $kind, $lagg)
    {
        $props = $this->devices[$device] ?? [];
        switch ($kind) {
            case 'vlan':
                return sprintf(gettext('VLAN %s on %s'), $props['tag'], $props['parent']);
            case 'lagg':
                return sprintf(gettext('Aggregate (%s)'), $props['proto']);
            case 'bridge':
                $names = [];
                foreach ($props['members'] as $member) {
                    $names[] = (string)($this->cfg->interfaces->$member->descr ?? '') ?: strtoupper($member);
                }
                return sprintf(gettext('Bridge (%s)'), implode(', ', $names));
            case 'loopback':
                return gettext('Loopback');
            case 'physical':
                return $lagg !== null ? sprintf(gettext('Physical, member of %s'), $lagg) : gettext('Physical');
            case 'tunnel':
                $labels = [
                    'wg' => gettext('WireGuard'), 'ovpn' => gettext('OpenVPN'), 'ipsec' => gettext('IPsec tunnel'),
                    'gif' => gettext('GIF tunnel'), 'gre' => gettext('GRE tunnel'), 'tun' => gettext('Tunnel'),
                ];
                foreach ($labels as $prefix => $label) {
                    if (strpos($device, $prefix) === 0) {
                        return $label;
                    }
                }
                return gettext('Point-to-point');
        }
        return gettext('Other');
    }

    /**
     * @param \SimpleXMLElement|null $conf interface configuration
     * @param array $primary primary address as reported by "interface address"
     * @param array $details ifconfig details, used for unassigned devices
     * @param string $family ipv4 or ipv6
     * @return array ['address' => '2001:db8::1/64', 'mode' => 'dhcp6', 'more' => 1]
     */
    private function addressInfo($conf, $primary, $details, $family)
    {
        $global = array_values(array_filter($details[$family] ?? [], function ($addr) {
            return empty($addr['link-local']);
        }));
        $address = !empty($primary['address']) ? "{$primary['address']}/{$primary['bits']}" : '';
        if ($address === '' && $conf === null && !empty($global)) {
            $address = "{$global[0]['ipaddr']}/{$global[0]['subnetbits']}";
        }
        $mode = '';
        if ($conf !== null) {
            $mode = (string)($family == 'ipv4' ? $conf->ipaddr : $conf->ipaddrv6);
            $mode = Util::isIpAddress($mode) ? 'static' : $mode;
        }
        return ['address' => $address, 'mode' => $mode, 'more' => max(0, count($global) - 1)];
    }

    private function linkState($details)
    {
        if (empty($details)) {
            return 'absent';
        } elseif (!in_array('up', $details['flags'] ?? [])) {
            return 'down';
        }
        $status = $details['status'] ?? '';
        return $status === '' || in_array($status, ['active', 'running', 'associated']) ? 'up' : 'nocarrier';
    }

    /**
     * @return string short speed label from the ifconfig media line, e.g. "10G" or "100M half"
     */
    private function speed($details)
    {
        if (!preg_match('/([0-9]+)(G?)base/i', $details['media'] ?? '', $matches)) {
            return '';
        }
        $mbps = (int)$matches[1] * (strtoupper($matches[2]) == 'G' ? 1000 : 1);
        $label = $mbps >= 1000 ? ($mbps / 1000) . 'G' : $mbps . 'M';
        return strpos($details['media'], 'half-duplex') !== false ? $label . ' ' . gettext('half') : $label;
    }

    /**
     * @return array device => ['link' => .., 'speed' => ..] for live updates of the grid
     */
    public function linkStatus()
    {
        $result = [];
        foreach ($this->ifconfig() as $device => $details) {
            $result[$device] = ['link' => $this->tunnelLink($device, $this->linkState($details)), 'speed' => $this->speed($details)];
        }
        return $result;
    }

    /**
     * @return array ifkey => ['policy' => n, 'snat' => n]
     */
    private function policyCounts()
    {
        $counts = [];
        $sources = [
            '//OPNsense/Policy/Policy/policies/policy' => 'policy',
            '//OPNsense/Policy/CentralSnat/rules/rule' => 'snat',
        ];
        foreach ($sources as $xpath => $type) {
            foreach ($this->nodes($xpath) as $node) {
                $ifkeys = array_merge($this->splitList((string)$node->srcintf), $this->splitList((string)$node->dstintf));
                foreach (array_unique($ifkeys) as $ifkey) {
                    $counts[$ifkey][$type] = ($counts[$ifkey][$type] ?? 0) + 1;
                }
            }
        }
        return $counts;
    }

    /**
     * DHCP status per interface, without naming the engine behind it.
     * @return array ifkey => ['v4' => ['192.168.1.100-199'], 'v6' => ['slaac'|'stateless'|'managed'...], 'other' => bool]
     */
    private function dhcpServers()
    {
        $result = [];
        $add = function ($ifkey, $family, $value) use (&$result) {
            $result[$ifkey] ??= ['v4' => [], 'v6' => [], 'other' => false];
            if ($family === 'other') {
                $result[$ifkey]['other'] = true;
            } else {
                $result[$ifkey][$family][] = $value;
            }
        };
        if ((string)($this->nodes('/*/dnsmasq/enable')[0] ?? '') === '1') {
            foreach ($this->nodes('/*/dnsmasq/dhcp_ranges') as $range) {
                $ifkey = (string)$range->interface;
                if ($ifkey === '') {
                    continue;
                }
                $start = (string)$range->start_addr;
                $end = (string)$range->end_addr;
                if ((string)$range->constructor !== '' || strpos($start, ':') !== false) {
                    $modes = $this->splitList((string)$range->ra_mode);
                    if (in_array('ra-only', $modes)) {
                        $add($ifkey, 'v6', 'slaac');
                    } elseif (in_array('ra-stateless', $modes)) {
                        $add($ifkey, 'v6', 'stateless');
                    } else {
                        $add($ifkey, 'v6', in_array('slaac', $modes) ? 'managed_slaac' : 'managed');
                    }
                } else {
                    /* 192.168.1.100 - 192.168.1.199 is shown as 192.168.1.100-199 */
                    $a = explode('.', $start);
                    $b = explode('.', $end);
                    $same = count($a) == 4 && count($b) == 4 && array_slice($a, 0, 3) == array_slice($b, 0, 3);
                    $add($ifkey, 'v4', $same ? "{$start}-{$b[3]}" : "{$start}-{$end}");
                }
            }
        }
        foreach (['/*/dhcpd/*', '/*/dhcpdv6/*'] as $xpath) {
            foreach ($this->nodes($xpath) as $node) {
                if (!empty((string)$node->enable)) {
                    $add($node->getName(), 'other', true);
                }
            }
        }
        foreach (['//OPNsense/Kea/dhcp4/general', '//OPNsense/Kea/dhcp6/general'] as $xpath) {
            foreach ($this->nodes($xpath) as $node) {
                if ((string)$node->enabled === '1') {
                    foreach ($this->splitList((string)$node->interfaces) as $ifkey) {
                        $add($ifkey, 'other', true);
                    }
                }
            }
        }
        return $result;
    }

    /**
     * Everything that would break when the interface and its device disappear (shared where-used index,
     * OPNsense\Policy\References: policies, rules, DHCP, devices built on top of this one, ...).
     * @param string $ifkey interface identifier, empty when not assigned
     * @param string $device device name
     * @return array list of ['type', 'name', 'field', 'url', 'disabled', 'stock', 'label', ...]
     */
    public function referenceEntries($ifkey, $device)
    {
        return $ifkey !== ''
            ? \OPNsense\Policy\References::find('interface', $ifkey)
            : \OPNsense\Policy\References::find('netdev', $device);
    }

    /**
     * @param string $ifkey interface identifier, empty when not assigned
     * @param string $device device name
     * @return array human readable list (labels of referenceEntries())
     */
    public function references($ifkey, $device)
    {
        return \OPNsense\Policy\References::labels($this->referenceEntries($ifkey, $device));
    }

    /**
     * Current state of an interface in dialog (InterfaceForm) terms.
     * @param array $found result of find()
     * @return array
     */
    public function formData(array $found)
    {
        $ifkey = $found['identifier'];
        $device = $found['device'];
        $props = $this->devices[$device] ?? [];
        $data = [
            'kind' => $found['kind'],
            'device' => $device,
            'identifier' => $ifkey,
            'name' => $this->nameOf($device),
            'enable' => '1',
            'descr' => preg_replace('/[^a-z0-9_]/i', '_', $props['descr'] ?? ''),
            'vlan_parent' => $props['parent'] ?? '',
            'vlan_tag' => $props['tag'] ?? '',
            'lagg_members' => implode(',', $found['kind'] == 'lagg' ? $props['members'] : []),
            'lagg_proto' => $props['proto'] ?? 'lacp',
            'bridge_members' => implode(',', $found['kind'] == 'bridge' ? $props['members'] : []),
        ];
        if ($ifkey === '') {
            return $data;
        }

        $conf = $this->cfg->interfaces->$ifkey;
        $meta = $this->meta()[$ifkey] ?? [];
        $data['enable'] = empty((string)$conf->enable) ? '0' : '1';
        $data['descr'] = $this->vpnName($device) ?? (string)$conf->descr;
        $data['mtu'] = (string)$conf->mtu;
        $data['role'] = $meta['role'] ?? 'undefined';
        $data['bw_up'] = $meta['bw_up'] ?? '';
        $data['bw_down'] = $meta['bw_down'] ?? '';
        $data['secondary'] = json_encode(SecondaryAddresses::current($ifkey));
        $data['lldp_rx'] = $meta['lldp_rx'] ?? '';
        $data['lldp_tx'] = $meta['lldp_tx'] ?? '';
        /* effective value, the role default when never chosen */
        $data['device_detection'] = DeviceDiscovery::enabledFor($data['role'], $meta['device_detection'] ?? '') &&
            DeviceDiscovery::wanReason($ifkey, $data['role'], DeviceDiscovery::roles()) === null ? '1' : '0';
        $data['admin_access'] = implode(',', $meta['admin_access'] ?? []);
        $data['admin_access6'] = implode(',', $meta['admin_access6'] ?? []);

        $ipaddr = (string)$conf->ipaddr;
        if (Util::isIpv4Address($ipaddr)) {
            $data['ipv4_mode'] = 'static';
            $data['ipv4_address'] = $ipaddr . '/' . (string)$conf->subnet;
        } else {
            $data['ipv4_mode'] = ['' => 'none', 'dhcp' => 'dhcp'][$ipaddr] ?? 'keep';
        }

        $ipaddrv6 = (string)$conf->ipaddrv6;
        $data['ipv6_routed_prefix'] = $meta['ipv6_routed_prefix'] ?? '';
        $data['ipv6_host'] = $meta['ipv6_host'] ?? '';
        if (Util::isIpv6Address($ipaddrv6)) {
            $data['ipv6_mode'] = $data['ipv6_routed_prefix'] !== '' ? 'routed' : 'static';
            $data['ipv6_address'] = $ipaddrv6 . '/' . (string)$conf->subnetv6;
        } else {
            $modes = ['' => 'none', 'slaac' => 'slaac', 'dhcp6' => 'dhcp6', 'idassoc6' => 'track', 'track6' => 'track'];
            $data['ipv6_mode'] = $modes[$ipaddrv6] ?? 'keep';
        }
        $data['ipv6_pd_len'] = isset($conf->{'dhcp6-ia-pd-len'}) ? (string)$conf->{'dhcp6-ia-pd-len'} : '0';
        $data['ipv6_track_interface'] = (string)$conf->{'track6-interface'};
        if ((string)$conf->{'track6-prefix-id'} !== '') {
            $data['ipv6_prefix_id'] = sprintf('0x%x', (int)$conf->{'track6-prefix-id'});
        }
        return $data;
    }

    /**
     * @param string $ifkey interface to leave out
     * @return array [ifkey, name, network] of all statically addressed interfaces
     */
    public function staticNetworks($ifkey)
    {
        $result = [];
        foreach ($this->cfg->interfaces->children() as $key => $node) {
            if ($key === $ifkey) {
                continue;
            }
            $name = (string)$node->descr ?: strtoupper($key);
            if (Util::isIpv4Address((string)$node->ipaddr)) {
                $result[] = [$key, $name, (string)$node->ipaddr . '/' . (string)$node->subnet];
            }
            if (Util::isIpv6Address((string)$node->ipaddrv6)) {
                $result[] = [$key, $name, (string)$node->ipaddrv6 . '/' . (string)$node->subnetv6];
            }
        }
        return $result;
    }

    /**
     * @return array ifkey => description of all assigned interfaces
     */
    public function descriptions()
    {
        $result = [];
        foreach ($this->cfg->interfaces->children() as $key => $node) {
            $result[$key] = (string)$node->descr;
        }
        return $result;
    }
}
