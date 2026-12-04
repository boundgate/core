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
 * Detected devices, like the reference firewall's device detection: one device per MAC address with all its
 * addresses (host discovery / hostwatch plus DHCP leases), only on interfaces with device detection (LAN role by
 * default, DMZ / Undefined when enabled, WAN never), without the firewall's own MACs and stale entries.
 * Shared by the address picker, the DHCP monitor, "Add from Current Leases" and other device lists.
 * Per address lookups (hover cards, log enrichment) keep reading hostwatch directly.
 * @package OPNsense\PolicyNet
 */
class DeviceDiscovery
{
    /* devices and addresses not seen for this long are left out (seconds), default of the history window */
    public const MAX_AGE = 86400;

    /* a device is online when seen within this time or reachable in the NDP table (seconds) */
    public const ONLINE_AGE = 600;

    /**
     * @return int address history window (Detected Devices settings), seconds
     */
    public static function historyWindow(): int
    {
        try {
            $hours = (int)(string)(new \OPNsense\PolicyAssets\PolicyAssets())->general->history_hours;
        } catch (\Throwable $e) {
            $hours = 0;
        }
        return $hours > 0 ? $hours * 3600 : self::MAX_AGE;
    }

    /**
     * Live neighbour entries (ARP, NDP without incomplete ones), cached by configd for a few seconds
     * @return array address => ['mac', 'intf', 'state']
     */
    public static function neighbours(): array
    {
        $result = [];
        $data = json_decode((new Backend())->configdRun('policy_assets neighbours'), true);
        foreach ($data['rows'] ?? [] as $row) {
            if (!empty($row['ip']) && !empty($row['mac'])) {
                $result[(string)$row['ip']] = ['mac' => (string)$row['mac'], 'intf' => (string)($row['intf'] ?? ''),
                    'state' => (string)($row['state'] ?? ''), 'age' => isset($row['age']) ? (int)$row['age'] : null];
            }
        }
        return $result;
    }

    /**
     * OS / device detection results by MAC (scripts/policy_assets), empty when detection never ran
     * @return array mac => [family, os, version, icon, device_type, type_label, confidence, names, updated]
     */
    public static function detections(): array
    {
        return self::dump()['assets'];
    }

    /**
     * @return array mac => time: devices deleted in the Detected Devices page, hidden until seen after that time
     */
    public static function forgotten(): array
    {
        return self::dump()['forgotten'];
    }

    /** detection results and deleted devices of one request (configd caches the dump for a few seconds) */
    private static ?array $dump = null;

    private static function dump(): array
    {
        if (self::$dump === null) {
            $data = json_decode((new Backend())->configdRun('policy_assets dump'), true);
            self::$dump = [
                'assets' => is_array($data['assets'] ?? null) ? $data['assets'] : [],
                'forgotten' => is_array($data['forgotten'] ?? null) ? $data['forgotten'] : [],
            ];
        }
        return self::$dump;
    }

    /**
     * Drop the cached detection results (after deleting devices): the next lists read them again
     */
    public static function flushDetections(): void
    {
        self::$dump = null;
        (new Backend())->configdRun('!policy_assets dump');
    }

    /**
     * @param string $mac MAC address
     * @return string modified EUI-64 interface identifier of a MAC (lowercase, 4 groups without leading zeros)
     */
    /**
     * @param string $address full IPv6 address seen on the device
     * @param string $reserved reserved IPv6 address: full or a host part like ::1618 (any prefix of the interface)
     * @return bool
     */
    public static function matchesReservation6(string $address, string $reserved): bool
    {
        $a = @inet_pton($address);
        if ($a === false) {
            return false;
        }
        if (strpos($reserved, '::') === 0 && Devices::isHostPart($reserved)) {
            $r = @inet_pton($reserved);
            return $r !== false && substr($a, 8) === substr($r, 8);
        }
        $r = @inet_pton($reserved);
        return $r !== false && $a === $r;
    }

    public static function eui64(string $mac): string
    {
        $b = array_map('hexdec', explode(':', strtolower($mac)));
        if (count($b) !== 6) {
            return '';
        }
        $b[0] ^= 0x02;
        $iid = [($b[0] << 8) | $b[1], ($b[2] << 8) | 0xff, (0xfe << 8) | $b[3], ($b[4] << 8) | $b[5]];
        return implode(':', array_map(fn($g) => dechex($g), $iid));
    }

    /**
     * @param string $address IPv6 address
     * @return array [prefix /64 (hex, 16 chars), interface identifier "a:b:c:d"]
     */
    private static function splitV6(string $address): array
    {
        $packed = @inet_pton($address);
        if ($packed === false || strlen($packed) !== 16) {
            return ['', ''];
        }
        $hex = bin2hex($packed);
        $groups = array_map(fn($g) => dechex(hexdec($g)), str_split(substr($hex, 16), 4));
        return [substr($hex, 0, 16), implode(':', $groups)];
    }

    /**
     * Is device detection on for an interface: the stored choice, else the role default (LAN on), never on WAN
     * @param string $role lan|wan|dmz|undefined
     * @param string $stored '1', '0' or '' (role default)
     * @return bool
     */
    public static function enabledFor(string $role, string $stored): bool
    {
        if ($role === 'wan') {
            return false;
        }
        return $stored === '' ? $role === 'lan' : $stored === '1';
    }

    /**
     * Why an interface counts as WAN for device detection (never on WAN): WAN role, SD-WAN member, or member of an
     * interface zone with a WAN role member.
     * @param string $ifkey interface identifier ('' for a new interface: role only)
     * @param string $role role the interface has (or is about to get)
     * @param array $roles ifkey => role of all interfaces, for the zone check
     * @return string|null reason, null when it is not a WAN interface
     */
    public static function wanReason(string $ifkey, string $role, array $roles): ?string
    {
        if ($role === 'wan') {
            return gettext('The interface has the WAN role.');
        } elseif ($ifkey === '') {
            return null;
        }
        $sdwan = Zones::sdwanMembers();
        if (isset($sdwan[$ifkey])) {
            return sprintf(gettext('The interface is a member of SD-WAN zone %s.'), $sdwan[$ifkey]);
        }
        foreach (Zones::all() as $zone) {
            if (!in_array($ifkey, $zone['members'], true)) {
                continue;
            }
            foreach ($zone['members'] as $member) {
                if (($roles[$member] ?? '') === 'wan') {
                    return sprintf(gettext('The interface is a member of zone %s, which has WAN interfaces.'), $zone['name']);
                }
            }
        }
        return null;
    }

    /**
     * @return array ifkey => role of every interface with metadata
     */
    public static function roles(): array
    {
        $roles = [];
        foreach ((new InterfaceMeta())->interface->iterateItems() as $node) {
            $roles[(string)$node->ifkey] = (string)$node->role;
        }
        return $roles;
    }

    /**
     * @return array ifkey => bool, for every assigned interface
     */
    public static function detectionMap(): array
    {
        $meta = [];
        foreach ((new InterfaceMeta())->interface->iterateItems() as $node) {
            $meta[(string)$node->ifkey] = [(string)$node->role, (string)$node->device_detection];
        }
        $roles = array_map(fn($entry) => $entry[0], $meta);
        $result = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $ifcfg) {
            [$role, $stored] = $meta[$ifkey] ?? ['undefined', ''];
            /* loopbacks have no neighbours to detect */
            $result[$ifkey] = !preg_match('/^lo[0-9]+$/', (string)$ifcfg->if) && self::enabledFor($role, $stored) &&
                self::wanReason($ifkey, $role, $roles) === null;
        }
        return $result;
    }

    private static function ts(string $value): int
    {
        $t = strtotime($value);
        return $t === false ? 0 : $t;
    }

    /**
     * @param string $ifkey only this interface ('' all with detection)
     * @param bool $ignoreDetection list interfaces without device detection as well (still not WAN)
     * @return array [{mac, vendor, interface, if_descr, hostname, device, reserved, ipv4: [], ipv6: [],
     *                 addresses: [newest first, within the history window], address (preferred IPv4, else newest),
     *                 current: [addresses in the live ARP / NDP table or leased now], previous: [{address, last_seen}],
     *                 address_info: [{address, family, current, state, kind, first_seen, last_seen}],
     *                 online, last_seen, first_seen, lease: {address, expire} | null, leases6: [],
     *                 os, os_version, os_family, os_icon, device_type, type_label, confidence, names}]
     */
    public static function devices(string $ifkey = '', bool $ignoreDetection = false): array
    {
        $backend = new Backend();
        $now = time();
        $window = self::historyWindow();
        $cfg = Config::getInstance()->object();

        $ifmap = [];
        foreach ($cfg->interfaces->children() as $key => $ifcfg) {
            $ifmap[(string)$ifcfg->if] = ['key' => $key, 'descr' => (string)$ifcfg->descr ?: strtoupper($key)];
        }
        $detection = self::detectionMap();
        $roles = [];
        foreach ((new InterfaceMeta())->interface->iterateItems() as $node) {
            $roles[(string)$node->ifkey] = (string)$node->role;
        }
        $wanted = function (string $key) use ($ifkey, $detection, $roles, $ignoreDetection) {
            if ($key === '' || ($ifkey !== '' && $key !== $ifkey)) {
                return false;
            }
            return $ignoreDetection ? ($roles[$key] ?? '') !== 'wan' : !empty($detection[$key]);
        };

        /* the firewall's own interfaces */
        $own = [];
        foreach (json_decode($backend->configdRun('interface list ifconfig'), true) ?? [] as $info) {
            foreach (['macaddr', 'macaddr_hw'] as $field) {
                $mac = strtolower((string)($info[$field] ?? ''));
                if ($mac !== '' && $mac !== '00:00:00:00:00:00') {
                    $own[$mac] = true;
                }
            }
        }

        /* known devices (Network > Devices / DHCP reservations) by MAC */
        $known = [];
        foreach ((new Devices())->devices->device->iterateItems() as $device) {
            $mac = strtolower((string)$device->mac);
            if ($mac !== '') {
                $known[$mac] = [
                    'name' => (string)$device->name,
                    'uuid' => (string)$device->getAttribute('uuid'),
                    'reserved' => DhcpSync::isReservation($device) ? (string)$device->ipv4 : '',
                    /* DHCPv6 reservation: full address or a host part (::1618) on the interface prefix */
                    'reserved6' => DhcpSync::isReservation($device) ? strtolower((string)$device->ipv6) : '',
                    'duid' => strtolower((string)$device->duid),
                    'alias' => DhcpSync::isReservation($device) ? Devices::aliasName((string)$device->name) : '',
                ];
            }
        }

        $byDuid = [];
        foreach ($known as $kmac => $k) {
            if ($k['duid'] !== '') {
                $byDuid[$k['duid']] = $kmac;
            }
        }

        $devices = [];
        $touch = function (string $mac, array $if, string $vendor) use (&$devices) {
            if (!isset($devices[$mac])) {
                $devices[$mac] = [
                    'mac' => $mac, 'vendor' => $vendor, 'interface' => $if['key'], 'if_descr' => $if['descr'],
                    'hostname' => '', 'seen' => [], 'firsts' => [], 'first' => PHP_INT_MAX, 'last' => 0, 'lease' => null,
                    'leases6' => [], 'live' => [],
                ];
            } elseif ($devices[$mac]['vendor'] === '' && $vendor !== '') {
                $devices[$mac]['vendor'] = $vendor;
            }
        };
        $usable = fn(string $address) => $address !== '' && !Util::isLinkLocal($address) &&
            !str_starts_with($address, '169.254.');

        /* rows: [ifname, mac, address, vendor, first seen, last seen] */
        $rows = json_decode($backend->configdRun('hostwatch dump_full'), true)['rows'] ?? [];
        foreach ($rows as $row) {
            $if = $ifmap[$row[0] ?? ''] ?? null;
            $mac = strtolower((string)($row[1] ?? ''));
            $address = (string)($row[2] ?? '');
            $last = self::ts((string)($row[5] ?? ''));
            if ($if === null || !$wanted($if['key']) || $mac === '' || isset($own[$mac]) || !$usable($address) || $now - $last > $window) {
                continue;
            }
            $first = self::ts((string)($row[4] ?? '')) ?: $last;
            $touch($mac, $if, (string)($row[3] ?? ''));
            $devices[$mac]['seen'][$address] = max($devices[$mac]['seen'][$address] ?? 0, $last);
            $devices[$mac]['firsts'][$address] = min($devices[$mac]['firsts'][$address] ?? PHP_INT_MAX, $first);
            $devices[$mac]['first'] = min($devices[$mac]['first'], $first);
            $devices[$mac]['last'] = max($devices[$mac]['last'], $last);
        }

        /* live ARP / NDP entries: current addresses (host discovery may lag behind) */
        foreach (self::neighbours() as $address => $n) {
            $if = $ifmap[$n['intf']] ?? null;
            $mac = strtolower($n['mac']);
            if ($if === null || !$wanted($if['key']) || isset($own[$mac]) || $n['state'] === 'permanent' || !$usable((string)$address)) {
                continue;
            }
            $touch($mac, $if, '');
            $devices[$mac]['live'][$address] = $n['state'];
            if (in_array($n['state'], ['reachable', 'delay', 'probe'], true) && strpos((string)$address, ':') !== false) {
                /* NDP confirmed it recently */
                $devices[$mac]['seen'][$address] = max($devices[$mac]['seen'][$address] ?? 0, $now);
                $devices[$mac]['last'] = max($devices[$mac]['last'], $now);
            } elseif ($n['age'] !== null && strpos((string)$address, ':') === false) {
                /* ARP: confirmed (age) seconds ago */
                $devices[$mac]['seen'][$address] = max($devices[$mac]['seen'][$address] ?? 0, $now - $n['age']);
                $devices[$mac]['last'] = max($devices[$mac]['last'], $now - $n['age']);
            } else {
                $devices[$mac]['seen'][$address] = $devices[$mac]['seen'][$address] ?? $now;
            }
            $devices[$mac]['firsts'][$address] = $devices[$mac]['firsts'][$address] ?? $now;
            $devices[$mac]['first'] = min($devices[$mac]['first'], $devices[$mac]['firsts'][$address]);
        }

        /* active DHCP leases: host name and the leased address, also for clients host discovery missed */
        $leases = json_decode($backend->configdRun('dnsmasq list leases'), true)['records'] ?? [];
        foreach ($leases as $lease) {
            $if = $ifmap[$lease['if'] ?? ''] ?? null;
            $mac = strtolower((string)($lease['hwaddr'] ?? ''));
            $address = (string)($lease['address'] ?? '');
            if ($mac === '' && Util::isIpv6Address($address)) {
                /* DHCPv6 leases often carry no MAC (DUID types 2 and 4): find the device by its reserved DUID */
                $mac = $byDuid[strtolower((string)($lease['client_id'] ?? ''))] ?? '';
            }
            $expire = (int)($lease['expire'] ?? 0);
            if ($if === null || !$wanted($if['key']) || $mac === '' || isset($own[$mac]) || ($expire > 0 && $expire < $now)) {
                continue;
            }
            $touch($mac, $if, '');
            $hostname = (string)($lease['hostname'] ?? '');
            if ($hostname !== '' && $hostname !== '*') {
                $devices[$mac]['hostname'] = $hostname;
            }
            $devices[$mac]['seen'][$address] = $devices[$mac]['seen'][$address] ?? 0;
            if (Util::isIpv4Address($address)) {
                $devices[$mac]['lease'] = ['address' => $address, 'expire' => $expire];
            } elseif (Util::isIpv6Address($address) && ($lease['client_id'] ?? '*') !== '*') {
                /* DHCPv6: the client id is the DUID, the reliable key for a DHCPv6 reservation */
                $devices[$mac]['leases6'][] = [
                    'address' => $address,
                    'duid' => strtolower((string)$lease['client_id']),
                    'iaid' => (string)($lease['iaid'] ?? ''),
                    'expire' => $expire,
                ];
            }
        }

        $detected = self::detections();
        $forgotten = self::forgotten();
        $result = [];
        foreach ($devices as $mac => $dev) {
            if (isset($forgotten[$mac])) {
                /* deleted: hidden until seen again, then only what was seen since */
                $since = (float)$forgotten[$mac];
                $observed = (int)($detected[$mac]['seen'] ?? 0);
                if ($dev['last'] <= $since && $observed <= $since) {
                    continue;
                }
                $leased = array_merge([$dev['lease']['address'] ?? ''], array_column($dev['leases6'], 'address'));
                foreach ($dev['seen'] as $a => $last) {
                    if ($last <= $since && !in_array((string)$a, $leased, true) && !isset($dev['live'][$a])) {
                        unset($dev['seen'][$a]);
                    }
                }
                foreach ($dev['firsts'] as $a => $first) {
                    $dev['firsts'][$a] = max($first, (int)ceil($since));
                }
                $dev['first'] = max($dev['first'] === PHP_INT_MAX ? 0 : $dev['first'], (int)ceil($since));
            }
            arsort($dev['seen']);
            $addresses = array_keys($dev['seen']);
            $ipv4 = array_values(array_filter($addresses, fn($a) => Util::isIpv4Address($a)));
            $ipv6 = array_values(array_filter($addresses, fn($a) => Util::isIpv6Address($a)));
            $preferred = $dev['lease']['address'] ?? ($ipv4[0] ?? ($addresses[0] ?? ''));
            $leased6 = array_column($dev['leases6'], 'address');
            $reserved = $known[$mac]['reserved'] ?? '';
            $reserved6 = $known[$mac]['reserved6'] ?? '';

            /* random interface identifiers per /64: the longest known one is the stable (privacy) address */
            $stable = [];
            $eui = self::eui64($mac);
            foreach ($ipv6 as $a) {
                [$prefix, $iid] = self::splitV6($a);
                if ($iid !== $eui && !in_array($a, $leased6, true) && substr_count($iid, ':') === 3 && !preg_match('/^0:0:0:/', $iid)) {
                    if (!isset($stable[$prefix]) || ($dev['firsts'][$a] ?? PHP_INT_MAX) < ($dev['firsts'][$stable[$prefix]] ?? PHP_INT_MAX)) {
                        $stable[$prefix] = $a;
                    }
                }
            }
            $info = [];
            $current = [];
            $previous = [];
            foreach ($addresses as $a) {
                $v6 = Util::isIpv6Address($a);
                $state = $dev['live'][$a] ?? '';
                $leased = (!$v6 && ($dev['lease']['address'] ?? '') === $a) || ($v6 && in_array($a, $leased6, true));
                if ($a === $reserved || ($v6 && $reserved6 !== '' && self::matchesReservation6($a, $reserved6))) {
                    $kind = 'reserved';
                } elseif ($leased) {
                    $kind = $v6 ? 'dhcpv6' : 'dhcp';
                } elseif (!$v6) {
                    $kind = 'static';
                } else {
                    [$prefix, $iid] = self::splitV6($a);
                    if ($iid === $eui) {
                        $kind = 'eui64';
                    } elseif (preg_match('/^0:0:0:/', $iid)) {
                        $kind = 'static';
                    } else {
                        $kind = ($stable[$prefix] ?? '') === $a ? 'slaac' : 'temporary';
                    }
                }
                $isCurrent = $state !== '' || $leased;
                $last = $dev['seen'][$a];
                $info[] = [
                    'address' => $a,
                    'family' => $v6 ? 'inet6' : 'inet',
                    'current' => $isCurrent,
                    'state' => $state !== '' ? $state : ($leased ? 'lease' : ''),
                    'kind' => $kind,
                    'first_seen' => ($dev['firsts'][$a] ?? 0) > 0 && $dev['firsts'][$a] < PHP_INT_MAX ? gmdate('Y-m-d\TH:i:s\Z', $dev['firsts'][$a]) : '',
                    'last_seen' => $last > 0 ? gmdate('Y-m-d\TH:i:s\Z', $last) : '',
                ];
                if ($isCurrent) {
                    $current[] = $a;
                } else {
                    $previous[] = ['address' => $a, 'last_seen' => $last > 0 ? gmdate('Y-m-d\TH:i:s\Z', $last) : ''];
                }
            }
            /* IPv4 first, then IPv6 */
            usort($current, fn($x, $y) => (int)Util::isIpv6Address($x) <=> (int)Util::isIpv6Address($y));
            $reachable = !empty(array_filter($dev['live'], fn($s, $a) => strpos((string)$a, ':') !== false &&
                in_array($s, ['reachable', 'delay', 'probe'], true), ARRAY_FILTER_USE_BOTH));
            $det = $detected[$mac] ?? [];
            /* packets the passive detection saw from the device (LLDP every 30 s, DHCP, announcements) */
            $observed = (int)($det['seen'] ?? 0);
            if ($observed > $dev['last'] && $observed <= $now) {
                $dev['last'] = $observed;
            }
            $result[] = [
                'mac' => $mac,
                'vendor' => $dev['vendor'],
                'interface' => $dev['interface'],
                'if_descr' => $dev['if_descr'],
                'hostname' => $dev['hostname'],
                'device' => $known[$mac]['name'] ?? '',
                'device_uuid' => $known[$mac]['uuid'] ?? '',
                'reserved' => $reserved,
                'alias' => $known[$mac]['alias'] ?? '',
                'address' => $preferred,
                'addresses' => $addresses,
                'current' => $current,
                'previous' => $previous,
                'address_info' => $info,
                'ipv4' => $ipv4,
                'ipv6' => $ipv6,
                'lease' => $dev['lease'],
                'leases6' => $dev['leases6'],
                'online' => $reachable || ($dev['last'] > 0 && $now - $dev['last'] < self::ONLINE_AGE),
                'last_seen' => $dev['last'] > 0 ? gmdate('Y-m-d\TH:i:s\Z', $dev['last']) : '',
                'first_seen' => $dev['first'] < PHP_INT_MAX ? gmdate('Y-m-d\TH:i:s\Z', $dev['first']) : '',
                'os' => (string)($det['os'] ?? ''),
                'os_version' => (string)($det['version'] ?? ''),
                'os_family' => (string)($det['family'] ?? ''),
                'os_icon' => (string)($det['icon'] ?? ''),
                'device_type' => (string)($det['device_type'] ?? ''),
                'type_label' => (string)($det['type_label'] ?? ''),
                'confidence' => (int)($det['confidence'] ?? 0),
                'names' => array_values(array_map(fn($n) => (string)($n['name'] ?? ''), $det['names'] ?? [])),
            ];
        }
        usort($result, fn($a, $b) => strcmp($b['last_seen'], $a['last_seen']));
        return $result;
    }
}
