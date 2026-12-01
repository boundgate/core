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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\PolicyNet\Devices;

/**
 * DHCPv4 / DHCPv6 leases of dnsmasq (DHCP monitor), reserve and revoke
 * @package OPNsense\PolicyNet
 */
class LeasesController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['pools'];

    /* Reserve creates a device (Network > Devices), Revoke ends a lease of the Network DHCP server: a writable
       DHCP monitor (Dashboard) is not enough, both need Network Read-Write */
    public static $ospWriteAlso = ['reserve' => 'network', 'revoke' => 'network'];

    /**
     * @return array [device => ['key' => lan, 'descr' => LAN]]
     */
    private function interfaceMap(): array
    {
        $ifmap = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $ifcfg) {
            $ifmap[(string)$ifcfg->if] = ['key' => $key, 'descr' => (string)$ifcfg->descr ?: strtoupper($key)];
        }
        return $ifmap;
    }

    /**
     * DHCP monitor: the DHCPv4 and DHCPv6 leases of dnsmasq only (the reference firewall's DHCP monitor); detected
     * devices without a lease are on the Asset Identity Center page (DeviceDiscovery).
     * Status: leased, reserved (a reservation gives this client this address) or expired.
     */
    public function searchAction()
    {
        $leases = json_decode((new Backend())->configdRun('dnsmasq list leases'), true)['records'] ?? [];
        $ifmap = $this->interfaceMap();
        $now = time();

        /* reservations: IPv4 by MAC, IPv6 by DUID or MAC (host parts compare by their last 64 bits) */
        $v4 = [];
        $v6 = [];
        foreach ((new Devices())->devices->device->iterateItems() as $device) {
            $name = (string)$device->name;
            $mac = strtolower((string)$device->mac);
            $duid = strtolower((string)$device->duid);
            if ($mac !== '' && !$device->ipv4->isEmpty()) {
                $v4[$mac] = [(string)$device->ipv4, $name];
            }
            if (!$device->ipv6->isEmpty()) {
                foreach (array_filter([$duid, $mac]) as $id) {
                    $v6[$id] = [(string)$device->ipv6, $name];
                }
            }
            foreach (array_filter([$duid, $mac]) as $id) {
                $v4[$id] ??= ['', $name];
                $v6[$id] ??= ['', $name];
            }
        }
        $sameHost = function (string $address, string $reserved): bool {
            if ($reserved === '' || !Util::isIpv6Address($reserved)) {
                return false;
            }
            $a = inet_pton($address);
            $r = inet_pton($reserved);
            return str_starts_with($reserved, '::') ? substr($a, 8) === substr($r, 8) : $a === $r;
        };

        $records = [];
        foreach ($leases as $lease) {
            $address = (string)($lease['address'] ?? '');
            $mac = strtolower((string)($lease['hwaddr'] ?? ''));
            $clientId = strtolower((string)($lease['client_id'] ?? ''));
            $isV6 = str_contains($address, ':');
            $duid = $isV6 && $clientId !== '*' ? $clientId : '';
            $expire = (int)($lease['expire'] ?? 0);
            if ($isV6) {
                $res = $v6[$duid] ?? $v6[$mac] ?? null;
                $reserved = $res !== null && $sameHost($address, $res[0]);
            } else {
                $res = $v4[$mac] ?? null;
                $reserved = $res !== null && $res[0] === $address;
            }
            $records[] = [
                'family' => $isV6 ? 'IPv6' : 'IPv4',
                'source' => $isV6 ? 'DHCPv6' : 'DHCPv4',
                'interface' => $ifmap[$lease['if'] ?? '']['key'] ?? '',
                'if_descr' => $ifmap[$lease['if'] ?? '']['descr'] ?? '',
                'address' => $address,
                'mac' => $mac,
                'duid' => $duid,
                'iaid' => (string)($lease['iaid'] ?? ''),
                'hostname' => ($lease['hostname'] ?? '*') == '*' ? '' : (string)$lease['hostname'],
                'status' => $expire > 0 && $expire < $now ? 'expired' : ($reserved ? 'reserved' : 'leased'),
                'expire' => empty($expire) ? gettext('never') : date('Y-m-d H:i:s', $expire),
                'expire_ts' => $expire,
                'device' => $res[1] ?? '',
            ];
        }
        $interface = (string)$this->request->get('interface', 'string', '');
        return $this->searchRecordsetBase($records, null, 'address', function ($record) use ($interface) {
            return $interface === '' || $record['interface'] === $interface;
        });
    }

    /**
     * @param string $addr packed address (inet_pton)
     * @param int $bits leading bits to clear (constructor ranges: the prefix length, the rest is the host part)
     * @return string packed address with the first $bits bits zeroed
     */
    private static function hostPart(string $addr, int $bits): string
    {
        for ($i = 0; $i < strlen($addr) && $bits > 0; $i++, $bits -= 8) {
            $addr[$i] = chr($bits >= 8 ? 0 : ord($addr[$i]) & (0xff >> $bits));
        }
        return $addr;
    }

    /**
     * Exact number of addresses from $start to $end (packed, same length), without GMP / BCMath (not installed):
     * byte-wise subtraction plus one, then converted to a decimal string by repeated division.
     * @return array [decimal string, float]
     */
    private static function span(string $start, string $end): array
    {
        $bytes = [];
        $borrow = 0;
        for ($i = strlen($end) - 1; $i >= 0; $i--) {
            $d = ord($end[$i]) - ord($start[$i]) - $borrow;
            $borrow = $d < 0 ? 1 : 0;
            array_unshift($bytes, $d < 0 ? $d + 256 : $d);
        }
        if ($borrow) {
            return ['0', 0.0];
        }
        for ($i = count($bytes) - 1, $carry = 1; $i >= 0 && $carry; $i--) {
            $bytes[$i] += 1;
            $carry = $bytes[$i] > 255 ? 1 : 0;
            $bytes[$i] &= 0xff;
        }
        if ($carry) {
            array_unshift($bytes, 1);
        }
        $float = 0.0;
        foreach ($bytes as $b) {
            $float = $float * 256 + $b;
        }
        return [self::toDecimal($bytes), $float];
    }

    /**
     * @param array $bytes big-endian byte values
     * @return string decimal representation
     */
    private static function toDecimal(array $bytes): string
    {
        $digits = '';
        while (count($bytes) && max($bytes) > 0) {
            $rem = 0;
            foreach ($bytes as $i => $b) {
                $cur = $rem * 256 + $b;
                $bytes[$i] = intdiv($cur, 10);
                $rem = $cur % 10;
            }
            $digits = $rem . $digits;
        }
        return $digits === '' ? '0' : $digits;
    }

    /**
     * @return string sum of two non-negative decimal strings
     */
    private static function addDecimal(string $a, string $b): string
    {
        $result = '';
        $carry = 0;
        for ($i = strlen($a) - 1, $j = strlen($b) - 1; $i >= 0 || $j >= 0 || $carry; $i--, $j--) {
            $s = ($i >= 0 ? (int)$a[$i] : 0) + ($j >= 0 ? (int)$b[$j] : 0) + $carry;
            $result = ($s % 10) . $result;
            $carry = intdiv($s, 10);
        }
        return ltrim($result, '0') ?: '0';
    }

    /**
     * Pool usage per interface with a DHCP server of this firewall (DHCP monitor rings), from the dnsmasq ranges
     * actually served (several ranges per interface and family are summed) and its lease file.
     * Used = distinct addresses inside a range that have an active lease (not expired) or are reserved for a
     * device: a reservation inside the range keeps that address out of the pool even while the device is offline,
     * one outside the range does not consume the pool. DHCPv6 ranges of dnsmasq are host parts on the interface
     * prefix (constructor), leases and host part reservations compare by the bits after the prefix length.
     * Per family: state pool | off | slaac | stateless | relay; size as exact decimal string (IPv6 ranges can be
     * far beyond 2^53) plus used, reserved (reservations of the interface), reserved_in_pool, percent, ranges.
     * @return array ['interfaces' => [['interface', 'name', 'alias', 'v4' => [...], 'v6' => [...]], ...]]
     */
    public function poolsAction()
    {
        $cfg = Config::getInstance()->object();
        $now = time();
        $names = (new \OPNsense\PolicyNet\InterfaceInventory())->names();
        $ifmap = $this->interfaceMap();

        /* families per interface: ranges served by dnsmasq, or why there is none (scope settings) */
        $pools = [];
        $blank = ['state' => 'off', 'ranges' => []];
        if ((string)($cfg->dnsmasq->enable ?? '') === '1') {
            foreach ($cfg->xpath('/*/dnsmasq/dhcp_ranges') ?: [] as $range) {
                $ifkey = (string)$range->interface;
                $start = trim((string)$range->start_addr);
                $end = trim((string)$range->end_addr);
                if ($ifkey === '') {
                    continue;
                }
                $pools[$ifkey] ??= ['v4' => $blank, 'v6' => $blank];
                $v6 = str_contains($start, ':') || (string)$range->constructor !== '';
                $fam = $v6 ? 'v6' : 'v4';
                $modes = preg_split('/[\s,]+/', (string)$range->ra_mode, -1, PREG_SPLIT_NO_EMPTY);
                $ps = @inet_pton($start);
                $pe = @inet_pton($end === '' ? $start : $end);
                $noPool = $v6 && ($end === '' || in_array('ra-only', $modes) || in_array('ra-stateless', $modes));
                if ($noPool || $ps === false || $pe === false || strlen($ps) !== strlen($pe)) {
                    if ($v6 && $pools[$ifkey]['v6']['state'] !== 'pool') {
                        $pools[$ifkey]['v6']['state'] = in_array('ra-stateless', $modes) ? 'stateless' : 'slaac';
                    }
                    continue;
                }
                $plen = (string)$range->constructor !== '' ? (int)((string)$range->prefix_len ?: 64) : 0;
                $pools[$ifkey][$fam]['state'] = 'pool';
                $pools[$ifkey][$fam]['ranges'][] = [
                    'start' => self::hostPart($ps, $plen), 'end' => self::hostPart($pe, $plen), 'plen' => $plen,
                    'text' => $plen ? sprintf('%s - %s (/%d)', $start, $end, $plen) : "$start - $end",
                ];
            }
        }
        /* relayed families: no local pool */
        foreach ((new \OPNsense\PolicyNet\NetServices())->dhcp->scope->iterateItems() as $scope) {
            $ifkey = (string)$scope->interface;
            if (!isset($pools[$ifkey])) {
                continue;
            }
            if (!$scope->v4_enabled->isEmpty() && (string)$scope->v4_role === 'relay' && $pools[$ifkey]['v4']['state'] !== 'pool') {
                $pools[$ifkey]['v4']['state'] = 'relay';
            }
            if ((string)$scope->v6_mode === 'managed' && (string)$scope->v6_role === 'relay' && $pools[$ifkey]['v6']['state'] !== 'pool') {
                $pools[$ifkey]['v6']['state'] = 'relay';
            }
        }

        /* key of the address inside a range of the interface (host part for constructor ranges), null outside */
        $inRange = function (string $ifkey, string $fam, string $packed, bool $hostOnly = false) use (&$pools): ?string {
            foreach ($pools[$ifkey][$fam]['ranges'] ?? [] as $r) {
                if (strlen($packed) !== strlen($r['start']) || ($hostOnly && $r['plen'] === 0)) {
                    continue;   /* a host part (::50) only matches ranges on the interface prefix */
                }
                $key = self::hostPart($packed, $r['plen']);
                if (strcmp($key, $r['start']) >= 0 && strcmp($key, $r['end']) <= 0) {
                    return $r['plen'] . '/' . $key;
                }
            }
            return null;
        };
        $used = [];

        /* active leases inside a range */
        $leases = json_decode((new Backend())->configdRun('dnsmasq list leases'), true)['records'] ?? [];
        foreach ($leases as $lease) {
            $ifkey = $ifmap[$lease['if'] ?? '']['key'] ?? '';
            $expire = (int)($lease['expire'] ?? 0);
            $packed = @inet_pton((string)($lease['address'] ?? ''));
            if ($ifkey === '' || !isset($pools[$ifkey]) || $packed === false || ($expire > 0 && $expire < $now)) {
                continue;
            }
            $fam = strlen($packed) === 16 ? 'v6' : 'v4';
            $key = $inRange($ifkey, $fam, $packed);
            if ($key !== null) {
                $used[$ifkey][$fam][$key] = true;
            }
        }

        /* reservations: the device's interface, or (none set) the interface whose subnet / range holds it */
        $reserved = [];
        $subnet4 = [];
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if (Util::isIpv4Address((string)$node->ipaddr) && is_numeric((string)$node->subnet)) {
                $subnet4[$ifkey] = (string)$node->ipaddr . '/' . (string)$node->subnet;
            }
        }
        foreach ((new Devices())->devices->device->iterateItems() as $device) {
            if ((string)$device->dhcp_action === 'block') {
                continue;
            }
            $want = (string)$device->interface;
            $addrs = [];
            if (!$device->mac->isEmpty() && Util::isIpv4Address((string)$device->ipv4)) {
                $addrs['v4'] = (string)$device->ipv4;
            }
            $ipv6 = (string)$device->ipv6;
            if ($ipv6 !== '' && Util::isIpv6Address($ipv6)) {
                $addrs['v6'] = $ipv6;
            }
            foreach ($addrs as $fam => $addr) {
                $packed = inet_pton($addr);
                $hostOnly = $fam === 'v6' && str_starts_with($addr, '::');
                foreach (array_keys($pools) as $ifkey) {
                    if ($pools[$ifkey][$fam]['state'] !== 'pool') {
                        continue;
                    }
                    $key = $inRange($ifkey, $fam, $packed, $hostOnly);
                    $mine = $want !== '' ? $want === $ifkey : ($key !== null ||
                        ($fam === 'v4' && isset($subnet4[$ifkey]) && Util::isIPInCIDR($addr, $subnet4[$ifkey])));
                    if (!$mine) {
                        continue;
                    }
                    $reserved[$ifkey][$fam]['all'] = ($reserved[$ifkey][$fam]['all'] ?? 0) + 1;
                    if ($key !== null) {
                        $reserved[$ifkey][$fam]['in'] = ($reserved[$ifkey][$fam]['in'] ?? 0) + 1;
                        $used[$ifkey][$fam][$key] = true;
                    }
                }
            }
        }

        $result = [];
        foreach ($pools as $ifkey => $families) {
            if ($families['v4']['state'] !== 'pool' && $families['v6']['state'] !== 'pool') {
                continue;
            }
            $entry = [
                'interface' => $ifkey,
                'name' => $names[$ifkey]['name'] ?? $ifkey,
                'alias' => $names[$ifkey]['alias'] ?? strtoupper($ifkey),
            ];
            foreach ($families as $fam => $pool) {
                $size = '0';
                $sizeF = 0.0;
                foreach ($pool['ranges'] as $r) {
                    [$dec, $flt] = self::span($r['start'], $r['end']);
                    $size = self::addDecimal($size, $dec);
                    $sizeF += $flt;
                }
                $count = count($used[$ifkey][$fam] ?? []);
                $entry[$fam] = [
                    'state' => $pool['state'],
                    'size' => $size,
                    'used' => $count,
                    'percent' => $sizeF > 0 ? min(100, 100 * $count / $sizeF) : 0,
                    'reserved' => $reserved[$ifkey][$fam]['all'] ?? 0,
                    'reserved_in_pool' => $reserved[$ifkey][$fam]['in'] ?? 0,
                    'ranges' => array_column($pool['ranges'], 'text'),
                ];
            }
            $result[] = $entry;
        }
        usort($result, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        return ['interfaces' => $result];
    }

    /**
     * Revoke (release) a lease: dnsmasq forgets it (restarted for a moment), the client keeps the address until
     * it renews and then gets a new one.
     * @return array ['status' => ok|failed]
     */
    public function revokeAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $address = trim((string)$this->request->getPost('address', 'string', ''));
        if (!Util::isIpAddress($address)) {
            return ['status' => 'failed', 'status_msg' => gettext('Invalid address.')];
        }
        $result = json_decode((string)(new Backend())->configdpRun('policy_net dhcp revoke', [$address]), true);
        return is_array($result) ? $result : ['status' => 'failed'];
    }

    /**
     * Device name from a host name or MAC address, unique among the existing devices
     */
    private static function deviceName(string $hostname, string $mac, array $used): string
    {
        $name = trim(preg_replace('/[^A-Za-z0-9_\-]+/', '-', explode('.', $hostname)[0]), '-_');
        if ($name === '' || !ctype_alpha($name[0])) {
            $name = 'dev-' . substr(str_replace(':', '', $mac) ?: md5($hostname), -6);
        }
        $name = substr($name, 0, 24);
        $candidate = $name;
        for ($idx = 2; in_array(strtolower($candidate), $used, true); $idx++) {
            $candidate = "$name-$idx";
        }
        return $candidate;
    }

    /**
     * Create a device from a lease or neighbor, or add the address to the device owning the MAC / DUID
     * @return array ['status' => ok|failed, 'uuid' => device uuid]
     */
    public function reserveAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();

        $mac = strtolower(trim($this->request->getPost('mac', 'string', '')));
        $duid = strtolower(trim($this->request->getPost('duid', 'string', '')));
        $address = trim($this->request->getPost('address', 'string', ''));
        $hostname = trim($this->request->getPost('hostname', 'string', ''));
        $interface = trim($this->request->getPost('interface', 'string', ''));
        $is_lease = str_starts_with($this->request->getPost('source', 'string', ''), 'DHCP');
        if ($mac === '' && $duid === '') {
            return ['status' => 'failed', 'status_msg' => gettext('A MAC address or DUID is required.')];
        }

        $values = ['mac' => $mac, 'duid' => $duid];
        if (Util::isIpv4Address($address)) {
            $values['ipv4'] = $address;
        } elseif (Util::isIpv6Address($address) && $is_lease) {
            /* keep the host part (last 64 bits), so the reservation follows prefix changes */
            $values['ipv6'] = inet_ntop(str_repeat("\0", 8) . substr(inet_pton($address), 8));
        }

        Config::getInstance()->lock();
        $mdl = new Devices();
        $node = null;
        $used = [];
        $used_dns = [];
        foreach ($mdl->devices->device->iterateItems() as $device) {
            $used[] = strtolower((string)$device->name);
            $used_dns[] = strtolower((string)$device->dns_name);
            if (
                ($mac !== '' && strtolower((string)$device->mac) === $mac) ||
                ($duid !== '' && strtolower((string)$device->duid) === $duid)
            ) {
                $node = $device;
            }
        }

        if ($node === null) {
            $node = $mdl->devices->device->Add();
            $label = strtolower(trim(preg_replace('/[^A-Za-z0-9\-]+/', '-', explode('.', $hostname)[0]), '-'));
            $values['name'] = self::deviceName($hostname, $mac, $used);
            $values['dns_name'] = in_array($label, $used_dns, true) ? '' : rtrim(substr($label, 0, 63), '-');
            $values['address_object'] = '1';
            $interfaces = Config::getInstance()->object()->interfaces;
            $values['interface'] = $interface !== '' && isset($interfaces->$interface) ? $interface : '';
        } else {
            /* only fill in what the existing device does not have yet */
            foreach (array_keys($values) as $field) {
                if (!$node->$field->isEmpty()) {
                    unset($values[$field]);
                }
            }
        }
        $node->setNodes($values);

        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            $errors[] = $msg->getMessage();
        }
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['status' => 'failed', 'status_msg' => implode("\n", array_unique($errors))];
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();

        return ['status' => 'ok', 'uuid' => $node->getAttributes()['uuid']];
    }
}
