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

namespace OPNsense\PolicyDiag;

use OPNsense\Core\Config;

/**
 * What the diagnostics need to know about the running system, read once per request: assigned interfaces (key,
 * device, display name "port1 (LAN)"), interface addresses, SD-WAN zones / members with the prober's per member
 * routing tables, kernel route lookups.
 */
class Environment
{
    /** prober configuration: member uuids, sorted, get routing table 1..n (policy_sdwand.py sync_fibs()) */
    const SDWAN_CONF = '/var/run/policy_sdwan.conf.json';

    /** @var array interface key => device (enabled, assigned, no loopback) */
    public $devices = [];

    /** @var array interface key => ['name' => port1, 'alias' => LAN, 'device'] */
    public $names = [];

    /** @var array "sdwan:<zone name>" => member interface keys */
    public $zoneMembers = [];

    /** @var array zone uuid => name */
    public $zones = [];

    /** @var array member uuid => Members::resolve() entry */
    public $members = [];

    /** @var bool SD-WAN module present */
    public $sdwan = false;

    /** @var array|null interface addresses (legacy_interfaces_details()) */
    private $details = null;

    public function __construct()
    {
        foreach (Config::getInstance()->object()->interfaces->children() as $ifkey => $node) {
            if ($ifkey != 'lo0' && !empty((string)$node->if) && !empty((string)$node->enable)) {
                $this->devices[$ifkey] = (string)$node->if;
            }
        }
        $names = [];
        if (class_exists('\OPNsense\PolicyNet\InterfaceInventory')) {
            try {
                $names = (new \OPNsense\PolicyNet\InterfaceInventory())->names();
            } catch (\Throwable $e) {
                $names = [];
            }
        }
        foreach ($this->devices as $ifkey => $device) {
            $descr = (string)(Config::getInstance()->object()->interfaces->$ifkey->descr ?? '');
            $this->names[$ifkey] = [
                'name' => $names[$ifkey]['name'] ?? $device,
                'alias' => $names[$ifkey]['alias'] ?? ($descr !== '' ? $descr : strtoupper($ifkey)),
                'device' => $device,
            ];
        }
        if (class_exists('\OPNsense\PolicySdwan\PolicySdwan')) {
            try {
                $mdl = new \OPNsense\PolicySdwan\PolicySdwan();
                $this->sdwan = !empty((string)$mdl->general->enabled);
                $this->zones = $mdl->zoneNames();
                $this->members = \OPNsense\PolicySdwan\Members::resolve($mdl);
                foreach ($this->zones as $uuid => $name) {
                    $key = \OPNsense\PolicySdwan\PolicySdwan::ZONE_PREFIX . $name;
                    $this->zoneMembers[$key] = [];
                    foreach ($this->members as $member) {
                        if ($member['zone'] === $uuid && !empty($member['enabled'])) {
                            $this->zoneMembers[$key][] = $member['interface'];
                        }
                    }
                }
            } catch (\Throwable $e) {
                $this->members = [];
            }
        }
    }

    /**
     * @param string $ifkey interface key (or SD-WAN zone "sdwan:<name>")
     * @return string "port1 (LAN)"
     */
    public function label(string $ifkey): string
    {
        if (str_starts_with($ifkey, 'sdwan:')) {
            return substr($ifkey, 6) . ' (SD-WAN)';
        }
        if (str_starts_with($ifkey, 'zone:')) {
            return substr($ifkey, 5) . ' (' . gettext('zone') . ')';
        }
        $n = $this->names[$ifkey] ?? null;
        if ($n === null) {
            return $ifkey;
        }
        return $n['alias'] !== '' && $n['alias'] !== $n['name'] ? "{$n['name']} ({$n['alias']})" : $n['name'];
    }

    /**
     * @param string $device kernel device
     * @return string|null interface key
     */
    public function ifkeyOf(string $device): ?string
    {
        $key = array_search($device, $this->devices, true);
        return $key === false ? null : $key;
    }

    /**
     * @return array list of [address, bits] of an interface and family
     */
    public function addresses(string $ifkey, string $family): array
    {
        if ($this->details === null) {
            require_once('interfaces.lib.inc');
            $this->details = legacy_interfaces_details();
        }
        $device = $this->devices[$ifkey] ?? '';
        $result = [];
        foreach ($this->details[$device][$family == 'inet6' ? 'ipv6' : 'ipv4'] ?? [] as $addr) {
            if (empty($addr['ipaddr']) || !empty($addr['link-local'])) {
                continue;
            }
            $ip = explode('%', $addr['ipaddr'])[0];
            if (str_starts_with(strtolower($ip), 'fe80:')) {
                continue;
            }
            $result[] = [$ip, (int)($addr['subnetbits'] ?? ($family == 'inet' ? 32 : 128))];
        }
        return $result;
    }

    /**
     * Routing table of an SD-WAN member as the prober maintains it: n = position of the member in the sorted
     * member list of the prober configuration + 1 (0 when the prober does not run or has no table for it).
     * @param string $uuid member uuid
     * @return int
     */
    public function memberFib(string $uuid): int
    {
        $conf = is_file(self::SDWAN_CONF) ? json_decode((string)@file_get_contents(self::SDWAN_CONF), true) : null;
        $ids = array_keys(is_array($conf) ? ($conf['members'] ?? []) : []);
        sort($ids, SORT_STRING);
        $pos = array_search($uuid, $ids, true);
        if ($pos === false) {
            return 0;
        }
        $fibs = (int)trim((string)shell_exec('/sbin/sysctl -n net.fibs 2>/dev/null'));
        return $pos + 1 < $fibs ? $pos + 1 : 0;
    }

    /**
     * Kernel route lookup (route -n get).
     * @param string $address destination address
     * @param int $fib routing table
     * @return array|null ['destination', 'mask', 'gateway', 'device', 'interface' (key), 'flags', 'fib']
     */
    public static function kernelRoute(string $address, int $fib = 0): ?array
    {
        $output = [];
        exec(sprintf(
            '/sbin/route -n get%s %s %s 2>/dev/null',
            $fib > 0 ? ' -fib ' . (int)$fib : '',
            strpos($address, ':') === false ? '-inet' : '-inet6',
            escapeshellarg($address)
        ), $output);
        $result = [];
        foreach ($output as $line) {
            if (preg_match('/^\s*([a-z ]+):\s*(.*)$/', $line, $m)) {
                $result[trim($m[1])] = trim($m[2]);
            }
        }
        if (empty($result['interface'])) {
            return null;
        }
        $gateway = $result['gateway'] ?? '';
        return [
            'destination' => $result['destination'] ?? '',
            'mask' => $result['mask'] ?? ($result['prefixlen'] ?? ''),
            'gateway' => \OPNsense\Firewall\Util::isIpAddress(explode('%', $gateway)[0]) ? explode('%', $gateway)[0] : '',
            'device' => $result['interface'],
            'flags' => $result['flags'] ?? '',
            'fib' => (int)($result['fib'] ?? $fib),
        ];
    }

    /**
     * @param string $address client address
     * @return string|null interface key traffic from the address arrives on (route back to it)
     */
    public function ingressOf(string $address): ?string
    {
        $route = self::kernelRoute($address);
        return $route === null ? null : $this->ifkeyOf($route['device']);
    }
}
