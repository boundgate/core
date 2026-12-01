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

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Interfaces\Vip;

/**
 * Secondary IPv4 addresses and additional IPv6 addresses of an interface, like the reference firewall's
 * "Secondary IP address" list: each address has its own administrative access. The addresses are stock IP
 * alias virtual IPs (Interfaces: Virtual IPs, marked in their description), the access per address lives in
 * InterfaceMeta (secondary entries) and is compiled by the Local-In policy to that address only.
 * @package OPNsense\PolicyNet
 */
class SecondaryAddresses
{
    public const MARKER = '[policynet] secondary ';
    public const SERVICES = ['https', 'http', 'ssh', 'ping', 'snmp'];

    /**
     * @param string $value JSON list as posted by the editor
     * @return array [['address' => 'a.b.c.d/nn', 'admin_access' => [...]], ...] (trimmed, unvalidated)
     */
    public static function parse(string $value): array
    {
        $list = json_decode($value, true);
        $result = [];
        foreach (is_array($list) ? $list : [] as $item) {
            if (!is_array($item)) {
                continue;
            }
            $access = $item['admin_access'] ?? [];
            $result[] = [
                /* "192.168.2.1 255.255.255.0" / "192.168.2.1/255.255.255.0" => 192.168.2.1/24 (host bits kept) */
                'address' => strtolower(trim(\OPNsense\Policy\IpInput::normalize((string)($item['address'] ?? ''), 'prefix'))),
                'admin_access' => array_values(array_unique(array_filter(
                    is_array($access) ? array_map('strval', $access) : explode(',', (string)$access),
                    'strlen'
                ))),
            ];
        }
        return $result;
    }

    /**
     * @param string $ifkey interface identifier
     * @return array stored list (parse() format) of the interface
     */
    public static function current(string $ifkey): array
    {
        $result = [];
        foreach ((new InterfaceMeta())->secondary->iterateItems() as $node) {
            if ((string)$node->ifkey === $ifkey) {
                $result[] = ['address' => (string)$node->address, 'admin_access' => $node->admin_access->getValues()];
            }
        }
        return $result;
    }

    /**
     * Every configured address of the firewall: interface addresses and virtual IPs, address => owner text
     * @param string $skipIf secondary addresses of this interface are left out (they are being replaced)
     * @return array
     */
    private static function usedAddresses(string $skipIf): array
    {
        $cfg = Config::getInstance()->object();
        $used = [];
        foreach ($cfg->interfaces->children() as $key => $node) {
            foreach (['ipaddr', 'ipaddrv6'] as $field) {
                $addr = (string)$node->$field;
                if (Util::isIpAddress($addr)) {
                    $used[inet_pton($addr)] = sprintf(gettext('interface %s'), (string)$node->descr ?: strtoupper($key));
                }
            }
        }
        foreach ((new Vip())->vip->iterateItems() as $vip) {
            if ((string)$vip->interface === $skipIf && str_starts_with((string)$vip->descr, self::MARKER)) {
                continue;
            }
            $addr = (string)$vip->subnet;
            if (Util::isIpAddress($addr)) {
                $used[inet_pton($addr)] = sprintf(gettext('virtual IP %s'), (string)$vip->descr ?: $addr);
            }
        }
        return $used;
    }

    /**
     * @param string $ifkey interface identifier
     * @param array $list parse() result
     * @param array $main ['v4' => 'a.b.c.d/nn'|null, 'v6' => 'x::y/nn'|null] wanted main addresses of the interface
     * @param array $others [[key, name, network], ...] static networks of the other interfaces (overlap check)
     * @param bool $allowOverlap global API-only setting
     * @return array error messages
     */
    public static function validate(string $ifkey, array $list, array $main, array $others, bool $allowOverlap): array
    {
        $errors = [];
        $used = self::usedAddresses($ifkey);
        $seen = [];
        foreach ($list as $item) {
            $cidr = $item['address'];
            [$addr, $bits] = explode('/', $cidr) + [1 => ''];
            $v4 = Util::isIpv4Address($addr);
            $v6 = Util::isIpv6Address($addr);
            if ((!$v4 && !$v6) || !ctype_digit($bits) || (int)$bits < 1 || (int)$bits > ($v4 ? 32 : 128)) {
                $errors[] = sprintf(gettext('%s is not an address with prefix length, e.g. 192.0.2.10/24 or 2001:db8::10/64.'), $cidr ?: '""');
                continue;
            }
            if ($v6 && (Util::isLinkLocal($addr) || str_starts_with($addr, 'ff'))) {
                $errors[] = sprintf(gettext('%s: link-local and multicast addresses cannot be added.'), $cidr);
                continue;
            }
            if ($v4 && (int)$bits < 31) {
                $mask = (~0 << (32 - (int)$bits)) & 0xffffffff;
                $long = ip2long($addr);
                if (($long & $mask) === $long || (($long & $mask) | (~$mask & 0xffffffff)) === $long) {
                    $errors[] = sprintf(gettext('%s is the network or broadcast address of its subnet.'), $cidr);
                    continue;
                }
            }
            $key = inet_pton($addr);
            if (isset($seen[$key])) {
                $errors[] = sprintf(gettext('%s is listed twice.'), $addr);
                continue;
            }
            $seen[$key] = true;
            $mainCidr = $main[$v4 ? 'v4' : 'v6'] ?? null;
            if ($mainCidr === null) {
                $errors[] = sprintf(gettext('%s: the interface needs a manual %s address first.'), $cidr, $v4 ? 'IPv4' : 'IPv6');
                continue;
            }
            if (inet_pton(explode('/', $mainCidr)[0]) === $key) {
                $errors[] = sprintf(gettext('%s is the main address of this interface.'), $addr);
                continue;
            }
            if (isset($used[$key])) {
                $errors[] = sprintf(gettext('%s is already used by %s.'), $addr, $used[$key]);
                continue;
            }
            if (!$allowOverlap) {
                foreach ($others as [$okey, $oname, $onet]) {
                    [$oaddr] = explode('/', $onet);
                    if (Util::isIpv4Address($oaddr) === $v4 && (Util::isIPInCIDR($addr, $onet) || Util::isIPInCIDR($oaddr, $cidr))) {
                        $errors[] = sprintf(gettext('%s overlaps %s %s.'), $cidr, $oname, $onet);
                    }
                }
            }
            foreach ($item['admin_access'] as $service) {
                if (!in_array($service, self::SERVICES, true)) {
                    $errors[] = sprintf(gettext('%s: unknown administrative access %s.'), $addr, $service);
                }
            }
            if (in_array('http', $item['admin_access'], true) && !in_array('https', $item['admin_access'], true)) {
                $errors[] = sprintf(gettext('%s: HTTP only redirects to HTTPS, tick HTTPS as well.'), $addr);
            }
        }
        return $errors;
    }

    /**
     * Write the list (InterfaceMeta entries and IP alias virtual IPs), not saved. Removed or changed addresses
     * are queued for removal from the interface like the stock virtual IP page does.
     * @param string $ifkey interface identifier
     * @param array $list validated parse() result
     * @return bool something changed (virtual IPs need "interface vip configure")
     */
    public static function store(string $ifkey, array $list): bool
    {
        $meta = new InterfaceMeta();
        foreach (iterator_to_array($meta->secondary->iterateItems()) as $uuid => $node) {
            if ((string)$node->ifkey === $ifkey) {
                $meta->secondary->del($uuid);
            }
        }
        foreach ($list as $item) {
            $node = $meta->secondary->Add();
            $node->setNodes(['ifkey' => $ifkey, 'address' => $item['address'], 'admin_access' => implode(',', $item['admin_access'])]);
        }
        $meta->serializeToConfig(false, true);

        $vips = new Vip();
        $wanted = [];
        foreach ($list as $item) {
            [$addr, $bits] = explode('/', $item['address']);
            $wanted[self::MARKER . $ifkey . ' ' . $item['address']] = ['subnet' => $addr, 'subnet_bits' => $bits];
        }
        $changed = false;
        foreach (iterator_to_array($vips->vip->iterateItems()) as $uuid => $vip) {
            $descr = (string)$vip->descr;
            if ((string)$vip->interface !== $ifkey || !str_starts_with($descr, self::MARKER)) {
                continue;
            }
            if (isset($wanted[$descr])) {
                unset($wanted[$descr]);
                continue;
            }
            /* as the stock virtual IP page: the address is removed from the interface on the next configure */
            file_put_contents("/tmp/delete_vip_{$uuid}.todo", (string)$vip->subnet . PHP_EOL, FILE_APPEND);
            $vips->vip->del($uuid);
            $changed = true;
        }
        foreach ($wanted as $descr => $fields) {
            $vip = $vips->vip->Add();
            $vip->setNodes(array_merge($fields, [
                'interface' => $ifkey,
                'mode' => 'ipalias',
                'descr' => $descr,
            ]));
            $changed = true;
        }
        $vips->serializeToConfig(false, true);
        return $changed;
    }
}
