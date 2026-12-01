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

namespace OPNsense\PolicyLb;

use OPNsense\Core\Config;
use OPNsense\Firewall\Util;
use OPNsense\Interfaces\Vip;

/**
 * Virtual server addresses, like the reference firewall's virtual server IP: an address of the firewall (interface
 * or secondary address, IP alias / CARP virtual IP) is used as it is; any other address is added to the interface
 * of the virtual server as an IP alias virtual IP (Interfaces: Virtual IPs, description VirtualServers::VIP_MARKER),
 * so the firewall answers ARP / neighbour discovery for it and the proxy can listen on it. Removed when no enabled
 * virtual server uses the address any more.
 * @package OPNsense\PolicyLb
 */
class Addresses
{
    /**
     * @return array address => ['ifkey', 'network' (cidr) | null, 'owner' => interface|vip|ours]
     */
    public static function local(): array
    {
        $cfg = Config::getInstance()->object();
        $result = [];
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            foreach ([['ipaddr', 'subnet'], ['ipaddrv6', 'subnetv6']] as [$field, $bits]) {
                $addr = strtolower((string)$node->$field);
                if (Util::isIpAddress($addr)) {
                    $result[$addr] = ['ifkey' => $ifkey, 'network' => $addr . '/' . (string)$node->$bits, 'owner' => 'interface'];
                }
            }
        }
        /* dynamic addresses (DHCP, SLAAC, tracked prefixes): from the interfaces themselves */
        $devices = [];
        foreach ($cfg->interfaces->children() as $ifkey => $node) {
            if ((string)$node->if !== '') {
                $devices[(string)$node->if] = $ifkey;
            }
        }
        $current = null;
        exec('/sbin/ifconfig -a 2>/dev/null', $lines);
        foreach ($lines as $line) {
            if (preg_match('/^([a-z0-9_.]+): flags/', $line, $m)) {
                $current = $devices[$m[1]] ?? null;
            } elseif ($current !== null && preg_match('/^\s+inet6? ([0-9a-fA-F:.]+)(%\S+)?/', $line, $m) && !isset($result[strtolower($m[1])])) {
                $result[strtolower($m[1])] = ['ifkey' => $current, 'network' => null, 'owner' => 'interface'];
            }
        }
        foreach ((new Vip())->vip->iterateItems() as $vip) {
            $addr = strtolower((string)$vip->subnet);
            if (!Util::isIpAddress($addr)) {
                continue;
            }
            $ours = str_starts_with((string)$vip->descr, VirtualServers::VIP_MARKER);
            $result[$addr] = ['ifkey' => (string)$vip->interface, 'network' => $addr . '/' . (string)$vip->subnet_bits,
                'owner' => $ours ? 'ours' : 'vip'];
        }
        return $result;
    }

    /**
     * @param string $address IP address
     * @return string|null interface whose network contains the address
     */
    public static function connectedInterface(string $address): ?string
    {
        foreach (self::local() as $addr => $info) {
            if ($info['owner'] === 'interface' && $info['network'] !== null && Util::isIPInCIDR($address, $info['network']) &&
                Util::isIpv6Address($address) === Util::isIpv6Address($addr)) {
                return $info['ifkey'];
            }
        }
        return null;
    }

    /**
     * Addresses the enabled virtual servers need on the firewall.
     * @return array address => ifkey (interface to add it to), only addresses that are no address of the firewall yet
     *               (or already added by us)
     */
    public static function wanted(): array
    {
        $local = self::local();
        $result = [];
        foreach (VirtualServers::all() as $vs) {
            if (!$vs['enabled']) {
                continue;
            }
            foreach ($vs['addresses'] as $addr) {
                if (isset($local[$addr]) && $local[$addr]['owner'] !== 'ours') {
                    continue;
                }
                $ifkey = $vs['interface'] !== 'any' ? $vs['interface'] : self::connectedInterface($addr);
                if ($ifkey !== null) {
                    $result[$addr] = $ifkey;
                }
            }
        }
        return $result;
    }

    /**
     * Add / remove our IP alias virtual IPs, not saved.
     * @return bool something changed (needs "interface vip configure")
     */
    public static function store(): bool
    {
        $wanted = self::wanted();
        $vips = new Vip();
        $changed = false;
        foreach (iterator_to_array($vips->vip->iterateItems()) as $uuid => $vip) {
            if (!str_starts_with((string)$vip->descr, VirtualServers::VIP_MARKER)) {
                continue;
            }
            $addr = strtolower((string)$vip->subnet);
            if (isset($wanted[$addr]) && $wanted[$addr] === (string)$vip->interface) {
                unset($wanted[$addr]);
                continue;
            }
            /* as the stock virtual IP page: removed from the interface on the next configure */
            file_put_contents("/tmp/delete_vip_{$uuid}.todo", (string)$vip->subnet . PHP_EOL, FILE_APPEND);
            $vips->vip->del($uuid);
            $changed = true;
        }
        foreach ($wanted as $addr => $ifkey) {
            $vip = $vips->vip->Add();
            $vip->setNodes([
                'interface' => $ifkey,
                'mode' => 'ipalias',
                'subnet' => $addr,
                'subnet_bits' => Util::isIpv6Address($addr) ? '128' : '32',
                'descr' => VirtualServers::VIP_MARKER . $addr,
            ]);
            $changed = true;
        }
        if ($changed) {
            $vips->serializeToConfig(false, true);
        }
        return $changed;
    }
}
