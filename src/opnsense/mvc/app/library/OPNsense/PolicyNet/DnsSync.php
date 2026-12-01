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
use OPNsense\Dnsmasq\Dnsmasq;
use OPNsense\Firewall\Util;
use OPNsense\Unbound\Unbound;

/**
 * Translates the DNS settings and device names into the stock Unbound model. Unbound answers all DNS on
 * port 53, the local domain (DHCP lease names) is forwarded to dnsmasq on DhcpSync::DNSMASQ_PORT.
 * @package OPNsense\PolicyNet
 */
class DnsSync
{
    private const PRIVATE_NETWORKS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];

    /**
     * @return string local DNS domain, defaults to the system domain
     */
    public static function localDomain(NetServices $net): string
    {
        return (string)$net->dns->domain ?: (string)Config::getInstance()->object()->system->domain;
    }

    /**
     * DNS domain of the DHCP clients and reservations of an interface: the domain of its DHCP server (like the
     * reference firewall, every interface has its own), else the local domain
     * @param NetServices $net
     * @param string $interface interface key, e.g. lan
     * @return string
     */
    public static function interfaceDomain(NetServices $net, string $interface): string
    {
        foreach ($net->dhcp->scope->iterateItems() as $scope) {
            if ((string)$scope->interface === $interface && (string)$scope->domain !== '') {
                return (string)$scope->domain;
            }
        }
        return self::localDomain($net);
    }

    /**
     * Combine a host part like ::50 with the current global prefix of an interface
     * @param string $hostpart host part, starts with ::
     * @param string $interface interface key, e.g. lan
     * @param array $ifconfig "interface list ifconfig" output
     * @return string|null full address, null when the interface has no usable prefix
     */
    public static function hostAddress(string $hostpart, string $interface, array $ifconfig): ?string
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        $host = @inet_pton($hostpart);
        if ($interface === '' || !isset($interfaces->$interface) || $host === false || strlen($host) != 16) {
            return null;
        }
        $device = (string)$interfaces->$interface->if;
        foreach ($ifconfig[$device]['ipv6'] ?? [] as $addr) {
            $bits = (int)($addr['subnetbits'] ?? 128);
            if (!empty($addr['link-local']) || !empty($addr['deprecated']) || $bits > 64) {
                continue;
            }
            $prefix = inet_pton($addr['ipaddr']);
            $result = '';
            for ($i = 0; $i < 16; $i++, $bits -= 8) {
                $mask = $bits >= 8 ? 0xff : ($bits <= 0 ? 0 : (0xff << (8 - $bits)) & 0xff);
                $result .= chr((ord($prefix[$i]) & $mask) | (ord($host[$i]) & ~$mask & 0xff));
            }
            return inet_ntop($result);
        }
        return null;
    }

    /**
     * Reverse zones covering a private IPv4 network, never wider than the private block itself: a network that
     * does not end on an octet boundary is rounded up to the next octet and listed zone by zone, e.g.
     * 192.0.2.1/24 is 2.0.192.in-addr.arpa, 172.16.0.1/12 is 16.172 ... 31.172.in-addr.arpa.
     * (forwarding a wider zone would send public PTR lookups to dnsmasq, which forwards them back to Unbound)
     * @param string $network address/bits
     * @return array zones, empty when not private
     */
    private static function reverseZones4(string $network): array
    {
        [$address, $bits] = explode('/', $network);
        $bits = (int)$bits;
        $block = null;
        foreach (self::PRIVATE_NETWORKS as $private) {
            if (Util::isIPInCIDR($address, $private)) {
                $block = (int)explode('/', $private)[1];
            }
        }
        if ($block === null) {
            return [];
        }
        /* within the private block, longer prefixes use the zone of their /24 */
        $bits = min(24, max($bits, $block));
        $octets = min(3, (int)ceil($bits / 8));
        $span = 1 << ($octets * 8 - $bits); /* zones per network, e.g. 16 for a /12 on two octets */
        if ($span > 256) {
            return [];
        }
        $parts = array_map('intval', explode('.', $address));
        $first = $parts[$octets - 1] & ~($span - 1) & 0xff;
        $zones = [];
        for ($i = 0; $i < $span; $i++) {
            $labels = array_slice($parts, 0, $octets);
            $labels[$octets - 1] = $first + $i;
            $zones[] = implode('.', array_reverse($labels)) . '.in-addr.arpa';
        }
        return $zones;
    }

    /**
     * @return array Unbound dots entry
     */
    private static function forward(string $type, string $domain, string $server, string $port, string $verify): array
    {
        return [
            'enabled' => '1',
            'type' => $type,
            'domain' => $domain,
            'server' => $server,
            'port' => $port,
            'verify' => $verify,
            'forward_tcp_upstream' => '0',
            'forward_first' => '0',
        ];
    }

    /**
     * Write DNS settings and device records into the Unbound model (not saved)
     * @param NetServices $net
     * @param Devices $devices
     * @param Unbound $unbound
     * @param Dnsmasq $dnsmasq dnsmasq model as written by DhcpSync::sync()
     * @param array $ifconfig "interface list ifconfig" output
     * @return array warnings
     */
    public static function sync(
        NetServices $net,
        Devices $devices,
        Unbound $unbound,
        Dnsmasq $dnsmasq,
        array $ifconfig
    ): array
    {
        $warnings = [];
        $dns = $net->dns;
        $domain = self::localDomain($net);
        $upstream = (string)$dns->upstream;

        $unbound->general->enabled = '1';
        /* port 53 on the interfaces of the DNS service list, DoT / DoH listeners come from DnsServer */
        $unbound->general->active_interface = implode(',', DnsServer::listenInterfaces(DnsServer::services($net)));
        $unbound->general->dns64 = (string)$dns->dns64;
        $unbound->general->dns64prefix = (string)$dns->dns64prefix;
        $unbound->forwarding->enabled = $upstream == 'isp' ? '1' : '0';

        /* cache (empty: the Unbound defaults); not caching negative answers is a maximum negative TTL of 0 */
        $cacheSize = (int)(string)$dns->cache_size;
        $unbound->advanced->msgcachesize = $cacheSize > 0 ? $cacheSize . 'm' : '';
        $unbound->advanced->rrsetcachesize = $cacheSize > 0 ? ($cacheSize * 2) . 'm' : '';
        $unbound->advanced->cachemaxttl = (string)$dns->cache_ttl;
        $unbound->advanced->cachemaxnegativettl = $dns->cache_negative->isEmpty() ? '0' : '';

        /* specified servers: the root forward is written by DnsUpstream (protocol selection), not a stock dot entry */
        $forwards = [];

        $register = !$dns->register->isEmpty();
        /* never forward to port 53 (Unbound itself) or a dnsmasq without DNS (port 0) */
        $dnsmasq_dns = !$dnsmasq->enable->isEmpty() && !in_array((string)$dnsmasq->port, ['', '0', '53'], true);
        if ($register && $dnsmasq_dns) {
            $zones = [$domain];
            foreach ($net->dhcp->scope->iterateItems() as $scope) {
                if ((string)$scope->domain !== '') {
                    $zones[] = (string)$scope->domain;
                }
                $network = NetServices::staticNetwork4((string)$scope->interface);
                if (!$scope->v4_enabled->isEmpty() && $network !== null) {
                    $zones = array_merge($zones, self::reverseZones4($network));
                }
            }
            /* forwarded domains are marked private and insecure by the stock template */
            foreach (array_unique($zones) as $zone) {
                $forwards[DhcpSync::MARKER . "local $zone"] =
                    self::forward('forward', $zone, '127.0.0.1', (string)$dnsmasq->port, '');
            }
        }
        DhcpSync::reconcile($unbound->dots->dot, 'description', $forwards);

        $records = [];
        foreach ($register ? $devices->devices->device->iterateItems() : [] as $device) {
            $name = (string)$device->name;
            if ($device->dns_name->isEmpty()) {
                continue;
            }
            $base = [
                'enabled' => '1',
                'hostname' => strtolower((string)$device->dns_name),
                'domain' => self::interfaceDomain($net, (string)$device->interface),
                'mxprio' => '',
                'mx' => '',
                'ttl' => '',
                'txtdata' => '',
                'addptr' => '1',
            ];
            if (!$device->ipv4->isEmpty()) {
                $records[DhcpSync::MARKER . "device $name A"] =
                    $base + ['rr' => 'A', 'server' => (string)$device->ipv4];
            }
            $ipv6 = (string)$device->ipv6;
            if ($ipv6 !== '' && Devices::isHostPart($ipv6)) {
                $ipv6 = self::hostAddress($ipv6, (string)$device->interface, $ifconfig);
                if ($ipv6 === null) {
                    $warnings[] = sprintf(
                        gettext('The interface of device %s has no IPv6 prefix yet, its AAAA record was skipped.'),
                        $name
                    );
                }
            }
            if (!empty($ipv6)) {
                $records[DhcpSync::MARKER . "device $name AAAA"] = $base + ['rr' => 'AAAA', 'server' => $ipv6];
            }
        }
        DhcpSync::reconcile($unbound->hosts->host, 'description', $records);

        return $warnings;
    }
}
