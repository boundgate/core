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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Per interface DHCP scopes and the DNS settings. This model only holds the simplified settings,
 * DhcpSync and DnsSync translate them into the dnsmasq and Unbound models on apply.
 * @package OPNsense\PolicyNet
 */
class NetServices extends BaseModel
{
    /**
     * Static IPv4 network of an interface as "address/bits", null when not statically configured
     * @param string $interface interface key, e.g. lan
     * @return string|null
     */
    public static function staticNetwork4(string $interface): ?string
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        if ($interface === '' || !isset($interfaces->$interface)) {
            return null;
        }
        $ifcfg = $interfaces->$interface;
        if (!Util::isIpv4Address((string)$ifcfg->ipaddr) || (string)$ifcfg->subnet === '') {
            return null;
        }
        return (string)$ifcfg->ipaddr . '/' . (string)$ifcfg->subnet;
    }

    /**
     * @param string $interface interface key, e.g. opt5
     * @return bool true when the interface is assigned to a loopback device (loN)
     */
    public static function isLoopback(string $interface): bool
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        return $interface !== '' && isset($interfaces->$interface) &&
            preg_match('/^lo[0-9]+$/', (string)$interfaces->$interface->if) === 1;
    }

    /**
     * Interface address, network and broadcast address of a static IPv4 network
     * @param string $network "address/bits" as staticNetwork4() returns it
     * @return array [address, network address, broadcast address]
     */
    public static function networkBounds4(string $network): array
    {
        [$address, $bits] = explode('/', $network) + [1 => '32'];
        $mask = $bits == 0 ? 0 : (~0 << (32 - (int)$bits)) & 0xffffffff;
        $long = ip2long($address);
        return [$address, long2ip($long & $mask), long2ip(($long & $mask) | (~$mask & 0xffffffff))];
    }

    /**
     * Why an IPv4 address of this network cannot be handed out by DHCP, null when it can
     * @param string $address IPv4 address inside $network
     * @param string $network "address/bits"
     * @return string|null
     */
    public static function unusableAddress4(string $address, string $network): ?string
    {
        [$own, $net, $bcast] = self::networkBounds4($network);
        if ((int)explode('/', $network)[1] >= 31) {
            return null;
        }
        if ($address === $own) {
            return gettext('This is the address of the interface itself.');
        }
        if ($address === $net) {
            return gettext('This is the network address of the interface network.');
        }
        if ($address === $bcast) {
            return gettext('This is the broadcast address of the interface network.');
        }
        return null;
    }

    /**
     * Compare two addresses of the same family
     * @return int <0, 0 or >0 like strcmp
     */
    private static function compareAddresses(string $left, string $right): int
    {
        return strcmp(inet_pton($left), inet_pton($right));
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        foreach ($this->dhcp->scope->iterateItems() as $scope) {
            if (!$validateFullModel && !$scope->isFieldChanged()) {
                continue;
            }
            $key = $scope->__reference;

            /* a loopback has no clients: no DHCP server / relay, no router advertisements or DHCPv6 */
            if (self::isLoopback((string)$scope->interface)) {
                if (!$scope->v4_enabled->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('A loopback interface has no link to clients: a DHCP server or relay cannot run on it.'),
                        "$key.v4_enabled"
                    ));
                }
                if (!$scope->v6_mode->isEqual('off')) {
                    $messages->appendMessage(new Message(
                        gettext('A loopback interface has no link to clients: router advertisements and DHCPv6 cannot run on it.'),
                        "$key.v6_mode"
                    ));
                }
                continue;
            }

            /* range, gateway, DNS and NTP belong to the server mode, a relay only needs its servers */
            if (!$scope->v4_enabled->isEmpty() && (string)$scope->v4_role !== 'relay') {
                $network = self::staticNetwork4((string)$scope->interface);
                foreach (['v4_start', 'v4_end'] as $field) {
                    $address = (string)$scope->$field;
                    if ($address === '') {
                        $messages->appendMessage(new Message(
                            gettext('A start and end address are required when the IPv4 DHCP server is enabled.'),
                            "$key.$field"
                        ));
                    } elseif ($network !== null && !Util::isIPInCIDR($address, $network)) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('The address must be inside the interface network %s.'), $network),
                            "$key.$field"
                        ));
                    } elseif ($network !== null && ($why = self::unusableAddress4($address, $network)) !== null) {
                        $messages->appendMessage(new Message($why, "$key.$field"));
                    }
                }
                if (
                    !$scope->v4_start->isEmpty() && !$scope->v4_end->isEmpty() &&
                    self::compareAddresses((string)$scope->v4_start, (string)$scope->v4_end) > 0
                ) {
                    $messages->appendMessage(new Message(
                        gettext('The end address must not be lower than the start address.'),
                        "$key.v4_end"
                    ));
                } elseif (
                    $network !== null && Util::isIpv4Address((string)$scope->v4_start) &&
                    Util::isIpv4Address((string)$scope->v4_end)
                ) {
                    $own = self::networkBounds4($network)[0];
                    if (
                        self::compareAddresses((string)$scope->v4_start, $own) <= 0 &&
                        self::compareAddresses($own, (string)$scope->v4_end) <= 0
                    ) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('The range must not contain the address of the interface (%s).'), $own),
                            "$key.v4_end"
                        ));
                    }
                }
                if ((string)$scope->v4_dns_mode == 'specify' && $scope->v4_dns->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Enter at least one DNS server.'),
                        "$key.v4_dns"
                    ));
                }
                if ((string)$scope->v4_ntp_mode == 'specify' && $scope->v4_ntp->isEmpty()) {
                    $messages->appendMessage(new Message(
                        gettext('Enter at least one NTP server.'),
                        "$key.v4_ntp"
                    ));
                }
                if (
                    !$scope->v4_gateway->isEmpty() && $network !== null &&
                    !Util::isIPInCIDR((string)$scope->v4_gateway, $network)
                ) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('The gateway must be inside the interface network %s.'), $network),
                        "$key.v4_gateway"
                    ));
                }
            }

            if ((string)$scope->v6_dns_mode == 'specify' && $scope->v6_dns->isEmpty() &&
                in_array((string)$scope->v6_mode, ['slaac_dns', 'managed'])) {
                $messages->appendMessage(new Message(gettext('Enter at least one DNS server.'), "$key.v6_dns"));
            }
            if ((string)$scope->v6_domain_mode == 'specify' && $scope->v6_domains->isEmpty() &&
                in_array((string)$scope->v6_mode, ['slaac_dns', 'managed'])) {
                $messages->appendMessage(new Message(gettext('Enter at least one domain.'), "$key.v6_domains"));
            }
            if (!$scope->v4_enabled->isEmpty() && (string)$scope->v4_role == 'relay' && $scope->v4_relay->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter at least one DHCP server to relay to.'), "$key.v4_relay"));
            }
            if (in_array((string)$scope->v6_mode, ['slaac_dns', 'managed']) && (string)$scope->v6_role == 'relay' &&
                $scope->v6_relay->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter at least one DHCPv6 server to relay to.'), "$key.v6_relay"));
            }
            foreach (['v4_options' => 4, 'v6_options' => 6] as $field => $family) {
                foreach (DhcpOptions::validate((string)$scope->$field, $family) as $error) {
                    $messages->appendMessage(new Message($error, "$key.$field"));
                }
            }
            if ((string)$scope->v6_mode == 'managed') {
                foreach (['v6_start', 'v6_end'] as $field) {
                    $hostpart = (string)$scope->$field;
                    if ($hostpart === '') {
                        $messages->appendMessage(new Message(
                            gettext('A start and end host part are required for DHCPv6, e.g. ::1000 to ::2000.'),
                            "$key.$field"
                        ));
                    } elseif (!Util::isIpv6Address($hostpart)) {
                        $messages->appendMessage(new Message(
                            gettext('Enter the host part of an address, e.g. ::1000.'),
                            "$key.$field"
                        ));
                    }
                }
                if (
                    Util::isIpv6Address((string)$scope->v6_start) && Util::isIpv6Address((string)$scope->v6_end) &&
                    self::compareAddresses((string)$scope->v6_start, (string)$scope->v6_end) > 0
                ) {
                    $messages->appendMessage(new Message(
                        gettext('The end address must not be lower than the start address.'),
                        "$key.v6_end"
                    ));
                }
            }
        }

        $dns = $this->dns;
        if (($validateFullModel || $dns->isFieldChanged()) && (string)$dns->upstream == 'custom') {
            if ($dns->servers->isEmpty()) {
                $messages->appendMessage(new Message(gettext('Enter at least one DNS server.'), 'dns.servers'));
            }
            $protocols = array_filter(explode(',', (string)$dns->protocols));
            if (in_array('doh', $protocols) && !DnsUpstream::dohAvailable()) {
                $messages->appendMessage(new Message(
                    gettext('DNS over HTTPS to the upstream servers needs the dnscrypt-proxy2 package (System > Firmware > Packages).'),
                    'dns.protocols'
                ));
            }
            $servers = array_map('strtolower', $dns->servers->getValues());
            /* primary and secondary per address family, like the reference firewall */
            $v6count = count(array_filter($servers, fn($a) => str_contains($a, ':')));
            if ($v6count > 2 || count($servers) - $v6count > 2) {
                $messages->appendMessage(new Message(
                    gettext('Enter at most two IPv4 and two IPv6 DNS servers (primary and secondary).'),
                    'dns.servers'
                ));
            }
            foreach (DnsUpstream::parseNames((string)$dns->server_names) as $addr => $name) {
                if (!in_array($addr, $servers, true)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s has a server hostname but is not one of the DNS servers.'), $addr),
                        'dns.server_names'
                    ));
                } elseif (!Util::isDomain($name) || !str_contains($name, '.')) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('%s is not a valid server hostname, e.g. dns.quad9.net.'), $name),
                        'dns.server_names'
                    ));
                }
            }
        }

        /* DNS over TLS / HTTPS for clients: a certificate and a free port */
        $tlsUsed = false;
        $conflicts = [];
        if (in_array((string)$dns->doh_port, ['53', DnsServer::DOT_PORT], true)) {
            $messages->appendMessage(new Message(
                gettext('DNS over HTTPS needs a port other than 53 and 853.'),
                'dns.doh_port'
            ));
        }
        try {
            $conflicts = DnsServer::portConflicts($this);
        } catch (\Throwable $e) {
            $conflicts = [];
        }
        foreach ($dns->service->iterateItems() as $svc) {
            $tlsUsed = $tlsUsed || !$svc->dot->isEmpty() || !$svc->doh->isEmpty();
            if (!$validateFullModel && !$svc->isFieldChanged()) {
                continue;
            }
            $ref = $svc->__reference;
            if ((!$svc->dot->isEmpty() || !$svc->doh->isEmpty()) && $dns->tls_cert->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select the server certificate for DNS over TLS / HTTPS on the DNS page first.'),
                    !$svc->dot->isEmpty() ? "$ref.dot" : "$ref.doh"
                ));
            }
            if (isset($conflicts[(string)$svc->interface])) {
                $messages->appendMessage(new Message($conflicts[(string)$svc->interface], "$ref.doh"));
            }
            if ($svc->dns->isEmpty() && $svc->dot->isEmpty() && $svc->doh->isEmpty()) {
                $messages->appendMessage(new Message(
                    gettext('Select at least one protocol (DNS, DNS over TLS or DNS over HTTPS).'),
                    "$ref.dns"
                ));
            }
            $profile = (string)$svc->dnsfilter_profile;
            if ($profile !== '' && !isset(DnsServer::dnsFilterProfiles()[$profile])) {
                $messages->appendMessage(new Message(
                    DnsServer::dnsFilterProfiles() === [] && !class_exists('OPNsense\\PolicyDns\\PolicyDns')
                        ? gettext('The DNS filter module is not installed.')
                        : gettext('Select an existing DNS filter profile.'),
                    "$ref.dnsfilter_profile"
                ));
            }
        }
        if ($tlsUsed && $dns->tls_cert->isEmpty() && ($validateFullModel || $dns->tls_cert->isFieldChanged())) {
            $messages->appendMessage(new Message(
                gettext('Interfaces offer DNS over TLS / HTTPS, a server certificate is required.'),
                'dns.tls_cert'
            ));
        }
        if (!empty($conflicts) && ($validateFullModel || $dns->doh_port->isFieldChanged())) {
            $messages->appendMessage(new Message(reset($conflicts), 'dns.doh_port'));
        }

        return $messages;
    }
}
