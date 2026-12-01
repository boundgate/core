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

namespace OPNsense\PolicyRoute;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * Static routes like the reference firewall: destination (subnet or named address), interface (port, SD-WAN
 * zone or blackhole), gateway (dynamic = the interface's gateway, or an address), administrative distance,
 * priority, status. The apply (library PolicyRoute\Sync) turns the default routes (0.0.0.0/0, ::/0) into the
 * default gateway selection of the system gateways and every other route into a system static route.
 */
class PolicyRoute extends BaseModel
{
    const ZONE_PREFIX = 'sdwan:';
    const BLACKHOLE = 'blackhole';
    const DEFAULTS = ['inet' => '0.0.0.0/0', 'inet6' => '::/0'];

    /**
     * @param string $network CIDR
     * @return string normalized CIDR (network address, compressed IPv6), '' when invalid
     */
    public static function normalize(string $network): string
    {
        $network = trim($network);
        if (strpos($network, '/') === false) {
            if (!Util::isIpAddress($network)) {
                return '';
            }
            $network .= Util::isIpv6Address($network) ? '/128' : '/32';
        }
        [$addr, $bits] = explode('/', $network, 2);
        if (!Util::isIpAddress($addr) || !ctype_digit($bits)) {
            return '';
        }
        $bin = inet_pton($addr);
        $max = strlen($bin) * 8;
        $bits = (int)$bits;
        if ($bits > $max) {
            return '';
        }
        $out = '';
        for ($i = 0; $i < strlen($bin); $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $mask = $keep == 0 ? 0 : (0xff << (8 - $keep)) & 0xff;
            $out .= chr(ord($bin[$i]) & $mask);
        }
        return inet_ntop($out) . '/' . $bits;
    }

    /**
     * @param string $network CIDR
     * @return string inet / inet6 / ''
     */
    public static function familyOf(string $network): string
    {
        $addr = explode('/', trim($network))[0];
        return Util::isIpv6Address($addr) ? 'inet6' : (Util::isIpv4Address($addr) ? 'inet' : '');
    }

    /**
     * @param \OPNsense\Base\FieldTypes\ArrayField|object $route route node
     * @return bool destination is the default route of its family
     */
    public static function isDefault($route): bool
    {
        return (string)$route->dst_type === 'subnet' &&
            self::normalize((string)$route->destination) === self::DEFAULTS[(string)$route->family];
    }

    /**
     * @return array zone name => [member interface keys], empty without the SD-WAN module
     */
    public static function zones(): array
    {
        $result = [];
        if (!class_exists('OPNsense\\PolicySdwan\\PolicySdwan')) {
            return $result;
        }
        try {
            $sdwan = new \OPNsense\PolicySdwan\PolicySdwan();
            $names = $sdwan->zoneNames();
            foreach ($names as $name) {
                $result[$name] = [];
            }
            foreach ($sdwan->members->member->iterateItems() as $member) {
                $zone = $names[(string)$member->zone] ?? null;
                if ($zone !== null) {
                    $result[$zone][] = (string)$member->interface;
                }
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $result;
    }

    /**
     * IPsec tunnel interfaces (VPN > IPsec Tunnels): routes to them need no gateway (point-to-point), the remote
     * tunnel IP is an optional next hop.
     * @return array ifkey => [name, remote, remote6, ...], empty without the VPN module
     */
    public static function tunnels(): array
    {
        return class_exists('OPNsense\\PolicyVpn\\Vti') ? \OPNsense\PolicyVpn\Vti::tunnelInterfaces() : [];
    }

    /**
     * @return bool the interface is a tunnel without a remote tunnel IP of this family (route without gateway only)
     */
    public static function tunnelWithoutRemote(string $ifkey, string $family): bool
    {
        $t = self::tunnels()[$ifkey] ?? null;
        return $t !== null && ($family === 'inet6' ? $t['remote6'] : $t['remote']) === '';
    }

    /**
     * @return array interface key => ['descr', 'device', 'ipaddr', 'subnet', 'ipaddrv6', 'subnetv6'] (enabled, no loopback)
     */
    public static function interfaces(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->interfaces)) {
            return $result;
        }
        foreach ($cfg->interfaces->children() as $key => $node) {
            if (empty((string)$node->enable) || (string)$node->if === 'lo0' || (string)$node->if === '') {
                continue;
            }
            $result[$key] = [
                'descr' => !empty((string)$node->descr) ? (string)$node->descr : strtoupper($key),
                'device' => (string)$node->if,
                'ipaddr' => (string)$node->ipaddr,
                'subnet' => (string)$node->subnet,
                'ipaddrv6' => (string)$node->ipaddrv6,
                'subnetv6' => (string)$node->subnetv6,
            ];
        }
        return $result;
    }

    /**
     * @param string $name alias name
     * @return array|null [type, entries (CIDRs)] of a host / network alias, null when missing or unusable
     */
    public static function aliasNetworks(string $name): ?array
    {
        $cfg = Config::getInstance()->object();
        if (!isset($cfg->OPNsense->Firewall->Alias->aliases->alias)) {
            return null;
        }
        foreach ($cfg->OPNsense->Firewall->Alias->aliases->alias as $alias) {
            if ((string)$alias->name !== $name) {
                continue;
            }
            if (!in_array((string)$alias->type, ['host', 'network'], true)) {
                return null;
            }
            $entries = [];
            foreach (preg_split('/[\s,]+/', (string)$alias->content) as $item) {
                $norm = self::normalize($item);
                if ($norm !== '') {
                    $entries[] = $norm;
                }
            }
            return ['type' => (string)$alias->type, 'entries' => $entries];
        }
        return null;
    }

    /**
     * @param string $key interface key
     * @param string $family inet / inet6
     * @return array configured static networks of the interface (CIDR), empty for dynamic addressing
     */
    public static function interfaceNetworks(string $key, string $family): array
    {
        $ifs = self::interfaces();
        if (!isset($ifs[$key])) {
            return [];
        }
        [$addr, $bits] = $family === 'inet' ? [$ifs[$key]['ipaddr'], $ifs[$key]['subnet']] :
            [$ifs[$key]['ipaddrv6'], $ifs[$key]['subnetv6']];
        if (!Util::isIpAddress($addr) || $bits === '') {
            return [];
        }
        $result = [self::normalize($addr . '/' . $bits)];
        /* virtual IPs (aliases) on the interface */
        $cfg = Config::getInstance()->object();
        if (isset($cfg->virtualip->vip)) {
            foreach ($cfg->virtualip->vip as $vip) {
                if ((string)$vip->interface === $key && Util::isIpAddress((string)$vip->subnet) &&
                    self::familyOf((string)$vip->subnet) === $family && (string)$vip->subnet_bits !== '') {
                    $result[] = self::normalize((string)$vip->subnet . '/' . (string)$vip->subnet_bits);
                }
            }
        }
        return array_values(array_filter($result));
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $ifs = self::interfaces();
        $zones = self::zones();
        $all = iterator_to_array($this->routes->route->iterateItems());

        foreach ($all as $uuid => $route) {
            if (!$validateFullModel && !$route->isFieldChanged()) {
                continue;
            }
            $ref = $route->__reference;
            $family = (string)$route->family;
            $intf = (string)$route->interface;
            $isZone = str_starts_with($intf, self::ZONE_PREFIX);
            $blackhole = $intf === self::BLACKHOLE;

            /* destination */
            if ((string)$route->dst_type === 'subnet') {
                $norm = self::normalize((string)$route->destination);
                if ($norm === '' || self::familyOf($norm) !== $family) {
                    $messages->appendMessage(new Message(
                        $family === 'inet' ? gettext('Enter an IPv4 network, e.g. 198.51.100.0/24 (0.0.0.0/0 for the default route).')
                            : gettext('Enter an IPv6 network, e.g. 2001:db8::/32 (::/0 for the default route).'),
                        $ref . '.destination'
                    ));
                } elseif ($norm !== trim((string)$route->destination) && strpos((string)$route->destination, '/') !== false) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Host bits are set, the network is %s.'), $norm),
                        $ref . '.destination'
                    ));
                }
            } else {
                $alias = self::aliasNetworks((string)$route->dst_address);
                if ($alias === null) {
                    $messages->appendMessage(new Message(
                        gettext('Select an address object of the type host or network.'),
                        $ref . '.dst_address'
                    ));
                } elseif (empty(array_filter($alias['entries'], fn($n) => self::familyOf($n) === $family))) {
                    $messages->appendMessage(new Message(
                        $family === 'inet' ? gettext('This address object has no IPv4 entries.')
                            : gettext('This address object has no IPv6 entries.'),
                        $ref . '.dst_address'
                    ));
                }
            }

            /* interface / gateway */
            if ($blackhole) {
                if (self::isDefault($route)) {
                    $messages->appendMessage(new Message(
                        gettext('A default route can not be a blackhole route.'),
                        $ref . '.interface'
                    ));
                }
            } elseif ($isZone) {
                $zone = substr($intf, strlen(self::ZONE_PREFIX));
                if (!isset($zones[$zone])) {
                    $messages->appendMessage(new Message(gettext('This SD-WAN zone does not exist.'), $ref . '.interface'));
                } elseif (empty($zones[$zone])) {
                    $messages->appendMessage(new Message(gettext('This SD-WAN zone has no members.'), $ref . '.interface'));
                }
            } elseif (!isset($ifs[$intf])) {
                $messages->appendMessage(new Message(gettext('Select an enabled interface.'), $ref . '.interface'));
            } elseif ((string)$route->gateway_mode === 'specify') {
                $gw = trim((string)$route->gateway);
                $gwFamily = Util::isIpv6Address($gw) ? 'inet6' : (Util::isIpv4Address($gw) ? 'inet' : '');
                if (\OPNsense\Policy\IpInput::error($gw, 'host') !== null) {
                    /* the field (PolicyIpField) already says why */
                } elseif ($gwFamily !== $family) {
                    $messages->appendMessage(new Message(
                        $family === 'inet' ? gettext('Enter the IPv4 address of the next hop.') : gettext('Enter the IPv6 address of the next hop.'),
                        $ref . '.gateway'
                    ));
                } else {
                    $nets = self::interfaceNetworks($intf, $family);
                    $onLink = empty($nets) || ($family === 'inet6' && Util::isLinkLocal($gw));
                    foreach ($nets as $net) {
                        $onLink = $onLink || Util::isIPInCIDR($gw, $net);
                    }
                    if (!$onLink) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('The gateway is not reachable on this interface (%s).'), implode(', ', $nets)),
                            $ref . '.gateway'
                        ));
                    }
                    foreach ($nets as $net) {
                        if (inet_pton($gw) === inet_pton(explode('/', $net)[0])) {
                            $messages->appendMessage(new Message(gettext('The gateway is an address of this firewall.'), $ref . '.gateway'));
                        }
                    }
                }
            }

            /* duplicates and equal distance (no multipath routing) */
            if (empty((string)$route->enabled)) {
                continue;
            }
            $mine = $this->destinations($route);
            foreach ($all as $otherUuid => $other) {
                if ($otherUuid === $uuid || empty((string)$other->enabled) || (string)$other->family !== $family) {
                    continue;
                }
                if (empty(array_intersect($mine, $this->destinations($other)))) {
                    continue;
                }
                $same = (string)$other->interface === $intf && (string)$other->gateway_mode === (string)$route->gateway_mode &&
                    trim((string)$other->gateway) === trim((string)$route->gateway);
                if ($same) {
                    $messages->appendMessage(new Message(
                        gettext('A route with this destination, interface and gateway already exists.'),
                        $ref . '.destination'
                    ));
                    break;
                }
                if ((string)$other->distance === (string)$route->distance) {
                    $messages->appendMessage(new Message(
                        gettext('Another route to this destination has the same distance. Equal cost multipath is not supported: give one of them a higher distance (it becomes the standby route).'),
                        $ref . '.distance'
                    ));
                    break;
                }
            }
        }
        $this->validatePolicyRoutes($messages, $validateFullModel, $ifs);
        return $messages;
    }

    /**
     * Policy routes: outgoing interface / gateway of forward routes, ports, ToS mask, negation.
     * An SD-WAN member interface may be the outgoing interface (one WAN forced for some traffic while the rest goes
     * by SD-WAN); zones and blackhole are not offered (the reference refuses a zone as outgoing interface).
     * @param \OPNsense\Base\Messages\Messages $messages
     * @param bool $validateFullModel
     * @param array $ifs interfaces()
     */
    private function validatePolicyRoutes($messages, bool $validateFullModel, array $ifs): void
    {
        foreach ($this->policy_routes->policy_route->iterateItems() as $route) {
            if (!$validateFullModel && !$route->isFieldChanged()) {
                continue;
            }
            $ref = $route->__reference;
            $family = (string)$route->family;
            $intf = (string)$route->interface;
            foreach (['source', 'destination'] as $field) {
                $entries = array_filter(explode(',', (string)$route->$field), 'strlen');
                if (!empty((string)$route->{$field . '_not'}) && count($entries) > 1) {
                    $messages->appendMessage(new Message(
                        gettext('Negation needs a single entry (use an address group to negate several addresses).'),
                        $ref . '.' . $field
                    ));
                }
            }
            if ((string)$route->internet_service !== '' && !in_array((string)$route->destination, ['', 'any'], true)) {
                $messages->appendMessage(new Message(
                    gettext('Use either destination addresses or internet services.'),
                    $ref . '.internet_service'
                ));
            }
            $proto = (int)(string)$route->protocol;
            if (in_array($proto, [6, 17, 132], true)) {
                foreach (['src', 'dst'] as $side) {
                    if ((int)(string)$route->{$side . '_port_start'} > (int)(string)$route->{$side . '_port_end'}) {
                        $messages->appendMessage(new Message(
                            gettext('The first port of the range is higher than the last one.'),
                            $ref . '.' . $side . '_port_end'
                        ));
                    }
                }
            }
            $mask = (string)$route->tos_mask;
            if (preg_match('/^0x[0-9a-fA-F]{2}$/', $mask) && preg_match('/^0x[0-9a-fA-F]{2}$/', (string)$route->tos)) {
                if (\OPNsense\PolicyRoute\PolicyRoutes::tosValues(hexdec(substr((string)$route->tos, 2)), hexdec(substr($mask, 2))) === []) {
                    $messages->appendMessage(new Message(
                        gettext('The bit mask leaves too many type of service values open: set at least four of the six DSCP bits (e.g. 0xfc).'),
                        $ref . '.tos_mask'
                    ));
                }
            }
            if ((string)$route->action !== 'forward') {
                continue;
            }
            if ($intf !== '' && !isset($ifs[$intf])) {
                $messages->appendMessage(new Message(gettext('Select an enabled interface.'), $ref . '.interface'));
                continue;
            }
            if ((string)$route->gateway_mode === 'dynamic') {
                if ($intf === '') {
                    $messages->appendMessage(new Message(gettext('A dynamic gateway needs the outgoing interface.'), $ref . '.interface'));
                }
                continue;
            }
            $gw = trim((string)$route->gateway);
            if (self::familyOf($gw) !== $family || !Util::isIpAddress($gw)) {
                $messages->appendMessage(new Message(
                    $family === 'inet' ? gettext('Enter the IPv4 address of the next hop.') : gettext('Enter the IPv6 address of the next hop.'),
                    $ref . '.gateway'
                ));
                continue;
            }
            $candidates = $intf !== '' ? [$intf] : array_keys($ifs);
            $found = null;
            foreach ($candidates as $key) {
                $nets = self::interfaceNetworks($key, $family);
                if ($intf !== '' && (empty($nets) || ($family === 'inet6' && Util::isLinkLocal($gw)))) {
                    $found = $key;
                }
                foreach ($nets as $net) {
                    if (inet_pton($gw) === inet_pton(explode('/', $net)[0])) {
                        $messages->appendMessage(new Message(gettext('The gateway is an address of this firewall.'), $ref . '.gateway'));
                        continue 3;
                    }
                    if (Util::isIPInCIDR($gw, $net)) {
                        $found = $key;
                    }
                }
            }
            if ($found === null) {
                $messages->appendMessage(new Message(
                    $intf !== '' ? sprintf(gettext('The gateway is not reachable on this interface (%s).'), implode(', ', self::interfaceNetworks($intf, $family)))
                        : gettext('No interface network holds this gateway: select the outgoing interface.'),
                    $ref . '.gateway'
                ));
            }
        }
    }

    /**
     * @param object $route route node
     * @return array normalized destination networks of the route's family
     */
    public function destinations($route): array
    {
        $family = (string)$route->family;
        if ((string)$route->dst_type === 'subnet') {
            $norm = self::normalize((string)$route->destination);
            return $norm !== '' && self::familyOf($norm) === $family ? [$norm] : [];
        }
        $alias = self::aliasNetworks((string)$route->dst_address);
        return $alias === null ? [] : array_values(array_filter($alias['entries'], fn($n) => self::familyOf($n) === $family));
    }
}
