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

namespace OPNsense\PolicyWireguard;

use OPNsense\Core\Config;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\Server;

/**
 * Device configuration (wg-quick format) of a remote access peer. Allowed IPs = the interface's device networks
 * (full tunnel, or the global split list) plus the peer's additional networks (split tunnel only); address objects
 * are resolved on every call. WireGuard can not push a changed configuration to a device: the hash of the
 * configuration last shown / downloaded is kept per peer (config_hash) and compared to the current one.
 */
class DeviceConfig
{
    const FULL = ['0.0.0.0/0', '::/0'];

    private static function lines(string $value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[,\s]+/', $value)), 'strlen'));
    }

    /** contains: CIDR $outer covers CIDR $inner */
    private static function covers(string $outer, string $inner): bool
    {
        [$oa, $ob] = array_pad(explode('/', $outer), 2, null);
        [$ia, $ib] = array_pad(explode('/', $inner), 2, null);
        $o = @inet_pton($oa);
        $i = @inet_pton($ia);
        if ($o === false || $i === false || strlen($o) !== strlen($i)) {
            return false;
        }
        $ob = $ob === null ? strlen($o) * 8 : (int)$ob;
        $ib = $ib === null ? strlen($i) * 8 : (int)$ib;
        if ($ob > $ib) {
            return false;
        }
        $bytes = intdiv($ob, 8);
        if (substr($o, 0, $bytes) !== substr($i, 0, $bytes)) {
            return false;
        }
        $rest = $ob % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($o[$bytes]) & $mask) === (ord($i[$bytes]) & $mask);
    }

    /** deduplicated CIDRs without entries covered by another one, IPv4 first */
    public static function merge(array $cidrs): array
    {
        $cidrs = array_values(array_unique(array_map([Apply::class, 'networkOf'], $cidrs)));
        usort($cidrs, function ($a, $b) {
            $fa = strpos($a, ':') !== false;
            $fb = strpos($b, ':') !== false;
            return $fa !== $fb ? ($fa ? 1 : -1) : ((int)explode('/', $a)[1] - (int)explode('/', $b)[1]);
        });
        $kept = [];
        foreach ($cidrs as $c) {
            foreach ($kept as $k) {
                if (self::covers($k, $c)) {
                    continue 2;
                }
            }
            $kept[] = $c;
        }
        return $kept;
    }

    /**
     * @return array|null ['config' => text (with the private key), 'hash', 'allowed' => [...], 'dns' => [...], 'full' => bool,
     *                     'endpoint_missing' => bool, 'name'] or null (no stored private key / no interface)
     */
    public static function build(string $uuid, bool $requireKey = true): ?array
    {
        $servers = new Server();
        $client = (new Client())->getNodeByReference('clients.client.' . $uuid);
        if ($client === null || ($requireKey && (string)$client->privkey === '')) {
            return null;
        }
        $server = null;
        $serverUuid = '';
        foreach ($servers->servers->server->iterateItems() as $sid => $node) {
            if (in_array($uuid, explode(',', (string)$node->peers), true)) {
                $server = $node;
                $serverUuid = $sid;
                break;
            }
        }
        if ($server === null) {
            return null;
        }
        $side = new PolicyWireguard();
        $inst = $side->instanceOf($serverUuid);
        $peer = $side->peerOf($uuid);
        [$hosts] = Apply::splitAllowed((string)$client->tunneladdress);
        /* three levels added up: global, interface, this device; full tunnel at any level wins */
        $global = $side->general;
        $instName = (string)$server->name;
        $levels = [
            [gettext('Global'), (string)$global->client_mode === 'full', self::lines((string)$global->client_allowed)],
            [$instName, $inst !== null && (string)$inst->client_mode === 'full', self::lines($inst !== null ? (string)$inst->client_allowed : '')],
            [gettext('this device'), false, self::lines($peer !== null ? (string)$peer->client_allowed : '')],
        ];
        $full = false;
        $fullFrom = '';
        foreach ($levels as [$label, $isFull]) {
            if ($isFull && !$full) {
                $full = true;
                $fullFrom = $label;
            }
        }
        $sources = [];
        if ($full) {
            $allowed = self::FULL;
            foreach ($allowed as $c) {
                $sources[] = ['cidr' => $c, 'from' => $fullFrom];
            }
        } else {
            $all = [];
            foreach ($levels as [$label, , $entries]) {
                foreach (AddressObjects::resolve($entries) as $c) {
                    $all[] = $c;
                    $sources[] = ['cidr' => Apply::networkOf($c), 'from' => $label];
                }
            }
            /* the interface's own tunnel subnets: the device reaches the firewall's tunnel address */
            foreach (self::lines((string)$server->tunneladdress) as $own) {
                $all[] = $own;
                $sources[] = ['cidr' => Apply::networkOf($own), 'from' => $instName . ' ' . gettext('(tunnel)')];
            }
            $allowed = self::merge($all);
        }
        /* DNS like the DHCP server's option: device -> interface -> global, "This firewall" = the interface's tunnel addresses */
        $firewall = array_map(fn($a) => explode('/', $a)[0], self::lines((string)$server->tunneladdress));
        $globalDns = function () use ($global, $firewall) {
            switch ((string)$global->dns_mode) {
                case 'firewall':
                    return [$firewall, gettext('Global: this firewall')];
                case 'specify':
                    return [AddressObjects::resolve(self::lines((string)$global->client_dns), true), gettext('Global')];
            }
            return [[], gettext('Global: none')];
        };
        $instDns = function () use ($inst, $firewall, $globalDns, $instName) {
            switch ($inst !== null ? (string)$inst->dns_mode : 'global') {
                case 'firewall':
                    return [$firewall, $instName . ': ' . gettext('this firewall')];
                case 'specify':
                    return [AddressObjects::resolve(self::lines((string)$inst->client_dns), true), $instName];
            }
            return $globalDns();
        };
        switch ($peer !== null ? (string)$peer->dns_mode : 'interface') {
            case 'global':
                [$dns, $dnsFrom] = $globalDns();
                break;
            case 'specify':
                [$dns, $dnsFrom] = [AddressObjects::resolve(self::lines((string)$peer->client_dns), true), gettext('this device')];
                break;
            default:
                [$dns, $dnsFrom] = $instDns();
        }
        $host = $peer !== null && (string)$peer->client_endpoint !== '' ? (string)$peer->client_endpoint : ($inst !== null ? (string)$inst->endpoint : '');
        if ($host === '' && $inst !== null && (string)$inst->interface !== '') {
            $node = Config::getInstance()->object()->interfaces->{(string)$inst->interface} ?? null;
            $host = $node !== null ? Interfaces::address($node) : '';
        }
        $port = (string)$server->port !== '' ? (string)$server->port : '51820';
        $keepalive = (string)$client->keepalive !== '' ? (string)$client->keepalive
            : ($inst !== null && (string)$inst->client_keepalive !== '0' ? (string)$inst->client_keepalive : '');
        $body = ['Address = ' . implode(', ', $hosts)];
        if (!empty($dns)) {
            $body[] = 'DNS = ' . implode(', ', $dns);
        }
        if ((string)$server->mtu !== '') {
            $body[] = 'MTU = ' . (string)$server->mtu;
        }
        $body[] = '';
        $body[] = '[Peer]';
        $body[] = 'PublicKey = ' . (string)$server->pubkey;
        if ((string)$client->psk !== '') {
            $body[] = 'PresharedKey = ' . (string)$client->psk;
        }
        $body[] = 'AllowedIPs = ' . implode(', ', $allowed);
        if ($host !== '') {
            $body[] = 'Endpoint = ' . (strpos($host, ':') !== false ? '[' . $host . ']' : $host) . ':' . $port;
        }
        if ($keepalive !== '' && $keepalive !== '0') {
            $body[] = 'PersistentKeepalive = ' . $keepalive;
        }
        $tail = implode("\n", $body) . "\n";
        /* the hash names the device's key by its public key, never the private key */
        $hash = hash('sha256', '[Interface]' . "\n" . 'Key = ' . (string)$client->pubkey . "\n" . $tail);
        return [
            'config' => "[Interface]\nPrivateKey = " . (string)$client->privkey . "\n" . $tail,
            'hash' => $hash,
            'allowed' => $allowed,
            'sources' => $sources,
            'dns' => $dns,
            'dns_from' => $dnsFrom,
            'full' => $full,
            'full_from' => $fullFrom,
            'endpoint_missing' => $host === '',
            'name' => (string)$client->name,
        ];
    }
}
