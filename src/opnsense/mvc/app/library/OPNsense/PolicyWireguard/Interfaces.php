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
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;

/**
 * WireGuard interfaces (stock instances wgN) for the other pages: interface list nesting, Local-In, routes.
 */
class Interfaces
{
    /**
     * @return array assigned interface key => [name, uuid, device, parent (port key), local, enabled, peers, remote]
     *               (remote: tunnel address of the only peer, the SD-WAN member hook; '' otherwise)
     */
    public static function tunnelInterfaces(): array
    {
        $result = [];
        try {
            $servers = new Server();
            $side = new PolicyWireguard();
            $clients = new Client();
        } catch (\Throwable $e) {
            return $result;
        }
        $cfg = Config::getInstance()->object();
        $byDevice = [];
        foreach ($cfg->interfaces->children() as $key => $node) {
            $byDevice[(string)$node->if] = $key;
        }
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            $device = (string)$server->interface;
            if (!isset($byDevice[$device])) {
                continue;
            }
            $inst = $side->instanceOf($uuid);
            $peers = array_values(array_filter(explode(',', (string)$server->peers)));
            $remote = '';
            if (count($peers) === 1) {
                $peer = $clients->getNodeByReference('clients.client.' . $peers[0]);
                foreach (Apply::splitAllowed($peer !== null ? (string)$peer->tunneladdress : '')[0] as $addr) {
                    if (strpos($addr, ':') === false) {
                        $remote = explode('/', $addr)[0];
                        break;
                    }
                }
            }
            $result[$byDevice[$device]] = [
                'name' => (string)$server->name,
                'uuid' => $uuid,
                'device' => $device,
                'parent' => $inst !== null ? (string)$inst->interface : '',
                'local' => (string)$server->tunneladdress,
                'enabled' => !empty((string)$server->enabled),
                'peers' => count($peers),
                'remote' => $remote,
            ];
        }
        return $result;
    }

    /**
     * @return array port key => ['descr', 'device', 'address'] candidates for the parent (outgoing) interface
     */
    public static function ports(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            $dev = (string)$node->if;
            if (empty((string)$node->enable) || $dev === '' || $dev === 'lo0' || !empty((string)$node->virtual) ||
                preg_match('/^(wg|ipsec|enc|ovpn[sc]?|tun|lo)[0-9]/', $dev)) {
                continue;
            }
            $result[$key] = [
                'descr' => (string)$node->descr ?: strtoupper($key),
                'device' => $dev,
                'address' => self::address($node),
            ];
        }
        return $result;
    }

    /** @return bool the stock WireGuard service is switched on */
    public static function serviceEnabled(): bool
    {
        return (string)(new General())->enabled === '1';
    }

    /** @return string IPv4 address of an interface node (static, else the current one of the device) */
    public static function address($node): string
    {
        $v4 = (string)$node->ipaddr;
        if (filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $v4;
        }
        $out = [];
        exec('/sbin/ifconfig ' . escapeshellarg((string)$node->if) . ' inet 2>/dev/null', $out);
        foreach ($out as $line) {
            if (preg_match('/^\s+inet ([0-9.]+) /', $line, $m) && !str_starts_with($m[1], '169.254.')) {
                return $m[1];
            }
        }
        return '';
    }
}
