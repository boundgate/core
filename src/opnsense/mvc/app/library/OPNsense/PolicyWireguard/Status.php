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

use OPNsense\Core\Backend;
use OPNsense\Policy\References;
use OPNsense\PolicyUser\PolicyUser;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\Server;

/**
 * Runtime rows of the WireGuard peers and interfaces (no secrets): VPN > WireGuard lists and Dashboard > WireGuard Monitor.
 */
class Status
{
    private static function runtime(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_wireguard status')), true);
        return is_array($data) ? $data : ['devices' => []];
    }

    private static function lines($value): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/[,\s]+/', (string)$value))));
    }

    private static function users(): array
    {
        $result = [];
        foreach ((new PolicyUser())->users->user->iterateItems() as $uuid => $user) {
            $result[$uuid] = (string)$user->name;
        }
        return $result;
    }

    private static function configStale(string $uuid, $peer, $client): bool
    {
        if ($peer === null || (string)$peer->config_hash === '' || (string)$peer->kind === 'site' || (string)$client->privkey === '') {
            return false;
        }
        $built = DeviceConfig::build($uuid);
        return $built !== null && $built['hash'] !== (string)$peer->config_hash;
    }

    /** @return array instance uuid => stock node */
    public static function instanceOfPeer(Server $servers, string $peerUuid): array
    {
        $result = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            if (in_array($peerUuid, explode(',', (string)$server->peers), true)) {
                $result[$uuid] = $server;
            }
        }
        return $result;
    }

    public static function peers(): array
    {
        $servers = new Server();
        $clients = new Client();
        $side = new PolicyWireguard();
        $users = self::users();
        $rt = self::runtime()['devices'] ?? [];
        $now = time();
        $rows = [];
        foreach ($clients->clients->client->iterateItems() as $uuid => $client) {
            $peer = $side->peerOf($uuid);
            $instances = self::instanceOfPeer($servers, $uuid);
            $inst = reset($instances) ?: null;
            $instUuid = (string)key($instances);
            $device = $inst !== null ? (string)$inst->interface : '';
            $state = $rt[$device]['peers'][(string)$client->pubkey] ?? null;
            [$hosts, $nets] = Apply::splitAllowed((string)$client->tunneladdress);
            $hs = (int)($state['handshake'] ?? 0);
            $age = $hs > 0 ? $now - $hs : null;
            if ($peer !== null && (string)$peer->suspended !== '') {
                $status = 'suspended';
            } elseif (empty((string)$client->enabled) || $inst === null || empty((string)$inst->enabled)) {
                $status = 'disabled';
            } elseif ($age !== null && $age <= Apply::STALE_AFTER) {
                $status = 'up';
            } elseif ($age !== null) {
                $status = 'idle';
            } else {
                $status = 'never';
            }
            $userUuid = $peer !== null ? (string)$peer->user : '';
            $owner = $peer !== null ? Owners::of($peer, $users) : ['label' => '', 'source' => 'local'];
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$client->name,
                'enabled' => (string)$client->enabled,
                'instance' => $instUuid,
                'instance_name' => $inst !== null ? (string)$inst->name : '',
                'device' => $device,
                'kind' => $peer !== null ? (string)$peer->kind : ($userUuid !== '' ? 'device' : (count($nets) ? 'site' : 'device')),
                'user' => $owner['label'],
                'user_source' => $owner['source'],
                'user_uuid' => $userUuid,
                'tunnel' => array_map(fn($a) => explode('/', $a)[0], $hosts),
                'networks' => $nets,
                'endpoint' => (string)$client->serveraddress !== '' ? (string)$client->serveraddress .
                    ((string)$client->serverport !== '' ? ':' . (string)$client->serverport : '') : '',
                'current_endpoint' => $state['endpoint'] ?? '',
                'handshake' => $hs,
                'handshake_age' => $age,
                'rx' => (int)($state['rx'] ?? 0),
                'tx' => (int)($state['tx'] ?? 0),
                'status' => $status,
                'suspended' => $peer !== null ? (string)$peer->suspended : '',
                'privkey_set' => (string)$client->privkey !== '' ? '1' : '0',
                /* device configuration changed since it was last shown / downloaded (WireGuard can not push it) */
                'config_stale' => self::configStale($uuid, $peer, $client),
                'psk_set' => (string)$client->psk !== '' ? '1' : '0',
                'comments' => $peer !== null ? (string)$peer->comments : '',
            ];
        }
        return ['rows' => $rows];
    }

    public static function instances(): array
    {
        $servers = new Server();
        $clients = new Client();
        $side = new PolicyWireguard();
        $rt = self::runtime()['devices'] ?? [];
        $ports = Interfaces::ports();
        $ifs = Interfaces::tunnelInterfaces();
        $ifkeyOf = [];
        foreach ($ifs as $ifkey => $row) {
            $ifkeyOf[$row['uuid']] = $ifkey;
        }
        $now = time();
        $rows = [];
        foreach ($servers->servers->server->iterateItems() as $uuid => $server) {
            $inst = $side->instanceOf($uuid);
            $device = (string)$server->interface;
            $peers = array_values(array_filter(explode(',', (string)$server->peers)));
            $up = 0;
            foreach ($peers as $peerUuid) {
                $client = $clients->getNodeByReference('clients.client.' . $peerUuid);
                $hs = $client !== null ? (int)($rt[$device]['peers'][(string)$client->pubkey]['handshake'] ?? 0) : 0;
                $up += $hs > 0 && $now - $hs <= Apply::STALE_AFTER ? 1 : 0;
            }
            $parent = $inst !== null ? (string)$inst->interface : '';
            $ifkey = $ifkeyOf[$uuid] ?? '';
            $rows[] = [
                'uuid' => $uuid,
                'name' => (string)$server->name,
                'enabled' => (string)$server->enabled,
                'device' => $device,
                'interface' => $parent,
                'interface_descr' => $ports[$parent]['descr'] ?? $parent,
                'port' => (string)$server->port,
                'tunnel' => self::lines((string)$server->tunneladdress),
                'pubkey' => (string)$server->pubkey,
                'peers' => count($peers),
                'peers_up' => $up,
                'link' => empty((string)$server->enabled) ? 'disabled' : (!empty($rt[$device]['up']) ? 'up' : 'down'),
                'ifkey' => $ifkey,
                'role' => $inst !== null ? ((string)$inst->role ?: 'server') : 'server',
                'gateways' => $inst !== null && (string)$inst->role === 'upstream' ? Apply::upstreamGateways($server, $inst) : (object)[],
                'comments' => $inst !== null ? (string)$inst->comments : '',
                'refs' => $ifkey !== '' ? array_values(array_map(fn($e) => ['label' => $e['label'], 'url' => $e['url'] ?? null],
                    array_filter(References::find('interface', $ifkey), fn($e) => empty($e['implicit'])))) : [],
            ];
        }
        return ['rows' => $rows];
    }
}
