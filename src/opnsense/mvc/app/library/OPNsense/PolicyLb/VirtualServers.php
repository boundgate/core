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

/**
 * Read only view of the virtual servers and health checks (configuration section //OPNsense/PolicyLb), cheap to
 * use from other modules (policy validation, compiler, where-used index) without instantiating the model.
 * @package OPNsense\PolicyLb
 */
class VirtualServers
{
    /* types the proxy terminates TLS for (the reference: SSL offloading) */
    const TLS_TYPES = ['https', 'imaps', 'pop3s', 'smtps', 'ssl'];
    const HTTP_TYPES = ['http', 'https'];
    /* reference types no proxy can serve (listed as not supported) */
    const UNSUPPORTED_TYPES = ['udp', 'ip'];
    /* HAProxy object names and descriptions of the generated objects */
    const PREFIX = 'lbvs_';
    const HC_PREFIX = 'lbhc_';
    const MARKER = '[policylb]';
    /* description of the IP alias virtual IPs added for virtual server addresses */
    const VIP_MARKER = '[policylb] vs ';

    /** @var array|null name => record */
    private static $cache = null;

    public static function flush(): void
    {
        self::$cache = null;
    }

    /**
     * @param string $json realservers field
     * @return array|null normalised list, null when not a JSON list
     */
    public static function realServers(string $json): ?array
    {
        $data = json_decode($json === '' ? '[]' : $json, true);
        if (!is_array($data) || ($data !== [] && array_keys($data) !== range(0, count($data) - 1))) {
            return null;
        }
        $result = [];
        foreach ($data as $row) {
            if (!is_array($row)) {
                return null;
            }
            $result[] = [
                'ip' => strtolower(trim((string)($row['ip'] ?? ''))),
                'port' => (string)($row['port'] ?? '') === '' ? 0 : (int)$row['port'],
                'weight' => (string)($row['weight'] ?? '') === '' ? 1 : (int)$row['weight'],
                'max_connections' => (int)($row['max_connections'] ?? 0),
                'status' => in_array($row['status'] ?? '', ['active', 'standby', 'disable'], true) ? $row['status'] : 'active',
                'healthcheck' => in_array($row['healthcheck'] ?? '', ['vip', 'enable', 'disable'], true) ? $row['healthcheck'] : 'vip',
                'http_host' => strtolower(trim((string)($row['http_host'] ?? ''))),
                /* seconds a recovered server waits before it gets traffic again (reference holddown-interval) */
                'holddown' => (string)($row['holddown'] ?? '') === '' ? 300 : (int)$row['holddown'],
            ];
        }
        return $result;
    }

    /**
     * @param string $value addresses field
     * @return array list of addresses (lower case, unique)
     */
    public static function addressList(string $value): array
    {
        return array_values(array_unique(array_filter(array_map(fn($a) => strtolower(trim($a)), explode(',', $value)), 'strlen')));
    }

    /**
     * @return array name => ['uuid', 'enabled' => bool, 'type', 'interface', 'addresses' => [], 'port' => int,
     *               'http_redirect' => bool, 'log' => bool, 'monitor' => uuid]
     */
    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }
        self::$cache = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->xpath('/opnsense/OPNsense/PolicyLb/vservers/vserver') ?: [] as $node) {
            $name = (string)$node->name;
            if ($name === '') {
                continue;
            }
            self::$cache[$name] = [
                'uuid' => (string)$node['uuid'],
                'name' => $name,
                'enabled' => (string)$node->enabled === '1',
                'type' => (string)$node->type,
                'interface' => (string)$node->interface !== '' ? (string)$node->interface : 'any',
                'addresses' => self::addressList((string)$node->addresses),
                'port' => (int)(string)$node->port,
                'http_redirect' => (string)$node->http_redirect === '1' && (string)$node->type === 'https',
                'log' => (string)$node->log === '1',
                'monitor' => (string)$node->monitor,
                'comments' => (string)$node->comments,
            ];
        }
        return self::$cache;
    }

    /**
     * @param string $uuid virtual server
     * @return array its real servers (realServers() format)
     */
    public static function realServersOf(string $uuid): array
    {
        foreach (Config::getInstance()->object()->xpath('/opnsense/OPNsense/PolicyLb/vservers/vserver') ?: [] as $node) {
            if ((string)$node['uuid'] === $uuid) {
                return self::realServers((string)$node->realservers) ?? [];
            }
        }
        return [];
    }

    /**
     * @param string $entry policy destination entry
     * @return array|null virtual server record
     */
    public static function byName(string $entry): ?array
    {
        return self::all()[$entry] ?? null;
    }

    /**
     * @param array $vs all() record
     * @return array listening TCP ports (the virtual server port, 80 for the HTTP to HTTPS redirect)
     */
    public static function ports(array $vs): array
    {
        $ports = [$vs['port']];
        if ($vs['http_redirect'] && $vs['port'] !== 80) {
            $ports[] = 80;
        }
        return $ports;
    }

    /**
     * @param string $address IP address
     * @return string inet | inet6
     */
    public static function family(string $address): string
    {
        return strpos($address, ':') !== false ? 'inet6' : 'inet';
    }
}
