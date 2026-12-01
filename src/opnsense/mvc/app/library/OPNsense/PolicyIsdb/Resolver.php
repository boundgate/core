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

namespace OPNsense\PolicyIsdb;

/**
 * Resolve internet services and internet service groups into pf tables with their protocol and ports, for the
 * policy compiler.
 *
 *   $resolver = new Resolver();
 *   $resolver->exists('Microsoft-Office365.Exchange');      // predefined, custom service or group
 *   $resolver->direction('Tor-Exit.Node');                  // 'destination' | 'source' | 'both' | null
 *   foreach ($resolver->resolve('Zoom-Meeting') as $t) {
 *       // $t = ['table' => '__isdb_3f2a...', 'family' => 'inet', 'proto' => 'udp', 'ports' => '3478-3479,8801-8810',
 *       //       'file' => '/var/db/ospolicy/isdb/tables/__isdb_3f2a....txt', 'count' => 50,
 *       //       'origin' => 'vendor', 'ports_origin' => 'vendor', 'service' => 'Zoom-Meeting']
 *   }
 *
 * Tuple contract:
 *   table   pf table name (max 19 characters, "__isdb_" + 12 hex digits). Identical address sets share one table.
 *           isdb.py loads every table with "pfctl -t <table> -T replace -f <file>" after each update, so contents
 *           change without a filter reload. A ruleset that uses a table should declare it as
 *           "table <__isdb_x> persist file "<file>"", which also fills it at boot and on every filter reload.
 *   family  'inet' | 'inet6' (one table holds one family)
 *   proto   'tcp' | 'udp' | 'icmp' | 'ipv6-icmp', or '' for source direction services: their address set only
 *           identifies the peer, the Service of the policy decides protocol and ports
 *   ports   destination ports, comma separated numbers and ranges "a-b" (pf: "port { 80, 443, 8000:8080 }"),
 *           '' for icmp and for proto ''. Never "any" for TCP / UDP.
 *   origin  'vendor' (list downloaded from the vendor), 'curated' (catalogue facts or AS numbers), 'custom'
 *   ports_origin  'vendor' (published by the vendor), 'curated' (catalogue default), 'custom', '' (no ports)
 *
 * A service without downloaded data (yet) resolves to no tuples: a policy using it must match nothing,
 * never everything. Use status() to tell the user.
 * @package OPNsense\PolicyIsdb
 */
class Resolver
{
    public const INDEX = '/var/db/ospolicy/isdb/index.json';

    private array $index;
    private ?array $groups = null;

    /**
     * @param string|null $indexFile index written by isdb.py (tests may pass another file)
     */
    public function __construct(?string $indexFile = null)
    {
        $data = json_decode((string)@file_get_contents($indexFile ?? self::INDEX), true);
        $this->index = is_array($data) ? $data : [];
        $this->index += ['services' => [], 'tables' => [], 'built' => 0];
    }

    /**
     * @return array group name => ['direction' => ..., 'members' => [names], 'uuid' => ...]
     */
    public function groups(): array
    {
        if ($this->groups === null) {
            $this->groups = [];
            foreach ((new PolicyIsdb())->groups->group->iterateItems() as $uuid => $grp) {
                $this->groups[(string)$grp->name] = [
                    'uuid' => $uuid,
                    'direction' => (string)$grp->direction,
                    'members' => array_values(array_filter(explode(',', (string)$grp->members))),
                    'description' => (string)$grp->description,
                ];
            }
        }
        return $this->groups;
    }

    /**
     * @return array service name => index entry (vendor, direction, origin, status, updated, v4, v6, tuples, ...)
     *               predefined and custom services; services of the catalogue missing in the index are not listed
     */
    public function services(): array
    {
        return $this->index['services'];
    }

    /**
     * @return int unix time the index was built, 0 when never
     */
    public function built(): int
    {
        return (int)$this->index['built'];
    }

    /**
     * @return array table name => ['family', 'count', 'file']
     */
    public function tables(): array
    {
        return $this->index['tables'];
    }

    /**
     * @param string $name internet service or group
     * @return bool
     */
    public function isGroup(string $name): bool
    {
        return isset($this->groups()[$name]);
    }

    /**
     * @param string $name internet service or group
     * @return bool known (even when no data has been downloaded yet)
     */
    public function exists(string $name): bool
    {
        return isset($this->index['services'][$name]) || Catalog::service($name) !== null || $this->isGroup($name);
    }

    /**
     * @param string $name internet service or group
     * @return string|null 'destination' | 'source' | 'both', null when unknown
     */
    public function direction(string $name): ?string
    {
        if ($this->isGroup($name)) {
            return $this->groups()[$name]['direction'];
        }
        if (isset($this->index['services'][$name])) {
            return $this->index['services'][$name]['direction'];
        }
        $svc = Catalog::service($name);
        return $svc !== null ? $svc['direction'] : null;
    }

    /**
     * @param string $name internet service or group
     * @return string 'ok' | 'partial' (some sources missing) | 'nodata' | 'disabled' | 'empty' | 'unknown'
     *                groups report the worst state of their members
     */
    public function status(string $name): string
    {
        if ($this->isGroup($name)) {
            $order = ['ok' => 0, 'partial' => 1, 'empty' => 2, 'disabled' => 3, 'nodata' => 4, 'unknown' => 5];
            $worst = 'ok';
            foreach ($this->groups()[$name]['members'] as $member) {
                $state = $this->status($member);
                $worst = $order[$state] > $order[$worst] ? $state : $worst;
            }
            return $worst;
        }
        if (isset($this->index['services'][$name])) {
            return $this->index['services'][$name]['status'];
        }
        return Catalog::service($name) !== null ? 'nodata' : 'unknown';
    }

    /**
     * Tuples of a service, or of all members of a group, deduplicated.
     * @param string $name internet service or group
     * @param string|null $family only 'inet' or 'inet6' tuples
     * @return array list of ['table', 'family', 'proto', 'ports', 'file', 'count', 'origin', 'ports_origin', 'service']
     */
    public function resolve(string $name, ?string $family = null): array
    {
        $names = $this->isGroup($name) ? $this->groups()[$name]['members'] : [$name];
        $result = [];
        foreach ($names as $svcName) {
            foreach ($this->index['services'][$svcName]['tuples'] ?? [] as $tuple) {
                if ($family !== null && $tuple['family'] !== $family) {
                    continue;
                }
                $key = implode('|', [$tuple['table'], $tuple['proto'], $tuple['ports']]);
                if (isset($result[$key])) {
                    continue;
                }
                $result[$key] = [
                    'table' => $tuple['table'],
                    'family' => $tuple['family'],
                    'proto' => $tuple['proto'],
                    'ports' => $tuple['ports'],
                    'file' => $this->index['tables'][$tuple['table']]['file'] ?? '',
                    'count' => (int)$tuple['count'],
                    'origin' => $tuple['origin'],
                    'ports_origin' => $tuple['ports_origin'],
                    'service' => $svcName,
                ];
            }
        }
        return array_values($result);
    }

    /**
     * Short protocol / port summary, e.g. ['TCP/80,443', 'UDP/443'] or [] for source direction services
     * @param array $tuples index or resolve() tuples
     * @return array
     */
    public static function summary(array $tuples): array
    {
        $result = [];
        foreach ($tuples as $tuple) {
            if ($tuple['proto'] === '') {
                continue;
            }
            $proto = $tuple['proto'] === 'ipv6-icmp' ? 'ICMP' : strtoupper($tuple['proto']);
            $text = $tuple['ports'] !== '' ? $proto . '/' . $tuple['ports'] : $proto;
            $result[$text] = [$proto, $text];
        }
        $order = ['TCP' => 0, 'UDP' => 1, 'ICMP' => 2];
        usort($result, fn($a, $b) => [$order[$a[0]] ?? 3, $a[1]] <=> [$order[$b[0]] ?? 3, $b[1]]);
        return array_column($result, 1);
    }
}
