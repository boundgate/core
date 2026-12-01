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

namespace OPNsense\Policy;

/**
 * Translate service objects into pf rule fragments (FilterRule / SNatRule conventions)
 * and map observed connections back to a service name.
 * @package OPNsense\Policy
 */
class ServiceResolver
{
    private const PROTOCOL_MAP = [
        'TCP' => 'tcp',
        'UDP' => 'udp',
        'TCP/UDP' => 'tcp/udp',
        'ICMP' => 'icmp',
        'ICMPv6' => 'ipv6-icmp',
    ];

    /**
     * @var array|null compiled services, uuid => [name, protocol, dst_ranges, src_ranges, icmptype, dynamic kind, none]
     */
    private static $services = null;

    /**
     * @var array|null group uuid => list of member service uuids
     */
    private static $groups = null;

    /**
     * load (once per process) and compile all service objects and groups
     */
    private static function load(): void
    {
        if (self::$services !== null) {
            return;
        }
        self::$services = [];
        self::$groups = [];
        $mdl = new Service();
        $admin_ports = AdminPorts::current();
        foreach ($mdl->services->service->iterateItems() as $uuid => $node) {
            $dynamic = (string)$node->dynamic;
            if ($dynamic !== '') {
                /* ADMIN-HTTPS / ADMIN-HTTP / ADMIN-SSH / ADMIN-SNMP: the port of the management service right now */
                $port = AdminPorts::port($dynamic, $admin_ports);
                self::$services[$uuid] = [
                    'name' => (string)$node->name,
                    'protocol' => AdminPorts::protocol($dynamic),
                    'dst' => $port !== null ? [[(int)$port, (int)$port]] : [],
                    'src' => [],
                    'icmptype' => null,
                    'dynamic' => $dynamic,
                    /* nothing to match (HTTP redirect disabled): resolves to no rule, never to "any port" */
                    'none' => $port === null,
                ];
                continue;
            }
            $protocol = (string)$node->protocol;
            if ($protocol == 'IP') {
                $pf_proto = (string)$node->ipproto !== '' ? (string)$node->ipproto : 'any';
            } else {
                $pf_proto = self::PROTOCOL_MAP[$protocol] ?? 'any';
            }
            $is_port_proto = in_array($pf_proto, ['tcp', 'udp', 'tcp/udp'], true);
            $is_icmp = in_array($pf_proto, ['icmp', 'ipv6-icmp'], true);
            self::$services[$uuid] = [
                'name' => (string)$node->name,
                'protocol' => $pf_proto,
                'dst' => $is_port_proto ? (Service::parsePorts((string)$node->dst_ports) ?? []) : [],
                'src' => $is_port_proto ? (Service::parsePorts((string)$node->src_ports) ?? []) : [],
                'icmptype' => $is_icmp && (string)$node->icmptype !== '' ? (string)$node->icmptype : null,
                'dynamic' => '',
                'none' => false,
            ];
        }
        foreach ($mdl->groups->group->iterateItems() as $uuid => $node) {
            self::$groups[$uuid] = array_filter(explode(',', (string)$node->members));
        }
    }

    /**
     * forget cached services, e.g. after the model has been changed in the same process
     */
    public static function reset(): void
    {
        self::$services = null;
        self::$groups = null;
    }

    /**
     * @param array $range [low, high]
     * @return string pf port notation ("80" or "8000:8080")
     */
    private static function portString(array $range): string
    {
        return $range[0] == $range[1] ? (string)$range[0] : $range[0] . ':' . $range[1];
    }

    /**
     * @param string $name service name
     * @return array rule fragment matching anything
     */
    private static function anyEntry(string $name): array
    {
        return ['protocol' => 'any', 'to_port' => null, 'from_port' => null, 'icmptype' => null, 'service' => $name];
    }

    /**
     * Expand service and service group references into rule fragments.
     *
     * Each fragment holds one protocol and at most one destination and one source port (or range), as
     * FilterRule/SNatRule only accept a single port or range per rule. Port lists are expanded into the
     * cartesian product of destination x source ports.
     * When no references are given, or one of them matches any protocol (e.g. "ALL"), a single "any"
     * fragment is returned. References that do not resolve are skipped; when none resolve an empty
     * list is returned, so callers generate no rule rather than an overly broad one.
     *
     * The dynamic services (ADMIN-HTTPS, ADMIN-HTTP, ADMIN-SSH, ADMIN-SNMP) resolve to the current port of their
     * management service (AdminPorts), ADMIN-HTTP to nothing while the HTTP redirect is disabled.
     *
     * @param array $refs service or group uuids
     * @param bool $dynamic include the dynamic services (false: only the static ones, see AdminPorts::mismatches())
     * @return array list of ['protocol', 'to_port', 'from_port', 'icmptype', 'service']
     */
    public static function expand(array $refs, bool $dynamic = true): array
    {
        $refs = array_values(array_filter(array_map(fn($ref) => trim((string)$ref), $refs), 'strlen'));
        if (empty($refs)) {
            return [self::anyEntry('ALL')];
        }
        self::load();

        $service_uuids = [];
        foreach ($refs as $ref) {
            if (isset(self::$services[$ref])) {
                $service_uuids[] = $ref;
            } elseif (isset(self::$groups[$ref])) {
                foreach (self::$groups[$ref] as $member) {
                    if (isset(self::$services[$member])) {
                        $service_uuids[] = $member;
                    }
                }
            }
        }

        $entries = [];
        foreach (array_unique($service_uuids) as $uuid) {
            $service = self::$services[$uuid];
            if ($service['none'] || (!$dynamic && $service['dynamic'] !== '')) {
                continue;
            }
            if ($service['protocol'] == 'any') {
                return [self::anyEntry($service['name'])];
            }
            $to_string = fn($range) => self::portString($range);
            $dst_ports = !empty($service['dst']) ? array_map($to_string, $service['dst']) : [null];
            $src_ports = !empty($service['src']) ? array_map($to_string, $service['src']) : [null];
            foreach ($dst_ports as $to_port) {
                foreach ($src_ports as $from_port) {
                    $entry = [
                        'protocol' => $service['protocol'],
                        'to_port' => $to_port,
                        'from_port' => $from_port,
                        'icmptype' => $service['icmptype'],
                        'service' => $service['name'],
                    ];
                    $key = implode('|', [$entry['protocol'], $to_port, $from_port, $entry['icmptype']]);
                    if (!isset($entries[$key])) {
                        $entries[$key] = $entry;
                    }
                }
            }
        }
        return array_values($entries);
    }

    /**
     * @param array $refs service or group uuids
     * @return array dynamic service kinds (admin_https, admin_http, admin_ssh, admin_snmp) referenced directly or by a group
     */
    public static function dynamicKinds(array $refs): array
    {
        self::load();
        $kinds = [];
        foreach ($refs as $ref) {
            $ref = trim((string)$ref);
            foreach (isset(self::$groups[$ref]) ? self::$groups[$ref] : [$ref] as $uuid) {
                if (($kind = self::$services[$uuid]['dynamic'] ?? '') !== '') {
                    $kinds[] = $kind;
                }
            }
        }
        return array_values(array_unique($kinds));
    }

    /**
     * Find the most specific service matching an observed connection.
     * Services matching any protocol or any port (ALL, ALL_TCP, ...) are not considered a match.
     * For ICMP an echo request service (PING) is preferred, then one without an ICMP type.
     *
     * @param string $proto protocol name ("tcp", "udp", "icmp", "ipv6-icmp") or number
     * @param int $port destination port, ignored for non TCP/UDP protocols
     * @return string|null service name, null when unknown
     */
    public static function lookup(string $proto, int $port): ?string
    {
        $proto = strtolower(trim($proto));
        $aliases = ['6' => 'tcp', '17' => 'udp', '1' => 'icmp', '58' => 'ipv6-icmp', 'icmp6' => 'ipv6-icmp',
            'icmpv6' => 'ipv6-icmp'];
        $proto = $aliases[$proto] ?? $proto;
        self::load();

        $best = null;
        $best_score = null;
        foreach (self::$services as $service) {
            $score = null;
            if (in_array($proto, ['tcp', 'udp'], true)) {
                $exact = $service['protocol'] === $proto;
                if (!$exact && $service['protocol'] !== 'tcp/udp') {
                    continue;
                }
                foreach ($service['dst'] as $range) {
                    $width = $range[1] - $range[0];
                    if ($port >= $range[0] && $port <= $range[1] && $width < 65534) {
                        /* narrowest range wins, prefer exact protocol, then source port independent */
                        $candidate = $width * 4 + ($exact ? 0 : 2) + (empty($service['src']) ? 0 : 1);
                        /* a static service names the traffic (HTTPS, SNMP 161-162), not ADMIN-HTTPS / ADMIN-SNMP:
                           the dynamic ones only when no static service covers the port */
                        $candidate = $candidate + ($service['dynamic'] !== '' ? 1 << 20 : 0);
                        $score = $score === null ? $candidate : min($score, $candidate);
                    }
                }
            } elseif ($service['protocol'] === $proto) {
                /* pf only keeps state for icmp queries, so prefer echo request (PING), then generic icmp */
                $score = $service['icmptype'] === 'echoreq' ? 0 : ($service['icmptype'] === null ? 1 : 2);
            }
            if ($score !== null && ($best_score === null || $score < $best_score)) {
                $best = $service['name'];
                $best_score = $score;
            }
        }
        return $best;
    }
}
