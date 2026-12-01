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

/**
 * Policy routes (Network > Policy Routes, reference firewall semantics): ordered, first match wins, evaluated before the
 * SD-WAN rules and the routing table. "Forward Traffic" sends the session to the outgoing interface / gateway,
 * "Stop Policy Routing" ends the policy route lookup (the session goes by SD-WAN / the routing table).
 *
 * pf only accepts route-to on pass rules (FreeBSD 15.1 refuses it on match rules) and forwarded traffic is admitted by
 * the pass rules of the policy anchor, so policy routes are applied at the admission (see PolicyCompiler):
 *
 *   # ospolicy, at the policy's position, per admission match
 *   anchor "pbr_<n>" in on vtnet0 inet <policy match> tagged pin_lan
 *   <the admission as before: pass ... reply-to / anchor "sdw_<m>" ...>
 *
 *   # ospolicy/pbr_<n>: one per (policy, incoming interface, family), policy routes in order
 *   match in on vtnet0 inet <stop route match> tagged pin_lan tag pbrs_lan ridentifier <id>
 *   pass in quick on vtnet0 route-to ( vtnet2 198.51.100.86 ) inet <route match> tagged pin_lan tag pin_lan keep state
 *        ridentifier <id> label "admit:<policy uuid>"
 *   match in on vtnet0 inet tagged pbrs_lan tag pin_lan
 *
 * The anchor call ANDs the policy's match with the route's. A stop route re-tags the packet, so the later forward
 * routes (tagged pin_<if>) no longer match it, and the last rule restores the admission tag: the packet leaves the
 * sub-anchor undecided and the admission rule that follows (plain, reply-to or the SD-WAN sub-anchor) decides it.
 * Nothing matched: the same. The sub-anchor failing to load only means no policy routing (fail to the routing table).
 * IPS divert-to, the admission tag, pflow and the admit:<uuid> label (policy counters, schedule state kill) are kept;
 * the egress rules, central SNAT / policy NAT then run on the interface the packet really leaves (route-to re-runs
 * pf out), so traffic is only forwarded when a policy allows the pair incoming -> outgoing interface (like the
 * reference, where the policy lookup uses the policy route's outgoing interface).
 * Every rule of a route carries "ridentifier <id>" (from the route uuid): the routing monitor counts matches per route.
 *
 * Proxy-based policies: web sessions end at the proxy, its own connections leave the firewall. They are steered by a
 * sub-anchor "pbrp_<n>" per family, matched by the listener's DSCP mark (Listeners::rows(); unmarked listeners share
 * mark 0x00): a route applies when it has no source address / port / ToS condition, its protocol is any or TCP and its
 * incoming interfaces cover the incoming interfaces of every policy behind that mark (the client is not visible on the
 * proxy's connection), with translation to the outgoing interface address (nat-to). See docs (sdwan-design.md, 9).
 *
 * Everything here works on plain arrays (rows()), unit tested in boundgate/tests/policy_route_compiler_test.php.
 */
class PolicyRoutes
{
    const ANCHOR_PREFIX = 'pbr_';
    const PROXY_ANCHOR_PREFIX = 'pbrp_';
    const STOP_TAG_PREFIX = 'pbrs_';
    const PROXY_STOP_TAG = 'pbrs__proxy';
    /** contexts of the loaded sub-anchors (monitor counters, flushing the ones no longer called) */
    const ANCHORS_FILE = '/var/db/ospolicy/policy_routes.json';
    /** protocols with ports */
    const PORT_PROTOCOLS = [6 => 'tcp', 17 => 'udp', 132 => 'sctp'];
    /** at most this many ToS values per route (mask with few bits set) */
    const TOS_VALUES_MAX = 16;

    /** @var array internet service table => file (tables used by the routes, declared per sub-anchor) */
    private static $isdbFiles = [];

    /**
     * @param PolicyRoute $mdl
     * @param bool $enabledOnly skip disabled routes
     * @return array policy routes in sequence order as plain arrays
     */
    public static function rows(PolicyRoute $mdl, bool $enabledOnly = true): array
    {
        $result = [];
        foreach ($mdl->policy_routes->policy_route->sortedBy(['sequence']) as $node) {
            if ($enabledOnly && empty((string)$node->enabled)) {
                continue;
            }
            $uuid = $node->getAttribute('uuid');
            $list = fn($v) => array_values(array_filter(array_map('trim', explode(',', (string)$v)), 'strlen'));
            $result[] = [
                'uuid' => $uuid,
                'id' => self::ridentifier($uuid),
                'sequence' => (int)(string)$node->sequence,
                'family' => (string)$node->family,
                'srcintf' => $list($node->srcintf),
                'source' => $list($node->source) ?: ['any'],
                'source_not' => !empty((string)$node->source_not),
                'destination' => $list($node->destination) ?: ['any'],
                'destination_not' => !empty((string)$node->destination_not),
                'internet_service' => $list($node->internet_service),
                'protocol' => (int)(string)$node->protocol,
                'sport' => [(int)(string)$node->src_port_start, (int)(string)$node->src_port_end],
                'dport' => [(int)(string)$node->dst_port_start, (int)(string)$node->dst_port_end],
                'tos' => hexdec(substr((string)$node->tos, 2)),
                'tos_mask' => hexdec(substr((string)$node->tos_mask, 2)),
                'action' => (string)$node->action,
                'interface' => (string)$node->interface,
                'gateway_mode' => (string)$node->gateway_mode,
                'gateway' => trim((string)$node->gateway),
            ];
        }
        return $result;
    }

    /**
     * @param string $uuid policy route uuid
     * @return int pf rule identifier of the route's rules (1 .. 2^28), counted by the routing monitor
     */
    public static function ridentifier(string $uuid): int
    {
        return hexdec(substr(md5($uuid), 0, 7)) + 1;
    }

    /**
     * ToS values a route matches. pf compares the whole ToS byte without the ECN bits, a mask is expanded into the
     * values it allows.
     * @param int $tos
     * @param int $mask
     * @return array|null null: no ToS condition (mask 0), else the values (empty when there are too many)
     */
    public static function tosValues(int $tos, int $mask): ?array
    {
        $mask &= 0xfc;
        if ($mask === 0) {
            return null;
        }
        $free = [];
        for ($bit = 2; $bit < 8; $bit++) {
            if (!($mask & (1 << $bit))) {
                $free[] = 1 << $bit;
            }
        }
        if ((1 << count($free)) > self::TOS_VALUES_MAX) {
            return [];
        }
        $result = [];
        for ($n = 0; $n < (1 << count($free)); $n++) {
            $value = $tos & $mask;
            foreach ($free as $i => $bit) {
                if ($n & (1 << $i)) {
                    $value |= $bit;
                }
            }
            $result[] = $value;
        }
        sort($result);
        return $result;
    }

    /**
     * @param array $range [start, end]
     * @return string pf port option (" port 443", " port 1000:2000"), '' for the whole range
     */
    public static function portText(array $range): string
    {
        [$start, $end] = [max(0, (int)$range[0]), min(65535, (int)$range[1])];
        if ($start <= 1 && $end >= 65535) {
            return '';
        }
        return $start === $end ? " port {$start}" : " port {$start}:{$end}";
    }

    /**
     * Match fragments of a route ("proto .. from .. port .. to .. port .."), one per source x destination, with the
     * ToS values as a separate list. Addresses resolve like the policies' (aliases, interface networks, FQDN aliases);
     * only valid while the policy compiler runs (its address resolution state).
     * @param array $route rows() entry
     * @param callable|null $isdb function(array names, string family): ?array [['table' => name, 'file' => path,
     *        'services' => [['protocol', 'to_port']]]], null: internet services not resolvable
     * @return array ['hosts' => [match texts], 'tos' => null | [values]], hosts empty: the route matches nothing
     */
    public static function specs(array $route, ?callable $isdb = null): array
    {
        $none = ['hosts' => [], 'tos' => null];
        $tos = self::tosValues($route['tos'], $route['tos_mask']);
        if ($tos === []) {
            return $none;
        }
        $src = \OPNsense\Policy\PolicyCompiler::resolveAddresses($route['source'], $route['source_not'], false, "source of policy route {$route['sequence']}");
        if ($src === null) {
            return $none;
        }
        $proto = $route['protocol'];
        $ports = isset(self::PORT_PROTOCOLS[$proto]);
        $protoText = $proto > 0 ? 'proto ' . self::protocolName($proto) . ' ' : '';
        $sport = $ports ? self::portText($route['sport']) : '';
        $dport = $ports ? self::portText($route['dport']) : '';
        /* destination: addresses, or internet service tables (with the table's own protocols when the route has none) */
        $targets = [];
        if (!empty($route['internet_service'])) {
            $tables = $isdb !== null ? $isdb($route['internet_service'], $route['family']) : null;
            if (empty($tables)) {
                syslog(LOG_WARNING, sprintf('policy route %d: internet services not resolvable, route skipped', $route['sequence']));
                return $none;
            }
            foreach ($tables as $table) {
                self::$isdbFiles[$table['table']] = $table['file'] ?? '';
                if ($proto > 0) {
                    $targets[] = [$protoText, "<{$table['table']}>", $dport];
                    continue;
                }
                foreach ($table['services'] as $service) {
                    $p = strtolower($service['protocol'] ?? 'any');
                    $text = $p === 'any' || $p === '' ? '' : "proto {$p} ";
                    $port = in_array($p, ['tcp', 'udp', 'sctp'], true) && !empty($service['to_port']) ? ' port ' . $service['to_port'] : '';
                    $targets[] = [$text, "<{$table['table']}>", $port];
                }
            }
            $dstNot = false;
        } else {
            $dst = \OPNsense\Policy\PolicyCompiler::resolveAddresses(
                $route['destination'],
                $route['destination_not'],
                false,
                "destination of policy route {$route['sequence']}"
            );
            if ($dst === null) {
                return $none;
            }
            foreach ($dst[0] as $to) {
                $targets[] = [$protoText, $to, $dport];
            }
            $dstNot = $dst[1];
        }
        $hosts = [];
        foreach ($src[0] as $from) {
            if (!in_array(\OPNsense\Policy\PolicyCompiler::addressFamily($from), [null, $route['family']], true)) {
                continue;
            }
            foreach ($targets as [$p, $to, $port]) {
                if (!in_array(\OPNsense\Policy\PolicyCompiler::addressFamily($to), [null, $route['family']], true)) {
                    continue;
                }
                $sp = $p === '' || strpos($p, 'icmp') !== false ? '' : $sport;
                $text = sprintf(
                    '%sfrom %s%s%s to %s%s%s',
                    $p,
                    $src[1] && $from !== 'any' ? '! ' : '',
                    $from,
                    $sp,
                    $dstNot && $to !== 'any' ? '! ' : '',
                    $to,
                    $port
                );
                $hosts[$text] = $text;
            }
        }
        return ['hosts' => array_values($hosts), 'tos' => $tos];
    }

    /**
     * @param int $proto IP protocol number
     * @return string name pf knows (/etc/protocols), the number otherwise
     */
    public static function protocolName(int $proto): string
    {
        if (isset(self::PORT_PROTOCOLS[$proto])) {
            return self::PORT_PROTOCOLS[$proto];
        }
        $name = function_exists('getprotobynumber') ? getprotobynumber($proto) : false;
        return is_string($name) && preg_match('/^[a-z][a-z0-9-]*$/i', $name) ? strtolower($name) : (string)$proto;
    }

    /**
     * Next hop of a forward route.
     * @param array $route rows() entry
     * @param array $devices interface key => device (assigned interfaces)
     * @param callable $interfaceGateway function(string ifkey, string family): ?string, the interface's gateway address
     * @param callable $networks function(string ifkey, string family): array CIDRs of the interface
     * @return array|null [device, gateway address], null when it can not be resolved (the route is skipped)
     */
    public static function hop(array $route, array $devices, callable $interfaceGateway, callable $networks): ?array
    {
        $family = $route['family'];
        $ifkey = $route['interface'];
        $gateway = $route['gateway_mode'] === 'dynamic' ? ($ifkey !== '' ? $interfaceGateway($ifkey, $family) : null) : $route['gateway'];
        if (empty($gateway) || !\OPNsense\Firewall\Util::isIpAddress($gateway) || PolicyRoute::familyOf($gateway) !== $family) {
            return null;
        }
        if ($ifkey === '') {
            /* no outgoing interface: the interface whose network holds the gateway */
            foreach (array_keys($devices) as $key) {
                foreach ($networks($key, $family) as $net) {
                    if (\OPNsense\Firewall\Util::isIPInCIDR($gateway, $net)) {
                        $ifkey = $key;
                        break 2;
                    }
                }
            }
        }
        if (!isset($devices[$ifkey]) || !preg_match('/^[a-zA-Z0-9_.]+$/', $devices[$ifkey])) {
            return null;
        }
        return [$devices[$ifkey], $gateway];
    }

    /**
     * @param array $routes rows()
     * @param string $srcintf incoming interface key of the admission
     * @param string $family
     * @param callable $expand function(array interface keys): array, expands "any" and SD-WAN zones
     * @return array routes that can match traffic entering on this interface, in order
     */
    public static function applicable(array $routes, string $srcintf, string $family, callable $expand): array
    {
        return array_values(array_filter($routes, fn($r) => $r['family'] === $family && in_array($srcintf, $expand($r['srcintf']), true)));
    }

    /**
     * Decision independent plan of one admission sub-anchor: every applicable route with its matches and next hop.
     * @param array $routes applicable()
     * @param callable $specs function(array route): array, specs()
     * @param callable $hop function(array route): ?array, hop()
     * @return array [['route' => uuid, 'id', 'action', 'hosts' => [..], 'tos' => null | [..], 'hop' => [dev, gw] | null]]
     */
    public static function plan(array $routes, callable $specs, callable $hop): array
    {
        $result = [];
        foreach ($routes as $route) {
            $match = $specs($route);
            if (empty($match['hosts'])) {
                continue;
            }
            $next = $route['action'] === 'forward' ? $hop($route) : null;
            if ($route['action'] === 'forward' && $next === null) {
                syslog(LOG_NOTICE, sprintf('policy route %d: outgoing interface / gateway not available, route skipped', $route['sequence']));
                continue;
            }
            $result[] = [
                'route' => $route['uuid'],
                'id' => $route['id'],
                'action' => $route['action'] === 'stop' ? 'stop' : 'forward',
                'hosts' => $match['hosts'],
                'tos' => $match['tos'],
                'hop' => $next,
            ];
        }
        /* trailing stop routes change nothing */
        while (!empty($result) && end($result)['action'] === 'stop') {
            array_pop($result);
        }
        return $result;
    }

    /**
     * Leave out the route matches that can not meet an admission rule's protocol (fewer sub-anchors and calls).
     * @param array $plan plan()
     * @param string $hosts the admission rule's match ("proto tcp from .. to ..")
     * @return array plan for this admission rule (no forward route left: empty)
     */
    public static function narrow(array $plan, string $hosts): array
    {
        $protos = fn($text) => preg_match('/^proto (\{[^}]*\}|\S+) /', $text, $m) ? preg_split('/[\s{}]+/', $m[1], -1, PREG_SPLIT_NO_EMPTY) : null;
        $mine = $protos($hosts);
        $result = [];
        foreach ($plan as $entry) {
            if ($mine !== null) {
                $entry['hosts'] = array_values(array_filter($entry['hosts'], function ($h) use ($protos, $mine) {
                    $theirs = $protos($h);
                    return $theirs === null || !empty(array_intersect($theirs, $mine));
                }));
            }
            if (!empty($entry['hosts'])) {
                $result[] = $entry;
            }
        }
        while (!empty($result) && end($result)['action'] === 'stop') {
            array_pop($result);
        }
        return $result;
    }

    /**
     * @param string $hosts match
     * @param array|null $tos ToS values
     * @return array the match once per ToS value
     */
    private static function withTos(string $hosts, ?array $tos): array
    {
        if ($tos === null) {
            return [$hosts];
        }
        return array_map(fn($v) => sprintf('%s tos 0x%02x', $hosts, $v), $tos);
    }

    /**
     * Rules of one admission sub-anchor "ospolicy/pbr_<n>" (see class description).
     * @param array $ctx ['device', 'family', 'srcintf' => ifkey, 'tag' => 'pin_<ifkey>', 'label' => 'admit:<uuid>',
     *                    'divert' => ' divert-to <port>' | '', 'state' => ' (pflow)' | '']
     * @param array $plan plan()
     * @return array pf rules
     */
    public static function anchorRules(array $ctx, array $plan): array
    {
        $label = \OPNsense\Policy\PolicyCompiler::label($ctx['label']);
        $stopTag = self::STOP_TAG_PREFIX . $ctx['srcintf'];
        $result = [];
        $stops = false;
        foreach ($plan as $entry) {
            foreach ($entry['hosts'] as $hosts) {
                foreach (self::withTos($hosts, $entry['tos']) as $match) {
                    if ($entry['action'] === 'stop') {
                        $stops = true;
                        $result[] = sprintf(
                            'match in on %s %s %s tagged %s tag %s ridentifier %d',
                            $ctx['device'],
                            $ctx['family'],
                            $match,
                            $ctx['tag'],
                            $stopTag,
                            $entry['id']
                        );
                        continue;
                    }
                    $result[] = sprintf(
                        'pass in quick on %s route-to ( %s %s ) %s %s tagged %s tag %s%s keep state%s ridentifier %d label "%s"',
                        $ctx['device'],
                        $entry['hop'][0],
                        $entry['hop'][1],
                        $ctx['family'],
                        $match,
                        $ctx['tag'],
                        $ctx['tag'],
                        $ctx['divert'] ?? '',
                        $ctx['state'] ?? '',
                        $entry['id'],
                        $label
                    );
                }
            }
        }
        if ($stops) {
            /* stopped packets leave the sub-anchor undecided, with the admission tag again */
            $result[] = sprintf('match in on %s %s tagged %s tag %s', $ctx['device'], $ctx['family'], $stopTag, $ctx['tag']);
        }
        return $result;
    }

    /**
     * The anchor call in front of an admission rule (same position, the policy's match).
     */
    public static function anchorCall(string $name, array $ctx, string $hosts): string
    {
        return sprintf('anchor "%s" in on %s %s %s tagged %s', $name, $ctx['device'], $ctx['family'], $hosts, $ctx['tag']);
    }

    /**
     * Routes usable for the proxy's own connections of a group of policies (one listener mark).
     * @param array $routes rows() of one family
     * @param array $srcintfs incoming interface keys of the policies behind the mark (expanded)
     * @param callable $expand see applicable()
     * @return array routes
     */
    public static function proxyApplicable(array $routes, array $srcintfs, callable $expand): array
    {
        return array_values(array_filter($routes, function ($r) use ($srcintfs, $expand) {
            if (!in_array($r['protocol'], [0, 6], true) || $r['source_not'] || !in_array($r['source'], [['any'], []], true)) {
                return false;
            }
            if (self::tosValues($r['tos'], $r['tos_mask']) !== null || self::portText($r['sport']) !== '') {
                return false;
            }
            return !empty($srcintfs) && empty(array_diff($srcintfs, $expand($r['srcintf'])));
        }));
    }

    /**
     * @param string $hosts specs() match
     * @return string|null the match for a TCP connection of the proxy, null when it can not apply (other protocol)
     */
    public static function proxyHosts(string $hosts): ?string
    {
        if (preg_match('/^proto (\S+) /', $hosts, $m)) {
            if ($m[1] !== 'tcp') {
                return null;
            }
            $hosts = substr($hosts, strlen($m[0]));
        }
        if (!preg_match('/^from any /', $hosts)) {
            return null;
        }
        $hosts = 'from (self)' . substr($hosts, strlen('from any'));
        $hosts = preg_replace('/ to any( |$)/', ' to ! (self)$1', $hosts, 1);
        return 'proto tcp ' . $hosts;
    }

    /**
     * Rules of the proxy sub-anchor of one family.
     * @param array $ctx ['family', 'user' => proxy user, 'groups' => [['tos' => int, 'divert' => '' | ' divert-to <n>',
     *                    'label' => 'admit:<uuid>', 'plan' => plan()]]]
     * @return array pf rules
     */
    public static function proxyRules(array $ctx): array
    {
        $result = [];
        foreach ($ctx['groups'] as $group) {
            $mark = sprintf('user %s tos 0x%02x', $ctx['user'], $group['tos']);
            $label = \OPNsense\Policy\PolicyCompiler::label($group['label']);
            foreach ($group['plan'] as $entry) {
                foreach ($entry['hosts'] as $hosts) {
                    $match = self::proxyHosts($hosts);
                    if ($match === null) {
                        continue;
                    }
                    if ($entry['action'] === 'stop') {
                        $result[] = sprintf('match out %s %s %s tag %s ridentifier %d', $ctx['family'], $match, $mark, self::PROXY_STOP_TAG, $entry['id']);
                        continue;
                    }
                    if ($group['divert'] !== '') {
                        /*
                         * pf translates before it diverts and the packet the IPS instance hands back no longer
                         * matches the state (every SYN lost, lab FreeBSD 15): no translation with a divert, the
                         * route applies when the proxy bound the address of the route's interface (default route)
                         */
                        $result[] = sprintf(
                            'pass out quick route-to ( %s %s ) %s %s %s ! tagged %s flags S/SA%s keep state ridentifier %d label "%s"%s',
                            $entry['hop'][0],
                            $entry['hop'][1],
                            $ctx['family'],
                            preg_replace('/ from \(self\)( |$)/', ' from (' . $entry['hop'][0] . ')$1', $match, 1),
                            $mark,
                            self::PROXY_STOP_TAG,
                            $group['divert'],
                            $entry['id'],
                            $label,
                            $group['tos'] !== 0 ? ' scrub (set-tos 0x00)' : ''
                        );
                        continue;
                    }
                    $result[] = sprintf(
                        'pass out quick route-to ( %s %s ) %s %s %s ! tagged %s flags S/SA%s keep state ridentifier %d label "%s" nat-to (%s:0)%s',
                        $entry['hop'][0],
                        $entry['hop'][1],
                        $ctx['family'],
                        $match,
                        $mark,
                        self::PROXY_STOP_TAG,
                        $group['divert'],
                        $entry['id'],
                        $label,
                        $entry['hop'][0],
                        $group['tos'] !== 0 ? ' scrub (set-tos 0x00)' : ''
                    );
                }
            }
        }
        return $result;
    }

    /**
     * The anchor call of the proxy sub-anchor (out, the proxy user, before the SD-WAN and IPS rules of the proxy)
     */
    public static function proxyAnchorCall(string $name, array $ctx): string
    {
        return sprintf('anchor "%s" out %s proto tcp from (self) to ! (self) user %s', $name, $ctx['family'], $ctx['user']);
    }

    /**
     * Internet service resolution for specs() (module PolicyIsdb, optional).
     * @return callable|null
     */
    public static function isdbResolver(): ?callable
    {
        if (!class_exists('OPNsense\\PolicyIsdb\\Resolver')) {
            return null;
        }
        $resolver = new \OPNsense\PolicyIsdb\Resolver();
        return function (array $names, string $family) use ($resolver) {
            $result = [];
            foreach ($names as $name) {
                foreach ($resolver->resolve($name) as $tuple) {
                    if (
                        ($tuple['family'] ?? '') !== $family || !preg_match('/^__isdb_[0-9a-f]{12}$/', $tuple['table'] ?? '') ||
                        !in_array($tuple['proto'], ['', 'tcp', 'udp', 'icmp', 'ipv6-icmp'], true) ||
                        !preg_match('/^([0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*)?$/', $tuple['ports'])
                    ) {
                        continue;
                    }
                    $result[] = ['table' => $tuple['table'], 'file' => (string)($tuple['file'] ?? ''),
                        'services' => \OPNsense\Policy\PolicyCompiler::isdbElements($tuple)];
                }
            }
            return $result;
        };
    }

    /**
     * @param string $text sub-anchor rules
     * @return array declarations of the internet service tables used (tables of "ospolicy" are not visible to a child)
     */
    public static function tableDeclarations(string $text): array
    {
        $result = [];
        preg_match_all('/<(__isdb_[0-9a-f]{12})>/', $text, $matches);
        foreach (array_unique($matches[1]) as $table) {
            $file = self::$isdbFiles[$table] ?? '';
            $usable = preg_match('#^/var/db/ospolicy/isdb/tables/__isdb_[0-9a-f]{12}\\.txt$#', $file) && is_readable($file);
            $result[] = $usable ? sprintf('table <%s> persist file "%s"', $table, $file) : sprintf('table <%s> persist', $table);
        }
        sort($result);
        return $result;
    }

    /**
     * @param array $rules sub-anchor rules
     * @return string complete sub-anchor ruleset
     */
    public static function anchorText(array $rules): string
    {
        return implode("\n", array_merge(
            ['# policy routes, generated, do not edit'],
            self::tableDeclarations(implode("\n", $rules)),
            $rules
        )) . "\n";
    }

    /* ---------------------------------------------------------------------------------------------------- */
    /* loading (policy_firewall_forward()) and counters (routing monitor)                                    */
    /* ---------------------------------------------------------------------------------------------------- */

    /**
     * Load the sub-anchors before the policy anchor that calls them.
     * @param string $anchor policy anchor
     * @param array $anchors name => context (with 'text')
     */
    public static function loadAnchors(string $anchor, array $anchors): void
    {
        foreach ($anchors as $name => $ctx) {
            $file = tempnam('/tmp', 'pbr_');
            if ($file === false || @file_put_contents($file, (string)$ctx['text']) === false) {
                syslog(LOG_ERR, "policy routes: {$name} not loaded, unable to write a temporary file");
                continue;
            }
            $output = [];
            /* loading resets the rule counters: keep them for the policy counters */
            \OPNsense\Policy\PolicyCompiler::carrySubAnchorCounters("{$anchor}/{$name}");
            exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg("{$anchor}/{$name}"), escapeshellarg($file)), $output, $rc);
            @unlink($file);
            if ($rc != 0) {
                /* the admission rule after the call still decides: the traffic follows SD-WAN / the routing table */
                syslog(LOG_ERR, sprintf('policy routes: %s not loaded, traffic routed without them: %s', $name, implode(' ', array_slice($output, 0, 3))));
            }
        }
    }

    /**
     * After the policy anchor loaded: flush the sub-anchors no longer called, remember the loaded ones.
     */
    public static function loaded(string $anchor, array $anchors): void
    {
        foreach (array_keys(self::loadedAnchors()) as $name) {
            if (!isset($anchors[$name]) && preg_match('/^pbrp?_[0-9]+$/', $name)) {
                \OPNsense\Policy\PolicyCompiler::carrySubAnchorCounters("{$anchor}/{$name}");
                exec(sprintf('/sbin/pfctl -a %s -F all 2>/dev/null', escapeshellarg("{$anchor}/{$name}")));
            }
        }
        $keep = [];
        foreach ($anchors as $name => $ctx) {
            unset($ctx['text']);
            $keep[$name] = $ctx;
        }
        @mkdir(dirname(self::ANCHORS_FILE), 0750, true);
        @file_put_contents(self::ANCHORS_FILE . '.tmp', json_encode($keep));
        @rename(self::ANCHORS_FILE . '.tmp', self::ANCHORS_FILE);
    }

    /**
     * @return array name => context of the loaded sub-anchors
     */
    public static function loadedAnchors(): array
    {
        $data = is_file(self::ANCHORS_FILE) ? json_decode((string)@file_get_contents(self::ANCHORS_FILE), true) : null;
        return is_array($data) ? $data : [];
    }

    /**
     * Counters per policy route over every loaded sub-anchor (rules carry the route's ridentifier).
     * @param string $anchor policy anchor
     * @return array ridentifier => ['evaluations', 'packets', 'bytes', 'states']
     */
    public static function counters(string $anchor = 'ospolicy'): array
    {
        $result = [];
        foreach (array_keys(self::loadedAnchors()) as $name) {
            if (!preg_match('/^pbrp?_[0-9]+$/', $name)) {
                continue;
            }
            $output = [];
            exec(sprintf('/sbin/pfctl -a %s -vsr 2>/dev/null', escapeshellarg("{$anchor}/{$name}")), $output);
            foreach (self::parseCounters($output) as $id => $c) {
                $result[$id] ??= ['evaluations' => 0, 'packets' => 0, 'bytes' => 0, 'states' => 0];
                foreach ($c as $k => $v) {
                    $result[$id][$k] += $v;
                }
            }
        }
        return $result;
    }

    /**
     * @param array $lines pfctl -vsr output
     * @return array ridentifier => counters (packets / bytes / states of the rules carrying it; evaluations not summed,
     *               every rule of a sub-anchor is evaluated for the same packets)
     */
    public static function parseCounters(array $lines): array
    {
        $result = [];
        $id = null;
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if ($line[0] !== '[') {
                $id = preg_match('/ ridentifier (\d+)/', $line, $m) ? (int)$m[1] : null;
                continue;
            }
            if ($id === null || strpos($line, 'Evaluations') === false) {
                continue;
            }
            $result[$id] ??= ['evaluations' => 0, 'packets' => 0, 'bytes' => 0, 'states' => 0];
            preg_match_all('/(\w+):\s*(\d+)/', $line, $matches, PREG_SET_ORDER);
            foreach ($matches as [, $key, $value]) {
                $key = strtolower($key);
                if ($key === 'evaluations') {
                    $result[$id][$key] = max($result[$id][$key], (int)$value);
                } elseif (isset($result[$id][$key])) {
                    $result[$id][$key] += (int)$value;
                }
            }
        }
        return $result;
    }
}
