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

namespace OPNsense\PolicyDiag;

use OPNsense\Firewall\Util;
use OPNsense\Policy\PolicyCompiler;
use OPNsense\Policy\ServiceResolver;

/**
 * Debug flow / policy trace (read only): the decision chain of the reference firewall's flow trace for one packet,
 * computed from the configuration and the running system:
 *
 *   received on <incoming interface>
 *   destination NAT (virtual IPs, port forwards)
 *   to the firewall: Local-In policies, implicit services, administrative access, system rules
 *   route lookup: policy routes (first match, "stop" ends the lookup), kernel routing table
 *   forward policy check (PolicyMatcher, sequence order, first match, implicit deny), SD-WAN zone policies: SD-WAN
 *   rule and member choice of the prober (decisions file), proxy redirection
 *   inspection mode and security profiles
 *   traffic shaping per direction (PolicyShaper\ShapingTester, when the module is installed)
 *   source NAT (central SNAT table or policy NAT)
 *   existing sessions of the 5-tuple
 *
 * Every step is ['id', 'status' => ok|info|warn|deny|skip, 'title', 'lines' => [..], 'checks' => [..], 'link'].
 */
class Tracer
{
    /** @var Environment */
    private $env;

    /** @var DiagMatcher */
    private $matcher;

    /** @var array */
    private $steps = [];

    public function __construct(?Environment $env = null)
    {
        $this->env = $env ?? new Environment();
        $this->matcher = DiagMatcher::forSystem($this->env);
    }

    public function environment(): Environment
    {
        return $this->env;
    }

    public function matcher(): DiagMatcher
    {
        return $this->matcher;
    }

    /* ------------------------------------------------------------------------------------------------- input */

    /**
     * Validate and normalise the packet of a trace or route lookup.
     * @param array $input srcintf, source, destination, protocol, source_port, destination_port, icmptype, family
     * @param bool $sourceRequired
     * @return array [packet|null, validations]
     */
    public function packet(array $input, bool $sourceRequired = true): array
    {
        $input = array_map(fn($v) => is_string($v) ? trim($v) : '', $input);
        $errors = [];
        $srcintf = $input['srcintf'] ?? '';
        if ($srcintf !== '' && !isset($this->env->devices[$srcintf])) {
            $errors['srcintf'] = gettext('Unknown interface.');
        }
        $source = $input['source'] ?? '';
        $family = in_array($input['family'] ?? '', ['inet', 'inet6'], true) ? $input['family'] : null;
        if ($source !== '') {
            if (!Util::isIpAddress($source) || strpos($source, '%') !== false) {
                $errors['source'] = gettext('Enter an IPv4 or IPv6 address.');
            } else {
                $family = DiagMatcher::family($source);
            }
        } elseif ($sourceRequired) {
            $errors['source'] = gettext('Enter an IPv4 or IPv6 address.');
        }
        $destination = $input['destination'] ?? '';
        $resolved = null;
        if (Util::isIpAddress($destination) && strpos($destination, '%') === false) {
            if ($family !== null && DiagMatcher::family($destination) !== $family) {
                $errors['destination'] = gettext('Source and destination must be of the same address family.');
            }
            $family = $family ?? DiagMatcher::family($destination);
        } elseif ($destination !== '' && Util::isDomain($destination) && strlen($destination) <= 253) {
            $resolved = self::resolve($destination, $family ?? 'inet') ?? ($family === null ? self::resolve($destination, 'inet6') : null);
            if ($resolved === null) {
                $errors['destination'] = self::unresolvedMessage($destination);
            } else {
                $family = DiagMatcher::family($resolved);
            }
        } else {
            $errors['destination'] = gettext('Enter an IPv4 or IPv6 address or a host name.');
        }
        $protocol = strtolower($input['protocol'] ?? 'tcp');
        $protocol = $protocol === '' ? 'tcp' : $protocol;
        if ($protocol === 'icmp' && $family === 'inet6') {
            $protocol = 'ipv6-icmp';
        }
        $protonum = DiagMatcher::protocolNumber($protocol);
        if ($protonum === null) {
            $errors['protocol'] = gettext('Unknown protocol.');
        } elseif (($protonum == 1 && $family === 'inet6') || ($protonum == 58 && $family === 'inet')) {
            $errors['protocol'] = $protonum == 1 ? gettext('Use ICMPv6 for IPv6 addresses.') : gettext('Use ICMP for IPv4 addresses.');
        }
        $ports = ['source_port' => null, 'destination_port' => null];
        foreach (array_keys($ports) as $field) {
            $value = $input[$field] ?? '';
            if (!in_array($protonum, [6, 17, 132], true) || $value === '') {
                continue;
            } elseif (!ctype_digit($value) || (int)$value < 1 || (int)$value > 65535) {
                $errors[$field] = gettext('Enter a port between 1 and 65535.');
            } else {
                $ports[$field] = (int)$value;
            }
        }
        if (in_array($protonum, [6, 17], true) && $ports['destination_port'] === null && $sourceRequired) {
            $errors['destination_port'] = gettext('Enter the destination port.');
        }
        $icmptype = null;
        if (in_array($protonum, [1, 58], true)) {
            $icmptype = $input['icmptype'] ?? '';
            $icmptype = preg_match('/^[a-z0-9]{1,16}$/', $icmptype) ? $icmptype : 'echoreq';
        }
        if (!empty($errors)) {
            return [null, $errors];
        }
        if ($srcintf === '' && $source !== '') {
            $srcintf = $this->env->ingressOf($source) ?? '';
            $auto = true;
        }
        return [[
            'srcintf' => $srcintf,
            'srcintf_auto' => !empty($auto),
            'dstintf' => '',
            'family' => $family,
            'protocol' => $protocol,
            'protonum' => $protonum,
            'source' => $source,
            'destination' => $resolved ?? $destination,
            'hostname' => $resolved !== null ? $destination : null,
            'source_port' => $ports['source_port'],
            'destination_port' => $ports['destination_port'],
            'icmptype' => $icmptype,
        ], []];
    }

    /**
     * Why a host name has no address: names of a local DNS domain (the DHCP / device names, answered by the
     * firewall's own name service) never reach the internet's DNS, a public name in that domain does not exist here.
     * @param string $host host name
     * @return string message
     */
    public static function unresolvedMessage(string $host): string
    {
        $zone = self::localZone($host);
        if ($zone !== null) {
            return sprintf(
                gettext('%s does not exist: %s is a local domain of this firewall (DHCP and device names), its names are not looked up on the internet. Enter the address instead.'),
                $host,
                $zone
            );
        }
        return sprintf(gettext('%s could not be resolved by the DNS servers of this firewall.'), $host);
    }

    /**
     * @param string $host host name
     * @return string|null the local DNS zone (forwarded to the DHCP name service) the name belongs to
     */
    public static function localZone(string $host): ?string
    {
        $host = strtolower(rtrim($host, '.'));
        $best = null;
        $cfg = \OPNsense\Core\Config::getInstance()->object();
        foreach ($cfg->xpath('//OPNsense/unboundplus/dots/dot') ?: [] as $dot) {
            $zone = strtolower(trim((string)$dot->domain));
            if ((string)$dot->enabled !== '1' || (string)$dot->type !== 'forward' || $zone === '' ||
                strpos((string)$dot->description, '[policynet] local ') !== 0) {
                continue;
            }
            if (($host === $zone || str_ends_with($host, '.' . $zone)) && ($best === null || strlen($zone) > strlen($best))) {
                $best = $zone;
            }
        }
        return $best;
    }

    private static function resolve(string $host, string $family): ?string
    {
        $records = @dns_get_record($host, $family == 'inet' ? DNS_A : DNS_AAAA);
        foreach (is_array($records) ? $records : [] as $record) {
            $address = $record[$family == 'inet' ? 'ip' : 'ipv6'] ?? '';
            if (Util::isIpAddress($address)) {
                return $address;
            }
        }
        return null;
    }

    /* ------------------------------------------------------------------------------------------------ helpers */

    private function step(string $id, string $status, string $title, array $lines = [], array $extra = []): void
    {
        $this->steps[] = array_merge(['id' => $id, 'status' => $status, 'title' => $title, 'lines' => array_values(array_filter($lines, fn($l) => $l !== null && $l !== ''))], $extra);
    }

    private static function hostPort(string $address, ?int $port): string
    {
        if ($port === null) {
            return $address;
        }
        return (strpos($address, ':') !== false ? "[{$address}]" : $address) . ':' . $port;
    }

    public static function protoName(array $p): string
    {
        return [6 => 'TCP', 17 => 'UDP', 1 => 'ICMP', 58 => 'ICMPv6', 132 => 'SCTP'][$p['protonum']] ?? strtoupper((string)$p['protocol']);
    }

    private function describePacket(array $p): string
    {
        $text = sprintf(
            '%s %s → %s',
            self::protoName($p),
            self::hostPort($p['source'], $p['source_port']),
            self::hostPort($p['destination'], $p['destination_port'])
        );
        if ($p['icmptype'] !== null) {
            $text .= ' ' . $p['icmptype'];
        }
        return $text;
    }

    private static function portIn(string $spec, ?int $port): ?bool
    {
        $spec = trim($spec);
        if ($spec === '' || $spec === 'any') {
            return true;
        }
        if ($port === null) {
            return false;
        }
        if (preg_match('/^(\d+)(?:[-:](\d+))?$/', $spec, $m)) {
            return $port >= (int)$m[1] && $port <= (int)($m[2] ?? $m[1]);
        }
        return null;
    }

    /** IP address + offset (range / prefix mapping of virtual IPs) */
    private static function addOffset(string $address, string $base, string $target): ?string
    {
        $a = @inet_pton($address);
        $b = @inet_pton($base);
        $t = @inet_pton($target);
        if ($a === false || $b === false || $t === false || strlen($a) !== strlen($b) || strlen($b) !== strlen($t)) {
            return null;
        }
        /* offset = a - b, result = t + offset (byte wise with carry) */
        $offset = [];
        $borrow = 0;
        for ($i = strlen($a) - 1; $i >= 0; $i--) {
            $v = ord($a[$i]) - ord($b[$i]) - $borrow;
            $borrow = $v < 0 ? 1 : 0;
            $offset[$i] = ($v + 256) % 256;
        }
        $result = '';
        $carry = 0;
        for ($i = strlen($t) - 1; $i >= 0; $i--) {
            $v = ord($t[$i]) + $offset[$i] + $carry;
            $carry = $v > 255 ? 1 : 0;
            $result = chr($v % 256) . $result;
        }
        return inet_ntop($result) ?: null;
    }

    /** @return array|null [first, last] addresses of "a", "a-b" or "a/len" */
    private static function span(string $spec): ?array
    {
        if (strpos($spec, '-') !== false) {
            [$first, $last] = explode('-', $spec, 2);
            return Util::isIpAddress($first) && Util::isIpAddress($last) ? [$first, $last] : null;
        }
        if (Util::isSubnet($spec)) {
            [$net, $bits] = explode('/', $spec);
            $bin = inet_pton($net);
            $len = strlen($bin) * 8;
            $first = '';
            $last = '';
            for ($i = 0; $i < strlen($bin); $i++) {
                $keep = max(0, min(8, (int)$bits - $i * 8));
                $mask = $keep == 0 ? 0 : (0xff << (8 - $keep)) & 0xff;
                $first .= chr(ord($bin[$i]) & $mask);
                $last .= chr((ord($bin[$i]) & $mask) | (~$mask & 0xff));
            }
            return $len > 0 ? [inet_ntop($first), inet_ntop($last)] : null;
        }
        return Util::isIpAddress($spec) ? [$spec, $spec] : null;
    }

    private static function inSpan(string $ip, array $span): bool
    {
        $x = @inet_pton($ip);
        $a = @inet_pton($span[0]);
        $b = @inet_pton($span[1]);
        return $x !== false && $a !== false && strlen($x) == strlen($a) && strcmp($x, $a) >= 0 && strcmp($x, $b) <= 0;
    }

    /** source entries against the packet; without source address (route lookup) only "any" matches */
    private function sourceMatches(array $entries, bool $negate, array $p): bool
    {
        if ($p['source'] === '') {
            return !$negate && (empty($entries) || $entries === ['any']);
        }
        return $this->matcher->addressMatches($entries, $negate, false, $p['source']);
    }

    /* --------------------------------------------------------------------------------------- destination NAT */

    /**
     * @return array|null ['kind' => vip|dnat, 'name', 'uuid', 'destination', 'port', 'nordr', 'link']
     */
    public function destinationNat(array $p): ?array
    {
        if (class_exists('\OPNsense\Policy\Vip')) {
            $vips = new \OPNsense\Policy\Vip();
            foreach ($vips->vips->vip->iterateItems() as $uuid => $vip) {
                if (empty((string)$vip->status)) {
                    continue;
                }
                $ifs = $this->matcher->expand(array_filter(explode(',', (string)$vip->interface)));
                if ($p['srcintf'] !== '' && !in_array($p['srcintf'], $ifs, true)) {
                    continue;
                }
                $span = self::span((string)$vip->extip);
                if ($span === null || !self::inSpan($p['destination'], $span)) {
                    continue;
                }
                $port = $p['destination_port'];
                if (!empty((string)$vip->portforward)) {
                    $proto = (string)$vip->protocol;
                    $wanted = ['tcp' => [6], 'udp' => [17], 'sctp' => [132], 'tcp/udp' => [6, 17]][$proto] ?? [];
                    if (!in_array($p['protonum'], $wanted, true) || self::portIn((string)$vip->extport, $port) !== true) {
                        continue;
                    }
                    $ext = explode('-', (string)$vip->extport);
                    $mapped = (string)$vip->mappedport;
                    if ($mapped !== '' && ctype_digit(explode('-', $mapped)[0])) {
                        $port = (int)explode('-', $mapped)[0] + ($port - (int)$ext[0]);
                    }
                }
                $mappedSpan = self::span((string)$vip->mappedip);
                $target = $mappedSpan !== null ? self::addOffset($p['destination'], $span[0], $mappedSpan[0]) : null;
                return ['kind' => 'vip', 'name' => (string)$vip->name, 'uuid' => $uuid, 'destination' => $target ?? (string)$vip->mappedip,
                    'port' => $port, 'nordr' => false, 'link' => '/ui/policy/vip?highlight=' . $uuid];
            }
        }
        /* port forwards (stock destination NAT, first match) */
        try {
            $dnat = new \OPNsense\Firewall\DNat();
        } catch (\Throwable $e) {
            return null;
        }
        foreach ($dnat->rule->sortedBy(['sequence']) as $rule) {
            if (!empty((string)$rule->disabled)) {
                continue;
            }
            $ifs = array_filter(explode(',', (string)$rule->interface));
            if (!empty($ifs) && $p['srcintf'] !== '' && !in_array($p['srcintf'], $ifs, true)) {
                continue;
            }
            $fam = (string)$rule->ipprotocol;
            if ($fam !== '' && $fam !== 'inet46' && $fam !== $p['family']) {
                continue;
            }
            $proto = strtolower((string)$rule->protocol);
            if ($proto !== '' && $proto !== 'any') {
                $wanted = $proto === 'tcp/udp' ? [6, 17] : [DiagMatcher::protocolNumber($proto)];
                if (!in_array($p['protonum'], $wanted, true)) {
                    continue;
                }
            }
            $src = (string)$rule->source->network;
            $dst = (string)$rule->destination->network;
            if (!$this->matcher->addressMatches([$src !== '' ? $src : 'any'], !empty((string)$rule->source->not), false, $p['source'])) {
                continue;
            }
            if (!$this->matcher->addressMatches([$dst !== '' ? $dst : 'any'], !empty((string)$rule->destination->not), false, $p['destination'])) {
                continue;
            }
            if (self::portIn((string)$rule->source->port, $p['source_port']) === false) {
                continue;
            }
            $dport = self::portIn((string)$rule->destination->port, $p['destination_port']);
            if ($dport !== true) {
                continue;
            }
            $local = (string)$rule->{'local-port'};
            $port = $p['destination_port'];
            if ($local !== '' && ctype_digit($local) && $port !== null) {
                $range = explode('-', (string)$rule->destination->port);
                $port = (int)$local + ($port - (int)($range[0] !== '' && ctype_digit($range[0]) ? $range[0] : $port));
            }
            return ['kind' => 'dnat', 'name' => (string)$rule->descr !== '' ? (string)$rule->descr : (string)$rule->getAttribute('uuid'),
                'uuid' => $rule->getAttribute('uuid'), 'destination' => (string)$rule->target, 'port' => $port,
                'nordr' => !empty((string)$rule->nordr), 'link' => '/ui/firewall/d_nat'];
        }
        return null;
    }

    /* ------------------------------------------------------------------------------------------------ routing */

    /**
     * Policy routes in order, first match.
     * @return array|null ['uuid', 'sequence', 'action', 'interface', 'gateway', 'device', 'active', 'notes']
     */
    public function policyRoute(array $p, ?array &$checks = null): ?array
    {
        $checks = [];
        if ($p['srcintf'] === '' || !class_exists('\OPNsense\PolicyRoute\PolicyRoutes')) {
            return null;
        }
        $mdl = new \OPNsense\PolicyRoute\PolicyRoute();
        $rows = \OPNsense\PolicyRoute\PolicyRoutes::rows($mdl);
        $loaded = [];
        foreach (\OPNsense\PolicyRoute\PolicyRoutes::loadedAnchors() as $ctx) {
            foreach ($ctx['routes'] ?? [] as $uuid) {
                $loaded[$uuid] = true;
            }
        }
        $applicable = \OPNsense\PolicyRoute\PolicyRoutes::applicable($rows, $p['srcintf'], $p['family'], fn($ifs) => $this->matcher->expand($ifs));
        $pos = 0;
        foreach ($applicable as $route) {
            $pos++;
            $name = sprintf(gettext('policy route %d'), $pos);
            if (!empty($route['internet_service'])) {
                $checks[] = ['name' => $name, 'result' => 'skipped', 'reason' => gettext('internet service destinations are not traced')];
                continue;
            }
            if (!$this->sourceMatches($route['source'], $route['source_not'], $p)) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('source does not match')];
                continue;
            }
            if (!$this->matcher->addressMatches($route['destination'], $route['destination_not'], false, $p['destination'])) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('destination does not match')];
                continue;
            }
            if ($route['protocol'] !== 0 && $route['protocol'] !== $p['protonum']) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('protocol does not match')];
                continue;
            }
            $portOk = function ($range, $port) {
                if (empty($range[0]) && empty($range[1])) {
                    return true;
                }
                if ($port === null) {
                    /* port not given: only a range covering every port matches */
                    return (int)$range[0] <= 1 && ((int)$range[1] === 0 || (int)$range[1] >= 65535);
                }
                return $port >= $range[0] && $port <= ($range[1] ?: $range[0]);
            };
            if (in_array($p['protonum'], [6, 17, 132], true) && (!$portOk($route['sport'], $p['source_port']) || !$portOk($route['dport'], $p['destination_port']))) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('port does not match')];
                continue;
            }
            $notes = [];
            if (!empty($route['tos_mask'])) {
                $notes[] = gettext('the route also matches on the ToS byte, not evaluated here');
            }
            $hop = null;
            if ($route['action'] === 'forward') {
                $hop = \OPNsense\PolicyRoute\PolicyRoutes::hop(
                    $route,
                    $this->env->devices,
                    fn($ifkey, $family) => (string)(new \OPNsense\Routing\Gateways())->getInterfaceGateway($ifkey, $family, false, 'gateway'),
                    fn($ifkey, $family) => \OPNsense\PolicyRoute\PolicyRoute::interfaceNetworks($ifkey, $family)
                );
                if ($hop === null) {
                    $checks[] = ['name' => $name, 'result' => 'skipped', 'reason' => gettext('gateway not available, the route is skipped')];
                    continue;
                }
            }
            $checks[] = ['name' => $name, 'result' => 'match', 'reason' => ''];
            return [
                'uuid' => $route['uuid'], 'position' => $pos, 'action' => $route['action'],
                'device' => $hop[0] ?? null, 'gateway' => $hop[1] ?? null,
                'interface' => $hop !== null ? $this->env->ifkeyOf($hop[0]) : null,
                'active' => isset($loaded[$route['uuid']]), 'notes' => $notes,
            ];
        }
        return null;
    }

    /**
     * SD-WAN rule / member choice for a session to a zone (decisions of the prober, read only).
     * @param array $p packet
     * @param array $zones zone uuids the policy admits to
     * @return array ['rule' => uuid|null, 'rule_name', 'members' => [uuid], 'pool', 'algo', 'reason', 'checks', 'scope']
     */
    public function sdwanChoice(array $p, array $zones): array
    {
        $result = ['rule' => null, 'rule_name' => null, 'members' => [], 'pool' => false, 'algo' => null, 'reason' => null,
            'checks' => [], 'scope' => false];
        $mdl = new \OPNsense\PolicySdwan\PolicySdwan();
        $members = $this->env->members;
        $family = $p['family'];
        /* routing scope: networks of the interfaces that are no member, private ranges are never steered */
        $memberIfs = array_map(fn($m) => $m['interface'], array_filter($members, fn($m) => !empty($m['enabled'])));
        foreach ($this->env->devices as $ifkey => $device) {
            if (in_array($ifkey, $memberIfs, true)) {
                continue;
            }
            foreach ($this->env->addresses($ifkey, $family) as [$addr, $bits]) {
                if (Util::isIPInCIDR($p['destination'], "{$addr}/{$bits}")) {
                    $result['scope'] = true;
                }
            }
        }
        foreach (\OPNsense\PolicySdwan\Compiler::SCOPE_PRIVATE[$family] as $net) {
            if (Util::isIPInCIDR($p['destination'], $net)) {
                $result['scope'] = true;
            }
        }
        if ($result['scope']) {
            return $result;
        }
        $decisions = \OPNsense\PolicySdwan\State::decisions();
        $allowed = array_keys(array_filter($members, fn($m) => in_array($m['zone'], $zones, true)));
        $usable = fn($list) => array_values(array_filter($list, fn($u) => in_array($u, $allowed, true) && isset($members[$u]) &&
            \OPNsense\PolicySdwan\Compiler::usable($members[$u], $family)));
        foreach (\OPNsense\PolicySdwan\Compiler::rules($mdl) as $rule) {
            if ($rule['family'] !== $family) {
                continue;
            }
            if (!empty($rule['srcintf']) && !in_array($p['srcintf'], $this->matcher->expand($rule['srcintf']), true)) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'nomatch', 'reason' => gettext('incoming interface differs')];
                continue;
            }
            if (!empty($rule['internet_service'])) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'skipped', 'reason' => gettext('internet service destinations are not traced')];
                continue;
            }
            if (!$this->sourceMatches($rule['source'], $rule['source_not'], $p)) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'nomatch', 'reason' => gettext('source does not match')];
                continue;
            }
            if (!$this->matcher->addressMatches($rule['destination'], $rule['destination_not'], false, $p['destination'])) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'nomatch', 'reason' => gettext('destination does not match')];
                continue;
            }
            if (!DiagMatcher::servicesMatch(ServiceResolver::expand($rule['services']), $p)) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'nomatch', 'reason' => gettext('service does not match')];
                continue;
            }
            $decision = $decisions['rules'][$rule['uuid']][$family] ?? null;
            $list = $decision !== null ? $usable($decision['members'] ?? []) : [];
            if (empty($list)) {
                $result['checks'][] = ['name' => $rule['name'], 'result' => 'skipped', 'reason' => gettext('no usable member in the policy\'s zones, next rule')];
                continue;
            }
            $result['checks'][] = ['name' => $rule['name'], 'result' => 'match', 'reason' => ''];
            return array_merge($result, ['rule' => $rule['uuid'], 'rule_name' => $rule['name'], 'members' => !empty($decision['pool']) ? $list : [$list[0]],
                'pool' => !empty($decision['pool']), 'algo' => $decision['algo'] ?? null, 'reason' => $decision['reason'] ?? null,
                'rule_def' => $rule, 'allowed' => $allowed, 'weights' => $decision['weights'] ?? []]);
        }
        /* implicit rule: the pool of the zones */
        $pool = [];
        $algo = null;
        $weights = [];
        foreach ($zones as $zone) {
            $part = $decisions['implicit'][$zone][$family] ?? null;
            if ($part !== null) {
                $pool = array_merge($pool, $part['members'] ?? []);
                $algo = $part['algo'] ?? $algo;
                $weights = array_merge($weights, $part['weights'] ?? []);
            }
        }
        return array_merge($result, ['rule' => 'implicit', 'rule_name' => gettext('implicit rule'), 'members' => $usable($pool),
            'pool' => true, 'algo' => $algo ?? 'source_ip', 'reason' => 'implicit', 'allowed' => $allowed, 'weights' => $weights]);
    }

    public function memberText(string $uuid, string $family): string
    {
        $m = $this->env->members[$uuid] ?? null;
        if ($m === null) {
            return $uuid;
        }
        $gw = $m['gateways'][$family]['address'] ?? '';
        return $this->env->label($m['interface']) . ($gw !== '' ? ' ' . sprintf(gettext('via %s'), $gw) : '');
    }

    /**
     * Route lookup: policy routes, kernel route (an SD-WAN zone route with its members); towards an SD-WAN zone with
     * a known incoming interface the firewall policy, the SD-WAN rule and the member a new session takes.
     * @return array ['status', 'packet', 'steps', 'verdict' => ['action' (accept|deny|unknown), 'text']]
     */
    public function routeLookup(array $p, bool $withSdwan = true): array
    {
        $this->steps = [];
        if ($this->matcher->isSelf($p['destination'])) {
            $this->step('route', 'ok', gettext('Routing table: the destination is a firewall address (local)'));
            return $this->result(['action' => 'accept', 'text' => gettext('Local: the destination is a firewall address')], $p);
        }
        $out = $this->routing($p, true);
        $verdict = $this->lookupResult($p, $out, $withSdwan);
        return $this->result($verdict, $p);
    }

    /**
     * @param array $p packet
     * @param bool $lookup route lookup (wording, zone summary), else debug flow
     * @return array ['outif' => ifkey|null, 'gateway', 'pbr' => policyRoute()|null, 'kernel' => kernelRoute()|null,
     *                'zone' => zoneRoute()|null]
     */
    private function routing(array $p, bool $lookup = false): array
    {
        $checks = [];
        $pbr = $this->policyRoute($p, $checks);
        $out = ['outif' => null, 'gateway' => null, 'pbr' => $pbr, 'kernel' => null, 'zone' => null];
        if (!empty($checks) || $pbr !== null) {
            if ($pbr !== null && $pbr['action'] === 'forward') {
                $out['outif'] = $pbr['interface'];
                $out['gateway'] = $pbr['gateway'];
                $this->step('pbr', 'ok', sprintf(gettext('Policy route %d matched: forward to %s via %s'), $pbr['position'],
                    $this->env->label((string)$pbr['interface']), $pbr['gateway']), array_merge(
                    $pbr['active'] ? [] : [gettext('Not applied: no policy admits traffic on its incoming interface, or it waits for the next filter reload.')],
                    $pbr['notes']
                ), ['checks' => $checks, 'link' => '/ui/policy_route/policy?highlight=' . $pbr['uuid']]);
            } elseif ($pbr !== null) {
                $this->step('pbr', 'info', sprintf(gettext('Policy route %d matched: stop policy routing'), $pbr['position']),
                    [gettext('The session is routed by the SD-WAN rules or the routing table.')], ['checks' => $checks,
                    'link' => '/ui/policy_route/policy?highlight=' . $pbr['uuid']]);
            } else {
                $this->step('pbr', 'skip', gettext('No policy route matched'), [], ['checks' => $checks]);
            }
        }
        $kernel = Environment::kernelRoute($p['destination']);
        $out['kernel'] = $kernel;
        if ($kernel === null) {
            $this->step('route', $out['outif'] !== null ? 'info' : 'deny', gettext('No route to the destination in the routing table'));
        } else {
            $ifkey = $this->env->ifkeyOf($kernel['device']);
            $zone = $this->zoneRoute($kernel, $p['family']);
            $out['zone'] = $zone;
            $entry = $kernel['destination'] . ($kernel['mask'] !== '' ? '/' . self::maskBits($kernel['mask']) : '');
            $lines = [];
            if ($zone !== null) {
                $fw = null;
                foreach ($zone['gateways'] as $g) {
                    $fw = $g['firewall'] ? $g : $fw;
                }
                $lines[] = sprintf(gettext('Routing entry %s: static route to the SD-WAN zone %s (distance %d)'), $entry, $zone['zone'], $zone['distance']);
                $lines[] = sprintf(gettext('Firewall traffic and traffic without SD-WAN steering: %s, gateway %s'),
                    $fw !== null ? $this->env->label($fw['interface']) : ($ifkey !== null ? $this->env->label($ifkey) : $kernel['device']),
                    $kernel['gateway']);
                $lines[] = sprintf(gettext('Members: %s'), implode('; ', array_map(fn($g) => sprintf('%s %s (%s)',
                    $this->env->label($g['interface']), $g['address'], self::healthText($g['health'])), $zone['gateways'])));
            } else {
                $lines[] = sprintf(gettext('Routing entry %s, %s'), $entry,
                    $kernel['gateway'] !== '' ? sprintf(gettext('gateway %s'), $kernel['gateway']) : gettext('directly connected'));
            }
            $lines[] = sprintf(gettext('flags %s'), trim($kernel['flags'], '<>'));
            /* IPsec tunnel interface: the tunnel and the state of its phase 2 selectors */
            $tunnel = $ifkey !== null && class_exists('OPNsense\\PolicyVpn\\Vti') ? (\OPNsense\PolicyVpn\Vti::tunnelInterfaces()[$ifkey] ?? null) : null;
            if ($tunnel !== null) {
                $rt = json_decode((string)(new \OPNsense\Core\Backend())->configdRun('policy_vpn status'), true);
                $children = $rt['tunnels'][$tunnel['name']]['children'] ?? [];
                $up = array_keys(array_filter($children, fn($c) => ($c['state'] ?? '') === 'up'));
                $lines[] = !empty($up) ? sprintf(gettext('IPsec tunnel %s: up (%s)'), $tunnel['name'], implode(', ', $up))
                    : sprintf(gettext('IPsec tunnel %s: down, traffic is dropped until it comes up'), $tunnel['name']);
            }
            if ($out['outif'] !== null) {
                $lines[] = gettext('Overridden by the policy route above.');
            }
            $via = $zone !== null ? sprintf(gettext('%s (SD-WAN zone)'), $zone['zone']) : ($ifkey !== null ? $this->env->label($ifkey) : $kernel['device']);
            $this->step('route', $out['outif'] !== null ? 'skip' : 'ok', sprintf($lookup ? gettext('Routing table: via %s') :
                gettext('find a route: via %s'), $via), $lines, ['link' => $zone !== null && $lookup ? '/ui/policy_route' : '/ui/policy_route/monitor']);
            if ($out['outif'] === null) {
                $out['outif'] = $ifkey ?? ($kernel['device'] === 'lo0' ? 'self' : null);
                $out['gateway'] = $kernel['gateway'];
            }
        }
        return $out;
    }

    /**
     * Route lookup towards an SD-WAN member interface: firewall policy, SD-WAN rule, member of a new session.
     * @return array verdict
     */
    private function lookupResult(array $p, array $out, bool $withSdwan): array
    {
        $pbrForward = $out['pbr'] !== null && $out['pbr']['action'] === 'forward';
        if ($out['outif'] === null) {
            return ['action' => 'deny', 'text' => gettext('No route to the destination')];
        }
        if ($out['outif'] === 'self') {
            return ['action' => 'accept', 'text' => gettext('Local: the destination is a firewall address')];
        }
        $via = sprintf(gettext('via %s'), $this->env->label($out['outif'])) .
            (!empty($out['gateway']) ? ', ' . sprintf(gettext('gateway %s'), $out['gateway']) : '');
        if ($pbrForward) {
            return ['action' => 'accept', 'text' => sprintf(gettext('Policy route %d: %s'), $out['pbr']['position'], $via)];
        }
        $zoneKey = null;
        if ($withSdwan && $this->env->sdwan) {
            if ($out['zone'] !== null && isset($this->env->zoneMembers['sdwan:' . $out['zone']['zone']])) {
                $zoneKey = 'sdwan:' . $out['zone']['zone'];
            } else {
                foreach ($this->env->zoneMembers as $key => $ifs) {
                    if (in_array($out['outif'], $ifs, true)) {
                        $zoneKey = $key;
                        break;
                    }
                }
            }
        }
        $routeText = $out['zone'] !== null ? sprintf(gettext('via %s (SD-WAN zone), firewall traffic %s'), $out['zone']['zone'], $via) : $via;
        if ($zoneKey === null) {
            return ['action' => 'accept', 'text' => $routeText];
        }
        $zoneName = substr($zoneKey, 6);
        $traceLink = '/ui/policy_diag#flow&' . http_build_query(array_filter([
            'src' => $p['source'], 'dst' => $p['hostname'] ?? $p['destination'], 'proto' => $p['protocol'],
            'dport' => $p['destination_port'], 'sport' => $p['source_port'], 'srcintf' => $p['srcintf_auto'] ? '' : $p['srcintf'],
        ], fn($v) => $v !== null && $v !== ''));
        $action = ['text' => gettext('Traffic of a firewall policy is steered by the SD-WAN rules: trace a session'), 'href' => $traceLink];
        if ($p['srcintf'] === '') {
            $this->step('sdwan', 'info', sprintf(gettext('Sessions of firewall policies to %s are steered per session by the SD-WAN rules'), $zoneName), [
                gettext('Enter a source address (or select the incoming interface) to evaluate the firewall policy and the SD-WAN rule of a session.'),
            ], ['action' => $action, 'link' => '/ui/policy_sdwan#rules']);
            return ['action' => 'accept', 'text' => $routeText];
        }
        $q = $p;
        $q['dstintf'] = $out['outif'];
        $pc = $this->policyCheck($q);
        $policyLine = sprintf(gettext('in %s, out %s, member of the SD-WAN zone %s'), $this->env->label($p['srcintf']),
            $this->env->label($out['outif']), $zoneName);
        if ($pc['policy'] === null) {
            $denied = $pc['eval']['match'] === 'implicit_deny' ? gettext('No firewall policy admits the session (implicit deny)') :
                sprintf(gettext('Denied by policy %s'), $pc['pname']);
            $this->step('policy', 'deny', $denied, [$policyLine, gettext('SD-WAN rules apply only to sessions a firewall policy admits.')],
                ['checks' => $pc['checks'], 'link' => '/ui/policy/policy?highlight=' . $pc['eval']['match'], 'action' => $action]);
            return ['action' => 'deny', 'text' => $denied . ' · ' . sprintf(gettext('route %s'), $routeText)];
        }
        $this->step('policy', 'ok', sprintf(gettext('Firewall policy %s admits the session'), $pc['pname']), array_merge([$policyLine,
            sprintf(gettext('service %s'), (string)$pc['eval']['service'])], $pc['notes']),
            ['checks' => $pc['checks'], 'link' => '/ui/policy/policy?highlight=' . $pc['eval']['match']]);
        $zones = [];
        foreach (array_filter(explode(',', (string)$pc['policy']->dstintf)) as $key) {
            if (isset($this->env->zoneMembers[$key]) && in_array($out['outif'], $this->env->zoneMembers[$key], true)) {
                $zones[$key] = array_search(substr($key, 6), $this->env->zones, true);
            }
        }
        if (empty($zones)) {
            $this->step('sdwan', 'skip', sprintf(gettext('Policy %s names the interface, not the SD-WAN zone: no SD-WAN steering'), $pc['pname']),
                [gettext('The session follows the routing table.')]);
            return ['action' => 'accept', 'text' => $routeText];
        }
        $choice = $this->sdwanChoice($q, array_values($zones));
        $result = $this->sdwanStep($q, $choice, array_key_first($zones), false, $action);
        return ['action' => 'accept', 'text' => $result['text'] ?? $routeText];
    }

    /**
     * Forward policy evaluation of a packet with its outgoing interface (debug flow, route lookup).
     * @return array ['engine' => bool, 'eval', 'checks', 'policy' => node of an ACCEPT policy|null, 'pname', 'notes']
     */
    private function policyCheck(array $p): array
    {
        $mdl = new \OPNsense\Policy\Policy();
        $engine = !empty((string)$mdl->general->enabled);
        $loaded = $engine ? array_values(array_filter(PolicyCompiler::loadedLabels())) : null;
        $eval = $this->matcher->evaluate($mdl, $p, $loaded);
        $reasons = [
            'disabled' => gettext('disabled'), 'schedule' => gettext('outside its schedule'),
            'unresolved' => gettext('an address can not be resolved'), 'ipprotocol' => gettext('IP version differs'),
            'srcintf' => gettext('incoming interface differs'), 'dstintf' => gettext('outgoing interface differs'),
            'source' => gettext('source does not match'), 'destination' => gettext('destination does not match'),
            'service' => gettext('service does not match'),
        ];
        $checks = array_map(fn($t) => [
            'name' => sprintf('%s (#%s)', $t['name'], $t['sequence']), 'uuid' => $t['uuid'], 'result' => $t['result'],
            'reason' => $t['result'] === 'match' ? '' : ($reasons[$t['reason']] ?? $t['reason']), 'notes' => $t['notes'],
        ], $eval['trace']);
        $result = ['engine' => $engine, 'mdl' => $mdl, 'eval' => $eval, 'checks' => $checks, 'policy' => null, 'pname' => '', 'notes' => []];
        if ($eval['match'] === 'implicit_deny') {
            return $result;
        }
        $policy = $mdl->getNodeByReference('policies.policy.' . $eval['match']);
        $result['pname'] = sprintf('%s (#%s)', (string)$policy->name, (string)$policy->sequence);
        foreach ($checks as $c) {
            if ($c['result'] === 'match' && in_array('not_loaded', $c['notes'] ?? [], true)) {
                $result['notes'][] = gettext('Not active in the running ruleset yet (the change waits for the filter reload).');
            }
        }
        if ($eval['action'] === 'accept') {
            $result['policy'] = $policy;
        } else {
            $result['denied'] = $policy;
        }
        return $result;
    }

    /**
     * SD-WAN zone route behind a kernel route (module PolicyRoute), with the members' gateways and health.
     * @return array|null ['zone' => name, 'route' => uuid, 'distance', 'default' => bool, 'gateways' => Sync::zoneGateways()]
     */
    private function zoneRoute(array $kernel, string $family): ?array
    {
        if (!class_exists('OPNsense\\PolicyRoute\\Sync') || $kernel['gateway'] === '') {
            return null;
        }
        try {
            $resolved = \OPNsense\PolicyRoute\Sync::resolve(new \OPNsense\PolicyRoute\PolicyRoute(), new \OPNsense\Routing\Gateways());
            $plan = \OPNsense\PolicyRoute\Sync::plan($resolved);
            $members = \OPNsense\PolicyRoute\Sync::zoneMembers();
            if ($kernel['destination'] === 'default') {
                $network = \OPNsense\PolicyRoute\PolicyRoute::DEFAULTS[$family];
            } else {
                $bits = $kernel['mask'] !== '' && $kernel['mask'] !== 'default' ? self::maskBits($kernel['mask']) : ($family === 'inet' ? '32' : '128');
                $network = \OPNsense\PolicyRoute\PolicyRoute::normalize($kernel['destination'] . '/' . $bits);
            }
            $of = \OPNsense\PolicyRoute\Sync::zoneRouteOf($resolved, $plan, $family, $network, $kernel['gateway'], $members);
            if ($of === null) {
                return null;
            }
            $zone = $of['route']['zone'];
            return [
                'zone' => $zone,
                'route' => $of['route']['uuid'],
                'distance' => (int)$of['route']['distance'],
                'default' => !empty($of['route']['default']),
                'gateways' => \OPNsense\PolicyRoute\Sync::zoneGateways($members[$zone] ?? [], $family, $kernel['gateway']),
            ];
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function healthText(string $health): string
    {
        return [
            'alive' => gettext('alive'), 'degraded' => gettext('degraded, SLA not met'), 'dead' => gettext('dead'),
        ][$health] ?? gettext('not measured');
    }

    private static function maskBits(string $mask): string
    {
        if (ctype_digit($mask)) {
            return $mask;
        }
        $bin = @inet_pton($mask);
        if ($bin === false) {
            return $mask;
        }
        $bits = 0;
        foreach (str_split($bin) as $c) {
            $bits += substr_count(decbin(ord($c)), '1');
        }
        return (string)$bits;
    }

    private static function algoText(?string $algo): string
    {
        return [
            'source_ip' => gettext('source IP (sticky)'), 'round_robin' => gettext('sessions (round robin)'), 'session' => gettext('sessions (weighted)'),
            'source_dest_ip' => gettext('source-destination IP'), 'spillover' => gettext('spillover'), 'volume' => gettext('volume'),
            'inbandwidth' => gettext('inbound bandwidth'), 'outbandwidth' => gettext('outbound bandwidth'), 'bibandwidth' => gettext('bandwidth'),
        ][$algo ?? ''] ?? (string)$algo;
    }

    /**
     * Strategy of the matched rule in words, e.g. "manual: preferred port3 (OVHWAN)".
     */
    private function strategyText(array $choice, array $state): string
    {
        $rule = $choice['rule_def'] ?? null;
        if ($rule === null) {
            return sprintf(gettext('implicit rule: the members of the zone, load balanced by %s'), self::algoText($choice['algo'] ?? 'source_ip'));
        }
        $candidates = \OPNsense\PolicySdwan\Compiler::candidates($rule, $this->env->members);
        switch ($rule['strategy']) {
            case 'best_quality':
                $metric = in_array($rule['quality'], ['latency', 'jitter', 'loss'], true) ? $rule['quality'] : 'latency';
                $check = $state['checks'][$rule['healthcheck']]['name'] ?? $rule['healthcheck'];
                $text = sprintf(gettext('best quality: lowest %s measured by %s'), [
                    'latency' => gettext('latency'), 'jitter' => gettext('jitter'), 'loss' => gettext('packet loss'),
                ][$metric], $check);
                break;
            case 'lowest_cost':
                $text = !empty($rule['load_balance']) ? sprintf(gettext('lowest cost (SLA), load balanced by %s'), self::algoText($choice['algo'] ?? $rule['hash_mode'])) :
                    gettext('lowest cost (SLA)');
                break;
            default:
                $text = sprintf(gettext('manual: preferred %s'), implode(gettext(', then '), array_map(fn($u) => $this->memberLabel($u), $candidates)));
        }
        $notes = [
            'failover' => gettext('the preferred member is dead'), 'all_dead' => gettext('every member of the rule is dead, zone members instead'),
            'sla_none' => gettext('no member meets the SLA, first alive member'), 'quality_hold' => gettext('kept until another member is better by the threshold'),
            'bw_unmeasured' => gettext('bandwidth not measured yet, per session'),
        ];
        return $text . (isset($notes[$choice['reason'] ?? '']) ? '; ' . $notes[$choice['reason']] : '');
    }

    private function memberLabel(string $uuid): string
    {
        $m = $this->env->members[$uuid] ?? null;
        return $m === null ? $uuid : $this->env->label($m['interface']);
    }

    /**
     * Members of the policy's zones the decision does not use, and why.
     * @return array list of "port2 (WAN): dead"
     */
    private function excludedMembers(array $p, array $choice, array $state): array
    {
        $family = $p['family'];
        $rule = $choice['rule_def'] ?? null;
        $candidates = $rule !== null ? \OPNsense\PolicySdwan\Compiler::candidates($rule, $this->env->members) : null;
        $result = [];
        $uuids = array_values(array_unique(array_merge($choice['allowed'] ?? [], $candidates ?? [])));
        foreach ($uuids as $uuid) {
            $m = $this->env->members[$uuid] ?? null;
            if ($m === null || in_array($uuid, $choice['members'], true)) {
                continue;
            }
            if (!in_array($uuid, $choice['allowed'] ?? [], true)) {
                $why = gettext('not in a zone of the policy');
            } elseif (!\OPNsense\PolicySdwan\Compiler::usable($m, $family)) {
                $why = empty($m['enabled']) ? gettext('disabled') : sprintf(gettext('no gateway for %s'), $family === 'inet6' ? 'IPv6' : 'IPv4');
            } elseif (\OPNsense\PolicySdwan\State::memberState($state, $uuid, $family) === 'dead') {
                $why = gettext('dead');
            } elseif ($candidates !== null && !in_array($uuid, $candidates, true) && !in_array($choice['reason'] ?? '', ['all_dead'], true)) {
                $why = gettext('not in the rule');
            } elseif ($rule !== null && $rule['strategy'] === 'lowest_cost' &&
                !\OPNsense\PolicySdwan\Compiler::meetsSla($state, $uuid, $rule['sla'], $family)) {
                $why = gettext('SLA not met');
            } elseif ($rule !== null && $rule['strategy'] === 'best_quality') {
                $why = gettext('lower measured quality');
            } elseif ($rule !== null && $rule['strategy'] === 'lowest_cost') {
                $why = gettext('higher cost');
            } else {
                $why = gettext('lower preference');
            }
            $result[] = $this->memberLabel($uuid) . ': ' . $why;
        }
        return $result;
    }

    /**
     * Member of a load balanced pool for this session, when it can be computed.
     * @return array ['member' => uuid|null, 'text']
     */
    private function poolMember(array $p, array $choice): array
    {
        $algo = $choice['algo'] ?? 'source_ip';
        $list = $choice['members'];
        if ($algo === 'source_dest_ip') {
            foreach (\OPNsense\PolicySdwan\Compiler::slices($list, $p['family'], $choice['weights'] ?? []) as [$prefix, $uuid]) {
                if ($prefix === 'any' || Util::isIPInCIDR($p['destination'], $prefix)) {
                    return ['member' => $uuid, 'text' => sprintf(gettext('this destination maps to %s (destination slice %s)'),
                        $this->memberLabel($uuid), $prefix)];
                }
            }
        }
        if (in_array($algo, ['source_ip', 'spillover', 'volume'], true)) {
            if ($p['source'] !== '') {
                /* sticky-address pool: the source tracking node binds the client to a gateway */
                $nodes = [];
                exec('/sbin/pfctl -sS 2>/dev/null', $nodes);
                foreach ($nodes as $line) {
                    if (!preg_match('/^\s*(\S+)\s+->\s+(\S+)/', $line, $m) || !Util::isIpAddress($m[1]) || !Util::isIpAddress($m[2]) ||
                        inet_pton($m[1]) !== inet_pton($p['source'])) {
                        continue;
                    }
                    foreach ($list as $uuid) {
                        $gw = $this->env->members[$uuid]['gateways'][$p['family']]['address'] ?? '';
                        if (Util::isIpAddress($gw) && inet_pton($gw) === inet_pton($m[2])) {
                            return ['member' => $uuid, 'text' => sprintf(gettext('this source is bound to %s (source tracking of the pool)'),
                                $this->memberLabel($uuid))];
                        }
                    }
                }
            }
            return ['member' => null, 'text' => gettext('the first session of a source takes the next member in turn, later sessions of that source keep it')];
        }
        return ['member' => null, 'text' => gettext('each new session takes the next member in turn: not predictable for one session')];
    }

    /**
     * @param array|null $action ['text', 'href'] link shown with the step
     * @return array ['member' => uuid of the first / chosen member|null, 'text' => one line result|null]
     */
    private function sdwanStep(array $p, array $choice, string $zoneKey, bool $preview, ?array $action = null): array
    {
        $zoneName = substr($zoneKey, 6);
        $extra = $action !== null ? ['action' => $action] : [];
        if ($choice['scope']) {
            $this->step('sdwan', 'skip', sprintf(gettext('SD-WAN zone %s: destination outside the steering scope'), $zoneName),
                [gettext('Destinations in private ranges or on interfaces that are no SD-WAN member are routed by the routing table.')], $extra);
            return ['member' => null, 'text' => null];
        }
        $names = array_map(fn($u) => $this->memberText($u, $p['family']), $choice['members']);
        if (empty($names)) {
            $this->step('sdwan', 'warn', sprintf(gettext('SD-WAN zone %s: no usable member'), $zoneName),
                [gettext('The session follows the routing table.')], ['checks' => $choice['checks']] + $extra);
            return ['member' => null, 'text' => null];
        }
        $state = \OPNsense\PolicySdwan\State::read();
        $title = $choice['rule'] === 'implicit' ?
            sprintf(gettext('SD-WAN zone %s: no SD-WAN rule matched, implicit rule'), $zoneName) :
            sprintf(gettext('SD-WAN rule "%s" matched'), $choice['rule_name']);
        $strategy = $this->strategyText($choice, $state);
        $byRule = $choice['rule'] === 'implicit' ? gettext('implicit rule') : sprintf(gettext('SD-WAN rule "%s"'), $choice['rule_name']);
        $lines = [sprintf(gettext('Strategy: %s'), $strategy)];
        $member = $choice['members'][0];
        $gw = fn($u) => $this->env->members[$u]['gateways'][$p['family']]['address'] ?? '';
        if ($choice['pool'] && count($names) > 1) {
            $lines[] = sprintf(gettext('Members (load balanced by %s): %s'), self::algoText($choice['algo'] ?? null), implode(', ', $names));
            $pick = $this->poolMember($p, $choice);
            $lines[] = sprintf(gettext('This session: %s'), $pick['text']);
            $labels = implode(gettext(' or '), array_map(fn($u) => $this->memberLabel($u), $choice['members']));
            if ($pick['member'] !== null) {
                $member = $pick['member'];
                $text = sprintf(gettext('Member %s, gateway %s, by %s (%s; %s)'), $this->memberLabel($member), $gw($member), $byRule,
                    self::algoText($choice['algo'] ?? null), $pick['text']);
            } else {
                $text = sprintf(gettext('%s, load balanced by %s, %s'), $labels, self::algoText($choice['algo'] ?? null), $byRule);
            }
        } else {
            $lines[] = sprintf(gettext('Selected member: %s'), $names[0]);
            $text = sprintf(gettext('Member %s, gateway %s, by %s (%s)'), $this->memberLabel($member), $gw($member), $byRule, $strategy);
        }
        $excluded = $this->excludedMembers($p, $choice, $state);
        if (!empty($excluded)) {
            $lines[] = sprintf(gettext('Not used: %s'), implode('; ', $excluded));
        }
        if ($preview) {
            $lines[] = gettext('Applies to sessions a firewall policy admits to this SD-WAN zone.');
        }
        $this->step('sdwan', 'ok', $title, $lines, ['checks' => $choice['checks'],
            'link' => $choice['rule'] !== 'implicit' && $choice['rule'] !== null ? '/ui/policy_sdwan#rules' : '/ui/policy_sdwan'] + $extra);
        return ['member' => $member, 'text' => $text];
    }

    /* ------------------------------------------------------------------------------------------------- trace */

    /**
     * @param array $p packet()
     * @return array ['status' => 'ok', 'packet', 'steps', 'verdict' => ['action', 'text', 'policy']]
     */
    public function trace(array $p): array
    {
        $this->steps = [];
        $ifLabel = $p['srcintf'] !== '' ? $this->env->label($p['srcintf']) : gettext('an unknown interface');
        $this->step('ingress', 'info', sprintf(gettext('received a packet (%s) from %s'), $this->describePacket($p), $ifLabel), [
            $p['hostname'] !== null ? sprintf(gettext('%s resolved to %s'), $p['hostname'], $p['destination']) : null,
            $p['srcintf_auto'] ? gettext('Incoming interface from the route back to the source.') : null,
        ]);
        if ($p['srcintf'] === '') {
            $this->step('ingress', 'warn', gettext('The source address is not reachable through an interface: select the incoming interface.'));
            return $this->result(['action' => 'unknown', 'text' => gettext('Incoming interface unknown')], $p);
        }

        /* destination NAT before the filter (pf rdr / binat) */
        $dnat = $this->destinationNat($p);
        $original = $p;
        if ($dnat !== null && !$dnat['nordr'] && Util::isIpAddress($dnat['destination'])) {
            $this->step('dnat', 'ok', sprintf(
                $dnat['kind'] === 'vip' ? gettext('Destination NAT by virtual IP "%s": %s → %s') : gettext('Destination NAT by port forward "%s": %s → %s'),
                $dnat['name'],
                self::hostPort($p['destination'], $p['destination_port']),
                self::hostPort($dnat['destination'], $dnat['port'])
            ), [], ['link' => $dnat['link']]);
            $p['destination'] = $dnat['destination'];
            $p['destination_port'] = $dnat['port'];
        } elseif ($dnat !== null && $dnat['nordr']) {
            $this->step('dnat', 'info', sprintf(gettext('Port forward "%s" matches with "no redirect": no destination NAT'), $dnat['name']));
        } elseif ($dnat !== null) {
            $this->step('dnat', 'warn', sprintf(gettext('Port forward "%s" matches, its target %s is not traced'), $dnat['name'], $dnat['destination']));
        } else {
            $this->step('dnat', 'skip', gettext('No destination NAT (virtual IP / port forward) matched'));
        }

        /* traffic to the firewall itself */
        if ($this->matcher->isSelf($p['destination'])) {
            return $this->localIn($p);
        }

        $routing = $this->routing($p);
        $outif = $routing['outif'];
        if ($outif === null || $outif === 'self') {
            return $this->result(['action' => 'deny', 'text' => gettext('No route to the destination')], $p);
        }
        $p['dstintf'] = $outif;

        /* forward policy check */
        $pc = $this->policyCheck($p);
        $mdl = $pc['mdl'];
        $engine = $pc['engine'];
        $eval = $pc['eval'];
        $checks = $pc['checks'];
        $policyLine = sprintf(gettext('in %s, out %s'), $this->env->label($p['srcintf']), $this->env->label($outif));
        if (!$engine) {
            $this->step('policy', 'warn', gettext('The policy engine is disabled: policies are not enforced'), [$policyLine], ['checks' => $checks]);
        }
        if ($eval['match'] === 'implicit_deny') {
            $this->step('policy', 'deny', gettext('Denied by forward policy check (implicit deny)'), [
                $policyLine, gettext('No policy matches this incoming / outgoing interface pair, source, destination and service.'),
            ], ['checks' => $checks, 'link' => '/ui/policy/policy?highlight=implicit_deny']);
            $this->sessions($original);
            return $this->result(['action' => 'deny', 'text' => gettext('Denied by forward policy check (implicit deny)'), 'policy' => 'implicit_deny'], $p);
        }
        $policy = $mdl->getNodeByReference('policies.policy.' . $eval['match']);
        $pname = sprintf('%s (#%s)', (string)$policy->name, (string)$policy->sequence);
        if ($eval['action'] !== 'accept') {
            $this->step('policy', 'deny', sprintf(gettext('Denied by policy %s'), $pname), [$policyLine, sprintf(gettext('service %s'), (string)$eval['service'])],
                ['checks' => $checks, 'link' => '/ui/policy/policy?highlight=' . $eval['match']]);
            $this->sessions($original);
            return $this->result(['action' => 'deny', 'text' => sprintf(gettext('Denied by policy %s'), $pname), 'policy' => $eval['match']], $p);
        }
        $notes = $pc['notes'];
        $this->step('policy', 'ok', sprintf(gettext('policy %s is matched, action ACCEPT'), $pname), array_merge([
            $policyLine, sprintf(gettext('service %s'), (string)$eval['service']),
            !empty((string)$policy->log) ? gettext('Logging: all sessions') : gettext('Logging: off'),
        ], $notes), ['checks' => $checks, 'link' => '/ui/policy/policy?highlight=' . $eval['match']]);

        /* SD-WAN steering of zone policies */
        $zones = [];
        foreach (array_filter(explode(',', (string)$policy->dstintf)) as $key) {
            if (isset($this->env->zoneMembers[$key]) && in_array($outif, $this->env->zoneMembers[$key], true)) {
                $zones[$key] = array_search(substr($key, 6), $this->env->zones, true);
            }
        }
        $proxy = (string)$policy->inspection_mode === 'proxy';
        if (!empty($zones) && !($routing['pbr'] !== null && $routing['pbr']['action'] === 'forward')) {
            $choice = $this->sdwanChoice($p, array_values($zones));
            $member = $this->sdwanStep($p, $choice, array_key_first($zones), false)['member'];
            if ($member !== null) {
                $outif = $this->env->members[$member]['interface'];
                $outifs = array_values(array_unique(array_map(fn($u) => $this->env->members[$u]['interface'], $choice['members'])));
            }
        }

        /* inspection and security profiles */
        $this->inspection($policy, $p);

        /* traffic shaping (module PolicyShaper) */
        if (class_exists('\OPNsense\PolicyShaper\ShapingTester')) {
            $shaping = \OPNsense\PolicyShaper\ShapingTester::traceStep($this->matcher, $p, $outif, $policy, $proxy);
            if ($shaping !== null) {
                $this->step('shaping', ...$shaping);
            }
        }

        /* source NAT, per member of a load balanced SD-WAN pool */
        foreach ($outifs ?? [$outif] as $i => $nif) {
            $this->sourceNat($mdl, $policy, $p, $nif, count($outifs ?? []) > 1 ? $this->env->label($nif) : null);
        }
        if ($proxy && $p['protonum'] === 6 && in_array($p['destination_port'], [80, 443], true)) {
            $this->step('nat', 'info', gettext('Web traffic: the proxy connects from the firewall\'s own address, the address translation applies to the proxy\'s connection.'));
        }

        /* sessions */
        $this->sessions($original);

        return $this->result([
            'action' => 'accept',
            'text' => sprintf(gettext('Allowed by policy %s'), $pname) . ($proxy ? ' ' . gettext('(proxy-based inspection)') : ''),
            'policy' => $eval['match'],
            'outif' => $outif,
        ], $p);
    }

    private function result(array $verdict, array $p): array
    {
        return ['status' => 'ok', 'packet' => $p, 'steps' => $this->steps, 'verdict' => $verdict];
    }

    private function inspection($policy, array $p): void
    {
        $mode = (string)$policy->inspection_mode === 'proxy' ? 'proxy' : 'flow';
        $lines = [];
        $types = [];
        $profiles = [];
        try {
            $types = \OPNsense\PolicySecurity\Compatibility::types();
            $profiles = \OPNsense\PolicySecurity\Profiles::collect();
        } catch (\Throwable $e) {
            $types = [];
        }
        foreach ($types as $type => $spec) {
            $field = $spec['field'] ?? '';
            if ($field === '' || !isset($policy->$field)) {
                continue;
            }
            $uuid = (string)$policy->$field;
            if ($uuid === '') {
                continue;
            }
            $name = $uuid;
            foreach ($profiles[$type] ?? [] as $row) {
                if (($row['uuid'] ?? '') === $uuid) {
                    $name = $row['name'];
                }
            }
            $lines[] = sprintf('%s: %s', $spec['label'] ?? $type, $name);
        }
        if ($mode === 'proxy') {
            $lines[] = ($p['protonum'] === 6 && in_array($p['destination_port'], [80, 443], true)) ?
                gettext('Web traffic is redirected to the local proxy; the proxy opens its own connection to the destination.') :
                gettext('Only web traffic (HTTP / HTTPS) is redirected to the proxy, other traffic is inspected flow-based.');
        }
        $this->step('inspection', empty($lines) ? 'skip' : 'info', sprintf(
            gettext('Inspection mode: %s'),
            $mode === 'proxy' ? gettext('proxy-based') : gettext('flow-based')
        ) . (empty($lines) ? ', ' . gettext('no security profiles') : ''), $lines);
    }

    private function sourceNat($mdl, $policy, array $p, string $outif, ?string $via = null): void
    {
        $prefix = $via !== null ? sprintf(gettext('via %s:'), $via) . ' ' : '';
        $mode = \OPNsense\Policy\NatObjects::mode();
        $family = $p['family'];
        $ifaddr = fn($ifkey) => ($this->env->addresses($ifkey, $family)[0][0] ?? '');
        if ($mode !== 'central') {
            if (empty((string)$policy->nat)) {
                $this->step('nat', 'skip', $prefix . gettext('NAT disabled on the policy: no source translation'));
                return;
            }
            if ((string)$policy->nat_pool === 'pool') {
                $this->step('nat', 'ok', $prefix . sprintf(gettext('Source NAT by the policy: dynamic IP pool %s'), (string)$policy->ippools));
                return;
            }
            $this->step('nat', 'ok', $prefix . sprintf(gettext('Source NAT by the policy: %s → %s (outgoing interface address)'), $p['source'], $ifaddr($outif)));
            return;
        }
        $snat = new \OPNsense\Policy\CentralSnat();
        $checks = [];
        foreach ($snat->rules->rule->sortedBy(['sequence']) as $rule) {
            $name = (string)$rule->name;
            if (empty((string)$rule->enabled)) {
                continue;
            }
            if (!empty((string)($rule->af_translate ?? ''))) {
                $checks[] = ['name' => $name, 'result' => 'skipped', 'reason' => gettext('NAT46 / NAT64 rules are not traced')];
                continue;
            }
            if (((string)$rule->ipprotocol === 'inet6' ? 'inet6' : 'inet') !== $family) {
                continue;
            }
            $srcifs = $this->matcher->expand(array_values(array_filter(explode(',', (string)$rule->srcintf))));
            $dstifs = $this->matcher->expand(array_values(array_filter(explode(',', (string)$rule->dstintf))));
            if (!in_array($p['srcintf'], $srcifs, true) || !in_array($outif, $dstifs, true)) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('interface pair differs')];
                continue;
            }
            if (!$this->matcher->addressMatches(array_values(array_filter(explode(',', (string)$rule->source))) ?: ['any'], false, false, $p['source'])) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('source does not match')];
                continue;
            }
            if (!$this->matcher->addressMatches(array_values(array_filter(explode(',', (string)$rule->destination))) ?: ['any'], false, false, $p['destination'])) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('destination does not match')];
                continue;
            }
            $refs = array_values(array_filter(explode(',', (string)$rule->services)));
            if (!empty($refs) && !DiagMatcher::servicesMatch(ServiceResolver::expand($refs), $p)) {
                $checks[] = ['name' => $name, 'result' => 'nomatch', 'reason' => gettext('service does not match')];
                continue;
            }
            $checks[] = ['name' => $name, 'result' => 'match', 'reason' => ''];
            $static = !empty((string)$rule->static_port) ? gettext('source port kept') : gettext('source port 1024-65535');
            $target = (string)$rule->target;
            switch ((string)$rule->mode) {
                case 'none':
                    $title = sprintf(gettext('Central SNAT rule "%s": no NAT'), $name);
                    $lines = [];
                    break;
                case 'ip':
                    $title = sprintf(gettext('Central SNAT rule "%s": %s → %s'), $name, $p['source'], $target);
                    $lines = [$static];
                    break;
                case 'pool':
                    $title = sprintf(gettext('Central SNAT rule "%s": %s → pool %s'), $name, $p['source'], $target);
                    $lines = [$static, sprintf(gettext('address selection: %s'), (string)$rule->poolopts ?: 'round-robin')];
                    break;
                case 'ippool':
                    $pool = null;
                    try {
                        $pool = (new \OPNsense\Policy\IpPool())->getNodeByReference('pools.pool.' . (string)$rule->ippool);
                    } catch (\Throwable $e) {
                        $pool = null;
                    }
                    $title = sprintf(gettext('Central SNAT rule "%s": %s → dynamic IP pool %s'), $name, $p['source'],
                        $pool !== null ? (string)$pool->name : (string)$rule->ippool);
                    $lines = $pool !== null ? [sprintf('%s - %s', (string)$pool->startip, (string)$pool->endip), $static] : [$static];
                    break;
                default:
                    $title = sprintf(gettext('Central SNAT rule "%s": %s → %s (outgoing interface address)'), $name, $p['source'], $ifaddr($outif) ?: $this->env->label($outif));
                    $lines = [$static];
            }
            $this->step('nat', (string)$rule->mode === 'none' ? 'info' : 'ok', $prefix . $title, $lines, ['checks' => $checks,
                'link' => '/ui/policy/central_snat?highlight=' . $rule->getAttribute('uuid')]);
            return;
        }
        $this->step('nat', 'skip', $prefix . gettext('NAT disabled by central SNAT policy: no rule matched, no source translation'), [], ['checks' => $checks,
            'link' => '/ui/policy/central_snat']);
    }

    /** existing pf states of the 5-tuple ("Find an existing session") */
    private function sessions(array $p): void
    {
        $output = [];
        exec('/sbin/pfctl -ss 2>/dev/null', $output);
        $src = self::hostPort($p['source'], $p['source_port']);
        $dst = self::hostPort($p['destination'], $p['destination_port']);
        $found = [];
        foreach ($output as $line) {
            $plain = preg_replace('/\s+/', ' ', trim($line));
            $hasSrc = $p['source_port'] !== null ? strpos($plain, $src . ' ') !== false || strpos($plain, $src . ')') !== false : strpos($plain, $p['source']) !== false;
            if ($hasSrc && strpos($plain, $p['destination_port'] !== null ? $dst : $p['destination']) !== false) {
                $found[] = $plain;
            }
        }
        if (empty($found)) {
            $this->step('session', 'info', gettext('No existing session: a new session would be created'));
        } else {
            $this->step('session', 'info', sprintf(gettext('Found %d existing session(s) of this flow'), count($found)), array_slice($found, 0, 5),
                ['link' => '/ui/policy_diag#sessions']);
        }
    }

    /* ---------------------------------------------------------------------------------------------- Local-In */

    private function localIn(array $p): array
    {
        $this->step('route', 'ok', gettext('find a route: destination is a firewall address (local)'));
        $mdl = new \OPNsense\Policy\LocalIn();
        $ifmap = [];
        foreach ($this->env->devices as $ifkey => $device) {
            $ifmap[$ifkey] = ['if' => $device, 'descr' => (string)(\OPNsense\Core\Config::getInstance()->object()->interfaces->$ifkey->descr ?? '')];
        }
        $packet = [
            'interface' => $p['srcintf'], 'family' => $p['family'], 'protonum' => $p['protonum'], 'source' => $p['source'],
            'destination' => $p['destination'], 'source_port' => $p['source_port'], 'destination_port' => $p['destination_port'],
            'icmptype' => $p['icmptype'],
        ];
        if (empty((string)$mdl->general->enabled)) {
            $eval = ['action' => 'fallthrough', 'match' => 'disabled', 'name' => gettext('Local-In policies disabled')];
        } else {
            $envLocal = \OPNsense\Policy\LocalInCompiler::environment($ifmap);
            $envLocal['antilockout'] = \OPNsense\Policy\LocalInCompiler::antilockout();
            $eval = $this->matcher->evaluateLocal($mdl, $packet, $envLocal);
        }
        $link = '/ui/policy/local_in';
        if (preg_match('/^[0-9a-f-]{36}$/', (string)($eval['match'] ?? ''))) {
            $link .= '?highlight=' . $eval['match'];
        }
        if ($eval['action'] === 'fallthrough') {
            $takeover = new \OPNsense\Policy\Takeover();
            [$action, $by] = $takeover->evaluateStock($takeover->stockRules(), $packet, []);
            $this->step('localin', 'info', sprintf(gettext('Local-In check: %s'), $eval['name']), [], ['link' => $link]);
            $text = $action === 'accept' ? sprintf(gettext('Allowed by the system rules (%s)'), $by) : sprintf(gettext('Denied by the system default deny (%s)'), $by);
            $this->step('localin', $action === 'accept' ? 'ok' : 'deny', $text);
            $this->sessions($p);
            return $this->result(['action' => $action, 'text' => $text, 'local' => true], $p);
        }
        $accept = $eval['action'] === 'accept';
        $text = ($accept ? gettext('Allowed by Local-In: %s') : gettext('Denied by local-in policy check: %s'));
        $text = sprintf($text, $eval['name']);
        $this->step('localin', $accept ? 'ok' : 'deny', $text, [
            sprintf(gettext('in %s, to the firewall address %s'), $this->env->label($p['srcintf']), $p['destination']),
        ], ['link' => $link]);
        $this->sessions($p);
        return $this->result(['action' => $accept ? 'accept' : 'deny', 'text' => $text, 'local' => true], $p);
    }
}
