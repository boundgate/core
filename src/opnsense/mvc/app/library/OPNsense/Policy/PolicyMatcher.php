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

use OPNsense\Firewall\Util;

/**
 * "Policy match": find the policy a forwarded packet would hit, with the semantics of PolicyCompiler:
 * policies in sequence order, enabled and inside their schedule, incoming and outgoing interface,
 * source / destination entries (literal addresses and networks, interface networks and addresses,
 * aliases and FQDN destinations by their pf tables, negation per entry as emitted), services
 * (ServiceResolver::expand(), protocol, port ranges, ICMP type); the first match wins, otherwise the
 * implicit deny. Unresolvable entries behave as in the compiler: DENY matches any, ACCEPT drops them.
 *
 * The environment (interface devices and addresses, pf table lookups, schedules) is injected, so the
 * evaluation itself has no side effects and can be tested without a running firewall.
 */
class PolicyMatcher
{
    /** @var array interface key => device */
    private $devices;

    /** @var callable(string device): array list of [address, bits] */
    private $addresses;

    /** @var callable(string table, string ip): ?bool, null when the table is not loaded */
    private $tableTest;

    /** @var callable(string name): bool */
    private $schedule;

    /** @var array lowercase FQDN => managed alias name */
    private $fqdnAliases;

    /** @var array names accepted as network reference */
    private $knownNetworks;

    /** @var array per device address cache */
    private $addressCache = [];

    /** @var callable(array names): array internet service tuples (PolicyIsdb Resolver::resolve()) */
    private $isdb;

    /** @var array "zone:<name>" => member interface keys (interface zones, PolicyNet\Zones) */
    private $interfaceZones;

    /** @var array "sdwan:<name>" => member interface keys (SD-WAN zones, PolicyCompiler::sdwanZoneInterfaces()) */
    private $sdwanZones;

    /** @var array zone name => members, interface zones that pass intra-zone traffic (PolicyNet\Zones::intrazoneAllowed()) */
    private $intrazone;

    /**
     * @param array $env 'devices' => [ifkey => device], 'addresses' => callable, 'tableTest' => callable,
     *                   'schedule' => callable, 'fqdnAliases' => array, 'knownNetworks' => array,
     *                   'isdb' => callable(array names): array tuples (default: the PolicyIsdb Resolver),
     *                   'interfaceZones', 'sdwanZones' => [zone key => member interface keys],
     *                   'intrazone' => [zone name => members] (defaults: the configured zones)
     */
    public function __construct(array $env)
    {
        $zones = class_exists('OPNsense\\PolicyNet\\Zones');
        if (array_key_exists('interfaceZones', $env)) {
            $this->interfaceZones = $env['interfaceZones'];
        } else {
            $this->interfaceZones = [];
            foreach ($zones ? \OPNsense\PolicyNet\Zones::all() : [] as $zone) {
                $this->interfaceZones[FieldTypes\PolicyInterfaceField::IFZONE_PREFIX . $zone['name']] = $zone['members'];
            }
        }
        $this->sdwanZones = $env['sdwanZones'] ?? PolicyCompiler::sdwanZoneInterfaces();
        $this->intrazone = $env['intrazone'] ?? ($zones ? \OPNsense\PolicyNet\Zones::intrazoneAllowed() : []);
        $this->devices = $env['devices'] ?? [];
        $this->addresses = $env['addresses'] ?? fn($device) => [];
        $this->tableTest = $env['tableTest'] ?? fn($table, $ip) => null;
        $this->schedule = $env['schedule'] ?? fn($name) => true;
        $this->fqdnAliases = $env['fqdnAliases'] ?? [];
        $this->knownNetworks = $env['knownNetworks'] ?? ['any', '(self)'];
        $this->isdb = $env['isdb'] ?? function (array $names) {
            if (!Policy::isdbAvailable()) {
                return [];
            }
            $resolver = new \OPNsense\PolicyIsdb\Resolver();
            $result = [];
            foreach ($names as $name) {
                foreach ($resolver->resolve($name) as $tuple) {
                    $result[] = $tuple;
                }
            }
            return $result;
        };
    }

    /**
     * Internet service match (PolicyCompiler::policySpecs()): the address in one of the tables of its family
     * and, for destinations, the protocol and port of that tuple.
     * @param array $names internet services / groups of the policy field
     * @param array $packet normalised packet
     * @param bool $destination destination field (protocols and ports of the tuples apply)
     * @return array [bool matched, string|null internet service (member) that matched, bool any data]
     */
    protected function matchInternetService(array $names, array $packet, bool $destination): array
    {
        $tuples = ($this->isdb)($names);
        $ip = $destination ? $packet['destination'] : $packet['source'];
        $tested = [];
        foreach ($tuples as $tuple) {
            if ($tuple['family'] !== $packet['family']) {
                continue;
            }
            if (!isset($tested[$tuple['table']])) {
                $tested[$tuple['table']] = ($this->tableTest)($tuple['table'], $ip) === true;
            }
            if (!$tested[$tuple['table']]) {
                continue;
            }
            if (!$destination || self::matchService(PolicyCompiler::isdbElements($tuple), $packet) !== null) {
                return [true, $tuple['service'], true];
            }
        }
        return [false, null, !empty($tuples)];
    }

    /**
     * @param array $values configured interfaces
     * @return array interface keys, "any" as all known interfaces (PolicyCompiler::expandInterfaces())
     */
    public function expand(array $values): array
    {
        if (in_array(FieldTypes\PolicyInterfaceField::ANY, $values, true)) {
            return array_keys($this->devices);
        }
        /* interface zones and SD-WAN zones stand for their members (PolicyCompiler::expandInterfaces()) */
        $result = [];
        foreach ($values as $value) {
            if (strpos($value, FieldTypes\PolicyInterfaceField::ZONE_PREFIX) === 0) {
                foreach ($this->sdwanZones[$value] ?? [] as $member) {
                    $result[] = $member;
                }
            } elseif (strpos($value, FieldTypes\PolicyInterfaceField::IFZONE_PREFIX) === 0) {
                foreach ($this->interfaceZones[$value] ?? [] as $member) {
                    $result[] = $member;
                }
            } else {
                $result[] = $value;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @param string $ifkey interface key
     * @return array names of the interface zones and SD-WAN zones ("zone:<name>", "sdwan:<name>") it is a member of
     */
    public function zonesOf(string $ifkey): array
    {
        $result = [];
        foreach ($this->interfaceZones + $this->sdwanZones as $zone => $members) {
            if (in_array($ifkey, $members, true)) {
                $result[] = $zone;
            }
        }
        return $result;
    }

    /**
     * @param string $address IP address
     * @return string inet / inet6
     */
    public static function family(string $address): string
    {
        return strpos($address, ':') === false ? 'inet' : 'inet6';
    }

    /**
     * @param string $device interface device
     * @return array list of [address, bits]
     */
    private function deviceAddresses(string $device): array
    {
        if (!isset($this->addressCache[$device])) {
            $this->addressCache[$device] = ($this->addresses)($device);
        }
        return $this->addressCache[$device];
    }

    /**
     * @param string $ip address
     * @return bool address of the firewall itself
     */
    public function isSelf(string $ip): bool
    {
        foreach (array_unique(array_values($this->devices)) as $device) {
            foreach ($this->deviceAddresses($device) as [$address, $bits]) {
                if (self::sameAddress($address, $ip)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param string $a address
     * @param string $b address
     * @return bool
     */
    private static function sameAddress(string $a, string $b): bool
    {
        $pa = @inet_pton($a);
        $pb = @inet_pton($b);
        return $pa !== false && $pa === $pb;
    }

    /**
     * Literal family of a configured entry (as PolicyCompiler::addressFamily()), null for anything else.
     * @param string $entry configured entry
     * @return string|null
     */
    private static function entryFamily(string $entry): ?string
    {
        if (Util::isIpAddress($entry) || Util::isSubnet($entry)) {
            return self::family($entry);
        }
        return null;
    }

    /**
     * Resolve one configured entry to a membership test, as PolicyCompiler::pfAddress() maps it to pf.
     * @param string $entry configured entry
     * @return callable|null fn(ip): bool, null when the compiler can not resolve the entry
     */
    protected function entryTest(string $entry): ?callable
    {
        if (Policy::isFqdn($entry)) {
            $alias = $this->fqdnAliases[strtolower($entry)] ?? null;
            return $alias === null ? null : fn($ip) => ($this->tableTest)($alias, $ip) === true;
        } elseif ($entry == 'any') {
            return fn($ip) => true;
        } elseif ($entry == '(self)') {
            return fn($ip) => $this->isSelf($ip);
        } elseif (Util::isIpAddress($entry)) {
            return fn($ip) => self::sameAddress($entry, $ip);
        } elseif (Util::isSubnet($entry)) {
            return fn($ip) => Util::isIPInCIDR($ip, $entry);
        } elseif (isset($this->devices[$entry])) {
            /* (device:network): the networks of all addresses of the interface */
            $device = $this->devices[$entry];
            return function ($ip) use ($device) {
                foreach ($this->deviceAddresses($device) as [$address, $bits]) {
                    if (Util::isIPInCIDR($ip, $address . '/' . $bits)) {
                        return true;
                    }
                }
                return false;
            };
        } elseif (preg_match('/^((wan|lan|opt[0-9]+))ip$/', $entry, $m) && isset($this->devices[$m[1]])) {
            /* (device): the addresses of the interface */
            $device = $this->devices[$m[1]];
            return function ($ip) use ($device) {
                foreach ($this->deviceAddresses($device) as [$address, $bits]) {
                    if (self::sameAddress($address, $ip)) {
                        return true;
                    }
                }
                return false;
            };
        } elseif (in_array($entry, $this->knownNetworks, true) && preg_match('/^[a-zA-Z0-9_]{1,63}$/', $entry)) {
            return fn($ip) => ($this->tableTest)($entry, $ip) === true;
        }
        return null;
    }

    /**
     * Match an address against the entries of a policy field (PolicyCompiler::resolveAddresses() + specs()):
     * one pf rule per entry, "!" in front of every entry but any when negated, entries of the other address
     * family never match.
     * @param array $entries configured entries
     * @param bool $negate negation set
     * @param bool $deny deny policy
     * @param string $ip address of the packet
     * @return array [bool matched, bool|null resolvable (null: unresolved entries ignored / widened)]
     */
    protected function matchAddress(array $entries, bool $negate, bool $deny, string $ip): array
    {
        $family = self::family($ip);
        $tests = [];
        $failed = false;
        foreach ($entries ?: ['any'] as $entry) {
            $test = $this->entryTest($entry);
            if ($test === null) {
                $failed = true;
            } else {
                $tests[$entry] = $test;
            }
        }
        $note = null;
        if ($failed) {
            if ($deny) {
                return [true, 'widened'];
            } elseif ($negate || empty($tests)) {
                return [false, 'skipped'];
            }
            $negate = false;
            $note = 'dropped';
        }
        foreach ($tests as $entry => $test) {
            $entry_family = self::entryFamily($entry);
            if ($entry_family !== null && $entry_family !== $family) {
                continue;
            }
            $inside = $test($ip);
            if ($negate && $entry != 'any' ? !$inside : $inside) {
                return [true, $note];
            }
        }
        return [false, $note];
    }

    /**
     * @param string|null $range pf port notation ("80" or "8000:8080"), null for any
     * @param int|null $port port of the packet
     * @return bool
     */
    private static function portMatch(?string $range, ?int $port): bool
    {
        if ($range === null || $range === '') {
            return true;
        } elseif ($port === null) {
            return false;
        }
        $bounds = explode(':', $range);
        return $port >= (int)$bounds[0] && $port <= (int)($bounds[1] ?? $bounds[0]);
    }

    /**
     * @param string $proto protocol name or number
     * @return int|null protocol number
     */
    public static function protocolNumber(string $proto): ?int
    {
        $proto = strtolower(trim($proto));
        $known = ['tcp' => 6, 'udp' => 17, 'icmp' => 1, 'ipv6-icmp' => 58, 'icmp6' => 58, 'icmpv6' => 58];
        if (isset($known[$proto])) {
            return $known[$proto];
        } elseif (ctype_digit($proto) && (int)$proto <= 255) {
            return (int)$proto;
        }
        $number = @getprotobyname($proto);
        return $number === false ? null : (int)$number;
    }

    /**
     * Match the packet against the expanded services of a policy.
     * @param array $services ServiceResolver::expand() output
     * @param array $packet normalised packet
     * @return string|null name of the matching service, null for no match
     */
    protected static function matchService(array $services, array $packet): ?string
    {
        foreach ($services as $service) {
            $proto = strtolower($service['protocol'] ?? 'any');
            if ($proto == 'any') {
                return $service['service'] ?? 'ALL';
            }
            $wanted = $proto == 'tcp/udp' ? [6, 17] : [self::protocolNumber($proto)];
            if (!in_array($packet['protonum'], $wanted, true)) {
                continue;
            }
            $icmp_family = ['icmp' => 'inet', 'ipv6-icmp' => 'inet6'][$proto] ?? null;
            if ($icmp_family !== null && $packet['family'] != $icmp_family) {
                continue;
            }
            if (in_array($proto, ['tcp', 'udp', 'tcp/udp'], true)) {
                if (
                    !self::portMatch($service['to_port'] ?? null, $packet['destination_port']) ||
                    !self::portMatch($service['from_port'] ?? null, $packet['source_port'])
                ) {
                    continue;
                }
            }
            if (!empty($service['icmptype']) && in_array($proto, ['icmp', 'ipv6-icmp'], true)) {
                if ($service['icmptype'] !== $packet['icmptype']) {
                    continue;
                }
            }
            return $service['service'] ?? '';
        }
        return null;
    }

    /**
     * Evaluate the policies for one packet.
     * @param Policy $mdl policy model
     * @param array $packet 'srcintf', 'dstintf' (interface keys), 'family', 'protocol' (name), 'protonum',
     *                      'source', 'destination' (addresses), 'source_port', 'destination_port' (int|null),
     *                      'icmptype' (pf name or null)
     * @param array $loaded uuids in the loaded anchor (null when unknown), to flag unapplied differences
     * @return array ['match' => uuid | 'implicit_deny', 'action', 'service', 'trace' => list]
     */
    public function evaluate(Policy $mdl, array $packet, ?array $loaded = null): array
    {
        $trace = [];
        $match = null;
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            $uuid = $policy->getAttribute('uuid');
            $deny = (string)$policy->action != 'accept';
            $entry = [
                'uuid' => $uuid,
                'sequence' => (string)$policy->sequence,
                'name' => (string)$policy->name,
                'action' => $deny ? 'deny' : 'accept',
                'result' => 'nomatch',
                'reason' => '',
                'notes' => [],
            ];
            $fail = function ($reason) use (&$entry, &$trace) {
                $entry['reason'] = $reason;
                $trace[] = $entry;
            };
            if (empty((string)$policy->enabled)) {
                $entry['result'] = 'skipped';
                $fail('disabled');
                continue;
            } elseif (!$policy->schedule->isEmpty() && !($this->schedule)((string)$policy->schedule)) {
                $entry['result'] = 'skipped';
                $fail('schedule');
                continue;
            }
            if ($loaded !== null && !in_array($uuid, $loaded, true)) {
                $entry['notes'][] = 'not_loaded';
            }
            $srcintfs = array_filter($this->expand($policy->srcintf->getValues()), fn($i) => isset($this->devices[$i]));
            $dstintfs = array_filter($this->expand($policy->dstintf->getValues()), fn($i) => isset($this->devices[$i]));
            $family = PolicyCompiler::nodeFamily($policy);
            if ($family !== null && $family !== $packet['family']) {
                $fail('ipprotocol');
                continue;
            } elseif (!in_array($packet['srcintf'], $srcintfs, true)) {
                $fail('srcintf');
                continue;
            } elseif (!in_array($packet['dstintf'], $dstintfs, true)) {
                $fail('dstintf');
                continue;
            }
            $isdb_src = Policy::internetServices($policy, 'internet_service_src');
            $isdb_dst = Policy::internetServices($policy, 'internet_service_dst');
            if (!empty($isdb_src)) {
                [$src_ok, $src_isdb, $src_data] = $this->matchInternetService($isdb_src, $packet, false);
                $src_note = $src_data ? null : 'isdb_nodata';
                if ($src_ok) {
                    $entry['internet_service_src'] = $src_isdb;
                }
            } else {
                [$src_ok, $src_note] = $this->matchAddress(
                    $policy->source->getValues(),
                    !$policy->source_not->isEmpty(),
                    $deny,
                    $packet['source']
                );
            }
            if (!empty($isdb_dst)) {
                [$dst_ok, $dst_isdb, $dst_data] = $this->matchInternetService($isdb_dst, $packet, true);
                $dst_note = $dst_data ? null : 'isdb_nodata';
                if ($dst_ok) {
                    $entry['internet_service_dst'] = $dst_isdb;
                }
            } else {
                [$dst_ok, $dst_note] = $this->matchAddress(
                    array_filter(explode(',', (string)$policy->destination), 'strlen'),
                    !$policy->destination_not->isEmpty(),
                    $deny,
                    $packet['destination']
                );
            }
            foreach (['source' => $src_note, 'destination' => $dst_note] as $field => $note) {
                if ($note !== null) {
                    $entry['notes'][] = $field . '_' . $note;
                }
            }
            if ($src_note === 'skipped' || $dst_note === 'skipped') {
                $entry['result'] = 'skipped';
                $fail('unresolved');
                continue;
            } elseif (!$src_ok) {
                $fail('source');
                continue;
            } elseif (!$dst_ok) {
                $fail('destination');
                continue;
            }
            /* internet service destination: protocol and port were matched with its tuple */
            $service = !empty($isdb_dst) ? $entry['internet_service_dst'] :
                self::matchService(ServiceResolver::expand($policy->services->getValues()), $packet);
            if ($service === null) {
                $fail('service');
                continue;
            }
            $entry['result'] = 'match';
            $entry['service'] = $service;
            $trace[] = $entry;
            $match = $entry;
            break;
        }
        if ($match === null) {
            /* intra-zone traffic of zones that do not block it: implicit ACCEPT after all policies */
            foreach ($this->intrazone as $zone => $members) {
                if (
                    $packet['srcintf'] !== $packet['dstintf'] &&
                    in_array($packet['srcintf'], $members, true) && in_array($packet['dstintf'], $members, true)
                ) {
                    $match = [
                        'uuid' => 'intrazone',
                        'sequence' => '',
                        'name' => $zone,
                        'action' => 'accept',
                        'result' => 'match',
                        'reason' => '',
                        'notes' => [],
                        'implicit' => 'intrazone',
                        'service' => null,
                    ];
                    $trace[] = $match;
                    break;
                }
            }
        }
        return [
            'match' => $match !== null ? $match['uuid'] : 'implicit_deny',
            'action' => $match !== null ? $match['action'] : 'deny',
            'service' => $match['service'] ?? null,
            'internet_service_dst' => $match['internet_service_dst'] ?? null,
            'internet_service_src' => $match['internet_service_src'] ?? null,
            'trace' => $trace,
        ];
    }
}
