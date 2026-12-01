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

use OPNsense\Policy\LocalInMatcher;
use OPNsense\Policy\Policy;
use OPNsense\Policy\PolicyCompiler;

/**
 * The policy matcher of the "Policy match" tool (read only, same semantics as the compiler) with the environment of
 * the running system, extended for the debug flow:
 *  - SD-WAN zones in interface fields ("sdwan:<zone>") stand for their member interfaces (as the compiler's
 *    expandInterfaces()), so policies to a zone match traffic leaving on a member
 *  - public address / service tests (LocalInMatcher) for policy routes, SD-WAN rules, central SNAT and DNAT
 */
class DiagMatcher extends LocalInMatcher
{
    /** @var array "sdwan:<zone>" => member interface keys */
    private $zoneMembers;

    /** @var callable(string name): bool */
    private $scheduleTest;

    public function __construct(array $env, array $zoneMembers)
    {
        parent::__construct($env);
        $this->zoneMembers = $zoneMembers;
        $this->scheduleTest = $env['schedule'] ?? fn($name) => true;
    }

    /* public forms of the matching primitives, for other rule sets evaluated the same way (traffic shaping) */

    /**
     * @return array [bool matched, string|null note] (PolicyMatcher::matchAddress(), accept semantics)
     */
    public function addressMatch(array $entries, bool $negate, string $ip): array
    {
        return $this->matchAddress($entries, $negate, false, $ip);
    }

    /**
     * @return array [bool matched, string|null internet service, bool any data] (PolicyMatcher::matchInternetService())
     */
    public function internetServiceMatch(array $names, array $packet, bool $destination): array
    {
        return $this->matchInternetService($names, $packet, $destination);
    }

    /**
     * @return string|null matching service name (PolicyMatcher::matchService())
     */
    public static function serviceMatch(array $services, array $packet): ?string
    {
        return self::matchService($services, $packet);
    }

    /**
     * @return bool the schedule is active now
     */
    public function scheduleActive(string $name): bool
    {
        return (bool)($this->scheduleTest)($name);
    }

    public function expand(array $values): array
    {
        $result = [];
        foreach (parent::expand($values) as $value) {
            if (isset($this->zoneMembers[$value])) {
                foreach ($this->zoneMembers[$value] as $member) {
                    $result[] = $member;
                }
            } else {
                $result[] = $value;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * Matcher on the running system: interface addresses, loaded pf tables (internet service tables of the policy
     * anchor first), schedules as the stock rules evaluate them.
     * @param Environment $env
     * @param callable|null $tableTest replaces the pfctl table test (many lookups: a cached table copy)
     * @return DiagMatcher
     */
    public static function forSystem(Environment $env, ?callable $tableTest = null): DiagMatcher
    {
        $details = null;
        return new DiagMatcher([
            'devices' => $env->devices,
            'addresses' => function ($device) use (&$details) {
                if ($details === null) {
                    require_once('interfaces.lib.inc');
                    $details = legacy_interfaces_details();
                }
                $result = [];
                foreach (['ipv4', 'ipv6'] as $proto) {
                    foreach ($details[$device][$proto] ?? [] as $addr) {
                        if (!empty($addr['ipaddr'])) {
                            $bits = (int)($addr['subnetbits'] ?? ($proto == 'ipv4' ? 32 : 128));
                            $result[] = [explode('%', $addr['ipaddr'])[0], $bits];
                        }
                    }
                }
                return $result;
            },
            'tableTest' => $tableTest ?? function ($table, $ip) {
                $anchors = strpos($table, '__isdb_') === 0 ? [PolicyCompiler::ANCHOR, null] : [null];
                foreach ($anchors as $anchor) {
                    $output = [];
                    $rc = 0;
                    exec(sprintf(
                        '/sbin/pfctl %s-t %s -T test %s 2>&1',
                        $anchor !== null ? '-a ' . escapeshellarg($anchor) . ' ' : '',
                        escapeshellarg($table),
                        escapeshellarg($ip)
                    ), $output, $rc);
                    if ($rc == 0) {
                        return true;
                    } elseif (stripos(implode(' ', $output), 'does not exist') === false) {
                        return false;
                    }
                }
                return null;
            },
            'schedule' => function ($name) {
                global $config;
                require_once('config.inc');
                require_once('filter.inc');
                foreach ($config['schedules']['schedule'] ?? [] as $sched) {
                    if (is_array($sched) && ($sched['name'] ?? '') === $name) {
                        return filter_get_time_based_rule_status($sched);
                    }
                }
                return false;
            },
            'fqdnAliases' => Policy::fqdnAliases(),
            'knownNetworks' => Policy::knownNetworks(),
        ], $env->zoneMembers);
    }
}
