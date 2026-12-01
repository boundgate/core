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

namespace OPNsense\PolicySdwan;

/**
 * SD-WAN steering: member selection per rule and the pf rule fragments the policy compiler embeds
 * (phase 1b, see boundgate/docs-internal/sdwan-design.md sections 3.4 and 7).
 *
 * Everything here works on plain arrays (rules(), Members::resolve(), State::read()), so the selection and the
 * rendering are unit testable without a firewall (boundgate/tests/sdwan_compiler_test.php).
 *
 * Decision per (rule, family), taken when a session is created and kept in its pf state (route-to on the
 * admission pass rule):
 *  - manual:       first alive member of the preference list (members, then zone members by priority / cost)
 *  - best quality: alive member with the best value of the measured check (latency, jitter or loss), the current
 *                  choice is kept until another member is better by link_cost_threshold percent
 *  - lowest cost:  members meeting every required SLA target, lowest cost first (ties: preference order); with
 *                  load balancing all of them as a pool; none meets the SLA: first alive member
 *  - implicit:     per zone the pool of alive members, "Source IP" = round-robin sticky-address, "Sessions" =
 *                  round-robin with the entries repeated by weight
 * Shares of a pool (weights(), weight / volume_ratio of the members): manual values when a member of the pool has
 * one, else automatic from the interfaces' estimated bandwidth (every member of the pool needs one), else equal.
 * Bandwidth methods compare the utilisation (measured / estimate) when every candidate has an estimate.
 * Dead members (health check with update_routes) never appear; when every candidate is dead a rule falls back
 * to the implicit pool of its zone(s), and the implicit pool to all members (routing by state, not blackholing).
 */
class Compiler
{
    const ANCHOR_PREFIX = 'sdw_';
    /** load balancing by measured bandwidth: hash mode => counters compared */
    const BANDWIDTH_MODES = ['inbandwidth' => ['rx_bps'], 'outbandwidth' => ['tx_bps'], 'bibandwidth' => ['rx_bps', 'tx_bps']];
    /** bandwidth modes switch only when another member is lower by this share and this many bit/s (no flapping) */
    const BANDWIDTH_HYSTERESIS = 0.2;
    const BANDWIDTH_MIN_DELTA = 100000;
    /** same by utilisation (percent of the estimate): at least this many percentage points */
    const UTILISATION_MIN_DELTA = 2.0;
    /** estimate (kbit/s) per counter of the bandwidth modes */
    const ESTIMATE_OF = ['rx_bps' => 'est_down', 'tx_bps' => 'est_up'];
    /** automatic shares: largest value, accepted rounding error per member */
    const AUTO_SHARE_MAX = 100;
    const AUTO_SHARE_TOLERANCE = 0.02;
    /** methods whose pools take the automatic shares (manual weights apply to "Sessions" only, as before) */
    const WEIGHTED_ALGOS = ['round_robin', 'source_ip', 'session', 'source_dest_ip'];
    /** source-destination: destinations split into 2^n slices (n <= this) */
    const SLICE_BITS_MAX = 6;
    /** sub-anchor contexts of the loaded ruleset (decide.php re-renders the routes from them) */
    const ANCHORS_FILE = '/var/db/policy_sdwan/anchors.json';
    /** NAT64 policies through members of the loaded ruleset: candidates and translating member (see afMember()) */
    const AF_FILE = '/var/db/policy_sdwan/nat64.json';
    /** destinations never steered (routing scope, besides the networks of the non member interfaces) */
    const SCOPE_PRIVATE = [
        'inet' => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'],
        'inet6' => ['fc00::/7', 'fe80::/10'],
    ];
    /** @var array internet service table => file, of the tables the SD-WAN rules use (see isdbResolver()) */
    private static $isdbFiles = [];

    /**
     * @param PolicySdwan $mdl
     * @param bool $enabledOnly skip disabled rules
     * @return array enabled rules in sequence order as plain arrays
     */
    public static function rules(PolicySdwan $mdl, bool $enabledOnly = true): array
    {
        $result = [];
        foreach ($mdl->rules->rule->sortedBy(['sequence']) as $rule) {
            if ($enabledOnly && empty((string)$rule->enabled)) {
                continue;
            }
            $sla = [];
            foreach (PolicySdwan::listOf((string)$rule->sla) as $item) {
                [$check, $target] = array_pad(explode(':', $item), 2, '1');
                $sla[] = [$check, (string)(int)$target];
            }
            $result[] = [
                'uuid' => $rule->getAttribute('uuid'),
                'name' => (string)$rule->name,
                'sequence' => (int)(string)$rule->sequence,
                'family' => (string)$rule->family,
                'srcintf' => PolicySdwan::listOf((string)$rule->srcintf),
                'source' => PolicySdwan::listOf((string)$rule->source) ?: ['any'],
                'source_not' => !empty((string)$rule->source_not),
                'destination' => PolicySdwan::listOf((string)$rule->destination) ?: ['any'],
                'destination_not' => !empty((string)$rule->destination_not),
                'internet_service' => PolicySdwan::listOf((string)$rule->internet_service),
                'services' => PolicySdwan::listOf((string)$rule->services),
                'strategy' => (string)$rule->strategy,
                'load_balance' => !empty((string)$rule->load_balance),
                'hash_mode' => (string)$rule->hash_mode,
                'members' => PolicySdwan::listOf((string)$rule->members),
                'zones' => PolicySdwan::listOf((string)$rule->zones),
                'healthcheck' => (string)$rule->healthcheck,
                'quality' => (string)$rule->quality,
                'threshold' => (int)(string)$rule->link_cost_threshold,
                'sla' => $sla,
            ];
        }
        return $result;
    }

    /**
     * @param array $member Members::resolve() entry
     * @param string $family inet / inet6
     * @return bool the member can carry this family (enabled, gateway known)
     */
    public static function usable(array $member, string $family): bool
    {
        return !empty($member['enabled']) && !empty($member['device']) &&
            !empty($member['gateways'][$family]['address']);
    }

    /**
     * Zone members in fallback order: priority, then cost, then configuration order.
     * @param array $members Members::resolve()
     * @param array $zones zone uuids, empty: all zones
     * @param string $family
     * @return array member uuids
     */
    public static function zoneMembers(array $members, array $zones, string $family): array
    {
        $list = [];
        $pos = 0;
        foreach ($members as $uuid => $member) {
            if (self::usable($member, $family) && (empty($zones) || in_array($member['zone'], $zones, true))) {
                $prio = $family === 'inet6' ? (int)($member['priority6'] ?? $member['priority']) : $member['priority'];
                $list[] = [$prio, $member['cost'], $pos++, $uuid];
            }
        }
        sort($list);
        return array_map(fn($item) => $item[3], $list);
    }

    /**
     * Member whose address translates a NAT64 policy's traffic (pf af-to) towards SD-WAN members. pf routes the
     * translated packet by the IPv4 routing table (see PolicyCompiler::afRules()), so it leaves on the member holding
     * the kernel IPv4 default route (moved by the prober on failover, DefaultRoute): that member when it is one of the
     * policy's outgoing interfaces and not dead, otherwise the first alive one in fallback order (priority, cost,
     * configuration order; the af-to rule then carries route-to, see PolicyCompiler::AFTO_ROUTE_TO), otherwise the
     * first usable one.
     * @param array $candidates interface keys of the policy's outgoing interfaces
     * @param array $members Members::resolve()
     * @param array $state State::read()
     * @param string|null $kernel gateway address of the kernel IPv4 default route (null: none / unknown)
     * @return string|null interface key of the member, null when no candidate is a usable member
     */
    public static function afMember(array $candidates, array $members, array $state, ?string $kernel): ?string
    {
        $list = [];
        $pos = 0;
        foreach ($members as $uuid => $member) {
            if (self::usable($member, 'inet') && in_array($member['interface'], $candidates, true)) {
                $list[] = [(int)$member['priority'], (int)$member['cost'], $pos++, (string)$uuid];
            }
        }
        if (empty($list)) {
            return null;
        }
        sort($list);
        $packed = $kernel !== null ? @inet_pton($kernel) : false;
        foreach ($list as $item) {
            if ($packed !== false && @inet_pton($members[$item[3]]['gateways']['inet']['address']) === $packed &&
                self::alive($state, $item[3], 'inet')) {
                return $members[$item[3]]['interface'];
            }
        }
        foreach ($list as $item) {
            if (self::alive($state, $item[3], 'inet')) {
                return $members[$item[3]]['interface'];
            }
        }
        return $members[$list[0][3]]['interface'];
    }

    /**
     * @param array $rule rules() entry
     * @param array $members Members::resolve()
     * @param array|null $allowed member uuids the context allows (members of the policy's zones), null: all
     * @return array member uuids in preference order: listed members first, then the members of the listed zones
     */
    public static function candidates(array $rule, array $members, ?array $allowed = null): array
    {
        $result = [];
        foreach ($rule['members'] as $uuid) {
            if (isset($members[$uuid]) && self::usable($members[$uuid], $rule['family'])) {
                $result[] = $uuid;
            }
        }
        if (!empty($rule['zones'])) {
            foreach (self::zoneMembers($members, $rule['zones'], $rule['family']) as $uuid) {
                if (!in_array($uuid, $result, true)) {
                    $result[] = $uuid;
                }
            }
        }
        if ($allowed !== null) {
            $result = array_values(array_filter($result, fn($uuid) => in_array($uuid, $allowed, true)));
        }
        return $result;
    }

    /**
     * @return bool member not dead for this family (unknown counts as alive: no measurement never blackholes)
     */
    public static function alive(array $state, string $member, string $family): bool
    {
        return State::memberState($state, $member, $family) !== 'dead';
    }

    /**
     * @return bool member meets every required SLA target (alive and the prober reports the target met)
     */
    public static function meetsSla(array $state, string $member, array $targets, string $family): bool
    {
        if (!self::alive($state, $member, $family)) {
            return false;
        }
        foreach ($targets as [$check, $target]) {
            $m = State::measurement($state, $check, $member);
            if ($m === null || empty($m['sla'][(string)$target])) {
                return false;
            }
        }
        return true;
    }

    /**
     * Selection of one rule for one family.
     * @param array $rule rules() entry
     * @param array $members Members::resolve()
     * @param array $state State::read()
     * @param array $previous last decision of this rule and family (['members' => [..]]), for best quality
     * @param array|null $allowed see candidates()
     * @return array ['members' => [uuids], 'pool' => bool, 'reason' => code] (members empty: rule not applicable)
     */
    public static function select(array $rule, array $members, array $state, array $previous = [], ?array $allowed = null): array
    {
        $family = $rule['family'];
        $list = self::candidates($rule, $members, $allowed);
        if (empty($list)) {
            return ['members' => [], 'pool' => false, 'reason' => 'no_members'];
        }
        $alive = array_values(array_filter($list, fn($uuid) => self::alive($state, $uuid, $family)));
        if (empty($alive)) {
            /* every candidate dead: the implicit pool of their zones keeps the traffic moving */
            $zones = array_values(array_unique(array_map(fn($uuid) => $members[$uuid]['zone'], $list)));
            $fallback = self::implicit($zones, $family, $members, $state, 'source_ip', $allowed);
            $fallback['reason'] = 'all_dead';
            return $fallback;
        }
        switch ($rule['strategy']) {
            case 'best_quality':
                return self::bestQuality($rule, $alive, $state, $previous);
            case 'lowest_cost':
                $meeting = array_values(array_filter($alive, fn($uuid) => self::meetsSla($state, $uuid, $rule['sla'], $family)));
                if (empty($meeting)) {
                    return ['members' => [$alive[0]], 'pool' => false, 'reason' => 'sla_none'];
                }
                /* lowest cost first, the preference order breaks ties (usort is stable since PHP 8) */
                usort($meeting, fn($a, $b) => $members[$a]['cost'] <=> $members[$b]['cost']);
                if (!empty($rule['load_balance']) && count($meeting) > 1) {
                    $mode = $rule['hash_mode'] ?? 'round_robin';
                    if (isset(self::BANDWIDTH_MODES[$mode])) {
                        return self::leastLoaded($meeting, $state, $previous, $mode, $members);
                    }
                    return self::withShares(['members' => $meeting, 'pool' => true, 'reason' => 'sla_pool', 'algo' => $mode], $members);
                }
                return ['members' => [$meeting[0]], 'pool' => false, 'reason' => 'sla_met'];
            default:
                return ['members' => [$alive[0]], 'pool' => false, 'reason' => $alive[0] === $list[0] ? 'preferred' : 'failover'];
        }
    }

    /**
     * best quality with hysteresis: keep the previous member while it is within threshold % of the best
     */
    private static function bestQuality(array $rule, array $alive, array $state, array $previous): array
    {
        $metric = in_array($rule['quality'], ['latency', 'jitter', 'loss'], true) ? $rule['quality'] : 'latency';
        $values = [];
        foreach ($alive as $uuid) {
            $m = State::measurement($state, $rule['healthcheck'], $uuid);
            if ($m !== null && ($m['state'] ?? '') !== 'dead' && isset($m[$metric]) && is_numeric($m[$metric])) {
                $values[$uuid] = (float)$m[$metric];
            }
        }
        if (empty($values)) {
            return ['members' => [$alive[0]], 'pool' => false, 'reason' => 'unmeasured'];
        }
        /* lowest value wins, the preference order breaks ties */
        $best = null;
        foreach ($alive as $uuid) {
            if (isset($values[$uuid]) && ($best === null || $values[$uuid] < $values[$best])) {
                $best = $uuid;
            }
        }
        $current = $previous['members'][0] ?? null;
        if ($current !== null && $current !== $best && isset($values[$current])) {
            /* switch only when the new best is better by the threshold (absolute floor for near zero values) */
            $margin = max($values[$best] * $rule['threshold'] / 100, $metric == 'loss' ? 0.5 : 1.0);
            if ($values[$current] - $values[$best] <= $margin) {
                return ['members' => [$current], 'pool' => false, 'reason' => 'quality_hold'];
            }
        }
        return ['members' => [$best], 'pool' => false, 'reason' => 'quality_best'];
    }

    /**
     * Implicit rule of one or more zones: pool of the alive members.
     * @param array $zones zone uuids (empty: all)
     * @param string $family
     * @param array $members
     * @param array $state
     * @param string $algo source_ip / session
     * @param array|null $allowed see candidates()
     * @return array see select(), 'weights' => [uuid => weight] for "session"
     */
    public static function implicit(array $zones, string $family, array $members, array $state, string $algo, ?array $allowed = null): array
    {
        $list = self::zoneMembers($members, $zones, $family);
        if ($allowed !== null) {
            $list = array_values(array_filter($list, fn($uuid) => in_array($uuid, $allowed, true)));
        }
        $alive = array_values(array_filter($list, fn($uuid) => self::alive($state, $uuid, $family)));
        $reason = 'implicit';
        if (empty($alive)) {
            /* nothing alive: route by every member, the sessions fail where they fail anyway */
            $alive = $list;
            $reason = 'implicit_all_dead';
        }
        if ($reason === 'implicit' && count($alive) > 1 && $algo == 'spillover') {
            return self::spillover($alive, $members, $state);
        }
        if ($reason === 'implicit' && count($alive) > 1 && $algo == 'volume') {
            return self::volume($alive, $members, $state);
        }
        $result = ['members' => $alive, 'pool' => count($alive) > 1, 'reason' => $reason, 'algo' => $algo];
        return self::withShares($result, $members);
    }

    /**
     * Shares of a pool.
     * @param array $uuids pool members
     * @param array $members Members::resolve()
     * @param string $field weight / volume_ratio
     * @return array ['shares' => [uuid => int], 'basis' => manual | up | down | total (automatic, estimate used) |
     *               equal]
     */
    public static function weights(array $uuids, array $members, string $field = 'weight'): array
    {
        $manual = false;
        foreach ($uuids as $uuid) {
            $manual = $manual || (int)($members[$uuid][$field] ?? 0) > 0;
        }
        if ($manual) {
            $shares = [];
            foreach ($uuids as $uuid) {
                $shares[$uuid] = max(1, (int)($members[$uuid][$field] ?? 1));
            }
            return ['shares' => $shares, 'basis' => 'manual'];
        }
        /* sessions: by upstream (new sessions are started outwards), volume: by both directions; else the other */
        $order = $field === 'volume_ratio' ? ['total', 'down', 'up'] : ['up', 'down'];
        foreach ($order as $basis) {
            $values = [];
            foreach ($uuids as $uuid) {
                $up = (int)($members[$uuid]['est_up'] ?? 0);
                $down = (int)($members[$uuid]['est_down'] ?? 0);
                $value = $basis === 'total' ? ($up > 0 && $down > 0 ? $up + $down : 0) : ($basis === 'up' ? $up : $down);
                if ($value <= 0) {
                    continue 2;
                }
                $values[$uuid] = $value;
            }
            if (count($values) > 1) {
                return ['shares' => self::ratio($values), 'basis' => $basis];
            }
        }
        return ['shares' => array_fill_keys($uuids, 1), 'basis' => 'equal'];
    }

    /**
     * Effective shares of a pool for the pages (member editor, zone list, rule editor).
     * @param array $uuids pool members (unusable ones are left out)
     * @param array $members Members::resolve()
     * @param string $family
     * @return array ['members' => [uuids], 'weight' => weights(), 'volume' => weights(volume_ratio)]
     */
    public static function sharesSummary(array $uuids, array $members, string $family = 'inet'): array
    {
        $pool = array_values(array_filter($uuids, fn($u) => isset($members[$u]) && self::usable($members[$u], $family)));
        return [
            'members' => $pool,
            'weight' => self::weights($pool, $members, 'weight'),
            'volume' => self::weights($pool, $members, 'volume_ratio'),
        ];
    }

    /**
     * @param array $values key => positive number
     * @return array key => small integer (1 .. AUTO_SHARE_MAX) in about the same ratio (AUTO_SHARE_TOLERANCE per value
     *               when the range allows), reduced by the common divisor: 900000 : 100000 -> 9 : 1, 10 : 3 -> 10 : 3
     */
    public static function ratio(array $values): array
    {
        $min = min($values);
        $max = max($values);
        $best = null;
        for ($k = 1; $k <= 20; $k++) {
            $shares = [];
            $exact = true;
            foreach ($values as $key => $value) {
                $x = $value / $min * $k;
                $shares[$key] = max(1, (int)round($x));
                $exact = $exact && abs($shares[$key] - $x) <= $x * self::AUTO_SHARE_TOLERANCE;
            }
            if (max($shares) > self::AUTO_SHARE_MAX) {
                break;
            }
            $best = $shares;
            if ($exact) {
                break;
            }
        }
        if ($best === null) {
            /* wider than the range: the largest gets the maximum, the others in proportion (at least 1) */
            foreach ($values as $key => $value) {
                $best[$key] = max(1, (int)round($value * self::AUTO_SHARE_MAX / $max));
            }
        }
        $gcd = 0;
        foreach ($best as $share) {
            for ($a = $gcd, $b = $share; $b; [$a, $b] = [$b, $a % $b]);
            $gcd = $a;
        }
        return array_map(fn($share) => intdiv($share, max(1, $gcd)), $best);
    }

    /**
     * Weights of a pool decision: "Sessions" takes the shares (manual, automatic or equal), the other weighted
     * methods only the automatic ones (manual weights never applied to them, unchanged behaviour).
     * @param array $decision pool decision with 'algo'
     * @param array $members
     * @return array the decision, with 'weights' / 'weights_basis' where they apply
     */
    public static function withShares(array $decision, array $members): array
    {
        $algo = $decision['algo'] ?? '';
        if (empty($decision['pool']) && $algo !== 'session' || !in_array($algo, self::WEIGHTED_ALGOS, true)) {
            return $decision;
        }
        $weights = self::weights($decision['members'], $members);
        if ($algo === 'session' || in_array($weights['basis'], ['up', 'down'], true)) {
            $decision['weights'] = $weights['shares'];
            $decision['weights_basis'] = $weights['basis'];
        }
        return $decision;
    }

    /**
     * @param array $decision select() / implicit() output
     * @param array $members Members::resolve()
     * @param string $family
     * @return string|null pf route option, null when there is no member
     */
    public static function routeTo(array $decision, array $members, string $family): ?string
    {
        $hops = [];
        foreach ($decision['members'] as $uuid) {
            $member = $members[$uuid] ?? null;
            if ($member === null || !self::usable($member, $family)) {
                continue;
            }
            $hop = sprintf('( %s %s )', $member['device'], $member['gateways'][$family]['address']);
            $repeat = !empty($decision['pool']) ? max(1, (int)($decision['weights'][$uuid] ?? 1)) : 1;
            for ($i = 0; $i < $repeat; $i++) {
                $hops[] = $hop;
            }
            if (empty($decision['pool'])) {
                break;
            }
        }
        if (empty($hops)) {
            return null;
        }
        if (count($hops) == 1) {
            return 'route-to ' . $hops[0];
        }
        /* pools across interfaces only support round-robin; "Source IP" keeps a client on its member */
        $sticky = in_array($decision['algo'] ?? 'source_ip', ['source_ip', 'spillover', 'volume'], true) ? ' sticky-address' : '';
        return sprintf('route-to { %s } round-robin%s', implode(', ', $hops), $sticky);
    }

    /**
     * Bandwidth load balancing: new sessions go to the member with the lowest measured throughput (receive, send or
     * both), the current one is kept until another is lower by BANDWIDTH_HYSTERESIS and BANDWIDTH_MIN_DELTA.
     * @param array $list member uuids (meeting the SLA), preference order breaks ties
     * @param array $state State::read()
     * @param array $previous last decision
     * @param string $mode inbandwidth / outbandwidth / bibandwidth
     * @param array $members Members::resolve(): with an estimate of the compared direction(s) on every member the
     *                       utilisation (measured / estimate, percent) is compared instead of the rate
     * @return array decision ('utilisation' => [uuid => percent] when compared by utilisation)
     */
    public static function leastLoaded(array $list, array $state, array $previous, string $mode, array $members = []): array
    {
        $values = [];
        $capacity = [];
        foreach ($list as $uuid) {
            $t = State::traffic($state, $uuid);
            if ($t !== null) {
                $values[$uuid] = array_sum(array_map(fn($k) => $t[$k], self::BANDWIDTH_MODES[$mode]));
            }
            $kbps = 0;
            foreach (self::BANDWIDTH_MODES[$mode] as $counter) {
                $est = (int)($members[$uuid][self::ESTIMATE_OF[$counter]] ?? 0);
                $kbps = $est > 0 && $kbps >= 0 ? $kbps + $est : -1;
            }
            if ($kbps > 0) {
                $capacity[$uuid] = $kbps;
            }
        }
        if (count($values) < count($list)) {
            /* not measured (yet): spread per session instead of guessing */
            return self::withShares(['members' => $list, 'pool' => true, 'reason' => 'bw_unmeasured', 'algo' => 'round_robin'], $members);
        }
        if (count($capacity) === count($list)) {
            return self::leastUtilised($list, $values, $capacity, $previous, $mode);
        }
        $best = $list[0];
        foreach ($list as $uuid) {
            if ($values[$uuid] < $values[$best]) {
                $best = $uuid;
            }
        }
        $current = $previous['members'][0] ?? null;
        if ($current !== null && $current !== $best && isset($values[$current]) && empty($previous['pool'])) {
            $delta = $values[$current] - $values[$best];
            if ($delta < self::BANDWIDTH_MIN_DELTA || $delta < $values[$current] * self::BANDWIDTH_HYSTERESIS) {
                return ['members' => [$current], 'pool' => false, 'reason' => 'bw_hold', 'algo' => $mode];
            }
        }
        return ['members' => [$best], 'pool' => false, 'reason' => 'bw_lowest', 'algo' => $mode];
    }

    /**
     * leastLoaded() by utilisation: lowest measured / estimate wins, the current member is kept until another is lower
     * by UTILISATION_MIN_DELTA percentage points and BANDWIDTH_HYSTERESIS of the current utilisation.
     * @param array $values uuid => bit/s, $capacity uuid => kbit/s
     */
    private static function leastUtilised(array $list, array $values, array $capacity, array $previous, string $mode): array
    {
        $util = [];
        foreach ($list as $uuid) {
            $util[$uuid] = $values[$uuid] * 100 / ($capacity[$uuid] * 1000);
        }
        $best = $list[0];
        foreach ($list as $uuid) {
            if ($util[$uuid] < $util[$best]) {
                $best = $uuid;
            }
        }
        $shown = array_map(fn($v) => round($v, 1), $util);
        $current = $previous['members'][0] ?? null;
        if ($current !== null && $current !== $best && isset($util[$current]) && empty($previous['pool'])) {
            $delta = $util[$current] - $util[$best];
            if ($delta < self::UTILISATION_MIN_DELTA || $delta < $util[$current] * self::BANDWIDTH_HYSTERESIS) {
                return ['members' => [$current], 'pool' => false, 'reason' => 'bw_util_hold', 'algo' => $mode, 'utilisation' => $shown];
            }
        }
        return ['members' => [$best], 'pool' => false, 'reason' => 'bw_util_lowest', 'algo' => $mode, 'utilisation' => $shown];
    }

    /**
     * Implicit "Spillover": the first member (fallback order) whose measured throughput is below its thresholds
     * (spillover_up: sent, spillover_down: received, kbit/s, 0 = no limit) takes the new sessions; all over their
     * thresholds: spread over all of them.
     */
    public static function spillover(array $alive, array $members, array $state): array
    {
        foreach ($alive as $uuid) {
            $t = State::traffic($state, $uuid) ?? ['rx_bps' => 0, 'tx_bps' => 0];
            $up = (int)($members[$uuid]['spillover_up'] ?? 0);
            $down = (int)($members[$uuid]['spillover_down'] ?? 0);
            if (($up <= 0 || $t['tx_bps'] <= $up * 1000) && ($down <= 0 || $t['rx_bps'] <= $down * 1000)) {
                return ['members' => [$uuid], 'pool' => false, 'reason' => $uuid === $alive[0] ? 'spillover' : 'spillover_next', 'algo' => 'spillover'];
            }
        }
        return ['members' => $alive, 'pool' => true, 'reason' => 'spillover_all', 'algo' => 'spillover'];
    }

    /**
     * Implicit "Volume": new sessions go to the member furthest below its share (volume_ratio) of the traffic
     * volume measured since the prober started.
     */
    public static function volume(array $alive, array $members, array $state): array
    {
        $shares = self::weights($alive, $members, 'volume_ratio');
        $ratios = $shares['shares'];
        $volumes = [];
        foreach ($alive as $uuid) {
            $t = State::traffic($state, $uuid);
            $volumes[$uuid] = $t !== null ? $t['rx_bytes'] + $t['tx_bytes'] : 0.0;
        }
        $total = array_sum($volumes);
        $basis = $shares['basis'] !== 'equal' ? ['ratios' => $ratios, 'ratios_basis' => $shares['basis']] : [];
        if ($total <= 0) {
            return ['members' => [$alive[0]], 'pool' => false, 'reason' => 'volume', 'algo' => 'volume'] + $basis;
        }
        $best = null;
        $deficit = null;
        foreach ($alive as $uuid) {
            $d = $ratios[$uuid] / array_sum($ratios) - $volumes[$uuid] / $total;
            if ($deficit === null || $d > $deficit + 1e-9) {
                $best = $uuid;
                $deficit = $d;
            }
        }
        return ['members' => [$best], 'pool' => false, 'reason' => 'volume', 'algo' => 'volume'] + $basis;
    }

    /**
     * "Source-Destination IP": pf has no source + destination hash over several interfaces; the destinations are
     * split into address slices (IPv4 0.0.0.0/0, IPv6 2000::/3 into 2^n prefixes) assigned to the members in
     * turn (weighted). A destination always uses the same member, for every client (the reference also mixes
     * the source in); destinations outside the IPv6 slices use the first member.
     * @param array $uuids members
     * @param string $family
     * @param array $weights uuid => weight
     * @return array list of [destination prefix, member uuid]
     */
    public static function slices(array $uuids, string $family, array $weights = []): array
    {
        $order = [];
        foreach ($uuids as $uuid) {
            for ($i = 0; $i < max(1, (int)($weights[$uuid] ?? 1)); $i++) {
                $order[] = $uuid;
            }
        }
        if (empty($order)) {
            return [];
        }
        $bits = min(self::SLICE_BITS_MAX, max(1, (int)ceil(log(count($order) * 4, 2))));
        [$base, $len] = $family == 'inet6' ? ['2000::', 3] : ['0.0.0.0', 0];
        $packed = inet_pton($base);
        $result = [];
        for ($n = 0; $n < (1 << $bits); $n++) {
            $bytes = $packed;
            for ($b = 0; $b < $bits; $b++) {
                if (($n >> ($bits - 1 - $b)) & 1) {
                    $pos = $len + $b;
                    $bytes[intdiv($pos, 8)] = chr(ord($bytes[intdiv($pos, 8)]) | (0x80 >> ($pos % 8)));
                }
            }
            $result[] = [inet_ntop($bytes) . '/' . ($len + $bits), $order[$n % count($order)]];
        }
        if ($family == 'inet6') {
            $result[] = ['any', $order[0]];
        }
        return $result;
    }

    /**
     * Decisions of every rule and of the implicit rule per zone, both families.
     * @param PolicySdwan $mdl
     * @param array $members Members::resolve()
     * @param array $state State::read()
     * @param array $previous State::decisions()
     * @return array ['rules' => [uuid => [family => decision]], 'implicit' => [zone uuid => [family => decision]]]
     */
    public static function decideAll(PolicySdwan $mdl, array $members, array $state, array $previous = []): array
    {
        $algo = (string)$mdl->general->load_balance;
        $result = ['rules' => [], 'implicit' => []];
        foreach (self::rules($mdl) as $rule) {
            $decision = self::select($rule, $members, $state, $previous['rules'][$rule['uuid']][$rule['family']] ?? []);
            $decision['since'] = ($previous['rules'][$rule['uuid']][$rule['family']]['members'] ?? null) === $decision['members']
                ? (int)($previous['rules'][$rule['uuid']][$rule['family']]['since'] ?? time()) : time();
            $result['rules'][$rule['uuid']][$rule['family']] = $decision;
        }
        foreach (array_keys($mdl->zoneNames()) as $zone) {
            foreach (['inet', 'inet6'] as $family) {
                $result['implicit'][$zone][$family] = self::implicit([$zone], $family, $members, $state, $algo);
            }
        }
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------------- */
    /* pf fragments for PolicyCompiler (phase 1b)                                                            */
    /* ---------------------------------------------------------------------------------------------------- */

    /**
     * @param array $dstintf interface keys of a policy (may contain "sdwan:<zone name>")
     * @param PolicySdwan $mdl
     * @return array ['interfaces' => member interface keys of the zones + the other keys, 'zones' => zone uuids]
     */
    public static function expandZones(array $dstintf, PolicySdwan $mdl): array
    {
        $byName = array_flip($mdl->zoneNames());
        $interfaces = [];
        $zones = [];
        foreach ($dstintf as $key) {
            if (strpos($key, PolicySdwan::ZONE_PREFIX) !== 0) {
                $interfaces[] = $key;
                continue;
            }
            $zone = $byName[substr($key, strlen(PolicySdwan::ZONE_PREFIX))] ?? null;
            if ($zone === null) {
                continue;
            }
            $zones[] = $zone;
            foreach ($mdl->members->member->iterateItems() as $member) {
                if ((string)$member->zone === $zone && !empty((string)$member->enabled)) {
                    $interfaces[] = (string)$member->interface;
                }
            }
        }
        return ['interfaces' => array_values(array_unique($interfaces)), 'zones' => $zones];
    }

    /**
     * Match fragments of an SD-WAN rule ("proto .. from .. to .. port .."), see PolicyCompiler::specs().
     * Only valid while the policy compiler runs (its address resolution state).
     * @param array $rule rules() entry
     * @param callable|null $isdb function(array names, string family): ?array [['table' => name,
     *        'services' => ServiceResolver::expand() like list]], null: internet services not resolvable
     * @return array specs, empty when the rule can not be matched (it is skipped)
     */
    public static function ruleSpecs(array $rule, ?callable $isdb = null): array
    {
        $src = \OPNsense\Policy\PolicyCompiler::resolveAddresses(
            $rule['source'],
            $rule['source_not'],
            false,
            "source of SD-WAN rule {$rule['name']}"
        );
        if ($src === null) {
            return [];
        }
        if (!empty($rule['internet_service'])) {
            $tables = $isdb !== null ? $isdb($rule['internet_service'], $rule['family']) : null;
            if (empty($tables)) {
                syslog(LOG_WARNING, sprintf('SD-WAN rule %s: internet services not resolvable, rule skipped', $rule['name']));
                return [];
            }
            $result = [];
            foreach ($tables as $table) {
                foreach (\OPNsense\Policy\PolicyCompiler::specs($src[0], $src[1], ['<' . $table['table'] . '>'], false, $table['services'], $rule['family']) as $spec) {
                    $result[$spec['hosts']] = $spec;
                }
            }
            return array_values($result);
        }
        $dst = \OPNsense\Policy\PolicyCompiler::resolveAddresses(
            $rule['destination'],
            $rule['destination_not'],
            false,
            "destination of SD-WAN rule {$rule['name']}"
        );
        if ($dst === null) {
            return [];
        }
        $services = \OPNsense\Policy\ServiceResolver::expand($rule['services']);
        return \OPNsense\Policy\PolicyCompiler::specs($src[0], $src[1], $dst[0], $dst[1], $services, $rule['family']);
    }

    /**
     * Internet service resolution for ruleSpecs(): tables of the rule's family with one service per protocol / port
     * element. The tables are remembered for the sub-anchor declarations (tables of the "ospolicy" anchor are not
     * visible from a child anchor, pf only falls back to the main ruleset).
     * @return callable|null null when the database module is missing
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
                    self::$isdbFiles[$tuple['table']] = (string)($tuple['file'] ?? '');
                    $result[] = ['table' => $tuple['table'], 'services' => \OPNsense\Policy\PolicyCompiler::isdbElements($tuple)];
                }
            }
            return $result;
        };
    }

    /**
     * @param string $text sub-anchor rules
     * @return array table declarations for the internet service tables the rules use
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
     * Routing scope of a zone policy: destinations routed elsewhere (networks of the interfaces that are no member,
     * private ranges) pass unsteered, so "LAN -> zone, all" never sends LAN -> DMZ / VPN traffic to a WAN.
     * @param array $devices interface key => device (all interfaces)
     * @param array $members Members::resolve()
     * @param string $family
     * @return array pf addresses
     */
    public static function scope(array $devices, array $members, string $family): array
    {
        $memberIfs = array_map(fn($m) => $m['interface'], array_filter($members, fn($m) => !empty($m['enabled'])));
        $result = [];
        foreach ($devices as $ifkey => $device) {
            if (!in_array($ifkey, $memberIfs, true) && $device !== 'lo0' && preg_match('/^[a-zA-Z0-9_.]+$/', $device)) {
                $result[] = "({$device}:network)";
            }
        }
        return array_values(array_unique(array_merge($result, self::SCOPE_PRIVATE[$family])));
    }

    /**
     * Decision independent part of a sub-anchor: the match of every applicable SD-WAN rule, the implicit rule last.
     * @param array $rules rules()
     * @param string $family
     * @param string $srcintf incoming interface key of the policy context
     * @param callable $specs function(array rule): array specs (ruleSpecs())
     * @return array [['rule' => uuid | 'implicit', 'hosts' => text], ...]
     */
    public static function plan(array $rules, string $family, string $srcintf, callable $specs): array
    {
        $result = [];
        foreach ($rules as $rule) {
            if ($rule['family'] !== $family || (!empty($rule['srcintf']) && !in_array($srcintf, $rule['srcintf'], true))) {
                continue;
            }
            foreach ($specs($rule) as $spec) {
                $result[] = ['rule' => $rule['uuid'], 'hosts' => $spec['hosts']];
            }
        }
        $result[] = ['rule' => 'implicit', 'hosts' => 'from any to any'];
        return $result;
    }

    /**
     * Routes of a plan for the current decisions; entries without usable member are left out (the next rule or
     * the implicit rule decides).
     * @param array $plan plan()
     * @param array $decisions decideAll()
     * @param array $members Members::resolve()
     * @param array $zones zone uuids of the policy's outgoing interfaces
     * @param string $family
     * @return array [['rule', 'hosts', 'route'], ...]
     */
    public static function routed(array $plan, array $decisions, array $members, array $zones, string $family): array
    {
        $allowed = [];
        foreach ($members as $uuid => $member) {
            if (in_array($member['zone'], $zones, true)) {
                $allowed[] = $uuid;
            }
        }
        $pool = ['members' => [], 'pool' => true, 'algo' => 'source_ip', 'weights' => []];
        foreach ($zones as $zone) {
            $part = $decisions['implicit'][$zone][$family] ?? null;
            if ($part !== null) {
                $pool['members'] = array_merge($pool['members'], $part['members']);
                $pool['algo'] = $part['algo'] ?? 'source_ip';
                $pool['weights'] = array_merge($pool['weights'], $part['weights'] ?? []);
            }
        }
        $result = [];
        foreach ($plan as $entry) {
            if ($entry['rule'] === 'implicit') {
                $decision = $pool;
            } else {
                $decision = $decisions['rules'][$entry['rule']][$family] ?? null;
                if ($decision === null) {
                    continue;
                }
                /* members outside the policy's zones are not admitted by this policy */
                $decision['members'] = array_values(array_filter($decision['members'], fn($u) => in_array($u, $allowed, true)));
            }
            $route = self::routeTo($decision, $members, $family);
            if ($route === null) {
                continue;
            }
            $usable = array_values(array_filter($decision['members'], fn($u) => isset($members[$u]) && self::usable($members[$u], $family)));
            /* per member next hops (device, gateway, weight), for the proxy's connections (per member translation) */
            $entry['hops'] = [];
            foreach (!empty($decision['pool']) ? $usable : array_slice($usable, 0, 1) as $uuid) {
                $entry['hops'][] = [$members[$uuid]['device'], $members[$uuid]['gateways'][$family]['address'],
                    max(1, (int)($decision['weights'][$uuid] ?? 1))];
            }
            if (!empty($decision['pool']) && ($decision['algo'] ?? '') === 'source_dest_ip' && count($usable) > 1) {
                $entry['slices'] = [];
                foreach (self::slices($usable, $family, $decision['weights'] ?? []) as [$prefix, $uuid]) {
                    $entry['slices'][] = [$prefix, self::routeTo(['members' => [$uuid], 'pool' => false], $members, $family),
                        [$members[$uuid]['device'], $members[$uuid]['gateways'][$family]['address'], 1]];
                }
            }
            $result[] = $entry + ['route' => $route];
        }
        return $result;
    }

    /**
     * plan() + routed(), see there
     */
    public static function entries(array $rules, array $decisions, array $members, array $zones, string $family, callable $specs, string $srcintf = ''): array
    {
        return self::routed(self::plan($rules, $family, $srcintf, $specs), $decisions, $members, $zones, $family);
    }

    /**
     * Rules of one admission sub-anchor "ospolicy/sdw_<n>" (one ACCEPT policy, incoming interface and family).
     * @param array $ctx ['device' => incoming device, 'family', 'tag' => 'pin_<ifkey>', 'label' => 'admit:<uuid>',
     *                    'divert' => ' divert-to <port>' or '', 'state' => ' (pflow)' or '', 'scope' => scope()]
     * @param array $entries routed()
     * @return array pf rules
     */
    public static function subAnchorRules(array $ctx, array $entries): array
    {
        $opts = sprintf('tagged %1$s tag %1$s%2$s keep state%3$s', $ctx['tag'], $ctx['divert'] ?? '', $ctx['state'] ?? '');
        $label = \OPNsense\Policy\PolicyCompiler::label($ctx['label']);
        $result = [];
        if (!empty($ctx['scope'])) {
            $result[] = sprintf(
                'pass in quick on %s %s from any to { %s } %s label "%s"',
                $ctx['device'],
                $ctx['family'],
                implode(' ', $ctx['scope']),
                $opts,
                $label
            );
        }
        foreach ($entries as $n => $entry) {
            if (empty($entry['route'])) {
                continue;
            }
            if (!empty($entry['slices'])) {
                /* source-destination: the rule's match ANDed with the destination slices (nested anchor) */
                $inner = [];
                foreach ($entry['slices'] as [$prefix, $route]) {
                    $inner[] = sprintf(
                        'pass in quick on %s %s %s from any to %s %s label "%s"',
                        $ctx['device'],
                        $route,
                        $ctx['family'],
                        $prefix,
                        $opts,
                        $label
                    );
                }
                $result[] = sprintf(
                    "anchor \"e%d\" in on %s %s %s tagged %s {\n  %s\n}",
                    $n + 1,
                    $ctx['device'],
                    $ctx['family'],
                    $entry['hosts'],
                    $ctx['tag'],
                    implode("\n  ", $inner)
                );
                continue;
            }
            $result[] = sprintf(
                'pass in quick on %s %s %s %s %s label "%s"',
                $ctx['device'],
                $entry['route'],
                $ctx['family'],
                $entry['hosts'],
                $opts,
                $label
            );
        }
        return $result;
    }

    /**
     * Complete sub-anchor ruleset (table declarations, rules), loaded with pfctl -a ospolicy/<name> -f
     */
    public static function anchorText(array $ctx, array $entries): string
    {
        $rules = ($ctx['kind'] ?? '') === 'proxy' ? self::proxyRules($ctx, $entries) : self::subAnchorRules($ctx, $entries);
        $lines = array_merge(
            ['# SD-WAN steering of ' . $ctx['label'] . ', generated, do not edit'],
            $ctx['tables'] ?? self::tableDeclarations(implode("\n", $rules)),
            $rules
        );
        return implode("\n", $lines) . "\n";
    }

    /**
     * SD-WAN rules usable for the proxy's own connections: the original client and incoming interface are not
     * visible there (the proxy is the source), only rules without source / incoming interface conditions apply.
     */
    public static function proxyApplicable(array $rules): array
    {
        return array_values(array_filter($rules, fn($r) => empty($r['srcintf']) && !$r['source_not'] &&
            ($r['source'] === ['any'] || $r['source'] === [])));
    }

    /**
     * @param string $hosts plan() match ("proto .. from any .. to ..")
     * @return string|null the same match for a connection of the proxy (TCP from the firewall), null when it can
     *                     not apply (other protocol, source condition)
     */
    public static function proxyHosts(string $hosts): ?string
    {
        if (!preg_match('/(^| )from any( |$)/', $hosts)) {
            return null;
        }
        if (preg_match('/^proto (\S+|\{[^}]*\}) /', $hosts, $m)) {
            if ($m[1] !== 'tcp' && strpos($m[1], 'tcp') === false) {
                return null;
            }
            $hosts = substr($hosts, strlen($m[0]));
        }
        $hosts = preg_replace('/(^| )from any( |$)/', '$1from (self)$2', $hosts, 1);
        $hosts = preg_replace('/ to any( |$)/', ' to ! (self)$1', $hosts, 1);
        return 'proto tcp ' . $hosts;
    }

    /**
     * Steering of the proxy's outgoing connections (one listener, one family), by the listener's DSCP marks:
     * per member route-to with translation to the member address (the proxy bound the default route's address),
     * pools as a probability chain (round robin and source based methods have no meaning for one source, the
     * proxy: sessions are spread at random by weight), the mark is cleared, the IPS divert of the mark kept.
     * A mark with an IPS divert gets no translation: pf translates before it diverts, and the packet the IPS
     * instance hands back no longer matches the state (lab, FreeBSD 15: every SYN lost, the proxy's connect timed
     * out after 60 s, TCP_TUNNEL/503 / spinning HTTPS for proxied clients). Those connections leave through the
     * member that owns the address the proxy bound (route-to by source, "from (<member if>)", default route
     * member): consistent egress and source, inspected, but not spread over the members.
     * @param array $ctx ['kind' => 'proxy', 'family', 'user', 'marks' => [tos => ' divert-to <port>' | ''], 'label',
     *                    'scope' => scope()]
     * @param array $entries routed()
     * @return array pf rules
     */
    public static function proxyRules(array $ctx, array $entries): array
    {
        $label = \OPNsense\Policy\PolicyCompiler::label($ctx['label']);
        $fam = $ctx['family'];
        $result = [];
        foreach ($ctx['marks'] as $tos => $divert) {
            $match = sprintf('user %s tos 0x%02x', $ctx['user'], (int)$tos);
            $opts = sprintf('flags S/SA%s keep state label "%s"', $divert, $label);
            if (!empty($ctx['scope'])) {
                $result[] = sprintf('pass out quick %s proto tcp from (self) to { %s } %s %s scrub (set-tos 0x00)',
                    $fam, implode(' ', $ctx['scope']), $match, $opts);
            }
            foreach ($entries as $n => $entry) {
                $hosts = self::proxyHosts($entry['hosts']);
                if ($hosts === null) {
                    continue;
                }
                if ($divert !== '') {
                    /* no translation with a divert (see above): per member by the proxy's source address */
                    $seen = [];
                    $pairs = !empty($entry['slices'])
                        ? array_map(fn($s) => [$s[2], preg_replace('/ to (! \(self\)|\S+)( |$)/', ' to ' . $s[0] . '$2', $hosts, 1)], $entry['slices'])
                        : array_map(fn($h) => [$h, $hosts], $entry['hops'] ?? []);
                    foreach ($pairs as [$hop, $to]) {
                        $key = $hop[0] . '|' . $to;
                        if (isset($seen[$key])) {
                            continue;
                        }
                        $seen[$key] = true;
                        $result[] = sprintf(
                            'pass out quick route-to ( %s %s ) %s %s %s %s scrub (set-tos 0x00)',
                            $hop[0],
                            $hop[1],
                            $fam,
                            preg_replace('/ from \(self\)( |$)/', ' from (' . $hop[0] . ')$1', $to, 1),
                            $match,
                            $opts
                        );
                    }
                    continue;
                }
                $one = fn($hop, $to, $prob) => sprintf(
                    'pass out quick route-to ( %s %s ) %s %s %s%s %s nat-to (%s:0) scrub (set-tos 0x00)',
                    $hop[0],
                    $hop[1],
                    $fam,
                    $to,
                    $match,
                    $prob,
                    $opts,
                    $hop[0]
                );
                if (!empty($entry['slices'])) {
                    $inner = [];
                    foreach ($entry['slices'] as [$prefix, $route, $hop]) {
                        $inner[] = $one($hop, preg_replace('/ to (! \(self\)|\S+)( |$)/', ' to ' . $prefix . '$2', $hosts, 1), '');
                    }
                    $result[] = sprintf("anchor \"p%d_%d\" out %s %s %s {\n  %s\n}", (int)$tos, $n + 1, $fam, $hosts, $match,
                        implode("\n  ", $inner));
                    continue;
                }
                $hops = $entry['hops'] ?? [];
                $left = array_sum(array_column($hops, 2));
                foreach ($hops as $i => $hop) {
                    $prob = '';
                    if ($i < count($hops) - 1) {
                        $pct = max(1, min(99, (int)round($hop[2] * 100 / max(1, $left))));
                        $prob = " probability {$pct}%";
                    }
                    $left -= $hop[2];
                    $result[] = $one($hop, $hosts, $prob);
                }
            }
        }
        return $result;
    }

    /**
     * the anchor call of a proxy listener's steering sub-anchor (out, the proxy user, before the IPS rules)
     */
    public static function proxyAnchorCall(string $name, array $ctx): string
    {
        return sprintf('anchor "%s" out %s proto tcp from (self) to ! (self) user %s', $name, $ctx['family'], $ctx['user']);
    }

    /**
     * The anchor call replacing a zone policy's admission pass rule (same position, same match).
     * @param string $name anchor name (relative to "ospolicy")
     * @param array $ctx see subAnchorRules()
     * @param string $hosts the policy's spec text
     * @return string
     */
    public static function anchorCall(string $name, array $ctx, string $hosts): string
    {
        return sprintf('anchor "%s" in on %s %s %s tagged %s', $name, $ctx['device'], $ctx['family'], $hosts, $ctx['tag']);
    }
}
