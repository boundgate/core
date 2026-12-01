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

namespace OPNsense\PolicyShaper;

use OPNsense\Policy\ServiceResolver;
use OPNsense\PolicyDiag\DiagMatcher;
use OPNsense\PolicyDiag\Environment;

/**
 * Read only evaluation of the traffic shaping policies for one session, with the semantics of ShapingCompiler
 * (policy tester, debug flow, live sessions of a shaper):
 *  - forward (originator -> responder, upload): first enabled policy in sequence order whose incoming interface
 *    (empty = any), outgoing interface (empty = any, against the session's real outgoing interface), source,
 *    destination / internet service and service match; it decides the forward slot and DSCP even when it has no
 *    forward action (its match rule tags the session),
 *  - reverse (replies, download): first policy whose incoming interface matches and whose outgoing interfaces
 *    share one with the firewall policy's outgoing interfaces (the admission state does not know the real one),
 *  - proxied web traffic: the proxy's own connection, policies without source / incoming interface condition,
 *    one policy for both directions.
 * Slot of a direction: shared shaper, else per-IP shaper, else the class queue of the interface profile.
 */
class ShapingMatcher
{
    /** @var DiagMatcher */
    private $matcher;

    /** @var PolicyShaper */
    private $mdl;

    /** @var array uuid => shaper / per-IP shaper rows */
    private $shapers = [];
    private $perIp = [];

    /** @var array uuid => ['name', 'default', 'entries'] */
    private $profiles = [];

    /** @var array egress|ingress => ifkey => ['profile', 'kbps'] */
    private $ifProfiles = ['egress' => [], 'ingress' => []];

    /** @var array class id => name */
    private $classNames;

    /** @var array stored dummynet objects (ShapingCompiler) */
    private $objects;

    /** @var array policy uuid => specs cache */
    private $services = [];

    public function __construct(DiagMatcher $matcher)
    {
        $this->matcher = $matcher;
        $this->mdl = new PolicyShaper();
        $this->classNames = $this->mdl->classNames();
        foreach ($this->mdl->shapers->shaper->iterateItems() as $uuid => $s) {
            $this->shapers[$uuid] = [
                'name' => (string)$s->name,
                'kbps' => PolicyShaper::kbps((string)$s->maximum_bandwidth, (string)$s->bandwidth_unit),
                'per_policy' => !empty((string)$s->per_policy),
                'dscp' => !empty((string)$s->diffserv) ? (string)$s->diffservcode : null,
            ];
        }
        foreach ($this->mdl->per_ip_shapers->shaper->iterateItems() as $uuid => $s) {
            $this->perIp[$uuid] = [
                'name' => (string)$s->name,
                'kbps' => PolicyShaper::kbps((string)$s->max_bandwidth, (string)$s->bandwidth_unit),
                'dscp_fwd' => !empty((string)$s->diffserv_forward) ? (string)$s->diffservcode_forward : null,
                'dscp_rev' => !empty((string)$s->diffserv_reverse) ? (string)$s->diffservcode_rev : null,
            ];
        }
        foreach ($this->mdl->profiles->profile->iterateItems() as $uuid => $profile) {
            $entries = PolicyShaper::entries((string)$profile->entries) ?? [];
            if (!empty($entries)) {
                $this->profiles[$uuid] = ['name' => (string)$profile->name, 'default' => (int)(string)$profile->default_class,
                    'entries' => $entries];
            }
        }
        $bandwidth = ShapingCompiler::interfaceBandwidth();
        foreach ($this->mdl->interfaces->interface->iterateItems() as $intf) {
            $key = (string)$intf->ifkey;
            foreach (['egress' => 'up', 'ingress' => 'down'] as $dir => $bw) {
                $uuid = (string)$intf->{$dir . '_profile'};
                if ($uuid !== '' && isset($this->profiles[$uuid]) && ($bandwidth[$key][$bw] ?? 0) > 0) {
                    $this->ifProfiles[$dir][$key] = ['profile' => $uuid, 'kbps' => $bandwidth[$key][$bw]];
                }
            }
        }
        $this->objects = ShapingCompiler::storedObjects();
    }

    /**
     * A table test on copies of the pf tables, loaded once (many sessions to classify).
     * @return callable(string table, string ip): ?bool
     */
    public static function cachedTableTest(): callable
    {
        $tables = [];
        return function ($table, $ip) use (&$tables) {
            if (!array_key_exists($table, $tables)) {
                $tables[$table] = null;
                $anchors = strpos($table, '__isdb_') === 0 ? [\OPNsense\Policy\PolicyCompiler::ANCHOR, null] : [null];
                foreach ($anchors as $anchor) {
                    $output = [];
                    $rc = 0;
                    exec(sprintf(
                        '/sbin/pfctl %s-t %s -T show 2>/dev/null',
                        $anchor !== null ? '-a ' . escapeshellarg($anchor) . ' ' : '',
                        escapeshellarg($table)
                    ), $output, $rc);
                    if ($rc == 0) {
                        $tables[$table] = [];
                        foreach ($output as $line) {
                            $entry = trim($line);
                            $negate = strpos($entry, '!') === 0;
                            $entry = ltrim($entry, '! ');
                            $cidr = self::cidr($entry);
                            if ($cidr !== null) {
                                $tables[$table][] = [$cidr[0], $cidr[1], $negate];
                            }
                        }
                        break;
                    }
                }
            }
            if ($tables[$table] === null) {
                return null;
            }
            $bin = @inet_pton($ip);
            $result = false;
            foreach ($tables[$table] as [$net, $bits, $negate]) {
                if (strlen($net) === strlen((string)$bin) && self::inNet($bin, $net, $bits)) {
                    if ($negate) {
                        return false;
                    }
                    $result = true;
                }
            }
            return $result;
        };
    }

    /**
     * @return array|null [binary network, prefix length]
     */
    private static function cidr(string $entry): ?array
    {
        $parts = explode('/', $entry, 2);
        $bin = @inet_pton($parts[0]);
        if ($bin === false) {
            return null;
        }
        $bits = isset($parts[1]) ? (int)$parts[1] : strlen($bin) * 8;
        return [$bin, $bits];
    }

    private static function inNet(string $ip, string $net, int $bits): bool
    {
        $bytes = intdiv($bits, 8);
        if (substr($ip, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($ip[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }

    /**
     * @param array $values interface field
     * @return array|null interface keys (zones expanded), null = any
     */
    private function interfaces(array $values): ?array
    {
        $values = array_values(array_filter($values, 'strlen'));
        if (empty($values) || in_array('any', $values, true)) {
            return null;
        }
        return $this->matcher->expand($values);
    }

    /**
     * Match source, destination / internet service and service of a shaping policy.
     * @return array [bool|null matched (null: can not be evaluated), string reason, string|null matched service]
     */
    private function matchTraffic($policy, array $p): array
    {
        [$ok, $note] = $this->matcher->addressMatch($policy->source->getValues(), !$policy->source_not->isEmpty(), $p['source']);
        if ($note === 'skipped') {
            return [null, 'unresolved', null];
        } elseif (!$ok) {
            return [false, 'source', null];
        }
        $isdb = array_values(array_filter(explode(',', (string)$policy->internet_service_dst), 'strlen'));
        if (!empty($isdb)) {
            [$ok, $service, $data] = $this->matcher->internetServiceMatch($isdb, $p, true);
            if (!$ok) {
                return [false, $data ? 'internet_service' : 'isdb_nodata', null];
            }
            return [true, '', $service];
        }
        [$ok, $note] = $this->matcher->addressMatch(
            array_values(array_filter(explode(',', (string)$policy->destination), 'strlen')),
            !$policy->destination_not->isEmpty(),
            $p['destination']
        );
        if ($note === 'skipped') {
            return [null, 'unresolved', null];
        } elseif (!$ok) {
            return [false, 'destination', null];
        }
        $uuid = $policy->getAttribute('uuid');
        if (!isset($this->services[$uuid])) {
            $values = $policy->services->getValues();
            $this->services[$uuid] = empty(array_filter($values, 'strlen')) ? [['protocol' => 'any', 'service' => 'ALL']]
                : ServiceResolver::expand($values);
        }
        $service = DiagMatcher::serviceMatch($this->services[$uuid], $p);
        return $service === null ? [false, 'service', null] : [true, '', $service];
    }

    /**
     * @param array $p packet (Tracer::packet() shape) with 'srcintf', 'dstintf' (real outgoing interface)
     * @param array $fwDstintfs expanded outgoing interfaces of the firewall policy (reverse direction)
     * @param bool $proxy the proxy's own connection (proxied web traffic)
     * @return array ['forward' => direction, 'reverse' => direction, 'caveats' => list]
     *               direction: ['match' => uuid|null, 'name', 'sequence', 'service', 'checks' => list, 'slot', 'dscp']
     */
    public function evaluate(array $p, array $fwDstintfs, bool $proxy): array
    {
        $result = ['forward' => $this->blank(), 'reverse' => $this->blank(), 'caveats' => []];
        foreach ($this->mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            $uuid = $policy->getAttribute('uuid');
            $base = ['uuid' => $uuid, 'name' => (string)$policy->name, 'sequence' => (string)$policy->sequence];
            if (empty((string)$policy->enabled)) {
                $this->check($result, $base + ['result' => 'skipped', 'reason' => 'disabled']);
                continue;
            }
            if (!$policy->schedule->isEmpty() && !$this->matcher->scheduleActive((string)$policy->schedule)) {
                $this->check($result, $base + ['result' => 'skipped', 'reason' => 'schedule']);
                continue;
            }
            $srcs = $this->interfaces($policy->srcintf->getValues());
            $dsts = $this->interfaces($policy->dstintf->getValues());
            if ($proxy) {
                $sources = array_values(array_filter($policy->source->getValues(), 'strlen'));
                if ($srcs !== null || !(empty($sources) || $sources === ['any']) || !$policy->source_not->isEmpty()) {
                    $this->check($result, $base + ['result' => 'skipped', 'reason' => 'proxy_source']);
                    continue;
                }
                if ($dsts !== null && !in_array($p['dstintf'], $dsts, true)) {
                    $this->check($result, $base + ['result' => 'nomatch', 'reason' => 'dstintf']);
                    continue;
                }
                if ($p['protonum'] !== 6) {
                    $this->check($result, $base + ['result' => 'nomatch', 'reason' => 'service']);
                    continue;
                }
                [$ok, $reason, $service] = $this->matchTraffic($policy, $p);
                if ($ok !== true) {
                    $this->check($result, $base + ['result' => $ok === null ? 'skipped' : 'nomatch', 'reason' => $reason]);
                    continue;
                }
                $this->check($result, $base + ['result' => 'match', 'reason' => '']);
                foreach (['forward', 'reverse'] as $dir) {
                    if ($result[$dir]['match'] === null) {
                        $result[$dir] = array_merge($result[$dir], $base, ['match' => $uuid, 'service' => $service], $this->slot($policy, $dir, $p, [$p['dstintf']]));
                    }
                }
                break;
            }
            [$ok, $reason, $service] = [null, '', null];
            foreach (['forward', 'reverse'] as $dir) {
                if ($result[$dir]['match'] !== null) {
                    continue;
                }
                if ($srcs !== null && !in_array($p['srcintf'], $srcs, true)) {
                    $result[$dir]['checks'][] = $base + ['result' => 'nomatch', 'reason' => 'srcintf'];
                    continue;
                }
                if ($dir === 'forward') {
                    $intfOk = ($dsts === null || in_array($p['dstintf'], $dsts, true)) && $p['srcintf'] !== $p['dstintf'];
                    $common = [$p['dstintf']];
                } else {
                    $common = $dsts === null ? $fwDstintfs : array_values(array_intersect($fwDstintfs, $dsts));
                    $intfOk = !empty($common);
                }
                if (!$intfOk) {
                    $result[$dir]['checks'][] = $base + ['result' => 'nomatch', 'reason' => 'dstintf'];
                    continue;
                }
                if ($ok === null && $reason === '') {
                    [$ok, $reason, $service] = $this->matchTraffic($policy, $p);
                }
                if ($ok !== true) {
                    $result[$dir]['checks'][] = $base + ['result' => $ok === null ? 'skipped' : 'nomatch', 'reason' => $reason];
                    continue;
                }
                $result[$dir]['checks'][] = $base + ['result' => 'match', 'reason' => ''];
                $result[$dir] = array_merge($result[$dir], $base, ['match' => $uuid, 'service' => $service], $this->slot($policy, $dir, $p, $common));
            }
            if ($result['forward']['match'] !== null && $result['reverse']['match'] !== null) {
                break;
            }
        }
        /* not classified: default class of the interface profile */
        foreach (['forward' => 'egress', 'reverse' => 'ingress'] as $dir => $pdir) {
            if ($result[$dir]['match'] === null) {
                $ifs = $dir === 'forward' ? [$p['dstintf']] : ($proxy ? [$p['dstintf']] : $fwDstintfs);
                foreach ($ifs as $ifkey) {
                    $class = $this->classSlot($pdir, $ifkey, 0);
                    if ($class !== null) {
                        $result[$dir]['slot'] = $class;
                        break;
                    }
                }
            }
        }
        return $result;
    }

    private function blank(): array
    {
        return ['match' => null, 'name' => null, 'sequence' => null, 'service' => null, 'checks' => [], 'slot' => null, 'dscp' => null];
    }

    private function check(array &$result, array $entry): void
    {
        foreach (['forward', 'reverse'] as $dir) {
            if ($result[$dir]['match'] === null) {
                $result[$dir]['checks'][] = $entry;
            }
        }
    }

    /**
     * Slot and DSCP of a matched policy (ShapingCompiler::egressRulesDo() / admissionCallDo() order).
     * @param array $ifs outgoing interface candidates for the class profile
     * @return array ['slot' => ..|null, 'dscp' => six bits|null]
     */
    private function slot($policy, string $dir, array $p, array $ifs): array
    {
        $fwd = $dir === 'forward';
        $shaper = (string)($fwd ? $policy->traffic_shaper : $policy->traffic_shaper_reverse);
        $perIp = (string)$policy->per_ip_shaper;
        $slot = null;
        if ($shaper !== '' && isset($this->shapers[$shaper])) {
            $s = $this->shapers[$shaper];
            $key = 'q:shaper:' . $shaper . ($s['per_policy'] ? ':' . $policy->getAttribute('uuid') : '') . ':' . ($fwd ? 'fwd' : 'rev');
            $slot = ['kind' => 'shaper', 'uuid' => $shaper, 'name' => $s['name'], 'kbps' => $s['kbps'], 'per_policy' => $s['per_policy']]
                + $this->numbers($key);
        } elseif ($perIp !== '' && isset($this->perIp[$perIp])) {
            $s = $this->perIp[$perIp];
            $slot = ['kind' => 'perip', 'uuid' => $perIp, 'name' => $s['name'], 'kbps' => $s['kbps'],
                'bucket' => $fwd ? 'source' : 'destination', 'address' => $p['source']]
                + $this->numbers('q:perip:' . $perIp . ':' . ($fwd ? 'src' : 'dst'));
        } else {
            foreach ($ifs as $ifkey) {
                $slot = $this->classSlot($fwd ? 'egress' : 'ingress', $ifkey, (int)(string)$policy->class_id);
                if ($slot !== null) {
                    break;
                }
            }
        }
        $flag = $fwd ? 'diffserv_forward' : 'diffserv_reverse';
        $code = $fwd ? 'diffservcode_forward' : 'diffservcode_rev';
        $dscp = !empty((string)$policy->$flag) ? (string)$policy->$code
            : ($shaper !== '' ? ($this->shapers[$shaper]['dscp'] ?? null)
            : ($perIp !== '' ? ($this->perIp[$perIp][$fwd ? 'dscp_fwd' : 'dscp_rev'] ?? null) : null));
        return ['slot' => $slot, 'dscp' => $dscp];
    }

    /**
     * @return array|null class queue of the profile of an interface (ShapingCompiler::classQueue())
     */
    private function classSlot(string $dir, string $ifkey, int $class): ?array
    {
        $assigned = $this->ifProfiles[$dir][$ifkey] ?? null;
        if ($assigned === null) {
            return null;
        }
        $profile = $this->profiles[$assigned['profile']];
        $entry = null;
        foreach ($profile['entries'] as $candidate) {
            if ($candidate['class_id'] === $class) {
                $entry = $candidate;
            }
        }
        foreach ($entry === null ? $profile['entries'] : [] as $candidate) {
            if ($candidate['class_id'] === $profile['default']) {
                $entry = $candidate;
            }
        }
        if ($entry === null) {
            return null;
        }
        return [
            'kind' => 'class', 'uuid' => $assigned['profile'], 'name' => $profile['name'], 'kbps' => $assigned['kbps'],
            'ifkey' => $ifkey, 'direction' => $dir, 'class_id' => $entry['class_id'],
            'class_name' => $this->classNames[$entry['class_id']] ?? '', 'priority' => $entry['priority'],
            'guaranteed' => $entry['guaranteed'], 'maximum' => $entry['maximum'],
            'default_class' => $class === 0 || $entry['class_id'] !== $class,
        ] + $this->numbers('queue:' . $dir . ':' . $ifkey . ':' . $entry['class_id']);
    }

    /**
     * @param string $prefix object key without the configuration hash
     * @return array ['queue' => n|null, 'pipe' => n|null] of the current generation
     */
    private function numbers(string $prefix): array
    {
        foreach ($this->objects as $key => $obj) {
            if (strpos($key, $prefix . '#') === 0) {
                return ['queue' => (int)$obj['n'], 'pipe' => isset($obj['pipe']) ? (int)($this->objects[$obj['pipe']]['n'] ?? 0) : null];
            }
        }
        return ['queue' => null, 'pipe' => null];
    }
}
