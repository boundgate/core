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

use OPNsense\PolicyDiag\DiagMatcher;
use OPNsense\PolicyDiag\Environment;

/**
 * Live usage of the traffic shaping objects (Traffic Shaping Monitor, shaper lists, policy tester).
 *
 * Rates, bytes and drops come from the dummynet counters of the scheduler instances (fq_codel shapers: the pipe's
 * scheduler, per-IP shapers: one instance per address, summed) and of the class queues (WF2Q+ profiles). Dummynet
 * sees every packet once, after the IPS: pf state counters count IPS diverted packets twice (before the divert and
 * when the inspected packet comes back) and the WAN side state also the packets the shaper drops.
 * ShapingCompiler::apply() keeps idle instances (net.inet.ip.dummynet.expire=0), so the counters only restart when
 * an object is created again.
 *
 * Sessions: pf does not show the dummynet queue of a state, so the live states are classified with ShapingMatcher
 * (the same first match as the compiled rules) and attributed to the shaper of each direction.
 */
class Monitor
{
    const COUNTERS_CACHE = '/tmp/ospolicy_shaper_counters.json';
    const SESSIONS_CACHE = '/tmp/ospolicy_shaper_sessions.json';
    const HOSTS_CACHE = '/tmp/ospolicy_shaper_hosts.json';

    /**
     * @return array ['sched' => n => ['bytes', 'pkts', 'drops', 'instances'], 'queue' => n => [..]] (dnctl)
     */
    public static function counters(): array
    {
        $result = ['sched' => [], 'queue' => []];
        /* scheduler instances: "sched N type .." then the instance lines; pipe show adds the pipes' internal FIFO
           (N + 65536, used by states of rules naming "dnpipe", drained generations) */
        foreach (['sched', 'pipe'] as $cmd) {
            $output = [];
            exec('/sbin/dnctl ' . $cmd . ' show 2>/dev/null', $output);
            $current = null;
            foreach ($output as $line) {
                if (preg_match('/^\s*sched (\d+) type /', $line, $m)) {
                    $n = (int)$m[1];
                    $current = $cmd === 'sched' ? ($n < 65536 ? $n : null) : ($n >= 65536 ? $n - 65536 : null);
                } elseif (preg_match('/^\d+:\s/', $line) || preg_match('/^q\d+\s/', $line)) {
                    continue;
                } elseif ($current !== null && preg_match('/^\s*\d+\s+\S+\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+(\d+)\s*$/', $line, $m)) {
                    $c = &$result['sched'][$current];
                    $c = $c ?? ['bytes' => 0, 'pkts' => 0, 'drops' => 0, 'instances' => 0];
                    $c['pkts'] += (int)$m[3];
                    $c['bytes'] += (int)$m[4];
                    $c['drops'] += (int)$m[5];
                    $c['instances']++;
                    /* masked (per-IP) schedulers: one instance per address, bytes kept per address */
                    $addr = self::instanceAddress($m[1], $m[2]);
                    if ($cmd === 'sched' && $addr !== null) {
                        $c['inst'][$addr] = ($c['inst'][$addr] ?? 0) + (int)$m[4];
                    }
                    unset($c);
                }
            }
        }
        $output = [];
        exec('/sbin/dnctl queue show 2>/dev/null', $output);
        $current = null;
        foreach ($output as $line) {
            if (preg_match('/^q(\d+)\s/', $line, $m)) {
                $current = (int)$m[1];
            } elseif ($current !== null && preg_match('/^\s*\d+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+(\d+)\s*$/', $line, $m)) {
                $c = &$result['queue'][$current];
                $c = $c ?? ['bytes' => 0, 'pkts' => 0, 'drops' => 0, 'instances' => 0];
                $c['pkts'] += (int)$m[1];
                $c['bytes'] += (int)$m[2];
                $c['drops'] += (int)$m[3];
                $c['instances']++;
                unset($c);
            }
        }
        return $result;
    }

    /**
     * Address of a scheduler instance line ("192.0.2.10/0" with mask dst-ip or src-ip), null when unmasked.
     */
    private static function instanceAddress(string $src, string $dst): ?string
    {
        foreach ([$src, $dst] as $field) {
            $addr = preg_replace('/\/\d+$/', '', $field);
            if ($addr !== '' && $addr !== '0.0.0.0' && $addr !== '::' && filter_var($addr, FILTER_VALIDATE_IP) !== false) {
                return $addr;
            }
        }
        return null;
    }

    /**
     * Counters with rates against the previous sample (several pages poll: a sample younger than 1.5 s is reused).
     * @return array ['time', 'interval' (s, null on the first call), 'sched' => n => [.., 'kbps'], 'queue' => ..]
     */
    public static function sample(): array
    {
        $now = microtime(true);
        $cache = is_file(self::COUNTERS_CACHE) ? (json_decode((string)@file_get_contents(self::COUNTERS_CACHE), true) ?: []) : [];
        if (isset($cache['time'], $cache['result']) && $now - (float)$cache['time'] < 1.5) {
            return $cache['result'];
        }
        $counters = self::counters();
        $prev = $cache['counters'] ?? null;
        $dt = isset($cache['time']) && $now - (float)$cache['time'] < 600 ? $now - (float)$cache['time'] : null;
        $result = ['time' => $now, 'interval' => $dt, 'sched' => [], 'queue' => []];
        foreach (['sched', 'queue'] as $type) {
            foreach ($counters[$type] as $n => $c) {
                $old = $prev[$type][$n] ?? null;
                $kbps = null;
                if ($dt !== null) {
                    /* a restarted counter (object created again) counts from zero */
                    $delta = $old !== null && $c['bytes'] >= $old['bytes'] ? $c['bytes'] - $old['bytes'] : ($old === null ? 0 : $c['bytes']);
                    $kbps = (int)round($delta * 8 / 1000 / $dt);
                }
                if ($type === 'sched' && isset($c['inst'])) {
                    /* busiest address and addresses with traffic (per-IP shapers) */
                    $top = null;
                    $active = 0;
                    foreach ($c['inst'] as $addr => $bytes) {
                        $was = $old['inst'][$addr] ?? null;
                        if ($dt === null || $was === null || $bytes < $was) {
                            continue;
                        }
                        $ikbps = (int)round(($bytes - $was) * 8 / 1000 / $dt);
                        $active += $ikbps > 0 ? 1 : 0;
                        if ($top === null || $ikbps > $top[1]) {
                            $top = [$addr, $ikbps];
                        }
                    }
                    $c['top_addr'] = $top[0] ?? null;
                    $c['top_kbps'] = $top[1] ?? null;
                    $c['active'] = $active;
                    unset($c['inst']);
                }
                $result[$type][$n] = $c + ['kbps' => $kbps];
            }
        }
        @file_put_contents(self::COUNTERS_CACHE . '.tmp', json_encode(['time' => $now, 'counters' => $counters, 'result' => $result]));
        @chmod(self::COUNTERS_CACHE . '.tmp', 0600);
        @rename(self::COUNTERS_CACHE . '.tmp', self::COUNTERS_CACHE);
        return $result;
    }

    /**
     * Counters of one stored object (shaper queue: its pipe's scheduler, class queue: the queue).
     * @return array|null ['bytes', 'pkts', 'drops', 'instances', 'kbps']
     */
    public static function objectCounters(array $obj, array $all, array $sample): ?array
    {
        if (($obj['kind'] ?? '') === 'class') {
            return $sample['queue'][(int)$obj['n']] ?? null;
        }
        if ($obj['type'] === 'queue') {
            $pipe = $all[$obj['pipe'] ?? ''] ?? null;
            return $pipe !== null ? ($sample['sched'][(int)$pipe['n']] ?? null) : null;
        }
        return null;
    }

    /**
     * One row per shaper object (shared shaper, per-IP shaper, profile on an interface), both directions and all
     * generations (current and draining) summed.
     * @return array ['rows', 'interval', 'time']
     */
    public static function usage(): array
    {
        $sample = self::sample();
        if ($sample['interval'] === null) {
            /* no recent sample to compare with: take a second one (no "measuring..." on the first page load) */
            usleep(1600000);
            $sample = self::sample();
        }
        $current = ShapingCompiler::storedObjects();
        $retired = ShapingCompiler::retiredObjects();
        $all = $current + $retired;
        $mdl = new PolicyShaper();
        $rows = [];
        $add = function (string $key, array $base) use (&$rows) {
            if (!isset($rows[$key])) {
                $rows[$key] = $base + [
                    'key' => $key, 'down_kbps' => null, 'up_kbps' => null, 'down_bytes' => 0, 'up_bytes' => 0,
                    'down_drops' => 0, 'up_drops' => 0, 'drops' => 0, 'sessions' => 0, 'down_used' => false, 'up_used' => false,
                    'objects' => [], 'draining' => 0, 'instances' => 0, 'unused' => true, 'classes' => [],
                ];
            }
            return $key;
        };
        foreach ($mdl->shapers->shaper->iterateItems() as $uuid => $s) {
            $add('shaper:' . $uuid, ['kind' => 'shaper', 'uuid' => $uuid, 'label' => (string)$s->name,
                'kbps' => PolicyShaper::kbps((string)$s->maximum_bandwidth, (string)$s->bandwidth_unit),
                'per_policy' => !empty((string)$s->per_policy), 'policies' => []]);
        }
        $policyNames = [];
        foreach ($mdl->policies->policy->iterateItems() as $uuid => $policy) {
            $policyNames[$uuid] = (string)$policy->name;
        }
        foreach ($mdl->per_ip_shapers->shaper->iterateItems() as $uuid => $s) {
            $add('perip:' . $uuid, ['kind' => 'perip', 'uuid' => $uuid, 'label' => (string)$s->name,
                'kbps' => PolicyShaper::kbps((string)$s->max_bandwidth, (string)$s->bandwidth_unit)]);
        }
        $profileNames = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $profile) {
            $profileNames[$uuid] = (string)$profile->name;
        }
        $classNames = $mdl->classNames();
        $env = null;
        foreach ($all as $okey => $obj) {
            $kind = $obj['kind'] ?? '';
            $policyUuid = null;
            $isCurrent = isset($current[$okey]);
            if ($obj['type'] !== 'queue' || $kind === 'passthrough') {
                continue;
            }
            if ($kind === 'class') {
                $ifkey = (string)($obj['ifkey'] ?? '');
                $profile = (string)($obj['profile'] ?? '');
                if ($env === null) {
                    $env = new Environment();
                }
                $key = $add('profile:' . $profile . ':' . $ifkey, ['kind' => 'profile', 'uuid' => $profile, 'ifkey' => $ifkey,
                    'label' => sprintf('%s (%s)', $profileNames[$profile] ?? $profile, $env->label($ifkey)), 'kbps' => 0]);
                $dir = ($obj['dir'] ?? '') === 'egress' ? 'up' : 'down';
                $pipe = $all[$obj['pipe'] ?? ''] ?? null;
                if ($pipe !== null && $isCurrent) {
                    $rows[$key][$dir . '_kbps_max'] = (int)($pipe['kbps'] ?? 0);
                }
            } elseif (in_array($kind, ['shaper', 'perip'], true)) {
                $key = $kind . ':' . ($obj['uuid'] ?? '');
                if (!isset($rows[$key])) {
                    /* shaper deleted, its last sessions drain */
                    $add($key, ['kind' => $kind, 'uuid' => $obj['uuid'] ?? '', 'label' => ($obj['label'] ?? $key), 'kbps' => 0, 'deleted' => true]);
                }
                $dir = ($obj['dir'] ?? '') === 'fwd' ? 'up' : 'down';
                $policyUuid = $kind === 'shaper' ? self::perPolicyOf($okey) : null;
            } else {
                continue;
            }
            $c = self::objectCounters($obj, $all, $sample);
            if (!empty($policyUuid)) {
                /* per policy shaper: every policy has its own pipe with the whole bandwidth */
                self::addPolicyCounters($rows[$key], $policyUuid, $policyNames[$policyUuid] ?? self::labelPolicy($obj['label'] ?? ''),
                    $dir, $c, $isCurrent, $sample['interval'] !== null);
            }
            $pipe = $all[$obj['pipe'] ?? ''] ?? null;
            $rows[$key]['objects'][] = ['dir' => $dir === 'up' ? 'forward' : 'reverse', 'queue' => (int)$obj['n'],
                'pipe' => $pipe !== null ? (int)$pipe['n'] : null, 'current' => $isCurrent,
                'class_id' => $obj['class_id'] ?? null, 'kbps' => $c['kbps'] ?? null];
            $rows[$key]['unused'] = false;
            $rows[$key][$dir . '_used'] = true;
            if (!$isCurrent) {
                $rows[$key]['draining']++;
            }
            if ($c !== null) {
                if ($c['kbps'] !== null) {
                    $rows[$key][$dir . '_kbps'] = (int)$rows[$key][$dir . '_kbps'] + $c['kbps'];
                }
                $rows[$key][$dir . '_bytes'] += $c['bytes'];
                $rows[$key][$dir . '_drops'] += $c['drops'];
                $rows[$key]['drops'] += $c['drops'];
                $rows[$key]['instances'] = max($rows[$key]['instances'], (int)$c['instances']);
                if ($kind === 'perip' && ($c['top_kbps'] ?? null) !== null) {
                    /* per-IP: the limit applies per address, the busiest one is compared with it */
                    if (($rows[$key][$dir . '_top_kbps'] ?? null) === null || $c['top_kbps'] > $rows[$key][$dir . '_top_kbps']) {
                        $rows[$key][$dir . '_top_kbps'] = (int)$c['top_kbps'];
                        $rows[$key][$dir . '_top_addr'] = $c['top_addr'];
                    }
                    $rows[$key][$dir . '_active'] = (int)($rows[$key][$dir . '_active'] ?? 0) + (int)($c['active'] ?? 0);
                }
            } elseif ($sample['interval'] !== null) {
                $rows[$key][$dir . '_kbps'] = (int)$rows[$key][$dir . '_kbps'];
            }
            if ($kind === 'class' && $isCurrent) {
                $rows[$key]['classes'][] = ['dir' => $dir, 'class_id' => $obj['class_id'] ?? null,
                    'name' => $classNames[(int)($obj['class_id'] ?? 0)] ?? '', 'kbps' => $c['kbps'] ?? null, 'drops' => $c['drops'] ?? 0];
            }
        }
        foreach ($rows as $key => &$row) {
            if (isset($row['policies'])) {
                $row['policies'] = array_values($row['policies']);
            }
            if ($row['kind'] === 'profile') {
                $row['kbps'] = max((int)($row['down_kbps_max'] ?? 0), (int)($row['up_kbps_max'] ?? 0));
            }
            if (!$row['unused'] && $sample['interval'] !== null) {
                foreach (['down', 'up'] as $dir) {
                    if ($row[$dir . '_used'] && $row[$dir . '_kbps'] === null) {
                        $row[$dir . '_kbps'] = 0;
                    }
                }
            }
        }
        unset($row);
        $sessions = self::classified();
        foreach ($sessions['by_object'] as $key => $count) {
            if (isset($rows[$key])) {
                $rows[$key]['sessions'] = $count;
            }
        }
        foreach ($rows as $key => $row) {
            /*
             * a deleted shaper: its dummynet objects stay (unchanged) until no older session can refer to them
             * (ShapingCompiler::apply()), but once they carry no traffic the shaper is gone for the user
             */
            if (!empty($row['deleted']) && $sample['interval'] !== null && (int)$row['down_kbps'] === 0 &&
                (int)$row['up_kbps'] === 0 && empty($row['sessions'])) {
                unset($rows[$key]);
            }
        }
        return ['rows' => array_values($rows), 'interval' => $sample['interval'], 'time' => (int)$sample['time']];
    }

    /**
     * Shaping policy of a per policy shaper queue ("q:shaper:<shaper>:<policy>:<dir>#..", see ShapingCompiler::shaperPipe()).
     */
    public static function perPolicyOf(string $okey): ?string
    {
        return preg_match('/^q:shaper:[0-9a-f-]{36}:([0-9a-f-]{36}):(fwd|rev)#/', $okey, $m) ? $m[1] : null;
    }

    /**
     * Policy name from a queue label "<shaper> (<policy>)" (policy deleted since).
     */
    private static function labelPolicy(string $label): string
    {
        return preg_match('/\(([^()]*)\)$/', $label, $m) ? $m[1] : $label;
    }

    /**
     * Sum the counters of one per policy queue into the row's entry for that policy.
     */
    public static function addPolicyCounters(array &$row, string $policy, string $name, string $dir, ?array $c, bool $current, bool $measured): void
    {
        $p = &$row['policies'][$policy];
        $p = $p ?? ['policy' => $policy, 'name' => $name, 'down_kbps' => null, 'up_kbps' => null, 'down_bytes' => 0, 'up_bytes' => 0,
            'down_drops' => 0, 'up_drops' => 0, 'down_used' => false, 'up_used' => false, 'current' => false];
        $p[$dir . '_used'] = true;
        $p['current'] = $p['current'] || $current;
        if ($c !== null) {
            if ($c['kbps'] !== null) {
                $p[$dir . '_kbps'] = (int)$p[$dir . '_kbps'] + $c['kbps'];
            }
            $p[$dir . '_bytes'] += $c['bytes'];
            $p[$dir . '_drops'] += $c['drops'];
        }
        if ($measured && $p[$dir . '_kbps'] === null) {
            $p[$dir . '_kbps'] = 0;
        }
        unset($p);
    }

    /**
     * Live sessions, classified (cached for 4 s).
     * @return array ['sessions' => list, 'by_object' => row key => distinct sessions]
     */
    public static function classified(): array
    {
        $now = microtime(true);
        $cache = is_file(self::SESSIONS_CACHE) ? (json_decode((string)@file_get_contents(self::SESSIONS_CACHE), true) ?: []) : [];
        if (isset($cache['time'], $cache['result']) && $now - (float)$cache['time'] < 4) {
            return $cache['result'];
        }
        $prevBytes = $cache['bytes'] ?? [];
        $dt = isset($cache['time']) && $now - (float)$cache['time'] < 600 ? $now - (float)$cache['time'] : null;
        $result = ['sessions' => [], 'by_object' => []];
        $bytes = [];
        try {
            $env = new Environment();
            $diag = DiagMatcher::forSystem($env, ShapingMatcher::cachedTableTest());
            $matcher = new ShapingMatcher($diag);
        } catch (\Throwable $e) {
            return $result;
        }
        $ifkeys = array_flip($env->devices);
        $divertLabels = self::divertedLabels();
        $ingress = [];
        foreach (self::states() as $st) {
            $outif = $ifkeys[$st['origif'] ?? ''] ?? null;
            if ($outif === null) {
                continue;
            }
            $self = $diag->isSelf($st['source']);
            $proxy = $self && strpos($st['rlabel'], 'admit:') === 0;
            if ($self && !$proxy) {
                continue;
            }
            if (!isset($ingress[$st['source']])) {
                $ingress[$st['source']] = $proxy ? '' : ($env->ingressOf($st['source']) ?? '');
            }
            $family = strpos($st['source'], ':') !== false ? 'inet6' : 'inet';
            $protonum = DiagMatcher::protocolNumber($st['proto']) ?? 0;
            $p = [
                'srcintf' => $ingress[$st['source']], 'dstintf' => $outif, 'family' => $family, 'protocol' => $st['proto'],
                'protonum' => $protonum, 'source' => $st['source'], 'destination' => $st['destination'],
                'source_port' => $st['sport'], 'destination_port' => $st['dport'], 'icmptype' => null,
            ];
            $eval = $matcher->evaluate($p, [$outif], $proxy);
            $keys = [];
            foreach (['forward', 'reverse'] as $dir) {
                $slot = $eval[$dir]['slot'];
                if ($slot === null) {
                    continue;
                }
                $keys[$dir] = $slot['kind'] === 'class' ? 'profile:' . $slot['uuid'] . ':' . $slot['ifkey'] : $slot['kind'] . ':' . $slot['uuid'];
            }
            if (empty($keys)) {
                continue;
            }
            /* IPS diverted proxy connections: pf counts every packet twice on this state */
            $factor = $proxy && isset($divertLabels[$st['rlabel']]) ? 0.5 : 1;
            $up = (int)($st['bytes_out'] * $factor);
            $down = (int)($st['bytes_in'] * $factor);
            $bytes[$st['id']] = [$up, $down];
            $rate = [null, null];
            if ($dt !== null) {
                $old = $prevBytes[$st['id']] ?? ($st['age'] <= $dt + 1 ? [0, 0] : null);
                if ($old !== null) {
                    $rate = [(int)round(max(0, $up - $old[0]) * 8 / 1000 / $dt), (int)round(max(0, $down - $old[1]) * 8 / 1000 / $dt)];
                }
            }
            foreach (array_unique(array_values($keys)) as $key) {
                $result['by_object'][$key] = ($result['by_object'][$key] ?? 0) + 1;
            }
            $result['sessions'][] = [
                'id' => $st['id'], 'proto' => $st['proto'], 'source' => $st['source'], 'source_port' => $st['sport'],
                'destination' => $st['destination'], 'destination_port' => $st['dport'], 'srcintf' => $p['srcintf'],
                'dstintf' => $outif, 'proxy' => $proxy, 'age' => $st['age'], 'up_bytes' => $up, 'down_bytes' => $down,
                'up_kbps' => $rate[0], 'down_kbps' => $rate[1], 'forward' => $keys['forward'] ?? null, 'reverse' => $keys['reverse'] ?? null,
                'forward_policy' => $eval['forward']['name'], 'reverse_policy' => $eval['reverse']['name'],
            ];
        }
        @file_put_contents(self::SESSIONS_CACHE . '.tmp', json_encode(['time' => $now, 'bytes' => $bytes, 'result' => $result]));
        @chmod(self::SESSIONS_CACHE . '.tmp', 0600);
        @rename(self::SESSIONS_CACHE . '.tmp', self::SESSIONS_CACHE);
        return $result;
    }

    /**
     * Sessions of one monitor row (shaper / per-IP shaper / profile), with host names from the resolver's cache.
     * @param string $key row key ("shaper:<uuid>", "perip:<uuid>", "profile:<uuid>:<ifkey>")
     * @return array list
     */
    public static function sessionsOf(string $key): array
    {
        $rows = [];
        foreach (self::classified()['sessions'] as $s) {
            if ($s['forward'] === $key || $s['reverse'] === $key) {
                $s['direction'] = $s['forward'] === $key && $s['reverse'] === $key ? 'both' : ($s['forward'] === $key ? 'forward' : 'reverse');
                $rows[] = $s;
            }
        }
        $names = self::hostNames(array_values(array_unique(array_column($rows, 'destination'))));
        foreach ($rows as &$row) {
            $row['host'] = $names[$row['destination']] ?? '';
        }
        unset($row);
        usort($rows, fn($a, $b) => ((int)$b['down_kbps'] + (int)$b['up_kbps']) <=> ((int)$a['down_kbps'] + (int)$a['up_kbps'])
            ?: ($b['down_bytes'] + $b['up_bytes']) <=> ($a['down_bytes'] + $a['up_bytes']));
        return $rows;
    }

    /**
     * Forwarded and proxy connections: the outbound states (out on the outgoing interface, counted once on the
     * wire side), with the pre NAT source.
     * @return array list of ['id', 'proto', 'source', 'sport', 'destination', 'dport', 'origif', 'rlabel', 'age', 'bytes_out', 'bytes_in']
     */
    private static function states(): array
    {
        $output = [];
        exec('/sbin/pfctl -ss -vv 2>/dev/null', $output);
        $result = [];
        $cur = null;
        $hostPort = function (string $text): array {
            if (preg_match('/^\[?([0-9a-fA-F:.]+)\]?[\[:](\d+)\]?$/', $text, $m) && strpos($text, '[') !== false) {
                return [$m[1], (int)$m[2]];
            }
            if (preg_match('/^([0-9.]+):(\d+)$/', $text, $m)) {
                return [$m[1], (int)$m[2]];
            }
            return [$text, null];
        };
        $flush = function () use (&$cur, &$result) {
            if ($cur !== null && isset($cur['id'], $cur['origif'])) {
                $result[] = $cur;
            }
            $cur = null;
        };
        foreach ($output as $line) {
            if (preg_match('/^all (\S+) (\S+)(?: \((\S+)\))? -> (\S+)\s/', $line, $m)) {
                $flush();
                [$src, $sport] = $hostPort($m[3] !== '' ? $m[3] : $m[2]);
                [$dst, $dport] = $hostPort($m[4]);
                $cur = ['proto' => $m[1], 'source' => $src, 'sport' => $sport, 'destination' => $dst, 'dport' => $dport,
                    'rlabel' => '', 'age' => 0, 'bytes_out' => 0, 'bytes_in' => 0];
            } elseif (preg_match('/^all /', $line)) {
                $flush();
            } elseif ($cur !== null && preg_match('/^\s+age (\d+):(\d+):(\d+),.* (\d+):(\d+) bytes(.*)$/', $line, $m)) {
                $cur['age'] = (int)$m[1] * 3600 + (int)$m[2] * 60 + (int)$m[3];
                $cur['bytes_out'] = (int)$m[4];
                $cur['bytes_in'] = (int)$m[5];
                if (preg_match('/rlabel ([^,\s]+)/', $m[6], $l)) {
                    $cur['rlabel'] = $l[1];
                }
            } elseif ($cur !== null && preg_match('/^\s+id: ([0-9a-f]+) creatorid: ([0-9a-f]+)/', $line, $m)) {
                $cur['id'] = $m[1] . $m[2];
            } elseif ($cur !== null && preg_match('/^\s+origif: (\S+)/', $line, $m)) {
                $cur['origif'] = $m[1];
            }
        }
        $flush();
        return $result;
    }

    /**
     * @return array rule labels of the loaded policy anchor with an IPS divert => true
     */
    public static function divertedLabels(): array
    {
        $output = [];
        exec('/sbin/pfctl -a ' . escapeshellarg(\OPNsense\Policy\PolicyCompiler::ANCHOR) . ' -sr 2>/dev/null', $output);
        $result = [];
        foreach ($output as $line) {
            if (strpos($line, 'divert-to') !== false && preg_match('/label "([^"]+)"/', $line, $m)) {
                $result[$m[1]] = true;
            }
        }
        return $result;
    }

    /**
     * Host names of addresses from the local resolver's cache (the name the client asked for, CNAMEs followed back),
     * cached for 60 s.
     * @param array $addresses
     * @return array address => name
     */
    public static function hostNames(array $addresses): array
    {
        if (empty($addresses)) {
            return [];
        }
        $cache = is_file(self::HOSTS_CACHE) ? (json_decode((string)@file_get_contents(self::HOSTS_CACHE), true) ?: []) : [];
        if (!isset($cache['time']) || time() - (int)$cache['time'] > 60) {
            $output = [];
            exec('/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf dump_cache 2>/dev/null', $output);
            $byAddress = [];
            $cnameOf = [];
            foreach ($output as $line) {
                if (preg_match('/^(\S+)\.\s+\d+\s+IN\s+(A|AAAA|CNAME)\s+(\S+?)\.?$/', $line, $m)) {
                    if ($m[2] === 'CNAME') {
                        $cnameOf[strtolower($m[3])] = strtolower($m[1]);
                    } elseif (!isset($byAddress[$m[3]])) {
                        $byAddress[$m[3]] = strtolower($m[1]);
                    }
                }
            }
            foreach ($byAddress as $ip => $name) {
                for ($i = 0; $i < 8 && isset($cnameOf[$name]); $i++) {
                    $name = $cnameOf[$name];
                }
                $byAddress[$ip] = $name;
            }
            $cache = ['time' => time(), 'names' => $byAddress];
            @file_put_contents(self::HOSTS_CACHE, json_encode($cache));
            @chmod(self::HOSTS_CACHE, 0600);
        }
        $result = [];
        foreach ($addresses as $ip) {
            if (isset($cache['names'][$ip])) {
                $result[$ip] = $cache['names'][$ip];
            }
        }
        return $result;
    }
}
