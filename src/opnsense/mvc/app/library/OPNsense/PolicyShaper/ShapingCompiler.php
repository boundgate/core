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

use OPNsense\Policy\PolicyCompiler;
use OPNsense\Policy\ServiceResolver;

/**
 * Traffic shaping compiled into the firewall policy anchor (called by \OPNsense\Policy\PolicyCompiler::compile()).
 *
 * pf dummynet on FreeBSD 15.1 (lab 2026-11-29, see boundgate/docs-internal/traffic-shaping.md): a packet goes through dummynet
 * at most once and the pf pass right after its re-injection is skipped. A forwarded packet passes pf twice (in on the
 * incoming, out on the outgoing interface), so shaping must happen at the LAST pf pass of each direction:
 *  - forward (upload, originator -> responder): the egress state ("out on <outgoing>", created by the egress rules
 *    of the policies), forward slot only: "match out on <dev> ... received-on <src> ... dnqueue (<n>, 0)"; it sees the
 *    real outgoing interface (SD-WAN member, policy route), so interface egress profiles apply exactly,
 *  - reverse (download): the admission state ("in on <incoming>", its replies leave by "out on <incoming>"), reverse
 *    slot only: "dnqueue (0, <n>)", set by match rules in a sub-anchor "ospolicy/tsd_<n>" called in front of the
 *    admission rule of a firewall policy (the call ANDs the policy's match with the shaping policy's, like the
 *    policy routes). The outgoing interface of the session is not known there yet: the shaping policy's outgoing
 *    interfaces are checked against the firewall policy's, ingress profiles use the first of them having one.
 *    A single number ("dnqueue <n>") means both directions to pf: always write the pair with 0 for the other one.
 *    The rules name queues only (pipeQueue(): "dnpipe" would use the pipe's internal 50 slot FIFO, not fq_codel).
 *  - the proxy's own connections (proxy-based policies, locally originated, one state for both directions):
 *    "match out ... from (self) ... user squid dnqueue (<fwd>, <rev>)" before the proxy's steering rules.
 * A pipe in the middle (dummynet on "in" of a forwarded packet in the forward direction, or on "in on <outgoing>"
 * for replies) skips the next pf pass: no NAT / egress state, or the admission state never sees the replies and its
 * sequence window stalls the session after a few MB. Never generate that.
 *
 * First match: the match rules tag what they classified (egress "tse_done", proxy "tsp_done", admission sub-anchor
 * "tsd_<if>" restored to "pin_<if>" at its end), later shaping policies require the tag to be absent / present.
 * One dummynet slot per state direction: shared shaper, else per-IP shaper, else the class queue of the profile.
 * DSCP: forward code on the egress state, reverse code on the admission state ("set ( tos .. )" applies to both
 * directions of a state, the later state of a packet's path wins).
 *
 * Pipes / queues (dnctl, numbers 40000-41999 / 42000-43999, stock shaper uses 10000+) are allocated per object and
 * configuration (STATE_FILE). A number is configured once: a changed shaper gets a new number, the old one is kept
 * unchanged and deleted only when no pf state refers to it any more (lab 2026-11-29: reconfiguring a pipe live
 * states used, during a filter reload, left the box unreachable for minutes).
 */
class ShapingCompiler
{
    const ANCHOR_PREFIX = 'tsd_';
    const TAG_EGRESS = 'tse_done';
    const TAG_PROXY = 'tsp_done';
    const TAG_DOWN_PREFIX = 'tsd_';
    const PIPE_FIRST = 40000;
    const PIPE_LAST = 41999;
    const QUEUE_FIRST = 42000;
    const QUEUE_LAST = 43999;
    const STATE_FILE = '/var/db/ospolicy/shaper_pipes.json';
    const ANCHORS_FILE = '/var/db/ospolicy/shaper_anchors.json';
    /* removed pipes / queues are deleted at the first reload this long after their last use, when no state refers to them */
    const RETIRE_SECONDS = 300;
    const DNCTL = '/sbin/dnctl';
    /* reference profile priorities, as WF2Q+ weight factor on top of the guaranteed share */
    const PRIORITY_FACTOR = ['top' => 8, 'critical' => 4, 'high' => 2, 'medium' => 1, 'low' => 1];

    /** @var array|null compile state, null when shaping is not used */
    private static $c = null;

    /** @var bool shaping switched off for the rest of this process (dummynet objects could not be created) */
    private static $disabled = false;

    /**
     * Compile the next rulesets without shaping (apply() failed).
     */
    public static function disable(): void
    {
        self::$disabled = true;
        self::$c = null;
    }

    /**
     * Start a compile: read the model, the enabled shaping policies whose schedule is active.
     * @param array $devices interface key => device (PolicyCompiler)
     * @param callable $schedule name => bool
     */
    public static function begin(array $devices, callable $schedule): void
    {
        self::$c = null;
        if (self::$disabled) {
            return;
        }
        try {
            $mdl = new PolicyShaper();
        } catch (\Throwable $e) {
            return;
        }
        $policies = [];
        foreach ($mdl->policies->policy->sortedBy(['sequence']) as $policy) {
            if (empty((string)$policy->enabled)) {
                continue;
            }
            if (!$policy->schedule->isEmpty() && !$schedule((string)$policy->schedule)) {
                continue;
            }
            $policies[] = $policy;
        }
        $profiles = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $profile) {
            $entries = PolicyShaper::entries((string)$profile->entries) ?? [];
            if (!empty($entries)) {
                $profiles[$uuid] = ['name' => (string)$profile->name, 'default' => (int)(string)$profile->default_class,
                    'entries' => $entries];
            }
        }
        $bandwidth = self::interfaceBandwidth();
        $ifProfiles = [];
        foreach ($mdl->interfaces->interface->iterateItems() as $intf) {
            $key = (string)$intf->ifkey;
            foreach (['egress' => 'up', 'ingress' => 'down'] as $dir => $bw) {
                $uuid = (string)$intf->{$dir . '_profile'};
                if ($uuid !== '' && isset($profiles[$uuid]) && isset($devices[$key])) {
                    if (($bandwidth[$key][$bw] ?? 0) > 0) {
                        $ifProfiles[$dir][$key] = ['profile' => $uuid, 'kbps' => $bandwidth[$key][$bw]];
                    } else {
                        syslog(LOG_WARNING, sprintf(
                            'traffic shaping: %s shaping profile of %s not applied, the interface has no estimated %s bandwidth',
                            $dir,
                            $key,
                            $bw === 'up' ? 'upstream' : 'downstream'
                        ));
                    }
                }
            }
        }
        if (empty($policies) && empty($ifProfiles)) {
            return;
        }
        $shapers = [];
        foreach ($mdl->shapers->shaper->iterateItems() as $uuid => $shaper) {
            $shapers[$uuid] = [
                'name' => (string)$shaper->name,
                'kbps' => PolicyShaper::kbps((string)$shaper->maximum_bandwidth, (string)$shaper->bandwidth_unit),
                'per_policy' => !empty((string)$shaper->per_policy),
                'tos' => !empty((string)$shaper->diffserv) ? PolicyShaper::tos((string)$shaper->diffservcode) : null,
            ];
        }
        $perIp = [];
        foreach ($mdl->per_ip_shapers->shaper->iterateItems() as $uuid => $shaper) {
            $perIp[$uuid] = [
                'name' => (string)$shaper->name,
                'kbps' => PolicyShaper::kbps((string)$shaper->max_bandwidth, (string)$shaper->bandwidth_unit),
                'tos_fwd' => !empty((string)$shaper->diffserv_forward) ? PolicyShaper::tos((string)$shaper->diffservcode_forward) : null,
                'tos_rev' => !empty((string)$shaper->diffserv_reverse) ? PolicyShaper::tos((string)$shaper->diffservcode_rev) : null,
            ];
        }
        $state = is_file(self::STATE_FILE) ? json_decode((string)@file_get_contents(self::STATE_FILE), true) : null;
        self::$c = [
            'devices' => $devices,
            'policies' => $policies,
            'shapers' => $shapers,
            'perip' => $perIp,
            'profiles' => $profiles,
            'ifprofiles' => $ifProfiles,
            'specs' => [],
            'objects' => [],
            'numbers' => is_array($state) ? ($state['numbers'] ?? []) : [],
            'anchors' => [],
        ];
    }

    /**
     * @return bool shaping is configured for this compile
     */
    public static function active(): bool
    {
        return self::$c !== null;
    }

    /**
     * @return array interface key => ['up' => kbit/s, 'down' => kbit/s] (estimated bandwidth of the interface editor)
     */
    public static function interfaceBandwidth(): array
    {
        return \OPNsense\PolicyNet\Bandwidth::estimates();
    }

    /* ---------------------------------------------------------------------------------------------------- */
    /* dummynet objects                                                                                     */
    /* ---------------------------------------------------------------------------------------------------- */

    /**
     * Register a pipe or queue used by the ruleset, allocate its number.
     * @param string $key stable identity
     * @param array $cfg ['type' => pipe|queue, 'kbps', 'mask' (src|dst), 'pipe' (key of the parent), 'weight', 'label']
     * @return int|null number, null when none is free (logged, the object is not used)
     */
    private static function object(string $key, array $cfg): ?int
    {
        /*
         * the identity includes the configuration: a changed shaper gets a NEW number and the old one stays as it is
         * until no session refers to it (a pipe live pf states use is never reconfigured or deleted, see apply())
         */
        $key .= '#' . substr(md5(json_encode([$cfg['type'], $cfg['kbps'] ?? 0, $cfg['mask'] ?? '', $cfg['weight'] ?? 0, $cfg['sched'] ?? '', $cfg['dir'] ?? '',
            isset($cfg['pipe']) ? (self::$c['objects'][$cfg['pipe']]['n'] ?? 0) : 0])), 0, 8);
        if (!isset(self::$c['objects'][$key])) {
            $queue = $cfg['type'] === 'queue';
            $number = self::$c['numbers'][$key]['n'] ?? null;
            if ($number === null) {
                $used = [];
                foreach (self::$c['numbers'] as $entry) {
                    $used[(int)$entry['n']] = true;
                }
                for ($n = $queue ? self::QUEUE_FIRST : self::PIPE_FIRST; $n <= ($queue ? self::QUEUE_LAST : self::PIPE_LAST); $n++) {
                    if (!isset($used[$n])) {
                        $number = $n;
                        break;
                    }
                }
                if ($number === null) {
                    syslog(LOG_ERR, 'traffic shaping: no free dummynet numbers, ' . $key . ' not applied');
                    return null;
                }
            }
            self::$c['numbers'][$key] = ['n' => (int)$number, 'type' => $cfg['type']];
            self::$c['objects'][$key] = $cfg + ['n' => (int)$number];
        }
        self::$c['last'] = $key;
        return self::$c['objects'][$key]['n'];
    }

    /**
     * A pipe and the queue the rules use: pf "dnpipe" sends packets to the pipe's internal FIFO (50 slots, droptail),
     * not to its configured scheduler; only a queue attached to the pipe uses that (fq_codel) scheduler. Lab
     * 2026-11-29: shaper "pipes" tail dropped 12-14% of the packets, the ACKs of uploads were lost behind downloads
     * (upload starved to 26-47 of 100 Mbit/s while downloading). pf keeps one pipe / queue flag for both slots of a
     * state, so every shaping object the rules name is a queue.
     * @param string $key pipe identity
     * @param array $cfg pipe configuration (object())
     * @return int|null queue number
     */
    private static function pipeQueue(string $key, array $cfg): ?int
    {
        if (self::object($key, $cfg) === null) {
            return null;
        }
        $pipeKey = self::$c['last'];
        return self::object('q:' . $key, [
            'type' => 'queue', 'pipe' => $pipeKey, 'kind' => $cfg['kind'], 'uuid' => $cfg['uuid'] ?? null,
            'dir' => $cfg['dir'] ?? null, 'label' => $cfg['label'],
        ]);
    }

    /**
     * One pipe per direction: a shaper selected as forward and as reverse shaper limits each direction to its
     * bandwidth (download and upload do not compete, the ACKs of a download are not queued behind it).
     * @param string $uuid shared shaper
     * @param object $policy shaping policy (per policy shapers)
     * @param string $dir fwd | rev
     * @return int|null queue
     */
    private static function shaperPipe(string $uuid, $policy, string $dir): ?int
    {
        $shaper = self::$c['shapers'][$uuid] ?? null;
        if ($shaper === null) {
            return null;
        }
        $key = 'shaper:' . $uuid . ($shaper['per_policy'] ? ':' . $policy->getAttribute('uuid') : '') . ':' . $dir;
        return self::pipeQueue($key, [
            'type' => 'pipe', 'kbps' => $shaper['kbps'], 'sched' => 'fq_codel', 'dir' => $dir,
            'label' => $shaper['name'] . ($shaper['per_policy'] ? ' (' . (string)$policy->name . ')' : ''),
            'kind' => 'shaper', 'uuid' => $uuid,
        ]);
    }

    /**
     * Reverse slot for the egress state of IPS inspected sessions: a queue of an unlimited pipe.
     * With route-to pf hands the admission actions (download queue) to the egress state, the download would be queued
     * on the WAN ingress and queued packets skip the following pf pass, so the IPS divert on the LAN side. The egress
     * pass rule of a diverted policy overrides that slot with this queue (a slot can only be replaced, never cleared):
     * it never holds a packet (dummynet fast path, net.inet.ip.dummynet.io_fast), the reply continues to the admission
     * state, is diverted to the IPS, comes back as a new packet and is queued in the download queue there, after the
     * inspection, as the last pf pass.
     * @return string " dnqueue ( 0, <n> )" or "" without shaping
     */
    public static function passThroughOpt(): string
    {
        if (self::$c === null) {
            return '';
        }
        $n = self::pipeQueue('passthrough', ['type' => 'pipe', 'kbps' => 0, 'kind' => 'passthrough', 'label' => 'pass-through']);
        return $n === null ? '' : " dnqueue ( 0, {$n} )";
    }

    /**
     * @param string $uuid per-IP shaper
     * @param string $mask src (upload: per source address) | dst (download: per client, the destination)
     * @return int|null queue (the pipe's mask makes one scheduler instance per address)
     */
    private static function perIpPipe(string $uuid, string $mask): ?int
    {
        $shaper = self::$c['perip'][$uuid] ?? null;
        if ($shaper === null) {
            return null;
        }
        return self::pipeQueue('perip:' . $uuid . ':' . $mask, [
            'type' => 'pipe', 'kbps' => $shaper['kbps'], 'mask' => $mask, 'sched' => 'fq_codel', 'label' => $shaper['name'],
            'kind' => 'perip', 'uuid' => $uuid, 'dir' => $mask === 'src' ? 'fwd' : 'rev',
        ]);
    }

    /**
     * Queue of a class in the profile of an interface (egress: upload, ingress: download).
     * @param string $dir egress | ingress
     * @param string $ifkey interface
     * @param int $class class id, 0 = default class of the profile
     * @return int|null queue, null when the interface has no profile in that direction
     */
    private static function classQueue(string $dir, string $ifkey, int $class): ?int
    {
        $assigned = self::$c['ifprofiles'][$dir][$ifkey] ?? null;
        if ($assigned === null) {
            return null;
        }
        $profile = self::$c['profiles'][$assigned['profile']];
        $entry = null;
        foreach ($profile['entries'] as $candidate) {
            if ($candidate['class_id'] === $class) {
                $entry = $candidate;
            }
        }
        if ($entry === null) {
            /* class not in this profile: the default class (like the reference) */
            foreach ($profile['entries'] as $candidate) {
                if ($candidate['class_id'] === $profile['default']) {
                    $entry = $candidate;
                }
            }
        }
        if ($entry === null) {
            return null;
        }
        $pipeCfg = [
            'type' => 'pipe', 'kbps' => $assigned['kbps'], 'kind' => 'profile', 'uuid' => $assigned['profile'],
            'label' => sprintf('%s %s (%s)', $ifkey, $dir, $profile['name']), 'ifkey' => $ifkey, 'dir' => $dir,
        ];
        $parent = self::object('profile:' . $dir . ':' . $ifkey, $pipeCfg);
        $pipeKey = self::$c['last'];
        if ($parent === null) {
            return null;
        }
        $weight = max(1, $entry['guaranteed']) * (self::PRIORITY_FACTOR[$entry['priority']] ?? 1);
        return self::object('queue:' . $dir . ':' . $ifkey . ':' . $entry['class_id'], [
            'type' => 'queue', 'pipe' => $pipeKey, 'weight' => min(100, $weight), 'kind' => 'class',
            'class_id' => $entry['class_id'], 'label' => sprintf('%s %s class %d', $ifkey, $dir, $entry['class_id']),
            'ifkey' => $ifkey, 'dir' => $dir, 'profile' => $assigned['profile'],
        ]);
    }

    /* ---------------------------------------------------------------------------------------------------- */
    /* matching                                                                                             */
    /* ---------------------------------------------------------------------------------------------------- */

    /**
     * pf match fragments of a shaping policy (source, destination or internet service, services).
     * @param object $policy shaping policy
     * @return array list of ['family' => inet|inet6|null, 'hosts' => text], empty when it can not be matched
     */
    private static function specs($policy): array
    {
        $uuid = $policy->getAttribute('uuid');
        if (isset(self::$c['specs'][$uuid])) {
            return self::$c['specs'][$uuid];
        }
        $label = sprintf('traffic shaping policy %s', (string)$policy->name);
        $src = PolicyCompiler::resolveAddresses($policy->source->getValues(), !$policy->source_not->isEmpty(), false, "source of {$label}");
        $result = [];
        if ($src !== null && (string)$policy->internet_service_dst !== '') {
            foreach (PolicyCompiler::isdbTuples($policy, 'internet_service_dst') ?? [] as $tuple) {
                $elements = PolicyCompiler::isdbElements($tuple);
                $ports = array_values(array_unique(array_filter(array_column($elements, 'to_port'), 'strlen')));
                $services = count($ports) > 1
                    ? [array_merge($elements[0], ['to_port' => '{ ' . implode(' ', $ports) . ' }'])] : $elements;
                foreach (PolicyCompiler::specs($src[0], $src[1], ['<' . $tuple['table'] . '>'], false, $services) as $spec) {
                    $result[$spec['family'] . '|' . $spec['hosts']] = $spec;
                }
            }
            $result = array_values($result);
        } elseif ($src !== null) {
            $dst = PolicyCompiler::resolveAddresses($policy->destination->getValues(), !$policy->destination_not->isEmpty(), false, "destination of {$label}");
            if ($dst !== null) {
                $result = PolicyCompiler::specs($src[0], $src[1], $dst[0], $dst[1], ServiceResolver::expand($policy->services->getValues()));
            }
        }
        return self::$c['specs'][$uuid] = $result;
    }

    /**
     * @param object $policy shaping policy
     * @param string $field srcintf | dstintf
     * @return array|null expanded interface keys, null = any (empty srcintf / "any")
     */
    private static function interfaces($policy, string $field): ?array
    {
        $values = array_values(array_filter($policy->$field->getValues(), 'strlen'));
        if (empty($values) || in_array('any', $values, true)) {
            return null;
        }
        return array_values(array_intersect(PolicyCompiler::expandInterfaces($values), array_keys(self::$c['devices'])));
    }

    /**
     * @param string|null $tos ToS byte
     * @return string " set ( tos 0x.. )" or ""
     */
    private static function setTos(?string $tos): string
    {
        return $tos !== null ? " set ( tos {$tos} )" : '';
    }

    /**
     * Egress (forward direction) classification, placed before the central SNAT classification.
     * @return array match rules
     */
    private static function egressRulesDo(): array
    {
        if (self::$c === null) {
            return [];
        }
        $result = [];
        $devices = self::$c['devices'];
        foreach (self::$c['policies'] as $policy) {
            $dsts = self::interfaces($policy, 'dstintf') ?? array_keys($devices);
            $srcs = self::interfaces($policy, 'srcintf');
            $specs = self::specs($policy);
            if (empty($specs)) {
                continue;
            }
            $shaper = (string)$policy->traffic_shaper;
            $perIp = (string)$policy->per_ip_shaper;
            foreach ($dsts as $dstintf) {
                $dn = '';
                if ($shaper !== '' && ($pipe = self::shaperPipe($shaper, $policy, 'fwd')) !== null) {
                    $dn = " dnqueue ( {$pipe}, 0 )";
                } elseif ($perIp !== '' && ($pipe = self::perIpPipe($perIp, 'src')) !== null) {
                    $dn = " dnqueue ( {$pipe}, 0 )";
                } elseif (($queue = self::classQueue('egress', $dstintf, (int)(string)$policy->class_id)) !== null) {
                    $dn = " dnqueue ( {$queue}, 0 )";
                }
                $tos = !empty((string)$policy->diffserv_forward) ? PolicyShaper::tos((string)$policy->diffservcode_forward)
                    : ($shaper !== '' ? (self::$c['shapers'][$shaper]['tos'] ?? null) : ($perIp !== '' ? (self::$c['perip'][$perIp]['tos_fwd'] ?? null) : null));
                foreach ($srcs === null ? [null] : $srcs as $srcintf) {
                    if ($srcintf === $dstintf) {
                        continue;
                    }
                    foreach ($specs as $spec) {
                        $result[] = sprintf(
                            'match out on %s %s%s received-on %s !tagged %s tag %s%s%s label "%s"',
                            $devices[$dstintf],
                            $spec['family'] !== null ? $spec['family'] . ' ' : '',
                            $spec['hosts'],
                            $srcintf === null ? 'any' : $devices[$srcintf],
                            self::TAG_EGRESS,
                            self::TAG_EGRESS,
                            $dn,
                            self::setTos($tos),
                            self::label($policy)
                        );
                    }
                }
            }
        }
        /* sessions no shaping policy classified: default class of the egress profile */
        foreach (self::$c['ifprofiles']['egress'] ?? [] as $ifkey => $assigned) {
            if (($queue = self::classQueue('egress', $ifkey, 0)) !== null) {
                $result[] = sprintf(
                    'match out on %s from any to any received-on any !tagged %s dnqueue ( %d, 0 ) label "shaping:default:%s"',
                    $devices[$ifkey],
                    self::TAG_EGRESS,
                    $queue,
                    $ifkey
                );
            }
        }
        return $result;
    }

    /**
     * The proxy's own connections (proxy-based policies): both directions on one locally originated state.
     * The client is not visible: shaping policies with a source address or incoming interface condition do not apply.
     * @param array $dstintfs expanded outgoing interfaces of the proxy-based ACCEPT policies
     * @param bool $ipv6 IPv6 allowed
     * @return array match rules, before the proxy's policy route / SD-WAN / IPS rules
     */
    private static function proxyRulesDo(array $dstintfs, bool $ipv6): array
    {
        if (self::$c === null || empty($dstintfs)) {
            return [];
        }
        $result = [];
        $single = count($dstintfs) === 1 ? $dstintfs[0] : null;
        foreach (self::$c['policies'] as $policy) {
            $sources = array_values(array_filter($policy->source->getValues(), 'strlen'));
            if (self::interfaces($policy, 'srcintf') !== null || !(empty($sources) || $sources === ['any']) || !$policy->source_not->isEmpty()) {
                continue;
            }
            $dsts = self::interfaces($policy, 'dstintf') ?? $dstintfs;
            if (empty(array_intersect($dsts, $dstintfs))) {
                continue;
            }
            $class = (int)(string)$policy->class_id;
            $fwd = (string)$policy->traffic_shaper !== '' ? self::shaperPipe((string)$policy->traffic_shaper, $policy, 'fwd') : null;
            $rev = (string)$policy->traffic_shaper_reverse !== '' ? self::shaperPipe((string)$policy->traffic_shaper_reverse, $policy, 'rev') : null;
            if ($single !== null) {
                /* all slots are queues: a direction without shaper takes the class queue of the interface profile */
                $fwd = $fwd ?? self::classQueue('egress', $single, $class);
                $rev = $rev ?? self::classQueue('ingress', $single, $class);
            }
            $dn = $fwd !== null || $rev !== null ? sprintf(' dnqueue ( %d, %d )', $fwd ?? 0, $rev ?? 0) : '';
            foreach (self::specs($policy) as $spec) {
                $hosts = self::proxyHosts($spec['hosts']);
                if ($hosts === null || ($spec['family'] === 'inet6' && !$ipv6)) {
                    continue;
                }
                $result[] = sprintf(
                    'match out %s%s user squid !tagged %s tag %s%s label "%s"',
                    $spec['family'] !== null ? $spec['family'] . ' ' : '',
                    $hosts,
                    self::TAG_PROXY,
                    self::TAG_PROXY,
                    $dn,
                    self::label($policy)
                );
            }
        }
        if ($single !== null) {
            $qf = self::classQueue('egress', $single, 0);
            $qr = self::classQueue('ingress', $single, 0);
            if ($qf !== null || $qr !== null) {
                $result[] = sprintf(
                    'match out proto tcp from (self) to ! (self) user squid !tagged %s dnqueue ( %d, %d ) label "shaping:default:proxy"',
                    self::TAG_PROXY,
                    $qf ?? 0,
                    $qr ?? 0
                );
            }
        }
        return $result;
    }

    /**
     * @param string $hosts specs() fragment
     * @return string|null the fragment for the proxy's connections (TCP, from the firewall), null when not TCP
     */
    private static function proxyHosts(string $hosts): ?string
    {
        if (preg_match('/^proto (\S+) /', $hosts, $m)) {
            if (!in_array($m[1], ['tcp', '{'], true)) {
                return null;
            }
            $hosts = preg_replace('/^proto (tcp|\{ tcp udp \}) /', '', $hosts);
        }
        if (!preg_match('/^from (any|!?\S+)( port \S+)? to (.*)$/', $hosts, $m)) {
            return null;
        }
        return 'proto tcp from (self) to ' . ($m[3] === 'any' ? '! (self)' : $m[3]);
    }

    /**
     * Reverse direction (download) classification for one admission rule of a firewall policy: a sub-anchor call
     * in front of it ("anchor tsd_<n> in on <dev> <hosts> tagged pin_<if>"), null when nothing applies.
     * @param array $fwDstintfs expanded outgoing interfaces of the firewall policy
     * @param string $srcintf incoming interface key
     * @param string $device its device
     * @param string $family inet | inet6
     * @param string $hosts the admission rule's match
     * @param string $tag admission tag (pin_<if>)
     * @return string|null anchor call
     */
    private static function admissionCallDo(array $fwDstintfs, string $srcintf, string $device, string $family, string $hosts, string $tag): ?string
    {
        if (self::$c === null) {
            return null;
        }
        $down = self::TAG_DOWN_PREFIX . $srcintf;
        $rules = [];
        $effective = false;
        foreach (self::$c['policies'] as $policy) {
            $srcs = self::interfaces($policy, 'srcintf');
            if ($srcs !== null && !in_array($srcintf, $srcs, true)) {
                continue;
            }
            $dsts = self::interfaces($policy, 'dstintf');
            $common = $dsts === null ? $fwDstintfs : array_values(array_intersect($fwDstintfs, $dsts));
            if (empty($common)) {
                continue;
            }
            $dn = '';
            $rev = (string)$policy->traffic_shaper_reverse;
            $perIp = (string)$policy->per_ip_shaper;
            if ($rev !== '' && ($pipe = self::shaperPipe($rev, $policy, 'rev')) !== null) {
                $dn = " dnqueue ( 0, {$pipe} )";
            } elseif ($perIp !== '' && ($pipe = self::perIpPipe($perIp, 'dst')) !== null) {
                $dn = " dnqueue ( 0, {$pipe} )";
            } else {
                foreach ($common as $ifkey) {
                    if (($queue = self::classQueue('ingress', $ifkey, (int)(string)$policy->class_id)) !== null) {
                        $dn = " dnqueue ( 0, {$queue} )";
                        break;
                    }
                }
            }
            $tos = !empty((string)$policy->diffserv_reverse) ? PolicyShaper::tos((string)$policy->diffservcode_rev)
                : ($rev !== '' ? (self::$c['shapers'][$rev]['tos'] ?? null) : ($perIp !== '' ? (self::$c['perip'][$perIp]['tos_rev'] ?? null) : null));
            $effective = $effective || $dn !== '' || $tos !== null;
            foreach (self::specs($policy) as $spec) {
                if (!in_array($spec['family'], [null, $family], true)) {
                    continue;
                }
                $rules[] = sprintf(
                    'match in on %s %s %s tagged %s tag %s%s%s label "%s"',
                    $device,
                    $family,
                    $spec['hosts'],
                    $tag,
                    $down,
                    $dn,
                    self::setTos($tos),
                    self::label($policy)
                );
            }
        }
        /* unclassified sessions: default class of the ingress profile of the first outgoing interface having one */
        foreach ($fwDstintfs as $ifkey) {
            if (($queue = self::classQueue('ingress', $ifkey, 0)) !== null) {
                $rules[] = sprintf('match in on %s %s from any to any tagged %s dnqueue ( 0, %d ) label "shaping:default:%s"', $device, $family, $tag, $queue, $ifkey);
                $effective = true;
                break;
            }
        }
        if (!$effective) {
            return null;
        }
        $rules[] = sprintf('match in on %s tagged %s tag %s', $device, $down, $tag);
        $key = md5(implode("\n", $rules));
        $name = null;
        foreach (self::$c['anchors'] as $known => $ctx) {
            if ($ctx['key'] === $key) {
                $name = $known;
            }
        }
        if ($name === null) {
            $name = self::ANCHOR_PREFIX . (count(self::$c['anchors']) + 1);
            self::$c['anchors'][$name] = ['key' => $key, 'srcintf' => $srcintf, 'family' => $family, 'rules' => $rules];
        }
        return sprintf('anchor "%s" in on %s %s %s tagged %s', $name, $device, $family, $hosts, $tag);
    }

    /**
     * @param object $policy shaping policy
     * @return string rule label "shaping:<uuid>"
     */
    private static function label($policy): string
    {
        return 'shaping:' . $policy->getAttribute('uuid');
    }

    /**
     * @return array ['anchors' => name => ['text', ...], 'objects' => key => cfg, 'numbers' => key => entry]
     */
    public static function result(): array
    {
        if (self::$c === null) {
            return ['anchors' => [], 'objects' => [], 'numbers' => null];
        }
        $anchors = [];
        foreach (self::$c['anchors'] as $name => $ctx) {
            $text = implode("\n", $ctx['rules']);
            $anchors[$name] = [
                'srcintf' => $ctx['srcintf'],
                'family' => $ctx['family'],
                'text' => implode("\n", array_merge(
                    ['# traffic shaping (reverse direction), generated, do not edit'],
                    self::tableDeclarations($text),
                    $ctx['rules']
                )) . "\n",
            ];
        }
        return ['anchors' => $anchors, 'objects' => self::$c['objects'], 'numbers' => self::$c['numbers']];
    }

    /**
     * @param string $text rules
     * @return array declarations of the internet service tables used (a child anchor does not see those of "ospolicy")
     */
    private static function tableDeclarations(string $text): array
    {
        $result = [];
        preg_match_all('/<(__isdb_[0-9a-f]{12})>/', $text, $matches);
        foreach (array_unique($matches[1]) as $table) {
            $file = "/var/db/ospolicy/isdb/tables/{$table}.txt";
            $result[] = is_readable($file) ? sprintf('table <%s> persist file "%s"', $table, $file) : sprintf('table <%s> persist', $table);
        }
        sort($result);
        return $result;
    }

    /* ---------------------------------------------------------------------------------------------------- */
    /* loading (policy_firewall_forward())                                                                  */
    /* ---------------------------------------------------------------------------------------------------- */

    /**
     * dnctl arguments of an object
     * @param array $obj object() configuration
     * @param array $objects all objects (queue parents)
     * @return array|null argument list
     */
    public static function dnctlArgs(array $obj, array $objects): ?array
    {
        if ($obj['type'] === 'queue') {
            $parent = $objects[$obj['pipe']]['n'] ?? null;
            if ($parent === null) {
                return null;
            }
            if (!isset($obj['weight'])) {
                /* queue of a shaper pipe: its fq_codel scheduler keeps the flows and their limits */
                return ['queue', (string)$obj['n'], 'config', 'pipe', (string)$parent];
            }
            return ['queue', (string)$obj['n'], 'config', 'pipe', (string)$parent, 'weight', (string)$obj['weight'], 'queue', '100'];
        }
        if (($obj['kind'] ?? '') === 'passthrough') {
            return ['pipe', (string)$obj['n'], 'config', 'bw', '0'];
        }
        $args = ['pipe', (string)$obj['n'], 'config', 'bw', ((int)$obj['kbps']) . 'Kbit/s'];
        if (($obj['mask'] ?? '') === 'src') {
            array_push($args, 'mask', 'src-ip', '0xffffffff', 'src-ip6', '/128');
        } elseif (($obj['mask'] ?? '') === 'dst') {
            array_push($args, 'mask', 'dst-ip', '0xffffffff', 'dst-ip6', '/128');
        }
        if (($obj['sched'] ?? '') === 'fq_codel') {
            /* shapers: sessions share the bandwidth fairly (a FIFO let one session starve the others, lab);
               last: dnctl reads every following word as a scheduler parameter */
            array_push($args, 'type', 'fq_codel');
        } else {
            /* profile pipe (WF2Q+ over the class queues): about 100 ms of the bandwidth, within the dummynet limits */
            $args[] = 'queue';
            $args[] = max(32, min(1000, intdiv((int)$obj['kbps'] * 100, 8000))) . 'KBytes';
        }
        return $args;
    }

    /**
     * Configure the pipes / queues and load the sub-anchors, before the policy anchor refers to them.
     * @param string $anchor policy anchor
     * @param array $result result()
     * @return bool false when a pipe / queue the rules use could not be created: the caller compiles again without
     *              shaping (rules naming a missing pipe would drop the traffic)
     */
    public static function apply(string $anchor, array $result): bool
    {
        if ($result['numbers'] === null && !is_file(self::STATE_FILE)) {
            return true;
        }
        $ok = true;
        $state = is_file(self::STATE_FILE) ? (json_decode((string)@file_get_contents(self::STATE_FILE), true) ?: []) : [];
        $previous = $state['objects'] ?? [];
        $retired = $state['retired'] ?? [];
        $now = time();
        if (!empty($result['objects'])) {
            exec('/sbin/kldstat -q -m dummynet || /sbin/kldload -n dummynet 2>&1');
            /* the pass-through queue relies on the dummynet fast path */
            if (trim((string)shell_exec('/sbin/sysctl -n net.inet.ip.dummynet.io_fast 2>/dev/null')) !== '1') {
                syslog(LOG_WARNING, 'traffic shaping: net.inet.ip.dummynet.io_fast is off, setting it (IPS inspected downloads need it)');
                exec('/sbin/sysctl net.inet.ip.dummynet.io_fast=1 2>&1');
            }
            /*
             * keep idle scheduler instances: an expired instance takes its counters with it (several times per
             * second on a busy pipe), the monitor measures rates, bytes and drops from them
             */
            if (trim((string)shell_exec('/sbin/sysctl -n net.inet.ip.dummynet.expire 2>/dev/null')) !== '0') {
                exec('/sbin/sysctl net.inet.ip.dummynet.expire=0 2>&1');
            }
        }
        $objects = $result['objects'];
        /* pipes first (queues need their scheduler); an existing number is never configured again */
        uasort($objects, fn($a, $b) => ($a['type'] === 'queue') <=> ($b['type'] === 'queue'));
        foreach ($objects as $key => $obj) {
            $args = self::dnctlArgs($obj, $result['objects']);
            if ($args === null) {
                continue;
            }
            unset($retired[$key]);
            $objects[$key]['args'] = $args;
            if (!self::exists($obj)) {
                /* new, or lost (dummynet reload, reboot): nothing refers to it in the kernel */
                $ok = self::dnctl($args) && self::exists($obj) && $ok;
            }
        }
        /* no longer used: kept unchanged while pf states refer to it, deleted afterwards */
        foreach ($previous as $key => $obj) {
            if (!isset($objects[$key]) && !isset($retired[$key])) {
                /* the monitor still counts a draining generation for its shaper (kind, uuid, dir, pipe) */
                $retired[$key] = array_intersect_key($obj, array_flip(['n', 'type', 'kind', 'uuid', 'dir', 'pipe', 'label', 'mask', 'class_id', 'ifkey', 'profile']))
                    + ['since' => $now];
            }
        }
        $numbers = $result['numbers'] ?? [];
        $referenced = empty($retired) ? [] : self::referenced();
        /* queues before their pipes: a pipe stays while a queue attached to it is kept */
        uasort($retired, fn($a, $b) => ($b['type'] === 'queue') <=> ($a['type'] === 'queue'));
        $keepPipes = [];
        foreach ($objects as $obj) {
            if ($obj['type'] === 'queue' && isset($obj['pipe'])) {
                $keepPipes[$obj['pipe']] = true;
            }
        }
        foreach ($retired as $key => $entry) {
            /*
             * pfctl shows the slots of a state only for pipes ("dummynet pipe (a b)"), never for queues: a queue is
             * in use while a state exists that was created before it was retired (the new ruleset no longer names it)
             */
            $inUse = isset($referenced[$entry['type']][(int)$entry['n']]) || $referenced['oldest'] >= $now - (int)$entry['since'] - 5
                || isset($keepPipes[$key]);
            if (!$inUse && $now - (int)$entry['since'] >= self::RETIRE_SECONDS) {
                self::dnctl([$entry['type'], 'delete', (string)$entry['n']]);
                unset($retired[$key], $numbers[$key]);
            } else {
                $numbers[$key] = ['n' => $entry['n'], 'type' => $entry['type']];
                if ($entry['type'] === 'queue' && isset($entry['pipe'])) {
                    $keepPipes[$entry['pipe']] = true;
                }
            }
        }
        @mkdir(dirname(self::STATE_FILE), 0750, true);
        @file_put_contents(self::STATE_FILE . '.tmp', json_encode(['numbers' => $numbers, 'objects' => $objects, 'retired' => $retired]));
        @rename(self::STATE_FILE . '.tmp', self::STATE_FILE);

        foreach ($result['anchors'] as $name => $ctx) {
            $file = tempnam('/tmp', 'tsd_');
            if ($file === false || @file_put_contents($file, (string)$ctx['text']) === false) {
                syslog(LOG_ERR, "traffic shaping: {$name} not loaded, unable to write a temporary file");
                continue;
            }
            $output = [];
            exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg("{$anchor}/{$name}"), escapeshellarg($file)), $output, $rc);
            @unlink($file);
            if ($rc != 0) {
                /* the admission rule after the call still decides: the download is not shaped */
                syslog(LOG_ERR, sprintf('traffic shaping: %s not loaded, downloads not shaped: %s', $name, implode(' ', array_slice($output, 0, 3))));
            }
        }
        return $ok;
    }

    /**
     * After the policy anchor loaded: flush the sub-anchors no longer called, remember the loaded ones.
     * @param string $anchor policy anchor
     * @param array $result result()
     */
    public static function loaded(string $anchor, array $result): void
    {
        $before = is_file(self::ANCHORS_FILE) ? (json_decode((string)@file_get_contents(self::ANCHORS_FILE), true) ?: []) : [];
        foreach (array_keys($before) as $name) {
            if (!isset($result['anchors'][$name]) && preg_match('/^tsd_[0-9]+$/', $name)) {
                exec(sprintf('/sbin/pfctl -a %s -F all 2>/dev/null', escapeshellarg("{$anchor}/{$name}")));
            }
        }
        $keep = [];
        foreach ($result['anchors'] as $name => $ctx) {
            unset($ctx['text']);
            $keep[$name] = $ctx;
        }
        @mkdir(dirname(self::ANCHORS_FILE), 0750, true);
        @file_put_contents(self::ANCHORS_FILE . '.tmp', json_encode($keep));
        @rename(self::ANCHORS_FILE . '.tmp', self::ANCHORS_FILE);
    }

    /**
     * @return array pipe|queue => number => true, dummynet pipes live pf states refer to; 'oldest' => age (s) of the
     *               oldest state
     */
    private static function referenced(): array
    {
        $result = ['pipe' => [], 'queue' => [], 'oldest' => 0];
        $output = [];
        exec('/sbin/pfctl -ss -v 2>/dev/null', $output);
        foreach ($output as $line) {
            if (preg_match('/^\s+age (\d+):(\d+):(\d+),/', $line, $m)) {
                $result['oldest'] = max($result['oldest'], (int)$m[1] * 3600 + (int)$m[2] * 60 + (int)$m[3]);
            }
            if (preg_match('/dummynet (pipe|queue) \(?(\d+)(?: (\d+))?\)?/', $line, $m)) {
                $result[$m[1]][(int)$m[2]] = true;
                if (isset($m[3])) {
                    $result[$m[1]][(int)$m[3]] = true;
                }
            }
        }
        return $result;
    }

    /**
     * @param array $obj object
     * @return bool the pipe / queue exists in the kernel (lost after a dummynet reload or reboot)
     */
    private static function exists(array $obj): bool
    {
        $output = [];
        exec(sprintf('%s %s show %d 2>/dev/null', self::DNCTL, $obj['type'] === 'queue' ? 'queue' : 'pipe', (int)$obj['n']), $output, $rc);
        return $rc == 0 && !empty($output);
    }

    /**
     * @param array $args dnctl arguments
     */
    private static function dnctl(array $args): bool
    {
        $output = [];
        exec(self::DNCTL . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1', $output, $rc);
        /* dnctl reports some parameter errors on stderr with exit code 0 */
        if ($rc != 0 || !empty($output)) {
            syslog(LOG_ERR, sprintf('traffic shaping: dnctl %s failed: %s', implode(' ', $args), implode(' ', array_slice($output, 0, 2))));
            return false;
        }
        return true;
    }

    /**
     * @return array the stored dummynet objects (monitor): key => cfg with 'n'
     */
    public static function storedObjects(): array
    {
        $state = is_file(self::STATE_FILE) ? json_decode((string)@file_get_contents(self::STATE_FILE), true) : null;
        return is_array($state) ? ($state['objects'] ?? []) : [];
    }

    /**
     * @return array the retired objects still kept for live sessions (monitor: draining generations): key => entry
     */
    public static function retiredObjects(): array
    {
        $state = is_file(self::STATE_FILE) ? json_decode((string)@file_get_contents(self::STATE_FILE), true) : null;
        return is_array($state) ? ($state['retired'] ?? []) : [];
    }
    /**
     * @see egressRulesDo(), a failure disables shaping for this compile (never the policies)
     */
    public static function egressRules()
    {
        try {
            return self::egressRulesDo();
        } catch (\Throwable $e) {
            self::fail($e);
            return [];
        }
    }

    /**
     * @see proxyRulesDo(), a failure disables shaping for this compile (never the policies)
     */
    public static function proxyRules(array $dstintfs, bool $ipv6)
    {
        try {
            return self::proxyRulesDo($dstintfs, $ipv6);
        } catch (\Throwable $e) {
            self::fail($e);
            return [];
        }
    }

    /**
     * @see admissionCallDo(), a failure disables shaping for this compile (never the policies)
     */
    public static function admissionCall(array $fwDstintfs, string $srcintf, string $device, string $family, string $hosts, string $tag)
    {
        try {
            return self::admissionCallDo($fwDstintfs, $srcintf, $device, $family, $hosts, $tag);
        } catch (\Throwable $e) {
            self::fail($e);
            return null;
        }
    }

    /**
     * @param \Throwable $e failure while compiling
     */
    private static function fail(\Throwable $e): void
    {
        syslog(LOG_ERR, 'traffic shaping disabled for this ruleset: ' . $e->getMessage());
        self::$c = null;
    }
}
