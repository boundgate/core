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

namespace OPNsense\PolicyShaper\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyShaper\PolicyShaper;

/**
 * One-time import of the stock shaper (Firewall > Shaper, ipfw + dummynet pipes / queues / rules) into Traffic Shaping.
 *
 *   GET  preview   what would be created, which stock items get disabled, what can not be converted
 *   POST run       create the objects, disable (not delete) the converted stock rules and their pipes / queues,
 *                  reload the stock shaper rules and the firewall policies
 *
 * Mapping (stock rule on interface X, direction in / out / both):
 *   rule -> pipe, mask none      shared shaper (one per pipe: every rule using it shares the bandwidth, like the pipe)
 *                                + shaping policy, outgoing interface X: out = forward, in = reverse, both = both
 *   rule -> pipe, mask src / dst per-IP shaper + shaping policy
 *   rule -> queue                class based profile per pipe (one class per queue, guaranteed % from the weights),
 *                                assigned to X as egress (out) / ingress (in) profile, the interface's estimated
 *                                bandwidth set to the pipe bandwidth, shaping policy assigning the queue's class
 * Not converted (listed): port / DSCP / packet length conditions, protocols other than "ip", delay / loss, codel / pie.
 * The stock shaper also limited the firewall's own traffic on X; the policies shape forwarded traffic only.
 */
class ImportController extends ApiControllerBase
{
    const UNITS = ['bit' => 0.001, 'Kbit' => 1, 'Mbit' => 1000, 'Gbit' => 1000000];

    public function previewAction()
    {
        return $this->plan();
    }

    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error'];
        }
        $plan = $this->plan();
        if (empty($plan['policies'])) {
            return ['status' => 'nothing', 'plan' => $plan];
        }
        $mdl = new PolicyShaper();
        $stock = new \OPNsense\TrafficShaper\TrafficShaper();
        $ids = [];
        foreach ($plan['shapers'] as $key => $s) {
            $node = $s['type'] === 'shared' ? $mdl->shapers->shaper->Add() : $mdl->per_ip_shapers->shaper->Add();
            $node->name = $this->uniqueName($mdl, $s['type'] === 'shared' ? 'shapers' : 'per_ip_shapers', $s['name']);
            $node->bandwidth_unit = $s['unit'];
            if ($s['type'] === 'shared') {
                $node->maximum_bandwidth = (string)$s['value'];
            } else {
                $node->max_bandwidth = (string)$s['value'];
            }
            $node->comments = $s['comments'];
            $ids[$key] = $node->getAttribute('uuid');
        }
        foreach ($plan['classes'] as $class) {
            $node = $mdl->classes->class->Add();
            $node->class_id = (string)$class['class_id'];
            $node->name = $class['name'];
        }
        foreach ($plan['profiles'] as $key => $p) {
            $node = $mdl->profiles->profile->Add();
            $node->name = $this->uniqueName($mdl, 'profiles', $p['name']);
            $node->default_class = (string)$p['default_class'];
            $node->entries = json_encode($p['entries']);
            $node->comments = $p['comments'];
            $ids[$key] = $node->getAttribute('uuid');
        }
        /* relation fields validate against the stored configuration: the referenced objects are saved first */
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        $mdl = new PolicyShaper();
        foreach ($plan['interfaces'] as $ifkey => $assign) {
            $node = null;
            foreach ($mdl->interfaces->interface->iterateItems() as $intf) {
                if ((string)$intf->ifkey === $ifkey) {
                    $node = $intf;
                }
            }
            if ($node === null) {
                $node = $mdl->interfaces->interface->Add();
                $node->ifkey = $ifkey;
            }
            foreach (['egress', 'ingress'] as $dir) {
                if (!empty($assign[$dir])) {
                    $node->{$dir . '_profile'} = $ids[$assign[$dir]];
                }
            }
        }
        $max = 0;
        foreach ($mdl->policies->policy->iterateItems() as $node) {
            $max = max($max, (int)(string)$node->sequence);
        }
        foreach ($plan['policies'] as $p) {
            $node = $mdl->policies->policy->Add();
            $node->sequence = (string)(++$max);
            $node->enabled = '1';
            $node->name = $this->uniqueName($mdl, 'policies', $p['name']);
            $node->dstintf = $p['dstintf'];
            $node->srcintf = $p['srcintf'];
            $node->source = $p['source'];
            $node->source_not = $p['source_not'];
            $node->destination = $p['destination'];
            $node->destination_not = $p['destination_not'];
            $node->traffic_shaper = $p['forward'] !== null ? $ids[$p['forward']] : '';
            $node->traffic_shaper_reverse = $p['reverse'] !== null ? $ids[$p['reverse']] : '';
            $node->per_ip_shaper = $p['per_ip'] !== null ? $ids[$p['per_ip']] : '';
            $node->class_id = (string)$p['class_id'];
            $node->comments = $p['comments'];
        }
        /* built from validated stock objects; relation fields cache their options per request (the objects saved
           above are not visible to them yet), so the model is stored without a second validation pass */
        /* estimated bandwidth of the interfaces with a profile (size of the profile's pipe) */
        if (!empty($plan['bandwidth'])) {
            $meta = new \OPNsense\PolicyNet\InterfaceMeta();
            foreach ($plan['bandwidth'] as $ifkey => $bw) {
                $node = null;
                foreach ($meta->interface->iterateItems() as $n) {
                    if ((string)$n->ifkey === $ifkey) {
                        $node = $n;
                    }
                }
                if ($node === null) {
                    $node = $meta->interface->Add();
                    $node->ifkey = $ifkey;
                }
                foreach (['up' => 'bw_up', 'down' => 'bw_down'] as $k => $field) {
                    if (isset($bw[$k])) {
                        $node->$field = (string)$bw[$k];
                    }
                }
            }
            $meta->serializeToConfig(false, true);
        }
        /* the stock items stay, disabled: both shapers on one interface would queue the same packets twice */
        foreach ($plan['disable']['rules'] as $uuid) {
            $stock->getNodeByReference('rules.rule.' . $uuid)->enabled = '0';
        }
        foreach ($plan['disable']['pipes'] as $uuid) {
            $stock->getNodeByReference('pipes.pipe.' . $uuid)->enabled = '0';
        }
        foreach ($plan['disable']['queues'] as $uuid) {
            $stock->getNodeByReference('queues.queue.' . $uuid)->enabled = '0';
        }
        $mdl->serializeToConfig(false, true);
        $stock->serializeToConfig(false, true);
        Config::getInstance()->save();
        /* firewall policies first (the new pipes take over), then the stock rules go (their pipes are left untouched) */
        $applied = \OPNsense\Policy\AutoApply::filter(false);
        $backend = new Backend();
        $backend->configdRun('template reload OPNsense/IPFW');
        $backend->configdRun('template reload OPNsense/Shaper');
        $backend->configdRun('ipfw reload');
        return ['status' => 'ok', 'applied' => $applied, 'plan' => $plan];
    }

    /**
     * @return array import plan (see class description)
     */
    private function plan(): array
    {
        $stock = new \OPNsense\TrafficShaper\TrafficShaper();
        $pipes = [];
        foreach ($stock->pipes->pipe->iterateItems() as $uuid => $pipe) {
            $pipes[$uuid] = $pipe;
        }
        $queues = [];
        foreach ($stock->queues->queue->iterateItems() as $uuid => $queue) {
            $queues[$uuid] = $queue;
        }
        $existingClasses = (new PolicyShaper())->classNames();
        $plan = ['shapers' => [], 'classes' => [], 'profiles' => [], 'interfaces' => [], 'bandwidth' => [], 'policies' => [],
            'disable' => ['rules' => [], 'pipes' => [], 'queues' => []], 'notes' => [], 'create' => []];
        $classOf = [];
        $nextClass = 10;
        $usedPipes = [];
        $keptPipes = [];
        $rules = iterator_to_array($stock->rules->rule->iterateItems());
        uasort($rules, fn($a, $b) => (int)(string)$a->sequence <=> (int)(string)$b->sequence);
        foreach ($rules as $uuid => $rule) {
            $label = sprintf('rule %s%s', (string)$rule->sequence, (string)$rule->description !== '' ? ' (' . (string)$rule->description . ')' : '');
            if (empty((string)$rule->enabled)) {
                continue;
            }
            $target = (string)$rule->target;
            $queue = $queues[$target] ?? null;
            $pipeUuid = $queue !== null ? (string)$queue->pipe : $target;
            $pipe = $pipes[$pipeUuid] ?? null;
            $skip = [];
            if ($pipe === null || empty((string)$pipe->enabled) || ($queue !== null && empty((string)$queue->enabled))) {
                $skip[] = gettext('its pipe / queue is missing or disabled');
            }
            if ((string)$rule->proto !== 'ip') {
                $skip[] = sprintf(gettext('protocol %s'), (string)$rule->proto);
            }
            foreach (['src_port', 'dst_port'] as $f) {
                if (!in_array((string)$rule->$f, ['', 'any'], true)) {
                    $skip[] = gettext('port condition');
                }
            }
            if ((string)$rule->dscp !== '' || (string)$rule->iplen !== '') {
                $skip[] = gettext('DSCP / packet length condition');
            }
            if (!empty($skip)) {
                $plan['notes'][] = sprintf(gettext('Legacy %s not converted (%s), it stays as it is.'), $label, implode(', ', array_unique($skip)));
                if ($pipe !== null) {
                    $keptPipes[$pipeUuid] = true;
                }
                if ($queue !== null) {
                    $keptPipes['q:' . $target] = true;
                }
                continue;
            }
            $unit = (string)$pipe->bandwidthMetric;
            $kbps = (int)round((int)(string)$pipe->bandwidth * (self::UNITS[$unit] ?? 1));
            [$unitOut, $value] = $kbps % 1000000 === 0 && $kbps > 0 ? ['gbps', $kbps / 1000000]
                : ($kbps % 1000 === 0 && $kbps > 0 ? ['mbps', $kbps / 1000] : ['kbps', max(1, $kbps)]);
            $pipeName = (string)$pipe->description !== '' ? (string)$pipe->description : 'Pipe ' . (string)$pipe->number;
            foreach (['delay' => gettext('delay'), 'codel_enable' => 'CoDel', 'pie_enable' => 'PIE'] as $f => $what) {
                if (!empty((string)$pipe->$f)) {
                    $plan['notes'][] = sprintf(gettext('%s of pipe %s is not converted.'), $what, $pipeName);
                }
            }
            $dir = (string)$rule->direction;
            $policy = [
                'name' => 'Imported ' . $pipeName . ' ' . (string)$rule->interface,
                'dstintf' => (string)$rule->interface,
                'srcintf' => (string)$rule->interface2,
                'source' => (string)$rule->source !== '' ? (string)$rule->source : 'any',
                'source_not' => (string)$rule->source_not,
                'destination' => (string)$rule->destination !== '' ? (string)$rule->destination : 'any',
                'destination_not' => (string)$rule->destination_not,
                'forward' => null, 'reverse' => null, 'per_ip' => null, 'class_id' => 0,
                /* the stock rule's own description, no import marker */
                'comments' => (string)$rule->description,
                'direction' => $dir === '' ? 'both' : $dir,
            ];
            if ($queue === null) {
                $mask = (string)$pipe->mask;
                if ($mask === 'none' || $mask === '') {
                    $key = 'shaper:' . $pipeUuid;
                    $plan['shapers'][$key] = ['type' => 'shared', 'name' => $pipeName, 'unit' => $unitOut, 'value' => $value,
                        'comments' => ''];
                    $policy['forward'] = $dir !== 'in' ? $key : null;
                    $policy['reverse'] = $dir !== 'out' ? $key : null;
                } else {
                    $key = 'perip:' . $pipeUuid;
                    $plan['shapers'][$key] = ['type' => 'per_ip', 'name' => $pipeName, 'unit' => $unitOut, 'value' => $value,
                        'comments' => ''];
                    $policy['per_ip'] = $key;
                }
            } else {
                /* one profile per pipe, a class per queue */
                $key = 'profile:' . $pipeUuid;
                if (!isset($plan['profiles'][$key])) {
                    $plan['profiles'][$key] = ['name' => $pipeName, 'entries' => [], 'default_class' => 0, 'weights' => [],
                        'comments' => ''];
                }
                if (!isset($classOf[$target])) {
                    while (isset($existingClasses[$nextClass])) {
                        $nextClass++;
                    }
                    $classOf[$target] = $nextClass++;
                    $plan['classes'][] = ['class_id' => $classOf[$target],
                        'name' => (string)$queue->description !== '' ? (string)$queue->description : 'Queue ' . (string)$queue->number];
                    $plan['profiles'][$key]['weights'][$classOf[$target]] = max(1, (int)(string)$queue->weight);
                }
                $policy['class_id'] = $classOf[$target];
                $ifkey = (string)$rule->interface;
                foreach ($dir === '' ? ['out', 'in'] : [$dir] as $d) {
                    $plan['interfaces'][$ifkey][$d === 'out' ? 'egress' : 'ingress'] = $key;
                    $plan['bandwidth'][$ifkey][$d === 'out' ? 'up' : 'down'] = $kbps;
                }
                $plan['disable']['queues'][$target] = $target;
                $plan['notes'][] = sprintf(gettext('Profile %s: sessions out %s that no imported policy classifies use the default class (with the legacy shaper they were not limited).'), $pipeName, $ifkey);
            }
            $plan['policies'][] = $policy;
            $plan['disable']['rules'][] = $uuid;
            $usedPipes[$pipeUuid] = true;
        }
        foreach ($plan['profiles'] as $key => &$profile) {
            $sum = array_sum($profile['weights']);
            foreach ($profile['weights'] as $class => $weight) {
                $profile['entries'][] = ['class_id' => $class, 'priority' => 'high',
                    'guaranteed' => max(1, (int)floor($weight * 100 / max(1, $sum))), 'maximum' => 100];
            }
            $profile['default_class'] = $profile['entries'][0]['class_id'] ?? 0;
            unset($profile['weights']);
        }
        unset($profile);
        foreach (array_keys($usedPipes) as $uuid) {
            if (!isset($keptPipes[$uuid])) {
                $plan['disable']['pipes'][] = $uuid;
            }
        }
        $plan['disable']['queues'] = array_values(array_filter($plan['disable']['queues'], fn($q) => !isset($keptPipes['q:' . $q])));
        if (!empty($plan['policies'])) {
            $plan['notes'][] = gettext('The legacy shaper also limited the traffic of the firewall itself on these interfaces (management, updates); traffic shaping policies apply to traffic passing the firewall.');
        }
        /* human readable summary */
        foreach ($plan['shapers'] as $s) {
            $plan['create'][] = ['kind' => $s['type'] === 'shared' ? gettext('Shared shaper') : gettext('Per-IP shaper'),
                'name' => $s['name'], 'detail' => $s['value'] . ' ' . ['kbps' => 'kbps', 'mbps' => 'Mbps', 'gbps' => 'Gbps'][$s['unit']]];
        }
        foreach ($plan['classes'] as $c) {
            $plan['create'][] = ['kind' => gettext('Shaping class'), 'name' => $c['class_id'] . ' ' . $c['name'], 'detail' => ''];
        }
        foreach ($plan['profiles'] as $p) {
            $plan['create'][] = ['kind' => gettext('Traffic shaping profile'), 'name' => $p['name'],
                'detail' => implode(', ', array_map(fn($e) => $e['class_id'] . ': ' . $e['guaranteed'] . '%', $p['entries']))];
        }
        foreach ($plan['bandwidth'] as $ifkey => $bw) {
            $plan['create'][] = ['kind' => gettext('Interface bandwidth'), 'name' => $ifkey,
                'detail' => implode(', ', array_map(fn($k) => $k . ' ' . $bw[$k] . ' kbps', array_keys($bw)))];
        }
        foreach ($plan['policies'] as $p) {
            $plan['create'][] = ['kind' => gettext('Traffic shaping policy'), 'name' => $p['name'],
                'detail' => sprintf('%s -> %s, %s', $p['source'], $p['dstintf'], $p['direction'])];
        }
        $plan['disable_summary'] = [];
        foreach ($plan['disable']['rules'] as $uuid) {
            $plan['disable_summary'][] = gettext('Legacy rule') . ' ' . (string)$rules[$uuid]->sequence . ' (' . (string)$rules[$uuid]->interface . ')';
        }
        foreach ($plan['disable']['pipes'] as $uuid) {
            $plan['disable_summary'][] = gettext('Legacy pipe') . ' ' . (string)$pipes[$uuid]->number;
        }
        foreach ($plan['disable']['queues'] as $uuid) {
            $plan['disable_summary'][] = gettext('Legacy queue') . ' ' . (string)$queues[$uuid]->number;
        }
        return $plan;
    }

    private function uniqueName(PolicyShaper $mdl, string $path, string $name): string
    {
        $name = substr(preg_replace('/[,\r\n<>"\']/', ' ', $name), 0, 35);
        $items = $path === 'policies' ? $mdl->policies->policy : ($path === 'profiles' ? $mdl->profiles->profile : $mdl->$path->shaper);
        $taken = [];
        foreach ($items->iterateItems() as $node) {
            $taken[(string)$node->name] = true;
        }
        $candidate = $name;
        for ($i = 2; isset($taken[$candidate]); $i++) {
            $candidate = substr($name, 0, 30) . ' ' . $i;
        }
        return $candidate;
    }
}
