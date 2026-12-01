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

namespace OPNsense\PolicyDiag\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\PolicyDiag\ApiSupport;
use OPNsense\PolicyDiag\Environment;
use OPNsense\PolicyDiag\RuleLabels;

/**
 * Sessions (pf state table), like the reference firewall's session list.
 *
 *   GET  search?src=&dst=&port=&proto=&interface=&policy=&q=   sessions (both states of a connection merged),
 *                               filtered, at most 5000 rows; rows carry `protected` for the requesting client's own
 *                               sessions to the administrative ports (never ended)
 *   GET  info                   state table counters (pfctl -si)
 *   POST end                    ids[] state ids ("<id>/<creator>"), at most 200
 */
class SessionsController extends ApiControllerBase
{
    const LIMIT = 5000;

    public function searchAction()
    {
        $data = ApiSupport::run('sessions.list', [20000], 60);
        if (($data['status'] ?? '') !== 'ok') {
            return $data;
        }
        $env = new Environment();
        $labels = new RuleLabels();
        $client = (string)$this->request->getClientAddress();
        $adminPorts = ApiSupport::adminPorts();
        $self = [];
        foreach ($env->devices as $ifkey => $device) {
            foreach (['inet', 'inet6'] as $family) {
                foreach ($env->addresses($ifkey, $family) as [$addr]) {
                    $self[strtolower($addr)] = true;
                }
            }
        }
        $f = [];
        foreach (['src', 'dst', 'port', 'proto', 'interface', 'policy', 'q'] as $key) {
            $value = $this->request->get($key);
            $f[$key] = is_string($value) ? mb_substr(trim($value), 0, 128) : '';
        }
        $filterDevice = $f['interface'] !== '' ? ($env->devices[$f['interface']] ?? '-') : '';
        $matchAddr = function (string $filter, ?string $addr): bool {
            if ($filter === '') {
                return true;
            }
            if ($addr === null || $addr === '') {
                return false;
            }
            if (\OPNsense\Firewall\Util::isSubnet($filter)) {
                return \OPNsense\Firewall\Util::isIPInCIDR($addr, $filter);
            }
            return stripos($addr, $filter) === 0;
        };
        $described = [];
        $rows = [];
        $total = 0;
        foreach ($data['rows'] as $i => $r) {
            if (!$matchAddr($f['src'], $r['src'] ?? null) && !$matchAddr($f['src'], $r['nat'] ?? null)) {
                continue;
            }
            if (!$matchAddr($f['dst'], $r['dst'] ?? null) && !$matchAddr($f['dst'], $r['dnat'] ?? null)) {
                continue;
            }
            if ($f['port'] !== '' && !in_array($f['port'], [(string)$r['sport'], (string)$r['dport'], (string)($r['dnat_port'] ?? '')], true)) {
                continue;
            }
            if ($f['proto'] !== '' && strcasecmp($f['proto'], (string)$r['proto']) !== 0) {
                continue;
            }
            if ($filterDevice !== '' && $r['in_if'] !== $filterDevice && $r['out_if'] !== $filterDevice) {
                continue;
            }
            $label = (string)($r['label'] ?? '');
            $uuid = str_starts_with($label, 'admit:') ? substr($label, 6) : $label;
            if ($f['policy'] !== '' && $uuid !== $f['policy'] && !in_array($f['policy'], array_map(fn($l) => str_starts_with($l, 'admit:') ? substr($l, 6) : $l, $r['labels'] ?? []), true)) {
                continue;
            }
            if (!isset($described[$label])) {
                $described[$label] = $labels->describe($label);
            }
            $by = $described[$label];
            if ($f['q'] !== '') {
                $hay = implode(' ', [$r['src'], $r['sport'], $r['dst'], $r['dport'], $r['nat'], $r['proto'], $r['state'], $by['text']]);
                if (stripos($hay, $f['q']) === false) {
                    continue;
                }
            }
            $total++;
            if (count($rows) >= self::LIMIT) {
                continue;
            }
            $inIf = $r['in_if'] !== null ? $env->ifkeyOf($r['in_if']) : null;
            $outIf = $r['out_if'] !== null ? $env->ifkeyOf($r['out_if']) : null;
            $own = $client !== '' && (
                ($r['src'] === $client && in_array((string)$r['dport'], $adminPorts, true) && isset($self[strtolower((string)($r['dnat'] ?? $r['dst']))])) ||
                ($r['dst'] === $client && in_array((string)$r['sport'], $adminPorts, true) && isset($self[strtolower((string)$r['src'])]))
            );
            $rows[] = [
                'uuid' => 's' . $i . '_' . substr(md5(implode(',', $r['ids'])), 0, 8),
                'ids' => $r['ids'],
                'proto' => $r['proto'], 'family' => $r['ipproto'] === 'ipv6' ? 'inet6' : 'inet',
                'src' => $r['src'], 'sport' => $r['sport'], 'dst' => $r['dst'], 'dport' => $r['dport'],
                'nat' => $r['nat'], 'nat_port' => $r['nat_port'], 'dnat' => $r['dnat'], 'dnat_port' => $r['dnat_port'],
                'in_if' => $inIf, 'in_label' => $inIf !== null ? $env->label($inIf) : ($r['in_if'] ?? ''),
                'out_if' => $outIf, 'out_label' => $outIf !== null ? $env->label($outIf) :
                    (preg_match('/^(127\.|::1$)/', (string)($r['dnat'] ?? '')) ? gettext('firewall (proxy)') : ($r['out_if'] ?? '')),
                'gateway' => $r['gateway'], 'state' => $r['state'], 'age' => $r['age'], 'expires' => $r['expires'],
                'bytes' => array_sum($r['bytes'] ?? [0, 0]), 'bytes_in' => $r['bytes'][1] ?? 0, 'bytes_out' => $r['bytes'][0] ?? 0,
                'packets' => array_sum($r['pkts'] ?? [0, 0]),
                'label' => $label, 'policy' => $by['text'], 'policy_kind' => $by['kind'], 'policy_uuid' => $by['uuid'], 'policy_link' => $by['link'],
                'protected' => $own,
            ];
        }
        return ['status' => 'ok', 'rows' => $rows, 'total' => $total, 'all' => $data['total'] ?? 0,
            'truncated' => $total > count($rows) || !empty($data['truncated']), 'client' => $client];
    }

    public function infoAction()
    {
        return ApiSupport::run('sessions.info');
    }

    public function endAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => gettext('Invalid request method')];
        }
        $ids = $this->request->getPost('ids');
        $ids = is_array($ids) ? array_values(array_unique(array_filter($ids, fn($v) => is_string($v) && preg_match('/^[0-9a-f]{16}\/[0-9a-f]{8}$/', $v)))) : [];
        if (empty($ids)) {
            return ['status' => 'error', 'message' => gettext('Select the sessions to end.')];
        } elseif (count($ids) > 200) {
            return ['status' => 'error', 'message' => gettext('Select at most 100 sessions at a time.')];
        }
        $client = (string)$this->request->getClientAddress();
        return ApiSupport::run('sessions.kill', [filter_var($client, FILTER_VALIDATE_IP) ? $client : '', implode(',', ApiSupport::adminPorts()), implode(',', $ids)]);
    }
}
