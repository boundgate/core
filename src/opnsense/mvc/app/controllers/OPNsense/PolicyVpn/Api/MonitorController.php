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

namespace OPNsense\PolicyVpn\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\PolicyVpn\PolicyVpn;

/**
 * Dashboard > IPsec Monitor (and the dashboard widget): runtime state of the IPsec tunnels from vici
 * (scripts/policy_vpn/tunnelctl.py through configd), bring tunnels or single phase 2 selectors up and down.
 *
 *   list   GET   {running, now, rows: [{uuid, name, enabled, status, remote_gateway, remote_host, interface,
 *                 bytes_in, bytes_out, packets_in, packets_out, established, peer_id, ..., ike_pq, selectors: [{name,
 *                 state, local, remote, local_ts, remote_ts, bytes_in, ..., installed, rekey, proposal, pq}]}]}
 *                 ike_pq / pq: additional key exchanges negotiated (e.g. ["ML_KEM_768"]: post-quantum hybrid)
 *   up     POST  {tunnel, selector}  initiate one selector (empty: every selector of the tunnel)
 *   down   POST  {tunnel, selector}  terminate one selector (empty: the whole tunnel, phase 1 included)
 *   disconnect POST {tunnel, id}     dial-up tunnel: end one connected client (IKE SA unique id)
 * Dial-up tunnels carry "clients": one entry per connected client (user, groups, sign-in method / server from the
 * identity store, virtual addresses, remote address, counters, uptime).
 *
 * Counters are those of the installed IPsec SAs: they restart with every rekey and when a tunnel comes up again.
 * Neither strongSwan nor the kernel can reset them, so there is no "Reset statistics".
 */
class MonitorController extends ApiControllerBase
{
    public static $ospReadActions = ['list'];
    public static $ospWriteActions = ['up', 'down', 'disconnect'];

    /* the monitor is a Dashboard page; bringing tunnels up / down and disconnecting users need VPN Read-Write */
    public static $ospWriteAlso = ['up' => 'vpn', 'down' => 'vpn', 'disconnect' => 'vpn'];

    private const NAME = '/^[A-Za-z0-9][A-Za-z0-9_-]{0,34}$/';

    private const PROTOCOLS = [0 => '', 1 => 'ICMP', 6 => 'TCP', 17 => 'UDP', 47 => 'GRE', 58 => 'ICMPv6', 132 => 'SCTP'];

    private function runtime(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_vpn status')), true);
        return is_array($data) ? $data : ['running' => false, 'tunnels' => []];
    }

    private static function int($value): int
    {
        return is_numeric($value) ? (int)$value : 0;
    }

    /**
     * identity rows of IPsec dial-up users by address (user, groups, method, server)
     */
    private function identities(): array
    {
        $result = [];
        $data = json_decode(trim((string)(new Backend())->configdRun('policyuser identity list')), true);
        foreach ($data['rows'] ?? [] as $row) {
            if (($row['source'] ?? '') === 'ipsec') {
                foreach (array_merge((array)($row['ips'] ?? []), [(string)($row['ip'] ?? '')]) as $ip) {
                    if ($ip !== '') {
                        $result[$ip] = $row;
                    }
                }
            }
        }
        return $result;
    }

    public function listAction()
    {
        $mdl = new PolicyVpn();
        $rt = $this->runtime();
        $ids = null;
        $ifs = PolicyVpn::outgoingInterfaces();
        $rows = [];
        foreach ($mdl->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $name = (string)$tunnel->name;
            $enabled = !empty((string)$tunnel->enabled);
            $state = $rt['tunnels'][$name] ?? [];
            $selectors = [];
            $up = 0;
            $totals = ['bytes_in' => 0, 'bytes_out' => 0, 'packets_in' => 0, 'packets_out' => 0];
            foreach ($mdl->selectorsOf($uuid) as $sid => $sel) {
                $cs = $state['children'][(string)$sel->name] ?? [];
                $selUp = ($cs['state'] ?? 'down') === 'up';
                $up += $selUp ? 1 : 0;
                foreach ($totals as $key => $value) {
                    $totals[$key] = $value + self::int($cs[$key] ?? 0);
                }
                $protocol = (int)(string)$sel->protocol;
                $selectors[] = [
                    'uuid' => $sid,
                    'name' => (string)$sel->name,
                    'state' => $selUp ? 'up' : (($cs['state'] ?? '') === 'connecting' ? 'connecting' : 'down'),
                    'local' => (string)$sel->local,
                    'remote' => (string)$sel->remote,
                    'protocol' => self::PROTOCOLS[$protocol] ?? (string)$protocol,
                    'local_port' => (int)(string)$sel->local_port,
                    'remote_port' => (int)(string)$sel->remote_port,
                    'auto_negotiate' => (string)$sel->auto_negotiate === '1',
                    'local_ts' => array_values((array)($cs['local_ts'] ?? [])),
                    'remote_ts' => array_values((array)($cs['remote_ts'] ?? [])),
                    'bytes_in' => self::int($cs['bytes_in'] ?? 0),
                    'bytes_out' => self::int($cs['bytes_out'] ?? 0),
                    'packets_in' => self::int($cs['packets_in'] ?? 0),
                    'packets_out' => self::int($cs['packets_out'] ?? 0),
                    'installed' => $selUp ? self::int($cs['installed'] ?? 0) : null,
                    'rekey' => $selUp ? self::int($cs['rekey'] ?? 0) : null,
                    'proposal' => (string)($cs['proposal'] ?? ''),
                    'pq' => $selUp ? array_values(array_map('strval', (array)($cs['pq'] ?? []))) : [],
                    'comments' => (string)$sel->comments,
                ];
            }
            $ike = $state['state'] ?? 'down';
            $dialup = (string)$tunnel->type === 'dialup';
            $clients = [];
            if ($dialup) {
                $ids = $ids ?? $this->identities();
                foreach ($state['clients'] ?? [] as $c) {
                    $vips = array_values((array)($c['vips'] ?? []));
                    $who = null;
                    foreach ($vips as $vip) {
                        $who = $who ?? ($ids[$vip] ?? null);
                    }
                    $clients[] = [
                        'id' => (string)($c['id'] ?? ''),
                        'user' => (string)($who['user'] ?? ($c['user'] ?? '')),
                        'login' => (string)($c['user'] ?? ''),
                        'groups' => array_values((array)($who['groups'] ?? [])),
                        'method' => (string)($who['method'] ?? ''),
                        'server' => (string)($who['server'] ?? ''),
                        'state' => (string)($c['state'] ?? 'down'),
                        'remote' => (string)($c['remote'] ?? ''),
                        'remote_id' => (string)($c['remote_id'] ?? ''),
                        'vips' => $vips,
                        'established' => self::int($c['established'] ?? 0),
                        'bytes_in' => self::int($c['bytes_in'] ?? 0),
                        'bytes_out' => self::int($c['bytes_out'] ?? 0),
                        'packets_in' => self::int($c['packets_in'] ?? 0),
                        'packets_out' => self::int($c['packets_out'] ?? 0),
                        'nat' => !empty($c['nat']),
                        'proposal' => (string)($c['proposal'] ?? ''),
                        'pq' => array_values(array_map('strval', (array)($c['pq'] ?? []))),
                    ];
                }
            }
            if (!$enabled) {
                $status = 'disabled';
            } elseif ($dialup) {
                /* dial-up: waiting for clients is its normal state */
                $status = !empty($clients) ? 'up' : 'listening';
            } elseif ($up > 0) {
                $status = $up === count($selectors) ? 'up' : 'partial';
            } else {
                $status = $ike === 'up' ? 'ike' : ($ike === 'connecting' ? 'connecting' : 'down');
            }
            $outgoing = (string)$tunnel->interface;
            $rows[] = array_merge([
                'uuid' => $uuid,
                'name' => $name,
                'enabled' => $enabled ? '1' : '0',
                'comments' => (string)$tunnel->comments,
                'type' => (string)$tunnel->type,
                'template' => (string)$tunnel->template,
                'family' => (string)$tunnel->family,
                'remote_gateway' => (string)$tunnel->type === 'static' ? (string)$tunnel->remote_gateway
                    : ($dialup ? gettext('Dialup user') : (string)$tunnel->remote_fqdn),
                'remote_host' => $dialup ? '' : (string)($state['remote'] ?? ''),
                'dialup' => $dialup,
                'clients' => $clients,
                'user_group' => (string)$tunnel->user_group,
                'local_host' => (string)($state['local'] ?? ''),
                'interface' => $outgoing,
                'interface_descr' => $ifs[$outgoing]['descr'] ?? $outgoing,
                'ifkey' => (string)$tunnel->ifkey,
                'device' => (string)$tunnel->reqid !== '' ? PolicyVpn::DEVICE_PREFIX . (string)$tunnel->reqid : '',
                'ike_version' => (string)$tunnel->ike_version,
                'auth_method' => (string)$tunnel->auth_method,
                'status' => $status,
                'phase1' => $dialup && $enabled && empty($clients) ? 'listening' : ($ike === 'up' ? 'up' : ($ike === 'connecting' ? 'connecting' : 'down')),
                'selectors_up' => $up,
                'established' => $ike === 'up' ? self::int($state['established'] ?? 0) : null,
                'local_id' => (string)($state['local_id'] ?? ''),
                'peer_id' => (string)($state['remote_id'] ?? ''),
                'nat' => !empty($state['nat']),
                'ike_proposal' => (string)($state['proposal'] ?? ''),
                /* additional key exchanges of the IKE SA (ML-KEM: post-quantum hybrid) */
                'ike_pq' => $ike === 'up' ? array_values(array_map('strval', (array)($state['pq'] ?? []))) : [],
            ], $totals, ['selectors' => $dialup && $enabled && empty($clients)
                ? array_map(fn($sel) => array_merge($sel, ['state' => 'listening']), $selectors) : $selectors]);
        }
        return ['rows' => $rows, 'running' => !empty($rt['running']), 'now' => time()];
    }

    /**
     * POST {tunnel, id}: disconnect one client of a dial-up tunnel (its identity rows end at once)
     */
    public function disconnectAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $name = (string)$this->request->getPost('tunnel');
        $id = (string)$this->request->getPost('id');
        $known = false;
        foreach ((new PolicyVpn())->tunnels->tunnel->iterateItems() as $tunnel) {
            $known = $known || ((string)$tunnel->name === $name && (string)$tunnel->type === 'dialup');
        }
        if (!$known || !preg_match(self::NAME, $name) || !ctype_digit($id)) {
            return ['result' => 'failed', 'message' => gettext('Unknown dial-up tunnel or client.')];
        }
        $reply = json_decode(trim((string)(new Backend())->configdpRun('policy_vpn disconnect', [$name, $id], false, 30)), true);
        $this->getLogger('audit')->notice(sprintf('IPsec dial-up %s: client %s disconnected by %s', $name, $id, $this->getUserName()));
        return is_array($reply) ? $reply : ['result' => 'failed'];
    }

    public function upAction()
    {
        return $this->upDown('up');
    }

    public function downAction()
    {
        return $this->upDown('down');
    }

    private function upDown(string $what): array
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $name = (string)$this->request->getPost('tunnel');
        $selector = (string)$this->request->getPost('selector');
        $known = false;
        foreach ((new PolicyVpn())->tunnels->tunnel->iterateItems() as $tunnel) {
            $known = $known || ((string)$tunnel->name === $name && !empty((string)$tunnel->enabled));
        }
        if (!$known || !preg_match(self::NAME, $name) || ($selector !== '' && !preg_match(self::NAME, $selector))) {
            return ['result' => 'failed', 'message' => gettext('Unknown or disabled tunnel.')];
        }
        $reply = json_decode(trim((string)(new Backend())->configdpRun(
            'policy_vpn ' . $what,
            [$name, $selector !== '' ? $selector : '-'],
            false,
            60
        )), true);
        $this->getLogger('audit')->notice(sprintf(
            'IPsec tunnel %s%s brought %s by %s',
            $name,
            $selector !== '' ? ' / ' . $selector : '',
            $what,
            $this->getUserName()
        ));
        return is_array($reply) ? $reply : ['result' => 'failed'];
    }
}
