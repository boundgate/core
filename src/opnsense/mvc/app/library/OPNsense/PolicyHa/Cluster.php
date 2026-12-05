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

namespace OPNsense\PolicyHa;

use OPNsense\Core\Config;

/**
 * High Availability cluster helpers shared by the page, the legacy hooks (plugins.inc.d/policy_ha.inc, patched
 * interfaces.inc) and the scripts (scripts/policy_ha). Design: boundgate/docs-internal/ha-design.md.
 *
 *  - every shared address of a member is a CARP address (vhid = group ID, virtual MAC 00:00:5e:00:01:<group>),
 *    there are no per-member interface addresses; priority p maps to advskew 255 - p (0..254, lower wins)
 *  - the heartbeat is one lagg "hb0" of the heartbeat ports, IPv6 link-local only; it carries the discovery vhid,
 *    pfsync (ff12::f0), the cluster sshd (port 703) and the join account
 *  - secrets: the HA password is turned into a 256 bit key with PBKDF2-HMAC-SHA256 (salt: group ID); the CARP pass
 *    and the join account password are HMACs of that key
 *
 * @package OPNsense\PolicyHa
 */
class Cluster
{
    public const HB_DEV = 'hb0';
    public const SSH_PORT = 703;
    public const STATE_DIR = '/var/db/policyha';
    public const KEY_DIR = '/conf/policyha';
    public const RUN_DIR = '/var/run/policyha';
    public const PFSYNC_PEER = 'ff12::f0';
    /* configuration sections of one member only: kept when a configuration arrives from the primary */
    public const LOCAL_SECTIONS = ['system/hostname', 'OPNsense/PolicyHaLocal'];
    /* PBKDF2 rounds for the HA password (OWASP 2023 recommendation for PBKDF2-HMAC-SHA256) */
    private const ROUNDS = 600000;

    private static function cfg()
    {
        return Config::getInstance()->object();
    }

    /** @return array cluster settings as plain values (empty mode = standalone) */
    public static function settings(): array
    {
        $g = self::cfg()->OPNsense->PolicyHa->general ?? null;
        $local = self::cfg()->OPNsense->PolicyHaLocal ?? null;
        $mode = $g !== null ? (string)$g->mode : '';
        return [
            'mode' => $mode === '' ? 'standalone' : $mode,
            'group_id' => $g !== null && (string)$g->group_id !== '' ? (int)(string)$g->group_id : 1,
            'group_name' => $g !== null ? (string)$g->group_name : '',
            'secret' => $g !== null ? (string)$g->secret : '',
            'override' => $g !== null && (string)$g->override === '1',
            'session_sync' => $g === null || (string)$g->session_sync !== '0',
            'hb_ports' => $g !== null ? array_values(array_filter(explode(',', (string)$g->hb_ports))) : [],
            'hb_bundle' => $g !== null && (string)$g->hb_bundle !== '' ? (string)$g->hb_bundle : 'direct',
            'monitored' => $g !== null ? array_values(array_filter(explode(',', (string)$g->monitored))) : [],
            'priority' => $local !== null && (string)$local->priority !== '' ? (int)(string)$local->priority : 128,
            'mgmt_interface' => $local !== null ? (string)$local->mgmt_interface : '',
            'linkmon_targets' => $g !== null ? array_values(array_filter(explode(',', (string)$g->linkmon_targets))) : [],
            'linkmon_threshold' => $g !== null && (string)$g->linkmon_threshold !== '' ? (int)(string)$g->linkmon_threshold : 3,
            'linkmon_flip' => $g !== null && (string)$g->linkmon_flip !== '' ? (int)(string)$g->linkmon_flip : 60,
        ];
    }

    public static function enabled(): bool
    {
        $s = self::settings();
        return $s['mode'] !== 'standalone' && $s['secret'] !== '' && !empty($s['hb_ports']);
    }

    /** 600 000 rounds take about half a second: only on save */
    public static function deriveSecret(string $password, int $groupId): string
    {
        return hash_pbkdf2('sha256', $password, 'boundgate-ha/group/' . $groupId, self::ROUNDS, 64);
    }

    /** CARP pass (carp(4) accepts up to 20 characters) */
    public static function carpKey(?string $secret = null): string
    {
        return substr(hash_hmac('sha256', 'carp', hex2bin($secret ?? self::settings()['secret'])), 0, 20);
    }

    /** password of the join account on the heartbeat sshd */
    public static function joinSecret(?string $secret = null): string
    {
        return substr(hash_hmac('sha256', 'join', hex2bin($secret ?? self::settings()['secret'])), 0, 32);
    }

    public static function advskew(?int $priority = null): int
    {
        $p = $priority ?? self::settings()['priority'];
        return max(0, min(254, 255 - $p));
    }

    /**
     * CARP parameters of a shared address of an assigned interface, null when the interface is not clustered
     * (standalone, heartbeat port, dynamic address).
     * @return array|null [vhid, advskew, pass]
     */
    public static function carpFor(string $ifkey): ?array
    {
        /*
         * a unit that has not joined a cluster yet keeps its addresses as plain addresses: as CARP addresses of
         * the same group with another address list they would fight the cluster for the virtual MAC (ha-design 3.3)
         */
        if (!self::enabled() || !is_file(self::STATE_DIR . '/joined')) {
            return null;
        }
        $s = self::settings();
        $ifnode = self::cfg()->interfaces->$ifkey ?? null;
        if ($ifnode === null || in_array((string)$ifnode->if, $s['hb_ports'], true) || $ifkey === $s['mgmt_interface']) {
            return null;
        }
        return [$s['group_id'], self::advskew(), self::carpKey()];
    }

    /** role of this unit as recorded by the failover hook: primary, secondary, init, standalone */
    public static function role(): string
    {
        if (!self::enabled()) {
            return 'standalone';
        }
        $role = trim((string)@file_get_contents(self::RUN_DIR . '/role'));
        return $role !== '' ? $role : 'init';
    }

    /** a secondary takes its configuration from the primary: its pages are read only (PolicyAdmin\Access) */
    public static function isSecondary(): bool
    {
        return self::role() === 'secondary';
    }

    /** host name of the primary as seen by the daemon ('' when unknown) */
    public static function primaryName(): string
    {
        $data = json_decode((string)@file_get_contents(self::RUN_DIR . '/members.json'), true) ?: [];
        foreach ($data['members'] ?? [] as $m) {
            if (($m['role'] ?? '') === 'primary') {
                return (string)$m['hostname'];
            }
        }
        return '';
    }

    /** flags for the page layout (window.OSPolicyCluster): interface editors call the address "cluster address" */
    public static function client(): ?array
    {
        if (!self::enabled()) {
            return null;
        }
        return ['enabled' => true, 'role' => self::role(), 'primary' => self::primaryName(),
            'mgmt' => self::settings()['mgmt_interface']];
    }

    /**
     * Kea DHCPv4 high availability record of the cluster (hot-standby over the heartbeat link-local addresses,
     * dedicated HTTP listener of kea-dhcp4 on port 8001). Roles: the unit with the highest priority is "primary",
     * the next "standby", further members "backup"; the failover hook moves the serving role to the cluster primary
     * (ha-maintenance-start, scripts/policy_ha/hacontrol.py). null when not clustered or no member is known yet.
     */
    public static function keaHaRecord(): ?array
    {
        if (!self::enabled()) {
            return null;
        }
        $units = [];
        $self = json_decode((string)@file_get_contents(self::STATE_DIR . '/identity.json'), true) ?: [];
        if (empty($self['ll'])) {
            return null;
        }
        $units[] = ['name' => explode('.', $self['hostname'])[0], 'll' => $self['ll'], 'priority' => self::settings()['priority'],
            'hostid' => $self['hostid'] ?? ''];
        $members = json_decode((string)@file_get_contents(self::STATE_DIR . '/members.json'), true) ?: [];
        foreach ($members as $m) {
            if (!empty($m['ll']) && !empty($m['hostname'])) {
                $units[] = ['name' => explode('.', $m['hostname'])[0], 'll' => $m['ll'], 'priority' => (int)($m['priority'] ?? 0),
                    'hostid' => $m['hostid'] ?? ''];
            }
        }
        if (count($units) < 2) {
            return null;
        }
        usort($units, fn($a, $b) => [$b['priority'], $a['hostid']] <=> [$a['priority'], $b['hostid']]);
        $peers = [];
        foreach ($units as $i => $u) {
            $peers[] = ['name' => $u['name'], 'url' => sprintf('http://[%s%%%s]:8001/', $u['ll'], self::HB_DEV),
                'role' => $i === 0 ? 'primary' : ($i === 1 ? 'standby' : 'backup'), 'auto-failover' => $i < 2];
        }
        return [
            'library' => '/usr/local/lib/kea/hooks/libdhcp_ha.so',
            'parameters' => ['high-availability' => [[
                'this-server-name' => explode('.', $self['hostname'])[0],
                'mode' => 'hot-standby',
                'heartbeat-delay' => 1000,
                'max-response-delay' => 3000,
                'max-ack-delay' => 1000,
                'max-unacked-clients' => 0,
                'sync-timeout' => 60000,
                'multi-threading' => ['enable-multi-threading' => true, 'http-dedicated-listener' => true,
                    'http-listener-threads' => 1, 'http-client-threads' => 1],
                'peers' => $peers,
            ]]],
        ];
    }

    /** device names of the monitored interfaces */
    public static function monitoredDevices(): array
    {
        $out = [];
        foreach (self::settings()['monitored'] as $ifkey) {
            $dev = (string)(self::cfg()->interfaces->$ifkey->if ?? '');
            if ($dev !== '') {
                $out[$ifkey] = $dev;
            }
        }
        return $out;
    }
}
