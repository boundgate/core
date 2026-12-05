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

/**
 * Runtime side of the cluster (root only: scripts/policy_ha): heartbeat bundle, discovery group, cluster sshd and
 * accounts, demotion bookkeeping, CARP states. The daemon (scripts/policy_ha/hacontrol.py) does discovery, join,
 * configuration push and the pfsync watchdog.
 * @package OPNsense\PolicyHa
 */
class Runtime
{
    /* ULA prefix of the discovery group's placeholder address on the heartbeat ("bgate"), one /128 per group */
    private const DISCOVERY_PREFIX = 'fd62:6761:7465';
    private const DEMOTION_FILE = Cluster::RUN_DIR . '/demotion.json';
    public const SSHD_CONFIG = '/usr/local/etc/ssh/sshd_policyha_config';
    public const SSHD_PID = '/var/run/sshd_policyha.pid';
    public const DAEMON_PID = '/var/run/policy_ha.pid';
    /* the daemon process itself (DAEMON_PID is its supervisor, daemon(8) does not pass SIGHUP on) */
    public const CHILD_PID = '/var/run/policy_ha.child.pid';
    public const HA_USER = 'boundgate-ha';
    public const HA_UID = 703;
    public const JOIN_USER = 'boundgate-join';
    public const JOIN_UID = 704;
    public const SCRIPTS = '/usr/local/opnsense/scripts/policy_ha';

    public static function log(string $msg, int $prio = LOG_NOTICE): void
    {
        openlog('policy_ha', LOG_ODELAY, LOG_LOCAL4);
        syslog($prio, $msg);
    }

    private static function run(string $cmd, array $args = []): array
    {
        $line = vsprintf($cmd, array_map('escapeshellarg', $args));
        $out = [];
        exec($line . ' 2>&1', $out, $rc);
        return [$rc, implode("\n", $out)];
    }

    public static function discoveryAddress(int $group): string
    {
        return sprintf('%s:%x::1', self::DISCOVERY_PREFIX, $group);
    }

    /* ------------------------------------------------------------------------------------------------------- */
    /* demotion: one signed sysctl, our components are kept in a file and applied as differences                  */
    /* ------------------------------------------------------------------------------------------------------- */

    /**
     * set our share of net.inet.carp.demotion for one reason
     *   fresh       240 until this unit belongs to a cluster (it never wins against a running cluster)
     *   monitored   240 while a monitored interface is down
     *   sticky      -240 while this unit is primary and override is off (keeps the role after a failover)
     *   maintenance 240 while the admin moved the primary role away
     */
    public static function demote(string $reason, int $value): void
    {
        @mkdir(Cluster::RUN_DIR, 0755, true);
        $fp = fopen(self::DEMOTION_FILE . '.lock', 'c');
        flock($fp, LOCK_EX);
        $cur = is_file(self::DEMOTION_FILE) ? (json_decode(file_get_contents(self::DEMOTION_FILE), true) ?: []) : [];
        $old = (int)($cur[$reason] ?? 0);
        if ($old !== $value) {
            $cur[$reason] = $value;
            file_put_contents(self::DEMOTION_FILE, json_encode($cur));
            self::run('/sbin/sysctl net.inet.carp.demotion=%s', [(string)($value - $old)]);
            self::log(sprintf('demotion %s: %d -> %d', $reason, $old, $value), LOG_INFO);
        }
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    public static function demotions(): array
    {
        return is_file(self::DEMOTION_FILE) ? (json_decode(file_get_contents(self::DEMOTION_FILE), true) ?: []) : [];
    }

    /* ------------------------------------------------------------------------------------------------------- */
    /* CARP states                                                                                              */
    /* ------------------------------------------------------------------------------------------------------- */

    /** @return array [[dev, vhid, state], ...] of the cluster group (vhid = group ID) */
    public static function carpStates(?int $group = null): array
    {
        $group = $group ?? Cluster::settings()['group_id'];
        [, $out] = self::run('/sbin/ifconfig');
        $res = [];
        $dev = null;
        foreach (explode("\n", $out) as $line) {
            if (preg_match('/^([a-z0-9_.]+): flags=/', $line, $m)) {
                $dev = $m[1];
            } elseif ($dev !== null && preg_match('/^\s+carp: (\w+) vhid (\d+) /', $line, $m) && (int)$m[2] === $group) {
                $res[] = [$dev, (int)$m[2], $m[1]];
            }
        }
        return $res;
    }

    /** role of this unit: the state of the discovery group on the heartbeat (all groups follow it, see carpEvent) */
    public static function role(): string
    {
        foreach (self::carpStates() as [$dev, , $state]) {
            if ($dev === Cluster::HB_DEV) {
                return $state === 'MASTER' ? 'primary' : ($state === 'BACKUP' ? 'secondary' : 'init');
            }
        }
        return 'standalone';
    }

    /**
     * failover hook (devd CARP events, etc/devd/policyha.conf). The discovery group on the heartbeat decides the role:
     * it sees every demotion of the peers (monitored interface down, maintenance) and their absence. When it becomes
     * MASTER the whole unit takes over at once (the group of a failed link would wait 3 advertisement intervals); with
     * override off the new primary keeps the role (sticky demotion, cleared when it becomes BACKUP). A data group that
     * becomes MASTER on its own (the primary lost only that segment, or a segment is split) is logged, the rest of the
     * unit stays as it is (like the reference firewall: unmonitored interfaces do not move the cluster).
     */
    public static function carpEvent(string $subsystem, string $type): void
    {
        if (!Cluster::enabled() || !preg_match('/^(\d+)@([a-z0-9_.]+)$/', $subsystem, $m)) {
            return;
        }
        $s = Cluster::settings();
        if ((int)$m[1] !== $s['group_id']) {
            return;
        }
        $dev = $m[2];
        @mkdir(Cluster::RUN_DIR, 0755, true);
        $fp = fopen(Cluster::RUN_DIR . '/carp_event.lock', 'c');
        flock($fp, LOCK_EX);
        if ($dev === Cluster::HB_DEV && $type === 'MASTER') {
            foreach (self::carpStates() as [$d, $vhid, $state]) {
                if ($state === 'BACKUP') {
                    self::run('/sbin/ifconfig %s vhid %s state master', [$d, (string)$vhid]);
                }
            }
            $mon = (self::demotions()['monitored'] ?? 0) + (self::demotions()['linkmon'] ?? 0);
            $joined = is_file(Cluster::STATE_DIR . '/joined');
            self::demote('sticky', !$s['override'] && $mon === 0 && $joined ? -240 : 0);
        } elseif ($dev === Cluster::HB_DEV) {
            self::demote('sticky', 0);
        } elseif ($type === 'MASTER' && self::role() !== 'primary') {
            self::log(sprintf('HA: %s: shared addresses taken over by this secondary (the primary is not seen on that segment)', $dev), LOG_WARNING);
        }
        $role = self::role();
        $last = @file_get_contents(Cluster::RUN_DIR . '/role');
        if ($role !== $last) {
            file_put_contents(Cluster::RUN_DIR . '/role', $role);
            self::log(sprintf('HA: this unit is now %s (%s %s)', $role, $subsystem, $type), LOG_WARNING);
            @touch(Cluster::RUN_DIR . '/push.trigger');
        }
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    /** monitored interfaces: any of them without link demotes the whole unit (and ends the sticky role) */
    public static function checkMonitored(): void
    {
        $down = [];
        foreach (Cluster::monitoredDevices() as $ifkey => $dev) {
            [, $out] = self::run('/sbin/ifconfig %s', [$dev]);
            if (strpos($out, 'status: active') === false) {
                $down[] = $ifkey;
            }
        }
        if (!empty($down)) {
            self::demote('sticky', 0);
            self::demote('monitored', 240);
        } else {
            self::demote('monitored', 0);
        }
        file_put_contents(Cluster::RUN_DIR . '/monitored_down', implode(',', $down));
    }

    /* ------------------------------------------------------------------------------------------------------- */
    /* setup / teardown                                                                                         */
    /* ------------------------------------------------------------------------------------------------------- */

    public static function teardown(): void
    {
        self::stopDaemon();
        if (is_file(self::SSHD_PID)) {
            self::run('/bin/pkill -F %s', [self::SSHD_PID]);
            @unlink(self::SSHD_PID);
        }
        [$rc] = self::run('/sbin/ifconfig %s', [Cluster::HB_DEV]);
        if ($rc === 0) {
            self::run('/sbin/ifconfig %s destroy', [Cluster::HB_DEV]);
        }
        foreach (array_keys(self::demotions()) as $reason) {
            self::demote($reason, 0);
        }
        self::run('/sbin/sysctl net.inet.carp.ifdown_demotion_factor=240');
    }

    public static function stopDaemon(): void
    {
        if (is_file(self::DAEMON_PID)) {
            self::run('/bin/pkill -F %s', [self::DAEMON_PID]);
            @unlink(self::DAEMON_PID);
        }
    }

    private static function ensureAccounts(string $secret): void
    {
        [$rc] = self::run('/usr/sbin/pw groupshow %s', [self::HA_USER]);
        if ($rc !== 0) {
            self::run('/usr/sbin/pw groupadd %s -g %s', [self::HA_USER, (string)self::HA_UID]);
        }
        foreach ([[self::HA_USER, self::HA_UID, Cluster::STATE_DIR], [self::JOIN_USER, self::JOIN_UID, '/nonexistent']] as [$u, $uid, $home]) {
            [$rc] = self::run('/usr/sbin/pw usershow %s', [$u]);
            if ($rc !== 0) {
                self::run('/usr/sbin/pw useradd %s -u %s -g %s -d %s -s /bin/sh -c %s', [
                    $u, (string)$uid, self::HA_USER, $home, 'Boundgate HA cluster'
                ]);
            }
        }
        /* join account: password derived from the HA password, only usable on the heartbeat sshd (Match block) */
        $hash = crypt(Cluster::joinSecret($secret), '$6$' . substr(bin2hex(random_bytes(8)), 0, 16) . '$');
        $p = popen('/usr/sbin/pw usermod ' . escapeshellarg(self::JOIN_USER) . ' -H 0', 'w');
        fwrite($p, $hash . "\n");
        pclose($p);
        /* the HA account has no password (key only) */
        self::run('/usr/sbin/pw usermod %s -h -', [self::HA_USER]);
    }

    private static function ensureDirs(): void
    {
        @mkdir(Cluster::RUN_DIR, 0755, true);
        @mkdir(Cluster::KEY_DIR, 0700, true);
        @mkdir(Cluster::STATE_DIR, 0755, true);
        chmod(Cluster::STATE_DIR, 0755);
        foreach (['incoming' => 0700, 'inbox' => 0733] as $dir => $mode) {
            $path = Cluster::STATE_DIR . '/' . $dir;
            @mkdir($path, $mode, true);
            chmod($path, $mode);
        }
        chown(Cluster::STATE_DIR . '/incoming', self::HA_USER);
        chgrp(Cluster::STATE_DIR . '/incoming', self::HA_USER);
        foreach (['id_ed25519', 'ssh_host_ed25519_key'] as $key) {
            if (!is_file(Cluster::KEY_DIR . '/' . $key)) {
                self::run('/usr/local/bin/ssh-keygen -q -t ed25519 -N "" -C %s -f %s', [
                    'boundgate-ha@' . php_uname('n'), Cluster::KEY_DIR . '/' . $key
                ]);
            }
        }
        /*
         * HA password changed: new cluster key; the previous one stays usable until every member took the new one
         * (the daemon joins all neighbours again with the new password and removes id_ed25519.old afterwards)
         */
        $sig = hash('sha256', Cluster::settings()['secret']);
        $sigFile = Cluster::STATE_DIR . '/secret.sig';
        if (is_file($sigFile) && trim((string)file_get_contents($sigFile)) !== $sig && is_file(Cluster::KEY_DIR . '/id_ed25519')) {
            rename(Cluster::KEY_DIR . '/id_ed25519', Cluster::KEY_DIR . '/id_ed25519.old');
            @unlink(Cluster::KEY_DIR . '/id_ed25519.pub');
            self::run('/usr/local/bin/ssh-keygen -q -t ed25519 -N "" -C %s -f %s', [
                'boundgate-ha@' . php_uname('n'), Cluster::KEY_DIR . '/id_ed25519'
            ]);
            touch(Cluster::STATE_DIR . '/rejoin');
            self::log('HA: HA password changed, new cluster key created; joining the members again', LOG_WARNING);
        }
        file_put_contents($sigFile, $sig);
        if (!is_file(Cluster::STATE_DIR . '/authorized_keys')) {
            touch(Cluster::STATE_DIR . '/authorized_keys');
        }
        chmod(Cluster::STATE_DIR . '/authorized_keys', 0644);
    }

    private static function ensureHeartbeat(array $s): bool
    {
        $hb = Cluster::HB_DEV;
        [$rc] = self::run('/sbin/ifconfig %s', [$hb]);
        if ($rc !== 0) {
            [$rc, $dev] = self::run('/sbin/ifconfig lagg create');
            if ($rc !== 0) {
                self::log('HA: unable to create the heartbeat bundle: ' . $dev, LOG_ERR);
                return false;
            }
            self::run('/sbin/ifconfig %s name %s', [trim($dev), $hb]);
            self::run('/sbin/ifconfig %s description %s', [$hb, 'HA heartbeat']);
        }
        $proto = ['direct' => 'loadbalance', 'lacp' => 'lacp', 'failover' => 'failover'][$s['hb_bundle']] ?? 'loadbalance';
        [, $cur] = self::run('/sbin/ifconfig %s', [$hb]);
        if (!preg_match('/laggproto ' . $proto . '\b/', $cur)) {
            self::run('/sbin/ifconfig %s laggproto %s', [$hb, $proto]);
        }
        preg_match_all('/laggport: (\S+)/', $cur, $m);
        $have = $m[1] ?? [];
        foreach (array_diff($have, $s['hb_ports']) as $port) {
            self::run('/sbin/ifconfig %s -laggport %s', [$hb, $port]);
        }
        foreach ($s['hb_ports'] as $port) {
            if (!in_array($port, $have, true)) {
                self::run('/sbin/ifconfig %s up', [$port]);
                self::run('/sbin/ifconfig %s laggport %s', [$hb, $port]);
            }
        }
        self::run('/sbin/ifconfig %s inet6 -ifdisabled auto_linklocal up', [$hb]);
        /* discovery group: CARP with the pass derived from the HA password, placeholder address */
        $addr = self::discoveryAddress($s['group_id']);
        preg_match_all('/inet6 (' . self::DISCOVERY_PREFIX . ':[0-9a-f:]+) /', $cur, $m);
        foreach ($m[1] ?? [] as $old) {
            if ($old !== $addr) {
                self::run('/sbin/ifconfig %s inet6 %s -alias', [$hb, $old]);
            }
        }
        $sig = hash('sha256', $s['group_id'] . '/' . Cluster::advskew() . '/' . Cluster::carpKey());
        if (strpos($cur, $addr) === false || @file_get_contents(Cluster::RUN_DIR . '/discovery.sig') !== $sig) {
            self::run('/sbin/ifconfig %s vhid %s advbase 1 advskew %s pass %s', [
                $hb, (string)$s['group_id'], (string)Cluster::advskew(), Cluster::carpKey()
            ]);
            if (strpos($cur, $addr) === false) {
                self::run('/sbin/ifconfig %s inet6 %s prefixlen 128 alias vhid %s', [$hb, $addr, (string)$s['group_id']]);
            }
            file_put_contents(Cluster::RUN_DIR . '/discovery.sig', $sig);
        }
        /* pfsync and the cluster sshd need the link-local address after duplicate address detection */
        for ($i = 0; $i < 30; $i++) {
            [, $cur] = self::run('/sbin/ifconfig %s inet6', [$hb]);
            if (preg_match('/inet6 fe80::[0-9a-f:]+%' . $hb . ' prefixlen 64 (?!tentative)/', $cur)) {
                break;
            }
            usleep(200000);
        }
        return true;
    }

    public static function linkLocal(): string
    {
        [, $cur] = self::run('/sbin/ifconfig %s inet6', [Cluster::HB_DEV]);
        return preg_match('/inet6 (fe80::[0-9a-f:]+)%/', $cur, $m) ? $m[1] : '';
    }

    private static function ensureSshd(): void
    {
        $ll = self::linkLocal();
        if ($ll === '') {
            return;
        }
        $scripts = self::SCRIPTS;
        $conf = implode("\n", [
            '# generated by PolicyHa (System > High Availability): cluster sshd on the heartbeat only',
            'Port ' . Cluster::SSH_PORT,
            'ListenAddress ' . $ll . '%' . Cluster::HB_DEV,
            'HostKey ' . Cluster::KEY_DIR . '/ssh_host_ed25519_key',
            'PidFile ' . self::SSHD_PID,
            'PermitRootLogin yes',
            'PubkeyAuthentication yes',
            'PasswordAuthentication no',
            'KbdInteractiveAuthentication no',
            'UsePAM no',
            'AllowGroups ' . self::HA_USER . ' admins wheel',
            'AllowTcpForwarding no',
            'X11Forwarding no',
            'AllowAgentForwarding no',
            'PermitUserEnvironment no',
            'ClientAliveInterval 15',
            'Match User ' . self::JOIN_USER,
            '    PasswordAuthentication yes',
            '    ForceCommand ' . $scripts . '/join.sh',
            '    PermitTTY no',
            'Match User ' . self::HA_USER,
            '    AuthorizedKeysFile ' . Cluster::STATE_DIR . '/authorized_keys',
            '    ForceCommand ' . $scripts . '/dispatch.sh',
            '    PermitTTY no',
            'Match Group admins,wheel',
            '    PasswordAuthentication yes',
            '',
        ]);
        $old = @file_get_contents(self::SSHD_CONFIG);
        $running = is_file(self::SSHD_PID) && self::run('/bin/pgrep -F %s', [self::SSHD_PID])[0] === 0;
        if ($old !== $conf || !$running) {
            file_put_contents(self::SSHD_CONFIG, $conf);
            if ($running) {
                self::run('/bin/pkill -F %s', [self::SSHD_PID]);
                usleep(300000);
            }
            [$rc, $out] = self::run('/usr/local/sbin/sshd -f %s', [self::SSHD_CONFIG]);
            if ($rc !== 0) {
                self::log('HA: cluster sshd did not start: ' . $out, LOG_ERR);
            }
        }
    }

    private static function startDaemon(): void
    {
        if (is_file(self::DAEMON_PID) && self::run('/bin/pgrep -F %s', [self::DAEMON_PID])[0] === 0) {
            /* settings changed: the daemon reloads them on SIGHUP */
            self::run('/bin/pkill -HUP -F %s', [self::CHILD_PID]);
            return;
        }
        self::run('/usr/sbin/daemon -f -r -R 5 -P %s -p %s %s', [self::DAEMON_PID, self::CHILD_PID, self::SCRIPTS . '/hacontrol.py']);
    }

    /** write identity.json (what the join account tells a peer; no secrets) */
    public static function writeIdentity(array $s): void
    {
        $version = trim(shell_exec('/usr/local/sbin/opnsense-version -v core 2>/dev/null') ?? '');
        $id = [
            'hostid' => trim(@file_get_contents('/etc/hostid') ?: ''),
            'hostname' => php_uname('n'),
            'group_id' => $s['group_id'],
            'group_name' => $s['group_name'],
            'mode' => $s['mode'],
            'version' => $version,
            'ports' => $s['hb_ports'],
            'priority' => $s['priority'],
            'joined' => is_file(Cluster::STATE_DIR . '/joined'),
            'enabled_at' => (int)@filemtime(Cluster::STATE_DIR . '/enabled'),
            'll' => self::linkLocal(),
            'pubkey' => trim(@file_get_contents(Cluster::KEY_DIR . '/id_ed25519.pub') ?: ''),
            'hostkey' => trim(@file_get_contents(Cluster::KEY_DIR . '/ssh_host_ed25519_key.pub') ?: ''),
        ];
        file_put_contents(Cluster::STATE_DIR . '/identity.json.tmp', json_encode($id));
        chmod(Cluster::STATE_DIR . '/identity.json.tmp', 0644);
        rename(Cluster::STATE_DIR . '/identity.json.tmp', Cluster::STATE_DIR . '/identity.json');
        /* the join password for our own outgoing joins (SSH_ASKPASS), root only */
        file_put_contents(Cluster::KEY_DIR . '/join_secret', Cluster::joinSecret() . "\n");
        chmod(Cluster::KEY_DIR . '/join_secret', 0600);
    }

    public static function setup(): void
    {
        if (!Cluster::enabled()) {
            self::teardown();
            @unlink(Cluster::STATE_DIR . '/enabled');
            return;
        }
        $s = Cluster::settings();
        self::ensureAccounts($s['secret']);
        self::ensureDirs();
        self::run('/sbin/sysctl net.inet.carp.ifdown_demotion_factor=0 net.inet.carp.preempt=1');
        if (!is_file(Cluster::STATE_DIR . '/enabled')) {
            touch(Cluster::STATE_DIR . '/enabled');
        }
        /* a unit that does not belong to a cluster yet never wins against one (ha-design 3.3) */
        self::demote('fresh', is_file(Cluster::STATE_DIR . '/joined') ? 0 : 240);
        if (!self::ensureHeartbeat($s)) {
            return;
        }
        require_once('config.inc');
        require_once('interfaces.inc');
        require_once('plugins.inc.d/policy_ha.inc');
        policy_ha_pfsync_configure();
        self::ensureSshd();
        self::checkMonitored();
        self::writeIdentity($s);
        self::startDaemon();
    }
}
