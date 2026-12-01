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

namespace OPNsense\PolicySnmp;

use OPNsense\Core\Config;

/**
 * SNMP agent of System > SNMP: net-snmp of the os-net-snmp plugin.
 *
 * The plugin renders /usr/local/share/snmp/snmpd.conf (listen addresses, sysServices, its single unrestricted
 * community and its SHA / AES users) and the rc.conf switch. Our page keeps the plugin's model to the agent switch
 * and the listen addresses (all IPv4 and IPv6 addresses: the interface's administrative access "SNMP" decides in
 * the firewall who reaches the query port) and moves the plugin's community, users, location and contact into our model
 * (adoptStock()). Everything else is rendered by render() into CONF, which snmpd reads after the plugin's file
 * (net-snmp reads snmpd.conf and snmpd.local.conf of every directory of its configuration path):
 *   communities  com2sec / com2sec6 per query host (any, query), group per enabled version (v1, v2c), a read
 *                only view (the whole tree, or the subtrees of the selected areas, PolicySnmp::AREAS);
 *                trapsink (v1) / trap2sink (v2c) per trap host (any, trap)
 *   SNMPv3       createUser with the chosen algorithms, rouser at the security level (-V: the view of the
 *                selected areas), trapsess per notification host
 * Query port: the plugin's template hard codes UDP 161 in its agentAddress lines and net-snmp only adds listen
 * addresses (a later agentaddress never replaces one), so the overlay template
 * service/templates/OPNsense/Netsnmp/snmpd_ospolicy.conf (+TARGETS.D) renders the plugin's file with
 * general.query_port instead. One port for every community and user: net-snmp maps a community to a security name
 * by source address only (com2sec), it can not tie it to the port a query arrived on.
 *   events       DISMAN-EVENT-MIB monitors evaluated by the agent itself (internal user, iquerySecName, see render()):
 *                CPU and memory usage in percent (usage.sh through NET-SNMP-EXTEND-MIB: the UCD CPU percentages
 *                are not filled on FreeBSD and memAvailReal counts free pages only), log disk (UCD dskTable),
 *                link up / down (IF-MIB linkUp / linkDown); authentication failures (authtrapenable). coldStart and
 *                nsNotifyShutdown are always sent on start / stop.
 * net-snmp sends every notification to all trap hosts, there is no per host notification filter: the events are a
 * setting of the agent, not of a community.
 *   LLDP         while LLDP runs (Network > Interfaces, lldpd of the os-lldpd plugin) snmpd is the AgentX master on
 *                AGENTX (root only socket) and lldpd its sub-agent (the plugin's "agentx" setting, lldpd -x, which
 *                uses net-snmp's default socket, the same path), see \OPNsense\PolicyNet\LldpSync::syncAgentx().
 *                The LLDP-MIB (LLDP_MIB: local system and ports, remote neighbours) is part of every read view,
 *                read only like everything else.
 * @package OPNsense\PolicySnmp
 */
class Snmpd
{
    const CONF = '/usr/local/share/snmp/snmpd.local.conf';
    const LISTEN = '0.0.0.0,::';
    const USAGE = '/usr/local/opnsense/scripts/policy_snmp/usage.sh';
    /* query port the firewall rules were last reloaded for (applyAll(): reload and state cleanup on a change) */
    const PORT_STATE = '/var/db/ospolicy/snmp_query_port';
    /* AgentX master socket (net-snmp's compiled default, lldpd -x connects to it without -X) */
    const AGENTX = '/var/agentx/master';
    /* LLDP-MIB (IEEE 802.1AB), served by the lldpd sub-agent */
    const LLDP_MIB = '.1.0.8802.1.1.2';

    /** @return string query port of the model (UDP, all versions) */
    public static function queryPort(?PolicySnmp $own = null): string
    {
        $own = $own ?? new PolicySnmp();
        $port = (string)$own->general->query_port;
        return ctype_digit($port) && (int)$port >= 1 && (int)$port <= 65535 ? (string)(int)$port : '161';
    }

    /** @return string query port the firewall rules were last reloaded for ('161' when never recorded) */
    public static function appliedPort(): string
    {
        $port = is_file(self::PORT_STATE) ? trim((string)@file_get_contents(self::PORT_STATE)) : '';
        return ctype_digit($port) ? $port : '161';
    }

    /** remember the query port the firewall rules were reloaded for */
    public static function rememberPort(string $port): void
    {
        @mkdir(dirname(self::PORT_STATE), 0750, true);
        @file_put_contents(self::PORT_STATE, $port . "\n");
    }

    /**
     * Drop the states of SNMP queries to the firewall on a former query port (pass in, UDP, destination port).
     * @param string $port former query port
     * @return int states killed
     */
    public static function killStates(string $port): int
    {
        $out = [];
        exec('/sbin/pfctl -ss -vv 2>/dev/null', $out);
        $killed = 0;
        $match = false;
        foreach ($out as $line) {
            /* "all udp 192.0.2.1:161 <- 192.0.2.178:50123", IPv6 "all udp fe80::1[161] <- ..." */
            if (preg_match('/^\S+ (\S+) (\S+?)(?::|\[)(\d+)\]? (<-|->) /', $line, $m)) {
                $match = $m[1] === 'udp' && $m[3] === $port && $m[4] === '<-';
            } elseif ($match && preg_match('/\bid: ([0-9a-f]+) creatorid: ([0-9a-f]+)/', $line, $m)) {
                exec(sprintf('/sbin/pfctl -k id -k %s 2>/dev/null', escapeshellarg($m[1] . '/' . $m[2])));
                $killed++;
                $match = false;
            }
        }
        return $killed;
    }

    /** @return bool os-net-snmp installed */
    public static function installed(): bool
    {
        return class_exists('OPNsense\Netsnmp\General');
    }

    /** @return \OPNsense\Netsnmp\General|null the plugin's model */
    public static function stock()
    {
        return self::installed() ? new \OPNsense\Netsnmp\General() : null;
    }

    /** @return bool agent switch (plugin model) */
    public static function enabled(): bool
    {
        $stock = self::stock();
        return $stock !== null && (string)$stock->enabled === '1';
    }

    /** @return bool LLDP runs (lldpd plugin installed and switched on by Network > Interfaces) */
    public static function lldpEnabled(): bool
    {
        return class_exists('OPNsense\\PolicyNet\\LldpSync') && \OPNsense\PolicyNet\LldpSync::available() &&
            (string)(new \OPNsense\Lldpd\General())->enabled === '1';
    }

    /** @return bool the applied agent configuration makes snmpd the AgentX master */
    public static function agentxApplied(): bool
    {
        return is_file(self::CONF) && preg_match('/^master agentx$/m', (string)@file_get_contents(self::CONF)) === 1;
    }

    /**
     * Restart the agent with the configuration of our model. Stops first: snmpd saves its users on stop, the plugin's
     * template then overwrites that file.
     * @return array|null reply of "policy_snmp apply" (applied, error, running)
     */
    public static function restart(): ?array
    {
        $backend = new \OPNsense\Core\Backend();
        $backend->configdRun('netsnmp stop');
        $backend->configdRun('template reload OPNsense/Netsnmp');
        $reply = json_decode(trim((string)$backend->configdRun('policy_snmp apply', false, 60)), true);
        return is_array($reply) ? $reply : null;
    }

    /**
     * Move what the plugin's own page configured (community, users, location, contact) into our model and leave
     * the plugin's model with the agent switch and the listen addresses only. A plugin community answered anyone,
     * it becomes a community with the hosts 0.0.0.0/0 and ::/0 (queries only), which keeps it working until the
     * administrator restricts it.
     * @param PolicySnmp $own our model (changed, not saved)
     * @param bool|null $enable new agent state, null: keep
     * @return array [plugin General model or null, plugin User model or null], changed, not saved
     */
    public static function adoptStock(PolicySnmp $own, ?bool $enable = null): array
    {
        if (!self::installed()) {
            return [null, null];
        }
        $stock = new \OPNsense\Netsnmp\General();
        $stockUsers = class_exists('OPNsense\Netsnmp\User') ? new \OPNsense\Netsnmp\User() : null;
        foreach (['syslocation' => 'location', 'syscontact' => 'contact'] as $from => $to) {
            $value = (string)$stock->$from;
            if ($value !== '' && (string)$own->general->$to === '') {
                $own->general->$to = $value;
            }
            $stock->$from = '';
        }
        $community = trim((string)$stock->community);
        if ($community !== '') {
            $known = false;
            foreach ($own->communities->community->iterateItems() as $node) {
                $known = $known || (string)$node->name === $community;
            }
            if (!$known) {
                $node = $own->communities->community->Add();
                $node->name = $community;
                $node->hosts = '0.0.0.0/0 query';
                $node->hosts6 = '::/0 query';
                $node->trap_v1 = '0';
                $node->trap_v2c = '0';
            }
            $stock->community = '';
        }
        if ($stockUsers !== null) {
            foreach ($stockUsers->users->user->iterateItems() as $uuid => $user) {
                $known = false;
                foreach ($own->users->user->iterateItems() as $node) {
                    $known = $known || (string)$node->name === (string)$user->username;
                }
                if (!$known) {
                    $node = $own->users->user->Add();
                    $node->enabled = (string)$user->enabled;
                    $node->name = (string)$user->username;
                    $node->security_level = 'authPriv';
                    $node->auth_proto = 'SHA';
                    $node->auth_pass = (string)$user->password;
                    $node->priv_proto = 'AES';
                    $node->priv_pass = (string)$user->enckey;
                    /* the plugin's read-write users become read only: our agent has no write access */
                    $node->traps = '0';
                }
                $stockUsers->users->user->del($uuid);
            }
        }
        $stock->l3visibility = '1';
        $stock->listen = self::LISTEN;
        $stock->enableagentx = '0';
        if ($enable !== null) {
            $stock->enabled = $enable ? '1' : '0';
        }
        return [$stock, $stockUsers];
    }

    /**
     * Mount point of the file system holding a path (df -P), '/' when unknown
     */
    private static function mountOf(string $path): string
    {
        $out = [];
        @exec('/bin/df -P ' . escapeshellarg($path) . ' 2>/dev/null', $out);
        $cols = preg_split('/\s+/', trim($out[1] ?? ''));
        return count($cols) >= 6 ? $cols[count($cols) - 1] : '/';
    }

    /** transport address of a host for net-snmp: udp:a.b.c.d:port / udp6:[addr]:port */
    private static function target(string $address, int $port): string
    {
        $address = explode('/', $address)[0];
        return strpos($address, ':') !== false ? sprintf('udp6:[%s]:%d', $address, $port) : sprintf('udp:%s:%d', $address, $port);
    }

    /** quoted value for the net-snmp configuration parser (the model masks exclude quotes and backslashes) */
    private static function quote(string $value): string
    {
        return '"' . $value . '"';
    }

    /**
     * @param PolicySnmp|null $own model (a fresh one when null)
     * @return string configuration for CONF ('' when the agent is disabled)
     */
    public static function render(?PolicySnmp $own = null): string
    {
        if (!self::enabled()) {
            return '';
        }
        $own = $own ?? new PolicySnmp();
        $g = $own->general;
        $lines = ['# generated by Boundgate (System > SNMP): changes are overwritten', ''];
        foreach (['description' => 'sysDescr', 'location' => 'sysLocation', 'contact' => 'sysContact'] as $field => $token) {
            if (trim((string)$g->$field) !== '') {
                $lines[] = $token . ' ' . trim((string)$g->$field);
            }
        }
        $lines[] = 'view ospolicy_all included .1';
        $lldp = self::lldpEnabled();
        if ($lldp) {
            /* LLDP-MIB of the lldpd sub-agent; root only socket (lldpd connects from its privileged process) */
            $lines[] = 'master agentx';
            $lines[] = 'agentxsocket ' . self::AGENTX;
            $lines[] = 'agentxperms 0600 0700 root wheel';
        }
        $lines[] = '';
        /*
         * Readable information of a community / user: ospolicy_all for everything, else an own view of the subtrees
         * of the selected areas. "Selected" without areas (only after a migration that matched none) gets a view
         * name that is never defined: nothing is readable.
         */
        $views = 0;
        $view = function ($node, string $label) use (&$lines, &$views, $lldp): string {
            $oids = PolicySnmp::viewOids((string)$node->read_access, (string)$node->read_areas);
            if ($oids === null) {
                return 'ospolicy_all';
            }
            if (empty($oids)) {
                return 'ospolicy_none';
            }
            $name = 'ospolicy_v' . (++$views);
            $lines[] = '# readable areas of ' . $label . ': ' . (string)$node->read_areas;
            /* LLDP neighbours belong to every selection while LLDP runs */
            if ($lldp) {
                $oids[] = self::LLDP_MIB;
            }
            foreach ($oids as $oid) {
                $lines[] = sprintf('view %s included %s', $name, $oid);
            }
            return $name;
        };

        $n = 0;
        foreach ($own->communities->community->iterateItems() as $node) {
            if ((string)$node->enabled !== '1') {
                continue;
            }
            $n++;
            $name = (string)$node->name;
            $sec = 'ospolicy_c' . $n;
            $port = (int)(string)$node->trap_port ?: 162;
            $lines[] = '# community ' . $name;
            $versions = array_keys(array_filter(['v1' => (string)$node->query_v1 === '1', 'v2c' => (string)$node->query_v2c === '1']));
            $queries = 0;
            $traps = [];
            foreach (['hosts' => 'com2sec', 'hosts6' => 'com2sec6'] as $field => $token) {
                foreach (PolicySnmp::parseHosts((string)$node->$field) as $host) {
                    $family = $field === 'hosts' ? 4 : 6;
                    $addr = PolicySnmp::parseAddress($host['address'], $family);
                    if ($addr === null) {
                        continue;
                    }
                    if (in_array($host['type'], ['any', 'query'], true) && !empty($versions)) {
                        $lines[] = sprintf('%s %s %s/%d %s', $token, $sec, $addr[0], $addr[1], $name);
                        $queries++;
                    }
                    /* traps go to single addresses only (an "any" network only queries) */
                    if (in_array($host['type'], ['any', 'trap'], true) && $addr[1] == ($family == 4 ? 32 : 128)) {
                        $traps[] = self::target($addr[0], $port);
                    }
                }
            }
            if ($queries > 0) {
                foreach ($versions as $version) {
                    $lines[] = sprintf('group %s_g %s %s', $sec, $version, $sec);
                }
                $viewName = $view($node, 'community ' . $name);
                $lines[] = sprintf('access %s_g "" any noauth exact %s none none', $sec, $viewName);
            }
            foreach ($traps as $target) {
                if ((string)$node->trap_v1 === '1') {
                    $lines[] = sprintf('trapsink %s %s', $target, $name);
                }
                if ((string)$node->trap_v2c === '1') {
                    $lines[] = sprintf('trap2sink %s %s', $target, $name);
                }
            }
            $lines[] = '';
        }

        foreach ($own->users->user->iterateItems() as $node) {
            if ((string)$node->enabled !== '1') {
                continue;
            }
            $name = (string)$node->name;
            $level = (string)$node->security_level;
            $auth = $level !== 'noAuthNoPriv' ? [(string)$node->auth_proto, (string)$node->auth_pass] : null;
            $priv = $level === 'authPriv' ? [(string)$node->priv_proto, (string)$node->priv_pass] : null;
            $lines[] = '# SNMPv3 user ' . $name;
            if ((string)$node->queries === '1') {
                $create = 'createUser ' . $name;
                if ($auth !== null) {
                    $create .= ' ' . $auth[0] . ' ' . self::quote($auth[1]);
                    if ($priv !== null) {
                        $create .= ' ' . $priv[0] . ' ' . self::quote($priv[1]);
                    }
                }
                $lines[] = $create;
                $viewName = $view($node, 'user ' . $name);
                $lines[] = sprintf(
                    'rouser -s usm %s %s%s',
                    $name,
                    ['noAuthNoPriv' => 'noauth', 'authNoPriv' => 'auth', 'authPriv' => 'priv'][$level],
                    $viewName !== 'ospolicy_all' ? ' -V ' . $viewName : ''
                );
            }
            if ((string)$node->traps === '1') {
                $port = (int)(string)$node->trap_port ?: 162;
                $opts = sprintf('-v 3 -u %s -l %s', $name, $level);
                if ($auth !== null) {
                    $opts .= sprintf(' -a %s -A %s', $auth[0], $auth[1]);
                }
                if ($priv !== null) {
                    $opts .= sprintf(' -x %s -X %s', $priv[0], $priv[1]);
                }
                foreach (['hosts', 'hosts6'] as $field) {
                    foreach (array_filter(array_map('trim', explode(',', (string)$node->$field))) as $host) {
                        $lines[] = sprintf('trapsess %s %s', $opts, self::target($host, $port));
                    }
                }
            }
            $lines[] = '';
        }

        $events = array_filter(explode(',', (string)$g->events));
        $lines[] = '# events';
        $lines[] = 'authtrapenable ' . (in_array('auth_fail', $events, true) ? '1' : '2');
        $monitors = array_diff($events, ['auth_fail']);
        if (!empty($monitors)) {
            /*
             * DISMAN-EVENT monitors query the agent itself (iquery), always at noAuthNoPriv. Their user gets a random
             * name per apply (it never leaves the firewall, the file is root only) and a view of the objects the
             * monitors read: sysUpTime, ifTable, dskTable, nsExtend.
             */
            $user = '_ospm_' . bin2hex(random_bytes(12));
            foreach (['.1.3.6.1.2.1.1.3', '.1.3.6.1.2.1.2.2', '.1.3.6.1.4.1.2021.9', '.1.3.6.1.4.1.8072.1.3'] as $oid) {
                $lines[] = 'view ospolicy_iquery included ' . $oid;
            }
            $lines[] = 'createUser ' . $user;
            $lines[] = sprintf('rouser -s usm %s noauth -V ospolicy_iquery', $user);
            $lines[] = 'iquerySecName ' . $user;
        }
        /* CPU and memory usage in percent: exit status of usage.sh (nsExtendResult), also readable by managers */
        if (in_array('cpu_high', $events, true)) {
            $lines[] = sprintf('extend ospolicy_cpu %s cpu', self::USAGE);
            $lines[] = sprintf(
                'monitor -I -r 60 -o nsExtendOutput1Line."ospolicy_cpu" "CPU usage too high" nsExtendResult."ospolicy_cpu" > %d',
                (int)(string)$g->cpu_threshold
            );
        }
        if (in_array('mem_low', $events, true)) {
            $lines[] = sprintf('extend ospolicy_mem %s mem', self::USAGE);
            $lines[] = sprintf(
                'monitor -I -r 60 -o nsExtendOutput1Line."ospolicy_mem" "Available memory is low" nsExtendResult."ospolicy_mem" > %d',
                (int)(string)$g->mem_threshold
            );
        }
        if (in_array('log_full', $events, true)) {
            $lines[] = sprintf('disk %s %d%%', self::mountOf('/var/log'), 100 - (int)(string)$g->log_threshold);
            $lines[] = 'monitor -r 300 -o dskPath -o dskPercent "Available log space is low" dskErrorFlag != 0';
        }
        if (in_array('interface', $events, true)) {
            $lines[] = 'linkUpDownNotifications yes';
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * Snapshot for the page: agent switch and whether snmpd runs
     */
    public static function status(): array
    {
        $out = [];
        $rc = 1;
        if (is_file('/var/run/net_snmpd.pid')) {
            exec('/bin/pgrep -F /var/run/net_snmpd.pid snmpd 2>/dev/null', $out, $rc);
        }
        return [
            'installed' => self::installed(),
            'enabled' => self::enabled(),
            'running' => $rc === 0,
        ];
    }
}
