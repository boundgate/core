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

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * System > SNMP (reference firewall layout): system information, SNMP v1/v2c communities with their hosts,
 * SNMPv3 users and the notifications (events) of the agent. The agent is net-snmp of the os-net-snmp plugin, its
 * switch is the plugin's model (OPNsense\Netsnmp\General); everything else is rendered by
 * \OPNsense\PolicySnmp\Snmpd into a configuration file read by snmpd next to the plugin's.
 *
 * Hosts of a community: "address/prefix type" entries separated by commas (hosts: IPv4, hosts6: IPv6),
 * type any (accept queries and send traps), query or trap. Hosts of an SNMPv3 user: notification hosts
 * (single addresses, comma separated). Access is read only (as on the reference firewall, SNMP never changes
 * settings). What a community / user may read: everything (read_access all) or the selected areas (read_areas,
 * keys of AREAS, which maps each area to the OID subtrees net-snmp answers on this firewall).
 * The query port is one setting of the agent (general.query_port): net-snmp maps communities and users to
 * security names by source address only, it can not tie them to the port a query arrived on.
 * @package OPNsense\PolicySnmp
 */
class PolicySnmp extends BaseModel
{
    const HOST_TYPES = ['any', 'query', 'trap'];
    /*
     * Readable areas: key => OID subtrees (included in the view of a community / user). Only subtrees the agent
     * (net-snmp with the os-net-snmp configuration) answers on this firewall; no PF or sensor MIB is available.
     */
    const AREAS = [
        /* SNMPv2-MIB system group: description, object id, uptime, contact, name, location, sysORTable */
        'system' => ['.1.3.6.1.2.1.1'],
        /* IF-MIB: interfaces group (ifNumber, ifTable) and ifMIB (ifXTable: names, 64 bit counters, ifStackTable) */
        'interfaces' => ['.1.3.6.1.2.1.2', '.1.3.6.1.2.1.31'],
        /* IP-MIB (addresses, ARP / neighbours, statistics), IP-FORWARD-MIB (ipForward, inside IP-MIB), IPV6-MIB */
        'ip' => ['.1.3.6.1.2.1.4', '.1.3.6.1.2.1.55'],
        /* ICMP, TCP (connections), UDP (listeners), IPV6-ICMP-MIB */
        'protocols' => ['.1.3.6.1.2.1.5', '.1.3.6.1.2.1.6', '.1.3.6.1.2.1.7', '.1.3.6.1.2.1.56'],
        /*
         * HOST-RESOURCES-MIB hrSystem, hrStorage, hrDevice (incl. hrProcessorLoad); UCD-SNMP-MIB memory, dskTable,
         * load averages, systemStats, UCD-DISKIO-MIB; NET-SNMP-EXTEND-MIB (CPU / memory usage in percent of the events)
         */
        'resources' => ['.1.3.6.1.2.1.25.1', '.1.3.6.1.2.1.25.2', '.1.3.6.1.2.1.25.3', '.1.3.6.1.4.1.2021.4',
            '.1.3.6.1.4.1.2021.9', '.1.3.6.1.4.1.2021.10', '.1.3.6.1.4.1.2021.11', '.1.3.6.1.4.1.2021.13.15',
            '.1.3.6.1.4.1.8072.1.3'],
        /* HOST-RESOURCES-MIB hrSWRun, hrSWRunPerf (processes), hrSWInstalled (installed packages) */
        'software' => ['.1.3.6.1.2.1.25.4', '.1.3.6.1.2.1.25.5', '.1.3.6.1.2.1.25.6'],
    ];
    /* UDP ports of firewall services the query port must not take (DNS, DHCP, NTP, DHCPv6, IPsec, syslog, traps) */
    const RESERVED_UDP = [
        53 => 'DNS', 67 => 'DHCP', 68 => 'DHCP', 123 => 'NTP', 162 => 'SNMP traps', 500 => 'IPsec', 514 => 'syslog',
        546 => 'DHCPv6', 547 => 'DHCPv6', 4500 => 'IPsec',
    ];

    /**
     * @param string $value stored hosts text
     * @return array [['address' => 'a.b.c.d/nn', 'type' => any|query|trap], ...] (unvalidated, empty items dropped)
     */
    public static function parseHosts(string $value): array
    {
        $result = [];
        foreach (explode(',', $value) as $item) {
            $parts = preg_split('/\s+/', trim($item));
            if ($parts[0] === '') {
                continue;
            }
            $result[] = ['address' => $parts[0], 'type' => $parts[1] ?? 'any'];
        }
        return $result;
    }

    /**
     * @param string $access read_access (all, selected)
     * @param string $areas read_areas (comma separated keys)
     * @return array|null OID subtrees of the view, null for everything (no view)
     */
    public static function viewOids(string $access, string $areas): ?array
    {
        if ($access !== 'selected') {
            return null;
        }
        $oids = [];
        foreach (array_filter(explode(',', $areas)) as $area) {
            foreach (self::AREAS[$area] ?? [] as $oid) {
                $oids[] = $oid;
            }
        }
        return $oids;
    }

    /**
     * Firewall services a query port would clash with: the web GUI, its HTTP redirect, SSH, the reserved UDP
     * ports and UDP sockets other programs listen on now.
     * @param int $port query port
     * @return string|null name of the service using the port
     */
    public static function portConflict(int $port): ?string
    {
        if (class_exists('OPNsense\Policy\AdminPorts')) {
            $admin = \OPNsense\Policy\AdminPorts::current();
            foreach (['https' => gettext('the web GUI'), 'http' => gettext('the web GUI HTTP redirect'), 'ssh' => 'SSH'] as $key => $label) {
                if (($admin[$key] ?? null) !== null && (int)$admin[$key] === $port && ($key != 'ssh' || $admin['ssh_enabled'])) {
                    return $label;
                }
            }
        }
        if (isset(self::RESERVED_UDP[$port])) {
            return self::RESERVED_UDP[$port];
        }
        $out = [];
        @exec('/usr/bin/sockstat -46 -l -P udp 2>/dev/null', $out);
        foreach (array_slice($out, 1) as $line) {
            $cols = preg_split('/\s+/', trim($line));
            /* USER COMMAND PID FD PROTO LOCAL FOREIGN */
            if (count($cols) < 6 || $cols[1] === 'snmpd') {
                continue;
            }
            if (preg_match('/[:.](\d+)$/', $cols[5], $m) && (int)$m[1] === $port) {
                return $cols[1];
            }
        }
        return null;
    }

    /** "Selected" needs at least one area */
    private static function validateAreas($node, $messages): void
    {
        if ((string)$node->read_access === 'selected' && trim((string)$node->read_areas) === '') {
            $messages->appendMessage(new Message(gettext('Select at least one area.'), $node->__reference . '.read_areas'));
        }
    }

    /**
     * @param string $address address with or without prefix length
     * @param int $family 4 or 6
     * @param bool $single only a host address (/32, /128 or none)
     * @return array|null [address, prefix length] or null when invalid
     */
    public static function parseAddress(string $address, int $family, bool $single = false): ?array
    {
        $max = $family == 4 ? 32 : 128;
        $parts = explode('/', $address, 2);
        $flag = $family == 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
        if (filter_var($parts[0], FILTER_VALIDATE_IP, $flag) === false) {
            return null;
        }
        $len = $max;
        if (isset($parts[1])) {
            if (!ctype_digit($parts[1]) || (int)$parts[1] > $max) {
                return null;
            }
            $len = (int)$parts[1];
        }
        if ($single && $len != $max) {
            return null;
        }
        return [$parts[0], $len];
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        $port = $this->general->query_port;
        if (($validateFullModel || $port->isFieldChanged()) && ctype_digit((string)$port)) {
            $user = self::portConflict((int)(string)$port);
            if ($user !== null) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Port %s is used by %s on this firewall.'), (string)$port, $user),
                    $port->__reference
                ));
            }
        }

        $names = [];
        foreach ($this->communities->community->iterateItems() as $uuid => $node) {
            $names[strtolower((string)$node->name)][] = $uuid;
        }
        foreach ($this->communities->community->iterateItems() as $uuid => $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            $ref = $node->__reference;
            if (count($names[strtolower((string)$node->name)] ?? []) > 1) {
                $messages->appendMessage(new Message(gettext('A community with this name already exists.'), $ref . '.name'));
            }
            foreach (['hosts' => 4, 'hosts6' => 6] as $field => $family) {
                $seen = [];
                foreach (self::parseHosts((string)$node->$field) as $host) {
                    $addr = self::parseAddress($host['address'], $family);
                    if ($addr === null) {
                        $messages->appendMessage(new Message(sprintf(
                            $family == 4 ? gettext('"%s" is not an IPv4 address or network (e.g. 192.0.2.0/24).') :
                                gettext('"%s" is not an IPv6 address or network (e.g. 2001:db8::/64).'),
                            $host['address']
                        ), $ref . '.' . $field));
                    } elseif (!in_array($host['type'], self::HOST_TYPES, true)) {
                        $messages->appendMessage(new Message(sprintf(gettext('"%s": unknown host type.'), $host['address']), $ref . '.' . $field));
                    } elseif ($host['type'] === 'trap' && $addr[1] != ($family == 4 ? 32 : 128)) {
                        $messages->appendMessage(new Message(sprintf(
                            gettext('"%s": traps are sent to a single address, enter it without a network prefix.'),
                            $host['address']
                        ), $ref . '.' . $field));
                    } elseif (isset($seen[$host['address']])) {
                        $messages->appendMessage(new Message(sprintf(gettext('"%s" is listed twice.'), $host['address']), $ref . '.' . $field));
                    }
                    $seen[$host['address']] = true;
                }
            }
        }

        foreach ($this->communities->community->iterateItems() as $uuid => $node) {
            if ($validateFullModel || $node->isFieldChanged()) {
                self::validateAreas($node, $messages);
            }
        }

        $names = [];
        foreach ($this->users->user->iterateItems() as $uuid => $node) {
            $names[(string)$node->name][] = $uuid;
        }
        foreach ($this->users->user->iterateItems() as $uuid => $node) {
            if (!$validateFullModel && !$node->isFieldChanged()) {
                continue;
            }
            $ref = $node->__reference;
            if (count($names[(string)$node->name] ?? []) > 1) {
                $messages->appendMessage(new Message(gettext('A user with this name already exists.'), $ref . '.name'));
            }
            $level = (string)$node->security_level;
            if ($level !== 'noAuthNoPriv' && (string)$node->auth_pass === '') {
                $messages->appendMessage(new Message(gettext('Enter the authentication password.'), $ref . '.auth_pass'));
            }
            if ($level === 'authPriv' && (string)$node->priv_pass === '') {
                $messages->appendMessage(new Message(gettext('Enter the encryption password.'), $ref . '.priv_pass'));
            }
            foreach (['hosts' => 4, 'hosts6' => 6] as $field => $family) {
                $seen = [];
                foreach (array_filter(array_map('trim', explode(',', (string)$node->$field))) as $host) {
                    if (self::parseAddress($host, $family, true) === null) {
                        $messages->appendMessage(new Message(sprintf(
                            $family == 4 ? gettext('"%s" is not an IPv4 address.') : gettext('"%s" is not an IPv6 address.'),
                            $host
                        ), $ref . '.' . $field));
                    } elseif (isset($seen[$host])) {
                        $messages->appendMessage(new Message(sprintf(gettext('"%s" is listed twice.'), $host), $ref . '.' . $field));
                    }
                    $seen[$host] = true;
                }
            }
        }
        foreach ($this->users->user->iterateItems() as $uuid => $node) {
            if ($validateFullModel || $node->isFieldChanged()) {
                self::validateAreas($node, $messages);
            }
        }
        return $messages;
    }
}
