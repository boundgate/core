"""
    Copyright (c) 2026 Boundgate contributors
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    --------------------------------------------------------------------------------------
    Write time enrichment of log records: policy and service names, interface names, device names,
    destination hostnames, countries and application / TLS server names.
    All lookups are in memory, sources are refreshed periodically by refresh().
    Users (Identities): the firewall user behind a client address at a time, from the mapping history of the
    identity store (User & Authentication, scripts/policy_user/identity.py), read-only.
"""
import bisect
import collections
import csv
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from . import common

GEOIP_DIR = '/usr/local/share/GeoIP/alias'
RULES_FILE = '/tmp/rules.debug'
# rulesets loaded into the policy anchor (rule number => label), see \OPNsense\Policy\PolicyCompiler::recordGeneration()
GENERATIONS_FILE = '/var/db/policy_generations.json'
POLICY_ANCHOR = 'ospolicy'
# Local-In anchor: virtual server admission rules carry "admit:<policy uuid>" labels (module PolicyLb)
LOCAL_ANCHOR = 'ospolicy_local'
LOCAL_ACTIVE = '/var/db/ospolicy/localin.active.pf'
DNSMASQ_LEASES = '/var/db/dnsmasq.leases'
KEA_LEASES = ['/var/db/kea/kea-leases4.csv', '/var/db/kea/kea-leases6.csv']
HOSTWATCH_DB = '/var/db/hostwatch/hosts.db'
UNBOUND_CACHE_CMD = ['/usr/local/opnsense/scripts/unbound/wrapper.py', '-c']
POLICY_USER_SCRIPTS = '/usr/local/opnsense/scripts/policy_user'

SERVICE_PROTOCOLS = {'TCP': 'tcp', 'UDP': 'udp', 'TCP/UDP': 'tcp/udp', 'ICMP': 'icmp', 'ICMPv6': 'ipv6-icmp'}


def run(command, timeout=20):
    """ :return: stdout of a command, empty on failure """
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def parse_ports(value):
    """ "80,443,8000-8080" => [(80, 80), (443, 443), (8000, 8080)], like \\OPNsense\\Policy\\Service::parsePorts() """
    ranges = []
    for token in (value or '').split(','):
        bounds = token.strip().split('-')
        if token.strip() == '' or len(bounds) > 2 or not all(b.isdigit() for b in bounds):
            continue
        low, high = int(bounds[0]), int(bounds[-1])
        if 0 < low <= high <= 65535:
            ranges.append((low, high))
    return ranges


def first_text(node, names):
    for name in names:
        value = node.findtext(name)
        if value and value.strip():
            return value.strip()
    return ''


class GeoIP:
    """ country lookup from the stock GeoIP alias data (one file per country and family with networks) """
    def __init__(self):
        self.mtime = None
        self.tables = {4: ([], [], []), 6: ([], [], [])}

    def load(self):
        stats = '%s.stats' % GEOIP_DIR
        mtime = os.path.getmtime(stats) if os.path.exists(stats) else None
        if mtime == self.mtime or not os.path.isdir(GEOIP_DIR):
            return
        self.mtime = mtime
        ranges = {4: [], 6: []}
        for filename in os.listdir(GEOIP_DIR):
            parts = filename.split('-')
            if len(parts) != 2 or len(parts[0]) != 2 or parts[1] not in ('IPv4', 'IPv6'):
                continue
            family = 4 if parts[1] == 'IPv4' else 6
            bits = 32 if family == 4 else 128
            af = socket.AF_INET if family == 4 else socket.AF_INET6
            with open(os.path.join(GEOIP_DIR, filename)) as f_in:
                for line in f_in:
                    address, _, prefix = line.strip().partition('/')
                    try:
                        start = int.from_bytes(socket.inet_pton(af, address), 'big')
                        size = 1 << (bits - int(prefix or bits))
                    except (OSError, ValueError):
                        continue
                    ranges[family].append((start, start + size - 1, parts[0]))
        for family in (4, 6):
            ranges[family].sort()
            self.tables[family] = (
                [r[0] for r in ranges[family]], [r[1] for r in ranges[family]], [r[2] for r in ranges[family]]
            )

    def country(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ''
        if not addr.is_global:
            return ''
        starts, ends, codes = self.tables[addr.version]
        value = int(addr)
        idx = bisect.bisect_right(starts, value) - 1
        return codes[idx] if idx >= 0 and ends[idx] >= value else ''


def identity_module():
    """ :return: the identity store module (scripts/policy_user/identity.py) or None when not installed """
    if POLICY_USER_SCRIPTS not in sys.path:
        sys.path.append(POLICY_USER_SCRIPTS)
    try:
        import identity
        return identity
    except ImportError:
        return None


class Identities:
    """ user of a client address at a time, from the identity store's mapping history (read-only connection).
        Multi-user hosts of logged-on user detection (logon.json multiuser_hosts: networks or alias tables) are
        never attributed to one name. Results are cached until the store changes (sqlite data_version).
    """
    EMPTY = {'user': None, 'user_groups': None, 'user_source': None}

    def __init__(self):
        self.store = identity_module()
        self.conn = None
        self.next_open = 0
        self.version = None
        self.cache = {}
        self.multi = []
        self.next_multi = 0

    def _connect(self):
        if self.conn is not None or self.store is None or time.time() < self.next_open:
            return self.conn
        self.next_open = time.time() + 30
        if not os.path.isfile(self.store.DB):
            return None
        try:
            conn = sqlite3.connect('file:%s?mode=ro' % self.store.DB, uri=True, timeout=2)
            conn.execute('SELECT 1 FROM history LIMIT 1')
            self.conn = conn
        except sqlite3.Error:
            # no history yet (store from before the history, rewritten by the next identity.py run)
            self.conn = None
        return self.conn

    def _close(self):
        try:
            self.conn.close()
        except (sqlite3.Error, AttributeError):
            pass
        self.conn = None

    def _load_multi(self):
        """ multi-user hosts of logged-on user detection, re-read every minute """
        if time.time() < self.next_multi or self.store is None:
            return
        self.next_multi = time.time() + 60
        multi = []
        try:
            with open(getattr(self.store, 'LOGON_CONFIG', '/var/db/ospolicy_user/logon.json')) as f_in:
                items = json.load(f_in).get('multiuser_hosts', [])
        except (OSError, ValueError, AttributeError):
            items = []
        for item in items if isinstance(items, list) else []:
            try:
                multi.append(ipaddress.ip_network(str(item), strict=False))
            except ValueError:
                if str(item).replace('_', '').isalnum():
                    for line in run(['/sbin/pfctl', '-t', str(item), '-T', 'show'], timeout=5).splitlines():
                        try:
                            multi.append(ipaddress.ip_network(line.strip(), strict=False))
                        except ValueError:
                            continue
        self.multi = multi

    def multi_host(self, ip):
        self._load_multi()
        if not self.multi:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self.multi)

    # interactive sign-ins (web filter Authenticate / override): the sign-in request itself and the connections
    # carrying it start just before the mapping (log times have whole seconds)
    START_GRACE = {'web-auth': 2.0, 'web-override': 2.0}
    CACHED_ENTRIES = 200

    def _entries(self, conn, ip):
        """ newest history entries of an address (cached until the store changes) """
        if ip not in self.cache:
            self.cache[ip] = [e for e in self.store.lookup_address(conn, ip, self.CACHED_ENTRIES)] \
                if hasattr(self.store, 'lookup_address') else None
        return self.cache[ip]

    def _at(self, conn, ip, stamp):
        entries = self._entries(conn, ip)
        if entries is None or (len(entries) >= self.CACHED_ENTRIES and stamp < entries[-1]['start']):
            # older than the cached entries
            return self.store.lookup(conn, ip, stamp)
        return [e for e in entries if e['start'] - self.START_GRACE.get(e['source'], 0) <= stamp <= e['until']]

    def lookup(self, ip, stamp, mac=None, neighbours=()):
        """ :param mac: MAC address of the client (its other addresses on the same device are looked up when the
                        address itself has no mapping: a sign-in over IPv4 also covers the device's IPv6 traffic)
            :param neighbours: other addresses of that MAC
            :return: {user, user_groups, user_source} for a record, values None when nobody is known
        """
        ip = common.norm_ip(ip)
        if ip is None or not stamp:
            return dict(self.EMPTY)
        conn = self._connect()
        if conn is None:
            return dict(self.EMPTY)
        try:
            version = conn.execute('PRAGMA data_version').fetchone()[0]
            if version != self.version or len(self.cache) > 20000:
                self.version = version
                self.cache = {}
            stamp = float(stamp)
            entries = self._at(conn, ip, stamp)
            multi = self.multi_host(ip)
            if not entries:
                for other in neighbours:
                    if other != ip:
                        entries = entries + self._at(conn, other, stamp)
                        multi = multi or self.multi_host(other)
            found = self.store.attribution(entries, multi)
            if found is None:
                return dict(self.EMPTY)
            return {'user': found['user'][:128], 'user_groups': ','.join(found['groups'])[:1024] or None,
                    'user_source': ','.join(found['sources'])[:128] or None}
        except sqlite3.Error:
            self._close()
            return dict(self.EMPTY)


class Enricher:
    def __init__(self, settings):
        self.settings = settings
        self.policies = {}
        self.local_policies = {}
        self.policy_srcintf = {}
        self.services = []
        self.ifnames = {}
        self.self_addrs = set()
        self.networks = []
        self.rule_descr = {}
        self.rules_mtime = None
        self.generations = []
        self.generations_mtime = None
        self.ip_mac = {}
        self.mac_ips = {}
        self.device_by_ip = {}
        self.device_by_mac = {}
        self.lease_by_ip = {}
        self.lease_by_mac = {}
        self.dns_names = {}
        self.queries = {}
        self.apps = collections.OrderedDict()
        self.geoip = GeoIP() if settings.get('geoip') == '1' else None
        self.next_refresh = 0
        self.next_dns_refresh = 0
        self.identities = Identities()

    def refresh(self, force=False):
        """ reload the lookup sources when due """
        now = time.time()
        if not force and now < self.next_refresh:
            return
        self.next_refresh = now + 60
        self._load_config()
        self._load_ifconfig()
        self._load_rule_descriptions()
        self._load_generations()
        self._load_leases()
        self._load_neighbours()
        if self.geoip is not None:
            self.geoip.load()
        if self.settings.get('dns') == '1' and (force or now >= self.next_dns_refresh):
            self.next_dns_refresh = now + 120
            self._load_dns_cache()

    def _load_config(self):
        try:
            root = ET.parse(common.CONFIG_FILE).getroot()
        except (ET.ParseError, OSError):
            return
        ifnames = {}
        keynames = {}
        interfaces = root.find('interfaces')
        for node in (interfaces if interfaces is not None else []):
            if node.findtext('if'):
                ifnames[node.findtext('if')] = node.findtext('descr') or node.tag.upper()
            keynames[node.tag] = node.findtext('descr') or node.tag.upper()
        self.ifnames = ifnames

        policies = {}
        policy_srcintf = {}
        for node in root.findall('OPNsense/Policy/Policy/policies/policy'):
            if node.get('uuid'):
                uuid = node.get('uuid').lower()
                policies[uuid] = (node.findtext('name') or '', node.findtext('sequence') or '')
                srcintf = [x for x in (node.findtext('srcintf') or '').split(',') if x]
                if len(srcintf) == 1 and srcintf[0] in keynames:
                    policy_srcintf[uuid] = keynames[srcintf[0]]
        self.policies = policies
        self.policy_srcintf = policy_srcintf
        # Local-In policies (anchor ospolicy_local): named "Local-In <seq>: <name>", not linked (no firewall policy)
        local_policies = {}
        for node in root.findall('OPNsense/Policy/LocalIn/policies/policy'):
            if node.get('uuid'):
                local_policies[node.get('uuid').lower()] = (node.findtext('name') or '', node.findtext('sequence') or '')
        self.local_policies = local_policies

        services = []
        # built-in dynamic services (ADMIN-*): the current port of the management service, like AdminPorts
        gui_http = (root.findtext('system/webgui/protocol') or '') == 'http'
        gui_port = (root.findtext('system/webgui/port') or '').strip()
        ssh_port = (root.findtext('system/ssh/port') or '').strip()
        redirect = not gui_http and root.find('system/webgui/disablehttpredirect') is None
        admin_ports = {
            'admin_https': gui_port if gui_port.isdigit() else ('80' if gui_http else '443'),
            'admin_ssh': ssh_port if ssh_port.isdigit() else '22',
        }
        admin_ports['admin_http'] = '80' if redirect and admin_ports['admin_https'] != '80' else ''
        snmp_port = (root.findtext('OPNsense/PolicySnmp/general/query_port') or '').strip()
        admin_ports['admin_snmp'] = snmp_port if snmp_port.isdigit() and 1 <= int(snmp_port) <= 65535 else '161'
        for node in root.findall('OPNsense/Policy/Service/services/service'):
            dynamic = node.findtext('dynamic') or ''
            if dynamic:
                services.append({
                    'name': node.findtext('name') or '',
                    'protocol': 'udp' if dynamic == 'admin_snmp' else 'tcp',
                    'dst': parse_ports(admin_ports.get(dynamic, '')),
                    'src': [],
                    'icmptype': None,
                    'dynamic': True,
                })
                continue
            protocol = node.findtext('protocol') or ''
            if protocol == 'IP':
                pf_proto = (node.findtext('ipproto') or '').strip() or 'any'
            else:
                pf_proto = SERVICE_PROTOCOLS.get(protocol, 'any')
            port_proto = pf_proto in ('tcp', 'udp', 'tcp/udp')
            services.append({
                'name': node.findtext('name') or '',
                'protocol': pf_proto,
                'dst': parse_ports(node.findtext('dst_ports')) if port_proto else [],
                'src': parse_ports(node.findtext('src_ports')) if port_proto else [],
                'icmptype': (node.findtext('icmptype') or None) if pf_proto in ('icmp', 'ipv6-icmp') else None,
            })
        self.services = services

        # devices of the network module, when installed: any item with a name and MAC or addresses
        by_ip, by_mac = {}, {}
        for node in root.findall('OPNsense/PolicyNet/Devices//*[@uuid]'):
            name = first_text(node, ('name', 'hostname', 'description', 'descr'))
            if not name:
                continue
            for mac in first_text(node, ('mac', 'macaddr', 'macaddress', 'hwaddr')).replace(';', ',').split(','):
                if mac.strip():
                    by_mac[mac.strip().lower()] = name
            for field in ('addresses', 'address', 'ipaddr', 'ip', 'ipv4', 'ipv6'):
                for address in (node.findtext(field) or '').replace(';', ',').split(','):
                    if common.norm_ip(address):
                        by_ip[common.norm_ip(address)] = name
        self.device_by_ip, self.device_by_mac = by_ip, by_mac

    def _load_ifconfig(self):
        self_addrs, networks = set(), []
        device = None
        for line in run(['/sbin/ifconfig', '-a']).splitlines():
            if line and not line[0].isspace():
                device = line.split(':', 1)[0]
                continue
            parts = line.split()
            if device is None or len(parts) < 2 or parts[0] not in ('inet', 'inet6'):
                continue
            address = common.norm_ip(parts[1])
            if address is None:
                continue
            self_addrs.add(address)
            prefix = None
            if 'netmask' in parts and parts.index('netmask') + 1 < len(parts):
                prefix = bin(int(parts[parts.index('netmask') + 1], 16)).count('1')
            elif 'prefixlen' in parts and parts.index('prefixlen') + 1 < len(parts):
                prefix = int(parts[parts.index('prefixlen') + 1])
            if prefix is not None and device != 'lo0' and not address.startswith('fe80:'):
                networks.append((ipaddress.ip_network('%s/%d' % (address, prefix), strict=False), device))
        if self_addrs:
            networks.sort(key=lambda item: item[0].prefixlen, reverse=True)
            self.self_addrs, self.networks = self_addrs, networks

    def _load_rule_descriptions(self):
        """ descriptions of the regular firewall rules by label, like scripts/filter/read_log.py """
        if not os.path.isfile(RULES_FILE) or os.path.getmtime(RULES_FILE) == self.rules_mtime:
            return
        self.rules_mtime = os.path.getmtime(RULES_FILE)
        descriptions = {}
        with open(RULES_FILE, 'rt', encoding='utf-8', errors='replace') as f_in:
            for line in f_in:
                if ' label ' in line:
                    label = line.split(' label ')[-1]
                    if label.count('"') >= 2:
                        descriptions[label.split('"')[1]] = ''.join(label.split('"')[2:]).strip().strip('# : ')
        self.rule_descr = descriptions

    def _load_generations(self):
        """ policy anchor rulesets, reloaded whenever the policy engine recorded a new one """
        try:
            mtime = os.path.getmtime(GENERATIONS_FILE)
        except OSError:
            return
        if mtime == self.generations_mtime:
            return
        try:
            with open(GENERATIONS_FILE) as f_in:
                generations = json.load(f_in)
        except (OSError, ValueError):
            return
        if isinstance(generations, list):
            self.generations = [g for g in generations if isinstance(g, dict) and isinstance(g.get('labels'), list)]
            self.generations_mtime = mtime

    def anchor_label(self, anchor, number, stamp):
        """ filterlog reports rules inside an anchor by number only (rule id 0)
            :param anchor: anchor name of the record
            :param number: rule number inside the anchor (filterlog "subrulenr")
            :param stamp: time of the record, selects the ruleset that was loaded then
            :return: label of that rule or ''
        """
        if anchor == LOCAL_ANCHOR and str(number).isdigit():
            labels = self._local_labels()
            return labels[int(number)] if int(number) < len(labels) else ''
        if anchor != POLICY_ANCHOR or not str(number).isdigit():
            return ''
        self._load_generations()
        for generation in reversed(self.generations):
            if float(generation.get('loaded') or 0) <= stamp:
                labels = generation['labels']
                number = int(number)
                return (labels[number] or '') if number < len(labels) else ''
        return ''

    def _local_labels(self):
        """ labels of the loaded Local-In anchor rules by rule number, re-read when the anchor was reloaded """
        try:
            mtime = os.stat(LOCAL_ACTIVE).st_mtime
        except OSError:
            mtime = None
        cache = getattr(self, '_local_cache', None)
        if cache is not None and cache[0] == mtime:
            return cache[1]
        labels = []
        tables = []
        try:
            out = subprocess.run(['/sbin/pfctl', '-a', LOCAL_ANCHOR, '-sr'], capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines():
                if not line.strip():
                    continue
                pos = line.find(' label "')
                labels.append(line[pos + 8:line.index('"', pos + 8)] if pos != -1 else '')
                tables.append(re.findall(r'(?:from|to) <([^>]+)>', line))
        except (OSError, subprocess.SubprocessError, ValueError):
            labels, tables = [], []
        self._local_cache = (mtime, labels)
        self._local_tables = tables
        return labels

    def local_rule_tables(self, number):
        """ :return: tables (aliases) in the source / destination of a rule of the Local-In anchor, by rule number """
        self._local_labels()
        tables = getattr(self, '_local_tables', [])
        return tables[int(number)] if str(number).isdigit() and int(number) < len(tables) else []

    def _load_leases(self):
        by_ip, by_mac = {}, {}
        if os.path.isfile(DNSMASQ_LEASES):
            with open(DNSMASQ_LEASES, errors='replace') as f_in:
                for line in f_in:
                    # IPv4: expiry mac ip hostname client-id, IPv6: expiry iaid ip hostname duid
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != '*' and common.norm_ip(parts[2]):
                        by_ip[common.norm_ip(parts[2])] = parts[3]
                        if parts[1].count(':') == 5:
                            by_mac[parts[1].lower()] = parts[3]
        for filename in KEA_LEASES:
            if os.path.isfile(filename):
                with open(filename, errors='replace') as f_in:
                    for row in csv.DictReader(f_in):
                        hostname = (row.get('hostname') or '').rstrip('.')
                        if hostname and common.norm_ip(row.get('address')):
                            by_ip[common.norm_ip(row.get('address'))] = hostname
                            if row.get('hwaddr'):
                                by_mac[row['hwaddr'].lower()] = hostname
        self.lease_by_ip.update(by_ip)
        self.lease_by_mac.update(by_mac)

    def _load_neighbours(self):
        """ address to MAC mapping: host discovery when available (covers all IPv6 addresses), else ARP / NDP """
        ip_mac = {}
        if os.path.isfile(HOSTWATCH_DB):
            try:
                conn = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=2)
                for mac, address in conn.execute('SELECT ether_address, ip_address FROM v_hosts'):
                    if mac and common.norm_ip(address):
                        ip_mac[common.norm_ip(address)] = mac.lower()
                conn.close()
            except sqlite3.Error:
                pass
        for line in run(['/usr/sbin/arp', '-an']).splitlines():
            # ? (192.168.1.10) at 00:11:22:33:44:55 on vtnet0 expires in 1180 seconds [ethernet]
            parts = line.split()
            if len(parts) >= 4 and parts[2] == 'at' and parts[3].count(':') == 5:
                ip_mac.setdefault(common.norm_ip(parts[1].strip('()')), parts[3].lower())
        for line in run(['/usr/sbin/ndp', '-an']).splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1].count(':') == 5 and common.norm_ip(parts[0]):
                ip_mac.setdefault(common.norm_ip(parts[0]), parts[1].lower())
        if ip_mac:
            self.ip_mac = ip_mac
            # addresses per MAC (IPv4 and IPv6 of one device), for the user attribution; a MAC with very many
            # addresses is a router or proxy ARP, never one device
            mac_ips = {}
            for address, mac in ip_mac.items():
                mac_ips.setdefault(mac, []).append(address)
            self.mac_ips = dict((mac, ips) for mac, ips in mac_ips.items() if len(ips) <= 16)

    def _load_dns_cache(self):
        """ reverse map of the Unbound cache, names reached via CNAME are reported as asked by the client """
        try:
            records = json.loads(run(UNBOUND_CACHE_CMD, timeout=30) or '[]')
        except ValueError:
            return
        addresses, cnames = {}, {}
        for record in records if isinstance(records, list) else []:
            if not isinstance(record, dict):
                continue
            host = str(record.get('host', '')).rstrip('.').lower()
            value = str(record.get('value', '')).strip()
            if record.get('rrtype') in ('A', 'AAAA') and common.norm_ip(value):
                addresses.setdefault(common.norm_ip(value), []).append(host)
            elif record.get('rrtype') == 'CNAME':
                cnames[value.rstrip('.').lower()] = host
        names = {}
        for address, hosts in addresses.items():
            result = []
            for host in hosts:
                for _ in range(8):
                    if host not in cnames:
                        break
                    host = cnames[host]
                if host not in result:
                    result.append(host)
            names[address] = result[:4]
        self.dns_names = names

    def note_query(self, client, qname, stamp):
        """ remember a client's recent DNS lookups, used to choose between names of a shared address """
        client = common.norm_ip(client)
        if client is None or not qname:
            return
        if len(self.queries) > 20000:
            self.queries.clear()
        self.queries.setdefault(client, collections.deque(maxlen=64)).append((stamp, qname.rstrip('.').lower()))

    def note_lease(self, ip, mac, hostname):
        ip = common.norm_ip(ip)
        if ip and hostname and hostname != '*':
            self.lease_by_ip[ip] = hostname
            if mac and mac.count(':') == 5:
                self.lease_by_mac[mac.lower()] = hostname
                self.ip_mac[ip] = mac.lower()

    def note_app(self, key, app=None, host=None):
        """ application / server name of a connection as seen by Suricata, by flow_key() of either direction """
        entry = self.apps.pop(key, None) or [None, None]
        entry[0] = app or entry[0]
        entry[1] = host or entry[1]
        self.apps[key] = entry
        while len(self.apps) > 100000:
            self.apps.popitem(last=False)

    def app_for(self, keys):
        """ :return: (app, host) for the first known key, (None, None) when none """
        for key in keys:
            for candidate in (key, common.reverse_key(key)):
                if candidate in self.apps:
                    return tuple(self.apps[candidate])
        return None, None

    def is_self(self, ip):
        return ip in self.self_addrs

    def not_routed(self, ip, egress=False):
        """ multicast or broadcast that stays on the link it arrived on (traffic of the firewall, never forwarded):
            limited broadcast, the directed broadcast of a connected network, link-local scope multicast
            (224.0.0.0/24, ff01::/16, ff02::/16) and any other multicast that does not leave on another interface
            :param egress: logged when leaving an interface (routed multicast, e.g. by a multicast proxy)
        """
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_multicast:
            if addr.version == 4:
                link_scope = int(addr) >> 8 == 0xe00000
            else:
                link_scope = (int(addr) >> 112) & 0xf <= 2
            return link_scope or not egress
        if addr.version == 4:
            if addr == ipaddress.IPv4Address('255.255.255.255'):
                return True
            for network, _device in self.networks:
                if network.version == 4 and network.prefixlen < 31 and addr == network.broadcast_address:
                    return True
        return False

    def interface_name(self, device):
        return self.ifnames.get(device, device or '')

    def policy_interface(self, label):
        """ :return: the source interface of the policy behind a rule label when it has exactly one, else '' """
        return self.policy_srcintf.get(common.policy_label_uuid(label) or '', '')

    def interface_for(self, ip):
        """ :return: name of the interface whose connected network contains the address, empty when none """
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ''
        for network, device in self.networks:
            if addr.version == network.version and addr in network:
                return self.interface_name(device)
        return ''

    def ifindex_name(self, index):
        try:
            return self.interface_name(socket.if_indextoname(int(index))) if index else ''
        except (OSError, ValueError):
            return ''

    def policy(self, label):
        """ :param label: pf rule label from the log
            :return: (policy uuid or None, name, sequence or None)
        """
        uuid = common.policy_label_uuid(label)
        if uuid == common.IMPLICIT_DENY_LABEL:
            return 'implicit_deny', 'Implicit Deny', 0
        if uuid in self.policies:
            name, sequence = self.policies[uuid]
            return uuid, name, int(sequence) if sequence.isdigit() else None
        if uuid in self.local_policies:
            return None, self.local_policy_name(uuid), None
        if str(label or '').startswith(LOCAL_ANCHOR + ':'):
            # implicit rules of the Local-In anchor: ospolicy_local:<section>:<interface>:<service> / :implicit_deny
            return None, self.local_rule_name(label), None
        return None, self.rule_descr.get(label or '', ''), None

    def local_policy_name(self, uuid):
        name, sequence = self.local_policies.get(uuid, ('', ''))
        return 'Local-In %s: %s' % (sequence, name)

    @staticmethod
    def local_rule_name(label):
        parts = str(label).split(':')
        if len(parts) >= 2 and parts[1] == 'implicit_deny':
            return 'Local-In: Implicit Deny'
        section = {'admin': 'administrative access', 'system': 'system service', 'sshlockout': 'login lockout',
                   'antilockout': 'anti-lockout', 'virusprot': 'rate limit'}.get(parts[1] if len(parts) > 1 else '', '')
        service = parts[3].upper() if len(parts) > 3 else ''
        return 'Local-In: %s' % ' '.join(x for x in (section or (parts[1] if len(parts) > 1 else ''), service) if x)

    def service(self, proto, port):
        """ most specific service object for a connection, same rules as \\OPNsense\\Policy\\ServiceResolver::lookup()
            :param proto: protocol number
            :param port: destination port
            :return: service name, "proto/port" when none matches
        """
        name = common.proto_name(proto)
        port = int(port or 0)
        best, best_score = None, None
        for service in self.services:
            score = None
            if name in ('tcp', 'udp'):
                exact = service['protocol'] == name
                if not exact and service['protocol'] != 'tcp/udp':
                    continue
                for low, high in service['dst']:
                    width = high - low
                    if low <= port <= high and width < 65534:
                        candidate = width * 4 + (0 if exact else 2) + (0 if not service['src'] else 1)
                        # a static service names the traffic (HTTPS, SNMP 161-162), not ADMIN-HTTPS / ADMIN-SNMP:
                        # the dynamic ones only when no static service covers the port
                        candidate = candidate + ((1 << 20) if service.get('dynamic') else 0)
                        score = candidate if score is None else min(score, candidate)
            elif service['protocol'] in (name, str(proto)):
                score = 0 if service['icmptype'] == 'echoreq' else (1 if service['icmptype'] is None else 2)
            if score is not None and (best_score is None or score < best_score):
                best, best_score = service['name'], score
        if best is not None:
            return best
        return '%s/%d' % (name, port) if name in ('tcp', 'udp', 'sctp') else name

    def device(self, ip):
        """ :return: (device name, mac), a device name covers all addresses sharing its MAC """
        if ip in self.self_addrs:
            return '', ''
        mac = self.ip_mac.get(ip, '')
        name = (self.device_by_ip.get(ip) or self.device_by_mac.get(mac) or self.lease_by_ip.get(ip)
                or self.lease_by_mac.get(mac) or '')
        return name, mac

    def country(self, ip):
        return self.geoip.country(ip) if self.geoip is not None else ''

    def hostname(self, client, ip):
        """ :return: name the destination address was looked up by, the client's own lookup preferred """
        names = self.dns_names.get(ip)
        if not names:
            return ''
        for _stamp, qname in reversed(self.queries.get(client, ())):
            if qname in names:
                return qname
        return names[0]

    def user(self, ip, stamp):
        """ :return: {user, user_groups, user_source} of a client address at a time (values None when unknown) """
        if not ip or ip in self.self_addrs:
            return dict(Identities.EMPTY)
        ip = common.norm_ip(ip)
        mac = self.ip_mac.get(ip or '')
        neighbours = self.mac_ips.get(mac, ()) if mac else ()
        return self.identities.lookup(ip, stamp, mac, neighbours)
