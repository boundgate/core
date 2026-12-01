#!/usr/local/bin/python3

"""
    Copyright (C) 2026 Boundgate contributors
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
    IP information for the hover cards of Log & Report (read only, no per address external requests):
      ipinfo.py lookup <ip>[,<ip>...]   country / ASN from the local database, address scope, own addresses,
                                        connected network, route, known device (devices, leases, neighbours)
                                        and threat feed tables containing the address
      ipinfo.py rdns <ip>               reverse DNS through the firewall's own resolver (1 s, cached)
      ipinfo.py build [force]           (re)build the local database when due, see below
      ipinfo.py status                  database metadata

    Local database (/var/db/ospolicy/ipinfo): the stock GeoIP updater (scripts/filter/lib/alias/geoip.py) only
    keeps network + country per country file and drops the download. When the configured GeoIP source is ipinfo
    Lite (CSV, CC BY-SA 4.0) the same URL is downloaded once more after each stock update (at most every 6 hours,
    detected by the stock statistics file) and turned into sorted ranges with country, ASN, AS name and domain.
    For other sources the country files of the stock updater are used (country only). The download URL holds an
    access token: it is never printed or logged (exceptions are logged by type only).
      v4.bin  records ">IIi"      start, end, info index (12 bytes)
      v6.bin  records ">16s16si"  start, end, info index (36 bytes)
      info.idx  ">I" offsets into info.dat, info.dat  tab separated lines
                country code, country, continent code, continent, ASN, AS name, AS domain
    Lookups are binary searches over the memory mapped files.
"""
import gzip
import hashlib
import ipaddress
import json
import mmap
import os
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import syslog
import tempfile
import time
import xml.etree.ElementTree as ET
from configparser import ConfigParser

DB_DIR = '/var/db/ospolicy/ipinfo'
ATTEMPT_FILE = '/var/db/ospolicy/ipinfo.attempt'
LOCK_FILE = '/var/run/ospolicy_ipinfo_build.lock'
RDNS_CACHE = '/tmp/ospolicy_rdns_cache.json'
GEOIP_CONF = '/usr/local/etc/filter_geoip.conf'
GEOIP_STATS = '/usr/local/share/GeoIP/alias.stats'
GEOIP_ALIAS_DIR = '/usr/local/share/GeoIP/alias'
CONFIG_FILE = '/conf/config.xml'
DNSMASQ_LEASES = '/var/db/dnsmasq.leases'
KEA_LEASES = ['/var/db/kea/kea-leases4.csv', '/var/db/kea/kea-leases6.csv']
HOSTWATCH_DB = '/var/db/hostwatch/hosts.db'
# threat feed tables of PolicyThreat (\OPNsense\PolicyThreat\ManagedAliases::FEED_PREFIX) and stock abuse tables
THREAT_TABLE = re.compile(r'^(pol_rep_[A-Za-z0-9_]{1,23}|sshlockout|virusprot)$')
REC4 = struct.Struct('>IIi')
REC6 = struct.Struct('>16s16si')
MAX_LOOKUP = 20
REBUILD_AFTER_STOCK = 6 * 3600
REBUILD_MAX_AGE = 7 * 86400
RETRY_AFTER = 3600


def run(command, timeout=5):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def norm_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip().split('%')[0]))
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------------- database

def source_url():
    """ :return: configured GeoIP download URL or None (contains a token, never print it) """
    if not os.path.isfile(GEOIP_CONF):
        return None
    cnf = ConfigParser()
    try:
        cnf.read(GEOIP_CONF)
        url = cnf.get('settings', 'url', fallback='').strip()
    except Exception:
        return None
    return url if url.lower().startswith('https://') else None


def url_hash(url):
    return hashlib.sha256((url or '').encode()).hexdigest()


def read_meta():
    try:
        with open(os.path.join(DB_DIR, 'meta.json')) as f_in:
            return json.load(f_in)
    except (OSError, ValueError):
        return {}


def stock_stamp():
    return os.path.getmtime(GEOIP_STATS) if os.path.isfile(GEOIP_STATS) else 0


def build_due(meta=None):
    """ :return: reason the database should be (re)built, None when it is current """
    meta = read_meta() if meta is None else meta
    url = source_url()
    is_ipinfo = url is not None and 'ipinfo.io/' in url
    wanted = 'ipinfo' if is_ipinfo else 'stock'
    if not is_ipinfo and stock_stamp() == 0:
        return None
    if not meta:
        return 'missing'
    if meta.get('kind') != wanted or (is_ipinfo and meta.get('url_hash') != url_hash(url)):
        return 'source changed'
    age = time.time() - float(meta.get('built', 0))
    if stock_stamp() > float(meta.get('stock_stamp', 0)) and (not is_ipinfo or age > REBUILD_AFTER_STOCK):
        return 'stock update'
    if is_ipinfo and age > REBUILD_MAX_AGE:
        return 'age'
    return None


def to_int(network):
    """ "1.2.3.0/24" => (family, start, end), None when invalid """
    address, _, prefix = network.strip().partition('/')
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    bits = 128 if family == socket.AF_INET6 else 32
    try:
        start = int.from_bytes(socket.inet_pton(family, address), 'big')
        size = bits - int(prefix) if prefix else 0
    except (OSError, ValueError):
        return None
    if not 0 <= size <= bits:
        return None
    start &= ~((1 << size) - 1)
    return (6 if bits == 128 else 4), start, start | ((1 << size) - 1)


class Builder:
    """ collects ranges and info lines, writes the database files into a directory """
    def __init__(self):
        self.infos = {}
        # ranges packed in one int per entry (start, end, index), sorting them sorts by start
        self.ranges = {4: [], 6: []}

    def info_index(self, fields):
        fields = tuple(str(x or '').replace('\t', ' ').replace('\n', ' ').strip() for x in fields)
        if fields not in self.infos:
            self.infos[fields] = len(self.infos)
        return self.infos[fields]

    def add(self, network, idx):
        parsed = to_int(network)
        if parsed is None:
            return False
        family, start, end = parsed
        bits = 32 if family == 4 else 128
        self.ranges[family].append((start << (bits + 24)) | (end << 24) | idx)
        return True

    def write(self, target):
        counts = {}
        for family, rec in ((4, REC4), (6, REC6)):
            bits = 32 if family == 4 else 128
            mask = (1 << bits) - 1
            packed = self.ranges[family]
            packed.sort()
            rows = 0
            prev = None
            with open(os.path.join(target, 'v%d.bin' % family), 'wb') as f_out:
                def flush(item):
                    if family == 4:
                        f_out.write(rec.pack(item[0], item[1], item[2]))
                    else:
                        f_out.write(rec.pack(item[0].to_bytes(16, 'big'), item[1].to_bytes(16, 'big'), item[2]))
                for value in packed:
                    idx = value & 0xffffff
                    end = (value >> 24) & mask
                    start = value >> (bits + 24)
                    if prev is not None and start <= prev[1]:
                        continue  # overlapping (nested) network, the first one wins
                    if prev is not None and start == prev[1] + 1 and idx == prev[2]:
                        prev[1] = end  # adjacent with the same information: merge
                        continue
                    if prev is not None:
                        flush(prev)
                        rows += 1
                    prev = [start, end, idx]
                if prev is not None:
                    flush(prev)
                    rows += 1
            self.ranges[family] = []
            counts['v%d' % family] = rows
        offsets = []
        with open(os.path.join(target, 'info.dat'), 'wb') as f_out:
            for fields in sorted(self.infos, key=self.infos.get):
                offsets.append(f_out.tell())
                f_out.write(('\t'.join(fields) + '\n').encode())
        with open(os.path.join(target, 'info.idx'), 'wb') as f_out:
            f_out.write(struct.pack('>%dI' % len(offsets), *offsets))
        counts['info'] = len(offsets)
        return counts


def build_from_ipinfo(builder, url, workdir):
    """ download the ipinfo Lite CSV (gzip) and add its networks, :return: True on success """
    import requests
    filename = os.path.join(workdir, 'download.csv.gz')
    try:
        with requests.get(url, stream=True, timeout=(15, 300)) as response:
            if response.status_code != 200:
                syslog.syslog(syslog.LOG_ERR, 'ip information database: download failed (HTTP %d)' % response.status_code)
                return False
            with open(filename, 'wb') as f_out:
                for chunk in response.iter_content(chunk_size=1 << 20):
                    f_out.write(chunk)
    except Exception as exc:
        # the message of a requests exception contains the URL (and token), log the type only
        syslog.syslog(syslog.LOG_ERR, 'ip information database: download failed (%s)' % type(exc).__name__)
        return False
    import csv
    try:
        with gzip.open(filename, 'rt', encoding='utf-8', errors='replace', newline='') as f_in:
            reader = csv.reader(f_in)
            header = next(reader)
            col = {name: idx for idx, name in enumerate(header)}
            if 'network' not in col:
                syslog.syslog(syslog.LOG_ERR, 'ip information database: unknown file format')
                return False
            names = ['country_code', 'country', 'continent_code', 'continent', 'asn', 'as_name', 'as_domain']
            pick = [col.get(name) for name in names]
            net_col = col['network']
            width = len(header)
            for row in reader:
                if len(row) < width:
                    continue
                builder.add(row[net_col], builder.info_index([row[i] if i is not None else '' for i in pick]))
    except (OSError, EOFError, gzip.BadGzipFile, StopIteration) as exc:
        syslog.syslog(syslog.LOG_ERR, 'ip information database: unreadable download (%s)' % type(exc).__name__)
        return False
    finally:
        if os.path.exists(filename):
            os.unlink(filename)
    return True


def build_from_stock(builder):
    """ country only, from the per country files of the stock GeoIP updater """
    if not os.path.isdir(GEOIP_ALIAS_DIR):
        return False
    for filename in os.listdir(GEOIP_ALIAS_DIR):
        parts = filename.split('-')
        if len(parts) != 2 or len(parts[0]) != 2 or parts[1] not in ('IPv4', 'IPv6'):
            continue
        idx = builder.info_index([parts[0], '', '', '', '', '', ''])
        with open(os.path.join(GEOIP_ALIAS_DIR, filename)) as f_in:
            for line in f_in:
                builder.add(line, idx)
    return True


def build(force=False):
    meta = read_meta()
    reason = 'forced' if force else build_due(meta)
    if reason is None:
        return {'status': 'current', 'meta': meta}
    if not force and os.path.isfile(ATTEMPT_FILE) and time.time() - os.path.getmtime(ATTEMPT_FILE) < RETRY_AFTER:
        return {'status': 'waiting', 'reason': reason}
    os.makedirs(os.path.dirname(DB_DIR), mode=0o755, exist_ok=True)
    lock = open(LOCK_FILE, 'a+')
    try:
        import fcntl
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {'status': 'busy'}
    with open(ATTEMPT_FILE, 'w') as f_out:
        f_out.write(str(time.time()))
    url = source_url()
    stamp = stock_stamp()
    workdir = tempfile.mkdtemp(prefix='ipinfo.', dir=os.path.dirname(DB_DIR))
    try:
        builder = Builder()
        kind = None
        if url is not None and 'ipinfo.io/' in url and build_from_ipinfo(builder, url, workdir):
            kind = 'ipinfo'
        elif build_from_stock(builder):
            kind = 'stock'
        if kind is None:
            return {'status': 'failed'}
        counts = builder.write(workdir)
        meta = {
            'kind': kind, 'built': time.time(), 'stock_stamp': stamp, 'counts': counts,
            'url_hash': url_hash(url) if kind == 'ipinfo' else '',
            'attribution': 'IPinfo' if kind == 'ipinfo' else '',
        }
        with open(os.path.join(workdir, 'meta.json'), 'w') as f_out:
            json.dump(meta, f_out)
        os.chmod(workdir, 0o755)
        old = DB_DIR + '.old'
        if os.path.isdir(old):
            shutil.rmtree(old)
        if os.path.isdir(DB_DIR):
            os.rename(DB_DIR, old)
        os.rename(workdir, DB_DIR)
        shutil.rmtree(old, ignore_errors=True)
        syslog.syslog(syslog.LOG_NOTICE, 'ip information database built from %s (%d IPv4, %d IPv6 ranges)' % (
            kind, counts['v4'], counts['v6']))
        return {'status': 'ok', 'reason': reason, 'meta': meta}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def trigger_build():
    """ start a background build when due, the lookup never waits for it """
    if build_due() is None:
        return False
    if os.path.isfile(ATTEMPT_FILE) and time.time() - os.path.getmtime(ATTEMPT_FILE) < RETRY_AFTER:
        return False
    subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), 'build'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True
    )
    return True


class GeoDB:
    def __init__(self):
        self.meta = read_meta()
        self.maps = {}
        self.info_map = None
        self.offsets = None

    def _map(self, name):
        if name not in self.maps:
            try:
                with open(os.path.join(DB_DIR, name), 'rb') as f_in:
                    size = os.fstat(f_in.fileno()).st_size
                    self.maps[name] = mmap.mmap(f_in.fileno(), 0, access=mmap.ACCESS_READ) if size else None
            except (OSError, ValueError):
                self.maps[name] = None
        return self.maps[name]

    def lookup(self, addr):
        family = addr.version
        data = self._map('v%d.bin' % family)
        if data is None:
            return None
        rec = REC4 if family == 4 else REC6
        key = int(addr) if family == 4 else addr.packed
        low, high = 0, len(data) // rec.size - 1
        found = -1
        while low <= high:
            mid = (low + high) // 2
            start = rec.unpack_from(data, mid * rec.size)[0]
            if start <= key:
                found = mid
                low = mid + 1
            else:
                high = mid - 1
        if found < 0:
            return None
        _start, end, idx = rec.unpack_from(data, found * rec.size)
        if end < key:
            return None
        info = self._map('info.dat')
        index = self._map('info.idx')
        if info is None or index is None or idx * 4 + 4 > len(index):
            return None
        offset = struct.unpack_from('>I', index, idx * 4)[0]
        line = info[offset:info.find(b'\n', offset)].decode('utf-8', 'replace').split('\t')
        line += [''] * (7 - len(line))
        result = {
            'country_code': line[0], 'country': line[1], 'continent_code': line[2], 'continent': line[3],
            'asn': line[4], 'as_name': line[5], 'as_domain': line[6],
        }
        if family == 4:
            result['range'] = '%s - %s' % (ipaddress.IPv4Address(_start), ipaddress.IPv4Address(end))
        else:
            result['range'] = '%s - %s' % (ipaddress.IPv6Address(_start), ipaddress.IPv6Address(end))
        return result


# ---------------------------------------------------------------------------------------------- local sources

def scope_of(addr):
    """ :return: (scope key, global flag) of an address """
    checks = [
        ('loopback', addr.is_loopback), ('link_local', addr.is_link_local), ('multicast', addr.is_multicast),
        ('unspecified', addr.is_unspecified),
    ]
    if addr.version == 4:
        checks += [
            ('private', any(addr in ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))),
            ('cgnat', addr in ipaddress.ip_network('100.64.0.0/10')),
            ('documentation', any(addr in ipaddress.ip_network(n) for n in
                                  ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'))),
        ]
    else:
        checks += [
            ('ula', addr in ipaddress.ip_network('fc00::/7')),
            ('documentation', addr in ipaddress.ip_network('2001:db8::/32')),
        ]
    for key, match in checks:
        if match:
            return key, False
    if addr.is_global:
        return 'public', True
    return 'reserved', False


class Local:
    """ lazy loaded local sources """
    def __init__(self):
        self._config = None
        self._ifconfig = None
        self._leases = None
        self._neighbours = None
        self.active = set()

    @property
    def config(self):
        if self._config is None:
            try:
                self._config = ET.parse(CONFIG_FILE).getroot()
            except (ET.ParseError, OSError):
                self._config = ET.Element('opnsense')
        return self._config

    def interfaces(self):
        """ :return: device => (identifier, description) of assigned interfaces """
        result = {}
        node = self.config.find('interfaces')
        for item in (node if node is not None else []):
            if item.findtext('if'):
                result[item.findtext('if')] = (item.tag, item.findtext('descr') or item.tag.upper())
        return result

    @property
    def ifconfig(self):
        """ :return: (own addresses {ip: (device, prefix)}, connected networks [(network, device)]) """
        if self._ifconfig is None:
            own, networks = {}, []
            device = None
            for line in run(['/sbin/ifconfig', '-a']).splitlines():
                if line and not line[0].isspace():
                    device = line.split(':', 1)[0]
                    continue
                parts = line.split()
                if device is None or len(parts) < 2 or parts[0] not in ('inet', 'inet6'):
                    continue
                address = norm_ip(parts[1])
                if address is None:
                    continue
                prefix = None
                if 'netmask' in parts and parts.index('netmask') + 1 < len(parts):
                    prefix = bin(int(parts[parts.index('netmask') + 1], 16)).count('1')
                elif 'prefixlen' in parts and parts.index('prefixlen') + 1 < len(parts):
                    prefix = int(parts[parts.index('prefixlen') + 1])
                own.setdefault(address, (device, prefix))
                if prefix is not None and device != 'lo0' and not address.startswith('fe80:'):
                    networks.append((ipaddress.ip_network('%s/%d' % (address, prefix), strict=False), device))
            networks.sort(key=lambda item: item[0].prefixlen, reverse=True)
            self._ifconfig = (own, networks)
        return self._ifconfig

    def devices(self):
        result = []
        for node in self.config.findall('OPNsense/PolicyNet/Devices/devices/device'):
            result.append({
                'uuid': node.get('uuid', ''), 'name': node.findtext('name') or '',
                'mac': (node.findtext('mac') or '').lower(), 'ipv4': norm_ip(node.findtext('ipv4') or '') or '',
                'ipv6': (node.findtext('ipv6') or '').lower(), 'duid': (node.findtext('duid') or '').lower(),
                'dns_name': node.findtext('dns_name') or '', 'interface': node.findtext('interface') or '',
                'description': node.findtext('description') or '',
            })
        return result

    @property
    def leases(self):
        """ :return: list of {address, mac, duid, hostname, expire, family} """
        if self._leases is None:
            leases = []
            if os.path.isfile(DNSMASQ_LEASES):
                with open(DNSMASQ_LEASES, errors='replace') as f_in:
                    for line in f_in:
                        # IPv4: expiry mac ip hostname client-id, IPv6: expiry iaid ip hostname duid
                        parts = line.split()
                        if len(parts) < 4 or norm_ip(parts[2]) is None:
                            continue
                        is_v6 = ':' in parts[2]
                        leases.append({
                            'address': norm_ip(parts[2]), 'mac': '' if is_v6 else parts[1].lower(),
                            'duid': parts[4].lower() if is_v6 and len(parts) > 4 else '',
                            'hostname': '' if parts[3] == '*' else parts[3],
                            'expire': int(parts[0]) if parts[0].isdigit() else 0, 'server': 'dnsmasq',
                        })
            for filename in KEA_LEASES:
                if os.path.isfile(filename):
                    import csv
                    with open(filename, errors='replace') as f_in:
                        for row in csv.DictReader(f_in):
                            if norm_ip(row.get('address')) is None:
                                continue
                            leases.append({
                                'address': norm_ip(row.get('address')), 'mac': (row.get('hwaddr') or '').lower(),
                                'duid': (row.get('duid') or '').lower(),
                                'hostname': (row.get('hostname') or '').rstrip('.'),
                                'expire': int(row['expire']) if str(row.get('expire', '')).isdigit() else 0,
                                'server': 'kea',
                            })
            self._leases = leases
        return self._leases

    @property
    def neighbours(self):
        """ :return: list of {address, mac, device, vendor, last_seen, source} """
        if self._neighbours is None:
            rows, seen = [], set()
            if os.path.isfile(HOSTWATCH_DB):
                try:
                    conn = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=1)
                    for ifname, address, mac, vendor, last_seen in conn.execute(
                            'SELECT interface_name, ip_address, ether_address, organization_name, last_seen FROM v_hosts'):
                        address = norm_ip(address)
                        if address and mac:
                            seen.add(address)
                            rows.append({'address': address, 'mac': mac.lower(), 'device': ifname or '',
                                         'vendor': vendor or '', 'last_seen': str(last_seen or ''), 'source': 'hostwatch'})
                    conn.close()
                except sqlite3.Error:
                    pass
            for line in run(['/usr/sbin/arp', '-an']).splitlines():
                # ? (192.0.2.10) at 00:11:22:33:44:55 on vtnet0 expires in 1180 seconds [ethernet]
                parts = line.split()
                address = norm_ip(parts[1].strip('()')) if len(parts) > 1 else None
                if address and len(parts) >= 6 and parts[3].count(':') == 5:
                    self.active.add(address)
                if address and len(parts) >= 6 and parts[3].count(':') == 5 and address not in seen:
                    seen.add(address)
                    rows.append({'address': address, 'mac': parts[3].lower(), 'device': parts[5], 'vendor': '',
                                 'last_seen': '', 'source': 'arp'})
            for line in run(['/usr/sbin/ndp', '-an']).splitlines()[1:]:
                parts = line.split()
                address = norm_ip(parts[0]) if parts else None
                if address and len(parts) >= 3 and parts[1].count(':') == 5:
                    self.active.add(address)
                if address and len(parts) >= 3 and parts[1].count(':') == 5 and address not in seen:
                    seen.add(address)
                    rows.append({'address': address, 'mac': parts[1].lower(), 'device': parts[2], 'vendor': '',
                                 'last_seen': '', 'source': 'ndp'})
            self._neighbours = rows
        return self._neighbours

    def route(self, ip):
        """ :return: {'interface': device, 'gateway': address} of the route to an address """
        result = {}
        for line in run(['/sbin/route', '-n', 'get', ip], timeout=2).splitlines():
            key, _, value = line.strip().partition(':')
            if key in ('interface', 'gateway') and value.strip():
                result[key] = value.strip()
        return result


def v6_matches(reserved, address):
    """ a reserved IPv6 address may be a host part like ::50, which follows prefix changes """
    reserved = norm_ip(reserved)
    if reserved is None:
        return False
    if reserved == address:
        return True
    packed = ipaddress.IPv6Address(reserved).packed
    return packed[:8] == b'\0' * 8 and packed[8:] == ipaddress.IPv6Address(address).packed[8:]


def duid_mac(duid):
    """ link layer address at the end of a DUID-LLT / DUID-LL (type 1 or 3, hardware type ethernet) """
    parts = duid.split(':')
    if len(parts) >= 10 and parts[0:2] in (['00', '01'], ['00', '03']) and parts[2:4] == ['00', '01']:
        return ':'.join(parts[-6:])
    return ''


def device_info(local, ip):
    """ known device of a local address: reservation, leases, neighbour entries and the device's other addresses """
    lease = next((x for x in local.leases if x['address'] == ip), None)
    neighbour = next((x for x in local.neighbours if x['address'] == ip), None)
    mac = (neighbour or {}).get('mac') or (lease or {}).get('mac') or ''
    if not mac and lease and lease.get('duid'):
        mac = duid_mac(lease['duid'])
    duid = (lease or {}).get('duid', '')
    device = None
    for item in local.devices():
        if (mac and item['mac'] == mac) or (duid and item['duid'] == duid) or item['ipv4'] == ip or \
                (':' in ip and item['ipv6'] and v6_matches(item['ipv6'], ip)):
            device = item
            break
    if device is not None and not mac:
        mac = device['mac']
    if device is not None and not duid:
        duid = device['duid']
    if not (lease or neighbour or device):
        return None

    # all addresses of the same device: by MAC (neighbours, leases), by DUID (DHCPv6 leases), reservations;
    # "current" when in the ARP / NDP table or leased now, else the last time host discovery saw it
    addresses = {}
    now = time.time()

    def note(address, source, last_seen=''):
        address = norm_ip(address)
        if address is None or address == ip or ipaddress.ip_address(address).is_link_local:
            return
        entry = addresses.setdefault(address, {'address': address, 'sources': [], 'last_seen': '', 'current': False})
        if source not in entry['sources']:
            entry['sources'].append(source)
        entry['last_seen'] = max(entry['last_seen'], last_seen)
        entry['current'] = entry['current'] or address in local.active or source == 'lease'
    for item in local.neighbours:
        if mac and item['mac'] == mac:
            note(item['address'], 'neighbour', item['last_seen'])
    for item in local.leases:
        if ((mac and item['mac'] == mac) or (duid and item['duid'] == duid) or
                (mac and item['duid'] and duid_mac(item['duid']) == mac)) and (not item['expire'] or item['expire'] > now):
            note(item['address'], 'lease')
    if device is not None and device['ipv4']:
        note(device['ipv4'], 'reserved')

    vendor = (neighbour or {}).get('vendor', '')
    if not vendor and mac:
        vendor = next((x['vendor'] for x in local.neighbours if x['mac'] == mac and x['vendor']), '')
    reserved = device is not None and (device['ipv4'] == ip or (':' in ip and bool(device['ipv6']) and
                                                                 v6_matches(device['ipv6'], ip)))
    hostname = (lease or {}).get('hostname', '')
    if not hostname:
        hostname = next((x['hostname'] for x in local.leases if x['hostname'] and (
            (mac and x['mac'] == mac) or (duid and x['duid'] == duid))), '')
    return {
        'name': device['name'] if device else '',
        'uuid': device['uuid'] if device else '',
        'description': device['description'] if device else '',
        'dns_name': device['dns_name'] if device else '',
        'interface': device['interface'] if device else '',
        'hostname': hostname,
        'mac': mac,
        'duid': duid,
        'vendor': vendor,
        'reserved': reserved,
        'lease': {'expire': lease['expire'], 'server': lease['server']} if lease else None,
        'last_seen': (neighbour or {}).get('last_seen', ''),
        'seen_on': (neighbour or {}).get('device', ''),
        'addresses': sorted(addresses.values(), key=lambda a: (not a['current'], ':' in a['address'],
                                                                 a['address'])),
        'detected': detected_os(mac),
    }


ASSETS_DB = '/var/db/policynet/assets.db'


def detected_os(mac):
    """ OS / device type of the Asset Identity Center's passive detection (scripts/policy_assets) or None """
    if not mac or not os.path.isfile(ASSETS_DB):
        return None
    try:
        conn = sqlite3.connect('file:%s?mode=ro' % ASSETS_DB, uri=True, timeout=2)
        row = conn.execute('SELECT family, os, version, icon, device_type, type_label, confidence FROM assets '
                           'WHERE mac = ?', (mac.lower(),)).fetchone()
        conn.close()
    except sqlite3.Error:
        return None
    if not row or not row[1]:
        return None
    return {'family': row[0], 'os': row[1], 'version': row[2], 'icon': row[3], 'device_type': row[4],
            'type_label': row[5], 'confidence': row[6]}


def threat_tables():
    return [t.strip() for t in run(['/sbin/pfctl', '-sT']).split() if THREAT_TABLE.match(t.strip())]


def threat_matches(tables, ips):
    """ :return: ip => [tables containing it], one "pfctl -T test -v" per table for all addresses """
    result = {ip: [] for ip in ips}
    for table in tables:
        output = run(['/sbin/pfctl', '-t', table, '-T', 'test', '-v'] + ips)
        for line in output.splitlines():
            parts = line.split()
            # "M  1.2.3.4" for a match, " 1.2.3.4" (no flag) for a miss
            if len(parts) == 2 and parts[0] == 'M' and norm_ip(parts[1]) in result:
                result[norm_ip(parts[1])].append(table)
    return result


# predefined address objects (OPNsense/Policy/PredefinedAddresses.php) the card names when they hold the address
PREDEFINED_TABLES = ['Private_IPv4_Ranges', 'Public_IPv4_Ranges']


def lookup(ips):
    local = Local()
    geo = GeoDB()
    interfaces = local.interfaces()
    own, networks = local.ifconfig
    tables = threat_tables()
    threats = threat_matches(tables, ips) if tables else {}
    loaded = set(t.strip() for t in run(['/sbin/pfctl', '-sT']).split())
    predefined = [t for t in PREDEFINED_TABLES if t in loaded]
    objects = threat_matches(predefined, ips) if predefined else {}
    results = {}
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        scope, is_global = scope_of(addr)
        entry = {'ip': ip, 'version': addr.version, 'scope': scope, 'global': is_global}
        if ip in own:
            device, prefix = own[ip]
            ifkey, descr = interfaces.get(device, ('', ''))
            entry['self'] = {'device': device, 'interface': ifkey, 'descr': descr,
                             'prefix': prefix, 'loopback': device == 'lo0'}
        for network, device in networks:
            if addr.version == network.version and addr in network:
                ifkey, descr = interfaces.get(device, ('', ''))
                entry['network'] = {'subnet': str(network), 'device': device, 'interface': ifkey, 'descr': descr}
                break
        if 'self' not in entry and not addr.is_multicast and not addr.is_unspecified:
            if 'network' in entry or not is_global:
                info = device_info(local, ip)
                if info is not None:
                    entry['host'] = info
            if 'network' not in entry and not addr.is_loopback:
                route = local.route(ip)
                if route.get('interface'):
                    ifkey, descr = interfaces.get(route['interface'], ('', ''))
                    entry['route'] = dict(route, interface=ifkey, descr=descr, device=route['interface'])
        if is_global:
            entry['geo'] = geo.lookup(addr)
        entry['threats'] = threats.get(ip, [])
        entry['objects'] = objects.get(ip, [])
        results[ip] = entry
    meta = geo.meta
    return {
        'status': 'ok',
        'results': results,
        'database': {
            'kind': meta.get('kind', ''), 'built': int(meta.get('built', 0)) or None,
            'attribution': meta.get('attribution', ''), 'rebuilding': trigger_build(),
        },
        'threat_tables': tables,
    }


# ---------------------------------------------------------------------------------------------- reverse DNS

def rdns(ip):
    now = time.time()
    try:
        with open(RDNS_CACHE) as f_in:
            cache = json.load(f_in)
    except (OSError, ValueError):
        cache = {}
    if not isinstance(cache, dict):
        cache = {}
    hit = cache.get(ip)
    if isinstance(hit, list) and len(hit) == 3 and hit[0] > now:
        return {'status': hit[1], 'names': hit[2], 'cached': True}
    names, status = [], 'none'
    try:
        import dns.resolver
        import dns.reversename
        resolver = dns.resolver.Resolver()
        # the firewall's own resolver only (Unbound / dnsmasq), not the upstream fallbacks of resolv.conf
        local = [ns for ns in resolver.nameservers if ns in ('127.0.0.1', '::1')]
        if local:
            resolver.nameservers = local[:1]
        resolver.lifetime = 0.9
        resolver.timeout = 0.9
        answer = resolver.resolve(dns.reversename.from_address(ip), 'PTR')
        names = [str(r.target).rstrip('.') for r in answer][:4]
        status = 'ok' if names else 'none'
    except Exception as exc:
        status = 'timeout' if type(exc).__name__ in ('LifetimeTimeout', 'Timeout') else 'none'
    ttl = 3600 if status == 'ok' else (60 if status == 'timeout' else 900)
    cache = {k: v for k, v in cache.items() if isinstance(v, list) and len(v) == 3 and v[0] > now}
    if len(cache) > 5000:
        cache = dict(sorted(cache.items(), key=lambda item: item[1][0])[-4000:])
    cache[ip] = [now + ttl, status, names]
    try:
        tmp = RDNS_CACHE + '.%d' % os.getpid()
        with open(tmp, 'w') as f_out:
            json.dump(cache, f_out)
        os.chmod(tmp, 0o600)
        os.rename(tmp, RDNS_CACHE)
    except OSError:
        pass
    return {'status': status, 'names': names, 'cached': False}


def parse_ips(arg):
    result = []
    for value in (arg or '').split(','):
        ip = norm_ip(value)
        if ip and ip not in result:
            result.append(ip)
    return result[:MAX_LOOKUP]


if __name__ == '__main__':
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command == 'lookup':
        ips = parse_ips(sys.argv[2] if len(sys.argv) > 2 else '')
        print(json.dumps(lookup(ips) if ips else {'status': 'error', 'message': 'no valid address'}))
    elif command == 'rdns':
        ips = parse_ips(sys.argv[2] if len(sys.argv) > 2 else '')
        print(json.dumps(dict(rdns(ips[0]), ip=ips[0]) if ips else {'status': 'error'}))
    elif command == 'build':
        print(json.dumps(build(force=len(sys.argv) > 2 and sys.argv[2] == 'force')))
    elif command == 'status':
        print(json.dumps({'meta': read_meta(), 'due': build_due()}))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: ipinfo.py lookup|rdns|build|status'}))
