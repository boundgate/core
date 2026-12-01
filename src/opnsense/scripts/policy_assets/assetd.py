#!/usr/local/bin/python3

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
    Passive device detection of the Asset Identity Center (no active scanning).

    One tcpdump(1) per interface with device detection (LAN role by default, see DeviceDiscovery), inbound only,
    not promiscuous, with a kernel BPF filter that only passes:
      DHCPv4 / DHCPv6 client messages     option 55 / 60 / 12 / 81, ORO / vendor class / FQDN
      mDNS, NetBIOS name service, SSDP    host names, services, device model, UPnP SERVER / USER-AGENT
      LLDP, CDP                           system name / description / capabilities
      TCP SYN (1 in 8, by source port)    TTL, window, option layout (p0f style, own rules)
      controller traffic / discovery      CAPWAP UDP 5246/5247, PAPI UDP 8211, UDP 29810 to controllers,
                                          discovery announcements UDP 10001 / 5678 (model, firmware, identity)
    Every 2 minutes the new lines of the IPS eve logs are read for HTTP User-Agents and TLS client fingerprints of
    LAN clients, and the Log & Report DNS log for vendor update / connectivity check domains (mapped to a MAC by
    the ARP / NDP table).
    Optional active probe (off by default): SNMP system group (sysDescr, sysObjectID, sysName, sysServices) of devices
    on these interfaces, v2c or v3, at most every 6 hours per device, end systems identified with confidence skipped.
    Observations are kept per MAC and source in /var/db/policynet/assets.db and classified (classify.py) into
    OS, version, device type and a confidence with the evidence list.
    Identity data of devices not seen for "Forget devices offline for" days (default 30, 0 = never) is deleted
    hourly; "Delete" in the Asset Identity Center deletes it at once and hides the device until it is seen again.

    assetd.py reclassify                 classify all devices again (after fingerprint table updates)
    assetd.py forget <mac>[,<mac>...]    delete the identity data of devices, hide them until they are seen again
    assetd.py prune [days]               delete the identity data of devices not seen for days (default: settings)
"""
import ipaddress
import json
import os
import re
import signal
import sqlite3
import struct
import subprocess
import sys
import syslog
import threading
import time
import queue
import shutil
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify  # noqa: E402

DB_DIR = '/var/db/policynet'
DB_FILE = DB_DIR + '/assets.db'
HOSTWATCH_DB = '/var/db/hostwatch/hosts.db'
LEASE_FILE = '/var/db/dnsmasq.leases'
EVE_GLOB_DIR = '/var/log/policy_ips'
IFACE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'interfaces.php')

FLUSH_INTERVAL = 15
IFACE_INTERVAL = 120
LOG_INTERVAL = 120
RECLASSIFY_INTERVAL = 1800
SAME_VALUE_REWRITE = 600        # an unchanged observation is written at most every 10 minutes
MAX_ROWS_PER_SOURCE = 6         # distinct values kept per MAC and source (user agents, TCP signatures, ...)
PRUNE_INTERVAL = 3600           # forget devices offline for longer than the retention (settings: forget_days)
FORGOTTEN_KEEP = 31 * 86400     # deleted devices stay hidden at most this long (beyond the 720 h list window)
EVE_FIRST_READ = 4 * 1024 * 1024
EVE_MAX_READ = 16 * 1024 * 1024

UDP_PORTS = ('(udp and (dst port 67 or dst port 547 or port 5353 or dst port 137 or dst port 1900 or dst port 5246 '
             'or dst port 5247 or dst port 8211 or dst port 29810 or dst port 5678 or port 10001)) ')
BPF = (UDP_PORTS +
       'or (ip and tcp and tcp[13] & 0x12 = 0x02 and (tcp[0:2] & 0x7) = 0) '
       'or (ip6 and ip6[6] = 6 and ip6[53] & 0x12 = 0x02 and (ip6[40:2] & 0x7) = 0) '
       'or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc')
BPF_NO_TCP = (UDP_PORTS +
              'or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc')

SCHEMA = """
CREATE TABLE IF NOT EXISTS observations (
    mac TEXT NOT NULL,
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    first REAL NOT NULL,
    last REAL NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (mac, source, key)
);
CREATE TABLE IF NOT EXISTS assets (
    mac TEXT PRIMARY KEY,
    family TEXT,
    os TEXT,
    version TEXT,
    icon TEXT,
    device_type TEXT,
    type_label TEXT,
    confidence INTEGER,
    evidence TEXT,
    names TEXT,
    updated REAL
);
CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY,
    value TEXT
);
-- devices deleted in the Asset Identity Center: hidden from the device lists until seen after this time
CREATE TABLE IF NOT EXISTS forgotten (
    mac TEXT PRIMARY KEY,
    time REAL NOT NULL
);
"""

running = True


def log(msg, prio=syslog.LOG_NOTICE):
    syslog.syslog(prio, msg)


def open_db():
    os.makedirs(DB_DIR, mode=0o750, exist_ok=True)
    conn = sqlite3.connect(DB_FILE, timeout=30)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.executescript(SCHEMA)
    return conn


# ---------------------------------------------------------------------------------------------------------------
# packet parsing
# ---------------------------------------------------------------------------------------------------------------

def mac_str(raw):
    return ':'.join('%02x' % b for b in raw)


def dns_name(buf, offset, depth=0):
    """ :return: (name, offset after the name) of a DNS wire name with compression """
    labels = []
    end = None
    jumps = 0
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(buf) or jumps > 10:
                break
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | buf[offset + 1]
            jumps += 1
            continue
        labels.append(buf[offset + 1:offset + 1 + length].decode('utf-8', 'replace'))
        offset += 1 + length
    return '.'.join(labels), (end if end is not None else offset)


def parse_dhcp4(payload):
    if len(payload) < 240 or payload[0] != 1 or payload[236:240] != b'\x63\x82\x53\x63':
        return None
    mac = mac_str(payload[28:34])
    opts = {}
    i = 240
    while i < len(payload):
        code = payload[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        length = payload[i + 1]
        opts[code] = payload[i + 2:i + 2 + length]
        i += 2 + length
    msg = opts.get(53, b'\x00')[0] if opts.get(53) else 0
    if msg not in (1, 3, 8):    # discover, request, inform
        return None
    value = {'prl': list(opts.get(55, b'')), 'msg': msg}
    if 60 in opts:
        value['vendor'] = opts[60].decode('utf-8', 'replace').strip('\x00')
    if 12 in opts:
        value['hostname'] = opts[12].decode('utf-8', 'replace').strip('\x00')
    if 81 in opts and len(opts[81]) > 3:
        raw = opts[81][3:]
        if opts[81][0] & 0x04:
            value['fqdn'] = dns_name(raw, 0)[0]
        else:
            value['fqdn'] = raw.decode('utf-8', 'replace').strip('\x00')
    if 57 in opts and len(opts[57]) == 2:
        value['max_size'] = struct.unpack('!H', opts[57])[0]
    if 77 in opts:
        value['user_class'] = opts[77].decode('utf-8', 'replace')
    return mac, 'dhcp', 'fp', value


def parse_dhcp6(payload, src_mac):
    if len(payload) < 4 or payload[0] not in (1, 3, 5, 6, 11):
        return None
    value = {'msg': payload[0]}
    i = 4
    while i + 4 <= len(payload):
        code, length = struct.unpack('!HH', payload[i:i + 4])
        data = payload[i + 4:i + 4 + length]
        if code == 6:
            value['oro'] = [struct.unpack('!H', data[j:j + 2])[0] for j in range(0, len(data) - 1, 2)]
        elif code == 16 and len(data) >= 4:
            value['pen'] = struct.unpack('!I', data[:4])[0]
            strings = []
            j = 4
            while j + 2 <= len(data):
                slen = struct.unpack('!H', data[j:j + 2])[0]
                strings.append(data[j + 2:j + 2 + slen].decode('utf-8', 'replace'))
                j += 2 + slen
            value['vendor'] = strings
        elif code == 39 and len(data) > 1:
            value['fqdn'] = dns_name(data, 1)[0]
        elif code == 1:
            value['duid'] = data.hex()
        i += 4 + length
    return src_mac, 'dhcp6', 'fp', value


def parse_mdns(payload, src_mac):
    if len(payload) < 12:
        return None
    flags, qd, an, ns, ar = struct.unpack('!HHHHH', payload[2:12])
    if not flags & 0x8000:      # responses (announcements) only
        return None
    offset = 12
    for _ in range(qd):
        _, offset = dns_name(payload, offset)
        offset += 4
    names, services, model = set(), set(), ''
    for _ in range(an + ns + ar):
        if offset + 10 > len(payload):
            break
        rname, offset = dns_name(payload, offset)
        if offset + 10 > len(payload):
            break
        rtype, _, _, rdlen = struct.unpack('!HHIH', payload[offset:offset + 10])
        rdata_off = offset + 10
        rdata = payload[rdata_off:rdata_off + rdlen]
        offset = rdata_off + rdlen
        lname = rname.lower()
        if rtype in (1, 28) and lname.endswith('.local') and lname.count('.') == 1:
            names.add(rname)
        elif rtype == 12:
            target = dns_name(payload, rdata_off)[0]
            m = re.search(r'(_[a-z0-9-]+\._(tcp|udp))\.local$', target.lower())
            if m and not lname.startswith('_services._dns-sd'):
                services.add(m.group(1))
            elif lname.startswith('_services._dns-sd'):
                m = re.match(r'(_[a-z0-9-]+\._(tcp|udp))\.local$', target.lower())
                if m:
                    services.add(m.group(1))
        elif rtype == 33 and len(rdata) > 6:
            host = dns_name(payload, rdata_off + 6)[0]
            if host.lower().endswith('.local'):
                names.add(host)
        elif rtype == 16 and '_device-info._tcp' in lname:
            j = 0
            while j < len(rdata):
                slen = rdata[j]
                entry = rdata[j + 1:j + 1 + slen].decode('utf-8', 'replace')
                if entry.lower().startswith('model='):
                    model = entry[6:]
                j += 1 + slen
    if not (names or services or model):
        return None
    value = {'names': sorted(names)[:8], 'services': sorted(services)[:24]}
    if model:
        value['model'] = model
    return src_mac, 'mdns', 'announce', value


def nb_decode(encoded):
    if len(encoded) != 32:
        return '', 0
    raw = bytes(((ord(encoded[i]) - 65) << 4) | (ord(encoded[i + 1]) - 65) for i in range(0, 32, 2))
    return raw[:15].decode('ascii', 'replace').strip(), raw[15]


def parse_netbios(payload, src_mac):
    if len(payload) < 13:
        return None
    flags, qd = struct.unpack('!HH', payload[2:6])
    opcode = (flags >> 11) & 0xF
    if flags & 0x8000 or opcode not in (5, 8, 9) or qd < 1:   # registration / refresh requests
        return None
    if payload[12] != 32 or len(payload) < 13 + 32:
        return None
    try:
        name, suffix = nb_decode(payload[13:45].decode('ascii'))
    except (UnicodeDecodeError, ValueError):
        return None
    if suffix != 0 or not name:
        return None
    # the NB flags of the additional record tell group names (workgroup) from unique names
    group = False
    try:
        group = bool(payload[-6] & 0x80)
    except IndexError:
        pass
    return src_mac, 'netbios', 'group' if group else 'name', {'name': name, 'group': group}


def parse_ssdp(payload, src_mac):
    text = payload[:1500].decode('utf-8', 'replace')
    m = re.search(r'^(?:SERVER|USER-AGENT):[ \t]*(.+?)\r?$', text, re.IGNORECASE | re.MULTILINE)
    value = {'server': m.group(1).strip()[:200]} if m else {}
    if text.startswith('NOTIFY'):
        # what the device announces itself as (device / service type), not what it searches for
        nt = re.search(r'^NT:[ \t]*(urn:\S+)\r?$', text, re.IGNORECASE | re.MULTILINE)
        if nt:
            value['nt'] = nt.group(1)[:160]
    if not value:
        return None
    key = (value.get('server') or '')[:48] + '|' + re.sub(r'^urn:[^:]+:(device|service):', '', value.get('nt', ''))[:48]
    return src_mac, 'ssdp', key, value


LLDP_CHASSIS = {4: 'mac', 5: 'address', 7: 'local', 1: 'chassis', 2: 'interface alias', 3: 'port', 6: 'interface'}
LLDP_PORT = {3: 'mac', 5: 'interface', 7: 'local', 1: 'interface alias', 2: 'port', 4: 'address', 6: 'circuit'}


def lldp_id(data, kinds):
    """ chassis / port id TLV: (kind, text) """
    if not data:
        return '', ''
    subtype, raw = data[0], data[1:]
    kind = kinds.get(subtype, str(subtype))
    if kind == 'mac' and len(raw) == 6:
        return kind, mac_str(raw)
    if kind == 'address' and len(raw) >= 5:
        try:
            return kind, str(ipaddress.ip_address(raw[1:]))
        except ValueError:
            pass
    return kind, raw.decode('utf-8', 'replace')[:120]


def parse_lldp(frame, src_mac):
    """ IEEE 802.1AB: chassis, port, system name / description / capabilities, management address,
        802.1 port VLAN, LLDP-MED capabilities / device class / inventory """
    i = 0
    value = {}
    while i + 2 <= len(frame):
        header = struct.unpack('!H', frame[i:i + 2])[0]
        ttype, length = header >> 9, header & 0x1FF
        data = frame[i + 2:i + 2 + length]
        if ttype == 0:
            break
        if ttype == 1:
            value['chassis_kind'], value['chassis'] = lldp_id(data, LLDP_CHASSIS)
        elif ttype == 2:
            value['port_kind'], value['port'] = lldp_id(data, LLDP_PORT)
        elif ttype == 3 and len(data) == 2:
            value['ttl'] = struct.unpack('!H', data)[0]
        elif ttype == 4:
            value['port_descr'] = data.decode('utf-8', 'replace')[:120]
        elif ttype == 5:
            value['sysname'] = data.decode('utf-8', 'replace')[:120]
        elif ttype == 6:
            value['sysdesc'] = data.decode('utf-8', 'replace')[:300]
        elif ttype == 7 and len(data) == 4:
            value['caps'], value['enabled'] = struct.unpack('!HH', data)
        elif ttype == 8 and len(data) > 2:
            alen = data[0]
            try:
                value.setdefault('mgmt', []).append(str(ipaddress.ip_address(data[2:1 + alen])))
            except ValueError:
                pass
        elif ttype == 127 and len(data) >= 4:
            oui, sub, body = data[0:3], data[3], data[4:]
            if oui == b'\x00\x80\xc2' and sub == 1 and len(body) == 2:
                value['vlan'] = struct.unpack('!H', body)[0]
            elif oui == b'\x00\x12\xbb':
                if sub == 1 and len(body) == 3:
                    value['med_caps'] = struct.unpack('!H', body[:2])[0]
                    value['med_class'] = body[2]
                elif 5 <= sub <= 11:
                    field = {5: 'hw_rev', 6: 'fw_rev', 7: 'sw_rev', 8: 'serial', 9: 'manufacturer', 10: 'model',
                             11: 'asset'}[sub]
                    value[field] = body.decode('utf-8', 'replace')[:80]
        i += 2 + length
    value.pop('serial', None)
    value.pop('asset', None)
    return (src_mac, 'lldp', 'system', value) if value else None


def parse_cdp(frame, src_mac):
    # LLC/SNAP header (8 bytes) then version, ttl, checksum (4 bytes)
    if len(frame) < 12 or frame[0:3] != b'\xaa\xaa\x03' or frame[6:8] != b'\x20\x00':
        return None
    i = 12
    value = {}
    while i + 4 <= len(frame):
        ttype, length = struct.unpack('!HH', frame[i:i + 4])
        if length < 4:
            break
        data = frame[i + 4:i + length]
        if ttype == 1:
            value['device_id'] = data.decode('utf-8', 'replace')[:120]
        elif ttype == 3:
            value['port'] = data.decode('utf-8', 'replace')[:120]
            value['port_kind'] = 'interface'
        elif ttype == 10 and len(data) == 2:
            value['vlan'] = struct.unpack('!H', data)[0]
        elif ttype == 5:
            value['software'] = data.decode('utf-8', 'replace')[:300]
        elif ttype == 6:
            value['platform'] = data.decode('utf-8', 'replace')[:120]
        elif ttype == 4 and len(data) == 4:
            cdp = struct.unpack('!I', data)[0]
            # map CDP capability bits to LLDP ones (router 4, bridge 2, phone 5, host 7)
            caps = 0
            caps |= (1 << 4) if cdp & 0x01 else 0
            caps |= (1 << 2) if cdp & 0x0E else 0
            caps |= (1 << 7) if cdp & 0x10 else 0
            caps |= (1 << 5) if cdp & 0x80 else 0
            value['caps'] = value['enabled'] = caps
        i += length
    return (src_mac, 'cdp', 'system', value) if value else None


def parse_ubnt(payload, src_mac):
    """ UDP 10001 device discovery announcement / reply: version, command, length, then TLVs (type, 16 bit length) """
    if len(payload) < 8 or payload[0] not in (1, 2) or struct.unpack('!H', payload[2:4])[0] + 4 != len(payload):
        return None
    value = {'port': 10001}
    i = 4
    fields = {0x03: 'version', 0x0b: 'hostname', 0x0c: 'model', 0x0d: 'essid', 0x14: 'model_full', 0x15: 'model',
              0x16: 'version'}
    while i + 3 <= len(payload):
        ttype, length = payload[i], struct.unpack('!H', payload[i + 1:i + 3])[0]
        data = payload[i + 3:i + 3 + length]
        if ttype in fields and data:
            text = data.decode('utf-8', 'replace').strip('\x00')[:120]
            value.setdefault(fields[ttype], text)
        i += 3 + length
    if 'version' in value:
        # firmware strings look like "<model>.<platform>.v6.6.55.1234...": keep the release
        m = re.search(r'v?(\d+\.\d+\.\d+)', value['version'])
        value['firmware'] = value['version']
        value['version'] = m.group(1) if m else value['version']
    return (src_mac, 'discovery', 'udp10001', value) if len(value) > 1 else None


def parse_mndp(payload, src_mac):
    """ UDP 5678 neighbour discovery: 4 byte header, TLVs (16 bit type, 16 bit length) """
    if len(payload) < 8:
        return None
    value = {'port': 5678}
    fields = {5: 'identity', 7: 'version', 8: 'platform', 11: 'software_id', 12: 'board', 16: 'interface'}
    i = 4
    while i + 4 <= len(payload):
        ttype, length = struct.unpack('!HH', payload[i:i + 4])
        data = payload[i + 4:i + 4 + length]
        if ttype in fields:
            value[fields[ttype]] = data.decode('utf-8', 'replace')[:120]
        i += 4 + length
    value.pop('software_id', None)
    return (src_mac, 'discovery', 'udp5678', value) if len(value) > 1 else None


MGMT_PORTS = {5246: 'udp', 5247: 'udp', 8211: 'udp', 29810: 'udp'}


def tcp_options(raw):
    layout, mss, ws = [], None, None
    i = 0
    while i < len(raw):
        kind = raw[i]
        if kind == 0:
            layout.append('E')
            break
        if kind == 1:
            layout.append('N')
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        length = raw[i + 1]
        if length < 2:
            break
        if kind == 2 and length == 4:
            layout.append('M')
            mss = struct.unpack('!H', raw[i + 2:i + 4])[0]
        elif kind == 3 and length == 3:
            layout.append('W')
            ws = raw[i + 2]
        elif kind == 4:
            layout.append('S')
        elif kind == 8:
            layout.append('T')
        else:
            layout.append('?%d' % kind)
        i += length
    return ','.join(layout), mss, ws


def parse_frame(frame):
    """ :return: observation tuple (mac, source, key, value) or None """
    if len(frame) < 14:
        return None
    dst = frame[0:6]
    src_mac = mac_str(frame[6:12])
    etype = struct.unpack('!H', frame[12:14])[0]
    offset = 14
    if etype == 0x8100 and len(frame) >= 18:
        etype = struct.unpack('!H', frame[16:18])[0]
        offset = 18
    if etype == 0x88CC:
        return parse_lldp(frame[offset:], src_mac)
    if dst == b'\x01\x00\x0c\xcc\xcc\xcc':
        return parse_cdp(frame[offset:], src_mac)
    if etype == 0x0800:
        if len(frame) < offset + 20:
            return None
        ihl = (frame[offset] & 0x0F) * 4
        ttl, proto = frame[offset + 8], frame[offset + 9]
        df = bool(struct.unpack('!H', frame[offset + 6:offset + 8])[0] & 0x4000)
        l4 = offset + ihl
        version = 4
    elif etype == 0x86DD:
        if len(frame) < offset + 40:
            return None
        proto, ttl = frame[offset + 6], frame[offset + 7]
        df = True
        l4 = offset + 40
        version = 6
    else:
        return None
    if proto == 17 and len(frame) >= l4 + 8:
        sport, dport = struct.unpack('!HH', frame[l4:l4 + 4])
        payload = frame[l4 + 8:]
        if dport == 67 and sport == 68:
            return parse_dhcp4(payload)
        if dport == 547:
            return parse_dhcp6(payload, src_mac)
        if dport == 5353 or sport == 5353:
            return parse_mdns(payload, src_mac)
        if dport == 137:
            return parse_netbios(payload, src_mac)
        if dport == 1900:
            return parse_ssdp(payload, src_mac)
        if dport == 5678:
            return parse_mndp(payload, src_mac)
        if sport == 10001 or dport == 10001:
            return parse_ubnt(payload, src_mac)
        if dport in MGMT_PORTS:
            return src_mac, 'mgmt', 'udp/%d/to' % dport, {'proto': 'udp', 'port': dport, 'dir': 'to'}
        return None
    if proto == 6 and len(frame) >= l4 + 20:
        win = struct.unpack('!H', frame[l4 + 14:l4 + 16])[0]
        doff = (frame[l4 + 12] >> 4) * 4
        layout, mss, ws = tcp_options(frame[l4 + 20:l4 + doff])
        value = {'ttl': ttl, 'win': win, 'opts': layout, 'mss': mss, 'ws': ws, 'df': df, 'v': version}
        key = '%d:%d:%s:%s' % (classify.ttl_initial(ttl), win, layout, ws)
        return src_mac, 'tcp', key, value
    return None


class Capture(threading.Thread):
    """ one tcpdump writing pcap to a pipe, frames parsed into the observation queue """

    def __init__(self, device, tcp, out):
        super().__init__(daemon=True)
        self.device = device
        self.out = out
        self.proc = subprocess.Popen(
            ['/usr/sbin/tcpdump', '-i', device, '-Q', 'in', '-p', '-n', '-U', '-s', '1600', '-B', '256', '-w', '-',
             BPF if tcp else BPF_NO_TCP],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0
        )

    def read(self, size):
        data = b''
        while len(data) < size:
            chunk = self.proc.stdout.read(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def run(self):
        header = self.read(24)
        if header is None:
            return
        endian = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        while running:
            rec = self.read(16)
            if rec is None:
                break
            _, _, incl, _ = struct.unpack(endian + 'IIII', rec)
            frame = self.read(incl)
            if frame is None:
                break
            try:
                obs = parse_frame(frame)
            except (struct.error, IndexError, ValueError):
                obs = None
            if obs is not None and obs[0] not in ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00'):
                if obs[1] in ('lldp', 'cdp', 'discovery'):
                    # the port of ours the neighbour is connected to
                    obs[3]['intf'] = self.device
                self.out.put(obs)

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(5)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


# ---------------------------------------------------------------------------------------------------------------
# log sources: IPS eve (HTTP User-Agent, TLS JA4 / JA3)
# ---------------------------------------------------------------------------------------------------------------

def neighbours(devices, live_only=False):
    """ ip -> mac of the ARP / NDP tables on the given devices, host discovery (last day) for expired entries """
    result = {}
    try:
        if live_only:
            raise sqlite3.Error('live entries only')
        hw = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=5)
        for intf, ip, mac in hw.execute("SELECT interface_name, ip_address, ether_address FROM hosts WHERE "
                                        "last_seen >= datetime('now', '-1 day') ORDER BY last_seen"):
            if intf in devices and mac:
                result[ip] = mac.lower()
        hw.close()
    except sqlite3.Error:
        pass
    try:
        out = subprocess.run(['/usr/sbin/arp', '-an', '--libxo', 'json'], capture_output=True, text=True, timeout=20)
        for row in json.loads(out.stdout).get('arp', {}).get('arp-cache', []):
            if row.get('interface') in devices and row.get('mac-address') and not row.get('permanent'):
                result[row['ip-address']] = row['mac-address'].lower()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.run(['/usr/sbin/ndp', '-an'], capture_output=True, text=True, timeout=20)
        for line in out.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 3 and parts[2] in devices and re.match(r'^[0-9a-f:]{17}$', parts[1]) \
                    and 'permanent' not in line:
                result[parts[0].split('%')[0]] = parts[1].lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result


def scan_eve(conn, devices, out):
    if not os.path.isdir(EVE_GLOB_DIR):
        return
    table = None
    for inst in sorted(os.listdir(EVE_GLOB_DIR)):
        path = os.path.join(EVE_GLOB_DIR, inst, 'eve.json')
        try:
            st = os.stat(path)
        except OSError:
            continue
        key = 'eve:' + path
        row = conn.execute('SELECT value FROM state WHERE key = ?', (key,)).fetchone()
        ino, pos = (json.loads(row[0]) if row else (None, None))
        if ino != st.st_ino or pos is None or pos > st.st_size:
            pos = max(0, st.st_size - EVE_FIRST_READ)
        if st.st_size - pos > EVE_MAX_READ:
            pos = st.st_size - EVE_MAX_READ
        if pos >= st.st_size:
            continue
        if table is None:
            table = neighbours(devices)
            if not table:
                return
        with open(path, 'rb') as handle:
            handle.seek(pos)
            if pos > 0:
                handle.readline()
            for line in handle:
                if b'user_agent' not in line and b'"ja4"' not in line and b'"ja3"' not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                client = rec.get('src_ip') if rec.get('src_ip') in table else rec.get('dest_ip')
                mac = table.get(client)
                if not mac:
                    continue
                ua = (rec.get('http') or {}).get('http_user_agent')
                if ua:
                    out.put((mac, 'http', ua[:64], {'ua': ua[:300]}))
                tls = rec.get('tls') or {}
                ja4 = tls.get('ja4') if isinstance(tls.get('ja4'), str) else (tls.get('ja4') or {}).get('hash')
                ja3 = (tls.get('ja3') or {}).get('hash') if isinstance(tls.get('ja3'), dict) else None
                if ja4 or ja3:
                    out.put((mac, 'tls', ja4 or ja3, {'ja4': ja4, 'ja3': ja3, 'sni': tls.get('sni')}))
            pos = handle.tell()
        conn.execute('INSERT OR REPLACE INTO state (key, value) VALUES (?, ?)', (key, json.dumps([st.st_ino, pos])))
    conn.commit()


SESSIONS_DB = '/var/db/policylog/sessions.db'


def scan_dns(conn, devices, out):
    """ domains of the clients (Log & Report DNS log, session server names) that match a dns rule of the fingerprint table """
    if not os.path.isfile(SESSIONS_DB):
        return
    rules = [r['_re'] for r in classify.table().get('dns', [])]
    row = conn.execute("SELECT value FROM state WHERE key = 'dns:time'").fetchone()
    now = time.time()
    since = max(float(row[0]) if row else 0.0, now - 6 * 3600)
    table = neighbours(devices)
    if not table:
        return
    try:
        log_db = sqlite3.connect('file:%s?mode=ro' % SESSIONS_DB, uri=True, timeout=10)
        rows = log_db.execute('SELECT client_ip, qname, COUNT(*) FROM dns WHERE time >= ? AND time < ? '
                              'GROUP BY client_ip, qname', (since, now)).fetchall()
        # server names of the client's sessions (TLS SNI / HTTP host), for devices using another resolver
        rows += log_db.execute("SELECT src_ip, hostname, COUNT(*) FROM sessions WHERE start_time >= ? AND start_time < ? "
                               "AND kind = 'forward' AND hostname IS NOT NULL AND hostname != '' GROUP BY src_ip, hostname",
                               (since, now)).fetchall()
        mgmt_rows = log_db.execute(
            "SELECT src_ip, dst_ip, proto, dst_port, COUNT(*) FROM sessions WHERE start_time >= ? AND start_time < ? "
            "AND ((proto = 'udp' AND dst_port IN (5246, 5247, 8211)) OR (proto = 'tcp' AND dst_port = 29814)) "
            "GROUP BY src_ip, dst_ip, proto, dst_port", (since, now)).fetchall()
        log_db.close()
    except sqlite3.Error:
        return
    for client, qname, count in rows:
        mac = table.get(client or '')
        domain = (qname or '').rstrip('.').lower()
        if mac and domain and any(r.search(domain) for r in rules):
            out.put((mac, 'dns', domain[:120], {'domain': domain, 'count': count}))
    # controller / access point management sessions (both ends: the access point sends, the controller receives)
    for src, dst, proto, port, count in mgmt_rows:
        for ip, peer, direction in ((src, dst, 'to'), (dst, src, 'from')):
            mac = table.get(ip or '')
            if mac:
                out.put((mac, 'mgmt', '%s/%d/%s' % (proto, port, direction),
                         {'proto': proto, 'port': port, 'dir': direction, 'peer': peer, 'count': count}))
    conn.execute("INSERT OR REPLACE INTO state (key, value) VALUES ('dns:time', ?)", (str(now),))
    conn.commit()


# ---------------------------------------------------------------------------------------------------------------
# optional active probe: SNMP system group (off by default)
# ---------------------------------------------------------------------------------------------------------------

SNMP_INTERVAL = 600             # a probe round every 10 minutes
SNMP_REPROBE = 6 * 3600         # a device at most every 6 hours
SNMP_PER_ROUND = 16
SNMP_OIDS = {'1.3.6.1.2.1.1.1.0': 'sysdescr', '1.3.6.1.2.1.1.2.0': 'sysobjectid', '1.3.6.1.2.1.1.5.0': 'sysname',
             '1.3.6.1.2.1.1.7.0': 'sysservices'}
# end systems identified with confidence are not probed: SNMP is for network equipment, printers and unknowns
SNMP_SKIP_FAMILIES = ('windows', 'macos', 'ios', 'ipados', 'android', 'chromeos', 'tvos')


def snmp_conf(settings):
    """ net-snmp client configuration (credentials stay out of the process list), as file content """
    if settings.get('snmp_version') == 'v3':
        level = settings.get('snmp_level') or 'authPriv'
        lines = ['defVersion 3', 'defSecurityName %s' % settings.get('snmp_user', ''), 'defSecurityLevel %s' % level]
        if level in ('authNoPriv', 'authPriv'):
            lines += ['defAuthType %s' % (settings.get('snmp_auth_proto') or 'SHA'),
                      'defAuthPassphrase %s' % settings.get('snmp_auth_pass', '')]
        if level == 'authPriv':
            lines += ['defPrivType %s' % (settings.get('snmp_priv_proto') or 'AES'),
                      'defPrivPassphrase %s' % settings.get('snmp_priv_pass', '')]
    else:
        lines = ['defVersion 2c', 'defCommunity %s' % (settings.get('snmp_community') or 'public')]
    return '\n'.join(lines) + '\n'


def snmp_get(ip, confdir):
    """ :return: {sysdescr, sysobjectid, sysname, sysservices} or None (no answer) """
    try:
        out = subprocess.run(['/usr/local/bin/snmpget', '-m', '', '-On', '-Oq', '-Oe', '-t', '1', '-r', '0', ip] +
                             list(SNMP_OIDS), capture_output=True, text=True, timeout=10,
                             env={'SNMPCONFPATH': confdir, 'MIBS': '', 'HOME': confdir, 'PATH': '/usr/bin:/bin'})
    except (OSError, subprocess.TimeoutExpired):
        return None
    result = {}
    for line in out.stdout.splitlines():
        oid, _, val = line.strip().partition(' ')
        key = SNMP_OIDS.get(oid.lstrip('.'))
        if key and val and 'No Such' not in val:
            result[key] = val.strip().strip('"')[:300]
    return result or None


def snmp_round(conn, devices, settings, out):
    if not os.path.isfile('/usr/local/bin/snmpget'):
        log('SNMP probe enabled but snmpget (net-snmp) is not installed', syslog.LOG_WARNING)
        return
    known = dict((r[0], (r[1] or '', r[2] or 0)) for r in conn.execute('SELECT mac, family, confidence FROM assets'))
    probed = dict((r[0][5:], float(r[1])) for r in conn.execute("SELECT key, value FROM state WHERE key LIKE 'snmp:%'"))
    now = time.time()
    candidates = []
    for ip, mac in neighbours(devices, live_only=True).items():
        if ':' in ip or now - probed.get(mac, 0) < SNMP_REPROBE:
            continue
        family, confidence = known.get(mac, ('', 0))
        if family in SNMP_SKIP_FAMILIES and confidence >= 60:
            continue
        candidates.append((probed.get(mac, 0), ip, mac))
    if not candidates:
        return
    confdir = tempfile.mkdtemp(prefix='policy_assets_snmp.', dir='/var/run')
    try:
        os.chmod(confdir, 0o700)
        with open(os.path.join(confdir, 'snmp.conf'), 'w') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(snmp_conf(settings))
        for _, ip, mac in sorted(candidates)[:SNMP_PER_ROUND]:
            result = snmp_get(ip, confdir)
            conn.execute('INSERT OR REPLACE INTO state (key, value) VALUES (?, ?)', ('snmp:' + mac, str(now)))
            if result:
                result['address'] = ip
                out.put((mac, 'snmp', 'system', result))
        conn.commit()
    finally:
        shutil.rmtree(confdir, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------------------
# storage and classification
# ---------------------------------------------------------------------------------------------------------------

def vendor_of(mac):
    try:
        conn = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=5)
        row = conn.execute('SELECT organization_name FROM v_hosts WHERE ether_address = ? AND organization_name '
                           'IS NOT NULL LIMIT 1', (mac,)).fetchone()
        conn.close()
        return row[0] if row else ''
    except sqlite3.Error:
        return ''


def lease_names():
    """ host names of the DHCP leases by MAC (dnsmasq lease file: expiry mac address hostname client-id) """
    result = {}
    try:
        with open(LEASE_FILE) as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 4 and re.match(r'^[0-9a-f:]{17}$', parts[1].lower()) and parts[3] != '*':
                    result[parts[1].lower()] = parts[3]
    except OSError:
        pass
    return result


def delete_identity(conn, macs):
    """ every per-MAC row: observations, the classification result, the SNMP probe time """
    for mac in macs:
        conn.execute('DELETE FROM observations WHERE mac = ?', (mac,))
        conn.execute('DELETE FROM assets WHERE mac = ?', (mac,))
        conn.execute('DELETE FROM state WHERE key = ?', ('snmp:' + mac,))


def forget(conn, macs):
    """ Delete in the Asset Identity Center: identity data deleted, the device hidden until it is seen again """
    now = time.time()
    delete_identity(conn, macs)
    for mac in macs:
        conn.execute('INSERT OR REPLACE INTO forgotten (mac, time) VALUES (?, ?)', (mac, now))
    conn.commit()


def prune(conn, days):
    """ :return: MACs whose newest observation is older than days (0 = never), their identity data deleted """
    now = time.time()
    conn.execute('DELETE FROM forgotten WHERE time < ?', (now - FORGOTTEN_KEEP,))
    macs = []
    if days > 0:
        cutoff = now - days * 86400
        macs = [r[0] for r in conn.execute('SELECT mac FROM observations GROUP BY mac HAVING MAX(last) < ?', (cutoff,))]
        delete_identity(conn, macs)
        # classification results and SNMP probe times of devices without any observation left
        conn.execute('DELETE FROM assets WHERE mac NOT IN (SELECT mac FROM observations) AND COALESCE(updated, 0) < ?',
                     (cutoff,))
        for key, value in conn.execute("SELECT key, value FROM state WHERE key LIKE 'snmp:%'").fetchall():
            if _float(value) < cutoff and conn.execute('SELECT 1 FROM observations WHERE mac = ? LIMIT 1',
                                                       (key[5:],)).fetchone() is None:
                conn.execute('DELETE FROM state WHERE key = ?', (key,))
    conn.commit()
    return macs


def _float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def reclassify(conn, macs):
    leases = lease_names()
    for mac in macs:
        rows = conn.execute('SELECT source, key, value, first, last, count FROM observations WHERE mac = ? '
                            'ORDER BY last DESC', (mac,)).fetchall()
        observations = []
        for source, key, value, first, last, count in rows:
            try:
                observations.append({'source': source, 'kind': key, 'value': json.loads(value), 'first': first,
                                     'last': last, 'count': count})
            except ValueError:
                continue
        if mac in leases:
            observations.append({'source': 'lease', 'kind': 'hostname', 'value': {'hostname': leases[mac]}, 'first': 0,
                                 'last': 0, 'count': 1})
        result = classify.classify(observations, vendor_of(mac), mac)
        conn.execute(
            'INSERT OR REPLACE INTO assets (mac, family, os, version, icon, device_type, type_label, confidence, '
            'evidence, names, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (mac, result['family'], result['os'], result['version'], result['icon'], result['device_type'],
             result['type_label'], result['confidence'], json.dumps(result['evidence']), json.dumps(result['names']),
             time.time()))
    conn.commit()


class Store:
    def __init__(self, conn):
        self.conn = conn
        self.pending = {}
        self.written = {}

    def add(self, obs):
        mac, source, key, value = obs
        k = (mac, source, str(key)[:128])
        now = time.time()
        encoded = json.dumps(value, sort_keys=True)
        if k in self.pending:
            self.pending[k][1] = now
            self.pending[k][2] += 1
            self.pending[k][0] = encoded
        else:
            self.pending[k] = [encoded, now, 1]

    def flush(self):
        if not self.pending:
            return set()
        changed = set()
        now = time.time()
        for (mac, source, key), (encoded, last, count) in self.pending.items():
            prev = self.written.get((mac, source, key))
            row = self.conn.execute('SELECT value FROM observations WHERE mac = ? AND source = ? AND key = ?',
                                    (mac, source, key)).fetchone()
            if row is not None and row[0] == encoded and prev is not None and now - prev < SAME_VALUE_REWRITE:
                # unchanged: only the time it was last seen (presence, e.g. LLDP every 30 s) and the count
                self.conn.execute('UPDATE observations SET last = ?, count = count + ? WHERE mac = ? AND source = ? '
                                  'AND key = ?', (last, count, mac, source, key))
                continue
            self.conn.execute(
                'INSERT INTO observations (mac, source, key, value, first, last, count) VALUES (?, ?, ?, ?, ?, ?, ?) '
                'ON CONFLICT (mac, source, key) DO UPDATE SET value = excluded.value, last = excluded.last, '
                'count = observations.count + excluded.count', (mac, source, key, encoded, last, last, count))
            self.written[(mac, source, key)] = now
            if row is None or row[0] != encoded:
                changed.add(mac)
                # keep the newest values of a source
                self.conn.execute(
                    'DELETE FROM observations WHERE mac = ? AND source = ? AND key NOT IN (SELECT key FROM '
                    'observations WHERE mac = ? AND source = ? ORDER BY last DESC LIMIT ?)',
                    (mac, source, mac, source, MAX_ROWS_PER_SOURCE))
        self.conn.commit()
        self.pending = {}
        return changed


def detection_settings():
    """ {'devices': {device: ifkey}, 'enabled': bool, 'tcp': bool, 'logs': bool} from interfaces.php """
    try:
        out = subprocess.run([IFACE_SCRIPT], capture_output=True, text=True, timeout=60)
        data = json.loads(out.stdout)
        return {'devices': data.get('devices') or {}, 'enabled': bool(data.get('enabled', True)),
                'tcp': bool(data.get('tcp', True)), 'logs': bool(data.get('logs', True)),
                'snmp': data.get('snmp') or {}, 'forget_days': int(data.get('forget_days', 30))}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def main():
    global running
    syslog.openlog('policy_assetd', facility=syslog.LOG_DAEMON)

    def stop(*_):
        global running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    conn = open_db()
    store = Store(conn)
    observations = queue.Queue(maxsize=20000)
    captures = {}
    settings = {'devices': {}, 'enabled': True, 'tcp': True, 'logs': True, 'snmp': {}, 'forget_days': 30}
    next_iface = next_log = 0
    next_prune = time.time() + 300
    next_snmp = time.time() + 120
    next_reclassify = time.time() + 60
    next_flush = time.time() + FLUSH_INTERVAL
    while running:
        now = time.time()
        if now >= next_iface:
            next_iface = now + IFACE_INTERVAL
            fresh = detection_settings()
            if fresh is not None:
                wanted = set(fresh['devices']) if fresh['enabled'] else set()
                restart = fresh['tcp'] != settings['tcp']
                settings = fresh
                for dev in list(captures):
                    if dev not in wanted or restart or not captures[dev].is_alive():
                        captures.pop(dev).stop()
                for dev in sorted(wanted - set(captures)):
                    captures[dev] = Capture(dev, settings['tcp'], observations)
                    captures[dev].start()
                log('capturing on %s' % (', '.join(sorted(captures)) or 'no interface'), syslog.LOG_INFO)
        try:
            obs = observations.get(timeout=1)
            store.add(obs)
            while True:
                store.add(observations.get_nowait())
        except queue.Empty:
            pass
        now = time.time()
        if now >= next_log and settings['logs'] and settings['enabled'] and settings['devices']:
            next_log = now + LOG_INTERVAL
            try:
                scan_eve(conn, set(settings['devices']), observations)
                scan_dns(conn, set(settings['devices']), observations)
            except (OSError, sqlite3.Error) as error:
                log('log scan failed: %s' % error, syslog.LOG_WARNING)
        if now >= next_snmp:
            next_snmp = now + SNMP_INTERVAL
            if settings['enabled'] and settings['devices'] and settings['snmp'].get('enabled'):
                try:
                    snmp_round(conn, set(settings['devices']), settings['snmp'], observations)
                except (OSError, sqlite3.Error) as error:
                    log('SNMP probe failed: %s' % error, syslog.LOG_WARNING)
        if now >= next_flush:
            next_flush = now + FLUSH_INTERVAL
            try:
                changed = store.flush()
                if changed:
                    reclassify(conn, changed)
            except sqlite3.Error as error:
                log('database write failed: %s' % error, syslog.LOG_ERR)
        if now >= next_prune:
            next_prune = now + PRUNE_INTERVAL
            try:
                store.flush()
                pruned = prune(conn, settings.get('forget_days', 30))
                if pruned:
                    log('forgot %d device(s) offline for more than %d days: %s' % (
                        len(pruned), settings['forget_days'], ', '.join(pruned)))
            except sqlite3.Error as error:
                log('pruning failed: %s' % error, syslog.LOG_ERR)
        if now >= next_reclassify:
            next_reclassify = now + RECLASSIFY_INTERVAL
            try:
                reclassify(conn, [r[0] for r in conn.execute('SELECT DISTINCT mac FROM observations')])
            except sqlite3.Error as error:
                log('classification failed: %s' % error, syslog.LOG_ERR)
    for capture in captures.values():
        capture.stop()
    try:
        store.flush()
    except sqlite3.Error:
        pass
    conn.close()


MAC_RE = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')


def cli(argv):
    action = argv[1]
    db = open_db()
    try:
        if action == 'reclassify':
            reclassify(db, [r[0] for r in db.execute('SELECT DISTINCT mac FROM observations')])
            result = {'status': 'ok'}
        elif action == 'forget':
            macs = sorted(set(m.strip().lower() for m in ' '.join(argv[2:]).replace(',', ' ').split()))
            if not macs or not all(MAC_RE.match(m) for m in macs):
                result = {'status': 'error', 'message': 'invalid MAC address'}
            else:
                forget(db, macs)
                syslog.openlog('policy_assetd', facility=syslog.LOG_DAEMON)
                log('deleted the identity data of %s' % ', '.join(macs))
                result = {'status': 'ok', 'forgotten': macs}
        elif action == 'prune':
            if len(argv) > 2:
                days = int(argv[2])
            else:
                days = (detection_settings() or {}).get('forget_days', 30)
            result = {'status': 'ok', 'days': days, 'pruned': prune(db, days)}
        else:
            result = {'status': 'error', 'message': 'unknown action'}
    except (sqlite3.Error, ValueError) as error:
        result = {'status': 'error', 'message': str(error)}
    finally:
        db.close()
    print(json.dumps(result))


if __name__ == '__main__':
    if len(sys.argv) > 1:
        cli(sys.argv)
    else:
        main()
