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
    shared helpers of the session log collector (policylogd.py) and its query tools:
    database layout, address encoding, settings and log line parsing
"""
import datetime
import ipaddress
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET

DB_DIR = '/var/db/policylog'
DB_FILE = '%s/sessions.db' % DB_DIR
CONFIG_FILE = '/conf/config.xml'

# label of the implicit deny rules, see \OPNsense\Policy\PolicyCompiler::IMPLICIT_DENY_LABEL
IMPLICIT_DENY_LABEL = '00000000-0000-4000-8000-0000000000de'
UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.IGNORECASE)

PROTO_NAMES = {
    1: 'icmp', 2: 'igmp', 4: 'ipencap', 6: 'tcp', 17: 'udp', 41: 'ipv6', 47: 'gre', 50: 'esp', 51: 'ah',
    58: 'ipv6-icmp', 89: 'ospf', 103: 'pim', 112: 'carp', 132: 'sctp'
}
PROTO_NUMBERS = dict((name, number) for number, name in PROTO_NAMES.items())
PORT_PROTOCOLS = (6, 17, 132)

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,             -- forward, local
    status TEXT NOT NULL,           -- open, closed, denied
    action TEXT NOT NULL,           -- accept, deny
    start_time REAL NOT NULL,
    end_time REAL,
    duration REAL,
    policy_uuid TEXT,
    policy_name TEXT,
    policy_seq INTEGER,
    rule_label TEXT,
    ipver INTEGER,
    proto TEXT,
    src_ip TEXT,
    src_bin BLOB,
    src_port INTEGER,
    dst_ip TEXT,
    dst_bin BLOB,
    dst_port INTEGER,
    nat_src_ip TEXT,
    nat_src_port INTEGER,
    nat_dst_ip TEXT,
    nat_dst_port INTEGER,
    in_intf TEXT,
    out_intf TEXT,
    service TEXT,
    app TEXT,
    hostname TEXT,
    src_device TEXT,
    src_mac TEXT,
    dst_device TEXT,
    src_country TEXT,
    dst_country TEXT,
    bytes_out INTEGER,
    bytes_in INTEGER,
    pkts_out INTEGER,
    pkts_in INTEGER,
    sec_action TEXT,                -- block, alert, monitor, exempt: strongest security profile verdict
    sec_summary TEXT,               -- verdict text ("Blocked by Web Filter 'x' (Gambling)")
    sec_count INTEGER,              -- linked rows in security
    application TEXT,               -- application name (Application Control), e.g. Facebook
    app_category TEXT,              -- its category, e.g. Social Media
    user TEXT,                      -- firewall user of the client address at the start (identity history), or
                                    -- '(multiple users)'; NULL when unknown
    user_groups TEXT,               -- its user groups, comma separated
    user_source TEXT,               -- login source(s) of the mapping (web-auth, ad-logon, ...), comma separated
    raw TEXT
);
CREATE INDEX IF NOT EXISTS sessions_time ON sessions (start_time);
CREATE INDEX IF NOT EXISTS sessions_src ON sessions (src_bin);
CREATE INDEX IF NOT EXISTS sessions_dst ON sessions (dst_bin);
CREATE INDEX IF NOT EXISTS sessions_policy ON sessions (policy_uuid, start_time);
CREATE INDEX IF NOT EXISTS sessions_action ON sessions (action, start_time);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    time REAL NOT NULL,
    category TEXT NOT NULL,         -- finer group: config, login, link, dhcp, vpn, sdwan, logon, service, ...
    subtype TEXT,
    severity TEXT,                  -- info, notice, warning, error
    user TEXT,
    src_ip TEXT,
    src_bin BLOB,
    interface TEXT,
    message TEXT,
    raw TEXT,
    type TEXT,                      -- system, router, vpn, sdwan, user, ha, debug (lib/events.py)
    action TEXT,
    status TEXT,
    object TEXT,                    -- VPN tunnel, health check, service, page, ...
    logdesc TEXT,
    reason TEXT,                    -- why a sign-in was refused (lib/events.py)
    repeat INTEGER,                 -- identical messages collapsed into this record (NULL: 1)
    last_time REAL                  -- time of the last repetition
);
CREATE INDEX IF NOT EXISTS events_time ON events (time);
CREATE INDEX IF NOT EXISTS events_category ON events (category, time);
CREATE INDEX IF NOT EXISTS events_type ON events (type, time);

CREATE TABLE IF NOT EXISTS security (
    id INTEGER PRIMARY KEY,
    time REAL NOT NULL,
    category TEXT NOT NULL,         -- ips, ssl, webfilter, av, dnsfilter (DNS filter profile), dnsbl (stock)
    action TEXT,                    -- alert, block, monitor
    severity INTEGER,
    signature TEXT,
    sid INTEGER,
    class TEXT,
    proto TEXT,
    src_ip TEXT,
    src_bin BLOB,
    src_port INTEGER,
    dst_ip TEXT,
    dst_bin BLOB,
    dst_port INTEGER,
    app TEXT,
    hostname TEXT,
    src_device TEXT,
    dst_country TEXT,
    url TEXT,
    profile_uuid TEXT,              -- security profile that decided
    profile_name TEXT,
    policy_uuid TEXT,               -- firewall policy the profile is attached to
    policy_name TEXT,
    session_id INTEGER,             -- sessions.id of the correlated connection
    application TEXT,               -- application name (category app)
    user TEXT,                      -- firewall user of the source address (as sessions.user)
    user_groups TEXT,
    user_source TEXT,
    raw TEXT
);
CREATE INDEX IF NOT EXISTS security_time ON security (time);
CREATE INDEX IF NOT EXISTS security_src ON security (src_bin);
CREATE INDEX IF NOT EXISTS security_dst ON security (dst_bin);
CREATE INDEX IF NOT EXISTS security_session ON security (session_id);
-- Dashboard > Security (lib/dashboard.py): covering indexes, aggregates of a week never read the table rows
-- (a row read per record is the slow part on large logs). All engines of a time range, one engine of a time range,
-- applications and denied sessions of a time range.
CREATE INDEX IF NOT EXISTS security_dash_overview ON security (time, category, action, severity, class, src_ip, sid,
    application, src_device, hostname, dst_ip, dst_country, policy_uuid);
CREATE INDEX IF NOT EXISTS security_dash_category ON security (category, time, action, class, hostname, src_ip,
    dst_country, policy_uuid);
CREATE INDEX IF NOT EXISTS sessions_dash_application ON sessions (start_time, application, app_category, action,
    sec_action, bytes_in, bytes_out, src_ip) WHERE application IS NOT NULL;
CREATE INDEX IF NOT EXISTS sessions_dash_denied ON sessions (start_time, kind, dst_country, src_country, src_ip)
    WHERE action = 'deny';

CREATE TABLE IF NOT EXISTS dns (
    id INTEGER PRIMARY KEY,
    time REAL NOT NULL,
    client_ip TEXT,
    client_bin BLOB,
    qname TEXT,
    qtype TEXT,
    rcode TEXT,
    action TEXT,                    -- pass, block, drop
    blocklist TEXT,
    user TEXT,                      -- firewall user of the client address (as sessions.user)
    user_groups TEXT,
    user_source TEXT
);
CREATE INDEX IF NOT EXISTS dns_client ON dns (client_bin, time);
CREATE INDEX IF NOT EXISTS dns_time ON dns (time);
-- user attribution: records of a user (filter user:, Top Users), only attributed records are indexed
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user, start_time) WHERE user IS NOT NULL;
CREATE INDEX IF NOT EXISTS security_user ON security (user, time) WHERE user IS NOT NULL;
CREATE INDEX IF NOT EXISTS dns_user ON dns (user, time) WHERE user IS NOT NULL;
"""


# columns added after the first release: (table, column, type), added to existing databases by open_db()
MIGRATIONS = [
    ('sessions', 'sec_action', 'TEXT'), ('sessions', 'sec_summary', 'TEXT'), ('sessions', 'sec_count', 'INTEGER'),
    ('security', 'url', 'TEXT'), ('security', 'profile_uuid', 'TEXT'), ('security', 'profile_name', 'TEXT'),
    ('security', 'policy_uuid', 'TEXT'), ('security', 'policy_name', 'TEXT'), ('security', 'session_id', 'INTEGER'),
    ('sessions', 'application', 'TEXT'), ('sessions', 'app_category', 'TEXT'), ('security', 'application', 'TEXT'),
    # user attribution (identity history of User & Authentication), NULL in older records
    ('sessions', 'user', 'TEXT'), ('sessions', 'user_groups', 'TEXT'), ('sessions', 'user_source', 'TEXT'),
    ('security', 'user', 'TEXT'), ('security', 'user_groups', 'TEXT'), ('security', 'user_source', 'TEXT'),
    ('dns', 'user', 'TEXT'), ('dns', 'user_groups', 'TEXT'), ('dns', 'user_source', 'TEXT'),
    # event types (Log & Report > Events), older records are typed by the collector after the upgrade
    ('events', 'type', 'TEXT'), ('events', 'action', 'TEXT'), ('events', 'status', 'TEXT'),
    ('events', 'object', 'TEXT'), ('events', 'logdesc', 'TEXT'), ('events', 'repeat', 'INTEGER'),
    ('events', 'last_time', 'REAL'), ('events', 'reason', 'TEXT'),
]


def migrate(conn):
    """ add the columns of MIGRATIONS that an older database lacks, before SCHEMA creates indexes on them """
    for table in set(m[0] for m in MIGRATIONS):
        existing = set(row[1] for row in conn.execute('PRAGMA table_info(%s)' % table))
        if not existing:
            continue
        for name, column, kind in MIGRATIONS:
            if name == table and column not in existing:
                conn.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, column, kind))


def open_db(readonly=False, path=None):
    """ open the log database
        :param readonly: open for queries, never creates the database
        :param path: database file, DB_FILE by default
        :return: sqlite3 connection returning sqlite3.Row rows
    """
    path = path or DB_FILE
    if readonly:
        conn = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=10)
    else:
        os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
        conn = sqlite3.connect(path, timeout=30)
        # incremental vacuum only applies to new databases, it lets the size limit give space back
        conn.execute('PRAGMA auto_vacuum = INCREMENTAL')
        conn.execute('PRAGMA journal_mode = WAL')
        conn.execute('PRAGMA synchronous = NORMAL')
        migrate(conn)
        conn.executescript(SCHEMA)
        os.chmod(path, 0o640)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA busy_timeout = 10000')
    return conn


def norm_ip(value):
    """ :return: address in its shortest form (IPv6 compressed, zone stripped), None when not an address """
    try:
        return str(ipaddress.ip_address(str(value).split('%', 1)[0].strip()))
    except ValueError:
        return None


def ip_bin(value):
    """ sortable 16 byte form of an address (IPv4 mapped into ::ffff:0:0/96), used for subnet searches
        :return: bytes or None
    """
    try:
        addr = ipaddress.ip_address(str(value).split('%', 1)[0].strip())
    except ValueError:
        return None
    if addr.version == 4:
        return b'\x00' * 10 + b'\xff\xff' + addr.packed
    return addr.packed


def subnet_bounds(value):
    """ :return: (low, high) ip_bin() bounds of a network like 192.0.2.0/24 or 2001:db8:5000::/56
        :raises ValueError: when not a network
    """
    net = ipaddress.ip_network(str(value).strip(), strict=False)
    return ip_bin(net.network_address), ip_bin(net.broadcast_address)


def proto_name(number):
    """ :return: protocol name for a protocol number (as int or string), the value itself when unknown """
    try:
        return PROTO_NAMES.get(int(number), str(int(number)))
    except (TypeError, ValueError):
        return str(number or '').lower()


def proto_number(value):
    """ :return: protocol number for a name ("tcp", "IPv6-ICMP") or number, 0 when unknown """
    value = str(value or '').strip().lower()
    if value.isdigit():
        return int(value)
    return PROTO_NUMBERS.get({'icmp6': 'ipv6-icmp', 'icmpv6': 'ipv6-icmp'}.get(value, value), 0)


def flow_key(proto, src, sport, dst, dport):
    """ key of one direction of a connection, ports are ignored for protocols without ports
        :return: string "proto|src|sport|dst|dport"
    """
    try:
        proto = int(proto)
    except (TypeError, ValueError):
        proto = 0
    if proto not in PORT_PROTOCOLS:
        sport = dport = 0
    return '%d|%s|%d|%s|%d' % (proto, norm_ip(src), int(sport or 0), norm_ip(dst), int(dport or 0))


def reverse_key(key):
    proto, src, sport, dst, dport = key.split('|')
    return '|'.join((proto, dst, dport, src, sport))


def policy_label_uuid(label):
    """ Extract the policy uuid from a pf rule label. Kept tolerant on purpose: the policy compiler writes the
        bare uuid today, a prefix or suffix (anchor name, snat variant, ...) may be added later.
        This is the only place labels are interpreted.
        :param label: pf label or filterlog rule id
        :return: lowercase uuid or None
    """
    match = UUID_RE.search(label or '')
    return match.group(0).lower() if match else None


def read_settings():
    """ :return: dict with the collector settings from //OPNsense/PolicyLog/general, defaults when absent """
    settings = {
        'enabled': '0', 'retention_days': '30', 'max_size': '1024', 'flow_port': '2056', 'local_traffic': '1',
        'unlogged_flows': '1', 'dns': '1', 'suricata': '1', 'geoip': '1', 'events': '1',
        'events_debug': '0'
    }
    try:
        node = ET.parse(CONFIG_FILE).getroot().find('OPNsense/PolicyLog/general')
    except (ET.ParseError, OSError):
        node = None
    if node is not None:
        for key in settings:
            if node.findtext(key) is not None:
                settings[key] = node.findtext(key).strip()
    return settings


RFC5424_RE = re.compile(
    r'^(?:<\d+>)?1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|(?:\[(?:[^\]"]|"(?:[^"\\]|\\.)*")*\])+) ?(.*)$'
)
RFC3164_RE = re.compile(r'^(?:<\d+>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^\s\[:]+)(?:\[\d+\])?: ?(.*)$')


def parse_timestamp(value):
    """ :return: epoch from an RFC 3339 timestamp (2026-11-28T10:11:12.123456+01:00), None when invalid """
    value = re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', value.strip().replace('Z', '+00:00'))
    # older python versions only accept 3 or 6 fraction digits and a "+hh:mm" offset
    value = re.sub(r'\.(\d{1,6})\d*', lambda m: '.' + m.group(1).ljust(6, '0'), value, count=1)
    try:
        return datetime.datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def parse_syslog(line):
    """ split a syslog-ng written log line (RFC 5424 as written by OPNsense, or RFC 3164)
        :return: (epoch, program, message) or None
    """
    match = RFC5424_RE.match(line)
    if match:
        return parse_timestamp(match.group(1)) or time.time(), match.group(3), match.group(5)
    match = RFC3164_RE.match(line)
    if match:
        now = datetime.datetime.now()
        try:
            stamp = datetime.datetime.strptime('%d %s' % (now.year, match.group(1)), '%Y %b %d %H:%M:%S')
        except ValueError:
            return None
        if stamp > now + datetime.timedelta(days=1):
            stamp = stamp.replace(year=now.year - 1)
        return stamp.timestamp(), match.group(3), match.group(4)
    return None
