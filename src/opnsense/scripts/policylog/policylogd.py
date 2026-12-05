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
    Session log collector, one row per session in /var/db/policylog/sessions.db.

    Session start: the pf filter log as written by filterlog(8) (/var/log/filter/latest.log). filterlog already
    decodes pflog0 including the rule label (policy uuid), anchor, interface, direction and the 5-tuple, and
    syslog-ng keeps the file across our restarts (we resume from the saved offset). Reading pflog0 ourselves
    via tcpdump would need a second capture process and tcpdump does not print the rule label.

    Session end: pflow(4) IPFIX records sent to 127.0.0.1:<flow_port> when a pf state is removed, one record
    per direction with bytes / packets, plus NAT44 events carrying the translated addresses. Only states
    created with the pflow state option are exported ("keep state (pflow)" or "set state-defaults pflow").

    Both are joined on the connection 5-tuple. Accepted connections are written when they start
    (status "open") and updated when they end, denied packets are written as one row per connection attempt.
    Flows without a logged start (rules without logging) are recorded too, unless disabled.

    Besides sessions it collects events (audit, logins, VPN, DHCP, link state), Suricata alerts and
    application / server names (eve.json) and DNS lookups and DNSBL blocks (Unbound).

    Security profiles (see lib/security.py for the profile / policy mapping): alerts of the IPS inspection
    instances, web filter / antivirus / SSL inspection verdicts of the inspection proxy and DNS filter blocks
    are stored in "security" with their profile and policy and linked to the session (session_id). The
    session keeps the strongest verdict (sec_action, sec_summary, sec_count), so lists need no join.
    Proxied connections end at the proxy and are not in the filter log: every client connection of the
    proxy access log becomes a forward session (original destination, the proxy's outgoing address as
    translated source).
"""
import json
import os
import queue
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import syslog
import threading
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import common, events, geoblock, pfstate, security, sources
from lib.enrich import Enricher, run
from lib.ipfix import IpfixDecoder

OFFSETS_FILE = '%s/offsets.json' % common.DB_DIR
LINK_TRAFFIC_MARKER = '%s/.link_traffic_local' % common.DB_DIR   # older multicast/broadcast rows reclassified
PFLOW_ID_FILE = '/var/run/policylogd.pflow'
UNBOUND_DB = '/var/unbound/data/unbound.duckdb'
OPEN_TTL = 2 * 86400        # forget sessions without end record after (pf tcp.established is 24h)
CLOSED_TTL = 60             # ignore late duplicate exports of a closed session for
DENY_COALESCE = 10          # count repeated denied packets of a connection into one row within
NAT_TTL = 600
FUZZY_WINDOW = 5            # max start time difference when joining a translated start to its flow
FLOW_WAIT = 15              # keep an end record without session for, its NAT event can follow in a later export
NAT_RESOLVE_TTL = 30        # look up the original source of a translated session start in the state table for
STATE_SWEEP = 30            # compare open sessions with the pf state table every (seconds, at least)
STATE_GRACE = 120           # close a session without end record when its state is gone for
PFLOW_CHECK = 60            # verify the flow exporter every
# hop client of the inspection hop (PolicyProxy ProxyConfig::HOP_CLIENT)
HOP_CLIENT = '127.0.0.3'
PROXY_CONN_TTL = 3600       # forget a proxied connection (access log lines of one client connection) after
SESSION_LOOKUP = 7200       # find the session of an engine record that started at most this long before


def setup_pflow(port):
    """ make sure one pflow(4) exporter sends IPFIX to the collector, managed with pflowctl(8).
        The exporter id is kept in PFLOW_ID_FILE so respawns reuse it instead of creating another one.
        :return: exporter id (str) or None
    """
    pflowctl = shutil.which('pflowctl', path='/sbin:/usr/sbin')
    if pflowctl is None:
        syslog.syslog(syslog.LOG_ERR, 'pflowctl(8) not found, session end records are not available')
        return None
    run(['/sbin/kldload', '-n', 'pflow'])
    # "proto 10" selects IPFIX, the FreeBSD default is NetFlow v5
    target = ['src', '127.0.0.1', 'dst', '127.0.0.1:%d' % port, 'proto', '10']
    exporter = stored_pflow()
    if exporter is not None:
        if subprocess_rc([pflowctl, '-s', exporter] + target) == 0:
            return exporter
        # stale (module reloaded, reboot) or broken, never leave it behind
        remove_pflow()
    created = re.search(r'\d+', run([pflowctl, '-c']))
    if created is None:
        syslog.syslog(syslog.LOG_ERR, 'unable to create a pflow exporter, session end records are not available')
        return None
    exporter = created.group(0)
    if subprocess_rc([pflowctl, '-s', exporter] + target) != 0:
        run([pflowctl, '-d', exporter])
        syslog.syslog(syslog.LOG_ERR, 'unable to configure pflow exporter %s, session end records are not available'
                      % exporter)
        return None
    with open(PFLOW_ID_FILE, 'w') as f_out:
        f_out.write(exporter)
    return exporter


def check_pflow(port):
    """ the exporter can vanish (pflow module unloaded, deleted by hand or a stop of another collector instance),
        pflow(4) exporters are no network interfaces on FreeBSD 14+, "pflowctl -l" lists them.
        :return: exporter id (str) or None
    """
    pflowctl = shutil.which('pflowctl', path='/sbin:/usr/sbin')
    exporter = stored_pflow()
    if pflowctl is not None and exporter is not None:
        listing = run([pflowctl, '-l'])
        target = 'dst 127.0.0.1:%d' % port
        for line in listing.splitlines():
            if line.startswith('pflow%s:' % exporter) and 'version 10' in line and line.rstrip().endswith(target):
                return exporter
        syslog.syslog(syslog.LOG_WARNING, 'pflow exporter %s missing or changed, recreating it' % exporter)
    else:
        syslog.syslog(syslog.LOG_WARNING, 'no pflow exporter, creating one')
    return setup_pflow(port)


def stored_pflow():
    """ :return: exporter id saved by setup_pflow() or None """
    try:
        exporter = open(PFLOW_ID_FILE).read().strip()
    except OSError:
        return None
    return exporter if exporter.isdigit() else None


def remove_pflow():
    pflowctl = shutil.which('pflowctl', path='/sbin:/usr/sbin')
    exporter = stored_pflow()
    if pflowctl is not None and exporter is not None:
        run([pflowctl, '-d', exporter])
    if os.path.isfile(PFLOW_ID_FILE):
        os.unlink(PFLOW_ID_FILE)


def subprocess_rc(command):
    try:
        return subprocess.run(command, capture_output=True, timeout=10).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def unbound_database():
    """ :return: DbConnection class when the Unbound query database (DNS reporting) can be read, else None """
    if not os.path.isfile(UNBOUND_DB):
        return None
    sys.path.insert(0, '/usr/local/opnsense/site-python')
    try:
        from duckdb_helper import DbConnection
    except ImportError:
        return None
    return DbConnection


def unbound_reader(connection_class, output, stop, since):
    """ thread: poll the Unbound query database, opening it blocks while the Unbound logger writes """
    while not stop.wait(30):
        if not os.path.isfile(UNBOUND_DB):
            continue
        try:
            with connection_class(UNBOUND_DB, read_only=True) as db:
                if db is None or db.connection is None:
                    continue
                try:
                    # the dnsbl policy id tells the DNS filter profile (PolicyDns state file)
                    rows = db.connection.execute(
                        'SELECT time, client, type, domain, action, blocklist, rcode, CAST(uuid AS VARCHAR) FROM query '
                        'WHERE time > ? ORDER BY time LIMIT 50000', [since]
                    ).fetchall()
                except Exception:
                    rows = [tuple(r) + (None,) for r in db.connection.execute(
                        'SELECT time, client, type, domain, action, blocklist, rcode FROM query '
                        'WHERE time > ? ORDER BY time LIMIT 50000', [since]
                    ).fetchall()]
        except Exception as error:
            syslog.syslog(syslog.LOG_WARNING, 'unable to read the Unbound query database: %s' % error)
            continue
        if rows:
            since = rows[-1][0]
            output.put(rows)


class Collector:
    def __init__(self, settings):
        self.settings = settings
        # records older than this were possibly stored already: the offsets are saved once a minute, after an
        # unclean stop (power loss, out of memory) the logs are read again from the last saved offset
        self.started = time.time()
        self.db = common.open_db()
        self.enricher = Enricher(settings)
        self.enricher.refresh(force=True)
        self.decoder = IpfixDecoder()
        try:
            self.offsets = json.load(open(OFFSETS_FILE))
        except (OSError, ValueError):
            self.offsets = {}
        self.filter_log = sources.FileFollower(sources.FILTER_LOG, self.offsets)
        self.event_logs = []
        if settings['events'] == '1':
            self.event_logs = [sources.FileFollower(path, self.offsets) for path in sources.EVENT_LOGS]
        self.eve = sources.FileFollower(sources.EVE_LOG, self.offsets) if settings['suricata'] == '1' else None
        self.resolver = sources.FileFollower(sources.RESOLVER_LOG, self.offsets) if settings['dns'] == '1' else None
        self.profiles = security.Profiles()
        self.profiles.refresh()
        self.geo = geoblock.GeoBlocks()     # Geo Blocking anchors of the filter log (profile, policy)
        self.ips_logs = {}      # divert port => FileFollower of the inspection instance's eve.json
        self.avscan_logs = {}   # divert port => FileFollower of the virus scan detections (flow-based AntiVirus)
        self.ips_started = False    # first discovery done: instances found later are new, read from their start
        self.discover_ips_logs()
        self.proxy_log = sources.FileFollower(sources.PROXY_LOG, self.offsets)
        self.proxy_conns = {}   # flow key => {'id', 'seen', 'end'} proxied client connections
        # IPS on proxied traffic: alerts carry the hop tuple (inspection hop) or the proxy's own outgoing tuple
        self.hop_log = sources.FileFollower(sources.IPSHOP_LOG, self.offsets)
        self.ff_log = sources.FileFollower(sources.FILEFILTER_LOG, self.offsets)
        self.portal_log = sources.FileFollower(sources.PORTAL_LOG, self.offsets)
        try:
            # exists before the first block: a file that appears later is read from its end
            os.makedirs(os.path.dirname(sources.SCAN_LOG), mode=0o750, exist_ok=True)
            open(sources.SCAN_LOG, 'a').close()
        except OSError:
            pass
        self.scan_log = sources.FileFollower(sources.SCAN_LOG, self.offsets)
        # inspection instance down / up (scripts/policy_ips/instances.py watchdog)
        try:
            # exists before the first event: a file that appears later is read from its end
            open(sources.IPS_LOG_DIR + '/health.json', 'a').close()
        except OSError:
            pass
        self.health_log = sources.FileFollower(sources.IPS_LOG_DIR + '/health.json', self.offsets)
        self.app_names = {}     # flow key => (time, application values) of connections not logged yet
        # (session id | flow key, application, action) => time: one Application Control event per connection and
        # verdict (every HTTP request of a connection matches again, proxied traffic also on the proxy's own
        # connection and on the inspection hop)
        self.app_seen = {}
        self.hops = {}          # (hop client ip, port) => client connection of the replayed transaction
        self.proxy_out = {}     # (proxy address, port) => (time, session id) outgoing connection of a client session
        self.proxy_pending = {}  # ('c', flow key) | ('n', ip, port) => [(time, security row id)] waiting for the session
        self.dns_rows = queue.Queue()
        # events: repeat key => (row id, first time, last time); program => (row id or None, its last message)
        self.event_last = {}
        self.event_program_last = {}
        self.events_typed = False   # records of older versions without event type are classified again
        self.open = {}          # flow key => session, a session can be known by more keys (translation)
        self.by_service = {}    # "proto|dst|dport" => keys of open sessions logged with a translated source
        self.closed = {}        # flow key => (time, row id)
        self.denied = {}        # flow key => (time, row id)
        self.nat = {}           # flow key => (time, flow key of the other side of the translation)
        self.pending_nat = {}   # row id => (time, session) started with a translated source, original unknown yet
        self.pending_flows = []  # (time, record) end records without session yet
        self.snapshot_cost = 0.0    # duration of the last state table read
        self.last_snapshot = 0.0
        self.next_sweep = time.time() + STATE_SWEEP
        self._restore_open()
        self._reclassify_link_traffic()

    # -- storage
    # user attribution: (address column, time column) of the records that get the user of their client address
    USER_TABLES = {'sessions': ('src_ip', 'start_time'), 'security': ('src_ip', 'time'), 'dns': ('client_ip', 'time')}

    def insert(self, table, row):
        if table in self.USER_TABLES and 'user' not in row:
            ip_col, time_col = self.USER_TABLES[table]
            row.update(self.enricher.user(row.get(ip_col), row.get(time_col)))
        columns = list(row)
        cursor = self.db.execute('INSERT INTO %s (%s) VALUES (%s)' % (
            table, ','.join(columns), ','.join('?' * len(columns))
        ), [row[column] for column in columns])
        return cursor.lastrowid

    def update(self, row_id, values, keep_existing=()):
        """ :param keep_existing: columns only set when still empty """
        if 'src_ip' in values and 'user' not in values:
            # the client became known (translated start, NAT event): its user at the session start
            found = self.db.execute('SELECT start_time FROM sessions WHERE id = ?', [row_id]).fetchone()
            values = dict(values, **self.enricher.user(values['src_ip'], found[0] if found else None))
        assignments = []
        for column in values:
            if column in keep_existing:
                assignments.append("%s = COALESCE(NULLIF(%s, ''), ?)" % (column, column))
            else:
                assignments.append('%s = ?' % column)
        self.db.execute('UPDATE sessions SET %s WHERE id = ?' % ', '.join(assignments), list(values.values()) + [row_id])

    def save_offsets(self):
        try:
            with open(OFFSETS_FILE + '.tmp', 'w') as f_out:
                json.dump(self.offsets, f_out)
            os.replace(OFFSETS_FILE + '.tmp', OFFSETS_FILE)
        except OSError:
            pass

    # -- session tracking
    def _restore_open(self):
        """ pick up sessions still open when the collector stopped, the state sweep closes the ones that ended """
        self.db.execute(
            "UPDATE sessions SET status = 'closed' WHERE status = 'open' AND start_time <= ?", [time.time() - OPEN_TTL]
        )
        for row in self.db.execute(
            'SELECT id, kind, start_time, proto, src_ip, src_port, nat_src_ip, dst_ip, dst_port, bytes_out, bytes_in '
            "FROM sessions WHERE status = 'open' AND start_time > ?", [time.time() - OPEN_TTL]
        ):
            key = common.flow_key(common.proto_number(row['proto']), row['src_ip'], row['src_port'],
                                  row['dst_ip'], row['dst_port'])
            session = self._track(key, row['id'], row['start_time'], row['src_ip'], row['src_port'])
            session['dirs'].update(d for d, v in (('out', row['bytes_out']), ('in', row['bytes_in'])) if v is not None)
            if row['kind'] == 'forward' and self.enricher.is_self(row['src_ip']) and not row['nat_src_ip']:
                self.pending_nat[row['id']] = (time.time(), session)

    def _reclassify_link_traffic(self):
        """ once: multicast and broadcast stored as forward traffic by older versions becomes local traffic """
        if os.path.exists(LINK_TRAFFIC_MARKER):
            return
        changed = []
        for row in self.db.execute(
            "SELECT id, dst_ip, policy_uuid, out_intf FROM sessions WHERE kind = 'forward' AND "
            "(dst_ip LIKE '22_.%' OR dst_ip LIKE '23_.%' OR dst_ip LIKE 'ff%' OR dst_ip LIKE '%.255')"
        ):
            if self.enricher.not_routed(row['dst_ip'], egress=bool(row['policy_uuid']) and bool(row['out_intf'])):
                changed.append((row['id'],))
        self.db.executemany("UPDATE sessions SET kind = 'local' WHERE id = ?", changed)
        self.db.commit()
        open(LINK_TRAFFIC_MARKER, 'w').close()
        syslog.syslog(syslog.LOG_NOTICE, 'reclassified %d multicast/broadcast sessions as local traffic' % len(changed))

    def _track(self, key, row_id, start, src, sport):
        session = {'id': row_id, 'start': start, 'dirs': set(), 'keys': [key], 'src': src, 'sport': sport}
        self.open[key] = session
        if self.enricher.is_self(src):
            # logged after translation, the flow export may only know the original source
            self.by_service.setdefault(self._service_key(key), set()).add(key)
        return session

    @staticmethod
    def _service_key(key):
        proto, _src, _sport, dst, dport = key.split('|')
        return '%s|%s|%s' % (proto, dst, dport)

    def _alias(self, session, key):
        if key not in self.open:
            self.open[key] = session
            session['keys'].append(key)

    def _close(self, session, now):
        self.pending_nat.pop(session['id'], None)
        for key in session['keys']:
            self.open.pop(key, None)
            self.closed[key] = (now, session['id'])
            candidates = self.by_service.get(self._service_key(key))
            if candidates is not None:
                candidates.discard(key)
                if not candidates:
                    del self.by_service[self._service_key(key)]

    def new_session(self, stamp, action, proto, src, sport, dst, dport, label, in_intf, out_intf, raw, extra=None):
        """ enrich and store a session start, :return: row id """
        enricher = self.enricher
        uuid, policy_name, policy_seq = enricher.policy(label)
        src_device, src_mac = enricher.device(src)
        dst_device, _ = enricher.device(dst)
        app, host = enricher.app_for([common.flow_key(proto, src, sport, dst, dport)])
        row = {
            # a policy match is forwarded traffic, also when logged with a translated (own) source address, and
            # a virtual server admitted by a firewall policy (label "admit:<uuid>", destination an own address);
            # multicast and broadcast that stays on its link is local, routed multicast leaves on another interface
            'kind': 'local' if (enricher.is_self(dst) and not (uuid is not None and str(label or '').startswith('admit:')))
            or (enricher.is_self(src) and uuid is None)
            or enricher.not_routed(dst, egress=uuid is not None and bool(out_intf)) else 'forward',
            'status': 'open' if action == 'accept' else 'denied',
            'action': action,
            'start_time': stamp,
            'end_time': None if action == 'accept' else stamp,
            'duration': None if action == 'accept' else 0,
            'policy_uuid': uuid,
            'policy_name': policy_name,
            'policy_seq': policy_seq,
            'rule_label': label,
            'ipver': 6 if ':' in src else 4,
            'proto': common.proto_name(proto),
            'src_ip': src,
            'src_bin': common.ip_bin(src),
            'src_port': sport or None,
            'dst_ip': dst,
            'dst_bin': common.ip_bin(dst),
            'dst_port': dport or None,
            'in_intf': in_intf,
            'out_intf': out_intf,
            'service': enricher.service(proto, dport),
            'app': app,
            'hostname': host or enricher.hostname(src, dst),
            'src_device': src_device,
            'src_mac': src_mac,
            'dst_device': dst_device,
            'src_country': enricher.country(src),
            'dst_country': enricher.country(dst),
            'raw': json.dumps(raw),
        }
        row.update(extra or {})
        named = self.app_names.pop(common.flow_key(proto, src, sport, dst, dport), None) or \
            self.app_names.pop(common.reverse_key(common.flow_key(proto, src, sport, dst, dport)), None)
        if named is not None:
            row.update(named[1])
        row_id = self.insert('sessions', row)
        for event_id in (named[2] if named is not None else []):
            self.db.execute('UPDATE security SET session_id = ? WHERE id = ? AND session_id IS NULL', [row_id, event_id])
            self.session_user(event_id, row_id)
            found = self.db.execute('SELECT action, signature FROM security WHERE id = ?', [event_id]).fetchone()
            if found is not None:
                self.apply_security(row_id, found[0], found[1] or '')
        return row_id

    def on_filterlog(self, stamp, record):
        action = {'pass': 'accept', 'block': 'deny'}.get(record.get('action'))
        src, dst = common.norm_ip(record.get('src')), common.norm_ip(record.get('dst'))
        if action is None or src is None or dst is None:
            return
        enricher = self.enricher
        if self.settings['local_traffic'] != '1' and (enricher.is_self(src) or enricher.is_self(dst) or
                                                      enricher.not_routed(dst, egress=record.get('dir') == 'out')) and \
                not str(record.get('label') or '').startswith('admit:'):
            # (virtual server sessions, admitted by firewall policies, are kept)
            return
        proto = common.proto_number(record.get('protonum'))
        sport = int(record['srcport']) if record.get('srcport', '').isdigit() else 0
        dport = int(record['dstport']) if record.get('dstport', '').isdigit() else 0
        key = common.flow_key(proto, src, sport, dst, dport)
        if stamp < self.started and self.stored_again(action, proto, src, sport, dst, dport, stamp, key):
            return
        if action == 'accept' and key in self.open and abs(self.open[key]['start'] - stamp) < 5:
            # the same connection logged by more than one rule (inbound and outbound)
            return
        if action == 'deny' and key in self.denied and stamp - self.denied[key][0] < DENY_COALESCE:
            self.denied[key] = (stamp, self.denied[key][1])
            self.db.execute(
                'UPDATE sessions SET pkts_out = pkts_out + 1, bytes_out = bytes_out + ?, end_time = ?, '
                'duration = ? - start_time WHERE id = ?',
                [int(record.get('length') or 0), stamp, stamp, self.denied[key][1]]
            )
            return
        interface = enricher.interface_name(record.get('interface'))
        if record.get('dir') == 'out':
            in_intf, out_intf = enricher.interface_for(src), interface
        else:
            in_intf, out_intf = interface, '' if enricher.is_self(dst) else enricher.interface_for(dst)
        extra = {}
        if action == 'deny':
            extra = {'pkts_out': 1, 'bytes_out': int(record.get('length') or 0)}
        label = record.get('label') or enricher.anchor_label(record.get('anchorname'), record.get('subrulenr'), stamp)
        geo = self.geo.parse(record.get('anchorname')) if action == 'deny' else None
        if action == 'deny' and record.get('anchorname') == 'ospolicy_scan':
            # source blocked by Scan protection (logged only with "Log blocked traffic of blocked sources")
            label = 'scan:block'
            extra.update({'policy_uuid': None, 'policy_name': 'Local-In: Scan protection', 'policy_seq': None})
        if geo is not None:
            # Geo Blocking: the policy (firewall or Local-In) the profile is attached to, or the Local-In setting
            label = 'geo:%s:%s' % (geo['profile_id'], geo['policy_uuid'] or geo['kind'])
            if geo['scope'] != 'forward':
                # Local-In policy or the Local-In Geo Blocking setting: named, not linked (not a firewall policy)
                extra.update({'policy_uuid': None, 'policy_name': self.geo_policy_name(geo), 'policy_seq': None})
            elif geo['policy_uuid']:
                # the firewall policy the profile is attached to (read with the profile, also when just created)
                extra.update({'policy_uuid': geo['policy_uuid'], 'policy_name': geo['policy_name'],
                              'policy_seq': geo['policy_seq']})
        if not in_intf:
            # received from a network we are not connected to (internet, translated destination)
            in_intf = enricher.policy_interface(label)
        row_id = self.new_session(
            stamp, action, proto, src, sport, dst, dport, label, in_intf, out_intf,
            {'filterlog': record}, extra
        )
        if action == 'accept':
            session = self._track(key, row_id, stamp, src, sport)
            if record.get('dir') == 'out' and enricher.is_self(src) and enricher.policy(label)[0] is not None:
                # logged after the outbound translation of the policy rule, the state table knows the client
                self.pending_nat[row_id] = (time.time(), session)
        else:
            self.denied[key] = (stamp, row_id)
            if geo is not None:
                self.geo_event(stamp, geo, proto, src, sport, dst, dport, row_id)
            elif record.get('anchorname') == LOCAL_ANCHOR:
                feeds = [t for t in enricher.local_rule_tables(record.get('subrulenr'))
                         if t.startswith(FEED_PREFIX)]
                if feeds:
                    self.feed_event(stamp, feeds, label, proto, src, sport, dst, dport, row_id)

    def feed_event(self, stamp, tables, label, proto, src, sport, dst, dport, session_id):
        """ security record of a Local-In DENY from / to a threat feed table (one per denied connection) """
        feed = tables[0][len(FEED_PREFIX):]
        uuid, policy_name, _ = self.enricher.policy(label)
        remote_is_src = not self.enricher.is_self(src)
        remote = src if remote_is_src else dst
        self.add_security({
            'time': stamp, 'category': 'feed', 'action': 'block', 'severity': None,
            'signature': "Blocked by threat feed %s: %s %s (%s)" % (
                FEED_LABELS.get(feed, feed), 'source' if remote_is_src else 'destination', remote, policy_name or 'Local-In'),
            'class': feed,
            'proto': common.proto_name(proto),
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': sport or None,
            'dst_ip': dst, 'dst_bin': common.ip_bin(dst), 'dst_port': dport or None,
            'src_device': self.enricher.device(src)[0],
            'dst_country': self.enricher.country(dst),
            'policy_uuid': None, 'policy_name': policy_name or None,
            'raw': json.dumps({'tables': tables, 'label': label}),
        }, session_id)

    def backfill_local_names(self):
        """ sessions logged before the Local-In policies were named: name them now (empty policy_name only) """
        self.enricher.refresh(force=True)
        changed = 0
        for uuid in self.enricher.local_policies:
            cur = self.db.execute(
                "UPDATE sessions SET policy_name = ? WHERE rule_label = ? AND (policy_name IS NULL OR policy_name = '')",
                [self.enricher.local_policy_name(uuid), uuid])
            changed += cur.rowcount
        # rule of an older Local-In ruleset that can not be resolved any more: at least the engine
        cur = self.db.execute(
            "UPDATE sessions SET policy_name = 'Local-In' WHERE action = 'deny' AND (policy_name IS NULL OR policy_name = '') "
            "AND COALESCE(rule_label, '') = '' AND json_extract(raw, '$.filterlog.anchorname') = ?", [LOCAL_ANCHOR])
        changed += cur.rowcount
        self.db.commit()
        if changed:
            syslog.syslog(syslog.LOG_NOTICE, 'named %d earlier Local-In policy sessions' % changed)

    @staticmethod
    def geo_policy_name(geo):
        """ :return: name of the Local-In rule that geo blocked """
        if geo['scope'] == 'localin':
            return 'Local-In %s: %s' % (geo['policy_seq'] if geo['policy_seq'] is not None else '', geo['policy_name'])
        return 'Local-In: Geo Blocking'

    def geo_event(self, stamp, geo, proto, src, sport, dst, dport, session_id):
        """ security record of a Geo Blocking block (one per denied connection, like the session) """
        remote = dst if geo['remote'] == 'dst' else src
        country = self.enricher.country(remote)
        name = geo['profile_name'] or geo['profile_id']
        where = {'i': 'to this firewall', 'o': 'from this firewall'}.get(geo['kind'], '')
        self.add_security({
            'time': stamp, 'category': 'geoip', 'action': 'block', 'severity': None,
            'signature': "Blocked by Geo Blocking '%s': %s %s%s" % (
                name, 'destination' if geo['remote'] == 'dst' else 'source', country or 'without country',
                (' (%s)' % where) if where else ''),
            'class': country or None,
            'proto': common.proto_name(proto),
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': sport or None,
            'dst_ip': dst, 'dst_bin': common.ip_bin(dst), 'dst_port': dport or None,
            'src_device': self.enricher.device(src)[0],
            'dst_country': self.enricher.country(dst),
            'profile_uuid': geo['profile_uuid'], 'profile_name': geo['profile_name'],
            'policy_uuid': geo['policy_uuid'] if geo['scope'] == 'forward' else None,
            'policy_name': geo['policy_name'] if geo['scope'] == 'forward' else self.geo_policy_name(geo),
            'raw': json.dumps({'geo': geo, 'country': country}),
        }, session_id)

    def on_nat(self, record, now):
        """ NAT44 event: link the original and translated tuple, fix up a session logged by either side """
        if 'src' not in record or 'nat_src' not in record:
            return
        proto = record.get('proto', 0)
        pre = common.flow_key(proto, record['src'], record.get('sport'), record['dst'], record.get('dport'))
        post = common.flow_key(proto, record['nat_src'], record.get('nat_sport'),
                               record.get('nat_dst') or record['dst'], record.get('nat_dport') or record.get('dport'))
        if pre == post:
            return
        self.nat[pre] = (now, post)
        self.nat[post] = (now, pre)
        nat_values = {
            'nat_src_ip': common.norm_ip(record['nat_src']) if record['nat_src'] != record['src'] else None,
            'nat_src_port': record.get('nat_sport') if record['nat_src'] != record['src'] else None,
            'nat_dst_ip': common.norm_ip(record.get('nat_dst')) if record.get('nat_dst') not in (None, record['dst'])
            else None,
            'nat_dst_port': record.get('nat_dport') if record.get('nat_dst') not in (None, record['dst']) else None,
        }
        if pre in self.open:
            self._alias(self.open[pre], post)
            self.update(self.open[pre]['id'], nat_values)
        elif post in self.open:
            # the start was logged after translation, store the original addresses as source / destination
            session = self.open[post]
            self.pending_nat.pop(session['id'], None)
            self._alias(session, pre)
            src = common.norm_ip(record['src'])
            src_device, src_mac = self.enricher.device(src)
            values = dict(nat_values)
            values.update({
                'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': record.get('sport') or None,
                'dst_ip': common.norm_ip(record['dst']), 'dst_bin': common.ip_bin(record['dst']),
                'dst_port': record.get('dport') or None, 'src_device': src_device, 'src_mac': src_mac,
                'src_country': self.enricher.country(src), 'in_intf': self.enricher.interface_for(src),
            })
            self.update(session['id'], values)

    def _set_original_source(self, session, key, src, sport):
        """ a session logged with its translated source: store the client as source, the logged one as NAT source,
            and know the session by its original tuple (flow records and NAT events use that one)
        """
        self.pending_nat.pop(session['id'], None)
        self._alias(session, key)
        candidates = self.by_service.get(self._service_key(session['keys'][0]))
        if candidates is not None:
            for known in session['keys']:
                candidates.discard(known)
            if not candidates:
                del self.by_service[self._service_key(session['keys'][0])]
        device, mac = self.enricher.device(src)
        self.update(session['id'], {
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': int(sport) or None,
            'nat_src_ip': session['src'], 'nat_src_port': session['sport'] or None,
            'src_device': device, 'src_mac': mac,
            'src_country': self.enricher.country(src), 'in_intf': self.enricher.interface_for(src),
        })
        # verdicts of the inspection instances are logged with the original tuple (Application Control, web
        # filter): link the ones that arrived before the session (new_session() only knew the translated one)
        named = self.app_names.pop(key, None) or self.app_names.pop(common.reverse_key(key), None)
        if named is not None:
            self.update(session['id'], named[1])
            for event_id in named[2]:
                self.db.execute('UPDATE security SET session_id = ? WHERE id = ? AND session_id IS NULL',
                                [session['id'], event_id])
                self.session_user(event_id, session['id'])
                found = self.db.execute('SELECT action, signature FROM security WHERE id = ?', [event_id]).fetchone()
                if found is not None:
                    self.apply_security(session['id'], found[0], found[1] or '')

    def _lookup_exact(self, key):
        """ :return: (session, direction) for a flow key or its NAT counterpart, (None, None) when unknown """
        for candidate, direction in ((key, 'out'), (common.reverse_key(key), 'in')):
            session = self.open.get(candidate)
            if session is None and candidate in self.nat:
                session = self.open.get(self.nat[candidate][1])
            if session is not None:
                return session, direction
        return None, None

    def _lookup(self, key, start):
        """ :return: (session, direction) for a flow key, (None, None) when unknown """
        session, direction = self._lookup_exact(key)
        if session is not None:
            return session, direction
        # without NAT events: an open session to the same service, logged with a translated source
        best = None
        for candidate in self.by_service.get(self._service_key(key), ()):
            session = self.open.get(candidate)
            if session and not session['dirs'] and abs(session['start'] - start) <= FUZZY_WINDOW:
                if best is None or abs(session['start'] - start) < abs(best['start'] - start):
                    best = session
        if best is not None:
            _proto, src, sport, _dst, _dport = key.split('|')
            self._set_original_source(best, key, src, sport)
            return best, 'out'
        return None, None

    def on_flow(self, record, now, final=False):
        """ :param final: no later NAT event is waited for, guess the session or store an unlogged one """
        if 'src' not in record or 'dst' not in record:
            return
        proto = record.get('proto', 0)
        key = common.flow_key(proto, record['src'], record.get('sport'), record['dst'], record.get('dport'))
        if key in self.closed:
            # exported again by a second state of the same connection
            return
        start = record.get('start_ms', 0) / 1000.0 or now
        end = record.get('end_ms', 0) / 1000.0 or now
        if not final:
            session, direction = self._lookup_exact(key)
            if session is None:
                # pflow sends the NAT44 events of a state in a later export than its flow records
                if len(self.pending_flows) < 100000:
                    self.pending_flows.append((now, record))
                    return
                final = True
        if final:
            session, direction = self._lookup(key, start)
        if session is None:
            if self.settings['unlogged_flows'] != '1':
                return
            src, dst = common.norm_ip(record['src']), common.norm_ip(record['dst'])
            if self.settings['local_traffic'] != '1' and (
                    self.enricher.is_self(src) or self.enricher.is_self(dst) or
                    self.enricher.not_routed(dst, egress=bool(self.enricher.ifindex_name(record.get('out_ifindex'))))):
                return
            row_id = self.new_session(
                start, 'accept', proto, src, record.get('sport', 0), dst, record.get('dport', 0), '',
                self.enricher.ifindex_name(record.get('in_ifindex')),
                self.enricher.ifindex_name(record.get('out_ifindex')), {'pflow': record}
            )
            session, direction = self._track(key, row_id, start, src, record.get('sport', 0)), 'out'
        if direction in session['dirs']:
            return
        session['dirs'].add(direction)
        in_index, out_index = record.get('in_ifindex'), record.get('out_ifindex')
        if direction == 'in':
            in_index, out_index = out_index, in_index
        app, host = self.enricher.app_for(session['keys'])
        values = {
            'bytes_out' if direction == 'out' else 'bytes_in': record.get('bytes', 0),
            'pkts_out' if direction == 'out' else 'pkts_in': record.get('packets', 0),
            'status': 'closed',
            'end_time': end,
            'in_intf': self.enricher.ifindex_name(in_index),
            'out_intf': self.enricher.ifindex_name(out_index),
        }
        if app:
            values['app'] = app
        if host:
            values['hostname'] = host
        self.update(session['id'], values, keep_existing=('in_intf', 'out_intf', 'app'))
        self.db.execute(
            "UPDATE sessions SET duration = MAX(0, end_time - start_time), "
            "raw = json_set(COALESCE(raw, '{}'), ?, json(?)) WHERE id = ?",
            ['$.pflow_%s' % direction, json.dumps(record), session['id']]
        )
        if len(session['dirs']) == 2:
            self._close(session, now)

    def on_datagram(self, packet, peer, now):
        if peer[0] != '127.0.0.1':
            # the exporter sends from 127.0.0.1 (pflowctl -s ... src 127.0.0.1), ignore anything else
            return
        records = self.decoder.decode(packet, peer[0])
        # translation events first, so flows of the same export find their session
        for record in sorted(records, key=lambda r: 'nat_event' not in r):
            if 'nat_event' in record:
                self.on_nat(record, now)
            else:
                self.on_flow(record, now)

    def retry_flows(self, now):
        """ end records that found no session when they arrived, retried after NAT events and state lookups """
        if not self.pending_flows:
            return
        pending, self.pending_flows = self.pending_flows, []
        for received, record in pending:
            self.on_flow(record, now, final=now - received >= FLOW_WAIT)

    # -- pf state table
    def check_states(self, now):
        """ read the state table when translated sessions wait for their original source (soon, at most every
            second) or for the periodic sweep. The interval grows with the read time, to bound the load of large
            state tables.
        """
        sweep = now >= self.next_sweep
        if not sweep and (not self.pending_nat or now - self.last_snapshot < max(1.0, 20 * self.snapshot_cost)):
            return
        started = time.time()
        states = pfstate.snapshot()
        self.snapshot_cost = time.time() - started
        self.last_snapshot = now
        if sweep:
            self.next_sweep = now + max(STATE_SWEEP, 100 * self.snapshot_cost)
        if states is None:
            return
        self.resolve_nat(states, now)
        if sweep:
            self.sweep(states, now)

    def resolve_nat(self, states, now):
        for row_id, (queued, session) in list(self.pending_nat.items()):
            info = None
            for key in session['keys']:
                info = states.get(key)
                if info is not None:
                    break
            if info is not None:
                src, sport, dst, dport = info.stack
                if info.stack != info.wire and not self.enricher.is_self(src):
                    proto = session['keys'][0].split('|')[0]
                    self._set_original_source(session, common.flow_key(proto, src, sport, dst, dport), src, sport)
                else:
                    # not translated (own traffic)
                    del self.pending_nat[row_id]
            elif now - queued > NAT_RESOLVE_TTL:
                # state already gone, the flow export or NAT event fixes up the source
                del self.pending_nat[row_id]

    def sweep(self, states, now):
        """ close sessions whose state ended without (matching) end record, with the last seen counters """
        seen = set()
        for session in list(self.open.values()):
            if session['id'] in seen:
                continue
            seen.add(session['id'])
            info = None
            for key in session['keys']:
                info = states.get(key) or states.get(common.reverse_key(key))
                if info is not None:
                    break
            if info is not None:
                session['state'] = (now, info)
                session.pop('gone', None)
                continue
            session.setdefault('gone', now)
            if now - session['gone'] < STATE_GRACE:
                continue
            values = {'status': 'closed'}
            last = session.get('state')
            if last is not None:
                last_seen, info = last
                values['end_time'] = max(session['start'], last_seen)
                if 'out' not in session['dirs']:
                    values.update({'bytes_out': info.bytes_out, 'pkts_out': info.pkts_out})
                if 'in' not in session['dirs']:
                    values.update({'bytes_in': info.bytes_in, 'pkts_in': info.pkts_in})
            self.update(session['id'], values, keep_existing=('end_time',))
            self.db.execute(
                "UPDATE sessions SET duration = MAX(0, end_time - start_time), "
                "raw = json_set(COALESCE(raw, '{}'), '$.pfstate', json(?)) WHERE id = ?",
                [json.dumps({'source': 'state table', 'last_seen': last[0] if last else None,
                             'gone_since': session['gone']}), session['id']]
            )
            self._close(session, now)

    # -- security profiles
    def discover_ips_logs(self):
        """ follow the eve.json of every IPS inspection instance (one log directory per divert port) """
        if self.settings['suricata'] != '1':
            return
        try:
            names = os.listdir(sources.IPS_LOG_DIR)
        except OSError:
            # no instance yet (fresh installation): every log directory that appears later is new
            names = []
        for name in names:
            if name[:1] == 'i' and name[1:].isdigit() and int(name[1:]) not in self.ips_logs:
                # an instance started after the collector (first policy with a security profile): its first
                # verdicts are in the log before it is found, read it from its start
                self.ips_logs[int(name[1:])] = sources.FileFollower(
                    '%s/%s/eve.json' % (sources.IPS_LOG_DIR, name), self.offsets, new=self.ips_started
                )
                self.avscan_logs[int(name[1:])] = sources.FileFollower(
                    '%s/%s/avscan.json' % (sources.IPS_LOG_DIR, name), self.offsets, new=self.ips_started
                )
                if self.ips_started:
                    # its policies and profiles are new as well (otherwise refreshed once a minute)
                    self.profiles.refresh()
        self.ips_started = True

    def find_session(self, proto, src, sport, dst, dport, stamp):
        """ :return: id of the session of a connection (either direction), None when not logged """
        key = common.flow_key(proto, src, sport, dst, dport)
        for candidate in (key, common.reverse_key(key)):
            if candidate in self.open:
                return self.open[candidate]['id']
            for table in (self.closed, self.denied):
                if candidate in table:
                    return table[candidate][1]
        if proto in common.PORT_PROTOCOLS and not (sport and dport):
            return None
        sport, dport = (sport or None), (dport or None)
        row = self.db.execute(
            'SELECT id FROM sessions WHERE start_time BETWEEN ? AND ? AND ((src_bin = ? AND src_port IS ? AND '
            'dst_bin = ? AND dst_port IS ?) OR (src_bin = ? AND src_port IS ? AND dst_bin = ? AND dst_port IS ?)) '
            'ORDER BY start_time DESC LIMIT 1',
            [stamp - SESSION_LOOKUP, stamp + 5, common.ip_bin(src), sport, common.ip_bin(dst), dport,
             common.ip_bin(dst), dport, common.ip_bin(src), sport]
        ).fetchone()
        if row is None and self.pending_nat:
            # logged after the outbound translation and the original source not known yet: same service,
            # translated (own) source, started within a few seconds
            for candidate in self.db.execute(
                'SELECT id, src_ip FROM sessions WHERE dst_bin = ? AND dst_port IS ? AND start_time BETWEEN ? AND ? '
                "AND kind = 'forward' ORDER BY ABS(start_time - ?) LIMIT 5",
                [common.ip_bin(dst), dport, stamp - 30, stamp + 5, stamp]
            ):
                if candidate[0] in self.pending_nat and self.enricher.is_self(candidate[1]):
                    return candidate[0]
        return row[0] if row else None

    def apply_security(self, session_id, action, summary, counted=True):
        """ keep the strongest verdict on the session, a block makes it a denied connection """
        if not session_id:
            return
        row = self.db.execute('SELECT sec_action, sec_count FROM sessions WHERE id = ?', [session_id]).fetchone()
        if row is None:
            return
        values = {}
        if counted:
            values['sec_count'] = (row[1] or 0) + 1
        if action != 'allow' and (not row[0] or security.stronger(action, row[0])):
            values.update({'sec_action': action, 'sec_summary': summary[:512]})
            if action == 'block':
                values['action'] = 'deny'
        if values:
            self.update(session_id, values)

    def stored_again(self, action, proto, src, sport, dst, dport, stamp, key):
        """ a filter log line read again after an unclean stop: its connection is stored already (one row per
            connection attempt, like a first read); remember it so later packets coalesce, :return: True to skip """
        window = DENY_COALESCE if action == 'deny' else 5
        # a session logged after the outbound translation keeps the client as source once its translation is
        # known: the logged (translated) source is then its nat_src_ip / nat_src_port
        row = self.db.execute(
            'SELECT id, start_time FROM sessions WHERE ((src_bin = ? AND src_port IS ?) OR '
            '(nat_src_ip = ? AND nat_src_port IS ?)) AND dst_bin = ? AND dst_port IS ? '
            'AND proto = ? AND start_time BETWEEN ? AND ? ORDER BY start_time DESC LIMIT 1',
            [common.ip_bin(src), sport or None, src, sport or None, common.ip_bin(dst), dport or None,
             common.proto_name(proto), stamp - window - 1, stamp + 1]
        ).fetchone()
        if row is None:
            return False
        if action == 'deny':
            self.denied[key] = (stamp, row[0])
        return True

    def add_security(self, row, session_id=None):
        """ store an engine verdict, linked to its session """
        if row.get('time') is not None and row['time'] < self.started:
            # read again after an unclean stop: the same verdict is stored already
            found = self.db.execute(
                'SELECT id FROM security WHERE time = ? AND category = ? AND src_bin IS ? AND src_port IS ? '
                'AND dst_port IS ? AND signature IS ? LIMIT 1',
                [row['time'], row.get('category'), row.get('src_bin'), row.get('src_port'), row.get('dst_port'),
                 row.get('signature')]
            ).fetchone()
            if found is not None:
                return found[0]
        row['session_id'] = session_id
        row_id = self.insert('security', row)
        self.session_user(row_id, session_id)
        self.apply_security(session_id, row['action'], row['signature'] or '')
        return row_id

    def session_user(self, row_id, session_id):
        """ a security record without user (its source is the server side, e.g. an IPS alert of the reply):
            the user of its session's client """
        if session_id:
            self.db.execute(
                'UPDATE security SET (user, user_groups, user_source) = (SELECT user, user_groups, user_source '
                'FROM sessions WHERE id = ?) WHERE id = ? AND user IS NULL', [session_id, row_id])

    def on_proxy(self, line):
        """ one access log line of the inspection proxy: the client connection is the session """
        rec = security.parse_proxy_line(line)
        if rec is None:
            return
        enricher = self.enricher
        client_intf = enricher.interface_for(rec['client'])
        port = rec['wf'][2] or rec['ssl'][2] or rec['ea'][2]
        ctx = self.profiles.proxy_context(port, client_intf)
        policy = (ctx or {}).get('policy') or {}
        host = rec['sni'] or security.url_host(rec['url'])
        if common.norm_ip(host):
            host = ''
        key = common.flow_key(6, rec['client'], rec['cport'], rec['server'], rec['sport'])
        start = rec['time'] - rec['duration']
        conn = self.proxy_conns.get(key)
        if conn is None:
            out_intf = (enricher.interface_for(rec['nat_ip']) if rec['nat_ip'] else '') or \
                self.profiles.out_interface(policy)
            row_id = self.new_session(
                start, 'accept', 6, rec['client'], rec['cport'], rec['server'], rec['sport'], policy.get('uuid', ''),
                client_intf, out_intf, {'proxy': line[:4096]}, {
                    'status': 'closed', 'end_time': rec['time'], 'duration': rec['duration'],
                    'bytes_out': rec['bytes_out'], 'bytes_in': rec['bytes_in'], 'pkts_out': None, 'pkts_in': None,
                    'nat_src_ip': rec['nat_ip'], 'nat_src_port': rec['nat_port'],
                    'app': 'HTTPS' if rec['sport'] == 443 or rec['method'] == 'CONNECT' else 'HTTP',
                }
            )
            if host:
                self.update(row_id, {'hostname': host})
            conn = self.proxy_conns[key] = {'id': row_id, 'start': start, 'end': rec['time']}
        else:
            conn['end'] = max(conn['end'], rec['time'])
            conn['start'] = min(conn['start'], start)
            self.db.execute(
                'UPDATE sessions SET bytes_out = COALESCE(bytes_out, 0) + ?, bytes_in = COALESCE(bytes_in, 0) + ?, '
                'start_time = ?, end_time = ?, duration = ? WHERE id = ?',
                [rec['bytes_out'], rec['bytes_in'], conn['start'], conn['end'], conn['end'] - conn['start'], conn['id']]
            )
            if host:
                self.update(conn['id'], {'hostname': host}, keep_existing=('hostname',))
            if rec['nat_ip']:
                self.update(conn['id'], {'nat_src_ip': rec['nat_ip'], 'nat_src_port': rec['nat_port']},
                            keep_existing=('nat_src_ip',))
        conn['seen'] = time.time()
        self.link_proxy_alerts(conn['id'], rec, policy)
        if ctx is None:
            return
        base = {
            'time': rec['time'], 'severity': 2, 'sid': None, 'proto': 'tcp',
            'src_ip': rec['client'], 'src_bin': common.ip_bin(rec['client']), 'src_port': rec['cport'],
            'dst_ip': rec['server'], 'dst_bin': common.ip_bin(rec['server']), 'dst_port': rec['sport'],
            'app': 'HTTPS' if rec['sport'] == 443 else 'HTTP', 'hostname': host, 'url': rec['url'][:2048],
            'src_device': enricher.device(rec['client'])[0], 'dst_country': enricher.country(rec['server']),
            'policy_uuid': policy.get('uuid'), 'policy_name': policy.get('name'), 'raw': line[:16384],
        }
        verdict, reason, _ = rec['wf']
        verdict = 'allow' if verdict == 'pass' else verdict
        if ctx['webfilter'] and verdict in security.USER_VERDICTS:
            # Warning / Authenticate / quota (urlcheck.py "user" helper, portal.py): always logged
            action, text, severity = security.user_event(verdict, reason, rec, ctx['webfilter_name'],
                                                         self.profiles.category_label, host or rec['server'])
            label = self.profiles.category_label(reason.split('/', 1)[0]) if reason else ''
            self.add_security(dict(base, category='webfilter', action=action, signature=text, **{'class': label},
                                   severity=severity, profile_uuid=ctx['webfilter'],
                                   profile_name=ctx['webfilter_name']), conn['id'])
        elif ctx['webfilter'] and (verdict in ('block', 'monitor') or (
                verdict == 'allow' and ctx['webfilter'] in self.profiles.log_all)):
            label = self.profiles.category_label(reason)
            text = "%s by Web Filter '%s': %s (%s)" % (
                {'block': 'Blocked', 'monitor': 'Monitored', 'allow': 'Allowed'}[verdict], ctx['webfilter_name'],
                label, host or rec['server'])
            self.add_security(dict(base, category='webfilter', action=verdict, signature=text, **{'class': label},
                                   severity={'block': 2, 'monitor': 3}.get(verdict, 4),
                                   profile_uuid=ctx['webfilter'], profile_name=ctx['webfilter_name']), conn['id'])
        if rec['threat']:
            text = "Blocked by AntiVirus '%s': %s detected (%s)" % (ctx['av_name'] or '-', rec['threat'],
                                                                     host or rec['server'])
            self.add_security(dict(base, category='av', action='block', severity=1, signature=text,
                                   **{'class': rec['threat']}, profile_uuid=ctx['av'], profile_name=ctx['av_name']),
                              conn['id'])
        if rec['error'] == 'ERR_SECURE_CONNECT_FAIL' or rec['cert_errors']:
            detail = rec['cert_errors'] or rec['error_detail'] or rec['error']
            text = "Blocked by SSL inspection '%s': server certificate rejected, %s (%s)" % (
                ctx['ssl_name'] or '-', detail, host or rec['server'])
            self.add_security(dict(base, category='ssl', action='block', signature=text, **{'class': detail[:128]},
                                   profile_uuid=ctx['ssl'], profile_name=ctx['ssl_name']), conn['id'])
        verdict, reason, _ = rec['ssl']
        if verdict == 'exempt':
            text = "Not decrypted by SSL inspection '%s': exempt (%s)" % (
                ctx['ssl_name'] or '-', self.profiles.category_label(reason))
            self.apply_security(conn['id'], 'exempt', text, counted=False)

    def on_ips_eve(self, port, line):
        """ eve.json of an IPS inspection instance: alerts with their profile and policy """
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict) or event.get('event_type') != 'alert' or 'src_ip' not in event:
            self.on_eve(line)
            return
        flow = event.get('flow') if isinstance(event.get('flow'), dict) and event['flow'].get('src_ip') else None
        if flow is None and event.get('direction') == 'to_client':
            flow = {'src_ip': event.get('dest_ip'), 'dest_ip': event.get('src_ip'),
                    'src_port': event.get('dest_port'), 'dest_port': event.get('src_port')}
        flow = flow or event
        src, dst = common.norm_ip(flow.get('src_ip')), common.norm_ip(flow.get('dest_ip'))
        proto = common.proto_number(event.get('proto'))
        alert = event.get('alert') or {}
        stamp = common.parse_timestamp(event.get('timestamp', '')) or time.time()
        ctx = self.profiles.ips_context(port, self.enricher.interface_for(src)) or {}
        policy = ctx.get('policy') or {}
        sid = alert.get('signature_id')
        generated = isinstance(sid, int) and security.GENERATED_SID[0] <= sid <= security.GENERATED_SID[1]
        # Application Control signature (own sid range): application of the connection, verdict of the profile
        appinfo = self.profiles.app_alert(alert)
        # flow-based AntiVirus / File Filter signature (own sid ranges)
        fileinfo = security.file_alert(alert, event) if appinfo is None else None
        # flow-based web filter signature (own sid range): verdict and category of the profile
        wfinfo = self.profiles.wf_alert(alert, event) if appinfo is None and fileinfo is None else None
        # drop / reject rules: blocked, alert rules: monitored (pass rules do not log)
        action = 'block' if alert.get('action') == 'blocked' else 'monitor'
        wf_host = (event.get('tls') or {}).get('sni') or (event.get('http') or {}).get('hostname') or \
            (event.get('quic') or {}).get('sni')
        if fileinfo is not None:
            action = fileinfo['action']
            category = fileinfo['category']
            verb = 'Blocked' if action == 'block' else 'Monitored'
            if category == 'av':
                profile, name = ctx.get('av'), ctx.get('av_name')
                text = "%s by AntiVirus '%s': %s (%s)" % (verb, name or '-', fileinfo['label'], fileinfo['file'] or wf_host or dst)
            else:
                profile, name = ctx.get('filefilter'), ctx.get('filefilter_name')
                text = "%s by File Filter '%s' rule %s: %s (%s)" % (verb, name or '-', fileinfo['rule'] or '-',
                                                                     fileinfo['label'], fileinfo['file'] or wf_host or dst)
        elif wfinfo is not None:
            action = wfinfo['action']
            category, profile, name = 'webfilter', ctx.get('webfilter'), ctx.get('webfilter_name')
            text = "%s by Web Filter '%s': %s (%s)" % (
                {'block': 'Blocked', 'monitor': 'Monitored', 'allow': 'Allowed'}[action], name or '-', wfinfo['label'],
                wf_host or dst or '-')
        elif appinfo is not None:
            category, profile, name = 'app', ctx.get('app'), ctx.get('app_name')
            text = security.app_text(appinfo, name, event)
        elif generated:
            category, profile, name = 'ssl', ctx.get('cert'), ctx.get('cert_name')
            text = "%s by certificate inspection '%s': %s" % (
                'Blocked' if action == 'block' else 'Monitored', name or '-', security.cert_text(alert.get('signature')))
        else:
            category, profile, name = 'ips', ctx.get('ips'), ctx.get('ips_name')
            text = "%s by IPS '%s': %s (sid %s)" % (
                'Blocked' if action == 'block' else 'Monitored', name or '-', alert.get('signature') or '', sid)
        app = event.get('app_proto') if event.get('app_proto') not in (None, 'failed', 'unknown') else None
        host = (event.get('tls') or {}).get('sni') or (event.get('http') or {}).get('hostname') or \
            (event.get('quic') or {}).get('sni')
        sport, dport = flow.get('src_port') or 0, flow.get('dest_port') or 0
        proxied = self.proxied_alert(src, sport, dst, dport) if src and dst else None
        if proxied is not None:
            # alert of the inspection hop / the proxy's outgoing connection: shown with the client connection
            src, sport, dst, dport = proxied['client'], proxied['cport'], proxied['server'], proxied['sport']
            host = host or proxied.get('host')
            ctx = self.profiles.ips_context(port, self.enricher.interface_for(src)) or {}
            if appinfo is not None:
                profile, name = ctx.get('app'), ctx.get('app_name')
                text = security.app_text(appinfo, name, event)
            elif not generated and wfinfo is None:
                category, profile, name = 'ips', ctx.get('ips'), ctx.get('ips_name')
            policy = ctx.get('policy') or {}
            session_id = proxied.get('session')
        else:
            session_id = self.find_session(proto, src, sport, dst, dport, stamp) if src and dst else None
        if appinfo is not None:
            self.note_application(proto, src, sport, dst, dport, session_id, appinfo)
            if appinfo['act'] == 'allow':
                # identification only: the application is shown on the traffic record, no security event
                return
            if self.app_repeated(proto, src, sport, dst, dport, session_id, appinfo, action):
                return
        row_id = self.add_security({
            'time': stamp, 'category': category, 'action': action,
            'severity': {'block': 2, 'monitor': 3}.get(action, 4) if wfinfo is not None else (
                (1 if fileinfo['category'] == 'av' else {'block': 2}.get(action, 3)) if fileinfo is not None
                else alert.get('severity')),
            'signature': text, 'sid': sid,
            'class': wfinfo['label'] if wfinfo is not None else (
                fileinfo['label'] if fileinfo is not None else alert.get('category')), 'proto': common.proto_name(proto),
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': sport or None,
            'dst_ip': dst, 'dst_bin': common.ip_bin(dst), 'dst_port': dport or None,
            'app': app, 'hostname': host or self.enricher.hostname(src, dst),
            'url': self._eve_url(event, host),
            'src_device': self.enricher.device(src)[0], 'dst_country': self.enricher.country(dst),
            'profile_uuid': profile, 'profile_name': name, 'policy_uuid': policy.get('uuid'),
            'policy_name': policy.get('name'), 'raw': line[:16384],
            'application': appinfo['name'] if appinfo is not None else None,
        }, session_id)
        if appinfo is not None and session_id is None and proxied is None:
            # blocked on the first packets: the session is logged later, link the event then (new_session())
            pending = self.app_names.get(common.flow_key(proto, src, sport, dst, dport))
            if pending is not None:
                pending[2].append(row_id)
        elif wfinfo is not None and session_id is not None and wf_host:
            self.update(session_id, {'hostname': wf_host}, keep_existing=('hostname',))
        elif wfinfo is not None and session_id is None and proxied is None:
            # web filter verdict before the session is logged: link it (and the server name) in new_session()
            key = common.flow_key(proto, src, sport, dst, dport)
            pending = self.app_names.get(key)
            if pending is None:
                pending = self.app_names[key] = (time.time(), {'hostname': wf_host} if wf_host else {}, [])
                while len(self.app_names) > 20000:
                    self.app_names.pop(next(iter(self.app_names)))
            pending[2].append(row_id)
        if proxied is not None and session_id is None and proxied.get('pending'):
            # (time, row, server address / port, host, alert time): the server and time also identify the client
            # connection when the proxy logged no outgoing tuple (connection to the server failed / was dropped)
            other = proxied.get('other') or (dst, dport)
            self.proxy_pending.setdefault(proxied['pending'], []).append((time.time(), row_id, other, host, stamp))

    def app_repeated(self, proto, src, sport, dst, dport, session_id, appinfo, action):
        """ :return: True when this connection already has the event (same application and verdict) """
        now = time.time()
        keys = [(common.flow_key(proto, src, sport, dst, dport), appinfo['id'], action)]
        if session_id:
            keys.append((session_id, appinfo['id'], action))
        seen = any(key in self.app_seen for key in keys)
        for key in keys:
            self.app_seen[key] = now
        while len(self.app_seen) > 50000:
            self.app_seen.pop(next(iter(self.app_seen)))
        return seen

    def note_application(self, proto, src, sport, dst, dport, session_id, appinfo):
        """ Application Control identified the application of a connection: name it on the traffic record,
            now or when the session is logged later (new_session()) """
        if appinfo.get('how') == 'quic_block' or not appinfo.get('name'):
            return
        values = {'application': appinfo['name'], 'app_category': appinfo.get('category') or None}
        if session_id:
            self.update(session_id, values)
            return
        key = common.flow_key(proto, src, sport, dst, dport)
        self.app_names[key] = (time.time(), values, [])
        while len(self.app_names) > 20000:
            self.app_names.pop(next(iter(self.app_names)))

    # -- flow-based AntiVirus virus scan, proxy-based File Filter

    def on_avscan(self, port, line):
        """ virus scanner detection of a file the flow-based AntiVirus stored: logged, the file has passed """
        try:
            rec = json.loads(line)
        except ValueError:
            return
        if not isinstance(rec, dict) or not rec.get('virus'):
            return
        src, dst = common.norm_ip(rec.get('src_ip')), common.norm_ip(rec.get('dest_ip'))
        if not src or not dst:
            return
        # the file travels from the server: the connection's client is the destination of the file event
        client, server = (dst, src) if rec.get('app_proto') in ('http', 'ftp-data', 'smb') else (src, dst)
        cport, sport = (rec.get('dest_port'), rec.get('src_port')) if client == dst else (rec.get('src_port'), rec.get('dest_port'))
        stamp = common.parse_timestamp(rec.get('timestamp') or '') or rec.get('time') or time.time()
        ctx = self.profiles.ips_context(port, self.enricher.interface_for(client)) or {}
        policy = ctx.get('policy') or {}
        name = (rec.get('filename') or '').split('?', 1)[0].rstrip('/').rsplit('/', 1)[-1][:200]
        held = bool(rec.get('held'))
        if held:
            # option "hold files until scanned": the last packet was held, the transfer blocked
            text = "Blocked by AntiVirus '%s': %s in %s (held until scanned)" % (
                ctx.get('av_name') or '-', rec['virus'], name or rec.get('hostname') or server)
        else:
            text = "Detected by AntiVirus '%s': %s in %s (not blocked: flow mode)" % (
                ctx.get('av_name') or '-', rec['virus'], name or rec.get('hostname') or server)
        if rec.get('learned'):
            text += '; hash added to the malware list' + ('' if held else ', the next download is blocked')

        session_id = self.find_session(6, client, cport or 0, server, sport or 0, stamp)
        self.add_security({
            'time': stamp, 'category': 'av', 'action': 'block' if held else 'monitor', 'severity': 1, 'signature': text,
            'sid': None,
            'class': rec['virus'][:128], 'proto': 'tcp', 'src_ip': client, 'src_bin': common.ip_bin(client),
            'src_port': cport or None, 'dst_ip': server, 'dst_bin': common.ip_bin(server), 'dst_port': sport or None,
            'app': (rec.get('app_proto') or '').upper() or None, 'hostname': rec.get('hostname') or self.enricher.hostname(client, server),
            'url': ('http://%s%s' % (rec['hostname'], rec.get('url') or '/'))[:2048] if rec.get('hostname') else None,
            'src_device': self.enricher.device(client)[0], 'dst_country': self.enricher.country(server),
            'profile_uuid': ctx.get('av') or rec.get('profile'), 'profile_name': ctx.get('av_name'),
            'policy_uuid': policy.get('uuid'), 'policy_name': policy.get('name'), 'raw': line[:16384],
        }, session_id)

    def on_health(self, line):
        """ an inspection instance went down (for more than the watchdog's report delay) or came back """
        try:
            rec = json.loads(line)
        except ValueError:
            return
        if not isinstance(rec, dict) or rec.get('event') not in ('down', 'up') or not str(rec.get('port', '')).isdigit():
            return
        port = int(rec['port'])
        ctx = self.profiles.ips_context(port) or {}
        policy = ctx.get('policy') or {}
        closed = rec.get('action') == 'block'
        if rec['event'] == 'down':
            text = 'Inspection instance %d (%s) is down (%s): %s' % (
                port, rec.get('title') or '-', rec.get('reason') or 'down',
                'the traffic of its policies is blocked (fail closed)' if closed else
                'the traffic of its policies passes uninspected (fail open), IPS / Application Control not enforced')
        else:
            text = 'Inspection instance %d (%s) is running again, its traffic is inspected' % (port, rec.get('title') or '-')
        self.add_security({
            'time': float(rec.get('time') or time.time()), 'category': 'ips', 'action': 'block' if closed else 'monitor',
            'severity': 1 if rec['event'] == 'down' else 3, 'signature': text, 'sid': None,
            'class': 'Inspection instance %s' % rec['event'], 'proto': None, 'src_ip': None, 'src_bin': None,
            'src_port': None, 'dst_ip': None, 'dst_bin': None, 'dst_port': port, 'app': None, 'hostname': None,
            'url': None, 'src_device': None, 'dst_country': None, 'profile_uuid': ctx.get('ips') or None,
            'profile_name': ctx.get('ips_name') or None, 'policy_uuid': policy.get('uuid'),
            'policy_name': policy.get('name'), 'raw': line[:4096],
        })

    def on_filefilter(self, line):
        """ File Filter verdict of the proxy (filefilter.py): linked to the client's proxy session """
        try:
            rec = json.loads(line)
        except ValueError:
            return
        if not isinstance(rec, dict) or rec.get('event') != 'file':
            return
        client, server = common.norm_ip(rec.get('client')), common.norm_ip(rec.get('dst'))
        if not client:
            return
        cport = int(rec['cport']) if str(rec.get('cport', '')).isdigit() else None
        sport = int(rec['dport']) if str(rec.get('dport', '')).isdigit() else None
        action = rec.get('action') if rec.get('action') in ('block', 'monitor', 'allow') else 'monitor'
        ctx = self.profiles.proxy_context(rec.get('listener'), self.enricher.interface_for(client)) or {}
        policy = ctx.get('policy') or {}
        label = security.file_type_label(rec.get('type'))
        if rec.get('encrypted'):
            label += ' (password protected)'
        text = "%s by File Filter '%s' rule %s: %s %s (%s)" % (
            {'block': 'Blocked', 'monitor': 'Monitored', 'allow': 'Allowed'}[action],
            rec.get('profile_name') or ctx.get('filefilter_name') or '-', rec.get('rule') or '-', label,
            'upload' if rec.get('direction') == 'outgoing' else 'download', rec.get('filename') or rec.get('host') or '-')
        key = common.flow_key(6, client, cport, server or '', sport)
        conn = self.proxy_conns.get(key)
        row_id = self.add_security({
            'time': rec.get('time') or time.time(), 'category': 'filefilter', 'action': action,
            'severity': {'block': 2, 'monitor': 3}.get(action, 4), 'signature': text, 'sid': None,
            'class': label[:128], 'proto': 'tcp', 'src_ip': client, 'src_bin': common.ip_bin(client), 'src_port': cport,
            'dst_ip': server, 'dst_bin': common.ip_bin(server) if server else None, 'dst_port': sport,
            'app': 'HTTPS' if sport == 443 else 'HTTP', 'hostname': rec.get('host') or None,
            'url': (rec.get('url') or '')[:2048] or None, 'src_device': self.enricher.device(client)[0],
            'dst_country': self.enricher.country(server) if server else None,
            'profile_uuid': rec.get('profile') or ctx.get('filefilter'), 'profile_name': rec.get('profile_name'),
            'policy_uuid': policy.get('uuid'), 'policy_name': policy.get('name'), 'raw': line[:16384],
        }, conn['id'] if conn else None)
        if conn is None:
            # the proxy logs the transaction when it ends: link the verdict to the client session then
            self.proxy_pending.setdefault(('c', key), []).append((time.time(), row_id))

    def on_portal(self, line):
        """ web filter override and Authenticate sign-in (portal.py): granted or failed, with the user name (and for
            sign-ins the groups that unlocked the categories); the single record of these """
        try:
            rec = json.loads(line)
        except ValueError:
            return
        if not isinstance(rec, dict) or rec.get('event') not in ('override', 'ovrfail', 'authenticated', 'failed'):
            return
        client = common.norm_ip(rec.get('client'))
        if not client:
            return
        listener = int(rec['listener']) if str(rec.get('listener', '')).isdigit() else None
        ctx = self.profiles.proxy_context(listener, self.enricher.interface_for(client)) or {}
        policy = ctx.get('policy') or {}
        cats = [c for c in rec.get('categories') or [] if isinstance(c, str)]
        label = ', '.join(self.profiles.category_label(c) for c in cats) or '-'
        user = str(rec.get('user') or '')
        who = " by user '%s'" % user if user else ' with the override password'
        host = str(rec.get('host') or '')
        groups = [g for g in rec.get('groups') or [] if isinstance(g, str)]
        if rec['event'] == 'authenticated':
            action = 'authenticated'
            minutes = int(rec.get('duration') or 0) // 60
            denied = [c for c in rec.get('denied') or [] if isinstance(c, str)]
            text = "Authenticated as user '%s'%s, Web Filter '%s': %s (%s) allowed for %d minute%s%s" % (
                user, " (group %s)" % ', '.join(groups) if groups else '', ctx.get('webfilter_name') or '-', label,
                host, minutes, '' if minutes == 1 else 's',
                ', not allowed: %s' % ', '.join(self.profiles.category_label(c) for c in denied) if denied else '')
        elif rec['event'] == 'failed':
            action = 'authfail'
            why = {'credentials': 'wrong user name or password',
                   'group': 'not member of %s' % (', '.join(groups) if groups else 'an allowed group')}.get(
                       rec.get('reason'), rec.get('reason') or '-')
            text = "Authentication failed for user '%s', Web Filter '%s': %s (%s), %s" % (
                user, ctx.get('webfilter_name') or '-', label, host, why)
        elif rec['event'] == 'override':
            action = 'override'
            minutes = int(rec.get('duration') or 0) // 60
            text = "Overridden%s, Web Filter '%s': %s (%s) allowed for %d minute%s (%s)" % (
                who, ctx.get('webfilter_name') or '-', label, host, minutes, '' if minutes == 1 else 's',
                'user' if rec.get('scope') == 'user' else 'device')
        else:
            action = 'ovrfail'
            text = "Override failed%s, Web Filter '%s': %s (%s)" % (
                " for user '%s'" % user if user else '', ctx.get('webfilter_name') or '-', label, host)
        stamp = common.parse_timestamp(str(rec.get('time') or '')) or time.time()
        self.add_security({
            'time': stamp, 'category': 'webfilter', 'action': action,
            'severity': {'override': 3, 'authenticated': 4}.get(action, 2),
            'signature': text, 'sid': None, 'class': label[:128], 'proto': 'tcp', 'src_ip': client,
            'src_bin': common.ip_bin(client), 'src_port': None, 'dst_ip': None, 'dst_bin': None, 'dst_port': None,
            'app': None, 'hostname': host or None, 'url': (rec.get('url') or '')[:2048] or None,
            'src_device': self.enricher.device(client)[0], 'dst_country': None,
            'profile_uuid': rec.get('profile') or ctx.get('webfilter'), 'profile_name': ctx.get('webfilter_name'),
            'policy_uuid': policy.get('uuid'), 'policy_name': policy.get('name'), 'raw': line[:16384],
        }, None)

    # -- IPS on proxied traffic

    def on_scan(self, line):
        """ Scan protection blocked a source (scripts/policy/scanwatch.py): one security event per block """
        try:
            rec = json.loads(line)
        except ValueError:
            return
        src = common.norm_ip(rec.get('src')) if isinstance(rec, dict) else None
        if src is None:
            return
        dst = common.norm_ip(rec.get('dst'))
        proto = 'udp' if rec.get('proto') == 'udp' else 'tcp'
        minutes = int(rec.get('duration') or 0) // 60
        self.add_security({
            'time': float(rec.get('time') or time.time()), 'category': 'portscan', 'action': 'block', 'severity': 3,
            'signature': 'Port scan blocked: %s, %s ports within %s s on %s, blocked for %d min' % (
                'TCP port scan' if proto == 'tcp' else 'UDP scan', rec.get('ports'), rec.get('window'),
                rec.get('interface') or '-', minutes),
            'class': 'tcp_port_scan' if proto == 'tcp' else 'udp_scan',
            'proto': proto,
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': None,
            'dst_ip': dst, 'dst_bin': common.ip_bin(dst) if dst else None, 'dst_port': None,
            'src_device': self.enricher.device(src)[0],
            'dst_country': self.enricher.country(dst) if dst else None,
            'policy_name': 'Local-In: Scan protection',
            'raw': json.dumps(rec),
        })

    def on_hop(self, line):
        """ inspection hop log: the hop tuple of a replayed transaction => its client connection """
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict) or event.get('event') != 'hop':
            return
        hop = event.get('hop') or []
        client = common.norm_ip(event.get('client'))
        if len(hop) != 2 or client is None or not str(event.get('cport', '')).isdigit():
            return
        hop_key = (common.norm_ip(hop[0]), int(hop[1]))
        info = {
            'client': client, 'cport': int(event['cport']), 'server': common.norm_ip(event.get('dst')) or '',
            'sport': int(event['dport']) if str(event.get('dport', '')).isdigit() else None,
            'host': event.get('host') or '', 'url': event.get('url') or '',
        }
        self.hops[hop_key] = (time.time(), info)
        # alerts read before this line: wait for the client session from here on
        waiting = self.proxy_pending.pop(('h',) + hop_key, [])
        if waiting:
            # show them with the original client and server now, not only once the client session is linked (the
            # hop tuple stays in raw); the session link below / in link_proxy_alerts() adds the session and policy
            self.attribute_hop_rows([entry[1] for entry in waiting], info)
            key = common.flow_key(6, info['client'], info['cport'], info['server'], info['sport'])
            self.proxy_pending.setdefault(('c', key), []).extend(waiting)
            conn = self.proxy_conns.get(key)
            if conn is not None:
                self.link_proxy_alerts(conn['id'], {'client': info['client'], 'cport': info['cport'],
                                                    'server': info['server'], 'sport': info['sport'],
                                                    'nat_ip': None, 'nat_port': None}, {})

    def attribute_hop_rows(self, row_ids, info):
        """ security rows stored with the inspection hop tuple (alert read before its hop log line): set the
            client and server of the replayed transaction, keep a host name already known """
        values = {'src_ip': info['client'], 'src_bin': common.ip_bin(info['client']), 'src_port': info['cport'],
                  'dst_ip': info['server'] or None, 'dst_bin': common.ip_bin(info['server']) if info['server'] else None,
                  'dst_port': info['sport'], 'src_device': self.enricher.device(info['client'])[0],
                  'dst_country': self.enricher.country(info['server']) if info['server'] else None}
        sql = "UPDATE security SET %s, hostname = COALESCE(hostname, ?) WHERE id = ? AND session_id IS NULL " \
              "AND (src_ip LIKE '127.%%' OR dst_ip LIKE '127.%%')" % ', '.join('%s = ?' % c for c in values)
        for row_id in row_ids:
            self.db.execute(sql, list(values.values()) + [info.get('host') or None, row_id])
            self.security_user(row_id)

    def security_user(self, row_id):
        """ a security record whose client address changed (proxied traffic): its user at the record's time """
        found = self.db.execute('SELECT src_ip, time FROM security WHERE id = ?', [row_id]).fetchone()
        if found is not None:
            values = self.enricher.user(found[0], found[1])
            self.db.execute('UPDATE security SET user = ?, user_groups = ?, user_source = ? WHERE id = ?',
                            [values['user'], values['user_groups'], values['user_source'], row_id])

    def proxied_alert(self, src, sport, dst, dport):
        """ :return: client connection of an alert on proxied traffic (hop or outgoing connection of the proxy),
            with the session when already logged, else the key to link it later, None for other alerts """
        for addr, port in ((src, sport), (dst, dport)):
            entry = self.hops.get((addr, port))
            if entry is not None:
                info = dict(entry[1])
                key = common.flow_key(6, info['client'], info['cport'], info['server'], info['sport'])
                conn = self.proxy_conns.get(key)
                info['session'] = conn['id'] if conn else None
                info['pending'] = ('c', key)
                return info
        for addr, port in ((src, sport), (dst, dport)):
            if addr == HOP_CLIENT and port:
                # hop log line not read yet
                return {'client': src, 'cport': sport, 'server': dst, 'sport': dport, 'session': None,
                        'pending': ('h', addr, port), 'host': None}
        for addr, port in ((src, sport), (dst, dport)):
            if not self.enricher.is_self(addr) or not port:
                continue
            entry = self.proxy_out.get((addr, port))
            if entry is not None:
                row = self.db.execute('SELECT src_ip, src_port, dst_ip, dst_port FROM sessions WHERE id = ?',
                                      [entry[1]]).fetchone()
                if row is not None:
                    return {'client': row[0], 'cport': row[1], 'server': row[2], 'sport': row[3], 'session': entry[1]}
            # the proxy logs the transaction when it ends: keep the alert as it is and link it then
            other = (dst, dport) if (addr, port) == (src, sport) else (src, sport)
            return {'client': src, 'cport': sport, 'server': dst, 'sport': dport, 'session': None,
                    'pending': ('n', addr, port), 'host': None, 'other': other}
        return None

    def link_proxy_alerts(self, session_id, rec, policy):
        """ an access log line of a client connection: link the IPS alerts of its hop / outgoing connection """
        if rec['nat_ip'] and rec['nat_port']:
            self.proxy_out[(rec['nat_ip'], rec['nat_port'])] = (time.time(), session_id)
        keys = [('c', common.flow_key(6, rec['client'], rec['cport'], rec['server'], rec['sport']))]
        if rec['nat_ip'] and rec['nat_port']:
            keys.append(('n', rec['nat_ip'], rec['nat_port']))
        elif 'time' in rec:
            # no outgoing tuple logged: the proxy's connection for this client connection by server, host and time
            host = rec.get('sni') or security.url_host(rec.get('url', ''))
            start = rec['time'] - rec.get('duration', 0) - 5
            for key in [k for k in self.proxy_pending if k[0] == 'n']:
                match = [e for e in self.proxy_pending[key] if len(e) > 4 and e[2] == (rec['server'], rec['sport'])
                         and start <= e[4] <= rec['time'] + 5 and (not e[3] or not host or e[3] == host)]
                if match:
                    rest = [e for e in self.proxy_pending[key] if e not in match]
                    if rest:
                        self.proxy_pending[key] = rest
                    else:
                        del self.proxy_pending[key]
                    self.proxy_pending.setdefault(('m',) + key[1:], []).extend(match)
                    keys.append(('m',) + key[1:])
        for key in keys:
            for entry in self.proxy_pending.pop(key, []):
                row_id = entry[1]
                if self.app_duplicate_row(session_id, row_id):
                    continue
                values = {'session_id': session_id, 'src_ip': rec['client'], 'src_bin': common.ip_bin(rec['client']),
                          'src_port': rec['cport'], 'dst_ip': rec['server'], 'dst_bin': common.ip_bin(rec['server']),
                          'dst_port': rec['sport'], 'src_device': self.enricher.device(rec['client'])[0],
                          'dst_country': self.enricher.country(rec['server'])}
                if policy.get('uuid'):
                    values.update({'policy_uuid': policy['uuid'], 'policy_name': policy.get('name')})
                self.db.execute('UPDATE security SET %s WHERE id = ? AND session_id IS NULL' % ', '.join(
                    '%s = ?' % column for column in values), list(values.values()) + [row_id])
                self.security_user(row_id)
                found = self.db.execute('SELECT action, signature FROM security WHERE id = ?', [row_id]).fetchone()
                if found is not None:
                    self.apply_security(session_id, found[0], found[1] or '')

    def app_duplicate_row(self, session_id, row_id):
        """ an Application Control event waiting for its client session (proxy's own connection, inspection hop)
            that the session already has (same application and verdict): removed, :return: True """
        row = self.db.execute("SELECT category, application, action FROM security WHERE id = ? AND session_id IS NULL",
                              [row_id]).fetchone()
        if row is None or row[0] != 'app':
            return False
        other = self.db.execute(
            "SELECT id FROM security WHERE session_id = ? AND category = 'app' AND application IS ? AND action = ? "
            "AND id <> ? LIMIT 1", [session_id, row[1], row[2], row_id]).fetchone()
        if other is None:
            return False
        self.db.execute('DELETE FROM security WHERE id = ?', [row_id])
        return True

    @staticmethod
    def _eve_url(event, host):
        """ absolute url of an eve http record (eve logs the request path and the host name apart) """
        url = (event.get('http') or {}).get('url') or ''
        if url.startswith('/') and host:
            url = 'http://%s%s' % (host, url)
        return url[:2048] or None

    # -- other sources
    def on_event(self, path, stamp, program, message):
        """ one line of an event log: typed event (lib/events.py), repetitions counted on the first record """
        repeated = events.syslog_repeat(message)
        if repeated is not None:
            # syslog-ng suppressed repetitions of the program's previous line: count them when that line was kept
            last = self.event_program_last.get(program)
            if last and last[0] and last[1].startswith(repeated[0]):
                self.db.execute('UPDATE events SET repeat = COALESCE(repeat, 1) + ?, last_time = ? WHERE id = ?',
                                [repeated[1], stamp, last[0]])
            return
        event = sources.classify_event(path, program, message)
        if event is None or (event['type'] == 'debug' and self.settings.get('events_debug') != '1'):
            self.event_program_last[program] = (None, message)
            return
        if event['category'] == 'dhcp' and event['ip']:
            self.enricher.note_lease(event['ip'], event['mac'], event['host'])
        key = events.repeat_key(event, program, message)
        last = self.event_last.get(key)
        if last and stamp - last[2] <= events.REPEAT_GAP and stamp - last[1] <= events.REPEAT_SPAN:
            self.db.execute('UPDATE events SET repeat = COALESCE(repeat, 1) + 1, last_time = ? WHERE id = ?',
                            [stamp, last[0]])
            self.event_last[key] = (last[0], last[1], stamp)
            self.event_program_last[program] = (last[0], message)
            return
        row_id = self.insert('events', {
            'time': stamp, 'type': event['type'], 'category': event['category'], 'subtype': event['subtype'],
            'severity': event['severity'], 'action': event['action'] or None, 'status': event['status'] or None,
            'object': event['object'] or None, 'logdesc': event['logdesc'] or None,
            'reason': event.get('reason') or None, 'user': event['user'],
            'src_ip': event['ip'], 'src_bin': common.ip_bin(event['ip']) if event['ip'] else None,
            'interface': self.enricher.interface_name(event['interface']), 'message': message[:2048],
            'raw': '%s: %s' % (program, message[:4096]),
        })
        self.event_last[key] = (row_id, stamp, stamp)
        self.event_program_last[program] = (row_id, message)
        if len(self.event_last) > 20000:
            self.event_last = dict((k, v) for k, v in self.event_last.items() if stamp - v[2] <= events.REPEAT_GAP)

    def type_old_events(self, batch=2000):
        """ records stored before the event types: classified again from their raw line, a batch per call, noise
            that is no longer recorded (configd polling, SSH chatter) removed """
        if self.events_typed:
            return
        rows = self.db.execute('SELECT id, category, subtype, raw FROM events WHERE type IS NULL LIMIT ?', [batch]).fetchall()
        if not rows:
            self.events_typed = True
            return
        keep_debug = self.settings.get('events_debug') == '1'
        for row_id, category, subtype, raw in rows:
            program, _, message = (raw or '').partition(': ')
            legacy_audit = (category, subtype) == ('system', 'audit')
            event = events.classify(sources.AUDIT_LOG if legacy_audit else None, program, message) if message else None
            if event is None or (event['type'] == 'debug' and not keep_debug):
                if legacy_audit or event is not None:
                    self.db.execute('DELETE FROM events WHERE id = ?', [row_id])
                else:
                    self.db.execute('UPDATE events SET type = ? WHERE id = ?', [events.legacy_type(category, subtype), row_id])
                continue
            self.db.execute(
                'UPDATE events SET type = ?, category = ?, subtype = ?, severity = ?, action = ?, status = ?, object = ?, '
                'logdesc = ?, reason = ?, user = ?, src_ip = ?, src_bin = ?, interface = ? WHERE id = ?', [
                    event['type'], event['category'], event['subtype'], event['severity'], event['action'] or None,
                    event['status'] or None, event['object'] or None, event['logdesc'] or None,
                    event.get('reason') or None, event['user'], event['ip'],
                    common.ip_bin(event['ip']) if event['ip'] else None,
                    self.enricher.interface_name(event['interface']), row_id])

    def on_eve(self, line):
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict) or 'src_ip' not in event:
            return
        src, dst = common.norm_ip(event.get('src_ip')), common.norm_ip(event.get('dest_ip'))
        proto = common.proto_number(event.get('proto'))
        key = common.flow_key(proto, src, event.get('src_port'), dst, event.get('dest_port'))
        app = event.get('app_proto') if event.get('app_proto') not in (None, 'failed', 'unknown') else None
        host = (event.get('tls') or {}).get('sni') or (event.get('http') or {}).get('hostname')
        if app or host:
            self.enricher.note_app(key, app, host)
            for candidate in (key, common.reverse_key(key)):
                if candidate in self.closed:
                    # flow events arrive after the session ended
                    values = {'app': app} if app else {}
                    if host:
                        values['hostname'] = host
                    self.update(self.closed[candidate][1], values, keep_existing=('app',))
        if event.get('event_type') != 'alert':
            return
        alert = event.get('alert') or {}
        self.insert('security', {
            'time': common.parse_timestamp(event.get('timestamp', '')) or time.time(),
            'category': 'ips',
            'action': 'block' if alert.get('action') == 'blocked' else 'alert',
            'severity': alert.get('severity'),
            'signature': alert.get('signature'),
            'sid': alert.get('signature_id'),
            'class': alert.get('category'),
            'proto': common.proto_name(proto),
            'src_ip': src, 'src_bin': common.ip_bin(src), 'src_port': event.get('src_port'),
            'dst_ip': dst, 'dst_bin': common.ip_bin(dst), 'dst_port': event.get('dest_port'),
            'app': app, 'hostname': host or self.enricher.hostname(src, dst),
            'src_device': self.enricher.device(src)[0],
            'dst_country': self.enricher.country(dst),
            'raw': line[:16384],
        })

    def on_dns(self, stamp, client, qname, qtype, action='pass', rcode=None, blocklist=None, pid=None):
        client = common.norm_ip(client)
        qname = (qname or '').rstrip('.').lower()
        self.enricher.note_query(client, qname, stamp)
        self.insert('dns', {
            'time': stamp, 'client_ip': client, 'client_bin': common.ip_bin(client), 'qname': qname,
            'qtype': qtype, 'rcode': rcode, 'action': action, 'blocklist': blocklist,
        })
        profiles = self.profiles
        decisive = profiles.dns_ids.get(pid or '') if action != 'pass' else None
        involved, monitored = [], None
        if decisive:
            # union of the client's profiles: name every profile that blocks the name (same category or own
            # block entry), the one whose list entry answered first
            involved = [decisive] + [
                p for p in profiles.dns_client_profiles(client)
                if p != decisive and blocklist not in ('safesearch', None) and profiles.dns_blocks(p, qname, blocklist)
            ]
        elif action == 'pass':
            # monitored categories and "log all queries": allowed lookups are events when any of the client's
            # profiles monitors the name (all monitoring profiles named) or logs all queries
            for puuid in profiles.dns_client_profiles(client):
                category = profiles.dns_monitored(puuid, qname)
                if category:
                    monitored = monitored or category
                    involved.append(puuid)
            if not involved:
                involved = [p for p in profiles.dns_client_profiles(client) if p in profiles.log_all][:1]
        if involved:
            who, policy, details = profiles.dns_attribution(involved, client)
            policy = policy or {}
            label = profiles.dns_categories.get(blocklist) or {
                'custom': 'own block list', 'safesearch': 'safe search'}.get(blocklist, blocklist or '-')
            verdict = ('monitor' if monitored else 'allow') if action == 'pass' else 'block'
            if verdict == 'monitor':
                label = profiles.dns_categories.get(monitored) or monitored
                blocklist = monitored
                text = "Monitored by DNS Filter %s: %s (%s)" % (who, qname, label)
            elif verdict == 'allow':
                text = "Allowed by DNS Filter %s: %s" % (who, qname)
                label = ''
            elif blocklist == 'safesearch':
                text = "Safe search enforced by DNS Filter %s: %s" % (who, qname)
            else:
                text = "Blocked by DNS Filter %s: %s (%s)" % (who, qname, label)
            row = self.db.execute(
                'SELECT id FROM sessions WHERE src_bin = ? AND dst_port = 53 AND start_time BETWEEN ? AND ? '
                'ORDER BY start_time DESC LIMIT 1', [common.ip_bin(client), stamp - 3, stamp + 1]
            ).fetchone() if client else None
            self.add_security({
                'time': stamp, 'category': 'dnsfilter', 'action': verdict, 'severity': 3, 'signature': text,
                'class': label, 'proto': 'udp', 'src_ip': client, 'src_bin': common.ip_bin(client), 'dst_port': 53,
                'hostname': qname, 'src_device': self.enricher.device(client)[0] if client else '',
                'profile_uuid': involved[0], 'profile_name': ', '.join(d['name'] for d in details),
                'policy_uuid': policy.get('uuid'), 'policy_name': policy.get('name'),
                'raw': json.dumps({'qname': qname, 'qtype': qtype, 'blocklist': blocklist, 'rcode': rcode,
                                   'dnsbl_policy': pid, 'profiles': details}),
            }, row[0] if row else None)
        elif action != 'pass':
            self.insert('security', {
                'time': stamp, 'category': 'dnsbl', 'action': 'block', 'severity': 3,
                'signature': 'DNS blocklist: %s' % (blocklist or '-'), 'class': 'dnsbl', 'proto': 'udp',
                'src_ip': client, 'src_bin': common.ip_bin(client), 'dst_port': 53, 'hostname': qname,
                'src_device': self.enricher.device(client)[0] if client else '',
                'raw': json.dumps({'qname': qname, 'qtype': qtype, 'blocklist': blocklist, 'rcode': rcode}),
            })

    def read_sources(self):
        for line in self.filter_log.lines():
            parsed = common.parse_syslog(line)
            if parsed and parsed[1].startswith('filterlog'):
                record = sources.parse_filterlog(parsed[2])
                if record is not None:
                    self.on_filterlog(parsed[0], record)
        for follower in self.event_logs:
            for line in follower.lines(5000):
                parsed = common.parse_syslog(line)
                if parsed:
                    self.on_event(follower.path, *parsed)
        if self.event_logs:
            self.type_old_events()
        if self.eve is not None:
            for line in self.eve.lines():
                self.on_eve(line)
        for line in self.hop_log.lines(5000):
            self.on_hop(line)
        for port, follower in list(self.ips_logs.items()):
            for line in follower.lines(5000):
                self.on_ips_eve(port, line)
        for port, follower in list(self.avscan_logs.items()):
            for line in follower.lines(1000):
                self.on_avscan(port, line)
        for line in self.portal_log.lines(5000):
            self.on_portal(line)
        for line in self.scan_log.lines(5000):
            self.on_scan(line)
        for line in self.health_log.lines(100):
            self.on_health(line)
        for line in self.ff_log.lines(5000):
            self.on_filefilter(line)
        for line in self.proxy_log.lines(5000):
            self.on_proxy(line)
        if self.resolver is not None:
            for line in self.resolver.lines():
                parsed = common.parse_syslog(line)
                query = sources.parse_resolver_query(parsed[2]) if parsed else None
                if query:
                    self.on_dns(parsed[0], *query)
        while not self.dns_rows.empty():
            for stamp, client, qtype, domain, action, blocklist, rcode, pid in self.dns_rows.get():
                self.on_dns(stamp, client, domain, qtype, {0: 'pass', 1: 'block', 2: 'drop'}.get(action, 'pass'),
                            str(rcode) if rcode is not None else None, blocklist, pid)

    def purge(self, now):
        for table, ttl in ((self.closed, CLOSED_TTL), (self.denied, DENY_COALESCE), (self.nat, NAT_TTL)):
            for key in [k for k, v in table.items() if now - v[0] > ttl]:
                del table[key]
        expired = [s for s in self.open.values() if now - s['start'] > OPEN_TTL]
        for session in expired:
            self.db.execute("UPDATE sessions SET status = 'closed' WHERE id = ?", [session['id']])
            self._close(session, now)
        for key in [k for k, v in self.proxy_conns.items() if now - v['seen'] > PROXY_CONN_TTL]:
            del self.proxy_conns[key]
        for key in [k for k, v in self.app_seen.items() if now - v > PROXY_CONN_TTL]:
            del self.app_seen[key]
        for table, ttl in ((self.hops, PROXY_CONN_TTL), (self.proxy_out, PROXY_CONN_TTL)):
            for key in [k for k, v in table.items() if now - v[0] > ttl]:
                del table[key]
        for key in [k for k, v in self.proxy_pending.items() if now - v[-1][0] > PROXY_CONN_TTL]:
            del self.proxy_pending[key]
        # bound memory when no end records arrive (pflow missing)
        while len(self.open) > 500000:
            self._close(next(iter(self.open.values())), now)


FEED_PREFIX = 'pol_rep_'
LOCAL_ANCHOR = 'ospolicy_local'
# display names of the catalogue feeds (\\OPNsense\\PolicyThreat\\FeedCatalog), custom feeds keep their name
FEED_LABELS = {
    'spamhaus_drop': 'Spamhaus DROP', 'feodo': 'abuse.ch Feodo Tracker', 'firehol_level1': 'FireHOL level 1',
    'firehol_level2': 'FireHOL level 2', 'et_compromised': 'Emerging Threats compromised hosts', 'cins': 'CINS Army',
    'dshield': 'DShield top attackers',
}


def main():
    syslog.openlog('policylogd', facility=syslog.LOG_DAEMON)
    settings = common.read_settings()
    collector = Collector(settings)
    try:
        collector.backfill_local_names()
    except Exception as error:
        syslog.syslog(syslog.LOG_WARNING, 'naming earlier Local-In sessions failed: %s' % error)
    port = int(settings['flow_port']) if settings['flow_port'].isdigit() else 2056
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for size in (8388608, 2097152, 1048576):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            break
        except OSError:
            continue
    sock.bind(('127.0.0.1', port))
    sock.setblocking(False)
    setup_pflow(port)
    next_pflow_check = time.time() + PFLOW_CHECK

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *args: stop.set())
    signal.signal(signal.SIGINT, lambda *args: stop.set())
    # only flag the reload, the refresh runs commands and must not interrupt the main loop at an arbitrary point
    reload_requested = threading.Event()
    signal.signal(signal.SIGHUP, lambda *args: reload_requested.set())
    database = unbound_database() if settings['dns'] == '1' else None
    if database is not None:
        # the query database holds every lookup, the query log ("log-queries") is only read without it
        collector.resolver = None
        threading.Thread(target=unbound_reader, args=(database, collector.dns_rows, stop, time.time() - 300),
                         daemon=True).start()
    syslog.syslog(syslog.LOG_NOTICE, 'collecting sessions, flow records on 127.0.0.1:%d' % port)

    next_maintenance = 0
    next_discovery = 0
    while not stop.is_set():
        try:
            ready, _, _ = select.select([sock], [], [], 0.5)
        except InterruptedError:
            continue
        now = time.time()
        try:
            if ready:
                for _ in range(2000):
                    try:
                        packet, peer = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    collector.on_datagram(packet, peer, now)
            collector.read_sources()
            collector.retry_flows(now)
            collector.check_states(now)
            if now >= next_pflow_check:
                next_pflow_check = now + PFLOW_CHECK
                check_pflow(port)
            if reload_requested.is_set():
                reload_requested.clear()
                collector.enricher.refresh(force=True)
                collector.profiles.refresh()
            if now >= next_discovery:
                # a started inspection instance (one directory listing): its verdicts logged within seconds
                next_discovery = now + 5
                collector.discover_ips_logs()
            if now >= next_maintenance:
                next_maintenance = now + 60
                collector.enricher.refresh()
                collector.profiles.refresh()
                collector.purge(now)
                collector.save_offsets()
            collector.db.commit()
        except Exception as error:
            # never die on one bad record, but do not lose the transaction either
            syslog.syslog(syslog.LOG_ERR, 'collector error: %s' % error)
            collector.db.commit()
    collector.db.commit()
    collector.save_offsets()
    remove_pflow()
    syslog.syslog(syslog.LOG_NOTICE, 'stopped')


if __name__ == '__main__':
    main()
