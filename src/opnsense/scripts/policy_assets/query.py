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
    Asset Identity Center queries, called by configd (read only):
        query.py dump                       detection results of all devices (no evidence), deleted devices
        query.py asset <mac>                one device: result, evidence and the raw observations
        query.py neighbours                 live ARP / NDP entries (not incomplete) with their state
        query.py detail <base64 JSON>       {"mac", "addresses": [...], "hours": 24}: traffic, applications,
                                            destinations, policies, SD-WAN links, security events, DNS of the
                                            device from the Log & Report database
"""
import base64
import binascii
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

DB_FILE = '/var/db/policynet/assets.db'
sys.path.insert(0, '/usr/local/opnsense/scripts/policylog')
try:
    from lib import common as plcommon
    from lib import dashboard as pldashboard
except ImportError:
    plcommon = pldashboard = None

MAC_RE = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
MAX_ADDRESSES = 64


def open_assets():
    if not os.path.isfile(DB_FILE):
        return None
    conn = sqlite3.connect('file:%s?mode=ro' % DB_FILE, uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def dump():
    conn = open_assets()
    result = {}
    forgotten = {}
    if conn is not None:
        try:
            # seen: the newest packet observation (LLDP / CDP / discovery / DHCP / mDNS / ..., not the log scans)
            for row in conn.execute("SELECT a.mac, a.family, a.os, a.version, a.icon, a.device_type, a.type_label, "
                                    "a.confidence, a.names, a.updated, (SELECT MAX(o.last) FROM observations o WHERE "
                                    "o.mac = a.mac AND o.source NOT IN ('http', 'tls', 'dns', 'mgmt', 'snmp')) AS seen "
                                    "FROM assets a"):
                rec = dict(row)
                rec['names'] = json.loads(rec['names'] or '[]')
                result[rec.pop('mac')] = rec
        except sqlite3.Error:
            pass
        try:
            # deleted in the Asset Identity Center: hidden until seen after this time
            forgotten = dict((r['mac'], r['time']) for r in conn.execute('SELECT mac, time FROM forgotten'))
        except sqlite3.Error:
            pass
        conn.close()
    return {'status': 'ok', 'assets': result, 'forgotten': forgotten}


def asset(mac):
    mac = mac.lower()
    if not MAC_RE.match(mac):
        return {'status': 'error', 'message': 'invalid MAC address'}
    conn = open_assets()
    if conn is None:
        return {'status': 'ok', 'asset': None, 'observations': []}
    try:
        row = conn.execute('SELECT * FROM assets WHERE mac = ?', (mac,)).fetchone()
        rec = dict(row) if row else None
        if rec:
            rec['evidence'] = json.loads(rec['evidence'] or '[]')
            rec['names'] = json.loads(rec['names'] or '[]')
        observations = []
        for obs in conn.execute('SELECT source, key, value, first, last, count FROM observations WHERE mac = ? '
                                'ORDER BY source, last DESC', (mac,)):
            item = dict(obs)
            item['value'] = json.loads(item['value'])
            observations.append(item)
    finally:
        conn.close()
    return {'status': 'ok', 'asset': rec, 'observations': observations}


def neighbours():
    """ live neighbour entries: ARP (all non incomplete entries) and NDP with their state letter """
    rows = []
    # ARP entries live net.link.ether.inet.max_age seconds after their last confirmation: age = max_age - expires
    try:
        max_age = int(subprocess.run(['/sbin/sysctl', '-n', 'net.link.ether.inet.max_age'], capture_output=True,
                                     text=True, timeout=5).stdout.strip() or 1200)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        max_age = 1200
    try:
        out = subprocess.run(['/usr/sbin/arp', '-an', '--libxo', 'json'], capture_output=True, text=True, timeout=20)
        for row in json.loads(out.stdout).get('arp', {}).get('arp-cache', []):
            if row.get('mac-address') and not row.get('incomplete'):
                expires = row.get('expires')
                rows.append({'ip': row['ip-address'], 'mac': row['mac-address'].lower(), 'intf': row.get('interface'),
                             'state': 'permanent' if row.get('permanent') else 'reachable',
                             'expires': expires,
                             'age': max(0, max_age - int(expires)) if isinstance(expires, int) else None})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    states = {'R': 'reachable', 'S': 'stale', 'D': 'delay', 'P': 'probe', 'I': 'incomplete', 'N': 'nostate',
              'W': 'waitdelete'}
    try:
        out = subprocess.run(['/usr/sbin/ndp', '-an'], capture_output=True, text=True, timeout=20)
        for line in out.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5 or not MAC_RE.match(parts[1].lower()):
                continue
            state = states.get(parts[4], parts[4].lower())
            if state in ('incomplete', 'waitdelete', 'nostate'):
                continue
            rows.append({'ip': parts[0].split('%')[0], 'mac': parts[1].lower(), 'intf': parts[2],
                         'state': 'permanent' if parts[3] == 'permanent' else state,
                         'link_local': parts[0].lower().startswith('fe80:')})
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {'status': 'ok', 'time': time.time(), 'rows': rows}


def _in_list(column, values):
    return '%s IN (%s)' % (column, ','.join('?' * len(values)))


def detail(request):
    """ traffic and security of a device: everything of its addresses in the last hours """
    if plcommon is None:
        return {'status': 'nodb'}
    hours = max(1, min(168, int(request.get('hours') or 24)))
    addresses = [a for a in (request.get('addresses') or [])[:MAX_ADDRESSES] if plcommon.norm_ip(a)]
    bins = [plcommon.ip_bin(a) for a in addresses]
    if not bins or not os.path.isfile(plcommon.DB_FILE):
        return {'status': 'nodb' if bins else 'ok', 'hours': hours, 'totals': {}, 'timeline': [], 'destinations': [],
                'applications': [], 'links': [], 'policies': [], 'security': {'counts': [], 'latest': []},
                'dns': {'top': [], 'blocked': []}}
    now = time.time()
    bucket = 3600
    end = (int(now) // bucket + 1) * bucket
    start = end - hours * bucket
    conn = plcommon.open_db(readonly=True)
    where = _in_list('src_bin', bins) + ' AND start_time >= ? AND start_time < ?'
    params = bins + [start, end]
    result = {'status': 'ok', 'hours': hours, 'from': start, 'to': end, 'bucket': bucket, 'addresses': addresses}
    try:
        row = conn.execute(
            'SELECT COUNT(*) AS sessions, SUM(COALESCE(bytes_out, 0)) AS up, SUM(COALESCE(bytes_in, 0)) AS down, '
            "SUM(action = 'deny') AS denied, SUM(status = 'open') AS open, COUNT(DISTINCT dst_ip) AS destinations "
            'FROM sessions WHERE ' + where, params).fetchone()
        result['totals'] = dict((k, row[k] or 0) for k in row.keys())
        timeline = dict((i, {'t': start + i * bucket, 'up': 0, 'down': 0, 'sessions': 0}) for i in range(hours))
        for r in conn.execute(
                'SELECT CAST((start_time - ?) / ? AS INTEGER) AS b, SUM(COALESCE(bytes_out, 0)) AS up, '
                'SUM(COALESCE(bytes_in, 0)) AS down, COUNT(*) AS n FROM sessions WHERE ' + where + ' GROUP BY b',
                [start, bucket] + params):
            if r['b'] in timeline:
                timeline[r['b']].update({'up': r['up'], 'down': r['down'], 'sessions': r['n']})
        result['timeline'] = [timeline[i] for i in range(hours)]

        def top(group_sql, extra='', limit=10, having=''):
            sql = ('SELECT %s AS name, COUNT(*) AS sessions, SUM(COALESCE(bytes_out, 0)) AS up, '
                   'SUM(COALESCE(bytes_in, 0)) AS down, SUM(COALESCE(bytes_out, 0) + COALESCE(bytes_in, 0)) AS bytes, '
                   "SUM(action = 'deny') AS denied%s FROM sessions WHERE %s %s GROUP BY 1 ORDER BY bytes DESC, "
                   'sessions DESC LIMIT %d') % (group_sql, extra, where, having, limit)
            return [dict(r) for r in conn.execute(sql, params)]
        result['destinations'] = top("COALESCE(NULLIF(hostname, ''), dst_ip)", ', MAX(dst_ip) AS dst_ip, '
                                     'MAX(dst_country) AS country')
        result['applications'] = top("COALESCE(NULLIF(application, ''), NULLIF(service, ''), proto || '/' || "
                                     'COALESCE(dst_port, 0))', ', MAX(app_category) AS category, '
                                     "MAX(application IS NOT NULL AND application != '') AS is_app")
        result['links'] = top("COALESCE(NULLIF(out_intf, ''), '')", '', 8, "AND kind = 'forward'")
        result['policies'] = [dict(r) for r in conn.execute(
            'SELECT policy_uuid, MAX(policy_name) AS name, action, COUNT(*) AS sessions, '
            'SUM(COALESCE(bytes_out, 0) + COALESCE(bytes_in, 0)) AS bytes FROM sessions WHERE ' + where +
            " AND kind = 'forward' GROUP BY policy_uuid, action ORDER BY sessions DESC LIMIT 10", params)]
        swhere = _in_list('src_bin', bins) + ' AND time >= ? AND time < ?'
        result['security'] = {
            'counts': [dict(r) for r in conn.execute(
                'SELECT category, action, COUNT(*) AS count FROM security WHERE ' + swhere +
                ' GROUP BY category, action ORDER BY count DESC', params)],
            'latest': [dict(r) for r in conn.execute(
                'SELECT id, time, category, action, severity, signature, class, hostname, url, dst_ip, dst_port, '
                'src_ip, profile_name, policy_uuid, policy_name, session_id, application FROM security WHERE ' +
                swhere + ' ORDER BY time DESC LIMIT 10', params)],
        }
        dwhere = _in_list('client_bin', bins) + ' AND time >= ? AND time < ?'
        result['dns'] = {
            'total': conn.execute('SELECT COUNT(*) FROM dns WHERE ' + dwhere, params).fetchone()[0],
            'top': [dict(r) for r in conn.execute(
                'SELECT qname AS name, COUNT(*) AS count FROM dns WHERE ' + dwhere +
                ' GROUP BY qname ORDER BY count DESC LIMIT 10', params)],
            'blocked': [dict(r) for r in conn.execute(
                "SELECT qname AS name, COUNT(*) AS count, MAX(blocklist) AS blocklist FROM dns WHERE " + dwhere +
                " AND action IN ('block', 'drop') GROUP BY qname ORDER BY count DESC LIMIT 10", params)],
        }
    finally:
        conn.close()
    return result


def main(argv):
    action = argv[1] if len(argv) > 1 else ''
    try:
        if action == 'dump':
            result = dump()
        elif action == 'asset':
            result = asset(argv[2] if len(argv) > 2 else '')
        elif action == 'neighbours':
            result = neighbours()
        elif action == 'detail':
            try:
                request = json.loads(base64.b64decode(argv[2] if len(argv) > 2 else '', validate=True))
            except (binascii.Error, ValueError):
                request = None
            result = detail(request) if isinstance(request, dict) else {'status': 'error', 'message': 'invalid request'}
        else:
            result = {'status': 'error', 'message': 'unknown action'}
    except sqlite3.Error as error:
        result = {'status': 'error', 'message': str(error)}
    print(json.dumps(result))


if __name__ == '__main__':
    main(sys.argv)
