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

    Captive portal sessions of the "Firewall Users" authentication server (interface portals of Network > Interfaces,
    stock zones using that server) in the identity store (source "captive", Firewall User Monitor, user / group
    policies).

        session.py login --zoneid Z --session S [--groups g1,g2] [--method M] [--server S] [--interface NAME]
                     after the stock logon (AccessController, via configd): the session must exist in the captive portal
                     database with server "Firewall Users"; user and addresses come from there, the user groups of
                     the sign-in are kept per session (portal_sessions.json)
        session.py sync    every active session's addresses (primary + roaming) as identity rows (TTL 300 s, refreshed
                     by the accounting updates of the background process every 60 s); rows of ended sessions are
                     removed and the sign-out logged (stop accounting, logout, timeouts, deauthentication)
        session.py disconnect --user U --ip IP    end the sessions of that user on that address (Firewall User Monitor
                     Deauthenticate, identity.py deauth)
"""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import syslog
import time

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_user')
import identity  # noqa: E402

CP_DB = '/var/captiveportal/captiveportal.sqlite'
CP_SCRIPTS = '/usr/local/opnsense/scripts/captiveportal'
META = identity.DB_DIR + '/portal_sessions.json'
AUTH_SERVER = 'Firewall Users'
SOURCE = 'captive'
TTL = 300


def cp_db():
    if not os.path.exists(CP_DB):
        return None
    db = sqlite3.connect(CP_DB, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def sessions(db, active=True):
    """ sessions of the Firewall Users server: {sessionid: {zoneid, user, mac, ips, deleted, reason}} """
    result = {}
    if db is None:
        return result
    rows = db.execute('SELECT zoneid, sessionid, username, ip_address, mac_address, deleted, delete_reason FROM cp_clients '
                      'WHERE authenticated_via = ?' + (' AND deleted = 0' if active else ''), [AUTH_SERVER]).fetchall()
    for row in rows:
        ips = [row['ip_address']] if row['ip_address'] else []
        for extra in db.execute('SELECT ip_address FROM cp_client_ips WHERE zoneid = ? AND sessionid = ?',
                                [row['zoneid'], row['sessionid']]).fetchall():
            if extra[0] and extra[0] not in ips:
                ips.append(extra[0])
        result[row['sessionid']] = {'zoneid': str(row['zoneid']), 'user': row['username'] or '', 'mac': row['mac_address'] or '',
                                    'ips': ips, 'deleted': row['deleted'], 'reason': row['delete_reason'] or ''}
    return result


def load_meta():
    try:
        with open(META) as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_meta(meta):
    os.makedirs(identity.DB_DIR, mode=0o750, exist_ok=True)
    tmp = META + '.tmp'
    old = os.umask(0o077)
    try:
        with open(tmp, 'w') as fh:
            json.dump(meta, fh)
        os.replace(tmp, META)
    finally:
        os.umask(old)


def sync():
    db = cp_db()
    current = sessions(db)
    meta = load_meta()
    idb = identity.connect()
    now = time.time()
    wanted = set()
    added = 0
    for sid, sess in current.items():
        if not sess['user']:
            continue
        info = meta.get(sid, {})
        for ip in sess['ips']:
            try:
                state = identity.seen_logon(idb, sess['user'], ip, info.get('groups', []), SOURCE, info.get('method', ''),
                                            info.get('server', ''), TTL, replace=False, now=now, mac=sess['mac'])
            except ValueError:
                continue
            added += 1 if state == 'new' else 0
            wanted.add((sess['user'], ip))
    removed = 0
    for row_id, user, ip in idb.execute('SELECT id, user, ip FROM identities WHERE source = ?', [SOURCE]).fetchall():
        if (user, ip) not in wanted:
            idb.execute('DELETE FROM identities WHERE id = ?', [row_id])
            removed += 1
    # sign-outs: sessions of the meta store no longer active
    ended = sessions(db, active=False) if meta else {}
    for sid in [s for s in meta if s not in current]:
        info = meta.pop(sid)
        reason = ended.get(sid, {}).get('reason', '') or 'ended'
        syslog.syslog(syslog.LOG_NOTICE, 'policyuser: firewall user %s signed out (captive portal %s, %s) from %s' % (
            info.get('user', ''), info.get('interface', ''), reason, info.get('ip', '')))
    save_meta(meta)
    if added or removed:
        identity.sync_tables(idb)
    try:
        cleanup_accounting()
    except (OSError, sqlite3.Error):
        pass
    if db is not None:
        db.close()
    return {'result': 'ok', 'sessions': len(current), 'added': added, 'removed': removed}


def authorize_device(zoneid, sessionid, primary, mac):
    """ every current address of the device (MAC: host discovery + live ARP / NDP) authorised now, like the stock roaming
        of the background process does a few seconds later: IPv4 and IPv6 of one device are signed in together """
    if not mac:
        return []
    sys.path.insert(0, CP_SCRIPTS)
    from lib.arp import ARP
    from lib.db import DB
    from lib.pf import PF
    from lib.ipfw import IPFW
    addresses = {a for a in ARP().get_all_addresses_by_mac(mac.lower()) if a and a != primary}
    if not addresses:
        return []
    cpdb = DB()
    current = cpdb.update_roaming_ips(zoneid, sessionid, addresses)
    for address in current:
        PF.add_to_table(zoneid, address)
    IPFW.add_accounting(zoneid, set(current) | ({primary} if primary else set()))
    return sorted(current)


def cleanup_accounting():
    """ accounting (ipfw) entries of addresses no active session of the zone has any more (stock disconnect.py only
        removes the pf entry) """
    db = cp_db()
    if db is None:
        return 0
    expected = {}
    for row in db.execute('SELECT zoneid, sessionid, ip_address FROM cp_clients WHERE deleted = 0').fetchall():
        expected.setdefault(str(row[0]), set()).add(row[2])
        for extra in db.execute('SELECT ip_address FROM cp_client_ips WHERE zoneid = ? AND sessionid = ?', [row[0], row[1]]):
            expected[str(row[0])].add(extra[0])
    zones = [str(z[0]) for z in db.execute('SELECT DISTINCT zoneid FROM cp_clients').fetchall()]
    db.close()
    removed = 0
    for zoneid in zones:
        out = subprocess.run(['/sbin/ipfw', 'table', zoneid, 'list'], capture_output=True, text=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if not parts or parts[0].startswith('-'):
                continue
            address = parts[0].split('/')[0]
            if address not in expected.get(zoneid, set()):
                subprocess.run(['/sbin/ipfw', 'table', zoneid, 'del', parts[0]], capture_output=True)
                removed += 1
    return removed


def login(args):
    db = cp_db()
    sess = sessions(db).get(args.session)
    if sess is None or sess['zoneid'] != str(args.zoneid):
        return {'result': 'failed', 'message': 'no such session'}
    try:
        roaming = authorize_device(sess['zoneid'], args.session, sess['ips'][0] if sess['ips'] else '', sess['mac'])
    except Exception as exc:  # the stock background process adds them a few seconds later
        roaming = []
        syslog.syslog(syslog.LOG_WARNING, 'captive portal: addresses of %s not added at sign-in: %s' % (sess['mac'], exc))
    if roaming:
        sess = sessions(db).get(args.session) or sess
    meta = load_meta()
    meta[args.session] = {
        'user': sess['user'], 'ip': sess['ips'][0] if sess['ips'] else '', 'zoneid': sess['zoneid'],
        'groups': sorted({g.strip() for g in (args.groups or '').split(',') if g.strip()}),
        'method': (args.method or '')[:16], 'server': (args.server or '')[:128], 'interface': (args.interface or '')[:64],
        'since': time.time()
    }
    save_meta(meta)
    if db is not None:
        db.close()
    return sync()


def disconnect(args):
    db = cp_db()
    count = 0
    for sid, sess in sessions(db).items():
        if sess['user'] == args.user and args.ip in sess['ips']:
            subprocess.run(['/usr/local/opnsense/scripts/captiveportal/disconnect.py', sid, 'Admin-Reset'],
                           capture_output=True)
            count += 1
    if db is not None:
        db.close()
    result = sync()
    result['disconnected'] = count
    return result


def main():
    syslog.openlog('policy_portal', facility=syslog.LOG_USER)
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('login')
    p.add_argument('--zoneid', required=True)
    p.add_argument('--session', required=True)
    p.add_argument('--groups', default='')
    p.add_argument('--method', default='')
    p.add_argument('--server', default='')
    p.add_argument('--interface', default='')
    sub.add_parser('sync')
    p = sub.add_parser('disconnect')
    p.add_argument('--user', required=True)
    p.add_argument('--ip', required=True)
    args = parser.parse_args()
    try:
        result = {'login': login, 'sync': lambda a: sync(), 'disconnect': disconnect}[args.cmd](args)
    except (ValueError, sqlite3.Error, OSError) as exc:
        result = {'result': 'failed', 'message': str(exc)}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
