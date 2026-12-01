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

    Identity store of firewall users (User & Authentication: Firewall User Monitor): which user is behind which
    source address, with its user groups, from which login source, since when and until when.

        identities  id, user, groups (JSON list), ip, mac, source (web-auth | web-override | vpn | captive | ad-logon
                    ...), method (local | ldap | radius | ...), server, since, last_seen, expires, verify, note
                    one row per (ip, user, source); a new login of the same row extends it
                    verify: '' (no check), pending (workstation check of logged-on user detection not done yet: not
                    in the policy tables), verified, unverified (the host could not be asked; note: why)

    Producers: the web filter login portal (portal.py, Authenticate and override sign-ins) and logged-on user
    detection (logon_ad.py, source ad-logon, seen_logon(): a newer logon on an address replaces the other user of that
    source there). Later producers (RADIUS accounting, VPN, captive login) call "login" the same way.

    Policies with a User/group source (PolicyCompiler) use one pf table per policy in the "ospolicy" anchor,
    <osp_pu_...>: the addresses of the current rows whose groups include one of the policy's groups and that lie in
    the policy's source addresses (TABLES_SPEC, written by the compiler). sync_tables() refreshes them after every
    change and on "sync" (cron / collector tick, also removes expired rows).

    history     every mapping with its start and end (identity_id, user, groups, ip, source, method, server, start,
                until, ended, reason: expired | removed | deauth | changed), written by triggers on identities, so
                every producer (also logon_ad.py writing rows directly) is covered. Log & Report (policylogd) looks up
                the user of a session's client address at the session start in it (lookup(), attribution()).
                Kept for the log retention (prune_history(), called by policylog maintenance.py).

    Deauthenticate removes the rows and what the source granted: web-auth / web-override rows end the web filter
    grants of that user on that address (ospx_state.py), so the next request asks again.

    usage:
        identity.py login --user U --ip IP [--groups g1,g2] --source S [--method M] [--server S] [--ttl SECONDS]
        identity.py list                       JSON {"rows": [...]} (current rows, expired rows are purged)
        identity.py list --devices             the same, one row per user, source and device (MAC of the row, else
                                               of the ARP / NDP tables or host discovery (last day, or from a day
                                               before the row's start), else the address): ids,
                                               ips (IPv4 first), earliest since, latest expiry (Firewall User Monitor)
        identity.py deauth (--id N[,N...] | --all)
        identity.py sync                       purge expired rows, refresh the policy user tables
        identity.py history [--ip IP] [--user U] [--time EPOCH] [--limit N]    JSON {"rows": [...]} mapping history
        identity.py prune --days N             remove history entries that ended more than N days ago
"""

import argparse
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import time

DB_DIR = '/var/db/ospolicy_user'
DB = DB_DIR + '/identity.db'
PROXY_SCRIPTS = '/usr/local/opnsense/scripts/policy_proxy'
# policy user tables: {"tables": {name: {"groups": [...], "sources": ["any" | network | "<alias>"]}}} (PolicyCompiler)
TABLES_SPEC = DB_DIR + '/policy_tables.json'   # also "users": [...]
HOSTWATCH_DB = '/var/db/hostwatch/hosts.db'
TABLES_DIR = DB_DIR + '/tables'
PF_ANCHOR = 'ospolicy'
MAX_ROWS = 50000
# history of the mappings (who was behind an address when, for the log attribution of Log & Report): kept for the
# log retention (policylog maintenance.py calls prune_history() with it), never longer than HISTORY_MAX_DAYS and
# never more than HISTORY_MAX_ROWS rows
HISTORY_MAX_DAYS = 400
HISTORY_MAX_ROWS = 1000000
# user name of an address with more than one user at a time (terminal servers, "multi-user hosts" of logged-on
# user detection): never attributed to a single name
MULTI_USER = '(multiple users)'
LOGON_CONFIG = DB_DIR + '/logon.json'
SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT NOT NULL, groups TEXT NOT NULL DEFAULT '[]', ip TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, method TEXT NOT NULL DEFAULT '', server TEXT NOT NULL DEFAULT '',
    since REAL NOT NULL, last_seen REAL NOT NULL, expires REAL NOT NULL, verify TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '', UNIQUE (ip, user, source)
);
CREATE INDEX IF NOT EXISTS identities_expires ON identities (expires);
""" + """
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, identity_id INTEGER NOT NULL, user TEXT NOT NULL,
    groups TEXT NOT NULL DEFAULT '[]', ip TEXT NOT NULL, source TEXT NOT NULL, method TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '', start REAL NOT NULL, until REAL NOT NULL, ended INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS history_ip ON history (ip, start);
CREATE INDEX IF NOT EXISTS history_user ON history (user, start);
CREATE INDEX IF NOT EXISTS history_until ON history (until);
CREATE INDEX IF NOT EXISTS history_open ON history (identity_id) WHERE ended = 0;
CREATE TRIGGER IF NOT EXISTS identities_history_insert AFTER INSERT ON identities BEGIN
    INSERT INTO history (identity_id, user, groups, ip, source, method, server, start, until)
    VALUES (NEW.id, NEW.user, NEW.groups, NEW.ip, NEW.source, NEW.method, NEW.server, NEW.since, NEW.expires);
    -- a newer logon replacing another user of the same source on the address (seen_logon(replace=True) removes
    -- the other row just before): that mapping ended when the newer one started, not when it was removed
    UPDATE history SET until = MAX(start, NEW.since)
    WHERE ip = NEW.ip AND source = NEW.source AND user <> NEW.user AND ended = 1 AND reason = 'removed'
        AND until > NEW.since AND until >= (julianday('now') - 2440587.5) * 86400.0 - 5;
END;
CREATE TRIGGER IF NOT EXISTS identities_history_extend AFTER UPDATE ON identities
WHEN OLD.user IS NEW.user AND OLD.ip IS NEW.ip AND OLD.source IS NEW.source AND OLD.groups IS NEW.groups
    AND OLD.method IS NEW.method AND OLD.server IS NEW.server AND NOT (OLD.expires < NEW.last_seen) BEGIN
    UPDATE history SET until = NEW.expires WHERE identity_id = NEW.id AND ended = 0;
END;
CREATE TRIGGER IF NOT EXISTS identities_history_change AFTER UPDATE ON identities
WHEN NOT (OLD.user IS NEW.user AND OLD.ip IS NEW.ip AND OLD.source IS NEW.source AND OLD.groups IS NEW.groups
    AND OLD.method IS NEW.method AND OLD.server IS NEW.server AND NOT (OLD.expires < NEW.last_seen)) BEGIN
    UPDATE history SET ended = 1,
        until = MIN(until, CASE WHEN OLD.expires < NEW.last_seen THEN OLD.expires ELSE NEW.last_seen END),
        reason = CASE WHEN OLD.expires < NEW.last_seen THEN 'expired' ELSE 'changed' END
    WHERE identity_id = OLD.id AND ended = 0;
    INSERT INTO history (identity_id, user, groups, ip, source, method, server, start, until)
    VALUES (NEW.id, NEW.user, NEW.groups, NEW.ip, NEW.source, NEW.method, NEW.server, NEW.last_seen, NEW.expires);
END;
CREATE TRIGGER IF NOT EXISTS identities_history_delete AFTER DELETE ON identities BEGIN
    UPDATE history SET ended = 1, until = MIN(until, (julianday('now') - 2440587.5) * 86400.0),
        reason = CASE WHEN OLD.expires <= (julianday('now') - 2440587.5) * 86400.0 THEN 'expired' ELSE 'removed' END
    WHERE identity_id = OLD.id AND ended = 0;
END;
"""
# identities of the store before the history existed: their mapping from now on (backfilled once per row)
BACKFILL = """
INSERT INTO history (identity_id, user, groups, ip, source, method, server, start, until)
SELECT id, user, groups, ip, source, method, server, since, expires FROM identities i
WHERE NOT EXISTS (SELECT 1 FROM history h WHERE h.identity_id = i.id AND h.ended = 0)
"""


def connect():
    os.makedirs(DB_DIR, mode=0o750, exist_ok=True)
    old = os.umask(0o077)
    try:
        db = sqlite3.connect(DB, timeout=5, isolation_level=None)
    finally:
        os.umask(old)
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript(SCHEMA)
    # columns added later (stores of older versions)
    columns = {row[1] for row in db.execute('PRAGMA table_info(identities)')}
    for column in ('verify', 'note'):
        if column not in columns:
            db.execute("ALTER TABLE identities ADD COLUMN %s TEXT NOT NULL DEFAULT ''" % column)
    db.execute(BACKFILL)
    return db


def purge(db, now):
    db.execute('DELETE FROM identities WHERE expires < ?', [now])
    db.execute('DELETE FROM identities WHERE id IN (SELECT id FROM identities ORDER BY last_seen DESC LIMIT -1 OFFSET ?)',
               [MAX_ROWS])
    # hard bounds of the history (indexed, cheap), the log retention prunes it earlier
    prune_history(db, now - HISTORY_MAX_DAYS * 86400)


def prune_history(db, before):
    """ remove history entries that ended before this time (log retention), keep at most HISTORY_MAX_ROWS
        :return: number of entries removed
    """
    removed = db.execute('DELETE FROM history WHERE ended = 1 AND until < ?', [before]).rowcount or 0
    low, high = db.execute('SELECT MIN(id), MAX(id) FROM history').fetchone()
    if low is not None and high - low >= HISTORY_MAX_ROWS:
        removed += db.execute('DELETE FROM history WHERE ended = 1 AND id <= ?',
                              [high - HISTORY_MAX_ROWS]).rowcount or 0
    return removed


HISTORY_KEYS = ('user', 'groups', 'source', 'method', 'server', 'start', 'until', 'ended', 'reason')


def _entry(row):
    item = dict(zip(HISTORY_KEYS, row))
    try:
        item['groups'] = json.loads(item['groups'])
    except ValueError:
        item['groups'] = []
    return item


def lookup(db, ip, stamp):
    """ history entries of an address at a time (their mapping started at or before it and ended at or after it)
        :param db: connection to DB (read-only is enough)
        :return: list of dicts {user, groups (list), source, method, server, start, until, ended, reason}
    """
    return [_entry(row) for row in db.execute('SELECT %s FROM history WHERE ip = ? AND start <= ? AND until >= ? '
                                              'ORDER BY start DESC LIMIT 32' % ', '.join(HISTORY_KEYS), [ip, stamp, stamp])]


def lookup_address(db, ip, limit=200):
    """ newest history entries of an address (start descending), for callers that cache them per address """
    return [_entry(row) for row in db.execute('SELECT %s FROM history WHERE ip = ? ORDER BY start DESC LIMIT ?' % (
        ', '.join(HISTORY_KEYS)), [ip, int(limit)])]


def attribution(entries, multi_host=False):
    """ the user of an address from its lookup() entries: one name, MULTI_USER (more than one user at that time,
        a multi-user host) or None (nobody known). Entries of the same user from more sources are merged.
        :return: None or {user, groups (sorted list), sources (sorted list), entry (newest entry of the user)}
    """
    if not entries:
        return None
    users = {e['user'] for e in entries}
    if multi_host or len(users) > 1 or MULTI_USER in users:
        return {'user': MULTI_USER, 'groups': [], 'sources': sorted({e['source'] for e in entries}), 'entry': None}
    groups = set()
    for entry in entries:
        groups.update(entry['groups'])
    return {'user': entries[0]['user'], 'groups': sorted(groups), 'sources': sorted({e['source'] for e in entries}),
            'entry': entries[0]}


def history(args):
    """ history entries, newest first (filters: address, user, time) """
    db = connect()
    clauses, params = [], []
    if args.ip:
        clauses.append('ip = ?')
        params.append(str(ipaddress.ip_address(args.ip)))
    if args.user:
        clauses.append('user = ?')
        params.append(args.user)
    if args.time:
        clauses.append('start <= ? AND until >= ?')
        params += [float(args.time), float(args.time)]
    keys = ('id', 'identity_id', 'user', 'groups', 'ip', 'source', 'method', 'server', 'start', 'until', 'ended',
            'reason')
    sql = 'SELECT %s FROM history%s ORDER BY start DESC LIMIT ?' % (
        ', '.join(keys), (' WHERE ' + ' AND '.join(clauses)) if clauses else '')
    rows = [dict(zip(keys, row)) for row in db.execute(sql, params + [max(1, min(int(args.limit), 10000))])]
    return {'rows': rows}


def login(args):
    ip = str(ipaddress.ip_address(args.ip))
    user = args.user.strip()[:128]
    if not user:
        raise ValueError('user required')
    groups = sorted({g.strip() for g in (args.groups or '').split(',') if g.strip()})
    now = time.time()
    ttl = max(1, min(int(args.ttl), 30 * 86400))
    db = connect()
    purge(db, now)
    db.execute(
        'INSERT INTO identities (user, groups, ip, source, method, server, since, last_seen, expires) '
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (ip, user, source) DO UPDATE SET groups = excluded.groups, '
        'method = excluded.method, server = excluded.server, last_seen = excluded.last_seen, '
        'expires = MAX(expires, excluded.expires)',
        [user, json.dumps(groups), ip, args.source[:32], (args.method or '')[:16], (args.server or '')[:128], now, now, now + ttl]
    )
    sync_tables(db)
    return {'result': 'ok'}


def seen_logon(db, user, ip, groups, source, method, server, ttl, replace=True, now=None, mac='', verify=None, note=''):
    """ logon seen by a collector (logged-on user detection, logon_ad.py): insert or refresh (user, ip, source); the lifetime restarts at
        every logon activity (idle timeout). replace: other users of the same source on that address are removed
        (the newer logon wins). mac: of the address at the logon (ARP / NDP), kept when not known this time.
        verify / note: state of the workstation check ('' none, pending, verified, unverified); None: unchanged
        ('' for a new row); pending keeps the state of a row checked already.
        Returns 'new' (first row of this user there), 'changed' (groups changed) or 'refresh'.
        The caller runs sync_tables() once after a batch.
    """
    ip = str(ipaddress.ip_address(ip))
    now = now or time.time()
    groups = json.dumps(sorted(set(groups)))
    if replace:
        db.execute('DELETE FROM identities WHERE ip = ? AND source = ? AND user <> ?', [ip, source, user])
    row = db.execute('SELECT groups FROM identities WHERE ip = ? AND user = ? AND source = ?', [ip, user, source]).fetchone()
    db.execute(
        'INSERT INTO identities (user, groups, ip, mac, source, method, server, since, last_seen, expires, verify, note) '
        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (ip, user, source) DO UPDATE SET groups = excluded.groups, '
        'method = excluded.method, server = excluded.server, last_seen = excluded.last_seen, expires = excluded.expires, '
        "mac = CASE WHEN excluded.mac <> '' THEN excluded.mac ELSE identities.mac END, "
        "verify = CASE WHEN ? THEN identities.verify WHEN excluded.verify = 'pending' AND identities.verify IN "
        "('verified', 'unverified') THEN identities.verify ELSE excluded.verify END, "
        "note = CASE WHEN ? OR (excluded.verify = 'pending' AND identities.verify IN ('verified', 'unverified')) "
        "THEN identities.note ELSE excluded.note END",
        [user[:128], groups, ip, (mac or '').lower()[:17], source[:32], method[:16], server[:128], now, now, now + ttl,
         verify or '', (note or '')[:300], verify is None, verify is None]
    )
    if row is None:
        return 'new'
    return 'changed' if row[0] != groups else 'refresh'


def _pf_table_addresses(name):
    out = subprocess.run(['/sbin/pfctl', '-t', name, '-T', 'show'], capture_output=True, text=True)
    result = []
    for line in out.stdout.splitlines():
        try:
            result.append(ipaddress.ip_network(line.strip(), strict=False))
        except ValueError:
            continue
    return result


def sync_tables(db=None):
    """ refresh the pf tables of the policies with a User/group source from the current rows """
    try:
        with open(TABLES_SPEC) as handle:
            spec = json.load(handle).get('tables', {})
    except (OSError, ValueError):
        spec = {}
    if not spec and not os.path.isdir(TABLES_DIR):
        return 0
    db = db or connect()
    now = time.time()
    purge(db, now)
    members = {}
    by_user = {}
    # rows whose workstation check is still pending are not trusted yet
    for ip, user, groups in db.execute("SELECT ip, user, groups FROM identities WHERE expires >= ? AND verify <> 'pending'",
                                       [now]):
        by_user.setdefault(user.lower(), set()).add(ip)
        try:
            for group in json.loads(groups):
                members.setdefault(group, set()).add(ip)
        except ValueError:
            continue
    os.makedirs(TABLES_DIR, mode=0o750, exist_ok=True)
    aliases = {}
    changed = 0
    for name, item in spec.items():
        if not name.startswith('osp_pu_') or not name.replace('_', '').isalnum():
            continue
        ips = set()
        for group in item.get('groups', []):
            ips |= members.get(group, set())
        for user in item.get('users', []):
            ips |= by_user.get(user.lower(), set())
        nets = []
        for src in item.get('sources', ['any']):
            if src == 'any':
                nets = None
                break
            if src.startswith('<') and src.endswith('>'):
                if src not in aliases:
                    aliases[src] = _pf_table_addresses(src[1:-1])
                nets.extend(aliases[src])
            else:
                try:
                    nets.append(ipaddress.ip_network(src, strict=False))
                except ValueError:
                    continue
        if nets is not None:
            ips = {ip for ip in ips if any(ipaddress.ip_address(ip) in net for net in nets)}
        text = ''.join('%s\n' % ip for ip in sorted(ips))
        path = os.path.join(TABLES_DIR, name + '.txt')
        try:
            with open(path) as handle:
                if handle.read() == text:
                    continue
        except OSError:
            pass
        with open(path + '.tmp', 'w') as handle:
            handle.write(text)
        os.rename(path + '.tmp', path)
        subprocess.run(['/sbin/pfctl', '-a', PF_ANCHOR, '-t', name, '-T', 'replace', '-f', path], capture_output=True)
        changed += 1
    # tables of policies that no longer exist
    for item in os.listdir(TABLES_DIR):
        if item.endswith('.txt') and item[:-4] not in spec:
            os.unlink(os.path.join(TABLES_DIR, item))
    return changed


def rows():
    now = time.time()
    db = connect()
    purge(db, now)
    keys = ('id', 'user', 'groups', 'ip', 'mac', 'source', 'method', 'server', 'since', 'last_seen', 'expires', 'verify',
            'note')
    result = []
    for row in db.execute('SELECT %s FROM identities ORDER BY since DESC' % ', '.join(keys)):
        item = dict(zip(keys, row))
        try:
            item['groups'] = json.loads(item['groups'])
        except ValueError:
            item['groups'] = []
        item['duration'] = int(now - item['since'])
        item['remaining'] = int(item['expires'] - now)
        result.append(item)
    return {'rows': result, 'now': now}


def neighbour_macs():
    """ ip -> mac: host discovery (last day), overridden by the live ARP / NDP tables """
    result = {}
    try:
        hw = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=5)
        for ip, mac in hw.execute("SELECT ip_address, ether_address FROM hosts WHERE "
                                  "last_seen >= datetime('now', '-1 day') ORDER BY last_seen"):
            if ip and mac:
                result[ip] = mac.lower()
        hw.close()
    except sqlite3.Error:
        pass
    try:
        out = subprocess.run(['/usr/sbin/arp', '-an', '--libxo', 'json'], capture_output=True, text=True, timeout=20)
        for row in json.loads(out.stdout).get('arp', {}).get('arp-cache', []):
            if row.get('mac-address') and not row.get('permanent'):
                result[row.get('ip-address', '')] = row['mac-address'].lower()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.run(['/usr/sbin/ndp', '-an'], capture_output=True, text=True, timeout=20)
        for line in out.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 3 and len(parts[1]) == 17 and parts[1].count(':') == 5 and 'permanent' not in line:
                result[parts[0].split('%')[0]] = parts[1].lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result


def hostwatch_mac(ip, since):
    """ MAC host discovery saw on an address from a day before the mapping started on (a temporary IPv6 address
        whose neighbour entry expired since), '' when unknown """
    try:
        hw = sqlite3.connect('file:%s?mode=ro' % HOSTWATCH_DB, uri=True, timeout=5)
        try:
            row = hw.execute("SELECT ether_address FROM hosts WHERE ip_address = ? AND ether_address <> '' AND "
                             "last_seen >= datetime(?, 'unixepoch') ORDER BY last_seen DESC LIMIT 1",
                             [ip, int(since) - 86400]).fetchone()
        finally:
            hw.close()
        return row[0].lower() if row and row[0] else ''
    except sqlite3.Error:
        return ''


VERIFY_RANK = {'': 0, 'verified': 1, 'pending': 2, 'unverified': 3}


def _ip_key(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (9, 0)


def device_rows():
    """ rows() merged per user, source and device (see usage) """
    data = rows()
    macs = None
    merged = {}
    for item in data['rows']:
        mac = item.get('mac') or ''
        if not mac:
            if macs is None:
                macs = neighbour_macs()
            mac = macs.get(item['ip'], '') or hostwatch_mac(item['ip'], item['since'])
        key = (item['user'], item['source'], mac or item['ip'])
        if key not in merged:
            merged[key] = dict(item, mac=mac, ids=[], ips=[], groups=[])
        row = merged[key]
        row['ids'].append(item['id'])
        if item['ip'] not in row['ips']:
            row['ips'].append(item['ip'])
        row['groups'] = sorted(set(row['groups']) | set(item['groups']))
        # the weakest check state of the device's addresses (unverified, pending, verified, none) and its note
        if VERIFY_RANK.get(item.get('verify', ''), 0) > VERIFY_RANK.get(row.get('verify', ''), 0):
            row['verify'], row['note'] = item.get('verify', ''), item.get('note', '')
        for field, pick in (('since', min), ('last_seen', max), ('expires', max)):
            row[field] = pick(row[field], item[field])
    now = data['now']
    result = []
    for row in merged.values():
        row['ips'].sort(key=_ip_key)
        row['ip'] = row['ips'][0]
        row['id'] = ','.join(str(i) for i in sorted(row['ids']))
        row['duration'] = int(now - row['since'])
        row['remaining'] = int(row['expires'] - now)
        result.append(row)
    result.sort(key=lambda r: -r['since'])
    return {'rows': result, 'now': now}


def end_web_grants(entries):
    """ end the web filter grants (Authenticate / override) of these users on these addresses """
    if not any(e[2] in ('web-auth', 'web-override') for e in entries):
        return 0
    try:
        sys.path.insert(0, PROXY_SCRIPTS)
        import ospx_state
        if not os.path.exists(ospx_state.STATE_DB):
            return 0
        state = ospx_state.State()
        count = 0
        for user, ip, source in entries:
            kind = 'override' if source == 'web-override' else 'auth'
            cur = state.conn().execute('DELETE FROM grants WHERE client = ? AND user = ? AND kind = ?', [ip, user, kind])
            count += cur.rowcount or 0
        state.close()
        return count
    except Exception as exc:  # the identity is gone in any case
        print('web filter grants not ended: %s' % exc, file=sys.stderr)
        return 0


def end_captive_sessions(entries):
    """ end the captive portal sessions (source captive) of these users on these addresses """
    for user, ip, source in entries:
        if source == 'captive':
            subprocess.run(['/usr/local/opnsense/scripts/policy_portal/session.py', 'disconnect', '--user', user, '--ip', ip],
                           capture_output=True)


def deauth(args):
    db = connect()
    if args.all:
        found = db.execute('SELECT user, ip, source FROM identities').fetchall()
        db.execute('DELETE FROM identities')
    else:
        ids = [int(x) for x in (args.id or '').split(',') if x.strip().isdigit()]
        if not ids:
            raise ValueError('id required')
        marks = ','.join('?' * len(ids))
        found = db.execute('SELECT user, ip, source FROM identities WHERE id IN (%s)' % marks, ids).fetchall()
        db.execute('DELETE FROM identities WHERE id IN (%s)' % marks, ids)
    if args.all:
        db.execute("UPDATE history SET reason = 'deauth' WHERE ended = 1 AND reason = 'removed' "
                   "AND until >= (julianday('now') - 2440587.5) * 86400.0 - 5")
    else:
        db.execute("UPDATE history SET reason = 'deauth' WHERE ended = 1 AND reason = 'removed' AND identity_id IN (%s)"
                   % marks, ids)
    grants = end_web_grants(found)
    end_captive_sessions(found)
    sync_tables(db)
    return {'result': 'ok', 'removed': len(found), 'grants': grants,
            'users': ['%s@%s' % (u, ip) for u, ip, _ in found]}


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('login')
    p.add_argument('--user', required=True)
    p.add_argument('--ip', required=True)
    p.add_argument('--groups', default='')
    p.add_argument('--source', required=True)
    p.add_argument('--method', default='')
    p.add_argument('--server', default='')
    p.add_argument('--ttl', default='300')
    p = sub.add_parser('list')
    p.add_argument('--devices', action='store_true')
    sub.add_parser('sync')
    p = sub.add_parser('history')
    p.add_argument('--ip', default='')
    p.add_argument('--user', default='')
    p.add_argument('--time', default='')
    p.add_argument('--limit', default='100')
    p = sub.add_parser('prune')
    p.add_argument('--days', required=True)
    p = sub.add_parser('deauth')
    p.add_argument('--id', default='')
    p.add_argument('--all', action='store_true')
    args = parser.parse_args()
    try:
        result = {'login': login, 'list': lambda a: device_rows() if a.devices else rows(), 'deauth': deauth, 'history': history,
                  'prune': lambda a: {'result': 'ok', 'removed': prune_history(
                      connect(), time.time() - max(1, int(a.days)) * 86400)},
                  'sync': lambda a: {'result': 'ok', 'changed': sync_tables()}}[args.cmd](args)
    except (ValueError, sqlite3.Error) as exc:
        result = {'result': 'failed', 'message': str(exc)}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
