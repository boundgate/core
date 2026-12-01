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
    log retention (run from cron): remove records older than the retention period, then the oldest records
    until the database fits the size limit. Deletes in small batches, the collector keeps writing meanwhile.
    Also gives security records still stored with the proxy's inspection hop tuple (127.0.0.3 <-> 127.0.0.4, alert
    without its hop log line at the time) the client and server of the replayed transaction, from the hop log, and
    removes the user mapping history of the identity store (User & Authentication) older than the retention.
"""
import argparse
import json
import os
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import common
from lib.enrich import Identities, identity_module

TABLES = (('sessions', 'start_time'), ('events', 'time'), ('security', 'time'), ('dns', 'time'))
BATCH = 5000
# sessions without end record after this long will never get one (state gone, collector restarted, ...)
OPEN_TIMEOUT = 2 * 86400
# inspection hop of the proxy (policy_proxy/ipshop.py): its configuration and log of hop connections
HOP_CONFIG = '/usr/local/etc/ospolicy_proxy/ipshop.json'
HOP_LOG = '/var/log/ospolicy_proxy/ipshop.log'
HOP_CLIENT, HOP_SINK = '127.0.0.3', '127.0.0.4'
HOP_MATCH_WINDOW = 120      # seconds between a hop log line and the alert of its connection


def delete_before(conn, table, column, cutoff):
    removed = 0
    while True:
        cursor = conn.execute(
            'DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE %s < ? ORDER BY %s LIMIT %d)' % (
                table, table, column, column, BATCH
            ), [cutoff]
        )
        conn.commit()
        removed += cursor.rowcount
        if cursor.rowcount < BATCH:
            return removed


def hop_addresses():
    """ :return: (hop client, sink) addresses of the proxy's inspection hop (ipshop.json, defaults otherwise) """
    try:
        with open(HOP_CONFIG) as f_in:
            config = json.load(f_in)
        return common.norm_ip(config.get('client', HOP_CLIENT)), common.norm_ip(config.get('sink', HOP_SINK))
    except (OSError, ValueError, AttributeError):
        return HOP_CLIENT, HOP_SINK


def attribute_hop_rows(conn):
    """ security records with the hop tuple as source / destination: client and server from the hop log lines
        still on disk (hop client port and time), the hop tuple stays in raw. :return: number of records fixed """
    client, sink = hop_addresses()
    bins = [common.ip_bin(client), common.ip_bin(sink)]
    rows = conn.execute(
        'SELECT id, time, src_ip, src_port, dst_ip, dst_port FROM security WHERE session_id IS NULL '
        'AND (src_bin IN (?, ?) OR dst_bin IN (?, ?))', bins + bins).fetchall()
    if not rows:
        return 0
    hops = {}
    for path in (HOP_LOG + '.0', HOP_LOG):
        try:
            with open(path, errors='replace') as f_in:
                for line in f_in:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    hop = event.get('hop') if isinstance(event, dict) and event.get('event') == 'hop' else None
                    if isinstance(hop, list) and len(hop) == 2 and common.norm_ip(event.get('client')):
                        hops.setdefault(int(hop[1]), []).append((float(event.get('time') or 0), event))
        except OSError:
            continue
    fixed = 0
    users = Identities()
    for row_id, stamp, src, sport, dst, dport in rows:
        port = sport if common.norm_ip(src) == client else (dport if common.norm_ip(dst) == client else None)
        candidates = [c for c in hops.get(port or -1, []) if abs(c[0] - stamp) <= HOP_MATCH_WINDOW]
        if not candidates:
            continue
        event = min(candidates, key=lambda c: abs(c[0] - stamp))[1]
        ip, server = common.norm_ip(event['client']), common.norm_ip(event.get('dst'))
        device = conn.execute('SELECT src_device FROM sessions WHERE src_bin = ? AND src_device IS NOT NULL '
                              'ORDER BY start_time DESC LIMIT 1', [common.ip_bin(ip)]).fetchone()
        country = conn.execute('SELECT dst_country FROM sessions WHERE dst_bin = ? AND dst_country IS NOT NULL '
                               'ORDER BY start_time DESC LIMIT 1', [common.ip_bin(server)]).fetchone() if server else None
        conn.execute(
            'UPDATE security SET src_ip = ?, src_bin = ?, src_port = ?, dst_ip = ?, dst_bin = ?, dst_port = ?, '
            'src_device = COALESCE(?, src_device), dst_country = COALESCE(?, dst_country), '
            'hostname = COALESCE(hostname, ?) WHERE id = ?',
            [ip, common.ip_bin(ip), int(event['cport']) if str(event.get('cport', '')).isdigit() else None,
             server, common.ip_bin(server) if server else None,
             int(event['dport']) if str(event.get('dport', '')).isdigit() else None,
             device[0] if device else None, country[0] if country else None, event.get('host') or None, row_id])
        user = users.lookup(ip, stamp)
        conn.execute('UPDATE security SET user = ?, user_groups = ?, user_source = ? WHERE id = ?',
                     [user['user'], user['user_groups'], user['user_source'], row_id])
        fixed += 1
    conn.commit()
    return fixed


def database_size(conn):
    pages = conn.execute('PRAGMA page_count').fetchone()[0] - conn.execute('PRAGMA freelist_count').fetchone()[0]
    return pages * conn.execute('PRAGMA page_size').fetchone()[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--days', type=int, help='retention in days (default from settings)')
    parser.add_argument('--max-size', type=int, help='size limit in MB (default from settings)')
    args = parser.parse_args()
    if not os.path.isfile(common.DB_FILE):
        print('no database')
        return
    settings = common.read_settings()
    days = args.days if args.days is not None else int(settings['retention_days'] or 30)
    max_size = (args.max_size if args.max_size is not None else int(settings['max_size'] or 1024)) * 1024 * 1024

    conn = common.open_db()
    now = time.time()
    conn.execute("UPDATE sessions SET status = 'timeout' WHERE status = 'open' AND start_time < ?",
                 [now - OPEN_TIMEOUT])
    conn.commit()
    fixed = attribute_hop_rows(conn)
    removed = 0
    for table, column in TABLES:
        removed += delete_before(conn, table, column, now - days * 86400)

    # over the limit: drop the oldest hour of every table until it fits (at most the retention period)
    cutoff = min(conn.execute('SELECT MIN(%s) FROM %s' % (c, t)).fetchone()[0] or now for t, c in TABLES)
    while database_size(conn) > max_size and cutoff < now:
        cutoff += 3600
        for table, column in TABLES:
            removed += delete_before(conn, table, column, cutoff)

    # who was behind an address is kept as long as the records it explains
    history = 0
    store = identity_module()
    if store is not None and os.path.isfile(store.DB):
        try:
            idb = store.connect()
            history = store.prune_history(idb, now - days * 86400)
            idb.close()
        except Exception as error:
            print('identity history not pruned: %s' % error)

    conn.execute('PRAGMA incremental_vacuum').fetchall()
    conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    conn.execute('PRAGMA optimize')
    conn.commit()
    conn.close()
    print('removed %d records, attributed %d inspection hop records, removed %d user history entries' % (
        removed, fixed, history))


if __name__ == '__main__':
    main()
