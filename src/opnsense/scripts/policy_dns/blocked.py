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

    Recent queries blocked by DNS filter profiles that have "log blocked queries" enabled,
    read from the Unbound query database (requires Unbound statistics to be enabled).
"""

import argparse
import os
import sys
import ujson
sys.path.insert(0, "/usr/local/opnsense/site-python")

STATE_FILE = '/var/db/ospolicy_dns/state.json'
DB_FILE = '/var/unbound/data/unbound.duckdb'

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--limit', type=int, default=200)
    parser.add_argument('--profile', default='all')
    args = parser.parse_args()
    limit = max(1, min(args.limit, 2000))
    result = {'rows': [], 'enabled': False}
    try:
        with open(STATE_FILE) as f:
            state = ujson.load(f)
    except (OSError, ValueError):
        state = {}
    ids = {}
    for pid, meta in state.get('ids', {}).items():
        profile = state.get('profiles', {}).get(meta.get('profile'), {})
        if profile.get('log_blocked') and (args.profile in ('', 'all') or args.profile == meta.get('profile')):
            ids[pid] = (meta.get('profile'), profile.get('name', ''), meta.get('kind'))
    result['enabled'] = os.path.exists('/var/unbound/data/stats')
    if ids:
        try:
            from duckdb_helper import DbConnection
            with DbConnection(DB_FILE, read_only=True) as db:
                if db.connection is not None and db.table_exists('query'):
                    placeholders = ','.join(['?'] * len(ids))
                    rows = db.connection.execute(
                        'SELECT CAST(uuid AS VARCHAR), time, client, type, domain, blocklist, rcode FROM query '
                        'WHERE action = 1 AND CAST(uuid AS VARCHAR) IN (%s) ORDER BY time DESC LIMIT ?' % placeholders,
                        list(ids.keys()) + [limit]
                    ).fetchall()
                    for pid, qtime, client, qtype, domain, bl, rcode in rows:
                        profile_uuid, name, kind = ids.get(pid, ('', '', ''))
                        result['rows'].append({
                            'time': qtime, 'client': client, 'type': qtype, 'domain': domain,
                            'category': bl, 'profile': profile_uuid, 'profile_name': name,
                            'kind': kind, 'rcode': 'NXDOMAIN' if rcode == 3 else 'NOERROR'
                        })
        except Exception as e:
            result['error'] = str(e)
    ujson.dump(result, sys.stdout)
