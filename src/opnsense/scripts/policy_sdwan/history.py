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
    SD-WAN history (policy_sdwand samples), JSON for the monitor charts:
        history.py checks <seconds> [check uuid]   latency / jitter / loss / state per check and member
        history.py bandwidth <seconds>             rx / tx bit/s per member
    At most ~300 points per series (averaged buckets).
"""

import json
import os
import sqlite3
import sys
import time

HISTORY_DB = '/var/db/policy_sdwan/history.sqlite'
POINTS = 300


def main(argv):
    kind = argv[1] if len(argv) > 1 else 'checks'
    try:
        seconds = max(60, min(7 * 86400, int(argv[2]) if len(argv) > 2 else 3600))
    except ValueError:
        seconds = 3600
    check = argv[3] if len(argv) > 3 else ''
    now = int(time.time())
    start = now - seconds
    bucket = max(10, seconds // POINTS)
    result = {'from': start, 'to': now, 'bucket': bucket, 'series': {}}
    if not os.path.exists(HISTORY_DB):
        return result
    db = sqlite3.connect('file:%s?mode=ro' % HISTORY_DB, uri=True, timeout=5)
    if kind == 'bandwidth':
        rows = db.execute(
            'SELECT member, (ts / ?) * ? AS t, AVG(rx), AVG(tx) FROM bandwidth WHERE ts >= ? '
            'GROUP BY member, t ORDER BY t', (bucket, bucket, start))
        for member, t, rx, tx in rows:
            result['series'].setdefault(member, []).append([t, rx, tx])
        return result
    query = ('SELECT chk, member, (ts / ?) * ? AS t, AVG(latency), AVG(jitter), AVG(loss), MIN(state) '
             'FROM samples WHERE ts >= ?')
    args = [bucket, bucket, start]
    if check:
        query += ' AND chk = ?'
        args.append(check)
    query += ' GROUP BY chk, member, t ORDER BY t'
    for chk, member, t, latency, jitter, loss, state in db.execute(query, args):
        series = result['series'].setdefault(chk, {}).setdefault(member, [])
        series.append([t, None if latency is None else round(latency, 2), None if jitter is None else round(jitter, 2),
                       None if loss is None else round(loss, 2), state])
    return result


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv)))
    except sqlite3.Error as exc:
        print(json.dumps({'error': str(exc), 'series': {}}))
