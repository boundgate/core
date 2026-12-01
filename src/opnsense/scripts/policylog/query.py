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
    query the session log, called by configd:
        query.py <base64 encoded JSON request>          JSON response
        query.py --csv <base64 encoded JSON request>    CSV export of a search
    request: {"action": "fields|search|suggest|aggregate|details", "table": ..., "view": ..., "filters": [...],
              "from": epoch, "to": epoch, ...}, see lib/query.py
             {"action": "widget", "widget": ..., "range": "5m|1h|24h|7d", ...}, security dashboard, see lib/dashboard.py
             {"action": "identity", "user": ..., "ip": ..., "time": epoch}, user hover card (identity history)
"""
import base64
import binascii
import csv
import json
import os
import sqlite3
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import common, dashboard, query

MAX_REQUEST = 65536


def handle(request):
    action = request.get('action')
    if action == 'fields':
        return {'tables': query.catalog()}
    if action == 'identity':
        return query.identity(request)
    handlers = {
        'search': query.search, 'suggest': query.suggest, 'aggregate': query.aggregate, 'details': query.details,
        'widget': dashboard.widget,
    }
    if action not in handlers:
        raise query.QueryError('unknown action')
    if not os.path.isfile(common.DB_FILE):
        return {'status': 'nodb', 'rows': [], 'values': [], 'total': 0}
    if action == 'widget':
        conn = common.open_db(readonly=True)
        try:
            return dashboard.widget(conn, request)
        except dashboard.DashboardError as error:
            raise query.QueryError(str(error))
        finally:
            conn.close()
    conn = common.open_db(readonly=True)
    try:
        return handlers[action](conn, request)
    finally:
        conn.close()


def main(argv):
    export = len(argv) > 1 and argv[1] == '--csv'
    encoded = argv[-1] if len(argv) > (2 if export else 1) else ''
    try:
        if len(encoded) > MAX_REQUEST:
            raise ValueError('request too large')
        request = json.loads(base64.b64decode(encoded, validate=True).decode()) if encoded else {}
        if not isinstance(request, dict):
            raise ValueError('request is not an object')
    except (ValueError, binascii.Error, UnicodeDecodeError) as error:
        print(json.dumps({'status': 'error', 'message': 'invalid request: %s' % error}))
        return
    try:
        if export:
            if not os.path.isfile(common.DB_FILE):
                return
            conn = common.open_db(readonly=True)
            result = query.search(conn, request, export=True)
            writer = csv.writer(sys.stdout)
            writer.writerow(result['columns'])
            for row in result['rows']:
                writer.writerow([row[column] if row[column] is not None else '' for column in result['columns']])
            return
        result = handle(request)
        result.setdefault('status', 'ok')
    except query.QueryError as error:
        result = {'status': 'error', 'message': str(error)}
    except sqlite3.Error as error:
        result = {'status': 'error', 'message': 'database error: %s' % error}
    print(json.dumps(result))


if __name__ == '__main__':
    main(sys.argv)
