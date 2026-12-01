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
    Search the downloaded signatures (profile editor, "Add Signatures").
    usage: signatures.py --query <sid or text> --category <id|all> --limit <n>
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipslib  # noqa: E402

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--query', default='')
    parser.add_argument('--category', default='all')
    parser.add_argument('--limit', default='50')
    args = parser.parse_args()
    query = args.query.strip().lower()
    if query in ('', '*', 'none'):
        query = ''
    limit = int(args.limit) if args.limit.isdigit() else 50
    limit = max(1, min(limit, 500))
    catalog = ipslib.load_json(ipslib.CATALOG_JSON, {}) or {}
    rows = []
    total = 0
    sids = set(int(x) for x in query.replace(',', ' ').split() if x.isdigit())
    for cat in catalog.get('categories', []):
        if args.category not in ('', 'all', 'none') and cat['id'] != args.category:
            continue
        path = ipslib.rule_file_path(cat['id'] + '.rules')
        if path is None:
            continue
        with open(path, encoding='utf-8', errors='replace') as fh:
            for line in fh:
                if query and not sids and line.lower().find(query) == -1:
                    continue
                rule = ipslib.parse_rule(line)
                if rule is None:
                    continue
                if sids:
                    if rule['sid'] not in sids:
                        continue
                elif query and rule['msg'].lower().find(query) == -1 and str(rule['sid']) != query:
                    continue
                total += 1
                if len(rows) < limit:
                    rows.append({
                        'sid': rule['sid'], 'msg': rule['msg'], 'category': cat['id'],
                        'category_title': cat['title'], 'severity': rule['severity'],
                        'enabled': rule['enabled'], 'action': rule['action'],
                    })
    print(json.dumps({'rows': rows, 'total': total}))
