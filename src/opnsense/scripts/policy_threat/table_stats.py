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
    Report the threat feed and geography tables (pol_rep_*, pol_geo_*):
      - loaded: entries pf actually holds ("Addresses" of "pfctl -vvsT"), below planned when loading failed
      - planned: entries the alias updater wrote to /var/db/aliastables/<table>.txt
      - updated: modification time of that file (last content change)
    together with the pf table-entries limit and the current usage of all tables.
"""
import os
import re
import subprocess
import ujson
from datetime import datetime

TABLE_PATTERN = re.compile(r'^pol_(rep|geo)_[A-Za-z0-9_]{1,23}$')


def pfctl(*args):
    return subprocess.run(['/sbin/pfctl', *args], capture_output=True, text=True).stdout


if __name__ == '__main__':
    result = {'limit': 0, 'used': 0, 'tables': {}}

    for line in pfctl('-sm').split('\n'):
        if 'table-entries' in line:
            result['limit'] = int(''.join(filter(str.isdigit, line)))

    # one pass over "pfctl -vvsT": a header line "<flags>\t<table>" followed by "\tAddresses: <n>"
    counts = {}
    table = None
    for line in pfctl('-vvsT').split('\n'):
        parts = line.split()
        if not line.startswith('\t') and len(parts) == 2:
            table = parts[1]
        elif line.startswith('\t') and len(parts) > 1 and parts[0] == 'Addresses:' and parts[1].isdigit():
            result['used'] += int(parts[1])
            if table is not None:
                counts[table] = int(parts[1])

    for table, loaded in counts.items():
        if not TABLE_PATTERN.match(table):
            continue
        planned = None
        updated = None
        filename = '/var/db/aliastables/%s.txt' % table
        if os.path.isfile(filename):
            with open(filename) as f_in:
                planned = len([x for x in f_in if x.strip()])
            updated = datetime.fromtimestamp(os.path.getmtime(filename)).isoformat(timespec='seconds')
        result['tables'][table] = {'loaded': loaded, 'planned': planned, 'updated': updated}

    print(ujson.dumps(result))
