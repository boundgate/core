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
    Geo Blocking profiles (boundgate/docs-internal/geoip-filter-design.md), read only (blocked traffic: Log & Report,
    scripts/policylog/lib/geoblock.py):
      geo.py stats              country / exemption tables (loaded and planned entries, table-entries limit) and the
                                blocked packets per profile since the rules were loaded (pf label counters
                                "geo:<id>:...", anchors ospolicy_geo and ospolicy)
      geo.py check <ip> [tables]  country of an address and whether the listed pf tables contain it
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_report')
try:
    from ipinfo import GeoDB
except Exception:  # noqa: BLE001 the lookup is optional (no database: no countries)
    GeoDB = None

TABLE_PATTERN = re.compile(r'^pol_gfx?_[a-z0-9]{1,23}$')
LABEL_PATTERN = re.compile(r'^geo:([0-9a-f]{8}):')


def pfctl(*args):
    return subprocess.run(['/sbin/pfctl', *args], capture_output=True, text=True).stdout


def stats():
    result = {'limit': 0, 'used': 0, 'tables': {}, 'counters': {}}
    for line in pfctl('-sm').split('\n'):
        if 'table-entries' in line:
            result['limit'] = int(''.join(filter(str.isdigit, line)) or 0)
    table = None
    for line in pfctl('-vvsT').split('\n'):
        parts = line.split()
        if not line.startswith('\t') and len(parts) == 2:
            table = parts[1]
        elif line.startswith('\t') and len(parts) > 1 and parts[0] == 'Addresses:' and parts[1].isdigit():
            result['used'] += int(parts[1])
            if table is not None and TABLE_PATTERN.match(table):
                filename = '/var/db/aliastables/%s.txt' % table
                planned = None
                updated = None
                if os.path.isfile(filename):
                    with open(filename) as f_in:
                        planned = sum(1 for x in f_in if x.strip())
                    updated = datetime.fromtimestamp(os.path.getmtime(filename)).isoformat(timespec='seconds')
                result['tables'][table] = {'loaded': int(parts[1]), 'planned': planned, 'updated': updated}
    # "pfctl -sl": label evaluations packets bytes ... (recursive into the inline anchors)
    for anchor in ('ospolicy_geo/*', 'ospolicy/*'):
        for line in pfctl('-a', anchor, '-sl').split('\n'):
            parts = line.split()
            if len(parts) < 4 or not parts[1].isdigit():
                continue
            match = LABEL_PATTERN.match(parts[0])
            if match:
                entry = result['counters'].setdefault(match.group(1), {'packets': 0, 'bytes': 0, 'local': 0})
                entry['packets'] += int(parts[2])
                entry['bytes'] += int(parts[3])
                if ':in:' in parts[0] or ':out:' in parts[0]:
                    entry['local'] += int(parts[2])
    return result


def check(ip, tables):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {'status': 'error', 'message': 'invalid address'}
    info = None
    if GeoDB is not None and addr.is_global:
        try:
            info = GeoDB().lookup(addr)
        except Exception:  # noqa: BLE001 no database
            info = None
    result = {
        'status': 'ok', 'ip': str(addr), 'global': addr.is_global,
        'country': (info or {}).get('country_code', ''), 'country_name': (info or {}).get('country', ''),
        'tables': {},
    }
    for table in tables:
        if TABLE_PATTERN.match(table) or re.match(r'^[A-Za-z0-9_]{1,31}$', table):
            proc = subprocess.run(['/sbin/pfctl', '-t', table, '-T', 'test', str(addr)], capture_output=True, text=True)
            result['tables'][table] = proc.returncode == 0
    return result


if __name__ == '__main__':
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command == 'stats':
        print(json.dumps(stats()))
    elif command == 'check' and len(sys.argv) > 2:
        names = [x for x in (sys.argv[3] if len(sys.argv) > 3 else '').split(',') if x]
        print(json.dumps(check(sys.argv[2], names[:20])))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: geo.py stats | check <ip> [tables]'}))
