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
    Refresh firewall aliases now with the stock alias updater: the named aliases are expired the way their
    TTL would expire them (modification time of the stock hash file) and scripts/filter/update_tables.py
    resolves them again (under the same lock as the stock cron job). Errors are taken from the stock
    "firewall" log lines written during the run.
    usage: alias_refresh.py name[,name...]      prints a json result
"""
import datetime
import json
import xml.etree.ElementTree as ET
import os
import re
import subprocess
import sys
import time

TABLES = '/var/db/aliastables'
LOG = '/var/log/firewall/latest.log'
NAME = re.compile(r'^[A-Za-z0-9_.\-]{1,64}$')


def alias_urls(names):
    """ download URLs per alias from the stock alias updater configuration """
    result = {}
    try:
        for table in ET.parse('/usr/local/etc/filter_tables.conf').getroot().findall('table'):
            name = table.findtext('name')
            if name in names:
                urls = []
                for tag in ('url', 'aliasurl'):
                    urls += (table.findtext(tag) or '').split()
                result[name] = urls
    except (OSError, ET.ParseError):
        pass
    return result


def log_errors(names, since):
    """ errors of the stock alias updater for these aliases, logged since the start of this run """
    errors = {}
    urls = alias_urls(names)
    try:
        with open(LOG, errors='replace') as fh:
            fh.seek(max(0, os.path.getsize(LOG) - 262144))
            lines = fh.read().splitlines()
    except OSError:
        return errors
    for line in lines:
        parts = line.split(' ', 3)
        if len(parts) < 4:
            continue
        try:
            stamp = datetime.datetime.fromisoformat(parts[1]).timestamp()
        except ValueError:
            continue
        if stamp < since:
            continue
        msg = (line.split('] ', 1)[-1] if '[meta' in line else parts[3]).strip()
        for name in names:
            hit = ('alias resolve error %s (' % name) in line or ('[for %s]' % name) in line or \
                ('Error loading alias [%s]' % name) in line or \
                any(('error fetching alias url %s ' % url) in line for url in urls.get(name, []))
            if hit and msg not in errors.get(name, []):
                errors.setdefault(name, []).append(msg[:400])
    # the detailed download error (with the cause) is more useful than the summary line
    for name, msgs in errors.items():
        detailed = [m for m in msgs if not m.startswith('alias resolve error')]
        errors[name] = detailed or msgs
    return errors


def count(filename):
    try:
        with open(filename, errors='replace') as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return None


def mtime(filename):
    try:
        return int(os.path.getmtime(filename))
    except OSError:
        return None


if __name__ == '__main__':
    names = [n for n in (sys.argv[1] if len(sys.argv) > 1 else '').split(',') if NAME.match(n)]
    if not names:
        print(json.dumps({'status': 'error', 'messages': ['no alias given']}))
        sys.exit(0)
    started = time.time() - 1
    expired = {}
    for name in names:
        md5 = '%s/%s.md5.txt' % (TABLES, name)
        if os.path.isfile(md5):
            expired[md5] = os.path.getmtime(md5)
            os.utime(md5, (1, 1))
    result = {'status': 'ok', 'aliases': {}, 'messages': []}
    try:
        proc = subprocess.run(
            ['/usr/local/bin/flock', '-w', '600', '-o', '/tmp/filter_update_tables.lock',
             '/usr/local/opnsense/scripts/filter/update_tables.py', '--aliases', ','.join(names)],
            capture_output=True, text=True, timeout=1800
        )
        try:
            out = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else {}
        except ValueError:
            out = {}
        if out.get('status') == 'error':
            result['status'] = 'error'
            result['messages'] += out.get('messages', [])
        elif proc.returncode != 0:
            result['status'] = 'error'
            result['messages'].append('alias updater exited with %d %s' % (proc.returncode, proc.stderr.strip()[:300]))
    except subprocess.TimeoutExpired:
        result['status'] = 'error'
        result['messages'].append('alias updater timed out')
    # aliases without a TTL (e.g. plain networks) are not resolved again: give them back their time
    for md5, mtime_before in expired.items():
        if os.path.isfile(md5) and os.path.getmtime(md5) <= 1:
            os.utime(md5, (mtime_before, mtime_before))
    time.sleep(1)
    errors = log_errors(names, started)
    for name in names:
        result['aliases'][name] = {
            'entries': count('%s/%s.txt' % (TABLES, name)),
            'checked': mtime('%s/%s.md5.txt' % (TABLES, name)),
            'changed': mtime('%s/%s.self.txt' % (TABLES, name)),
            'error': '; '.join(errors.get(name, [])[-1:]),
        }
        if errors.get(name):
            result['status'] = 'error'
    print(json.dumps(result))
