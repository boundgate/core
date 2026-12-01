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
    Live state of the virtual servers for the Load Balance Monitor: HAProxy statistics ("show stat"
    on the admin socket) joined with the mapping of the generated objects (HaproxySync::MAPPING_FILE)
    and the state of the health agent (ping / DNS checks).
      lb_status.py                      JSON {"running": bool, "servers": {<haproxy server>: {...}}, "frontends": {...}}
      lb_status.py --set <server> <state>   state: ready | drain | maint (real server maintenance)
"""

import csv
import io
import json
import re
import socket
import sys
import time

SOCKET = '/var/run/haproxy.socket'
MAPPING_FILE = '/var/db/ospolicy/lb_mapping.json'
AGENT_STATUS = '/var/run/policy_lb_agent.json'
PREFIX = 'lbvs_'


def command(cmd):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(3)
    sock.connect(SOCKET)
    sock.sendall((cmd + '\n').encode())
    data = b''
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    sock.close()
    return data.decode('utf-8', 'replace')


def load(path):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def num(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def status():
    mapping = load(MAPPING_FILE)
    agent = load(AGENT_STATUS)
    result = {'running': False, 'time': int(time.time()), 'servers': {}, 'frontends': {}, 'backends': {}}
    try:
        text = command('show stat')
    except OSError:
        return result
    result['running'] = True
    rows = list(csv.DictReader(io.StringIO(text.lstrip('# '))))
    for row in rows:
        px, sv = row.get('pxname', ''), row.get('svname', '')
        if not px.startswith(PREFIX):
            continue
        if sv == 'FRONTEND':
            result['frontends'][px] = {
                'sessions': num(row.get('scur')), 'total': num(row.get('stot')), 'rate': num(row.get('rate')),
                'bytes_in': num(row.get('bin')), 'bytes_out': num(row.get('bout')), 'status': row.get('status', '')
            }
        elif sv == 'BACKEND':
            result['backends'][px] = {
                'status': row.get('status', ''), 'sessions': num(row.get('scur')), 'total': num(row.get('stot')),
                'active': num(row.get('act')), 'backup': num(row.get('bck'))
            }
        else:
            info = mapping.get(sv, {})
            entry = {
                'vs': info.get('vs', px[len(PREFIX):]),
                'vs_uuid': info.get('uuid', ''),
                'index': info.get('index'),
                'ip': info.get('ip', ''),
                'port': info.get('port'),
                'configured': info.get('status', ''),
                'status': row.get('status', ''),            # UP, DOWN, MAINT, DRAIN, NOLB, "no check", UP 1/3 ...
                'weight': num(row.get('weight')),
                'sessions': num(row.get('scur')),
                'max_sessions': num(row.get('smax')),
                'total': num(row.get('stot')),
                'bytes_in': num(row.get('bin')),
                'bytes_out': num(row.get('bout')),
                'down_count': num(row.get('chkdown')),
                'downtime': num(row.get('downtime')),
                'last_change': num(row.get('lastchg')),
                'check_status': row.get('check_status', ''),
                'check_code': row.get('check_code', ''),
                'check_duration': num(row.get('check_duration')),
                'check_desc': row.get('check_desc', '') or row.get('last_chk', ''),
                'agent_status': row.get('agent_status', ''),
                'response_time': num(row.get('rtime')),
                'connect_time': num(row.get('ctime')),
                'backup': row.get('bck') == '1',
            }
            state = agent.get(sv)
            if state is not None:
                # ping / DNS checks of the health agent: its result and round trip time
                entry['check_status'] = 'agent ' + ('up' if state.get('up') else 'down')
                entry['check_desc'] = state.get('result', '')
                entry['check_duration'] = round(state['rtt'], 1) if state.get('rtt') is not None else None
                entry['last_check'] = int(state['last']) if state.get('last') else None
                if entry['status'].lower() == 'no check':
                    entry['status'] = 'UP' if state.get('up') else 'DOWN'
            result['servers'][sv] = entry
    return result


def set_state(server, state):
    if not re.match(r'^' + PREFIX + r'[A-Za-z0-9_-]+_\d+$', server) or state not in ('ready', 'drain', 'maint'):
        return {'result': 'failed', 'message': 'invalid arguments'}
    backend = server.rsplit('_', 1)[0]
    reply = command('set server %s/%s state %s' % (backend, server, state)).strip()
    return {'result': 'ok' if reply == '' else 'failed', 'message': reply}


if __name__ == '__main__':
    if len(sys.argv) >= 4 and sys.argv[1] == '--set':
        try:
            print(json.dumps(set_state(sys.argv[2], sys.argv[3])))
        except OSError as exc:
            print(json.dumps({'result': 'failed', 'message': str(exc)}))
    else:
        print(json.dumps(status()))
