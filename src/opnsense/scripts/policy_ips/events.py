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
    Most recent alert / drop events of the inspection instances (newest first), Intrusion Prevention only: the
    signatures generated for the other engines running in the instances (web filter, AntiVirus, File Filter,
    Application Control, certificate inspection; message prefix "OSPOLICY") are left out, their verdicts are shown
    by Log & Report with the engine and profile (policylogd).
    usage: events.py --port <port|all> --limit <n>
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipslib  # noqa: E402


def tail_lines(filename, count, block=65536):
    """ last <count> lines without reading the whole file """
    try:
        with open(filename, 'rb') as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            data = b''
            while size > 0 and data.count(b'\n') <= count:
                step = min(block, size)
                size -= step
                fh.seek(size)
                data = fh.read(step) + data
            return data.decode('utf-8', 'replace').splitlines()[-count:]
    except OSError:
        return []


def severity(alert):
    """ severity of the signature (metadata signature_severity like the signature catalogue), else 'unknown' """
    value = str(((alert.get('metadata') or {}).get('signature_severity') or [''])[0]).lower()
    return value if value in ipslib.SEVERITIES else 'unknown'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', default='all')
    parser.add_argument('--limit', default='100')
    args = parser.parse_args()
    limit = max(1, min(int(args.limit) if args.limit.isdigit() else 100, 1000))
    events = []
    if os.path.isdir(ipslib.LOG_DIR):
        for name in sorted(os.listdir(ipslib.LOG_DIR)):
            if not re.match(r'^i\d+$', name) or (args.port.isdigit() and name != 'i' + args.port):
                continue
            for line in tail_lines(os.path.join(ipslib.LOG_DIR, name, 'eve.json'), limit * 2):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                alert = rec.get('alert')
                if not alert or str(alert.get('signature') or '').startswith('OSPOLICY'):
                    continue
                events.append({
                    'timestamp': rec.get('timestamp'),
                    'port': int(name[1:]),
                    'proto': rec.get('proto'),
                    'app_proto': rec.get('app_proto'),
                    'src_ip': rec.get('src_ip'), 'src_port': rec.get('src_port'),
                    'dest_ip': rec.get('dest_ip'), 'dest_port': rec.get('dest_port'),
                    'action': alert.get('action'),
                    'sid': alert.get('signature_id'),
                    'signature': alert.get('signature'),
                    'category': alert.get('category'),
                    'severity': severity(alert),
                    'hostname': (rec.get('tls') or {}).get('sni') or (rec.get('http') or {}).get('hostname')
                        or (rec.get('quic') or {}).get('sni'),
                })
    # the same signature can come without its metadata (e.g. from an instance whose profile overrides its action):
    # use the severity another alert of the signature carried
    known = {}
    for event in events:
        if event['severity'] != 'unknown':
            known.setdefault(event['sid'], event['severity'])
    for event in events:
        if event['severity'] == 'unknown' and event['sid'] in known:
            event['severity'] = known[event['sid']]
    events.sort(key=lambda x: x['timestamp'] or '', reverse=True)
    print(json.dumps({'rows': events[:limit]}))
