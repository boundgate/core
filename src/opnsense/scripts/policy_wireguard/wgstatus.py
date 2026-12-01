#!/usr/local/bin/python3

"""
    Copyright (C) 2026 Boundgate contributors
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


    VPN > WireGuard runtime state without secrets: never "wg show ... dump" (it carries private and pre-shared keys),
    only the public views latest-handshakes, endpoints and transfer.

        wgstatus.py                 JSON {devices: {wgN: {up, peers: {pubkey: {handshake, endpoint, rx, tx}}}}}
        wgstatus.py link wgN up|down
"""

import json
import re
import subprocess
import sys

WG = '/usr/bin/wg'


def wg_lines(what):
    out = subprocess.run([WG, 'show', 'all', what], capture_output=True, text=True, timeout=15)
    return [line.split('\t') for line in out.stdout.splitlines() if line.strip()] if out.returncode == 0 else []


def status():
    devices = {}
    for parts in wg_lines('latest-handshakes'):
        if len(parts) >= 3:
            peer = devices.setdefault(parts[0], {'up': False, 'peers': {}})['peers'].setdefault(parts[1], {})
            peer['handshake'] = int(parts[2]) if parts[2].isdigit() else 0
    for parts in wg_lines('endpoints'):
        if len(parts) >= 3:
            peer = devices.setdefault(parts[0], {'up': False, 'peers': {}})['peers'].setdefault(parts[1], {})
            peer['endpoint'] = '' if parts[2] == '(none)' else parts[2]
    for parts in wg_lines('transfer'):
        if len(parts) >= 4:
            peer = devices.setdefault(parts[0], {'up': False, 'peers': {}})['peers'].setdefault(parts[1], {})
            peer['rx'] = int(parts[2]) if parts[2].isdigit() else 0
            peer['tx'] = int(parts[3]) if parts[3].isdigit() else 0
    out = subprocess.run(['/sbin/ifconfig', '-g', 'wireguard'], capture_output=True, text=True)
    for dev in out.stdout.split():
        flags = subprocess.run(['/sbin/ifconfig', dev], capture_output=True, text=True).stdout.split('\n')[0]
        state = devices.setdefault(dev, {'up': False, 'peers': {}})
        state['up'] = bool(re.search(r'<([^>]*,)?UP[,>]', flags))
    return {'devices': devices}


def link(device, what):
    if not re.match(r'^wg[0-9]{1,5}$', device) or what not in ('up', 'down'):
        return 'invalid'
    rc = subprocess.run(['/sbin/ifconfig', device, what], capture_output=True).returncode
    return 'ok' if rc == 0 else 'failed'


if __name__ == '__main__':
    if len(sys.argv) >= 4 and sys.argv[1] == 'link':
        print(link(sys.argv[2], sys.argv[3]))
    else:
        print(json.dumps(status()))
