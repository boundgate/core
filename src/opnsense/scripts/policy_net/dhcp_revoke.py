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

    Revoke (release) one DHCP lease of dnsmasq: dnsmasq has no runtime interface for this, so it is stopped,
    the lease is removed from its lease file and it is started again (a few seconds without DHCP / RA).
    The client keeps using the address until it renews; it is then free for others.

    usage: dhcp_revoke.py <address>
"""

import ipaddress
import json
import os
import subprocess
import sys

LEASE_FILE = '/var/db/dnsmasq.leases'


def main():
    if len(sys.argv) != 2:
        print(json.dumps({'status': 'failed', 'message': 'address required'}))
        return
    try:
        wanted = ipaddress.ip_address(sys.argv[1].strip())
    except ValueError:
        print(json.dumps({'status': 'failed', 'message': 'invalid address'}))
        return
    if not os.path.isfile(LEASE_FILE):
        print(json.dumps({'status': 'failed', 'message': 'no lease file'}))
        return

    def matches(line):
        parts = line.split()
        if len(parts) < 3 or parts[0] == 'duid':
            return False
        try:
            return ipaddress.ip_address(parts[2]) == wanted
        except ValueError:
            return False

    with open(LEASE_FILE) as handle:
        if not any(matches(line) for line in handle):
            print(json.dumps({'status': 'failed', 'message': 'no such lease'}))
            return

    subprocess.run(['/usr/local/etc/rc.d/dnsmasq', 'stop'], capture_output=True)
    try:
        with open(LEASE_FILE) as handle:
            lines = handle.readlines()
        kept = [line for line in lines if not matches(line)]
        tmp = LEASE_FILE + '.revoke'
        with open(tmp, 'w') as handle:
            handle.writelines(kept)
        os.replace(tmp, LEASE_FILE)
    finally:
        subprocess.run(['/usr/local/sbin/pluginctl', '-s', 'dnsmasq', 'start'], capture_output=True)
    print(json.dumps({'status': 'ok', 'removed': len(lines) - len(kept)}))


if __name__ == '__main__':
    main()
