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
"""

import os
import sys
import ujson

STATE_FILE = '/var/db/ospolicy_dns/state.json'
DNSBL_FILE = '/var/unbound/data/dnsbl.json'

if __name__ == '__main__':
    result = {'applied': None, 'dnsbl': {}}
    try:
        with open(STATE_FILE) as f:
            result['applied'] = ujson.load(f)
        for key in ('flush', 'signature', 'flush_all', 'resolved'):
            result['applied'].pop(key, None)
    except (OSError, ValueError):
        pass
    if os.path.exists(DNSBL_FILE):
        st = os.stat(DNSBL_FILE)
        result['dnsbl'] = {'mtime': st.st_mtime, 'size': st.st_size}
    try:
        with open('/var/unbound/data/dnsbl.size') as f:
            result['dnsbl']['loaded_domains'] = int(f.read().strip() or 0)
    except (OSError, ValueError):
        pass
    result['dnsbl']['format_warning'] = os.path.exists('/var/unbound/data/dnsbl_format_warning')
    result['unbound_running'] = os.system('/bin/pgrep -qx unbound') == 0
    ujson.dump(result, sys.stdout)
