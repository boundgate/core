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

    Rebuild the DNS filter list when the client networks of an assigned profile changed since it was
    built: interface addresses (DHCP, DHCPv6 prefix delegation), alias tables (hosts, URL tables) or a
    table that was still empty. Run every few minutes from cron (configctl policy_dns netcheck).
"""

import subprocess
import sys
import syslog
import ujson

sys.path.insert(0, '/usr/local/opnsense/scripts/unbound')
from blocklists.ospolicy_bl import OSPolicyDnsBlocklistHandler, STATE_FILE  # noqa: E402


if __name__ == '__main__':
    handler = OSPolicyDnsBlocklistHandler()
    if not handler.cnf:
        sys.exit(0)
    _, assigned = handler.resolve_profiles()
    current = handler.resolved_signature(assigned)
    try:
        with open(STATE_FILE) as f:
            applied = ujson.load(f).get('resolved')
    except (OSError, ValueError):
        applied = None
    if applied is None and not current:
        # nothing assigned and nothing built
        sys.exit(0)
    if applied == current:
        print('unchanged')
        sys.exit(0)
    applied = applied or {}
    changed = sorted({k for k in set(current) | set(applied) if current.get(k) != applied.get(k)})
    syslog.syslog(syslog.LOG_NOTICE, 'ospolicy dns filter: client networks changed (%s), rebuilding' %
                  ', '.join(changed))
    # waits for an update that is already running, then flushes the cache (see update.sh)
    subprocess.run(['/usr/local/opnsense/scripts/policy_dns/update.sh'], capture_output=True, timeout=2400)
    print('rebuilt: %s' % ', '.join(changed))
