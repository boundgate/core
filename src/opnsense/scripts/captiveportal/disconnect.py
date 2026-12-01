#!/usr/local/bin/python3

"""
    Copyright (c) 2015-2024 Ad Schellevis <ad@opnsense.org>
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
    disconnect client
"""
import argparse
import ujson
from lib.db import DB
from lib.pf import PF
from lib.ipfw import IPFW

parser = argparse.ArgumentParser()
parser.add_argument('session', help='session id to delete', type=str)
parser.add_argument('reason', help='optional disconnect reason', type=str)
args = parser.parse_args()

response = {'terminateCause': 'UNKNOWN'}
db = DB()
# os-policy: every address of the session (primary + roaming IPv6) leaves the zone at once, not only the primary
row = db._connection.execute(
    'SELECT zoneid FROM cp_clients WHERE sessionid = ? AND deleted = 0', (args.session,)
).fetchone()
session_ips = db.list_session_ips(row[0], args.session) if row is not None else set()
client_session_info = db.del_client(None, args.session, args.reason)
if client_session_info is not None:
    if client_session_info['ip_address']:
        session_ips.add(client_session_info['ip_address'])
    for address in session_ips:
        PF.remove_from_table(client_session_info['zoneid'], address)
        IPFW.del_accounting(client_session_info['zoneid'], address)
    client_session_info['terminateCause'] = args.reason
    response = client_session_info

print(ujson.dumps(response))
