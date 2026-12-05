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

    --------------------------------------------------------------------------------------
    IPsec tunnels (VPN > IPsec Tunnels): runtime state and bring up / down through vici.

      tunnelctl.py status                     {"running": bool, "tunnels": {name: {state, remote, local, established,
                                               children: {selector: {state, bytes_in, bytes_out, installed, ...}}}}}
      tunnelctl.py up <tunnel> [<selector>]   initiate the selector (all selectors of the tunnel)
      tunnelctl.py down <tunnel> [<selector>] terminate the selector (the whole tunnel)
    Connection name = tunnel name, child name = selector name (conf.d/ospolicy.conf).
"""
import json
import re
import socket
import sys

NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,34}$')


def text(value):
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    if isinstance(value, list):
        return [text(v) for v in value]
    return value


def session():
    try:
        import vici
        return vici.Session()
    except (socket.error, OSError, ImportError):
        return None


def our_conns(s):
    result = {}
    for conns in s.list_conns():
        for name, conn in conns.items():
            name = text(name)
            result[name] = [text(c) for c in (conn.get('children') or {}).keys()]
    return result


def additional_ke(sa):
    """additional key exchanges of an IKE / CHILD SA (RFC 9370, vici ake1..ake7), e.g. ['ML_KEM_768']"""
    return [text(sa.get('ake%d' % i)) for i in range(1, 8) if sa.get('ake%d' % i)]


def proposal(sa, keys):
    return '-'.join(filter(None, [text(sa.get(k, b'')) for k in keys] + additional_ke(sa)))


def status():
    s = session()
    if s is None:
        return {'running': False, 'tunnels': {}}
    tunnels = {}
    for name, children in our_conns(s).items():
        tunnels[name] = {'state': 'down', 'children': {c: {'state': 'down'} for c in children}}
    for sas in s.list_sas():
        for name, sa in sas.items():
            name = text(name)
            if name not in tunnels:
                continue
            state = text(sa.get('state', b''))
            entry = tunnels[name]
            # every IKE SA as a client (dial-up tunnels: one per connected user)
            client = {
                'id': text(sa.get('uniqueid', b'')),
                'user': text(sa.get('remote-eap-id', b'')) or text(sa.get('remote-xauth-id', b'')),
                'state': 'up' if state == 'ESTABLISHED' else 'connecting',
                'remote': text(sa.get('remote-host', b'')),
                'remote_port': int(text(sa.get('remote-port', b'0')) or 0),
                'remote_id': text(sa.get('remote-id', b'')),
                'vips': text(sa.get('remote-vips', [])),
                'established': int(text(sa.get('established', b'0')) or 0),
                'version': text(sa.get('version', b'')),
                'nat': bool(sa.get('nat-remote')),
                'proposal': proposal(sa, ('encr-alg', 'integ-alg', 'prf-alg', 'dh-group')),
                'pq': additional_ke(sa),
                'bytes_in': 0, 'bytes_out': 0, 'packets_in': 0, 'packets_out': 0, 'children': 0,
            }
            for child in (sa.get('child-sas') or {}).values():
                if text(child.get('state', b'')) == 'INSTALLED':
                    client['children'] += 1
                for key in ('bytes_in', 'bytes_out', 'packets_in', 'packets_out'):
                    client[key] += int(text(child.get(key.replace('_', '-'), b'0')) or 0)
            entry.setdefault('clients', []).append(client)
            # several IKE SAs of one connection (rekeying): the established one wins
            if entry['state'] == 'up' and state != 'ESTABLISHED':
                continue
            entry.update({
                'state': 'up' if state == 'ESTABLISHED' else 'connecting',
                'ike_state': state,
                'local': text(sa.get('local-host', b'')),
                'remote': text(sa.get('remote-host', b'')),
                'local_id': text(sa.get('local-id', b'')),
                'remote_id': text(sa.get('remote-id', b'')),
                'established': int(text(sa.get('established', b'0')) or 0),
                'version': text(sa.get('version', b'')),
                'nat': bool(sa.get('nat-any') or sa.get('nat-remote') or sa.get('nat-local')),
                'proposal': proposal(sa, ('encr-alg', 'integ-alg', 'prf-alg', 'dh-group')),
                'pq': additional_ke(sa),
            })
            for child in (sa.get('child-sas') or {}).values():
                cname = text(child.get('name', b''))
                cstate = text(child.get('state', b''))
                prev = entry['children'].get(cname, {})
                if prev.get('state') == 'up' and cstate != 'INSTALLED':
                    continue
                entry['children'][cname] = {
                    'state': 'up' if cstate == 'INSTALLED' else 'connecting',
                    'child_state': cstate,
                    'bytes_in': int(text(child.get('bytes-in', b'0')) or 0) + int(prev.get('bytes_in', 0) if prev.get('state') == 'up' else 0),
                    'bytes_out': int(text(child.get('bytes-out', b'0')) or 0) + int(prev.get('bytes_out', 0) if prev.get('state') == 'up' else 0),
                    'packets_in': int(text(child.get('packets-in', b'0')) or 0),
                    'packets_out': int(text(child.get('packets-out', b'0')) or 0),
                    'installed': int(text(child.get('install-time', b'0')) or 0),
                    'rekey': int(text(child.get('rekey-time', b'0')) or 0),
                    'local_ts': text(child.get('local-ts', [])),
                    'remote_ts': text(child.get('remote-ts', [])),
                    'proposal': proposal(child, ('encr-alg', 'integ-alg', 'dh-group')),
                    'pq': additional_ke(child),
                }
    return {'running': True, 'tunnels': tunnels}


def up(name, child):
    s = session()
    if s is None:
        return {'result': 'failed', 'message': 'IPsec is not running'}
    conns = our_conns(s)
    if name not in conns:
        return {'result': 'failed', 'message': 'unknown tunnel'}
    children = [child] if child else conns[name]
    errors = []
    for c in children:
        if c not in conns[name]:
            errors.append('%s: unknown selector' % c)
            continue
        try:
            for _ in s.initiate({'ike': name, 'child': c, 'timeout': 15000, 'init-limits': False}):
                pass
        except Exception as e:
            errors.append('%s: %s' % (c, text(str(e))))
    return {'result': 'ok' if not errors else 'failed', 'message': '; '.join(errors)}


def down(name, child):
    s = session()
    if s is None:
        return {'result': 'ok'}
    try:
        if child:
            for _ in s.terminate({'ike': name, 'child': child, 'timeout': 5000, 'force': True}):
                pass
        else:
            for _ in s.terminate({'ike': name, 'timeout': 5000, 'force': True}):
                pass
    except Exception as e:
        msg = text(str(e))
        if 'no matching' not in msg.lower():
            return {'result': 'failed', 'message': msg}
    return {'result': 'ok'}


if __name__ == '__main__':
    args = sys.argv[1:]
    cmd = args[0] if args else 'status'
    if cmd == 'status':
        print(json.dumps(status()))
    elif cmd in ('up', 'down') and len(args) >= 2 and NAME.match(args[1]):
        child = args[2] if len(args) > 2 and args[2] not in ('', '-') else None
        if child is not None and not NAME.match(child):
            print(json.dumps({'result': 'failed', 'message': 'invalid selector'}))
            sys.exit(0)
        print(json.dumps(up(args[1], child) if cmd == 'up' else down(args[1], child)))
    else:
        print(json.dumps({'result': 'failed', 'message': 'usage'}))
