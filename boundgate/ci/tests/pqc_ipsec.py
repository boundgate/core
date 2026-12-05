#!/usr/local/bin/python3
"""IKEv2 with the post-quantum additional key exchange (RFC 9370, ML-KEM) between two connections of the running
charon over loopback (127.0.0.1 <-> 127.0.0.2), run on the firewall by integration.py (check "pqc").

usage: pqc_ipsec.py PROPOSALS_A PROPOSALS_B [EXPECT]
  PROPOSALS_A  initiator proposals (comma separated, strongSwan syntax, e.g. from Algorithms::ikeProposals())
  PROPOSALS_B  responder proposals
  EXPECT       "pq" (established with an additional key exchange), "classical" (established without), "fail"

Only the test connections and their shared key are added and removed again (vici load-conn / unload-conn), the
product's connections stay untouched. Prints one JSON line: {ok, state, ake, detail}.
"""
import json
import socket
import subprocess
import sys
import time

import vici

A, B = 'bgpq-a', 'bgpq-b'
ALIAS = '127.0.0.2'


def text(value):
    return value.decode() if isinstance(value, bytes) else value


def conn(name, local, remote, lid, rid, proposals):
    return {name: {
        'version': '2', 'local_addrs': [local], 'remote_addrs': [remote], 'proposals': proposals.split(','),
        'fragmentation': 'yes', 'unique': 'never', 'keyingtries': '1', 'rekey_time': '0', 'dpd_delay': '0',
        'local-1': {'auth': 'psk', 'id': lid}, 'remote-1': {'auth': 'psk', 'id': rid},
    }}


def main():
    proposals_a, proposals_b = sys.argv[1], sys.argv[2]
    expect = sys.argv[3] if len(sys.argv) > 3 else 'pq'
    added_alias = subprocess.run(['ifconfig', 'lo0', 'inet', ALIAS + '/32', 'alias'], capture_output=True).returncode == 0
    time.sleep(1)
    s = vici.Session(sock=_socket())
    result = {'ok': False, 'state': '', 'ake': [], 'detail': ''}
    try:
        s.load_shared({'id': 'bgpq-psk', 'type': 'IKE', 'data': 'bgpq-' + str(time.time()), 'owners': [A, B]})
        s.load_conn(conn(A, '127.0.0.1', ALIAS, A, B, proposals_a))
        s.load_conn(conn(B, ALIAS, '127.0.0.1', B, A, proposals_b))
        try:
            for _ in s.initiate({'ike': A, 'timeout': 15000, 'init-limits': False}):
                pass
        except Exception as e:  # negotiation failure: reported below
            result['detail'] = text(str(e))
        for sas in s.list_sas({'ike': A}):
            for sa in sas.values():
                result['state'] = text(sa.get('state', b''))
                result['ake'] = [text(sa['ake%d' % i]) for i in range(1, 8) if sa.get('ake%d' % i)]
                result['detail'] = '-'.join(text(sa.get(k, b'')) for k in ('encr-alg', 'integ-alg', 'prf-alg', 'dh-group'))
        up = result['state'] == 'ESTABLISHED'
        result['ok'] = {'pq': up and bool(result['ake']), 'classical': up and not result['ake'], 'fail': not up}[expect]
    finally:
        for name in (A, B):
            try:
                for _ in s.terminate({'ike': name, 'timeout': 5000, 'force': True}):
                    pass
            except Exception:
                pass
            try:
                s.unload_conn({'name': name})
            except Exception:
                pass
        try:
            s.unload_shared({'id': 'bgpq-psk'})
        except Exception:
            pass
        if added_alias:
            subprocess.run(['ifconfig', 'lo0', 'inet', ALIAS, '-alias'], capture_output=True)
    print(json.dumps(result))
    return 0 if result['ok'] else 1


def _socket():
    sock = socket.socket(socket.AF_UNIX)
    sock.connect('/var/run/charon.vici')
    return sock


if __name__ == '__main__':
    sys.exit(main())
