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
    Network > Diagnostics > Sessions (configd "policy_diag sessions.*"): the pf state table as sessions.

      sessions.py list <limit>                       sessions (both pf states of a forwarded connection merged)
      sessions.py info                               pf status counters (pfctl -si)
      sessions.py kill <client> <ports> <ids>        end sessions by exact state id; refuses sessions between the
                                                     requesting client <client> and a firewall port in <ports>

    A forwarded connection has a state on the incoming and one on the outgoing interface; both carry the same
    original 5-tuple (the outgoing one also its translation). They are listed as one session with incoming /
    outgoing interface, translated source and the rule label (policy uuid / admit:<uuid> / Local-In label).
"""

import ipaddress
import re
import subprocess
import sys

sys.path.insert(0, '/usr/local/opnsense/scripts/filter')
from lib.states import query_states  # noqa: E402

import diaglib  # noqa: E402

MAX_LIST = 20000
MAX_KILL = 200
STATE_ID = re.compile(r'^[0-9a-f]{16}/[0-9a-f]{8}$')


def self_addresses():
    result = set()
    out = subprocess.run(['/sbin/ifconfig', '-a'], capture_output=True, text=True).stdout
    for match in re.finditer(r'^\s+inet6? ([0-9a-fA-F:.]+)(?:%\S+)? ', out, re.M):
        result.add(match.group(1).lower())
    return result


def interface_networks():
    """ [(network, device)] of the interface addresses, most specific first """
    result = []
    out = subprocess.run(['/sbin/ifconfig', '-a'], capture_output=True, text=True).stdout
    device = None
    for line in out.split('\n'):
        match = re.match(r'^([a-zA-Z0-9_.]+): flags=', line)
        if match:
            device = match.group(1)
            continue
        match = re.match(r'^\s+inet ([0-9.]+) netmask (0x[0-9a-f]+)', line)
        if match and device:
            bits = bin(int(match.group(2), 16)).count('1')
            result.append((ipaddress.ip_network('%s/%d' % (match.group(1), bits), strict=False), device))
            continue
        match = re.match(r'^\s+inet6 ([0-9a-fA-F:]+)(?:%\S+)? prefixlen (\d+)', line)
        if match and device and not match.group(1).lower().startswith('fe80'):
            result.append((ipaddress.ip_network('%s/%s' % (match.group(1), match.group(2)), strict=False), device))
    result.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return [item for item in result if not item[1].startswith('lo')]


def default_devices():
    result = {}
    for family, flag in (('ipv4', '-inet'), ('ipv6', '-inet6')):
        out = subprocess.run(['/sbin/route', '-n', 'get', flag, 'default'], capture_output=True, text=True).stdout
        match = re.search(r'interface: (\S+)', out)
        result[family] = match.group(1) if match else None
    return result


def device_of(address, networks):
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return None
    for net, device in networks:
        if addr.version == net.version and addr in net:
            return device
    return None


def sessions(limit):
    networks = interface_networks()
    defaults = default_devices()
    merged = {}
    order = []
    for st in query_states('', ''):
        src, sport = st.get('src_addr'), st.get('src_port')
        dst, dport = st.get('dst_addr'), st.get('dst_port')
        snat = dnat = None
        if st.get('nat_addr') and st.get('direction') == 'out':
            snat = (src, sport)
            src, sport = st.get('nat_addr'), st.get('nat_port') or sport
        elif st.get('nat_addr'):
            dnat = (dst, dport)
            dst, dport = st.get('nat_addr'), st.get('nat_port') or dport
        key = (st.get('proto'), src, sport, dst, dport)
        entry = merged.get(key)
        if entry is None:
            entry = {
                'proto': st.get('proto'), 'ipproto': st.get('ipproto'), 'src': src, 'sport': sport,
                'dst': dst, 'dport': dport, 'in_if': device_of(src, networks), 'out_if': None,
                'nat': None, 'nat_port': None, 'dnat': None, 'dnat_port': None, 'gateway': None,
                'state': st.get('state'), 'label': '', 'labels': [], 'ids': [], 'age': st.get('age'),
                'expires': st.get('expires'), 'bytes': [0, 0], 'pkts': [0, 0], 'rtable': None
            }
            entry['out_if'] = device_of(dst, networks)
            merged[key] = entry
            order.append(key)
        entry['ids'].append(st['id'])
        if snat:
            entry['nat'], entry['nat_port'] = snat
        if dnat:
            entry['dnat'], entry['dnat_port'] = dnat
        for opt in ('route-to', 'gateway', 'reply-to'):
            if st.get(opt):
                entry['gateway'] = st.get(opt)
                if '@' in st.get(opt) and opt == 'route-to':
                    entry['out_if'] = st.get(opt).split('@', 1)[1]
        if st.get('rtable') is not None:
            entry['rtable'] = st.get('rtable')
        label = st.get('label') or ''
        if label and label not in entry['labels']:
            entry['labels'].append(label)
            # the admission (incoming) label names the policy
            if not entry['label'] or label.startswith('admit:'):
                entry['label'] = label
        for field in ('bytes', 'pkts'):
            values = st.get(field)
            if isinstance(values, list) and len(values) == 2 and sum(values) > sum(entry[field]):
                entry[field] = values
        if st.get('age') and (entry['age'] is None or str(st.get('age')) > str(entry['age'])):
            entry['age'] = st.get('age')
    for entry in merged.values():
        if entry['out_if'] is None and entry['dnat'] is None:
            entry['out_if'] = defaults.get(entry['ipproto'])
        if entry['dnat'] and entry['out_if'] is None:
            entry['out_if'] = device_of(entry['dnat'], networks)
    rows = [merged[k] for k in order]
    total = len(rows)
    return {'status': 'ok', 'total': total, 'states': sum(len(r['ids']) for r in rows), 'rows': rows[:limit],
            'truncated': total > limit}


def info():
    out = subprocess.run(['/sbin/pfctl', '-si'], capture_output=True, text=True).stdout
    result = {}
    for line in out.split('\n'):
        match = re.match(r'^\s{2}(current entries|searches|inserts|removals)\s+(\d+)', line)
        if match:
            result[match.group(1).replace(' ', '_')] = int(match.group(2))
        match = re.match(r'^Status: (\w+) for (.*?)\s+Debug', line)
        if match:
            result['running'] = match.group(1) == 'Enabled'
            result['uptime'] = match.group(2).strip()
    limits = subprocess.run(['/sbin/pfctl', '-sm'], capture_output=True, text=True).stdout
    match = re.search(r'^states\s+hard limit\s+(\d+)', limits, re.M)
    result['limit'] = int(match.group(1)) if match else None
    return {'status': 'ok', 'info': result}


def kill(client, ports, ids):
    client = diaglib.ip_address(client)
    protected_ports = set()
    for item in diaglib.split_list(ports, 16):
        protected_ports.add(str(diaglib.int_in(item, 1, 65535)))
    wanted = []
    for item in diaglib.split_list(ids, MAX_KILL):
        if not STATE_ID.match(item):
            return {'status': 'error', 'message': 'invalid state id'}
        wanted.append(item)
    if not wanted:
        return {'status': 'error', 'message': 'nothing selected'}
    states = {st['id']: st for st in query_states('', '')}
    mine = self_addresses()
    killed = []
    refused = []
    missing = []
    for state_id in wanted:
        st = states.get(state_id)
        if st is None:
            missing.append(state_id)
            continue
        ends = [(st.get('src_addr'), st.get('src_port')), (st.get('dst_addr'), st.get('dst_port'))]
        own = False
        if client is not None:
            for (a_addr, a_port), (b_addr, b_port) in (ends, ends[::-1]):
                try:
                    is_client = ipaddress.ip_address(a_addr) == client
                except ValueError:
                    is_client = False
                if is_client and str(b_port) in protected_ports and str(b_addr).lower() in mine:
                    own = True
        if own:
            refused.append(state_id)
            continue
        rc = subprocess.run(['/sbin/pfctl', '-k', 'id', '-k', state_id], capture_output=True, text=True).returncode
        (killed if rc == 0 else missing).append(state_id)
    return {'status': 'ok', 'killed': killed, 'refused': refused, 'missing': missing}


def main(argv):
    action = argv[1] if len(argv) > 1 else ''
    try:
        if action == 'list':
            limit = diaglib.int_in(argv[2] if len(argv) > 2 else '', 1, MAX_LIST, 5000)
            return sessions(limit)
        if action == 'info':
            return info()
        if action == 'kill' and len(argv) == 5:
            return kill(argv[2], argv[3], argv[4])
    except ValueError as exc:
        return {'status': 'error', 'message': str(exc)}
    return {'status': 'error', 'message': 'usage'}


if __name__ == '__main__':
    diaglib.output(main(sys.argv))
