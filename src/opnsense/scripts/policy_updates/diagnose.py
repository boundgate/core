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
    Why could this firewall not reach an update source (System > Updates, Firmware)? Read only.
      diagnose.py <host> [tables]
      diagnose.py --store <host> [tables]   same, the result goes into the GUI's cache (CACHE, key "<host>|<tables>")
                                            instead of stdout: the list pages start it in the background, so a
                                            slow resolver never holds a page request
    Resolves the host with the system resolver and returns per address: country, membership in the given pf tables
    (the Geo Blocking tables of the Local-In setting, comma separated, "-" for none), the interface the route to it
    leaves on and the most recent outgoing block of this firewall's own traffic to it in the filter log (rule label
    or anchor). The caller (\\OPNsense\\PolicyUpdates\\Diagnose) decides what it means.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_geo')
try:
    import geo
except Exception:  # noqa: BLE001 Geo Blocking not installed: countries / tables unknown
    geo = None

HOST_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$')
FILTER_LOG = '/var/log/filter/latest.log'
SCAN_BYTES = 4 * 1024 * 1024


def resolve(host):
    try:
        return [str(ipaddress.ip_address(host))], ''
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return [], str(exc)
    except Exception as exc:  # noqa: BLE001
        return [], str(exc)
    result = []
    for info in infos:
        addr = info[4][0].split('%')[0]
        if addr not in result:
            result.append(addr)
    # IPv4 first: the address an administrator recognises (both families are checked)
    result.sort(key=lambda x: ':' in x)
    return result[:8], ''


def route_interface(ip):
    family = '-inet6' if ':' in ip else '-inet'
    out = subprocess.run(['/sbin/route', '-n', 'get', family, ip], capture_output=True, text=True).stdout
    for line in out.split('\n'):
        parts = line.strip().split(':', 1)
        if len(parts) == 2 and parts[0] == 'interface':
            return parts[1].strip()
    return ''


def filter_blocks(ips):
    """ latest outgoing block per address in the filter log: anchor, rule number, rid, interface, time """
    found = {}
    try:
        size = os.path.getsize(FILTER_LOG)
        with open(FILTER_LOG, 'rb') as f_in:
            f_in.seek(max(0, size - SCAN_BYTES))
            data = f_in.read().decode('utf-8', 'replace')
    except OSError:
        return found
    for line in data.split('\n'):
        if ',block,out,' not in line:
            continue
        csv = line.rsplit('] ', 1)[-1].split(',')
        if len(csv) < 20 or csv[6] != 'block' or csv[7] != 'out':
            continue
        # ipv4: ... 18 src, 19 dst; ipv6: 15 src, 16 dst
        dst = csv[19] if csv[8] == '4' else (csv[16] if csv[8] == '6' and len(csv) > 16 else '')
        if dst in ips:
            stamp = line.split(' ', 2)[1] if line.startswith('<') and ' ' in line else ''
            found[dst] = {'rule': csv[0], 'anchor': csv[2], 'rid': csv[3], 'interface': csv[4], 'time': stamp}
    return found


def rule_label(entry):
    """ label (or description) of the rule a filter log record names """
    anchor, rule = entry.get('anchor', ''), entry.get('rule', '')
    if not rule.isdigit() or not re.match(r'^[A-Za-z0-9_./*-]*$', anchor):
        return ''
    args = ['/sbin/pfctl', '-vvsr'] if anchor == '' else ['/sbin/pfctl', '-a', anchor, '-vvsr']
    out = subprocess.run(args, capture_output=True, text=True).stdout
    for line in out.split('\n'):
        if line.startswith('@%s ' % rule):
            match = re.search(r'label "([^"]*)"', line)
            return match.group(1) if match else line[len(rule) + 2:].strip()[:200]
    return ''


CACHE = '/var/db/ospolicy/updates/diagnose.json'


def store(key, result):
    """ merge one result into the GUI cache (\\OPNsense\\PolicyUpdates\\Diagnose::probe(), same format) """
    import fcntl
    import time
    with open(CACHE + '.lock', 'w') as lck:
        fcntl.flock(lck, fcntl.LOCK_EX)
        try:
            with open(CACHE) as fh:
                cache = json.load(fh)
        except (OSError, ValueError):
            cache = {}
        if not isinstance(cache, dict):
            cache = {}
        cache[key] = {'time': int(time.time()), 'data': result if result.get('status') == 'ok' else []}
        cache.pop(key + '#pending', None)
        tmp = CACHE + '.tmp'
        with open(tmp, 'w') as fh:
            json.dump(cache, fh)
        os.chmod(tmp, 0o640)
        os.replace(tmp, CACHE)


def main():
    args = sys.argv[1:]
    stored = bool(args) and args[0] == '--store'
    if stored:
        args = args[1:]
    host = args[0] if args else ''
    table_arg = args[1] if len(args) > 1 else ''
    tables = [x for x in table_arg.split(',') if x and x != '-'][:8]
    if not HOST_RE.match(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            print(json.dumps({'status': 'error', 'message': 'invalid host'}))
            return
    result = diagnose(host, tables)
    if stored and os.path.isdir(os.path.dirname(CACHE)):
        # the key the GUI uses: host | tables as passed ("-" for none is stored as "")
        store('%s|%s' % (host, '' if table_arg in ('', '-') else table_arg), result)
    print(json.dumps(result))


def diagnose(host, tables):
    ips, error = resolve(host)
    blocks = filter_blocks(set(ips)) if ips else {}
    addresses = []
    for ip in ips:
        entry = {'ip': ip, 'global': ipaddress.ip_address(ip).is_global, 'country': '', 'country_name': '', 'tables': {},
                 'interface': route_interface(ip), 'block': blocks.get(ip)}
        if geo is not None:
            data = geo.check(ip, tables)
            entry['country'] = data.get('country', '')
            entry['country_name'] = data.get('country_name', '')
            entry['tables'] = data.get('tables', {})
        if entry['block']:
            entry['block']['label'] = rule_label(entry['block'])
        addresses.append(entry)
    return {'status': 'ok', 'host': host, 'resolve_error': error, 'addresses': addresses}


if __name__ == '__main__':
    main()
