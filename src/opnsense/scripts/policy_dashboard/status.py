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
    Data of the Dashboard > Status widgets (read only, cheap, called at most every 10 s per browser):
      status.py resources   CPU (average since the previous call), memory, swap, disk, firewall states
      status.py sysinfo     host name, model / virtual machine, serial, versions, time zone, boot time
      status.py admins      live GUI sessions of existing administrators (session store + login source from the
                            audit log) and SSH sessions of existing users
      status.py security    security events of the last 24 hours per engine and action (Log & Report database)
      status.py wanip [force]
                            public address of every WAN link (SD-WAN members and interfaces with a gateway), IPv4
                            and IPv6, as seen from the internet, with country / AS from the local IP database

    WAN address detection: one DNS "whoami" query per link and address family, sent from the link's own address
    through its own routing table (the SD-WAN member FIB, as the health checks do; FIB 0 for other WANs):
    TXT whoami.cloudflare (class CHAOS) to 1.1.1.1 / 2606:4700:4700::1111, falling back to A / AAAA
    myip.opendns.com at 208.67.222.222 / 2620:119:35::35. No HTTP, nothing else leaves the firewall. Results are
    cached for 10 minutes, or until a link's addresses or state change. When the answer differs from the
    interface address the link is behind NAT; without an answer the interface address is shown.
"""
import glob
import ipaddress
import json
import os
import re
import random
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

CONFIG = '/conf/config.xml'
CPU_STATE = '/tmp/policy_dashboard_cptime.json'
SESSION_DIR = '/var/lib/php/sessions'
AUDIT_LOG = '/var/log/audit/latest.log'
LOG_DB = '/var/db/policylog/sessions.db'
SDWAN_CONF = '/var/run/policy_sdwan.conf.json'
WANIP_CACHE = '/tmp/policy_dashboard_wanip.json'
IPINFO = '/usr/local/opnsense/scripts/policy_report/ipinfo.py'
SO_SETFIB = 0x1014
WHOAMI = {
    socket.AF_INET: [('1.1.1.1', 'whoami.cloudflare', 16, 3), ('208.67.222.222', 'myip.opendns.com', 1, 1)],
    socket.AF_INET6: [('2606:4700:4700::1111', 'whoami.cloudflare', 16, 3), ('2620:119:35::35', 'myip.opendns.com', 28, 1)],
}


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def sysctl(*names):
    out = run('/sbin/sysctl', '-n', *names).splitlines()
    return out + [''] * (len(names) - len(out))


def to_int(value, default=0):
    try:
        return int(str(value).strip())
    except ValueError:
        return default


def config_root():
    try:
        return ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return None


def cpu_usage():
    """ busy percentage since the previous call (or over 0.5 s on the first call) """
    def sample():
        return [to_int(x) for x in sysctl('kern.cp_time')[0].split()]

    now = sample()
    prev = None
    try:
        with open(CPU_STATE) as fh:
            state = json.load(fh)
        if time.time() - state.get('time', 0) < 300:
            prev = state.get('ticks')
    except (OSError, ValueError):
        pass
    if not prev or len(prev) != len(now) or sum(now) <= sum(prev):
        prev = now
        time.sleep(0.5)
        now = sample()
    try:
        with open(CPU_STATE + '.tmp', 'w') as fh:
            json.dump({'time': time.time(), 'ticks': now}, fh)
        os.replace(CPU_STATE + '.tmp', CPU_STATE)
    except OSError:
        pass
    delta = [a - b for a, b in zip(now, prev)]
    total = sum(delta)
    if total <= 0 or len(delta) < 5:
        return 0.0
    # kern.cp_time: user nice sys intr idle
    return round(100.0 * (total - delta[4]) / total, 1)


def resources():
    page, active, wire, laundry, pages, physmem = sysctl(
        'vm.stats.vm.v_page_size', 'vm.stats.vm.v_active_count', 'vm.stats.vm.v_wire_count',
        'vm.stats.vm.v_laundry_count', 'vm.stats.vm.v_page_count', 'hw.physmem'
    )
    page = to_int(page, 4096)
    total = to_int(physmem) or to_int(pages) * page
    used = (to_int(active) + to_int(wire) + to_int(laundry)) * page
    # ZFS ARC is reclaimable cache, stock OPNsense does not count it as used either
    arc = to_int(sysctl('kstat.zfs.misc.arcstats.size')[0])
    used = max(0, used - arc)

    swap_total = swap_used = 0
    for line in run('/usr/sbin/swapinfo', '-k').splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[0] != 'Total':
            swap_total += to_int(parts[1]) * 1024
            swap_used += to_int(parts[2]) * 1024

    disks = []
    for line in run('/bin/df', '-k', '-t', 'ufs,zfs,msdosfs').splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6:
            disks.append({
                'mount': parts[5], 'device': parts[0],
                'size': to_int(parts[1]) * 1024, 'used': to_int(parts[2]) * 1024,
                'available': to_int(parts[3]) * 1024
            })

    states = limit = 0
    m = re.search(r'current entries\s+(\d+)', run('/sbin/pfctl', '-si'))
    if m:
        states = int(m.group(1))
    m = re.search(r'states\s+hard limit\s+(\d+)', run('/sbin/pfctl', '-sm'))
    if m:
        limit = int(m.group(1))

    return {
        'time': int(time.time()),
        'cpu': {'usage': cpu_usage(), 'load': [round(float(x), 2) for x in os.getloadavg()],
                'count': to_int(sysctl('hw.ncpu')[0], 1)},
        'memory': {'total': total, 'used': used, 'arc': arc},
        'swap': {'total': swap_total, 'used': swap_used},
        'disks': disks,
        'states': {'current': states, 'limit': limit},
    }


def display_version(version):
    """ <version>M for a Mature release (list kept by scripts/firmware/repos/Boundgate.sh), else the version """
    try:
        with open('/usr/local/opnsense/version/core.mature') as fh:
            mature = json.load(fh).get('mature') or []
    except (OSError, ValueError, AttributeError):
        mature = []
    return version + 'M' if version and re.split(r'[_,]', version)[0] in mature else version


def plugin_version():
    for path in ('/usr/local/opnsense/version/policy', '/usr/local/opnsense/version/os-policy'):
        try:
            with open(path) as fh:
                return json.load(fh).get('product_version', '')
        except (OSError, ValueError):
            continue
    out = run('/usr/sbin/pkg', 'query', '%v', 'os-policy').strip()
    return out or 'development'


def sysinfo():
    root = config_root()
    hostname = domain = timezone = ''
    if root is not None:
        hostname = root.findtext('system/hostname') or ''
        domain = root.findtext('system/domain') or ''
        timezone = root.findtext('system/timezone') or ''
    model, ncpu, guest, boottime = sysctl('hw.model', 'hw.ncpu', 'kern.vm_guest', 'kern.boottime')
    m = re.search(r'sec = (\d+)', boottime)
    boot = int(m.group(1)) if m else 0
    kenv = {}
    for name in ('smbios.system.maker', 'smbios.system.product', 'smbios.system.serial'):
        value = run('/bin/kenv', '-q', name).strip()
        # firmware placeholders mean "not set"
        if value and not re.match(r'^(none|not specified|default string|to be filled|0+|system serial number)$',
                                  value, re.IGNORECASE):
            kenv[name.split('.')[-1]] = value
    core = {}
    try:
        with open('/usr/local/opnsense/version/core') as fh:
            core = json.load(fh)
    except (OSError, ValueError):
        pass
    return {
        'hostname': hostname, 'domain': domain,
        'timezone': timezone or 'Etc/UTC', 'tzabbr': time.strftime('%Z'),
        'now': int(time.time()), 'boottime': boot,
        'cpu': model.strip(), 'cpus': to_int(ncpu, 1),
        'virtual': guest.strip() if guest.strip() not in ('', 'none') else '',
        'maker': kenv.get('maker', ''), 'product': kenv.get('product', ''), 'serial': kenv.get('serial', ''),
        'product_name': core.get('CORE_PRODUCT', ''),
        'upstream_version': core.get('CORE_UPSTREAM_VERSION', ''),
        'product_version': display_version(core.get('CORE_PKGVERSION', core.get('CORE_VERSION', ''))),
        'plugin_version': plugin_version(),
        'os_version': run('/usr/bin/uname', '-sr').strip(),
    }


def tail_lines(path, size=4194304):
    try:
        with open(path, 'rb') as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            fh.seek(max(0, end - size))
            return fh.read().decode('utf-8', 'replace').splitlines()
    except OSError:
        return []


def _usable(user, now):
    """ stock user enabled and not expired (as Auth\\Local at login) """
    if user is None or (user.findtext('disabled') or '0') not in ('', '0'):
        return False
    expires = (user.findtext('expires') or '').strip()
    if not expires:
        return True
    try:
        return now - 86400 <= time.mktime(time.strptime(expires, '%m/%d/%Y'))
    except ValueError:
        return True


def gui_accounts(root, now):
    """ names that may hold a GUI session: administrators (System > Administrators) with an enabled, unexpired
        stock user; wildcard members while their wildcard is usable; REST API / wildcard records never log in.
        Without administrator records (plugin not configured) every usable stock user. Firewall users are no
        stock users and never log in to the GUI. """
    users = {u.findtext('name'): u for u in root.findall('system/user')} if root is not None else {}
    admins = root.findall('OPNsense/PolicyAdmin/admins/admin') if root is not None else []
    if not admins:
        return {name for name, u in users.items() if _usable(u, now)}, set(users)
    by_uuid = {a.get('uuid'): a for a in admins}
    names = set()
    for admin in admins:
        name = admin.findtext('username') or ''
        if (admin.findtext('type') or 'local') in ('api', 'wildcard') or not _usable(users.get(name), now):
            continue
        via = admin.findtext('via') or ''
        if via:
            wild = by_uuid.get(via)
            if wild is None or wild.findtext('type') != 'wildcard' or not _usable(users.get(wild.findtext('username')), now):
                continue
        names.add(name)
    return names | {'root'}, set(users)


def admins():
    root = config_root()
    timeout = 240
    if root is not None:
        timeout = to_int(root.findtext('system/webgui/session_timeout') or 240, 240) or 240
    now = time.time()
    accounts, stock_users = gui_accounts(root, now)

    # login source per user, newest wins (the audit log keeps "Successful login for user 'x' from: ip")
    sources = {}
    login_re = re.compile(r"^(?:<\d+>\d+ )?(\S+) .*Successful login for user '([^']+)' from: (\S+)")
    for line in tail_lines(AUDIT_LOG):
        m = login_re.match(line)
        if m:
            sources[m.group(2)] = {'ip': m.group(3), 'time': m.group(1)}

    gui = {}
    for path in glob.glob(SESSION_DIR + '/sess_*'):
        try:
            if os.path.getsize(path) == 0 or now - os.path.getmtime(path) > timeout * 60:
                continue
            with open(path, 'rb') as fh:
                data = fh.read(65536)
        except OSError:
            continue
        # php serializer: key|s:<length>:"<value>"; (exact length, the key at the start or after a value)
        m = re.search(rb'(?:^|[;}])Username\|s:(\d+):"', data)
        if not m:
            continue
        end = m.end() + int(m.group(1))
        if data[end:end + 2] != b'";':
            continue
        name = data[m.end():end].decode('utf-8', 'replace')
        la = re.search(rb'(?:^|[;}])last_access\|i:(\d+);', data)
        last = int(la.group(1)) if la else int(os.path.getmtime(path))
        if now - last > timeout * 60:
            continue
        user = name
        if user not in accounts:
            continue
        entry = gui.setdefault(user, {'user': user, 'sessions': 0, 'last_access': 0})
        entry['sessions'] += 1
        entry['last_access'] = max(entry['last_access'], last)
    for user, entry in gui.items():
        src = sources.get(user)
        entry['source'] = src['ip'] if src else ''

    # SSH: "sshd-session: user@pts/0" (or user@notty) processes and their peer address
    peers = {}
    for line in run('/usr/bin/sockstat', '-46c', '-P', 'tcp').splitlines():
        parts = line.split()
        if len(parts) >= 7 and parts[1].startswith('sshd'):
            peers[parts[2]] = parts[6].rsplit(':', 1)[0].strip('[]')
    ssh = []
    for line in run('/bin/ps', '-axww', '-o', 'pid=', '-o', 'etimes=', '-o', 'command=').splitlines():
        m = re.match(r'\s*(\d+)\s+(\d+)\s+sshd-session: (\S+)@(\S+)', line)
        if m and m.group(3) in stock_users:
            ssh.append({'user': m.group(3), 'tty': m.group(4), 'since': int(now) - int(m.group(2)),
                        'source': peers.get(m.group(1), '')})

    return {
        'timeout': timeout,
        'gui': sorted(gui.values(), key=lambda x: -x['last_access']),
        'ssh': ssh,
    }


def security():
    now = time.time()
    result = {'from': int(now - 86400), 'to': int(now), 'engines': {}, 'total': 0, 'blocked': 0, 'available': False}
    if not os.path.exists(LOG_DB):
        return result
    try:
        conn = sqlite3.connect('file:%s?mode=ro' % LOG_DB, uri=True, timeout=5)
        rows = conn.execute(
            "SELECT category, COALESCE(action, ''), COUNT(*) FROM security WHERE time >= ? GROUP BY 1, 2",
            (now - 86400,)
        ).fetchall()
        conn.close()
    except sqlite3.Error:
        return result
    result['available'] = True
    for category, action, count in rows:
        engine = result['engines'].setdefault(category, {'count': 0, 'blocked': 0, 'actions': {}})
        engine['actions'][action or 'other'] = count
        engine['count'] += count
        result['total'] += count
        if action == 'block':
            engine['blocked'] += count
            result['blocked'] += count
    return result


def _dns_whoami(family, source, fib, server, name, qtype, qclass, timeout=2.0):
    """ :return: the address in the answer (TXT text or A / AAAA), '' when there is none """
    qid = random.randint(0, 0xffff)
    packet = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    for label in name.split('.'):
        packet += bytes([len(label)]) + label.encode('ascii')
    packet += b'\x00' + struct.pack('!HH', qtype, qclass)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        if fib:
            sock.setsockopt(socket.SOL_SOCKET, SO_SETFIB, fib)
        sock.bind((source, 0) if family == socket.AF_INET else (source, 0, 0, 0))
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53) if family == socket.AF_INET else (server, 53, 0, 0))
        deadline = time.monotonic() + timeout
        while True:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            data, _addr = sock.recvfrom(2048)
            if len(data) >= 12 and struct.unpack('!H', data[:2])[0] == qid:
                break
    except OSError:
        return ''
    finally:
        sock.close()
    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
        if flags & 0x0f:
            return ''
        pos = 12

        def skip(pos):
            while data[pos]:
                if data[pos] & 0xc0 == 0xc0:
                    return pos + 2
                pos += data[pos] + 1
            return pos + 1
        for _ in range(qd):
            pos = skip(pos) + 4
        for _ in range(an):
            pos = skip(pos)
            rtype, _cls, _ttl, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
            rdata = data[pos + 10:pos + 10 + rdlen]
            pos += 10 + rdlen
            if rtype == 16 and rdata:
                text = rdata[1:1 + rdata[0]].decode('ascii', 'replace').strip('"')
            elif rtype == 1 and rdlen == 4:
                text = socket.inet_ntop(socket.AF_INET, rdata)
            elif rtype == 28 and rdlen == 16:
                text = socket.inet_ntop(socket.AF_INET6, rdata)
            else:
                continue
            addr = ipaddress.ip_address(text)
            if (addr.version == 4) == (family == socket.AF_INET):
                return str(addr)
    except (ValueError, IndexError, struct.error):
        return ''
    return ''


def _interface_addresses(device):
    """ :return: (up, first global IPv4, first global IPv6) of the device """
    out = run('/sbin/ifconfig', device)
    up = bool(re.search(r'status: active', out)) or ('<UP' in out and 'status:' not in out)
    v4 = v6 = ''
    for line in out.splitlines():
        m = re.match(r'\s+inet (\S+)', line)
        if m and not v4:
            v4 = m.group(1)
        m = re.match(r'\s+inet6 (\S+)', line)
        if m and not v6 and not re.search(r'tentative|deprecated|detached|duplicated', line):
            try:
                addr = ipaddress.ip_address(m.group(1).split('%')[0])
            except ValueError:
                continue
            if addr.is_global or (addr.is_private and not addr.is_link_local and not addr.is_loopback):
                if not addr.is_link_local:
                    v6 = str(addr)
    return up, v4, v6


def _wan_links():
    """ SD-WAN members (with their probe FIB: n-th member in uuid order, see policy_sdwand.sync_fibs) and other
        interfaces that have a gateway configured """
    links = {}
    try:
        with open(SDWAN_CONF) as fh:
            members = json.load(fh).get('members', {})
        for i, mid in enumerate(sorted(members)):
            m = members[mid]
            if m.get('interface') and m.get('device'):
                links[m['interface']] = {'interface': m['interface'], 'device': m['device'], 'descr': m.get('descr', ''),
                                         'fib': i + 1, 'sdwan': True}
    except (OSError, ValueError):
        pass
    root = config_root()
    if root is not None:
        interfaces = root.find('interfaces')
        for node in (list(interfaces) if interfaces is not None else []):
            if node.tag in links or node.find('enable') is None:
                continue
            if (node.findtext('gateway') or node.findtext('gatewayv6') or
                    node.findtext('ipaddr') in ('dhcp', 'pppoe') or node.findtext('ipaddrv6') in ('dhcp6', 'slaac')):
                dev = node.findtext('if') or ''
                if dev:
                    links[node.tag] = {'interface': node.tag, 'device': dev, 'descr': node.findtext('descr') or node.tag.upper(),
                                       'fib': 0, 'sdwan': False}
    return links


def wanip(force=False):
    links = _wan_links()
    for link in links.values():
        link['up'], link['address4'], link['address6'] = _interface_addresses(link['device'])
    signature = json.dumps({k: [v['up'], v['address4'], v['address6'], v['fib']] for k, v in links.items()}, sort_keys=True)
    try:
        with open(WANIP_CACHE) as fh:
            cached = json.load(fh)
        if not force and cached.get('signature') == signature and time.time() - cached.get('time', 0) < 600:
            return cached['result']
    except (OSError, ValueError, KeyError):
        pass

    def detect(link, family, key):
        source = link['address4'] if family == socket.AF_INET else link['address6']
        link[key] = ''
        if not source or not link['up']:
            return
        for server, name, qtype, qclass in WHOAMI[family]:
            found = _dns_whoami(family, source, link['fib'], server, name, qtype, qclass)
            if found:
                link[key] = found
                return
    threads = []
    for link in links.values():
        for family, key in ((socket.AF_INET, 'public4'), (socket.AF_INET6, 'public6')):
            t = threading.Thread(target=detect, args=(link, family, key))
            t.start()
            threads.append(t)
    for t in threads:
        t.join(8)

    addresses = sorted({a for l in links.values() for a in (l.get('public4'), l.get('public6'), l['address4'], l['address6']) if a})
    geo = {}
    if addresses and os.path.exists(IPINFO):
        try:
            geo = json.loads(run(IPINFO, 'lookup', ','.join(addresses)) or '{}').get('results', {})
        except ValueError:
            geo = {}
    result = {'time': int(time.time()), 'links': []}
    for name in sorted(links, key=lambda k: (not links[k]['sdwan'], k)):
        link = links[name]
        entry = {k: link[k] for k in ('interface', 'device', 'descr', 'up', 'sdwan')}
        for fam in ('4', '6'):
            local = link['address' + fam]
            public = link.get('public' + fam, '')
            shown = public or local
            info = (geo.get(shown) or {}).get('geo') or {}
            entry['ipv' + fam] = {
                'address': shown, 'interface_address': local, 'detected': bool(public),
                'nat': bool(public and local and public != local),
                'country': info.get('country_code', ''), 'country_name': info.get('country', ''),
                'asn': info.get('asn', ''), 'as_name': info.get('as_name', '')
            } if shown else None
        result['links'].append(entry)
    try:
        with open(WANIP_CACHE + '.tmp', 'w') as fh:
            json.dump({'time': time.time(), 'signature': signature, 'result': result}, fh)
        os.replace(WANIP_CACHE + '.tmp', WANIP_CACHE)
    except OSError:
        pass
    return result


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'wanip':
        print(json.dumps(wanip(len(sys.argv) > 2 and sys.argv[2] == 'force')))
        sys.exit(0)
    actions = {'resources': resources, 'sysinfo': sysinfo, 'admins': admins, 'security': security}
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd not in actions:
        print(json.dumps({'status': 'error', 'message': 'unknown command'}))
        sys.exit(0)
    print(json.dumps(actions[cmd]()))
