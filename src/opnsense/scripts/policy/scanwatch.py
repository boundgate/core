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

    Scan protection (Policy & Objects > Local-In Policy, Settings): blocks sources that scan the firewall.

    Like the login lockout (lockout.py), a log watcher, no packet code of its own: it follows the filter log
    (filterlog, the same lines Log & Report reads) and counts, per source address, the distinct destination
    ports of its blocked inbound connection attempts on the protected interfaces (TCP: SYN without ACK, UDP: any
    datagram), separately per protocol (the reference firewall's DoS anomalies tcp_port_scan / udp_scan). A source
    reaching the threshold within the detection window is added to the pf table <pol_scan_block>, which a quick
    block rule at the head of the ruleset (anchor ospolicy_scan, \\OPNsense\\Policy\\ScanProtection) drops on the
    protected interfaces, to this firewall and through it, until the block duration ends.

    Never blocked: private / special ranges, the networks and addresses of the firewall's interfaces, the "Never lock
    out" list (System > Settings, Login lockout) and the exceptions of the setting (literal networks and address
    objects, i.e. pf tables).

    Settings: SETTINGS_FILE, written by ScanProtection::write() when the firewall rules are loaded (so the daemon
    follows the Local-In apply and its rollback timer). State (blocked sources, details, expiry): STATE_FILE.
    Every block is written to the system log and as a json line to EVENT_LOG (Log & Report collects it as a security
    event, category "portscan").

    usage: scanwatch.py run | list [CLIENT] | unblock ADDR[,ADDR..] [USER] | unblock_all [USER] | check ADDR
           | simulate LOGFILE [TCP UDP WINDOW]
"""
import collections
import fcntl
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import syslog
import time

sys.path.insert(0, '/usr/local/opnsense/scripts/policylog')
from lib import common, sources       # noqa: E402

TABLE = 'pol_scan_block'
ANCHOR = 'ospolicy_scan'
PFCTL = '/sbin/pfctl'
SETTINGS_FILE = '/var/db/ospolicy/scan.json'
STATE_FILE = '/var/db/ospolicy/scan-blocks.json'
EVENT_DIR = '/var/log/ospolicy_scan'
EVENT_LOG = EVENT_DIR + '/blocks.json'
EVENT_LOG_MAX = 1048576
MAX_SOURCES = 200000
NEVER_BLOCKED = [ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4', '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8')]
DEFAULTS = {'enabled': False, 'devices': {}, 'tcp': 20, 'udp': 20, 'window': 60, 'duration': 3600,
            'never': [], 'exceptions': []}
PROTO_NAMES = {'6': 'tcp', '17': 'udp'}
# UDP not counted: traceroute probes (monitoring of the uplink provider) and late answers of services the firewall or
# its clients use (DNS, NTP, QUIC, STUN), which arrive at changing ports once their state is gone
UDP_TRACEROUTE = range(33434, 33535)
UDP_ANSWER_PORTS = {'53', '123', '443', '3478'}


def log(message, priority=syslog.LOG_NOTICE):
    syslog.openlog('scanwatch', syslog.LOG_PID, syslog.LOG_DAEMON)
    syslog.syslog(priority, message)


def read_settings():
    try:
        with open(SETTINGS_FILE) as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        data = {}
    result = dict(DEFAULTS)
    if isinstance(data, dict):
        result.update({k: v for k, v in data.items() if k in DEFAULTS})
    return result


def _network(text):
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None


def own_networks():
    """ :return: networks and addresses of every interface of the firewall (ifconfig) """
    result = []
    out = subprocess.run(['/sbin/ifconfig', '-a'], capture_output=True, text=True).stdout
    for line in out.splitlines():
        match = re.match(r'^\s+inet (\S+) netmask (0x[0-9a-f]+)', line)
        if match:
            net = _network('%s/%d' % (match.group(1), bin(int(match.group(2), 16)).count('1')))
        else:
            match = re.match(r'^\s+inet6 ([0-9a-fA-F:]+)(?:%\S+)? prefixlen (\d+)', line)
            net = _network('%s/%s' % (match.group(1), match.group(2))) if match else None
        if net is not None:
            result.append(net)
    return result


class Exemptions:
    """ never-blocked check, results cached for a few minutes (pf table lookups) """
    TTL = 300

    def __init__(self):
        self.cache = {}
        self.networks = []
        self.loaded = 0
        self.settings = None

    def refresh(self, settings, now):
        if self.settings is not settings or now - self.loaded > self.TTL:
            self.settings = settings
            self.networks = own_networks()
            self.cache = {}
            self.loaded = now

    def reason(self, ip):
        """ :return: why ip is never blocked ('' when it may be blocked) """
        key = str(ip)
        if key in self.cache:
            return self.cache[key]
        result = ''
        if any(ip.version == n.version and ip in n for n in NEVER_BLOCKED):
            result = 'private'
        elif any(ip.version == n.version and ip in n for n in self.networks):
            result = 'interface network'
        else:
            for kind, entries in (('never lock out', self.settings.get('never') or []),
                                  ('exception', self.settings.get('exceptions') or [])):
                for entry in entries:
                    net = _network(entry)
                    if net is not None:
                        if ip.version == net.version and ip in net:
                            result = '%s %s' % (kind, entry)
                    elif re.match(r'^[A-Za-z0-9_.-]{1,64}$', str(entry)):
                        # address object: its pf table holds the current content of any alias type
                        if subprocess.run([PFCTL, '-t', entry, '-T', 'test', key], capture_output=True).returncode == 0:
                            result = '%s %s' % (kind, entry)
                    if result:
                        break
                if result:
                    break
        if len(self.cache) > 50000:
            self.cache = {}
        self.cache[key] = result
        return result


class State:
    """ blocked sources, kept in STATE_FILE (locked while changed) """
    def __init__(self):
        self.handle = None
        self.data = {'blocked': {}, 'unblocked': {}}

    def __enter__(self):
        os.makedirs(os.path.dirname(STATE_FILE), mode=0o750, exist_ok=True)
        self.handle = open(STATE_FILE, 'a+')
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        self.handle.seek(0)
        try:
            data = json.loads(self.handle.read() or '{}')
        except ValueError:
            data = {}
        self.data = {'blocked': data.get('blocked') or {}, 'unblocked': data.get('unblocked') or {}}
        return self

    def __exit__(self, *args):
        now = time.time()
        self.data['unblocked'] = {k: v for k, v in self.data['unblocked'].items() if now - v < 86400}
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write(json.dumps(self.data))
        self.handle.flush()
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        self.handle.close()


def read_state():
    try:
        with open(STATE_FILE) as handle:
            data = json.loads(handle.read() or '{}')
    except (OSError, ValueError):
        data = {}
    return {'blocked': data.get('blocked') or {}, 'unblocked': data.get('unblocked') or {}}


def table_entries():
    out = subprocess.run([PFCTL, '-t', TABLE, '-T', 'show'], capture_output=True, text=True).stdout
    return {line.strip() for line in out.splitlines() if line.strip()}


def write_event(event):
    try:
        os.makedirs(EVENT_DIR, mode=0o750, exist_ok=True)
        if os.path.exists(EVENT_LOG) and os.path.getsize(EVENT_LOG) > EVENT_LOG_MAX:
            os.replace(EVENT_LOG, EVENT_LOG + '.0')
        with open(EVENT_LOG, 'a') as handle:
            handle.write(json.dumps(event) + '\n')
    except OSError as error:
        log('unable to write %s: %s' % (EVENT_LOG, error), syslog.LOG_WARNING)


def unblock(addresses, reason, user=''):
    current = table_entries()
    done = []
    with State() as state:
        for addr in addresses:
            details = state.data['blocked'].pop(addr, None)
            if addr not in current and details is None:
                continue
            subprocess.run([PFCTL, '-t', TABLE, '-T', 'delete', addr], capture_output=True)
            state.data['unblocked'][addr] = time.time()
            log('scan protection: unblocked %s (%s%s)' % (addr, reason, (' by %s' % user) if user else ''))
            done.append(addr)
    return done


def expire(now=None):
    """ end blocks whose duration is over, re-add active blocks missing in the table (reboot, flushed table) """
    now = now or time.time()
    state = read_state()
    expired = [a for a, d in state['blocked'].items() if d.get('until') and d['until'] <= now]
    done = unblock(expired, 'expired') if expired else []
    current = table_entries()
    missing = [a for a, d in read_state()['blocked'].items() if a not in current and (d.get('until') or 0) > now]
    if missing:
        subprocess.run([PFCTL, '-t', TABLE, '-T', 'add'] + missing, capture_output=True)
    return done


class Detector:
    """ distinct ports per (source, protocol) within the window """
    def __init__(self, settings):
        self.settings = settings
        self.seen = collections.OrderedDict()   # (src, proto) => {port: last time}

    def feed(self, stamp, src, proto, port):
        """ :return: (ports, threshold) when the source reached the threshold, else None """
        threshold = int(self.settings.get(PROTO_NAMES[proto]) or 0)
        if threshold <= 0:
            return None
        window = int(self.settings.get('window') or 60)
        key = (src, proto)
        ports = self.seen.pop(key, None) or {}
        ports[port] = stamp
        if len(ports) >= threshold:
            ports = {p: t for p, t in ports.items() if stamp - t <= window}
        self.seen[key] = ports
        if len(self.seen) > MAX_SOURCES:
            self.seen.popitem(last=False)
        if len(ports) >= threshold:
            del self.seen[key]
            return sorted(ports), threshold
        return None

    def prune(self, now):
        window = int(self.settings.get('window') or 60)
        for key in [k for k, v in self.seen.items() if now - max(v.values()) > window]:
            del self.seen[key]

    def forget(self, src):
        for key in [k for k in self.seen if k[0] == src]:
            del self.seen[key]


def candidate(record, devices):
    """ :return: (src, proto, port) of a blocked inbound connection attempt on a protected interface, or None """
    if record.get('action') != 'block' or record.get('dir') != 'in' or record.get('interface') not in devices:
        return None
    if record.get('anchorname') == ANCHOR:
        return None     # already blocked by scan protection
    proto = record.get('protonum')
    if proto not in PROTO_NAMES:
        return None
    if proto == '6':
        flags = record.get('tcpflags') or ''
        if 'S' not in flags or 'A' in flags:
            return None
    port = record.get('dstport') or ''
    src = common.norm_ip(record.get('src'))
    if not port.isdigit() or src is None:
        return None
    if proto == '17' and (int(port) in UDP_TRACEROUTE or record.get('srcport') in UDP_ANSWER_PORTS):
        return None
    return src, proto, int(port)


def block(src, proto, ports, threshold, settings, record, stamp):
    duration = int(settings.get('duration') or 3600)
    now = time.time()
    with State() as state:
        if src in state.data['blocked']:
            return False
        state.data['blocked'][src] = {
            'since': int(now), 'until': int(now + duration), 'proto': PROTO_NAMES[proto], 'ports': len(ports),
            'sample': ports[:20], 'threshold': threshold, 'window': int(settings.get('window') or 60),
            'interface': settings['devices'].get(record.get('interface'), record.get('interface')),
            'device': record.get('interface'), 'dst': common.norm_ip(record.get('dst')),
        }
    subprocess.run([PFCTL, '-t', TABLE, '-T', 'add', src], capture_output=True)
    # connections the source has open (e.g. through a port forward) end now, like the block of its new ones
    subprocess.run([PFCTL, '-k', src], capture_output=True)
    details = read_state()['blocked'].get(src, {})
    log('scan protection: blocked %s for %d s: %s scan, %d %s ports within %d s on %s' % (
        src, duration, PROTO_NAMES[proto].upper(), len(ports), PROTO_NAMES[proto].upper(),
        details.get('window', 0), details.get('interface')))
    write_event({'time': stamp, 'src': src, 'dst': details.get('dst'), 'proto': PROTO_NAMES[proto],
                 'ports': len(ports), 'sample': ports[:20], 'threshold': threshold, 'window': details.get('window'),
                 'duration': duration, 'interface': details.get('interface'), 'until': details.get('until')})
    return True


def run():
    stop = []
    signal.signal(signal.SIGTERM, lambda *args: stop.append(1))
    signal.signal(signal.SIGINT, lambda *args: stop.append(1))
    settings = read_settings()
    settings_mtime = None
    detector = Detector(settings)
    exemptions = Exemptions()
    follower = sources.FileFollower(sources.FILTER_LOG, {})
    next_expire = 0
    log('scan protection: watching the filter log')
    while not stop:
        now = time.time()
        try:
            mtime = os.path.getmtime(SETTINGS_FILE)
        except OSError:
            mtime = None
        if mtime != settings_mtime:
            settings_mtime = mtime
            settings = read_settings()
            detector = Detector(settings)
        if not settings['enabled']:
            # switched off: ScanProtection::load() stops the daemon, idle until then
            time.sleep(5)
            continue
        exemptions.refresh(settings, now)
        devices = settings.get('devices') or {}
        unblocked = read_state()['unblocked']
        for line in follower.lines():
            parsed = common.parse_syslog(line)
            if not parsed or not parsed[1].startswith('filterlog'):
                continue
            record = sources.parse_filterlog(parsed[2])
            hit = candidate(record, devices) if record else None
            if hit is None:
                continue
            src, proto, port = hit
            if parsed[0] <= unblocked.get(src, 0):
                continue
            result = detector.feed(parsed[0], src, proto, port)
            if result is None:
                continue
            reason = exemptions.reason(ipaddress.ip_address(src))
            if reason:
                log('scan protection: not blocking %s (%s): %s scan, %d ports' % (
                    src, reason, PROTO_NAMES[proto].upper(), len(result[0])))
                continue
            block(src, proto, result[0], result[1], settings, record, parsed[0])
            detector.forget(src)
        if now >= next_expire:
            next_expire = now + 10
            expire(now)
            detector.prune(now)
        time.sleep(1)


def rows(client=''):
    state = read_state()
    current = table_entries()
    now = int(time.time())
    result = []
    for addr in sorted(set(state['blocked']) | current):
        details = state['blocked'].get(addr) or {}
        result.append({
            'address': addr, 'since': details.get('since') or 0, 'until': details.get('until') or 0,
            'remaining': max(0, (details.get('until') or 0) - now) if details.get('until') else None,
            'proto': details.get('proto') or '', 'ports': details.get('ports') or 0,
            'sample': details.get('sample') or [], 'interface': details.get('interface') or '',
            'loaded': addr in current,
        })
    result.sort(key=lambda r: r['since'], reverse=True)
    settings = read_settings()
    check = None
    if client:
        try:
            exemptions = Exemptions()
            exemptions.refresh(settings, time.time())
            check = {'address': client, 'exempt': exemptions.reason(ipaddress.ip_address(client))}
        except ValueError:
            check = None
    running = subprocess.run(['/bin/pgrep', '-qf', 'scanwatch.py run'], capture_output=True).returncode == 0
    return {'status': 'ok', 'rows': result, 'enabled': bool(settings['enabled']), 'running': running,
            'client': check}


def simulate(path, tcp, udp, window):
    """ dry run over a filter log file: sources that would be blocked (nothing is changed) """
    settings = dict(DEFAULTS, tcp=tcp, udp=udp, window=window)
    try:
        current = json.load(open(SETTINGS_FILE))
        settings['devices'] = current.get('devices') or {}
        settings['never'] = current.get('never') or []
        settings['exceptions'] = current.get('exceptions') or []
    except (OSError, ValueError):
        pass
    if not settings['devices']:
        settings['devices'] = {d: d for d in os.environ.get('SCAN_DEVICES', '').split(',') if d}
    detector = Detector(settings)
    exemptions = Exemptions()
    exemptions.refresh(settings, time.time())
    hits = []
    seen = set()
    with open(path, errors='replace') as handle:
        for line in handle:
            parsed = common.parse_syslog(line.rstrip('\n'))
            if not parsed or not parsed[1].startswith('filterlog'):
                continue
            record = sources.parse_filterlog(parsed[2])
            hit = candidate(record, settings['devices']) if record else None
            if hit is None or hit[0] in seen:
                continue
            result = detector.feed(parsed[0], *hit)
            if result is not None:
                seen.add(hit[0])
                hits.append({'time': parsed[0], 'src': hit[0], 'proto': PROTO_NAMES[hit[1]], 'ports': len(result[0]),
                             'exempt': exemptions.reason(ipaddress.ip_address(hit[0]))})
    return {'status': 'ok', 'settings': {'tcp': tcp, 'udp': udp, 'window': window,
                                         'devices': sorted(settings['devices'])}, 'blocked': hits}


def main(argv):
    command = argv[1] if len(argv) > 1 else ''
    if command == 'run':
        run()
    elif command == 'list':
        print(json.dumps(rows(argv[2] if len(argv) > 2 else '')))
    elif command in ('unblock', 'unblock_all'):
        if command == 'unblock':
            addresses = [a.strip() for a in (argv[2] if len(argv) > 2 else '').split(',') if a.strip()]
            user = argv[3] if len(argv) > 3 else ''
        else:
            addresses = sorted(set(read_state()['blocked']) | table_entries())
            user = argv[2] if len(argv) > 2 else ''
        valid = [a for a in addresses if _network(a) is not None]
        user = re.sub(r'[^A-Za-z0-9@._-]', '', user)[:64]
        print(json.dumps({'status': 'ok', 'unblocked': unblock(valid, 'manual', user)}))
    elif command == 'expire':
        print(json.dumps({'status': 'ok', 'unblocked': expire()}))
    elif command == 'check':
        exemptions = Exemptions()
        exemptions.refresh(read_settings(), time.time())
        try:
            print(json.dumps({'status': 'ok', 'exempt': exemptions.reason(ipaddress.ip_address(argv[2]))}))
        except (IndexError, ValueError):
            print(json.dumps({'status': 'error', 'message': 'invalid address'}))
    elif command == 'simulate' and len(argv) > 2:
        args = [int(a) for a in argv[3:6] if a.isdigit()]
        tcp, udp, window = (args + [20, 20, 60][len(args):])[:3]
        print(json.dumps(simulate(argv[2], tcp, udp, window)))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: scanwatch.py run|list [CLIENT]|unblock ADDR[,ADDR] [USER]|'
                                                         'unblock_all [USER]|expire|check ADDR|simulate LOGFILE [TCP UDP WINDOW]'}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
