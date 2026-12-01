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
    SD-WAN health prober: runs the performance SLAs (health checks) of every member, see
    boundgate/docs-internal/sdwan-design.md section 3.5.

    Per (check, member) a thread probes the check's servers from the member address every interval and keeps
    the last probe_count results: latency = mean RTT, jitter = mean |RTT(i) - RTT(i-1)|, packet loss = lost / sent.
    A member is dead for a check after failtime consecutive failures, alive again after recoverytime successes;
    SLA targets are evaluated every second on those window averages (window = interval x probe_count, 15 s by
    default); a changed SLA result has to hold for failtime (met -> missed) or recoverytime (missed -> met)
    consecutive evaluations before it counts. The member state of a family is
    dead when a check with "update routes" declares it dead.

    Output: /var/run/policy_sdwan.json (State.php documents the format) every second, history (10 s samples,
    7 days) in /var/db/policy_sdwan/history.sqlite, state changes to syslog (program policy_sdwan, system log,
    Log & Report events). Decision changes run "configctl policy_sdwan decide".
    Configuration: /var/run/policy_sdwan.conf.json (reconfigure.php), SIGHUP reloads it.
"""

import collections
import ipaddress
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import syslog
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probes  # noqa: E402

CONFIG_FILE = '/var/run/policy_sdwan.conf.json'
STATUS_FILE = '/var/run/policy_sdwan.json'
HISTORY_DIR = '/var/db/policy_sdwan'
HISTORY_DB = HISTORY_DIR + '/history.sqlite'
HISTORY_STEP = 10
HISTORY_KEEP = 7 * 86400
ADDRESS_REFRESH = 1
RESOLVE_REFRESH = 300
BANDWIDTH_STEP = 5
DECIDE_MIN_GAP = 2
DECIDE_PERIOD = 30
FAMILIES = {'inet': socket.AF_INET, 'inet6': socket.AF_INET6}
FAMILY_LABEL = {'inet': 'IPv4', 'inet6': 'IPv6'}
DEFAULT_PORTS = {'http': 80, 'https': 443, 'dns': 53}


def log(priority, message):
    syslog.syslog(priority, message)


def interface_addresses(device):
    """ :return: {'inet': primary IPv4 or None, 'inet6': first usable global IPv6 or None,
                    'up': interface UP, 'carrier': link (False: no carrier, None: no media status)} """
    result = {'inet': None, 'inet6': None, 'up': False, 'carrier': None, 'inet_net': None, 'inet6_net': None}
    try:
        out = subprocess.run(['/sbin/ifconfig', device], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return result
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if line.startswith(device + ':') and 'flags=' in line:
            result['up'] = '<UP' in line or ',UP,' in line or ',UP>' in line
        elif parts[0] == 'status:':
            result['carrier'] = parts[1] == 'active'
        if parts[0] == 'inet' and result['inet'] is None:
            result['inet'] = parts[1]
            if 'netmask' in parts:
                try:
                    mask = int(parts[parts.index('netmask') + 1], 16)
                    result['inet_net'] = str(ipaddress.ip_interface('%s/%d' % (parts[1], bin(mask).count('1'))).network)
                except (ValueError, IndexError):
                    pass
        elif parts[0] == 'inet6' and result['inet6'] is None:
            addr = parts[1].split('%')[0]
            flags = set(parts[2:])
            if addr.lower().startswith('fe80') or flags & {'tentative', 'duplicated', 'detached', 'deprecated', 'anycast'}:
                continue
            result['inet6'] = addr
            if 'prefixlen' in parts:
                try:
                    result['inet6_net'] = str(ipaddress.ip_interface('%s/%s' % (addr, parts[parts.index('prefixlen') + 1])).network)
                except (ValueError, IndexError):
                    pass
    return result


class Pair:
    """ measurements of one member by one check """
    def __init__(self, check_id, check, member_id, member):
        self.check_id = check_id
        self.member_id = member_id
        self.configure(check, member)
        self.window = collections.deque(maxlen=self.probe_count)
        self.lock = threading.Lock()
        self.fails = 0
        self.successes = 0
        self.state = 'unknown'
        self.since = time.time()
        self.sent = 0
        self.error = ''
        self.server = ''
        self.sla = {}
        self.sla_pending = {}
        self.sla_logged = {}
        self.events = []

    def configure(self, check, member):
        self.check = check
        self.member = member
        self.probe_count = int(check['probe_count'])
        self.signature = json.dumps([check, member.get('device'), member.get('gateways', {}).get(check['family'])],
                                    sort_keys=True)

    def record(self, rtt, error, server):
        with self.lock:
            self.sent += 1
            self.window.append(rtt)
            self.server = server
            self.error = error
            previous = self.state
            if rtt is None:
                self.fails += 1
                self.successes = 0
                if self.state != 'dead' and self.fails >= int(self.check['failtime']):
                    self.state = 'dead'
            else:
                self.successes += 1
                self.fails = 0
                if self.state == 'unknown' or (self.state == 'dead' and self.successes >= int(self.check['recoverytime'])):
                    self.state = 'alive'
            if self.state != previous:
                self.since = time.time()
                self.events.append((previous, self.state))

    def stats(self):
        """ :return: latency, jitter (ms), loss (%), samples """
        with self.lock:
            samples = list(self.window)
        if not samples:
            return None, None, None, 0
        good = [s for s in samples if s is not None]
        loss = (len(samples) - len(good)) * 100.0 / len(samples)
        latency = sum(good) / len(good) if good else None
        jitter = None
        if len(good) > 1:
            jitter = sum(abs(good[i] - good[i - 1]) for i in range(1, len(good))) / (len(good) - 1)
        elif len(good) == 1:
            jitter = 0.0
        return latency, jitter, loss, len(samples)

    def take_events(self):
        with self.lock:
            events, self.events = self.events, []
            return events


class Prober(threading.Thread):
    """ probe loop of one pair """
    def __init__(self, daemon, pair):
        super().__init__(daemon=True, name='probe-%s-%s' % (pair.check_id[:8], pair.member_id[:8]))
        self.owner = daemon
        self.pair = pair
        self.stop_event = threading.Event()
        self.pinger = None
        self.next_server = 0

    def stop(self):
        self.stop_event.set()

    def _probe(self, family, source, target, name):
        check = self.pair.check
        timeout = int(check['timeout']) / 1000.0
        protocol = check['protocol']
        port = int(check.get('port') or DEFAULT_PORTS.get(protocol, 0) or 0)
        if protocol == 'ping':
            if self.pinger is None or self.pinger.source != source or self.pinger.fib != self.owner.fib(self.pair.member_id):
                if self.pinger is not None:
                    self.pinger.close()
                self.pinger = probes.Pinger(FAMILIES[family], source, self.owner.fib(self.pair.member_id))
            return self.pinger.probe(target, timeout)
        if protocol == 'tcp_connect':
            return probes.tcp_connect(FAMILIES[family], source, target, port, timeout, self.owner.fib(self.pair.member_id))
        if protocol in ('http', 'https'):
            host = '[%s]' % name if ':' in name else name
            return probes.http(FAMILIES[family], source, target, port, timeout, host,
                               check.get('http_path') or '/', check.get('http_match') or '', protocol == 'https',
                               self.owner.fib(self.pair.member_id))
        if protocol == 'dns':
            return probes.dns(FAMILIES[family], source, target, port, timeout, check.get('dns_domain') or 'www.example.com',
                              check.get('dns_match_ip') or '', self.owner.fib(self.pair.member_id))
        return None, 'unsupported protocol'

    def run(self):
        pair = self.pair
        family = pair.check['family']
        interval = max(0.02, int(pair.check['interval']) / 1000.0)
        servers = pair.check['servers']
        next_run = time.monotonic()
        while not self.stop_event.is_set():
            source = self.owner.address(pair.member['device'], family)
            if not source:
                pair.record(None, 'no %s address on %s' % (FAMILY_LABEL[family], pair.member['device']), '')
            else:
                rtt, error, used = None, 'no server address', ''
                # the server that answered last first, the other one when it does not
                for attempt in range(len(servers)):
                    name = servers[(self.next_server + attempt) % len(servers)]
                    targets = self.owner.resolve(name, family)
                    if not targets:
                        error = 'can not resolve %s' % name
                        continue
                    try:
                        rtt, error = self._probe(family, source, targets[0], name)
                    except OSError as exc:
                        rtt, error = None, str(exc)
                    used = name
                    if rtt is not None:
                        self.next_server = (self.next_server + attempt) % len(servers)
                        break
                pair.record(rtt, error, used)
            next_run += interval
            delay = next_run - time.monotonic()
            if delay < 0:
                # a slow probe (timeout) delays the schedule instead of bursting
                next_run = time.monotonic()
                delay = 0
            self.stop_event.wait(delay)
        if self.pinger is not None:
            self.pinger.close()


class Daemon:
    def __init__(self):
        self.config = {}
        self.pairs = {}
        self.probers = {}
        self.addresses = {}
        self.addresses_at = 0
        self.address_lock = threading.Lock()
        self.resolved = {}
        self.resolve_lock = threading.Lock()
        self.member_state = {}
        self.member_since = {}
        self.bandwidth = {}
        self.volume = {}
        self.defaults = {}
        self.fibs = {}
        self.fib_sig = {}
        self.counters = {}
        self.counters_at = 0
        self.reload = True
        self.running = True
        self.last_history = 0
        self.last_prune = 0
        self.last_decide = 0
        self.decide_wanted = True
        self.db = None
        self.started = time.time()

    # --- helpers shared with the probe threads ---------------------------------------------------------

    def address(self, device, family):
        with self.address_lock:
            return self.addresses.get(device, {}).get(family)

    def resolve(self, name, family):
        key = (name, family)
        now = time.time()
        with self.resolve_lock:
            entry = self.resolved.get(key)
            if entry is not None and now - entry[0] < RESOLVE_REFRESH and entry[1]:
                return entry[1]
        addresses = probes.resolve(name, FAMILIES[family])
        with self.resolve_lock:
            if addresses or entry is None:
                self.resolved[key] = (now, addresses)
            return addresses or (entry[1] if entry else [])

    # --- configuration -----------------------------------------------------------------------------------

    def load(self):
        try:
            with open(CONFIG_FILE) as handle:
                config = json.load(handle)
        except (OSError, ValueError) as exc:
            log(syslog.LOG_ERR, 'can not read %s: %s' % (CONFIG_FILE, exc))
            config = {}
        self.config = config
        wanted = {}
        members = config.get('members', {})
        for check_id, check in config.get('checks', {}).items():
            if not check.get('enabled', True) or not check.get('servers'):
                continue
            for member_id in check.get('members', []):
                member = members.get(member_id)
                if member is None or not member.get('enabled') or not member.get('device'):
                    continue
                if not (member.get('gateways') or {}).get(check['family']):
                    continue
                wanted[(check_id, member_id)] = (check, member)
        for key in list(self.probers):
            if key not in wanted:
                self.probers.pop(key).stop()
                self.pairs.pop(key, None)
        for key, (check, member) in wanted.items():
            pair = self.pairs.get(key)
            if pair is not None:
                new = Pair(key[0], check, key[1], member)
                if new.signature == pair.signature:
                    continue
                self.probers.pop(key).stop()
            self.pairs[key] = Pair(key[0], check, key[1], member)
        self.refresh_addresses(force=True)
        self.fib_sig = {}
        self.sync_fibs()
        for key, pair in self.pairs.items():
            if key not in self.probers:
                prober = Prober(self, pair)
                self.probers[key] = prober
                prober.start()
        log(syslog.LOG_NOTICE, 'configuration loaded: %d member(s), %d health check probe(s)' % (
            len(members), len(self.pairs)))
        self.decide_wanted = True

    def refresh_addresses(self, force=False):
        now = time.time()
        if not force and now - self.addresses_at < ADDRESS_REFRESH:
            return
        result = {}
        for member in self.config.get('members', {}).values():
            device = member.get('device')
            if device and device not in result:
                result[device] = interface_addresses(device)
        with self.address_lock:
            self.addresses = result
        self.addresses_at = now

    # --- evaluation --------------------------------------------------------------------------------------

    def member_label(self, member):
        return '%s (%s)' % (member.get('device', '?'), member.get('descr') or member.get('interface', '?'))

    @staticmethod
    def fmt(value, unit):
        return 'n/a' if value is None else '%.1f %s' % (value, unit)

    def evaluate(self):
        now = time.time()
        changed = False
        fail_period = int(self.config.get('sla_fail_log_period', 0) or 0)
        pass_period = int(self.config.get('sla_pass_log_period', 0) or 0)
        for (check_id, member_id), pair in self.pairs.items():
            check = pair.check
            latency, jitter, loss, samples = pair.stats()
            metrics = 'latency %s, jitter %s, packet loss %s' % (
                self.fmt(latency, 'ms'), self.fmt(jitter, 'ms'), self.fmt(loss, '%'))
            for previous, current in pair.take_events():
                changed = True
                if previous == 'unknown' and current == 'alive':
                    continue
                log(syslog.LOG_WARNING if current == 'dead' else syslog.LOG_NOTICE,
                    'health check %s: member %s %s is now %s (%s%s)' % (
                        check['name'], self.member_label(pair.member), FAMILY_LABEL[check['family']], current, metrics,
                        ', last error: %s' % pair.error if current == 'dead' and pair.error else ''))
            sla = {}
            for target_id, target in (check.get('targets') or {}).items():
                previous = pair.sla.get(target_id)
                ok = self.sla_ok(pair, target, latency, jitter, loss, samples, previous)
                if previous is None:
                    if samples < min(5, pair.probe_count):
                        continue
                    pair.sla[target_id] = ok
                    pair.sla_logged[target_id] = now
                    changed = True
                    continue
                # hysteresis: a new SLA state has to hold for failtime (met -> missed) or recoverytime (missed -> met)
                # consecutive evaluations (one per second, at least 3) before it counts
                if ok != previous:
                    pending = pair.sla_pending.get(target_id, 0) + 1
                    need = max(3, int(check['recoverytime'] if ok else check['failtime']))
                    if pending < need:
                        pair.sla_pending[target_id] = pending
                        continue
                pair.sla_pending[target_id] = 0
                period = pass_period if ok else fail_period
                last = pair.sla_logged.get(target_id, 0)
                if previous != ok:
                    changed = True
                    log(syslog.LOG_NOTICE if ok else syslog.LOG_WARNING,
                        'health check %s: member %s %s SLA target %s %s (%s)' % (
                            check['name'], self.member_label(pair.member), FAMILY_LABEL[check['family']], target_id,
                            'met' if ok else 'missed', metrics))
                    pair.sla_logged[target_id] = now
                elif period > 0 and now - last >= period:
                    log(syslog.LOG_INFO, 'health check %s: member %s %s SLA target %s %s (%s)' % (
                        check['name'], self.member_label(pair.member), FAMILY_LABEL[check['family']], target_id,
                        'met' if ok else 'missed', metrics))
                    pair.sla_logged[target_id] = now
                pair.sla[target_id] = ok
        # member state per family: dead when a route updating check says so
        states = {}
        for (check_id, member_id), pair in self.pairs.items():
            if not pair.check.get('update_routes', True):
                continue
            family = pair.check['family']
            current = states.setdefault(member_id, {}).get(family, 'unknown')
            if pair.state == 'dead' or current == 'dead':
                states[member_id][family] = 'dead'
            elif pair.state == 'alive':
                states[member_id][family] = 'alive'
        members = self.config.get('members', {})
        for member_id, member in members.items():
            for family in FAMILIES:
                state = states.get(member_id, {}).get(family, 'unknown')
                link, why = self.link_ok(member, family)
                if not link and (member.get('gateways') or {}).get(family):
                    # interface down / disabled / without address: dead at once, no waiting for probes
                    if self.member_state.get((member_id, family)) != 'dead':
                        log(syslog.LOG_WARNING, 'member %s %s is now dead (%s)' % (
                            self.member_label(member), FAMILY_LABEL[family], why))
                        self.member_state[(member_id, family)] = 'dead'
                        self.member_since[(member_id, family)] = now
                        changed = True
                    continue
                key = (member_id, family)
                previous = self.member_state.get(key)
                if previous != state:
                    self.member_state[key] = state
                    self.member_since[key] = now
                    changed = True
                    if previous in ('alive', 'dead') and state in ('alive', 'dead'):
                        log(syslog.LOG_WARNING if state == 'dead' else syslog.LOG_NOTICE,
                            'member %s %s is now %s' % (self.member_label(member), FAMILY_LABEL[family], state))
        if changed:
            self.decide_wanted = True

    @staticmethod
    def sla_ok(pair, target, latency, jitter, loss, samples, previous):
        """ SLA target met: alive and the window averages (last probe_count probes) within every threshold;
            the window itself smooths single slow probes, failtime / recoverytime add the hold time """
        if pair.state != 'alive' or latency is None or samples < min(5, pair.probe_count):
            return False
        if target.get('latency') is not None and latency > target['latency']:
            return False
        if target.get('jitter') is not None and (jitter or 0.0) > target['jitter']:
            return False
        if target.get('loss') is not None and (loss or 0.0) > target['loss']:
            return False
        return True

    def link_ok(self, member, family):
        """ :return: (usable, reason): interface up, link, address of the family """
        info = self.addresses.get(member.get('device', ''), {})
        if not info.get('up'):
            return False, 'interface down'
        if info.get('carrier') is False:
            return False, 'no carrier'
        if not info.get(family):
            return False, 'no %s address' % FAMILY_LABEL[family]
        return True, ''

    # --- per member routing tables: probes never use the main table ---------------------------------------

    def fib(self, member_id):
        return self.fibs.get(member_id, 0)

    def sync_fibs(self):
        """ FIB n per member: its connected networks and a default via its gateway, kept in sync with the
            interface addresses; net.fibs is raised when needed (never lowered) """
        members = self.config.get('members', {})
        wanted = {mid: i + 1 for i, mid in enumerate(sorted(members))}
        need = max(wanted.values(), default=0) + 1
        try:
            have = int(subprocess.run(['/sbin/sysctl', '-n', 'net.fibs'], capture_output=True, text=True, timeout=5).stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            have = 1
        if have < need:
            subprocess.run(['/sbin/sysctl', 'net.fibs=%d' % need], capture_output=True, timeout=5)
            log(syslog.LOG_NOTICE, 'routing tables raised to %d for the member probes' % need)
        for mid, member in members.items():
            fib = wanted[mid]
            info = self.addresses.get(member.get('device', ''), {})
            gws = member.get('gateways') or {}
            sig = json.dumps([fib, member.get('device'), info.get('inet_net'), info.get('inet6_net'),
                              (gws.get('inet') or {}).get('address'), (gws.get('inet6') or {}).get('address'),
                              info.get('up')], sort_keys=True)
            if self.fib_sig.get(mid) == sig:
                continue
            self.fib_sig[mid] = sig
            dev = member.get('device', '')
            for flag in ('-inet', '-inet6'):
                subprocess.run(['/sbin/route', '-q', 'flush', flag, '-fib', str(fib)], capture_output=True, timeout=10)
            for family, flag in (('inet', '-inet'), ('inet6', '-inet6')):
                net = info.get(family + '_net')
                gw = (gws.get(family) or {}).get('address')
                if not net or not gw or not info.get('up'):
                    continue
                if gw.lower().startswith('fe80'):
                    gw = '%s%%%s' % (gw, dev)
                subprocess.run(['/sbin/route', '-q', 'add', flag, '-fib', str(fib), '-net', net, '-interface', dev],
                               capture_output=True, timeout=10)
                subprocess.run(['/sbin/route', '-q', 'add', flag, '-fib', str(fib), 'default', gw],
                               capture_output=True, timeout=10)
        self.fibs = wanted

    def flush_fibs(self):
        for fib in self.fibs.values():
            for flag in ('-inet', '-inet6'):
                subprocess.run(['/sbin/route', '-q', 'flush', flag, '-fib', str(fib)], capture_output=True, timeout=10)

    def check_defaults(self):
        """ a missing default route of a family with a usable member: decide at once (DefaultRoute installs it) """
        for family, flag in (('inet', '-inet'), ('inet6', '-inet6')):
            try:
                rc = subprocess.run(['/sbin/route', '-n', 'get', flag, 'default'], capture_output=True,
                                    timeout=5).returncode
            except (OSError, subprocess.SubprocessError):
                continue
            present = rc == 0
            if not present and self.defaults.get(family, True):
                usable = any(self.link_ok(m, family)[0] and (m.get('gateways') or {}).get(family)
                             for m in self.config.get('members', {}).values() if m.get('enabled'))
                if usable:
                    log(syslog.LOG_WARNING, 'no %s default route, deciding' % FAMILY_LABEL[family])
                    self.decide_wanted = True
            self.defaults[family] = present

    def refresh_bandwidth(self):
        now = time.time()
        if now - self.counters_at < BANDWIDTH_STEP:
            return
        try:
            out = subprocess.run(['/usr/bin/netstat', '-i', '-b', '-n', '--libxo', 'json'],
                                 capture_output=True, text=True, timeout=10).stdout
            rows = json.loads(out).get('statistics', {}).get('interface', [])
        except (OSError, ValueError, subprocess.SubprocessError):
            return
        counters = {}
        for row in rows:
            if str(row.get('network', '')).startswith('<Link'):
                counters[row.get('name')] = (int(row.get('received-bytes', 0)), int(row.get('sent-bytes', 0)))
        if self.counters_at:
            elapsed = now - self.counters_at
            for device, (rx, tx) in counters.items():
                old = self.counters.get(device)
                if old is not None and elapsed > 0 and rx >= old[0] and tx >= old[1]:
                    self.bandwidth[device] = ((rx - old[0]) * 8 / elapsed, (tx - old[1]) * 8 / elapsed)
                    vol = self.volume.get(device, (0, 0))
                    self.volume[device] = (vol[0] + rx - old[0], vol[1] + tx - old[1])
        self.counters = counters
        self.counters_at = now

    # --- output ------------------------------------------------------------------------------------------

    def status(self):
        now = time.time()
        result = {'updated': int(now), 'started': int(self.started), 'pid': os.getpid(), 'members': {}, 'checks': {}}
        for member_id, member in self.config.get('members', {}).items():
            device = member.get('device', '')
            rx, tx = self.bandwidth.get(device, (None, None))
            result['members'][member_id] = {
                'interface': member.get('interface'),
                'device': device,
                'addresses': dict(self.addresses.get(device, {})),
                'state': {f: self.member_state.get((member_id, f), 'unknown') for f in FAMILIES},
                'link': {f: self.link_ok(member, f)[0] for f in FAMILIES},
                'since': {f: int(self.member_since.get((member_id, f), self.started)) for f in FAMILIES},
                'rx_bps': None if rx is None else int(rx),
                'tx_bps': None if tx is None else int(tx),
                'rx_bytes': self.volume.get(device, (0, 0))[0],
                'tx_bytes': self.volume.get(device, (0, 0))[1],
            }
        for (check_id, member_id), pair in self.pairs.items():
            check = pair.check
            entry = result['checks'].setdefault(check_id, {
                'name': check['name'], 'family': check['family'], 'protocol': check['protocol'],
                'probe_count': pair.probe_count, 'interval': int(check['interval']), 'members': {}})
            latency, jitter, loss, samples = pair.stats()
            entry['members'][member_id] = {
                'state': pair.state,
                'since': int(pair.since),
                'latency': None if latency is None else round(latency, 3),
                'jitter': None if jitter is None else round(jitter, 3),
                'loss': None if loss is None else round(loss, 2),
                'samples': samples,
                'sent': pair.sent,
                'sla': {k: v for k, v in pair.sla.items()},
                'server': pair.server,
                'error': pair.error,
                'source': self.address(pair.member.get('device', ''), check['family']),
            }
        return result

    def write_status(self, data):
        tmp = STATUS_FILE + '.tmp'
        with open(tmp, 'w') as handle:
            json.dump(data, handle)
        os.chmod(tmp, 0o644)
        os.replace(tmp, STATUS_FILE)

    def open_db(self):
        os.makedirs(HISTORY_DIR, mode=0o750, exist_ok=True)
        db = sqlite3.connect(HISTORY_DB, timeout=10)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE IF NOT EXISTS samples (ts INTEGER, chk TEXT, member TEXT, latency REAL, '
                   'jitter REAL, loss REAL, state INTEGER)')
        db.execute('CREATE INDEX IF NOT EXISTS samples_chk_ts ON samples (chk, ts)')
        db.execute('CREATE TABLE IF NOT EXISTS bandwidth (ts INTEGER, member TEXT, rx REAL, tx REAL)')
        db.execute('CREATE INDEX IF NOT EXISTS bandwidth_ts ON bandwidth (ts)')
        db.commit()
        return db

    def write_history(self, data):
        now = int(time.time())
        if now - self.last_history < HISTORY_STEP:
            return
        self.last_history = now
        try:
            if self.db is None:
                self.db = self.open_db()
            rows = []
            for check_id, check in data['checks'].items():
                for member_id, m in check['members'].items():
                    if m['samples']:
                        state = {'alive': 1, 'dead': 0}.get(m['state'])
                        rows.append((now, check_id, member_id, m['latency'], m['jitter'], m['loss'], state))
            self.db.executemany('INSERT INTO samples VALUES (?, ?, ?, ?, ?, ?, ?)', rows)
            bw = [(now, mid, m['rx_bps'], m['tx_bps']) for mid, m in data['members'].items() if m['rx_bps'] is not None]
            self.db.executemany('INSERT INTO bandwidth VALUES (?, ?, ?, ?)', bw)
            if now - self.last_prune > 3600:
                self.last_prune = now
                self.db.execute('DELETE FROM samples WHERE ts < ?', (now - HISTORY_KEEP,))
                self.db.execute('DELETE FROM bandwidth WHERE ts < ?', (now - HISTORY_KEEP,))
            self.db.commit()
        except sqlite3.Error as exc:
            log(syslog.LOG_ERR, 'history: %s' % exc)
            self.db = None

    def decide(self):
        now = time.time()
        period = max(DECIDE_MIN_GAP, int(self.config.get('decide_period', DECIDE_PERIOD) or DECIDE_PERIOD))
        if not self.decide_wanted and now - self.last_decide < period:
            return
        if now - self.last_decide < DECIDE_MIN_GAP:
            return
        self.decide_wanted = False
        self.last_decide = now
        try:
            subprocess.Popen(['/usr/local/sbin/configctl', '-d', 'policy_sdwan', 'decide'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
        except OSError as exc:
            log(syslog.LOG_ERR, 'decide: %s' % exc)

    # --- main loop ---------------------------------------------------------------------------------------

    def cycle(self):
        if self.reload:
            self.reload = False
            self.load()
        self.refresh_addresses()
        self.evaluate()
        self.write_status_safe()
        # decide right away on a member change (decide.php reads the status written above)
        if time.time() - self.started > 3 and self.decide_wanted:
            self.decide()
        self.check_defaults()
        self.sync_fibs()
        self.refresh_bandwidth()
        data = self.write_status_safe()
        self.write_history(data)
        # first decision after the first measurements, then on changes / periodically
        if time.time() - self.started > 3:
            self.decide()

    def write_status_safe(self):
        data = self.status()
        try:
            self.write_status(data)
        except OSError as exc:
            log(syslog.LOG_ERR, 'status: %s' % exc)
        return data

    def run(self):
        signal.signal(signal.SIGHUP, lambda *a: setattr(self, 'reload', True))
        signal.signal(signal.SIGTERM, lambda *a: setattr(self, 'running', False))
        signal.signal(signal.SIGINT, lambda *a: setattr(self, 'running', False))
        log(syslog.LOG_NOTICE, 'started')
        while self.running:
            try:
                self.cycle()
            except Exception:
                # never die (a restart loses the member states and delays a failover): log and go on
                for line in traceback.format_exc().splitlines():
                    log(syslog.LOG_ERR, 'error: %s' % line)
            time.sleep(1)
        for prober in self.probers.values():
            prober.stop()
        self.flush_fibs()
        try:
            os.unlink(STATUS_FILE)
        except OSError:
            pass
        log(syslog.LOG_NOTICE, 'stopped')


if __name__ == '__main__':
    syslog.openlog('policy_sdwan', syslog.LOG_PID, syslog.LOG_DAEMON)
    Daemon().run()
