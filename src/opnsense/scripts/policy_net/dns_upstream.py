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

    Upstream DNS of Network > DNS ("Specify" servers) with several protocols enabled at once.

    Unbound forwards the root zone either in clear text or over TLS, never both in one forward-zone, and it can
    not forward over HTTPS at all. This script therefore picks the protocol in use and switches it at runtime:

      DNS    forward-addr <server>                     (UDP / TCP 53)
      TLS    forward-addr <server>@853#<hostname>      (forward-tls-upstream: yes)
      HTTPS  forward-addr 127.0.0.1@<proxy port>       a private dnscrypt-proxy instance holding DoH stamps

    Selection follows the reference firewall (server-select-method):
      failover   candidates per server in configuration order, per server DNS -> TLS -> HTTPS; the first one
                 answering is used alone (a single forward-addr)
      least_rtt  the protocol of the candidate with the lowest query round trip time, with every answering
                 server of that protocol (Unbound then prefers the fastest of them); a protocol in use is kept
                 until another one is clearly faster (hysteresis), or it stops answering

    Every candidate (server x enabled protocol) is probed with a ". SOA" query: timeout and retry come from the
    settings, the latency is the query time on an established connection (TLS handshakes are not counted).

    commands:
      render   write the Unbound include and the proxy configuration from settings + last state, start / stop
               the proxy (run by the Unbound start hook, before Unbound starts; no probes)
      check    probe, select, apply at runtime with unbound-control (cron every minute, configd)
      status   state as JSON
"""

import base64
import fcntl
import ipaddress
import json
import os
import random
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

SETTINGS_FILE = '/var/etc/ospolicy_dns_upstream.json'
STATE_FILE = '/var/db/ospolicy_dns_upstream.json'
LOCK_FILE = '/var/run/ospolicy_dns_upstream.lock'
INCLUDE_FILE = '/usr/local/etc/unbound.opnsense.d/ospolicy_upstream.conf'
PROXY_DIR = '/usr/local/etc/ospolicy'
PROXY_CONF = PROXY_DIR + '/doh-proxy.toml'
PROXY_PID = '/var/run/ospolicy_doh.pid'
PROXY_CHILD_PID = '/var/run/ospolicy_doh_child.pid'
PROXY_BIN = '/usr/local/sbin/dnscrypt-proxy'
PROXY_USER = '_dnscrypt-proxy'
CA_BUNDLE = '/usr/local/etc/ssl/cert.pem'
UNBOUND_CONF = '/var/unbound/unbound.conf'
DOH_PATH = '/dns-query'
PROTOCOLS = ['dns', 'dot', 'doh']          # failover order per server, as the reference firewall
PORTS = {'dns': 53, 'dot': 853, 'doh': 443}
HYSTERESIS = 0.7                           # least_rtt: switch protocol when the other one needs < 70% of the time
EVENTS = 30


def load_json(path, default):
    try:
        with open(path) as f:
            data = json.load(f)
            return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def write_atomic(path, content, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.dirname(path) == PROXY_DIR:
        os.chmod(PROXY_DIR, 0o755)  # the proxy runs unprivileged and reads its configuration there
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.ospolicy')
    with os.fdopen(fd, 'w') as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def settings():
    data = load_json(SETTINGS_FILE, {})
    data.setdefault('enabled', False)
    data.setdefault('servers', [])
    data.setdefault('protocols', ['dns'])
    data.setdefault('method', 'least_rtt')
    data.setdefault('timeout', 5)
    data.setdefault('retry', 2)
    data.setdefault('proxy_port', 53054)
    data['protocols'] = [p for p in PROTOCOLS if p in data['protocols']] or ['dns']
    return data


def settings_key(cfg):
    """identity of the settings a state belongs to"""
    return json.dumps([cfg['enabled'], cfg['servers'], cfg['protocols'], cfg['method']], sort_keys=True)


def candidates(cfg):
    """[(server, protocol)] in failover order: per server, its enabled protocols DNS -> TLS -> HTTPS"""
    if not cfg['enabled']:
        return []
    return [(s['addr'], p) for s in cfg['servers'] for p in cfg['protocols']]


def host_name(cfg, addr):
    for s in cfg['servers']:
        if s['addr'] == addr:
            return s.get('name') or ''
    return ''


# ---------------------------------------------------------------------------------------------------------------
# DoH stamps (sdns://), see https://dnscrypt.info/stamps-specifications
#   0x02 || props (uint64 LE: 1 DNSSEC, 2 no logs, 4 no filter) || LP(addr) || VLP(hashes) || LP(hostname)
#   || LP(path), LP(x) = one length byte + x, an empty hash set is a single 0x00, IPv6 addresses in brackets.
#   base64url without padding.
# ---------------------------------------------------------------------------------------------------------------

def doh_stamp(addr, hostname, path=DOH_PATH):
    def lp(value):
        raw = value.encode()
        if len(raw) > 255:
            raise ValueError('stamp field too long')
        return bytes([len(raw)]) + raw
    ip = ipaddress.ip_address(addr)
    addr_field = '[%s]' % ip.compressed if ip.version == 6 else ip.compressed
    host = hostname or addr_field
    raw = b'\x02' + struct.pack('<Q', 0) + lp(addr_field) + b'\x00' + lp(host) + lp(path)
    return 'sdns://' + base64.urlsafe_b64encode(raw).decode().rstrip('=')


# ---------------------------------------------------------------------------------------------------------------
# probes
# ---------------------------------------------------------------------------------------------------------------

def dns_query():
    qid = random.randint(0, 0xffff)
    # header: id, RD, one question; question: root name, SOA, IN
    return qid, struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + b'\x00' + struct.pack('>HH', 6, 1)


def check_answer(qid, data):
    if len(data) < 12:
        raise ValueError('short answer')
    rid, flags = struct.unpack('>HH', data[:4])
    if rid != qid or not flags & 0x8000:
        raise ValueError('unexpected answer')
    rcode = flags & 0x0f
    if rcode in (2, 5):
        raise ValueError('server answered %s' % ('SERVFAIL' if rcode == 2 else 'REFUSED'))


def family(addr):
    return socket.AF_INET6 if ':' in addr else socket.AF_INET


def tls_context(name):
    ctx = ssl.create_default_context(cafile=CA_BUNDLE if os.path.exists(CA_BUNDLE) else None)
    if not name:
        # no server name: encrypted but the certificate is not verified (Unbound without #name does the same)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_connect(addr, port, name, timeout, alpn=None):
    sock = socket.socket(family(addr), socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((addr, port))
        ctx = tls_context(name)
        if alpn:
            ctx.set_alpn_protocols(alpn)
        return ctx.wrap_socket(sock, server_hostname=name or None)
    except Exception:
        sock.close()
        raise


def recv_exact(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ValueError('connection closed')
        data += chunk
    return data


def probe_dns(addr, name, timeout, port=53):
    qid, query = dns_query()
    with socket.socket(family(addr), socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        start = time.monotonic()
        sock.sendto(query, (addr, port))
        while True:
            data, peer = sock.recvfrom(4096)
            if peer[0] == addr or ipaddress.ip_address(peer[0]) == ipaddress.ip_address(addr):
                break
        rtt = time.monotonic() - start
    check_answer(qid, data)
    return rtt


def probe_dot(addr, name, timeout):
    qid, query = dns_query()
    with tls_connect(addr, 853, name, timeout) as sock:
        start = time.monotonic()
        sock.sendall(struct.pack('>H', len(query)) + query)
        size = struct.unpack('>H', recv_exact(sock, 2))[0]
        data = recv_exact(sock, size)
        rtt = time.monotonic() - start
    check_answer(qid, data)
    return rtt


def probe_doh(addr, name, timeout):
    """
    HTTPS POST as RFC 8484 with curl (HTTP/2, several servers answer nothing else), connected to the address with
    the server name for SNI / certificate; the latency is first byte minus TLS handshake done
    """
    qid, query = dns_query()
    query = b'\x00\x00' + query[2:]  # RFC 8484: id 0
    qid = 0
    ip = ipaddress.ip_address(addr)
    bracket = '[%s]' % ip.compressed if ip.version == 6 else ip.compressed
    host = name or bracket
    cmd = ['/usr/local/bin/curl', '-s', '--http2', '--max-time', str(timeout), '--connect-timeout', str(timeout),
           '-o', '-', '-w', '\n%{http_code} %{time_appconnect} %{time_starttransfer}',
           '-H', 'Content-Type: application/dns-message', '-H', 'Accept: application/dns-message',
           '-A', 'ospolicy-dns-check', '--data-binary', '@-', '--cacert', CA_BUNDLE]
    if name:
        cmd += ['--connect-to', '%s:443:%s:443' % (name, bracket)]
    else:
        cmd += ['-k']
    cmd.append('https://%s%s' % (host, DOH_PATH))
    proc = subprocess.run(cmd, input=query, capture_output=True, timeout=timeout * 2 + 1)
    body, _, trailer = proc.stdout.rpartition(b'\n')
    if proc.returncode != 0:
        raise ValueError({6: 'name not resolved', 7: 'connection refused', 28: 'timeout', 35: 'TLS handshake failed',
                          51: 'certificate: hostname mismatch', 60: 'certificate: not trusted'}
                         .get(proc.returncode, 'curl error %d' % proc.returncode))
    code, appconnect, first = trailer.decode().split()
    if code != '200':
        raise ValueError('HTTP %s' % code)
    check_answer(qid, body)
    return max(0.0, float(first) - float(appconnect))


PROBES = {'dns': probe_dns, 'dot': probe_dot, 'doh': probe_doh}


def probe(cfg, addr, proto):
    """retry attempts of timeout seconds each; ok with the best query time"""
    name = host_name(cfg, addr)
    errors = []
    best = None
    for _ in range(max(1, int(cfg['retry']))):
        try:
            rtt = PROBES[proto](addr, name, float(cfg['timeout']))
            best = rtt if best is None else min(best, rtt)
            break
        except ssl.SSLCertVerificationError as e:
            errors.append('certificate: %s' % (e.verify_message or e.reason or e))
            break  # retrying does not fix a certificate
        except socket.timeout:
            errors.append('timeout')
        except Exception as e:
            errors.append(str(e) or e.__class__.__name__)
    return {'ok': best is not None, 'rtt': round(best * 1000, 1) if best is not None else None,
            'error': '' if best is not None else (errors[-1] if errors else 'failed')}


# ---------------------------------------------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------------------------------------------

def initial_active(cfg):
    """before any probe: failover -> first candidate, least_rtt -> first protocol with every server"""
    cands = candidates(cfg)
    if not cands:
        return None
    if cfg['method'] == 'failover':
        return {'proto': cands[0][1], 'servers': [cands[0][0]]}
    proto = cfg['protocols'][0]
    return {'proto': proto, 'servers': [a for a, p in cands if p == proto]}


def select(cfg, results, current):
    cands = candidates(cfg)
    ok = [(a, p) for a, p in cands if results.get('%s|%s' % (a, p), {}).get('ok')]
    if not ok:
        return current, 'no upstream server answered, kept the current selection'
    if cfg['method'] == 'failover':
        addr, proto = ok[0]
        return {'proto': proto, 'servers': [addr]}, 'first answering server / protocol in failover order'
    rtt = lambda c: results['%s|%s' % c]['rtt']
    best = min(ok, key=rtt)
    proto = best[1]
    if current and current.get('proto') != proto:
        mine = [c for c in ok if c[1] == current.get('proto')]
        if mine and min(rtt(c) for c in mine) * HYSTERESIS <= rtt(best):
            proto = current['proto']
    servers = [a for a, p in ok if p == proto]
    return {'proto': proto, 'servers': servers}, 'lowest round trip time'


# ---------------------------------------------------------------------------------------------------------------
# configuration output
# ---------------------------------------------------------------------------------------------------------------

def forward_addrs(cfg, active):
    if not active:
        return []
    if active['proto'] == 'doh':
        return ['127.0.0.1@%d' % int(cfg['proxy_port'])]
    if active['proto'] == 'dot':
        result = []
        for addr in active['servers']:
            name = host_name(cfg, addr)
            result.append('%s@853%s' % (addr, '#' + name if name else ''))
        return result
    return list(active['servers'])


def include_content(cfg, active):
    lines = ['# Generated by Boundgate (Network > DNS, upstream DNS servers), do not edit.']
    if cfg['enabled'] and active:
        lines += [
            '# protocol in use: %s, servers: %s' % (active['proto'], ' '.join(active['servers'])),
            'server:',
            '  do-not-query-localhost: no',
            '  tls-cert-bundle: "%s"' % CA_BUNDLE,
            'forward-zone:',
            '  name: "."',
        ]
        if active['proto'] == 'dot':
            lines.append('  forward-tls-upstream: yes')
        lines += ['  forward-addr: %s' % a for a in forward_addrs(cfg, active)]
    return '\n'.join(lines) + '\n'


def checkconf(content):
    """unbound-checkconf of the include alone (server: chroot off), None when valid"""
    with tempfile.TemporaryDirectory() as tmp:
        inc = os.path.join(tmp, 'upstream.conf')
        wrapper = os.path.join(tmp, 'unbound.conf')
        with open(inc, 'w') as f:
            f.write(content)
        with open(wrapper, 'w') as f:
            f.write('server:\n  chroot: ""\n  username: ""\n  directory: "%s"\ninclude: "%s"\n' % (tmp, inc))
        proc = subprocess.run(['/usr/local/sbin/unbound-checkconf', wrapper], capture_output=True, text=True)
        return None if proc.returncode == 0 else (proc.stdout + proc.stderr).strip()


def proxy_servers(cfg, active):
    """DoH servers the proxy uses: the selected ones while HTTPS is in use, otherwise all"""
    if 'doh' not in cfg['protocols'] or not cfg['enabled']:
        return []
    if active and active['proto'] == 'doh':
        return list(active['servers'])
    return [s['addr'] for s in cfg['servers']]


def proxy_content(cfg, servers):
    toml = lambda v: json.dumps(v)  # TOML basic strings / arrays of strings share the JSON syntax
    names = ['ospolicy-%d' % i for i in range(len(servers))]
    bootstrap = [s['addr'] for s in cfg['servers'] if ':' not in s['addr']][:1] or ['9.9.9.9']
    lines = [
        '# Generated by Boundgate (Network > DNS, upstream DNS over HTTPS), do not edit.',
        'listen_addresses = %s' % toml(['127.0.0.1:%d' % int(cfg['proxy_port'])]),
        'server_names = %s' % toml(names),
        'max_clients = 1000',
        'ipv4_servers = true',
        'ipv6_servers = true',
        'dnscrypt_servers = false',
        'doh_servers = true',
        'odoh_servers = false',
        'require_dnssec = false',
        'require_nolog = false',
        'require_nofilter = false',
        'http3 = false',
        'timeout = %d' % (int(cfg['timeout']) * 1000),
        'keepalive = 30',
        # failover: the one selected server; least_rtt: the fastest of the selected ones
        "lb_strategy = 'first'",
        'lb_estimator = true',
        'cache = false',
        'block_ipv6 = false',
        'use_syslog = true',
        'log_level = 2',
        'bootstrap_resolvers = %s' % toml(['%s:53' % bootstrap[0]]),
        'ignore_system_dns = true',
        'netprobe_timeout = 0',
        '',
        '[static]',
    ]
    for name, addr in zip(names, servers):
        lines += ["  [static.'%s']" % name, '  stamp = %s' % toml(doh_stamp(addr, host_name(cfg, addr)))]
    return '\n'.join(lines) + '\n'


def read_pid(path):
    try:
        with open(path) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def proxy_running():
    return read_pid(PROXY_PID) is not None


def proxy_stop():
    pid = read_pid(PROXY_PID)
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            if read_pid(PROXY_PID) is None:
                break
            time.sleep(0.1)
    for path in (PROXY_PID, PROXY_CHILD_PID):
        if read_pid(path) is None and os.path.exists(path):
            os.unlink(path)


def proxy_start():
    """daemon(8) supervises the proxy (-r restarts it), it runs unprivileged on a loopback port"""
    user = []
    try:
        import pwd
        pwd.getpwnam(PROXY_USER)
        user = ['-u', PROXY_USER]
    except KeyError:
        pass
    # -f and DEVNULL: the supervisor must not keep the caller's stdout / stderr open, or a caller reading our
    # output through a pipe (the boot script) waits forever for end of file
    subprocess.run(['/usr/sbin/daemon', '-f', '-r', '-S', '-T', 'ospolicy-doh', '-P', PROXY_PID, '-p', PROXY_CHILD_PID]
                   + user + [PROXY_BIN, '-config', PROXY_CONF],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return True


def proxy_listening(port):
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=0.5):
            return True
    except OSError:
        return False


def sync_proxy(cfg, active):
    """write the proxy configuration, (re)start or stop it; returns an error text or ''"""
    servers = proxy_servers(cfg, active)
    if not servers:
        proxy_stop()
        if os.path.exists(PROXY_CONF):
            os.unlink(PROXY_CONF)
        return ''
    if not os.path.exists(PROXY_BIN):
        return 'DNS over HTTPS needs the dnscrypt-proxy2 package'
    content = proxy_content(cfg, servers)
    old = None
    try:
        with open(PROXY_CONF) as f:
            old = f.read()
    except OSError:
        pass
    if old != content:
        write_atomic(PROXY_CONF, content, 0o644)
        proxy_stop()
    if not proxy_answers(cfg):
        # not running, or running but not answering (supervisor restarting a failing proxy)
        proxy_stop()
        proxy_start()
        if not proxy_answers(cfg):
            return 'the DNS over HTTPS proxy does not answer, see the system log (ospolicy-doh)'
    return ''


def proxy_answers(cfg):
    """the proxy accepts connections on its port (it listens once its configuration loaded)"""
    for _ in range(25):
        if proxy_listening(cfg['proxy_port']):
            return True
        time.sleep(0.2)
    return False


def unbound_control(*args):
    proc = subprocess.run(['/usr/local/sbin/unbound-control', '-c', UNBOUND_CONF] + list(args),
                          capture_output=True, text=True, timeout=15)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def unbound_pid():
    return read_pid('/var/run/unbound.pid')


def live_forward():
    """root forward addresses of the running Unbound (no ports / TLS flag in that listing), None when down"""
    rc, out = unbound_control('list_forwards')
    if rc != 0:
        return None
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == '.':
            return [p for p in parts[3:] if not p.startswith('+')]
    return []


def forward_sig(cfg, active):
    """what the root forward should be: 'tls|addr@port#name ...', '' for none"""
    if not cfg['enabled'] or not active:
        return ''
    return '%s|%s' % ('tls' if active['proto'] == 'dot' else 'plain', ' '.join(sorted(forward_addrs(cfg, active))))


def sig_addresses(sig):
    return sorted(a.split('#')[0].split('@')[0] for a in sig.partition('|')[2].split()) if sig else []


def apply_runtime(cfg, active, state):
    """
    Switch the forward of the running Unbound when it differs; returns (changed, error).
    list_forwards shows neither the port nor TLS, so the state remembers what was applied to which Unbound process;
    after a restart Unbound runs what the include held (state include_sig).
    """
    pid = unbound_pid()
    live = live_forward()
    if pid is None or live is None:
        return False, 'Unbound is not running'
    current = state.get('applied_sig') if state.get('applied_pid') == pid else state.get('include_sig', '')
    want = forward_sig(cfg, active)
    if current == want and sorted(live) == sig_addresses(want):
        state['applied_sig'], state['applied_pid'] = want, pid
        return False, ''
    if not want:
        rc, out = unbound_control('forward_remove', '.')
    else:
        rc, out = unbound_control(*(['forward_add'] + (['+t'] if want.startswith('tls|') else []) + ['.']
                                    + forward_addrs(cfg, active)))
    if rc != 0:
        return False, out
    state['applied_sig'], state['applied_pid'] = want, pid
    # failed lookups of the previous upstream are retried at once, cached answers stay
    unbound_control('flush_bogus')
    unbound_control('flush_infra', 'all')
    return True, ''


def write_include(cfg, active, state):
    content = include_content(cfg, active)
    error = checkconf(content) if cfg['enabled'] and active else None
    state['include_sig'] = forward_sig(cfg, active)
    if error:
        content = '# Boundgate: upstream configuration rejected by unbound-checkconf, using the root servers\n'
        state['include_sig'] = ''
    try:
        with open(INCLUDE_FILE) as f:
            if f.read() == content:
                return error
    except OSError:
        pass
    write_atomic(INCLUDE_FILE, content, 0o644)
    return error


# ---------------------------------------------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------------------------------------------

def load_state(cfg):
    state = load_json(STATE_FILE, {})
    if state.get('key') != settings_key(cfg):
        state = {'key': settings_key(cfg), 'results': {}, 'events': state.get('events', []), 'active': None}
    if not state.get('active') or not cfg['enabled']:
        state['active'] = initial_active(cfg)
    state.setdefault('events', [])
    state.setdefault('results', {})
    return state


def save_state(state):
    state['events'] = state['events'][-EVENTS:]
    write_atomic(STATE_FILE, json.dumps(state), 0o644)


def event(state, text):
    state['events'].append({'time': int(time.time()), 'text': text})


def cmd_render():
    cfg = settings()
    state = load_state(cfg)
    error = write_include(cfg, state['active'], state)
    proxy_error = sync_proxy(cfg, state['active'])
    state['error'] = error or proxy_error or ''
    state['rendered'] = int(time.time())
    save_state(state)
    print(json.dumps({'status': 'ok' if not state['error'] else 'error', 'error': state['error']}))


def cmd_check(force=False):
    cfg = settings()
    state = load_state(cfg)
    if not cfg['enabled']:
        sync_proxy(cfg, None)
        if not force and state.get('checked') and not state.get('results') and not state.get('error'):
            print(json.dumps({'status': 'disabled'}))
            return
        state['results'] = {}
        state['error'] = ''
        state['checked'] = int(time.time())
        save_state(state)
        print(json.dumps({'status': 'disabled'}))
        return

    cands = candidates(cfg)
    now = int(time.time())
    with ThreadPoolExecutor(max_workers=min(12, len(cands))) as pool:
        futures = {c: pool.submit(probe, cfg, c[0], c[1]) for c in cands}
    results = {}
    for (addr, proto), fut in futures.items():
        key = '%s|%s' % (addr, proto)
        res = fut.result()
        prev = state['results'].get(key, {})
        res['addr'] = addr
        res['proto'] = proto
        res['checked'] = now
        res['last_ok'] = now if res['ok'] else prev.get('last_ok')
        res['fails'] = 0 if res['ok'] else int(prev.get('fails', 0)) + 1
        res['total_fails'] = int(prev.get('total_fails', 0)) + (0 if res['ok'] else 1)
        res['checks'] = int(prev.get('checks', 0)) + 1
        results[key] = res
        if bool(prev.get('ok', True)) != res['ok'] or (not prev and not res['ok']):
            event(state, '%s over %s %s%s' % (addr, proto.upper(), 'answers' if res['ok'] else 'failed',
                                               '' if res['ok'] else ': ' + res['error']))
    if 'doh' in cfg['protocols']:
        # HTTPS goes through the local proxy: when it does not answer, HTTPS is not usable at all
        proxy_error = sync_proxy(cfg, state.get('active'))
        if proxy_error:
            for key, res in results.items():
                if res['proto'] == 'doh' and res['ok']:
                    res['ok'], res['rtt'], res['error'] = False, None, proxy_error
    state['results'] = results
    previous = state.get('active')
    active, reason = select(cfg, results, previous)
    if active != previous:
        event(state, 'now using %s via %s (%s)' % (' '.join(active['servers']), active['proto'].upper(), reason))
    state['active'] = active
    state['reason'] = reason
    state['checked'] = now

    errors = []
    error = write_include(cfg, active, state)
    if error:
        errors.append(error)
    proxy_error = sync_proxy(cfg, active)
    if proxy_error:
        errors.append(proxy_error)
    changed, rt_error = apply_runtime(cfg, active, state) if not error else (False, '')
    if rt_error:
        errors.append(rt_error)
    if changed:
        state['applied'] = now
    state['error'] = '; '.join(errors)
    save_state(state)
    print(json.dumps({'status': 'ok' if not errors else 'error', 'active': active, 'changed': changed,
                      'error': state['error']}))


def cmd_status():
    cfg = settings()
    state = load_json(STATE_FILE, {})
    if state.get('key') != settings_key(cfg):
        state = {'results': {}, 'events': state.get('events', []), 'active': initial_active(cfg), 'stale': True}
    live = live_forward()
    applied = state.get('applied_sig') if state.get('applied_pid') == unbound_pid() else state.get('include_sig')
    state['live'] = None if live is None else {'servers': live, 'tls': bool(applied and applied.startswith('tls|'))}
    state['enabled'] = cfg['enabled']
    state['method'] = cfg['method']
    state['protocols'] = cfg['protocols']
    state['proxy'] = {
        'needed': bool(proxy_servers(cfg, state.get('active'))),
        'running': proxy_running(),
        'installed': os.path.exists(PROXY_BIN),
        'port': cfg['proxy_port'],
    }
    for key in ('key', 'applied_pid', 'applied_sig', 'include_sig'):
        state.pop(key, None)
    print(json.dumps(state))


if __name__ == '__main__':
    command = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if command == 'status':
        cmd_status()
        sys.exit(0)
    with open(LOCK_FILE, 'a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if command == 'check' and '--force' not in sys.argv else 0))
        except BlockingIOError:
            print(json.dumps({'status': 'busy'}))
            sys.exit(0)
        if command == 'render':
            cmd_render()
        elif command == 'check':
            cmd_check('--force' in sys.argv)
        elif command == 'stop':
            proxy_stop()
            print(json.dumps({'status': 'ok'}))
        elif command == 'restart':
            proxy_stop()
            cmd_render()
        elif command == 'stamp' and len(sys.argv) > 3:
            print(doh_stamp(sys.argv[2], sys.argv[3]))
        else:
            print('usage: %s render|check [--force]|status|stamp <addr> <hostname>' % sys.argv[0])
            sys.exit(1)
