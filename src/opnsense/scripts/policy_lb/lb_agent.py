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
    Health agent of the virtual servers (Policy & Objects > Health Check, types PING and DNS, which
    HAProxy can not check itself). Every real server of the plan (HaproxySync::AGENT_PLAN) is probed
    at its interval; "retry" failed probes mark it down, "rise" good ones up again (hold down).
    HAProxy asks the state with an agent check (agent-check agent-addr 127.0.0.1 agent-port 7791
    agent-send "<key>\\n") and gets "up" or "down". State changes are logged (syslog, program
    policy_lb: events in Log & Report); the current state is kept in STATUS_FILE for the monitor.
    SIGHUP (or a changed plan file) reloads the plan.
"""

import json
import os
import random
import signal
import socket
import struct
import subprocess
import syslog
import threading
import time

PLAN_FILE = '/var/db/ospolicy/lb_agent.json'
STATUS_FILE = '/var/run/policy_lb_agent.json'
LISTEN = ('127.0.0.1', 7791)


class Prober:
    def __init__(self):
        self.lock = threading.Lock()
        self.plan = {}
        self.state = {}
        self.plan_mtime = None
        self.reload = threading.Event()

    def load(self):
        try:
            mtime = os.stat(PLAN_FILE).st_mtime
            with open(PLAN_FILE) as handle:
                plan = json.load(handle)
        except (OSError, ValueError):
            mtime, plan = None, {}
        with self.lock:
            self.plan_mtime = mtime
            self.plan = plan if isinstance(plan, dict) else {}
            for key in list(self.state):
                if key not in self.plan:
                    del self.state[key]
            now = time.time()
            for key, entry in self.plan.items():
                current = self.state.get(key)
                if current is None or current.get('ip') != entry.get('ip') or current.get('type') != entry.get('type'):
                    # new servers start up (like HAProxy's own checks) until the probes say otherwise
                    self.state[key] = {
                        'up': True, 'fail': 0, 'good': 0, 'ip': entry.get('ip'), 'type': entry.get('type'),
                        # spread the first probes over the interval
                        'next': now + random.uniform(0, min(2.0, float(entry.get('interval', 10)))),
                        'last': None, 'rtt': None, 'result': '', 'changed': now
                    }

    # ------------------------------------------------------------------ probes
    @staticmethod
    def ping(entry):
        ip = entry['ip']
        timeout = max(1, int(entry.get('timeout', 2)))
        cmd = ['/sbin/ping', '-6', '-c', '1', '-t', str(timeout), ip] if ':' in ip else \
            ['/sbin/ping', '-c', '1', '-t', str(timeout), ip]
        start = time.time()
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 2, text=True)
        except subprocess.TimeoutExpired:
            return False, None, 'timeout'
        if proc.returncode != 0:
            return False, None, 'no reply'
        rtt = None
        for line in proc.stdout.splitlines():
            if 'time=' in line:
                try:
                    rtt = float(line.split('time=')[1].split()[0])
                except (IndexError, ValueError):
                    pass
        return True, rtt if rtt is not None else (time.time() - start) * 1000, 'reply'

    @staticmethod
    def dns_query(domain, qtype):
        qid = random.randint(0, 0xffff)
        header = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0)
        qname = b''.join(bytes([len(p)]) + p.encode('idna') for p in domain.rstrip('.').split('.') if p) + b'\x00'
        return qid, header + qname + struct.pack('!HH', qtype, 1)

    @staticmethod
    def dns_answers(data, qid):
        """ :return: (rcode, [addresses]) """
        if len(data) < 12:
            raise ValueError('short reply')
        rid, flags, qd, an, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
        if rid != qid:
            raise ValueError('id mismatch')
        pos = 12

        def skip_name(p):
            while True:
                length = data[p]
                if length == 0:
                    return p + 1
                if length & 0xc0 == 0xc0:
                    return p + 2
                p += length + 1
        for _i in range(qd):
            pos = skip_name(pos) + 4
        addresses = []
        for _i in range(an):
            pos = skip_name(pos)
            rtype, _rclass, _ttl, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
            pos += 10
            rdata = data[pos:pos + rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:
                addresses.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28 and rdlen == 16:
                addresses.append(socket.inet_ntop(socket.AF_INET6, rdata))
        return flags & 0x000f, addresses

    def dns(self, entry):
        ip = entry['ip']
        timeout = max(1, int(entry.get('timeout', 2)))
        port = int(entry.get('port') or 53)
        match = (entry.get('match_ip') or '').lower()
        qtype = 28 if ':' in match else 1
        qid, query = self.dns_query(entry.get('domain') or 'www.example.com', qtype)
        family = socket.AF_INET6 if ':' in ip else socket.AF_INET
        start = time.time()
        try:
            if entry.get('dns_protocol') == 'tcp':
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    sock.connect((ip, port))
                    sock.sendall(struct.pack('!H', len(query)) + query)
                    length = struct.unpack('!H', sock.recv(2))[0]
                    data = b''
                    while len(data) < length:
                        chunk = sock.recv(length - len(data))
                        if not chunk:
                            break
                        data += chunk
            else:
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(timeout)
                    sock.sendto(query, (ip, port))
                    data = sock.recv(4096)
            rcode, addresses = self.dns_answers(data, qid)
        except socket.timeout:
            return False, None, 'timeout'
        except (OSError, ValueError, struct.error, IndexError) as exc:
            return False, None, str(exc) or 'error'
        rtt = (time.time() - start) * 1000
        if rcode != 0:
            return False, rtt, 'rcode %d' % rcode
        if match and match not in [a.lower() for a in addresses]:
            return False, rtt, 'answer does not contain %s' % match
        return True, rtt, 'answer'

    def probe(self, key, entry):
        if entry.get('type') == 'dns':
            ok, rtt, result = self.dns(entry)
        else:
            ok, rtt, result = self.ping(entry)
        with self.lock:
            state = self.state.get(key)
            if state is None:
                return
            state['last'] = time.time()
            state['rtt'] = round(rtt, 2) if rtt is not None else None
            state['result'] = result
            if ok:
                state['fail'] = 0
                state['good'] += 1
                if not state['up'] and state['good'] >= int(entry.get('rise', 1)):
                    state['up'] = True
                    state['changed'] = time.time()
                    self.log(entry, True, result)
            else:
                state['good'] = 0
                state['fail'] += 1
                if state['up'] and state['fail'] >= int(entry.get('retry', 3)):
                    state['up'] = False
                    state['changed'] = time.time()
                    self.log(entry, False, result)

    @staticmethod
    def log(entry, up, result):
        syslog.syslog(syslog.LOG_WARNING if not up else syslog.LOG_NOTICE,
                      'health check %s: real server %s of virtual server %s is now %s (%s)' % (
                          entry.get('type', '').upper(), entry.get('ip'), entry.get('vs', ''), 'up' if up else 'down', result))

    # ------------------------------------------------------------------ loops
    def scheduler(self):
        running = {}
        while True:
            if self.reload.is_set():
                self.reload.clear()
                self.load()
            try:
                if os.stat(PLAN_FILE).st_mtime != self.plan_mtime:
                    self.load()
            except OSError:
                if self.plan_mtime is not None:
                    self.load()
            now = time.time()
            with self.lock:
                due = [(k, dict(self.plan[k])) for k, s in self.state.items()
                       if s['next'] <= now and k in self.plan and not (k in running and running[k].is_alive())]
                for key, entry in due:
                    self.state[key]['next'] = now + max(1, int(entry.get('interval', 10)))
            for key, entry in due:
                thread = threading.Thread(target=self.probe, args=(key, entry), daemon=True)
                running[key] = thread
                thread.start()
            self.write_status()
            time.sleep(0.5)

    def write_status(self):
        with self.lock:
            data = {k: {kk: v for kk, v in s.items() if kk not in ('next',)} for k, s in self.state.items()}
        tmp = STATUS_FILE + '.tmp'
        try:
            with open(tmp, 'w') as handle:
                json.dump(data, handle)
            os.replace(tmp, STATUS_FILE)
        except OSError:
            pass

    def serve(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(LISTEN)
        server.listen(64)
        while True:
            conn, _addr = server.accept()
            threading.Thread(target=self.answer, args=(conn,), daemon=True).start()

    def answer(self, conn):
        with conn:
            conn.settimeout(2)
            try:
                key = conn.recv(256).decode('ascii', 'replace').strip()
            except OSError:
                return
            with self.lock:
                state = self.state.get(key)
                # unknown keys (plan being replaced) keep the server in service
                reply = 'up\n' if state is None or state['up'] else 'down\n'
            try:
                conn.sendall(reply.encode())
            except OSError:
                pass


def main():
    syslog.openlog('policy_lb', facility=syslog.LOG_DAEMON)
    prober = Prober()
    prober.load()
    signal.signal(signal.SIGHUP, lambda *_args: prober.reload.set())
    signal.signal(signal.SIGTERM, lambda *_args: os._exit(0))
    threading.Thread(target=prober.serve, daemon=True).start()
    prober.scheduler()


if __name__ == '__main__':
    main()
