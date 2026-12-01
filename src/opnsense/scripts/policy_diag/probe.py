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
    Network > Diagnostics: text output jobs (configd "policy_diag probe.*" / "policy_diag flow.*") and DNS lookups.

      probe.py start ping <target> <family> <source> <fib> <count> <size>
      probe.py start traceroute <target> <family> <source> <fib> <maxhops> <icmp>
      probe.py start pflog <hosts> <ports> <proto> <count> <seconds>       follow packets in the pf log (Debug Flow)
      probe.py read <id> <offset>                                           output from byte offset, state
      probe.py stop <id>
      probe.py dns <name> <type> <server> <family> <source> <fib>           synchronous lookup (drill)
      probe.py run <id>                                                     supervisor (internal)

    target: literal address or host name, family: '' | 4 | 6, source: '' | literal address, fib: '' | 0..63
    (per SD-WAN member routing table of the prober). Limits: wall time per tool, output size, MAX_RUNNING jobs,
    jobs are removed EXPIRE seconds after they ended.
"""

import glob
import os
import re
import signal
import subprocess
import sys
import time

import diaglib

ROOT = '/tmp/ospolicy_diag/jobs'
MAX_OUTPUT = 256 * 1024
MAX_RUNNING = 6
EXPIRE = 3600
READ_MAX = 64 * 1024
WALL = {'ping': 60, 'traceroute': 150, 'pflog': 300}
DNS_TYPES = ('A', 'AAAA', 'ANY', 'CAA', 'CNAME', 'DNSKEY', 'DS', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'HTTPS', 'SVCB')


def job_path(job_id, ext='json'):
    return os.path.join(ROOT, '%s.%s' % (job_id, ext))


def cleanup():
    jobs = {}
    for path in glob.glob(os.path.join(ROOT, '*.json')):
        job_id = os.path.basename(path)[:-5]
        job = diaglib.read_json(path)
        if not diaglib.valid_id(job_id) or job is None:
            continue
        if job.get('status') == 'running' and not diaglib.pid_alive(job.get('pid')) and time.time() - job.get('started', 0) > 10:
            job.update({'status': 'stopped', 'reason': job.get('reason') or 'error', 'ended': time.time()})
            diaglib.write_json(path, job)
        if job.get('status') != 'running' and time.time() - (job.get('ended') or job.get('started', 0)) > EXPIRE:
            for item in glob.glob(os.path.join(ROOT, job_id + '.*')):
                os.remove(item)
            continue
        jobs[job_id] = job
    return jobs


def target_arg(value):
    addr = diaglib.ip_address(value)
    if addr is not None:
        return str(addr), addr.version
    if diaglib.HOST_RE.match(value) and not value.startswith('-'):
        return value, None
    raise ValueError('invalid target')


def common(target, family, source, fib):
    target, version = target_arg(target)
    if family not in ('', '4', '6'):
        raise ValueError('invalid family')
    if version is not None:
        if family not in ('', str(version)):
            raise ValueError('target and IP version differ')
        family = str(version)
    src = None
    if source != '':
        src = diaglib.ip_address(source)
        if src is None:
            raise ValueError('invalid source')
        if family == '':
            family = str(src.version)
        elif str(src.version) != family:
            raise ValueError('source and IP version differ')
    prefix = []
    if fib != '':
        number = diaglib.int_in(fib, 0, 63)
        fibs = subprocess.run(['/sbin/sysctl', '-n', 'net.fibs'], capture_output=True, text=True).stdout.strip()
        if not fibs.isdigit() or number >= int(fibs):
            raise ValueError('routing table %d does not exist' % number)
        if number > 0:
            prefix = ['/usr/sbin/setfib', str(number)]
    return target, family or '4', (str(src) if src is not None else None), prefix


def command(tool, args):
    if tool == 'ping':
        target, family, src, prefix = common(args[0], args[1], args[2], args[3])
        count = diaglib.int_in(args[4], 1, 50, 5)
        size = diaglib.int_in(args[5], 0, 8972, 56)
        cmd = prefix + ['/sbin/ping', '-' + family, '-n', '-c', str(count), '-s', str(size), '-t', str(count + 5)]
        if src:
            cmd += ['-S', src]
        return cmd + [target], {'target': target, 'family': family, 'source': src}
    if tool == 'traceroute':
        target, family, src, prefix = common(args[0], args[1], args[2], args[3])
        maxhops = diaglib.int_in(args[4], 1, 64, 30)
        icmp = args[5] == '1'
        if family == '6':
            cmd = prefix + ['/usr/sbin/traceroute6', '-n', '-w', '2', '-q', '3', '-m', str(maxhops)]
        else:
            cmd = prefix + ['/usr/sbin/traceroute', '-n', '-w', '2', '-q', '3', '-m', str(maxhops)]
        if icmp:
            cmd.append('-I')
        if src:
            cmd += ['-s', src]
        return cmd + [target], {'target': target, 'family': family, 'source': src}
    if tool == 'pflog':
        # Debug Flow live mode: matching packets of the pf log, one line each
        import capture
        expression = capture.bpf_filter(args[0], args[1], args[2], 'any', '', '0', '')
        count = diaglib.int_in(args[3], 1, 1000, 100)
        seconds = diaglib.int_in(args[4], 5, WALL['pflog'], 120)
        cmd = ['/usr/sbin/tcpdump', '-n', '-e', '-tttt', '-l', '-i', 'pflog0', '-c', str(count)]
        if expression:
            cmd.append(expression)
        return cmd, {'filter': expression, 'count': count, 'seconds': seconds}
    raise ValueError('unknown tool')


def start(args):
    if not args:
        return {'status': 'error', 'message': 'invalid arguments'}
    tool = args[0]
    if tool not in WALL:
        return {'status': 'error', 'message': 'unknown tool'}
    rest = (args[1:] + [''] * 6)[:6]
    try:
        cmd, info = command(tool, rest)
    except ValueError as exc:
        return {'status': 'error', 'message': str(exc)}
    diaglib.ensure_dir(ROOT)
    jobs = cleanup()
    if sum(1 for j in jobs.values() if j.get('status') == 'running') >= MAX_RUNNING:
        return {'status': 'error', 'message': 'too_many_running'}
    job_id = diaglib.new_id('p')
    job = {'kind': tool, 'cmd': cmd, 'info': info, 'status': 'running', 'started': time.time(), 'ended': None,
           'pid': None, 'rc': None, 'reason': '', 'wall': info.get('seconds', WALL[tool])}
    diaglib.write_json(job_path(job_id), job)
    diaglib.spawn_supervisor(os.path.abspath(__file__), job_id)
    return {'status': 'ok', 'id': job_id, 'command': ' '.join(cmd)}


def run(job_id):
    path = job_path(job_id)
    job = diaglib.read_json(path)
    if job is None or job.get('status') != 'running':
        return
    job['pid'] = os.getpid()
    diaglib.write_json(path, job)
    out_path = job_path(job_id, 'out')
    stop = {'reason': None}

    def on_term(signum, frame):
        stop['reason'] = 'user'
    signal.signal(signal.SIGTERM, on_term)
    reason = None
    with open(out_path, 'wb') as out:
        os.chmod(out_path, 0o600)
        proc = subprocess.Popen(job['cmd'], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        deadline = time.time() + job['wall']
        while proc.poll() is None:
            time.sleep(0.2)
            if stop['reason']:
                reason = 'user'
            elif time.time() >= deadline:
                reason = 'time'
            elif out.tell() >= MAX_OUTPUT or os.path.getsize(out_path) >= MAX_OUTPUT:
                reason = 'size'
            if reason:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                break
    if os.path.getsize(out_path) > MAX_OUTPUT:
        with open(out_path, 'r+b') as out:
            out.truncate(MAX_OUTPUT)
    job = diaglib.read_json(path, job)
    job.update({'status': 'stopped', 'reason': reason or 'done', 'rc': proc.returncode, 'ended': time.time()})
    diaglib.write_json(path, job)


def read(job_id, offset):
    jobs = cleanup()
    job = jobs.get(job_id)
    if job is None:
        return {'status': 'error', 'message': 'not found'}
    try:
        offset = diaglib.int_in(offset, 0, MAX_OUTPUT * 2, 0)
    except ValueError:
        offset = 0
    text = ''
    out_path = job_path(job_id, 'out')
    if os.path.isfile(out_path):
        with open(out_path, 'rb') as handle:
            handle.seek(offset)
            data = handle.read(READ_MAX)
        # only complete lines while running (a line may still be written)
        if job.get('status') == 'running' and b'\n' in data:
            data = data[:data.rfind(b'\n') + 1]
        elif job.get('status') == 'running':
            data = b''
        offset += len(data)
        text = data.decode('utf-8', errors='replace')
    return {'status': 'ok', 'kind': job.get('kind'), 'state': job.get('status'), 'reason': job.get('reason'),
            'rc': job.get('rc'), 'text': text, 'next': offset, 'info': job.get('info', {}),
            'started': job.get('started'), 'ended': job.get('ended')}


def stop_job(job_id):
    jobs = cleanup()
    job = jobs.get(job_id)
    if job is None:
        return {'status': 'error', 'message': 'not found'}
    if job.get('status') == 'running':
        diaglib.kill_pid(job.get('pid'))
    return {'status': 'ok'}


def dns(args):
    name, rtype, server, family, source, fib = (args + [''] * 6)[:6]
    try:
        addr = diaglib.ip_address(name)
        reverse = addr is not None
        if not reverse and not diaglib.HOST_RE.match(name):
            raise ValueError('invalid name')
        rtype = (rtype or ('PTR' if reverse else 'A')).upper()
        if rtype not in DNS_TYPES:
            raise ValueError('invalid record type')
        cmd = []
        if fib != '':
            number = diaglib.int_in(fib, 0, 63)
            if number > 0:
                cmd = ['/usr/sbin/setfib', str(number)]
        cmd += ['/usr/bin/drill']
        if family in ('4', '6'):
            cmd.append('-' + family)
        if source != '':
            src = diaglib.ip_address(source)
            if src is None:
                raise ValueError('invalid source')
            cmd += ['-I', str(src)]
        if reverse:
            cmd += ['-x', str(addr)]
        else:
            cmd += [name, rtype]
        if server != '':
            srv = diaglib.ip_address(server)
            if srv is None:
                raise ValueError('invalid server')
            cmd.append('@' + str(srv))
    except ValueError as exc:
        return {'status': 'error', 'message': str(exc)}
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=12)
        text = (proc.stdout + proc.stderr)[:MAX_OUTPUT]
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        text, rc = 'no answer within 12 seconds\n', -1
    answers = []
    section = None
    for line in text.split('\n'):
        if line.startswith(';; ANSWER SECTION'):
            section = 'answer'
            continue
        if line.startswith(';;'):
            section = None if line.startswith(';; AUTHORITY') or line.startswith(';; ADDITIONAL') else section
            continue
        if section == 'answer' and line.strip():
            parts = line.split(None, 4)
            if len(parts) == 5:
                answers.append({'name': parts[0], 'ttl': parts[1], 'type': parts[3], 'data': parts[4]})
    status = re.search(r'rcode: (\w+)', text)
    server_used = re.search(r'SERVER: (\S+)', text)
    return {'status': 'ok', 'rc': rc, 'text': text, 'answers': answers, 'rcode': status.group(1) if status else None,
            'server': server_used.group(1) if server_used else None, 'ms': int((time.time() - started) * 1000),
            'command': ' '.join(cmd)}


def main(argv):
    if len(argv) < 2:
        return {'status': 'error', 'message': 'usage'}
    action, args = argv[1], argv[2:]
    diaglib.ensure_dir(ROOT)
    if action == 'start':
        return start(args)
    if action == 'dns':
        return dns(args)
    if not args or not diaglib.valid_id(args[0]):
        return {'status': 'error', 'message': 'invalid job'}
    if action == 'run':
        run(args[0])
        return None
    if action == 'read':
        return read(args[0], args[1] if len(args) > 1 else '0')
    if action == 'stop':
        return stop_job(args[0])
    return {'status': 'error', 'message': 'unknown action'}


if __name__ == '__main__':
    result = main(sys.argv)
    if result is not None:
        diaglib.output(result)
