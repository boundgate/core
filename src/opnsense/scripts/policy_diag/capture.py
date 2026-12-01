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
    Network > Diagnostics > Packet Capture (configd "policy_diag capture.*").

      capture.py start <device> <name> <hosts> <ports> <proto> <family> <vlan> <nonip> <count> <seconds> <snaplen>
                       <exclude>
      capture.py list
      capture.py stop <id>
      capture.py remove <id>
      capture.py read <id> <offset> <limit>      decoded packets (tcpdump -n -e -tttt) offset .. offset+limit
      capture.py file <id>                       path and size of the pcap (download)
      capture.py run <id>                        supervisor (internal)

    hosts: comma separated addresses / CIDR networks (<= 8), ports: comma separated ports or ranges a-b (<= 8),
    proto: '' | keyword | number, family: any | ip | ip6, vlan: '' | 1-4094, nonip: 0 | 1 (with filters: also
    capture packets that are not IP, e.g. ARP), exclude: '' | "<address>,<port>" (the requesting GUI session).

    Hard limits: MAX_COUNT packets, MAX_SECONDS, MAX_BYTES per capture file, MAX_RUNNING captures at a time, one
    capture per interface, MAX_KEPT stored captures, captures stop when the file system gets below MIN_FREE and
    are not started below it; stored captures are removed EXPIRE seconds after they ended and at boot (/tmp).
"""

import glob
import os
import re
import signal
import subprocess
import sys
import time

import diaglib

ROOT = '/tmp/ospolicy_diag/captures'
MAX_COUNT = 50000
MAX_SECONDS = 600
MAX_BYTES = 32 * 1024 * 1024
MAX_SNAPLEN = 65535
MAX_RUNNING = 3
MAX_KEPT = 5
MIN_FREE = 256 * 1024 * 1024
MIN_FREE_RATIO = 0.05
EXPIRE = 24 * 3600
READ_MAX = 500
LINE_MAX = 600

KEYWORDS = {'tcp': 'tcp', 'udp': 'udp', 'icmp': 'icmp', 'icmp6': 'icmp6', 'arp': None}


def job_path(job_id, ext='json'):
    return os.path.join(ROOT, '%s.%s' % (job_id, ext))


def bpf_filter(hosts, ports, proto, family, vlan, nonip, exclude):
    """ capture filter from validated parts, raises ValueError on invalid input """
    parts = []
    if family not in ('any', 'ip', 'ip6'):
        raise ValueError('family')
    if family != 'any':
        parts.append(family)
    host_terms = []
    for item in diaglib.split_list(hosts, 8):
        if '/' in item:
            net = diaglib.ip_network(item)
            if net is None:
                raise ValueError('invalid network %s' % item)
            host_terms.append('net %s' % net.with_prefixlen)
        else:
            addr = diaglib.ip_address(item)
            if addr is None:
                raise ValueError('invalid address %s' % item)
            host_terms.append('host %s' % addr)
    if host_terms:
        parts.append('(%s)' % ' or '.join(host_terms))
    port_terms = []
    for item in diaglib.split_list(ports, 8):
        if '-' in item:
            low, high = item.split('-', 1)
            low = diaglib.int_in(low, 1, 65535)
            high = diaglib.int_in(high, 1, 65535)
            if low is None or high is None or low > high:
                raise ValueError('invalid port range %s' % item)
            port_terms.append('portrange %d-%d' % (low, high))
        else:
            port_terms.append('port %d' % diaglib.int_in(item, 1, 65535))
    if port_terms:
        parts.append('(%s)' % ' or '.join(port_terms))
    proto = proto.strip().lower()
    if proto != '':
        if proto in ('tcp', 'udp', 'icmp', 'icmp6'):
            parts.append(proto)
        else:
            number = diaglib.PROTO_NUMBERS.get(proto)
            if number is None:
                number = diaglib.int_in(proto, 0, 255)
            parts.append('(ip proto %d or ip6 proto %d)' % (number, number))
    if exclude:
        addr, _, port = exclude.partition(',')
        addr = diaglib.ip_address(addr)
        port = diaglib.int_in(port, 1, 65535)
        if addr is None or port is None:
            raise ValueError('invalid exclusion')
        parts.append('not (host %s and tcp port %d)' % (addr, port))
    expression = ' and '.join(parts)
    if nonip == '1' and expression != '' and (host_terms or port_terms or proto != '' or family != 'any'):
        expression = '(%s) or not (ip or ip6)' % expression
    if vlan != '':
        vid = diaglib.int_in(vlan, 1, 4094)
        expression = 'vlan %d' % vid + (' and (%s)' % expression if expression else '')
    return expression


def load_jobs():
    """ all jobs with their state refreshed, expired ones removed """
    jobs = {}
    for path in glob.glob(os.path.join(ROOT, '*.json')):
        job_id = os.path.basename(path)[:-5]
        if not diaglib.valid_id(job_id):
            continue
        job = diaglib.read_json(path)
        if job is None:
            continue
        if job.get('status') == 'running' and not diaglib.pid_alive(job.get('pid')):
            if time.time() - job.get('started', 0) > 10:
                job['status'] = 'stopped'
                job['reason'] = job.get('reason') or 'error'
                job['ended'] = job.get('ended') or time.time()
                diaglib.write_json(path, job)
        if job.get('status') != 'running' and time.time() - job.get('ended', job.get('started', 0)) > EXPIRE:
            remove_files(job_id)
            continue
        pcap = job_path(job_id, 'pcap')
        job['size'] = os.path.getsize(pcap) if os.path.isfile(pcap) else 0
        job['id'] = job_id
        jobs[job_id] = job
    # pcap files without job (interrupted start)
    for path in glob.glob(os.path.join(ROOT, '*.pcap')):
        job_id = os.path.basename(path)[:-5]
        if job_id not in jobs and time.time() - os.path.getmtime(path) > 60:
            remove_files(job_id)
    return jobs


def remove_files(job_id):
    for path in glob.glob(os.path.join(ROOT, job_id + '.*')):
        try:
            os.remove(path)
        except OSError:
            pass


def low_disk():
    free, total = diaglib.free_space(ROOT)
    return free < MIN_FREE or (total > 0 and free < total * MIN_FREE_RATIO)


def start(args):
    if len(args) != 12:
        return {'status': 'error', 'message': 'invalid arguments'}
    device, name, hosts, ports, proto, family, vlan, nonip, count, seconds, snaplen, exclude = args
    if not diaglib.DEVICE_RE.match(device) or not os.path.exists('/dev/bpf'):
        return {'status': 'error', 'message': 'invalid interface'}
    if subprocess.run(['/sbin/ifconfig', device], capture_output=True).returncode != 0:
        return {'status': 'error', 'message': 'interface %s does not exist' % device}
    name = re.sub(r'[^\w .:()-]', '', name)[:64]
    try:
        expression = bpf_filter(hosts, ports, proto, family, vlan, nonip, exclude)
        count = diaglib.int_in(count, 1, MAX_COUNT, 1000)
        seconds = diaglib.int_in(seconds, 1, MAX_SECONDS, 60)
        snaplen = diaglib.int_in(snaplen, 64, MAX_SNAPLEN, 1600)
    except ValueError as exc:
        return {'status': 'error', 'message': str(exc)}
    diaglib.ensure_dir(ROOT)
    jobs = load_jobs()
    running = [j for j in jobs.values() if j.get('status') == 'running']
    if any(j.get('device') == device for j in running):
        return {'status': 'error', 'message': 'busy', 'detail': 'a capture is already running on this interface'}
    if len(running) >= MAX_RUNNING:
        return {'status': 'error', 'message': 'too_many_running', 'detail': 'at most %d captures run at a time' % MAX_RUNNING}
    if len(jobs) >= MAX_KEPT:
        return {'status': 'error', 'message': 'too_many_kept', 'detail': 'at most %d captures are kept, delete one' % MAX_KEPT}
    if low_disk():
        return {'status': 'error', 'message': 'low_disk', 'detail': 'not enough free disk space'}
    # syntax check of the filter before anything runs
    check = subprocess.run(['/usr/sbin/tcpdump', '-d', '-i', device, expression] if expression else ['/usr/bin/true'],
                           capture_output=True, text=True, timeout=10)
    if check.returncode != 0:
        return {'status': 'error', 'message': 'invalid filter', 'detail': check.stderr.strip()[-300:]}
    job_id = diaglib.new_id('c')
    job = {
        'kind': 'capture', 'name': name or device, 'device': device, 'filter': expression, 'hosts': hosts,
        'ports': ports, 'proto': proto, 'family': family, 'vlan': vlan, 'nonip': nonip, 'count': count,
        'seconds': seconds, 'snaplen': snaplen, 'status': 'running', 'reason': '', 'started': time.time(),
        'ended': None, 'packets': None, 'pid': None
    }
    diaglib.write_json(job_path(job_id), job)
    diaglib.spawn_supervisor(os.path.abspath(__file__), job_id)
    return {'status': 'ok', 'id': job_id, 'filter': expression}


def run(job_id):
    """ supervisor: tcpdump with hard limits, records the end reason """
    path = job_path(job_id)
    job = diaglib.read_json(path)
    if job is None or job.get('status') != 'running':
        return
    job['pid'] = os.getpid()
    diaglib.write_json(path, job)
    pcap = job_path(job_id, 'pcap')
    errlog = job_path(job_id, 'err')
    args = ['/usr/sbin/tcpdump', '-i', job['device'], '-n', '-U', '-s', str(job['snaplen']), '-c', str(job['count']),
            '-w', pcap]
    if job['filter']:
        args.append(job['filter'])
    stop = {'reason': None}

    def on_term(signum, frame):
        stop['reason'] = 'user'
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    with open(errlog, 'w') as err:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err)
        deadline = time.time() + job['seconds']
        reason = None
        while proc.poll() is None:
            time.sleep(0.25)
            if stop['reason']:
                reason = stop['reason']
            elif time.time() >= deadline:
                reason = 'time'
            elif os.path.isfile(pcap) and os.path.getsize(pcap) >= MAX_BYTES:
                reason = 'size'
            elif low_disk():
                reason = 'disk'
            if reason:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                break
        rc = proc.returncode
    packets = None
    try:
        with open(errlog) as err:
            text = err.read()
        match = re.search(r'(\d+) packets? captured', text)
        packets = int(match.group(1)) if match else None
        if reason is None:
            reason = 'count' if rc == 0 else 'error'
        if reason == 'error':
            job['error'] = text.strip()[-300:]
    except OSError:
        pass
    job = diaglib.read_json(path, job)
    job.update({'status': 'stopped', 'reason': reason or 'count', 'ended': time.time(), 'packets': packets})
    diaglib.write_json(path, job)
    if os.path.isfile(pcap):
        os.chmod(pcap, 0o600)


def stop_job(job_id, remove=False):
    jobs = load_jobs()
    job = jobs.get(job_id)
    if job is None:
        return {'status': 'error', 'message': 'not found'}
    if job.get('status') == 'running':
        diaglib.kill_pid(job.get('pid'))
        for _ in range(40):
            if not diaglib.pid_alive(job.get('pid')):
                break
            time.sleep(0.1)
    if remove:
        diaglib.kill_pid(job.get('pid'), signal.SIGKILL)
        remove_files(job_id)
    return {'status': 'ok'}


def split_packet(line):
    """ one line of tcpdump -n -e -tttt: date time smac > dmac, ethertype X (0x..), length N: payload """
    row = {'raw': line[:LINE_MAX]}
    match = re.match(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) (.*)$', line)
    if not match:
        return row
    row['time'] = match.group(1)
    rest = match.group(2)
    match = re.match(r'^([0-9a-f:]{17}) > ([0-9a-f:]{17}), (?:ethertype (\S+) \(0x[0-9a-f]+\)|(\S+ \S+?)), length (\d+): (.*)$', rest)
    if match:
        row.update({'smac': match.group(1), 'dmac': match.group(2), 'type': match.group(3) or match.group(4),
                    'length': int(match.group(5))})
        rest = match.group(6)
        # 802.1Q: "vlan 10, p 0, ethertype IPv4 (0x0800), <payload>"
        vmatch = re.match(r'^vlan (\d+), p \d+, ethertype (\S+) \(0x[0-9a-f]+\), (.*)$', rest)
        if vmatch:
            row['vlan'] = int(vmatch.group(1))
            row['type'] = vmatch.group(2)
            rest = vmatch.group(3)
    row['info'] = rest[:LINE_MAX]
    # IPv4 / IPv6 endpoints: "a.b.c.d.port > e.f.g.h.port: ..." / "a > b: ICMP ..."
    ematch = re.match(r'^([0-9a-fA-F:.]+?)(?:\.(\d+))? > ([0-9a-fA-F:.]+?)(?:\.(\d+))?: (.*)$', rest)
    if ematch and row.get('type') in ('IPv4', 'IPv6'):
        row.update({'src': ematch.group(1), 'sport': ematch.group(2), 'dst': ematch.group(3), 'dport': ematch.group(4)})
        tail = ematch.group(5)
        row['info'] = tail[:LINE_MAX]
        if tail.startswith('Flags ['):
            row['proto'] = 'TCP'
        elif tail.startswith('UDP') or re.match(r'^(\[udp|\d+ |NTP|DNS|domain)', tail) or ' UDP, ' in tail:
            row['proto'] = 'UDP'
        elif tail.startswith('ICMP6'):
            row['proto'] = 'ICMPv6'
        elif tail.startswith('ICMP'):
            row['proto'] = 'ICMP'
        else:
            row['proto'] = tail.split(',')[0].split(' ')[0][:16]
    elif row.get('type') == 'ARP':
        row['proto'] = 'ARP'
    return row


def read(job_id, offset, limit):
    jobs = load_jobs()
    job = jobs.get(job_id)
    if job is None:
        return {'status': 'error', 'message': 'not found'}
    pcap = job_path(job_id, 'pcap')
    rows = []
    try:
        offset = diaglib.int_in(offset, 0, MAX_COUNT, 0)
        limit = diaglib.int_in(limit, 1, READ_MAX, 200)
    except ValueError as exc:
        return {'status': 'error', 'message': str(exc)}
    if os.path.isfile(pcap) and os.path.getsize(pcap) > 24:
        proc = subprocess.run(['/usr/sbin/tcpdump', '-n', '-e', '-tttt', '-r', pcap, '-c', str(offset + limit)],
                              capture_output=True, text=True, errors='replace', timeout=30)
        lines = [x for x in proc.stdout.split('\n') if x != '']
        # continuation lines (multi line decodes) belong to the previous packet
        packets = []
        for line in lines:
            if line[:1] in (' ', '\t') and packets:
                packets[-1] += ' ' + line.strip()
            else:
                packets.append(line)
        for number, line in enumerate(packets[offset:offset + limit], offset + 1):
            row = split_packet(line)
            row['n'] = number
            rows.append(row)
    job.pop('pid', None)
    return {'status': 'ok', 'job': job, 'rows': rows, 'next': offset + len(rows)}


def file_of(job_id):
    jobs = load_jobs()
    job = jobs.get(job_id)
    pcap = job_path(job_id, 'pcap')
    if job is None or not os.path.isfile(pcap) or not os.path.realpath(pcap).startswith(ROOT + '/'):
        return {'status': 'error', 'message': 'not found'}
    stamp = time.strftime('%Y%m%d-%H%M%S', time.localtime(job.get('started', time.time())))
    return {'status': 'ok', 'path': pcap, 'size': os.path.getsize(pcap),
            'filename': 'capture-%s-%s.pcap' % (job.get('device', 'if'), stamp)}


def main(argv):
    if len(argv) < 2:
        return {'status': 'error', 'message': 'usage'}
    action, args = argv[1], argv[2:]
    diaglib.ensure_dir(ROOT)
    if action == 'start':
        return start(args)
    if action == 'list':
        jobs = load_jobs()
        for job in jobs.values():
            job.pop('pid', None)
        return {'status': 'ok', 'jobs': sorted(jobs.values(), key=lambda j: j.get('started', 0), reverse=True),
                'limits': {'count': MAX_COUNT, 'seconds': MAX_SECONDS, 'bytes': MAX_BYTES, 'running': MAX_RUNNING,
                           'kept': MAX_KEPT, 'expire': EXPIRE}}
    if not args or not diaglib.valid_id(args[0]):
        return {'status': 'error', 'message': 'invalid job'}
    if action == 'run':
        run(args[0])
        return None
    if action == 'stop':
        return stop_job(args[0])
    if action == 'remove':
        return stop_job(args[0], remove=True)
    if action == 'read':
        return read(args[0], args[1] if len(args) > 1 else '0', args[2] if len(args) > 2 else '200')
    if action == 'file':
        return file_of(args[0])
    return {'status': 'error', 'message': 'unknown action'}


if __name__ == '__main__':
    result = main(sys.argv)
    if result is not None:
        diaglib.output(result)
