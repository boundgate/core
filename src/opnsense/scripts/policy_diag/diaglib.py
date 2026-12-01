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
    Network > Diagnostics: shared helpers of the job scripts (capture.py, probe.py).

    A job is a directory entry <id>.json (settings + state) plus its output file(s) in one root owned directory
    (mode 0700). Jobs run detached under a supervisor (the script itself, "run <id>", started through daemon(8)),
    which enforces the limits (time, size, free disk space) and records why the job ended. Every call cleans up:
    expired jobs are removed, jobs whose supervisor died are marked stopped.

    Input validation is strict and repeated here (the PHP API validates first): only literal addresses, networks,
    port numbers and fixed keywords are ever passed on, as separate argv entries, never through a shell.
"""

import ipaddress
import json
import os
import re
import secrets
import signal
import time

DEVICE_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9_.]{0,15}$')
JOB_RE = re.compile(r'^[a-z][0-9a-f]{12}$')
HOST_RE = re.compile(r'^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$')

PROTO_NUMBERS = {
    'icmp': 1, 'igmp': 2, 'tcp': 6, 'udp': 17, 'gre': 47, 'esp': 50, 'ah': 51, 'icmp6': 58,
    'ospf': 89, 'pim': 103, 'vrrp': 112, 'carp': 112, 'sctp': 132
}


def now():
    return time.time()


def ensure_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def new_id(prefix):
    return prefix + secrets.token_hex(6)


def valid_id(job_id):
    return isinstance(job_id, str) and JOB_RE.match(job_id) is not None


def read_json(path, default=None):
    try:
        with open(path, 'r') as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else default
    except (OSError, ValueError):
        return default


def write_json(path, data):
    tmp = '%s.tmp%d' % (path, os.getpid())
    with open(tmp, 'w') as handle:
        json.dump(data, handle)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def pid_alive(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pid(pid, sig=signal.SIGTERM):
    if pid_alive(pid):
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def ip_address(value):
    """ literal address (no scope), None when invalid """
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def ip_network(value):
    """ address or CIDR network (host bits allowed), None when invalid """
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def int_in(value, low, high, default=None):
    value = str(value).strip()
    if value == '':
        return default
    if not value.isdigit():
        raise ValueError('not a number: %s' % value)
    number = int(value)
    if number < low or number > high:
        raise ValueError('out of range %d..%d: %d' % (low, high, number))
    return number


def split_list(value, limit):
    items = [x.strip() for x in str(value).split(',') if x.strip() != '']
    if len(items) > limit:
        raise ValueError('too many entries (at most %d)' % limit)
    return items


def free_space(path):
    """ (free bytes, total bytes) of the file system holding path """
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize


def spawn_supervisor(script, job_id):
    """ start "<script> run <id>" detached (daemon(8): own session, stdio to /dev/null, no wait) """
    os.spawnv(os.P_WAIT, '/usr/sbin/daemon', ['/usr/sbin/daemon', '-f', '/usr/local/bin/python3', script, 'run', job_id])


def output(data):
    print(json.dumps(data))
