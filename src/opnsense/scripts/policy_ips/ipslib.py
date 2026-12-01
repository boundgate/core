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
    Shared paths and helpers of the plugin managed inspection instances (one engine process
    per IPS / certificate inspection profile pair, each on its own divert port).
    The core IDS (port 8000, /usr/local/etc/suricata) is never touched and its rule files are not
    used: only signature files of known origin (downloaded by update_rules.py, listed in the source
    manifest with their licence) are catalogued.
"""
import json
import os
import re
import subprocess

ENGINE = '/usr/local/bin/suricata'
CONF_DIR = '/usr/local/etc/policy_ips'
CONFIG_JSON = CONF_DIR + '/config.json'
RUN_DIR = '/var/run/policy_ips'
LOG_DIR = '/var/log/policy_ips'
DB_DIR = '/var/db/policy_ips'
SOURCE_DIR = DB_DIR + '/source/rules'
# file name -> source id of every signature file update_rules.py downloaded itself
SOURCE_MANIFEST = DB_DIR + '/sources.json'
CATALOG_JSON = DB_DIR + '/catalog.json'
STATE_JSON = RUN_DIR + '/state.json'
CORE_CLASSIFICATION = '/usr/local/etc/suricata/classification.config'
CORE_REFERENCE = '/usr/local/etc/suricata/reference.config'
# generated rules (certificate inspection) use their own SID range
SID_BASE = 9810000
SID_MAX = 9899999


def instance_dir(port):
    return '%s/i%d' % (CONF_DIR, int(port))


def instance_log_dir(port):
    return '%s/i%d' % (LOG_DIR, int(port))


def pid_file(port):
    return '%s/i%d.pid' % (RUN_DIR, int(port))


def load_json(filename, default=None):
    try:
        with open(filename) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_file(filename, content, mode=0o600):
    """ write atomically, return True when the content changed """
    try:
        with open(filename) as fh:
            if fh.read() == content:
                return False
    except OSError:
        pass
    tmp = filename + '.tmp'
    with open(tmp, 'w') as fh:
        fh.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, filename)
    return True


def rule_file_path(filename):
    """ the plugin's own unmodified download (the core IDS copy may carry other licences / rewritten actions) """
    path = os.path.join(SOURCE_DIR, os.path.basename(filename))
    return path if os.path.isfile(path) else None


def read_pid(port):
    try:
        with open(pid_file(port)) as fh:
            pid = int(fh.read().strip())
    except (OSError, ValueError):
        return None
    # the pid has to belong to an engine process using this instance's configuration
    try:
        out = subprocess.run(
            ['/bin/ps', '-o', 'command=', '-p', str(pid)], capture_output=True, text=True, timeout=5
        ).stdout.strip()
    except subprocess.SubprocessError:
        return None
    if out.find(instance_dir(port) + '/suricata.yaml') == -1:
        return None
    return pid


def process_memory(pid):
    """ resident and virtual size in KiB """
    try:
        out = subprocess.run(
            ['/bin/ps', '-o', 'rss=', '-o', 'vsz=', '-p', str(pid)], capture_output=True, text=True, timeout=5
        ).stdout.split()
        return int(out[0]), int(out[1])
    except (subprocess.SubprocessError, IndexError, ValueError):
        return 0, 0


def free_memory_kb():
    """ free + inactive + laundry pages, what the kernel can hand out without swapping """
    total = 0
    pagesize = 4096
    try:
        out = subprocess.run(
            ['/sbin/sysctl', '-n', 'vm.stats.vm.v_page_size', 'vm.stats.vm.v_free_count',
             'vm.stats.vm.v_inactive_count', 'vm.stats.vm.v_laundry_count'],
            capture_output=True, text=True, timeout=5
        ).stdout.split()
        pagesize = int(out[0])
        total = sum(int(x) for x in out[1:])
    except (subprocess.SubprocessError, IndexError, ValueError):
        return None
    return total * pagesize // 1024


SEVERITIES = ['critical', 'major', 'minor', 'informational', 'unknown']
RULE_RE = re.compile(r'^\s*(#+\s*)?(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+(.*)$')
SID_RE = re.compile(r'[\s;(]sid\s*:\s*(\d+)\s*;')
SEV_RE = re.compile(r'signature_severity\s+([A-Za-z]+)')
MSG_RE = re.compile(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"')


def parse_rule(line):
    """ return dict (enabled, action, body, sid, severity, msg) or None for non rule lines """
    match = RULE_RE.match(line)
    if not match:
        return None
    body = match.group(3).rstrip()
    sid = SID_RE.search(' ' + body)
    if sid is None or not body.endswith(')'):
        return None
    sev = SEV_RE.search(body)
    severity = sev.group(1).lower() if sev else 'unknown'
    if severity not in SEVERITIES:
        severity = 'unknown'
    msg = MSG_RE.search(body)
    return {
        'enabled': match.group(1) is None,
        'action': match.group(2),
        'body': body,
        'sid': int(sid.group(1)),
        'severity': severity,
        'msg': msg.group(1) if msg else ''
    }
