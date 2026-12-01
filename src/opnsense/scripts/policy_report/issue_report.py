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


    Problem report for the Boundgate issue tracker (System: Firmware: Reporter, Help: Report a problem).

    Collects what helps to analyse a fault: product and platform versions, the PHP errors (deduplicated by
    message and location, newest first, with their stack traces) and a kernel panic summary (panic string and
    backtrace from the crash dumps in /var/crash, never a full core), and redacts it on the firewall before
    anything is shown: IPv4 / IPv6 addresses (consistent tokens such as IPV4-1), MAC addresses, the host name,
    the domain and the host names found in the configuration, e-mail addresses, user names, values of
    password / secret / key / token style settings, PEM blocks and long base64 strings, hardware serial numbers.

    Nothing is sent anywhere: the page shows the result for review, the administrator's browser opens the
    prefilled issue form. Output (stdout): JSON {report, dmesg, version, title, counts, sources}.

    usage: issue_report.py [--no-crash]   (--no-crash: header only, for "Report a problem")
"""
import glob
import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import time
import xml.etree.ElementTree as ET

PRODUCT_FILE = '/usr/local/opnsense/version/core'
CONFIG_FILE = '/conf/config.xml'
PHP_ERRORS = '/var/lib/php/tmp/PHP_errors.log'
CRASH_DIR = '/var/crash'
DMESG = '/var/run/dmesg.boot'
SKIP_CRASH = ('minfree', 'bounds', 'minfree.gz', 'bounds.gz')
MAX_PHP_BYTES = 1024 * 1024
MAX_ERRORS = 20
MAX_TRACE_LINES = 25
MAX_BACKTRACE_LINES = 40

# [01-Dec-2026 10:23:32 Europe/London] message
PHP_ENTRY = re.compile(r'^\[(\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2})(?: [^\]]*)?\] (.*)$')


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def read(path, limit=None):
    try:
        with open(path, 'rb') as fh:
            if limit is not None:
                size = os.fstat(fh.fileno()).st_size
                if size > limit:
                    fh.seek(size - limit)
            return fh.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def product():
    try:
        with open(PRODUCT_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


# --- redaction ---------------------------------------------------------------------------------------------

class Redactor:
    """ replaces confidential values with stable tokens and counts them per category """

    SECRET_KEYS = r'(?:password|passwd|pass|secret|psk|pre-?shared-?key|token|api_?key|apisecret|private_?key|' \
                  r'community|auth_?key|key)'
    IPV4 = re.compile(r'(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/\d{1,2})?(?![\w.])')
    IPV6_CAND = re.compile(r'(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:/\d{1,3})?(?![\w:])')
    MAC = re.compile(r'(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])')
    EMAIL = re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')
    PEM = re.compile(r'-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\Z)', re.S)
    BASE64 = re.compile(r'(?<![\w+/])[A-Za-z0-9+/]{40,}={0,2}(?![\w+/=])')
    SECRET = re.compile(r'(?i)(\b' + SECRET_KEYS + r'\b\s*["\']?\s*(?:=>|[=:])\s*["\']?)([^\s"\',;&)]+)')
    SERIAL = re.compile(r'(?i)(\b(?:serial(?: number| no\.?)?|s/n|sernum)\b\s*[:=#]?\s*)([^\s,;]{3,})')
    KEEP_V4 = ('0.0.0.0', '127.0.0.1', '255.255.255.255')
    # product and platform names are no secret, even when used as a host name (factory default)
    RESERVED = ('opnsense', 'boundgate', 'freebsd', 'firewall', 'localhost', 'root', 'admin', 'www', 'wwwonly')
    # a name is replaced only as a whole word, never inside a path, a namespace or a longer name
    EDGE_L = r'(?<![\w./\\-])'
    EDGE_R = r'(?![\w/\\-]|\.\w)'

    def __init__(self, names=(), users=()):
        self.tokens = {}
        self.counts = {}
        # longest first, so "fw1.example.org" is replaced before "example.org"
        self.names = sorted({n for n in names if n and len(n) >= 3 and n.lower() not in self.RESERVED},
                            key=len, reverse=True)
        self.users = sorted({u for u in users if u and len(u) >= 3 and u.lower() not in self.RESERVED},
                            key=len, reverse=True)

    def token(self, kind, value):
        key = (kind, value.lower())
        if key not in self.tokens:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.tokens[key] = '%s-%d' % (kind, self.counts[kind])
        return self.tokens[key]

    def _count(self, kind):
        self.counts[kind] = self.counts.get(kind, 0) + 1

    def redact(self, text):
        def pem(m):
            self._count('PEM')
            return '[PEM BLOCK REMOVED]'
        text = self.PEM.sub(pem, text)

        def secret(m):
            if m.group(2).startswith('[') or m.group(2).upper() == 'REDACTED':
                return m.group(0)
            self._count('SECRET')
            return m.group(1) + '[REDACTED]'
        text = self.SECRET.sub(secret, text)

        def b64(m):
            # file paths and identifiers are not base64 data
            if '/' in m.group(0) and not re.search(r'[+=]', m.group(0)) and re.search(r'[a-z]{4,}/', m.group(0)):
                return m.group(0)
            self._count('BASE64')
            return '[BASE64 REMOVED]'
        text = self.BASE64.sub(b64, text)

        text = self.EMAIL.sub(lambda m: self.token('EMAIL', m.group(0)), text)
        text = self.MAC.sub(lambda m: self.token('MAC', m.group(0)), text)

        def v6(m):
            cand = m.group(0)
            addr = cand.split('/')[0]
            if addr.count(':') < 2:
                return cand
            try:
                ip = ipaddress.IPv6Address(addr)
            except ValueError:
                return cand
            if ip.is_loopback or ip.is_unspecified:
                return cand
            return self.token('IPV6', cand)
        text = self.IPV6_CAND.sub(v6, text)

        def v4(m):
            if m.group(0) in self.KEEP_V4:
                return m.group(0)
            return self.token('IPV4', m.group(0))
        text = self.IPV4.sub(v4, text)

        def serial(m):
            self._count('SERIAL')
            return m.group(1) + '[REDACTED]'
        text = self.SERIAL.sub(serial, text)

        for name in self.names:
            text = re.sub(r'(?i)' + self.EDGE_L + re.escape(name) + self.EDGE_R,
                          lambda m, n=name: self.token('HOST', n), text)
        for user in self.users:
            text = re.sub(self.EDGE_L + re.escape(user) + self.EDGE_R,
                          lambda m, u=user: self.token('USER', u), text)
        return text

    def summary(self):
        labels = {'IPV4': 'IPv4 addresses', 'IPV6': 'IPv6 addresses', 'MAC': 'MAC addresses', 'HOST': 'host names',
                  'EMAIL': 'e-mail addresses', 'USER': 'user names', 'SECRET': 'secrets', 'PEM': 'keys or certificates',
                  'BASE64': 'encoded data blocks', 'SERIAL': 'serial numbers'}
        return {labels[k]: v for k, v in sorted(self.counts.items()) if v}


FQDN = re.compile(r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b')
PUBLIC_NAMES = ('pool.ntp.org', 'opnsense.org', 'boundgate.org', 'github.com', 'freebsd.org')
FILE_SUFFIXES = ('php', 'inc', 'volt', 'py', 'js', 'json', 'xml', 'html', 'htm', 'conf', 'log', 'txt', 'sh', 'css',
                 'gz', 'tar', 'txz', 'pkg', 'pem', 'crt', 'key', 'csv', 'sample', 'local', 'internal', 'lan')


def config_identity(path=CONFIG_FILE):
    """ :return: (names, users): host / domain names and user names of the configuration """
    names, users = set(), set()
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return names, users
    hostname = (root.findtext('system/hostname') or '').strip()
    domain = (root.findtext('system/domain') or '').strip()
    if hostname:
        names.add(hostname)
        if domain:
            names.add('%s.%s' % (hostname, domain))
    if domain and domain not in ('internal', 'localdomain', 'local', 'lan'):
        names.add(domain)
    for user in root.iter('user'):
        name = (user.findtext('name') or '').strip()
        if name and name not in ('root',):
            users.add(name)
    for node in root.iter():
        value = (node.text or '').strip()
        if 3 < len(value) < 2048:
            for m in FQDN.finditer(value):
                name = m.group(0).lower()
                if any(name == p or name.endswith('.' + p) for p in PUBLIC_NAMES):
                    continue
                if name.rsplit('.', 1)[-1] in FILE_SUFFIXES and name.count('.') == 1:
                    continue
                names.add(name)
    return names, users


# --- collection ----------------------------------------------------------------------------------------------

def php_errors(text):
    """ deduplicate PHP error log entries: [(message with trace, count, first, last)], newest first """
    entries = []
    current = None
    for line in text.splitlines():
        m = PHP_ENTRY.match(line)
        if m:
            current = [m.group(1), m.group(2), []]
            entries.append(current)
        elif current is not None and line.strip():
            current[2].append(line.rstrip())
    seen = {}
    for stamp, message, trace in entries:
        key = message
        item = seen.get(key)
        if item is None:
            seen[key] = item = {'message': message, 'trace': trace[:MAX_TRACE_LINES], 'count': 0,
                                'first': stamp, 'last': stamp}
        item['count'] += 1
        item['last'] = stamp
    ordered = sorted(seen.values(), key=lambda i: _stamp(i['last']), reverse=True)
    return ordered[:MAX_ERRORS], max(0, len(ordered) - MAX_ERRORS)


def _stamp(value):
    try:
        return time.mktime(time.strptime(value, '%d-%b-%Y %H:%M:%S'))
    except ValueError:
        return 0


def failed_paths(errors):
    """ GUI paths seen in the traces (routeRequest('/ui/...')) """
    paths = []
    for item in errors:
        for line in item['trace'] + [item['message']]:
            for m in re.finditer(r"routeRequest\('(/[^'\s]*)", line):
                if m.group(1) not in paths:
                    paths.append(m.group(1))
    return paths


def crash_files(directory=CRASH_DIR):
    files = []
    for path in sorted(glob.glob(os.path.join(directory, '*'))):
        if os.path.islink(path) or not os.path.isfile(path) or os.path.basename(path) in SKIP_CRASH:
            continue
        files.append(path)
    return files


def backtrace(text):
    """ panic string and backtrace from a crash summary (info.N, core.txt.N, textdump panic.txt / ddb.txt) """
    panic = ''
    m = re.search(r'(?m)^\s*(?:Panic String:|panic:)\s*(.+)$', text)
    if m:
        panic = m.group(1).strip()
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if re.search(r'KDB: stack backtrace|^Tracing pid|^#0 ', line):
            start = i
            break
    trace = lines[start:start + MAX_BACKTRACE_LINES] if start is not None else []
    return panic, trace


def kernel_summary(files):
    parts = []
    for path in files:
        name = os.path.basename(path)
        texts = []
        panic_txt = ''
        if tarfile.is_tarfile(path):
            try:
                with tarfile.open(path) as tar:
                    for member in tar.getmembers():
                        base = os.path.basename(member.name)
                        if member.isfile() and base in ('panic.txt', 'ddb.txt', 'version.txt') and member.size < 2 * 1024 * 1024:
                            fh = tar.extractfile(member)
                            if fh is not None:
                                data = fh.read().decode('utf-8', 'replace')
                                if base == 'panic.txt':
                                    panic_txt = data.strip().split('\n')[0]
                                texts.append(data)
            except (OSError, tarfile.TarError):
                continue
        elif re.match(r'^(info|core\.txt)\.\d+$', name) or name.endswith('.txt'):
            if os.path.getsize(path) < 4 * 1024 * 1024:
                texts.append(read(path))
        else:
            continue
        panic, trace = backtrace('\n'.join(texts))
        panic = panic or panic_txt
        if panic or trace:
            parts.append((name, panic, trace))
    return parts


def header(prod, paths):
    plugins = run('/usr/local/sbin/pkg-static', 'query', '-g', '%n', 'os-*').split()
    upstream = prod.get('product_upstream_version') or prod.get('CORE_UPSTREAM_VERSION') or ''
    lines = [
        'Product:   %s %s%s' % (prod.get('product_name', ''), prod.get('product_version', ''),
                                ' (platform %s)' % upstream if upstream else ''),
        'Platform:  series %s, %s, %s' % (prod.get('product_series', ''), prod.get('product_arch', platform.machine()),
                                          run('/usr/bin/uname', '-r') or platform.release()),
        'Kernel:    %s' % (run('/usr/bin/uname', '-v') or platform.version()),
        'Commit:    %s' % prod.get('product_hash', ''),
        'Software:  PHP %s, %s, %s' % (run('/usr/local/bin/php', '-r', 'echo PHP_VERSION;'),
                                       run('/usr/local/bin/python3', '-V') or 'Python ' + platform.python_version(),
                                       ' '.join(run('/usr/local/bin/openssl', 'version').split()[:2])),
        'Plugins:   %s' % (' '.join(plugins) if plugins else 'none'),
        'Time:      %s' % time.strftime('%Y-%m-%d %H:%M:%S %Z'),
    ]
    if paths:
        lines.append('Pages:     %s' % ', '.join(paths[:5]))
    return '\n'.join(lines)


def build(no_crash=False, prod=None, php_text=None, crash=None, dmesg=None, identity=None):
    prod = product() if prod is None else prod
    names, users = config_identity() if identity is None else identity
    red = Redactor(names, users)
    errors, more = ([], 0) if no_crash else php_errors(read(PHP_ERRORS, MAX_PHP_BYTES) if php_text is None else php_text)
    kernel = [] if no_crash else kernel_summary(crash_files() if crash is None else crash)
    sections = ['### System\n' + header(prod, failed_paths(errors))]
    if errors:
        blocks = []
        for item in errors:
            seen = 'seen %d times, last %s' % (item['count'], item['last']) if item['count'] > 1 else 'seen %s' % item['last']
            blocks.append('\n'.join([item['message'], '(%s)' % seen] + item['trace']))
        sections.append('### PHP errors (%d distinct%s, newest first)\n' % (
            len(errors), ', %d older not shown' % more if more else '') + '\n\n'.join(blocks))
    for name, panic, trace in kernel:
        sections.append('### Kernel panic (%s)\n' % name +
                        '\n'.join(['panic: %s' % panic if panic else 'panic: (no panic string)'] + trace))
    report = red.redact('\n\n'.join(sections)) + '\n'
    dmesg_text = red.redact(read(DMESG) if dmesg is None else dmesg)
    upstream = prod.get('product_upstream_version') or ''
    version = '%s %s%s' % (prod.get('product_name', ''), prod.get('product_version', ''),
                           ', platform %s' % upstream if upstream else '')
    title = ''
    if errors:
        first = re.sub(r' in /\S+ on line \d+.*$| in /\S+:\d+$', '', errors[0]['message'])
        title = red.redact(first)[:100]
    elif kernel:
        title = red.redact('Kernel panic: %s' % (kernel[0][1] or 'no panic string'))[:100]
    return {
        'report': report,
        'dmesg': dmesg_text,
        'version': version.strip(),
        'title': title,
        'counts': red.summary(),
        'sources': {'php_errors': len(errors), 'kernel': len(kernel), 'crash_files': 0 if no_crash else len(
            crash_files() if crash is None else crash)},
    }


if __name__ == '__main__':
    print(json.dumps(build(no_crash='--no-crash' in sys.argv[1:])))
