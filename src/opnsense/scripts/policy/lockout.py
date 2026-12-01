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

    Login lockout (System > Settings): the stock "sshlockout" mechanism with settings, a never-lock-out list
    and a list of the locked-out addresses.

    Stock mechanism: syslog-ng feeds every auth facility message to scripts/syslog/lockout_handler, which counts
    failed SSH / web GUI logins per source address and adds the address to the pf table <sshlockout> (and kills
    its states); the automatic rules block that table to the firewall's SSH and web GUI ports. Stock removes
    entries with the alias expiry (pfctl -T expire 3600, cron every 15 minutes).

    Here (settings OPNsense.Policy.Lockout, see models/OPNsense/Policy/Lockout.xml):
      attempts   failed logins within the window that lock an address out (stock: the 6th within the hour)
      window     seconds the failed logins are counted for
      duration   seconds an address stays locked out, 0 = until unlocked; enforced by "sweep" (cron every minute),
                 the stock expiry of the table is switched off (static_aliases/policy_lockout.json)
      whitelist  address objects (pf tables of the firewall aliases) and literal addresses / networks that are
                 never locked out: the handler does not add them, "sweep" removes them when present
    State of the handler (service, failed logins, users per locked-out address; the time of the last unlock,
    which resets the counter of that address) in STATE_FILE.

    usage: lockout.py list | unlock ADDR[,ADDR..] [USER] | unlock_all [USER] | sweep
    Prints JSON. Every lock / unlock is written to the system log (Log & Report > Events, category login).
"""
import fcntl
import ipaddress
import json
import os
import re
import subprocess
import sys
import syslog
import time
import xml.etree.ElementTree as ET

TABLE = 'sshlockout'
CONFIG = '/conf/config.xml'
STATE_FILE = '/var/db/policy_lockout.json'
PFCTL = '/sbin/pfctl'
# stock behaviour: the 6th failed login within an hour, locked out for an hour
DEFAULTS = {'enabled': True, 'attempts': 6, 'window': 3600, 'duration': 3600, 'whitelist': []}

_settings_cache = {'mtime': None, 'value': None}


def _int(text, default, low, high):
    try:
        value = int(str(text).strip())
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def settings():
    """ :return: dict (see DEFAULTS), re-read when config.xml changed """
    try:
        mtime = os.stat(CONFIG).st_mtime
    except OSError:
        return dict(DEFAULTS)
    if _settings_cache['mtime'] == mtime and _settings_cache['value'] is not None:
        return _settings_cache['value']
    result = dict(DEFAULTS)
    try:
        root = ET.parse(CONFIG).getroot()
        node = root.find('./OPNsense/Policy/Lockout')
        result['enabled'] = not (root.findtext('./system/no_sshlockout') or '').strip()
        if node is not None:
            result['attempts'] = _int(node.findtext('attempts'), DEFAULTS['attempts'], 1, 100)
            result['window'] = _int(node.findtext('window'), DEFAULTS['window'] // 60, 1, 1440) * 60
            result['duration'] = _int(node.findtext('duration'), DEFAULTS['duration'] // 60, 0, 43200) * 60
            result['whitelist'] = [x.strip() for x in (node.findtext('whitelist') or '').split(',') if x.strip()]
        result['_aliases'] = {}
        for alias in root.findall('./OPNsense/Firewall/Alias/aliases/alias'):
            name = (alias.findtext('name') or '').strip()
            if name:
                result['_aliases'][name] = {
                    'type': (alias.findtext('type') or '').strip(),
                    'content': [x.strip() for x in re.split(r'[\n,]', alias.findtext('content') or '') if x.strip()],
                    'enabled': (alias.findtext('enabled') or '1').strip() != '0',
                }
    except (ET.ParseError, OSError):
        return dict(DEFAULTS)
    _settings_cache['mtime'] = mtime
    _settings_cache['value'] = result
    return result


def _network(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _alias_contains(name, ip, aliases, depth=0):
    """ literal content of host / network / network group aliases (fallback when the pf table is not loaded) """
    alias = aliases.get(name)
    if alias is None or depth > 8 or alias['type'] not in ('host', 'network', 'networkgroup'):
        return False
    for item in alias['content']:
        net = _network(item)
        if net is not None:
            if ip.version == net.version and ip in net:
                return True
        elif _alias_contains(item, ip, aliases, depth + 1):
            return True
    return False


def whitelisted(ip, cfg=None):
    """ :return: the never-lock-out entry matching ip (address object name or network), '' when none """
    cfg = cfg or settings()
    if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        try:
            ip = ipaddress.ip_address(str(ip))
        except ValueError:
            return ''
    for entry in cfg.get('whitelist', []):
        net = _network(entry)
        if net is not None:
            if ip.version == net.version and ip in net:
                return entry
            continue
        if not re.match(r'^[A-Za-z0-9_.-]{1,64}$', entry):
            continue
        # the alias' pf table: current content of any address object type (FQDN, nested groups, URL tables)
        rc = subprocess.run([PFCTL, '-t', entry, '-T', 'test', str(ip)], capture_output=True).returncode
        if rc == 0 or (rc != 2 and _alias_contains(entry, ip, cfg.get('_aliases', {}))):
            return entry
    return ''


def log(message):
    syslog.openlog('lockout', syslog.LOG_PID, syslog.LOG_USER)
    syslog.syslog(syslog.LOG_NOTICE, message)


class State:
    """ handler details per locked-out address, kept in STATE_FILE (locked while changed) """
    def __init__(self):
        self.handle = None
        self.data = {'locked': {}, 'unlocked': {}}

    def __enter__(self):
        self.handle = open(STATE_FILE, 'a+')
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        self.handle.seek(0)
        try:
            data = json.loads(self.handle.read() or '{}')
        except ValueError:
            data = {}
        self.data = {'locked': data.get('locked') or {}, 'unlocked': data.get('unlocked') or {}}
        return self

    def __exit__(self, *args):
        # forget unlock times older than a day (longer than any counting window)
        now = time.time()
        self.data['unlocked'] = {k: v for k, v in self.data['unlocked'].items() if now - v < 86400}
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
    return {'locked': data.get('locked') or {}, 'unlocked': data.get('unlocked') or {}}


def record_lock(ip, service, attempts, users):
    with State() as state:
        state.data['locked'][str(ip)] = {
            'since': int(time.time()), 'service': service, 'attempts': attempts, 'users': users[-5:]
        }


def table_entries():
    """ :return: list of (address, cleared epoch) of the lockout table """
    out = subprocess.run([PFCTL, '-t', TABLE, '-T', 'show', '-v'], capture_output=True, text=True).stdout
    result = []
    for line in out.splitlines():
        if line.startswith('\t'):
            match = re.match(r'^\s*Cleared:\s+(.+)$', line)
            if match and result:
                try:
                    result[-1][1] = int(time.mktime(time.strptime(match.group(1).strip(), '%a %b %d %H:%M:%S %Y')))
                except ValueError:
                    pass
        elif line.strip():
            result.append([line.strip().lstrip('!'), 0])
    return [tuple(x) for x in result]


def unlock(addresses, reason, user=''):
    """ remove addresses from the lockout table; their failed login counters start again """
    current = {addr for addr, _ in table_entries()}
    done = []
    with State() as state:
        for addr in addresses:
            if addr not in current:
                continue
            subprocess.run([PFCTL, '-t', TABLE, '-T', 'delete', addr], capture_output=True)
            details = state.data['locked'].pop(addr, None) or {}
            state.data['unlocked'][addr] = time.time()
            log('unlock %s [using table %s] %s%s%s' % (
                addr, TABLE, reason, (' by %s' % user) if user else '',
                (' (locked for %s, %d failed logins)' % (details.get('service'), details.get('attempts', 0)))
                if details.get('service') else ''
            ))
            done.append(addr)
    return done


def rows():
    cfg = settings()
    state = read_state()
    result = []
    for addr, cleared in table_entries():
        details = state['locked'].get(addr) or {}
        # the table entry is the truth: details only while they belong to this lockout
        if details and cleared and abs(details.get('since', 0) - cleared) > 120:
            details = {}
        since = cleared or details.get('since') or 0
        result.append({
            'address': addr,
            'since': since,
            'service': details.get('service') or '',
            'attempts': details.get('attempts') or 0,
            'users': details.get('users') or [],
            'expires': since + cfg['duration'] if cfg['duration'] and since else 0,
            'whitelisted': whitelisted(addr.split('/')[0], cfg) if '/' not in addr else '',
        })
    result.sort(key=lambda r: r['since'], reverse=True)
    return result


def sweep():
    """ expire after the configured duration, remove addresses of the never-lock-out list """
    cfg = settings()
    now = time.time()
    expired = []
    allowed = []
    for addr, cleared in table_entries():
        if '/' not in addr and whitelisted(addr, cfg):
            allowed.append(addr)
        elif cfg['duration'] and cleared and now - cleared >= cfg['duration']:
            expired.append(addr)
    done = unlock(allowed, 'never-lock-out list') + unlock(expired, 'expired')
    # details of addresses no longer locked out (e.g. table flushed by hand or by a reboot)
    current = {addr for addr, _ in table_entries()}
    with State() as state:
        for addr in list(state.data['locked']):
            if addr not in current:
                del state.data['locked'][addr]
    return done


def main(argv):
    command = argv[1] if len(argv) > 1 else ''
    user = ''
    if command == 'list':
        cfg = settings()
        print(json.dumps({'status': 'ok', 'rows': rows(), 'settings': {
            'enabled': cfg['enabled'], 'attempts': cfg['attempts'], 'window': cfg['window'], 'duration': cfg['duration']
        }}))
    elif command in ('unlock', 'unlock_all'):
        if command == 'unlock':
            addresses = [a.strip() for a in (argv[2] if len(argv) > 2 else '').split(',') if a.strip()]
            user = argv[3] if len(argv) > 3 else ''
        else:
            addresses = [addr for addr, _ in table_entries()]
            user = argv[2] if len(argv) > 2 else ''
        valid = [a for a in addresses if _network(a) is not None]
        user = re.sub(r'[^A-Za-z0-9@._-]', '', user)[:64]
        print(json.dumps({'status': 'ok', 'unlocked': unlock(valid, 'manual', user)}))
    elif command == 'sweep':
        print(json.dumps({'status': 'ok', 'unlocked': sweep()}))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: lockout.py list|unlock ADDR[,ADDR]|unlock_all|sweep'}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
