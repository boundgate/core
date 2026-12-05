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
    High Availability cluster daemon (System > High Availability, boundgate/docs-internal/ha-design.md 3.3 - 3.7):

    - discovery: neighbours on the heartbeat (IPv6 link-local), an outgoing join (password derived from the HA
      password, SSH_ASKPASS) tells each neighbour who we are and shows its identity; a neighbour becomes a member
      only through its own inbound join (its password checked by our sshd), so keys are never taken from an
      unauthenticated answer
    - founder rule: a unit that is not part of a cluster yet stays demoted ("fresh") until it received the cluster's
      configuration; with no cluster around it founds one (alone after 60 s, or the best of several new units)
    - the primary pushes its configuration to every member on change (config syshook trigger) and when a member's
      checksum differs (checked every 5 minutes)
    - member status every 10 s, pfsync watchdog (a bulk update that never completes keeps the unit demoted)
"""

import hashlib
import json
import os
import re
import signal
import subprocess
import syslog
import time
import xml.etree.ElementTree as ET

STATE = '/var/db/policyha'
RUN = '/var/run/policyha'
KEYS = '/conf/policyha'
SCRIPTS = '/usr/local/opnsense/scripts/policy_ha'
HB = 'hb0'
PORT = '703'
LOOP = 5
FOUND_AFTER = 60
CHECK_EVERY = 300
STATUS_EVERY = 10
PFSYNC_GRACE = 90

reload_requested = False


def log(msg, prio=syslog.LOG_NOTICE):
    syslog.syslog(prio, msg)


def run(cmd, data=None, timeout=20, env=None):
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout, env=env, start_new_session=True)
        return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')
    except (subprocess.TimeoutExpired, OSError) as e:
        return 255, '', str(e)


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, data, mode=0o600):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def settings():
    s = {'mode': 'standalone', 'group_id': 1, 'group_name': '', 'priority': 128, 'session_sync': True,
         'hb_ports': [], 'linkmon_targets': [], 'linkmon_threshold': 3, 'linkmon_flip': 60, 'kea4': False,
         'dnsmasq': False}
    try:
        root = ET.parse('/conf/config.xml').getroot()
    except (OSError, ET.ParseError):
        return s
    g = root.find('OPNsense/PolicyHa/general')
    if g is not None:
        s['mode'] = g.findtext('mode') or 'standalone'
        s['group_id'] = int(g.findtext('group_id') or 1)
        s['group_name'] = g.findtext('group_name') or ''
        s['session_sync'] = (g.findtext('session_sync') or '1') != '0'
        s['hb_ports'] = [p for p in (g.findtext('hb_ports') or '').split(',') if p]
        s['linkmon_targets'] = [t for t in (g.findtext('linkmon_targets') or '').split(',') if t]
        s['linkmon_threshold'] = int(g.findtext('linkmon_threshold') or 3)
        s['linkmon_flip'] = int(g.findtext('linkmon_flip') or 60)
    s['kea4'] = (root.findtext('OPNsense/Kea/dhcp4/general/enabled') or '0') == '1'
    s['dnsmasq'] = (root.findtext('dnsmasq/enable') or '0') == '1'
    loc = root.find('OPNsense/PolicyHaLocal')
    if loc is not None and (loc.findtext('priority') or '') != '':
        s['priority'] = int(loc.findtext('priority'))
    return s


def own_ll():
    rc, out, _ = run(['/sbin/ifconfig', HB, 'inet6'])
    m = re.search(r'inet6 (fe80::[0-9a-f:]+)%', out)
    return m.group(1) if m else ''


def role(group_id):
    rc, out, _ = run(['/sbin/ifconfig', HB])
    m = re.search(r'carp: (\w+) vhid %d ' % group_id, out)
    if not m:
        return 'init'
    return {'MASTER': 'primary', 'BACKUP': 'secondary'}.get(m.group(1), 'init')


def neighbours(mine):
    run(['/sbin/ping6', '-c', '2', '-i', '0.2', '-W', '1', 'ff02::1%' + HB], timeout=5)
    rc, out, _ = run(['/usr/sbin/ndp', '-an'])
    found = set()
    for line in out.splitlines():
        m = re.match(r'(fe80::[0-9a-f:]+)%' + HB + r'\s', line)
        if m and m.group(1) != mine:
            found.add(m.group(1))
    return sorted(found)


def mismatch(me, peer):
    """ reason why a peer can not join (None: it matches) """
    if peer.get('group_id') != me.get('group_id'):
        return 'group ID %s differs' % peer.get('group_id')
    if peer.get('group_name') != me.get('group_name'):
        return 'group name "%s" differs' % peer.get('group_name')
    if peer.get('mode') != me.get('mode'):
        return 'mode %s differs' % peer.get('mode')
    if peer.get('version') != me.get('version'):
        return 'version %s differs (ours %s)' % (peer.get('version'), me.get('version'))
    if sorted(peer.get('ports') or []) != sorted(me.get('ports') or []):
        return 'heartbeat ports %s differ' % ','.join(peer.get('ports') or [])
    if not re.match(r'^[0-9a-f-]{8,64}$', str(peer.get('hostid', ''))):
        return 'no host ID'
    if peer.get('hostid') == me.get('hostid'):
        return 'same host ID as this unit (cloned installation)'
    return None


class Daemon:
    def __init__(self):
        self.members = load_json(STATE + '/members.json', {})     # hostid -> identity (accepted through inbound join)
        self.runtime = {}       # hostid -> {reachable, status, last_seen, pushed, push_error}
        self.issues = {}        # ll -> reason
        self.tried = {}         # ll -> last outgoing join
        self.last_check = 0
        self.last_status = 0
        self.last_push = None
        self.pfsync_bad_since = None
        self.s = settings()
        self.started = time.time()
        self.linkmon = {}
        self.last_linkmon = 0
        self.kea_restart = 0

    # ---------------------------------------------------------------------------------------------- identity

    def identity(self):
        ident = load_json(STATE + '/identity.json', {})
        ident['joined'] = os.path.exists(STATE + '/joined')
        ident['priority'] = self.s['priority']
        return ident

    def ssh(self, member, verb, data=None, timeout=30):
        keys = ['-i', KEYS + '/id_ed25519']
        if os.path.exists(KEYS + '/id_ed25519.old'):
            keys += ['-i', KEYS + '/id_ed25519.old']   # until every member has the new key (password change)
        cmd = ['/usr/local/bin/ssh', '-p', PORT] + keys + ['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
               '-o', 'ConnectTimeout=5', '-o', 'UserKnownHostsFile=' + STATE + '/known_hosts',
               '-o', 'HostKeyAlias=member-' + member['hostid'], '-o', 'StrictHostKeyChecking=yes', '-o', 'LogLevel=ERROR',
               'boundgate-ha@%s%%%s' % (member['ll'], HB), verb]
        return run(cmd, data=data, timeout=timeout)

    # ---------------------------------------------------------------------------------------------- services

    def kea(self, command):
        """ one command on the local kea-dhcp4 control socket, the answer (dict) or None """
        import socket
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect('/var/run/kea/kea4-ctrl-socket')
            sock.sendall(json.dumps({'command': command}).encode())
            data = b''
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
                try:
                    return json.loads(data)
                except ValueError:
                    continue
        except OSError:
            return None
        finally:
            try:
                sock.close()
            except Exception:
                pass
        return None

    def services(self, current):
        """ services of the primary only (DHCP / router advertisements of dnsmasq), Kea serving role """
        if self.s['dnsmasq']:
            rc, _, _ = run(['/usr/local/etc/rc.d/dnsmasq', 'status'])
            if current == 'secondary' and rc == 0:
                log('HA: secondary: dnsmasq (DHCP / router advertisements) stopped, it runs on the primary only', syslog.LOG_NOTICE)
                run(['/usr/local/etc/rc.d/dnsmasq', 'stop'])
            elif current == 'primary' and rc != 0:
                log('HA: primary: starting dnsmasq (DHCP / router advertisements)', syslog.LOG_NOTICE)
                run(['/usr/local/sbin/configctl', 'dnsmasq', 'start'])
        if self.s['kea4']:
            hb = self.kea('ha-heartbeat')
            if not hb or hb.get('result') != 0:
                return
            args = hb.get('arguments') or {}
            state, scopes = args.get('state'), args.get('scopes') or []
            if state == 'terminated' and time.time() - self.kea_restart > 300:
                # Kea stops its lease synchronisation when the clocks of the units differ by more than 60 s; it is
                # restarted every 5 minutes until NTP brought the clocks together again
                self.kea_restart = time.time()
                log('HA: DHCP (Kea) lease synchronisation stopped (clocks of the units differ by more than a minute, '
                    'check NTP); restarting it', syslog.LOG_ERR)
                run(['/usr/local/sbin/configctl', 'kea', 'restart'], timeout=60)
            elif current == 'primary' and state == 'in-maintenance' and time.time() - self.kea_restart > 60:
                # the former primary put us in maintenance and is gone now: a restarted server detects the partner
                # as down and serves (a server in maintenance never takes over by itself)
                self.kea_restart = time.time()
                log('HA: DHCP (Kea) was in maintenance on the new primary, restarting it to take over', syslog.LOG_WARNING)
                run(['/usr/local/sbin/configctl', 'kea', 'restart'], timeout=60)
            elif current == 'primary' and not scopes and state in ('hot-standby', 'ready'):
                res = self.kea('ha-maintenance-start') or {}
                log('HA: DHCP (Kea) serving role moved to this primary: %s' % res.get('text', 'no answer'), syslog.LOG_NOTICE)
            elif current == 'secondary' and state == 'partner-in-maintenance':
                res = self.kea('ha-maintenance-cancel') or {}
                log('HA: DHCP (Kea) handed back to the primary: %s' % res.get('text', 'no answer'), syslog.LOG_NOTICE)

    def kea_reconfigure(self):
        """ members changed: the Kea HA peers follow (Cluster::keaHaRecord) """
        if self.s['kea4']:
            run(['/usr/local/sbin/configctl', 'template', 'reload', 'OPNsense/Kea'], timeout=60)
            run(['/usr/local/sbin/configctl', 'kea', 'restart'], timeout=60)
            log('HA: DHCP (Kea) peers updated', syslog.LOG_INFO)

    # ---------------------------------------------------------------------------------------------- link monitors

    def link_monitors(self, current):
        """
        remote link monitors: the primary pings the targets; a target lost threshold times in a row demotes the unit
        (the secondary takes over). The demotion is held for the flip timeout, so the role does not bounce while the
        link flaps; a secondary can not test (no addresses on the data interfaces), it only lets the hold expire.
        """
        now = time.time()
        state = self.linkmon
        if state.get('since') and now - state['since'] >= self.s['linkmon_flip'] * 60:
            log('HA: link monitor hold time over', syslog.LOG_INFO)
            state.clear()
            run(['/usr/local/bin/php', SCRIPTS + '/demote.php', 'linkmon', '0'])
        if current != 'primary' or not self.s['linkmon_targets'] or state.get('since'):
            return
        down = []
        for target in self.s['linkmon_targets']:
            ping = '/sbin/ping6' if ':' in target else '/sbin/ping'
            rc, _, _ = run([ping, '-c', '1', '-W', '1000' if ping == '/sbin/ping' else '1', target], timeout=5)
            fails = state.setdefault('fails', {})
            fails[target] = 0 if rc == 0 else fails.get(target, 0) + 1
            if fails[target] >= self.s['linkmon_threshold']:
                down.append(target)
        state['down'] = down
        if down:
            log('HA: link monitor: %s not reachable, handing over the primary role' % ', '.join(down), syslog.LOG_WARNING)
            state['since'] = now
            run(['/usr/local/bin/php', SCRIPTS + '/demote.php', 'sticky', '0'])
            run(['/usr/local/bin/php', SCRIPTS + '/demote.php', 'linkmon', '240'])

    def write_keys(self):
        with open(STATE + '/authorized_keys.tmp', 'w') as f:
            for m in self.members.values():
                f.write('restrict %s\n' % m['pubkey'])
        os.chmod(STATE + '/authorized_keys.tmp', 0o644)
        os.replace(STATE + '/authorized_keys.tmp', STATE + '/authorized_keys')
        with open(STATE + '/known_hosts.tmp', 'w') as f:
            for m in self.members.values():
                f.write('member-%s %s\n' % (m['hostid'], ' '.join(m['hostkey'].split()[:2])))
        os.replace(STATE + '/known_hosts.tmp', STATE + '/known_hosts')

    # ---------------------------------------------------------------------------------------------- discovery

    def discover(self, me):
        ll = me.get('ll') or own_ll()
        if not ll:
            return
        known = {m['ll']: h for h, m in self.members.items()}
        if os.path.exists(STATE + '/rejoin'):
            os.unlink(STATE + '/rejoin')
            self.tried = {}
        if os.path.exists(KEYS + '/id_ed25519.old'):
            # the HA password changed: join every member again (every 30 s) until all of them take our new key
            # (retire_old_key() removes the previous key then)
            known = {}
        env = dict(os.environ, SSH_ASKPASS=SCRIPTS + '/askpass.sh', SSH_ASKPASS_REQUIRE='force', DISPLAY=':0')
        for n in neighbours(ll):
            if n in known and self.runtime.get(known[n], {}).get('reachable'):
                continue
            if time.time() - self.tried.get(n, 0) < 30:
                continue
            self.tried[n] = time.time()
            cmd = ['/usr/local/bin/ssh', '-p', PORT, '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                   '-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no',
                   '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
                   'boundgate-join@%s%%%s' % (n, HB)]
            rc, out, err = run(cmd, data=(json.dumps(me) + '\n').encode(), timeout=20, env=env)
            if rc != 0:
                if 'Permission denied' in err:
                    self.issues[n] = 'HA password or group ID differs'
                elif 'Connection refused' in err or 'timed out' in err.lower():
                    self.issues[n] = 'no cluster service (High Availability not enabled there?)'
                else:
                    self.issues[n] = (err.strip().splitlines() or ['join failed'])[-1][:200]
                continue
            try:
                peer = json.loads(out.strip().splitlines()[0])
            except (ValueError, IndexError):
                self.issues[n] = 'no identity received'
                continue
            reason = mismatch(me, peer)
            if reason:
                self.issues[n] = '%s: %s' % (peer.get('hostname', n), reason)
                log('HA: %s (%s) can not join: %s' % (peer.get('hostname'), n, reason), syslog.LOG_WARNING)
            else:
                self.issues.pop(n, None)

    def inbox(self, me):
        changed = False
        try:
            files = os.listdir(STATE + '/inbox')
        except OSError:
            return
        for name in files:
            path = STATE + '/inbox/' + name
            peer = load_json(path, None)
            try:
                os.unlink(path)
            except OSError:
                pass
            if not isinstance(peer, dict):
                continue
            reason = mismatch(me, peer)
            if reason:
                self.issues[peer.get('ll', name)] = '%s: %s' % (peer.get('hostname', '?'), reason)
                continue
            if not re.match(r'^ssh-ed25519 [A-Za-z0-9+/=]+', str(peer.get('pubkey', ''))) or \
                    not re.match(r'^ssh-ed25519 [A-Za-z0-9+/=]+', str(peer.get('hostkey', ''))) or \
                    not re.match(r'^fe80::[0-9a-f:]+$', str(peer.get('ll', ''))):
                continue
            old = self.members.get(peer['hostid'])
            keep = ['hostid', 'hostname', 'll', 'pubkey', 'hostkey', 'version', 'priority', 'joined', 'enabled_at']
            entry = {k: peer.get(k) for k in keep}
            if old is None:
                if len(self.members) >= 15:
                    log('HA: %s can not join: the cluster has 16 members' % peer.get('hostname'), syslog.LOG_WARNING)
                    continue
                log('HA: %s (%s) joined the cluster' % (peer.get('hostname'), peer.get('ll')), syslog.LOG_WARNING)
                entry['accepted'] = int(time.time())
            else:
                entry['accepted'] = old.get('accepted', int(time.time()))
            self.members[peer['hostid']] = entry
            self.issues.pop(peer.get('ll'), None)
            changed = True
        if changed:
            save_json(STATE + '/members.json', self.members)
            self.write_keys()
            self.kea_reconfigure()

    # ---------------------------------------------------------------------------------------------- founder rule

    def founder(self, me):
        if os.path.exists(STATE + '/joined'):
            return
        peers = [self.runtime.get(h, {}).get('status') or m for h, m in self.members.items()]
        if any(p.get('joined') for p in peers):
            return  # a cluster exists: wait for its configuration (receive.php marks us joined)
        enabled_at = me.get('enabled_at') or self.started
        if not peers:
            if time.time() - max(enabled_at, self.started) < FOUND_AFTER:
                return
        else:
            def rank(p):
                return (-int(p.get('priority') or 0), int(p.get('enabled_at') or 0), str(p.get('hostid')))
            if min([me] + peers, key=rank) is not me:
                return
        open(STATE + '/joined', 'w').close()
        run(['/usr/local/bin/php', SCRIPTS + '/demote.php', 'fresh', '0'])
        log('HA: founded the cluster "%s" (group %s)' % (self.s['group_name'], self.s['group_id']), syslog.LOG_WARNING)
        # the shared addresses become CARP addresses now (plain while the unit had not joined)
        subprocess.Popen(['/usr/local/etc/rc.reload_all'], start_new_session=True, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)

    # ---------------------------------------------------------------------------------------------- status / push

    def poll_members(self):
        for h, m in self.members.items():
            rc, out, err = self.ssh(m, 'status', timeout=15)
            rt = self.runtime.setdefault(h, {})
            if rc == 0:
                try:
                    st = json.loads(out)
                except ValueError:
                    st = None
                if st is not None:
                    if not rt.get('reachable'):
                        log('HA: member %s reachable' % m['hostname'], syslog.LOG_INFO)
                    rt.update(reachable=True, status=st, last_seen=int(time.time()), error=None)
                    if st.get('ll') and st.get('ll') != m['ll']:
                        m['ll'] = st['ll']
                    continue
            if rt.get('reachable', True):
                log('HA: member %s not reachable: %s' % (m['hostname'], (err.strip() or 'no answer')[:200]), syslog.LOG_WARNING)
            rt.update(reachable=False, error=(err.strip() or 'no answer')[:200])

    def config_blob(self):
        with open('/conf/config.xml', 'rb') as f:
            xml = f.read()
        return xml, hashlib.sha256(xml).hexdigest()

    def push(self, force_check):
        try:
            if time.time() - os.path.getmtime('/conf/config.xml') < 2:
                return  # debounce: wait until saves settle
        except OSError:
            return
        xml, digest = self.config_blob()
        me = self.identity()
        for h, m in self.members.items():
            rt = self.runtime.setdefault(h, {})
            if not rt.get('reachable'):
                continue
            remote = (rt.get('status') or {}).get('config_sha256')
            if force_check:
                rc, out, _ = self.ssh(m, 'checksum', timeout=15)
                if rc == 0:
                    remote = out.strip()
            if remote == digest or rt.get('pushed') == digest and not force_check:
                continue
            head = 'BGHA1 %s %s %s\n' % (me.get('hostname', 'primary'), me.get('version', ''), digest)
            rc, out, err = self.ssh(m, 'push-config', data=head.encode() + xml, timeout=120)
            res = {}
            try:
                res = json.loads(out.strip().splitlines()[-1]) if out.strip() else {}
            except (ValueError, IndexError):
                pass
            if rc == 0 and res.get('result') == 'ok':
                rt.update(pushed=digest, push_error=None, push_time=int(time.time()))
                self.last_push = int(time.time())
                log('HA: configuration sent to %s' % m['hostname'], syslog.LOG_NOTICE)
            else:
                msg = res.get('message') or err.strip() or 'push failed'
                rt.update(push_error=msg[:300])
                log('HA: configuration not accepted by %s: %s' % (m['hostname'], msg[:300]), syslog.LOG_ERR)

    def pfsync_watchdog(self):
        if not self.s['session_sync'] or not any(r.get('reachable') for r in self.runtime.values()):
            self.pfsync_bad_since = None
            return
        rc, out, _ = run(['/sbin/ifconfig', 'pfsync0'])
        if 'syncdev: ' + HB not in out or 'syncok: 1' in out:
            self.pfsync_bad_since = None
            return
        if self.pfsync_bad_since is None:
            self.pfsync_bad_since = time.time()
        elif time.time() - self.pfsync_bad_since > PFSYNC_GRACE:
            log('HA: session synchronisation did not complete, requesting a new bulk update', syslog.LOG_WARNING)
            run(['/sbin/ifconfig', 'pfsync0', 'syncdev', HB])
            self.pfsync_bad_since = time.time()

    def retire_old_key(self):
        """ after a password change: the previous key goes once every member answers with the new one """
        old = KEYS + '/id_ed25519.old'
        if not os.path.exists(old) or not self.members:
            return
        for m in self.members.values():
            cmd = ['/usr/local/bin/ssh', '-p', PORT, '-i', KEYS + '/id_ed25519', '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                   '-o', 'ConnectTimeout=5', '-o', 'UserKnownHostsFile=' + STATE + '/known_hosts',
                   '-o', 'HostKeyAlias=member-' + m['hostid'], '-o', 'StrictHostKeyChecking=yes', '-o', 'LogLevel=ERROR',
                   'boundgate-ha@%s%%%s' % (m['ll'], HB), 'ping']
            if run(cmd, timeout=15)[0] != 0:
                return
        os.unlink(old)
        log('HA: every member uses the new cluster key, the previous key is removed', syslog.LOG_NOTICE)

    def write_runtime(self, me, current_role):
        members = []
        for h, m in self.members.items():
            rt = self.runtime.get(h, {})
            st = rt.get('status') or {}
            members.append({
                'hostid': h, 'hostname': st.get('hostname') or m.get('hostname'), 'll': m.get('ll'),
                'priority': st.get('priority', m.get('priority')), 'version': st.get('version') or m.get('version'),
                'role': st.get('role') if rt.get('reachable') else 'unreachable', 'reachable': bool(rt.get('reachable')),
                'last_seen': rt.get('last_seen'), 'uptime': st.get('uptime'), 'error': rt.get('error'),
                'config_sha256': st.get('config_sha256'), 'push_error': rt.get('push_error'),
                'push_time': rt.get('push_time'), 'pfsync': st.get('pfsync'), 'joined': st.get('joined'),
            })
        save_json(RUN + '/members.json', {
            'role': current_role, 'members': members, 'issues': [{'neighbour': k, 'reason': v} for k, v in self.issues.items()],
            'neighbours': sorted(self.tried.keys()), 'last_push': self.last_push, 'updated': int(time.time()),
            'linkmon': {'down': self.linkmon.get('down', []), 'since': self.linkmon.get('since'),
                        'targets': self.s['linkmon_targets']},
        }, 0o644)

    # ---------------------------------------------------------------------------------------------- main loop

    def loop(self):
        global reload_requested
        os.makedirs(RUN, exist_ok=True)
        trigger = RUN + '/push.trigger'
        last_trigger = 0
        while True:
            if reload_requested:
                reload_requested = False
                self.s = settings()
                self.members = load_json(STATE + '/members.json', {})
                self.runtime = {h: r for h, r in self.runtime.items() if h in self.members}
                self.write_keys()
            if self.s['mode'] == 'standalone':
                time.sleep(LOOP)
                continue
            me = self.identity()
            try:
                self.inbox(me)
                self.discover(me)
                now = time.time()
                if now - self.last_status >= STATUS_EVERY:
                    self.last_status = now
                    self.poll_members()
                    self.pfsync_watchdog()
                    run(['/usr/local/bin/php', SCRIPTS + '/link_event.php'])
                self.founder(me)
                current = role(self.s['group_id'])
                self.services(current)
                if now - self.last_linkmon >= STATUS_EVERY:
                    self.last_linkmon = now
                    self.link_monitors(current)
                self.retire_old_key()
                if current == 'primary' and os.path.exists(STATE + '/joined'):
                    # every loop: push() only connects when the configuration changed since the last push to a
                    # member; the trigger (config syshook, role change) forces a checksum comparison as well
                    tmtime = os.path.getmtime(trigger) if os.path.exists(trigger) else 0
                    check = now - self.last_check >= CHECK_EVERY or tmtime != last_trigger
                    if check:
                        self.last_check = now
                        last_trigger = tmtime
                    self.push(check)
                self.write_runtime(me, current)
            except Exception as e:  # keep the cluster running, report the problem
                log('HA: daemon error: %r' % e, syslog.LOG_ERR)
            time.sleep(LOOP)


def on_hup(signum, frame):
    global reload_requested
    reload_requested = True


if __name__ == '__main__':
    syslog.openlog('policy_ha', syslog.LOG_PID, syslog.LOG_LOCAL4)
    signal.signal(signal.SIGHUP, on_hup)
    log('HA: cluster daemon started', syslog.LOG_INFO)
    Daemon().loop()
