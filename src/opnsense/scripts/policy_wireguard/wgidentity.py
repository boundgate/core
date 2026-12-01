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


    WireGuard user mapping (VPN > WireGuard, daemon(8) "policy_wireguard_ident", wgidentity.sh): a user-linked peer
    with a recent handshake maps its tunnel addresses to its user in the identity store (identity.py, source
    "wireguard", method "peer-key", server "<interface>/<peer>"), so policies with users / groups and the User Monitor
    see the device. A handshake older than STALE (WireGuard's REJECT_AFTER_TIME, 180 s) can not carry traffic: the
    row's lifetime ends then (ttl = STALE - age + slack). Rows of peers that lost their user or vanished are removed.

    Input: /var/db/ospolicy_wireguard/peers.json (Apply::exportPeers(), no secrets). Runtime: "wg show all
    latest-handshakes" only (never "dump": it carries the private keys). Every minute the apply's configuration part
    runs ("apply.php sync": peers of disabled / deleted / expired users are suspended).
"""

import json
import os
import signal
import subprocess
import sys
import syslog
import time

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_user')
import identity  # noqa: E402

PEERS = '/var/db/ospolicy_wireguard/peers.json'
DIRECTORY = '/var/db/ospolicy_wireguard/directory.json'
APPLY = '/usr/local/opnsense/scripts/policy_wireguard/apply.php'
SOURCE = 'wireguard'
METHOD = 'peer-key'
INTERVAL = 10
SLACK = 15
SYNC_EVERY = 60

running = True


def log(prio, msg):
    syslog.syslog(prio, msg)


def stop(*_args):
    global running
    running = False


def handshakes():
    """ {(device, pubkey): epoch} """
    out = subprocess.run(['/usr/bin/wg', 'show', 'all', 'latest-handshakes'], capture_output=True, text=True, timeout=15)
    result = {}
    for line in out.stdout.splitlines():
        parts = line.split('\t')
        if len(parts) >= 3 and parts[2].isdigit():
            result[(parts[0], parts[1])] = int(parts[2])
    return result


class Config:
    def __init__(self):
        self.mtime = None
        self.data = {'peers': {}}

    def load(self):
        try:
            mtime = os.stat(PEERS).st_mtime
        except OSError:
            self.data = {'peers': {}}
            return
        if mtime == self.mtime:
            return
        try:
            with open(PEERS) as handle:
                self.data = json.load(handle)
            self.mtime = mtime
        except (OSError, ValueError) as exc:
            log(syslog.LOG_WARNING, 'cannot read %s: %s' % (PEERS, exc))

    def user_groups(self, peer, directory):
        """ groups of the owner: the record / server groups from the apply, plus the directory groups (LDAP / AD) """
        groups = set(peer.get('groups', []))
        if peer.get('type') == 'ldap':
            entry = directory.accounts.get(account_key(peer.get('server', ''), peer.get('remote_name') or peer['user']))
            if entry:
                groups |= set(entry.get('groups', []))
        return sorted(groups)


def account_key(server, name):
    return ('%s|%s' % (server, name)).lower()


class Directory:
    """ state and groups of the LDAP / AD owners (DIRECTORY, read by the apply for suspensions): read every
        REFRESH seconds, when the set of accounts changes and on SIGHUP. A server that can not be asked keeps the
        last known state of its accounts (never a suspension because of a network error), with error / error_since.
    """
    REFRESH = 900

    def __init__(self):
        self.accounts = {}
        self.last = 0
        self.wanted = None
        self.force = False
        try:
            with open(DIRECTORY) as handle:
                self.accounts = json.load(handle).get('accounts', {})
        except (OSError, ValueError):
            self.accounts = {}

    @staticmethod
    def lookup(ldap, name):
        """ {found, disabled, memberof}: memberOf of the entry plus, on Active Directory, the nested groups """
        import ssl
        from ldap3 import Server, Connection, Tls, SUBTREE
        from ldap3.utils.conv import escape_filter_chars
        tls = Tls(validate=ssl.CERT_REQUIRED if ldap['verify'] else ssl.CERT_NONE,
                  ca_certs_file=ldap['ca_file'] if ldap['verify'] else None)
        server = Server(ldap['host'], port=ldap['port'], use_ssl=ldap['secure'] == 'ldaps', tls=tls, connect_timeout=5)
        conn = Connection(server, user=ldap['bind_dn'] or None, password=ldap['bind_pw'] or None, receive_timeout=10,
                          raise_exceptions=True)
        conn.open()
        if ldap['secure'] == 'starttls':
            conn.start_tls()
        conn.bind()
        try:
            flt = '(&(|(objectClass=user)(objectClass=person))(%s=%s))' % (ldap['user_attr'], escape_filter_chars(name))
            conn.search(ldap['base_dn'], flt, search_scope=SUBTREE, attributes=[ldap['group_attr'], 'userAccountControl'],
                        size_limit=2)
            if not conn.entries:
                return {'found': False, 'disabled': False, 'memberof': []}
            entry = conn.entries[0]
            attrs = entry.entry_attributes_as_dict
            memberof = [str(v) for v in attrs.get(ldap['group_attr'], [])]
            uac = attrs.get('userAccountControl', [0])
            disabled = bool(int(uac[0] if uac else 0) & 2)
            if ldap.get('ad'):
                # nested groups (LDAP_MATCHING_RULE_IN_CHAIN)
                conn.search(ldap['base_dn'], '(member:1.2.840.113556.1.4.1941:=%s)' % escape_filter_chars(entry.entry_dn),
                            search_scope=SUBTREE, attributes=['cn'], size_limit=500)
                memberof = sorted(set(memberof) | {e.entry_dn for e in conn.entries})
            return {'found': True, 'disabled': disabled, 'memberof': memberof}
        finally:
            conn.unbind()

    def refresh(self, cfg):
        """ :return: True when an account's found / disabled state changed (the apply has to run) """
        accounts = cfg.data.get('accounts', [])
        wanted = sorted(account_key(a['server'], a['name']) for a in accounts)
        now = time.time()
        if not (self.force or wanted != self.wanted or now - self.last >= self.REFRESH):
            return False
        self.force = False
        self.wanted = wanted
        self.last = now
        mapper = None
        changed = False
        result = {}
        for acc in accounts:
            key = account_key(acc['server'], acc['name'])
            old = self.accounts.get(key)
            ldap = (cfg.data.get('ldap') or {}).get(acc['server'])
            try:
                if not ldap:
                    raise ValueError('LDAP server %s not found' % acc['server'])
                state = self.lookup(ldap, acc['name'])
                if mapper is None:
                    import logon_ad
                    mapper = logon_ad.Groups({'groups': cfg.data.get('groups', []),
                                              'remote_users': cfg.data.get('remote_users', [])})
                state['groups'] = mapper.firewall_groups(acc['server'], acc['name'], state['memberof']) if state['found'] else []
                state.update({'server': acc['server'], 'name': acc['name'], 'checked': now, 'error': '', 'error_since': 0})
            except Exception as exc:  # unreachable / bind error: keep the last known state
                state = dict(old or {'server': acc['server'], 'name': acc['name'], 'checked': 0, 'found': True,
                                     'disabled': False, 'memberof': [], 'groups': []})
                if not state.get('error'):
                    state['error_since'] = now
                    log(syslog.LOG_WARNING, 'directory lookup of %s on %s failed, last known state kept: %s'
                        % (acc['name'], acc['server'], exc))
                state['error'] = str(exc)[:200]
            if old is None or (old.get('found'), old.get('disabled')) != (state.get('found'), state.get('disabled')):
                changed = changed or bool(state.get('checked'))
                if state.get('checked'):
                    log(syslog.LOG_NOTICE, 'directory account %s on %s: %s' % (acc['name'], acc['server'],
                        'not found' if not state['found'] else ('disabled' if state['disabled'] else 'active')))
            result[key] = state
        self.accounts = result
        os.makedirs(os.path.dirname(DIRECTORY), exist_ok=True)
        old_umask = os.umask(0o077)
        try:
            with open(DIRECTORY + '.tmp', 'w') as handle:
                json.dump({'accounts': result, 'time': now}, handle)
            os.rename(DIRECTORY + '.tmp', DIRECTORY)
        finally:
            os.umask(old_umask)
        return changed


def tick(cfg, db, seen, directory):
    cfg.load()
    stale = int(cfg.data.get('stale_after', 180))
    now = time.time()
    hs = handshakes()
    wanted = set()
    configured = set()
    changed = False
    for pubkey, peer in cfg.data.get('peers', {}).items():
        devices = [i['device'] for i in peer.get('interfaces', [])]
        for ip in peer.get('ips', []):
            configured.add((ip, peer['user']))
        latest = max([hs.get((dev, pubkey), 0) for dev in devices] or [0])
        if latest <= 0 or now - latest > stale:
            continue
        ttl = max(1, int(stale - (now - latest) + SLACK))
        groups = cfg.user_groups(peer, directory)
        # the device of the rows: the peer (IPv4 and IPv6 tunnel address = one device in the User Monitor)
        device_key = 'wg-' + peer.get('uuid', '')[:8]
        for ip in peer.get('ips', []):
            wanted.add((ip, peer['user']))
            state = identity.seen_logon(db, peer['user'], ip, groups, SOURCE, METHOD, peer.get('server', ''), ttl,
                                        replace=True, now=now)
            db.execute('UPDATE identities SET mac = ? WHERE source = ? AND ip = ? AND user = ? AND mac <> ?',
                       [device_key, SOURCE, ip, peer['user'], device_key])
            if state in ('new', 'changed'):
                changed = True
                if (ip, peer['user']) not in seen:
                    log(syslog.LOG_NOTICE, 'user %s mapped to %s (peer %s%s)' % (
                        peer['user'], ip, peer['peer'], ', ' + peer['server'] if peer.get('server') else ''))
    # rows of peers that are no longer linked to that user (unlinked, deleted, suspended)
    for row_id, ip, user in db.execute('SELECT id, ip, user FROM identities WHERE source = ?', [SOURCE]).fetchall():
        if (ip, user) not in configured:
            db.execute('DELETE FROM identities WHERE id = ?', [row_id])
            changed = True
            log(syslog.LOG_NOTICE, 'mapping of %s to %s removed (peer no longer linked)' % (user, ip))
    for key in seen - wanted:
        log(syslog.LOG_NOTICE, 'user %s on %s: handshake stale' % (key[1], key[0]))
    return changed, wanted


def main():
    syslog.openlog('policy_wireguard', syslog.LOG_PID, syslog.LOG_DAEMON)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    cfg = Config()
    directory = Directory()

    def hup(*_a):
        directory.force = True
    signal.signal(signal.SIGHUP, hup)
    seen = set()
    last_sync = 0
    db = identity.connect()
    while running:
        try:
            cfg.load()
            if directory.refresh(cfg):
                # an owner's account state changed: suspend / resume now
                subprocess.run([APPLY, 'sync'], capture_output=True, timeout=120)
                cfg.load()
            changed, seen = tick(cfg, db, seen, directory)
            now = time.time()
            if changed or now - last_sync >= SYNC_EVERY:
                identity.sync_tables(db)
            if now - last_sync >= SYNC_EVERY:
                last_sync = now
                subprocess.run([APPLY, 'sync'], capture_output=True, timeout=120)
        except Exception as exc:
            log(syslog.LOG_ERR, 'tick failed: %s' % exc)
            time.sleep(INTERVAL)
            try:
                db = identity.connect()
            except Exception:
                pass
        for _i in range(INTERVAL * 2):
            if not running:
                break
            time.sleep(0.5)


def cleanup():
    """ no user-linked peer left (collector stopped): end every WireGuard mapping now """
    db = identity.connect()
    removed = db.execute('DELETE FROM identities WHERE source = ?', [SOURCE]).rowcount or 0
    if removed:
        identity.sync_tables(db)
    return removed


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'cleanup':
        print(json.dumps({'removed': cleanup()}))
    else:
        main()
