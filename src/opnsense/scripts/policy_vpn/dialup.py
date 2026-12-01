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
    Dial-up (remote access) IPsec tunnels: users of connected clients (see library PolicyVpn\\Dialup).

      dialup.py up        updown hook (environment of strongSwan's updown: PLUTO_CONNECTION, PLUTO_UNIQUEID,
                          PLUTO_XAUTH_ID, PLUTO_PEER_SOURCEIP*): the client is authorized (user group of the
                          tunnel, a policy of the tunnel's interface admits the user; dialup_auth.php), refused
                          clients are disconnected at once, admitted users become identity rows (source "ipsec")
      dialup.py down      updown hook: the client's identity rows are removed
      dialup.py sync      identity rows follow the connected clients (cron every minute while dial-up tunnels exist)
      dialup.py disconnect <tunnel> <IKE SA unique id>    end one client's connection (monitor)
"""

import ipaddress
import json
import os
import subprocess
import sys
import syslog
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_user')
import identity  # noqa: E402

CONFIG = '/conf/config.xml'
SOURCE = 'ipsec'
AUTH = '/usr/local/opnsense/scripts/policy_vpn/dialup_auth.php'
# rows live as long as the connection (removed on down / by sync), the lifetime only bounds a missed down event
TTL = 7 * 86400


def text(value):
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    if isinstance(value, list):
        return [text(v) for v in value]
    return value


def session():
    try:
        import vici
        return vici.Session()
    except (OSError, ImportError):
        return None


def dialup_tunnels():
    """ names of the enabled dial-up tunnels """
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return set()
    return {(t.findtext('name') or '') for t in root.findall('./OPNsense/PolicyVpn/tunnels/tunnel')
            if t.findtext('type') == 'dialup' and t.findtext('enabled') == '1'}


def host(value):
    try:
        return str(ipaddress.ip_address((value or '').split('/')[0].strip()))
    except ValueError:
        return None


def live_sas(s, names):
    """ connected clients: {unique id: {tunnel, user, vips, remote}} """
    result = {}
    for sas in s.list_sas():
        for name, sa in sas.items():
            name = text(name)
            if name not in names:
                continue
            uid = text(sa.get('uniqueid', b''))
            user = text(sa.get('remote-eap-id', b'')) or text(sa.get('remote-xauth-id', b''))
            vips = [h for h in (host(v) for v in text(sa.get('remote-vips', []))) if h]
            result[uid] = {'tunnel': name, 'user': user, 'vips': vips, 'remote': text(sa.get('remote-host', b''))}
    return result


def terminate(uid):
    s = session()
    if s is None:
        return False
    try:
        for _ in s.terminate({'ike-id': int(uid), 'timeout': 5000, 'force': True}):
            pass
        return True
    except Exception as exc:  # noqa: BLE001 (vici raises CommandException)
        syslog.syslog(syslog.LOG_WARNING, 'IPsec dial-up: disconnect of IKE SA %s failed: %s' % (uid, exc))
        return False


def authorize(tunnel, user):
    try:
        out = subprocess.run([AUTH, tunnel, user], capture_output=True, text=True, timeout=60).stdout
        return json.loads(out.strip().splitlines()[-1])
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {'ok': False, 'reason': 'authorization failed to run'}


def remove_vips(db, vips):
    removed = 0
    for ip in vips:
        removed += db.execute('DELETE FROM identities WHERE source = ? AND ip = ?', [SOURCE, ip]).rowcount or 0
    return removed


def env_vips():
    return sorted({h for k, v in os.environ.items() if k.startswith('PLUTO_PEER_SOURCEIP') for h in [host(v)] if h})


MARKS = '/var/run/ospolicy-dialup'


def first_call(uid, verb):
    """ strongSwan calls the updown script once per traffic selector pair: only the first call of an IKE SA's
        up (marker created) or down (marker removed) does the work """
    if not uid.isdigit():
        return True
    os.makedirs(MARKS, mode=0o700, exist_ok=True)
    mark = os.path.join(MARKS, uid)
    if verb == 'up':
        try:
            os.close(os.open(mark, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            return True
        except FileExistsError:
            return False
    try:
        os.remove(mark)
        return True
    except FileNotFoundError:
        return False


def up():
    tunnel = os.environ.get('PLUTO_CONNECTION', '')
    uid = os.environ.get('PLUTO_UNIQUEID', '')
    if not first_call(uid, 'up'):
        return
    user = os.environ.get('PLUTO_XAUTH_ID', '')
    peer = os.environ.get('PLUTO_PEER', '')
    vips = env_vips()
    if not vips and uid:
        s = session()
        if s is not None:
            vips = live_sas(s, {tunnel}).get(uid, {}).get('vips', [])
    res = authorize(tunnel, user)
    if not res.get('ok'):
        syslog.syslog(syslog.LOG_WARNING, 'IPsec dial-up %s: client %s (%s) refused and disconnected: %s' % (
            tunnel, user or '-', peer, res.get('reason', '')))
        if uid.isdigit():
            terminate(uid)
        return
    if not res.get('user'):
        syslog.syslog(syslog.LOG_NOTICE, 'IPsec dial-up %s: client %s connected (%s), address %s' % (
            tunnel, peer, res.get('method', ''), ', '.join(vips)))
        return
    db = identity.connect()
    for ip in vips:
        identity.seen_logon(db, res['user'], ip, res.get('groups', []), SOURCE, res.get('method', ''),
                            res.get('server', ''), TTL, replace=True)
        db.execute('UPDATE identities SET mac = ? WHERE source = ? AND ip = ?', ['ipsec-%s' % uid, SOURCE, ip])
    db.commit()
    identity.sync_tables(db)
    syslog.syslog(syslog.LOG_NOTICE, 'IPsec dial-up %s: user %s signed in from %s (%s, %s), address %s, groups %s' % (
        tunnel, res['user'], peer, res.get('method', ''), res.get('server', ''), ', '.join(vips),
        ', '.join(res.get('groups', [])) or '-'))


def down():
    if not first_call(os.environ.get('PLUTO_UNIQUEID', ''), 'down'):
        return
    vips = env_vips()
    if not vips:
        return
    db = identity.connect()
    if remove_vips(db, vips):
        db.commit()
        identity.sync_tables(db)
    syslog.syslog(syslog.LOG_NOTICE, 'IPsec dial-up %s: client %s disconnected, address %s' % (
        os.environ.get('PLUTO_CONNECTION', ''), os.environ.get('PLUTO_XAUTH_ID', '') or os.environ.get('PLUTO_PEER', ''),
        ', '.join(vips)))


def sync():
    s = session()
    db = identity.connect()
    rows = db.execute('SELECT id, ip FROM identities WHERE source = ?', [SOURCE]).fetchall()
    if s is None:
        live = set()
    else:
        live = {ip for sa in live_sas(s, dialup_tunnels()).values() for ip in sa['vips']}
    if s is not None and os.path.isdir(MARKS):
        uids = set(live_sas(s, dialup_tunnels()).keys())
        for mark in os.listdir(MARKS):
            if mark not in uids:
                try:
                    os.remove(os.path.join(MARKS, mark))
                except OSError:
                    pass
    removed = 0
    for rid, ip in rows:
        if ip not in live:
            db.execute('DELETE FROM identities WHERE id = ?', [rid])
            removed += 1
    db.commit()
    if removed:
        identity.sync_tables(db)
    return {'result': 'ok', 'removed': removed, 'clients': len(live)}


def disconnect(tunnel, uid):
    s = session()
    if s is None or not uid.isdigit():
        return {'result': 'failed', 'message': 'not connected'}
    sa = live_sas(s, {tunnel}).get(uid)
    if sa is None:
        return {'result': 'failed', 'message': 'not connected'}
    if not terminate(uid):
        return {'result': 'failed', 'message': 'disconnect failed'}
    db = identity.connect()
    if remove_vips(db, sa['vips']):
        db.commit()
        identity.sync_tables(db)
    syslog.syslog(syslog.LOG_NOTICE, 'IPsec dial-up %s: user %s disconnected from the monitor' % (tunnel, sa['user'] or sa['remote']))
    return {'result': 'ok'}


if __name__ == '__main__':
    syslog.openlog('policy_vpn', syslog.LOG_PID, syslog.LOG_DAEMON)
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'up':
        up()
    elif cmd == 'down':
        down()
    elif cmd == 'sync':
        print(json.dumps(sync()))
    elif cmd == 'disconnect' and len(sys.argv) > 3:
        print(json.dumps(disconnect(sys.argv[2], sys.argv[3])))
    else:
        print(json.dumps({'result': 'failed', 'message': 'usage'}))
