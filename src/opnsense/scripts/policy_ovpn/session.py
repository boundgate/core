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


    --------------------------------------------------------------------------------------
    VPN > OpenVPN (managed stock instances, see PolicyOvpn\Apply): users of remote access instances in the identity
    store, runtime state of every instance for Dashboard > OpenVPN Monitor.

    usage:
        session.py learn <server> <op> <address> [<common name>]   learn-address event (stock ovpn_event.py) of a
                                                                   remote access instance: add / update -> identity
                                                                   row of the user (source openvpn, groups from the
                                                                   sign-in, see PolicyOvpn\Session), delete -> removed
        session.py disconnect <server>       client-disconnect event: rows of the client gone
        session.py sync                      rows follow the connected clients (cron every minute, monitor)
        session.py status                    JSON {now, instances: [{stock, name, role, type, device, enabled, running,
                                             state, remote, local, address, bytes_received, bytes_sent, since,
                                             clients: [{id, user, groups, method, server, real_address, address,
                                             address6, bytes_received, bytes_sent, since, cipher}]}]}
        session.py kill <stock uuid> <client id>   disconnect a client (management "client-kill ... HALT")

    Only managed instances are handled (<server> = vpnid or stock uuid); other OpenVPN instances are ignored.
    The management socket takes one client at a time (also used by the stock status pages): retried briefly.
"""

import hashlib
import ipaddress
import json
import os
import socket
import sys
import syslog
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_user')
import identity  # noqa: E402

CONFIG = '/conf/config.xml'
SESSIONS = '/var/db/ospolicy_ovpn/sessions'
SOURCE = 'openvpn'


def instances():
    """ managed instances: list of {stock, vpnid, name, role, type, device, enabled, socket, ttl} """
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return []
    vpnids = {}
    for inst in root.findall('./OPNsense/OpenVPN/Instances/Instance'):
        vpnids[inst.get('uuid')] = inst.findtext('vpnid') or ''
    result = []
    for node in root.findall('./OPNsense/PolicyOvpn/instances/instance'):
        stock = node.findtext('stock') or ''
        if not stock:
            continue
        try:
            auth_timeout = int(node.findtext('auth_timeout') or 28800)
        except ValueError:
            auth_timeout = 28800
        result.append({'uuid': node.get('uuid'), 'stock': stock, 'vpnid': vpnids.get(stock, ''),
                       'name': node.findtext('name') or '', 'role': node.findtext('role') or 'server',
                       'type': node.findtext('type') or 'remote_access', 'device': node.findtext('device') or 'tun',
                       'enabled': (node.findtext('enabled') or '0') == '1',
                       'socket': '/var/etc/openvpn/instance-%s.sock' % stock, 'ttl': max(auth_timeout, 3600) + 300})
    return result


def ours(server, remote_access_only=True):
    """ managed instance of a stock uuid / vpnid, None when not ours (or not remote access) """
    for inst in instances():
        if server in (inst['stock'], inst['vpnid']) and inst['vpnid'] != '':
            if remote_access_only and (inst['role'] != 'server' or inst['type'] != 'remote_access'):
                return None
            return inst
    return None


def mgmt(path, command, tries=5):
    """ one management command, the answer up to END / SUCCESS / ERROR; None when the socket is not reachable """
    for attempt in range(tries):
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect(path)
        except OSError:
            if attempt + 1 < tries and os.path.exists(path):
                time.sleep(0.3)
                continue
            return None
        try:
            sock.sendall((command + '\n').encode())
            buf = ''
            while True:
                try:
                    chunk = sock.recv(65536).decode(errors='replace')
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                lines = [ln for ln in buf.split('\n') if ln and not ln.startswith('>INFO')]
                if lines and (lines[-1].startswith('END') or lines[-1].startswith('SUCCESS') or lines[-1].startswith('ERROR')):
                    break
            return buf
        finally:
            sock.close()
    return None


def remembered(user):
    """ last sign-in of the user (PolicyOvpn\\Session::remember) """
    try:
        with open(os.path.join(SESSIONS, hashlib.sha1(user.lower().encode()).hexdigest() + '.json')) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def host_address(value):
    """ tunnel address of a learn-address event ("10.0.0.2", "fd00::1000", not networks or MAC addresses) """
    value = (value or '').strip()
    if '/' in value or value.count(':') == 5 and len(value) == 17:
        return None
    try:
        return str(ipaddress.ip_address(value.split('@')[0]))
    except ValueError:
        return None


def map_user(db, cfg, user, ip):
    info = remembered(user)
    name = info.get('user') or user
    identity.seen_logon(db, name, ip, info.get('groups', []), SOURCE, info.get('method', ''), info.get('server', ''),
                        cfg['ttl'], replace=True)


def remove_ip(db, ip):
    return db.execute('DELETE FROM identities WHERE source = ? AND ip = ?', [SOURCE, ip]).rowcount or 0


def status_clients(cfg):
    """ connected clients of the managed instance from "status 3", None when the instance does not answer """
    buf = mgmt(cfg['socket'], 'status 3')
    if buf is None:
        return None
    header = []
    clients = []
    for line in buf.split('\n'):
        parts = line.rstrip('\r').split('\t')
        if parts[0] == 'HEADER' and len(parts) > 2 and parts[1] == 'CLIENT_LIST':
            header = [p.strip().lower().replace(' ', '_').replace('(', '').replace(')', '') for p in parts[2:]]
        elif parts[0] == 'CLIENT_LIST' and header:
            row = dict(zip(header, [p.strip() for p in parts[1:]]))
            clients.append(row)
    return clients


def client_rows(cfg):
    clients = status_clients(cfg)
    if clients is None:
        return None
    result = []
    for c in clients:
        user = c.get('username') or c.get('common_name') or ''
        if user in ('', 'UNDEF'):
            user = c.get('common_name', '')
        info = remembered(user)
        # "udp6:192.0.2.1:51033" / "tcp4-server:[2001:db8::1]:443" -> address and port only
        real = c.get('real_address', '')
        if ':' in real and real.split(':', 1)[0].rstrip('46').split('-')[0] in ('udp', 'tcp'):
            real = real.split(':', 1)[1]
        real = real.replace('[::ffff:', '[').replace('::ffff:', '')
        result.append({
            'id': c.get('client_id', ''),
            'user': info.get('user') or user,
            'login': user,
            'groups': info.get('groups', []),
            'portal': info.get('portal', ''),
            'method': info.get('method', ''),
            'server': info.get('server', ''),
            'real_address': real,
            'address': c.get('virtual_address', ''),
            'address6': c.get('virtual_ipv6_address', ''),
            'bytes_received': int(c.get('bytes_received') or 0),
            'bytes_sent': int(c.get('bytes_sent') or 0),
            'since': int(c.get('connected_since_time_t') or 0),
            'cipher': c.get('data_channel_cipher', ''),
        })
    return result


def tag_devices(db, rows):
    """ the IPv4 and IPv6 tunnel address of one connection are one device: device key "ovpn-<client id>" in the mac
        column (User Monitor merges rows per user, source and device) """
    for row in rows:
        for ip in (row['address'], row['address6']):
            if host_address(ip):
                db.execute('UPDATE identities SET mac = ? WHERE source = ? AND ip = ? AND mac <> ?',
                           ['ovpn-%s' % row['id'], SOURCE, host_address(ip), 'ovpn-%s' % row['id']])


def sync(db=None):
    """ identity rows of source openvpn = the addresses of the connected clients of all remote access instances """
    db = db or identity.connect()
    live = {}
    total = 0
    tagged = []
    for inst in instances():
        if inst['role'] != 'server' or inst['type'] != 'remote_access' or not inst['enabled']:
            continue
        rows = client_rows(inst)
        if rows is None:
            # instance not answering (restarting): keep its rows, they expire on their own
            for (ip,) in db.execute('SELECT ip FROM identities WHERE source = ?', [SOURCE]).fetchall():
                live.setdefault(ip, None)
            continue
        total += len(rows)
        for row in rows:
            for ip in (row['address'], row['address6']):
                if host_address(ip):
                    live[host_address(ip)] = (inst, row['login'])
        tagged.extend(rows)
    removed = 0
    for rid, ip in db.execute('SELECT id, ip FROM identities WHERE source = ?', [SOURCE]).fetchall():
        if ip not in live:
            db.execute('DELETE FROM identities WHERE id = ?', [rid])
            removed += 1
    for ip, item in live.items():
        if item is not None:
            map_user(db, item[0], item[1], ip)
    tag_devices(db, tagged)
    identity.sync_tables(db)
    return {'result': 'ok', 'clients': total, 'removed': removed}


def client_state(inst):
    """ client instance: state, remote and tunnel address (management "state") plus byte counters ("status") """
    buf = mgmt(inst['socket'], 'state')
    if buf is None:
        return {'running': False, 'state': 'down'}
    result = {'running': True, 'state': 'connecting'}
    for line in buf.split('\n'):
        parts = line.strip().split(',')
        if len(parts) > 2 and parts[0].isdigit():
            result['since'] = int(parts[0])
            result['state'] = 'up' if parts[1] == 'CONNECTED' else parts[1].lower()
            result['address'] = parts[3] if len(parts) > 3 else ''
            result['remote'] = parts[4] if len(parts) > 4 else ''
            result['local'] = parts[6] if len(parts) > 6 else ''
            result['address6'] = parts[8] if len(parts) > 8 else ''
    stat = mgmt(inst['socket'], 'status 2') or ''
    for line in stat.split('\n'):
        parts = line.strip().split(',')
        if parts[0] == 'TCP/UDP read bytes':
            result['bytes_received'] = int(parts[1])
        elif parts[0] == 'TCP/UDP write bytes':
            result['bytes_sent'] = int(parts[1])
    return result


def status():
    result = []
    for inst in instances():
        row = {'stock': inst['stock'], 'name': inst['name'], 'role': inst['role'], 'type': inst['type'],
               'device': inst['device'], 'enabled': inst['enabled'], 'running': False, 'state': 'down', 'clients': []}
        if inst['enabled']:
            if inst['role'] == 'client':
                row.update(client_state(inst))
            else:
                clients = client_rows(inst)
                row['running'] = clients is not None
                row['clients'] = clients or []
                row['state'] = 'up' if clients else ('listening' if clients is not None else 'down')
        else:
            row['state'] = 'disabled'
        result.append(row)
    return {'now': int(time.time()), 'instances': result}


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ''
    syslog.openlog('openvpn', facility=syslog.LOG_AUTH)
    if cmd == 'learn':
        # learn <server> <op> <address> [<cn>]
        inst = ours(argv[2]) if len(argv) >= 5 else None
        if inst is None:
            return {'result': 'ignored'}
        op, ip = argv[3], host_address(argv[4])
        if ip is None:
            return {'result': 'ignored'}
        db = identity.connect()
        if op in ('add', 'update') and len(argv) > 5 and argv[5]:
            map_user(db, inst, argv[5], ip)
            tag_devices(db, client_rows(inst) or [])
            syslog.syslog(syslog.LOG_NOTICE, 'OpenVPN %s: user %s on tunnel address %s' % (inst['name'], argv[5], ip))
        elif op == 'delete':
            remove_ip(db, ip)
        identity.sync_tables(db)
        return {'result': 'ok'}
    if cmd == 'disconnect':
        inst = ours(argv[2]) if len(argv) >= 3 else None
        if inst is None:
            return {'result': 'ignored'}
        db = identity.connect()
        for name in ('ifconfig_pool_remote_ip', 'ifconfig_pool_remote_ip6', 'ifconfig_ipv6_remote'):
            ip = host_address(os.environ.get(name, ''))
            if ip:
                remove_ip(db, ip)
        identity.sync_tables(db)
        syslog.syslog(syslog.LOG_NOTICE, 'OpenVPN %s: user %s disconnected (%s s, %s bytes in, %s bytes out)' % (
            inst['name'], os.environ.get('username') or os.environ.get('common_name', ''),
            os.environ.get('time_duration', '?'), os.environ.get('bytes_received', '?'), os.environ.get('bytes_sent', '?')))
        return {'result': 'ok'}
    if cmd == 'sync':
        return sync()
    if cmd == 'status':
        return status()
    if cmd == 'kill':
        inst = ours(argv[2], False) if len(argv) >= 4 else None
        if inst is None or not argv[3].isdigit() or inst['role'] != 'server':
            return {'result': 'failed', 'message': 'instance and client id required'}
        target = [r for r in (client_rows(inst) or []) if r['id'] == argv[3]]
        answer = mgmt(inst['socket'], 'client-kill %s HALT' % argv[3])
        if answer is None or 'SUCCESS' not in answer:
            return {'result': 'failed', 'message': (answer or 'no answer').strip().split('\n')[-1]}
        db = identity.connect()
        for row in target:
            for ip in (row['address'], row['address6']):
                if host_address(ip):
                    remove_ip(db, host_address(ip))
            syslog.syslog(syslog.LOG_NOTICE, 'OpenVPN %s: %s disconnected by an administrator' % (inst['name'], row['user']))
        identity.sync_tables(db)
        return {'result': 'ok'}
    return {'result': 'failed', 'message': 'unknown command'}


if __name__ == '__main__':
    print(json.dumps(main(sys.argv)))
