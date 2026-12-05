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

    WiFi controller: talks to OpenWrt access points through OpenWrt's own management interfaces only
    (SSH with the controller key, uci, ubus, iwinfo, hostapd ubus objects). No wireless protocol of its own.

    The desired state of every access point is exported by PolicyWifi\\Controller::export() to DESIRED (0600);
    this script turns it into uci commands, collects status and clients, and adopts new access points.

    commands (JSON on stdout):
        pubkey                       controller public key (created on first use)
        probe <addr,addr,...>        SSH banners of candidate addresses (OpenWrt runs dropbear)
        hostkey <addr>               SSH host key of an access point and its SHA256 fingerprint
        adopt <uuid>                 install the controller key on the access point (request in ADOPT_DIR/<uuid>.json)
        push <uuid|all>              apply the desired configuration
        status                       status and clients of all access points, also written to STATUS
        kick <uuid> <mac> <seconds>  disconnect a client, refuse it for <seconds> (0: disconnect only)
        fwcheck <uuid|all> <series>  firmware: installed and available OpenWrt release of the access points
        fwupgrade <uuid|all> <trigger> <series> [HH:MM]
                                     firmware upgrade in the background (rolling, one access point at a time;
                                     HH:MM: end of the maintenance window), see apfirmware.py
        fwstatus                     firmware state, last check, running or last upgrade run and events
"""

import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import apfirmware

KEY_DIR = '/conf/ospolicy_wifi'
KEY = KEY_DIR + '/id_ed25519'
STATE_DIR = '/var/db/ospolicy_wifi'
DESIRED = STATE_DIR + '/desired.json'
STATUS = STATE_DIR + '/status.json'
ADOPT_DIR = STATE_DIR + '/adopt'
KNOWN_DIR = STATE_DIR + '/known_hosts'


def tool(name):
    """ OpenSSH client tools: the openssh-portable package when installed, else the base system's """
    for prefix in ('/usr/local/bin/', '/usr/bin/'):
        if os.path.exists(prefix + name):
            return prefix + name
    return name


SSH = tool('ssh')
SECTION_PREFIX = 'osp_'
MAC_RE = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
UUID_RE = re.compile(r'^[0-9a-f-]{36}$')


def out(data):
    print(json.dumps(data))
    sys.exit(0)


def q(value):
    """ single-quote a value for the access point's shell """
    return "'" + str(value).replace("'", "'\\''") + "'"


def ensure_key():
    os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY):
        subprocess.run([tool('ssh-keygen'), '-q', '-t', 'ed25519', '-N', '', '-C', 'firewall-wifi-controller',
                        '-f', KEY], check=True, capture_output=True)
    with open(KEY + '.pub') as f:
        return f.read().strip()


def valid_address(address):
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False


def fingerprint(key_line):
    parts = key_line.split()
    if len(parts) < 2:
        return ''
    digest = hashlib.sha256(base64.b64decode(parts[1])).digest()
    return 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def known_hosts_file(uuid, address, hostkey):
    os.makedirs(KNOWN_DIR, mode=0o700, exist_ok=True)
    path = '%s/%s' % (KNOWN_DIR, uuid)
    with open(path, 'w') as f:
        f.write('%s %s\n' % (address, hostkey))
    return path


def run_ssh(ap, script, timeout=40, password=None):
    """
    run a shell script on the access point (fed on stdin, never on the command line), pinned host key
    :return: (returncode, stdout, stderr)
    """
    kh = known_hosts_file(ap['uuid'], ap['address'], ap['hostkey'])
    cmd = [SSH, '-i', KEY, '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'UserKnownHostsFile=' + kh, '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=6',
           '-o', 'ServerAliveInterval=5', '-o', 'LogLevel=ERROR', '-o', 'HostKeyAlgorithms=' + ap['hostkey'].split()[0]]
    env = dict(os.environ)
    askpass = None
    if password is not None:
        # first contact (adoption): the access point's current root password, empty for a fresh OpenWrt
        askpass = tempfile.NamedTemporaryFile('w', delete=False, dir=STATE_DIR, prefix='askpass.')
        askpass.write('#!/bin/sh\nprintf "%s\\n" "$OSP_WIFI_PASSWORD"\n')
        askpass.close()
        os.chmod(askpass.name, 0o700)
        env.update({'SSH_ASKPASS': askpass.name, 'SSH_ASKPASS_REQUIRE': 'force', 'OSP_WIFI_PASSWORD': password,
                    'DISPLAY': 'none'})
        cmd += ['-o', 'BatchMode=no', '-o', 'NumberOfPasswordPrompts=1',
                '-o', 'PreferredAuthentications=publickey,password,keyboard-interactive']
    else:
        cmd += ['-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey']
    cmd += ['root@' + ap['address'], 'sh -s']
    try:
        proc = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout, env=env)
        return proc.returncode, proc.stdout, proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 255, '', 'timeout'
    finally:
        if askpass is not None:
            os.unlink(askpass.name)


def sections(text):
    """ split '@@name' delimited script output into {name: text} """
    result = {}
    name = None
    for line in text.splitlines():
        if line.startswith('@@'):
            name = line[2:].strip()
            result[name] = ''
        elif name is not None:
            result[name] += line + '\n'
    return result


def as_json(text, default=None):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


FACTS_SCRIPT = r'''
echo @@board; ubus call system board
echo @@info; ubus call system info
echo @@lan; ubus call network.interface.lan status
echo @@landev; ubus call network.device status "{\"name\":\"$(ubus call network.interface.lan status | jsonfilter -e @.device)\"}"
echo @@wireless; ubus call network.wireless status
for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
    echo "@@radio $r"; ubus call iwinfo info "{\"device\":\"$r\"}" 2>/dev/null
    p=$(ubus call iwinfo info "{\"device\":\"$r\"}" 2>/dev/null | jsonfilter -e '@.phy')
    [ -n "$p" ] && { echo "@@bands $r"; iw phy "$p" info | sed -n 's/^\s*Band \([0-9]\):.*/\1/p'; }
done
echo @@end
'''


def parse_facts(text):
    s = sections(text)
    board = as_json(s.get('board'), {}) or {}
    lan = as_json(s.get('lan'), {}) or {}
    landev = as_json(s.get('landev'), {}) or {}
    members = landev.get('bridge-members') or []
    # uplink: the wired port of the management bridge (VLAN parent of the SSID bridges)
    uplink = members[0] if members else lan.get('device', '')
    radios = {}
    band_names = {'1': '2g', '2': '5g', '4': '6g'}
    for name, body in s.items():
        if name.startswith('radio '):
            info = as_json(body, None)
            if isinstance(info, dict) and info.get('phy'):
                radios[name[6:]] = {'phy': info['phy'], 'htmodes': info.get('htmodes', []),
                                    'hwmodes': info.get('hwmodes', []), 'bands': []}
    for name, body in s.items():
        if name.startswith('bands ') and name[6:] in radios:
            radios[name[6:]]['bands'] = [band_names[b] for b in body.split() if b in band_names]
    return {
        'hostname': board.get('hostname', ''), 'model': board.get('model', ''),
        'board': board.get('board_name', ''), 'release': (board.get('release') or {}).get('version', ''),
        'revision': (board.get('release') or {}).get('revision', ''),
        'target': (board.get('release') or {}).get('target', ''),
        'lan_device': lan.get('device', ''), 'uplink': uplink, 'mac': landev.get('macaddr', ''),
        'addresses': [a.get('address') for a in lan.get('ipv4-address', [])], 'radios': radios,
        'uptime': (as_json(s.get('info'), {}) or {}).get('uptime'),
        'wireless': as_json(s.get('wireless'), {}) or {},
        'complete': 'end' in s,
    }


def assign_bands(radios):
    """
    one band per radio: radios with a single band keep it, multi-band radios (tri-band hardware, simulated
    radios) take the first band not taken yet, in the order 2.4, 5, 6 GHz
    :return: {radio: band}
    """
    result = {}
    taken = set()
    for name in sorted(radios):
        if len(radios[name]['bands']) == 1:
            result[name] = radios[name]['bands'][0]
            taken.add(result[name])
    for name in sorted(radios):
        if name in result:
            continue
        for band in ('2g', '5g', '6g'):
            if band in radios[name]['bands'] and band not in taken:
                result[name] = band
                taken.add(band)
                break
    return result


def htmode(radio, band, width):
    """ OpenWrt htmode for the wanted channel width: newest standard the radio supports on that band """
    modes = radio.get('htmodes', [])
    # 802.11be (EHT) is left out on purpose: its rules (WPA3 only, MLO) come with a later phase
    families = ['HE', 'VHT', 'HT'] if band == '5g' else ['HE', 'HT'] if band == '2g' else ['HE']
    for family in families:
        for w in (width, 160, 80, 40, 20):
            if w <= width and '%s%d' % (family, w) in modes:
                return '%s%d' % (family, w)
    return None


def adopt_script(pubkey):
    return r'''
set -e
mkdir -p /etc/dropbear
touch /etc/dropbear/authorized_keys
grep -qxF %(key)s /etc/dropbear/authorized_keys || echo %(key)s >> /etc/dropbear/authorized_keys
chmod 600 /etc/dropbear/authorized_keys
# key login only: random root password nobody knows, no password logins over SSH
PW=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
printf '%%s\n%%s\n' "$PW" "$PW" | passwd root >/dev/null 2>&1
unset PW
uci -q set dropbear.@dropbear[0].PasswordAuth=off
uci -q set dropbear.@dropbear[0].RootPasswordAuth=off
uci commit dropbear
# managed from the firewall only: the access point's own web interface is switched off
if [ -x /etc/init.d/uhttpd ]; then /etc/init.d/uhttpd disable; /etc/init.d/uhttpd stop; fi
(sleep 2; /etc/init.d/dropbear reload) >/dev/null 2>&1 </dev/null &
set +e
''' % {'key': q(pubkey)} + FACTS_SCRIPT


def cmd_pubkey():
    out({'pubkey': ensure_key()})


def probe_one(address):
    row = {'address': address, 'ssh': False, 'banner': '', 'openwrt': False}
    try:
        with socket.create_connection((address, 22), timeout=1.5) as sock:
            sock.settimeout(1.5)
            banner = sock.recv(256).split(b'\n')[0].decode('ascii', 'replace').strip()
            row.update({'ssh': True, 'banner': banner[:80], 'openwrt': 'dropbear' in banner.lower()})
    except OSError:
        pass
    return row


def cmd_probe(addresses):
    wanted = [a for a in addresses.split(',') if valid_address(a)][:256]
    with ThreadPoolExecutor(max_workers=32) as pool:
        rows = list(pool.map(probe_one, wanted))
    out({'rows': rows})


def cmd_hostkey(address):
    if not valid_address(address):
        out({'status': 'failed', 'message': 'invalid address'})
    proc = subprocess.run([tool('ssh-keyscan'), '-T', '5', '-t', 'ed25519,ecdsa,rsa', address],
                          capture_output=True, text=True, timeout=20)
    keys = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith('#'):
            keys[parts[1]] = parts[1] + ' ' + parts[2]
    for kind in ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ssh-rsa'):
        if kind in keys:
            out({'status': 'ok', 'hostkey': keys[kind], 'fingerprint': fingerprint(keys[kind])})
    out({'status': 'failed', 'message': 'no SSH host key received from %s' % address})


def cmd_adopt(uuid):
    if not UUID_RE.match(uuid):
        out({'status': 'failed', 'message': 'invalid id'})
    path = '%s/%s.json' % (ADOPT_DIR, uuid)
    try:
        with open(path) as f:
            request = json.load(f)
    except (OSError, ValueError):
        out({'status': 'failed', 'message': 'no adoption request'})
    finally:
        if os.path.exists(path):
            os.unlink(path)
    ap = {'uuid': uuid, 'address': request.get('address', ''), 'hostkey': request.get('hostkey', '')}
    if not valid_address(ap['address']) or len(ap['hostkey'].split()) != 2:
        out({'status': 'failed', 'message': 'invalid adoption request'})
    pubkey = ensure_key()
    rc, stdout, stderr = run_ssh(ap, adopt_script(pubkey), password=request.get('password', ''))
    if rc != 0:
        message = stderr or 'exit code %d' % rc
        if 'Permission denied' in message:
            message = 'the access point refused the login (wrong password?)'
        elif 'Host key verification failed' in message or 'REMOTE HOST IDENTIFICATION' in message:
            message = 'the access point presented another host key than the one confirmed'
        out({'status': 'failed', 'message': message})
    facts = parse_facts(stdout)
    # second login with the controller key proves the key works before the adoption is saved
    rc, stdout, stderr = run_ssh(ap, 'echo ok\n')
    if rc != 0 or stdout.strip() != 'ok':
        out({'status': 'failed', 'message': 'key login after adoption failed: %s' % (stderr or rc)})
    out({'status': 'ok', 'facts': facts})


def load_desired():
    try:
        with open(DESIRED) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {'aps': []}


PLAN = STATE_DIR + '/plan.json'


def load_plan():
    try:
        with open(PLAN) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def channel_for(ap, band, cfg, plan):
    """
    channel of a radio: the access point's override, the only channel of the profile, the channel planning's
    choice among several (until the first planning: the access point's automatic selection limited to them),
    or the automatic selection over every channel of the country
    :return: (uci channel, channel list for the automatic selection)
    """
    override = str(cfg.get('override') or '')
    if override:
        return override, []
    channels = [str(c) for c in cfg.get('channels') or []]
    if len(channels) == 1:
        return channels[0], []
    if channels:
        planned = (((plan or {}).get('aps') or {}).get(ap['uuid']) or {}).get(band) or {}
        if str(planned.get('channel', '')) in channels:
            return str(planned['channel']), []
        return 'auto', channels
    return 'auto', []


def push_script(ap, facts, plan=None):
    """
    uci commands for one access point. Only sections named osp_* are written (and removed when no longer
    wanted); the management network (lan) is never touched. Interfaces not created by the controller are
    switched off: every SSID on the access point comes from the firewall.
    """
    lines = ['set -e']
    lines.append(r'''for s in $(uci -q show wireless | sed -n "s/^wireless\.\(%(p)s[^.=]*\)=.*/\1/p"); do uci delete wireless.$s; done
for s in $(uci -q show network | sed -n "s/^network\.\(%(p)s[^.=]*\)=.*/\1/p"); do uci delete network.$s; done
for s in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-iface$/\1/p"); do uci set wireless.$s.disabled=1; done'''
                 % {'p': SECTION_PREFIX})
    radios = facts.get('radios', {})
    bands = assign_bands(radios)
    # one regulatory domain per access point: hostapd takes the country of any radio section, so all of them
    # get it; radio sections without hardware (removed module, moved PHY) are switched off
    lines.append(r'''for r in $(uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
    uci set wireless.$r.country=%s
    case " %s " in *" $r "*) ;; *) uci set wireless.$r.disabled=1 ;; esac
done''' % (q(ap['country']), ' '.join(sorted(radios))))
    warnings = []
    uplink = ap.get('uplink') or 'eth0'
    vlans = set()
    for radio, band in sorted(bands.items()):
        cfg = ap['radios'].get(band, {})
        r = 'wireless.' + radio
        enabled = bool(cfg.get('enabled'))
        lines.append('uci set %s.band=%s' % (r, q(band)))
        lines.append('uci set %s.country=%s' % (r, q(ap['country'])))
        lines.append('uci set %s.disabled=%s' % (r, '0' if enabled else '1'))
        channel, acs_list = channel_for(ap, band, cfg, plan)
        lines.append('uci set %s.channel=%s' % (r, q(channel)))
        # automatic selection of the access point, limited to the profile's channels until they are planned
        if acs_list:
            lines.append('uci set %s.channels=%s' % (r, q(' '.join(str(int(c)) for c in acs_list))))
        else:
            lines.append('uci -q delete %s.channels || true' % r)
        mode = htmode(radios[radio], band, int(cfg.get('width', 20)))
        if mode:
            lines.append('uci set %s.htmode=%s' % (r, q(mode)))
        if cfg.get('txpower', 'auto') == 'auto':
            lines.append('uci -q delete %s.txpower || true' % r)
        else:
            lines.append('uci set %s.txpower=%s' % (r, q(cfg['txpower'])))
        lines.append('uci set %s.cell_density=%s' % (r, q(cfg.get('density', 0))))
        if not enabled:
            continue
        for ssid in ap['ssids']:
            if band not in ssid['bands']:
                continue
            sec = '%s%s_%s' % (SECTION_PREFIX, ssid['id'], radio)
            w = 'wireless.' + sec
            if ssid['vlan']:
                network = '%sv%d' % (SECTION_PREFIX, ssid['vlan'])
                vlans.add(ssid['vlan'])
            else:
                network = 'lan'
            security = ssid['security']
            if band == '6g' and security != 'wpa3':
                warnings.append('%s: not on 6 GHz (needs WPA3)' % ssid['ssid'])
                continue
            enc = {'open': 'none', 'wpa2': 'psk2+ccmp', 'wpa2wpa3': 'sae-mixed', 'wpa3': 'sae'}[security]
            pmf = {'disabled': '0', 'optional': '1', 'required': '2'}.get(ssid['pmf'])
            if pmf is None:
                pmf = {'open': '0', 'wpa2': '1', 'wpa2wpa3': '1', 'wpa3': '2'}[security]
            max_clients = ssid['max_clients'] or cfg.get('max_clients', 0)
            lines += [
                'uci set %s=wifi-iface' % w,
                'uci set %s.device=%s' % (w, q(radio)),
                'uci set %s.mode=ap' % w,
                'uci set %s.ssid=%s' % (w, q(ssid['ssid'])),
                'uci set %s.network=%s' % (w, q(network)),
                'uci set %s.encryption=%s' % (w, q(enc)),
                'uci set %s.ieee80211w=%s' % (w, pmf),
                'uci set %s.hidden=%s' % (w, '0' if ssid['broadcast'] else '1'),
                'uci set %s.isolate=%s' % (w, '1' if ssid['isolate'] else '0'),
                'uci set %s.ieee80211k=%s' % (w, '1' if ssid['neighbor_report'] else '0'),
                'uci set %s.bss_transition=%s' % (w, '1' if ssid['bss_transition'] else '0'),
            ]
            if security != 'open':
                lines.append('uci set %s.key=%s' % (w, q(ssid['passphrase'])))
            if max_clients:
                lines.append('uci set %s.maxassoc=%s' % (w, q(max_clients)))
            if ssid['fast_roaming']:
                lines += ['uci set %s.ieee80211r=1' % w,
                          'uci set %s.mobility_domain=%s' % (w, q(ssid['mobility_domain'])),
                          'uci set %s.ft_over_ds=0' % w]
                if security == 'wpa2':
                    lines.append('uci set %s.ft_psk_generate_local=1' % w)
    for vlan in sorted(vlans):
        dev = 'network.%sbr%d' % (SECTION_PREFIX, vlan)
        iface = 'network.%sv%d' % (SECTION_PREFIX, vlan)
        lines += [
            'uci set %s=device' % dev, 'uci set %s.type=bridge' % dev,
            'uci set %s.name=%s' % (dev, q('br-osp%d' % vlan)),
            'uci add_list %s.ports=%s' % (dev, q('%s.%d' % (uplink, vlan))),
            'uci set %s=interface' % iface, 'uci set %s.proto=none' % iface,
            'uci set %s.device=%s' % (iface, q('br-osp%d' % vlan)),
        ]
    lines += [
        'set +e',
        'if [ -n "$(uci changes network)" ]; then uci commit network; /etc/init.d/network reload; fi',
        'uci commit wireless',
        'wifi reload',
        'echo @@done',
    ]
    return '\n'.join(lines) + '\n', warnings


def push_one(ap):
    facts_rc, stdout, stderr = run_ssh(ap, FACTS_SCRIPT)
    if facts_rc != 0:
        return {'uuid': ap['uuid'], 'name': ap['name'], 'status': 'failed', 'message': stderr or 'unreachable'}
    facts = parse_facts(stdout)
    if not facts['radios']:
        return {'uuid': ap['uuid'], 'name': ap['name'], 'status': 'failed', 'message': 'no radio found'}
    script, warnings = push_script(ap, facts, load_plan())
    rc, stdout, stderr = run_ssh(ap, script, timeout=90)
    if '@@done' not in stdout:
        return {'uuid': ap['uuid'], 'name': ap['name'], 'status': 'failed', 'message': stderr or 'exit code %d' % rc}
    return {'uuid': ap['uuid'], 'name': ap['name'], 'status': 'ok', 'warnings': warnings}


def cmd_push(which):
    desired = load_desired()
    aps = [ap for ap in desired.get('aps', []) if ap.get('hostkey') and (which == 'all' or ap['uuid'] == which)]
    if not aps:
        out({'status': 'ok', 'results': []})
    ensure_key()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(push_one, aps))
    out({'status': 'ok' if all(r['status'] == 'ok' for r in results) else 'failed', 'results': results})


STATUS_SCRIPT = FACTS_SCRIPT.replace('echo @@end', r'''
for h in $(ubus list 'hostapd.*' 2>/dev/null); do
    i=${h#hostapd.}
    echo "@@clients $i"; ubus call $h get_clients
    echo "@@assoc $i"; ubus call iwinfo assoclist "{\"device\":\"$i\"}" 2>/dev/null
    echo "@@iface $i"; ubus call iwinfo info "{\"device\":\"$i\"}" 2>/dev/null
    echo "@@stations $i"; iw dev "$i" station dump 2>/dev/null | sed -n 's/^Station \([0-9a-f:]*\).*/\1/p; s/^\s*connected time:\s*\([0-9]*\).*/T \1/p'
done
echo @@end
''')


def status_one(ap):
    started = time.time()
    rc, stdout, stderr = run_ssh(ap, STATUS_SCRIPT, timeout=30)
    row = {'uuid': ap['uuid'], 'name': ap['name'], 'address': ap['address'], 'checked': int(started)}
    if rc != 0 or '@@end' not in stdout:
        row.update({'online': False, 'message': stderr or 'unreachable', 'clients': []})
        return row
    facts = parse_facts(stdout)
    s = sections(stdout)
    # wireless interface -> uci section (osp_<ssid id>_<radio>) and radio
    iface_section = {}
    for radio, rstat in facts['wireless'].items():
        for entry in rstat.get('interfaces', []):
            if entry.get('ifname'):
                iface_section[entry['ifname']] = (entry.get('section', ''), radio)
    ssid_by_id = {s_['id']: s_ for s_ in ap.get('ssids', [])}
    bands = assign_bands(facts['radios'])
    clients = []
    radios = []
    for radio, info in sorted(facts['radios'].items()):
        radios.append({'radio': radio, 'band': bands.get(radio, ''), 'phy': info['phy'],
                       'up': bool(facts['wireless'].get(radio, {}).get('up')) and
                       not facts['wireless'].get(radio, {}).get('disabled', False)})
    for name, body in s.items():
        if not name.startswith('clients '):
            continue
        ifname = name[8:]
        data = as_json(body, {}) or {}
        assoc = {c.get('mac', '').lower(): c for c in (as_json(s.get('assoc ' + ifname), {}) or {}).get('results', [])}
        iface = as_json(s.get('iface ' + ifname), {}) or {}
        connected = {}
        current = None
        for line in s.get('stations ' + ifname, '').splitlines():
            if line.startswith('T ') and current:
                connected[current] = int(line[2:])
            elif MAC_RE.match(line.strip()):
                current = line.strip()
        section, radio = iface_section.get(ifname, ('', ''))
        ssid_id = section[len(SECTION_PREFIX):].rsplit('_', 1)[0] if section.startswith(SECTION_PREFIX) else ''
        ssid = ssid_by_id.get(ssid_id, {})
        for i, r in enumerate(radios):
            if r['radio'] == radio:
                radios[i].update({'channel': iface.get('channel'), 'frequency': iface.get('frequency'),
                                  'txpower': iface.get('txpower'), 'htmode': iface.get('htmode', '')})
        for mac, c in (data.get('clients') or {}).items():
            a = assoc.get(mac.lower(), {})
            clients.append({
                'mac': mac.lower(), 'ap': ap['name'], 'ap_uuid': ap['uuid'], 'ifname': ifname, 'radio': radio,
                'band': bands.get(radio, ''), 'channel': iface.get('channel'),
                'ssid': ssid.get('ssid', iface.get('ssid', '')), 'ssid_name': ssid.get('name', ''),
                'signal': c.get('signal', a.get('signal')), 'noise': a.get('noise'),
                'rx_bytes': (c.get('bytes') or {}).get('rx'), 'tx_bytes': (c.get('bytes') or {}).get('tx'),
                'rx_rate': (c.get('rate') or {}).get('rx'), 'tx_rate': (c.get('rate') or {}).get('tx'),
                'connected': connected.get(mac.lower()), 'authorized': bool(c.get('authorized')),
                'standard': 'be' if c.get('eht') else 'ax' if c.get('he') else 'ac' if c.get('vht') else
                'n' if c.get('ht') else '',
                'pmf': bool(c.get('mfp')),
            })
    row.update({'online': True, 'model': facts['model'], 'release': facts['release'], 'revision': facts['revision'],
                'target': facts['target'], 'hostname': facts['hostname'], 'uptime': facts['uptime'],
                'radios': radios, 'clients': clients})
    return row


def cmd_status():
    desired = load_desired()
    aps = [ap for ap in desired.get('aps', []) if ap.get('hostkey')]
    if aps:
        ensure_key()
    with ThreadPoolExecutor(max_workers=16) as pool:
        rows = list(pool.map(status_one, aps))
    result = {'time': int(time.time()), 'aps': rows}
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = STATUS + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(result, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATUS)
    out(result)


SCAN_SCRIPT = FACTS_SCRIPT.replace('echo @@end', r"""
for i in $(ubus call network.wireless status | jsonfilter -e '@.*.interfaces[*].ifname'); do
    echo "@@info $i"; ubus call iwinfo info "{\"device\":\"$i\"}"
done
for r in $(ubus call network.wireless status | jsonfilter -e '@' | jsonfilter -e '@' >/dev/null; uci -q show wireless | sed -n "s/^wireless\.\([^.=]*\)=wifi-device$/\1/p"); do
    i=$(ubus call network.wireless status | jsonfilter -e "@.$r.interfaces[0].ifname")
    [ -n "$i" ] && { echo "@@scan $r"; ubus call iwinfo scan "{\"device\":\"$i\"}"; }
done
echo @@end
""")


def scan_one(ap):
    """ BSSIDs of the access point and what each of its radios hears (iwinfo scan of one interface per radio) """
    rc, stdout, stderr = run_ssh(ap, SCAN_SCRIPT, timeout=120)
    if rc != 0 or '@@end' not in stdout:
        return ap['uuid'], None
    facts = parse_facts(stdout)
    s = sections(stdout)
    bssids = set()
    for name, body in s.items():
        if name.startswith('info '):
            bssid = ((as_json(body, {}) or {}).get('bssid') or '').lower()
            if MAC_RE.match(bssid):
                bssids.add(bssid)
    bands = assign_bands(facts['radios'])
    heard = {}
    for name, body in s.items():
        if name.startswith('scan ') and name[5:] in bands:
            heard[bands[name[5:]]] = [
                {'bssid': (r.get('bssid') or '').lower(), 'channel': r.get('channel'), 'signal': r.get('signal'),
                 'ssid': r.get('ssid', '')}
                for r in (as_json(body, {}) or {}).get('results', []) if r.get('channel')
            ]
    current = {}
    for radio, band in bands.items():
        for entry in (facts['wireless'].get(radio) or {}).get('interfaces', []):
            info = as_json(s.get('info ' + entry.get('ifname', '')), {}) or {}
            if info.get('channel'):
                current[band] = str(info['channel'])
    return ap['uuid'], {'bssids': bssids, 'heard': heard, 'current': current}


def overlap(band, a, b):
    """ share of interference between two primary channels: 2.4 GHz channels overlap up to 4 apart """
    a, b = int(a), int(b)
    if band == '2g':
        return max(0.0, 1.0 - abs(a - b) / 5.0)
    return 1.0 if a == b else 0.0


def weight(signal):
    """ how strongly a network is heard: dB above -100 dBm, at least 1 """
    try:
        return max(1.0, float(signal) + 100.0)
    except (TypeError, ValueError):
        return 1.0


def plan_channels(aps, scans, previous=None):
    """
    channel per access point and band for radios whose profile allows several channels: greedy, access points
    with the most managed neighbours first; cost of a channel = foreign networks heard on it (and on overlapping
    2.4 GHz channels) weighted by signal + managed neighbours already given an overlapping channel (heard in
    either direction). Ties keep the current channel, then the profile's order.
    :param aps: desired access points
    :param scans: uuid -> scan_one() data (None: not reachable, previous plan kept)
    :return: {uuid: {band: {channel, cost, neighbours, networks}}}
    """
    owner = {}
    for uuid, scan in scans.items():
        for bssid in (scan or {}).get('bssids', []):
            owner[bssid] = uuid
    result = {}
    for band in ('2g', '5g', '6g'):
        nodes = []
        for ap in aps:
            cfg = (ap.get('radios') or {}).get(band) or {}
            channels = [str(c) for c in cfg.get('channels') or []]
            if not cfg.get('enabled') or cfg.get('override') or len(channels) < 2:
                continue
            scan = scans.get(ap['uuid'])
            if not scan:
                kept = (((previous or {}).get('aps') or {}).get(ap['uuid']) or {}).get(band)
                if kept:
                    result.setdefault(ap['uuid'], {})[band] = kept
                continue
            nodes.append((ap['uuid'], channels, scan))
        hears = {}
        foreign = {}
        for uuid, channels, scan in nodes:
            hears[uuid] = {}
            foreign[uuid] = []
            for net in scan['heard'].get(band, []):
                other = owner.get(net['bssid'])
                if other == uuid:
                    continue
                if other is not None:
                    hears[uuid][other] = max(hears[uuid].get(other, -200), net['signal'] or -100)
                else:
                    foreign[uuid].append((net['channel'], net['signal']))

        def mutual(u, v):
            values = [hears.get(u, {}).get(v), hears.get(v, {}).get(u)]
            values = [x for x in values if x is not None]
            return max(values) if values else None

        assigned = {}
        for uuid, channels, scan in sorted(nodes, key=lambda n: -len(hears[n[0]])):
            current = scan['current'].get(band)
            best = None
            for idx, ch in enumerate(channels):
                cost = sum(weight(sig) * overlap(band, ch, fch) for fch, sig in foreign[uuid])
                for other, och in assigned.items():
                    sig = mutual(uuid, other)
                    if sig is not None:
                        cost += weight(sig) * overlap(band, ch, och)
                key = (round(cost, 3), 0 if ch == current else 1, idx)
                if best is None or key < best[0]:
                    best = (key, ch, cost)
            assigned[uuid] = best[1]
            result.setdefault(uuid, {})[band] = {
                'channel': best[1], 'cost': round(best[2], 1), 'neighbours': len(hears[uuid]),
                'networks': len(foreign[uuid])
            }
    return result


def cmd_plan(which='auto'):
    """ channel planning (cron and "Optimise channels"): scan, assign, save, push the access points that changed """
    desired = load_desired()
    aps = [ap for ap in desired.get('aps', []) if ap.get('hostkey')]
    needs = [ap for ap in aps if any(
        (cfg or {}).get('enabled') and not (cfg or {}).get('override') and len((cfg or {}).get('channels') or []) > 1
        for cfg in (ap.get('radios') or {}).values())]
    previous = load_plan()
    if not needs:
        out({'status': 'ok', 'planned': 0, 'changed': [], 'message': 'no profile with several channels'})
    ensure_key()
    with ThreadPoolExecutor(max_workers=8) as pool:
        scans = dict(pool.map(scan_one, aps))
    plan = plan_channels(aps, scans, previous)
    old = previous.get('aps') or {}
    changed = [ap for ap in aps if any(str((old.get(ap['uuid']) or {}).get(b, {}).get('channel')) != str(v['channel'])
                                       for b, v in (plan.get(ap['uuid']) or {}).items())]
    data = {'time': int(time.time()), 'trigger': which, 'aps': plan,
            'unreachable': [ap['name'] for ap in aps if scans.get(ap['uuid']) is None]}
    tmp = PLAN + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, PLAN)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(push_one, changed))
    syslog_msg = 'channel planning (%s): %d access points planned, %d changed' % (which, len(plan), len(changed))
    subprocess.run(['/usr/bin/logger', '-t', 'policy_wifi', syslog_msg], check=False)
    out({'status': 'ok' if all(r['status'] == 'ok' for r in results) else 'failed', 'planned': len(plan),
         'changed': [ap['name'] for ap in changed], 'results': results, 'plan': plan,
         'unreachable': data['unreachable']})


def cmd_kick(uuid, mac, seconds):
    mac = mac.lower()
    if not MAC_RE.match(mac) or not seconds.isdigit():
        out({'status': 'failed', 'message': 'invalid client'})
    aps = [ap for ap in load_desired().get('aps', []) if ap['uuid'] == uuid and ap.get('hostkey')]
    if not aps:
        out({'status': 'failed', 'message': 'unknown access point'})
    # hostapd answers "not found" on the interfaces the client is not connected to
    script = r'''
n=0
for h in $(ubus list 'hostapd.*'); do
    ubus call $h del_client '{"addr":"%(mac)s","reason":5,"deauth":true,"ban_time":%(ban)d}' >/dev/null 2>&1 && n=$((n+1))
done
echo "@@kicked $n"
''' % {'mac': mac, 'ban': int(seconds) * 1000}
    rc, stdout, stderr = run_ssh(aps[0], script)
    m = re.search(r'@@kicked (\d+)', stdout)
    if not m:
        out({'status': 'failed', 'message': stderr or 'unreachable'})
    out({'status': 'ok' if int(m.group(1)) > 0 else 'not_found'})


# -- firmware (apfirmware.py holds the logic) ------------------------------------------------------------------------

HARDEN_SCRIPT = r'''
# an upgrade installs the image's service defaults again: the access point's web interface stays off
if [ -x /etc/init.d/uhttpd ]; then /etc/init.d/uhttpd disable; /etc/init.d/uhttpd stop; fi
uci -q get dropbear.@dropbear[0].PasswordAuth | grep -qx off || { uci -q set dropbear.@dropbear[0].PasswordAuth=off; uci -q set dropbear.@dropbear[0].RootPasswordAuth=off; uci commit dropbear; /etc/init.d/dropbear reload; }
echo @@done
'''

SSIDS_SCRIPT = r'''
echo @@uci; uci -q show wireless
echo @@status; ubus call network.wireless status
echo @@end
'''


def ssids_state(text):
    """
    controller SSIDs of an access point that are not broadcast: wifi-iface sections osp_* without an interface
    on a running radio
    :return: (ok, detail)
    """
    s = sections(text)
    if 'end' not in s:
        return False, 'not reachable'
    expected = set()
    disabled = set()
    for line in s.get('uci', '').splitlines():
        m = re.match(r"^wireless\.(%s[^.=]+)=wifi-iface$" % SECTION_PREFIX, line)
        if m:
            expected.add(m.group(1))
        m = re.match(r"^wireless\.(%s[^.=]+)\.disabled='?1'?$" % SECTION_PREFIX, line)
        if m:
            disabled.add(m.group(1))
    expected -= disabled
    running = set()
    for radio in (as_json(s.get('status'), {}) or {}).values():
        if isinstance(radio, dict) and radio.get('up'):
            for entry in radio.get('interfaces', []):
                if entry.get('ifname') and entry.get('section'):
                    running.add(entry['section'])
    missing = sorted(expected - running)
    if missing:
        return False, '%d of %d SSID interfaces not up (%s)' % (len(missing), len(expected), ', '.join(missing))
    return True, '%d SSID interfaces up' % len(expected)


def upload_ssh(ap, path, remote, timeout=300):
    """ copy a file to the access point (stdin of "cat", pinned host key, controller key) """
    kh = known_hosts_file(ap['uuid'], ap['address'], ap['hostkey'])
    cmd = [SSH, '-i', KEY, '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + kh,
           '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=6', '-o', 'ServerAliveInterval=5',
           '-o', 'LogLevel=ERROR', '-o', 'HostKeyAlgorithms=' + ap['hostkey'].split()[0], '-o', 'BatchMode=yes',
           '-o', 'PreferredAuthentications=publickey', 'root@' + ap['address'], 'cat > ' + q(remote)]
    try:
        with open(path, 'rb') as f:
            proc = subprocess.run(cmd, stdin=f, capture_output=True, timeout=timeout)
        return proc.returncode, proc.stderr.decode(errors='replace').strip()
    except subprocess.TimeoutExpired:
        return 255, 'timeout'


def fw_event(ap, event, message):
    """ syslog (Log & Report > Events) and the event list of the firmware state """
    subprocess.run(['/usr/bin/logger', '-t', 'policy_wifi', 'access point %s firmware %s: %s' % (ap['name'], event, message)],
                   check=False)

    def change(state):
        state.setdefault('events', []).append({'time': int(time.time()), 'uuid': ap['uuid'], 'name': ap['name'],
                                               'event': event, 'message': message})
        state['events'] = state['events'][-apfirmware.MAX_EVENTS:]
        row = state.setdefault('aps', {}).setdefault(ap['uuid'], {})
        row['upgrade'] = {'state': {'online': 'ok', 'failed': 'failed'}.get(event, 'upgrading'), 'time': int(time.time()),
                          'message': message}
    apfirmware.update_state(change)


class FirmwareOps:
    """ transport of apfirmware.Runner: SSH to the access points, configuration push, state file """

    def facts(self, ap):
        rc, out, err = run_ssh(ap, apfirmware.FW_FACTS_SCRIPT, timeout=30)
        return apfirmware.parse_fw_facts(out) if rc == 0 else None

    def run(self, ap, script, timeout):
        return run_ssh(ap, script, timeout=timeout)

    def upload(self, ap, path, remote):
        return upload_ssh(ap, path, remote)

    def push(self, ap):
        run_ssh(ap, HARDEN_SCRIPT, timeout=30)
        # the configuration as it is now (it may have been changed during the upgrade)
        current = [a for a in load_desired().get('aps', []) if a['uuid'] == ap['uuid'] and a.get('hostkey')]
        return push_one(current[0] if current else ap)

    def ssids_up(self, ap):
        rc, out, err = run_ssh(ap, SSIDS_SCRIPT, timeout=30)
        return ssids_state(out) if rc == 0 else (False, err or 'not reachable')

    def event(self, ap, event, message):
        fw_event(ap, event, message)

    def progress(self, ap, phase, message):
        def change(state):
            job = state.get('job') or {}
            job['current'] = {'uuid': ap['uuid'], 'name': ap['name'], 'phase': phase, 'message': str(message)[:300],
                              'since': int(time.time())}
            state['job'] = job
        apfirmware.update_state(change)

    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)


def fw_check(aps, series):
    """ facts of every access point + the ASU overview -> firmware state per access point """
    error = ''
    try:
        overview = apfirmware.fetch_overview()
    except RuntimeError as exc:
        overview, error = None, str(exc)
    ops = FirmwareOps()
    with ThreadPoolExecutor(max_workers=8) as pool:
        facts = dict(zip([ap['uuid'] for ap in aps], pool.map(ops.facts, aps)))
    rows = {}
    for ap in aps:
        f = facts.get(ap['uuid'])
        if not f or not f.get('complete'):
            rows[ap['uuid']] = {'state': 'unknown', 'reason': 'unreachable', 'name': ap['name']}
            continue
        row = apfirmware.classify(f, overview, series)
        row.update({'name': ap['name'], 'model': f.get('model', ''), 'revision': f.get('revision', ''),
                    'pm': f.get('pm', '')})
        rows[ap['uuid']] = row
    now = int(time.time())

    def change(state):
        old = state.get('aps') or {}
        state['aps'] = {}
        for uuid, row in rows.items():
            previous = old.get(uuid) or {}
            if row['state'] == 'unknown' and previous.get('current'):
                # not reachable now: keep what is known, the next check updates it
                row = dict(previous, reachable=False)
            else:
                row['reachable'] = True
                row['checked'] = now
            if previous.get('upgrade'):
                row['upgrade'] = previous['upgrade']
            state['aps'][uuid] = row
        state.update({'checked': now, 'error': error, 'series': series,
                      'releases': apfirmware.branches(overview) if overview else state.get('releases', {})})
    return apfirmware.update_state(change), overview


def job_running():
    """ :return: True while an upgrade run holds the job lock """
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    with open(apfirmware.JOB_LOCK, 'a') as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f, fcntl.LOCK_UN)
            return False
        except OSError:
            return True


def cmd_fwstatus():
    state = apfirmware.load_state()
    job = state.get('job') or {}
    if job.get('running') and not job_running():
        job.update({'running': False, 'status': 'interrupted'})
    state['job'] = job
    out(state)


def cmd_fwcheck(which, series):
    aps = [ap for ap in load_desired().get('aps', []) if ap.get('hostkey') and which in ('all', ap['uuid'])]
    if aps:
        ensure_key()
    state, overview = fw_check(aps, series)
    out({'status': 'failed' if state.get('error') else 'ok', 'message': state.get('error', ''),
         'checked': state.get('checked'), 'aps': state.get('aps', {})})


def cmd_fwupgrade(which, trigger, series, until):
    desired = [ap for ap in load_desired().get('aps', []) if ap.get('hostkey') and which in ('all', ap['uuid'])]
    if not desired:
        out({'status': 'failed', 'message': 'no managed access point to upgrade'})
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    lock = open(apfirmware.JOB_LOCK, 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        out({'status': 'busy', 'message': 'an access point upgrade is already running'})
    deadline = None
    if until:
        hour, minute = (int(x) for x in until.split(':'))
        end = time.localtime()
        deadline = time.mktime(end[:3] + (hour, minute, 0) + end[6:])
        if deadline < time.time():
            deadline += 86400
    started = int(time.time())

    def begin(state):
        state['job'] = {'id': started, 'started': started, 'trigger': trigger, 'which': which, 'running': True,
                        'status': 'running', 'results': [], 'current': None, 'queue': [ap['name'] for ap in desired]}
    apfirmware.update_state(begin)
    # the run takes minutes per access point: configd gets its answer now, the run continues detached and keeps
    # the job lock (inherited file descriptor) until it ends
    sys.stdout.write(json.dumps({'status': 'started', 'id': started}) + '\n')
    sys.stdout.flush()
    if os.fork() > 0:
        os._exit(0)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    results = []
    status = 'failed'
    try:
        ensure_key()
        state, overview = fw_check(desired, series)
        if overview is None:
            raise RuntimeError(state.get('error') or 'the OpenWrt upgrade server did not answer')
        if which == 'all':
            # rolling over every access point with an available release; manual and unreachable ones are left out
            aps = [ap for ap in desired if (state['aps'].get(ap['uuid']) or {}).get('state') == 'available']
        else:
            aps = desired
        apfirmware.update_state(lambda s: s['job'].update({'queue': [ap['name'] for ap in aps]}))
        runner = apfirmware.Runner(FirmwareOps(), overview=overview, series=series, deadline=deadline)
        results = runner.run(aps)
        status = 'failed' if any(r['status'] == 'failed' for r in results) else 'ok'
        if aps and status == 'ok':
            fw_check(desired, series)
    except Exception as exc:
        results.append({'uuid': '', 'name': '', 'status': 'failed', 'message': str(exc)})
        subprocess.run(['/usr/bin/logger', '-t', 'policy_wifi', 'access point firmware run failed: %s' % exc], check=False)

    def finish(state):
        state['job'].update({'running': False, 'status': status, 'results': results, 'finished': int(time.time()),
                             'current': None})
    apfirmware.update_state(finish)
    os._exit(0)


def main(argv):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    os.umask(0o077)
    if len(argv) < 2:
        out({'status': 'failed', 'message': 'usage'})
    cmd = argv[1]
    if cmd == 'pubkey':
        cmd_pubkey()
    elif cmd == 'probe' and len(argv) > 2:
        cmd_probe(argv[2])
    elif cmd == 'hostkey' and len(argv) > 2:
        cmd_hostkey(argv[2])
    elif cmd == 'adopt' and len(argv) > 2:
        cmd_adopt(argv[2])
    elif cmd == 'push':
        cmd_push(argv[2] if len(argv) > 2 else 'all')
    elif cmd == 'status':
        cmd_status()
    elif cmd == 'plan':
        cmd_plan(argv[2] if len(argv) > 2 and argv[2] in ('auto', 'manual', 'schedule') else 'manual')
    elif cmd == 'kick' and len(argv) > 4:
        cmd_kick(argv[2], argv[3], argv[4])
    elif cmd == 'fwstatus':
        cmd_fwstatus()
    elif cmd in ('fwcheck', 'fwupgrade') and len(argv) > 2 and (argv[2] == 'all' or UUID_RE.match(argv[2])):
        series = 'newest' if 'newest' in argv[3:5] else 'release'
        if cmd == 'fwcheck':
            cmd_fwcheck(argv[2], series)
        trigger = argv[3] if len(argv) > 3 and argv[3] in ('manual', 'schedule') else 'manual'
        until = argv[5] if len(argv) > 5 and re.match(r'^([01][0-9]|2[0-3]):[0-5][0-9]$', argv[5]) else ''
        cmd_fwupgrade(argv[2], trigger, series, until)
    out({'status': 'failed', 'message': 'unknown command'})


if __name__ == '__main__':
    main(sys.argv)
