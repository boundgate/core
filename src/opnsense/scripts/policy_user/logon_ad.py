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

    Logged-on user detection (User & Authentication > LDAP Servers, Windows Active Directory servers), agentless:
    reads the logon events of the domain controllers' Security log over WinRM (pywinrm over HTTPS 5986, or over HTTP
    5985 with message encryption) with a least-privilege account (Event Log Readers + Remote Management Users), and
    maps user -> source address in the identity store (identity.py, source "ad-logon", method "eventlog", shown as
    "Windows logon").

    Authentication: NTLM (requests_ntlm), or Kerberos (pywinrm transport "kerberos", pykerberos with the krb5 package's
    GSSAPI): mutual authentication, so over HTTP the domain controller is authenticated too. The firewall needs no
    domain join and no keytab: the collector writes its own krb5.conf (KRB5_DIR, used through KRB5_CONFIG: realm of
    the source, its domain controllers as KDCs, DNS lookup of other KDCs) and gets a ticket for the account with the
    stored password (kinit, one credential cache per source, 0600 in KRB5_DIR, KRB5CCNAME), renewed after half its
    lifetime. Optional fallback to NTLM when no Kerberos logon is possible (off by default).

    Sources: every LDAP server with detection on is one source (its domain controllers, account, settings and the
    LDAP connection for the groups). Several sources may list the same domain controller (two LDAP servers of one
    domain): every host is read once, by the first source (by name); the others show it as read by that one.

    Events (Security log of the DC, read with wevtutil and an XPath filter, from the last record id on):
      4768  Kerberos TGT issued (Status 0x0)    domain logon of a Kerberos client: user + client address. Primary.
      4624  logon, type 3                        network logons (NTLM clients, SYSVOL / GPO access at logon): the
                                                 client address. Noisy: filtered by the ignore lists.
            types 2 / 7 / 10 / 11                a session on the domain controller itself (console, unlock, RDP,
                                                 cached): always the DC's own addresses, whatever IpAddress says (for
                                                 RDP / unlock of an RDP session it is the RDP client, e.g. a public
                                                 address behind a port forward, never the user's machine here).
      4769  Kerberos service ticket (0x0)       activity of a signed-in user: refreshes the mapping (idle timeout);
                                                 maps an address only while nobody else is mapped there.
    Not used: 4776 (NTLM validation, no address), logoff events (on a DC they end network sessions to the DC, not
    the user's logon) - mappings end by the idle timeout or a newer logon of another user on that address.

    Logons on the domain controller itself (console, RDP session on the DC: 4624 types 2 / 7 / 10 / 11 with any
    address, 4768 with address 127.0.0.1 / ::1 / '-'; 4769 from there as activity) map the user to the DC's own
    addresses (every A and
    AAAA of the host as listed, resolved by the firewall's resolver, cached), plus every other address the firewall's
    ARP / NDP tables hold for the MAC of one of them on the same interface (temporary / other global IPv6 addresses).
    The mapping follows these addresses: every round, a user mapped on the DC gets the DC's addresses seen since,
    with the same groups and expiry (see Collector.extend_dc()). The DC's network logons (type 3 with
    '-': LDAP binds, the WinRM sessions of the reading account) are never mapped. RDP sessions on member servers
    are logged (4624 type 10) only in the member server's own log, which is not read: the DC sees the TGT request of
    the server for the user (NLA, 4768 from the server's address), so the user maps to the server; list terminal
    servers as multi-user hosts.

    Member servers (setting "Member servers", e.g. terminal servers, file servers people RDP to): their own Security
    log is read like a DC's, but only the interactive sessions (4624 types 2 / 7 / 10 / 11, logoff 4634 / 4647,
    start-up 4608; Sessions): one user signed in maps that user to the server's addresses, several users at once
    "(multiple users)" without groups, nobody removes the mapping (state of the sessions kept in STATE). While a
    member server is read, DC events never map its addresses (its own log decides).

    Workstation check (setting, off by default; the reference collector's workstation verification): a mapping of
    a client address from the DC's events (4768 / 4624 type 3) is first "pending" (not in the policy tables) until
    the host at that address was asked who is signed in there, then every check interval again: the firewall reads
    the interactive logons of the host's own Security log over WinRM (same account, protocol and authentication;
    Kerberos with the host's name from reverse DNS). Session listings (quser, Win32_LoggedOnUser) are not used: they
    need administrator rights and return nothing (not an error) for a least-privilege account. The mapped user signed
    in there: verified. Other users signed in there: the mapping is replaced by that user (one) or "(multiple users)"
    (several), e.g. admin credentials typed into a remote desktop prompt on alice's PC leave the PC with alice. Host
    not answering (no WinRM, no rights, no name for Kerberos) or no interactive logon in its log: "unverified" with
    the reason, kept or dropped (setting "Unverified mappings").

    Only addresses in the firewall's internal networks are mapped (InternalNetworks): the routes of the interfaces
    that are no uplinks (WAN role, else a gateway / dynamic address / upstream gateway; interfaces of default
    routes), IPsec dial-up pools and the remote networks of policy-based IPsec tunnels, longest prefix wins. A public
    address (an RDP client behind a port forward, a VPN client's outer address) never becomes a user identity.

    The MAC of a mapped address (ARP / NDP, same interface) is stored with the row (identity.py groups the rows of
    one device by it, also after the neighbour entry of a temporary IPv6 address expired).

    Never mapped: accounts matching the ignore list (machine accounts "...$", ANONYMOUS LOGON, service accounts,
    the WinRM account itself), loopback / link-local / unspecified addresses, the firewall's own addresses, the
    ignore addresses, addresses outside the internal networks. Multi-user hosts (terminal servers) are recorded as "(multiple users)" without groups, so a
    policy with users never matches them.

    Groups: the source's LDAP server (memberOf, cached), turned into firewall user groups like
    Authenticator::groupsOf() (remote entries "<server>" / "<server>|<group DN or CN>", remote user records).

    Files: CONFIG (written by LogonDetection::export()), STATE (last record id per DC / member server host, sessions
    of the member servers), STATUS (per DC / member server: state, last event, events/min, last error; per source:
    workstation check counters; read by the GUI). Logs: syslog "policy_user_logon" (Log & Report > Events).

    usage: logon_ad.py            run (daemon(8) via logon_ad.sh)
           logon_ad.py status     print STATUS
           logon_ad.py test       connection test of the domain controllers of TEST_CONFIG (JSON)
           logon_ad.py prune      remove the mappings of domain controllers no longer read (detection switched
                                  off, domain controller removed): they would match policies until the idle timeout
"""

import calendar
import email.utils
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import syslog
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import identity  # noqa: E402

CONFIG = '/var/db/ospolicy_user/logon.json'
TEST_CONFIG = '/var/db/ospolicy_user/logon_test.json'
STATE = '/var/db/ospolicy_user/logon_state.json'
STATUS = '/var/db/ospolicy_user/logon_status.json'
SOURCE = 'ad-logon'
METHOD = 'eventlog'
WINRM_PORTS = {'https': 5986, 'http': 5985}
KRB5_DIR = '/var/db/ospolicy_user/krb5'
KINIT = '/usr/local/bin/kinit'
KLIST = '/usr/local/bin/klist'
TICKET_RENEW_MAX = 3600   # renew a ticket at the latest after this long when its lifetime is unknown
AUTH_TEXT = {'kerberos': 'Kerberos', 'ntlm': 'NTLM', 'ntlm-fallback': 'NTLM fallback'}
MULTI_USER = '(multiple users)'
BATCH = 500
GROUP_CACHE_TTL = 600
EVENT_NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
# 4624 logon types mapped to the client address: network logons to the DC (the user works at the client)
LOGON_TYPES = ('3',)
# logon types of a session on the domain controller itself (console, unlock, RDP session, cached): the 4624 event
# is logged where the session runs, so these always mean "on the DC" (IpAddress is the RDP client, if any)
LOCAL_TYPES = ('2', '7', '10', '11')
LOCAL = 'dc-local'      # logon_of(): the logon was made on the domain controller itself
DC_ADDR_TTL = 300
NEIGHBOUR_TTL = 60
CONFIG_XML = '/conf/config.xml'
METHOD_SERVER = 'hostlog'   # mappings from a member server's own log
KIND_TEXT = {'dc': 'domain controller', 'member': 'member server', 'host': 'workstation check of host'}
CHECK_WINDOW = 7 * 86400    # workstation check: interactive logons of the host's log read back this far
CHECK_BUDGET = 15           # seconds of workstation checks per collector round (the rest in the next one)
CHECK_CONNECT_TIMEOUT = 3
INTERNAL_TTL = 60
# internal networks shorter than this are ignored (0/1 "redirect gateway" routes of a VPN client, 0/0 policies)
MIN_PREFIX = {4: 8, 6: 16}
DYNAMIC_V4 = ('dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp')
DYNAMIC_V6 = ('dhcp6', 'slaac', 'pppoe', '6rd', '6to4')

running = True
reload_requested = False


def log(prio, msg):
    syslog.syslog(prio, msg)


def load_json(path, default):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    old = os.umask(0o077)
    try:
        with open(path + '.tmp', 'w') as handle:
            json.dump(data, handle)
        os.rename(path + '.tmp', path)
    finally:
        os.umask(old)


def norm_ip(text):
    """ event address -> normalised address or None (strip ::ffff:, drop loopback / link-local / '-') """
    text = (text or '').strip()
    if text.lower().startswith('::ffff:'):
        text = text[7:]
    try:
        addr = ipaddress.ip_address(text.split('%')[0])
    except ValueError:
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr)


def local_address(text):
    """ event address of a logon made on the domain controller itself: loopback, '-' or empty """
    text = (text or '').strip()
    if text in ('', '-'):
        return True
    if text.lower().startswith('::ffff:'):
        text = text[7:]
    try:
        return ipaddress.ip_address(text.split('%')[0]).is_loopback
    except ValueError:
        return False


def own_addresses():
    """ every address of the firewall's interfaces (its own LDAP binds / WinRM sessions appear from them) """
    result = set()
    out = subprocess.run(['/sbin/ifconfig', '-a'], capture_output=True, text=True).stdout
    for match in re.finditer(r'^\s+inet6? ([0-9a-fA-F:.]+)', out, re.M):
        try:
            result.add(str(ipaddress.ip_address(match.group(1).split('%')[0])))
        except ValueError:
            continue
    return result


_neighbours = (0, [])


def neighbours():
    """ [(ip, mac, interface)] of the ARP and NDP tables (dynamic entries, not the firewall's own), cached briefly """
    global _neighbours
    if time.time() - _neighbours[0] < NEIGHBOUR_TTL:
        return _neighbours[1]
    result = []
    try:
        out = subprocess.run(['/usr/sbin/arp', '-an', '--libxo', 'json'], capture_output=True, text=True, timeout=20)
        for row in json.loads(out.stdout).get('arp', {}).get('arp-cache', []):
            if row.get('mac-address') and not row.get('permanent') and row.get('interface'):
                result.append((row.get('ip-address', ''), row['mac-address'].lower(), row['interface']))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.run(['/usr/sbin/ndp', '-an'], capture_output=True, text=True, timeout=20)
        for line in out.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 3 and re.match(r'^[0-9a-f:]{17}$', parts[1]) and 'permanent' not in line:
                result.append((parts[0].split('%')[0], parts[1].lower(), parts[2]))
    except (OSError, subprocess.TimeoutExpired):
        pass
    _neighbours = (time.time(), result)
    return result


def same_device(addresses):
    """ addresses + every other address of their MACs on the same interface (ARP / NDP), without link-local """
    known = set(addresses)
    table = neighbours()
    devices = {(mac, intf) for ip, mac, intf in table if norm_ip(ip) in known}
    found = {norm_ip(ip) for ip, mac, intf in table if (mac, intf) in devices}
    return sorted(known | (found - {None}))


def mac_of(ip):
    """ MAC of an address in the ARP / NDP tables, '' when unknown """
    for addr, mac, _intf in neighbours():
        if norm_ip(addr) == ip:
            return mac
    return ''


def uplink_devices():
    """ devices of the firewall's uplinks from the configuration: the WAN role (Network > Interfaces); without a
        role (none / Undefined) an interface with a gateway, a dynamic address (DHCP, PPP, SLAAC) or an upstream
        gateway. None when the configuration can not be read. """
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return None
    roles = {(node.findtext('ifkey') or ''): (node.findtext('role') or '')
             for node in root.findall('./OPNsense/PolicyNet/Interfaces/interface')}
    upstream = {gw.findtext('interface') or '' for gw in root.iter('gateway_item')
                if (gw.findtext('defaultgw') or '') == '1' and (gw.findtext('disabled') or '0') != '1'}
    result = set()
    interfaces = root.find('interfaces')
    for node in (interfaces if interfaces is not None else []):
        device = node.findtext('if') or ''
        role = roles.get(node.tag, '')
        if not device:
            continue
        if role == 'wan' or (role in ('', 'undefined') and (
                (node.findtext('gateway') or '') or (node.findtext('gatewayv6') or '') or node.tag in upstream
                or (node.findtext('ipaddr') or '') in DYNAMIC_V4 or (node.findtext('ipaddrv6') or '') in DYNAMIC_V6)):
            result.add(device)
    return result


def _network(text):
    try:
        return ipaddress.ip_network(re.sub(r'%[^/]*', '', text), strict=False)
    except ValueError:
        return None


def internal_entries():
    """ [(network, internal)] for the longest prefix match of InternalNetworks, None when the routes can not be read:
        every route (default routes excluded) with internal = its interface is no uplink (uplink_devices() and the
        interfaces of default routes); IPsec dial-up pools and policy-based IPsec remote networks (no routes) """
    out = subprocess.run(['/usr/bin/netstat', '-rnW', '--libxo', 'json'], capture_output=True, text=True, timeout=20)
    families = json.loads(out.stdout)['statistics']['route-information']['route-table']['rt-family']
    routes = []
    uplinks = uplink_devices()
    if uplinks is None:
        return None
    for family in families:
        for entry in family.get('rt-entry', []):
            intf = entry.get('interface-name', '')
            if entry.get('destination') == 'default':
                uplinks.add(intf)
                continue
            net = _network(entry.get('destination', ''))
            if net is not None and intf and not intf.startswith('lo'):
                routes.append((net, intf))
    result = [(net, intf not in uplinks) for net, intf in routes]
    # IPsec dial-up pools (swanctl: name, base, online / offline / size)
    try:
        out = subprocess.run(['/usr/local/sbin/swanctl', '--list-pools'], capture_output=True, text=True, timeout=20)
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[-1].isdigit():
                base = ipaddress.ip_address(parts[1])
                last = ipaddress.ip_address(int(base) + max(1, int(parts[-1])) - 1)
                result.extend((net, True) for net in ipaddress.summarize_address_range(base, last))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    # policy-based IPsec tunnels (scope global): the sources of the inbound policies are the remote networks
    try:
        out = subprocess.run(['/sbin/setkey', '-DP'], capture_output=True, text=True, timeout=20)
        for block in re.split(r'\n(?=\S)', out.stdout):
            lines = block.split('\n')
            if len(lines) > 1 and lines[1].strip().startswith('in ipsec') and 'scope=ifnet' not in block:
                net = _network(lines[0].split('[')[0])
                if net is not None:
                    result.append((net, True))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return [(net, internal) for net, internal in result
            if not internal or net.prefixlen >= MIN_PREFIX[net.version]]


class InternalNetworks:
    """ the firewall's internal networks (see internal_entries()), refreshed every INTERNAL_TTL seconds; the last
        good answer stays when they can not be read; nothing is internal before the first one """

    def __init__(self):
        self.loaded = 0
        self.entries = []

    def refresh(self):
        if time.time() - self.loaded < INTERNAL_TTL:
            return
        self.loaded = time.time()
        try:
            entries = internal_entries()
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
            entries = None
            log(syslog.LOG_WARNING, 'internal networks not read: %s' % exc)
        if entries is None:
            log(syslog.LOG_WARNING, 'internal networks not read (routing table / configuration), keeping the last')
        else:
            # most specific first: the first match is the longest prefix
            self.entries = sorted(entries, key=lambda item: -item[0].prefixlen)

    def contains(self, ip):
        self.refresh()
        addr = ipaddress.ip_address(ip)
        for net, internal in self.entries:
            if net.version == addr.version and addr in net:
                return internal
        return False


internal_networks = InternalNetworks()


def pf_table(name):
    out = subprocess.run(['/sbin/pfctl', '-t', name, '-T', 'show'], capture_output=True, text=True).stdout
    result = []
    for line in out.splitlines():
        try:
            result.append(ipaddress.ip_network(line.strip(), strict=False))
        except ValueError:
            continue
    return result


class Filters:
    """ ignore lists and multi-user hosts of a source, refreshed every minute (address objects can change) """

    def __init__(self, src, account):
        self.src = src
        self.loaded = 0
        self.accounts = {account.lower()} if account else set()
        self.users = []
        for pattern in src.get('ignore_users', []):
            try:
                self.users.append(re.compile('(?:%s)$' % pattern, re.I))
            except re.error:
                log(syslog.LOG_WARNING, 'ignored account pattern %r is not a valid regular expression' % pattern)
        self.refresh()

    def refresh(self):
        if time.time() - self.loaded < 60:
            return
        self.loaded = time.time()
        self.own = own_addresses()
        self.ignore_nets = []
        for item in self.src.get('ignore_addresses', []):
            try:
                self.ignore_nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        self.multi = []
        for item in self.src.get('multiuser_hosts', []):
            try:
                self.multi.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                if re.match(r'^[A-Za-z0-9_]{1,63}$', item):
                    self.multi.extend(pf_table(item))

    def user_ignored(self, user):
        low = user.lower()
        return low in self.accounts or any(r.match(user) for r in self.users)

    def address_ignored(self, ip):
        if ip in self.own:
            return True
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.ignore_nets)

    def multi_user(self, ip):
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.multi)


def domain_of_dn(dn):
    """ DC=ad,DC=example,DC=com -> ad.example.com """
    return '.'.join(m.group(1) for m in re.finditer(r'(?:^|,)\s*DC=([^,]+)', dn, re.I))


def winrm_account(src):
    """ the account for WinRM (NTLM): DOMAIN\\name or name@domain as entered; the LDAP bind account given as a DN
        (CN=...,DC=...) is looked up in the directory (userPrincipalName, else sAMAccountName@domain) """
    user = src.get('username', '')
    if not src.get('bind_account') or '=' not in user:
        return user
    ldap = src['ldap']
    import ssl
    from ldap3 import Server, Connection, Tls, BASE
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
        conn.search(user, '(objectClass=*)', search_scope=BASE, attributes=['userPrincipalName', 'sAMAccountName'])
        if not conn.entries:
            raise RuntimeError('bind account %s not found in the directory' % user)
        attrs = conn.entries[0].entry_attributes_as_dict
        upn = (attrs.get('userPrincipalName') or [''])[0]
        if upn:
            return str(upn)
        sam = (attrs.get('sAMAccountName') or [''])[0]
        return '%s@%s' % (sam, domain_of_dn(user))
    finally:
        conn.unbind()


def account_name(account):
    """ DOMAIN\\name, name@domain -> name """
    return account.split('\\')[-1].split('@')[0]


def is_address(host):
    try:
        ipaddress.ip_address(host.strip('[]'))
        return True
    except ValueError:
        return False


class KerberosError(Exception):
    """ no Kerberos logon (no ticket, no service principal, ...); fallback: NTLM may still work (not for a wrong
        password); retry: a new ticket may help """

    def __init__(self, message, fallback=True):
        super().__init__(message)
        self.fallback = fallback
        self.retry = False


def write_krb5_conf(path, sources):
    """ krb5.conf of the Kerberos sources: realm per source, its domain controllers (by name) as KDCs, every
        domain controller mapped to the realm (also in disjoint DNS namespaces); names used as entered (no reverse
        DNS, no canonicalisation: the service principal is HTTP/<name as entered>) """
    realms = {}
    hosts = {}
    for src in sources:
        realm = (src.get('realm') or '').upper()
        if src.get('auth') != 'kerberos' or not re.match(r'^[A-Z0-9.-]{1,253}$', realm):
            continue
        kdcs = realms.setdefault(realm, [])
        for host in src.get('dcs', []):
            host = host.lower()
            if not is_address(host) and re.match(r'^[a-z0-9.-]{1,253}$', host):
                if host not in kdcs:
                    kdcs.append(host)
                hosts.setdefault(host, realm)
    lines = ['# written by logon_ad.py (logged-on user detection); do not edit', '[libdefaults]']
    if realms:
        lines.append('    default_realm = %s' % sorted(realms)[0])
    lines += ['    dns_lookup_kdc = true', '    dns_lookup_realm = false', '    rdns = false',
              '    dns_canonicalize_hostname = false', '    forwardable = false', '', '[realms]']
    for realm in sorted(realms):
        lines.append('    %s = {' % realm)
        lines += ['        kdc = %s' % kdc for kdc in realms[realm]]
        lines.append('    }')
    lines += ['', '[domain_realm]']
    for realm in sorted(realms):
        lines += ['    .%s = %s' % (realm.lower(), realm), '    %s = %s' % (realm.lower(), realm)]
    for host in sorted(hosts):
        lines.append('    %s = %s' % (host, hosts[host]))
    os.makedirs(KRB5_DIR, mode=0o700, exist_ok=True)
    os.chmod(KRB5_DIR, 0o700)
    text = '\n'.join(lines) + '\n'
    if load_text(path) != text:
        old = os.umask(0o077)
        try:
            with open(path + '.tmp', 'w') as handle:
                handle.write(text)
            os.rename(path + '.tmp', path)
        finally:
            os.umask(old)
    os.environ['KRB5_CONFIG'] = path


def load_text(path):
    try:
        with open(path) as handle:
            return handle.read()
    except OSError:
        return None


def kerberos_principal(account, realm):
    """ WinRM account -> (principal, enterprise): DOMAIN\\name and name -> name@REALM; name@<realm> as it is;
        name@<other UPN suffix> -> enterprise principal (kinit -E, resolved by the domain controller) """
    if '\\' in account:
        return '%s@%s' % (account.split('\\', 1)[1], realm), False
    if '@' in account:
        name, suffix = account.rsplit('@', 1)
        if suffix.upper() == realm:
            return '%s@%s' % (name, realm), False
        return account, True
    return '%s@%s' % (account, realm), False


def clock_offset(url, verify):
    """ seconds the domain controller's clock is ahead of ours (Date header of an unauthenticated WinRM request),
        None when unknown """
    import requests
    import warnings
    try:
        before = time.time()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')   # unverified HTTPS (certificate check off): only the Date header is used
            resp = requests.post(url, data=b'', timeout=10, verify=verify)
        after = time.time()
        date = resp.headers.get('Date')
        if not date:
            return None
        return email.utils.parsedate_to_datetime(date).timestamp() - (before + after) / 2
    except Exception:
        return None


def skew_text(offset):
    if offset is None:
        return 'the clocks of the firewall and the domain controller differ by more than 5 minutes'
    return ('the firewall\'s clock is %s the domain controller\'s by %d s (Kerberos allows 300 s)'
            % ('behind' if offset > 0 else 'ahead of', abs(round(offset))))


class Kerberos:
    """ ticket of a source's account: kinit with the stored password into the source's credential cache """

    def __init__(self, key):
        self.ccache = 'FILE:%s/cc_%s' % (KRB5_DIR, re.sub(r'[^0-9A-Za-z_-]', '_', key)[:64] or 'default')
        self.renew_at = 0
        self.principal = None

    def activate(self):
        """ this source's cache for the GSSAPI calls of this process (pywinrm, collector polls one DC at a time) """
        os.environ['KRB5CCNAME'] = self.ccache

    def drop(self):
        self.renew_at = 0
        try:
            os.unlink(self.ccache[5:])
        except OSError:
            pass

    def ticket(self, account, password, realm, force=False, url=None, verify=True):
        self.activate()
        if not force and time.time() < self.renew_at:
            return
        if not realm:
            raise KerberosError('no Kerberos realm: set the Base DN of the LDAP server (DC=example,DC=com)')
        principal, enterprise = kerberos_principal(account, realm)
        os.makedirs(KRB5_DIR, mode=0o700, exist_ok=True)
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'KRB5_CONFIG': os.environ.get('KRB5_CONFIG', ''),
               'KRB5CCNAME': self.ccache}
        cmd = [KINIT] + (['-E'] if enterprise else []) + ['-c', self.ccache, principal]
        old = os.umask(0o077)
        try:
            out = subprocess.run(cmd, input=password + '\n', capture_output=True, text=True, env=env, timeout=60)
        except subprocess.TimeoutExpired:
            raise KerberosError('no answer from a KDC of %s within 60 s (TCP/UDP 88 to the domain controllers)'
                                % realm)
        finally:
            os.umask(old)
        if out.returncode != 0:
            self.renew_at = 0
            raise kinit_error((out.stderr or out.stdout).strip(), principal, realm, url, verify)
        self.principal = principal
        lifetime = self.lifetime(env)
        start = time.time()
        # renew after half the lifetime (at the latest after TICKET_RENEW_MAX when unknown)
        self.renew_at = start + (lifetime / 2 if lifetime else TICKET_RENEW_MAX)
        log(syslog.LOG_INFO, 'Kerberos ticket of %s obtained (valid %s)'
            % (principal, ('%d min' % (lifetime // 60)) if lifetime else 'unknown'))

    def lifetime(self, env):
        """ seconds the krbtgt ticket of the cache is still valid (klist, C locale: 11/30/26 12:17:07), else 0 """
        out = subprocess.run([KLIST, '-c', self.ccache], capture_output=True, text=True, env=env).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[4].startswith('krbtgt/'):
                for fmt in ('%m/%d/%y %H:%M:%S', '%m/%d/%Y %H:%M:%S'):
                    try:
                        return max(0, int(time.mktime(time.strptime(' '.join(parts[2:4]), fmt)) - time.time()))
                    except ValueError:
                        continue
        return 0


def kinit_error(text, principal, realm, url, verify):
    """ kinit message -> KerberosError with the reason and the fix """
    low = text.lower()
    if 'clock skew' in low:
        return KerberosError('Kerberos: clock skew, %s: synchronise both with NTP (System > Settings > Date/Time)'
                             % skew_text(clock_offset(url, verify) if url else None))
    if 'cannot contact any kdc' in low or 'cannot find kdc' in low or 'resolve network address for kdc' in low:
        return KerberosError('Kerberos: no KDC of %s reachable (TCP/UDP 88 to the domain controllers, their names '
                             'must resolve)' % realm)
    if 'not found in kerberos database' in low:
        return KerberosError('Kerberos: account %s unknown to the KDC (check the username and the realm %s)'
                             % (principal, realm), fallback=False)
    if 'password incorrect' in low or 'preauthentication failed' in low:
        return KerberosError('Kerberos: pre-authentication of %s failed: wrong password' % principal,
                             fallback=False)
    if 'revoked' in low:
        return KerberosError('Kerberos: account %s is disabled or locked out' % principal, fallback=False)
    if 'expired' in low:
        return KerberosError('Kerberos: the password of %s has expired' % principal, fallback=False)
    return KerberosError('Kerberos: no ticket for %s: %s' % (principal, text.replace('kinit: ', '')[:200]))


class Source:
    """ one LDAP server with detection on: settings, filters, account """

    def __init__(self, cfg):
        self.cfg = cfg
        self.name = cfg['name']
        self.account = None
        self.filters = Filters(cfg, account_name(cfg.get('username', '')) if '=' not in cfg.get('username', '') else '')
        self.kerberos = Kerberos(cfg.get('id') or cfg['name']) if cfg.get('auth') == 'kerberos' else None

    def credentials(self):
        """ WinRM account and password (the bind DN resolved once) """
        if self.account is None:
            self.account = winrm_account(self.cfg)
            self.filters.accounts.add(account_name(self.account).lower())
        return self.account, self.cfg.get('password', '')


class Groups:
    """ LDAP memberOf of a user (cached, per LDAP server) -> firewall user groups (Authenticator::groupsOf()) """

    def __init__(self, cfg):
        self.cfg = cfg
        self.cache = {}

    def directory_groups(self, ldap, user):
        key = (ldap['name'], user.lower())
        hit = self.cache.get(key)
        if hit and time.time() - hit[0] < GROUP_CACHE_TTL:
            return hit[1]
        try:
            groups = self.lookup(ldap, user)
        except Exception as exc:
            log(syslog.LOG_WARNING, 'group lookup of %s on LDAP server %s failed: %s' % (user, ldap['name'], exc))
            # keep the last answer for a while, else no groups (policies with users do not match: fail closed)
            groups = hit[1] if hit else []
            self.cache[key] = (time.time() - GROUP_CACHE_TTL + 60, groups)
            return groups
        self.cache[key] = (time.time(), groups)
        return groups

    @staticmethod
    def lookup(ldap, user):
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
            flt = '(&(objectClass=user)(%s=%s))' % (ldap['user_attr'], escape_filter_chars(user))
            conn.search(ldap['base_dn'], flt, search_scope=SUBTREE, attributes=[ldap['group_attr']], size_limit=2)
            if not conn.entries:
                return []
            values = conn.entries[0].entry_attributes_as_dict.get(ldap['group_attr'], [])
            return [str(v) for v in values]
        finally:
            conn.unbind()

    def firewall_groups(self, ldap_name, user, memberships):
        lower = set()
        for item in memberships:
            lower.add(item.lower())
            match = re.match(r'^cn=((?:\\,|[^,])+)', item, re.I)
            if match:
                lower.add(match.group(1).replace('\\,', ',').lower())
        uuids = {u['uuid'] for u in self.cfg.get('remote_users', [])
                 if u['server'] == ldap_name and u['name'].lower() == user.lower()}
        result = []
        for group in self.cfg.get('groups', []):
            member = bool(uuids.intersection(group.get('members', [])))
            if not member and ldap_name and group.get('type') == 'firewall':
                for srv, remote_group in group.get('remote', []):
                    if srv == ldap_name and (remote_group == '' or remote_group.lower() in lower):
                        member = True
                        break
            if member:
                result.append(group['name'])
        return result

    def of(self, src, user):
        ldap = src.get('ldap')
        if not ldap:
            return []
        return self.firewall_groups(ldap['name'], user, self.directory_groups(ldap, user))


def xpath(after_record=None, history=None):
    events = ('*[System[(EventID=4768 or EventID=4769) and %(cond)s] or '
              'System[EventID=4624 and %(cond)s] and EventData[%(types)s]]')
    if after_record is not None:
        cond = 'EventRecordID>%d' % int(after_record)
    else:
        cond = 'TimeCreated[timediff(@SystemTime)<=%d]' % (int(history) * 1000)
    types = ' or '.join("Data[@Name='LogonType']='%s'" % t for t in sorted(set(LOGON_TYPES + LOCAL_TYPES)))
    return events % {'cond': cond, 'types': types}


def session_xpath(after_record=None, history=None):
    """ interactive sessions of a host's own log: logons of the LOCAL_TYPES and their logoffs, user logoffs, start-up """
    events = ('*[System[(EventID=4647 or EventID=4608) and %(cond)s] or '
              'System[(EventID=4624 or EventID=4634) and %(cond)s] and EventData[%(types)s]]')
    if after_record is not None:
        cond = 'EventRecordID>%d' % int(after_record)
    else:
        cond = 'TimeCreated[timediff(@SystemTime)<=%d]' % (int(history) * 1000)
    types = ' or '.join("Data[@Name='LogonType']='%s'" % t for t in LOCAL_TYPES)
    return events % {'cond': cond, 'types': types}


class Sessions:
    """ interactive sessions of a host (member server, workstation check) from its own Security log: sessions by
        logon id (4624 types 2 / 10 / 11 until their 4634, or 4647 of the user), unlocks (type 7: the user's session
        exists, also when its logon is older than the events read) until a 4647 of the user or the idle timeout;
        start-up (4608) ends everything. Ignored accounts (DWM-n, UMFD-n, ...) are skipped. """

    def __init__(self, data=None):
        data = data or {}
        self.open = {k: list(v) for k, v in (data.get('open') or {}).items()}
        self.unlocks = {k: list(v) for k, v in (data.get('unlocks') or {}).items()}

    def dump(self):
        return {'open': self.open, 'unlocks': self.unlocks}

    def apply(self, ev, filters):
        eid = ev['id']
        if eid == 4608:
            self.open.clear()
            self.unlocks.clear()
            return
        user = ev.get('TargetUserName', '')
        logon_id = (ev.get('TargetLogonId') or '').lower()
        if eid == 4624:
            if ev.get('LogonType') not in LOCAL_TYPES or not user or user == '-' or filters.user_ignored(user):
                return
            if ev.get('LogonType') == '7':
                self.unlocks[user.lower()] = [user, event_time(ev['time'])]
            elif logon_id:
                self.open[logon_id] = [user, event_time(ev['time'])]
        elif eid == 4634:
            self.open.pop(logon_id, None)
        elif eid == 4647:
            self.open.pop(logon_id, None)
            self.unlocks.pop(user.lower(), None)
            for key in [k for k, v in self.open.items() if v[0].lower() == user.lower()]:
                del self.open[key]

    def users(self, now, unlock_age):
        """ lower case name -> name of the users signed in """
        self.unlocks = {k: v for k, v in self.unlocks.items() if now - v[1] <= unlock_age}
        names = {v[0].lower(): v[0] for v in self.open.values()}
        for key, (user, _) in self.unlocks.items():
            names.setdefault(key, user)
        return names


def parse_events(text):
    """ wevtutil /f:xml output (events without a root element) -> list of dicts """
    result = []
    if not text.strip():
        return result
    root = ET.fromstring('<Events>%s</Events>' % text)
    for ev in root.findall(EVENT_NS + 'Event'):
        system = ev.find(EVENT_NS + 'System')
        if system is None:
            continue
        item = {
            'id': int(system.findtext(EVENT_NS + 'EventID') or 0),
            'record': int(system.findtext(EVENT_NS + 'EventRecordID') or 0),
            'time': (system.find(EVENT_NS + 'TimeCreated').get('SystemTime')
                     if system.find(EVENT_NS + 'TimeCreated') is not None else ''),
        }
        data = ev.find(EVENT_NS + 'EventData')
        for node in (data if data is not None else []):
            item[node.get('Name')] = node.text or ''
        result.append(item)
    return result


def event_time(text):
    """ 2026-11-30T03:04:05.1234567Z -> epoch """
    try:
        return float(calendar.timegm(time.strptime(text[:19], '%Y-%m-%dT%H:%M:%S')))
    except (ValueError, TypeError):
        return time.time()


def logon_of(ev):
    """ event -> (user, domain, ip, kind) or None; kind 'logon' (replaces) / 'activity' (4769); ip LOCAL: made on
        the domain controller itself (4624 types 2 / 7 / 10 / 11 from any address, 4768 / 4769 from loopback or
        '-') """
    eid = ev['id']
    if eid in (4768, 4769):
        if (ev.get('Status') or '').lower() not in ('0x0', '0'):
            return None
        user = ev.get('TargetUserName', '')
        domain = ev.get('TargetDomainName', '')
        if '@' in user:
            user, domain = user.split('@', 1)
        kind = 'logon' if eid == 4768 else 'activity'
    elif eid == 4624:
        if ev.get('LogonType') not in LOGON_TYPES + LOCAL_TYPES:
            return None
        user = ev.get('TargetUserName', '')
        domain = ev.get('TargetDomainName', '')
        kind = 'logon'
    else:
        return None
    if eid == 4624 and ev.get('LogonType') in LOCAL_TYPES:
        # a session on the DC itself (console, RDP, unlock): IpAddress is the RDP client, not where the user works
        ip = LOCAL
    elif local_address(ev.get('IpAddress')):
        # 4768 / 4769 of the DC itself for a user there; network logons (type 3) of the DC itself: LDAP binds, WinRM
        # sessions, services - never a user at the DC
        ip = LOCAL if eid != 4624 else None
    else:
        ip = norm_ip(ev.get('IpAddress'))
    if not user or user == '-' or ip is None:
        return None
    return user, domain, ip, kind


class Controller:
    """ one domain controller (by host): WinRM shell, record position, status """

    def __init__(self, host, source, state, kind='dc'):
        self.host = host
        self.source = source
        self.name = host
        # dc: domain controller (logon events of the domain); member: member server (its own sessions); host:
        # workstation check (one read of a host's sessions)
        self.kind = kind
        self.record = state.get(host, {}).get('record')
        self.sessions = Sessions(state.get(host, {}).get('sessions')) if kind == 'member' else None
        self.protocol = None
        self.shell = None
        self.next_poll = 0
        self.scheme = 'http' if source.cfg.get('protocol') == 'http' else 'https'
        self.port = int(source.cfg.get('port') or WINRM_PORTS[self.scheme])
        # authentication of the current connection: kerberos, ntlm, ntlm-fallback (Kerberos failed, fallback on)
        self.auth = 'kerberos' if source.kerberos is not None else 'ntlm'
        self.status = {'host': host, 'source': source.name, 'state': 'connecting', 'protocol': self.scheme,
                       'port': self.port, 'auth': self.auth, 'last_poll': 0, 'last_event': 0,
                       'last_record': self.record or 0, 'events_total': 0, 'logons_total': 0, 'error': '',
                       'error_time': 0, 'connected_since': 0, 'kind': kind}
        self.window = []   # (time, events) of the last 5 minutes
        self.addr_cache = (0, [])

    def addresses(self):
        """ the DC's own addresses (logons on the DC itself): the host as listed, or every A / AAAA of its name
            (system resolver, cached; the last answer stays when the lookup fails), plus the other addresses of
            their MACs in the neighbour tables """
        return same_device(self.dns_addresses())

    def dns_addresses(self):
        if is_address(self.host):
            return [str(ipaddress.ip_address(self.host.strip('[]')))]
        if time.time() - self.addr_cache[0] < DC_ADDR_TTL:
            return self.addr_cache[1]
        try:
            infos = socket.getaddrinfo(self.host, None, proto=socket.IPPROTO_TCP)
            found = sorted({norm_ip(info[4][0]) for info in infos} - {None})
        except OSError as exc:
            log(syslog.LOG_WARNING, 'domain controller %s: its addresses could not be resolved: %s' % (self.host, exc))
            found = None
        if found is None:
            self.addr_cache = (time.time() - DC_ADDR_TTL + 60, self.addr_cache[1])   # retry in a minute
        else:
            self.addr_cache = (time.time(), found)
        return self.addr_cache[1]

    def url(self):
        return '%s://%s:%d/wsman' % (self.scheme, '[%s]' % self.host if ':' in self.host else self.host, self.port)

    def verify(self):
        """ requests' verify: CA file, or False without certificate verification (HTTP: not used) """
        if self.scheme == 'https' and self.source.cfg.get('verify', True):
            return self.source.cfg.get('ca_file') or True
        return False

    def ticket(self, force=False):
        """ Kerberos: the source's ticket (renewed when due) and its cache for the next GSSAPI calls """
        username, password = self.source.credentials()
        self.source.kerberos.ticket(username, password, self.source.cfg.get('realm', ''), force=force,
                                    url=self.url(), verify=self.verify())

    def connect(self):
        if self.source.kerberos is None:
            self.open('ntlm')
            return
        try:
            try:
                self.open('kerberos')
            except Exception as exc:
                failure = kerberos_failure(exc, self)
                if failure is None or failure.retry is False:
                    raise
                # no valid ticket in the cache (expired early, cache removed): once more with a new ticket
                self.close()
                self.ticket(force=True)
                self.open('kerberos')
            self.auth = 'kerberos'
        except Exception as exc:
            self.close()
            failure = exc if isinstance(exc, KerberosError) else kerberos_failure(exc, self)
            if failure is None:
                raise
            if not (self.source.cfg.get('ntlm_fallback') and failure.fallback):
                raise failure
            if self.auth != 'ntlm-fallback':
                log(syslog.LOG_WARNING, '%s %s (LDAP server %s): %s; using NTLM (fallback on)'
                    % (KIND_TEXT[self.kind], self.host, self.source.name, failure))
            # set before the NTLM logon: its errors are NTLM errors (connection_error())
            self.auth = 'ntlm-fallback'
            self.open('ntlm')
        finally:
            self.status['auth'] = self.auth

    def open(self, auth):
        from winrm.protocol import Protocol
        https = self.scheme == 'https'
        verify = self.verify()
        kwargs = {
            'endpoint': self.url(),
            # also the connect timeout (requests): an unreachable DC is reported after about 30 s (a host of the
            # workstation check after 15 s)
            'read_timeout_sec': 15 if self.kind == 'host' else 30,
            'operation_timeout_sec': 10 if self.kind == 'host' else 20,
            # HTTPS: TLS; HTTP: NTLM or Kerberos seal every message (credentials and events), never sent in clear text
            'message_encryption': 'auto' if https else 'always',
            'server_cert_validation': 'validate' if verify else 'ignore',
        }
        if isinstance(verify, str):
            kwargs['ca_trust_path'] = verify
        if auth == 'kerberos':
            self.ticket()
            # the default principal of the source's credential cache; mutual authentication of the DC
            kwargs.update({'transport': 'kerberos', 'username': None, 'password': None})
        else:
            username, password = self.source.credentials()
            kwargs.update({'transport': 'ntlm', 'username': username, 'password': password})
        self.protocol = Protocol(**kwargs)
        self.shell = self.protocol.open_shell(codepage=65001)

    def close(self):
        if self.protocol is not None and self.shell is not None:
            try:
                self.protocol.close_shell(self.shell)
            except Exception:
                pass
        self.protocol = None
        self.shell = None

    def run(self, args):
        if self.shell is None:
            self.connect()
        elif self.auth == 'kerberos':
            self.ticket()
        cmd = self.protocol.run_command(self.shell, 'wevtutil', args)
        try:
            out, err, code = self.protocol.get_command_output(self.shell, cmd)
        finally:
            self.protocol.cleanup_command(self.shell, cmd)
        if code != 0:
            raise RuntimeError((err or out or b'').decode('utf-8', 'replace').strip()[:300] or 'wevtutil exit %d' % code)
        return out.decode('utf-8', 'replace')

    def query(self, xp, count=BATCH, newest=False):
        args = ['qe', 'Security', '"/q:%s"' % xp, '/f:xml', '/c:%d' % count]
        if newest:
            args.append('/rd:true')
        return parse_events(self.run(args))

    def latest_record(self):
        events = self.query('*', count=1, newest=True)
        return events[0]['record'] if events else 0

    def poll(self, history):
        """ new events since the last record (first time: the logon history, or none; a member server: its sessions
            of the idle timeout, at least) """
        build = session_xpath if self.kind == 'member' else xpath
        if self.kind == 'member':
            history = max(history, int(self.source.cfg.get('idle_timeout', 28800)))
        if self.record is None:
            if history <= 0:
                self.record = self.latest_record()
                return []
            events = self.query(build(history=history))
        else:
            events = self.query(build(after_record=self.record))
        result = list(events)
        while len(events) == BATCH:
            self.record = max(e['record'] for e in events)
            events = self.query(build(after_record=self.record))
            result.extend(events)
        if result:
            self.record = max(e['record'] for e in result)
        elif self.record is None:
            self.record = self.latest_record()
        return result

    def rate(self, now, count):
        self.window.append((now, count))
        self.window = [(t, c) for t, c in self.window if now - t <= 300]
        span = max(60, now - self.window[0][0]) if self.window else 60
        return round(sum(c for _, c in self.window) * 60.0 / span, 1)


def kerberos_failure(exc, dc):
    """ a Kerberos logon error of pywinrm / pykerberos -> KerberosError (retry: a new ticket may help), else None """
    if isinstance(exc, KerberosError):
        return exc
    name = exc.__class__.__name__
    if name not in ('KerberosExchangeError', 'GSSError', 'MutualAuthenticationError'):
        return None
    text = str(exc)
    # pykerberos: ((major message, code), (minor message, code)): the minor message names the reason
    messages = re.findall(r"\('([^']*)', -?\d+\)", text)
    reason = messages[-1] if messages else text
    low = reason.lower()
    if 'server not found in kerberos database' in low:
        if is_address(dc.host):
            return KerberosError('Kerberos needs the domain controller\'s name: no service principal HTTP/%s for an '
                                 'address (enter the FQDN)' % dc.host)
        return KerberosError('Kerberos: no service principal HTTP/%s in the directory (enter the name the domain '
                             'controller is registered under, not an alias)' % dc.host)
    if 'clock skew' in low:
        return KerberosError('Kerberos: clock skew, %s: synchronise both with NTP (System > Settings > Date/Time)'
                             % skew_text(clock_offset(dc.url(), dc.verify())))
    failure = KerberosError('Kerberos logon to %s failed: %s' % (dc.host, reason[:200]))
    if 'no kerberos credentials' in low or 'credentials cache' in low or 'expired' in low or 'not found' in low:
        failure.retry = True
    return failure


def connection_error(exc, scheme='https', account='', full=False, auth='ntlm', where='the domain controller'):
    """ readable error; full: the longer text with the fix (connection test), else short (status table); where: the
        host named in the fix """
    text = str(exc) or exc.__class__.__name__
    name = exc.__class__.__name__
    if isinstance(exc, KerberosError):
        return text
    if '=' in account:     # bind DN not resolved yet: CN=name,... -> name
        account = account.split(',')[0].split('=', 1)[-1]
    who = (' for %s' % account_name(account)) if account else ''
    if auth == 'kerberos' and ('InvalidCredentials' in name or '401' in text or 'AccessDenied' in text):
        # the ticket was accepted (we got a service ticket), WinRM refused the account
        if full:
            return ('access denied%s (Kerberos logon done): add the account to "Remote Management Users" and "Event '
                    'Log Readers" on %s and allow that group in the WinRM permissions (RootSDDL; '
                    'see the guide)' % (who, where))
        return 'access denied%s: not in Remote Management Users / WinRM permissions' % who
    if 'InvalidCredentials' in name or '401' in text or 'AccessDenied' in text:
        # 401: NTLM logon refused (password, account) or no WinRM permission; 500 AccessDenied: WinRM RootSDDL
        if full:
            return ('access denied%s: check the password, add the account to "Remote Management Users" and "Event Log '
                    'Readers" on %s and allow that group in the WinRM permissions (RootSDDL; see '
                    'the guide)' % (who, where))
        return 'access denied%s: password, or not in Remote Management Users / WinRM permissions' % who
    if isinstance(exc, RuntimeError) and 'Access is denied' in text:
        # wevtutil ran but may not read the Security log
        if full:
            return ('access denied%s reading the Security log: add the account to "Event Log Readers" on %s (new '
                    'memberships apply to new logons; see the guide)' % (who, where))
        return 'access denied%s reading the Security log: not in Event Log Readers' % who
    if 'reset by peer' in text or 'WRONG_VERSION_NUMBER' in text:
        return 'no WinRM answer for this protocol: does the port match the protocol (HTTPS 5986, HTTP 5985)?'
    if scheme == 'http' and ('WinRMTransportError' in name or 'encrypt' in text.lower() or 'BadStatusLine' in text
                             or 'RemoteDisconnected' in text):
        return ('the domain controller refused the encrypted HTTP connection (WinRM HTTP listener, or a policy '
                'that requires HTTPS): %s' % text[:200])
    if 'SSLError' in name or 'CERTIFICATE_VERIFY_FAILED' in text:
        return 'certificate verification failed: %s' % text[:200]
    if 'ConnectTimeout' in name or 'timed out' in text:
        return 'connection timed out'
    if 'ConnectionError' in name or 'Connection refused' in text or 'NewConnectionError' in text:
        return 'connection failed: %s' % text[:200]
    return '%s: %s' % (name, text[:200])


def member_hosts(cfg):
    """ member servers of a source: the hosts as listed, and the single addresses of the address objects """
    hosts = [h.lower() for h in cfg.get('member_servers', [])]
    for name in cfg.get('member_server_objects', []):
        if re.match(r'^[A-Za-z0-9_]{1,63}$', name):
            for net in pf_table(name):
                if net.prefixlen == net.max_prefixlen:
                    hosts.append(str(net.network_address))
    return list(dict.fromkeys(hosts))


class CheckError(Exception):
    """ the host of a workstation check could not be asked (the message is shown as the reason) """


class Checker:
    """ workstation check (see the module description): who is signed in on the host of a mapped client address """

    def __init__(self, collector):
        self.collector = collector
        self.cache = {}     # ip -> {time, users ({lower: name}, None: unknown), error, host}
        self.names = {}     # ip -> (time, host name or '')
        self.hints = {}     # ip -> NetBIOS name seen in a 4624 event
        self.logged = {}    # (ip, user) -> time of the last log line
        self.stats = {}     # source name -> counters for the status

    @staticmethod
    def interval(src):
        return max(60, int(src.cfg.get('check_interval', 300)))

    def fresh(self, ip, src):
        """ the result of a check of this address within the check interval, else None """
        entry = self.cache.get(ip)
        if entry is not None and time.time() - entry['time'] < self.interval(src):
            return entry
        return None

    def log_once(self, ip, user, message, prio=syslog.LOG_NOTICE):
        """ one log line per address, user and message kind per hour """
        key = (ip, user.lower(), message.split(':')[0])
        now = time.time()
        if now - self.logged.get(key, 0) >= 3600:
            if len(self.logged) > 5000:
                self.logged.clear()
            self.logged[key] = now
            log(prio, message)

    def stat(self, src, key, error='', host=''):
        st = self.stats.setdefault(src.name, {'source': src.name, 'checks': 0, 'verified': 0, 'unverified': 0,
                                              'corrected': 0, 'removed': 0, 'error': '', 'error_host': '',
                                              'error_time': 0, 'last_check': 0})
        st[key] = st.get(key, 0) + 1
        if key == 'checks':
            st['last_check'] = time.time()
        if error:
            st.update({'error': error, 'error_host': host, 'error_time': time.time()})

    def status(self):
        return list(self.stats.values())

    def hint(self, ip, workstation):
        """ NetBIOS name of the computer at ip (WorkstationName of a 4624 event), a candidate for its host name """
        if workstation and workstation != '-' and re.match(r'^[A-Za-z0-9_-]{1,63}$', workstation):
            if len(self.hints) > 20000:
                self.hints.clear()
            self.hints[ip] = workstation.lower()

    def host_name(self, ip, src):
        """ name of the host at ip for WinRM (Kerberos service principal HTTP/<name>, certificate): a listed domain
            controller / member server by its configured name; a reverse DNS name in the AD domain; else
            <label>.<AD domain> (label of a reverse DNS name or the NetBIOS name) when it resolves to ip; else the
            reverse DNS name or '' """
        hit = self.names.get(ip)
        if hit is not None and time.time() - hit[0] < DC_ADDR_TTL:
            return hit[1]
        name = ''
        for dc in self.collector.dcs:
            if not is_address(dc.host) and ip in dc.addresses():
                name = dc.host
                break
        domain = (src.cfg.get('realm') or '').lower()
        if not name:
            try:
                primary, aliases, _ = socket.gethostbyaddr(ip)
                ptr = [n.lower().rstrip('.') for n in [primary] + aliases]
            except OSError:
                ptr = []
            inside = [n for n in ptr if domain and n.endswith('.' + domain)]
            name = inside[0] if inside else ''
            if not name and domain:
                for label in [n.split('.')[0] for n in ptr] + ([self.hints[ip]] if ip in self.hints else []):
                    candidate = '%s.%s' % (label, domain)
                    try:
                        found = {norm_ip(i[4][0]) for i in socket.getaddrinfo(candidate, None, proto=socket.IPPROTO_TCP)}
                    except OSError:
                        continue
                    if ip in found:
                        name = candidate
                        break
            if not name and ptr:
                name = ptr[0]
        self.names[ip] = (time.time(), name)
        return name

    def check(self, src, ip):
        """ read the interactive sessions of the host at ip (its own Security log) """
        name = self.host_name(ip, src)
        host = name or ip
        ctl = Controller(host, src, {}, kind='host')
        where = 'host %s%s' % (host, (' (%s)' % ip) if name else '')
        entry = {'time': time.time(), 'users': None, 'error': '', 'host': host}
        try:
            try:
                socket.create_connection((ip, ctl.port), CHECK_CONNECT_TIMEOUT).close()
            except OSError as exc:
                raise CheckError('WinRM (%s %d) of %s not reachable: %s'
                                 % (ctl.scheme.upper(), ctl.port, where, getattr(exc, 'strerror', None) or exc))
            if not name and src.kerberos is not None and not src.cfg.get('ntlm_fallback'):
                raise CheckError('no host name for %s in reverse DNS: Kerberos needs the name (PTR record), or '
                                 'switch on "Fall back to NTLM"' % ip)
            events = ctl.query(session_xpath(history=CHECK_WINDOW), count=BATCH, newest=True)
            sessions = Sessions()
            for ev in sorted(events, key=lambda e: e['record']):
                sessions.apply(ev, src.filters)
            users = sessions.users(time.time(), max(300, int(src.cfg.get('idle_timeout', 28800))))
            if users:
                entry['users'] = users
            else:
                entry['error'] = ('no interactive sign-in in the Security log of %s (last 7 days; audit policy "Logon" '
                                  'on the host?)' % where)
        except CheckError as exc:
            entry['error'] = str(exc)
        except Exception as exc:
            entry['error'] = connection_error(exc, ctl.scheme, src.account or src.cfg.get('username', ''), full=True,
                                              auth=ctl.auth, where=where)
        finally:
            ctl.close()
        self.cache[ip] = entry
        if len(self.cache) > 20000:
            self.cache = {k: v for k, v in self.cache.items() if time.time() - v['time'] < 3600}
        self.stat(src, 'checks')
        return entry

    def run(self, db):
        """ check the pending mappings, and the others every check interval (at most CHECK_BUDGET s a round) """
        now = time.time()
        rows = db.execute("SELECT id, user, ip, server, verify FROM identities WHERE source = ? AND method = ? AND "
                          "verify IN ('pending', 'verified', 'unverified') AND user <> ? AND expires >= ?",
                          [SOURCE, METHOD, MULTI_USER, now]).fetchall()
        by_ip = {}
        for row in rows:
            by_ip.setdefault(row[2], []).append(row)
        start = time.time()
        for ip in sorted(by_ip, key=lambda a: (all(r[4] != 'pending' for r in by_ip[a]),
                                               self.cache.get(a, {}).get('time', 0))):
            items = by_ip[ip]
            ids = [r[0] for r in items]
            dc = self.collector.by_host.get(items[0][3])
            src = dc.source if dc is not None else None
            if src is None or not src.cfg.get('workstation_check'):
                # check switched off: the mappings count again as they are
                db.execute("UPDATE identities SET verify = '', note = '' WHERE id IN (%s)" % ','.join('?' * len(ids)), ids)
                continue
            entry = self.fresh(ip, src)
            if entry is None:
                if time.time() - start > CHECK_BUDGET:
                    continue
                entry = self.check(src, ip)
            elif all(r[4] != 'pending' for r in items):
                continue
            self.apply(db, src, ip, items, entry)

    def apply(self, db, src, ip, items, entry):
        ids = [r[0] for r in items]
        marks = ','.join('?' * len(ids))
        users = entry['users']
        if users is None:
            if src.cfg.get('unverified') == 'drop':
                db.execute('DELETE FROM identities WHERE id IN (%s)' % marks, ids)
                self.stat(src, 'removed', entry['error'], entry['host'])
                self.log_once(ip, '*', 'workstation check of %s: mapping of %s removed (unverified mappings are '
                              'dropped): %s' % (ip, ', '.join(sorted({r[1] for r in items})), entry['error']))
            else:
                db.execute("UPDATE identities SET verify = 'unverified', note = ? WHERE id IN (%s)" % marks,
                           [entry['error'][:300]] + ids)
                self.stat(src, 'unverified', entry['error'], entry['host'])
                self.log_once(ip, '*', 'workstation check of %s: unverified: %s' % (ip, entry['error']),
                              syslog.LOG_INFO)
            return
        keep = [r for r in items if r[1].lower() in users]
        wrong = [r for r in items if r[1].lower() not in users]
        if keep:
            db.execute("UPDATE identities SET verify = 'verified', note = '' WHERE id IN (%s)"
                       % ','.join('?' * len(keep)), [r[0] for r in keep])
            for row in keep:
                if row[4] != 'verified':
                    self.stat(src, 'verified')
        if not wrong:
            return
        db.execute('DELETE FROM identities WHERE id IN (%s)' % ','.join('?' * len(wrong)), [r[0] for r in wrong])
        signed_in = ', '.join(sorted(users.values()))
        for row in wrong:
            self.stat(src, 'removed')
            self.log_once(ip, row[1], 'workstation check of %s (%s): user %s is not signed in there (signed in: %s), '
                          'mapping removed' % (ip, entry['host'], row[1], signed_in))
        if keep:
            return
        # the address belongs to who is signed in there
        ttl = max(300, int(src.cfg.get('idle_timeout', 28800)))
        if len(users) == 1:
            user = next(iter(users.values()))
            groups = self.collector.groups.of(src.cfg, user)
            identity.seen_logon(db, user, ip, groups, SOURCE, METHOD, wrong[0][3], ttl, True, mac=mac_of(ip),
                                verify='verified', note='')
        else:
            user = MULTI_USER
            identity.seen_logon(db, user, ip, [], SOURCE, METHOD, wrong[0][3], ttl, True, mac=mac_of(ip),
                                verify='', note='')
        self.stat(src, 'corrected')
        log(syslog.LOG_NOTICE, 'workstation check of %s (%s): mapped to %s instead (signed in there)'
            % (ip, entry['host'], user))


class Collector:
    def __init__(self):
        self.dcs = []
        self.load()

    def load(self):
        self.cfg = load_json(CONFIG, {})
        self.state = load_json(STATE, {})
        enabled = [s for s in self.cfg.get('sources', []) if s.get('enabled')]
        write_krb5_conf(os.path.join(KRB5_DIR, 'krb5.conf'), enabled)
        self.groups = Groups(self.cfg)
        previous = {(dc.host, dc.source.name): dc for dc in self.dcs}
        self.dcs = []
        self.shared = []   # hosts listed by a later source too: read by the first one
        owners = {}
        for src_cfg in self.cfg.get('sources', []):
            if not src_cfg.get('enabled'):
                continue
            src = Source(src_cfg)
            for host in src_cfg.get('dcs', []):
                host = host.lower()
                if host in owners:
                    owner = owners[host]
                    self.shared.append({'host': host, 'source': src.name, 'state': 'shared',
                                        'read_by': owner.source.name, 'protocol': owner.scheme, 'port': owner.port,
                                        'auth': owner.auth})
                    continue
                dc = Controller(host, src, self.state)
                owners[host] = dc
                # a reload keeps the state of an unchanged DC (no second "connected" log, counters go on)
                old = previous.get((host, src.name))
                if old is not None and (old.scheme, old.port, old.source.cfg.get('auth')) == \
                        (dc.scheme, dc.port, src_cfg.get('auth')):
                    dc.status.update({k: v for k, v in old.status.items()
                                      if k not in ('host', 'source', 'protocol', 'port', 'auth')})
                    dc.window = old.window
                    if old.source.account is not None and old.source.cfg.get('username') == src_cfg.get('username'):
                        src.account = old.source.account
                        src.filters.accounts.add(account_name(src.account).lower())
                    # same account, password and realm: keep the ticket
                    if src.kerberos is not None and old.source.kerberos is not None and all(
                            old.source.cfg.get(k) == src_cfg.get(k) for k in ('username', 'password', 'realm')):
                        src.kerberos = old.source.kerberos
                self.dcs.append(dc)
        # member servers: after every source's domain controllers (a host that is a DC is read as a DC)
        for src in {dc.source.name: dc.source for dc in self.dcs}.values():
            for host in member_hosts(src.cfg):
                if host in owners:
                    continue
                dc = Controller(host, src, self.state, kind='member')
                owners[host] = dc
                old = previous.get((host, src.name))
                if old is not None and old.kind == 'member':
                    dc.status.update({k: v for k, v in old.status.items()
                                      if k not in ('host', 'source', 'protocol', 'port', 'auth', 'kind')})
                    dc.window = old.window
                    dc.sessions = old.sessions
                self.dcs.append(dc)
        self.by_host = {dc.host: dc for dc in self.dcs}
        self.checker = Checker(self)
        # tickets of sources no longer read with Kerberos
        keep = {dc.source.kerberos.ccache[5:] for dc in self.dcs if dc.source.kerberos is not None}
        for item in os.listdir(KRB5_DIR):
            path = os.path.join(KRB5_DIR, item)
            if item.startswith('cc_') and not item.startswith('cc_test_') and path not in keep:
                os.unlink(path)
        self.known = set()   # (user, ip) of our rows, for the idle timeout log
        self.member_addrs = set()   # addresses of the member servers read now (DC events do not map them)
        self.outside = set()   # (user, ip) not mapped (outside the internal networks), logged once

    def save_state(self):
        state = load_json(STATE, {})
        state.update({dc.host: dict({'record': dc.record}, **({'sessions': dc.sessions.dump()} if dc.sessions else {}))
                      for dc in self.dcs if dc.record is not None})
        write_json(STATE, state)

    def write_status(self):
        write_json(STATUS, {'time': time.time(), 'pid': os.getpid(),
                            'servers': [dc.status for dc in self.dcs] + self.shared,
                            'checks': self.checker.status()})

    def handle(self, dc, events, db):
        src = dc.source
        ttl = max(300, int(src.cfg.get('idle_timeout', 28800)))
        logons = 0
        latest = 0
        for ev in sorted(events, key=lambda e: e['record']):
            latest = max(latest, event_time(ev['time']))
            found = logon_of(ev)
            if found is None:
                continue
            user, domain, ip, kind = found
            if ip != LOCAL and ev.get('WorkstationName'):
                self.checker.hint(ip, ev.get('WorkstationName'))
            if src.filters.user_ignored(user):
                continue
            # a logon on the domain controller itself: the user works at the DC, mapped to the DC's own addresses
            on_dc = ip == LOCAL
            for addr in (dc.addresses() if on_dc else [ip]):
                if self.map_logon(dc, db, ev, user, domain, addr, kind, ttl, on_dc):
                    logons += 1
        return logons, latest

    def map_logon(self, dc, db, ev, user, domain, ip, kind, ttl, on_dc):
        """ one user logon / activity on an address; @return bool mapped (or refreshed) """
        src = dc.source
        if src.filters.address_ignored(ip):
            return False
        if not internal_networks.contains(ip):
            # a public / unknown address (RDP client behind a port forward, ...) never becomes a user identity
            if (user, ip) not in self.outside:
                if len(self.outside) > 1000:
                    self.outside.clear()
                self.outside.add((user, ip))
                log(syslog.LOG_NOTICE, 'user logon %s%s from %s not mapped: not in the internal networks of the '
                    'firewall (domain controller %s, event %d)' % (domain + '\\' if domain else '', user, ip, dc.host,
                                                                   ev['id']))
            return False
        if not on_dc and ip in self.member_addrs:
            return False    # a member server read: its own log decides who is signed in there
        when = event_time(ev['time'])
        if src.filters.multi_user(ip):
            res = identity.seen_logon(db, MULTI_USER, ip, [], SOURCE, METHOD, dc.host, ttl, True, when)
            if res == 'new':
                log(syslog.LOG_NOTICE, 'user logon %s on multi-user host %s not mapped (domain controller %s)'
                    % (user, ip, dc.host))
            return False
        if kind == 'activity':
            row = db.execute('SELECT user FROM identities WHERE ip = ? AND source = ?', [ip, SOURCE]).fetchall()
            if (row or on_dc) and user not in [r[0] for r in row]:
                # a service ticket does not take over an address of another user; on the DC itself it never maps
                # a new user (services of the DC request service tickets too)
                return False
        verify, note = '', ''
        if not on_dc and src.cfg.get('workstation_check'):
            # trusted after the host confirmed the user (now, from a recent check, or by the checker this round)
            known = self.checker.fresh(ip, src)
            if known is None:
                verify = 'pending'
            elif known['users'] is None:
                if src.cfg.get('unverified') == 'drop':
                    return False
                verify, note = 'unverified', known['error']
            elif user.lower() in known['users']:
                verify = 'verified'
            else:
                self.checker.log_once(ip, user, 'user logon %s on %s not mapped: not signed in there (signed in: %s)'
                                      % (user, ip, ', '.join(sorted(known['users'].values()))))
                return False
        groups = self.groups.of(src.cfg, user)
        res = identity.seen_logon(db, user, ip, groups, SOURCE, METHOD, dc.host, ttl, kind == 'logon', when,
                                  mac=mac_of(ip), verify=verify, note=note)
        if res in ('new', 'changed'):
            log(syslog.LOG_NOTICE, 'user logon %s%s from %s%s groups %s (domain controller %s, event %d)'
                % (domain + '\\' if domain else '', user, ip, ' (on the domain controller itself)' if on_dc else '',
                   ','.join(groups) or '-', dc.host, ev['id']))
        return True

    def handle_member(self, dc, events, db):
        """ a member server's sessions -> the mapping of its addresses: one user, "(multiple users)" or none """
        src = dc.source
        latest = 0
        for ev in sorted(events, key=lambda e: e['record']):
            latest = max(latest, event_time(ev['time']))
            dc.sessions.apply(ev, src.filters)
        now = time.time()
        ttl = max(300, int(src.cfg.get('idle_timeout', 28800)))
        users = dc.sessions.users(now, ttl)
        addrs = [a for a in dc.addresses() if not src.filters.address_ignored(a) and internal_networks.contains(a)]
        if not addrs:
            return 0, latest
        marks = ','.join('?' * len(addrs))
        if not users:
            gone = db.execute('DELETE FROM identities WHERE source = ? AND server = ? AND ip IN (%s)' % marks,
                              [SOURCE, dc.host] + addrs).rowcount or 0
            if gone:
                log(syslog.LOG_NOTICE, 'member server %s: nobody signed in, %d mappings removed' % (dc.host, gone))
            return 0, latest
        mapped = 0
        for ip in addrs:
            multi = len(users) > 1 or src.filters.multi_user(ip)
            user = MULTI_USER if multi else next(iter(users.values()))
            row = db.execute('SELECT expires FROM identities WHERE ip = ? AND user = ? AND source = ? AND server = ?',
                             [ip, user, SOURCE, dc.host]).fetchone()
            if row is not None and row[0] - now > ttl - 600:
                continue    # refreshed less than 10 minutes ago
            groups = [] if multi else self.groups.of(src.cfg, user)
            res = identity.seen_logon(db, user, ip, groups, SOURCE, METHOD_SERVER, dc.host, ttl, True, now,
                                      mac=mac_of(ip), verify='', note='')
            mapped += 1
            if res in ('new', 'changed'):
                log(syslog.LOG_NOTICE, 'member server %s: %s on %s%s' % (
                    dc.host, ('several users signed in (%s), mapped as %s' % (', '.join(sorted(users.values())), MULTI_USER))
                    if multi else 'user %s signed in, mapped' % user, ip,
                    (' groups %s' % (','.join(groups) or '-')) if not multi else ''))
        return mapped, latest

    def extend_dc(self, dc, db):
        """ users signed in on the DC itself follow its addresses: every DC address (see Controller.addresses())
            gets each such user's mapping, same groups, last activity and expiry (the latest of the user's rows on
            the DC), unless another user of this source holds that address; no new idle time is granted """
        src = dc.source
        addrs = [a for a in dc.addresses() if not src.filters.address_ignored(a) and not src.filters.multi_user(a)
                 and internal_networks.contains(a)]
        if len(addrs) < 2:
            return
        now = time.time()
        marks = ','.join('?' * len(addrs))
        rows = db.execute('SELECT user, groups, ip, last_seen, expires FROM identities WHERE source = ? AND server = ? '
                          'AND expires >= ? AND ip IN (%s)' % marks, [SOURCE, dc.host, now] + addrs).fetchall()
        holders = {}
        latest = {}
        for user, groups, ip, last_seen, expires in rows:
            holders.setdefault(ip, set()).add(user)
            if user != MULTI_USER and (user not in latest or expires > latest[user][2]):
                latest[user] = (groups, last_seen, expires)
        for user, (groups, last_seen, expires) in latest.items():
            for ip in addrs:
                if holders.get(ip, set()) - {user}:
                    continue
                if user in holders.get(ip, set()):
                    db.execute('UPDATE identities SET groups = ?, last_seen = ?, expires = ? WHERE ip = ? AND user = ? '
                               'AND source = ? AND expires < ?', [groups, last_seen, expires, ip, user, SOURCE, expires])
                    continue
                db.execute('INSERT INTO identities (user, groups, ip, mac, source, method, server, since, last_seen, '
                           'expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                           [user, groups, ip, mac_of(ip), SOURCE, METHOD, dc.host, now, last_seen, expires])
                holders.setdefault(ip, set()).add(user)
                log(syslog.LOG_NOTICE, 'user %s also mapped to %s (another address of domain controller %s)'
                    % (user, ip, dc.host))

    @staticmethod
    def fill_macs(db):
        """ rows of this source without a MAC get it from the ARP / NDP tables while their address is there (the
            device grouping of the Firewall User Monitor keeps it after the neighbour entry expired) """
        rows = db.execute("SELECT DISTINCT ip FROM identities WHERE source = ? AND mac = ''", [SOURCE]).fetchall()
        for (ip,) in rows:
            mac = mac_of(ip)
            if mac:
                db.execute("UPDATE identities SET mac = ? WHERE ip = ? AND source = ? AND mac = ''", [mac, ip, SOURCE])

    def report_expired(self, db):
        now = time.time()
        rows = set(db.execute('SELECT user, ip FROM identities WHERE source = ? AND expires >= ?', [SOURCE, now]))
        for user, ip in self.known - rows:
            if user != MULTI_USER:
                log(syslog.LOG_INFO, 'user logoff %s from %s (idle timeout or replaced)' % (user, ip))
        self.known = rows

    def poll(self, dc, db):
        now = time.time()
        dc.status['last_poll'] = now
        dc.next_poll = now + max(5, int(dc.source.cfg.get('poll_interval', 10)))
        try:
            dc.source.filters.refresh()
            events = dc.poll(int(dc.source.cfg.get('logon_history', 0)))
            if dc.status['state'] != 'connected':
                log(syslog.LOG_NOTICE, '%s %s (LDAP server %s) is now connected (%s %d, %s)'
                    % ('member server' if dc.kind == 'member' else 'domain controller', dc.host, dc.source.name,
                       dc.scheme.upper(), dc.port, AUTH_TEXT[dc.auth]))
                dc.status.update({'state': 'connected', 'connected_since': now, 'error': ''})
            if dc.kind == 'member':
                logons, latest = self.handle_member(dc, events, db)
            else:
                logons, latest = self.handle(dc, events, db)
            dc.status['events_total'] += len(events)
            dc.status['logons_total'] += logons
            dc.status['events_per_min'] = dc.rate(now, len(events))
            dc.status['last_record'] = dc.record or 0
            if latest:
                dc.status['last_event'] = latest
        except Exception as exc:
            dc.close()
            message = connection_error(exc, dc.scheme, dc.source.account or dc.source.cfg.get('username', ''),
                                       auth=dc.auth)
            if dc.status['state'] != 'error' or dc.status['error'] != message:
                log(syslog.LOG_WARNING, '%s %s (LDAP server %s) is now unreachable: %s'
                    % ('member server' if dc.kind == 'member' else 'domain controller', dc.host, dc.source.name,
                       message))
            dc.status.update({'state': 'error', 'error': message, 'error_time': now, 'connected_since': 0})

    def tick(self):
        """ read the domain controllers that are due, then refresh the tables """
        due = [dc for dc in self.dcs if dc.next_poll <= time.time()]
        if not due:
            return
        db = identity.connect()
        self.member_addrs = set()
        for dc in self.dcs:
            if dc.kind == 'member' and dc.status['state'] == 'connected':
                self.member_addrs.update(dc.addresses())
        for dc in due:
            if not running or reload_requested:
                break
            self.poll(dc, db)
            if dc.status['state'] == 'connected' and dc.kind == 'dc':
                try:
                    self.extend_dc(dc, db)
                except Exception as exc:
                    log(syslog.LOG_WARNING, 'domain controller %s: its other addresses not mapped: %s' % (dc.host, exc))
        try:
            self.fill_macs(db)
        except Exception as exc:
            log(syslog.LOG_WARNING, 'MAC addresses of the mappings not stored: %s' % exc)
        try:
            self.checker.run(db)
        except Exception as exc:
            log(syslog.LOG_WARNING, 'workstation check failed: %s' % exc)
        identity.purge(db, time.time())
        identity.sync_tables(db)
        self.report_expired(db)
        db.close()
        self.save_state()
        self.write_status()

    def run(self):
        global reload_requested
        log(syslog.LOG_NOTICE, 'logged-on user detection started (%d domain controllers)' % len(self.dcs))
        self.write_status()
        while running:
            if reload_requested:
                reload_requested = False
                for dc in self.dcs:
                    dc.close()
                self.save_state()
                self.load()
                self.write_status()
                log(syslog.LOG_NOTICE, 'logged-on user detection reloaded (%d domain controllers)' % len(self.dcs))
            self.tick()
            nxt = min([dc.next_poll for dc in self.dcs] or [time.time() + 10])
            while running and not reload_requested and time.time() < nxt:
                time.sleep(0.5)
        for dc in self.dcs:
            dc.close()
        self.save_state()
        log(syslog.LOG_NOTICE, 'logged-on user detection stopped')


def on_term(*_):
    global running
    running = False


def on_hup(*_):
    global reload_requested
    reload_requested = True


def test_host(src, host, kind='dc'):
    """ connection test of one DC / member server: WinRM logon, Security log read, newest logon events """
    dc = Controller(host, src, {}, kind=kind)
    try:
        record = dc.latest_record()
        logons = dc.query((session_xpath if kind == 'member' else xpath)(history=3600), count=50, newest=True)
        sample = []
        for ev in logons:
            if kind == 'member':
                if ev['id'] in (4624, 4634, 4647):
                    sample.append({'event': ev['id'], 'time': ev['time'], 'user': ev.get('TargetUserName', ''),
                                   'ip': 'session on the server' if ev['id'] == 4624 else 'logoff'})
                continue
            hit = logon_of(ev)
            if hit:
                if hit[2] == LOCAL:
                    ip = 'on the domain controller (%s)' % ', '.join(dc.addresses() or ['-'])
                elif not internal_networks.contains(hit[2]):
                    ip = '%s (not mapped: not in the internal networks)' % hit[2]
                else:
                    ip = hit[2]
                sample.append({'event': ev['id'], 'time': ev['time'], 'user': hit[0], 'ip': ip})
        clock = ''
        if src.kerberos is not None:
            offset = clock_offset(dc.url(), dc.verify())
            if offset is not None:
                clock = ' Clock offset to the domain controller: %+d s.' % round(offset)
        return {'host': host, 'kind': kind, 'result': 'ok',
                'message': '%sConnected over %s %d with %s; the Security log can be read (newest record %d, %d logon '
                'events in the last hour).%s' % ('Member server: ' if kind == 'member' else '', dc.scheme.upper(),
                                                 dc.port, AUTH_TEXT[dc.auth], record, len(logons), clock),
                'sample': sample[:10]}
    except Exception as exc:
        return {'host': host, 'kind': kind, 'result': 'failed',
                'message': connection_error(exc, dc.scheme, src.account or src.cfg.get('username', ''), full=True,
                                            auth=dc.auth, where=('member server %s' % host) if kind == 'member'
                                            else 'the domain controller')}
    finally:
        dc.close()


def test():
    """ every domain controller of the (unsaved) source in TEST_CONFIG """
    cfg = load_json(TEST_CONFIG, {})
    sources = cfg.get('sources', [])
    if not sources or not sources[0].get('dcs'):
        return {'result': 'failed', 'message': 'No domain controller to test.', 'servers': []}
    write_krb5_conf(os.path.join(KRB5_DIR, 'krb5_test.conf'), sources[:1])
    src = Source(sources[0])
    if src.kerberos is not None:
        # own cache: never replaces the ticket of the running collector
        src.kerberos = Kerberos('test_%d' % os.getpid())
    results = []
    try:
        src.credentials()
    except Exception as exc:
        return {'result': 'failed', 'message': 'The bind account could not be looked up: %s' % connection_error(exc),
                'servers': []}
    try:
        for host in src.cfg['dcs']:
            results.append(test_host(src, host))
        for host in member_hosts(src.cfg):
            if host not in src.cfg['dcs']:
                results.append(test_host(src, host, 'member'))
    finally:
        if src.kerberos is not None:
            src.kerberos.drop()
        try:
            os.unlink(os.path.join(KRB5_DIR, 'krb5_test.conf'))
        except OSError:
            pass
    ok = all(r['result'] == 'ok' for r in results)
    return {'result': 'ok' if ok else 'failed', 'servers': results,
            'message': 'All domain controllers and member servers can be read.' if ok else
            'Not every domain controller or member server can be read (see below).'}


def prune():
    """ mappings of domain controllers / member servers that no source with detection on reads any more """
    cfg = load_json(CONFIG, {})
    hosts = set()
    for src in cfg.get('sources', []):
        if src.get('enabled'):
            hosts.update(h.lower() for h in src.get('dcs', []))
            hosts.update(member_hosts(src))
    db = identity.connect()
    rows = db.execute('SELECT id, user, ip, server FROM identities WHERE source = ?', [SOURCE]).fetchall()
    gone = [r for r in rows if (r[3] or '').lower() not in hosts]
    if gone:
        marks = ','.join('?' * len(gone))
        db.execute('DELETE FROM identities WHERE id IN (%s)' % marks, [r[0] for r in gone])
        identity.sync_tables(db)
        log(syslog.LOG_NOTICE, 'logged-on user detection: %d mappings of domain controllers no longer read removed'
            % len(gone))
    db.close()
    return {'result': 'ok', 'removed': len(gone)}


def main():
    syslog.openlog('policy_user_logon', syslog.LOG_PID, syslog.LOG_DAEMON)
    if len(sys.argv) > 1 and sys.argv[1] == 'prune':
        print(json.dumps(prune()))
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'status':
        print(json.dumps(load_json(STATUS, {'servers': []})))
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'test':
        try:
            print(json.dumps(test()))
        finally:
            try:
                os.unlink(TEST_CONFIG)
            except OSError:
                pass
        return
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    signal.signal(signal.SIGHUP, on_hup)
    Collector().run()


if __name__ == '__main__':
    main()
