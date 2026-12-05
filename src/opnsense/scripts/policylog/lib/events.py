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
    Log & Report > Events: syslog lines of the stock log files => typed events (System, Router, VPN, SD-WAN, User,
    HA, Debug), see boundgate/docs-internal/events-log-design.md.

    Every event carries: type, category (finer group, kept compatible with older records and links such as
    category:login / category:sdwan), subtype, level, action, status, object (VPN tunnel, health check, service,
    page, ...), log description, reason (why a sign-in was refused), user, address, interface.
    "debug" events (GUI polling of configd, SSH key exchange chatter, internal configuration saves, ...) are only
    stored when enabled in the collector settings and never shown or counted unless asked for (type:debug).
"""
import os
import re
import xml.etree.ElementTree as ET
from . import common

TYPES = ('system', 'router', 'vpn', 'sdwan', 'user', 'ha', 'debug')
LEVELS = ('debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency')
# category of older records (before the event types) => type
CATEGORY_TYPES = {
    'system': 'system', 'config': 'system', 'login': 'system', 'loadbalance': 'system',
    'link': 'router', 'dhcp': 'router', 'vpn': 'vpn', 'sdwan': 'sdwan', 'logon': 'user',
}
# lockouts are user events (failed logins of any source), the other "login" records administrator logins
LOGIN_USER_SUBTYPES = ('lockout', 'lockout_skipped', 'unlock')

A = r'(?P<ip>[0-9a-fA-F:.]+)'
# OpenVPN peer prefix: "[user/][udp4:|tcp6-server:]address:port "
OVPN_PEER = r'^(?:(?P<user>[^/\s\[]+)/)?(?:(?:udp|tcp)[46]?(?:-server|-client)?:)?(?:\[AF_INET6?\])?' + A + r':\d+ '


# level by subtype: state changes to "up" are notices, to "down" warnings
UP_NOTICE = {'': 'warning', 'up': 'notice', 'alive': 'notice', 'connected': 'notice', 'clear': 'notice', 'master': 'notice'}


def E(type_, category, subtype, level, prefix, regex, action='', status='', desc='', obj=''):
    """ pattern: subtype None takes the "subtype" group, level may depend on the subtype ({subtype: level, '':
        default}), desc / obj may use {group} placeholders """
    return {'type': type_, 'category': category, 'subtype': subtype, 'level': level, 'prefix': prefix,
            'regex': re.compile(regex), 'action': action, 'status': status, 'desc': desc, 'obj': obj}


PATTERNS = [
    # -- noise first: configd actions the GUI polls, SSH protocol chatter, internal configuration saves
    E('debug', 'debug', 'configd', 'debug', 'configd', r'^action allowed '),
    E('debug', 'debug', 'auth', 'debug', 'audit', r'^user \S+ authenticated successfully for '),
    E('debug', 'debug', 'auth', 'debug', 'audit', r'^user \S+ (?:could not authenticate|failed authentication) for '),
    E('debug', 'debug', 'session', 'debug', 'audit', r'^no active session, user not found'),
    E('debug', 'debug', 'config', 'debug', 'audit',
      r'^user \((?P<user>[^)]*)\) changed configuration to \S+ in (?P<object>/usr/local/etc/rc\.\S+|\S*/run_migrations\.php)'),
    E('debug', 'debug', 'console', 'debug', 'audit', r'^\[CLI Console\] session \d+ connected for'),

    # -- System: configuration changes and administrator logins
    E('system', 'config', 'change', 'notice', None,
      r'user (?P<user>[^\s@()]+)@' + A + r' changed configuration to \S+ in (?P<object>\S+)',
      action='edit', status='success', desc='Configuration changed'),
    E('system', 'config', 'change', 'info', None,
      r'user \((?P<sysuser>[^)]*)\)(?:@\S+)? changed configuration to \S+ in (?P<object>\S+)',
      action='edit', status='success', desc='Configuration changed by the system'),
    E('system', 'login', 'success', 'info', None, r"[Ss]uccessful login for user '(?P<user>[^']*)' from:? " + A,
      action='login', status='success', desc='Admin login successful', obj='https'),
    E('system', 'login', 'failure', 'warning', None, r"authentication error for (?:user )?'(?P<user>[^']*)' from:? " + A,
      action='login', status='failed', desc='Admin login failed', obj='https'),
    E('system', 'login', 'logout', 'info', None, r"logged out for user '(?P<user>[^']*)' from:? " + A,
      action='logout', status='success', desc='Admin logout successful', obj='https'),
    E('system', 'login', 'logout', 'info', 'audit', r'^session expired \((?P<user>\S+) @ ' + A + r'\)',
      action='logout', status='timeout', desc='Admin session expired', obj='https'),
    E('system', 'login', 'logout', 'notice', 'audit', r'^session ended, .+ \((?P<user>\S+) @ ' + A + r'\)',
      action='logout', status='ended', desc='Admin session ended (account changed)', obj='https'),
    E('system', 'login', 'success', 'info', 'sshd', r'^Accepted \S+ for (?P<user>\S+) from ' + A + ' port',
      action='login', status='success', desc='Admin login successful', obj='ssh'),
    E('debug', 'debug', 'ssh', 'debug', 'sshd', r'^Failed none for '),
    E('system', 'login', 'failure', 'warning', 'sshd', r'^Failed \S+ for (?:invalid user )?(?P<user>\S+) from ' + A + ' port',
      action='login', status='failed', desc='Admin login failed', obj='ssh'),
    E('system', 'login', 'failure', 'warning', 'sshd',
      r'maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from ' + A,
      action='login', status='failed', desc='Admin login failed (too many attempts)', obj='ssh'),
    E('system', 'login', 'logout', 'info', 'sshd', r'^Disconnected from user (?P<user>\S+) ' + A + ' port',
      action='logout', status='success', desc='Admin logout successful', obj='ssh'),
    E('system', 'login', 'logout', 'notice', 'sshd', r'^Timeout, client not responding from user (?P<user>\S+) ' + A,
      action='logout', status='timeout', desc='Admin session timed out', obj='ssh'),
    E('debug', 'debug', 'ssh', 'debug', 'sshd', r''),
    E('system', 'login', 'success', 'info', 'audit',
      r'^\[CLI Console\] session \d+ opened by user (?P<user>\S+) from ' + A,
      action='login', status='success', desc='Admin login successful', obj='cli-console'),
    E('system', 'login', 'logout', 'info', 'audit',
      r'^\[CLI Console\] session \d+ closed for user (?P<user>\S+) from ' + A,
      action='logout', status='success', desc='Admin logout successful', obj='cli-console'),
    E('system', 'login', 'success', 'notice', 'login', r'^(?:ROOT )?LOGIN \((?P<user>[^)]+)\) ON (?P<object>\S+)',
      action='login', status='success', desc='Admin login successful (console)'),
    E('system', 'login', 'failure', 'warning', 'login', r'LOGIN FAILURES? ON (?P<object>\S+)(?:, (?P<user>\S+))?',
      action='login', status='failed', desc='Admin login failed (console)'),
    E('system', 'access', 'denied', 'warning', 'audit', r'^uri (?P<object>\S+) not accessible for user (?P<user>\S+)',
      action='access', status='denied', desc='Admin access denied'),
    E('system', 'access', 'denied', 'warning', None,
      r'^policyadmin: read only access, refused (?P<object>\S+) for (?P<user>\S+)',
      action='access', status='denied', desc='Admin access denied (read only)'),
    E('system', 'configd', 'action_error', 'warning', 'configd', r'^action (?P<object>\S+) not found for user (?P<user>\S+)',
      action='execute', status='failed', desc='Unknown backend action'),
    E('system', 'configd', 'action_error', 'warning', 'configd', r'^action (?!allowed)(?P<object>\S+)',
      action='execute', status='failed', desc='Backend action refused'),
    E('system', 'login', 'failure', 'warning', 'audit', r'^\[CLI Console\] (?:session refused for )?user (?P<user>\S+) from ' + A +
      r'(?::| could not)', action='login', status='failed', desc='Admin console refused', obj='cli-console'),
    E('system', 'login', 'api', 'info', 'audit', r'^policyadmin: API key \S+ of (?P<user>\S+) used from ' + A,
      action='login', status='success', desc='Admin API key used', obj='api'),
    E('vpn', 'vpn', None, 'notice', 'audit', r'^IPsec tunnel (?P<object>.+?) brought (?P<subtype>up|down) by (?P<user>\S+)',
      action='tunnel-{subtype}', status='success', desc='IPsec tunnel brought {subtype} by an administrator'),
    E('user', 'auth', 'test', 'notice', 'audit',
      r'^credentials of "(?P<user>[^"]*)" tested against (?P<object>.+?) by \S+: (?P<status>accepted|rejected)',
      action='test', desc='User credentials tested'),
    E('user', 'auth', 'deauth', 'notice', 'audit', r'^all firewall users deauthenticated by (?P<user>[^\s:]+)',
      action='deauthenticate', status='success', desc='Firewall users signed out'),
    E('system', 'config', 'change', 'notice', 'audit',
      r'^(?P<object>.+?) (?P<verb>created|changed|deleted|enabled|disabled|removed|added|imported|restored) by (?P<user>[^\s:()]+)',
      action='{verb}', status='success', desc='Configuration {verb}'),
    E('system', 'config', 'factory_reset', 'warning', 'audit',
      r'^factory reset \((?P<object>[^)]+)\) started by (?P<user>\S+) from ' + A,
      action='factory-reset', status='success', desc='Factory reset ({object})'),
    E('system', 'access', 'test', 'notice', 'audit', r'^logged-on user detection of LDAP server "(?P<object>[^"]+)" tested by (?P<user>\S+)',
      action='test', status='success', desc='Logged-on user detection tested'),

    # -- System: start / reboot, firmware and updates, services, resources
    E('system', 'system', 'boot', 'notice', 'kernel', r'---<<BOOT>>---', action='boot', desc='System started'),
    E('system', 'system', None, 'warning', 'shutdown', r'^(?P<subtype>reboot|halt|power-down) by (?P<user>[^\s:]+)',
      action='{subtype}', desc='System {subtype}'),
    E('system', 'firmware', None, 'notice', 'pkg', r'^(?P<object>\S+) (?P<subtype>installed|deinstalled|upgraded|reinstalled)',
      action='{subtype}', status='success', desc='Package {subtype}'),
    E('system', 'update', 'firmware', 'notice', 'policy_updates', r'^firmware updated: ',
      action='update', status='success', desc='Firmware check', obj='firmware'),
    E('system', 'update', 'update', 'info', 'policy_updates', r'^(?P<object>\S+) updated',
      action='update', status='success', desc='Update successful'),
    E('system', 'update', 'update', 'warning', 'policy_updates', r'^(?P<object>\S+) failed: ',
      action='update', status='failed', desc='Update failed'),
    # once per source host and day (\OPNsense\PolicyUpdates\Diagnose)
    E('system', 'update', 'geo_blocked', 'warning', 'policy_updates',
      r'^Update source blocked by Geo Blocking: (?P<object>\S+) \((?P<country>[^)]*)\)',
      action='update', status='blocked', desc='Update source blocked by Geo Blocking ({country})'),
    E('debug', 'debug', 'update', 'debug', 'policy_updates', r''),
    # WiFi controller: access point firmware upgrades (scripts/policy_wifi/wifictl.py fw_event)
    E('system', 'wifi', None, {'': 'notice', 'failed': 'error'}, 'policy_wifi',
      r'^access point (?P<object>\S+) firmware (?P<subtype>upgrading|rebooting|online|failed): (?P<reason>.*)$',
      action='firmware', status='{subtype}', desc='Access point firmware: {subtype}'),
    E('system', 'wifi', 'failed', 'error', 'policy_wifi', r'^access point firmware run failed: (?P<reason>.*)$',
      action='firmware', status='failed', desc='Access point firmware: failed'),
    E('system', 'service', 'crash', 'error', 'kernel',
      r'pid \d+ \((?P<object>[^)]+)\), jid \d+, uid \d+: exited on signal \d+',
      action='crash', status='failed', desc='Process crashed'),
    E('system', 'resource', 'memory', 'critical', 'kernel', r'pid \d+ \((?P<object>[^)]+)\).*was killed: out of swap space',
      action='kill', status='failed', desc='Out of memory'),
    E('system', 'resource', 'memory', 'critical', 'kernel', r'swap_pager.*(?:out of swap|indefinite wait)',
      desc='Out of swap space'),
    E('system', 'resource', 'disk', 'critical', 'kernel', r'(?P<object>\S+): (?:write failed, )?filesystem full',
      desc='File system full'),
    E('system', 'service', 'start', 'error', None, r'(?:rc\.d/\S+: )?WARNING: failed to start (?P<object>\S+)',
      action='start', status='failed', desc='Service failed to start'),
    E('system', 'service', 'fail_closed', 'error', 'policy_ips', r'^IPS instance (?P<object>\d+) is down, fail closed',
      action='monitor', status='down', desc='IPS instance down (fail closed)'),
    E('system', 'service', 'restart', 'warning', 'policy_ips', r'^IPS instance (?P<object>\d+) is not running, restarting',
      action='restart', status='down', desc='IPS instance restarted'),
    E('system', 'service', 'error', 'error', 'policy_ips', r'^IPS configure failed', action='configure', status='failed',
      desc='IPS configuration failed', obj='IPS'),
    E('system', 'service', None, 'info', 'policy_ips', r'^IPS instance (?P<object>\d+) (?P<subtype>starting|stopped)',
      action='{subtype}', desc='IPS instance {subtype}'),
    E('system', 'service', 'not_ready', 'warning', 'config',
      r'^firewall policy: IPS instance of policy (?P<object>\d+) not ready \((?P<status>\w+)\)',
      action='inspect', desc='IPS not ready, traffic not inspected'),
    E('system', 'service', 'exit', 'warning', 'squid', r'process \d+ exited with status [1-9]', action='exit',
      status='failed', desc='Proxy process exited', obj='squid'),
    E('system', 'service', 'monit', 'warning', 'monit', r'(?P<msg>\S.*)', action='monitor', desc='Service monitor', obj='monit'),
    E('system', 'service', 'error', 'error', None, r'\[FATAL\] ', status='failed', desc='Service error'),
    E('system', 'service', 'error', 'warning', 'policy_wireguard', r'^tick failed: ', status='failed',
      desc='WireGuard monitor error', obj='WireGuard'),
    # python tracebacks of the fork's services: the last line ("error: SomeError: text") only
    E('debug', 'debug', 'traceback', 'debug', None, r'^error: (?:Traceback| )'),
    E('system', 'service', 'error', 'error', 'policy', r'^error: \S', status='failed', desc='Service error'),
    E('system', 'rollback', 'restored', 'warning', None, r'local-in rollback: change not confirmed in time',
      action='rollback', status='restored', desc='Local-In change rolled back', obj='Local-In'),
    E('system', 'rollback', 'notice', 'notice', None, r'local-in rollback: (?P<msg>.+)', action='rollback',
      desc='Local-In change confirmation', obj='Local-In'),
    E('system', 'rollback', 'revert', 'warning', 'policy_revert', r'^auto-revert', action='rollback', status='restored',
      desc='Policy engine auto-revert', obj='policy engine'),
    E('system', 'rollback', 'notice', 'notice', 'policy_revert', r'^(?:armed|cancelled)', action='rollback',
      desc='Policy engine auto-revert', obj='policy engine'),
    E('system', 'access', 'listen', 'notice', None, r'ospolicy: management listen interfaces', action='edit',
      status='success', desc='Administrative access changed'),
    # virtual servers (HAProxy, generated objects lbvs_<name>): host = "<virtual server>/<real server object>"
    E('system', 'loadbalance', None, UP_NOTICE, 'haproxy',
      r'[Ss]erver lbvs_(?P<object>[A-Za-z0-9_-]+/lbvs_[A-Za-z0-9_-]+) is (?P<subtype>UP|DOWN)',
      action='health-check', status='{subtype}', desc='Real server {subtype}'),
    E('system', 'loadbalance', 'no_server', 'warning', 'haproxy', r'backend lbvs_(?P<object>[A-Za-z0-9_-]+) has no server available',
      action='health-check', status='down', desc='Virtual server without real server'),

    # -- Router: links, gateways, routes, WAN addresses, DHCP
    E('router', 'link', None, UP_NOTICE, 'kernel', r'^(?:<\d+>)?(?:\[\d+\] )?(?P<intf>\S+): link state changed to (?P<subtype>UP|DOWN)',
      action='link', status='{subtype}', desc='Interface link {subtype}'),
    E('router', 'gateway', None, UP_NOTICE, 'dpinger',
      r'^(?:(?P<object>\S+) )?' + A + r': (?P<subtype>Alarm|Clear) latency',
      action='monitor', status='{subtype}', desc='Gateway monitor {subtype}'),
    E('router', 'gateway', 'down', 'warning', None, r'ROUTING: killing states for (?:unreachable|deferred) gateway (?P<object>\S+)',
      action='monitor', status='down', desc='Gateway down, states killed'),
    E('router', 'gateway', None, UP_NOTICE, None, r'MONITOR: (?P<object>\S+) is (?P<subtype>down|up|available|unavailable)',
      action='monitor', status='{subtype}', desc='Gateway {subtype}'),
    E('router', 'route', 'default', 'notice', None, r'ROUTING: (?:setting|removing) (?:inet6? )?default route(?: to)? ' + A,
      action='route', status='success', desc='Default route changed'),
    E('router', 'route', 'unresolved', 'warning', None, r'ROUTING: gateway IP could not be found for (?P<object>\S+)',
      action='route', status='failed', desc='Route gateway not found'),
    E('router', 'route', 'skipped', 'warning', None, r'^policy route (?P<object>\d+): (?P<msg>.+), route skipped',
      action='route', status='skipped', desc='Policy route skipped'),
    E('router', 'wan', 'address', 'notice', None,
      r'rc\.newwanip: IP renewal starting \(new: ' + A + r', old: [^,]*, interface: (?P<intf>[^,]+)',
      action='renew', status='success', desc='Interface address changed'),
    E('router', 'wan', 'dhcp_fail', 'warning', 'dhclient', r'Reason FAIL on (?P<intf>\S+)', action='renew', status='failed',
      desc='DHCP client failed'),
    E('router', 'neighbor', 'arp', 'warning', 'kernel', r"arpresolve: can't allocate llinfo for " + A + r' on (?P<intf>\S+)',
      action='resolve', status='failed', desc='Neighbor resolution failed'),
    E('router', 'dhcp', None, 'info', 'dnsmasq',
      r'(?P<subtype>DHCPACK|DHCPRELEASE|DHCPNAK|DHCPDECLINE|DHCPREPLY)\((?P<intf>[^)]+)\) ' + A +
      r'(?: (?P<mac>\S+))?(?: (?P<host>\S+))?', action='{subtype}', desc='DHCP lease'),
    E('router', 'dhcp', 'lease', 'info', 'kea',
      r'LEASE_ALLOC \[hwtype=\d+ (?P<mac>[0-9a-fA-F:]+)\].*lease ' + A + ' has been allocated',
      action='dhcpack', desc='DHCP lease'),

    # -- SD-WAN (scripts/policy_sdwan/policy_sdwand.py), interface = member device, object = health check / rule
    E('sdwan', 'sdwan', None, UP_NOTICE, 'policy_sdwan',
      r'^health check (?P<object>.+?): member (?P<intf>\S+) .* is now (?P<subtype>alive|dead)',
      action='health-check', status='{subtype}', desc='Health check member {subtype}'),
    E('sdwan', 'sdwan', None, 'notice', 'policy_sdwan',
      r'^health check (?P<object>.+?): member (?P<intf>\S+) .* SLA target \d+ (?P<subtype>met|missed)',
      action='sla', status='{subtype}', desc='SLA target {subtype}'),
    E('sdwan', 'sdwan', None, UP_NOTICE, 'policy_sdwan', r'^member (?P<intf>\S+) .* is now (?P<subtype>alive|dead)',
      action='member', status='{subtype}', desc='Member {subtype}'),
    E('sdwan', 'sdwan', 'member_change', 'notice', 'policy_sdwan', r'^SD-WAN rule (?P<object>.+?): member changed from',
      action='rule', status='changed', desc='SD-WAN rule member changed'),
    E('sdwan', 'sdwan', 'default_route', 'warning', 'policy_sdwan', r'^SD-WAN default route (?P<object>\S+): member changed from',
      action='route', status='changed', desc='SD-WAN default route changed'),
    E('sdwan', 'sdwan', 'sessions_flushed', 'notice', 'policy_sdwan', r'^SD-WAN: member (?P<intf>\S+) .* dead, its sessions',
      action='flush', status='success', desc='Sessions of a dead member ended'),
    E('sdwan', 'sdwan', 'route_error', 'warning', 'policy_sdwan', r'^SD-WAN: default route (?P<object>\S+) via ' + A + ' not set',
      action='route', status='failed', desc='SD-WAN default route not set'),

    # -- VPN: IPsec (charon, dial-up helper), OpenVPN, WireGuard
    E('vpn', 'vpn', 'up', 'notice', 'charon',
      r'IKE_SA (?P<object>[^\s\[]+)\[\d+\] established between \S+\.\.\.' + A + r'\[(?P<peer>[^\]]*)\]',
      action='tunnel-up', status='success', desc='IPsec tunnel up'),
    E('vpn', 'vpn', 'down', 'notice', 'charon', r'deleting IKE_SA (?P<object>[^\s\[]+)\[\d+\] between \S+\.\.\.' + A,
      action='tunnel-down', status='success', desc='IPsec tunnel down'),
    E('vpn', 'vpn', 'failure', 'warning', 'charon', r'<(?P<object>[^|>]+)\|\d+> giving up after \d+ retransmits',
      action='negotiate', status='failed', desc='IPsec peer not responding'),
    E('vpn', 'vpn', 'failure', 'warning', 'charon',
      r'<(?P<object>[^|>]+)\|\d+> .*(?:received AUTHENTICATION_FAILED|authentication of .* failed|config unacceptable|'
      r'NO_PROPOSAL_CHOSEN|TS_UNACCEPTABLE)', action='negotiate', status='failed', desc='IPsec negotiation failed'),
    E('vpn', 'vpn', 'failure', 'warning', 'charon', r'no (?:IKE config|matching peer config) found for \S+?\.\.\.' + A,
      action='negotiate', status='failed', desc='IPsec negotiation failed (no matching tunnel)'),
    E('vpn', 'vpn', 'up', 'notice', 'policy_vpn',
      r'^IPsec dial-up (?P<object>\S+): user (?P<user>\S+) signed in from ' + A,
      action='tunnel-up', status='success', desc='Dial-up user connected'),
    E('vpn', 'vpn', 'down', 'notice', 'policy_vpn', r'^IPsec dial-up (?P<object>\S+): client (?P<user>\S+) disconnected',
      action='tunnel-down', status='success', desc='Dial-up user disconnected'),
    E('vpn', 'vpn', 'down', 'notice', 'policy_vpn',
      r'^IPsec dial-up (?P<object>\S+): user (?P<user>\S+) disconnected from the monitor',
      action='tunnel-down', status='success', desc='Dial-up user disconnected by an administrator'),
    E('vpn', 'vpn', 'failure', 'warning', 'policy_vpn',
      r'^IPsec dial-up (?P<object>\S+): client (?P<user>\S+) \(' + A + r'\) refused',
      action='tunnel-up', status='denied', desc='Dial-up user refused'),
    E('vpn', 'vpn', 'error', 'warning', 'policy_vpn', r'^IPsec dial-up: disconnect of IKE SA (?P<object>\S+) failed',
      action='tunnel-down', status='failed', desc='Dial-up disconnect failed'),
    E('vpn', 'vpn', 'up', 'notice', 'openvpn', OVPN_PEER + r'(?:\[(?P<cn>[^\]]+)\] )?Peer Connection Initiated',
      action='tunnel-up', status='success', desc='OpenVPN client connected'),
    E('vpn', 'vpn', 'up', 'notice', 'openvpn', r'^\[(?P<cn>[^\]]+)\] Peer Connection Initiated with (?:\[AF_INET6?\])?' + A,
      action='tunnel-up', status='success', desc='OpenVPN tunnel up'),
    E('vpn', 'vpn', 'down', 'notice', 'openvpn',
      OVPN_PEER + r'.*(?:client-instance exiting|Inactivity timeout|connection-reset|client-instance restarting)',
      action='tunnel-down', status='success', desc='OpenVPN client disconnected'),
    E('vpn', 'vpn', 'failure', 'warning', 'openvpn', OVPN_PEER + r".*SENT CONTROL \[(?P<cn>[^\]]*)\]: 'AUTH_FAILED'",
      action='tunnel-up', status='failed', desc='OpenVPN client authentication failed'),
    E('vpn', 'vpn', 'instance_up', 'info', 'openvpn_', r'^Initialization Sequence Completed',
      action='start', status='success', desc='OpenVPN instance started'),
    E('vpn', 'vpn', 'instance_down', 'info', 'openvpn_', r'^SIGTERM\[hard,\S*\] received, process exiting',
      action='stop', status='success', desc='OpenVPN instance stopped'),
    E('vpn', 'vpn', 'down', 'warning', 'openvpn_client', r'^(?:Inactivity timeout|SIGUSR1\[soft,(?P<reason>[^\]]+)\] received)',
      action='tunnel-down', status='failed', desc='OpenVPN tunnel restarting'),
    # sign-ins of managed remote access instances (Auth\PolicyUsers, PolicyOvpn\Session): user, client address,
    # instance or reason of the refusal
    E('user', 'auth', 'success', 'info', 'openvpn', r'^OpenVPN: user (?P<user>\S+) signed in to (?P<object>.+?) from ' + A + '$',
      action='authentication', status='success', desc='User authentication successful'),
    E('user', 'auth', 'failure', 'warning', 'openvpn',
      r'^OpenVPN: sign-in of (?P<user>\S+) from ' + A + r'? ?refused, (?P<reason>address blocked for \d+ s)$',
      action='authentication', status='blocked', desc='User authentication refused (source locked out)', obj='OpenVPN'),
    E('user', 'auth', 'failure', 'warning', 'openvpn', r'^OpenVPN: sign-in of (?P<user>\S+) from ' + A + r'? ?refused, (?P<reason>.*)$',
      action='authentication', status='failed', desc='User authentication failed', obj='OpenVPN'),
    E('user', 'auth', 'failure', 'warning', 'openvpn', r'^OpenVPN: sign-in refused, (?P<reason>.*?(?:user (?P<user>[^\s,()]+))?.*)$',
      action='authentication', status='failed', desc='User authentication failed', obj='OpenVPN'),
    E('user', 'login', 'lockout', 'warning', 'openvpn',
      r'^OpenVPN: ' + A + r' blocked for (?P<secs>\d+) s after (?P<count>\d+) failed sign-ins \(last user (?P<user>[^)\s]+)\)',
      action='lockout', status='blocked', desc='Source locked out (failed logins)', obj='OpenVPN'),
    # the stock lines that follow every sign-in above (no client address or reason)
    E('debug', 'debug', 'auth', 'debug', 'openvpn', r"^user '[^']+' (?:authenticated|could not authenticate)"),
    E('vpn', 'vpn', 'error', 'warning', 'openvpn-auth', r'level=ERROR msg="(?P<msg>[^"]+)', status='failed',
      desc='OpenVPN single sign-on error', obj='OpenVPN SSO'),
    E('vpn', 'vpn', 'down', 'notice', 'policy_wireguard', r'^user (?P<user>\S+) on ' + A + r': handshake stale',
      action='tunnel-down', status='stale', desc='WireGuard peer handshake stale'),
    E('vpn', 'vpn', 'up', 'notice', None, r'^wireguard: peer (?P<object>\S+) resumed',
      action='tunnel-up', status='success', desc='WireGuard peer handshake resumed'),
    E('vpn', 'vpn', None, 'info', 'wireguard', r'^wireguard instance (?P<object>\S+) \((?P<intf>wg\d+)\) (?P<subtype>started|stopped)',
      action='{subtype}', status='success', desc='WireGuard instance {subtype}'),

    # -- User: firewall user authentication (all sources), logged-on user detection, lockouts
    E('user', 'auth', 'success', 'info', None, r'^policyuser: firewall user (?P<user>\S+) authenticated \((?P<object>[^)]*)\)',
      action='authentication', status='success', desc='User authentication successful'),
    E('user', 'auth', 'failure', 'warning', None,
      r'^policyuser: firewall user (?P<user>\S+) not authenticated: (?:captive portal (?P<object>[^,]+), )?(?P<reason>.*)$',
      action='authentication', status='failed', desc='User authentication failed'),
    E('user', 'auth', 'success', 'info', None, r'^IPsec XAuth: user (?P<user>\S+) accepted',
      action='authentication', status='success', desc='User authentication successful', obj='IPsec XAuth'),
    E('user', 'auth', 'failure', 'warning', None, r'^IPsec XAuth: sign-in of (?P<user>\S+) refused, (?P<reason>.*)$',
      action='authentication', status='failed', desc='User authentication failed', obj='IPsec XAuth'),
    E('user', 'auth', 'logout', 'info', None,
      r'^policyuser: firewall user (?P<user>\S+) signed out \((?P<object>[^)]*)\)',
      action='logout', status='success', desc='User signed out'),
    E('user', 'auth', 'server_error', 'error', None, r'^policyuser: server (?P<object>.+?): ',
      action='authentication', status='failed', desc='Authentication server error'),
    E('user', 'auth', 'server_error', 'warning', None, r'^(?:LDAP bind error|RadiusError: )',
      action='authentication', status='failed', desc='Authentication server error'),
    E('debug', 'debug', 'auth', 'debug', None, r'^LDAP containers search'),
    # login lockout (stock scripts/syslog/lockout_handler, unlocks / expiry by scripts/policy/lockout.py)
    E('user', 'login', 'lockout', 'warning', 'lockout', r'^lockout ' + A + r' \[using table',
      action='lockout', status='blocked', desc='Source locked out (failed logins)'),
    E('user', 'login', 'lockout_skipped', 'notice', 'lockout', r'^not locking out ' + A + r' \[using table',
      action='lockout', status='exempt', desc='Lockout skipped (never lock out list)'),
    E('user', 'login', 'unlock', 'notice', 'lockout', r'^unlock ' + A + r' \[using table \S+\] \S+(?: by (?P<user>[^\s(]+))?',
      action='unlock', status='success', desc='Locked out source released'),
    # logged-on user detection / single sign-on (scripts/policy_user): logons mapped to addresses, domain controllers
    E('user', 'logon', 'logon', 'info', 'policy_user', r'^(?:user|sso) logon (?:[^\\\s]+\\)?(?P<user>\S+) from ' + A + r'(?![0-9a-fA-F:.]| not mapped)',
      action='logon', status='mapped', desc='Logged-on user detected'),
    E('user', 'logon', 'multi_user', 'info', 'policy_user', r'^user logon (?P<user>\S+) on multi-user host ' + A,
      action='logon', status='not mapped', desc='Logon on a multi-user host'),
    E('user', 'logon', 'logoff', 'info', 'policy_user', r'^user logoff (?P<user>\S+) from ' + A,
      action='logoff', status='expired', desc='Logged-on user mapping removed'),
    E('user', 'logon', 'logoff', 'info', 'policy_user', r'^member server (?P<object>\S+): nobody signed in, \d+ mappings removed',
      action='logoff', status='expired', desc='Logged-on user mappings removed'),
    E('user', 'logon', None, UP_NOTICE, 'policy_user',
      r'^domain controller (?P<object>\S+) \(.+?\) is now (?P<subtype>connected|unreachable)',
      action='monitor', status='{subtype}', desc='Domain controller {subtype}'),
    E('user', 'logon', 'vpn_mapping', 'info', 'policy_wireguard', r'^user (?P<user>\S+) mapped to ' + A + r' \(peer (?P<object>[^,)]+)',
      action='logon', status='mapped', desc='VPN user mapped'),

    # -- HA: CARP state changes (kernel), pfsync
    E('ha', 'carp', None, 'warning', 'kernel',
      r'carp: (?:VHID )?(?P<object>\d+@(?P<intf>[^:\s]+)):? \w+ -> (?P<subtype>MASTER|BACKUP|INIT)',
      action='state', status='{subtype}', desc='CARP state changed to {subtype}'),
    E('ha', 'pfsync', 'state', 'warning', 'kernel', r'pfsync.*(?:bulk update|failed)', action='sync', desc='State synchronization'),
]
# lines of these programs that match no pattern above are dropped (high volume, no event value)
QUIET_PROGRAMS = ('charon', 'openvpn', 'dnsmasq', 'kea', 'haproxy', 'kernel', 'wireguard', 'dpinger', 'squid')
AUDIT_LOG = '/var/log/audit/latest.log'


class _Groups(dict):
    def __missing__(self, key):
        return ''


def _fill(text, groups):
    return text.format_map(groups) if '{' in text else text


class OpenVpnNames:
    """ OpenVPN syslog program openvpn_server<vpnid> / openvpn_client<vpnid> => instance description """
    CONFIG = '/conf/config.xml'

    def __init__(self):
        self.mtime = None
        self.names = {}

    def get(self, program):
        match = re.match(r'^openvpn_(?:server|client)(\d+)$', program)
        if not match:
            return ''
        try:
            mtime = os.stat(self.CONFIG).st_mtime
            if mtime != self.mtime:
                self.mtime = mtime
                self.names = {}
                root = ET.parse(self.CONFIG).getroot()
                for node in root.findall('OPNsense/OpenVPN/Instances/Instance') + \
                        root.findall('openvpn/openvpn-server') + root.findall('openvpn/openvpn-client'):
                    if node.findtext('vpnid'):
                        self.names[node.findtext('vpnid')] = node.findtext('description') or ''
        except (OSError, ET.ParseError):
            pass
        return self.names.get(match.group(1)) or program


OVPN_NAMES = OpenVpnNames()


def classify(path, program, message):
    """ :return: event dict or None when the line is not of interest.
        Keys: type, category, subtype, severity, action, status, object, logdesc, reason, user, ip, interface, mac,
        host
    """
    if SYSLOG_REPEAT_RE.match(message):
        # repetition notices of syslog-ng are counted on the repeated record by the collector
        return None
    for pat in PATTERNS:
        if pat['prefix'] is not None and not program.startswith(pat['prefix']):
            continue
        match = pat['regex'].search(message)
        if not match:
            continue
        groups = _Groups((k, v) for k, v in match.groupdict().items() if v is not None)
        subtype = (pat['subtype'] or groups.get('subtype') or '').lower()
        groups['subtype'] = subtype.replace('_', ' ')
        obj = groups.get('object') or _fill(pat['obj'], groups)
        if program.startswith('openvpn_') and not obj:
            obj = OVPN_NAMES.get(program)
        user = groups.get('user') or groups.get('cn') or ''
        return {
            'type': pat['type'], 'category': pat['category'], 'subtype': subtype,
            'severity': pat['level'].get(subtype, pat['level']['']) if isinstance(pat['level'], dict) else pat['level'],
            'action': _fill(pat['action'], groups).lower(), 'status': (groups.get('status') or
                                                                     _fill(pat['status'], groups)).lower(),
            'object': obj[:256], 'logdesc': _fill(pat['desc'], groups), 'reason': (groups.get('reason') or '')[:512],
            'user': '' if user in ('UNDEF',) else user,
            'ip': common.norm_ip(groups.get('ip') or ''), 'interface': groups.get('intf') or '',
            'mac': groups.get('mac') or '', 'host': groups.get('host') or '',
        }
    if path == AUDIT_LOG and not program.startswith(QUIET_PROGRAMS):
        # anything else the audit log records stays visible
        return {'type': 'system', 'category': 'system', 'subtype': 'audit', 'severity': 'info', 'action': '',
                'status': '', 'object': program, 'logdesc': 'Audit', 'reason': '', 'user': '', 'ip': None, 'interface': '',
                'mac': '', 'host': ''}
    return None


# -- repeated messages: one record with a counter instead of a row per repetition
REPEAT_GAP = 600        # a repetition within this many seconds of the previous one is collapsed
REPEAT_SPAN = 3600      # a record collapses repetitions for at most this long, then a new record starts
SYSLOG_REPEAT_RE = re.compile(r"^Last message '(?P<head>.*)' repeated (?P<count>\d+) times?")
_VOLATILE_RE = re.compile(r'(?: port \d+|\bpid \d+|\[\d{4}-\d\d-\d\d[ T][\d:.]+\]|\(duration \d+ s\)|'
                          r'config-\d+\.\d+\.xml|sequenceId="\d+")')


def repeat_key(event, program, message):
    """ messages equal apart from ports, pids and embedded time stamps collapse into one record """
    return (event['type'], event['category'], event['subtype'], re.sub(r'\[\d+\]$', '', program),
            _VOLATILE_RE.sub('', message))


def syslog_repeat(message):
    """ syslog-ng "Last message 'xyz' repeated N times, suppressed by syslog-ng" => (head, count) or None """
    match = SYSLOG_REPEAT_RE.match(message)
    return (match.group('head'), int(match.group('count'))) if match else None


def legacy_type(category, subtype):
    """ type of a record stored before the event types """
    if category == 'login' and subtype in LOGIN_USER_SUBTYPES:
        return 'user'
    return CATEGORY_TYPES.get(category, 'system')
