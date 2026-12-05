"""
Offline checks of the Log & Report > Events classifier (scripts/policylog/lib/events.py): sign-ins of OpenVPN remote
access users, IPsec XAuth and captive portal refusals with their reason, lockouts.
run: python3 boundgate/tests/events_test.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for _src in (os.path.join(HERE, '..', '..', 'src'), os.path.join(HERE, '..', '..', 'core', 'src')):
    if os.path.isdir(_src):
        sys.path.insert(0, os.path.join(_src, 'opnsense', 'scripts', 'policylog'))
        break
from lib import events  # noqa: E402


def ev(program, message):
    return events.classify(None, program, message)


# OpenVPN sign-in accepted: user, instance, client address
e = ev('openvpn', 'OpenVPN: user carol signed in to SSL-Users from 203.0.113.98')
assert (e['type'], e['category'], e['subtype'], e['status']) == ('user', 'auth', 'success', 'success'), e
assert (e['user'], e['object'], e['ip'], e['reason']) == ('carol', 'SSL-Users', '203.0.113.98', ''), e

# refused by the user group check: reason kept
e = ev('openvpn', 'OpenVPN: sign-in of bob from 203.0.113.90 refused, user bob is not in user group Staff (groups: none)')
assert (e['type'], e['category'], e['subtype'], e['status'], e['severity']) == ('user', 'auth', 'failure', 'failed', 'warning'), e
assert (e['user'], e['ip'], e['object']) == ('bob', '203.0.113.90', 'OpenVPN'), e
assert e['reason'] == 'user bob is not in user group Staff (groups: none)', e

# refused by the policies / client overrides (authorisation)
e = ev('openvpn', 'OpenVPN: sign-in of alice from 2001:db8::5 refused, no enabled firewall policy from interface '
       'opt5 (SSL-Users) admits user alice (groups: Staff)')
assert e['user'] == 'alice' and e['ip'] == '2001:db8::5' and e['reason'].startswith('no enabled firewall policy'), e
e = ev('openvpn', 'OpenVPN: sign-in of guest1 from 203.0.113.9 refused, user guest1 blocked by a client override (group Guests)')
assert e['status'] == 'failed' and e['reason'] == 'user guest1 blocked by a client override (group Guests)', e

# older line without user / address: the user is taken from the reason
e = ev('openvpn', 'OpenVPN: sign-in refused, user guest1 blocked by a client override (group Guests)')
assert e['subtype'] == 'failure' and e['user'] == 'guest1' and e['reason'].startswith('user guest1 blocked'), e

# refused while the source address is locked out
e = ev('openvpn', 'OpenVPN: sign-in of carol from 203.0.113.98 refused, address blocked for 55 s')
assert (e['subtype'], e['status'], e['reason'], e['user']) == ('failure', 'blocked', 'address blocked for 55 s', 'carol'), e

# no client address known
e = ev('openvpn', 'OpenVPN: sign-in of carol from  refused, wrong password')
assert e['user'] == 'carol' and not e['ip'] and e['reason'] == 'wrong password', e

# lockout after repeated failures: a user / login lockout event
e = ev('openvpn', 'OpenVPN: 203.0.113.98 blocked for 60 s after 3 failed sign-ins (last user carol)')
assert (e['type'], e['category'], e['subtype'], e['status']) == ('user', 'login', 'lockout', 'blocked'), e
assert (e['user'], e['ip']) == ('carol', '203.0.113.98'), e

# the stock lines that follow are debug only (no double counting)
for msg in ("user 'carol' authenticated using 'Firewall Users' CSO [USER]:/var/etc/openvpn-csc/1/carol",
            "user 'carol' could not authenticate."):
    assert ev('openvpn', msg)['type'] == 'debug', msg

# the OpenVPN daemon's own lines are not taken for sign-ins
e = ev('openvpn_server1', 'udp6:203.0.113.98:51849 TLS: Username/Password authentication deferred for username \'carol\' [CN SET]')
assert e is None or e['category'] != 'auth', e

# captive portal and IPsec XAuth refusals carry the reason
e = ev('php', 'policyuser: firewall user dave not authenticated: captive portal Guest, wrong password')
assert (e['subtype'], e['user'], e['object'], e['reason']) == ('failure', 'dave', 'Guest', 'wrong password'), e
e = ev('php', 'IPsec XAuth: sign-in of erin refused, not in user group Staff')
assert (e['subtype'], e['user'], e['object'], e['reason']) == ('failure', 'erin', 'IPsec XAuth', 'not in user group Staff'), e
e = ev('php', 'IPsec XAuth: user erin accepted (Staff)')
assert (e['subtype'], e['user']) == ('success', 'erin'), e

# every other event has an empty reason
e = ev('sshd', 'Accepted publickey for root from 192.0.2.10 port 50000 ssh2')
assert e['reason'] == '', e

# factory reset (System > Configuration > Restore): a system event with the mode, administrator and address
e = ev('audit', 'factory reset (keep network access) started by root from 192.0.2.10')
assert (e['type'], e['category'], e['subtype'], e['severity']) == ('system', 'config', 'factory_reset', 'warning'), e
assert (e['object'], e['user'], e['ip'], e['action']) == ('keep network access', 'root', '192.0.2.10', 'factory-reset'), e
e = ev('audit', 'factory reset (reset everything) started by admin2 from 2001:db8::5')
assert (e['object'], e['user'], e['ip']) == ('reset everything', 'admin2', '2001:db8::5'), e

print('events_test: ok')
