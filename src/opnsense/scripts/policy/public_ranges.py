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

    Predefined address object Public_IPv4_Ranges (see library OPNsense/Policy/PredefinedAddresses.php): every
    IPv4 prefix outside the bogon list and the special-purpose ranges, loaded into the pf table of the alias.

    The table holds plain prefixes (the complement, about 1-2 entries per bogon), no negated "!" entries, so it
    composes like any other table: as member of address groups (the alias updater unions member tables), negated
    in policies, with "pfctl -T test" lookups.

    Excluded: /usr/local/etc/bogons (System: Firmware & Updates, refreshed by the stock bogons cron; the
    OPNsense set leaves out the private ranges, which "Block private networks" covers) plus the IPv4
    special-purpose ranges that are not globally reachable (RFC 6890 and successors: 0/8, RFC 1918, CGNAT,
    loopback, link-local, documentation, benchmarking, multicast, reserved, broadcast), so the object stays
    correct when the bogon list is missing or incomplete.

      public_ranges.py update    regenerate and load (always)
      public_ranges.py ensure    regenerate / load only when the bogon list is newer or the table is empty
      public_ranges.py test IP   print whether the address is in the generated list (no pf)
    Loading is skipped unless the predefined object exists in the configuration (or --force); --no-groups skips
    refreshing the address groups that contain the object (the filter reload refreshes all aliases anyway).
"""

import ipaddress
import os
import subprocess
import sys
import syslog
import xml.etree.ElementTree as ET

TABLE = 'Public_IPv4_Ranges'
BOGONS = '/usr/local/etc/bogons'
CONFIG = '/conf/config.xml'
TARGET = '/var/db/ospolicy/public_ipv4_ranges.txt'
UPDATE_TABLES = '/usr/local/opnsense/scripts/filter/update_tables.py'

SPECIAL = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4', '255.255.255.255/32',
]


def excluded():
    """ :return: list of excluded IPv4 networks (bogons + special purpose), collapsed """
    nets = [ipaddress.ip_network(n) for n in SPECIAL]
    count = 0
    if os.path.isfile(BOGONS):
        with open(BOGONS) as handle:
            for line in handle:
                line = line.split('#')[0].strip()
                if not line:
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if net.version == 4:
                    nets.append(net)
                    count += 1
    else:
        syslog.syslog(syslog.LOG_WARNING, '%s: %s missing, only the special-purpose ranges are excluded' % (TABLE, BOGONS))
    return list(ipaddress.collapse_addresses(nets)), count


def complement(nets):
    """ :return: prefixes covering 0.0.0.0/0 minus the given (collapsed, sorted) networks """
    result = []
    cursor = 0
    for net in sorted(nets):
        first, last = int(net.network_address), int(net.broadcast_address)
        if first > cursor:
            result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(first - 1)))
        cursor = max(cursor, last + 1)
    if cursor <= 0xffffffff:
        result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(0xffffffff)))
    return result


def generate():
    nets, bogons = excluded()
    prefixes = complement(nets)
    os.makedirs(os.path.dirname(TARGET), exist_ok=True)
    tmp = TARGET + '.tmp'
    with open(tmp, 'w') as handle:
        handle.write('\n'.join(str(p) for p in prefixes) + '\n')
    os.replace(tmp, TARGET)
    return len(prefixes), bogons


def alias_configured():
    """ :return: the predefined object exists: external alias of this name, flagged predefined in AddressMeta """
    try:
        root = ET.parse(CONFIG).getroot()
    except (ET.ParseError, OSError):
        return False
    uuids = [a.get('uuid') for a in root.iterfind('./OPNsense/Firewall/Alias/aliases/alias')
             if (a.findtext('name') or '') == TABLE and (a.findtext('type') or '') == 'external']
    for entry in root.iterfind('./OPNsense/Policy/AddressMeta/addresses/address'):
        if entry.findtext('alias') in uuids and (entry.findtext('predefined') or '') == '1':
            return True
    return False


def table_count():
    out = subprocess.run(['/sbin/pfctl', '-t', TABLE, '-T', 'show'], capture_output=True, text=True).stdout
    return len([x for x in out.split('\n') if x.strip()])


def load(groups=True):
    out = subprocess.run(['/sbin/pfctl', '-t', TABLE, '-T', 'replace', '-f', TARGET], capture_output=True, text=True)
    message = (out.stderr or out.stdout).strip().replace('\n', ' ')
    if out.returncode != 0:
        syslog.syslog(syslog.LOG_ERR, '%s: loading the table failed: %s' % (TABLE, message))
        return False
    # address groups containing the object hold a copy of its entries (stock alias updater)
    if groups:
        subprocess.run([UPDATE_TABLES, '--output', 'text', '--aliases', TABLE], capture_output=True)
    return True


def main(argv):
    syslog.openlog('ospolicy', facility=syslog.LOG_LOCAL4)
    command = argv[1] if len(argv) > 1 else 'ensure'
    force = '--force' in argv
    if command == 'test':
        ip = ipaddress.ip_address(argv[2])
        nets, _ = excluded()
        print('public' if not any(ip in n for n in nets) else 'not public')
        return 0
    if command not in ('update', 'ensure'):
        print('usage: public_ranges.py update|ensure [--force] | test IP', file=sys.stderr)
        return 2
    if not force and not alias_configured():
        print('%s is not configured, nothing loaded' % TABLE)
        return 0
    stale = not os.path.isfile(TARGET) or (
        os.path.isfile(BOGONS) and os.path.getmtime(BOGONS) > os.path.getmtime(TARGET)
    )
    if command == 'ensure' and not stale and table_count() > 0:
        return 0
    if command == 'update' or stale:
        prefixes, bogons = generate()
        syslog.syslog(syslog.LOG_NOTICE, '%s: %d prefixes generated (%d IPv4 bogons excluded)' % (TABLE, prefixes, bogons))
    ok = load('--no-groups' not in argv)
    print('%s loaded (%d entries)' % (TABLE, table_count()) if ok else '%s: loading failed' % TABLE)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
