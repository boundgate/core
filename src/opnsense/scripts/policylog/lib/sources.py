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
    log sources: following (rotating) log files and parsing their lines
"""
import os
import re
from . import common, events

FILTER_LOG = '/var/log/filter/latest.log'
RESOLVER_LOG = '/var/log/resolver/latest.log'
EVE_LOG = '/var/log/suricata/eve.json'
# inspection instances of the IPS module (PolicyIps), one directory per divert port: i<port>/eve.json
IPS_LOG_DIR = '/var/log/policy_ips'
# inspection proxy (PolicyProxy), logformat "ospx" (see OPNsense\PolicyProxy\ProxyConfig::squidConf())
PROXY_LOG = '/var/log/ospolicy_proxy/access.log'
# inspection hop of the proxy (IPS on decrypted traffic): hop connection => client connection, json lines
IPSHOP_LOG = '/var/log/ospolicy_proxy/ipshop.log'
# File Filter of the proxy-based inspection (scripts/policy_proxy/filefilter.py, json lines)
FILEFILTER_LOG = '/var/log/ospolicy_proxy/filefilter.log'
# login portal of the web filter (scripts/policy_proxy/portal.py, json lines): overrides of blocked categories
PORTAL_LOG = '/var/log/ospolicy_proxy/portal.log'
# Scan protection (scripts/policy/scanwatch.py, json lines): sources blocked as scanners
SCAN_LOG = '/var/log/ospolicy_scan/blocks.json'
EVENT_LOGS = [
    '/var/log/audit/latest.log',
    '/var/log/system/latest.log',
    '/var/log/openvpn/latest.log',
    '/var/log/ipsec/latest.log',
    '/var/log/dnsmasq/latest.log',
    '/var/log/kea/latest.log',
    # load balancer of the virtual servers (os-haproxy, module PolicyLb): real server state changes
    '/var/log/haproxy/latest.log',
    # WireGuard instances and the fork's WireGuard monitor (handshake stale, user mappings)
    '/var/log/wireguard/latest.log',
    # gateway monitoring (dpinger alarms), only present when gateway monitoring runs
    '/var/log/gateways/latest.log',
]
AUDIT_LOG = EVENT_LOGS[0]


class FileFollower:
    """ tail -F like reader: survives rotation (inode change) and truncation, resumes from a saved offset """
    def __init__(self, path, offsets, new=False):
        """ new: the file appeared while the collector runs (e.g. the log of an inspection instance started later):
            without a saved offset it is read from its start, not from its end """
        self.path = path
        self.offsets = offsets
        self.new = new
        self.handle = None
        self.inode = None
        self.partial = b''

    def _open(self):
        try:
            stat = os.stat(self.path)
            self.handle = open(self.path, 'rb')
        except OSError:
            self.handle = None
            return
        saved = self.offsets.get(self.path)
        if self.inode is not None:
            # rotated while running, the new file is read from its start
            position = 0
        elif saved and saved[0] == stat.st_ino and saved[1] <= stat.st_size:
            position = saved[1]
        elif self.new:
            position = 0
        else:
            position = stat.st_size
        self.inode = stat.st_ino
        self.handle.seek(position)

    def lines(self, limit=20000):
        """ :return: list of complete new lines (str) """
        if self.handle is None:
            self._open()
            if self.handle is None:
                return []
        result = []
        while len(result) < limit:
            chunk = self.handle.readline()
            if not chunk:
                break
            if not chunk.endswith(b'\n'):
                self.partial += chunk
                continue
            result.append((self.partial + chunk).decode('utf-8', errors='replace').rstrip('\n'))
            self.partial = b''
        if not result:
            try:
                stat = os.stat(self.path)
            except OSError:
                return result
            if stat.st_ino != self.inode or stat.st_size < self.handle.tell():
                self.handle.close()
                self.handle = None
                self.partial = b''
                self._open()
        self.offsets[self.path] = [self.inode, self.handle.tell() if self.handle else 0]
        return result


# filterlog record layout, see https://github.com/opnsense/ports/blob/master/opnsense/filterlog/files/description.txt
FIELDS_GENERAL = 'rulenr,subrulenr,anchorname,rid,interface,reason,action,dir,ipversion'.split(',')
FIELDS_IPV4 = 'tos,ecn,ttl,id,offset,ipflags,protonum,protoname,length,src,dst'.split(',')
FIELDS_IPV6 = 'class,flow,hoplimit,protoname,protonum,length,src,dst'.split(',')
FIELDS_PORTS = 'srcport,dstport,datalen'.split(',')
HEX_CHARS = set('0123456789abcdef-')


def parse_filterlog(message):
    """ :param message: filterlog message (the CSV part)
        :return: dict with the filterlog fields plus "label" (pf rule label), None when not a filter record
    """
    parts = message.strip().split(',')
    if len(parts) < len(FIELDS_GENERAL):
        return None
    record = dict(zip(FIELDS_GENERAL, parts))
    rest = parts[len(FIELDS_GENERAL):]
    layout = FIELDS_IPV4 if record['ipversion'] == '4' else FIELDS_IPV6 if record['ipversion'] == '6' else None
    if layout is None or len(rest) < len(layout):
        return None
    record.update(zip(layout, rest))
    rest = rest[len(layout):]
    if record['protonum'] in ('6', '17') and len(rest) >= 2:
        record.update(zip(FIELDS_PORTS, rest))
        if record['protonum'] == '6' and len(rest) >= 4:
            # TCP: datalen is followed by the flags (S, SA, PA, SEC, ...), see the implicit deny explanation
            record['tcpflags'] = rest[3]
    # the rule label is reported as rule id, older formats append it as last field
    record['label'] = record['rid'] if record['rid'] not in ('', '0') else ''
    if not record['label'] and len(parts[-1]) >= 32 and set(parts[-1].lower()).issubset(HEX_CHARS):
        record['label'] = parts[-1]
    return record


RESOLVER_QUERY_RE = re.compile(r'info: ([0-9a-fA-F:.]+) (\S+?)\.? (\S+) IN\s*$')


def parse_resolver_query(message):
    """ Unbound query log line ("log-queries") => (client, qname, qtype) or None """
    match = RESOLVER_QUERY_RE.search(message)
    return match.groups() if match else None


# event patterns and types: lib/events.py


def classify_event(path, program, message):
    """ :return: event dict (see events.classify) or None when not of interest """
    return events.classify(path, program, message)
