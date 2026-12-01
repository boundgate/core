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
    pf state table snapshots (pfctl -ss -v), used next to the flow export:
      - the original (pre NAT) source of a session the filter log recorded after translation (outbound nat-to
        on the policy rule logs the translated source), while the session is still open
      - the counters of states that are not exported (rules without the pflow state option, e.g. the stock
        rules of local traffic) and sessions whose end record never matched, to close them when the state is gone
"""
import re
import subprocess
from . import common

# "all tcp 203.0.113.2:62748 (192.0.2.178:56209) -> 198.51.100.206:443       ESTABLISHED:ESTABLISHED"
STATE_LINE = re.compile(r'^\S+ (\S+) (\S+)(?: \((\S+)\))? (->|<-) (\S+)(?: \((\S+)\))?\s+\S+')
# "   age 00:02:56, expires in 00:00:14, 634:1110 pkts, 44773:1304767 bytes, ..."
COUNTERS = re.compile(r'^\s+age (\S+), expires in \S+, (\d+):(\d+) pkts, (\d+):(\d+) bytes')


def split_host(value):
    """ "1.2.3.4:80" / "2001:db8::1[80]" / "1.2.3.4" => (address, port) """
    if value.endswith(']') and '[' in value:
        host, port = value[:-1].split('[', 1)
    elif value.count(':') == 1:
        host, port = value.split(':')
    else:
        host, port = value, '0'
    return host, int(port) if port.isdigit() else 0


def parse_age(value):
    """ pfctl ages: "00:02:56" or "3d04h" (more than a day) => seconds """
    if ':' in value:
        total = 0
        for part in value.split(':'):
            total = total * 60 + (int(part) if part.isdigit() else 0)
        return total
    match = re.match(r'^(\d+)d(\d+)h$', value)
    return int(match.group(1)) * 86400 + int(match.group(2)) * 3600 if match else 0


class StateInfo:
    __slots__ = ('age', 'pkts_out', 'pkts_in', 'bytes_out', 'bytes_in', 'stack', 'wire')

    def __init__(self, stack, wire):
        self.stack = stack      # (src, sport, dst, dport) on the host side of the firewall (pf key "stack")
        self.wire = wire        # (src, sport, dst, dport) on the interface the state belongs to (pf key "wire")
        self.age = 0
        self.pkts_out = self.pkts_in = self.bytes_out = self.bytes_in = 0


def snapshot(timeout=30):
    """ :return: dict flow key (both tuples of a translated state, initiator => responder) => StateInfo,
                 None when pfctl failed (callers must not conclude states are gone then)
    """
    try:
        proc = subprocess.run(['/sbin/pfctl', '-ss', '-v'], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    states = {}
    current = None
    for line in proc.stdout.splitlines():
        if not line.startswith(' '):
            current = None
            match = STATE_LINE.match(line)
            if match is None:
                continue
            proto_name, first, first_alt, arrow, second, second_alt = match.groups()
            proto = common.proto_number(proto_name)
            # out states print "wire src (stack src) -> wire dst (stack dst)",
            # in states "stack dst (wire dst) <- stack src (wire src)", the part in braces only when translated
            if arrow == '->':
                wire = split_host(first) + split_host(second)
                stack = split_host(first_alt or first) + split_host(second_alt or second)
            else:
                stack = split_host(second) + split_host(first)
                wire = split_host(second_alt or second) + split_host(first_alt or first)
            current = StateInfo(stack, wire)
            for src, sport, dst, dport in {stack, wire}:
                states[common.flow_key(proto, src, sport, dst, dport)] = current
        elif current is not None:
            match = COUNTERS.match(line)
            if match:
                current.age = parse_age(match.group(1))
                current.pkts_out, current.pkts_in = int(match.group(2)), int(match.group(3))
                current.bytes_out, current.bytes_in = int(match.group(4)), int(match.group(5))
                current = None
    return states
