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
    Minimal IPFIX (RFC 7011) decoder for the records pflow(4) exports when a pf state is removed:
    one flow record per direction (templates 256 IPv4 / 257 IPv6) and NAT44 session events (template 258).
    Templates are learned from the stream, so field order or additions in pflow do not matter.
"""
import ipaddress
import struct

# information elements used by pflow, others are skipped
ELEMENTS = {
    1: ('bytes', 'int'),
    2: ('packets', 'int'),
    4: ('proto', 'int'),
    7: ('sport', 'int'),
    8: ('src', 'ip'),
    10: ('in_ifindex', 'int'),
    11: ('dport', 'int'),
    12: ('dst', 'ip'),
    14: ('out_ifindex', 'int'),
    27: ('src', 'ip'),
    28: ('dst', 'ip'),
    152: ('start_ms', 'int'),
    153: ('end_ms', 'int'),
    225: ('nat_src', 'ip'),
    226: ('nat_dst', 'ip'),
    227: ('nat_sport', 'int'),
    228: ('nat_dport', 'int'),
    230: ('nat_event', 'int'),
    323: ('time_ms', 'int'),
}


class IpfixDecoder:
    def __init__(self):
        # (exporter, observation domain, template id) => [(element id or None, length)]
        self.templates = {}

    def decode(self, packet, exporter):
        """ :param packet: datagram
            :param exporter: sender address, templates are scoped per exporter
            :return: list of dicts, keys from ELEMENTS
        """
        if len(packet) < 16:
            return []
        version, length, _export_time, _sequence, domain = struct.unpack('!HHIII', packet[:16])
        if version != 10:
            return []
        records = []
        pos = 16
        end = min(length, len(packet))
        while pos + 4 <= end:
            set_id, set_length = struct.unpack('!HH', packet[pos:pos + 4])
            if set_length < 4:
                break
            body = packet[pos + 4:pos + set_length]
            pos += set_length
            if set_id == 2:
                self._learn_templates(body, (exporter, domain))
            elif set_id >= 256:
                fields = self.templates.get((exporter, domain, set_id))
                if fields:
                    records.extend(self._decode_records(body, fields))
        return records

    def _learn_templates(self, body, scope):
        pos = 0
        while pos + 4 <= len(body):
            template_id, count = struct.unpack('!HH', body[pos:pos + 4])
            pos += 4
            fields = []
            for _ in range(count):
                if pos + 4 > len(body):
                    return
                element, length = struct.unpack('!HH', body[pos:pos + 4])
                pos += 4
                if element & 0x8000:
                    # enterprise specific element, skip its enterprise number and ignore the value
                    pos += 4
                    element = None
                fields.append((element, length))
            if fields:
                self.templates[scope + (template_id,)] = fields

    @staticmethod
    def _decode_records(body, fields):
        records = []
        pos = 0
        while pos < len(body):
            record_start = pos
            record = {}
            for element, length in fields:
                if length == 65535:
                    # variable length encoding
                    if pos >= len(body):
                        return records
                    length = body[pos]
                    pos += 1
                    if length == 255:
                        if pos + 2 > len(body):
                            return records
                        length = struct.unpack('!H', body[pos:pos + 2])[0]
                        pos += 2
                if pos + length > len(body):
                    # set padding or a truncated record
                    return records
                value = body[pos:pos + length]
                pos += length
                if element in ELEMENTS:
                    name, kind = ELEMENTS[element]
                    if kind == 'ip' and length in (4, 16):
                        record[name] = str(ipaddress.ip_address(value))
                    elif kind == 'int':
                        record[name] = int.from_bytes(value, 'big')
            if pos == record_start:
                # a template of zero length fields, nothing to decode
                break
            records.append(record)
        return records
