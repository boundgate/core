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
    SD-WAN probes: one measurement per call, sent from the member's own address.

    Every socket is bound to the member address and uses the member's own routing table (FIB, SO_SETFIB): only the
    member's connected network and a default route via the member gateway (maintained by policy_sdwand), so a probe
    never depends on the main routing table or its default route.
    Each function returns (rtt in ms or None, error text or '').
"""

import os
import random
import socket
import ssl
import struct
import time

ICMP_ECHO = 8
ICMP_ECHOREPLY = 0
ICMP6_ECHO = 128
ICMP6_ECHOREPLY = 129


def _checksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return ~total & 0xffff


SO_SETFIB = 0x1014


def _bind(sock, family, source, fib=0):
    if fib:
        sock.setsockopt(socket.SOL_SOCKET, SO_SETFIB, fib)
    sock.bind((source, 0) if family == socket.AF_INET else (source, 0, 0, 0))


class Pinger:
    """ ICMP / ICMPv6 echo from one source address, the socket is kept between probes """
    def __init__(self, family, source, fib=0):
        self.family = family
        self.source = source
        self.fib = fib
        self.ident = random.randint(1, 0xffff)
        self.seq = 0
        proto = socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6
        self.sock = socket.socket(family, socket.SOCK_RAW, proto)
        _bind(self.sock, family, source, fib)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def probe(self, target, timeout):
        self.seq = (self.seq + 1) & 0xffff
        payload = struct.pack('!d', time.monotonic()) + b'policy_sdwan probe'
        if self.family == socket.AF_INET:
            header = struct.pack('!BBHHH', ICMP_ECHO, 0, 0, self.ident, self.seq)
            packet = struct.pack('!BBHHH', ICMP_ECHO, 0, _checksum(header + payload), self.ident, self.seq) + payload
            dest = (target, 0)
        else:
            # the kernel computes the ICMPv6 checksum of raw ICMPv6 sockets
            packet = struct.pack('!BBHHH', ICMP6_ECHO, 0, 0, self.ident, self.seq) + payload
            dest = (target, 0, 0, 0)
        start = time.monotonic()
        deadline = start + timeout
        try:
            self.sock.sendto(packet, dest)
        except OSError as exc:
            return None, 'send: %s' % exc.strerror
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None, 'timeout'
            self.sock.settimeout(left)
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                return None, 'timeout'
            except OSError as exc:
                return None, 'receive: %s' % exc.strerror
            if self.family == socket.AF_INET:
                ihl = (data[0] & 0x0f) * 4
                icmp = data[ihl:ihl + 8]
                want = ICMP_ECHOREPLY
            else:
                icmp = data[:8]
                want = ICMP6_ECHOREPLY
            if len(icmp) < 8:
                continue
            kind, _code, _sum, ident, seq = struct.unpack('!BBHHH', icmp)
            if kind == want and ident == self.ident and seq == self.seq and \
                    socket.inet_pton(self.family, addr[0].split('%')[0]) == socket.inet_pton(self.family, target):
                return (time.monotonic() - start) * 1000.0, ''


def _connect(family, source, target, port, timeout, fib=0):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    _bind(sock, family, source, fib)
    sock.connect((target, port) if family == socket.AF_INET else (target, port, 0, 0))
    return sock


def tcp_connect(family, source, target, port, timeout, fib=0):
    start = time.monotonic()
    try:
        sock = _connect(family, source, target, port, timeout, fib)
    except socket.timeout:
        return None, 'timeout'
    except OSError as exc:
        return None, 'connect: %s' % (exc.strerror or exc)
    rtt = (time.monotonic() - start) * 1000.0
    try:
        sock.close()
    except OSError:
        pass
    return rtt, ''


def http(family, source, target, port, timeout, host, path='/', match='', tls=False, fib=0):
    """ GET request, RTT = request sent until the first response byte (connection setup not counted) """
    deadline = time.monotonic() + timeout
    sock = None
    try:
        sock = _connect(family, source, target, port, timeout, fib)
        if tls:
            ctx = ssl.create_default_context()
            # availability is measured, not the certificate of the server
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sni = host.strip('[]')
            sock = ctx.wrap_socket(sock, server_hostname=None if _is_ip(sni) else sni)
        request = ('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: policy_sdwan health check\r\n'
                   'Accept: */*\r\nConnection: close\r\n\r\n' % (path or '/', host)).encode()
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        start = time.monotonic()
        sock.sendall(request)
        data = sock.recv(4096)
        rtt = (time.monotonic() - start) * 1000.0
        if not data.startswith(b'HTTP/'):
            return None, 'no HTTP response'
        try:
            status = int(data.split(b' ', 2)[1])
        except (IndexError, ValueError):
            return None, 'malformed HTTP response'
        if status >= 500:
            return None, 'HTTP status %d' % status
        if match:
            needle = match.encode()
            while needle not in data and len(data) < 65536 and time.monotonic() < deadline:
                sock.settimeout(max(0.01, deadline - time.monotonic()))
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            if needle not in data:
                return None, 'expected content not found'
        return rtt, ''
    except socket.timeout:
        return None, 'timeout'
    except ssl.SSLError as exc:
        return None, 'TLS: %s' % exc.reason
    except OSError as exc:
        return None, 'connect: %s' % (exc.strerror or exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _is_ip(text):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, text)
            return True
        except OSError:
            pass
    return False


def _dns_query(qid, domain, qtype):
    packet = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    for label in domain.rstrip('.').split('.'):
        packet += bytes([len(label)]) + label.encode('ascii', 'ignore')
    return packet + b'\x00' + struct.pack('!HH', qtype, 1)


def _skip_name(data, pos):
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xc0 == 0xc0:
            return pos + 2
        pos += length + 1
    raise ValueError('truncated name')


def _dns_answers(data, qtype):
    """ :return: addresses of type qtype in the answer section """
    _qid, _flags, qdcount, ancount, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
    pos = 12
    for _ in range(qdcount):
        pos = _skip_name(data, pos) + 4
    result = []
    for _ in range(ancount):
        pos = _skip_name(data, pos)
        rtype, _rclass, _ttl, rdlen = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == qtype == 1 and rdlen == 4:
            result.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == qtype == 28 and rdlen == 16:
            result.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return result


def dns(family, source, target, port, timeout, domain, match_ip='', fib=0):
    """ UDP query (A for IPv4 checks, AAAA for IPv6), any NOERROR answer counts unless an address is expected """
    qtype = 1 if family == socket.AF_INET else 28
    qid = random.randint(0, 0xffff)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        _bind(sock, family, source, fib)
        sock.settimeout(timeout)
        start = time.monotonic()
        deadline = start + timeout
        sock.sendto(_dns_query(qid, domain, qtype), (target, port) if family == socket.AF_INET else (target, port, 0, 0))
        while True:
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            data, _addr = sock.recvfrom(4096)
            if len(data) >= 12 and struct.unpack('!H', data[:2])[0] == qid:
                break
        rtt = (time.monotonic() - start) * 1000.0
        rcode = data[3] & 0x0f
        if rcode != 0:
            return None, 'DNS rcode %d' % rcode
        if match_ip:
            try:
                answers = _dns_answers(data, qtype)
            except (ValueError, struct.error):
                return None, 'malformed DNS answer'
            want = socket.inet_pton(family, match_ip)
            if not any(socket.inet_pton(family, a) == want for a in answers):
                return None, 'expected address not in the answer'
        return rtt, ''
    except socket.timeout:
        return None, 'timeout'
    except OSError as exc:
        return None, 'DNS: %s' % (exc.strerror or exc)
    finally:
        sock.close()


def resolve(host, family):
    """ :return: list of addresses of the family (literal addresses pass through) """
    if _is_ip(host):
        return [host] if (':' in host) == (family == socket.AF_INET6) else []
    try:
        infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return []
    result = []
    for info in infos:
        addr = info[4][0]
        if addr not in result:
            result.append(addr)
    return result
