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

    --------------------------------------------------------------------------------------
    File Filter of the proxy-based inspection (ICAP, REQMOD = uploads, RESPMOD = downloads).

    The proxy sends a preview of every message body (the first PREVIEW bytes, OPTIONS "Preview"): the file type is
    sniffed from the content (filetypes.py: content signatures, the name / content type only for plain text and for
    content that can not be read), the rules of the listener's profile decide in order (first match wins,
    protocol "http" + direction), then:
      allow / monitor  204 No Content: the proxy passes the message unchanged (monitor is logged)
      block            200 OK with a 403 block page instead of the message (downloads: response replaced; uploads:
                       the request is answered without reaching the server)

    Uploads: a multipart body (form upload) is read completely, every file part is checked wherever it starts in
    the body (its own name, content type and first SAMPLE bytes, MultipartScanner); the body is held by the proxy
    (ICAP "Allow: 204") or here (echoed when the proxy can not keep it) until the last part is judged. Other bodies
    are judged by their first bytes (the file starts at the beginning).

    Downloads requested in parts (Range): a part that does not start at the beginning of the file can not be
    identified by content. The robust way (chosen over identifying only parts that start at 0, which a client
    can avoid by asking for "bytes=1-" first): on a listener whose profile filters downloads, a request for such
    a range (not starting at 0, shorter than SNIFF bytes, several ranges, suffix ranges) of a URL whose type is not
    known yet goes to the server without Range / If-Range: the server sends the whole file from the start, which
    is identified like any download (the client gets a complete 200 response, as HTTP allows for a range request).
    URLs identified by content are remembered (IDENT_TTL), later range requests of them (resuming, media seeking)
    keep their Range and get the remembered verdict.

    Content encodings: gzip and deflate are decoded, brotli with the python module or the brotli library
    (package brotli, ctypes); the proxy only asks servers for these encodings (ProxyConfig rewrites
    Accept-Encoding on file filter listeners), a response with another encoding falls back to name / content type.

    HTTPS is only seen when the listener decrypts it (deep inspection). Service down: the proxy blocks the transfer
    with its "content inspection unavailable" page when the proxy-based inspection fails closed (setting
    "fail_closed", icap_service bypass=off, default), otherwise it passes unfiltered (bypass=on).

    Every verdict except "allowed without log all" is a json line in "log" (Log & Report: security events, File
    Filter), with the client connection (X-Ospx-Conn) so it links to the client's proxy session.
    Configuration: /usr/local/etc/ospolicy_proxy/filefilter.json (ProxyConfig), runs as the proxy user.
"""

import asyncio
import collections
import json
import os
import re
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import filetypes  # noqa: E402

CONFIG = '/usr/local/etc/ospolicy_proxy/filefilter.json'
ISTAG = '"ospx-filefilter-1"'
PREVIEW = 4096
# bytes of a file (part) kept for the type detection
SAMPLE = 65536
# a range shorter than this from the start can not be identified
SNIFF = 4096
# content identified URLs (range requests of them keep their Range)
IDENT_TTL = 3600
IDENT_MAX = 20000
# upload bodies kept in memory up to this size (when the proxy can not keep them itself), then in a temporary file
SPOOL_MEMORY = 4 * 1024 * 1024


class Log:
    def __init__(self, path):
        self.path = path
        self.handle = None

    def write(self, **record):
        record['time'] = round(time.time(), 3)
        line = json.dumps(record, separators=(',', ':')) + '\n'
        for _ in range(2):
            try:
                # reopened after rotation (newsyslog replaces the file)
                if self.handle is None or os.stat(self.path).st_ino != os.fstat(self.handle.fileno()).st_ino:
                    self.handle = open(self.path, 'a', buffering=1)
                self.handle.write(line)
                return
            except OSError:
                self.handle = None


def parse_http_head(head):
    """ :return: (first line, {lower name: value}) of an HTTP header block """
    text = head.decode('latin-1')
    lines = text.split('\r\n')
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            key, value = line.split(':', 1)
            headers[key.strip().lower()] = value.strip()
    return lines[0], headers


def request_url(request_head):
    line, headers = parse_http_head(request_head)
    parts = line.split(' ')
    target = parts[1] if len(parts) > 1 else '/'
    host = headers.get('host', '')
    if '://' in target:
        url = target
        host = host or target.split('://', 1)[1].split('/', 1)[0]
    else:
        url = 'http://%s%s' % (host, target)
    return (parts[0] if parts else 'GET'), host, url


def disposition_name(value):
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', value or '', re.I)
    return m.group(1).strip() if m else ''


def multipart_boundary(content_type):
    m = re.search(r'boundary="?([^";]+)"?', content_type or '', re.I)
    return m.group(1).encode('latin-1') if m else None


class MultipartScanner:
    """ the file parts of a multipart body wherever they start, fed in chunks: feed() / finish() return the parts
        that are ready to judge as (name, content type, first SAMPLE bytes) """

    def __init__(self, boundary):
        self.delim = b'--' + boundary
        self.buf = b''
        self.state = 'seek'     # seek (before the first delimiter) | head (part headers) | data | end
        self.part = None        # [name, mime, sample, judged] of the file part being read

    def _take(self, data):
        if self.part is not None and not self.part[3]:
            self.part[2] += data[:SAMPLE - len(self.part[2])]

    def _ready(self, out, final=False):
        part = self.part
        if part is not None and not part[3] and (final or len(part[2]) >= SAMPLE):
            part[3] = True
            out.append((part[0], part[1], bytes(part[2])))

    def feed(self, data):
        out = []
        self.buf += data
        while self.state != 'end':
            if self.state in ('seek', 'data'):
                idx = self.buf.find(self.delim)
                if idx < 0:
                    # keep what could be the start of a delimiter
                    keep = len(self.delim) + 2
                    if len(self.buf) > keep:
                        if self.state == 'data':
                            self._take(self.buf[:-keep])
                            self._ready(out)
                        self.buf = self.buf[-keep:]
                    break
                if self.state == 'data':
                    chunk = self.buf[:idx]
                    self._take(chunk[:-2] if chunk.endswith(b'\r\n') else chunk)
                    self._ready(out, True)
                    self.part = None
                self.buf = self.buf[idx + len(self.delim):]
                self.state = 'head'
            if self.state == 'head':
                if len(self.buf) < 2:
                    break
                if self.buf.startswith(b'--'):
                    self.state = 'end'
                    break
                end = self.buf.find(b'\r\n\r\n')
                if end < 0:
                    if len(self.buf) > 16384:
                        # not a part header: look for the next delimiter
                        self.state, self.buf = 'seek', self.buf[-(len(self.delim) + 2):]
                    break
                _, headers = parse_http_head(b'x\r\n' + self.buf[:end].strip(b'\r\n'))
                self.buf = self.buf[end + 4:]
                name = disposition_name(headers.get('content-disposition', ''))
                self.part = [name, headers.get('content-type', ''), bytearray(), False] if name else None
                self.state = 'data'
        return out

    def finish(self):
        """ end of the body: a file part without its closing delimiter (truncated body) """
        out = []
        if self.state == 'data':
            self._take(self.buf)
            self._ready(out, True)
        self.state = 'end'
        return out


def multipart_file(body, content_type):
    """ :return: (name, content type, first bytes) of the first file part of a multipart body, None without one """
    boundary = multipart_boundary(content_type)
    if boundary is None:
        return None
    scanner = MultipartScanner(boundary)
    parts = scanner.feed(body) + scanner.finish()
    return parts[0] if parts else None


def range_unidentifiable(value):
    """ :return: True when a Range header asks for content that can not be identified (see module description) """
    m = re.match(r'^\s*bytes\s*=\s*(.*)$', value or '', re.I)
    if not m:
        return False
    ranges = [r.strip() for r in m.group(1).split(',') if r.strip()]
    if len(ranges) != 1:
        return True
    start, _, end = ranges[0].partition('-')
    if not start.strip().isdigit() or int(start) != 0:
        return True
    return end.strip().isdigit() and int(end) < SNIFF - 1


class Service:
    def __init__(self):
        with open(CONFIG) as f_in:
            data = json.load(f_in)
        self.port = int(data.get('icap_port', 1348))
        self.log = Log(data.get('log', '/var/log/ospolicy_proxy/filefilter.log'))
        self.listeners = dict((int(k), v) for k, v in (data.get('listeners') or {}).items())
        self.labels = dict((tid, t.get('label', tid)) for tid, t in filetypes.types().items())
        self.host = socket.gethostname().split('.')[0]
        # url => (time, type, encrypted, how) of downloads identified by content
        self.idents = collections.OrderedDict()

    @staticmethod
    def parse_icap(head):
        lines = head.decode('latin-1').split('\r\n')
        method, uri = (lines[0].split(' ') + ['', ''])[:2]
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        return method.upper(), uri, headers

    @staticmethod
    async def read_chunk(reader):
        line = await reader.readuntil(b'\r\n')
        size_text, _, ext = line.strip().partition(b';')
        size = int(size_text or b'0', 16)
        if size == 0:
            await reader.readuntil(b'\r\n')
            return b'', True, b'ieof' in ext
        data = await reader.readexactly(size)
        await reader.readexactly(2)
        return data, False, False

    async def on_icap(self, reader, writer):
        try:
            while True:
                head = await reader.readuntil(b'\r\n\r\n')
                if not await self.transaction(head, reader, writer):
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            pass
        except Exception as exc:  # one broken transaction never takes the service down
            self.log.write(event='error', error=repr(exc)[:300])
        finally:
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    def no_content():
        return b'ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode()

    async def transaction(self, head, reader, writer):
        method, uri, headers = self.parse_icap(head)
        if method == 'OPTIONS':
            which = 'RESPMOD' if '/respmod/' in uri else 'REQMOD'
            writer.write((
                'ICAP/1.0 200 OK\r\nMethods: %s\r\nService: policy file filter\r\nISTag: %s\r\n'
                'Max-Connections: 500\r\nOptions-TTL: 300\r\nAllow: 204\r\nPreview: %d\r\nTransfer-Preview: *\r\n'
                'Encapsulated: null-body=0\r\n\r\n' % (which, ISTAG, PREVIEW)).encode())
            await writer.drain()
            return True
        parts = []
        for item in headers.get('encapsulated', '').split(','):
            name, _, offset = item.strip().partition('=')
            if offset.strip().isdigit():
                parts.append((name.strip(), int(offset)))
        if not parts or method not in ('REQMOD', 'RESPMOD'):
            writer.write(b'ICAP/1.0 400 Bad Request\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
            await writer.drain()
            return False
        sections = {}
        body_kind = None
        for index, (name, offset) in enumerate(parts):
            if name.endswith('-body'):
                body_kind = name
                break
            sections[name] = await reader.readexactly(parts[index + 1][1] - offset)
        try:
            port = int(uri.rstrip('/').rsplit('/', 1)[-1])
        except ValueError:
            port = 0
        ctx = {
            'conn': headers.get('x-ospx-conn', '').split(), 'client_ip': headers.get('x-client-ip', ''),
            'xact': headers.get('x-ospx-xact', ''), 'port': port, 'profile': self.listeners.get(port),
            'preview': 'preview' in headers, 'allow204': '204' in headers.get('allow', ''),
            'has_body': body_kind in ('req-body', 'res-body'),
        }
        if method == 'REQMOD' and ctx['profile'] and self.multipart_upload(sections):
            return await self.upload(sections, ctx, reader, writer)
        body = b''
        complete = not ctx['has_body']
        if ctx['has_body']:
            # the preview (or, without one, the whole body: it may have to be echoed)
            while True:
                data, last, ieof = await self.read_chunk(reader)
                if len(body) < SAMPLE or not ctx['preview']:
                    body += data
                if last:
                    complete = ieof or not ctx['preview']
                    break
        verdict = self.judge(method, sections, body[:SAMPLE], ctx) if ctx['has_body'] and ctx['profile'] else None
        if verdict is not None and verdict['action'] == 'block':
            writer.write(self.block_page(verdict, ctx))
            await writer.drain()
            # the rest of the body (after a preview without ieof) is never sent: the connection stays usable
            return True
        if method == 'REQMOD' and not ctx['has_body'] and ctx['profile']:
            rewritten = self.strip_range(sections.get('req-hdr', b''), ctx)
            if rewritten is not None:
                writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\n'
                             % (ISTAG.encode(), len(rewritten)) + rewritten)
                await writer.drain()
                return True
        if ctx['preview'] or ctx['allow204']:
            writer.write(self.no_content())
            await writer.drain()
            return True
        # neither preview nor 204 allowed: echo the message (bodies are read completely in this case)
        kind = 'req' if method == 'REQMOD' else 'res'
        hdr = sections.get(kind + '-hdr', b'')
        prefix = sections.get('req-hdr', b'') if kind == 'res' else b''
        if ctx['has_body'] and complete:
            encap = ('req-hdr=0, res-hdr=%d, res-body=%d' % (len(prefix), len(prefix) + len(hdr)) if prefix else
                     '%s-hdr=0, %s-body=%d' % (kind, kind, len(hdr)))
            writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: %s\r\n\r\n' % (ISTAG.encode(), encap.encode()) +
                         prefix + hdr + (b'%x\r\n%s\r\n' % (len(body), body) if body else b'') + b'0\r\n\r\n')
        else:
            writer.write(self.no_content())
        await writer.drain()
        return True

    # -- uploads

    @staticmethod
    def multipart_upload(sections):
        _, headers = parse_http_head(sections.get('req-hdr', b''))
        return headers.get('content-type', '').lower().startswith('multipart/') and \
            headers.get('content-encoding', 'identity').strip().lower() == 'identity' and \
            multipart_boundary(headers.get('content-type', '')) is not None

    async def upload(self, sections, ctx, reader, writer):
        """ multipart body: every file part is judged, the message passes when none is blocked """
        req = sections.get('req-hdr', b'')
        _, headers = parse_http_head(req)
        scanner = MultipartScanner(multipart_boundary(headers.get('content-type', '')))
        # the proxy keeps the body for a 204 when it says so, otherwise it is echoed from here
        spool = None if ctx['allow204'] else tempfile.SpooledTemporaryFile(max_size=SPOOL_MEMORY)
        preview = ctx['preview']
        verdict = None
        aborted = False
        try:
            if ctx['has_body']:
                while True:
                    data, last, ieof = await self.read_chunk(reader)
                    if data:
                        if spool is not None:
                            spool.write(data)
                        verdict = self.judge_parts(scanner.feed(data), req, ctx)
                    if verdict is not None:
                        # blocked: after the end of the preview the rest is never sent, before it (or after
                        # "100 Continue") unread chunks follow and the transfer is cut short
                        aborted = not last
                        break
                    if not last:
                        continue
                    if preview and not ieof:
                        # the rest of the body
                        preview = False
                        writer.write(b'ICAP/1.0 100 Continue\r\n\r\n')
                        await writer.drain()
                        continue
                    verdict = self.judge_parts(scanner.finish(), req, ctx)
                    break
            if verdict is not None:
                writer.write(self.block_page(verdict, ctx))
                await writer.drain()
                # unread chunks would still arrive: the connection is not reused
                return not aborted
            if spool is None:
                writer.write(self.no_content())
            else:
                writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n'
                             % (ISTAG.encode(), len(req)) + req)
                spool.seek(0)
                while True:
                    block = spool.read(262144)
                    if not block:
                        break
                    writer.write(b'%x\r\n%s\r\n' % (len(block), block))
                    await writer.drain()
                writer.write(b'0\r\n\r\n')
            await writer.drain()
            return True
        finally:
            if spool is not None:
                spool.close()

    def judge_parts(self, parts, req, ctx):
        """ :return: the first blocking verdict of the file parts, None when all pass """
        http_method, host, url = request_url(req)
        for name, mime, data in parts:
            verdict = self.judge_file('outgoing', name, mime, data, host, url, ctx)
            if verdict is not None and verdict['action'] == 'block':
                return verdict
        return None

    # -- downloads in parts

    def watches_downloads(self, profile):
        return any('http' in rule.get('protocols', []) and rule.get('direction') in ('incoming', 'any')
                   for rule in profile.get('rules') or [])

    def remembered(self, url):
        entry = self.idents.get(url)
        if entry is None or time.time() - entry[0] > IDENT_TTL:
            self.idents.pop(url, None)
            return None
        return entry

    def remember(self, url, kind, encrypted, how):
        self.idents[url] = (time.time(), kind, encrypted, how)
        self.idents.move_to_end(url)
        while len(self.idents) > IDENT_MAX:
            self.idents.popitem(last=False)

    def strip_range(self, req, ctx):
        """ :return: the request without Range / If-Range when it asks for a part that can not be identified, None
            to pass it unchanged """
        line, headers = parse_http_head(req)
        if 'range' not in headers or not range_unidentifiable(headers['range']):
            return None
        if not self.watches_downloads(ctx['profile']):
            return None
        _, host, url = request_url(req)
        if self.remembered(url) is not None:
            return None
        lines = req.decode('latin-1').split('\r\n')
        kept = [lines[0]] + [x for x in lines[1:] if x and x.split(':', 1)[0].strip().lower() not in ('range', 'if-range')]
        conn = ctx['conn'] + ['', '', '', '']
        self.log.write(event='range', listener=ctx['port'], range=headers['range'][:100], host=host, url=url[:2048],
                       client=conn[0] or ctx['client_ip'], cport=conn[1], xact=ctx['xact'])
        return ('\r\n'.join(kept) + '\r\n\r\n').encode('latin-1')

    def judge(self, method, sections, body, ctx):
        """ :return: verdict dict (action, rule, type, ...) or None (no file of a listed type / no rule) """
        req = sections.get('req-hdr', b'')
        http_method, host, url = request_url(req) if req else ('GET', '', '')
        known = None
        if method == 'RESPMOD':
            direction = 'incoming'
            status, headers = parse_http_head(sections.get('res-hdr', b''))
            code = status.split(' ')[1] if len(status.split(' ')) > 1 else ''
            if code not in ('200', '206') or http_method == 'HEAD':
                return None
            name = disposition_name(headers.get('content-disposition', '')) or url.split('?', 1)[0]
            mime = headers.get('content-type', '')
            data = filetypes.decode(body, headers.get('content-encoding', ''))
            identified = data is not None
            if code == '206':
                m = re.match(r'bytes\s+0-(\d+)/(\d+|\*)', headers.get('content-range', ''))
                whole = m is not None and (int(m.group(1)) >= SNIFF - 1 or (m.group(2).isdigit() and
                                                                            int(m.group(1)) + 1 >= int(m.group(2))))
                if not whole:
                    # a part from the middle of the file: what the earlier download of the URL showed
                    data, identified = None, False
                    known = self.remembered(url)
        else:
            direction = 'outgoing'
            _, headers = parse_http_head(req)
            mime = headers.get('content-type', '')
            name = url.split('?', 1)[0]
            data = filetypes.decode(body, headers.get('content-encoding', ''))
            identified = False
        return self.judge_file(direction, name, mime, data, host, url, ctx, known, identified)

    def judge_file(self, direction, name, mime, data, host, url, ctx, known=None, identified=False):
        if known is not None:
            kind, encrypted, how = known[1], known[2], 'remembered'
        elif data is None:
            # content not readable here: by name / content type only
            kind, encrypted, how = self.by_name(name, mime)
        else:
            kind, encrypted, how = filetypes.sniff(data, name, mime)
            if identified:
                self.remember(url, kind, encrypted, how)
        if kind is None:
            return None
        profile = ctx['profile']
        verdict = None
        for idx, rule in enumerate(profile.get('rules') or []):
            if 'http' not in rule.get('protocols', []) or rule.get('direction') not in (direction, 'any'):
                continue
            if kind not in rule.get('types', []) or (rule.get('password') and not encrypted):
                continue
            verdict = {'action': rule.get('action', 'block'), 'rule': rule.get('name') or str(idx + 1), 'index': idx + 1}
            break
        if verdict is None and not profile.get('log_all'):
            return None
        verdict = verdict or {'action': 'allow', 'rule': '', 'index': 0}
        verdict.update({'type': kind, 'label': self.labels.get(kind, kind), 'how': how, 'encrypted': encrypted,
                        'direction': direction, 'name': os.path.basename(name.rstrip('/'))[:200], 'host': host,
                        'url': url[:2048]})
        conn = ctx['conn'] + ['', '', '', '']
        self.log.write(event='file', action=verdict['action'], listener=ctx['port'], profile=profile.get('uuid'),
                       profile_name=profile.get('name'), rule=verdict['rule'], rule_index=verdict['index'],
                       type=kind, how=how, encrypted=encrypted, direction=direction, filename=verdict['name'],
                       host=host, url=url[:2048], client=conn[0] or ctx['client_ip'], cport=conn[1], dst=conn[2],
                       dport=conn[3], xact=ctx['xact'])
        return verdict

    @staticmethod
    def by_name(name, mime):
        ext = filetypes.extension(name)
        mime = (mime or '').split(';', 1)[0].strip().lower()
        for tid, definition in filetypes.types().items():
            if ext and ext in definition.get('ext', []) or mime and mime in definition.get('mime', []):
                return tid, False, 'name'
        return None, False, ''

    def block_page(self, verdict, ctx):
        conn = ctx['conn'] + ['']
        client = conn[0] or ctx['client_ip']
        profile = ctx['profile'] or {}
        body = filetypes.block_page(self.host, 'File Filter', 'File blocked',
                                    'This file type may not be %s by the security policy of this network.' % (
                                        'downloaded' if verdict['direction'] == 'incoming' else 'uploaded'), [
            ('File', verdict['name']), ('File type', verdict['label'] + (' (password protected)' if verdict['encrypted'] else '')),
            ('URL', verdict['url']), ('File filter', '%s, rule %s' % (profile.get('name', ''), verdict['rule'])),
            ('Client', client), ('Time', time.strftime('%Y-%m-%d %H:%M:%S %Z')),
        ])
        res = ('HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n'
               'Cache-Control: no-store\r\nConnection: close\r\nX-Ospx-Block: filefilter\r\n\r\n' % len(body)).encode()
        return (b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n'
                % (ISTAG.encode(), len(res))) + res + b'%x\r\n%s\r\n0\r\n\r\n' % (len(body), body)

    async def run(self):
        server = await asyncio.start_server(self.on_icap, '127.0.0.1', self.port, reuse_address=True)
        self.log.write(event='start', listeners=sorted(self.listeners))
        async with server:
            await server.serve_forever()


def main():
    asyncio.run(Service().run())


if __name__ == '__main__':
    main()
