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

    Inspection hop of the proxy-based inspection: IPS on decrypted web traffic.

    The proxy decrypts HTTPS (ssl_bump) and never hands the plain text to another socket: bumped requests always
    use its own TLS connection to the server. This ICAP service (REQMOD + RESPMOD, before the antivirus scan)
    therefore replays every decrypted transaction as a plain HTTP connection on the internal loopback interface
    (ospx0): the request from <client> to <sink>:<hop port>, the response back, one hop connection per
    transaction. The policy anchor diverts the hop port to the IPS instance of the listener, so the instance sees
    an ordinary HTTP exchange (origin-form request line, Host header, response headers and body) and can drop it.

    Verdict: what one side of the hop writes has to arrive at the other side within "timeout" seconds, a stalled
    hop is a drop of the IPS instance: the client gets a block page (request, or response while its first
    HOLD bytes are still held back) or a truncated response (later in the body). The hop connection is set up
    first: when that fails (instance down and fail closed: pf answers with a reset, interface missing) the
    listener's fail mode decides (open: pass uninspected, closed: block page).

    Every hop connection is logged (json lines, "log"): hop tuple => client connection, host, url, so Log & Report
    links the alerts of the instance (src = hop client) to the client's session. The verdicts themselves are only
    logged by the instance (eve.json), never here (no double events).

    Application Control: the instance of the listener also runs the Application Control profile of its policy, whose
    signatures (HTTP host, URL, headers) match the replayed request like any HTTP request. The block page names the
    application: the request is classified here with the same catalogue and profile (AppLabels, host names and the
    catalogue's own HTTP signatures). A request of an application the profile blocks waits APP_TIMEOUT instead of
    "timeout" for the hop: the instance's drop is expected, the page comes sooner. The decision stays the
    instance's: when the request arrives on the other side it passes (stale catalogue, instance fail open).

    Configuration: /usr/local/etc/ospolicy_proxy/ipshop.json (ProxyConfig), runs as the proxy user.
"""

import asyncio
import collections
import html
import json
import os
import re
import signal
import socket
import sys
import time

APPCTL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'policy_appcontrol')

CONFIG = '/usr/local/etc/ospolicy_proxy/ipshop.json'
ISTAG = '"ospx-ipshop-1"'
# held back before the response is passed on, so a drop early in the body still gets a block page
HOLD = 65536
# request bodies are held completely up to this size (uploads), larger ones are streamed
REQUEST_HOLD = 1048576
SESSION_TTL = 300
# hop wait of a request the Application Control profile is expected to block (seconds)
APP_TIMEOUT = 2.0
APP_BUFFERS = ('http.uri', 'http.method', 'http.host', 'http.user_agent', 'http.header')


class HopError(Exception):
    """ hop could not be set up (fail mode decides) """


class HopDropped(Exception):
    """ data did not arrive at the other side of the hop: dropped by the IPS instance """


class Config:
    def __init__(self):
        with open(CONFIG) as f_in:
            data = json.load(f_in)
        self.client = data.get('client', '127.0.0.3')
        self.sink = data.get('sink', '127.0.0.4')
        self.icap_port = int(data.get('icap_port', 1346))
        self.timeout = float(data.get('timeout', 4))
        self.log = data.get('log', '/var/log/ospolicy_proxy/ipshop.log')
        self.hops = dict((int(port), hop) for port, hop in (data.get('hops') or {}).items())


class Log:
    def __init__(self, path):
        self.path = path
        self.handle = None

    def write(self, **record):
        record['time'] = round(time.time(), 3)
        try:
            # reopened after rotation (newsyslog replaces the file)
            if self.handle is None or os.stat(self.path).st_ino != os.fstat(self.handle.fileno()).st_ino:
                self.handle = open(self.path, 'a', buffering=1)
            self.handle.write(json.dumps(record, separators=(',', ':')) + '\n')
        except OSError:
            try:
                self.handle = open(self.path, 'a', buffering=1)
                self.handle.write(json.dumps(record, separators=(',', ':')) + '\n')
            except OSError:
                self.handle = None


class AppLabels:
    """ Application Control profile of a hop (ipshop.json "app"): which application a request belongs to and the
        profile's action, from the catalogue's host names (most specific name wins, as in the generated signatures)
        and its own HTTP signatures (content of the http.* buffers). Labels the block page only. """
    CHECK = 30

    def __init__(self, profile):
        self.profile = profile or {}
        self.stamps = None
        self.next_check = 0
        self.names = []         # (specificity, kind, name, app id)
        self.rules = []         # (app id, [(buffer, [patterns])])
        self.apps = {}          # app id => (name, category name, action)

    def refresh(self):
        now = time.time()
        if now < self.next_check:
            return
        self.next_check = now + self.CHECK
        try:
            if APPCTL_DIR not in sys.path:
                sys.path.insert(0, APPCTL_DIR)
            import appctl
        except ImportError:
            return
        stamps = []
        for path in (appctl.BUNDLED, appctl.UPDATED):
            try:
                stamps.append(os.path.getmtime(path))
            except OSError:
                stamps.append(None)
        if stamps == self.stamps:
            return
        self.stamps = stamps
        catalogue = appctl.load_catalogue()[0]
        actions = appctl.resolve(self.profile, catalogue)
        cats = dict((c['id'], c.get('name', c['id'])) for c in catalogue.get('categories', []))
        names, rules, apps = [], [], {}
        for entry in catalogue.get('apps', []):
            apps[entry['id']] = (entry.get('name', entry['id']), cats.get(entry.get('category'), ''), actions.get(entry['id'], 'allow'))
            for dom in entry.get('domains') or []:
                if isinstance(dom, str) and appctl.HOST_RE.match(dom):
                    kind, name = appctl.host_parts(dom)
                    names.append(((name.count('.'), {'exact': 2, 'domain': 1, 'sub': 0}[kind]), kind, name, entry['id']))
            for rule in entry.get('rules') or []:
                if rule.get('proto') in ('http', 'http1') and appctl.safe_options(rule.get('options')) is not None:
                    parsed = self.parse_rule(rule['options'])
                    if parsed:
                        rules.append((entry['id'], parsed))
        names.sort(reverse=True)
        self.names, self.rules, self.apps = names, rules, apps

    @staticmethod
    def parse_rule(options):
        """ :return: [(buffer, pattern bytes / compiled regex)] of a catalogue HTTP signature, [] when it uses no http buffer """
        result = []
        buffer = None
        for token in re.findall(r'((?:[^;"\\]|\\.|"(?:[^"\\]|\\.)*")+);', options):
            keyword, _, value = token.strip().partition(':')
            keyword = keyword.strip()
            if keyword in APP_BUFFERS:
                buffer = keyword
            elif keyword == 'content' and buffer is not None:
                text = value.strip()
                negated = text.startswith('!')
                text = text.lstrip('!').strip().strip('"')
                raw = re.sub(r'\|([0-9a-fA-F ]+)\|', lambda m: bytes.fromhex(m.group(1).replace(' ', '')).decode('latin-1'), text)
                result.append((buffer, negated, raw.lower().encode('latin-1')))
            elif keyword == 'pcre' and buffer is not None:
                m = re.match(r'^\s*!?"/(.*)/([a-zA-Z]*)"\s*$', value)
                if m:
                    try:
                        result.append((buffer, value.strip().startswith('!'),
                                       re.compile(m.group(1).encode('latin-1'), re.I if 'i' in m.group(2) else 0)))
                    except re.error:
                        return []
        return result

    def classify(self, method, host, target, head):
        """ :return: (app id, name, category, action) of a request, None when no application is known """
        self.refresh()
        host = (host or '').lower().rsplit(':', 1)[0] if (host or '').count(':') == 1 else (host or '').lower().strip('[]')
        found = None
        for _spec, kind, name, app_id in self.names:
            if (kind == 'exact' and host == name) or (kind == 'domain' and (host == name or host.endswith('.' + name))) or \
                    (kind == 'sub' and host.endswith('.' + name)):
                found = app_id
                break
        headers = {}
        if self.rules:
            text = head.decode('latin-1').split('\r\n')
            ua = ''.join(line.split(':', 1)[1].strip() for line in text[1:] if line.lower().startswith('user-agent:'))
            headers = {'http.uri': target, 'http.method': method, 'http.host': host, 'http.user_agent': ua,
                       'http.header': '\r\n'.join(text[1:])}
            headers = dict((k, v.encode('latin-1', 'replace').lower()) for k, v in headers.items())
        for app_id, patterns in self.rules:
            if found is not None and self.apps[found][2] in ('block', 'reset'):
                break
            ok = True
            for buffer, negated, pattern in patterns:
                data = headers.get(buffer, b'')
                hit = (pattern.search(data) is not None) if hasattr(pattern, 'search') else (pattern in data)
                if hit == negated:
                    ok = False
                    break
            if ok and (found is None or self.apps[app_id][2] in ('block', 'reset')):
                found = app_id
        if found is None:
            return None
        name, category, action = self.apps[found]
        return found, name, category, action


class Hop:
    """ one replayed transaction: client side (as the browser) and sink side (as the server) """
    def __init__(self, port):
        self.port = port
        self.local_port = None
        self.client = None      # (reader, writer)
        self.server = None
        self.created = time.time()
        self.chunked = False    # response body framing on the hop

    def close(self):
        for side in (self.client, self.server):
            if side is not None:
                try:
                    side[1].close()
                except Exception:
                    pass
        self.client = self.server = None


class Service:
    def __init__(self, config):
        self.cfg = config
        self.log = Log(config.log)
        self.accepts = {}       # local port of a hop client => future of the sink side
        self.sessions = {}      # master transaction id => Hop waiting for its response
        self.servers = []
        # Application Control profile per hop port (block page labels)
        self.labels = dict((port, AppLabels(hop['app'])) for port, hop in config.hops.items() if hop.get('app'))

    # -- hop

    async def on_sink(self, reader, writer):
        peer = writer.get_extra_info('peername') or ('', 0)
        future = self.accepts.pop(peer[1], None)
        if future is None or future.done():
            writer.close()
            return
        future.set_result((reader, writer))

    async def open_hop(self, port):
        hop = Hop(port)
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            sock.bind((self.cfg.client, 0))
            hop.local_port = sock.getsockname()[1]
            future = loop.create_future()
            self.accepts[hop.local_port] = future
            await asyncio.wait_for(loop.sock_connect(sock, (self.cfg.sink, port)), self.cfg.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            hop.client = await asyncio.open_connection(sock=sock)
            hop.server = await asyncio.wait_for(future, self.cfg.timeout)
            hop.server[1].get_extra_info('socket').setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, asyncio.TimeoutError) as exc:
            self.accepts.pop(hop.local_port, None)
            sock.close()
            hop.close()
            raise HopError(str(exc) or exc.__class__.__name__)
        return hop

    async def relay(self, writer, reader, data, timeout=None):
        """ write data on one side of the hop, it has to arrive on the other side """
        if not data:
            return
        writer.write(data)
        try:
            await writer.drain()
            got = await asyncio.wait_for(reader.readexactly(len(data)), timeout or self.cfg.timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
            raise HopDropped()
        if got != data:
            raise HopDropped()

    async def to_server(self, hop, data, timeout=None):
        await self.relay(hop.client[1], hop.server[0], data, timeout)

    async def to_client(self, hop, data):
        await self.relay(hop.server[1], hop.client[0], data)

    # -- icap

    async def on_icap(self, reader, writer):
        try:
            while True:
                head = await reader.readuntil(b'\r\n\r\n')
                keep = await self.transaction(head, reader, writer)
                if not keep:
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
            pass
        except Exception as exc:  # never let one transaction take the service down
            self.log.write(event='error', error=repr(exc)[:300])
        finally:
            try:
                writer.close()
            except Exception:
                pass

    @staticmethod
    def parse_head(head):
        lines = head.decode('latin-1').split('\r\n')
        method, uri, _ = (lines[0].split(' ') + ['', '', ''])[:3]
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        return method.upper(), uri, headers

    @staticmethod
    def encapsulated(value):
        result = []
        for item in value.split(','):
            name, _, offset = item.strip().partition('=')
            if offset.strip().isdigit():
                result.append((name.strip(), int(offset)))
        return result

    @staticmethod
    async def read_chunk(reader):
        """ :return: (data, last) of an ICAP body chunk, last on the zero chunk """
        line = await reader.readuntil(b'\r\n')
        size_text, _, ext = line.strip().partition(b';')
        size = int(size_text or b'0', 16)
        if size == 0:
            await reader.readuntil(b'\r\n')
            return b'', True, b'ieof' in ext
        data = await reader.readexactly(size)
        await reader.readexactly(2)
        return data, False, False

    @staticmethod
    def chunk(data):
        return b'%x\r\n%s\r\n' % (len(data), data) if data else b''

    async def transaction(self, head, reader, writer):
        method, uri, headers = self.parse_head(head)
        if method == 'OPTIONS':
            which = 'RESPMOD' if '/respmod/' in uri else 'REQMOD'
            writer.write((
                'ICAP/1.0 200 OK\r\nMethods: %s\r\nService: policy inspection hop\r\nISTag: %s\r\n'
                'Max-Connections: 500\r\nOptions-TTL: 300\r\nAllow: 204\r\nEncapsulated: null-body=0\r\n\r\n'
                % (which, ISTAG)).encode())
            await writer.drain()
            return True
        parts = self.encapsulated(headers.get('encapsulated', ''))
        if not parts:
            writer.write(b'ICAP/1.0 400 Bad Request\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
            await writer.drain()
            return False
        sections = {}
        body_kind = None
        for index, (name, offset) in enumerate(parts):
            if name.endswith('-body'):
                body_kind = name
                break
            end = parts[index + 1][1]
            sections[name] = await reader.readexactly(end - offset)
        has_body = body_kind in ('req-body', 'res-body')
        preview = headers.get('preview')
        allow204 = '204' in headers.get('allow', '')
        try:
            port = int(uri.rstrip('/').rsplit('/', 1)[-1])
        except ValueError:
            port = 0
        ctx = {
            'xact': headers.get('x-ospx-xact', ''), 'conn': headers.get('x-ospx-conn', '').split(),
            'client_ip': headers.get('x-client-ip', ''), 'port': port, 'fail': self.cfg.hops.get(port, {}).get('fail', 'open'),
            'preview': preview, 'allow204': allow204, 'has_body': has_body,
        }
        if method == 'REQMOD':
            return await self.reqmod(sections, ctx, reader, writer)
        if method == 'RESPMOD':
            return await self.respmod(sections, ctx, reader, writer)
        writer.write(b'ICAP/1.0 405 Method Not Allowed\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
        await writer.drain()
        return False

    async def body_chunks(self, reader, writer, ctx):
        """ yield the body chunks from the proxy (asks for the rest after a preview) """
        while True:
            data, last, ieof = await self.read_chunk(reader)
            if data:
                yield data
            if last:
                if ctx['preview'] is not None and not ieof:
                    ctx['preview'] = None
                    writer.write(b'ICAP/1.0 100 Continue\r\n\r\n')
                    await writer.drain()
                    continue
                return

    # -- http on the hop

    @staticmethod
    def origin_form(request_head):
        """ request line in origin form (the proxy hands it over in absolute form) + host, url """
        text = request_head.decode('latin-1')
        line, _, rest = text.partition('\r\n')
        method, target, version = (line.split(' ') + ['', '', ''])[:3]
        host = ''
        for header in rest.split('\r\n'):
            if header.lower().startswith('host:'):
                host = header[5:].strip()
                break
        url = target
        if '://' in target:
            scheme, _, remainder = target.partition('://')
            authority, slash, path = remainder.partition('/')
            host = host or authority
            target = slash + path if slash else '/'
        else:
            url = 'https://%s%s' % (host, target)
        return ('%s %s %s\r\n%s' % (method, target, version or 'HTTP/1.1', rest)).encode('latin-1'), host, url, method

    @staticmethod
    def is_chunked(head):
        for header in head.decode('latin-1').split('\r\n')[1:]:
            name, _, value = header.partition(':')
            if name.strip().lower() == 'transfer-encoding' and 'chunked' in value.lower():
                return True
        return False

    def block_page(self, host, url, client, reason, app=None, ctx=None):
        """ app: (id, name, category, action) of a request the Application Control profile blocks """
        stamp = time.strftime('%Y-%m-%d %H:%M:%S %Z')
        if app is not None:
            hop = self.cfg.hops.get((ctx or {}).get('port'), {})
            section, title = 'Application Control', 'Application blocked'
            text = 'This application is blocked by the security policy of this network.'
            rows = [('Application', app[1]), ('Category', app[2] or '-'),
                    ('Application Control', (hop.get('app') or {}).get('name') or '-'),
                    ('Policy', hop.get('policies') or '-'), ('URL', url), ('Client', client), ('Time', stamp)]
            kind = 'app'
        else:
            section, title = 'Intrusion prevention', 'Web page blocked'
            text = 'The intrusion prevention of this network detected an attack or a threat in this web page.'
            rows = [('Reason', reason), ('URL', url), ('Client', client), ('Time', stamp)]
            kind = 'ips'
        page = BLOCK_PAGE.replace('%HOST%', html.escape(socket.gethostname().split('.')[0]))
        page = page.replace('%SECTION%', html.escape(section)).replace('%TITLE%', html.escape(title))
        page = page.replace('%TEXT%', html.escape(text)).replace('%ROWS%', ''.join(
            '<div class="row"><div class="k">%s</div><div class="v">%s</div></div>\n' % (html.escape(k), html.escape(str(v)))
            for k, v in rows))
        body = page.encode('utf-8')
        res = ('HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\n'
               'Cache-Control: no-store\r\nConnection: close\r\nX-Ospx-Block: %s\r\n\r\n' % (len(body), kind)).encode()
        return (b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n'
                % (ISTAG.encode(), len(res))) + res + self.chunk(body) + b'0\r\n\r\n'

    def log_hop(self, hop, ctx, host, url, kind):
        conn = ctx['conn'] + ['', '', '', '']
        self.log.write(event='hop', kind=kind, hop=[self.cfg.client, hop.local_port], sink=[self.cfg.sink, hop.port],
                       client=conn[0] or ctx['client_ip'], cport=conn[1], dst=conn[2], dport=conn[3],
                       xact=ctx['xact'], host=host, url=url[:2048], listener=self.cfg.hops.get(hop.port, {}).get('listener'))

    async def deny(self, writer, ctx, hop, host, url, why, keep):
        conn = ctx['conn'] + ['']
        client = conn[0] or ctx['client_ip']
        reason = 'Blocked by the IPS (%s)' % why if why else 'Blocked by the IPS'
        # a drop of a request the Application Control profile blocks: the application's page
        app = ctx.get('app') if not why and ctx.get('app') and ctx['app'][3] in ('block', 'reset') else None
        # diagnostics only (Log & Report takes the verdict from the instance's eve.json)
        self.log.write(event='block', reason=why or ('app' if app else 'drop'), app=app[0] if app else None,
                       hop=[self.cfg.client, hop.local_port if hop else None],
                       sink=[self.cfg.sink, ctx['port']], client=client, cport=conn[1] if len(conn) > 1 else '',
                       xact=ctx['xact'], host=host, url=url[:2048])
        writer.write(self.block_page(host, url, client, reason, app, ctx))
        await writer.drain()
        return keep

    async def drain_body(self, reader, writer, ctx):
        async for _ in self.body_chunks(reader, writer, ctx):
            pass

    def classify(self, ctx, method, host, url, head):
        """ Application Control label of the request (see AppLabels), stored in ctx['app'] """
        labels = self.labels.get(ctx['port'])
        ctx['app'] = None
        if labels is None:
            return None
        target = url.split('://', 1)[1] if '://' in url else url
        target = '/' + target.partition('/')[2]
        try:
            ctx['app'] = labels.classify(method, host, target, head)
        except Exception as exc:  # labels only, never in the way of the transaction
            self.log.write(event='error', error='application label: %r' % exc)
        return ctx['app']

    async def reqmod(self, sections, ctx, reader, writer):
        req = sections.get('req-hdr', b'')
        request, host, url, method = self.origin_form(req)
        app = self.classify(ctx, method, host, url, req)
        # the instance is expected to drop it: the page needs no full hop timeout
        first_wait = APP_TIMEOUT if app is not None and app[3] in ('block', 'reset') else None
        try:
            hop = await self.open_hop(ctx['port'])
        except HopError as exc:
            if ctx['fail'] == 'closed':
                if ctx['has_body']:
                    await self.drain_body(reader, writer, ctx)
                return await self.deny(writer, ctx, None, host, url, 'inspection unavailable', True)
            self.log.write(event='bypass', reason=str(exc)[:200], sink=[self.cfg.sink, ctx['port']], url=url[:2048])
            return await self.pass_request(writer, ctx, req, reader)
        self.log_hop(hop, ctx, host, url, 'request')
        chunked = self.is_chunked(req)
        held = []
        size = 0
        streaming = False
        try:
            await self.to_server(hop, request, first_wait)
            if ctx['has_body']:
                async for data in self.body_chunks(reader, writer, ctx):
                    await self.to_server(hop, self.chunk(data) if chunked else data)
                    if streaming:
                        writer.write(self.chunk(data))
                        await writer.drain()
                        continue
                    held.append(data)
                    size += len(data)
                    if size > REQUEST_HOLD:
                        streaming = True
                        writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n'
                                     % (ISTAG.encode(), len(req)) + req + b''.join(self.chunk(x) for x in held))
                        held = []
                        await writer.drain()
                if chunked:
                    await self.to_server(hop, b'0\r\n\r\n')
        except HopDropped:
            hop.close()
            if streaming:
                return False
            if ctx['has_body']:
                # the rest of the body is not wanted anymore: answer, then drop the icap connection
                await self.deny(writer, ctx, hop, host, url, '', False)
                return False
            return await self.deny(writer, ctx, hop, host, url, '', True)
        if streaming:
            writer.write(b'0\r\n\r\n')
            await writer.drain()
        elif ctx['allow204']:
            writer.write(b'ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
            await writer.drain()
        else:
            await self.echo(writer, 'req', req, held, ctx['has_body'])
        if ctx['xact']:
            old = self.sessions.pop(ctx['xact'], None)
            if old is not None:
                old.close()
            hop.method = method
            self.sessions[ctx['xact']] = hop
        else:
            hop.close()
        return True

    async def echo(self, writer, kind, head, chunks, has_body):
        if has_body:
            writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: %s-hdr=0, %s-body=%d\r\n\r\n'
                         % (ISTAG.encode(), kind.encode(), kind.encode(), len(head)) + head +
                         b''.join(self.chunk(x) for x in chunks) + b'0\r\n\r\n')
        else:
            writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: %s-hdr=0, null-body=%d\r\n\r\n'
                         % (ISTAG.encode(), kind.encode(), len(head)) + head)
        await writer.drain()

    async def pass_request(self, writer, ctx, req, reader):
        """ uninspected (fail open) """
        return await self.pass_message(writer, ctx, 'req', req, reader)

    async def pass_message(self, writer, ctx, kind, head, reader):
        chunks = []
        if ctx['has_body']:
            async for data in self.body_chunks(reader, writer, ctx):
                chunks.append(data)
        if ctx['allow204']:
            writer.write(b'ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
            await writer.drain()
        else:
            await self.echo(writer, kind, head, chunks, ctx['has_body'])
        return True

    async def respmod(self, sections, ctx, reader, writer):
        req = sections.get('req-hdr', b'')
        res = sections.get('res-hdr', b'')
        request, host, url, method = self.origin_form(req) if req else (b'', '', '', 'GET')
        hop = self.sessions.pop(ctx['xact'], None) if ctx['xact'] else None
        # the request passed the instance already (REQMOD replay): a drop now is not the application's request rule
        ctx['app'] = None
        if req and hop is None:
            self.classify(ctx, method, host, url, req)
        try:
            if hop is None:
                hop = await self.open_hop(ctx['port'])
                self.log_hop(hop, ctx, host, url, 'response')
                # the request side was not replayed (no REQMOD): send its head so the exchange is complete
                await self.to_server(hop, request)
        except HopError as exc:
            if ctx['fail'] == 'closed':
                if ctx['has_body']:
                    await self.drain_body(reader, writer, ctx)
                return await self.deny(writer, ctx, None, host, url, 'inspection unavailable', True)
            self.log.write(event='bypass', reason=str(exc)[:200], sink=[self.cfg.sink, ctx['port']], url=url[:2048])
            return await self.pass_response(writer, ctx, res, reader)
        except HopDropped:
            hop.close()
            if ctx['has_body']:
                await self.drain_body(reader, writer, ctx)
            return await self.deny(writer, ctx, hop, host, url, '', True)
        chunked = self.is_chunked(res)
        relay = ResponseRelay(self, hop, writer, res)
        try:
            await relay.run(self.body_chunks(reader, writer, ctx) if ctx['has_body'] else None, chunked)
        except HopDropped:
            hop.close()
            if relay.streaming:
                # part of the body is with the client already: end the transfer, the proxy aborts it
                return False
            if ctx['has_body'] and not relay.complete:
                await self.drain_body(reader, writer, ctx)
            return await self.deny(writer, ctx, hop, host, url, '', True)
        held, streaming = relay.held, relay.streaming
        hop.close()
        if streaming:
            writer.write(b'0\r\n\r\n')
            await writer.drain()
        elif ctx['allow204']:
            writer.write(b'ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n' % ISTAG.encode())
            await writer.drain()
        else:
            await self.echo(writer, 'res', res, held, ctx['has_body'])
        return True

    async def pass_response(self, writer, ctx, res, reader):
        return await self.pass_message(writer, ctx, 'res', res, reader)

    async def expire(self):
        while True:
            await asyncio.sleep(30)
            now = time.time()
            for xact, hop in list(self.sessions.items()):
                if now - hop.created > SESSION_TTL:
                    self.sessions.pop(xact, None)
                    hop.close()

    async def run(self):
        self.servers.append(await asyncio.start_server(self.on_icap, '127.0.0.1', self.cfg.icap_port, reuse_address=True))
        for port in sorted(self.cfg.hops):
            try:
                self.servers.append(await asyncio.start_server(self.on_sink, self.cfg.sink, port, reuse_address=True))
            except OSError as exc:
                self.log.write(event='error', error='sink %s:%d: %s' % (self.cfg.sink, port, exc))
        self.log.write(event='start', hops=sorted(self.cfg.hops))
        await self.expire()


class ResponseRelay:
    """ response of a transaction over the hop, pipelined: the body is written on the sink side as it comes from
        the proxy, what arrived on the client side (passed by the IPS instance) is handed back to the proxy.
        The first HOLD bytes are held back (a drop there still gets a block page). A stall of "timeout" seconds
        while bytes are outstanding is a drop. """
    def __init__(self, service, hop, writer, head):
        self.service = service
        self.hop = hop
        self.writer = writer
        self.head = head
        self.pending = collections.deque()  # [wire length, received, payload]
        self.wake = asyncio.Event()
        self.writing = True
        self.held = []
        self.size = 0
        self.streaming = False
        self.complete = False

    def forward(self, payload):
        if not payload:
            return
        if self.streaming:
            self.writer.write(Service.chunk(payload))
            return
        self.held.append(payload)
        self.size += len(payload)
        if self.size > HOLD:
            self.streaming = True
            self.writer.write(b'ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n'
                              % (ISTAG.encode(), len(self.head)) + self.head +
                              b''.join(Service.chunk(x) for x in self.held))
            self.held = []

    async def receive(self):
        reader = self.hop.client[0]
        while True:
            if not self.pending:
                if not self.writing:
                    return
                self.wake.clear()
                await self.wake.wait()
                continue
            try:
                data = await asyncio.wait_for(reader.read(262144), self.service.cfg.timeout)
            except (asyncio.TimeoutError, OSError):
                raise HopDropped()
            if not data:
                raise HopDropped()
            budget = len(data)
            while budget > 0 and self.pending:
                entry = self.pending[0]
                take = min(budget, entry[0] - entry[1])
                entry[1] += take
                budget -= take
                if entry[1] == entry[0]:
                    self.pending.popleft()
                    self.forward(entry[2])
            await self.writer.drain()

    async def send(self, wire, payload, receiver):
        self.pending.append([len(wire), 0, payload])
        self.hop.server[1].write(wire)
        self.wake.set()
        drain = asyncio.ensure_future(self.hop.server[1].drain())
        done, _ = await asyncio.wait({drain, receiver}, return_when=asyncio.FIRST_COMPLETED)
        if receiver in done:
            drain.cancel()
            receiver.result()   # raises HopDropped
            raise HopDropped()
        try:
            drain.result()
        except OSError:
            raise HopDropped()

    async def run(self, chunks, chunked):
        receiver = asyncio.ensure_future(self.receive())
        try:
            await self.send(self.head, b'', receiver)
            if chunks is not None:
                async for data in chunks:
                    await self.send(Service.chunk(data) if chunked else data, data, receiver)
                self.complete = True
                if chunked:
                    await self.send(b'0\r\n\r\n', b'', receiver)
            else:
                self.complete = True
            self.writing = False
            self.wake.set()
            await receiver
        finally:
            if not receiver.done():
                receiver.cancel()


BLOCK_PAGE = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%TITLE%</title>
<style type="text/css">
html, body { margin: 0; padding: 0; background: #eef1f4; color: #2d3742; font-family: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; font-size: 15px; }
.bar { background: #2f3b47; color: #fff; padding: 14px 28px; font-size: 14px; letter-spacing: .02em; }
.bar b { color: #fff; font-weight: 600; }
.card { max-width: 720px; margin: 48px auto; background: #fff; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,.12); overflow: hidden; }
.head { border-left: 6px solid #C03E14; padding: 22px 28px 14px; }
.head h1 { margin: 0 0 6px; font-size: 22px; font-weight: 600; color: #C03E14; }
.head p { margin: 0; color: #4b5866; line-height: 1.5; }
.row { display: flex; border-top: 1px solid #e3e7eb; font-size: 14px; }
.k { flex: 0 0 150px; padding: 9px 0 9px 28px; color: #6b7785; }
.v { flex: 1 1 auto; padding: 9px 28px 9px 0; word-break: break-all; }
.foot { padding: 14px 28px 20px; color: #6b7785; font-size: 13px; border-top: 1px solid #e3e7eb; }
</style>
</head><body>
<div class="bar"><b>%HOST%</b> &middot; %SECTION%</div>
<div class="card">
<div class="head">
<h1>%TITLE%</h1>
<p>%TEXT%</p>
</div>
%ROWS%<div class="foot">If you think this page should not be blocked, contact your network administrator and mention the details above.</div>
</div>
</body></html>
"""


def main():
    service = Service(Config())
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, loop.stop)
    task = loop.create_task(service.run())
    try:
        loop.run_forever()
    finally:
        task.cancel()
        for server in service.servers:
            server.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
