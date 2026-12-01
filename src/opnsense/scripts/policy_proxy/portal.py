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

    Login portal of the web filter's Authenticate action (proxy-based inspection).

    The authentication page (ERR_OSPOLICY_AUTH, shown by the proxy for a category with the action Authenticate)
    posts user name, password and its one-time token to /__ospolicy__/login on the requested host. The proxy
    hands exactly that request to this ICAP REQMOD service (loopback, icap_send_client_ip for the client
    address), which answers it itself: the login never reaches the server (and not the IPS hop either). The token binds the login to client, host and web filter profile; the credentials are
    checked against the firewall users and servers of User & Authentication (local users, remote users, the
    firewall users of User & Authentication, not the administrator login) by authcheck.php. Groups are set per category (portal.json profiles.<uuid>.groups =
    {category: [groups]}): a sign-in only unlocks the categories of the page whose groups include one of the
    user's groups (per-domain prompt: all categories of the page), the others ask again on the next request with
    their own groups. Success: grant (ospx_state.py) for the warning interval of the profile, 303 back to the
    requested URL. Failure (wrong credentials, or no category of the page allowed for the user): the page again
    with a message, at most MAX_FAILURES per client within FAILURE_WINDOW seconds. Events carry the user, the
    groups that unlocked and the categories (Log & Report reads portal.log).

    Override of a blocked category (web filter option): the override page (ERR_OSPOLICY_OVERRIDE, sign-in of a member
    of the profile's override groups, or ERR_OSPOLICY_OVERRIDE_PW, the profile's shared password, PBKDF2-SHA256 hash
    in portal.json) posts to /__ospolicy__/override, answered here the same way: grant of kind "override" for the
    override duration, for the device or (scope user) for the signed-in user on it (other users' override grants
    on the device end). Every override and failed attempt is logged with the user name (Log & Report reads
    portal.log: the single record of these events).

    Started as root (authcheck.php reads the configuration), runs as the proxy user otherwise; every login is
    logged as json line to /var/log/ospolicy_proxy/portal.log (never the password).
"""

import base64
import hashlib
import hmac
import html
import json
import os
import pwd
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ospx_state  # noqa: E402

CONFIG = '/usr/local/etc/ospolicy_proxy/portal.json'
PROFILES = '/usr/local/etc/ospolicy_proxy/profiles.json'
PAGE = '/usr/local/etc/ospolicy_proxy/errors/ERR_OSPOLICY_AUTH'
OVERRIDE_PAGES = {'groups': '/usr/local/etc/ospolicy_proxy/errors/ERR_OSPOLICY_OVERRIDE',
                  'password': '/usr/local/etc/ospolicy_proxy/errors/ERR_OSPOLICY_OVERRIDE_PW'}
AUTHCHECK = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'authcheck.php')
IDENTITY = '/usr/local/opnsense/scripts/policy_user/identity.py'
LOG = '/var/log/ospolicy_proxy/portal.log'
MAX_BODY = 8192
MAX_FAILURES = 5
FAILURE_WINDOW = 300
AUTH_TIMEOUT = 20


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def log(event):
    event['time'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    try:
        with open(LOG, 'a') as fh:
            fh.write(json.dumps(event) + '\n')
    except OSError:
        pass


def as_root():
    os.setegid(0)
    os.seteuid(0)


def check_credentials(user, password):
    """ :return: (ok, [groups], {method, server}) via authcheck.php, run as root """
    try:
        proc = subprocess.run(
            ['/usr/local/bin/php', AUTHCHECK], input=json.dumps({'user': user, 'password': password}).encode(),
            capture_output=True, timeout=AUTH_TIMEOUT, preexec_fn=as_root
        )
        result = json.loads(proc.stdout.decode() or '{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, [], {}
    return bool(result.get('ok')), [str(g) for g in result.get('groups', [])], \
        {'method': str(result.get('method') or ''), 'server': str(result.get('server') or '')}


def record_identity(user, client, groups, source, ttl, info):
    """ identity store of User & Authentication (Firewall User Monitor), run as root, failures only logged """
    if not user or not os.path.exists(IDENTITY):
        return
    try:
        subprocess.run(
            [IDENTITY, 'login', '--user', user, '--ip', client, '--groups', ','.join(groups), '--source', source,
             '--method', (info or {}).get('method', ''), '--server', (info or {}).get('server', ''), '--ttl', str(int(ttl))],
            capture_output=True, timeout=10, preexec_fn=as_root
        )
    except (OSError, subprocess.SubprocessError):
        pass


def verify_hash(stored, password):
    """ PBKDF2-SHA256 hash of the override password (WebfilterController): pbkdf2-sha256$<rounds>$<salt>$<hash> """
    try:
        kind, rounds, salt, digest = stored.split('$')
        if kind != 'pbkdf2-sha256' or not 1000 <= int(rounds) <= 5000000:
            return False
        got = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def category_groups(profile_cfg, categories):
    """ :return: {category: [groups]} allowed to sign in (a plain list: older portal.json, for every category) """
    groups = (profile_cfg or {}).get('groups') or {}
    if isinstance(groups, list):
        return {c: list(groups) for c in categories}
    return {c: [str(g) for g in groups.get(c) or []] for c in categories}


def render_page(cfg, token, info, client, message, page=PAGE):
    """ the authentication / override page again (squid's codes filled in here), with the message """
    try:
        with open(page) as fh:
            body = fh.read()
    except OSError:
        body = '<html><body><p>%o</p></body></html>'
    profiles = load_json(PROFILES)
    labels = profiles.get('labels', {})
    wf = {}
    for entry in (profiles.get('listeners') or {}).values():
        if (entry.get('webfilter') or {}).get('uuid') == (info or {}).get('profile'):
            wf = entry['webfilter']
            break
    cats = (info or {}).get('categories') or []
    profile_cfg = cfg.get('profiles', {}).get((info or {}).get('profile', ''), {})
    ovr = (profile_cfg.get('override') or {}) if page != PAGE else {}
    seconds = int(ovr.get('duration') or profile_cfg.get('duration', 300))
    duration = '%d minutes' % (seconds // 60) if seconds % 60 == 0 else '%d seconds' % seconds
    if (ovr.get('target') == 'domain') if ovr else wf.get('warning_prompt') == 'per-domain':
        scope = (info or {}).get('host', '')
    else:
        scope = 'this category' if len(cats) <= 1 else 'these categories'
    notes = {
        'ospx_tok_': token, 'ospx_pol_': wf.get('policies') or '-', 'ospx_wfp_': wf.get('name') or '-',
        'ospx_dur_': duration, 'ospx_scope_': scope,
        'ospx_where_': 'for you on this device' if ovr.get('scope') == 'user' else 'from this device',
    }
    for key, value in notes.items():
        body = body.replace("@Squid{%%'{%s}note}" % key, html.escape(str(value), quote=True))
    codes = {
        '%h': os.uname().nodename.split('.')[0], '%o': ', '.join(labels.get(c, c) for c in cats) or '-',
        '%U': (info or {}).get('url', '-'), '%i': client,
        '%T': time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime()),
    }
    for key, value in codes.items():
        body = body.replace(key, html.escape(str(value), quote=True))
    alert = ('<div class="row"><div class="k" style="color:#C03E14">Sign-in failed</div>'
             '<div class="v" style="color:#C03E14">%s</div></div>\n') % html.escape(message)
    return body.replace('<div class="rows">\n', '<div class="rows">\n' + alert, 1)


def override(cfg, state, client, host, form, site):
    """ :return: (status, extra headers, html) of the HTTP answer to the override form """
    token = (form.get('t') or [''])[0]
    user = (form.get('user') or [''])[0].strip()[:128]
    password = (form.get('password') or [''])[0][:256]
    info = state.peek(token)
    ovr = (cfg.get('profiles', {}).get((info or {}).get('profile', '')) or {}).get('override')
    page = OVERRIDE_PAGES.get((ovr or {}).get('auth'), OVERRIDE_PAGES['groups'])
    if info is None or info['kind'] != 'override' or info['client'] != client or info['host'] != host \
            or not ovr or site not in ('', 'same-origin'):
        log({'event': 'invalid', 'client': client, 'host': host, 'user': user, 'kind': 'override'})
        return 403, {}, render_page(cfg, '', info if info and info['client'] == client else None, client,
                                    'This override page is no longer valid. Open the web page again.', page)
    base = {'client': client, 'host': host, 'url': info['url'][:2048], 'categories': info['categories'],
            'profile': info['profile'], 'listener': info['listener']}
    if state.failures(client, FAILURE_WINDOW) >= MAX_FAILURES:
        log(dict(base, event='ovrlocked', user=user))
        return 429, {}, render_page(cfg, token, info, client, 'Too many failed attempts, try again in a few minutes.', page)
    if ovr.get('auth') == 'password':
        user = ''
        ok = bool(password) and verify_hash(ovr.get('hash') or '', password)
        reason = 'password'
    else:
        ok, groups, auth_info = check_credentials(user, password) if user and password else (False, [], {})
        reason = 'credentials' if not ok else 'group'
        ok = ok and bool(set(ovr.get('groups') or []).intersection(groups))
    if not ok:
        state.failed(client)
        log(dict(base, event='ovrfail', user=user, reason=reason))
        return 403, {}, render_page(cfg, token, info, client, 'Wrong user name or password, or the user may not '
                                    'override this category.' if ovr.get('auth') != 'password' else 'Wrong password.', page)
    info = state.consume(token)
    if info is None:
        return 403, {}, render_page(cfg, '', None, client, 'This override page is no longer valid. Open the web page again.', page)
    duration = int(ovr.get('duration', 900))
    scope = ovr.get('scope', 'ip')
    if scope == 'user':
        state.revoke_others(info['profile'], client, 'override', user)
    state.grant(info['profile'], client, 'override', info['scopes'], duration, user)
    if user:
        record_identity(user, client, groups, 'web-override', duration, auth_info)
    log(dict(base, event='override', user=user, duration=duration, scope=scope, scopes=info['scopes'],
             auth=ovr.get('auth', 'groups')))
    location = info['url'] if info['url'].startswith(('http://', 'https://')) else '/'
    return 303, {'Location': location}, ''


def login(cfg, state, client, method, path, headers, body):
    """ :return: (status, extra headers, html) of the HTTP answer to the login form """
    if method == 'POST' and urllib.parse.urlsplit(path).path == cfg.get('path', '/__ospolicy__/') + 'override':
        host = headers.get('host', '').lower()
        host = host.rsplit(':', 1)[0] if host.count(':') == 1 else host.strip('[]')
        form = urllib.parse.parse_qs(body.decode('utf-8', 'replace'), max_num_fields=8)
        return override(cfg, state, client, host, form, headers.get('sec-fetch-site', '').lower())
    if method != 'POST' or urllib.parse.urlsplit(path).path != cfg.get('path', '/__ospolicy__/') + 'login':
        return 405, {'Allow': 'POST'}, '<!DOCTYPE html><html><body><p>Open the web page again to sign in.</p></body></html>'
    host = headers.get('host', '').lower()
    host = host.rsplit(':', 1)[0] if host.count(':') == 1 else host.strip('[]')
    form = urllib.parse.parse_qs(body.decode('utf-8', 'replace'), max_num_fields=8)
    token = (form.get('t') or [''])[0]
    user = (form.get('user') or [''])[0].strip()[:128]
    password = (form.get('password') or [''])[0][:256]
    site = headers.get('sec-fetch-site', '').lower()
    info = state.peek(token)
    profile_cfg = cfg.get('profiles', {}).get((info or {}).get('profile', ''))
    if info is None or info['kind'] != 'auth' or info['client'] != client or info['host'] != host \
            or profile_cfg is None or site not in ('', 'same-origin'):
        log({'event': 'invalid', 'client': client, 'host': host, 'user': user})
        return 403, {}, render_page(cfg, '', info if info and info['client'] == client else None, client,
                                    'This sign-in page is no longer valid. Open the web page again.')
    if state.failures(client, FAILURE_WINDOW) >= MAX_FAILURES:
        log({'event': 'locked', 'client': client, 'host': host, 'user': user})
        return 429, {}, render_page(cfg, token, info, client, 'Too many failed attempts, try again in a few minutes.')
    ok, groups, auth_info = check_credentials(user, password) if user and password else (False, [], {})
    by_cat = category_groups(profile_cfg, info['categories'])
    base = {'client': client, 'host': host, 'user': user, 'url': info['url'][:2048], 'profile': info['profile'],
            'listener': info['listener']}
    # categories of the page the user may unlock, with the groups that allow it
    member = {c: sorted(set(g).intersection(groups)) for c, g in by_cat.items()}
    unlocked = [c for c in info['categories'] if member.get(c)]
    denied = [c for c in info['categories'] if c not in unlocked]
    per_domain = any(not x.startswith('cat:') for x in info['scopes'])
    if not ok or not unlocked or (per_domain and denied):
        state.failed(client)
        required = sorted({g for c in (denied or info['categories']) for g in by_cat.get(c, [])})
        log(dict(base, event='failed', categories=info['categories'], reason='credentials' if not ok else 'group',
                 groups=required if ok else []))
        return 403, {}, render_page(cfg, token, info, client,
                                    'Wrong user name or password, or the user is not member of a group allowed '
                                    'to open this category.')
    info = state.consume(token)
    if info is None:
        return 403, {}, render_page(cfg, '', None, client, 'This sign-in page is no longer valid. Open the web page again.')
    duration = int(profile_cfg.get('duration', 300))
    scopes = info['scopes'] if per_domain else ['cat:' + c for c in unlocked if 'cat:' + c in info['scopes']]
    state.grant(info['profile'], client, 'auth', scopes, duration, user)
    record_identity(user, client, groups, 'web-auth', duration, auth_info)
    log(dict(base, event='authenticated', categories=unlocked, denied=denied, duration=duration, scopes=scopes,
             groups=sorted({g for c in unlocked for g in member[c]})))
    # categories not allowed for this user ask again (with their own groups) when the page is requested again
    location = info['url'] if info['url'].startswith(('http://', 'https://')) else '/'
    return 303, {'Location': location}, ''


REASONS = {303: 'See Other', 403: 'Forbidden', 405: 'Method Not Allowed', 413: 'Payload Too Large',
           429: 'Too Many Requests'}


class IcapHandler(socketserver.StreamRequestHandler):
    """ ICAP REQMOD service (RFC 3507): the login request is answered here, it never reaches the server """
    timeout = 30

    def read_headers(self):
        lines = []
        while True:
            line = self.rfile.readline(8192)
            if not line:
                return None
            if line in (b'\r\n', b'\n'):
                return lines
            lines.append(line.decode('latin-1').rstrip('\r\n'))
            if len(lines) > 100:
                return None

    def read_chunked(self):
        data = b''
        while True:
            size_line = self.rfile.readline(1024)
            if not size_line:
                return None, False
            size_text, _, ext = size_line.decode('latin-1').strip().partition(';')
            size = int(size_text or '0', 16)
            if size == 0:
                self.rfile.readline(1024)
                return data, 'ieof' in ext
            data += self.rfile.read(size)
            self.rfile.readline(1024)
            if len(data) > MAX_BODY:
                return None, False

    def reply(self, status, headers=None, http_head=None, http_body=None):
        out = ['ICAP/1.0 %s' % status, 'ISTag: "ospx-portal-1"', 'Service: policy-portal']
        out += ['%s: %s' % kv for kv in (headers or {}).items()]
        payload = b''
        if http_head is not None:
            head = http_head.encode('latin-1')
            if http_body:
                out.append('Encapsulated: res-hdr=0, res-body=%d' % len(head))
                payload = head + b'%x\r\n' % len(http_body) + http_body + b'\r\n0\r\n\r\n'
            else:
                out.append('Encapsulated: res-hdr=0, null-body=%d' % len(head))
                payload = head
        self.wfile.write(('\r\n'.join(out) + '\r\n\r\n').encode('latin-1') + payload)
        self.wfile.flush()

    def handle(self):
        while True:
            lines = self.read_headers()
            if not lines:
                return
            method = lines[0].split(' ', 1)[0]
            icap = {}
            for line in lines[1:]:
                key, _, value = line.partition(':')
                icap[key.strip().lower()] = value.strip()
            if method == 'OPTIONS':
                self.reply('200 OK', {'Methods': 'REQMOD', 'Max-Connections': '20', 'Options-TTL': '3600',
                                      'Encapsulated': 'null-body=0'})
                continue
            if method != 'REQMOD':
                self.reply('405 Method Not Allowed', {'Encapsulated': 'null-body=0'})
                return
            parts = dict(p.strip().split('=', 1) for p in icap.get('encapsulated', '').split(',') if '=' in p)
            req = self.read_headers() if 'req-hdr' in parts else []
            if req is None:
                return
            body = b''
            if 'req-body' in parts:
                body, eof = self.read_chunked()
                if body is None:
                    return
                if 'preview' in icap and not eof:
                    self.wfile.write(b'ICAP/1.0 100 Continue\r\n\r\n')
                    self.wfile.flush()
                    rest, _ = self.read_chunked()
                    if rest is None:
                        return
                    body += rest
            req_method, _, rest = (req[0] if req else '').partition(' ')
            path = rest.rsplit(' ', 1)[0]
            headers = {}
            for line in req[1:]:
                key, _, value = line.partition(':')
                headers[key.strip().lower()] = value.strip()
            client = icap.get('x-client-ip', '').strip('[]')
            if client.startswith('::ffff:') and '.' in client:
                client = client[7:]
            try:
                code, extra, page = login(self.server.cfg, self.server.state, client, req_method, path, headers, body)
            except Exception as exc:  # never leave the client without an answer
                log({'event': 'error', 'client': client, 'error': str(exc)[:200]})
                code, extra, page = 403, {}, '<!DOCTYPE html><html><body><p>Sign-in failed, try again.</p></body></html>'
            data = page.encode()
            head = 'HTTP/1.1 %d %s\r\n' % (code, REASONS.get(code, 'Forbidden'))
            hdrs = {'Content-Type': 'text/html; charset=utf-8', 'Content-Length': str(len(data)),
                    'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY'}
            hdrs.update(extra)
            head += ''.join('%s: %s\r\n' % kv for kv in hdrs.items()) + '\r\n'
            self.reply('200 OK', None, head, data)


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    cfg = load_json(CONFIG)
    server = Server(('127.0.0.1', int(cfg.get('port', 1347))), IcapHandler)
    server.cfg = cfg
    if os.geteuid() == 0:
        pw = pwd.getpwnam('squid')
        os.setegid(pw.pw_gid)
        os.seteuid(pw.pw_uid)
    server.state = ThreadState()
    server.serve_forever()


class ThreadState:
    """ ospx_state.State per thread (sqlite connections are not shared between threads) """
    def __init__(self):
        self.local = threading.local()

    def __getattr__(self, name):
        state = getattr(self.local, 'state', None)
        if state is None:
            state = self.local.state = ospx_state.State()
        return getattr(state, name)


if __name__ == '__main__':
    main()
