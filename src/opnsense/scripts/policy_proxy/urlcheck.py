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

    External ACL helper of the inspection proxy (concurrency protocol), one process answers for all listeners,
    the listener (http port of the listener, passed as acl argument) selects the profile:

        urlcheck.py block    input: <channel> <sni> <dst> <url> <local address> <listener>
                             OK = blocked by the web filter of the listener (message= reason for the block page)
                             a plain http request that would pass is blocked when its host name does not
                             resolve to the original destination: the filter judges the name, the proxy
                             connects to the address. Bumped https needs no such check, the server must present
                             a valid certificate for the name (sslproxy_cert_error deny). Server names judged
                             without decryption (certificate inspection, SNI only) can not be verified (known gap).
        urlcheck.py exempt   input: <channel> <sni> <dst> <local address> <listener>
                             OK = do not decrypt (SSL inspection exemption of the listener)
                             the server name must resolve to the original destination (local address of the
                             intercepted connection), a forged SNI is inspected instead of spliced

        urlcheck.py user     input: <client> <sni> <dst> <url> <method> <local address> <Sec-Fetch-Site> <listener> [sni]
                             actions that depend on the client (never cached, ttl=0): Warning, Authenticate and
                             category quotas. OK = deny, the tag selects the page (ospx_warn, ospx_auth,
                             ospx_quota, ospx_go = redirect after a valid Proceed, ospx_bad = invalid confirmation);
                             ERR = pass. With the "sni" argument (ssl_bump of connections that are not decrypted,
                             no page possible): OK = terminate. State (tokens, grants, quota): ospx_state.py.
                             Proceed: POST /__ospolicy__/proceed?t=<token> on the warned host, the token is bound
                             to client address, host and profile, one-time, and only grants what the page showed.

        urlcheck.py rewrite  url_rewrite_program (listeners whose web filter enforces safe search, search engines only):
                             input <channel> <url> ..., OK rewrite-url="<url with the engine's safe search
                             parameter>" (Google safe=active, Bing adlt=strict, DuckDuckGo kp=1, Yandex family=yes) or
                             ERR (unchanged). The client is not redirected, the proxy fetches the rewritten URL.

    Override (web filter profile option): a blocked category (not a URL filter entry) is left to the "user" helper,
    which passes it when the client holds an override grant (portal.py, after a sign-in of a member of the
    override groups or the override password) and otherwise shows the override page (tag ospx_ovr / ospx_ovp);
    without decryption (sni) the connection ends. Grants: ospx_state.py kind "override", scope cat:<category> or
    dom:<domain>, for the device (any user) or the signed-in user (scope user: a sign-in of another user on the
    device ends them).

    Every answer carries log=<verdict>:<reason>@<listener> for the access log (%ea) and the same verdict as
    transaction annotation ospx_wf= (block helper) or ospx_ssl= (exempt helper): both end up in the access log
    line (%{ospx_wf}note %{ospx_ssl}note), where Log & Report (scripts/policylog) reads the web filter and SSL
    inspection decisions of each connection.

    Web Category Overrides (scripts/policy_rating/ratings.py): the most specific override of the host / URL replaces
    the list categories (its category only, also a local category "local-<n>", which gets a bit after the
    database's categories); the file is checked with the database every CHECK_INTERVAL seconds.

    Test from a shell:  urlcheck.py lookup <host-or-url> [<local port>]
"""

import fnmatch
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.parse

import ospx_state

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_rating')
try:
    import ratings as _ratings
except ImportError:
    _ratings = None

PROFILES = '/usr/local/etc/ospolicy_proxy/profiles.json'
DB_FILE = '/var/db/ospolicy_proxy/categories.db'
CATALOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'categories.json')
CHECK_INTERVAL = 5
MAX_PATH_SEGMENTS = 8
IPV4 = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
RESOLVE_TTL = 60
RESOLVE_KEEP = 900
RESOLVE_CACHE_MAX = 4096
_resolved = {}


def normalize_ip(value):
    try:
        addr = ipaddress.ip_address((value or '').strip('[]').split('%', 1)[0])
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr


def _lookup(host):
    try:
        return {normalize_ip(info[4][0]) for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return set()


def _near(addr, addrs):
    """ exact match, or the same /24 (IPv4) or /48 (IPv6): CDN answers rotate within their networks """
    prefix = 24 if addr.version == 4 else 48
    net = ipaddress.ip_network('%s/%d' % (addr, prefix), strict=False)
    return any(a is not None and a.version == addr.version and a in net for a in addrs)


def resolves_to(host, address):
    """ :return: True when host is address or resolves to (the network of) address.
    Answers of a host are kept for RESOLVE_KEEP seconds: CDN answers rotate and a client may still use
    an address it got before the last refresh.
    """
    target = normalize_ip(address)
    if target is None or not host:
        return False
    if normalize_ip(host) is not None:
        return normalize_ip(host) == target
    now = time.time()
    entry = _resolved.get(host)
    if entry is None:
        if len(_resolved) >= RESOLVE_CACHE_MAX:
            _resolved.clear()
        entry = _resolved[host] = {'checked': 0, 'addrs': {}}
    addrs = entry['addrs']
    if now - entry['checked'] >= RESOLVE_TTL or not _near(target, addrs):
        entry['checked'] = now
        for addr in _lookup(host):
            addrs[addr] = now
    for addr in [a for a, seen in addrs.items() if now - seen > RESOLVE_KEEP]:
        del addrs[addr]
    return _near(target, addrs)


class Store:
    def __init__(self):
        self.profiles_stamp = None
        self.db_stamp = 'init'      # differs from every stamp, also from None (no database)
        self.db = None
        self.bits = {}
        self.labels = {}
        self.listeners = {}
        self.next_check = 0
        self.raw_mask = 0
        self.ratings = _ratings.Ratings() if _ratings is not None else None
        self.override = None        # (entry, kind) of the last categories() lookup, None without override
        self.list_bits = {}

    def refresh(self):
        now = time.time()
        if now < self.next_check:
            return
        self.next_check = now + CHECK_INTERVAL
        try:
            st = os.stat(DB_FILE)
            stamp = (st.st_ino, st.st_mtime)
        except OSError:
            stamp = None
        if stamp != self.db_stamp:
            self.db_stamp = stamp
            if self.db is not None:
                self.db.close()
                self.db = None
            self.list_bits = {}
            if stamp is not None:
                try:
                    self.db = sqlite3.connect('file:%s?mode=ro' % DB_FILE, uri=True)
                    self.db.execute('PRAGMA cache_size=-4096')
                    row = self.db.execute("SELECT v FROM meta WHERE k = 'categories'").fetchone()
                    self.list_bits = {cat: idx for idx, cat in enumerate(json.loads(row[0]))} if row else {}
                except sqlite3.Error:
                    self.db = None
            if not self.list_bits:
                # no database: the catalogue's order (overrides to list categories still work)
                try:
                    with open(CATALOG_FILE) as fh:
                        self.list_bits = {c['id']: idx for idx, c in enumerate(json.load(fh).get('categories', []))}
                except (OSError, ValueError, KeyError):
                    self.list_bits = {}
            self.profiles_stamp = 'reload'  # masks depend on the bit order of the database
            self._local_bits()
        if self.ratings is not None and self.ratings.refresh():
            self._local_bits()
            self.profiles_stamp = 'reload'  # new local categories change the masks
        try:
            pstamp = os.stat(PROFILES).st_mtime
        except OSError:
            pstamp = None
        if pstamp != self.profiles_stamp:
            self.profiles_stamp = pstamp
            self.load_profiles()

    def _local_bits(self):
        """ bits of the database (or catalogue) categories, then the local categories of the rating overrides """
        self.bits = dict(self.list_bits)
        if self.ratings is not None:
            for cat in self.ratings.categories:
                if cat['id'] not in self.bits:
                    self.bits[cat['id']] = len(self.bits)

    def mask(self, categories):
        result = 0
        for cat in categories or []:
            if cat in self.bits:
                result |= 1 << self.bits[cat]
        return result

    def load_profiles(self):
        try:
            with open(PROFILES) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = {}
        self.labels = dict(data.get('labels', {}))
        if self.ratings is not None:
            self.labels.update(self.ratings.labels)
        self.listeners = {}
        listeners = data.get('listeners') or {}
        for port, cfg in (listeners.items() if isinstance(listeners, dict) else []):
            wf = cfg.get('webfilter') or None
            ssl = cfg.get('ssl') or None
            entry = {'webfilter': None, 'ssl': None}
            if wf:
                rules = []
                for action, kind, pattern in wf.get('urls', []):
                    try:
                        rules.append((action, kind, pattern, re.compile(pattern, re.I) if kind == 'regex' else None))
                    except re.error:
                        continue
                quota = {}
                for cat, seconds in (wf.get('quota') or {}).items():
                    if cat in self.bits and isinstance(seconds, int) and seconds > 0:
                        quota[cat] = seconds
                entry['webfilter'] = {
                    'uuid': wf.get('uuid', ''),
                    'name': wf.get('name', ''),
                    'policies': wf.get('policies', ''),
                    'block': self.mask(wf.get('block')),
                    'monitor': self.mask(wf.get('monitor')),
                    'warn': self.mask(wf.get('warning')),
                    'auth': self.mask(wf.get('authenticate')),
                    'quota': quota,
                    'quota_mask': self.mask(list(quota)),
                    'warn_duration': int(wf.get('warn_duration') or 300),
                    'per_domain': wf.get('warning_prompt') == 'per-domain',
                    'rules': rules,
                    'override': wf.get('override') or None,
                    # Authenticate: category => groups allowed to sign in (portal.py enforces, the page shows them)
                    'auth_groups': wf.get('auth_groups') if isinstance(wf.get('auth_groups'), dict) else {},
                }
            if ssl:
                entry['ssl'] = {
                    'mask': self.mask(ssl.get('exempt_categories')),
                    'hosts': [h.lower() for h in ssl.get('exempt_hosts', [])],
                }
            self.listeners[str(port)] = entry

    def categories(self, host, path):
        """ :return: category bitmask of host (and parent domains) and url prefixes, broad categories dropped when a
            specific one is set (effective()); raw_mask keeps every list of the last lookup """
        self.raw_mask = 0
        self.override = None
        if not host:
            return 0
        if self.ratings is not None:
            entry, kind = self.ratings.match(host, path)
            if entry is not None and entry['category'] in self.bits:
                # local rating: its category replaces the lists (raw_mask stays the lists' for lookups)
                self.override = (entry, kind)
                if self.db is not None and self.lookup_lists:
                    self._list_mask(host, path)
                return 1 << self.bits[entry['category']]
        if self.db is None:
            return 0
        mask = self._list_mask(host, path)
        return self.effective(mask) if mask is not None else 0

    lookup_lists = False    # also compute raw_mask of an overridden host (lookup from the shell)

    def _list_mask(self, host, path):
        """ :return: category bitmask of the lists (host, parent domains, url prefixes), None on errors """
        hosts = [host]
        if not IPV4.match(host) and ':' not in host:
            labels = host.split('.')
            hosts = ['.'.join(labels[i:]) for i in range(len(labels) - 1)] or [host]
        keys = list(hosts)
        mask = 0
        try:
            rows = self.db.execute(
                'SELECT c FROM d WHERE k IN (%s)' % ','.join('?' * len(keys)), keys
            ).fetchall()
            for row in rows:
                mask |= row[0]
            segments = [s for s in path.split('/') if s][:MAX_PATH_SEGMENTS] if path else []
            if segments:
                ukeys = []
                for h in hosts:
                    prefix = h
                    for seg in segments:
                        prefix = prefix + '/' + seg
                        ukeys.append(prefix)
                rows = self.db.execute(
                    'SELECT c FROM u WHERE k IN (%s)' % ','.join('?' * len(ukeys)), ukeys
                ).fetchall()
                for row in rows:
                    mask |= row[0]
        except sqlite3.Error:
            return None
        self.raw_mask = mask
        return mask

    # broad content buckets of UT1: "adult" (a catch-all of millions of domains that also lists casinos, dating,
    # lingerie, ...) and "mixed_adult". A site has one category, like in the reference: when a host / URL has
    # at least one specific category, the broad ones are dropped (for the action, the page and the log); they
    # only decide for a site that is in broad lists only. Security categories (malware, phishing, ...) are
    # specific and always take part: the strictest action of the remaining categories wins.
    BROAD = ('adult', 'mixed_adult')

    def effective(self, mask):
        """ :return: mask without the broad categories when a specific one is set """
        broad = 0
        for cat in self.BROAD:
            if cat in self.bits:
                broad |= 1 << self.bits[cat]
        return mask & ~broad if mask & ~broad else mask

    def first_category(self, mask):
        found = [cat for cat, bit in self.bits.items() if mask & (1 << bit)]
        specific = [cat for cat in found if cat not in self.BROAD]
        return (specific or found or [''])[0]

    def all_categories(self, mask):
        """ :return: categories of mask, the specific ones first """
        found = [cat for cat, bit in self.bits.items() if mask & (1 << bit)]
        return [c for c in found if c not in self.BROAD] + [c for c in found if c in self.BROAD]


def host_matches(host, pattern):
    return host == pattern or host.endswith('.' + pattern)


def rule_matches(kind, pattern, compiled, host, path):
    full = host + path
    if kind == 'regex':
        return compiled.search(full) is not None
    if kind == 'wildcard':
        return fnmatch.fnmatchcase(host, pattern) or fnmatch.fnmatchcase(full, pattern)
    pattern = pattern.lower()
    for prefix in ('http://', 'https://'):
        if pattern.startswith(prefix):
            pattern = pattern[len(prefix):]
    if '/' in pattern:
        phost, ppath = pattern.split('/', 1)
        return host_matches(host, phost) and path.startswith('/' + ppath)
    return host_matches(host, pattern)


def split_target(sni, dst, url):
    """ :return: (host, path) of the request, the SNI wins over the IP of a not yet decrypted connection """
    host = ''
    path = ''
    if url and '://' in url:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ''
        path = parsed.path or ''
        if parsed.query:
            path += '?' + parsed.query
    if sni and (not host or IPV4.match(host) or ':' in host):
        host = sni
    if not host:
        host = dst or ''
        if url and '://' not in url and not host:
            host = url.rsplit(':', 1)[0]
    host = host.strip('[]').lower().rstrip('.')
    return host, path


def quote(text):
    return '"%s"' % str(text).replace('\\', '').replace('"', "'")


def check_block(store, port, sni, dst, url, local=None):
    """ local: original destination address, None skips the host / destination check (lookup from the shell) """
    listener = store.listeners.get(port)
    if not listener or not listener['webfilter']:
        return False, 'none'
    host, path = split_target(sni, dst, url)
    if not host:
        return False, 'none'
    hit, reason = block_verdict(store, listener['webfilter'], host, path)
    if not hit and local is not None and url[:7].lower() == 'http://' and not resolves_to(host, local):
        return True, 'block:mismatch'
    return hit, reason


def block_verdict(store, wf, host, path):
    for action, kind, pattern, compiled in wf['rules']:
        if rule_matches(kind, pattern, compiled, host, path):
            if action == 'block':
                return True, 'block:url'
            elif action == 'monitor':
                return False, 'monitor:url'
            return False, 'allow:url'
    mask = store.categories(host, path)
    if mask & wf['block']:
        if wf.get('override'):
            # decided per client (grant or override page) by the "user" helper
            return False, 'override:' + store.first_category(mask & wf['block'])
        return True, 'block:' + store.first_category(mask & wf['block'])
    # decided per client by the "user" helper (ospx_user acl, evaluated after this one)
    if mask & wf['auth']:
        return False, 'auth:' + store.first_category(mask & wf['auth'])
    if mask & wf['warn']:
        return False, 'warn:' + store.first_category(mask & wf['warn'])
    if mask & wf['monitor']:
        return False, 'monitor:' + store.first_category(mask & wf['monitor'])
    return False, 'pass:' + (store.first_category(mask) or 'unrated')


def check_exempt(store, port, sni, dst, local=None):
    """ local: original destination address, None skips the check (lookup from the shell) """
    listener = store.listeners.get(port)
    if not listener or not listener['ssl']:
        return False, 'none'
    ssl = listener['ssl']
    host, _ = split_target(sni, dst, '')
    if not host:
        return False, 'none'
    hit, reason = exempt_verdict(store, ssl, host)
    if hit and local is not None and not resolves_to(host, local):
        return False, 'inspect:mismatch'
    return hit, reason


def exempt_verdict(store, ssl, host):
    for pattern in ssl['hosts']:
        if ('*' in pattern and fnmatch.fnmatchcase(host, pattern)) or host_matches(host, pattern.lstrip('*.')):
            return True, 'exempt:host'
    mask = store.categories(host, '')
    if mask & ssl['mask']:
        return True, 'exempt:' + store.first_category(mask & ssl['mask'])
    return False, 'inspect'


# -------------------------------------------------------------------------------------------------------------
# Warning / Authenticate / Quota ("user" helper)
# -------------------------------------------------------------------------------------------------------------

PORTAL_PREFIX = '/__ospolicy__/'
# second level labels under which domains are registered (co.uk, com.au, ...), for the per-domain scope
SLD = {'ac', 'co', 'com', 'edu', 'gob', 'go', 'gov', 'mil', 'ne', 'net', 'nic', 'or', 'org'}
# characters kept in values shown on the pages (squid html-escapes %o / %U, notes are kept to plain text)
PAGE_TEXT = re.compile(r'[^A-Za-z0-9 _.,:;()/+#@-]')


def base_domain(host):
    """ :return: registered domain of host (example.com for www.example.com, example.co.uk), addresses as is """
    if IPV4.match(host) or ':' in host:
        return host
    labels = host.split('.')
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in SLD:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def page_text(value, limit=200):
    return PAGE_TEXT.sub(' ', str(value).replace('&', 'and'))[:limit].strip() or '-'


def fmt_duration(seconds):
    seconds = int(seconds)
    if seconds % 3600 == 0:
        return '%d hour%s' % (seconds // 3600, '' if seconds == 3600 else 's')
    if seconds % 60 == 0:
        return '%d minute%s' % (seconds // 60, '' if seconds == 60 else 's')
    return '%d seconds' % seconds


def scopes_for(wf, host, cats):
    if wf['per_domain']:
        return ['dom:' + base_domain(host)]
    return ['cat:' + c for c in cats]


def user_verdict(store, state, wf, client, host, path, url, port, ctx):
    """ :return: (kind, info) kind = None (pass, nothing to log), pass, warn, auth, quota """
    for action, kind, pattern, compiled in wf['rules']:
        if rule_matches(kind, pattern, compiled, host, path):
            return None, None       # URL filter entries decide on their own (block helper)
    mask = store.categories(host, path)
    if not mask:
        return None, None
    profile = wf['uuid']
    passed = []
    if mask & wf['block']:
        ovr = wf.get('override')
        if not ovr:
            return None, None
        cats = store.all_categories(mask & wf['block'])
        scopes = ['dom:' + base_domain(host)] if ovr.get('target') == 'domain' else ['cat:' + c for c in cats]
        granted = state.granted(profile, client, 'override', scopes)
        missing = [x for x in scopes if x not in granted]
        if missing:
            if ctx == 'sni':
                return 'override', {'cats': cats}
            shown = cats if ovr.get('target') == 'domain' else [x[4:] for x in missing]
            token = state.issue('override', profile, client, host, missing, shown, url, port)
            return 'override', {'cats': shown, 'token': token}
        users = state.granted_users(profile, client, 'override', scopes)
        return 'ovrpass', {'cats': cats, 'user': users[0] if users else ''}
    for kind, bits in (('auth', wf['auth']), ('warn', wf['warn'])):
        cats = store.all_categories(mask & bits)
        if not cats:
            continue
        scopes = scopes_for(wf, host, cats)
        granted = state.granted(profile, client, kind, scopes)
        missing = [s for s in scopes if s not in granted]
        if missing:
            if ctx == 'sni':
                return kind, {'cats': cats}
            if wf['per_domain']:
                shown = cats
            else:
                shown = [s[4:] for s in missing]
            token = state.issue(kind, profile, client, host, missing if not wf['per_domain'] else scopes,
                                shown, url, port)
            return kind, {'cats': shown, 'token': token}
        passed.append(cats[0])
    # quota: categories with a daily time limit (not blocked; after warning / authentication)
    for cat in store.all_categories(mask & wf['quota_mask']):
        limit = wf['quota'][cat]
        if state.quota_used(profile, client, cat) >= limit:
            return 'quota', {'cats': [cat], 'limit': limit}
        state.quota_use(profile, client, cat)
    if passed:
        return 'pass', {'cats': passed}
    return None, None


def proceed(store, state, wf, client, host, path, method, site, port):
    """ POST /__ospolicy__/proceed?t=<token> on the warned host: grant what the page showed, redirect back """
    query = urllib.parse.parse_qs(path.split('?', 1)[1] if '?' in path else '')
    token = (query.get('t') or [''])[0]
    info = state.peek(token)
    reason = None
    if method != 'POST':
        reason = 'method'
    elif site not in ('', 'same-origin'):
        reason = 'cross-site'
    elif info is None:
        reason = 'token'
    elif info['kind'] != 'warn' or info['client'] != client or info['host'] != host or info['profile'] != wf['uuid']:
        reason = 'binding'
    if reason is not None:
        # refused confirmations replace the "warn" verdict of the block helper (no security event)
        return 'OK tag=ospx_bad message=%s log=invalid:%s@%s ospx_wf=invalid:%s@%s' % (
            quote('invalid confirmation'), reason, port, reason, port)
    info = state.consume(token)
    if info is None:
        return 'OK tag=ospx_bad message=%s log=invalid:token@%s ospx_wf=invalid:token@%s' % (
            quote('invalid confirmation'), port, port)
    duration = wf['warn_duration']
    state.grant(wf['uuid'], client, 'warn', info['scopes'], duration)
    cat = (info['categories'] or [''])[0]
    return 'OK tag=ospx_go message=%s log=proceed:%s@%s ospx_wf=proceed:%s/%d@%s' % (
        quote(info['url']), cat, port, cat, duration, port)


def answer_user(store, state, fields):
    """ fields: <client> <sni> <dst> <url> <method> <local> <Sec-Fetch-Site> <listener> [sni] """
    values = [unquote(f) for f in fields]
    if len(values) < 8:
        return 'ERR'
    client_raw, sni, dst, url, method, _local, site, port = values[:8]
    ctx = values[8] if len(values) > 8 else ''
    listener = store.listeners.get(port)
    wf = listener['webfilter'] if listener else None
    if not wf or not (wf['warn'] or wf['auth'] or wf['quota_mask'] or wf.get('override')):
        return 'ERR'
    client = str(normalize_ip(client_raw) or client_raw)
    host, path = split_target(sni, dst, url)
    if not host:
        return 'ERR'
    site = site.lower()
    if ctx != 'sni':
        if method == 'CONNECT':
            return 'ERR'        # not decrypted yet (bumped later) or certificate inspection (ssl_bump "sni")
        if path.startswith(PORTAL_PREFIX + 'proceed'):
            return proceed(store, state, wf, client, host, path, method, site, port)
        if path.startswith(PORTAL_PREFIX + 'override'):
            # override form, answered by the portal, which logs the outcome itself (with the user name); this verdict
            # replaces the block helper's "override" annotation (no second event for the form)
            return 'ERR log=ovrlogin@%s ospx_wf=ovrlogin:@%s' % (port, port)
        if path.startswith(PORTAL_PREFIX + 'login'):
            # login form, answered by the portal, which logs the outcome itself (user, groups, categories unlocked);
            # no second event for the form
            return 'ERR log=authlogin@%s ospx_wf=authlogin:@%s' % (port, port)
        if path.startswith(PORTAL_PREFIX):
            return 'ERR'
    kind, info = user_verdict(store, state, wf, client, host, path, url, port, ctx)
    if kind is None:
        return 'ERR'
    cat = info['cats'][0]
    labels = ', '.join(store.labels.get(c, c) for c in info['cats'])
    if kind == 'pass':
        return 'ERR log=pass:%s@%s ospx_wf=pass:%s@%s' % (cat, port, cat, port)
    if kind == 'ovrpass':
        # allowed by an override grant: logged (with the user who signed in)
        who = urllib.parse.quote((info['user'] or '-').replace(',', ' '), safe='')
        return 'ERR log=ovrpass:%s@%s ospx_wf=ovrpass:%s/%s@%s' % (cat, port, cat, who, port)
    if ctx == 'sni':
        # no page without decryption: the connection is ended (a grant from an http page still passes)
        return 'OK log=block:%s@%s ospx_wf=block:%s@%s' % (cat, port, cat, port)
    common = 'message=%s ospx_wfp_=%s ospx_pol_=%s' % (
        quote(page_text(labels)), quote(page_text(wf['name'])), quote(page_text(wf['policies'] or '-')))
    if kind == 'override':
        ovr = wf['override']
        tag = 'ospx_ovp' if ovr.get('auth') == 'password' else 'ospx_ovr'
        scope = base_domain(host) if ovr.get('target') == 'domain' else (
            'this category' if len(info['cats']) == 1 else 'these categories')
        where = 'from this device' if ovr.get('scope') != 'user' else 'for you on this device'
        return 'OK tag=%s %s ospx_tok_=%s ospx_dur_=%s ospx_scope_=%s ospx_where_=%s log=override:%s@%s ospx_wf=override:%s@%s' % (
            tag, common, info['token'], quote(fmt_duration(ovr.get('duration', 900))), quote(page_text(scope)),
            quote(where), cat, port, cat, port)
    if kind == 'quota':
        return 'OK tag=ospx_quota %s ospx_qt_=%s log=quota:%s@%s ospx_wf=quota:%s@%s' % (
            common, quote(fmt_duration(info['limit'])), cat, port, cat, port)
    tag = 'ospx_warn' if kind == 'warn' else 'ospx_auth'
    scope = base_domain(host) if wf['per_domain'] else ('this category' if len(info['cats']) == 1 else 'these categories')
    # the groups allowed to sign in are never shown to the client (they reveal the directory structure)
    extra = ''
    return 'OK tag=%s %s ospx_tok_=%s ospx_dur_=%s ospx_scope_=%s%s log=%s:%s@%s ospx_wf=%s:%s@%s' % (
        tag, common, info['token'], quote(fmt_duration(wf['warn_duration'])), quote(page_text(scope)), extra,
        kind, cat, port, kind, cat, port)


# safe search per search engine: host pattern, paths of the searches, parameter forced on
SAFE_SEARCH = (
    (re.compile(r'(^|\.)google\.[a-z]{2,3}(\.[a-z]{2})?$'), ('/search', '/images', '/webhp', '/imgres', '/complete/search'),
     'safe', 'active'),
    (re.compile(r'(^|\.)bing\.com$'), ('/search', '/images/search', '/videos/search', '/news/search', '/shop'),
     'adlt', 'strict'),
    (re.compile(r'(^|\.)duckduckgo\.com$'), None, 'kp', '1'),
    (re.compile(r'(^|\.)yandex\.[a-z]{2,3}(\.[a-z]{2})?$'), ('/search', '/images/search', '/video/search'),
     'family', 'yes'),
)


def safe_search_url(url):
    """ :return: url with the search engine's safe search parameter, None when nothing changes """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or '').lower().rstrip('.')
    for pattern, paths, key, value in SAFE_SEARCH:
        if not pattern.search(host):
            continue
        path = parts.path or '/'
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if paths is None:
            # DuckDuckGo: every search (q=) on any path, the html / lite versions also post the query
            if not any(k == 'q' for k, _ in query) and not re.match(r'^/(html|lite)(/|$)', path):
                return None
        elif not any(path == p or path.startswith(p + '/') for p in paths):
            return None
        if (key, value) in query and sum(1 for k, _ in query if k == key) == 1:
            return None
        query = [(k, v) for k, v in query if k != key] + [(key, value)]
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), parts.fragment))
    return None


def answer_rewrite(fields):
    url = fields[0] if fields else ''
    new = safe_search_url(url)
    if new is None:
        return 'ERR'
    return 'OK rewrite-url=%s' % quote(new)


def unquote(value):
    value = urllib.parse.unquote(value)
    return '' if value == '-' else value


def answer(store, mode, fields):
    """ fields: block <sni> <dst> <url> <local> <listener>, exempt <sni> <dst> <local> <listener> (listener = acl argument) """
    values = [unquote(f) for f in fields]
    port = values[-1] if values else ''
    sni = values[0] if len(values) > 1 else ''
    dst = values[1] if len(values) > 2 else ''
    url = values[2] if mode == 'block' and len(values) > 3 else ''
    if mode == 'block':
        local = values[3] if len(values) > 4 else ''
        hit, reason = check_block(store, port, sni, dst, url, local)
        if hit:
            cat = reason.split(':', 1)[1]
            label = {'url': 'URL filter', 'mismatch': 'Host name does not match the server address'}.get(
                cat, store.labels.get(cat, cat))
            return 'OK message=%s log=%s@%s ospx_wf=%s@%s' % (quote(label), reason, port, reason, port)
        return 'ERR log=%s@%s ospx_wf=%s@%s' % (reason, port, reason, port)
    local = values[2] if len(values) > 3 else ''
    hit, reason = check_exempt(store, port, sni, dst, local)
    return ('OK' if hit else 'ERR') + ' log=%s@%s ospx_ssl=%s@%s' % (reason, port, reason, port)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'block'
    store = Store()
    state = ospx_state.State() if mode == 'user' else None
    if mode == 'lookup':
        store.next_check = 0
        store.lookup_lists = True
        store.refresh()
        target = sys.argv[2] if len(sys.argv) > 2 else ''
        port = sys.argv[3] if len(sys.argv) > 3 else ''
        url = target if '://' in target else 'http://' + target
        host, path = split_target('', '', url)
        mask = store.categories(host, path)
        listed = store.raw_mask
        result = {
            'host': host, 'path': path,
            'categories': [c for c, b in store.bits.items() if mask & (1 << b)],
            # every list of the host, also broad ones dropped because of a specific category
            'listed': [c for c, b in store.bits.items() if listed & (1 << b)],
            'database': store.db is not None,
        }
        if store.override is not None:
            entry, kind = store.override
            result['override'] = {'url': entry.get('url') or entry['host'] + entry.get('path', ''), 'kind': kind,
                                  'category': entry['category'],
                                  'label': store.labels.get(entry['category'], entry['category'])}
            result['listed_effective'] = [c for c, b in store.bits.items() if store.effective(listed) & (1 << b)]
        if port:
            result['block'] = check_block(store, port, '', '', url)
            result['exempt'] = check_exempt(store, port, host, '')
        print(json.dumps(result))
        return
    for line in sys.stdin:
        fields = line.split()
        if not fields:
            continue
        channel = fields[0]
        try:
            store.refresh()
            if mode == 'user':
                result = answer_user(store, state, fields[1:])
            elif mode == 'rewrite':
                result = answer_rewrite(fields[1:])
            else:
                result = answer(store, mode, fields[1:])
        except Exception as e:
            if mode == 'user':
                # fail open (pass), like an unknown category; a broken state file is reopened
                state.close()
                result = 'ERR log=error:%s' % urllib.parse.quote(str(e)[:120])
            elif mode == 'rewrite':
                result = 'ERR'
            else:
                result = 'BH message=%s' % quote(e)
        sys.stdout.write('%s %s\n' % (channel, result))
        sys.stdout.flush()


if __name__ == '__main__':
    main()
