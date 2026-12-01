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

    Web Category Overrides (Security Profiles > Web Category Overrides): local re-categorisation of domains and URLs.

    The configuration (module PolicyRating) is exported to RATINGS_FILE by export.php:
        {
          "version": 1,
          "categories": [{"id": "local-1", "code": 129, "label": "Partner sites", "enabled": true}],
          "overrides":  [{"url": "example.com/shop", "host": "example.com", "path": "/shop",
                          "category": "shopping", "comment": "..."}],      (enabled entries only)
          "dns":        {"<web category>": ["<DNS filter list id>", ...]}  (lists that stand for the category)
        }
    Every engine asks this module first and uses the override's category instead of the list categories:
    proxy (urlcheck.py), flow (webfilter.py, compiled into the Lua scripts), DNS filter (ospolicy_bl.py),
    the flow block page (responder.py via urlcheck.py), Diagnostics (policy_diag lookup.py, ratings.py lookup).

    Most specific match wins: a URL entry (host + path prefix) on the host or a parent domain, then the host
    itself, then the nearest parent domain. A domain entry covers its subdomains. IPv4 / IPv6 are irrelevant (names).
    Local categories have the id "local-<n>" (n 1..127, stable) and the numeric code 128 + n (flow verdicts).

    CLI:  ratings.py lookup <host-or-url>     current rating: override (if any) and the list categories
          ratings.py original                 list categories of every override (by url), for the list page
"""

import ipaddress
import json
import os
import sqlite3
import sys
import urllib.parse

RATINGS_FILE = '/usr/local/etc/ospolicy_rating/ratings.json'
WEB_DB = '/var/db/ospolicy_proxy/categories.db'
WEB_CATALOG = '/usr/local/opnsense/scripts/policy_proxy/categories.json'
LOCAL_PREFIX = 'local-'
LOCAL_CODE_BASE = 128
MAX_PATH_SEGMENTS = 8


def is_local(category):
    return isinstance(category, str) and category.startswith(LOCAL_PREFIX)


def local_code(category):
    """ flow verdict code of a local category (128 + n), 0 when not a local category id """
    if is_local(category) and category[len(LOCAL_PREFIX):].isdigit():
        n = int(category[len(LOCAL_PREFIX):])
        if 0 < n < 128:
            return LOCAL_CODE_BASE + n
    return 0


def code_category(code):
    """ local category id of a flow verdict code (> 128), None otherwise """
    if isinstance(code, int) and LOCAL_CODE_BASE < code < 256:
        return '%s%d' % (LOCAL_PREFIX, code - LOCAL_CODE_BASE)
    return None


def is_address(host):
    try:
        ipaddress.ip_address(host.strip('[]'))
        return True
    except ValueError:
        return False


def split_url(value):
    """ host-or-url => (host, path): lower case host without port / trailing dot, path with query ('' for none) """
    value = (value or '').strip()
    if '://' not in value:
        value = 'http://' + value
    try:
        parts = urllib.parse.urlsplit(value)
        host = (parts.hostname or '').lower().rstrip('.')
    except ValueError:
        return '', ''
    path = parts.path or ''
    if parts.query:
        path += '?' + parts.query
    if path == '/':
        path = ''
    return host, path


def host_chain(host):
    """ the host and its parent domains down to two labels (addresses: only themselves) """
    if not host or is_address(host):
        return [host] if host else []
    labels = host.split('.')
    return ['.'.join(labels[i:]) for i in range(len(labels) - 1)] or [host]


def path_matches(path, prefix):
    """ case insensitive path prefix on a segment boundary: /shop matches /shop, /shop/x, /shop?x, not /shopping """
    path = (path or '').lower()
    prefix = prefix.lower().rstrip('/')
    if not prefix:
        return True
    return path == prefix or path.startswith(prefix + '/') or path.startswith(prefix + '?')


class Ratings:
    """ overrides and local categories, reloaded when the file changes (refresh()) """

    def __init__(self, path=RATINGS_FILE):
        self.path = path
        self.stamp = None
        self.hosts = {}
        self.urls = {}
        self.categories = []
        self.labels = {}
        self.dns = {}
        self.entries = []

    def refresh(self):
        """ :return: True when the data changed """
        try:
            st = os.stat(self.path)
            stamp = (st.st_ino, st.st_mtime, st.st_size)
        except OSError:
            stamp = None
        if stamp == self.stamp:
            return False
        self.stamp = stamp
        data = {}
        if stamp is not None:
            try:
                with open(self.path) as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                data = {}
        self.load(data if isinstance(data, dict) else {})
        return True

    def load(self, data):
        self.categories = [c for c in data.get('categories') or [] if isinstance(c, dict) and local_code(c.get('id'))]
        self.labels = dict((c['id'], c.get('label') or c['id']) for c in self.categories)
        enabled = set(c['id'] for c in self.categories if c.get('enabled', True))
        self.dns = data.get('dns') if isinstance(data.get('dns'), dict) else {}
        self.hosts = {}
        self.urls = {}
        self.entries = []
        for entry in data.get('overrides') or []:
            if not isinstance(entry, dict) or not entry.get('host') or not entry.get('category'):
                continue
            if is_local(entry['category']) and entry['category'] not in enabled:
                continue
            host = entry['host'].lower().rstrip('.')
            path = (entry.get('path') or '').rstrip('/')
            entry = dict(entry, host=host, path=path)
            self.entries.append(entry)
            if path:
                self.urls.setdefault(host, []).append(entry)
            else:
                self.hosts[host] = entry
        for items in self.urls.values():
            # the longest prefix first
            items.sort(key=lambda e: -len(e['path']))

    def match(self, host, path=''):
        """ :return: (entry, kind) of the most specific override (kind url | host | parent), (None, None) """
        if not self.entries or not host:
            return None, None
        host = host.lower().rstrip('.').strip('[]')
        chain = host_chain(host)
        if path:
            for h in chain:
                for entry in self.urls.get(h, ()):
                    if path_matches(path, entry['path']):
                        return entry, 'url'
        for idx, h in enumerate(chain):
            entry = self.hosts.get(h)
            if entry is not None:
                return entry, ('host' if idx == 0 else 'parent')
        return None, None

    def host_entries(self):
        """ domain entries (no path), for the DNS filter: [(host, category)] """
        return [(host, e['category']) for host, e in sorted(self.hosts.items()) if not is_address(host)]

    def dns_lists(self, category):
        """ DNS filter list ids that stand for a web category (a local category stands for itself) """
        if is_local(category):
            return [category]
        return list(self.dns.get(category) or [])


# -- list categories of the web category database (the proxy's UT1 lists), for lookups ----------------------

def web_db_categories(host, path=''):
    """ :return: (database present, [{'kind', 'key', 'categories'}], bit order) as urlcheck.py looks them up """
    try:
        db = sqlite3.connect('file:%s?mode=ro' % WEB_DB, uri=True)
    except sqlite3.Error:
        return False, [], []
    if not os.path.exists(WEB_DB):
        return False, [], []
    try:
        row = db.execute("SELECT v FROM meta WHERE k = 'categories'").fetchone()
        bits = json.loads(row[0]) if row else []
        hosts = host_chain(host)
        keys = [('domain', h) for h in hosts]
        segments = [s for s in path.split('?', 1)[0].split('/') if s][:MAX_PATH_SEGMENTS] if path else []
        for h in hosts:
            prefix = h
            for seg in segments:
                prefix = prefix + '/' + seg.lower()
                keys.append(('url', prefix))
        result = []
        for kind, key in keys:
            row = db.execute('SELECT c FROM %s WHERE k = ?' % ('d' if kind == 'domain' else 'u'), (key,)).fetchone()
            if row and row[0]:
                result.append({'kind': kind, 'key': key,
                               'categories': [c for i, c in enumerate(bits) if row[0] & (1 << i)]})
        return True, result, bits
    except (sqlite3.Error, ValueError):
        return False, [], []
    finally:
        db.close()


BROAD = ('adult', 'mixed_adult')


def effective_categories(keys, bits):
    """ the categories urlcheck.py uses: broad buckets only when no specific category is listed, in bit order """
    found = []
    for k in keys:
        for c in k['categories']:
            if c not in found:
                found.append(c)
    order = dict((c, i) for i, c in enumerate(bits))
    found.sort(key=lambda c: order.get(c, 999))
    specific = [c for c in found if c not in BROAD]
    return specific or found


def web_labels():
    try:
        with open(WEB_CATALOG) as fh:
            return dict((c['id'], c['label']) for c in json.load(fh).get('categories', []))
    except (OSError, ValueError, KeyError):
        return {}


def cmd_lookup(target):
    host, path = split_url(target)
    if not host:
        return {'status': 'error', 'message': 'invalid host'}
    ratings = Ratings()
    ratings.refresh()
    labels = web_labels()
    labels.update(ratings.labels)
    database, keys, bits = web_db_categories(host, path)
    original = effective_categories(keys, bits)
    entry, kind = ratings.match(host, path)
    result = {
        'status': 'ok', 'host': host, 'path': path, 'database': database,
        'original': [{'id': c, 'label': labels.get(c, c)} for c in original],
        'listed': keys,
        'override': None,
    }
    if entry is not None:
        result['override'] = {
            'url': entry.get('url') or entry['host'] + entry['path'], 'kind': kind, 'category': entry['category'],
            'label': labels.get(entry['category'], entry['category']), 'uuid': entry.get('uuid', ''),
        }
        result['rating'] = {'id': entry['category'], 'label': labels.get(entry['category'], entry['category'])}
    elif original:
        result['rating'] = {'id': original[0], 'label': labels.get(original[0], original[0])}
    else:
        result['rating'] = {'id': '', 'label': 'Unrated'}
    return result


def cmd_original():
    """ list categories of every configured override (enabled or not: read from the export's "all" list) """
    try:
        with open(RATINGS_FILE) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    labels = web_labels()
    result = {}
    for entry in (data.get('all') or data.get('overrides') or []):
        host, path = entry.get('host', ''), entry.get('path', '')
        if not host:
            continue
        database, keys, bits = web_db_categories(host, path)
        result[entry.get('url') or host + path] = [{'id': c, 'label': labels.get(c, c)}
                                                   for c in effective_categories(keys, bits)]
    return {'status': 'ok', 'original': result}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'lookup' and len(sys.argv) > 2:
        print(json.dumps(cmd_lookup(sys.argv[2])))
    elif cmd == 'original':
        print(json.dumps(cmd_original()))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: ratings.py lookup <host-or-url> | original'}))


if __name__ == '__main__':
    main()
