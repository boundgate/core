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

    Download the web category lists (UT1, CC BY-SA 4.0) and compile them into a sqlite database
    used by urlcheck.py:
        d(k host, c category bitmask)        domains, a host matches itself and its parent domains
        u(k host/path, c category bitmask)   url prefixes
    The category bit is the position in categories.json. The new database replaces the old one atomically,
    the helpers notice the new file by its inode.

    update_categories.py [--force]   prints a json status
"""

import fcntl
import grp
import json
import os
import sqlite3
import ssl
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
from product_helper import user_agent  # noqa: E402

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.join(SCRIPT_DIR, 'categories.json')
SETTINGS = '/usr/local/etc/ospolicy_proxy/settings.json'
DB_DIR = '/var/db/ospolicy_proxy'
DB_FILE = os.path.join(DB_DIR, 'categories.db')
ARCHIVE = os.path.join(DB_DIR, 'categories.tar.gz')
STATUS = os.path.join(DB_DIR, 'categories.status.json')
LOCK = '/var/run/ospolicy_proxy_categories.lock'
MAX_DOWNLOAD = 200 * 1024 * 1024          # the UT1 archive is about 20 MB
MAX_DOWNLOAD_SECONDS = 1800
MAX_MEMBER = 512 * 1024 * 1024            # uncompressed size of one list
MAX_ROWS = 20000000                       # domains + urls in the database
GZIP_MAGIC = b'\x1f\x8b'


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """ follow redirects only to https:// """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != 'https':
            raise urllib.error.URLError('redirect to a non-https address refused: %s' % newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != 'https' or not parts.hostname:
        raise ValueError('the category list address must be an https:// URL')


def write_status(status):
    tmp = STATUS + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(status, fh)
    os.chmod(tmp, 0o644)
    os.rename(tmp, STATUS)


def read_status():
    try:
        with open(STATUS) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def download(url, last_modified, force):
    """ :return: (changed, last_modified) """
    check_url(url)
    req = urllib.request.Request(url, headers={'User-Agent': user_agent('proxy')})
    if last_modified and not force and os.path.isfile(ARCHIVE) and os.path.isfile(DB_FILE):
        req.add_header('If-Modified-Since', last_modified)
    opener = urllib.request.build_opener(
        HttpsOnlyRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    tmp = ARCHIVE + '.part'
    try:
        with opener.open(req, timeout=120) as resp:
            if urllib.parse.urlsplit(resp.geturl()).scheme.lower() != 'https':
                raise ValueError('download ended on a non-https address')
            length = resp.headers.get('Content-Length')
            if length and length.isdigit() and int(length) > MAX_DOWNLOAD:
                raise ValueError('the category archive is larger than %d MB' % (MAX_DOWNLOAD // 1048576))
            deadline = time.time() + MAX_DOWNLOAD_SECONDS
            total = 0
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    if total == 0 and not chunk.startswith(GZIP_MAGIC):
                        raise ValueError('the category archive is not gzip compressed')
                    total += len(chunk)
                    if total > MAX_DOWNLOAD:
                        raise ValueError('the category archive is larger than %d MB' % (MAX_DOWNLOAD // 1048576))
                    if time.time() > deadline:
                        raise ValueError('the category download took too long')
                    out.write(chunk)
            if total == 0:
                raise ValueError('the category archive is empty')
            os.chmod(tmp, 0o600)
            os.rename(tmp, ARCHIVE)
            return True, resp.headers.get('Last-Modified', '')
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return False, last_modified
        raise
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def normalize_host(line):
    line = line.strip().lower()
    if not line or line.startswith('#'):
        return None
    if line.startswith('www.') and line.count('.') > 1:
        line = line[4:]
    return line.rstrip('.')


def normalize_url(line):
    line = line.strip().lower()
    if not line or line.startswith('#'):
        return None
    for prefix in ('http://', 'https://'):
        if line.startswith(prefix):
            line = line[len(prefix):]
    if line.startswith('www.') and line.count('.') > 1:
        line = line[4:]
    return line.rstrip('/')


def build(catalog):
    bits = {cat['id']: idx for idx, cat in enumerate(catalog['categories'])}
    tmp_db = DB_FILE + '.new'
    if os.path.exists(tmp_db):
        os.unlink(tmp_db)
    con = sqlite3.connect(tmp_db)
    con.execute('PRAGMA journal_mode=OFF')
    con.execute('PRAGMA synchronous=OFF')
    con.execute('PRAGMA cache_size=-32768')
    con.execute('CREATE TABLE d (k TEXT PRIMARY KEY, c INTEGER NOT NULL) WITHOUT ROWID')
    con.execute('CREATE TABLE u (k TEXT PRIMARY KEY, c INTEGER NOT NULL) WITHOUT ROWID')
    con.execute('CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)')
    counts = {}
    rows = 0
    with tarfile.open(ARCHIVE, 'r:gz') as tar:
        for member in tar:
            parts = member.name.split('/')
            if len(parts) != 3 or not member.isfile() or parts[2] not in ('domains', 'urls'):
                continue
            if member.size > MAX_MEMBER:
                raise ValueError('list %s is too large' % member.name)
            category = parts[1]
            if category not in bits:
                continue
            mask = 1 << bits[category]
            table = 'd' if parts[2] == 'domains' else 'u'
            norm = normalize_host if table == 'd' else normalize_url
            fh = tar.extractfile(member)
            batch = []
            count = 0
            for raw in fh:
                key = norm(raw.decode('utf-8', 'ignore'))
                if key and len(key) <= 1024:
                    batch.append((key, mask))
                    count += 1
                    rows += 1
                    if rows > MAX_ROWS:
                        raise ValueError('the category lists have more than %d entries' % MAX_ROWS)
                    if len(batch) >= 50000:
                        con.executemany(
                            'INSERT INTO %s VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET c = c | excluded.c' % table,
                            batch
                        )
                        batch = []
            if batch:
                con.executemany(
                    'INSERT INTO %s VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET c = c | excluded.c' % table, batch
                )
            counts[category] = counts.get(category, 0) + count
            con.commit()
    domains = con.execute('SELECT count(*) FROM d').fetchone()[0]
    urls = con.execute('SELECT count(*) FROM u').fetchone()[0]
    con.execute("INSERT INTO meta VALUES ('built', ?)", (str(int(time.time())),))
    con.execute("INSERT INTO meta VALUES ('categories', ?)", (json.dumps([c['id'] for c in catalog['categories']]),))
    con.commit()
    con.close()
    # read by the url helpers, which run as the proxy user
    try:
        os.chown(tmp_db, 0, grp.getgrnam('proxy').gr_gid)
        os.chmod(tmp_db, 0o640)
    except (KeyError, OSError):
        os.chmod(tmp_db, 0o644)
    os.rename(tmp_db, DB_FILE)
    return domains, urls, counts


def main():
    force = '--force' in sys.argv
    os.umask(0o077)
    os.makedirs(DB_DIR, mode=0o755, exist_ok=True)
    os.chmod(DB_DIR, 0o755)
    if os.path.exists(ARCHIVE):
        os.chmod(ARCHIVE, 0o600)
    lock = open(LOCK, 'a+')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print(json.dumps({'status': 'busy'}))
        return
    with open(CATALOG) as fh:
        catalog = json.load(fh)
    url = catalog['source']['url']
    try:
        with open(SETTINGS) as fh:
            url = json.load(fh).get('categories_url') or url
    except (OSError, ValueError):
        pass

    status = read_status()
    status['url'] = url
    status['checked'] = int(time.time())
    try:
        changed, last_modified = download(url, status.get('last_modified', ''), force)
        if changed or force or not os.path.isfile(DB_FILE):
            started = time.time()
            domains, urls, counts = build(catalog)
            status.update({
                'last_modified': last_modified,
                'updated': int(time.time()),
                'domains': domains,
                'urls': urls,
                'per_category': counts,
                'build_seconds': round(time.time() - started, 1),
            })
        status['error'] = ''
        status['status'] = 'ok'
    except Exception as e:
        status['error'] = str(e)
        status['status'] = 'error'
    write_status(status)
    if status['status'] == 'ok' and status.get('updated', 0) >= status['checked']:
        rebuild_flow_index()
    print(json.dumps(status))


FLOW_INDEX = '/usr/local/opnsense/scripts/policy_ips/webfilter.py'
IPS_CONF_DIR = '/usr/local/etc/policy_ips'


def rebuild_flow_index():
    """ new database: flow-based web filters (IPS instances with a web filter profile) need a new host index,
        built in the background, the instances reload when it is done """
    if not os.path.isfile(FLOW_INDEX) or not os.path.isdir(IPS_CONF_DIR):
        return
    for name in os.listdir(IPS_CONF_DIR):
        try:
            with open(os.path.join(IPS_CONF_DIR, name, 'instance.json')) as fh:
                if json.load(fh).get('webfilter'):
                    break
        except (OSError, ValueError):
            continue
    else:
        return
    import subprocess
    subprocess.Popen([sys.executable, FLOW_INDEX, 'index', '--apply'], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


if __name__ == '__main__':
    main()
