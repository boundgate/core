#!/usr/local/bin/python3

"""
    Copyright (C) 2026 Boundgate contributors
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
    City level IP locations from MaxMind GeoLite2 City (an extra source next to the IP information database of
    policy_report/ipinfo.py, used by VPN > VPN Location Map):

      geocity.py update [force]     download GeoLite2-City when due (weekly; force: now, at most once an hour)
      geocity.py lookup <ip>[,...]  {ip: {latitude, longitude, accuracy_radius, city, subdivision, country_code,
                                     country}} for the addresses with a location (max 50)
      geocity.py status             database metadata, last attempt and error

    Download: MaxMind's permalink https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz
    with HTTP basic authentication (account ID + licence key, //OPNsense/PolicyGeoCity; the licence key of a MaxMind
    GeoIP source is used when none is set). The permalink redirects to a pre-signed storage URL, which is fetched
    without the credentials. The archive is checked against the sha256 MaxMind publishes (suffix=tar.gz.sha256),
    the .mmdb is opened once before it replaces the current file; on any failure the previous file stays.
    The licence key is never printed or logged (errors carry the HTTP status or the exception type only).
    MaxMind limits GeoLite downloads per account and day: one attempt per hour at most, a checksum request first
    (no download when the archive is unchanged).
    Reader: the maxminddb package (py-maxminddb, pure Python, boundgate/ports/maxminddb).
"""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import shutil
import sys
import syslog
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
from product_helper import user_agent  # noqa: E402

DB_DIR = '/var/db/ospolicy/geocity'
DB_FILE = DB_DIR + '/GeoLite2-City.mmdb'
META_FILE = DB_DIR + '/meta.json'
STATE_FILE = DB_DIR + '/state.json'
LOCK_FILE = '/var/run/ospolicy_geocity.lock'
CACHE_FILE = '/tmp/ospolicy_geocity_cache.json'
CONFIG_FILE = '/conf/config.xml'
PERMALINK = 'https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=%s'
USER_AGENT = user_agent('geocity')
UPDATE_AFTER = 7 * 86400
RETRY_AFTER = 3600
MAX_LOOKUP = 50
MAX_ARCHIVE = 200 * 1024 * 1024


def read_json(path, default):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w') as handle:
        json.dump(data, handle)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def settings():
    """ :return: (enabled, account_id, licence_key) from the configuration """
    try:
        root = ET.parse(CONFIG_FILE).getroot()
    except (OSError, ET.ParseError):
        return False, '', ''
    node = root.find('./OPNsense/PolicyGeoCity')
    enabled = node is not None and (node.findtext('enabled') or '') == '1'
    account = (node.findtext('account_id') or '').strip() if node is not None else ''
    key = (node.findtext('license_key') or '').strip() if node is not None else ''
    if not key:
        # licence key of a MaxMind GeoIP source (stock alias updater URL)
        url = root.findtext('./OPNsense/Firewall/Alias/geoip/url') or ''
        if 'maxmind.com/' in url and 'license_key=' in url:
            key = url.split('license_key=', 1)[1].split('&', 1)[0]
    return enabled, account, key


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """ the pre-signed storage URL must not receive the MaxMind credentials: follow redirects by hand """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_get(url, account=None, key=None, limit=MAX_ARCHIVE, dest=None):
    """ GET with optional basic auth, one redirect followed without credentials; :return: bytes or None (dest) """
    headers = {'User-Agent': USER_AGENT}
    if account is not None:
        headers['Authorization'] = 'Basic ' + base64.b64encode(('%s:%s' % (account, key)).encode()).decode()
    opener = urllib.request.build_opener(NoRedirect)
    try:
        resp = opener.open(urllib.request.Request(url, headers=headers), timeout=60)
    except urllib.error.HTTPError as err:
        if err.code in (301, 302, 303, 307, 308) and err.headers.get('Location'):
            location = err.headers['Location']
            if not location.startswith('https://'):
                raise RuntimeError('redirect to a non https location')
            resp = urllib.request.urlopen(urllib.request.Request(location, headers={'User-Agent': USER_AGENT}), timeout=120)
        else:
            raise
    with resp:
        if dest is None:
            data = resp.read(limit + 1)
            if len(data) > limit:
                raise RuntimeError('answer too large')
            return data
        total = 0
        with open(dest, 'wb') as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise RuntimeError('archive too large')
                out.write(chunk)
        return None


def error_text(err):
    """ message without the URL, the credentials or the answer body """
    if isinstance(err, urllib.error.HTTPError):
        return {401: 'MaxMind refused the account ID / licence key (HTTP 401)',
                403: 'MaxMind refused the download (HTTP 403: account without GeoLite access or licence key revoked)',
                429: 'MaxMind download limit reached (HTTP 429), retried later'}.get(err.code, 'HTTP %d from MaxMind' % err.code)
    if isinstance(err, urllib.error.URLError):
        return 'MaxMind not reachable (%s)' % type(err.reason).__name__
    if isinstance(err, RuntimeError):
        return str(err)
    return type(err).__name__


def db_metadata(path):
    import maxminddb
    with maxminddb.open_database(path) as reader:
        meta = reader.metadata()
        if 'City' not in meta.database_type:
            raise RuntimeError('not a city database (%s)' % meta.database_type)
        return {'database_type': meta.database_type, 'build_epoch': int(meta.build_epoch), 'node_count': int(meta.node_count)}


def update(force):
    enabled, account, key = settings()
    state = read_json(STATE_FILE, {})
    if not enabled:
        return {'status': 'disabled'}
    if not account or not key:
        state.update({'attempt': int(time.time()), 'error': 'MaxMind account ID or licence key missing'})
        write_json(STATE_FILE, state, 0o600)
        return {'status': 'failed', 'message': state['error']}
    meta = read_json(META_FILE, {})
    now = int(time.time())
    if not force and meta.get('downloaded') and now - int(meta['downloaded']) < UPDATE_AFTER and os.path.exists(DB_FILE):
        return {'status': 'current'}
    # one attempt per hour (MaxMind's daily download limit); new credentials may be tried at once
    cred = hashlib.sha256(('%s:%s' % (account, key)).encode()).hexdigest()[:16]
    if now - int(state.get('attempt', 0)) < RETRY_AFTER and state.get('cred') == cred and not (force and not state.get('error')):
        return {'status': 'waiting', 'message': state.get('error', '')}
    lock = open(LOCK_FILE, 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return {'status': 'busy'}
    state['attempt'] = now
    state['cred'] = cred
    write_json(STATE_FILE, state, 0o600)
    work = tempfile.mkdtemp(prefix='geocity.', dir='/var/tmp')
    try:
        line = http_get(PERMALINK % 'tar.gz.sha256', account, key, limit=4096).decode('ascii', 'replace').split()
        expected = line[0].lower() if line else ''
        if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
            raise RuntimeError('unexpected checksum answer from MaxMind')
        if meta.get('archive_sha256') == expected and os.path.exists(DB_FILE):
            meta['downloaded'] = now
            write_json(META_FILE, meta)
            state['error'] = ''
            write_json(STATE_FILE, state, 0o600)
            return {'status': 'ok', 'reason': 'unchanged'}
        archive = os.path.join(work, 'city.tar.gz')
        http_get(PERMALINK % 'tar.gz', account, key, dest=archive)
        digest = hashlib.sha256()
        with open(archive, 'rb') as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b''):
                digest.update(chunk)
        if digest.hexdigest() != expected:
            raise RuntimeError('checksum mismatch of the downloaded archive')
        target = os.path.join(work, 'GeoLite2-City.mmdb')
        with tarfile.open(archive, 'r:gz') as tar:
            member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith('/GeoLite2-City.mmdb')), None)
            if member is None:
                raise RuntimeError('no GeoLite2-City.mmdb in the archive')
            with tar.extractfile(member) as src, open(target, 'wb') as out:
                shutil.copyfileobj(src, out)
        info = db_metadata(target)
        os.makedirs(DB_DIR, exist_ok=True)
        os.chmod(target, 0o644)
        shutil.move(target, DB_FILE + '.new')
        os.rename(DB_FILE + '.new', DB_FILE)
        meta = dict(info, kind='geolite2', archive_sha256=expected, downloaded=now, size=os.path.getsize(DB_FILE))
        write_json(META_FILE, meta)
        state['error'] = ''
        write_json(STATE_FILE, state, 0o600)
        try:
            os.unlink(CACHE_FILE)
        except OSError:
            pass
        syslog.syslog(syslog.LOG_NOTICE, 'geocity: GeoLite2 City updated (build %s)' % info['build_epoch'])
        return {'status': 'ok', 'reason': 'downloaded'}
    except Exception as err:
        state['error'] = error_text(err)
        write_json(STATE_FILE, state, 0o600)
        syslog.syslog(syslog.LOG_ERR, 'geocity: update failed: %s' % state['error'])
        return {'status': 'failed', 'message': state['error']}
    finally:
        shutil.rmtree(work, ignore_errors=True)
        lock.close()


def names(record, key):
    return ((record.get(key) or {}).get('names') or {}).get('en', '')


def lookup(addresses):
    enabled = settings()[0]
    if not enabled:
        return {'status': 'disabled', 'results': {}}
    if not os.path.exists(DB_FILE):
        return {'status': 'no_database', 'results': {}}
    mtime = int(os.path.getmtime(DB_FILE))
    cache = read_json(CACHE_FILE, {})
    if cache.get('mtime') != mtime:
        cache = {'mtime': mtime, 'entries': {}}
    results = {}
    missing = [a for a in addresses if a not in cache['entries']]
    if missing:
        import maxminddb
        with maxminddb.open_database(DB_FILE) as reader:
            for addr in missing:
                try:
                    rec = reader.get(addr) or {}
                except ValueError:
                    rec = {}
                loc = rec.get('location') or {}
                entry = None
                if loc.get('latitude') is not None and loc.get('longitude') is not None:
                    subdivisions = rec.get('subdivisions') or [{}]
                    entry = {
                        'latitude': loc['latitude'], 'longitude': loc['longitude'],
                        'accuracy_radius': loc.get('accuracy_radius'),
                        'city': names(rec, 'city'),
                        'subdivision': (subdivisions[0].get('names') or {}).get('en', ''),
                        'country_code': (rec.get('country') or {}).get('iso_code', ''),
                        'country': names(rec, 'country'),
                    }
                cache['entries'][addr] = entry
        if len(cache['entries']) > 2000:
            cache['entries'] = dict(list(cache['entries'].items())[-1000:])
        try:
            write_json(CACHE_FILE, cache)
        except OSError:
            pass
    for addr in addresses:
        if cache['entries'].get(addr):
            results[addr] = cache['entries'][addr]
    meta = read_json(META_FILE, {})
    return {'status': 'ok', 'results': results,
            'database': {'kind': meta.get('kind', ''), 'build_epoch': meta.get('build_epoch')}}


def parse_ips(arg):
    result = []
    for value in (arg or '').split(','):
        try:
            addr = str(ipaddress.ip_address(value.strip()))
        except ValueError:
            continue
        if addr not in result:
            result.append(addr)
    return result[:MAX_LOOKUP]


def status():
    enabled, account, key = settings()
    state = read_json(STATE_FILE, {})
    return {'enabled': enabled, 'credentials': bool(account and key), 'meta': read_json(META_FILE, {}),
            'present': os.path.exists(DB_FILE), 'attempt': state.get('attempt'), 'error': state.get('error', '')}


if __name__ == '__main__':
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command == 'update':
        print(json.dumps(update(len(sys.argv) > 2 and sys.argv[2] == 'force')))
    elif command == 'lookup':
        print(json.dumps(lookup(parse_ips(sys.argv[2] if len(sys.argv) > 2 else ''))))
    elif command == 'status':
        print(json.dumps(status()))
    else:
        print(json.dumps({'status': 'error', 'message': 'usage: geocity.py update [force]|lookup <ip,...>|status'}))
