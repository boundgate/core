#!/usr/local/bin/python3 -I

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
    Internet Service Database (os-policy): download the vendor published address lists, build one
    prefix file per distinct address set and load them as pf tables.

      isdb.py update [force] [<source id>]   download due sources (cadence per source, ETag / version checks,
                                             last good data kept on failure), then build and load
      isdb.py update dns                     only the host name sources (format dns, resolved here, every 5 minutes)
      isdb.py build                          rebuild the index and tables from the cached data (custom services)
      isdb.py load                           (re)load the pf tables of the current index (boot)
      isdb.py lookup <address>               services and AS of an address (JSON)
      isdb.py status                         sources and table state (JSON)

    Files below /var/db/ospolicy/isdb:
      state.json            per source: last check, last change, status, error, ETags, per box M365 client id
      sources/<id>.json     normalised records [[prefix, {attribute: value}], ...] of the last good download
      tables/<table>.txt    one prefix per line, <table> = "__isdb_" + 12 hex digits of the sha256 of the address
                            selection (family, source and selector, port set): names stay the same when the vendor
                            changes the addresses, so the firewall policies using a table need no reload, and
                            services selecting the same addresses share one table
      policy_usage.json     services and tuples the loaded firewall policy ruleset uses (written by the policy
                            engine): an update changing those tuples (not only their addresses) reloads the filter
      index.json            services => tuples {family, proto, ports, table, count, origin, ...}, see Resolver.php

    The catalogue (which source, which selection, which ports) is
    /usr/local/opnsense/mvc/app/library/OPNsense/PolicyIsdb/catalog.json, custom services come from config.xml.
    No vendor data is shipped with the package, everything below /var/db/ospolicy/isdb is downloaded by this box.
"""
import fcntl
import gzip
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import syslog
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
from product_helper import user_agent  # noqa: E402

CATALOG = '/usr/local/opnsense/mvc/app/library/OPNsense/PolicyIsdb/catalog.json'
CONFIG = '/conf/config.xml'
DB = '/var/db/ospolicy/isdb'
STATE = DB + '/state.json'
INDEX = DB + '/index.json'
SOURCES = DB + '/sources'
TABLES = DB + '/tables'
LOCK = DB + '/.lock'
ASN_FILE = '/usr/local/share/bgp/asn.csv'
TABLE_PREFIX = '__isdb_'
POLICY_USAGE = DB + '/policy_usage.json'
POLICY_ANCHOR = 'ospolicy'
USER_AGENT = user_agent('isdb')
MAX_BYTES = 64 * 1024 * 1024
RETRY_AFTER_ERROR = 3600


# ------------------------------------------------------------------------------------------------
# helpers
# ------------------------------------------------------------------------------------------------

def log(prio, msg):
    syslog.syslog(prio, 'isdb: %s' % msg)


def read_json(path, default):
    try:
        with open(path, 'r') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_atomic(path, data, mode=0o644):
    """ write text or bytes to path via a temporary file in the same directory """
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix='.tmp.')
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(data.encode() if isinstance(data, str) else data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_json(path, data):
    write_atomic(path, json.dumps(data, separators=(',', ':'), sort_keys=True))


def network(text, public=True):
    """ parsed and sanity checked public network, or None (public=False: any unicast network, custom services) """
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    if not public:
        return None if net.is_multicast or net.is_unspecified else net
    if net.version == 4 and net.prefixlen < 8:
        return None
    if net.version == 6 and net.prefixlen < 16:
        return None
    if net.is_private or net.is_loopback or net.is_multicast or net.is_unspecified or net.is_link_local \
            or net.is_reserved:
        return None
    return net


def load_catalog():
    with open(CATALOG, 'r') as fh:
        return json.load(fh)


def load_config():
    """ settings and custom services of //OPNsense/PolicyIsdb """
    result = {'enabled': True, 'disabled_sources': set(), 'custom': []}
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return result
    node = root.find('./OPNsense/PolicyIsdb')
    if node is None:
        return result
    general = node.find('general')
    if general is not None:
        result['enabled'] = (general.findtext('enabled') or '1') == '1'
        result['disabled_sources'] = set(filter(None, (general.findtext('disabled_sources') or '').split(',')))
    for svc in node.findall('./custom/service'):
        result['custom'].append({
            'uuid': svc.attrib.get('uuid', ''),
            'name': (svc.findtext('name') or '').strip(),
            'direction': (svc.findtext('direction') or 'destination').strip(),
            'entries': svc.findtext('entries') or '',
            'description': svc.findtext('description') or '',
        })
    return result


# ------------------------------------------------------------------------------------------------
# downloads
# ------------------------------------------------------------------------------------------------

class FetchError(Exception):
    pass


def http_get(url, meta=None, timeout=(10, 90)):
    """
    :return: (status, body bytes or None when not modified, response headers)
    """
    import requests
    headers = {'User-Agent': USER_AGENT, 'Accept-Encoding': 'gzip'}
    meta = meta or {}
    if meta.get('etag'):
        headers['If-None-Match'] = meta['etag']
    if meta.get('last_modified'):
        headers['If-Modified-Since'] = meta['last_modified']
    try:
        resp = requests.get(url, headers=headers, timeout=timeout, stream=True)
    except requests.RequestException as e:
        raise FetchError('%s: %s' % (url.split('?')[0], e.__class__.__name__))
    if resp.status_code == 304:
        return 304, None, resp.headers
    if resp.status_code != 200:
        raise FetchError('%s: HTTP %d' % (url.split('?')[0], resp.status_code))
    body = bytearray()
    for chunk in resp.iter_content(65536):
        body.extend(chunk)
        if len(body) > MAX_BYTES:
            raise FetchError('%s: response too large' % url.split('?')[0])
    return 200, bytes(body), resp.headers


def cache_meta(headers):
    return {'etag': headers.get('ETag', ''), 'last_modified': headers.get('Last-Modified', '')}


def add(records, prefix, attrs=None):
    net = network(prefix)
    if net is not None:
        records.append([str(net), attrs or {}])


def parse_text(body):
    records = []
    for line in body.decode('utf-8', 'replace').splitlines():
        line = line.split('#')[0].strip()
        if line:
            add(records, line.split()[0])
    return records


def parse_prefixes(body):
    """ {prefixes: [{ipv4Prefix|ipv6Prefix}]} (Google, OpenAI, Bing) """
    records = []
    for item in json.loads(body).get('prefixes', []):
        add(records, item.get('ipv4Prefix') or item.get('ipv6Prefix') or '')
    return records


def parse_aws(body):
    data = json.loads(body)
    records = []
    for item in data.get('prefixes', []):
        add(records, item.get('ip_prefix', ''), {'service': item.get('service', '')})
    for item in data.get('ipv6_prefixes', []):
        add(records, item.get('ipv6_prefix', ''), {'service': item.get('service', '')})
    return records


def parse_oci(body):
    records = []
    for region in json.loads(body).get('regions', []):
        for item in region.get('cidrs', []):
            add(records, item.get('cidr', ''), {'tag': item.get('tags', [])})
    return records


def parse_fastly(body):
    data = json.loads(body)
    records = []
    for prefix in data.get('addresses', []) + data.get('ipv6_addresses', []):
        add(records, prefix)
    return records


def parse_github(body):
    records = []
    for key, value in json.loads(body).items():
        if isinstance(value, list):
            for prefix in value:
                if isinstance(prefix, str) and ('/' in prefix or ':' in prefix or prefix[:1].isdigit()):
                    add(records, prefix, {'key': key})
    return records


def parse_atlassian(body):
    records = []
    for item in json.loads(body).get('items', []):
        add(records, item.get('cidr', ''), {'direction': item.get('direction', []), 'product': item.get('product', [])})
    return records


def parse_geofeed(body):
    records = []
    for line in body.decode('utf-8', 'replace').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            add(records, line.split(',')[0])
    return records


def parse_vultr(body):
    records = []
    for item in json.loads(body).get('subnets', []):
        add(records, item.get('ip_prefix', ''))
    return records


def parse_stripe(body):
    records = []
    for value in json.loads(body).values():
        if isinstance(value, list):
            for prefix in value:
                add(records, prefix)
    return records


def parse_m365(body):
    records = []
    for item in json.loads(body):
        ports = {
            'tcp': ','.join(p.strip() for p in str(item.get('tcpPorts', '')).split(',') if p.strip()),
            'udp': ','.join(p.strip() for p in str(item.get('udpPorts', '')).split(',') if p.strip()),
        }
        for prefix in item.get('ips', []):
            add(records, prefix, {
                'id': str(item.get('id', '')), 'serviceArea': item.get('serviceArea', ''),
                'category': item.get('category', ''), 'tcp': ports['tcp'], 'udp': ports['udp']
            })
    return records


PARSERS = {
    'text': parse_text, 'prefixes': parse_prefixes, 'aws': parse_aws, 'oci': parse_oci, 'fastly': parse_fastly,
    'github': parse_github, 'atlassian': parse_atlassian, 'geofeed': parse_geofeed, 'vultr': parse_vultr,
    'stripe': parse_stripe, 'm365': parse_m365,
}


def wanted_azure_tags(catalog):
    tags = set()
    for svc in catalog['services']:
        for tup in svc['tuples']:
            addr = tup.get('addr', {})
            if addr.get('src') == 'azure':
                tag = addr.get('sel', {}).get('tag')
                tags.update(tag if isinstance(tag, list) else [tag])
    return tags


def fetch_source(sid, src, st, catalog, guid):
    """
    Download one source. Updates st (state entry) in place.
    :return: True when new data was stored
    """
    fmt = src['format']
    st.setdefault('http', {})
    if fmt == 'm365':
        version_url = src['version_url'].replace('{guid}', guid)
        status, body, _hdr = http_get(version_url)
        latest = str(json.loads(body).get('latest', ''))
        if latest and latest == st.get('version') and os.path.isfile('%s/%s.json' % (SOURCES, sid)):
            return False
        status, body, _hdr = http_get(src['urls'][0].replace('{guid}', guid))
        records = parse_m365(body)
        if not records:
            raise FetchError('no addresses in the response')
        write_json('%s/%s.json' % (SOURCES, sid), records)
        st['version'] = latest
        st['records'] = len(records)
        return True
    if fmt == 'azure':
        status, page, _hdr = http_get(src['urls'][0])
        match = re.search(rb'https://download\.microsoft\.com/download/[A-Za-z0-9/._-]+/ServiceTags_Public_[0-9]+\.json',
                          page or b'')
        if not match:
            raise FetchError('download link not found on the Microsoft download page')
        data_url = match.group(0).decode()
        tags = wanted_azure_tags(catalog)
        # same file and the catalogue asks for the same service tags: nothing to do
        if data_url == st.get('data_url') and os.path.isfile('%s/%s.json' % (SOURCES, sid)) \
                and sorted(tags) == st.get('tags'):
            return False
        status, body, _hdr = http_get(data_url)
        data = json.loads(body)
        records = []
        for value in data.get('values', []):
            if value.get('name') in tags:
                for prefix in value.get('properties', {}).get('addressPrefixes', []):
                    add(records, prefix, {'tag': value['name']})
        if not records:
            raise FetchError('no addresses for the catalogue tags')
        write_json('%s/%s.json' % (SOURCES, sid), records)
        st['data_url'] = data_url
        st['tags'] = sorted(tags)
        st['version'] = str(data.get('changeNumber', ''))
        st['records'] = len(records)
        return True
    if fmt == 'asn':
        # stock ASN alias data (scripts/filter/lib/alias/bgpasn.py): downloads asn.gz at most once a day
        sys.path.insert(0, '/usr/local/opnsense/scripts/filter')
        try:
            from lib.alias.bgpasn import BGPASN
            BGPASN()
        except Exception as e:
            if not os.path.isfile(ASN_FILE):
                raise FetchError('ASN data unavailable: %s' % e)
            st['error_detail'] = str(e)
        finally:
            sys.path.pop(0)
        if not os.path.isfile(ASN_FILE):
            raise FetchError('ASN data unavailable')
        mtime = int(os.path.getmtime(ASN_FILE))
        changed = mtime != st.get('version_mtime')
        st['version_mtime'] = mtime
        st['version'] = time.strftime('%Y-%m-%d', time.gmtime(mtime))
        return changed

    if fmt == 'dns':
        return fetch_dns(sid, src, st)

    parser = PARSERS[fmt]
    records = []
    changed = False
    cached = read_json('%s/%s.json' % (SOURCES, sid), None)
    bodies = []
    for idx, url in enumerate(src['urls']):
        status, body, hdr = http_get(url, st['http'].get(url))
        if status == 304:
            bodies.append(None)
        else:
            bodies.append((url, body, hdr))
            changed = True
    if not changed and cached is not None:
        return False
    for idx, item in enumerate(bodies):
        if item is None:
            # unchanged part of a multi url source without cache: fetch it again unconditionally
            url = src['urls'][idx]
            status, body, hdr = http_get(url)
            item = (url, body, hdr)
        url, body, hdr = item
        records.extend(parser(body))
        st['http'][url] = cache_meta(hdr)
    if not records:
        raise FetchError('no addresses in the response')
    st['records'] = len(records)
    if cached == json.loads(json.dumps(records)):
        # servers without ETag / Last-Modified: same content, nothing changed
        return False
    write_json('%s/%s.json' % (SOURCES, sid), records)
    return True


def fetch_dns(sid, src, st):
    """
    Resolve the host names of a 'dns' source with the firewall's own resolver (the clients ask the same one, so
    the answers match what they connect to, CDN rotation included). Every address stays 'retain' seconds after it
    was last seen. Records carry {name, seen}.
    :return: True when the address set changed
    """
    import socket
    now = int(time.time())
    retain = int(src.get('retain', 21600))
    cached = read_json('%s/%s.json' % (SOURCES, sid), None) or []
    seen = {}
    for prefix, attrs in cached:
        if now - int(attrs.get('seen', 0)) < retain:
            seen[prefix] = attrs
    resolved = 0
    for name in src.get('names', []):
        try:
            infos = socket.getaddrinfo(name, None, 0, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            continue
        for info in infos:
            addr = info[4][0].split('%')[0]
            net = network(addr)
            if net is None:
                continue
            resolved += 1
            seen[str(net)] = {'name': name, 'seen': now}
    if not seen:
        raise FetchError('no host name resolved')
    before = sorted(r[0] for r in cached)
    records = [[prefix, attrs] for prefix, attrs in sorted(seen.items())]
    write_json('%s/%s.json' % (SOURCES, sid), records)
    st['records'] = len(records)
    st['version'] = time.strftime('%Y-%m-%d %H:%M', time.gmtime(now))
    return sorted(seen) != before


def update(force=False, only=None):
    catalog = load_catalog()
    cfg = load_config()
    state = read_json(STATE, {})
    state.setdefault('sources', {})
    if not state.get('guid'):
        # Microsoft asks for one client request id per installation
        state['guid'] = str(uuid.uuid4())
    now = int(time.time())
    for sid, src in catalog['sources'].items():
        if src['format'] == 'static' or (only and only != 'dns' and sid != only) or (only == 'dns' and src['format'] != 'dns'):
            continue
        st = state['sources'].setdefault(sid, {})
        if sid in cfg['disabled_sources']:
            st['status'] = 'disabled'
            continue
        interval = int(src.get('interval', 86400))
        has_data = os.path.isfile('%s/%s.json' % (SOURCES, sid)) or src['format'] == 'asn'
        wait = interval if st.get('status') in ('ok', 'unchanged') else min(interval, RETRY_AFTER_ERROR)
        if not force and has_data and now - int(st.get('checked', 0)) < wait:
            continue
        # some providers rate limit: never more often than their cadence, even when forced
        if force and src['format'] == 'm365' and now - int(st.get('checked', 0)) < 3600 and has_data:
            continue
        st['checked'] = now
        st.pop('error_detail', None)
        try:
            if fetch_source(sid, src, st, catalog, state['guid']):
                st['changed'] = now
                st['status'] = 'ok'
                log(syslog.LOG_NOTICE, 'source %s updated (%s records)' % (sid, st.get('records', '?')))
            else:
                st['status'] = 'ok'
            st['error'] = ''
        except (FetchError, ValueError, KeyError, TypeError, OSError) as e:
            st['status'] = 'error'
            st['error'] = str(e)[:300]
            log(syslog.LOG_WARNING, 'source %s failed, keeping the last good data: %s' % (sid, st['error']))
        write_json(STATE, state)
    write_json(STATE, state)
    return state


# ------------------------------------------------------------------------------------------------
# build
# ------------------------------------------------------------------------------------------------

class Builder:
    def __init__(self, catalog, cfg, state):
        self.catalog = catalog
        self.cfg = cfg
        self.state = state
        self._records = {}
        self._asn = None
        self.tables = {}

    def records(self, sid):
        if sid not in self._records:
            self._records[sid] = read_json('%s/%s.json' % (SOURCES, sid), None)
        return self._records[sid]

    def asn_prefixes(self, numbers):
        if self._asn is None:
            wanted = set()
            for svc in self.catalog['services']:
                for tup in svc['tuples']:
                    wanted.update(str(n) for n in tup.get('addr', {}).get('asn', []))
            self._asn = {}
            try:
                with open(ASN_FILE, 'r') as fh:
                    for line in fh:
                        prefix, _, asn = line.strip().partition(',')
                        if asn in wanted:
                            self._asn.setdefault(asn, []).append(prefix)
            except OSError:
                self._asn = None
                return None
        result = []
        for n in numbers:
            result.extend(self._asn.get(str(n), []))
        return result

    @staticmethod
    def matches(attrs, sel):
        for key, want in (sel or {}).items():
            have = attrs.get(key)
            have = have if isinstance(have, list) else [have]
            want = want if isinstance(want, list) else [want]
            if not set(have) & set(want):
                return False
        return True

    def select(self, addr):
        """
        :return: (state, [(prefixes, ports_override or None)], origin, source id)
                 state: ok | nodata | disabled
        """
        if 'static' in addr:
            return 'ok', [(list(addr['static']), None)], 'curated', 'static'
        if 'asn' in addr:
            if 'asn' in self.cfg['disabled_sources']:
                return 'disabled', [], 'curated', 'asn'
            prefixes = self.asn_prefixes(addr['asn'])
            if prefixes is None:
                return 'nodata', [], 'curated', 'asn'
            return 'ok', [(prefixes, None)], 'curated', 'asn'
        sid = addr['src']
        if sid in self.cfg['disabled_sources']:
            return 'disabled', [], 'vendor', sid
        records = self.records(sid)
        if records is None:
            return 'nodata', [], 'vendor', sid
        selected = [r for r in records if self.matches(r[1], addr.get('sel'))]
        if 'minus' in addr:
            minus = addr['minus']
            other = self.records(minus['src'])
            if other is None or minus['src'] in self.cfg['disabled_sources']:
                return 'nodata', [], 'vendor', sid
            removed = set(r[0] for r in other if self.matches(r[1], minus.get('sel')))
            selected = [r for r in selected if r[0] not in removed]
        if sid == 'm365':
            # ports per endpoint set: one group per distinct (tcp, udp) port list
            groups = {}
            for prefix, attrs in selected:
                groups.setdefault((attrs.get('tcp', ''), attrs.get('udp', '')), []).append(prefix)
            return 'ok', [(prefixes, key) for key, prefixes in sorted(groups.items())], 'vendor', sid
        return 'ok', [([r[0] for r in selected], None)], 'vendor', sid

    def table(self, family, prefixes, key):
        """
        register a table for a set of prefixes of one family, returns (name, count)
        :param key: what selects the prefixes (address selector, port set), not the prefixes themselves: the name
                    stays stable when the vendor changes its addresses
        """
        nets = [ipaddress.ip_network(p) for p in prefixes]
        collapsed = sorted(ipaddress.collapse_addresses(nets), key=lambda n: (int(n.network_address), n.prefixlen))
        if not collapsed:
            return None, 0
        content = '\n'.join(str(n) for n in collapsed) + '\n'
        ident = json.dumps([family, key], sort_keys=True, separators=(',', ':'))
        name = TABLE_PREFIX + hashlib.sha256(ident.encode()).hexdigest()[:12]
        if name not in self.tables:
            self.tables[name] = {'family': family, 'count': len(collapsed), 'content': content}
        return name, len(collapsed)

    def port_specs(self, tup, override):
        if override is not None:
            specs = []
            if override[0]:
                specs.append({'proto': 'tcp', 'ports': override[0]})
            if override[1]:
                specs.append({'proto': 'udp', 'ports': override[1]})
            return specs, 'vendor'
        ports = tup.get('ports', 'none')
        if isinstance(ports, str):
            specs = self.catalog['port_presets'].get(ports, [])
        else:
            specs = ports
        return specs, tup.get('ports_origin', 'curated')

    def service(self, svc, custom=False):
        tuples = []
        states = set()
        origins = set()
        sources = []
        union = {'inet': [], 'inet6': []}
        for tup in svc['tuples']:
            state, parts, origin, sid = self.select(tup['addr'])
            states.add(state)
            origins.add(origin)
            if sid not in sources:
                sources.append(sid)
            for prefixes, override in parts:
                specs, ports_origin = self.port_specs(tup, override)
                by_family = {'inet': [], 'inet6': []}
                for p in prefixes:
                    net = network(p, public=not custom)
                    if net is not None:
                        by_family['inet' if net.version == 4 else 'inet6'].append(str(net))
                for family, nets in by_family.items():
                    if not nets:
                        continue
                    name, count = self.table(family, nets, [tup['addr'], list(override) if override else None])
                    union[family].extend(nets)
                    for spec in (specs or [{'proto': '', 'ports': ''}]):
                        proto = spec['proto']
                        if proto == 'icmp' and family == 'inet6':
                            proto = 'ipv6-icmp'
                        entry = {
                            'family': family, 'proto': proto, 'ports': spec['ports'], 'table': name,
                            'count': count, 'origin': origin, 'ports_origin': ports_origin if proto else '',
                            'source': sid
                        }
                        if entry not in tuples:
                            tuples.append(entry)
        counts = {}
        for family, nets in union.items():
            counts[family] = len(list(ipaddress.collapse_addresses(ipaddress.ip_network(n) for n in nets))) if nets else 0
        if tuples:
            status = 'ok' if states == {'ok'} else 'partial'
        elif 'disabled' in states:
            status = 'disabled'
        elif 'nodata' in states:
            status = 'nodata'
        else:
            status = 'empty'
        updated = 0
        for sid in sources:
            st = self.state.get('sources', {}).get(sid, {})
            updated = max(updated, int(st.get('changed', 0) or 0))
        return {
            'vendor': svc.get('vendor', ''), 'direction': svc.get('direction', 'destination'),
            'description': svc.get('description', ''), 'custom': custom,
            'origin': 'mixed' if len(origins) > 1 else (origins.pop() if origins else ''),
            'sources': sources, 'status': status, 'updated': updated,
            'v4': counts['inet'], 'v6': counts['inet6'], 'tuples': tuples
        }


def parse_custom_entries(text):
    """ custom service tuples, one per line: "<proto|-> <ports|-> <address>[,<address>...]" """
    tuples = []
    for line in (text or '').splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        proto = '' if parts[0] == '-' else parts[0].lower()
        ports = '' if parts[1] == '-' else parts[1]
        addresses = [a for a in ' '.join(parts[2:]).replace(' ', ',').split(',') if a]
        specs = []
        if proto in ('tcp', 'udp'):
            specs = [{'proto': proto, 'ports': ports}]
        elif proto == 'tcp/udp':
            specs = [{'proto': 'tcp', 'ports': ports}, {'proto': 'udp', 'ports': ports}]
        elif proto in ('icmp', 'ipv6-icmp'):
            specs = [{'proto': 'icmp', 'ports': ''}]
        tuples.append({'addr': {'static': addresses}, 'ports': specs, 'ports_origin': 'custom'})
    return tuples


def build(state=None):
    catalog = load_catalog()
    cfg = load_config()
    state = state if state is not None else read_json(STATE, {})
    builder = Builder(catalog, cfg, state)
    services = {}
    for svc in catalog['services']:
        services[svc['name']] = builder.service(svc)
    for svc in cfg['custom']:
        if not svc['name'] or svc['name'] in services:
            continue
        entry = builder.service({
            'vendor': '', 'direction': svc['direction'], 'description': svc['description'],
            'tuples': parse_custom_entries(svc['entries'])
        }, custom=True)
        for tup in entry['tuples']:
            tup['origin'] = 'custom'
        entry['origin'] = 'custom'
        entry['uuid'] = svc['uuid']
        services[svc['name']] = entry

    os.makedirs(TABLES, mode=0o755, exist_ok=True)
    for name, table in builder.tables.items():
        path = '%s/%s.txt' % (TABLES, name)
        try:
            with open(path, 'r') as fh:
                unchanged = fh.read() == table['content']
        except OSError:
            unchanged = False
        if not unchanged:
            write_atomic(path, table['content'])
    for filename in os.listdir(TABLES):
        if filename.endswith('.txt') and filename[:-4] not in builder.tables:
            os.unlink(os.path.join(TABLES, filename))

    index = {
        'version': 1,
        'built': int(time.time()),
        'services': services,
        'tables': {
            name: {'family': t['family'], 'count': t['count'], 'file': '%s/%s.txt' % (TABLES, name)}
            for name, t in sorted(builder.tables.items())
        },
    }
    write_json(INDEX, index)
    return index


# ------------------------------------------------------------------------------------------------
# pf
# ------------------------------------------------------------------------------------------------

def pf_tables(anchor=None):
    cmd = ['/sbin/pfctl'] + (['-a', anchor] if anchor else []) + ['-sT']
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return set(line.strip() for line in out.splitlines() if line.strip())


def load(index=None):
    """
    replace the content of every table of the index, remove tables no longer in use.
    The firewall policies declare the tables they use in their anchor ("table <x> persist file"), those copies
    are replaced as well, so address changes apply without a filter reload.
    """
    index = index if index is not None else read_json(INDEX, {'tables': {}})
    errors = []
    loaded = 0
    in_anchor = set(name for name in pf_tables(POLICY_ANCHOR) if name.startswith(TABLE_PREFIX))
    # sub-anchors of the policies (SD-WAN sdw_*, traffic shaping tsd_* / tse_*, ...) declare their own copies
    sub_tables = {}
    out = subprocess.run(['/sbin/pfctl', '-a', POLICY_ANCHOR, '-sA', '-v'], capture_output=True, text=True).stdout
    for sub in set(line.strip() for line in out.splitlines() if line.strip().startswith(POLICY_ANCHOR + '/')):
        for name in pf_tables(sub):
            if name.startswith(TABLE_PREFIX):
                sub_tables.setdefault(name, []).append(sub)
    for name, table in index.get('tables', {}).items():
        proc = subprocess.run(['/sbin/pfctl', '-t', name, '-T', 'replace', '-f', table['file']],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            errors.append('%s: %s' % (name, proc.stderr.strip().replace('\n', ' ')[:200]))
        else:
            loaded += 1
        if name in in_anchor:
            proc = subprocess.run(['/sbin/pfctl', '-a', POLICY_ANCHOR, '-t', name, '-T', 'replace', '-f', table['file']],
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                errors.append('%s (policies): %s' % (name, proc.stderr.strip().replace('\n', ' ')[:200]))
        for sub in sub_tables.get(name, []):
            proc = subprocess.run(['/sbin/pfctl', '-a', sub, '-t', name, '-T', 'replace', '-f', table['file']],
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                errors.append('%s (%s): %s' % (name, sub, proc.stderr.strip().replace('\n', ' ')[:200]))
    for name in pf_tables():
        if name.startswith(TABLE_PREFIX) and name not in index.get('tables', {}):
            subprocess.run(['/sbin/pfctl', '-t', name, '-T', 'kill'], capture_output=True)
    for err in errors:
        log(syslog.LOG_ERR, 'table load failed %s' % err)
    return {'loaded': loaded, 'errors': errors}


def group_members():
    """ internet service groups of config.xml: name => [members] """
    try:
        root = ET.parse(CONFIG).getroot()
    except (OSError, ET.ParseError):
        return {}
    result = {}
    for grp in root.findall('./OPNsense/PolicyIsdb/groups/group'):
        name = (grp.findtext('name') or '').strip()
        if name:
            result[name] = [m for m in (grp.findtext('members') or '').split(',') if m]
    return result


def policy_usage_changed(index):
    """
    :return: True when a service the loaded policy ruleset uses now resolves to other tables, protocols or ports
             (the ruleset then has to be compiled again), False when only addresses changed or nothing is used
    """
    usage = read_json(POLICY_USAGE, {})
    if not usage.get('services'):
        return False
    groups = group_members()
    tuples = set()
    for name in usage['services']:
        for member in groups.get(name, [name]):
            for tup in index.get('services', {}).get(member, {}).get('tuples', []):
                tuples.add('%s|%s|%s' % (tup['table'], tup['proto'], tup['ports']))
    return sorted(tuples) != sorted(usage.get('tuples', []))


def reload_policies(index):
    if policy_usage_changed(index):
        log(syslog.LOG_NOTICE, 'internet services used by firewall policies changed, reloading the filter')
        subprocess.run(['/usr/local/sbin/configctl', '-d', 'filter', 'reload'], capture_output=True)


# ------------------------------------------------------------------------------------------------
# lookup / status
# ------------------------------------------------------------------------------------------------

def asn_of(addr):
    """ longest matching prefix of the stock ASN data: (prefix, asn) or (None, None) """
    best = (None, None)
    try:
        fh = open(ASN_FILE, 'r')
    except OSError:
        return best
    if addr.version == 4:
        lead = str(addr).split('.')[0] + '.'
        test = lambda line: line.startswith(lead)
    else:
        lead = addr.exploded.split(':')[0].lstrip('0') or '0'
        test = lambda line: ':' in line and (line.split(':')[0].lstrip('0') or '0') == lead
    with fh:
        for line in fh:
            if not test(line):
                continue
            prefix, _, asn = line.strip().partition(',')
            try:
                net = ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            if addr in net and (best[0] is None or net.prefixlen > best[0].prefixlen):
                best = (net, asn)
    return (str(best[0]), best[1]) if best[0] is not None else best


def lookup(text):
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return {'status': 'error', 'message': 'invalid address'}
    index = read_json(INDEX, {'services': {}, 'tables': {}})
    family = 'inet' if addr.version == 4 else 'inet6'
    hits = {}
    for name, table in index.get('tables', {}).items():
        if table['family'] != family:
            continue
        try:
            with open(table['file'], 'r') as fh:
                for line in fh:
                    net = ipaddress.ip_network(line.strip())
                    if addr in net:
                        hits[name] = str(net)
                        break
        except (OSError, ValueError):
            continue
    services = []
    for sname, svc in index.get('services', {}).items():
        tuples = [dict(t, match=hits[t['table']]) for t in svc.get('tuples', []) if t['table'] in hits]
        if tuples:
            services.append({
                'name': sname, 'vendor': svc.get('vendor', ''), 'direction': svc.get('direction', ''),
                'custom': svc.get('custom', False), 'tuples': tuples
            })
    services.sort(key=lambda s: s['name'].lower())
    prefix, asn = asn_of(addr)
    names = load_catalog().get('asn_names', {})
    return {
        'status': 'ok', 'address': str(addr), 'family': family, 'services': services,
        'asn': {'number': asn, 'prefix': prefix, 'name': names.get(asn, '')} if asn else None
    }


def running():
    try:
        fh = open(LOCK, 'a')
    except OSError:
        return False
    with fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)
            return False
        except OSError:
            return True


def status():
    catalog = load_catalog()
    cfg = load_config()
    state = read_json(STATE, {})
    index = read_json(INDEX, {'tables': {}, 'services': {}})
    sources = {}
    for sid, src in catalog['sources'].items():
        st = state.get('sources', {}).get(sid, {})
        path = '%s/%s.json' % (SOURCES, sid)
        sources[sid] = {
            'status': 'disabled' if sid in cfg['disabled_sources'] else
            ('ok' if src['format'] == 'static' else st.get('status', 'pending')),
            'checked': st.get('checked', 0), 'changed': st.get('changed', 0), 'error': st.get('error', ''),
            'records': st.get('records', 0), 'version': st.get('version', ''),
            'has_data': src['format'] in ('static',) or os.path.isfile(path) or
            (src['format'] == 'asn' and os.path.isfile(ASN_FILE)),
        }
    loaded = pf_tables()
    tables = index.get('tables', {})
    return {
        'running': running(), 'built': index.get('built', 0), 'sources': sources,
        'tables': len(tables), 'entries': sum(t['count'] for t in tables.values()),
        'loaded': len([t for t in tables if t in loaded])
    }


# ------------------------------------------------------------------------------------------------

def locked(fn):
    os.makedirs(DB, mode=0o755, exist_ok=True)
    with open(LOCK, 'a') as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {'status': 'busy'}
        return fn()


def main(argv):
    syslog.openlog('policy_isdb', facility=syslog.LOG_LOCAL4)
    cmd = argv[1] if len(argv) > 1 else 'status'
    args = [a for a in argv[2:] if a]
    if cmd == 'update':
        force = 'force' in args
        only = next((a for a in args if a != 'force'), None)

        def run():
            state = update(force=force, only=only)
            index = build(state)
            result = load(index)
            reload_policies(index)
            return {'status': 'ok', 'tables': len(index['tables']), 'loaded': result['loaded'], 'errors': result['errors']}
        result = locked(run)
    elif cmd == 'build':
        def run():
            index = build()
            result = load(index)
            reload_policies(index)
            return {'status': 'ok', 'tables': len(index['tables']), 'loaded': result['loaded'], 'errors': result['errors']}
        result = locked(run)
    elif cmd == 'load':
        result = dict(load(), status='ok')
    elif cmd == 'lookup':
        result = lookup(args[0] if args else '')
    elif cmd == 'status':
        result = status()
    else:
        result = {'status': 'error', 'message': 'unknown command'}
    print(json.dumps(result))


if __name__ == '__main__':
    main(sys.argv)
