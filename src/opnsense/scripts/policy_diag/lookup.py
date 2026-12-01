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
    Security Profiles > Diagnostics (configd "policy_diag lookup.*"): read only lookups of a name, address or file
    hash in the data the security engines use. Nothing is changed, no external request is made.

      lookup.py web <host> <path>            web filter category database: categories per database key (the host,
                                             its parent domains and the URL prefixes), in the database's bit order
      lookup.py dns <name> <client> <cnames> DNS filter: the resolver's block list (dnsbl.json) for the name and its
                                             parents, the decision the resolver module takes for the client (same
                                             walk as its policy_match), the category lists of every DNS filter
                                             profile containing the name, allow / block entries, safe search
      lookup.py ips <address|-> <name|->     IPS: reputation / botnet signatures listing the address, signatures
                                             naming the domain, with the action of every IPS profile
      lookup.py hash <sha256>                malware hash list (built-in, feed, learned) of the AntiVirus engine

    Arguments are validated here as well (configd passes them as separate argv items); "-" means empty.
"""

import ipaddress
import json
import mmap
import os
import re
import sqlite3
import sys

HOST_RE = re.compile(r'^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')

WEB_DB = '/var/db/ospolicy_proxy/categories.db'
MAX_PATH_SEGMENTS = 8

DNSBL = '/var/unbound/data/dnsbl.json'
DNS_CONFIG = '/usr/local/etc/unbound/ospolicy_dnsfilter.json'
DNS_STATE = '/var/db/ospolicy_dns/state.json'
DNS_CACHE = '/var/db/ospolicy_dns/cache'
DNS_MONITOR = '/var/db/ospolicy_dns/monitor'
DNS_CATALOG = '/usr/local/opnsense/scripts/policy_dns/catalog.json'

IPS_CONFIG = '/usr/local/etc/policy_ips/config.json'
IPS_CATALOG = '/var/db/policy_ips/catalog.json'
IPS_RULES = '/var/db/policy_ips/source/rules'
# signature categories that list addresses (reputation, botnet command and control); same list as configure.py
BOTNET_CATEGORIES = ['botcc', 'botcc.portgrouped', 'threatview_CS_c2', 'abuse.ch.feodotracker']
ADDRESS_CATEGORIES = BOTNET_CATEGORIES + ['ciarmy', 'compromised', 'drop', 'dshield', 'tor']
RULE_RE = re.compile(r'^\s*(#+\s*)?(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+(.*)$')
SID_RE = re.compile(r'[\s;(]sid\s*:\s*(\d+)\s*;')
SEV_RE = re.compile(r'signature_severity\s+([A-Za-z]+)')
MSG_RE = re.compile(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"')
SEVERITIES = ['critical', 'major', 'minor', 'informational', 'unknown']
ACTION_MAP = {'alert': 'alert', 'block': 'drop', 'drop': 'drop', 'reset': 'reject', 'monitor': 'alert'}
MAX_RULES = 25


def load_json(path, default):
    try:
        with open(path, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def arg(value):
    return '' if value in (None, '-') else value


def host_arg(value):
    value = arg(value).strip().lower().rstrip('.')
    return value if HOST_RE.match(value) else None


def address_arg(value):
    try:
        return ipaddress.ip_address(arg(value).strip())
    except ValueError:
        return None


def parents(name):
    """ name and its parent domains, the name first: a.b.c => a.b.c, b.c, c """
    labels = name.split('.')
    return ['.'.join(labels[i:]) for i in range(len(labels))]


# ------------------------------------------------------------------------------------------------------------
# web filter categories

def cmd_web(host, path):
    host = host_arg(host)
    if host is None:
        return {'status': 'error', 'message': 'invalid host'}
    path = arg(path)
    if len(path) > 2048 or any(ord(c) < 33 for c in path):
        return {'status': 'error', 'message': 'invalid path'}
    try:
        st = os.stat(WEB_DB)
        db = sqlite3.connect('file:%s?mode=ro' % WEB_DB, uri=True)
    except (OSError, sqlite3.Error):
        return {'status': 'ok', 'database': False, 'host': host, 'path': path, 'keys': [],
                'override': rating_override(host, path)}
    try:
        row = db.execute("SELECT v FROM meta WHERE k = 'categories'").fetchone()
        bits = json.loads(row[0]) if row else []
        is_ip = address_arg(host) is not None
        # the proxy's helper looks up the host and every parent domain down to two labels (urlcheck.py categories)
        hosts = [host] if is_ip else (parents(host)[:-1] or [host])
        keys = [('domain', h) for h in hosts]
        segments = [s for s in path.split('/') if s][:MAX_PATH_SEGMENTS] if path else []
        for h in hosts:
            prefix = h
            for seg in segments:
                prefix = prefix + '/' + seg
                keys.append(('url', prefix))
        result = []
        for kind, key in keys:
            row = db.execute('SELECT c FROM %s WHERE k = ?' % ('d' if kind == 'domain' else 'u'), (key,)).fetchone()
            if row and row[0]:
                result.append({'kind': kind, 'key': key, 'categories': [c for i, c in enumerate(bits) if row[0] & (1 << i)]})
        meta = dict(db.execute('SELECT k, v FROM meta').fetchall())
    except sqlite3.Error as e:
        return {'status': 'error', 'message': 'category database: %s' % e}
    finally:
        db.close()
    return {
        'status': 'ok', 'database': True, 'host': host, 'path': path, 'keys': result, 'bits': bits,
        'updated': int(st.st_mtime), 'version': meta.get('version', meta.get('built', '')),
        'override': rating_override(host, path),
    }


def rating_override(host, path):
    """ Web Category Overrides: the most specific override of host / path (it replaces the list categories) """
    try:
        sys.path.insert(0, '/usr/local/opnsense/scripts/policy_rating')
        import ratings
    except ImportError:
        return None
    store = ratings.Ratings()
    store.refresh()
    entry, kind = store.match(host, path)
    if entry is None:
        return None
    return {'url': entry.get('url') or entry['host'] + entry.get('path', ''), 'uuid': entry.get('uuid', ''),
            'kind': kind, 'category': entry['category'],
            'label': store.labels.get(entry['category']) or ratings.web_labels().get(entry['category'], entry['category']),
            'comment': entry.get('comment', '')}


# ------------------------------------------------------------------------------------------------------------
# DNS filter

class Dnsbl:
    """ the resolver module's block list, read without loading the whole file: domains are object keys of "data" """
    def __init__(self, path):
        self.ok = False
        self.size = 0
        self.mtime = None
        self.config = {}
        self._fh = None
        self._mm = None
        try:
            self._fh = open(path, 'rb')
            st = os.fstat(self._fh.fileno())
            self.size = st.st_size
            self.mtime = int(st.st_mtime)
            if self.size:
                self._mm = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
                pos = self._mm.rfind(b'"config":')
                if pos >= 0:
                    text = self._mm[pos + 9:].decode('utf-8', 'replace')
                    self.config = json.JSONDecoder().raw_decode(text)[0]
                    self.ok = True
        except (OSError, ValueError):
            self.ok = False

    def entries(self, domain):
        if self._mm is None:
            return []
        key = json.dumps(domain).encode()
        for lead in (b'{', b','):
            pos = self._mm.find(lead + key + b':[')
            # a key of "data" (never inside "config", which only holds policy ids as keys)
            if pos >= 0:
                start = pos + len(lead) + len(key) + 1
                end = self._mm.find(b']', start)
                try:
                    return json.loads(self._mm[start:end + 1].decode('utf-8'))
                except ValueError:
                    return []
        return []

    def close(self):
        if self._mm is not None:
            self._mm.close()
        if self._fh is not None:
            self._fh.close()


def in_networks(client, nets):
    if not nets:
        return True
    for net in nets:
        try:
            if client in ipaddress.ip_network(net, strict=False):
                return True
        except (ValueError, TypeError):
            continue
    return False


def resolver_decision(bl, name, client, orig=None):
    """ the walk of the resolver module (unbound-dnsbl policy_match) for one name, with every step it took """
    steps = []
    wild = bool((bl.config.get('general') or {}).get('has_wildcards'))
    sub = name
    while True:
        for meta in bl.entries(sub):
            full = sub == name
            if not full and not meta.get('wildcard'):
                steps.append({'name': sub, 'bl': meta.get('bl'), 'policy': meta.get('idx'), 'result': 'not_wildcard'})
                continue
            policy = bl.config.get(str(meta.get('idx')))
            if not policy:
                steps.append({'name': sub, 'bl': meta.get('bl'), 'policy': meta.get('idx'), 'result': 'unknown_policy'})
                return {'action': 'pass', 'reason': 'unknown_policy', 'steps': steps}
            if client is not None and not in_networks(client, policy.get('source_nets')):
                steps.append({'name': sub, 'bl': meta.get('bl'), 'policy': meta.get('idx'), 'result': 'other_clients'})
                continue
            passlist = policy.get('passlist') or ''
            if passlist:
                try:
                    regex = re.compile(passlist, re.IGNORECASE)
                except re.error:
                    regex = None
                if regex is not None and (regex.match(name) or (orig and regex.match(orig))):
                    steps.append({'name': sub, 'bl': meta.get('bl'), 'policy': meta.get('idx'), 'result': 'passlist'})
                    return {'action': 'pass', 'reason': 'passlist', 'policy': meta.get('idx'), 'bl': meta.get('bl'),
                            'listed': sub, 'steps': steps}
            steps.append({'name': sub, 'bl': meta.get('bl'), 'policy': meta.get('idx'), 'result': 'match'})
            return {
                'action': 'safesearch' if meta.get('bl') == 'safesearch' else 'block', 'policy': meta.get('idx'),
                'bl': meta.get('bl'), 'listed': sub, 'wildcard': bool(meta.get('wildcard')),
                'rcode': policy.get('rcode', 'NOERROR'), 'address': policy.get('address', '0.0.0.0'),
                'description': policy.get('description', ''), 'steps': steps,
            }
        if '.' not in sub or not wild:
            break
        sub = sub.split('.', 1)[1]
    return {'action': 'pass', 'reason': 'not_listed', 'steps': steps}


def list_hits(path, fmt, name):
    """ entries of a category list file at the name or (as wildcard) above it: [(entry, wildcard)] """
    try:
        with open(path, 'rb') as fh:
            if os.fstat(fh.fileno()).st_size == 0:
                return []
            data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    except (OSError, ValueError):
        return None
    hits = []
    try:
        for i, cand in enumerate(parents(name)[:-1] or [name]):
            esc = re.escape(cand.encode())
            if fmt == 'hosts':
                if i == 0 and re.search(rb'(?mi)^[ \t]*\S+[ \t]+' + esc + rb'[ \t]*(#.*)?\r?$', data):
                    hits.append((cand, False))
            elif fmt == 'ut1':
                if re.search(rb'(?mi)^[ \t]*\.?' + esc + rb'[ \t]*(#.*)?\r?$', data):
                    hits.append((cand, True))
            else:
                if re.search(rb'(?mi)^[ \t]*(\*\.|\|\|)' + esc + rb'\^?[ \t]*(#.*)?\r?$', data):
                    hits.append((cand, True))
                elif i == 0 and re.search(rb'(?mi)^[ \t]*' + esc + rb'[ \t]*(#.*)?\r?$', data):
                    hits.append((cand, False))
    finally:
        data.close()
    return hits


def entry_hits(entries, name):
    """ own block / allow entries ("*.x" = x and below) covering the name """
    result = []
    for entry in entries or []:
        entry = entry.strip().lower()
        if entry.startswith('*.'):
            base = entry[2:]
            if name == base or name.endswith('.' + base):
                result.append(entry)
        elif entry == name:
            result.append(entry)
    return result


def cmd_dns(name, client, cnames):
    name = host_arg(name)
    if name is None:
        return {'status': 'error', 'message': 'invalid name'}
    client_addr = address_arg(client) if arg(client) else None
    if arg(client) and client_addr is None:
        return {'status': 'error', 'message': 'invalid client address'}
    aliases = []
    for item in arg(cnames).split(','):
        item = host_arg(item) if item else None
        if item and item != name and item not in aliases:
            aliases.append(item)
    aliases = aliases[:4]

    bl = Dnsbl(DNSBL)
    state = load_json(DNS_STATE, {})
    config = load_json(DNS_CONFIG, {})
    catalog = {c['id']: c for c in load_json(DNS_CATALOG, {}).get('categories', [])}
    try:
        decision = resolver_decision(bl, name, client_addr) if bl.ok else None
        cname_decisions = []
        if decision is not None and decision['action'] == 'pass' and decision.get('reason') != 'passlist':
            for alias in aliases:
                d = resolver_decision(bl, alias, client_addr, orig=name)
                d['name'] = alias
                cname_decisions.append(d)
        # every list entry at the name or above it (for all clients)
        listed = []
        if bl.ok:
            for sub in parents(name):
                for meta in bl.entries(sub):
                    policy = bl.config.get(str(meta.get('idx'))) or {}
                    listed.append({
                        'name': sub, 'bl': meta.get('bl'), 'wildcard': bool(meta.get('wildcard')),
                        'applies': sub == name or bool(meta.get('wildcard')), 'policy': meta.get('idx'),
                        'description': policy.get('description', ''),
                        'clients': client_addr is None or in_networks(client_addr, policy.get('source_nets')),
                    })
        policies = {}
        for pid, policy in bl.config.items():
            if pid == 'general' or not isinstance(policy, dict):
                continue
            policies[pid] = {
                'description': policy.get('description', ''), 'rcode': policy.get('rcode', ''),
                'address': policy.get('address', ''),
                'clients': client_addr is None or in_networks(client_addr, policy.get('source_nets')),
            }
    finally:
        bl.close()

    # Web Category Overrides (domain entries): the override's category replaces the lists of every profile
    rating = rating_override(name, '')
    # per profile: lists containing the name, own entries, safe search, client networks
    profiles = []
    applied = state.get('profiles') or {}
    for prof in config.get('profiles', []):
        puuid = prof.get('uuid', '')
        live = applied.get(puuid) or {}
        cats = []
        for cat in list(prof.get('categories') or []) + list(prof.get('monitor_categories') or []):
            if cat.startswith('local-'):
                # local category of the rating overrides (no list)
                cats.append({'id': cat, 'name': cat, 'monitor': cat not in (prof.get('categories') or []),
                             'downloaded': True, 'hits': [], 'local': True, 'entries': None, 'updated': None})
                continue
            meta = catalog.get(cat) or {}
            path = os.path.join(DNS_CACHE, cat + '.txt')
            hits = list_hits(path, meta.get('format', 'wildcard'), name) if os.path.exists(path) else None
            cats.append({
                'id': cat, 'name': meta.get('name', cat), 'monitor': cat not in (prof.get('categories') or []),
                'downloaded': hits is not None, 'hits': [{'entry': h, 'wildcard': w} for h, w in (hits or [])],
                'entries': ((state.get('categories') or {}).get(cat) or {}).get('entries'),
                'updated': ((state.get('categories') or {}).get(cat) or {}).get('updated'),
            })
        origins = []
        for origin in live.get('origins') or []:
            nets = origin.get('networks') or []
            origins.append({
                'kind': origin.get('kind'), 'ref': origin.get('ref'), 'label': origin.get('label'), 'networks': nets[:20],
                'client': client_addr is not None and in_networks(client_addr, nets) and bool(nets),
            })
        profiles.append({
            'uuid': puuid, 'name': prof.get('name', ''), 'enabled': bool(prof.get('enabled')),
            'action': prof.get('action', 'nxdomain'), 'redirect_address': prof.get('redirect_address', ''),
            'categories': cats,
            'block_entries': entry_hits(prof.get('domain_block'), name),
            'allow_entries': entry_hits(prof.get('domain_allow'), name),
            'safesearch': bool(prof.get('safesearch')), 'youtube': prof.get('youtube', 'off'),
            'origins': origins, 'policies': live.get('policies') or [],
            'applied': bool(live.get('networks')),
            'client': any(o['client'] for o in origins),
            'rating': (None if rating is None or rating.get('kind') == 'url' else
                       'block' if rating['url'] in (live.get('rating_block') or []) else
                       'monitor' if rating['url'] in (live.get('rating_monitor') or []) else
                       'allow' if rating['url'] in (live.get('rating_pass') or []) else
                       'own' if live.get('networks') else None),
        })
    flush = state.get('flush') or []
    return {
        'status': 'ok', 'name': name, 'client': str(client_addr) if client_addr is not None else '',
        'list': {'loaded': bl.ok, 'size': bl.size, 'mtime': bl.mtime, 'state_time': int(state.get('time') or 0)},
        'decision': decision, 'cname_decisions': cname_decisions, 'listed': listed[:60], 'policies': policies,
        'rating': rating,
        'ids': state.get('ids') or {}, 'profiles': profiles,
        'flush_listed': name in flush, 'flush_all': bool(state.get('flush_all')),
        'warnings': (state.get('warnings') or [])[:10],
    }


# ------------------------------------------------------------------------------------------------------------
# IPS reputation / signatures

def rule_file(cat):
    path = os.path.join(IPS_RULES, cat + '.rules')
    return path if os.path.isfile(path) else None


def parse_rule(line):
    match = RULE_RE.match(line)
    if not match:
        return None
    body = match.group(3).rstrip()
    sid = SID_RE.search(' ' + body)
    if sid is None or not body.endswith(')'):
        return None
    sev = SEV_RE.search(body)
    severity = sev.group(1).lower() if sev else 'unknown'
    msg = MSG_RE.search(body)
    return {
        'enabled': match.group(1) is None, 'action': match.group(2), 'body': body, 'sid': int(sid.group(1)),
        'severity': severity if severity in SEVERITIES else 'unknown', 'msg': msg.group(1) if msg else '',
    }


def header_addresses(body):
    """ address lists of a signature header (before the options) """
    head = body.split('(', 1)[0]
    lists = re.findall(r'\[([0-9a-fA-F.:/,!\s]+)\]', head)
    parts = head.split()
    for part in parts[1:]:
        if re.match(r'^!?[0-9a-fA-F.:]+(/\d+)?$', part) and ('.' in part or ':' in part):
            lists.append(part)
    return [x.strip() for item in lists for x in item.split(',') if x.strip()]


def profile_action(profile, cat, rule, opt_in):
    """ the action an IPS profile gives the signature (configure.py write_ips_rules), None = not selected """
    overrides = {int(k): v for k, v in (profile.get('overrides') or {}).items() if str(k).isdigit()}
    if rule['sid'] in overrides:
        action, how = overrides[rule['sid']], 'override'
    elif cat in BOTNET_CATEGORIES and profile.get('botnet', 'disable') != 'disable':
        action, how = (profile.get('botnet') if rule['enabled'] else None), 'botnet'
    else:
        action, how = None, 'filter'
        if rule['enabled']:
            for flt in profile.get('filters') or []:
                if not (cat in (flt.get('categories') or []) or (not flt.get('categories') and cat not in opt_in)):
                    continue
                sevs = flt.get('severities') or []
                if not sevs or rule['severity'] in sevs:
                    action = flt.get('action', 'default')
                    break
    if action is None or action == 'disable':
        return None, how
    if action == 'default':
        return rule['action'], how
    return ACTION_MAP.get(action, rule['action']), how


def cmd_ips(address, name):
    addr = address_arg(address) if arg(address) else None
    if arg(address) and addr is None:
        return {'status': 'error', 'message': 'invalid address'}
    name = host_arg(name) if arg(name) else None
    if arg(name) and name is None:
        return {'status': 'error', 'message': 'invalid name'}
    catalog = load_json(IPS_CATALOG, {}) or {}
    opt_in = {c['id'] for c in catalog.get('categories', []) if c.get('opt_in')}
    cat_names = {c['id']: c.get('name', c['id']) for c in catalog.get('categories', [])}
    found = []
    seen = set()
    if addr is not None:
        for cat in ADDRESS_CATEGORIES:
            path = rule_file(cat)
            if path is None:
                continue
            with open(path, encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    rule = parse_rule(line)
                    if rule is None or rule['sid'] in seen:
                        continue
                    for item in header_addresses(rule['body']):
                        if item.startswith('!'):
                            continue
                        try:
                            if addr in ipaddress.ip_network(item, strict=False):
                                found.append((cat, rule, 'address', item))
                                seen.add(rule['sid'])
                                break
                        except ValueError:
                            continue
                    if len(found) >= MAX_RULES:
                        break
    if name is not None and len(found) < MAX_RULES:
        # the name itself (signatures name the exact host they look for), without "www."
        needles = {name} | ({name[4:]} if name.startswith('www.') and name.count('.') > 1 else set())
        patterns = []
        for needle in sorted(needles):
            n = needle.encode()
            patterns += [b'"' + n + b'"', b'".' + n + b'"', b'"' + n + b'|', b'".' + n + b'|']
        for fname in sorted(os.listdir(IPS_RULES)) if os.path.isdir(IPS_RULES) else []:
            if not fname.endswith('.rules') or fname in ('emerging-deleted.rules', 'emerging-retired.rules'):
                continue
            cat = fname[:-6]
            try:
                with open(os.path.join(IPS_RULES, fname), 'rb') as fh:
                    if os.fstat(fh.fileno()).st_size == 0:
                        continue
                    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError):
                continue
            try:
                for pat in patterns:
                    pos = mm.find(pat)
                    while pos >= 0 and len(found) < MAX_RULES:
                        start = mm.rfind(b'\n', 0, pos) + 1
                        end = mm.find(b'\n', pos)
                        end = len(mm) if end < 0 else end
                        rule = parse_rule(mm[start:end].decode('utf-8', 'replace'))
                        if rule is not None and rule['sid'] not in seen:
                            seen.add(rule['sid'])
                            found.append((cat, rule, 'name', pat.decode().strip('".|')))
                        pos = mm.find(pat, end)
            finally:
                mm.close()
            if len(found) >= MAX_RULES:
                break
    config = load_json(IPS_CONFIG, {}) or {}
    profiles = config.get('ips') or {}
    rows = []
    for cat, rule, how, value in found:
        actions = {}
        for puuid, profile in profiles.items():
            action, why = profile_action(profile, cat, rule, opt_in)
            actions[puuid] = {'action': action, 'how': why}
        rows.append({
            'category': cat, 'category_name': cat_names.get(cat, cat), 'sid': rule['sid'], 'msg': rule['msg'],
            'severity': rule['severity'], 'enabled': rule['enabled'], 'default_action': rule['action'],
            'match': how, 'value': value, 'profiles': actions,
        })
    return {
        'status': 'ok', 'address': str(addr) if addr is not None else '', 'name': name or '',
        'rules': rows, 'truncated': len(found) >= MAX_RULES, 'installed': os.path.isdir(IPS_RULES),
        'profiles': {u: p.get('name', u) for u, p in profiles.items()},
        'version': catalog.get('version', ''), 'updated': catalog.get('updated', ''),
    }


# ------------------------------------------------------------------------------------------------------------
# malware hash list

def cmd_hash(sha):
    sha = arg(sha).strip().lower()
    if not SHA_RE.match(sha):
        return {'status': 'error', 'message': 'invalid SHA-256'}
    sys.path.insert(0, '/usr/local/opnsense/scripts/policy_ips')
    try:
        import malware
    except Exception:
        return {'status': 'ok', 'sha256': sha, 'available': False, 'found': []}
    found = []
    for value, label in malware.BUILTIN:
        if value == sha:
            found.append({'source': 'builtin', 'label': label})
    feed = malware.load_feed()
    if sha in feed:
        first, ftype, sig = feed[sha]
        found.append({'source': 'feed', 'first_seen': first, 'type': ftype, 'label': sig,
                      'mobile': ftype.lower() in malware.MOBILE_TYPES})
    learned = malware.load_learned()
    if sha in learned:
        first, last, detection = learned[sha]
        found.append({'source': 'learned', 'first_seen': first, 'last_seen': last, 'label': detection})
    return {'status': 'ok', 'sha256': sha, 'available': True, 'found': found, 'feed_size': len(feed),
            'learned_size': len(learned)}


def main():
    argv = sys.argv[1:]
    cmd = argv[0] if argv else ''
    args = (argv[1:] + ['-'] * 4)[:4]
    if cmd == 'web':
        result = cmd_web(args[0], args[1])
    elif cmd == 'dns':
        result = cmd_dns(args[0], args[1], args[2])
    elif cmd == 'ips':
        result = cmd_ips(args[0], args[1])
    elif cmd == 'hash':
        result = cmd_hash(args[0])
    else:
        result = {'status': 'error', 'message': 'unknown command'}
    print(json.dumps(result))


if __name__ == '__main__':
    main()
