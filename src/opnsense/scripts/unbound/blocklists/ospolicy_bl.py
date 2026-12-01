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

    os-policy DNS filter profiles for the Unbound blocklist module.

    Profiles are assigned to client networks: by firewall policies (key "policy:<uuid>", the policy's source
    addresses), by the DNS service of an interface (key "dnsservice:<interface>", the interface's connected
    IPv4 / IPv6 networks, i.e. the clients whose queries arrive on that interface) and manually. A client
    with more than one profile gets the UNION of them, built on the stock module's matching (first matching
    policy at the most specific listed name decides):
      - a name blocked by any of the client's profiles is blocked: each profile lists its category / own
        block entries once, in one "filter" policy over all of its client networks (Unbound keeps one entry
        per domain and policy, copies would multiply its memory),
      - an allow list entry only applies within its own profile: it is the passlist of that profile's
        filter policy, and entries of the profile below an allowed name are left out. Where an allowed name
        (or a safe search name) is blocked by a profile, that profile also lists the name in its "forced"
        policy, which comes first, so another profile's allow entry (or safe search answer) never unblocks it,
      - safe search: answered by the safe search policies, after every block (strictest wins); YouTube
        strict comes before moderate.
    The order is enforced through ORDER_NET (see below), not through the size of the client networks.

    Web Category Overrides (scripts/policy_rating/ratings.py, domain entries only): a re-rated domain (and its
    subdomains) leaves every category list, its new category decides for each profile: the profile blocks it when
    it blocks a list standing for the category (ratings.json "dns", e.g. ut1_gambling for gambling) or the local
    category itself -> "*.<domain>" in the profile's forced policy (list id "rating:<category>", the profile's allow
    list still wins); otherwise the domain is in the profile's "rating" pass policy (after the forced blocks, before
    the filters, its passlist covers the domain), unless the profile's own block entries cover it (they decide).
    Policy order: forced blocks, rating passes, filters, safe search.

    Profiles never apply to the firewall itself: its resolver uses loopback (/etc/resolv.conf), which is
    removed from all client networks ("any" = all IPv4 but 127/8, IPv6 global, unique local, link-local).
    Client networks are resolved (interfaces, pf tables) when the list is built; scripts/policy_dns/netcheck.py
    rebuilds it when they change.

    Policy ids are deterministic UUIDs (the query database stores them in a UUID column); the mapping
    back to profiles (and the assignments each client network comes from) is written to
    /var/db/ospolicy_dns/state.json.
"""

import ipaddress
import os
import re
import socket
import subprocess
import syslog
import time
import ujson
import uuid
from . import BaseBlocklistHandler

import sys
sys.path.insert(0, '/usr/local/opnsense/scripts/policy_rating')
try:
    import ratings as _ratings
except ImportError:
    _ratings = None

CONFIG_FILE = '/usr/local/etc/unbound/ospolicy_dnsfilter.json'
CATALOG_FILE = '/usr/local/opnsense/scripts/policy_dns/catalog.json'
STATE_DIR = '/var/db/ospolicy_dns'
STATE_FILE = STATE_DIR + '/state.json'
CACHE_DIR = STATE_DIR + '/cache'
# domains of monitored categories (answered normally, lookups logged by Log & Report), one file per category
MONITOR_DIR = STATE_DIR + '/monitor'
ID_NAMESPACE = uuid.UUID('5d0c4c8e-2f0e-4b8a-9a36-0f5f2c1d0b11')
# the firewall's own lookups (system resolver on loopback, /etc/resolv.conf) are never filtered
EXCLUDED_NETS = [ipaddress.ip_network(n) for n in ('127.0.0.0/8', '::1/128', '::/128')]
# client source "any": IPv4 without loopback, IPv6 global unicast, unique local and link-local
ANY_NETS = [ipaddress.ip_network(n) for n in ('0.0.0.0/0', '2000::/3', 'fc00::/7', 'fe80::/10')]
# client networks per profile after merging: the resolver scans them on every lookup of a listed name
MAX_NETWORKS = 1024
# Extra source network of every policy of this handler. The dnsbl module sorts the policies of all handlers
# by their largest source network and keeps the order of get_policies() for equal sizes: with this network
# all policies of the handler are equally "large", so the order of _build_plan() decides (forced blocks,
# filters, safe search). Multicast is never the source address of a query, so nothing matches it.
ORDER_NET = 'ff00::/8'
# safe search policies: YouTube strict before moderate, the search engines last (same answer for everyone)
SAFESEARCH_ORDER = {'youtube:strict': 0, 'youtube:moderate': 1}

HOSTS_SKIP = {
    'localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost', 'ip6-loopback',
    'ip6-localnet', 'ip6-mcastprefix', 'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts', '0.0.0.0'
}

GOOGLE_TLDS = [
    "com", "ad", "ae", "com.af", "com.ag", "com.ai", "al", "am", "co.ao", "com.ar", "as", "at", "com.au", "az",
    "ba", "com.bd", "be", "bf", "bg", "com.bh", "bi", "bj", "com.bn", "com.bo", "com.br", "bs", "bt", "co.bw",
    "by", "com.bz", "ca", "cd", "cf", "cg", "ch", "ci", "co.ck", "cl", "cm", "cn", "com.co", "co.cr", "com.cu",
    "cv", "com.cy", "cz", "de", "dj", "dk", "dm", "com.do", "dz", "com.ec", "ee", "com.eg", "es", "com.et", "fi",
    "com.fj", "fm", "fr", "ga", "ge", "gg", "com.gh", "com.gi", "gl", "gm", "gr", "com.gt", "gy", "com.hk", "hn",
    "hr", "ht", "hu", "co.id", "ie", "co.il", "im", "co.in", "iq", "is", "it", "je", "com.jm", "jo", "co.jp",
    "co.ke", "com.kh", "ki", "kg", "co.kr", "com.kw", "kz", "la", "com.lb", "li", "lk", "co.ls", "lt", "lu", "lv",
    "com.ly", "co.ma", "md", "me", "mg", "mk", "ml", "com.mm", "mn", "ms", "com.mt", "mu", "mv", "mw", "com.mx",
    "com.my", "co.mz", "com.na", "com.ng", "com.ni", "ne", "nl", "no", "com.np", "nr", "nu", "co.nz", "com.om",
    "com.pa", "com.pe", "com.pg", "com.ph", "com.pk", "pl", "pn", "com.pr", "ps", "pt", "com.py", "com.qa", "ro",
    "ru", "rw", "com.sa", "com.sb", "sc", "se", "com.sg", "sh", "si", "sk", "com.sl", "sn", "so", "sm", "sr", "st",
    "com.sv", "td", "tg", "co.th", "com.tj", "tl", "tm", "tn", "to", "com.tr", "tt", "com.tw", "co.tz", "com.ua",
    "co.ug", "co.uk", "com.uy", "co.uz", "com.vc", "co.ve", "vg", "co.vi", "com.vn", "vu", "ws", "rs", "co.za",
    "co.zm", "co.zw", "cat"
]

# engine => (safe endpoint, names answered with its address, fallback IPv4 addresses)
SAFE_SEARCH = {
    'google': ('forcesafesearch.google.com', ['www.google.%s' % tld for tld in GOOGLE_TLDS], ['216.239.38.120']),
    'bing': ('strict.bing.com', ['bing.com', 'www.bing.com'], ['204.79.197.220']),
    # DuckDuckGo's documented DNS method: answer its names with the address of safe.duckduckgo.com (strict safe search)
    'duckduckgo': ('safe.duckduckgo.com', ['duckduckgo.com', 'www.duckduckgo.com', 'duck.com'], ['52.142.126.100']),
}
YOUTUBE_NAMES = [
    'www.youtube.com', 'm.youtube.com', 'youtubei.googleapis.com', 'youtube.googleapis.com',
    'www.youtube-nocookie.com'
]
YOUTUBE = {
    'strict': ('restrict.youtube.com', ['216.239.38.120']),
    'moderate': ('restrictmoderate.youtube.com', ['216.239.38.119']),
}


def _policy_id(*parts):
    return str(uuid.uuid5(ID_NAMESPACE, '/'.join(str(x) for x in parts)))


def _domain_regex(entry):
    """ allow list entry => regex matched (re.match, so anchored at the start) against the queried name """
    if entry.startswith('*.'):
        return r'(.*\.)?' + re.escape(entry[2:]) + '$'
    return re.escape(entry) + '$'


def _parents(name):
    """ parent domains of a name, nearest first: a.b.example.com => b.example.com, example.com, com """
    labels = name.split('.')
    return ['.'.join(labels[i:]) for i in range(1, len(labels))]


def _assignment_origin(key):
    """ assignment key => (kind, reference): policy / interface (DNS service) / api / manual """
    key = key or ''
    if key.startswith('policy:'):
        return 'policy', key[7:]
    if key.startswith('dnsservice:'):
        return 'interface', key[11:]
    return ('api' if key else 'manual'), key


class AllowList:
    """ allow list of one profile: exact names and wildcard bases ("*.example.com" = the domain and below) """
    def __init__(self, entries):
        self.exact = set()
        self.wild = set()
        for entry in entries or []:
            entry = entry.strip().lower()
            if entry.startswith('*.'):
                self.wild.add(entry[2:])
            elif entry:
                self.exact.add(entry)

    def covers_tree(self, name):
        """ name and every name below it are allowed """
        if not self.wild:
            return False
        return name in self.wild or any(p in self.wild for p in _parents(name))

    def allows(self, name):
        return name in self.exact or self.covers_tree(name)

    def drops(self, domain, wildcard):
        """ list entry that never blocks anything for this profile (its own allow list covers all it lists) """
        return self.covers_tree(domain) or (not wildcard and domain in self.exact)


class OSPolicyDnsBlocklistHandler(BaseBlocklistHandler):
    def __init__(self):
        self._plan = None
        self._catalog = {}
        self._rating_hosts = []
        super().__init__(CONFIG_FILE)
        # before the stock handler (10): on equally sized networks the more explicit profile goes first
        self.priority = 5

    def _load_config(self):
        """ JSON instead of the ini file of the base class """
        self.cnf = None
        try:
            if os.path.exists(self.config):
                with open(self.config) as f:
                    self.cnf = ujson.load(f)
            if os.path.exists(CATALOG_FILE):
                with open(CATALOG_FILE) as f:
                    self._catalog = {c['id']: c for c in ujson.load(f).get('categories', [])}
        except (OSError, ValueError) as e:
            syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: unable to read configuration (%s)' % e)
            self.cnf = None
        self._ratings = None
        self._rating_hosts = []
        if _ratings is not None:
            try:
                self._ratings = _ratings.Ratings()
                self._ratings.refresh()
                self._rating_hosts = self._ratings.host_entries()
            except Exception as e:
                syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: unable to read the rating overrides (%s)' % e)
                self._ratings = None
                self._rating_hosts = []

    # ------------------------------------------------------------------------------------------------
    # plan: profiles => client networks => dnsbl policies
    # ------------------------------------------------------------------------------------------------

    @staticmethod
    def _resolve_alias(name):
        """ alias content from the loaded pf table (nested aliases are flattened there) """
        try:
            out = subprocess.run(
                ['/sbin/pfctl', '-t', name, '-T', 'show'], capture_output=True, text=True, timeout=20
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if out.returncode != 0:
            return None
        nets = []
        for line in out.stdout.split('\n'):
            line = line.strip()
            if not line or line.startswith('!'):
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue
        return nets

    @staticmethod
    def _resolve_interface(device):
        """ networks of the (non link-local) addresses of an interface """
        try:
            out = subprocess.run(['/sbin/ifconfig', device], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        if out.returncode != 0:
            return None
        nets = []
        for line in out.stdout.split('\n'):
            parts = line.split()
            try:
                if len(parts) >= 4 and parts[0] == 'inet' and parts[2] == 'netmask':
                    mask = int(parts[3], 16) if parts[3].startswith('0x') else parts[3]
                    nets.append(ipaddress.ip_network('%s/%s' % (parts[1], ipaddress.IPv4Address(mask)), strict=False))
                elif len(parts) >= 4 and parts[0] == 'inet6' and parts[2] == 'prefixlen':
                    addr = ipaddress.ip_address(parts[1].split('%')[0])
                    if not addr.is_link_local:
                        nets.append(ipaddress.ip_network('%s/%s' % (addr, parts[3]), strict=False))
            except ValueError:
                continue
        return nets

    def _resolve_sources(self, sources, unresolved, empty):
        nets = []
        for source in sources:
            source = source.strip()
            if not source:
                continue
            if source == 'any':
                nets += list(ANY_NETS)
                continue
            try:
                net = ipaddress.ip_network(source, strict=False)
                # 0.0.0.0/0 and ::/0 are "any" of their family
                nets += [n for n in ANY_NETS if n.version == net.version] if net.prefixlen == 0 else [net]
                continue
            except ValueError:
                pass
            device = (self.cnf.get('interfaces') or {}).get(source)
            if device:
                # interface network ("lan"): the configured networks of its device
                alias_nets = self._resolve_interface(device)
            elif re.match(r'^[A-Za-z0-9_]{1,64}$', source):
                alias_nets = self._resolve_alias(source)
            else:
                alias_nets = None
            if alias_nets is None:
                unresolved.append(source)
            elif not alias_nets:
                # empty table or interface without address: covers nobody until it is filled (netcheck.py)
                empty.append(source)
            else:
                nets += alias_nets
        return nets

    @staticmethod
    def _client_networks(nets):
        """
        merged client networks without the firewall itself: its own lookups (system resolver, VPN peers by
        hostname, firmware mirrors) reach Unbound over loopback and must never be filtered.
        """
        result = []
        for version in (4, 6):
            family = [n for n in nets if n.version == version]
            if not family:
                continue
            family = list(ipaddress.collapse_addresses(family))
            for ex in [e for e in EXCLUDED_NETS if e.version == version]:
                parts = []
                for net in family:
                    if net.subnet_of(ex):
                        continue
                    parts += list(net.address_exclude(ex)) if ex.subnet_of(net) else [net]
                family = parts
            result += list(ipaddress.collapse_addresses(family)) if family else []
        return sorted(result, key=lambda n: (n.version, n.prefixlen, int(n.network_address)))

    def resolve_profiles(self):
        """ profile uuid => {nets, unresolved, empty, keys} of the enabled assignments """
        profiles = {p['uuid']: p for p in (self.cnf or {}).get('profiles', []) if p.get('uuid')}
        assigned = {}
        for item in (self.cnf or {}).get('assignments', []):
            profile = profiles.get(item.get('profile'))
            if not item.get('enabled') or profile is None:
                continue
            entry = assigned.setdefault(profile['uuid'], {
                'nets': [], 'unresolved': [], 'empty': [], 'keys': [], 'origins': []
            })
            entry['keys'].append(item.get('key') or item.get('uuid'))
            nets = self._resolve_sources(item.get('sources', []), entry['unresolved'], entry['empty'])
            entry['nets'] += nets
            kind, ref = _assignment_origin(item.get('key'))
            entry['origins'].append({
                'key': item.get('key') or item.get('uuid'), 'kind': kind, 'ref': ref,
                'label': item.get('description') or ref or item.get('uuid') or '', 'nets': nets
            })
        for entry in assigned.values():
            entry['nets'] = self._client_networks(entry['nets'])
            for origin in entry['origins']:
                origin['networks'] = [str(n) for n in self._client_networks(origin.pop('nets'))]
            entry['unresolved'] = sorted(set(entry['unresolved']))
            entry['empty'] = sorted(set(entry['empty']))
        return profiles, assigned

    @staticmethod
    def resolved_signature(assigned):
        """ resolved client networks as stored in the state, netcheck.py compares it to the current ones """
        return {
            puuid: sorted([str(n) for n in e['nets']] + ['!' + x for x in e['unresolved']] +
                          ['-' + x for x in e['empty']])
            for puuid, e in assigned.items()
        }

    @staticmethod
    def _resolve_ipv4(hostname, fallback, previous):
        try:
            addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM)})
            if addrs:
                return addrs[0]
        except (OSError, UnicodeError):
            pass
        if previous:
            return previous
        return fallback[0] if fallback else None

    @staticmethod
    def _empty_plan():
        return {'policies': [], 'profiles': {}, 'categories': {}, 'monitor': {}, 'ids': {}, 'safesearch': {},
                'filters': {}, 'forced': {}, 'custom': [], 'interest': {}, 'warnings': [], 'overlaps': [],
                'rating_block': {}, 'rating_pass': {}, 'rated': set()}

    def _build_plan(self):
        plan = self._empty_plan()
        if not self.cnf:
            return plan
        previous = {}
        try:
            with open(STATE_FILE) as f:
                previous = ujson.load(f).get('safesearch_addresses', {})
        except (OSError, ValueError):
            pass

        profiles, assigned = self.resolve_profiles()
        plan['resolved'] = self.resolved_signature(assigned)

        # policies per stage, concatenated in this order at the end (see the module description)
        forced, rated, filters, safe = [], [], [], []
        plan['rated'] = set(host for host, _ in self._rating_hosts)
        safe_addr = {}
        # names an allow list or safe search treats specially => [(owner profile uuid, kind)], kind
        # exact | wild (allow entries) | safesearch
        interest = {}

        def add_policy(stage, puuid, pid, source_nets, kind, description, policy_address, policy_rcode, passlist,
                       order=0):
            stage.append((order, {
                'source_nets': source_nets + [ORDER_NET],
                'address': policy_address,
                'rcode': policy_rcode,
                'description': description,
                'id': pid,
                'passlist': passlist,
            }))
            plan['ids'][pid] = {'profile': puuid, 'kind': kind}
            plan['profiles'][puuid]['policies'].append(pid)

        for puuid, entry in sorted(assigned.items(), key=lambda x: (profiles[x[0]].get('name', ''), x[0])):
            profile = profiles[puuid]
            info = {
                'name': profile.get('name', ''),
                'enabled': bool(profile.get('enabled')),
                'assignments': entry['keys'],
                'origins': entry['origins'],
                'networks': [],
                'unresolved': entry['unresolved'] + entry['empty'],
                'policies': [],
                'log_blocked': bool(profile.get('log_blocked')),
                'categories': [],
                'monitor': [],
                # own block / allow entries, Log & Report names every profile that blocks a name
                'domain_block': [d.strip().lower() for d in profile.get('domain_block', []) if d.strip()],
                'domain_allow': [d.strip().lower() for d in profile.get('domain_allow', []) if d.strip()],
                'safesearch': bool(profile.get('safesearch')),
                'youtube': profile.get('youtube') if profile.get('youtube') in YOUTUBE else 'off',
            }
            plan['profiles'][puuid] = info
            if not profile.get('enabled'):
                continue
            for source in entry['empty']:
                plan['warnings'].append('profile %s: %s has no addresses, its clients are not filtered' % (
                    info['name'], source))
            merged = entry['nets']
            if len(merged) > MAX_NETWORKS:
                # every lookup of a listed name scans the networks of each matching policy
                plan['warnings'].append(
                    'profile %s: %d client networks (more than %d), not applied; use a smaller alias' % (
                        info['name'], len(merged), MAX_NETWORKS))
                continue
            info['networks'] = [str(n) for n in merged]
            if not merged:
                continue

            categories = []
            local_block = set()
            for cat in profile.get('categories', []):
                meta = self._catalog.get(cat)
                if _ratings is not None and _ratings.is_local(cat):
                    # local category of the rating overrides: no list, only the domains re-rated into it
                    local_block.add(cat)
                elif meta is None:
                    plan['warnings'].append('profile %s: unknown category %s' % (info['name'], cat))
                elif meta.get('commercial') != 'yes' and not profile.get('licence_ack'):
                    plan['warnings'].append('profile %s: licence of %s not acknowledged' % (info['name'], cat))
                else:
                    categories.append(cat)
            info['categories'] = categories
            # monitored categories are not listed for the resolver (the dnsbl module blocks every listed name):
            # Log & Report matches the logged lookups of the profile's clients against their domains
            local_monitor = set()
            for cat in profile.get('monitor_categories', []):
                meta = self._catalog.get(cat)
                if _ratings is not None and _ratings.is_local(cat):
                    local_monitor.add(cat)
                    continue
                if meta is None or cat in categories:
                    continue
                if meta.get('commercial') != 'yes' and not profile.get('licence_ack'):
                    plan['warnings'].append('profile %s: licence of %s not acknowledged' % (info['name'], cat))
                    continue
                info['monitor'].append(cat)
                plan['monitor'].setdefault(cat, []).append(puuid)

            action = profile.get('action', 'nxdomain')
            rcode = 'NXDOMAIN' if action == 'nxdomain' else 'NOERROR'
            address = profile.get('redirect_address') if action == 'redirect' else ''
            address = address or '0.0.0.0'
            allow = AllowList(info['domain_allow'])
            passlist = '|'.join(_domain_regex(d) for d in info['domain_allow'])
            all_nets = [str(n) for n in merged]
            for name in allow.exact:
                interest.setdefault(name, []).append((puuid, 'exact'))
            for name in allow.wild:
                interest.setdefault(name, []).append((puuid, 'wild'))

            # rating overrides: the new category decides (see the module description)
            own_block = AllowList(info['domain_block'])
            rating_block, rating_pass = [], []
            info['rating_monitor'] = []
            for host, cat in self._rating_hosts:
                lists = self._ratings.dns_lists(cat)
                if any(x in categories or x in local_block for x in lists):
                    rating_block.append((host, cat))
                    continue
                if any(x in info['monitor'] or x in local_monitor for x in lists):
                    info['rating_monitor'].append(host)
                if own_block.allows(host):
                    continue        # the profile's own block entries decide
                rating_pass.append((host, cat))
            info['rating_block'] = [h for h, _ in rating_block]
            info['rating_pass'] = [h for h, _ in rating_pass]

            # filter policy: category lists and own block entries, listed once for all client networks; the
            # forced policy lists the names this profile blocks that other profiles allow (filled by
            # blocklists_iter(), it needs the category lists)
            if categories or info['domain_block'] or rating_block:
                prof = {'uuid': puuid, 'allow': allow, 'block': info['domain_block'], 'hits_exact': {},
                        'hits_wild': {}}
                pid = _policy_id(puuid, 'categories')
                add_policy(filters, puuid, pid, all_nets, 'filter', 'DNS filter %s' % info['name'], address, rcode,
                           passlist)
                plan['filters'][pid] = prof
                for cat in categories:
                    plan['categories'].setdefault(cat, []).append(pid)
                if info['domain_block']:
                    plan['custom'].append((pid, prof))
                fid = _policy_id(puuid, 'forced')
                add_policy(forced, puuid, fid, all_nets, 'filter', 'DNS filter %s (forced)' % info['name'], address,
                           rcode, passlist)
                plan['forced'][puuid] = (fid, prof)
                if rating_block:
                    plan['rating_block'][fid] = rating_block
                if rating_pass:
                    # re-rated domains this profile allows: passed before its (and every other profile's) filters
                    rid = _policy_id(puuid, 'rating')
                    add_policy(rated, puuid, rid, all_nets, 'rating', 'DNS filter %s (rating overrides)' % info['name'],
                               address, rcode, '|'.join(_domain_regex('*.' + h) for h, _ in rating_pass))
                    plan['rating_pass'][rid] = rating_pass
                    for host, _ in rating_pass:
                        interest.setdefault(host, []).append((puuid, 'rating'))

            # search engines follow the safe search switch, YouTube has its own setting (off/moderate/strict)
            engines = {}
            if profile.get('safesearch'):
                engines = dict((k, (v[0], v[1], v[2])) for k, v in SAFE_SEARCH.items())
            if profile.get('youtube') in YOUTUBE:
                host, fallback = YOUTUBE[profile['youtube']]
                engines['youtube'] = (host, YOUTUBE_NAMES, fallback)
            for engine, (host, names, fallback) in engines.items():
                if host not in safe_addr:
                    safe_addr[host] = self._resolve_ipv4(host, fallback, previous.get(host))
                if not safe_addr[host]:
                    plan['warnings'].append('safe search: unable to resolve %s' % host)
                    continue
                sid = _policy_id(puuid, 'safesearch', engine)
                order = SAFESEARCH_ORDER.get('%s:%s' % (engine, profile.get('youtube')) if engine == 'youtube'
                                             else engine, 2)
                add_policy(safe, puuid, sid, all_nets, 'safesearch',
                           'DNS filter %s safe search %s' % (info['name'], engine), safe_addr[host], 'NOERROR', '',
                           order)
                plan['safesearch'].setdefault(sid, names)
                for name in names:
                    interest.setdefault(name, []).append((puuid, 'safesearch'))

        # stable sorts: profiles keep their (name) order within a stage
        plan['policies'] = [p for _, p in forced] + [p for _, p in rated] + [p for _, p in filters] + \
            [p for _, p in sorted(safe, key=lambda x: x[0])]
        plan['interest'] = interest
        plan['interest_parents'] = set(p for name in interest for p in _parents(name))
        plan['safesearch_addresses'] = {k: v for k, v in safe_addr.items() if v}

        # client networks used by more than one profile (information): a name blocked by any of them is
        # blocked, allow lists only apply within their own profile, the strictest safe search wins
        flat = [(puuid, ipaddress.ip_network(n)) for puuid, p in plan['profiles'].items() for n in p['networks']]
        overlaps = []
        per_pair = {}
        for i, (pa, na) in enumerate(flat):
            for pb, nb in flat[i + 1:]:
                if pa != pb and na.version == nb.version and na.overlaps(nb):
                    # a few examples per pair of profiles are enough for the notice
                    pair = (pa, pb)
                    per_pair[pair] = per_pair.get(pair, 0) + 1
                    if per_pair[pair] <= 3:
                        overlaps.append({'profiles': [pa, pb], 'networks': [str(na), str(nb)]})
        plan['overlaps'] = overlaps
        return plan

    def _get_plan(self):
        if self._plan is None:
            try:
                self._plan = self._build_plan()
            except Exception as e:
                syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: unable to build policies (%s)' % e)
                self._plan = self._empty_plan()
                self._plan['warnings'].append(str(e))
        return self._plan

    def get_policies(self):
        return [p.copy() for p in self._get_plan()['policies']]

    # ------------------------------------------------------------------------------------------------
    # domains
    # ------------------------------------------------------------------------------------------------

    def _download(self, category, ttl):
        """ cached download of a category list, an old copy is kept when the download fails """
        meta = self._catalog[category]
        os.makedirs(CACHE_DIR, mode=0o750, exist_ok=True)
        target = '%s/%s.txt' % (CACHE_DIR, category)
        error = None
        if not os.path.exists(target) or time.time() - os.stat(target).st_mtime >= ttl:
            tmp = target + '.tmp'
            try:
                with open(tmp, 'w') as outf:
                    for line in self._uri_reader(meta['url']):
                        outf.write(line + '\n')
                os.replace(tmp, target)
            except Exception as e:
                error = str(e)
                syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: download of %s failed (%s)' % (category, e))
                if os.path.exists(tmp):
                    os.remove(tmp)
        return target if os.path.exists(target) else None, error

    def _domains(self, category, filename):
        fmt = self._catalog[category].get('format', 'wildcard')
        with open(filename, errors='replace') as f:
            for line in f:
                line = line.split('#', 1)[0].strip().lower()
                if not line or line.startswith('!'):
                    continue
                wildcard = False
                if fmt == 'hosts':
                    parts = line.split()
                    entry = parts[-1] if len(parts) > 1 else parts[0]
                    if entry in HOSTS_SKIP:
                        continue
                elif fmt == 'ut1':
                    # squidGuard semantics: a domain includes its subdomains
                    entry = line.lstrip('.')
                    wildcard = True
                else:
                    entry = line
                    if entry.startswith('*.'):
                        entry = entry[2:]
                        wildcard = True
                    elif entry.startswith('||') and entry.endswith('^'):
                        entry = entry[2:-1]
                        wildcard = True
                if self.domain_pattern.match(entry):
                    yield entry, wildcard

    def blocklists_iter(self):
        plan = self._get_plan()
        ttl = max(1, int((self.cnf or {}).get('update_interval', 24))) * 3600
        stats = {}
        seen = {}
        interest = plan.get('interest') or {}
        parents = plan.get('interest_parents') or set()
        rated = plan.get('rated') or set()

        def overridden(domain):
            """ the domain is re-rated (itself or below a re-rated domain): category lists do not decide """
            if domain in rated:
                return True
            pos = domain.find('.')
            while pos >= 0:
                if domain[pos + 1:] in rated:
                    return True
                pos = domain.find('.', pos + 1)
            return False

        def note(prof, domain, wildcard, bl):
            """ remember list entries at (or above) the names allow lists / safe search treat specially """
            if domain in interest or (wildcard and domain in parents):
                prof['hits_wild' if wildcard else 'hits_exact'].setdefault(domain, bl)

        for category, pids in plan['categories'].items():
            filename, error = self._download(category, ttl)
            count = 0
            if filename:
                for domain, wildcard in self._domains(category, filename):
                    count += 1
                    if rated and overridden(domain):
                        continue
                    key = '*.' + domain if wildcard else domain
                    for pid in pids:
                        prof = plan['filters'][pid]
                        # the profile's own allow list covers everything this entry lists: never listed
                        # (another profile's entry decides below an allowed name, allow lists stay per profile)
                        if prof['allow'].drops(domain, wildcard):
                            continue
                        # a name in several categories of one profile is listed once (first category)
                        if key not in seen.setdefault(pid, set()):
                            seen[pid].add(key)
                            if interest:
                                note(prof, domain, wildcard, category)
                            yield domain, pid, {'bl': category, 'wildcard': wildcard}
            stats[category] = {
                'entries': count,
                'error': error,
                'updated': os.stat(filename).st_mtime if filename else None
            }
            syslog.syslog(syslog.LOG_NOTICE, 'ospolicy dns filter: %s %d domains' % (category, count))
        seen = None
        self._write_monitor(plan, ttl, stats)

        # own block entries, in the profile's filter policy (its passlist: the profile's allow list)
        for pid, prof in plan.get('custom', []):
            for entry in prof['block']:
                wildcard = entry.startswith('*.')
                domain = entry[2:] if wildcard else entry
                if self.domain_pattern.match(domain) and not prof['allow'].drops(domain, wildcard):
                    note(prof, domain, wildcard, 'custom')
                    yield domain, pid, {'bl': 'custom', 'wildcard': wildcard}

        # rating overrides: blocked re-rated domains in the forced policies, allowed ones in the rating policies
        for pid, entries in list(plan.get('rating_block', {}).items()) + list(plan.get('rating_pass', {}).items()):
            for host, cat in entries:
                if self.domain_pattern.match(host):
                    yield host, pid, {'bl': 'rating:' + cat, 'wildcard': True}

        # forced blocks: names a profile blocks that another profile allows (or answers with safe search)
        forced = 0
        for puuid, (fid, prof) in plan.get('forced', {}).items():
            for domain, wildcard, bl in self._forced_entries(puuid, prof, interest):
                forced += 1
                yield domain, fid, {'bl': bl, 'wildcard': wildcard}
        if forced:
            syslog.syslog(syslog.LOG_NOTICE, 'ospolicy dns filter: %d names blocked across profiles' % forced)
        plan['forced_count'] = forced

        for sid, names in plan['safesearch'].items():
            for name in names:
                yield name, sid, {'bl': 'safesearch', 'wildcard': False}

        self._write_state(plan, stats)

    @staticmethod
    def _forced_entries(puuid, prof, interest):
        """
        Entries of the forced policy of profile "prof" (B): for every name n an allow list of another profile
        (A) or safe search of any profile lists, the block of B must win wherever both apply:
          - A allows "*.n" and B lists n or a parent of n as wildcard: B lists "*.n" (B's own passlist still
            lets B's allowed names through),
          - otherwise when B blocks n itself (listed exactly or below a wildcard, not allowed by B): B lists n.
        B's entries below an allowed name are more specific than A's allow and decide on their own.
        :return: [(domain, wildcard, list id)]
        """
        allow = prof['allow']
        exact_all, wild_all = prof['hits_exact'], prof['hits_wild']
        if not exact_all and not wild_all:
            return []
        exact_own = dict((k, v) for k, v in exact_all.items() if v == 'custom')
        wild_own = dict((k, v) for k, v in wild_all.items() if v == 'custom')
        result = {}
        for name, owners in interest.items():
            kinds = set(kind for owner, kind in owners if owner != puuid or kind == 'safesearch')
            if not kinds:
                continue
            exact, wild = exact_all, wild_all
            if kinds == {'rating'}:
                # a re-rated domain another profile allows: only this profile's own block entries count (its
                # category lists are overridden, its rating decision is in its own forced / rating policy)
                exact, wild = exact_own, wild_own
                kinds = {'wild'}
            elif 'rating' in kinds:
                kinds = (kinds - {'rating'}) | {'wild'}
            wild_bl = wild.get(name) or next((wild[p] for p in _parents(name) if p in wild), None)
            if 'wild' in kinds and wild_bl is not None and not allow.covers_tree(name):
                result[name] = (True, wild_bl)
                continue
            listed = exact.get(name) or wild_bl
            if listed is not None and not allow.allows(name):
                result[name] = (False, listed)
        return [(name, w, bl) for name, (w, bl) in sorted(result.items())]

    def _write_monitor(self, plan, ttl, stats):
        """ domains of the monitored categories for Log & Report: <domain> or *.<domain> per line """
        try:
            os.makedirs(MONITOR_DIR, mode=0o755, exist_ok=True)
            for name in os.listdir(MONITOR_DIR):
                if name.endswith('.txt') and name[:-4] not in plan.get('monitor', {}):
                    os.remove(os.path.join(MONITOR_DIR, name))
        except OSError as e:
            syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: unable to prepare %s (%s)' % (MONITOR_DIR, e))
            return
        for category in plan.get('monitor', {}):
            filename, error = self._download(category, ttl)
            count = 0
            target = '%s/%s.txt' % (MONITOR_DIR, category)
            if filename and (not os.path.exists(target) or os.stat(target).st_mtime < os.stat(filename).st_mtime):
                try:
                    with open(target + '.tmp', 'w') as outf:
                        for domain, wildcard in self._domains(category, filename):
                            count += 1
                            outf.write(('*.' if wildcard else '') + domain + '\n')
                    os.replace(target + '.tmp', target)
                    os.chmod(target, 0o644)
                except OSError as e:
                    error = str(e)
            elif os.path.exists(target):
                with open(target) as f_in:
                    count = sum(1 for _ in f_in)
            if category not in stats:
                stats[category] = {'entries': count, 'error': error,
                                   'updated': os.stat(filename).st_mtime if filename else None}

    def _write_state(self, plan, stats):
        signature = sorted(
            '%s:%s' % (pid, cat) for cat, pids in plan['categories'].items() for pid in pids
        )
        previous_signature = None
        changed_at = 0
        try:
            with open(STATE_FILE) as f:
                previous = ujson.load(f)
                previous_signature = previous.get('signature')
                changed_at = previous.get('signature_changed', 0)
        except (OSError, ValueError):
            pass
        now = time.time()
        if signature != previous_signature:
            changed_at = now
        state = {
            'time': now,
            'profiles': plan['profiles'],
            'ids': plan['ids'],
            'categories': stats,
            'monitor': plan.get('monitor', {}),
            'overlaps': plan.get('overlaps', []),
            'resolved': plan.get('resolved', {}),
            'warnings': plan['warnings'],
            'safesearch_addresses': plan.get('safesearch_addresses', {}),
            'forced': plan.get('forced_count', 0),
            'flush': sorted({
                e.lstrip('*.') for p in plan['profiles'].values()
                for e in p.get('domain_block', []) + p.get('domain_allow', [])
            } | {n for names in plan['safesearch'].values() for n in names} | set(plan.get('rated') or ())),
            # category lists of a client network changed: names cached before the change would be answered
            # from the cache until their TTL expires, flush.sh then empties the whole cache once
            'signature': signature,
            # several rebuilds can follow each other (DNS service, policy reload): keep flushing the whole cache
            # for a few minutes after the change, the module reloads the list up to 60 seconds later
            'signature_changed': changed_at,
            'flush_all': now - changed_at < 300,
        }
        try:
            os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
            with open(STATE_FILE + '.new', 'w') as f:
                ujson.dump(state, f)
            os.replace(STATE_FILE + '.new', STATE_FILE)
        except OSError as e:
            syslog.syslog(syslog.LOG_ERR, 'ospolicy dns filter: unable to write state (%s)' % e)
