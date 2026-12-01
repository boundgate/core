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
    Best guess of a device's operating system and type from its passive observations (see assetd.py) and
    the fingerprint table (fingerprints.json, our own data, sources documented there).

    Every observation is matched against the rules of its source; a hit is a piece of evidence
    {source, label, detail, family, version, type, weight}. Evidence is combined per OS family by noisy-OR
    (1 - prod(1 - w)); generic families support their specific ones (apple -> macos / ios / ...,
    linux -> android / chromeos / embedded), conflicting families lower the confidence.
"""
import json
import os
import re

TABLE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fingerprints.json')
# vendor specific identifiers (service domains, product names, SNMP enterprise numbers), optional
VENDOR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fingerprints_vendor_domains.json')
REGEX_SECTIONS = ('dhcp_vendor', 'user_agent', 'ssdp', 'ssdp_types', 'mdns_models', 'names', 'oui', 'lldp', 'dns',
                  'discovery_models', 'windows_build_text')
# a Windows build number weighs more than the DHCP request list guess ("10 / 11")
BUILD_WEIGHT = 0.9
# edition evidence (server / client) needed to resolve a build both editions share (e.g. 26100: 11 24H2 / Server 2025)
EDITION_MIN = 0.55
# specific network device types: generic "network" evidence supports them
NETWORK_TYPES = ('switch', 'ap', 'router', 'wlc', 'firewall')
# specific smart home device types: generic "iot" evidence (embedded stack, IoT vendor) supports them
IOT_TYPES = ('plug', 'light', 'thermostat', 'hub', 'camera', 'speaker')
# systems that run the vendors' apps: the smart home / service domains they contact say nothing about their type
APP_FAMILIES = ('windows', 'macos', 'ios', 'ipados', 'android', 'chromeos')
VERSION_RE = re.compile(r'(?:\bversion|\bver\.?|\bfirmware|\brelease|\bv)[ :]*([0-9]+(?:\.[0-9A-Za-z()_-]+)+)', re.IGNORECASE)
MIN_CONFIDENCE = 35

# specific family -> generic family whose evidence also supports it (factor)
PARENTS = {
    'macos': ('apple', 0.9), 'ios': ('apple', 0.9), 'ipados': ('apple', 0.9), 'tvos': ('apple', 0.8),
    'android': ('linux', 0.5), 'chromeos': ('linux', 0.6), 'embedded': ('linux', 0.5),
    # appliances run Linux or FreeBSD: their TCP fingerprints are no rival evidence
    'network': ('linux', 0.3),
    # a firewall is network equipment: generic network evidence (LLDP-MED class, capabilities) supports it
    'firewall': ('network', 0.8),
}

SOURCE_LABELS = {
    'dhcp': 'DHCP fingerprint', 'dhcp6': 'DHCPv6 fingerprint', 'tcp': 'TCP SYN fingerprint',
    'http': 'HTTP User-Agent', 'tls': 'TLS client fingerprint', 'mdns': 'mDNS announcement',
    'netbios': 'NetBIOS name registration', 'ssdp': 'UPnP / SSDP', 'lldp': 'LLDP', 'cdp': 'CDP',
    'oui': 'MAC vendor (OUI)', 'name': 'Host name', 'dns': 'Domains contacted',
    'mgmt': 'Management traffic', 'discovery': 'Discovery announcement', 'snmp': 'SNMP (active probe)',
    'lldp_med': 'LLDP-MED',
}

_table = None


def table():
    global _table
    if _table is None:
        with open(TABLE_FILE) as handle:
            _table = json.load(handle)
        try:
            with open(VENDOR_FILE) as handle:
                vendor = json.load(handle)
        except (OSError, ValueError):
            vendor = {}
        for section, rules in vendor.items():
            if isinstance(rules, list) and not section.startswith('_'):
                # vendor rules are the more specific ones: matched first
                _table[section] = rules + _table.get(section, [])
        for section in REGEX_SECTIONS:
            for rule in _table.get(section, []):
                rule['_re'] = re.compile(rule['re'], re.IGNORECASE)
                if rule.get('requires'):
                    rule['_requires'] = re.compile(rule['requires'], re.IGNORECASE)
    return _table


def ttl_initial(ttl):
    """ the initial TTL of an observed one (hosts on the segment: equal) """
    for initial in (32, 64, 128, 255):
        if ttl <= initial:
            return initial
    return 255


def _version(rule, match):
    version = rule.get('version', '')
    if match is not None and '$' in version:
        for i, group in enumerate(match.groups() or (), 1):
            version = version.replace('$%d' % i, group or '')
    return version


def _hit(evidence, source, detail, rule, weight=None, match=None, label=None):
    evidence.append({
        'source': source,
        'label': label or SOURCE_LABELS.get(source, source),
        'detail': detail,
        'family': rule.get('family', ''),
        'version': _version(rule, match),
        'type': rule.get('type', ''),
        'client': rule.get('client', ''),
        'weight': round(rule.get('weight', 0.3) if weight is None else weight, 3),
    })
    if rule.get('edition'):
        # Windows edition signal (server / client), resolves builds both editions share
        evidence[-1]['edition'] = rule['edition']
    for edition in ('server', 'client'):
        if rule.get('version_' + edition):
            # the version when an edition signal decides (e.g. DHCP "10 / 11" of a server: "Server 2016 or later")
            evidence[-1]['version_' + edition] = rule['version_' + edition]


def _desc_version(text):
    m = VERSION_RE.search(text or '')
    return m.group(1).rstrip('.,') if m else ''


def _regex(evidence, source, section, text, detail=None, first_only=True):
    """ :return: the (first) evidence added, None when no rule matched """
    if not text:
        return None
    first = None
    for rule in table().get(section, []):
        match = rule['_re'].search(text)
        if match:
            shown = detail or text
            _hit(evidence, source, shown + (' · %s' % rule['note'] if rule.get('note') else ''), rule, match=match)
            first = first or evidence[-1]
            if first_only:
                return first
    return first


def match_prl(evidence, prl, detail):
    """ option 55 against the dhcp rules: exact order, same set, or close (Jaccard) """
    if not prl:
        return
    best = None
    wanted = set(prl)
    for rule in table().get('dhcp', []):
        ref = rule['prl']
        if ref == prl:
            score = 1.0
        elif set(ref) == wanted:
            score = 0.8
        else:
            jaccard = len(wanted & set(ref)) / float(len(wanted | set(ref)))
            score = (jaccard - 0.25) if jaccard >= 0.75 else 0
        if score > 0 and (best is None or score > best[0]):
            best = (score, rule)
    if best is not None:
        _hit(evidence, 'dhcp', detail, best[1], weight=best[1]['weight'] * best[0])


def tcp_signature(value):
    return '%s %s, window %s, options %s%s' % (
        'hop limit' if value.get('v') == 6 else 'TTL', value.get('ttl'), value.get('win'), value.get('opts') or '-',
        (', wscale %s' % value['ws']) if value.get('ws') is not None else '')


def match_tcp(evidence, value):
    initial = ttl_initial(int(value.get('ttl') or 0))
    # IPv6 hosts take their initial hop limit from the router advertisement: only the option layout counts
    ipv6 = value.get('v') == 6
    for rule in table().get('tcp', []):
        if ipv6 and 'opts' not in rule:
            continue
        if not ipv6 and rule['ttl'] != initial:
            continue
        if 'opts' in rule and rule['opts'] != value.get('opts'):
            continue
        if 'win' in rule and value.get('win') not in rule['win']:
            continue
        if 'ws' in rule and rule['ws'] != value.get('ws'):
            continue
        _hit(evidence, 'tcp', tcp_signature(value), rule)
        return


def windows_builds(text):
    """ :return: Windows build numbers of the build table found in a User-Agent / description """
    t = table()
    known = dict((rule['build'], rule) for rule in t.get('windows_builds', []))
    found = []
    if not text:
        return found
    for rule in t.get('windows_build_text', []):
        if '_requires' in rule and not rule['_requires'].search(text):
            continue
        for match in rule['_re'].finditer(text):
            build = int(match.group(1))
            if build in known and build not in found:
                found.append(build)
    return found


def resolve_builds(evidence, builds):
    """ evidence of the Windows builds seen: client / server releases sharing a build need an edition signal,
        which also decides the version of other evidence with server / client variants """
    if not builds and not any(e.get('version_server') or e.get('version_client') for e in evidence):
        return
    known = dict((rule['build'], rule) for rule in table().get('windows_builds', []))
    hints = {'server': [], 'client': []}
    for e in evidence:
        if e.get('edition') in hints and e['weight'] > 0:
            hints[e['edition']].append(e)
    # combined like the families: a default computer name alone (0.5) does not decide, with a second signal it does
    strength = dict((k, _noisy_or([e['weight'] for e in v])) for k, v in hints.items())
    edition = ''
    if strength['server'] >= EDITION_MIN and strength['server'] > strength['client']:
        edition = 'server'
    elif strength['client'] >= EDITION_MIN and strength['client'] > strength['server']:
        edition = 'client'
    if edition:
        for e in evidence:
            if e.get('version_' + edition):
                e['version'] = e['version_' + edition]
                e['detail'] += ' · %s edition' % edition
                if edition == 'server' and not e['type']:
                    e['type'] = 'server'
    for build, source, text in builds:
        rule = known[build]
        detail = 'Windows build %d in "%s"' % (build, text[:140])
        version = rule['version']
        kind = rule.get('type', '')
        if edition and rule.get(edition):
            version = rule[edition]
            kind = 'server' if edition == 'server' else ''
            detail += ' · shared by %s, %s edition from: %s' % (
                rule['version'], edition, '; '.join(e['detail'] for e in hints[edition][:2]))
        elif rule.get('server'):
            detail += ' · shared by %s, no edition signal' % rule['version']
        _hit(evidence, source, detail, {'family': 'windows', 'version': version, 'type': kind, 'weight': BUILD_WEIGHT})


def evidence_of(observations, vendor='', mac=''):
    """
    :param observations: [{source, kind, value (dict), first, last, count}]
    :param vendor: MAC vendor (OUI organisation)
    :param mac: MAC address
    :return: (evidence list, names list)
    """
    t = table()
    evidence = []
    names = []
    builds = []

    def build_of(source, text):
        for build in windows_builds(text):
            if build not in [b[0] for b in builds]:
                builds.append((build, source, text))

    def name(value, source):
        value = (value or '').strip().rstrip('.')
        if value and value.lower() not in [n['name'].lower() for n in names]:
            names.append({'name': value, 'source': source})

    for obs in observations:
        source = obs['source']
        value = obs['value'] if isinstance(obs['value'], dict) else {}
        if source == 'dhcp':
            prl = value.get('prl') or []
            parts = ['options ' + ','.join(str(p) for p in prl)] if prl else []
            if value.get('vendor'):
                parts.append('vendor class "%s"' % value['vendor'])
            detail = ' · '.join(parts)
            match_prl(evidence, prl, detail)
            _regex(evidence, 'dhcp', 'dhcp_vendor', value.get('vendor'), 'vendor class "%s"' % value.get('vendor'))
            build_of('dhcp', value.get('vendor'))
            name(value.get('hostname'), 'DHCP option 12')
            name((value.get('fqdn') or '').split('.')[0], 'DHCP option 81')
        elif source == 'dhcp6':
            pen = value.get('pen')
            for rule in t.get('dhcp6_enterprise', []):
                if pen is not None and rule['pen'] == pen:
                    detail = 'vendor class enterprise %s%s' % (pen, (' "%s"' % ' '.join(value.get('vendor') or []))
                                                              if value.get('vendor') else '')
                    _hit(evidence, 'dhcp6', detail, rule)
            name((value.get('fqdn') or '').split('.')[0], 'DHCPv6 option 39')
        elif source == 'tcp':
            match_tcp(evidence, value)
        elif source == 'http':
            _regex(evidence, 'http', 'user_agent', value.get('ua'))
            build_of('http', value.get('ua'))
        elif source == 'tls':
            # JA4 / JA3 identify the TLS library of an application rather than the OS: shown, not weighted
            if value.get('ja4') or value.get('ja3'):
                evidence.append({'source': 'tls', 'label': SOURCE_LABELS['tls'],
                                 'detail': 'JA4 %s' % value['ja4'] if value.get('ja4') else 'JA3 %s' % value.get('ja3'),
                                 'family': '', 'version': '', 'type': '', 'client': '', 'weight': 0})
        elif source == 'mdns':
            for host in value.get('names') or []:
                name(re.sub(r'\.local$', '', host), 'mDNS')
            for service in value.get('services') or []:
                for rule in t.get('mdns_services', []):
                    if rule['service'] == service:
                        _hit(evidence, 'mdns', 'service %s' % service, rule)
            if value.get('model'):
                _regex(evidence, 'mdns', 'mdns_models', value['model'], 'model "%s"' % value['model'])
        elif source == 'dns':
            _regex(evidence, 'dns', 'dns', value.get('domain'), '%s (%s queries / connections)' % (value.get('domain'), value.get('count', 1)))
        elif source == 'lease':
            name(value.get('hostname'), 'DHCP lease')
        elif source == 'netbios':
            name(value.get('name'), 'NetBIOS')
        elif source == 'ssdp':
            _regex(evidence, 'ssdp', 'ssdp', value.get('server'), value.get('server'))
            build_of('ssdp', value.get('server'))
            if value.get('nt'):
                _regex(evidence, 'ssdp', 'ssdp_types', value['nt'], 'announces %s' % value['nt'])
        elif source in ('lldp', 'cdp'):
            desc = ' '.join(x for x in (value.get('sysdesc'), value.get('platform'), value.get('software')) if x)
            matched = _regex(evidence, source, 'lldp', desc, desc[:160])
            build_of(source, desc)
            revision = value.get('fw_rev') or value.get('sw_rev') or ''
            version = _desc_version(revision) or _desc_version(desc) or (revision if len(revision) <= 24 else '')
            if matched is not None and version and not matched['version']:
                matched['version'] = version
            enabled = int(value.get('enabled') or value.get('caps') or 0)
            for rule in t.get('lldp_capabilities', []):
                if enabled & (1 << rule['bit']):
                    _hit(evidence, source, 'capability %s' % rule['label'], rule)
            if enabled & (1 << 2) and enabled & (1 << 4) and not enabled & (1 << 3):
                # bridge and router: a layer 3 switch more often than a router with switch ports
                _hit(evidence, source, 'capabilities bridge + router', {'type': 'switch', 'weight': 0.35})
            if value.get('med_class'):
                for rule in t.get('lldp_med_class', []):
                    if rule['class'] == value['med_class']:
                        _hit(evidence, 'lldp_med', 'device type %s' % rule['label'], rule)
            if value.get('model'):
                _regex(evidence, 'lldp_med', 'lldp', value['model'], 'model "%s"' % value['model'])
            if source == 'lldp' and not value.get('sysname') and not value.get('sysdesc'):
                for rule in t.get('lldp_agents', []):
                    keys = ('chassis_kind', 'port_kind', 'ttl', 'med_class')
                    if all(rule.get(k) is None or rule[k] == value.get(k) for k in keys):
                        _hit(evidence, 'lldp', rule.get('label', 'LLDP agent'), rule)
                        break
            name(value.get('sysname') or value.get('device_id') or
                 (value.get('chassis') if value.get('chassis_kind') == 'local' else ''), source.upper())
        elif source == 'mgmt':
            for rule in t.get('mgmt_traffic', []):
                if rule['proto'] == value.get('proto') and rule['port'] == value.get('port') and \
                        rule['dir'] == value.get('dir'):
                    detail = '%s/%s %s%s' % (value['proto'].upper(), value['port'], rule.get('label', ''),
                                             (' (%s)' % value['peer']) if value.get('peer') else '')
                    _hit(evidence, 'mgmt', detail, rule)
        elif source == 'discovery':
            for rule in t.get('mgmt_traffic', []):
                if rule['proto'] == 'udp' and rule['port'] == value.get('port') and rule['dir'] == 'announce':
                    _hit(evidence, 'discovery', rule.get('label', ''), rule)
            model = value.get('model') or value.get('board') or value.get('platform') or ''
            matched = _regex(evidence, 'discovery', 'discovery_models', model, 'model "%s"' % model) if model else None
            if matched is not None and value.get('version'):
                matched['version'] = value['version']
            name(value.get('hostname') or value.get('identity'), 'discovery')
        elif source == 'snmp':
            desc = value.get('sysdescr') or ''
            matched = _regex(evidence, 'snmp', 'lldp', desc, 'sysDescr "%s"' % desc[:160])
            build_of('snmp', desc)
            version = _desc_version(desc)
            if matched is not None and version and not matched['version']:
                matched['version'] = version
            m = re.match(r'^\.?1\.3\.6\.1\.4\.1\.(\d+)', value.get('sysobjectid') or '')
            if m:
                for rule in t.get('snmp_enterprise', []):
                    if rule['pen'] == int(m.group(1)):
                        _hit(evidence, 'snmp', 'sysObjectID %s (%s)' % (value['sysobjectid'], rule.get('vendor', '')), rule)
            services = int(value.get('sysservices') or 0)
            for rule in t.get('snmp_services', []):
                if services & (1 << rule['bit']):
                    _hit(evidence, 'snmp', 'sysServices %s' % rule['label'], rule)
            name(value.get('sysname'), 'SNMP')
    for item in names:
        _regex(evidence, 'name', 'names', item['name'], '%s (%s)' % (item['name'], item['source']))
    if vendor:
        for rule in t.get('oui', []):
            if rule['_re'].search(vendor) and (not rule.get('type_if_mac') or re.match(rule['type_if_mac'], mac or '')):
                _hit(evidence, 'oui', vendor, rule)
    resolve_builds(evidence, builds)
    return evidence, names


def _noisy_or(weights):
    p = 1.0
    for w in weights:
        p *= (1.0 - max(0.0, min(0.99, w)))
    return 1.0 - p


def combine(evidence):
    """ :return: dict family, version, type, confidence (0..100), scores """
    t = table()
    families = t.get('families', {})
    own = {}
    for e in evidence:
        if e['family'] and e['weight'] > 0:
            own.setdefault(e['family'], []).append(e['weight'])
    scores = {}
    for family in set(list(own.keys()) + [f for f, (p, _) in PARENTS.items() if p in own]):
        weights = list(own.get(family, []))
        parent = PARENTS.get(family)
        if parent and parent[0] in own:
            weights += [w * parent[1] for w in own[parent[0]]]
        if family in own or len(weights):
            # a specific family needs evidence of its own to beat its generic parent
            scores[family] = _noisy_or(weights) * (1.0 if family in own else 0.7)
    result = {'family': '', 'version': '', 'type': '', 'confidence': 0,
              'scores': dict((k, round(v, 3)) for k, v in scores.items())}
    if scores:
        best = max(scores, key=lambda f: (round(scores[f], 3), f not in ('apple', 'linux')))
        lineage = {best}
        ancestor = best
        while ancestor in PARENTS and PARENTS[ancestor][0] not in lineage:
            ancestor = PARENTS[ancestor][0]
            lineage.add(ancestor)
        lineage |= set(f for f, (p, _) in PARENTS.items() if p == best)
        # rivals are families with evidence of their own (not those only inferred from a shared parent)
        rival = max([s for f, s in scores.items() if f not in lineage and f in own] or [0.0])
        confidence = int(round(100 * scores[best] * (1.0 - 0.6 * rival)))
        if confidence >= MIN_CONFIDENCE:
            result['family'] = best
            result['confidence'] = confidence
            versions = sorted([e for e in evidence if e['family'] in lineage and e['version']],
                              key=lambda e: e['weight'], reverse=True)
            result['version'] = versions[0]['version'] if versions else ''
    # device type: explicit type evidence, else the family's usual type
    types = {}
    app_host = result['family'] in APP_FAMILIES and result['confidence'] >= 60
    for e in evidence:
        if app_host and e['source'] == 'dns':
            continue
        if e['type'] and e['weight'] > 0:
            types.setdefault(e['type'], []).append(e['weight'])
    if result['family']:
        default = families.get(result['family'], {}).get('type')
        if default:
            types.setdefault(default, []).append(0.55 * result['confidence'] / 100.0)
    if types:
        specific = [k for k in NETWORK_TYPES if k in types]
        if specific and 'network' in types:
            for k in specific:
                types[k] = types[k] + [w * 0.8 for w in types['network']]
            del types['network']
        specific = [k for k in IOT_TYPES if k in types]
        if specific and 'iot' in types:
            for k in specific:
                types[k] = types[k] + [w * 0.8 for w in types['iot']]
            del types['iot']
        type_scores = dict((k, _noisy_or(v)) for k, v in types.items())
        best = max(type_scores, key=lambda k: type_scores[k])
        if best == 'vm':
            # a virtual router / switch / firewall: its function counts more than being virtual
            functional = [k for k in NETWORK_TYPES + ('network', 'server', 'storage') if type_scores.get(k, 0) >= 0.5]
            if functional:
                best = max(functional, key=lambda k: type_scores[k])
        result['type'] = best
    return result


def classify(observations, vendor='', mac=''):
    """
    :return: {os, family, version, icon, device_type, type_label, confidence, evidence: [...], names: [...]}
    """
    t = table()
    evidence, names = evidence_of(observations, vendor, mac)
    result = combine(evidence)
    family = t.get('families', {}).get(result['family'], {})
    return {
        'family': result['family'],
        'os': family.get('label', ''),
        'version': result['version'],
        # network equipment shows its type (firewall, switch, access point, router, controller), endpoints their OS
        'icon': t.get('type_icons', {}).get(result['type']) or (family.get('icon', '') if result['family'] else ''),
        'device_type': result['type'],
        'type_label': t.get('types', {}).get(result['type'], ''),
        'confidence': result['confidence'],
        'scores': result['scores'],
        'evidence': sorted(evidence, key=lambda e: e['weight'], reverse=True),
        'names': names,
    }
