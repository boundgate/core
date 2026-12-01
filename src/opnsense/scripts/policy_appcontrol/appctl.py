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
    Application Control on the flow based inspection instances (module PolicyIps): the application catalogue
    and the signatures generated for an Application Control profile.

    Catalogue: catalogue.json next to this script (shipped), replaced by /var/db/policy_appcontrol/catalogue.json
    when System > Updates fetched a valid newer one. Format: boundgate/docs-internal/application-control.md.

    Per profile every application gets one action (first match):
        application override > filter override (risk / technology / behaviour / popularity / vendor, first match)
        > category action (default allow)
    and the identification signatures of the application are written with that action:
        allow    alert (only with "log allowed applications": names the application in the traffic log)
        monitor  alert
        block    drop
        reset    reject (TCP: a reset to both sides), drop for UDP
    Identification: TLS / QUIC server name and HTTP host (domain, "=exact", "*.subdomains only"), the protocol
    the engine detected (ssh, rdp, ...), ET Open signatures by sid (copied from the downloaded rule files),
    own signatures of the catalogue (keyword white list), destination addresses of Internet Service Database
    services. A more specific name of another application with a different action is excluded from the
    broader name (drive.google.com allowed while google.com is blocked).
    Generated signatures use the sid range SID_BASE .. SID_MAX and carry the metadata
        ospolicy_app <app id>, ospolicy_act <allow|monitor|block|reset>, ospolicy_how <sni|quic|http|dns|proto|sig|addr|port|quic_block>
    read by the log daemon (scripts/policylog).

    CLI:
        appctl.py catalogue            catalogue for the GUI (JSON)
        appctl.py status               catalogue version / origin (JSON)
        appctl.py update [force]       fetch the catalogue from the configured URL (if any), validate it (JSON)
        appctl.py rules <profile.json> generated signatures of a profile (tests)
"""
import json
import os
import re
import sys
import time
import urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
from product_helper import user_agent  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLED = os.path.join(HERE, 'catalogue.json')
DB_DIR = '/var/db/policy_appcontrol'
UPDATED = DB_DIR + '/catalogue.json'
STATE = DB_DIR + '/state.json'
SETTINGS = '/usr/local/etc/policy_ips/appcontrol.json'
IPS_RULES = '/var/db/policy_ips/source/rules'
ISDB_INDEX = '/var/db/ospolicy/isdb/index.json'
ISDB_TABLES = '/var/db/ospolicy/isdb/tables'

# sink of the proxy's inspection hop (PolicyProxy ProxyConfig::HOP_SINK): replayed HTTP transactions of proxy-based
# policies reach the instance as connections to this address on the listener's hop port
HOP_SINK = '127.0.0.4'
SID_BASE = 9700000
SID_MAX = 9799999
ACTIONS = ('allow', 'monitor', 'block', 'reset')
RANK = {'allow': 0, 'monitor': 1, 'block': 2, 'reset': 2}
TCP_PROTOCOLS = {'tcp', 'http', 'http1', 'http2', 'tls', 'smtp', 'ftp', 'ssh', 'smb', 'imap', 'pop3', 'rdp', 'rfb',
                 'telnet', 'ldap', 'mqtt', 'pgsql', 'doh2'}
UDP_PROTOCOLS = {'udp', 'quic', 'bittorrent-dht', 'ike', 'snmp', 'ntp', 'dhcp', 'tftp'}
# app-layer protocols the catalogue may name (detected by the engine itself)
KNOWN_PROTOCOLS = TCP_PROTOCOLS | UDP_PROTOCOLS | {'dns', 'sip', 'krb5', 'nfs'}
HEADER_PROTOCOLS = KNOWN_PROTOCOLS | {'ip'}
# keywords allowed in the catalogue's own signatures (a downloaded catalogue must never reach lua, files, ...)
SAFE_KEYWORDS = {
    'content', 'nocase', 'depth', 'offset', 'distance', 'within', 'startswith', 'endswith', 'fast_pattern',
    'dsize', 'flow', 'pcre', 'isdataat', 'byte_test', 'byte_jump', 'ip_proto', 'http.uri', 'http.method',
    'http.host', 'http.user_agent', 'http.header', 'tls.sni', 'tls.cert_subject', 'tls.cert_issuer', 'quic.sni',
    'ja3.hash', 'ja4.hash', 'dns.query', 'ssh.software', 'ssh.proto', 'bsize', 'rawbytes', 'urilen',
}
HOST_RE = re.compile(r'^(=|\*\.)?[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$')
ID_RE = re.compile(r'^[a-z0-9][a-z0-9_.-]{0,47}$')
PORT_RE = re.compile(r'^(tcp|udp)/(\d{1,5})(-(\d{1,5}))?$')
HASH_RE = re.compile(r'^[a-z0-9_]{8,64}$')


# ------------------------------------------------------------------------------------------------------------
# catalogue

def _load(path):
    try:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def validate(data):
    """ :return: list of problems (empty: usable). Entries with bad fields are reported, not fixed. """
    errors = []
    if not isinstance(data, dict) or not isinstance(data.get('apps'), list) or not isinstance(data.get('categories'), list):
        return ['not a catalogue']
    cats = set()
    for cat in data['categories']:
        if not isinstance(cat, dict) or not ID_RE.match(str(cat.get('id', ''))):
            errors.append('bad category %r' % (cat,))
        else:
            cats.add(cat['id'])
    ids = set()
    for entry in data['apps']:
        if not isinstance(entry, dict) or not ID_RE.match(str(entry.get('id', ''))):
            errors.append('bad application %r' % (entry,)[:80])
            continue
        aid = entry['id']
        if aid in ids:
            errors.append('%s: duplicate id' % aid)
        ids.add(aid)
        if entry.get('category') not in cats:
            errors.append('%s: unknown category' % aid)
        for dom in entry.get('domains') or []:
            if not isinstance(dom, str) or not HOST_RE.match(dom):
                errors.append('%s: bad domain %r' % (aid, dom))
        for port in entry.get('ports') or []:
            if not isinstance(port, str) or not PORT_RE.match(port):
                errors.append('%s: bad port %r' % (aid, port))
        for proto in entry.get('protocols') or []:
            if proto not in KNOWN_PROTOCOLS:
                errors.append('%s: unknown protocol %r' % (aid, proto))
        for sid in entry.get('et') or []:
            if not isinstance(sid, int) or not 1 <= sid < 100000000:
                errors.append('%s: bad signature id %r' % (aid, sid))
        for rule in entry.get('rules') or []:
            if not isinstance(rule, dict) or rule.get('proto') not in HEADER_PROTOCOLS or \
                    safe_options(rule.get('options')) is None:
                errors.append('%s: rejected signature %r' % (aid, rule))
        for key in ('ja3', 'ja4'):
            for value in entry.get(key) or []:
                if not isinstance(value, str) or not HASH_RE.match(value):
                    errors.append('%s: bad %s %r' % (aid, key, value))
    return errors


def version_key(version):
    return [int(x) if x.isdigit() else 0 for x in re.split(r'[.-]', str(version or '0'))]


def load_catalogue():
    """ the newest valid catalogue, :return: (data, origin) """
    bundled = _load(BUNDLED) or {'version': '0', 'categories': [], 'apps': []}
    updated = _load(UPDATED)
    if updated is not None and not validate(updated) and \
            version_key(updated.get('version')) > version_key(bundled.get('version')):
        return updated, 'update'
    return bundled, 'bundled'


# ------------------------------------------------------------------------------------------------------------
# actions

def parse_pairs(value):
    """ "a:b,c:d" or {a: b} -> dict """
    if isinstance(value, dict):
        return dict((str(k), str(v)) for k, v in value.items())
    result = {}
    for item in str(value or '').split(','):
        key, _, action = item.partition(':')
        if key and action:
            result[key.strip()] = action.strip()
    return result


def filter_matches(flt, entry):
    for key, field in (('risk', 'risk'), ('popularity', 'popularity')):
        wanted = [int(x) for x in flt.get(key) or [] if str(x).isdigit()]
        if wanted and int(entry.get(field) or 0) not in wanted:
            return False
    for key in ('technology', 'behavior'):
        wanted = flt.get(key) or []
        if wanted and not set(wanted) & set(entry.get(key) or []):
            return False
    for key in ('vendor', 'category'):
        wanted = [str(x).lower() for x in flt.get(key) or []]
        if wanted and str(entry.get(key) or '').lower() not in wanted:
            return False
    return True


def resolve(profile, catalogue):
    """ :return: app id => action """
    cats = parse_pairs(profile.get('categories'))
    overrides = parse_pairs(profile.get('overrides'))
    filters = [f for f in profile.get('filters') or [] if isinstance(f, dict) and f.get('action') in ACTIONS]
    result = {}
    for entry in catalogue.get('apps', []):
        action = overrides.get(entry['id'])
        if action not in ACTIONS:
            action = next((f['action'] for f in filters if filter_matches(f, entry)), None)
        if action not in ACTIONS:
            action = cats.get(entry.get('category'), 'allow')
        result[entry['id']] = action if action in ACTIONS else 'allow'
    return result


# ------------------------------------------------------------------------------------------------------------
# signatures

def safe_options(options):
    """ :return: the options of a catalogue signature when every keyword is allowed, else None """
    if not isinstance(options, str) or '\n' in options or len(options) > 2000:
        return None
    text = options.strip()
    if not text.endswith(';'):
        return None
    # split at ';' outside quotes
    tokens, buf, quoted, escaped = [], '', False, False
    for ch in text:
        if escaped:
            buf += ch
            escaped = False
            continue
        if ch == '\\':
            buf += ch
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ';' and not quoted:
            tokens.append(buf.strip())
            buf = ''
            continue
        buf += ch
    if quoted or buf.strip():
        return None
    for token in tokens:
        keyword = token.split(':', 1)[0].strip()
        if keyword not in SAFE_KEYWORDS:
            return None
    return text


def host_parts(pattern):
    """ catalogue name -> (kind, name): domain (name and subdomains), exact, sub (subdomains only) """
    if pattern.startswith('='):
        return 'exact', pattern[1:]
    if pattern.startswith('*.'):
        return 'sub', pattern[2:]
    return 'domain', pattern


def covers(outer, inner):
    """ every name matching inner also matches outer (inner is the more specific one) """
    okind, oname = outer
    ikind, iname = inner
    if (okind, oname) == (ikind, iname):
        return False
    if okind == 'exact':
        return False
    if iname == oname:
        # "domain" covers the exact name and the subdomains
        return okind == 'domain'
    return iname.endswith('.' + oname)


def host_condition(buffer, part, excludes, nocase=True):
    """ sticky buffer conditions for one name, the buffer gets a leading dot (dotprefix) """
    kind, name = part
    nc = ' nocase;' if nocase else ''
    opts = '%s; dotprefix; content:".%s"; endswith;%s' % (buffer, name, nc)
    if kind == 'exact':
        opts = '%s; dotprefix; content:".%s"; startswith; endswith;%s' % (buffer, name, nc)
    elif kind == 'sub':
        opts += ' pcre:"/^\\..+\\.%s$/i";' % re.escape(name).replace('/', '\\/')
    for ekind, ename in excludes[:40]:
        esc = re.escape(ename).replace('/', '\\/')
        regex = {'exact': '^\\.%s$', 'sub': '\\..+\\.%s$', 'domain': '\\.%s$'}[ekind] % esc
        opts += ' pcre:!"/%s/i";' % regex
    return opts


def port_list(ports, transport):
    out = []
    for port in ports or []:
        match = PORT_RE.match(port)
        if match and match.group(1) == transport:
            out.append(match.group(2) + (':' + match.group(4) if match.group(4) else ''))
    return out


class Writer:
    """ collects the generated signatures of one profile """

    def __init__(self, sid_base=SID_BASE, sid_max=SID_MAX):
        self.lines = []
        self.sid = sid_base
        self.sid_max = sid_max
        self.skipped = []

    def next_sid(self):
        sid = self.sid
        self.sid += 1
        return sid if sid <= self.sid_max else None

    def add(self, action, proto, dst_addr, dst_port, options, msg, meta, once=False):
        sid = self.next_sid()
        if sid is None:
            return
        if once and action == 'alert':
            # packet based signature: alert once per flow
            options = (options + ' ' if options else '') + 'flowbits:isnotset,osp.app.%d; flowbits:set,osp.app.%d;' % (sid, sid)
        self.lines.append('%s %s any any -> %s %s (msg:"%s"; %s metadata:%s; sid:%d; rev:1;)' % (
            action, proto, dst_addr, dst_port, msg.replace('"', '').replace(';', ''), (options + ' ') if options else '',
            meta, sid))


def engine_action(action, proto):
    if action in ('allow', 'monitor'):
        return 'alert'
    if action == 'reset' and proto in TCP_PROTOCOLS:
        return 'reject'
    return 'drop'


def meta(app_id, action, how):
    return 'ospolicy_app %s, ospolicy_act %s, ospolicy_how %s' % (app_id, action, how)


def load_et_rules(sids):
    """ sid => (file, rule line) of the wanted ET Open signatures (plugin's own download), plus flowbit setters """
    wanted = set(sids)
    found = {}
    setters = {}
    if not wanted or not os.path.isdir(IPS_RULES):
        return found, setters
    sid_re = re.compile(r'[\s;(]sid\s*:\s*(\d+)\s*;')
    set_re = re.compile(r'flowbits\s*:\s*set\s*,\s*([^;,]+)')
    for name in sorted(os.listdir(IPS_RULES)):
        if not name.endswith('.rules'):
            continue
        try:
            with open(os.path.join(IPS_RULES, name), encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith('#'):
                        line = line.lstrip('#').strip()
                        if not re.match(r'^(alert|drop|reject|pass)\s', line):
                            continue
                    if not re.match(r'^(alert|drop|reject|pass)\s', line):
                        continue
                    match = sid_re.search(line)
                    if match is None:
                        continue
                    if int(match.group(1)) in wanted:
                        found[int(match.group(1))] = line
                    for bit in set_re.findall(line):
                        setters.setdefault(bit.strip(), []).append(line)
        except OSError:
            continue
    return found, setters


def rewrite_et(line, action, sid, msg, metadata, keep_alert=False):
    """ copy of an ET signature with our action, sid, message and metadata """
    body = re.sub(r'^(alert|drop|reject|pass)\s+', '', line)
    proto = body.split(' ', 1)[0]
    new_action = 'alert' if keep_alert else engine_action(action, proto)
    body = re.sub(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"', lambda m: 'msg:"%s (%s)"' % (
        msg.replace('"', '').replace(';', ''), m.group(1).replace('"', '').replace(';', '')), body, count=1)
    body = re.sub(r'([\s;(])sid\s*:\s*\d+\s*;', r'\1sid:%d;' % sid, body, count=1)
    if new_action in ('drop', 'reject'):
        # every match has to act, not only the alerted ones
        body = re.sub(r'\s*threshold\s*:[^;]*;', '', body)
        body = re.sub(r'\s*detection_filter\s*:[^;]*;', '', body)
    body = body.rstrip()
    if body.endswith(')'):
        body = body[:-1].rstrip() + ' metadata:%s;)' % metadata
    return '%s %s' % (new_action, body)


def isdb_prefixes(name):
    """ :return: list of (proto, ports, prefixes) of a destination ISDB service, [] when not downloaded """
    try:
        with open(ISDB_INDEX) as fh:
            index = json.load(fh)
    except (OSError, ValueError):
        return []
    svc = (index.get('services') or {}).get(name) or {}
    if svc.get('direction') not in ('destination', 'both'):
        return []
    result = []
    for tup in svc.get('tuples') or []:
        table = str(tup.get('table') or '')
        if not re.match(r'^__isdb_[0-9a-f]{12}$', table) or tup.get('proto') not in ('tcp', 'udp'):
            continue
        prefixes = []
        try:
            with open(os.path.join(ISDB_TABLES, table + '.txt')) as fh:
                for line in fh:
                    line = line.strip()
                    if line and re.match(r'^[0-9a-fA-F:.]+(/\d{1,3})?$', line):
                        prefixes.append(line)
        except OSError:
            continue
        ports = [p.replace('-', ':') for p in str(tup.get('ports') or '').split(',') if re.match(r'^\d+(-\d+)?$', p)]
        if prefixes:
            result.append((tup['proto'], ports, prefixes))
    return result


def generate(profile, catalogue, writer=None):
    """
    signatures of one Application Control profile
    profile: {name, categories, overrides, filters, allow_dns ('1'), quic (allow|block), default_ports ('1'),
              log_allowed ('1')}
    :return: Writer
    """
    writer = writer or Writer()
    actions = resolve(profile, catalogue)
    log_allowed = str(profile.get('log_allowed', '1')) == '1'
    allow_dns = str(profile.get('allow_dns', '1')) == '1'
    quic_block = profile.get('quic') == 'block'
    enforce_ports = str(profile.get('default_ports', '0')) == '1'
    cat_names = dict((c['id'], c.get('name', c['id'])) for c in catalogue.get('categories', []))
    apps = [a for a in catalogue.get('apps', [])]
    writer.lines.append('# application control: %s (%d applications)' % (
        str(profile.get('name', '')).replace('\n', ' '), len(apps)))

    if quic_block:
        writer.add('drop', 'quic', 'any', 'any', '', 'OSPOLICY APP QUIC blocked, browsers fall back to TLS',
                   meta('quic', 'block', 'quic_block'), once=True)

    # names of all applications for the "more specific name wins" exclusions
    names = []
    for entry in apps:
        for dom in entry.get('domains') or []:
            if HOST_RE.match(dom):
                names.append((host_parts(dom), entry['id']))

    def excludes_for(part, app_id):
        action = actions[app_id]
        return [p for p, other in names if other != app_id and actions[other] != action and covers(part, p)]

    et_wanted = set()
    for entry in apps:
        if actions[entry['id']] != 'allow' or log_allowed:
            et_wanted.update(entry.get('et') or [])
    et_rules, et_setters = load_et_rules(et_wanted)

    for entry in apps:
        app_id = entry['id']
        action = actions[app_id]
        if app_id == 'dns' and allow_dns:
            continue
        identify = action != 'allow' or log_allowed
        port_check = enforce_ports and action in ('allow', 'monitor') and entry.get('ports')
        if not identify and not port_check:
            continue
        label = 'OSPOLICY APP %s (%s)' % (entry.get('name', app_id), cat_names.get(entry.get('category'), ''))
        tcp_ports = port_list(entry.get('ports'), 'tcp')
        udp_ports = port_list(entry.get('ports'), 'udp')

        def emit(proto, options, how, once=False, transport=None):
            """ identification signature with the application's action, plus the non-default port check """
            if identify:
                writer.add(engine_action(action, proto), proto, 'any', 'any', options, label,
                           meta(app_id, action, how), once=once)
            if port_check:
                transport = transport or ('udp' if proto in UDP_PROTOCOLS else 'tcp')
                ports = tcp_ports if transport == 'tcp' else udp_ports
                if ports:
                    # only the client's direction carries the server port as destination
                    port_opts = options if 'flow:' in options else ('flow:to_server; ' + options).strip()
                    # the inspection hop of the proxy (decrypted HTTP replayed to HOP_SINK:<hop port>) is no real port
                    writer.add('drop', proto, '!' + HOP_SINK, '![%s]' % ','.join(ports), port_opts,
                               label + ' on a non-default port', meta(app_id, 'block', 'port'), once=once)

        for dom in entry.get('domains') or []:
            if not HOST_RE.match(dom):
                continue
            part = host_parts(dom)
            excl = excludes_for(part, app_id)
            emit('tls', 'flow:to_server; ' + host_condition('tls.sni', part, excl), 'sni', transport='tcp')
            if not quic_block:
                emit('quic', host_condition('quic.sni', part, excl), 'quic', transport='udp')
            # http.host is normalised to lower case by the engine
            emit('http', 'flow:to_server,established; ' + host_condition('http.host', part, excl, nocase=False),
                 'http', transport='tcp')
            if not allow_dns and action in ('block', 'reset'):
                writer.add('drop', 'dns', 'any', 'any', host_condition('dns.query', part, excl), label,
                           meta(app_id, action, 'dns'))
        for proto in entry.get('protocols') or []:
            if proto not in KNOWN_PROTOCOLS or (proto == 'dns' and allow_dns):
                continue
            emit(proto, '', 'proto', once=True)
        for value in entry.get('ja3') or []:
            if HASH_RE.match(value):
                emit('tls', 'ja3.hash; content:"%s";' % value, 'sig')
        for value in entry.get('ja4') or []:
            if HASH_RE.match(value):
                emit('tls', 'ja4.hash; content:"%s";' % value, 'sig')
        for rule in entry.get('rules') or []:
            options = safe_options(rule.get('options'))
            proto = rule.get('proto')
            if options is None or proto not in HEADER_PROTOCOLS:
                writer.skipped.append('%s: rejected signature' % app_id)
                continue
            emit(proto, options, 'sig', once=proto in ('tcp', 'udp', 'ip'))
        if identify:
            for sid in entry.get('et') or []:
                line = et_rules.get(sid)
                if line is None:
                    writer.skipped.append('%s: signature %d not available' % (app_id, sid))
                    continue
                needs = set(m.strip() for m in re.findall(r'flowbits\s*:\s*isset\s*,\s*([^;]+);', line))
                for bit in needs:
                    for setter in et_setters.get(bit, [])[:5]:
                        new_sid = writer.next_sid()
                        if new_sid is not None:
                            body = rewrite_et(setter, action, new_sid, label, meta(app_id, action, 'sig'), keep_alert=True)
                            if 'noalert' not in body:
                                body = body[:-1].rstrip() + ' noalert;)'
                            writer.lines.append(body)
                new_sid = writer.next_sid()
                if new_sid is None:
                    break
                noalert = 'noalert' in line
                writer.lines.append(rewrite_et(line, action, new_sid, label, meta(app_id, action, 'sig'),
                                               keep_alert=noalert))
            for name in entry.get('isdb') or []:
                for proto, ports, prefixes in isdb_prefixes(name):
                    for i in range(0, len(prefixes), 400):
                        chunk = prefixes[i:i + 400]
                        dst_ports = '[%s]' % ','.join(ports) if ports else 'any'
                        writer.add(engine_action(action, proto), proto, '[%s]' % ','.join(chunk), dst_ports,
                                   'flow:to_server;', label, meta(app_id, action, 'addr'), once=True)
    return writer


# ------------------------------------------------------------------------------------------------------------
# CLI

def write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(data, fh)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def cmd_catalogue():
    data, origin = load_catalogue()
    out = {
        'version': data.get('version', ''), 'origin': origin, 'categories': data.get('categories', []),
        'technologies': data.get('technologies', {}), 'behaviors': data.get('behaviors', {}),
        'sources': data.get('sources', []), 'apps': [],
    }
    for entry in data.get('apps', []):
        out['apps'].append({
            'id': entry['id'], 'name': entry.get('name', entry['id']), 'category': entry.get('category'),
            'vendor': entry.get('vendor', ''), 'risk': entry.get('risk', 0), 'popularity': entry.get('popularity', 0),
            'technology': entry.get('technology', []), 'behavior': entry.get('behavior', []),
            'ports': entry.get('ports', []), 'domains': entry.get('domains', []),
            'protocols': entry.get('protocols', []), 'signatures': len(entry.get('et') or []) + len(entry.get('rules') or []),
            'isdb': entry.get('isdb', []), 'description': entry.get('description', ''),
        })
    print(json.dumps(out))


def cmd_status():
    data, origin = load_catalogue()
    state = _load(STATE) or {}
    print(json.dumps({
        'version': data.get('version', ''), 'origin': origin, 'apps': len(data.get('apps', [])),
        'categories': len(data.get('categories', [])),
        'checked': state.get('checked'), 'updated': state.get('updated'), 'error': state.get('error', ''),
        'url': state.get('url', ''), 'signatures': state.get('signatures', {}),
    }))


def cmd_update(force=False):
    settings = _load(SETTINGS) or {}
    url = str(settings.get('catalogue_url') or '').strip()
    state = _load(STATE) or {}
    state.update({'checked': int(time.time()), 'error': '', 'url': re.sub(r'\?.*$', '', url)})
    result = {'status': 'ok', 'message': ''}
    if url:
        if not url.startswith('https://'):
            state['error'] = 'the catalogue URL must use https'
        else:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': user_agent('appcontrol')})
                with urllib.request.urlopen(req, timeout=60) as resp:
                    body = resp.read(20 * 1024 * 1024 + 1)
                if len(body) > 20 * 1024 * 1024:
                    raise ValueError('catalogue too large')
                data = json.loads(body.decode('utf-8'))
                errors = validate(data)
                if errors:
                    raise ValueError('invalid catalogue: ' + '; '.join(errors[:5]))
                current, _ = load_catalogue()
                if force or version_key(data.get('version')) > version_key(current.get('version')):
                    write_json(UPDATED, data)
                    state['updated'] = int(time.time())
                    result['message'] = 'catalogue %s installed' % data.get('version')
                else:
                    result['message'] = 'catalogue is up to date'
            except Exception as exc:  # noqa: BLE001 - reported to the user
                state['error'] = str(exc)[:300]
    else:
        result['message'] = 'no catalogue URL configured, the shipped catalogue is used'
    # which referenced signatures the downloaded ET Open set provides
    data, origin = load_catalogue()
    sids = set()
    for entry in data.get('apps', []):
        sids.update(entry.get('et') or [])
    found, _ = load_et_rules(sids)
    state['signatures'] = {'referenced': len(sids), 'available': len(found)}
    state['version'] = data.get('version')
    state['origin'] = origin
    if not state.get('updated'):
        state['updated'] = int(os.path.getmtime(BUNDLED)) if os.path.isfile(BUNDLED) else None
    write_json(STATE, state)
    if state['error']:
        result = {'status': 'error', 'message': state['error']}
    print(json.dumps(result))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'catalogue':
        cmd_catalogue()
    elif cmd == 'update':
        cmd_update(len(sys.argv) > 2 and sys.argv[2] == 'force')
    elif cmd == 'rules' and len(sys.argv) > 2:
        with open(sys.argv[2]) as fh:
            profile = json.load(fh)
        writer = generate(profile, load_catalogue()[0])
        print('\n'.join(writer.lines))
        for item in writer.skipped:
            print('# skipped: ' + item)
    else:
        cmd_status()


if __name__ == '__main__':
    main()
