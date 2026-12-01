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
    Security dashboard (Dashboard > Security): plain counts of the security events (security table), denied
    sessions (sessions table) and SD-WAN events (events table) of a time window. No scores, no verdicts.

    A request is {widget, range, by, sort, limit, now}:
      widget  one of WIDGETS
      range   5m | 1h | 24h | 7d (the only time windows, so no request reads more than seven days, plus the seven
              days before for the KPI comparison)
      by      grouping variant of a widget (e.g. web: categories | domains)
      sort    column to order by, from the widget's own list
      now     end of the window (epoch, at most now), all widgets of one refresh describe the same window
    The window is aligned to whole buckets of the range (RANGES). SQL is assembled from constants only, values
    are bound parameters. The queries read columns of the covering indexes of common.SCHEMA (a table row read
    per record is what makes a week of a large log slow).

    Actions are reported in groups (ACTIONS): blocked, monitored, warned, authenticated, allowed (logged).
    Threat feeds: denied sessions of the policies whose source or destination uses a threat feed alias
    (pol_rep_<feed>), attributed to the feeds of the policy.
"""
import json
import re
import time
import xml.etree.ElementTree as ET

RANGES = {
    # span, bucket (seconds)
    '5m': (300, 15),
    '1h': (3600, 120),
    '24h': (86400, 1800),
    '7d': (604800, 14400),
}
DEFAULT_RANGE = '24h'
MAX_LIMIT = 50
# per row sparklines of top lists are skipped for windows with more records (a second pass over the window)
TREND_MAX_RECORDS = 300000
CONFIG_FILE = '/conf/config.xml'
FEED_PREFIX = 'pol_rep_'

# action groups of the security records, every action not listed counts as "other"
ACTIONS = (
    ('blocked', ('block', 'authfail', 'ovrfail', 'drop')),
    ('monitored', ('monitor', 'alert')),
    ('warned', ('warn', 'auth')),
    ('authenticated', ('authenticated', 'override', 'proceed')),
    ('allowed', ('allow', 'allowed', 'exempt', 'pass')),
)
ACTION_SQL = dict((name, "action IN (%s)" % ', '.join("'%s'" % a for a in actions)) for name, actions in ACTIONS)
BLOCK_SQL = ACTION_SQL['blocked']
ACTION_COUNTS_SQL = ', '.join('SUM(CASE WHEN %s THEN 1 ELSE 0 END) AS %s' % (cond, name)
                              for name, cond in ACTION_SQL.items())
# engines of the security table, DNS blocklist (stock Unbound) is reported with DNS Filter
ENGINE_SQL = "(CASE WHEN category = 'dnsbl' THEN 'dnsfilter' ELSE category END)"
ENGINES = ('webfilter', 'dnsfilter', 'app', 'ssl', 'filefilter', 'ips', 'av', 'geoip', 'portscan')
# item of a security record: IPS signature id, application, class (virus, file type, category, list, error)
ITEM_KEY = ("(CASE WHEN category = 'ips' AND sid IS NOT NULL THEN 'sid:' || sid "
            "WHEN category = 'app' AND COALESCE(application, '') <> '' THEN 'app:' || application "
            "WHEN COALESCE(class, '') <> '' THEN 'class:' || class ELSE 'other:' END)")
# loopback and the proxy's inspection hop (127.0.0.3 <-> 127.0.0.4 on ospx0): never shown as a source or
# destination, counted as "internal (proxy inspection)" instead
def internal_sql(column):
    return "(%s LIKE '127.%%' OR %s = '::1' OR %s LIKE '::ffff:127.%%')" % (column, column, column)


# botnet / command and control: categories, lists and signature classes named so
BOTNET_WORDS = ('botnet', 'command and control', 'c&c', 'cnc', 'c2 ')

APP_CATALOGUES = ('/var/db/policy_appcontrol/catalogue.json',
                  '/usr/local/opnsense/scripts/policy_appcontrol/catalogue.json')

IPS_NAME_RE = re.compile(r"^(?:Blocked|Monitored|Alert(?:ed)?|Dropped)[^:]*?'[^']*'\s*:\s*(.*?)(?:\s*\(sid \d+\))?$")

SSL_REASONS = (
    ('SELF_SIGNED_CERT_IN_CHAIN', 'self_signed_chain'),
    ('DEPTH_ZERO_SELF_SIGNED', 'self_signed'),
    ('UNABLE_TO_GET_ISSUER_CERT', 'unknown_issuer'),
    ('UNABLE_TO_VERIFY_LEAF', 'unknown_issuer'),
    ('CERT_HAS_EXPIRED', 'expired'),
    ('CERT_NOT_YET_VALID', 'not_yet_valid'),
    ('CERT_REVOKED', 'revoked'),
    ('DOMAIN_MISMATCH', 'name_mismatch'),
    ('HOSTNAME_MISMATCH', 'name_mismatch'),
    ('TLS_CONNECT_TIMEOUT', 'timeout'),
    ('TLS_ERR', 'handshake'),
    ('TLS_IO_ERR', 'handshake'),
)


class DashboardError(Exception):
    pass


def quote(value):
    """ a value in the Log & Report query syntax (see report_view.js quote()) """
    value = str(value)
    if value == '' or re.search(r'[\s,"\\]', value):
        return '"%s"' % re.sub(r'(["\\])', r'\\\1', value)
    return value


def drill(*terms):
    """ Log & Report query text from (field, value or [values]) pairs, None values are skipped """
    parts = []
    for term in terms:
        if term is None:
            continue
        field, value = term
        values = value if isinstance(value, (list, tuple)) else [value]
        values = [v for v in values if v is not None and str(v) != '']
        if values:
            parts.append('%s:%s' % (field, ','.join(quote(v) for v in values)))
    return ' '.join(parts)


class Window:
    """ aligned time window of a range: n buckets ending at the next bucket boundary after now """

    def __init__(self, name, now=None):
        if name not in RANGES:
            raise DashboardError('unknown range')
        self.name = name
        self.span, self.bucket = RANGES[name]
        now = time.time() if now is None else float(now)
        self.end = (int(now) // self.bucket + 1) * self.bucket
        self.start = self.end - self.span
        self.count = self.span // self.bucket
        self.prev_start = self.start - self.span

    def describe(self):
        return {'range': self.name, 'from': self.start, 'to': self.end, 'bucket': self.bucket, 'buckets': self.count}


def bounded(value, default, low, high):
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def pick(value, allowed, default):
    return value if value in allowed else default


def trend(conn, source, time_col, key_sql, where, params, keys, window):
    """ per key event counts per bucket of the window: {key: [n, ...]}, {} for very large windows """
    keys = [k for k in keys if k is not None][:MAX_LIMIT]
    if not keys:
        return {}
    records = conn.execute('SELECT COUNT(*) FROM (SELECT 1 FROM security WHERE time >= ? AND time < ? LIMIT ?)',
                           [window.start, window.end, TREND_MAX_RECORDS + 1]).fetchone()[0]
    if records > TREND_MAX_RECORDS:
        return {}
    sql = 'SELECT %s AS k, CAST((%s - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM %s WHERE %s AND %s IN (%s) ' \
          'GROUP BY k, b' % (key_sql, time_col, source, where, key_sql, ', '.join('?' * len(keys)))
    result = dict((k, [0] * window.count) for k in keys)
    for row in conn.execute(sql, [window.start, window.bucket] + list(params) + keys):
        if row['k'] in result and 0 <= row['b'] < window.count:
            result[row['k']][row['b']] = row['n']
    return result


def ips_name(signature):
    match = IPS_NAME_RE.match(signature or '')
    return match.group(1) if match else (signature or '')


def ssl_reason(code):
    """ reason key of an SSL inspection error code (X509_V_ERR_..., TLS_...) """
    code = (code or '').upper()
    return next((reason for marker, reason in SSL_REASONS if marker in code), 'other')


def ips_names(conn, window, sids):
    """ IPS signature names (not in the covering index) of signature ids: {sid: name} """
    sids = [s for s in sids if s is not None]
    if not sids:
        return {}
    return dict((sid, ips_name(sig)) for sid, sig in conn.execute(
        "SELECT sid, MAX(signature) FROM security WHERE category = 'ips' AND time >= ? AND time < ? "
        "AND sid IN (%s) GROUP BY sid" % ', '.join('?' * len(sids)), [window.start, window.end] + sids))


# -- threat feeds (policies using a feed alias) --------------------------------------------------------------------

def feed_policies(config_file=CONFIG_FILE):
    """ :return: {policy uuid: {'name', 'feeds': [feed names], 'direction': source|destination|both}} """
    try:
        root = ET.parse(config_file).getroot()
    except (ET.ParseError, OSError):
        return {}
    feeds = {}
    for feed in root.findall('OPNsense/PolicyThreat/feeds/feed'):
        name = (feed.findtext('name') or '').strip()
        if name:
            feeds[FEED_PREFIX + name] = name
            feeds[(feed.get('uuid') or '').lower()] = name
    if not feeds:
        return {}
    result = {}
    for policy in root.findall('OPNsense/Policy/Policy/policies/policy'):
        used, sides = [], []
        for side in ('source', 'destination'):
            tokens = re.split(r'[\s,]+', (policy.findtext(side) or '').strip())
            names = [feeds[t.lower() if len(t) == 36 else t] for t in tokens if (t.lower() if len(t) == 36 else t) in feeds]
            if names:
                used += names
                sides.append(side)
        if used:
            result[(policy.get('uuid') or '').lower()] = {
                'name': policy.findtext('name') or '', 'feeds': sorted(set(used)),
                'direction': sides[0] if len(sides) == 1 else 'both'
            }
    return result


def local_feed_blocks(conn, start, end):
    """ Local-In DENY policies with a threat feed (security events category 'feed', class = feed name): rows of
        feed, n, sources, destinations, last, policies """
    return [dict(row) for row in conn.execute(
        "SELECT class AS feed, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS sources, COUNT(DISTINCT dst_ip) AS destinations, "
        "MAX(time) AS last, GROUP_CONCAT(DISTINCT policy_name) AS policies FROM security WHERE category = 'feed' "
        "AND time >= ? AND time < ? GROUP BY class", [start, end])]


def feed_blocks(conn, start, end, policies):
    """ denied sessions of the feed policies per policy: rows of policy_uuid, n, sources, destinations, last """
    if not policies:
        return []
    uuids = list(policies)
    return [dict(row) for row in conn.execute(
        "SELECT policy_uuid, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS sources, COUNT(DISTINCT dst_ip) AS destinations, "
        "MAX(start_time) AS last FROM sessions WHERE action = 'deny' AND start_time >= ? AND start_time < ? "
        "AND policy_uuid IN (%s) GROUP BY policy_uuid" % ', '.join('?' * len(uuids)), [start, end] + uuids)]


# -- widgets ------------------------------------------------------------------------------------------------------

KPI_MEASURES = (
    ('blocked', BLOCK_SQL),
    ('ips', "category = 'ips' AND %s" % BLOCK_SQL),
    ('av', "category = 'av' AND %s" % BLOCK_SQL),
    ('filefilter', "category = 'filefilter' AND %s" % BLOCK_SQL),
    ('webfilter', "category = 'webfilter' AND %s" % BLOCK_SQL),
    ('dnsfilter', "category IN ('dnsfilter', 'dnsbl') AND %s" % BLOCK_SQL),
    ('app', "category = 'app' AND %s" % BLOCK_SQL),
    ('ssl', "category = 'ssl' AND %s" % BLOCK_SQL),
    ('geoip', "category = 'geoip' AND %s" % BLOCK_SQL),
    ('monitored', ACTION_SQL['monitored']),
)


def w_kpi(conn, window, request):
    """ tiles: blocked events per engine of the window, of the window before (delta) and per bucket (sparkline) """
    sql = 'SELECT CAST((time - ?) / ? AS INTEGER) AS b, COUNT(*) AS total, %s FROM security ' \
          'WHERE time >= ? AND time < ? GROUP BY b' % ', '.join(
              'SUM(CASE WHEN %s THEN 1 ELSE 0 END) AS %s' % (cond, name) for name, cond in KPI_MEASURES)
    series = dict((name, [0] * (2 * window.count)) for name, _ in KPI_MEASURES)
    total = 0
    for row in conn.execute(sql, [window.prev_start, window.bucket, window.prev_start, window.end]):
        if 0 <= row['b'] < 2 * window.count:
            for name, _ in KPI_MEASURES:
                series[name][row['b']] = row[name] or 0
            total += row['total'] if row['b'] >= window.count else 0
    tiles = {}
    for name, _ in KPI_MEASURES:
        tiles[name] = {
            'value': sum(series[name][window.count:]), 'previous': sum(series[name][:window.count]),
            'trend': series[name][window.count:]
        }
    # threat feeds: denied sessions of the feed policies, per bucket
    policies = feed_policies()
    feeds = [0] * (2 * window.count)
    if policies:
        uuids = list(policies)
        for row in conn.execute(
                "SELECT CAST((start_time - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM sessions WHERE action = 'deny' "
                "AND start_time >= ? AND start_time < ? AND policy_uuid IN (%s) GROUP BY b" % ', '.join('?' * len(uuids)),
                [window.prev_start, window.bucket, window.prev_start, window.end] + uuids):
            if 0 <= row['b'] < 2 * window.count:
                feeds[row['b']] = row['n']
    # plus the Local-In feed denies (security events category 'feed')
    local = 0
    for row in conn.execute(
            "SELECT CAST((time - ?) / ? AS INTEGER) AS b, COUNT(*) AS n FROM security WHERE category = 'feed' "
            "AND time >= ? AND time < ? GROUP BY b", [window.prev_start, window.bucket, window.prev_start, window.end]):
        if 0 <= row['b'] < 2 * window.count:
            feeds[row['b']] += row['n']
            local += row['n']
    tiles['feeds'] = {'value': sum(feeds[window.count:]), 'previous': sum(feeds[:window.count]),
                      'trend': feeds[window.count:], 'configured': bool(policies) or local > 0}
    tiles['total'] = total
    return {'tiles': tiles}


def w_timeline(conn, window, request):
    """ events per bucket and engine (stacked chart) """
    sql = 'SELECT CAST((time - ?) / ? AS INTEGER) AS b, %s AS engine, COUNT(*) AS n, ' \
          'SUM(CASE WHEN %s THEN 1 ELSE 0 END) AS blocked FROM security WHERE time >= ? AND time < ? ' \
          'GROUP BY b, engine' % (ENGINE_SQL, BLOCK_SQL)
    series = dict((engine, [0] * window.count) for engine in ENGINES)
    blocked = [0] * window.count
    for row in conn.execute(sql, [window.start, window.bucket, window.start, window.end]):
        if 0 <= row['b'] < window.count and row['engine'] in series:
            series[row['engine']][row['b']] += row['n']
            blocked[row['b']] += row['blocked'] or 0
    return {
        'buckets': [window.start + i * window.bucket for i in range(window.count)],
        'series': [{'engine': e, 'counts': series[e], 'total': sum(series[e])} for e in ENGINES],
        'blocked': blocked
    }


def w_engines(conn, window, request):
    """ events per engine and action group, with sources and the last event """
    sql = 'SELECT category, COUNT(*) AS count, %s, COUNT(DISTINCT src_ip) AS sources, MAX(time) AS last ' \
          'FROM security WHERE time >= ? AND time < ? GROUP BY category' % ACTION_COUNTS_SQL
    rows = dict((row['category'], dict(row)) for row in conn.execute(sql, [window.start, window.end]))
    order = ('ips', 'av', 'filefilter', 'webfilter', 'dnsfilter', 'dnsbl', 'app', 'ssl', 'geoip', 'portscan')
    result = []
    for category in order + tuple(sorted(set(rows) - set(order) - {'feed'})):
        rec = rows.get(category) or {'category': category, 'count': 0, 'sources': 0, 'last': None}
        for name, _ in ACTIONS:
            rec[name] = rec.get(name) or 0
        rec['other'] = rec['count'] - sum(rec[name] for name, _ in ACTIONS)
        rec['engine'] = category
        rec['page'] = 'security'
        rec['drill'] = drill(('category', category))
        result.append(rec)
    policies = feed_policies()
    blocks = feed_blocks(conn, window.start, window.end, policies)
    local = local_feed_blocks(conn, window.start, window.end)
    feeds = {'engine': 'feeds', 'count': sum(b['n'] for b in blocks + local),
             'sources': sum(b['sources'] for b in blocks + local),
             'last': max([b['last'] for b in blocks + local] or [None], key=lambda v: v or 0),
             # firewall feed policies: their denied sessions; only Local-In ones: their security events
             'page': 'security' if local and not blocks else 'forward',
             'drill': drill(('category', 'feed')) if local and not blocks
             else (drill(('policyid', list(policies)), ('action', 'deny')) if policies else ''),
             'configured': bool(policies) or bool(local), 'other': 0}
    for name, _ in ACTIONS:
        feeds[name] = feeds['count'] if name == 'blocked' else 0
    result.append(feeds)
    return {'rows': result}


def w_top(conn, window, request):
    """ top items of all engines: signatures, viruses, file types, categories, lists, applications, errors """
    sort = pick(request.get('sort'), ('count', 'blocked', 'monitored', 'sources', 'last'), 'count')
    limit = bounded(request.get('limit'), 10, 1, MAX_LIMIT)
    sql = 'SELECT category, %s AS k, COUNT(*) AS count, %s, COUNT(DISTINCT src_ip) AS sources, MAX(time) AS last, ' \
          'MAX(sid) AS sid, MAX(class) AS class, MAX(application) AS application FROM security ' \
          'WHERE time >= ? AND time < ? GROUP BY category, k ORDER BY %s DESC, count DESC LIMIT ?' % (
              ITEM_KEY, ACTION_COUNTS_SQL, sort)
    rows = [dict(row) for row in conn.execute(sql, [window.start, window.end, limit])]
    names = ips_names(conn, window, [r['sid'] for r in rows if r['category'] == 'ips'])
    for rec in rows:
        category = rec['category']
        if category == 'ips' and rec['sid'] is not None:
            rec['name'] = names.get(rec['sid'], '')
            rec['drill'] = drill(('category', 'ips'), ('sid', rec['sid']))
        elif rec['k'].startswith('app:'):
            rec['name'] = rec['application']
            rec['drill'] = drill(('category', 'app'), ('application', rec['application']))
        elif rec['k'].startswith('class:'):
            rec['name'] = rec['class']
            rec['drill'] = drill(('category', category), ('class', rec['class']))
        else:
            rec['name'] = ''
            rec['drill'] = drill(('category', category))
        if category == 'dnsbl' and rec['name'] == 'dnsbl':
            rec['name'] = ''
        if category == 'ssl':
            rec['reason'] = ssl_reason(rec['name'])
    if rows:
        key_sql = "category || '|' || %s" % ITEM_KEY
        trends = trend(conn, 'security', 'time', key_sql, 'time >= ? AND time < ?', [window.start, window.end],
                       ['%s|%s' % (r['category'], r['k']) for r in rows], window)
        for rec in rows:
            rec['trend'] = trends.get('%s|%s' % (rec['category'], rec['k']))
    return {'rows': rows, 'sort': sort}


def w_endpoints(conn, window, request):
    """ most events by source address, by destination (host name, else address) or by firewall user (records
        attributed to a user, identity history); loopback and inspection hop addresses are left out and reported
        as one "internal" total (shown on request) """
    by = pick(request.get('by'), ('sources', 'destinations', 'users'), 'sources')
    sort = pick(request.get('sort'), ('count', 'blocked', 'monitored', 'last', 'peers'), 'count')
    limit = bounded(request.get('limit'), 10, 1, MAX_LIMIT)
    if by == 'sources':
        key, peers, extra = 'src_ip', "COUNT(DISTINCT COALESCE(NULLIF(hostname, ''), dst_ip))", 'MAX(src_device) AS device'
        internal = internal_sql('src_ip')
    elif by == 'users':
        key, peers, extra = 'user', "COUNT(DISTINCT COALESCE(NULLIF(hostname, ''), dst_ip))", \
            'MAX(user_groups) AS groups, COUNT(DISTINCT src_ip) AS addresses'
        internal = '0'
    else:
        key, peers, extra = "COALESCE(NULLIF(hostname, ''), dst_ip)", 'COUNT(DISTINCT src_ip)', \
            'MAX(dst_ip) AS dst_ip, MAX(src_ip) AS src_ip, MAX(policy_uuid) AS policy_uuid, MAX(dst_country) AS country'
        internal = "(COALESCE(hostname, '') = '' AND %s)" % internal_sql('dst_ip')
    sql = "SELECT %s AS name, COUNT(*) AS count, %s, %s AS peers, GROUP_CONCAT(DISTINCT %s) AS engines, " \
          "MAX(time) AS last, %s FROM security WHERE time >= ? AND time < ? AND %s IS NOT NULL AND %s <> '' " \
          "AND NOT %s GROUP BY name ORDER BY %s DESC, count DESC LIMIT ?" % (
              key, ACTION_COUNTS_SQL, peers, ENGINE_SQL, extra, key, key, internal, sort)
    rows = []
    for row in conn.execute(sql, [window.start, window.end, limit]):
        rec = dict(row)
        rec['engines'] = sorted(set((rec['engines'] or '').split(',')) - {''})
        if by == 'sources':
            rec['drill'] = drill(('src', rec['name']))
        elif by == 'users':
            rec['drill'] = drill(('user', rec['name']))
        else:
            rec['drill'] = drill(('hostname', rec['name'])) if rec['name'] != rec.get('dst_ip') else \
                drill(('dst', rec['name']))
        rows.append(rec)
    if rows:
        trends = trend(conn, 'security', 'time', key, 'time >= ? AND time < ?', [window.start, window.end],
                       [r['name'] for r in rows], window)
        for rec in rows:
            rec['trend'] = trends.get(rec['name'])
    if by == 'users':
        return {'rows': rows, 'by': by, 'sort': sort, 'internal': None}
    row = conn.execute("SELECT COUNT(*) AS count, %s, GROUP_CONCAT(DISTINCT %s) AS engines, MAX(time) AS last "
                       "FROM security WHERE time >= ? AND time < ? AND %s" % (ACTION_COUNTS_SQL, ENGINE_SQL, internal),
                       [window.start, window.end]).fetchone()
    hidden = dict(row) if row['count'] else None
    if hidden:
        hidden['engines'] = sorted(set((hidden['engines'] or '').split(',')) - {''})
        field = 'src' if by == 'sources' else 'dst'
        hidden['drill'] = drill((field, ['127.0.0.0/8', '::1']))
    return {'rows': rows, 'by': by, 'sort': sort, 'internal': hidden}


def grouped(conn, window, request, where, group_sql, extras, sorts, default_sort, drill_of, where_params=()):
    """ generic top list of security records: group by group_sql with count / action groups / sources / last """
    sort = pick(request.get('sort'), sorts, default_sort)
    limit = bounded(request.get('limit'), 10, 1, MAX_LIMIT)
    sql = 'SELECT %s AS name, COUNT(*) AS count, %s, COUNT(DISTINCT src_ip) AS hosts, MAX(time) AS last%s ' \
          'FROM security WHERE time >= ? AND time < ? ' \
          "AND %s AND %s IS NOT NULL AND %s <> '' GROUP BY name ORDER BY %s DESC, count DESC LIMIT ?" % (
              group_sql, ACTION_COUNTS_SQL, ''.join(', %s AS %s' % (expr, alias) for alias, expr in extras), where,
              group_sql, group_sql, sort)
    rows = []
    for row in conn.execute(sql, [window.start, window.end] + list(where_params) + [limit]):
        rec = dict(row)
        rec['drill'] = drill_of(rec)
        rows.append(rec)
    return rows, sort


LIST_SORTS = ('count', 'blocked', 'monitored', 'warned', 'hosts', 'last')


def w_ips(conn, window, request):
    """ IPS: signatures, or events by signature severity (the engine's own priority, 1 high .. 4 informational) """
    by = pick(request.get('by'), ('signatures', 'severity'), 'signatures')
    if by == 'signatures':
        rows, sort = grouped(conn, window, request, "category = 'ips'", 'COALESCE(CAST(sid AS TEXT), class)',
                             [('sid', 'MAX(sid)'), ('severity', 'MIN(severity)'), ('class', 'MAX(class)')],
                             LIST_SORTS, 'count',
                             lambda r: drill(('category', 'ips'), ('sid', r['sid']) if r['sid'] is not None
                                             else ('class', r['class'])))
        names = ips_names(conn, window, [r['sid'] for r in rows])
        for rec in rows:
            rec['signature'] = names.get(rec['sid']) or rec['class'] or rec['name']
        return {'rows': rows, 'by': by, 'sort': sort}
    sql = "SELECT CASE WHEN severity <= 1 THEN 1 WHEN severity = 2 THEN 2 WHEN severity = 3 THEN 3 ELSE 4 END " \
          "AS severity, COUNT(*) AS count, %s, COUNT(DISTINCT src_ip) AS hosts, " \
          "COUNT(DISTINCT COALESCE(sid, signature)) AS signatures, MAX(time) AS last FROM security " \
          "WHERE category = 'ips' AND time >= ? AND time < ? GROUP BY 1" % ACTION_COUNTS_SQL
    levels = dict((lvl, {'severity': lvl, 'count': 0, 'blocked': 0, 'monitored': 0, 'hosts': 0, 'signatures': 0,
                         'last': None}) for lvl in (1, 2, 3, 4))
    for row in conn.execute(sql, [window.start, window.end]):
        if row['severity'] in levels:
            levels[row['severity']].update(dict(row))
    for lvl, rec in levels.items():
        rec['drill'] = drill(('category', 'ips'), ('severity', lvl if lvl < 4 else None))
    return {'rows': [levels[lvl] for lvl in (1, 2, 3, 4)], 'by': by}


def w_web(conn, window, request):
    """ web filter: categories or domains, blocked first """
    by = pick(request.get('by'), ('categories', 'domains'), 'categories')
    if by == 'categories':
        rows, sort = grouped(conn, window, request, "category = 'webfilter'", "COALESCE(NULLIF(class, ''), '-')",
                             [('domains', 'COUNT(DISTINCT hostname)')], LIST_SORTS, 'blocked',
                             lambda r: drill(('category', 'webfilter'), ('class', r['name'] if r['name'] != '-' else '')))
    else:
        rows, sort = grouped(conn, window, request, "category = 'webfilter'", 'hostname',
                             [('class', 'MAX(class)'), ('src_ip', 'MAX(src_ip)'), ('policy_uuid', 'MAX(policy_uuid)')],
                             LIST_SORTS, 'blocked', lambda r: drill(('category', 'webfilter'), ('hostname', r['name'])))
    return {'rows': rows, 'by': by, 'sort': sort}


def w_dns(conn, window, request):
    """ DNS filter and DNS blocklist: blocked domains or lists """
    by = pick(request.get('by'), ('domains', 'lists'), 'domains')
    where = "category IN ('dnsfilter', 'dnsbl')"
    if by == 'domains':
        rows, sort = grouped(conn, window, request, where, 'hostname',
                             [('class', 'MAX(class)'), ('src_ip', 'MAX(src_ip)'), ('policy_uuid', 'MAX(policy_uuid)')],
                             LIST_SORTS, 'count',
                             lambda r: drill(('category', ['dnsfilter', 'dnsbl']), ('hostname', r['name'])))
    else:
        rows, sort = grouped(conn, window, request, where, 'class',
                             [('domains', 'COUNT(DISTINCT hostname)'), ('category', 'MAX(category)')],
                             LIST_SORTS + ('domains',), 'count',
                             lambda r: drill(('category', r['category']), ('class', r['name'])))
    return {'rows': rows, 'by': by, 'sort': sort}


def w_ssl(conn, window, request):
    """ SSL/SSH inspection issues: by error or by server """
    by = pick(request.get('by'), ('errors', 'servers'), 'errors')
    if by == 'errors':
        rows, sort = grouped(conn, window, request, "category = 'ssl'", 'class',
                             [('servers', 'COUNT(DISTINCT hostname)'), ('hostname', 'MAX(hostname)')],
                             LIST_SORTS + ('servers',), 'count',
                             lambda r: drill(('category', 'ssl'), ('class', r['name'])))
    else:
        rows, sort = grouped(conn, window, request, "category = 'ssl'", 'hostname',
                             [('class', 'MAX(class)'), ('src_ip', 'MAX(src_ip)'), ('policy_uuid', 'MAX(policy_uuid)')],
                             LIST_SORTS, 'count', lambda r: drill(('category', 'ssl'), ('hostname', r['name'])))
    for rec in rows:
        rec['reason'] = ssl_reason(rec['name'] if by == 'errors' else rec.get('class'))
    return {'rows': rows, 'by': by, 'sort': sort}


def w_malware(conn, window, request):
    """ AntiVirus detections (virus names) and File Filter file types """
    rows, sort = grouped(conn, window, request, "category IN ('av', 'filefilter')",
                         "category || '|' || COALESCE(NULLIF(class, ''), signature)",
                         [('category', 'MAX(category)'), ('class', 'MAX(class)'), ('hostname', 'MAX(hostname)'),
                          ('url', 'MAX(url)')], LIST_SORTS, 'count',
                         lambda r: drill(('category', r['category']), ('class', r['class'])))
    for rec in rows:
        rec['name'] = rec['name'].split('|', 1)[-1]
    return {'rows': rows, 'sort': sort}


def w_geo(conn, window, request):
    """ Geo Blocking: blocked connections per country (class = country of the checked address) and profile """
    by = pick(request.get('by'), ('countries', 'profiles'), 'countries')
    if by == 'countries':
        rows, sort = grouped(conn, window, request, "category = 'geoip'", 'class',
                             [('profiles', "GROUP_CONCAT(DISTINCT profile_name)"),
                              ('inbound', "SUM(CASE WHEN signature LIKE '%: source %' THEN 1 ELSE 0 END)")],
                             LIST_SORTS, 'count', lambda r: drill(('category', 'geoip'), ('class', r['name'])))
    else:
        rows, sort = grouped(conn, window, request, "category = 'geoip'", 'profile_name',
                             [('profile_uuid', 'MAX(profile_uuid)'), ('countries', 'COUNT(DISTINCT class)')],
                             LIST_SORTS, 'count', lambda r: drill(('category', 'geoip'), ('profile', r['name'])))
    return {'rows': rows, 'by': by, 'sort': sort}


def w_feeds(conn, window, request):
    """ threat feeds (IP reputation): denied sessions of the policies using a feed, per feed """
    policies = feed_policies()
    local = local_feed_blocks(conn, window.start, window.end)
    if not policies and not local:
        return {'rows': [], 'configured': False}
    feeds = {}
    for block in feed_blocks(conn, window.start, window.end, policies):
        policy = policies.get(block['policy_uuid']) or {}
        for name in policy.get('feeds', []):
            rec = feeds.setdefault(name, {'name': name, 'count': 0, 'sources': 0, 'destinations': 0, 'last': 0,
                                          'policies': [], 'uuids': []})
            rec['count'] += block['n']
            rec['sources'] += block['sources']
            rec['destinations'] += block['destinations']
            rec['last'] = max(rec['last'], block['last'] or 0)
            rec['policies'].append(policy.get('name'))
            rec['uuids'].append(block['policy_uuid'])
    for rec in feeds.values():
        rec['drill'] = drill(('policyid', rec['uuids']), ('action', 'deny'))
    # Local-In DENY policies with a feed: security events (drill to them when no firewall policy blocked)
    local_policies = set()
    for block in local:
        name = block['feed'] or ''
        rec = feeds.setdefault(name, {'name': name, 'count': 0, 'sources': 0, 'destinations': 0, 'last': 0,
                                      'policies': [], 'uuids': [], 'drill': drill(('category', 'feed'), ('class', name))})
        rec['count'] += block['n']
        rec['sources'] += block['sources']
        rec['destinations'] += block['destinations']
        rec['last'] = max(rec['last'], block['last'] or 0)
        for policy in (block['policies'] or '').split(','):
            if policy and policy not in rec['policies']:
                rec['policies'].append(policy)
                local_policies.add(policy)
    rows = sorted(feeds.values(), key=lambda r: r['count'], reverse=True)
    return {'rows': rows, 'configured': True,
            'policies': sorted(set(p['name'] for p in policies.values()) | local_policies)}


def w_botnet(conn, window, request):
    """ botnet / command and control: events of categories, lists and signature classes named so """
    classes = [row[0] for row in conn.execute(
        'SELECT DISTINCT class FROM security WHERE time >= ? AND time < ?', [window.start, window.end])]
    matching = [c for c in classes if c and any(w in c.lower() + ' ' for w in BOTNET_WORDS)][:200]
    if not matching:
        return {'rows': []}
    rows, sort = grouped(conn, window, request, 'class IN (%s)' % ', '.join('?' * len(matching)), 'class',
                         [('category', 'MAX(category)'), ('domains', 'COUNT(DISTINCT hostname)')],
                         LIST_SORTS, 'count', lambda r: drill(('category', r['category']), ('class', r['name'])),
                         where_params=matching)
    return {'rows': rows, 'sort': sort}


def load_app_catalogue():
    """ application name => (risk 1..5, category name), the newest catalogue """
    best = None
    for path in APP_CATALOGUES:
        try:
            with open(path) as f_in:
                data = json.load(f_in)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get('apps'), list):
            version = [int(x) for x in re.findall(r'\d+', str(data.get('version', '0')))]
            if best is None or version > best[0]:
                best = (version, data)
    if best is None:
        return {}
    data = best[1]
    categories = dict((c.get('id'), c.get('name')) for c in data.get('categories', []) if isinstance(c, dict))
    result = {}
    for app in data['apps']:
        if isinstance(app, dict) and app.get('name'):
            result[app['name'].lower()] = (app.get('risk') or 0, categories.get(app.get('category'), ''))
    return result


def w_apps(conn, window, request):
    """ applications by sessions / bytes / blocked / risk: sessions with an application, plus blocks """
    sort = pick(request.get('sort'), ('sessions', 'bytes', 'blocked', 'risk', 'last'), 'sessions')
    limit = bounded(request.get('limit'), 10, 1, MAX_LIMIT)
    apps = {}
    sql = 'SELECT application AS name, MAX(app_category) AS category, COUNT(*) AS sessions, ' \
          'SUM(COALESCE(bytes_in, 0) + COALESCE(bytes_out, 0)) AS bytes, ' \
          "SUM(CASE WHEN action = 'deny' OR sec_action = 'block' THEN 1 ELSE 0 END) AS denied, " \
          'MAX(start_time) AS last, COUNT(DISTINCT src_ip) AS hosts FROM sessions ' \
          "WHERE start_time >= ? AND start_time < ? AND application IS NOT NULL AND application <> '' " \
          'GROUP BY application'
    for row in conn.execute(sql, [window.start, window.end]):
        apps[row['name']] = dict(row, blocked=0)
    sql = "SELECT application AS name, COUNT(*) AS n, MAX(time) AS last, COUNT(DISTINCT src_ip) AS hosts " \
          "FROM security WHERE category = 'app' AND time >= ? AND time < ? AND %s " \
          "AND application IS NOT NULL AND application <> '' GROUP BY application" % BLOCK_SQL
    for row in conn.execute(sql, [window.start, window.end]):
        rec = apps.setdefault(row['name'], {'name': row['name'], 'category': None, 'sessions': 0, 'bytes': 0,
                                            'denied': 0, 'last': row['last'], 'hosts': row['hosts']})
        rec['blocked'] = row['n']
        rec['last'] = max(rec['last'] or 0, row['last'] or 0)
    catalogue = load_app_catalogue()
    for rec in apps.values():
        risk, category = catalogue.get(rec['name'].lower(), (0, ''))
        rec['risk'] = risk
        rec['category'] = rec['category'] or category
        rec['blocked'] = max(rec['blocked'], rec.get('denied') or 0)
        rec['drill'] = drill(('application', rec['name']))
        rec['drill_security'] = drill(('category', 'app'), ('application', rec['name']))
    rows = sorted(apps.values(), key=lambda r: (r.get(sort) or 0, r['sessions']), reverse=True)[:limit]
    return {'rows': rows, 'sort': sort, 'total': len(apps)}


def w_countries(conn, window, request):
    """ blocked traffic by country: destinations of denied outbound traffic and security blocks, or sources
        of denied traffic to and through the firewall """
    by = pick(request.get('by'), ('destinations', 'sources'), 'destinations')
    limit = bounded(request.get('limit'), 10, 1, MAX_LIMIT)
    countries = {}
    if by == 'destinations':
        sql = "SELECT dst_country AS c, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS hosts, MAX(start_time) AS last " \
              "FROM sessions WHERE action = 'deny' AND start_time >= ? AND start_time < ? AND kind = 'forward' " \
              "AND dst_country IS NOT NULL AND dst_country <> '' GROUP BY c"
        for row in conn.execute(sql, [window.start, window.end]):
            countries[row['c']] = {'country': row['c'], 'denied': row['n'], 'security': 0, 'hosts': row['hosts'],
                                   'last': row['last']}
        sql = "SELECT dst_country AS c, COUNT(*) AS n, MAX(time) AS last FROM security WHERE time >= ? AND time < ? " \
              "AND %s AND dst_country IS NOT NULL AND dst_country <> '' GROUP BY c" % BLOCK_SQL
        for row in conn.execute(sql, [window.start, window.end]):
            rec = countries.setdefault(row['c'], {'country': row['c'], 'denied': 0, 'security': 0, 'hosts': None,
                                                  'last': row['last']})
            rec['security'] = row['n']
            rec['last'] = max(rec['last'] or 0, row['last'] or 0)
    else:
        sql = "SELECT src_country AS c, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS hosts, MAX(start_time) AS last " \
              "FROM sessions WHERE action = 'deny' AND start_time >= ? AND start_time < ? " \
              "AND src_country IS NOT NULL AND src_country <> '' GROUP BY c"
        for row in conn.execute(sql, [window.start, window.end]):
            countries[row['c']] = {'country': row['c'], 'denied': row['n'], 'security': 0, 'hosts': row['hosts'],
                                   'last': row['last']}
    for rec in countries.values():
        rec['count'] = rec['denied'] + rec['security']
        field = 'dstcountry' if by == 'destinations' else 'srccountry'
        rec['drill'] = drill((field, rec['country']), ('action', 'deny'))
        rec['drill_security'] = drill(('dstcountry', rec['country'])) if rec['security'] else None
    rows = sorted(countries.values(), key=lambda r: r['count'], reverse=True)[:limit]
    return {'rows': rows, 'by': by}


def w_sdwan(conn, window, request):
    """ SD-WAN link events: counts per type and member, the latest events """
    counts = {}
    members = {}
    sql = "SELECT subtype, COALESCE(interface, '') AS intf, COUNT(*) AS n, MAX(time) AS last FROM events " \
          "WHERE category = 'sdwan' AND time >= ? AND time < ? GROUP BY subtype, intf"
    for row in conn.execute(sql, [window.start, window.end]):
        counts[row['subtype'] or ''] = counts.get(row['subtype'] or '', 0) + row['n']
        if row['intf']:
            member = members.setdefault(row['intf'], {'interface': row['intf'], 'dead': 0, 'alive': 0,
                                                      'missed': 0, 'met': 0, 'last': 0})
            if row['subtype'] in member:
                member[row['subtype']] += row['n']
            member['last'] = max(member['last'], row['last'] or 0)
    latest = [dict(r) for r in conn.execute(
        "SELECT time, subtype, severity, interface, message FROM events WHERE category = 'sdwan' "
        "AND time >= ? AND time < ? AND subtype IN ('dead', 'alive', 'default_route', 'member_change') "
        "ORDER BY time DESC LIMIT 5", [window.start, window.end])]
    return {'counts': counts, 'members': sorted(members.values(), key=lambda m: m['interface']), 'latest': latest}


WIDGETS = {
    'kpi': w_kpi, 'timeline': w_timeline, 'engines': w_engines, 'top': w_top, 'endpoints': w_endpoints,
    'ips': w_ips, 'web': w_web, 'dns': w_dns, 'apps': w_apps, 'malware': w_malware, 'ssl': w_ssl,
    'feeds': w_feeds, 'botnet': w_botnet, 'countries': w_countries, 'sdwan': w_sdwan, 'geo': w_geo,
}


def widget(conn, request):
    name = request.get('widget')
    if name not in WIDGETS:
        raise DashboardError('unknown widget')
    now = None
    if request.get('now') not in (None, ''):
        # a fixed end (all widgets of one refresh, a printed report), never in the future
        try:
            now = min(float(request['now']), time.time())
        except (TypeError, ValueError):
            raise DashboardError('invalid time')
    window = Window(request.get('range') or DEFAULT_RANGE, now)
    started = time.time()
    result = WIDGETS[name](conn, window, request)
    result['window'] = window.describe()
    result['elapsed'] = round(time.time() - started, 3)
    return result
