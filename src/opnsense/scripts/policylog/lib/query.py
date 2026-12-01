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
    Structured log search.

    A filter is {field, op, values[], negate}: values are OR'ed, filters are AND'ed.
    SQL is only assembled from the constant catalog below (table, column and expression names), every value
    supplied by the caller is passed as a bound parameter. Unknown fields, operators, views, sort keys or
    malformed values raise QueryError.
"""
import collections
import datetime
import json
import os
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from . import common


class QueryError(Exception):
    pass


OPS = {
    'ip': ('eq', 'contains', 'starts', 'in_subnet'),
    'text': ('eq', 'contains', 'starts'),
    'enum': ('eq',),
    'int': ('eq', 'gt', 'lt'),
    'bytes': ('eq', 'gt', 'lt'),
    'duration': ('eq', 'gt', 'lt'),
    'time': ('gt', 'lt'),
    # comma separated list (user groups): eq matches one entry, contains any part
    'list': ('eq', 'contains'),
}
MAX_FILTERS = 32
MAX_VALUES = 64
MAX_LIMIT = 1000
EXPORT_LIMIT = 50000
COUNT_CAP = 100000


def field(kind, *columns, sort=True):
    """ catalog entry, columns are (text expression, sortable 16 byte address column or None) """
    return {'type': kind, 'cols': [c if isinstance(c, tuple) else (c, None) for c in columns], 'sort': sort}


BYTES_TOTAL = '(COALESCE(bytes_out, 0) + COALESCE(bytes_in, 0))'
PACKETS_TOTAL = '(COALESCE(pkts_out, 0) + COALESCE(pkts_in, 0))'

TABLES = {
    'sessions': {
        'time': 'start_time',
        'views': {'forward': "kind = 'forward'", 'local': "kind = 'local'", 'all': None},
        'columns': ['id', 'kind', 'status', 'action', 'start_time', 'end_time', 'duration', 'policy_uuid',
                    'policy_name', 'policy_seq', 'ipver', 'proto', 'src_ip', 'src_port', 'dst_ip', 'dst_port',
                    'nat_src_ip', 'nat_src_port', 'nat_dst_ip', 'nat_dst_port', 'in_intf', 'out_intf', 'service',
                    'app', 'hostname', 'src_device', 'src_mac', 'dst_device', 'src_country', 'dst_country',
                    'bytes_out', 'bytes_in', 'pkts_out', 'pkts_in', 'sec_action', 'sec_summary', 'sec_count',
                    'application', 'app_category', 'user', 'user_groups', 'user_source'],
        'fields': {
            'time': field('time', 'start_time'),
            'end': field('time', 'end_time'),
            'duration': field('duration', 'duration'),
            'action': field('enum', 'action'),
            'status': field('enum', 'status'),
            'policy': field('text', 'policy_name'),
            'policyid': field('enum', 'policy_uuid'),
            'src': field('ip', ('src_ip', 'src_bin')),
            'dst': field('ip', ('dst_ip', 'dst_bin')),
            'ip': field('ip', ('src_ip', 'src_bin'), ('dst_ip', 'dst_bin'), 'nat_src_ip', 'nat_dst_ip', sort=False),
            'natsrc': field('ip', 'nat_src_ip'),
            'natdst': field('ip', 'nat_dst_ip'),
            'srcport': field('int', 'src_port'),
            'dstport': field('int', 'dst_port'),
            'proto': field('enum', 'proto'),
            'ipver': field('enum', 'ipver'),
            'service': field('text', 'service'),
            'app': field('text', 'app'),
            'hostname': field('text', 'hostname'),
            'srcdevice': field('text', 'src_device'),
            'dstdevice': field('text', 'dst_device'),
            'device': field('text', 'src_device', 'dst_device', sort=False),
            'srcmac': field('text', 'src_mac'),
            'srcintf': field('enum', 'in_intf'),
            'dstintf': field('enum', 'out_intf'),
            'intf': field('enum', 'in_intf', 'out_intf', sort=False),
            'srccountry': field('enum', 'src_country'),
            'dstcountry': field('enum', 'dst_country'),
            'country': field('enum', 'src_country', 'dst_country', sort=False),
            'sent': field('bytes', 'bytes_out'),
            'received': field('bytes', 'bytes_in'),
            'bytes': field('bytes', BYTES_TOTAL),
            'packets': field('int', PACKETS_TOTAL),
            'sessionid': field('int', 'id'),
            'security': field('text', 'sec_summary'),
            'secaction': field('enum', 'sec_action'),
            'seccount': field('int', 'sec_count'),
            'application': field('text', 'application'),
            'appcat': field('enum', 'app_category'),
            'user': field('text', 'user'),
            'group': field('list', 'user_groups', sort=False),
            'usersource': field('list', 'user_source', sort=False),
        },
        'dimensions': {
            'src': ('src_ip', ['src_device', 'src_country'], 'src'),
            'dst': ('dst_ip', ['hostname', 'dst_country'], 'dst'),
            'srcdevice': ('src_device', [], 'srcdevice'),
            'service': ('service', [], 'service'),
            'policy': ('policy_name', ['policy_uuid', 'policy_seq'], 'policy'),
            'country': ('dst_country', [], 'dstcountry'),
            'app': ('app', [], 'app'),
            'application': ('application', ['app_category'], 'application'),
            'hostname': ('hostname', [], 'hostname'),
            # one row per device (all its addresses, IPv4 and IPv6), else per address (Dashboard > Status)
            'srcobject': ("COALESCE(NULLIF(src_device, ''), src_ip)",
                          ['src_device', ('MAX(src_ip)', 'address'), ('COUNT(DISTINCT src_ip)', 'addresses')],
                          'src', 'src_ip'),
            # one row per host name (all addresses it was reached at), else per address; country of one of them
            'dsthost': ("COALESCE(NULLIF(hostname, ''), dst_ip)",
                        ['hostname', ('MAX(dst_ip)', 'address'), ('COUNT(DISTINCT dst_ip)', 'addresses'),
                         'dst_country'],
                        'dst', 'dst_ip'),
            # Top Users: sessions, bytes and security events of the sessions per firewall user
            'user': ('user', ['user_groups'], 'user'),
        },
        'metrics': {
            'count': 'COUNT(*)',
            'bytes': 'SUM(%s)' % BYTES_TOTAL,
            'denied': "SUM(CASE WHEN action = 'deny' THEN 1 ELSE 0 END)",
        },
        # metrics of some dimensions only (shown as extra columns of that top view)
        'dimension_metrics': {
            'user': {'security': 'SUM(COALESCE(sec_count, 0))'},
        },
    },
    'security': {
        'time': 'time',
        'views': {'all': None, 'ips': "category = 'ips'", 'ssl': "category = 'ssl'", 'webfilter': "category = 'webfilter'",
                  'av': "category = 'av'", 'dnsfilter': "category = 'dnsfilter'", 'dnsbl': "category = 'dnsbl'",
                  'app': "category = 'app'", 'filefilter': "category = 'filefilter'", 'geoip': "category = 'geoip'", 'portscan': "category = 'portscan'", 'feed': "category = 'feed'"},
        'columns': ['id', 'time', 'category', 'action', 'severity', 'signature', 'sid', 'class', 'proto', 'src_ip',
                    'src_port', 'dst_ip', 'dst_port', 'app', 'hostname', 'src_device', 'dst_country', 'url',
                    'profile_uuid', 'profile_name', 'policy_uuid', 'policy_name', 'session_id', 'application',
                    'user', 'user_groups', 'user_source'],
        'fields': {
            'time': field('time', 'time'),
            'category': field('enum', 'category'),
            'action': field('enum', 'action'),
            'severity': field('int', 'severity'),
            'signature': field('text', 'signature'),
            'sid': field('int', 'sid'),
            'class': field('text', 'class'),
            'proto': field('enum', 'proto'),
            'src': field('ip', ('src_ip', 'src_bin')),
            'dst': field('ip', ('dst_ip', 'dst_bin')),
            'ip': field('ip', ('src_ip', 'src_bin'), ('dst_ip', 'dst_bin'), sort=False),
            'srcport': field('int', 'src_port'),
            'dstport': field('int', 'dst_port'),
            'app': field('text', 'app'),
            'hostname': field('text', 'hostname'),
            'srcdevice': field('text', 'src_device'),
            'dstcountry': field('enum', 'dst_country'),
            'url': field('text', 'url'),
            'profile': field('text', 'profile_name'),
            'profileid': field('enum', 'profile_uuid'),
            'policy': field('text', 'policy_name'),
            'policyid': field('enum', 'policy_uuid'),
            'session': field('int', 'session_id'),
            'application': field('text', 'application'),
            'user': field('text', 'user'),
            'group': field('list', 'user_groups', sort=False),
            'usersource': field('list', 'user_source', sort=False),
        },
        'dimensions': {
            'threat': ('signature', ['sid', 'class', 'category'], 'signature'),
            'profile': ('profile_name', ['category', 'profile_uuid'], 'profile'),
            'secpolicy': ('policy_name', ['policy_uuid'], 'policy'),
            'src': ('src_ip', ['src_device'], 'src'),
            'dst': ('dst_ip', ['dst_country'], 'dst'),
            'hostname': ('hostname', [], 'hostname'),
            'application': ('application', ['class'], 'application'),
            'user': ('user', ['user_groups'], 'user'),
        },
        'metrics': {
            'count': 'COUNT(*)',
            'blocked': "SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END)",
        },
    },
    'events': {
        'time': 'time',
        'views': {'all': None},
        # debug events (lib/events.py) only when a filter asks for the type
        'hidden': ("COALESCE(type, '') != 'debug'", 'type'),
        'columns': ['id', 'time', 'type', 'category', 'subtype', 'severity', 'action', 'status', 'user', 'src_ip',
                    'interface', 'object', 'logdesc', 'reason', 'message', 'repeat', 'last_time'],
        'fields': {
            'time': field('time', 'time'),
            'type': field('enum', 'type'),
            'category': field('enum', 'category'),
            'subtype': field('enum', 'subtype'),
            'severity': field('enum', 'severity'),
            'action': field('enum', 'action'),
            'status': field('enum', 'status'),
            'object': field('text', 'object'),
            'logdesc': field('text', 'logdesc'),
            'reason': field('text', 'reason'),
            'user': field('text', 'user'),
            'src': field('ip', ('src_ip', 'src_bin')),
            'intf': field('enum', 'interface'),
            'message': field('text', 'message'),
            'repeat': field('int', 'repeat'),
        },
        'dimensions': {
            'type': ('type', [], 'type'),
            'category': ('category', [], 'category'),
            'user': ('user', [], 'user'),
            'src': ('src_ip', [], 'src'),
        },
        'metrics': {'count': 'COUNT(*)'},
    },
    'dns': {
        'time': 'time',
        'views': {'all': None},
        'columns': ['id', 'time', 'client_ip', 'qname', 'qtype', 'rcode', 'action', 'blocklist', 'user', 'user_groups',
                    'user_source'],
        'fields': {
            'time': field('time', 'time'),
            'client': field('ip', ('client_ip', 'client_bin')),
            'user': field('text', 'user'),
            'group': field('list', 'user_groups', sort=False),
            'qname': field('text', 'qname'),
            'qtype': field('enum', 'qtype'),
            'action': field('enum', 'action'),
            'blocklist': field('text', 'blocklist'),
        },
        'dimensions': {
            'qname': ('qname', [], 'qname'),
            'client': ('client_ip', [], 'client'),
            'user': ('user', ['user_groups'], 'user'),
        },
        'metrics': {'count': 'COUNT(*)'},
    },
}

UNITS = {
    'bytes': {'': 1, 'b': 1, 'k': 1024, 'kb': 1024, 'm': 1024 ** 2, 'mb': 1024 ** 2, 'g': 1024 ** 3, 'gb': 1024 ** 3,
              't': 1024 ** 4, 'tb': 1024 ** 4},
    'duration': {'': 1, 's': 1, 'm': 60, 'min': 60, 'h': 3600, 'd': 86400},
    'int': {'': 1, 'k': 1000, 'm': 1000000},
}


def catalog():
    """ :return: description of the searchable tables for the user interface """
    result = {}
    for name, table in TABLES.items():
        result[name] = {
            'views': list(table['views']),
            'fields': dict((key, {'type': spec['type'], 'ops': list(OPS[spec['type']]), 'sort': spec['sort']})
                           for key, spec in table['fields'].items()),
            'dimensions': dict((key, dim[2]) for key, dim in table['dimensions'].items()),
            'metrics': list(table['metrics']),
            'dimension_metrics': dict((key, list(extra)) for key, extra in table.get('dimension_metrics', {}).items()),
        }
    return result


def table_spec(name):
    if name not in TABLES:
        raise QueryError('unknown table')
    return TABLES[name]


def parse_number(kind, value):
    """ "10MB", "1.5k", "2h", an epoch or a date ("2026-11-28 10:00") => float """
    value = value.strip().lower()
    if kind == 'time':
        if re.match(r'^\d+(\.\d+)?$', value):
            return float(value)
        for layout in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
            try:
                return datetime.datetime.strptime(value.replace('t', ' '), layout).timestamp()
            except ValueError:
                continue
        raise QueryError('invalid time: %s' % value)
    match = re.match(r'^(\d+(?:\.\d+)?)\s*([a-z]*?)(?:i?b)?$', value) if kind == 'bytes' else \
        re.match(r'^(\d+(?:\.\d+)?)\s*([a-z]*)$', value)
    if match is None or match.group(2) not in UNITS.get(kind, {'': 1}):
        raise QueryError('invalid number: %s' % value)
    return float(match.group(1)) * UNITS.get(kind, {'': 1})[match.group(2)]


def like_pattern(value, contains):
    escaped = value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    return '%%%s%%' % escaped if contains else '%s%%' % escaped


def condition(kind, op, column, bin_column, value):
    """ :return: (sql, params) for one value against one column, None when not applicable to the column """
    if op in ('contains', 'starts'):
        return "%s LIKE ? ESCAPE '\\'" % column, [like_pattern(value, op == 'contains')]
    if kind == 'ip':
        if op == 'in_subnet' or '/' in value:
            if bin_column is None:
                return None
            try:
                low, high = common.subnet_bounds(value)
            except ValueError:
                raise QueryError('invalid network: %s' % value)
            return '%s BETWEEN ? AND ?' % bin_column, [low, high]
        address = common.norm_ip(value)
        if address is None:
            raise QueryError('invalid address: %s' % value)
        if bin_column is not None:
            return '%s = ?' % bin_column, [common.ip_bin(address)]
        return '%s = ?' % column, [address]
    if kind == 'list':
        # one entry of "a,b,c" (no partial names)
        escaped = value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        return "(',' || %s || ',') LIKE ? ESCAPE '\\'" % column, ['%%,%s,%%' % escaped]
    if kind in ('text', 'enum'):
        return '%s = ? COLLATE NOCASE' % column, [value]
    return '%s %s ?' % (column, {'eq': '=', 'gt': '>', 'lt': '<'}[op]), [parse_number(kind, value)]


def filter_clause(table, flt):
    """ :return: (sql, params) of one filter, None when it has no values """
    if not isinstance(flt, dict):
        raise QueryError('invalid filter')
    spec = table['fields'].get(flt.get('field'))
    if spec is None:
        raise QueryError('unknown field: %s' % flt.get('field'))
    op = flt.get('op') or 'eq'
    negate = flt.get('negate') in (True, 1, '1', 'true')
    if op == 'neq':
        op, negate = 'eq', not negate
    if op not in OPS[spec['type']]:
        raise QueryError('operator %s not supported for %s' % (op, flt.get('field')))
    values = flt.get('values')
    if not isinstance(values, list):
        values = [values]
    values = [str(v).strip() for v in values if v is not None and str(v).strip() != ''][:MAX_VALUES]
    if not values:
        return None
    parts, params = [], []
    for value in values:
        for column, bin_column in spec['cols']:
            part = condition(spec['type'], op, column, bin_column, value)
            if part is not None:
                parts.append(part[0])
                params.extend(part[1])
    if not parts:
        raise QueryError('operator %s not supported for %s' % (op, flt.get('field')))
    expression = '(%s)' % ' OR '.join(parts)
    return ('NOT COALESCE(%s, 0)' % expression if negate else expression), params


def build_where(table, request, skip_field=None):
    """ time range, view and filters of a request => (sql, params) """
    clauses, params = [], []
    view = request.get('view') or 'all'
    if view not in table['views']:
        raise QueryError('unknown view')
    if table['views'][view]:
        clauses.append(table['views'][view])
    for key, symbol in (('from', '>='), ('to', '<=')):
        if request.get(key) not in (None, ''):
            try:
                params.append(float(request[key]))
            except (TypeError, ValueError):
                raise QueryError('invalid time range')
            clauses.append('%s %s ?' % (table['time'], symbol))
    filters = request.get('filters') or []
    if not isinstance(filters, list) or len(filters) > MAX_FILTERS:
        raise QueryError('invalid filters')
    hidden = table.get('hidden')
    if hidden and not any(isinstance(flt, dict) and flt.get('field') == hidden[1] for flt in filters):
        clauses.append(hidden[0])
    for flt in filters:
        if skip_field is not None and isinstance(flt, dict) and flt.get('field') == skip_field:
            continue
        clause = filter_clause(table, flt)
        if clause is not None:
            clauses.append(clause[0])
            params.extend(clause[1])
    return ' AND '.join(clauses) or '1', params


def bounded_int(value, default, low, high):
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def rows_to_dicts(cursor):
    return [dict(row) for row in cursor]


def existing_columns(conn, name, columns):
    """ columns of the catalog the database has (a database the collector did not migrate yet lacks new ones) """
    present = set(row[1] for row in conn.execute('PRAGMA table_info(%s)' % name))
    return [column for column in columns if column in present]


def search(conn, request, export=False):
    name = request.get('table') or 'sessions'
    table = table_spec(name)
    where, params = build_where(table, request)
    sort = request.get('sort') or 'time'
    spec = table['fields'].get(sort)
    if spec is None or not spec['sort']:
        raise QueryError('invalid sort field')
    order = 'ASC' if request.get('order') == 'asc' else 'DESC'
    limit = EXPORT_LIMIT if export else bounded_int(request.get('limit'), 100, 1, MAX_LIMIT)
    offset = 0 if export else bounded_int(request.get('offset'), 0, 0, 10000000)
    columns = existing_columns(conn, name, table['columns'])
    sql = 'SELECT %s FROM %s WHERE %s ORDER BY %s %s, id %s LIMIT ? OFFSET ?' % (
        ', '.join(columns), name, where, spec['cols'][0][0], order, order
    )
    rows = rows_to_dicts(conn.execute(sql, params + [limit, offset]))
    if export:
        return {'columns': columns, 'rows': rows}
    total = conn.execute(
        'SELECT COUNT(*) FROM (SELECT 1 FROM %s WHERE %s LIMIT %d)' % (name, where, COUNT_CAP), params
    ).fetchone()[0]
    return {'rows': rows, 'total': total, 'total_capped': total >= COUNT_CAP, 'offset': offset, 'limit': limit}


def suggest(conn, request):
    """ top values of a field with counts, within the time range and the other filters """
    name = request.get('table') or 'sessions'
    table = table_spec(name)
    spec = table['fields'].get(request.get('field'))
    if spec is None:
        raise QueryError('unknown field')
    if spec['type'] not in ('ip', 'text', 'enum', 'int', 'list'):
        return {'values': []}
    where, params = build_where(table, request, skip_field=request.get('field'))
    prefix = str(request.get('prefix') or '').strip()
    counts = collections.Counter()
    for column, _bin in spec['cols']:
        sql = "SELECT %s AS value, COUNT(*) AS cnt FROM %s WHERE %s AND %s IS NOT NULL AND %s <> ''" % (
            column, name, where, column, column
        )
        column_params = list(params)
        if prefix:
            sql += " AND %s LIKE ? ESCAPE '\\'" % column
            column_params.append(like_pattern(prefix, spec['type'] != 'ip' and spec['type'] != 'int'))
        sql += ' GROUP BY value ORDER BY cnt DESC LIMIT 200'
        for row in conn.execute(sql, column_params):
            if spec['type'] == 'list':
                # entries of the lists, the ones matching the typed prefix
                for entry in str(row['value']).split(','):
                    if entry and (not prefix or prefix.lower() in entry.lower()):
                        counts[entry] += row['cnt']
            else:
                counts[str(row['value'])] += row['cnt']
    limit = bounded_int(request.get('limit'), 20, 1, 100)
    return {'values': [{'value': value, 'count': count} for value, count in counts.most_common(limit)]}


ADDRESS_COLUMNS = ('src_ip', 'dst_ip', 'client_ip')
INTERNAL_SQL = "(%(c)s LIKE '127.%%' OR %(c)s = '::1' OR %(c)s LIKE '::ffff:127.%%')"


def aggregate(conn, request):
    """ top N of a dimension, ordered by a metric """
    name = request.get('table') or 'sessions'
    table = table_spec(name)
    dimension = table['dimensions'].get(request.get('dimension'))
    if dimension is None:
        raise QueryError('unknown dimension')
    metric = request.get('metric') or 'count'
    if metric not in table['metrics'] and metric not in table.get('dimension_metrics', {}).get(request.get('dimension'), {}):
        raise QueryError('unknown metric')
    key, extras, filter_field = dimension[:3]
    # address column of the dimension (the key itself, or the 4th entry when the key is an expression)
    address = dimension[3] if len(dimension) > 3 else key
    where, params = build_where(table, request)
    # extras: a column (its MAX) or (sql expression, name)
    selects = ['%s AS value' % key] + [
        ('%s AS %s' % extra) if isinstance(extra, tuple) else 'MAX(%s) AS %s' % (extra, extra) for extra in extras
    ]
    metrics = dict(table['metrics'])
    metrics.update(table.get('dimension_metrics', {}).get(request.get('dimension'), {}))
    selects += ['%s AS %s' % (sql, metric_name) for metric_name, sql in metrics.items()]
    # loopback and the proxy's inspection hop (127.0.0.3 <-> 127.0.0.4) are not sources or destinations of
    # their own: left out of address rankings, reported as one "internal" total ("internal": true lists them)
    internal = INTERNAL_SQL % {'c': address} if address in ADDRESS_COLUMNS else None
    show_internal = request.get('internal') in (True, 1, '1', 'true')
    ranking = where if internal is None or show_internal else '%s AND NOT %s' % (where, internal)
    sql = "SELECT %s FROM %s WHERE %s AND %s IS NOT NULL AND %s <> '' GROUP BY %s ORDER BY %s DESC LIMIT ?" % (
        ', '.join(selects), name, ranking, key, key, key, metric
    )
    limit = bounded_int(request.get('limit'), 10, 1, 100)
    rows = rows_to_dicts(conn.execute(sql, params + [limit]))
    totals = dict(conn.execute('SELECT %s FROM %s WHERE %s' % (
        ', '.join('%s AS %s' % (sql, metric_name) for metric_name, sql in metrics.items()), name, where
    ), params).fetchone())
    result = {'rows': rows, 'totals': totals, 'filter_field': filter_field, 'metrics': list(metrics)}
    if internal is not None:
        result['internal'] = conn.execute('SELECT COUNT(*) FROM %s WHERE %s AND %s' % (name, where, internal),
                                          params).fetchone()[0]
    return result


SECURITY_RELATED = ('id, time, category, action, severity, signature, sid, class, hostname, url, profile_uuid, '
                    'profile_name, policy_uuid, policy_name, session_id')
GENERATIONS_FILE = '/var/db/policy_generations.json'
RELOAD_WINDOW = 60


def _policy_rows():
    """ enabled policies of the configuration: (uuid, name, sequence, action, srcintf keys, dstintf keys, family) """
    try:
        root = ET.parse(common.CONFIG_FILE).getroot()
    except (ET.ParseError, OSError):
        return [], {}
    interfaces = {}
    node = root.find('interfaces')
    for intf in (node if node is not None else []):
        interfaces[intf.tag] = intf.findtext('descr') or intf.tag.upper()
    rows = []
    for policy in root.findall('OPNsense/Policy/Policy/policies/policy'):
        if policy.findtext('enabled') != '1':
            continue
        sequence = (policy.findtext('sequence') or '').strip()
        rows.append({
            'uuid': (policy.get('uuid') or '').lower(), 'name': policy.findtext('name') or '',
            'seq': int(sequence) if sequence.isdigit() else None, 'action': policy.findtext('action') or '',
            'srcintf': [x for x in (policy.findtext('srcintf') or '').split(',') if x],
            'dstintf': [x for x in (policy.findtext('dstintf') or '').split(',') if x],
            'family': policy.findtext('ipprotocol') or 'inet46',
        })
    rows.sort(key=lambda r: r['seq'] if r['seq'] is not None else 1 << 30)
    return rows, interfaces


def explain_deny(conn, record, raw):
    """ why a forwarded packet hit the implicit deny, as far as the log tells:
        reasons (codes, the UI words them): not_new (TCP packet of a connection without state), engine (not
        received on a known interface: originated or re-injected by the firewall), no_policy (no ACCEPT
        policy for the interface pair and IP version), no_match (policies exist, none matched source,
        destination, service or schedule), reload (the ruleset was loaded just before)
    """
    policies, interfaces = _policy_rows()
    by_descr = dict((descr, key) for key, descr in interfaces.items())
    in_key, out_key = by_descr.get(record.get('in_intf') or ''), by_descr.get(record.get('out_intf') or '')
    family = 'inet6' if record.get('ipver') == 6 else 'inet'
    filterlog = (raw or {}).get('filterlog') if isinstance(raw, dict) else None
    flags = (filterlog or {}).get('tcpflags') or ''
    reasons = []
    if record.get('proto') == 'tcp' and flags and ('S' not in flags or 'A' in flags):
        reasons.append('not_new')
    if not in_key:
        reasons.append('engine')

    def covers(keys, key):
        return key is not None and ('any' in keys or key in keys)
    candidates = [
        {'uuid': p['uuid'], 'name': p['name'], 'seq': p['seq']} for p in policies
        if p['action'] == 'accept' and covers(p['srcintf'], in_key) and covers(p['dstintf'], out_key)
        and p['family'] in ('inet46', family)
    ]
    if in_key and out_key:
        reasons.append('no_match' if candidates else 'no_policy')
    reload_age = None
    try:
        with open(GENERATIONS_FILE) as f_in:
            generations = json.load(f_in)
        loads = []
        for generation in (g for g in generations if isinstance(g, dict)):
            loads.append(float(generation.get('loaded') or 0))
            loads.extend(float(t) for t in generation.get('reloads') or [] if isinstance(t, (int, float)))
        before = [t for t in loads if t <= record['start_time']]
        if before and record['start_time'] - max(before) <= RELOAD_WINDOW:
            reload_age = round(record['start_time'] - max(before), 1)
            reasons.append('reload')
    except (OSError, ValueError, TypeError):
        pass
    return {
        'reasons': reasons, 'in_key': in_key, 'out_key': out_key, 'in_intf': record.get('in_intf'),
        'out_intf': record.get('out_intf'), 'family': family, 'tcpflags': flags, 'policies': candidates[:10],
        'reload_age': reload_age,
    }


def details(conn, request):
    """ one record with its raw data and related records (DNS lookups and alerts of a session, ...) """
    name = request.get('table') or 'sessions'
    table_spec(name)
    try:
        row_id = int(request.get('id'))
    except (TypeError, ValueError):
        raise QueryError('invalid id')
    row = conn.execute('SELECT * FROM %s WHERE id = ?' % name, [row_id]).fetchone()
    if row is None:
        raise QueryError('not found')
    record = dict((k, v) for k, v in dict(row).items() if not k.endswith('_bin'))
    raw = record.pop('raw', None)
    try:
        raw = json.loads(raw) if raw else None
    except ValueError:
        pass
    related = {}
    explain = None
    if name == 'sessions':
        start = row['start_time']
        end = row['end_time'] or start
        related['dns'] = rows_to_dicts(conn.execute(
            'SELECT id, time, qname, qtype, rcode, action, user FROM dns WHERE client_bin = ? AND time BETWEEN ? AND ? '
            'ORDER BY (qname = ?) DESC, time DESC LIMIT 25',
            [row['src_bin'], start - 300, start + 2, row['hostname'] or '']
        ))
        # engine records linked to the session, then records of the same address pair (older ones were
        # never linked) and DNS filter blocks of the host name before the connection
        pairs, pair_params = [], []
        for src in {row['src_bin'], common.ip_bin(row['nat_src_ip']) if row['nat_src_ip'] else None} - {None}:
            pairs.append('(src_bin = ? AND dst_bin = ?) OR (src_bin = ? AND dst_bin = ?)')
            pair_params += [src, row['dst_bin'], row['dst_bin'], src]
        where = ['(time BETWEEN ? AND ? AND (%s))' % (' OR '.join(pairs) or '0')]
        params = [start - 5, end + 5] + pair_params
        if row['hostname']:
            # DNS filter blocks of the host name shortly before the connection
            where.append("(category = 'dnsfilter' AND src_bin = ? AND hostname = ? AND time BETWEEN ? AND ?)")
            params += [row['src_bin'], row['hostname'], start - 300, start + 2]
        related['security'] = rows_to_dicts(conn.execute(
            'SELECT %s FROM security WHERE session_id = ? OR (session_id IS NULL AND (%s)) '
            'ORDER BY time DESC LIMIT 50' % (SECURITY_RELATED, ' OR '.join(where)),
            [row_id] + params
        ))
        if record.get('policy_uuid') == 'implicit_deny':
            explain = explain_deny(conn, record, raw)
    elif name == 'security' and row['src_bin'] is not None:
        linked = row['session_id'] if 'session_id' in row.keys() else None
        related['sessions'] = rows_to_dicts(conn.execute(
            'SELECT id, start_time, action, policy_name, policy_uuid, service, src_ip, dst_ip, dst_port, hostname, '
            'sec_summary FROM sessions WHERE id = ? OR (start_time BETWEEN ? AND ? AND ((src_bin = ? AND dst_bin IS ?) '
            'OR (src_bin IS ? AND dst_bin = ?))) ORDER BY (id = ?) DESC, start_time DESC LIMIT 25',
            [linked, row['time'] - 3600, row['time'] + 5, row['src_bin'], row['dst_bin'], row['dst_bin'],
             row['src_bin'], linked]
        ))
    return {'record': record, 'raw': raw, 'related': related, 'explain': explain}


def identity(request):
    """ user hover card: the identity store's mapping behind a record (user, address, time) and where the user is
        signed in now. :return: {entry: {user, groups, source, method, server, start, until, ended, reason} | None,
        current: [{ip, source, method, server, start, until}], multi: bool}
    """
    from .enrich import identity_module
    store = identity_module()
    user = str(request.get('user') or '').strip()[:128]
    address = common.norm_ip(request.get('ip'))
    try:
        stamp = float(request.get('time'))
    except (TypeError, ValueError):
        stamp = None
    if store is None or not os.path.isfile(store.DB):
        return {'entry': None, 'current': [], 'multi': user == getattr(store, 'MULTI_USER', None)}
    conn = sqlite3.connect('file:%s?mode=ro' % store.DB, uri=True, timeout=5)
    try:
        entries = store.lookup(conn, address, stamp) if address and stamp else []
        entry = next((e for e in entries if e['user'] == user), None)
        if entry is not None:
            entry['ip'] = address
        elif user and stamp:
            # attributed through another address of the same device (sign-in over IPv4, traffic over IPv6) or
            # within the sign-in grace: the user's mapping at that time on any address
            row = conn.execute('SELECT ip, %s FROM history WHERE user = ? AND start <= ? AND until >= ? '
                               'ORDER BY start DESC LIMIT 1' % ', '.join(store.HISTORY_KEYS),
                               [user, stamp + 2, stamp]).fetchone() if hasattr(store, 'HISTORY_KEYS') else None
            if row is not None:
                entry = store._entry(row[1:])
                entry['ip'] = row[0]
        elif user and hasattr(store, 'HISTORY_KEYS'):
            # no record behind it (Top Users, dashboard): the user's latest mapping
            row = conn.execute('SELECT ip, %s FROM history WHERE user = ? ORDER BY start DESC LIMIT 1'
                               % ', '.join(store.HISTORY_KEYS), [user]).fetchone()
            if row is not None:
                entry = store._entry(row[1:])
                entry['ip'] = row[0]
                entry['latest'] = True
        if user == store.MULTI_USER:
            # never names one of them (a multi-user host's single sign-in is not that host's user either)
            return {'entry': None, 'current': [], 'multi': True}
        now = time.time()
        current = [dict(zip(('ip', 'source', 'method', 'server', 'start', 'until'), row)) for row in conn.execute(
            'SELECT ip, source, method, server, start, until FROM history WHERE user = ? AND ended = 0 AND until >= ? '
            'ORDER BY start DESC LIMIT 20', [user, now])] if user else []
        return {'entry': entry, 'current': current, 'multi': False}
    except sqlite3.Error:
        return {'entry': None, 'current': [], 'multi': False}
    finally:
        conn.close()
