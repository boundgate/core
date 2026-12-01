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
    Flow-based web filter: a web filter profile (module PolicyProxy) enforced inside an inspection instance.

    Host index (shared by all instances, rebuilt when the web category database of the proxy module changes):
      <INDEX_DIR>/hosts-<version>.bin  sorted 64 bit FNV-1a hashes (big endian, signed order) of every domain
      <INDEX_DIR>/masks-<version>.bin  per hash a 16 bit index into the distinct category masks ("masks")
      <INDEX_DIR>/index.json           {stamp, version, hosts, masks (files), categories (bit order), masks,
                                        count, built, seconds}
    Versioned file names: running instances keep the files of their rules until they reload; the files of the
    previous version are kept, older ones removed. The first build takes about 35 s and runs in the background
    (webfilter.py index --apply), until then the instances enforce the URL rules only.
    The engine's datasets were measured first and rejected: 5.2 million entries cost 1.1 - 1.9 GB per
    instance (THash entry + lock per element), load 8 - 35 s. The index costs 10 bytes per domain (52 MB).

    Per instance (profile) the generator writes webfilter_tls.lua / webfilter_http.lua (one script per protocol,
    the engine keeps one Lua state per rule and thread, each loads the index once, lazily, in chunks) and these
    rules (sid SID_BASE ..):
      +0 drop tls       lua (server name of the client hello)       block, reset by the responder
      +1 drop http1     lua (host + path of the request)            block, block page by the responder
      +2 / +5 alert     tls / http1 flowint ospwf_v == 2             monitor (once per connection / request)
      +3 / +6 alert     tls / http1 flowint ospwf_v == 3             allowed, with "log all URLs"
      +4 drop quic      always (noalert)                            browsers fall back to TLS, which is filtered
      +10.. drop/alert  tls.sni / http.host pcre                    regular expression URL rules that have no
                                                                    Lua pattern equivalent (block / monitor)
    The scripts decide like the proxy's url helper (urlcheck.py block_verdict): the first matching URL rule
    (allow / block / monitor), else the categories of the host and its parent domains (broad buckets adult /
    mixed_adult only when no entry has a specific category; block before
    warning / authenticate (both enforced as block, no page can be shown) before monitor). They set the
    flowints ospwf_v (verdict 1 block, 2 monitor, 3 allowed + logged), ospwf_c (category bit + 1, 0 = URL rule)
    and ospwf_u (URL rule number + 1), eve logs them with the alert (metadata.flowints).
    HTTPS: only the server name is visible, URL rules with a path never match there (as in the proxy without
    decryption); plain HTTP gets the full URL.
    Web Category Overrides (scripts/policy_rating/ratings.py) are compiled into the scripts (OVR_HOSTS / OVR_URLS):
    after the URL rules and before the host index, the most specific override (URL path on the host or a parent,
    the host, the nearest parent domain) decides with its category alone; ospwf_c of a local category is its
    code (128 + n). A change of the overrides changes the scripts' digest: the instances reload (ratings apply).
"""

import array
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ipslib

sys.path.insert(0, '/usr/local/opnsense/scripts/policy_rating')
try:
    import ratings as _ratings
except ImportError:
    _ratings = None

DB_FILE = '/var/db/ospolicy_proxy/categories.db'
CATALOG = '/usr/local/opnsense/scripts/policy_proxy/categories.json'
INDEX_DIR = ipslib.DB_DIR + '/webfilter'
INDEX_JSON = INDEX_DIR + '/index.json'
BUILD_LOCK = ipslib.RUN_DIR + '/webfilter_index.lock'
SID_BASE = 9600000
SID_MAX = 9699999
# broad content buckets, dropped when the host has a specific category (urlcheck.py Store.BROAD / effective())
BROAD = ('adult', 'mixed_adult')
# DECIDE flag of a mask without a specific category: skipped when another entry of the host has one
BROAD_ONLY = 65536
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME = 0x100000001b3
MASK64 = 0xffffffffffffffff
BUCKETS = 16
MAX_URL_RULES = 500


def fnv(data):
    """ 64 bit FNV-1a as signed integer (the Lua scripts compute the same with wrapping integers) """
    h = FNV_OFFSET
    for byte in data:
        h = ((h ^ byte) * FNV_PRIME) & MASK64
    return h - (1 << 64) if h >= (1 << 63) else h


def db_stamp():
    try:
        st = os.stat(DB_FILE)
        return '%d:%d:%d' % (st.st_ino, int(st.st_mtime), st.st_size)
    except OSError:
        return None


def load_index():
    return ipslib.load_json(INDEX_JSON, None)


def index_current(index):
    """ :return: the index matches the category database and its files exist """
    return bool(index) and index.get('stamp') == db_stamp() and os.path.isfile(index.get('hosts', '')) and \
        os.path.isfile(index.get('masks_file', ''))


def usable(index):
    """ :return: index (possibly of an older database) whose files exist, else None """
    if index and os.path.isfile(index.get('hosts', '')) and os.path.isfile(index.get('masks_file', '')):
        return index
    return None


def build_index(force=False):
    """ (re)build the host index from the category database, :return: index.json content or None """
    stamp = db_stamp()
    current = load_index()
    if stamp is None:
        return usable(current)
    if not force and index_current(current):
        return current
    started = time.time()
    version = hashlib.sha1(stamp.encode()).hexdigest()[:12]
    hosts_bin = '%s/hosts-%s.bin' % (INDEX_DIR, version)
    masks_bin = '%s/masks-%s.bin' % (INDEX_DIR, version)
    os.makedirs(INDEX_DIR, mode=0o750, exist_ok=True)
    con = sqlite3.connect('file:%s?mode=ro' % DB_FILE, uri=True)
    row = con.execute("SELECT v FROM meta WHERE k = 'categories'").fetchone()
    categories = json.loads(row[0]) if row else []
    # one pass over the database, hashes bucketed by their top bits (signed order) to keep memory small
    hashes = [array.array('q') for _ in range(BUCKETS)]
    mask_ids = [array.array('H') for _ in range(BUCKETS)]
    masks = {}
    for key, mask in con.execute('SELECT k, c FROM d'):
        h = fnv(key.encode('utf-8', 'ignore'))
        idx = masks.get(mask)
        if idx is None:
            idx = masks[mask] = len(masks)
            if idx > 0xffff:
                raise ValueError('too many distinct category combinations')
        bucket = (h >> 60) + 8
        hashes[bucket].append(h)
        mask_ids[bucket].append(idx)
    con.close()
    mask_list = [0] * len(masks)
    for mask, idx in masks.items():
        mask_list[idx] = mask
    count = 0
    tmp_hosts, tmp_masks = hosts_bin + '.tmp', masks_bin + '.tmp'
    with open(tmp_hosts, 'wb') as out_h, open(tmp_masks, 'wb') as out_m:
        for bucket in range(BUCKETS):
            pairs = sorted(zip(hashes[bucket], mask_ids[bucket]))
            hashes[bucket] = mask_ids[bucket] = None
            out_hashes = array.array('q')
            out_ids = array.array('H')
            for h, idx in pairs:
                if out_hashes and out_hashes[-1] == h:
                    # hash collision of two names: the entry stands for both
                    merged = mask_list[out_ids[-1]] | mask_list[idx]
                    if merged not in masks:
                        masks[merged] = len(mask_list)
                        mask_list.append(merged)
                    out_ids[-1] = masks[merged]
                    continue
                out_hashes.append(h)
                out_ids.append(idx)
            out_hashes.byteswap()
            out_ids.byteswap()
            out_h.write(out_hashes.tobytes())
            out_m.write(out_ids.tobytes())
            count += len(out_hashes)
    for path in (tmp_hosts, tmp_masks):
        os.chmod(path, 0o640)
    os.replace(tmp_hosts, hosts_bin)
    os.replace(tmp_masks, masks_bin)
    index = {
        'stamp': stamp, 'version': version, 'hosts': hosts_bin, 'masks_file': masks_bin, 'masks': mask_list,
        'categories': categories, 'count': count, 'built': int(time.time()),
        'seconds': round(time.time() - started, 1),
    }
    # keep this and the previous version (still loaded by instances that did not reload yet)
    keep = {version, (current or {}).get('version')}
    for name in os.listdir(INDEX_DIR):
        m = re.match(r'^(hosts|masks)-([0-9a-f]{12})\.bin(\.tmp)?$', name)
        if m and (m.group(2) not in keep or m.group(3)):
            if os.path.join(INDEX_DIR, name) not in (tmp_hosts, tmp_masks):
                os.unlink(os.path.join(INDEX_DIR, name))
    ipslib.write_file(INDEX_JSON, json.dumps(index), 0o640)
    return index


# -- URL rules

GLOB_SAFE = re.compile(r'^[A-Za-z0-9._~:/?#@!$&\'()*+,;=%\[\]-]*$')


def lua_escape_literal(text):
    """ text as a Lua pattern matching it literally """
    return re.sub(r'([\^$()%.\[\]*+?-])', r'%\1', text)


def glob_to_lua(pattern):
    """ fnmatch pattern (* ? [..]) -> anchored Lua pattern, None when not translatable """
    out = '^'
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == '*':
            out += '.*'
        elif ch == '?':
            out += '.'
        elif ch == '[':
            end = pattern.find(']', i + 1)
            if end < 0:
                return None
            body = pattern[i + 1:end]
            neg = body.startswith('!')
            body = body[1:] if neg else body
            if not body or '%' in body:
                return None
            out += '[' + ('^' if neg else '') + body.replace(']', '%]') + ']'
            i = end
        else:
            out += lua_escape_literal(ch)
        i += 1
    return out + '$'


REGEX_TOKEN = re.compile(r'\\[.\\/?*+()\[\]{}^$|dDwWsS-]|\[[^\]]*\]|[*+?]|[.^$]|[^\\.^$*+?()\[\]{}|]')


def regex_to_lua(regex):
    """ a regular expression of the simple kind (literals, ., classes, \\d \\w \\s, * + ? on single items,
        ^ $) -> Lua pattern searched anywhere; None for anything else (alternation, groups, counts, ...) """
    out = ''
    pos = 0
    classes = {'d': '%d', 'D': '%D', 'w': '[%w_]', 'W': '[^%w_]', 's': '%s', 'S': '%S'}
    while pos < len(regex):
        m = REGEX_TOKEN.match(regex, pos)
        if m is None:
            return None
        tok = m.group(0)
        pos = m.end()
        if tok in ('*', '+', '?'):
            if not out or out.endswith(('*', '+', '-', '?')):
                return None
            # a lazy '*?' / '+?' is fine as greedy for a yes / no search
            if pos < len(regex) and regex[pos] == '?':
                pos += 1
            out += tok
        elif tok == '^':
            if out:
                return None
            out += '^'
        elif tok == '$':
            if pos != len(regex):
                return None
            out += '$'
        elif tok == '.':
            out += '.'
        elif tok.startswith('\\'):
            out += classes.get(tok[1], None) or lua_escape_literal(tok[1])
        elif tok.startswith('['):
            body = tok[1:-1]
            neg = body.startswith('^')
            body = body[1:] if neg else body
            if not body or '%' in body or '\\' in body:
                return None
            out += '[' + ('^' if neg else '') + body + ']'
        else:
            out += lua_escape_literal(tok)
    return out


def url_rules(profile):
    """ :return: (rules for the Lua scripts, regular expressions for pcre signatures) of the profile's URL filter
        rule for Lua: (action, kind, host, path | pattern) with kind simple (host suffix + path prefix) or
        pattern (Lua pattern searched in host and in host + path) """
    lua_rules = []
    pcre_rules = []
    for item in (profile.get('urls') or [])[:MAX_URL_RULES]:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            continue
        action, kind, pattern = item
        if action not in ('allow', 'block', 'monitor') or not pattern:
            continue
        if kind == 'simple':
            text = pattern.lower()
            for prefix in ('http://', 'https://'):
                if text.startswith(prefix):
                    text = text[len(prefix):]
            host, _, path = text.partition('/')
            host = host.strip('.')
            if not host:
                continue
            lua_rules.append((action, 'simple', host, ('/' + path) if '/' in text else ''))
        elif kind == 'wildcard':
            lua = glob_to_lua(pattern)
            if lua is not None:
                lua_rules.append((action, 'glob', lua, ''))
        elif kind == 'regex':
            lua = regex_to_lua(pattern)
            if lua is not None:
                lua_rules.append((action, 'pattern', lua, ''))
            elif action in ('block', 'monitor'):
                pcre_rules.append((action, pattern))
    return lua_rules, pcre_rules


# -- category decision per distinct mask

def effective(categories, mask):
    """ :return: mask without the broad categories when a specific one is set (urlcheck.py Store.effective) """
    broad = mask_of(categories, BROAD)
    return mask & ~broad if mask & ~broad else mask


def first_category(categories, mask):
    found = [cat for bit, cat in enumerate(categories) if mask & (1 << bit)]
    specific = [cat for cat in found if cat not in BROAD]
    return (specific or found or [''])[0]


def mask_of(categories, names):
    bits = {cat: idx for idx, cat in enumerate(categories)}
    result = 0
    for name in names or []:
        if name in bits:
            result |= 1 << bits[name]
    return result


def verdict_of(categories, profile, mask):
    """ :return: (verdict 0 none / 1 block / 2 monitor, category bit + 1) for a category mask """
    mask = effective(categories, mask)
    block = mask_of(categories, profile.get('block')) | mask_of(categories, profile.get('warning')) | \
        mask_of(categories, profile.get('authenticate'))
    monitor = mask_of(categories, profile.get('monitor'))
    for verdict, wanted in ((1, block), (2, monitor)):
        if mask & wanted:
            cat = first_category(categories, mask & wanted)
            return verdict, categories.index(cat) + 1
    cat = first_category(categories, mask)
    return 0, (categories.index(cat) + 1) if cat else 0


def code_categories(categories):
    """
    category codes of the flow verdict (ospwf_c 1..127): the index's categories in bit order, then the catalogue's
    categories the index does not have (always all of them without a category database), so a Web Category Override
    to any catalogue category is logged with its category. Same list in policylog lib/security.py wf_alert().
    """
    result = list(categories)
    try:
        with open(CATALOG) as fh:
            catalog = json.load(fh).get('categories') or []
    except (OSError, ValueError):
        catalog = []
    for cat in catalog:
        cat_id = cat.get('id') if isinstance(cat, dict) else None
        if cat_id and cat_id not in result:
            result.append(cat_id)
    return result[:127]


def override_tables(categories, profile):
    """ Lua table lines of the rating overrides for one profile: ([host entries], [url entries]) """
    if _ratings is None:
        return [], []
    categories = code_categories(categories)
    store = _ratings.Ratings()
    store.refresh()
    block = set(profile.get('block') or []) | set(profile.get('warning') or []) | set(profile.get('authenticate') or [])
    monitor = set(profile.get('monitor') or [])

    def code(cat):
        verdict = 1 if cat in block else (2 if cat in monitor else 0)
        if _ratings.is_local(cat):
            num = _ratings.local_code(cat)
        else:
            num = categories.index(cat) + 1 if cat in categories else 0
        return verdict * 256 + num

    hosts, urls = [], {}
    for entry in store.entries:
        if entry['path']:
            urls.setdefault(entry['host'], []).append(entry)
        else:
            hosts.append('  [%s] = %d,' % (lua_string(entry['host']), code(entry['category'])))
    url_lines = []
    for host in sorted(urls):
        items = sorted(urls[host], key=lambda e: -len(e['path']))
        url_lines.append('  [%s] = {%s},' % (lua_string(host), ', '.join(
            '{%s, %d}' % (lua_string(e['path'].lower().rstrip('/')), code(e['category'])) for e in items)))
    return sorted(hosts), url_lines


def lua_string(text):
    return '"%s"' % ''.join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else '\\%03d' % ord(ch)
                            for ch in text)


LUA_TEMPLATE = r'''-- generated by /usr/local/opnsense/scripts/policy_ips/webfilter.py, do not edit
-- flow-based web filter "{name}" ({proto}), index {version}
local flowint = require("suricata.flowint")
local {lib} = require("suricata.{lib}")
local HOSTS, MASKS = "{hosts}", "{masks}"
local CHUNK = 65536
-- per category mask index: verdict * 256 + category bit + 1 (verdict 1 block, 2 monitor), + 65536 when the mask
-- only has broad categories (adult, mixed_adult): such entries count only when no entry of the host has a specific one
local DECIDE = {{{decide}}}
local LOG_ALL = {log_all}
-- URL rules in order: {{action, kind, a, b}}, action 1 block / 2 monitor / 0 allow
local RULES = {{
{rules}
}}
-- Web Category Overrides: verdict * 256 + category code per host, and per host the URL prefixes (longest first)
local OVR_HOSTS = {{
{ovr_hosts}
}}
local OVR_URLS = {{
{ovr_urls}
}}
local hosts, masks, count
local fv, fc, fu

local function load()
  hosts, masks, count = {{}}, {{}}, 0
  local fh = io.open(HOSTS, "rb")
  local fm = io.open(MASKS, "rb")
  if not fh or not fm then
    if fh then fh:close() end
    if fm then fm:close() end
    return
  end
  while true do
    local h = fh:read(CHUNK * 8)
    if not h or #h == 0 then break end
    hosts[#hosts + 1] = h
    masks[#masks + 1] = fm:read(#h // 4)
    count = count + #h // 8
  end
  fh:close()
  fm:close()
  collectgarbage()
end

local function fnv(s)
  local h = -3750763034362895579
  for i = 1, #s do
    h = (h ~ string.byte(s, i)) * 1099511628211
  end
  return h
end

-- category mask index of a host name, nil when not listed
local function lookup(name)
  local key = fnv(name)
  local lo, hi = 0, count - 1
  while lo <= hi do
    local mid = (lo + hi) // 2
    local chunk, off = mid // CHUNK + 1, mid % CHUNK
    local v = string.unpack(">i8", hosts[chunk], off * 8 + 1)
    if v == key then
      return string.unpack(">I2", masks[chunk], off * 2 + 1)
    elseif v < key then
      lo = mid + 1
    else
      hi = mid - 1
    end
  end
  return nil
end

local function host_matches(host, suffix)
  if host == suffix then return true end
  return #host > #suffix and string.sub(host, -#suffix - 1) == "." .. suffix
end

-- first matching URL rule: action, rule number
local function url_rule(host, path)
  local full = host .. path
  for i = 1, #RULES do
    local r = RULES[i]
    local hit = false
    if r[2] == "simple" then
      hit = host_matches(host, r[3]) and (r[4] == "" or string.sub(path, 1, #r[4]) == r[4])
    elseif r[2] == "glob" then
      hit = string.find(host, r[3]) ~= nil or string.find(full, r[3]) ~= nil
    else
      hit = string.find(full, r[3]) ~= nil
    end
    if hit then return r[1], i end
  end
  return nil, 0
end

-- override decision of the most specific rating override (URL path, host, parent domain), nil when none
local function override(host, path)
  local chain = {{host}}
  if not string.find(host, "^[%d.]+$") and not string.find(host, ":", 1, true) then
    local pos = string.find(host, ".", 1, true)
    while pos do
      local rest = string.sub(host, pos + 1)
      if not string.find(rest, ".", 1, true) then break end
      chain[#chain + 1] = rest
      pos = string.find(host, ".", pos + 1, true)
    end
  end
  if path ~= "" and next(OVR_URLS) ~= nil then
    local lpath = string.lower(path)
    for i = 1, #chain do
      local list = OVR_URLS[chain[i]]
      if list then
        for j = 1, #list do
          local p = list[j][1]
          local nxt = string.sub(lpath, #p + 1, #p + 1)
          if string.sub(lpath, 1, #p) == p and (nxt == "" or nxt == "/" or nxt == "?") then return list[j][2] end
        end
      end
    end
  end
  for i = 1, #chain do
    local d = OVR_HOSTS[chain[i]]
    if d then return d end
  end
  return nil
end

-- verdict, category bit + 1, URL rule number (0: categories)
local function decide(host, path)
  local action, rule = url_rule(host, path)
  if action ~= nil then
    if action == 0 then return (LOG_ALL and 3 or 0), 0, rule end
    return action, 0, rule
  end
  local od = override(host, path)
  if od ~= nil then
    local verdict = od // 256
    if verdict == 0 and LOG_ALL then verdict = 3 end
    return verdict, od % 256, 0
  end
  if not hosts then load() end
  local ids = {{}}
  local id = lookup(host)
  if id then ids[#ids + 1] = id end
  if not string.find(host, "^[%d.]+$") and not string.find(host, ":", 1, true) then
    local pos = string.find(host, ".", 1, true)
    while pos do
      local rest = string.sub(host, pos + 1)
      if not string.find(rest, ".", 1, true) then break end
      id = lookup(rest)
      if id then ids[#ids + 1] = id end
      pos = string.find(host, ".", pos + 1, true)
    end
  end
  local specific = false
  for i = 1, #ids do
    if (DECIDE[ids[i] + 1] or 0) < 65536 then specific = true end
  end
  local best, cat = 0, 0
  for i = 1, #ids do
    local d = DECIDE[ids[i] + 1] or 0
    if d >= 65536 then
      d = specific and -1 or d - 65536
    end
    if d >= 0 then
      local verdict = d // 256
      if verdict == 1 then return 1, d % 256, 0 end
      if verdict == 2 and best == 0 then best, cat = 2, d % 256 end
      if cat == 0 then cat = d % 256 end
    end
  end
  if best == 0 and LOG_ALL then best = 3 end
  return best, cat, 0
end

function init(args)
  flowint.register("ospwf_v")
  flowint.register("ospwf_c")
  flowint.register("ospwf_u")
  return {{}}
end

function thread_init(args)
  fv = flowint.get("ospwf_v")
  fc = flowint.get("ospwf_c")
  fu = flowint.get("ospwf_u")
end

function match(args)
{getter}
  if not host or host == "" then return 0 end
  host = string.lower(host)
  if string.sub(host, -1) == "." then host = string.sub(host, 1, -2) end
  local verdict, cat, rule = decide(host, path)
  fv:set(verdict)
  fc:set(cat)
  fu:set(rule)
  if verdict == 1 then return 1 end
  return 0
end
'''

GETTERS = {
    # TLS: one decision per connection; HTTP: per request (keep-alive requests may differ in host / path)
    'tls': '''  if fv:value() ~= nil then return 0 end
  local tx = tls.get_tx()
  if not tx then return 0 end
  local host = tx:get_client_sni()
  local path = ""''',
    'http': '''  local tx = http.get_tx()
  if not tx then return 0 end
  local host = tx:request_host()
  local path = tx:request_uri_normalized() or "/"
  if host then host = string.gsub(host, ":%d+$", "") end''',
}


def generate(conf_dir, profile, index, sid_base=SID_BASE):
    """
    rules + scripts of one profile in one instance directory
    :return: (rule lines, respond dict {'reset': [sids], 'page': [sids]}, files {name: content})
    """
    categories = (index or {}).get('categories') or []
    masks = (index or {}).get('masks') or []
    decide = []
    for mask in masks:
        verdict, cat = verdict_of(categories, profile, mask)
        flag = 0 if mask & ~mask_of(categories, BROAD) else BROAD_ONLY
        decide.append(str(flag + verdict * 256 + cat))
    lua_rules, pcre_rules = url_rules(profile)
    ovr_hosts, ovr_urls = override_tables(categories, profile)
    rules_lua = []
    for action, kind, a, b in lua_rules:
        rules_lua.append('  {%d, "%s", %s, %s},' % ({'allow': 0, 'block': 1, 'monitor': 2}[action], kind,
                                                    lua_string(a), lua_string(b)))
    name = profile.get('name', '')
    files = {}
    for proto in ('tls', 'http'):
        files['webfilter_%s.lua' % proto] = LUA_TEMPLATE.format(
            name=re.sub(r'[^A-Za-z0-9_.-]', '', name), proto=proto, lib=proto, version=(index or {}).get('version', '-'),
            hosts=(index or {}).get('hosts', ''), masks=(index or {}).get('masks_file', ''), decide=','.join(decide) if index else '',
            log_all='true' if profile.get('log_all') else 'false', rules='\n'.join(rules_lua), getter=GETTERS[proto],
            ovr_hosts='\n'.join(ovr_hosts), ovr_urls='\n'.join(ovr_urls),
        )
    meta = 'metadata:ospolicy_wf %s' % (profile.get('uuid') or '-')
    msg = name.replace('"', '').replace(';', '')
    # the digest of the scripts makes a profile change (in the scripts only) a rule change: the instance reloads
    digest = hashlib.sha1(''.join(files[name] for name in sorted(files)).encode()).hexdigest()[:12]
    lines = ['# flow-based web filter: %s (index %s, %d domains, scripts %s)' % (
        msg, (index or {}).get('version', 'none'), (index or {}).get('count', 0), digest)]
    lines.append('drop tls:client_hello_done any any -> any any (msg:"OSPOLICY WF block %s"; lua:%s/webfilter_tls.lua; '
                 '%s, ospolicy_how sni; sid:%d; rev:1;)' % (msg, conf_dir, meta, sid_base))
    lines.append('drop http1:request_headers any any -> any any (msg:"OSPOLICY WF block %s"; lua:%s/webfilter_http.lua; '
                 '%s, ospolicy_how http; sid:%d; rev:1;)' % (msg, conf_dir, meta, sid_base + 1))
    # same hook as the Lua rule: evaluated after it (drop before alert) on the same transaction, logged with the
    # server name / request of the transaction
    for hook, offset in (('tls:client_hello_done', 0), ('http1:request_headers', 3)):
        lines.append('alert %s any any -> any any (msg:"OSPOLICY WF monitor %s"; flowint:ospwf_v,==,2; '
                     'flowint:ospwf_v,=,12; %s, ospolicy_how monitor; sid:%d; rev:1;)' % (
                         hook, msg, meta, sid_base + 2 + offset))
        if profile.get('log_all'):
            lines.append('alert %s any any -> any any (msg:"OSPOLICY WF allow %s"; flowint:ospwf_v,==,3; '
                         'flowint:ospwf_v,=,13; %s, ospolicy_how allow; sid:%d; rev:1;)' % (
                             hook, msg, meta, sid_base + 3 + offset))
    lines.append('drop quic any any -> any any (msg:"OSPOLICY WF QUIC %s"; noalert; %s, ospolicy_how quic; '
                 'sid:%d; rev:1;)' % (msg, meta, sid_base + 4))
    respond = {'reset': [sid_base], 'page': [sid_base + 1]}
    sid = sid_base + 10
    for action, regex in pcre_rules:
        pcre = '/%s/i' % regex.replace('/', '\\/').replace('"', '\\"').replace(';', '\\;')
        verb = 'drop' if action == 'block' else 'alert'
        lines.append('%s tls any any -> any any (msg:"OSPOLICY WF url %s %s"; flow:to_server; tls.sni; pcre:"%s"; '
                     '%s, ospolicy_how url; sid:%d; rev:1;)' % (verb, action, msg, pcre, meta, sid))
        lines.append('%s http any any -> any any (msg:"OSPOLICY WF url %s %s"; flow:to_server; http.host; pcre:"%s"; '
                     '%s, ospolicy_how url; sid:%d; rev:1;)' % (verb, action, msg, pcre, meta, sid + 1))
        if action == 'block':
            respond['reset'].append(sid)
            respond['page'].append(sid + 1)
        sid += 2
        if sid > SID_MAX:
            break
    return lines, respond, files


def spawn_build():
    """ build the index in the background, then re-apply the instances (no-op while a build runs) """
    subprocess.Popen([sys.executable, os.path.abspath(__file__), 'index', '--apply'], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'index':
        os.makedirs(ipslib.RUN_DIR, mode=0o750, exist_ok=True)
        with open(BUILD_LOCK, 'w') as lck:
            try:
                fcntl.flock(lck, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                print(json.dumps({'status': 'busy'}))
                return
            before = (load_index() or {}).get('version')
            index = build_index(force='--force' in sys.argv)
        if '--apply' in sys.argv and index and index.get('version') != before:
            # instances.py waits for its own control lock
            subprocess.run([sys.executable, os.path.dirname(os.path.abspath(__file__)) + '/instances.py', 'apply'],
                           capture_output=True)
        print(json.dumps({k: v for k, v in (index or {}).items() if k != 'masks'}))
    elif len(sys.argv) > 1 and sys.argv[1] == 'status':
        index = load_index() or {}
        print(json.dumps({'count': index.get('count', 0), 'built': index.get('built'), 'seconds': index.get('seconds'),
                          'current': index.get('stamp') == db_stamp(), 'version': index.get('version')}))
    else:
        print('usage: webfilter.py index [--force] | status')


if __name__ == '__main__':
    main()
