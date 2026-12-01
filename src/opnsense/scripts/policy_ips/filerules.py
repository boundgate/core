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
    Flow-based AntiVirus and File Filter: signatures of one inspection instance (configure.py).

    The engine tracks the files of HTTP (1 and cleartext 2), FTP (data connections), SMTP and SMB, identifies
    them with libmagic and hashes them (SHA-256). POP3 and IMAP have no file tracking in the engine (8.0:
    "protocol pop3 doesn't support file matching"), HTTPS is encrypted: neither is inspected here.

    AntiVirus (sids SID_AV .. +49999, metadata "ospolicy_av <uuid>, ospolicy_how <how>"):
      hash   drop <proto> ... filesha256:<instance>/av_hashes.txt   known malware (malware.py: built-in test
             files + the downloaded hash feed). The hash is known when the file is complete: the engine holds the
             packet that completes it until the signatures ran (inline), that packet is dropped, so the client
             never receives the whole file; the reset responder ends the connection: a block page when the
             dropped packet also carries the response headers (the client has seen nothing of the response, the
             responder compares the packet length with the body bytes of the alert), otherwise a reset.
      exe    "Treat Windows executables in email attachments as viruses": drop smtp ... (PE / MZ magic)
      store  (virus scanner option) filestore of the selected protocols: the responder hands the stored files to
             the virus scanner after the transfer, a detection is logged, never blocked (the file has passed).
      hold   (option "hold files until scanned", plain HTTP, files up to hold_max MB, not text / image / font
             types) "drop:packet" of the packet that completes the file (the stream already has its data, only this
             packet is discarded) + flowint ospav_h += 1; the sender retransmits it (RTO, 0.2 - 1 s, doubling). A
             second rule drops every packet of such a flow while av_hold.lua says so: the responder scans the stored
             file and writes "<flow id> <files decided> clean|infected" to the instance's verdict file; clean: the
             retransmission passes, infected: dropped, the responder answers (block page / reset) and learns the
             hash. No verdict within HOLD_TIMEOUT s: the flow passes (fail open, the scan still logs).
    File Filter (sids SID_FF .. +49999, metadata "ospolicy_ff <uuid>, ospolicy_rule <n>, ospolicy_type <id>"):
      per rule, protocol, direction and file type one signature on the magic description (file.magic), monitor =
      alert, block = drop (+ responder: block page for plain HTTP downloads when the headers are in the dropped
      packet, else a reset; uploads and the other protocols are reset). Rules are evaluated in order: a (protocol, direction, type) that an earlier rule
      already covers is left out of later rules (first match wins, as in the reference).
    Scope "nonweb" (proxy-based policies): only FTP, SMTP and SMB signatures, the proxy handles HTTP / HTTPS (its own
    connections and the decrypted web traffic pass the same instance: no second verdict on them).
"""
import hashlib
import os
import json
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'policy_proxy'))
import filetypes  # noqa: E402

SID_AV = 9500000
SID_FF = 9550000
SID_SPAN = 50000
HOLD_TIMEOUT = 60
# libmagic descriptions of files that are not held (web page parts, text, images, fonts): scanned afterwards only
HOLD_EXCLUDE = (r'^(HTML document|XML|SVG|JSON|JavaScript|ASCII text|UTF-8|Unicode text|ISO-8859 text|Non-ISO extended-ASCII'
                r' text|CSV text|empty|very short file|PNG image|JPEG image|GIF image|Web Open Font|RIFF \(little-endian\)'
                r' data, Web\/P|Embedded OpenType|TrueType Font|OpenType font|Netscape cookie)')

AV_HOLD_LUA = r'''-- generated by /usr/local/opnsense/scripts/policy_ips/filerules.py, do not edit
-- flow-based AntiVirus "hold files until scanned": drop the packets of a held flow until the responder decided
local flowint = require("suricata.flowint")
local flow = require("suricata.flow")
local PATH = "{path}"
local TIMEOUT = {timeout}
local held, done, since

function init(args)
  flowint.register("ospav_h")
  flowint.register("ospav_d")
  flowint.register("ospav_t")
  return {{}}
end

function thread_init(args)
  held = flowint.get("ospav_h")
  done = flowint.get("ospav_d")
  since = flowint.get("ospav_t")
end

function match(args)
  local h = held:value() or 0
  local d = done:value() or 0
  if h <= d then return 0 end
  local f = flow.get()
  if not f then return 0 end
  local id = tostring(f:id())
  local k, state
  local fh = io.open(PATH, "r")
  if fh then
    local data = fh:read("a")
    fh:close()
    local a, b = string.match(data, "\n" .. id .. " (%d+) (%a+)\n")
    k, state = tonumber(a), b
  end
  if state == "infected" then return 1 end
  if k ~= nil and k >= h then
    done:set(h)
    since:set(0)
    return 0
  end
  local now = os.time()
  local t = since:value() or 0
  if t == 0 then
    since:set(now)
    return 1
  end
  if now - t > TIMEOUT then
    -- no verdict (scanner busy or down): pass, the scan still logs a detection
    done:set(h)
    since:set(0)
    return 0
  end
  return 1
end
'''

# profile protocol => (rule protocol, block page possible: the responder decides per dropped packet)
PROTOCOLS = {
    'http': ('http', True),
    'ftp': ('ftp-data', False),
    'smtp': ('smtp', False),
    'cifs': ('smb', False),
}
DIRECTIONS = {'incoming': ['to_client'], 'outgoing': ['to_server'], 'any': ['to_client', 'to_server']}


def clean(text):
    return re.sub(r'[^A-Za-z0-9 _.()+/-]', '', str(text or ''))[:60]


def magic_condition(definition, encrypted=False):
    """ rule options matching the magic description of a file type (alternatives as one pcre) """
    alternatives = '|'.join(re.escape(x).replace('/', '\\/') for x in definition.get('magic', []))
    if not alternatives:
        return None
    options = 'file.magic; pcre:"/%s/i";' % alternatives.replace('"', '\\"').replace(';', '\\;')
    for pattern in definition.get('magic_not', []):
        options += ' content:!"%s"; nocase;' % pattern.replace('"', '').replace(';', '')
    if encrypted:
        tid = definition['id']
        if tid == 'zip':
            # general purpose flag "encrypted" of the first local file header
            options += ' file.data; content:"PK|03 04|"; startswith; byte_test:1,&,1,2,relative;'
        elif tid in ('msoffice', 'msofficex'):
            # an encrypted Office document is an OLE container whatever its format: "CDFV2 Encrypted"
            options = 'file.magic; content:"Encrypted"; nocase;'
        elif tid == 'pdf':
            options += ' file.data; content:"/Encrypt";'
        else:
            return None
    return options


def sig_condition(definition):
    """
    content signature at the start of the file, for the files libmagic does not name from the first bytes; only
    when the magic did not already identify the type (no double match), not for other types sharing the signature
    """
    sig = definition.get('sig')
    if not sig:
        return None
    options = 'file.data; content:"%s"; startswith;' % sig.replace('"', '').replace(';', '')
    alternatives = '|'.join(re.escape(x).replace('/', '\\/') for x in definition.get('magic', []))
    if alternatives:
        options += ' file.magic; pcre:!"/%s/i";' % alternatives.replace('"', '\\"').replace(';', '\\;')
    for pattern in definition.get('sig_magic_not', []) + definition.get('magic_not', []):
        options += ' content:!"%s"; nocase;' % pattern.replace('"', '').replace(';', '')
    return options


def ext_condition(definition):
    """ plain text types (scripts): by file name """
    exts = definition.get('ext', [])
    if definition['id'] != 'script' or not exts:
        return None
    return 'file.name; pcre:"/\\.(%s)$/i";' % '|'.join(re.escape(x) for x in exts)


class Writer:
    def __init__(self, base):
        self.base = base
        self.sid = base
        self.lines = []
        self.respond = {'reset': [], 'page_av': [], 'page_ff': []}

    def add(self, action, proto, options, msg, meta, respond=None):
        if self.sid >= self.base + SID_SPAN:
            return None
        sid = self.sid
        self.sid += 1
        self.lines.append('%s %s any any -> any any (msg:"%s"; %s %s sid:%d; rev:1;)' % (
            action, proto, msg.replace('"', '').replace(';', ''), options, meta, sid))
        if respond:
            self.respond[respond].append(sid)
        return sid


def av_rules(conf_dir, profile, hashes, nonweb=False):
    """
    :param profile: AntiVirus profile (export_config.php): uuid, name, protocols, email_exe, scan
    :param hashes: list of SHA-256 hex strings (built-in + feed + learned, malware.py)
    :param nonweb: proxy-based policy, FTP / SMTP / SMB only
    :return: (lines, respond, files, info)
    """
    name = clean(profile.get('name'))
    meta = 'metadata:ospolicy_av %s' % (profile.get('uuid') or '-')
    w = Writer(SID_AV)
    files = {'av_hashes.txt': '\n'.join(hashes) + '\n'}
    digest = hashlib.sha1(files['av_hashes.txt'].encode()).hexdigest()[:12]
    w.lines.append('# flow-based antivirus: %s (%d known malware hashes, list %s)' % (name, len(hashes), digest))
    hash_file = os.path.join(conf_dir, 'av_hashes.txt')
    protocols = [p for p in PROTOCOLS if profile.get(p) and not (nonweb and p == 'http')]
    for proto in protocols:
        rule_proto, page = PROTOCOLS[proto]
        msg = 'OSPOLICY AV %s known malware (%s)' % (name, proto.upper())
        options = 'flow:established; filesha256:%s;' % hash_file
        w.add('drop', rule_proto, options, msg, meta + ', ospolicy_how hash;', 'page_av' if page else 'reset')
    if profile.get('email_exe') and profile.get('smtp'):
        w.add('drop', 'smtp', 'flow:established,to_server; file.magic; pcre:"/PE32\\+? executable|MS-DOS executable/i";',
              'OSPOLICY AV %s Windows executable in email' % name, meta + ', ospolicy_how exe;', 'reset')
    scan = bool(profile.get('scan'))
    if scan:
        # store every file of the inspected protocols, the responder scans and removes it
        for proto in protocols:
            w.add('alert', PROTOCOLS[proto][0], 'flow:established; filestore; noalert;',
                  'OSPOLICY AV %s store for scan' % name, meta + ', ospolicy_how store;')
    hold = None
    if scan and profile.get('hold') and 'http' in protocols:
        hold_bytes = max(1, int(profile.get('hold_max') or 5)) * 1024 * 1024
        verdicts = hold_path(conf_dir)
        files['av_hold.lua'] = AV_HOLD_LUA.format(path=verdicts, timeout=HOLD_TIMEOUT)
        exclude = HOLD_EXCLUDE.replace('"', '\\"').replace(';', '\\;')
        sid_hold = w.add('drop:packet', 'http', 'flow:established; filesize:<%d; file.magic; pcre:!"/%s/i"; '
                         'flowint:ospav_h,+,1; noalert;' % (hold_bytes + 1, exclude),
                         'OSPOLICY AV %s hold for scan' % name, meta + ', ospolicy_how hold;')
        w.add('drop:packet', 'tcp', 'flow:established; flowint:ospav_h,isset; lua:av_hold.lua; noalert;',
              'OSPOLICY AV %s hold wait' % name, meta + ', ospolicy_how hold;')
        hold = {'sid': sid_hold, 'max_bytes': hold_bytes, 'exclude': HOLD_EXCLUDE, 'verdicts': verdicts,
                'timeout': HOLD_TIMEOUT}
    return w.lines, w.respond, files, {'scan': scan, 'protocols': protocols, 'hold': hold}


def hold_path(conf_dir):
    """ verdict file of the hold option (responder writes, av_hold.lua reads): /var/run/policy_ips/<instance>.hold """
    return '/var/run/policy_ips/%s.hold' % os.path.basename(conf_dir.rstrip('/'))


def first_match_atoms(rules):
    """
    (rule index, rule, protocol, direction, type, encrypted) of every rule, earlier rules win: a later rule
    skips what an earlier one covers (all files of the type, or only the password protected ones)
    """
    covered_all = set()
    covered_encrypted = set()
    result = []
    for idx, rule in enumerate(rules):
        encrypted = bool(rule.get('password'))
        for proto in rule.get('protocols') or []:
            if proto not in PROTOCOLS:
                continue
            for direction in DIRECTIONS.get(rule.get('direction') or 'any', []):
                if proto == 'smtp' and direction == 'to_client':
                    # mail files only travel from the SMTP client to the server (sending: outgoing)
                    continue
                for tid in rule.get('types') or []:
                    key = (proto, direction, tid)
                    if key in covered_all or (encrypted and key in covered_encrypted):
                        continue
                    (covered_encrypted if encrypted else covered_all).add(key)
                    result.append((idx, rule, proto, direction, tid, encrypted))
    return result


def ff_rules(profile, nonweb=False):
    """
    :param profile: File Filter profile (export_config.php): uuid, name, rules [{name, direction, protocols, types,
                    password, action}]
    :return: (lines, respond)
    """
    name = clean(profile.get('name'))
    w = Writer(SID_FF)
    catalogue = filetypes.types()
    rules = profile.get('rules') or []
    w.lines.append('# file filter: %s (%d rules)' % (name, len(rules)))
    for idx, rule, proto, direction, tid, encrypted in first_match_atoms(rules):
        if nonweb and proto == 'http':
            continue
        definition = catalogue.get(tid)
        if definition is None:
            continue
        block = rule.get('action') == 'block'
        meta = 'metadata:ospolicy_ff %s, ospolicy_rule %d, ospolicy_rulename %s, ospolicy_type %s;' % (
            profile.get('uuid') or '-', idx + 1, re.sub(r'[^A-Za-z0-9_.-]', '_', rule.get('name') or '') or '-', tid)
        msg = 'OSPOLICY FF %s %s %s %s' % (name, clean(rule.get('name')) or str(idx + 1), tid,
                                          'block' if block else 'monitor')
        rule_proto, page = PROTOCOLS[proto]
        flow = 'flow:established,%s;' % direction
        conditions = [magic_condition(definition, encrypted)]
        if not encrypted:
            conditions += [sig_condition(definition), ext_condition(definition)]
        for cond in conditions:
            if cond is None:
                continue
            options = '%s %s' % (flow, cond)
            if not block:
                w.add('alert', rule_proto, options, msg, meta)
            else:
                w.add('drop', rule_proto, options, msg, meta, 'page_ff' if page and direction == 'to_client' else 'reset')
    return w.lines, w.respond
