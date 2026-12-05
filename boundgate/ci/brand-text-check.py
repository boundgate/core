#!/usr/bin/env python3
#
# Brand text check (called by brand-check.sh): the upstream product name "OPNsense" must not appear in
# user-visible text of shipped files. User-visible text is what the GUI, the API answers, the console,
# the manual pages and the generated system files show: volt templates, JavaScript strings, XML
# form/menu/model labels and help, PHP/Python strings, the output of console and rc scripts, man pages
# (src/man), configd service templates (src/opnsense/service/templates), *.in templates and the data
# files under src/opnsense/data. Not reported:
#   - comments (#, //, /* */, {# #}, <!-- -->, Python docstrings, .\" in man pages,
#     whole-line # comments in templates and generated files) and copyright headers;
#   - the identifier: config root <OPNsense>, ->OPNsense, the PHP/Python namespace, config paths and
#     file paths (OPNsense\..., OPNsense.Netflow..., /OPNsense/, OPNsense/...), and a string literal that
#     is exactly 'OPNsense' (config keys, pkg repository name, gettext text domain, fallbacks without a
#     product file); command names (opnsense-version) are lower case and never match;
#   - lines matched by brand-text.allow (attribution, licence page, trademark notice, history of the
#     platform in man pages, third-party services named after their operator).
# READMEs, tests and bundled third-party code are not scanned.
#
# With --vendors the same files are checked for the names of other firewall and VPN vendors
# (VENDOR below) in user-visible text instead; factual names (protocol attributes, catalogues of real
# services and devices) are listed in vendor-text.allow. The reference firewall's vendor is checked
# everywhere, comments and file names included, by content-check.sh, which runs this mode as well.
#
# usage: brand-text-check.py [--vendors] ROOT ALLOWFILE
#   prints "file:line: text", exit 1 when something is found, 2 on usage errors

import fnmatch
import os
import re
import sys

WORD = re.compile(r'(?<![\w/\\.:$@<-])(?<!->)OPNsense(?![\w/\\:>-]|\.\w)')
EXACT_LITERAL = re.compile(r'''(['"])OPNsense\1|:-OPNsense\}|//\s*"OPNsense"''')
COPYRIGHT = re.compile(r'Copyright|\(c\)\s*\d|&copy;', re.I)

EXTENSIONS = {
    '.volt': 'volt', '.js': 'js', '.xml': 'xml', '.php': 'php', '.inc': 'php',
    '.sh': 'sh', '.py': 'py', '.json': 'json',
}
# names of other firewall and VPN vendors (--vendors); "Check Point" is case sensitive, as the word
# "checkpoint" is ordinary (database checkpoints)
VENDOR = re.compile(r'(?i:\b(cisco|palo ?alto|paloaltonetworks|pan-?os|globalprotect|sonicwall|sophos|watchguard'
                    r'|juniper|junos|meraki|ubiquiti|unifi|anyconnect)\b)|\bCheck ?Point\b|\bcheckpoint\.com\b')
# extensionless console scripts and hooks
SCRIPT_DIRS = ('src/etc/rc.syshook.d/', 'src/etc/rc.d/', 'src/sbin/', 'src/opnsense/scripts/', 'src/etc/rc.')
# whole-file text: man pages, configd templates (Jinja, generated system files), data files
TEMPLATE_DIRS = ('src/opnsense/service/templates/', 'src/opnsense/data/')
MAN_PAGE = re.compile(r'\.[1-9]$')
SKIP_DIRS = ('src/opnsense/mvc/tests/', 'src/opnsense/contrib/', 'src/opnsense/www/js/tabulator',
             'src/opnsense/www/js/jquery')
SKIP_NAMES = ('README', 'README.md')
MINIFIED = re.compile(r'\.min\.js$')


def file_kind(rel, path):
    for d in SKIP_DIRS:
        if rel.startswith(d):
            return None
    if MINIFIED.search(rel) or '/build/js/' in rel and rel.endswith('.min.js'):
        return None
    if os.path.basename(rel) in SKIP_NAMES:
        return None
    if MAN_PAGE.search(rel) and (rel.startswith('src/man/') or '/man/man' in rel):
        return 'man'
    ext = os.path.splitext(rel)[1]
    if ext == '.in':
        # foo.html.in, motd.in: the kind of the generated file, plain text otherwise
        ext = os.path.splitext(rel[:-3])[1]
        if ext not in EXTENSIONS:
            return 'tmpl'
    if rel.startswith(TEMPLATE_DIRS):
        return 'tmpl' if ext not in ('.py', '.sh', '.php') else EXTENSIONS[ext]
    if ext in EXTENSIONS:
        return EXTENSIONS[ext]
    if ext == '' and rel.startswith(SCRIPT_DIRS):
        try:
            with open(path, 'rb') as fh:
                first = fh.readline(200)
        except OSError:
            return None
        if first.startswith(b'#!'):
            return 'php' if b'php' in first else ('py' if b'python' in first else 'sh')
    return None


def strip_comments(kind, lines):
    """ yield (number, text) with comments blanked out (line based, good enough for this tree) """
    in_block = None
    for num, line in enumerate(lines, 1):
        out = ''
        rest = line
        while rest:
            if in_block:
                end = rest.find(in_block)
                if end < 0:
                    rest = ''
                    break
                rest = rest[end + len(in_block):]
                in_block = None
                continue
            starts = []
            if kind in ('php', 'js', 'volt'):
                starts.append(('/*', '*/'))
            if kind in ('xml', 'volt'):
                starts.append(('<!--', '-->'))
            if kind in ('volt', 'tmpl'):
                starts.append(('{#', '#}'))
            if kind == 'py':
                starts.extend([('"""', '"""'), ("'''", "'''")])
            first = None
            for opener, closer in starts:
                pos = rest.find(opener)
                if pos >= 0 and (first is None or pos < first[0]):
                    first = (pos, opener, closer)
            if first is None:
                out += rest
                break
            out += rest[:first[0]]
            rest = rest[first[0] + len(first[1]):]
            in_block = first[2]
        stripped = out.lstrip()
        if kind == 'man' and (stripped.startswith('.\\"') or stripped.startswith('\\"')):
            out = ''
        elif kind in ('sh', 'py', 'tmpl') and stripped.startswith('#'):
            out = ''
        elif kind in ('php', 'js') and (stripped.startswith('//') or stripped.startswith('* ')):
            out = ''
        elif kind == 'php' and stripped.startswith('#') and not stripped.startswith('#!'):
            out = ''
        yield num, out


def load_allow(path):
    entries = []
    with open(path) as fh:
        for raw in fh:
            raw = raw.rstrip('\n')
            if not raw.strip() or raw.lstrip().startswith('#'):
                continue
            glob, _, regex = raw.partition(' | ')
            entries.append((glob.strip(), re.compile(regex.strip()) if regex.strip() else None))
    return entries


def allowed(entries, rel, text):
    for glob, regex in entries:
        if fnmatch.fnmatchcase(rel, glob) and (regex is None or regex.search(text)):
            return True
    return False


def main():
    args = sys.argv[1:]
    vendors = bool(args) and args[0] == '--vendors'
    if vendors:
        args = args[1:]
    if len(args) != 2:
        print('usage: brand-text-check.py [--vendors] ROOT ALLOWFILE', file=sys.stderr)
        return 2
    root, allow = args[0], load_allow(args[1])
    if not os.path.isdir(os.path.join(root, 'src')):
        print('brand-text-check: no src directory in %s' % root, file=sys.stderr)
        return 2
    if vendors:
        prefilter = lambda line: VENDOR.search(line) is not None
        match = lambda text: VENDOR.search(text) is not None
    else:
        prefilter = lambda line: 'OPNsense' in line
        match = lambda text: WORD.search(EXACT_LITERAL.sub('', text)) is not None
    found = 0
    for base, dirs, files in os.walk(os.path.join(root, 'src')):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            kind = file_kind(rel, path)
            if kind is None:
                continue
            try:
                with open(path, encoding='utf-8', errors='replace') as fh:
                    lines = fh.read().split('\n')
            except OSError:
                continue
            if not any(prefilter(line) for line in lines):
                continue
            for num, text in strip_comments(kind, lines):
                if not prefilter(text) or COPYRIGHT.search(text):
                    continue
                if not match(text) or allowed(allow, rel, text):
                    continue
                print('%s:%d: %s' % (rel, num, text.strip()[:180]))
                found = 1
    return found


if __name__ == '__main__':
    sys.exit(main())
