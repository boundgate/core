#!/usr/bin/env python3
#
# Brand text check (called by brand-check.sh): the upstream product name "OPNsense" must not appear in
# user-visible text of shipped files. User-visible text is what the GUI, the API answers and the console
# show: volt templates, JavaScript strings, XML form/menu/model labels and help, PHP/Python strings and the
# output of console scripts. Not reported:
#   - comments (#, //, /* */, {# #}, <!-- -->, Python docstrings) and copyright headers;
#   - the identifier: config root <OPNsense>, ->OPNsense, the PHP/Python namespace and paths
#     (OPNsense\..., /OPNsense/, OPNsense/...), and a string literal that is exactly 'OPNsense'
#     (config keys, pkg repository name, gettext text domain, fallbacks without a product file);
#   - lines matched by brand-text.allow (attribution, licence page, trademark notice, third-party
#     services named after their operator).
# Man pages, READMEs and service templates are not scanned (developer and daemon files).
#
# usage: brand-text-check.py ROOT ALLOWFILE   prints "file:line: text", exit 1 when something is found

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
# extensionless console scripts and hooks
SCRIPT_DIRS = ('src/etc/rc.syshook.d/', 'src/etc/rc.d/', 'src/sbin/', 'src/opnsense/scripts/', 'src/etc/rc.')
SKIP_DIRS = ('src/man/', 'src/opnsense/mvc/tests/', 'src/opnsense/service/templates/',
             'src/opnsense/contrib/', 'src/opnsense/www/js/tabulator', 'src/opnsense/www/js/jquery')
MINIFIED = re.compile(r'\.min\.js$')


def file_kind(rel, path):
    for d in SKIP_DIRS:
        if rel.startswith(d):
            return None
    if MINIFIED.search(rel) or '/build/js/' in rel and rel.endswith('.min.js'):
        return None
    ext = os.path.splitext(rel)[1]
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
            if kind == 'volt':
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
        if kind in ('sh', 'py') and stripped.startswith('#'):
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
    if len(sys.argv) != 3:
        print('usage: brand-text-check.py ROOT ALLOWFILE', file=sys.stderr)
        return 2
    root, allow = sys.argv[1], load_allow(sys.argv[2])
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
            if not any('OPNsense' in line for line in lines):
                continue
            for num, text in strip_comments(kind, lines):
                if 'OPNsense' not in text or COPYRIGHT.search(text):
                    continue
                probe = EXACT_LITERAL.sub('', text)
                if not WORD.search(probe) or allowed(allow, rel, text):
                    continue
                print('%s:%d: %s' % (rel, num, text.strip()[:180]))
                found = 1
    return found


if __name__ == '__main__':
    sys.exit(main())
