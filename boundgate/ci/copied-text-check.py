#!/usr/bin/env python3
#
# Copied text check (called by brand-check.sh): user-visible text must be written in our own words, not
# copied from the GUI or the documentation of the reference firewall. copied-text.deny lists the
# distinctive phrases that were found and rewritten once, so they do not come back. The phrases are stored
# as SHA-256 hashes of their normalised form, so the list does not republish them.
#
# Normalised form: lower case, every run of characters other than a-z and 0-9 replaced by one space,
# trimmed ("Edit IP-Pool (new)" -> "edit ip pool new"). A deny entry is "<word count> <sha256 hex>".
# Add one with:
#   printf '%s' 'phrase' | python3 -c 'import re,sys,hashlib; w=re.sub(r"[^a-z0-9]+"," ",sys.stdin.read().lower()).split(); print(len(w), hashlib.sha256(" ".join(w).encode()).hexdigest())'
#
# Every text file below the given directories is scanned as one word stream, so a phrase is also found
# when it is split over two lines or interrupted by markup. Comments are scanned as well: quoting the
# reference's wording in the source is copying, too.
#
# usage: copied-text-check.py DENYFILE DIR [DIR ...]   prints "file:line: copied phrase (N words)",
# exit 1 when something is found, 2 on usage errors

import hashlib
import os
import re
import sys

TEXT_EXT = {'.volt', '.js', '.xml', '.php', '.inc', '.sh', '.py', '.json', '.html', '.htm', '.md', '.txt',
            '.conf', '.css', '.yml', '.yaml', '.in', ''}
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'site', '__pycache__'}
MAX_SIZE = 4 * 1024 * 1024
TOKEN = re.compile(r'[a-z0-9]+')


def load_deny(path):
    deny = {}
    with open(path, encoding='utf-8') as fh:
        for raw in fh:
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            count, digest = line.split()
            deny.setdefault(int(count), set()).add(digest.lower())
    return deny


def scan(path, rel, deny):
    try:
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
    except (UnicodeDecodeError, OSError):
        return []
    lower = text.lower()
    words, starts = [], []
    for m in TOKEN.finditer(lower):
        words.append(m.group(0))
        starts.append(m.start())
    found = []
    for count, digests in deny.items():
        for i in range(len(words) - count + 1):
            if hashlib.sha256(' '.join(words[i:i + count]).encode()).hexdigest() in digests:
                found.append((lower.count('\n', 0, starts[i]) + 1, count))
    return ['%s:%d: copied phrase (%d words)' % (rel, line, count) for line, count in sorted(found)]


def main(argv):
    if len(argv) < 3:
        print('usage: copied-text-check.py DENYFILE DIR [DIR ...]', file=sys.stderr)
        return 2
    deny = load_deny(argv[1])
    deny_path = os.path.realpath(argv[1])
    problems = []
    for top in argv[2:]:
        if not os.path.isdir(top):
            print('copied-text-check: no such directory: %s' % top, file=sys.stderr)
            return 2
        for root, dirs, files in os.walk(top):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                path = os.path.join(root, name)
                ext = os.path.splitext(name)[1].lower()
                if ext not in TEXT_EXT or name.endswith('.min.js') or os.path.realpath(path) == deny_path:
                    continue
                try:
                    if os.path.getsize(path) > MAX_SIZE:
                        continue
                except OSError:
                    continue
                problems.extend(scan(path, os.path.relpath(path, top), deny))
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
