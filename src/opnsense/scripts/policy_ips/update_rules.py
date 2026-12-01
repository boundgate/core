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
    Download the signature sources of the IPS profiles and build the category catalogue:
      - Emerging Threats Open (same tarball the core IDS uses, GPLv2 / BSD)
      - abuse.ch SSL certificate blacklist and Feodo Tracker (CC0)
    Only files this script downloaded itself are catalogued (manifest sources.json), the rule files of
the core IDS may come from other (commercial / non-commercial) rulesets and are never reused.
Categories whose licence does not permit commercial use, or states none, are marked opt_in: a profile
filter for "all categories" leaves them out, they have to be selected explicitly (configure.py).
    usage: update_rules.py [--catalog-only] [--force]
"""
import argparse
import fcntl
import io
import json
import os
import sys
import tarfile
import time
import urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
from product_helper import user_agent  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipslib  # noqa: E402

ET_URL = 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz'
ET_VERSION_URL = 'https://rules.emergingthreats.net/open/suricata-8.0/version.txt'
SINGLE_FILES = {
    'abuse.ch.sslblacklist.rules': 'https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules',
    'abuse.ch.feodotracker.rules': 'https://feodotracker.abuse.ch/downloads/feodotracker.rules',
}
SOURCES = {
    'et': {'title': 'Emerging Threats Open', 'licence': 'GPLv2 / BSD (commercial use permitted)'},
    'abuse.ch': {'title': 'abuse.ch', 'licence': 'CC0 (public domain)'},
}
# category names shown in the profile editor, file name without .rules -> (title, group)
TITLES = {
    'botcc': ('Botnet C&C servers', 'Botnet'),
    'botcc.portgrouped': ('Botnet C&C servers (port grouped)', 'Botnet'),
    'ciarmy': ('CI Army poor reputation hosts', 'Reputation'),
    'compromised': ('Known compromised hosts', 'Reputation'),
    'drop': ('Spamhaus DROP networks', 'Reputation'),
    'dshield': ('DShield top attackers', 'Reputation'),
    'tor': ('Tor exit nodes', 'Reputation'),
    'threatview_CS_c2': ('Cobalt Strike C2 servers', 'Botnet'),
    'abuse.ch.feodotracker': ('Feodo Tracker botnet C2', 'Botnet'),
    'abuse.ch.sslblacklist': ('Malicious SSL certificates', 'Botnet'),
}
EXCLUDED = ('emerging-deleted', 'emerging-retired')
# categories inside the ET Open tarball whose data comes with a different licence (category -> licence)
OPT_IN = {
    'dshield': 'DShield data: CC BY-NC-SA (non-commercial use only)',
    'compromised': 'no licence stated by the data source',
}


def fetch(url, timeout=120):
    req = urllib.request.Request(url, headers={'User-Agent': user_agent('ips')})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def download(force=False):
    os.makedirs(ipslib.SOURCE_DIR, mode=0o750, exist_ok=True)
    errors = []
    version_file = os.path.join(ipslib.DB_DIR, 'et_version.txt')
    try:
        remote_version = fetch(ET_VERSION_URL, 30).decode().strip()
    except Exception as e:
        remote_version = None
        errors.append('ET Open version: %s' % e)
    local_version = open(version_file).read().strip() if os.path.isfile(version_file) else ''
    manifest = ipslib.load_json(ipslib.SOURCE_MANIFEST, {}) or {}
    if not any(v == 'et' for v in manifest.values()):
        # no record which files came from the tarball (older version): fetch it again
        force = True
    if force or remote_version is None or remote_version != local_version:
        try:
            data = fetch(ET_URL)
            with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
                manifest = {k: v for k, v in manifest.items() if v != 'et'}
                for member in tar.getmembers():
                    name = os.path.basename(member.name)
                    if member.isfile() and member.name.startswith('rules/') and name.endswith('.rules'):
                        content = tar.extractfile(member).read().decode('utf-8', 'replace')
                        ipslib.write_file(os.path.join(ipslib.SOURCE_DIR, name), content, 0o640)
                        manifest[name] = 'et'
            if remote_version:
                ipslib.write_file(version_file, remote_version + '\n', 0o644)
        except Exception as e:
            errors.append('ET Open: %s' % e)
    for name, url in SINGLE_FILES.items():
        try:
            content = fetch(url).decode('utf-8', 'replace')
            if content.find('sid:') > -1 or content.strip() == '' or content.lstrip().startswith('#'):
                ipslib.write_file(os.path.join(ipslib.SOURCE_DIR, name), content, 0o640)
                manifest[name] = 'abuse.ch'
        except Exception as e:
            errors.append('%s: %s' % (name, e))
    ipslib.write_file(ipslib.SOURCE_MANIFEST, json.dumps(manifest, sort_keys=True), 0o644)
    return errors


def build_catalog(errors):
    # files of known origin only (downloaded by this script), never other rulesets in the directories
    manifest = ipslib.load_json(ipslib.SOURCE_MANIFEST, {}) or {}
    categories = []
    for filename in sorted(manifest):
        source = manifest[filename]
        cat = filename[:-6]
        if source not in SOURCES or not filename.endswith('.rules') or cat in EXCLUDED:
            continue
        path = ipslib.rule_file_path(filename)
        if path is None:
            continue
        counts = {'total': 0, 'enabled': 0}
        counts.update({sev: 0 for sev in ipslib.SEVERITIES})
        with open(path, encoding='utf-8', errors='replace') as fh:
            for line in fh:
                rule = ipslib.parse_rule(line)
                if rule is None:
                    continue
                counts['total'] += 1
                if rule['enabled']:
                    counts['enabled'] += 1
                    counts[rule['severity']] += 1
        if counts['total'] == 0:
            continue
        title, group = TITLES.get(cat, (None, None))
        if title is None:
            title = cat.replace('emerging-', '').replace('_', ' ').replace('-', ' ').capitalize()
            group = 'Threats'
        categories.append({
            'id': cat,
            'title': title,
            'group': group,
            'source': SOURCES[source]['title'],
            'licence': OPT_IN.get(cat, SOURCES[source]['licence']),
            'opt_in': cat in OPT_IN,
            'rules': counts,
        })
    version_file = os.path.join(ipslib.DB_DIR, 'et_version.txt')
    catalog = {
        'updated': int(time.time()),
        'version': open(version_file).read().strip() if os.path.isfile(version_file) else '',
        'errors': errors,
        'categories': categories,
    }
    os.makedirs(ipslib.DB_DIR, mode=0o755, exist_ok=True)
    os.chmod(ipslib.DB_DIR, 0o755)
    ipslib.write_file(ipslib.CATALOG_JSON, json.dumps(catalog), 0o644)
    return catalog


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--catalog-only', action='store_true')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    os.makedirs(ipslib.DB_DIR, mode=0o750, exist_ok=True)
    with open(os.path.join(ipslib.DB_DIR, '.update.lock'), 'w') as lck:
        fcntl.flock(lck, fcntl.LOCK_EX)
        errs = [] if args.catalog_only else download(args.force)
        result = build_catalog(errs)
    print(json.dumps({
        'status': 'ok' if not errs else 'error',
        'errors': errs,
        'version': result['version'],
        'categories': len(result['categories'])
    }))
