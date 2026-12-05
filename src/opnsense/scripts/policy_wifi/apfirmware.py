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

    WiFi controller: firmware of the managed OpenWrt access points.

    Only OpenWrt's own upgrade paths are used, nothing is built or kept by the firewall:
      1. owut (OpenWrt attended sysupgrade, OpenWrt 24.10 and newer) on the access point itself, when it is
         installed there and the access point reaches the attended sysupgrade (ASU) server: it requests an image
         for the exact device with the installed packages, verifies it and runs sysupgrade (settings kept).
      2. otherwise the firewall sends the same request to the public ASU API (target, profile, version, version
         code, file system, the installed packages) and downloads the result; or, when the access point only runs
         the packages of the official image, the official sysupgrade image of its target / profile from the
         OpenWrt download server. The SHA-256 of the image is checked, it is copied to the access point over SSH,
         checked again there, tested with "sysupgrade -T" and installed with "sysupgrade" (settings kept).
    Access points older than 24.10 (and snapshots) are not upgraded: "manual upgrade needed".

    Rolling upgrade: one access point at a time; the next one starts only when the previous one is back online
    with the new release and its SSIDs are up again (the controller pushes its configuration after the restart).
    The run stops at the first failure.

    This module holds the logic (version parsing, target selection, image selection, the rolling run); the SSH
    transport and the configuration push come from wifictl.py through an "ops" object, so the logic can be tested
    without access points.
"""

import fcntl
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'site-python'))
try:
    from product_helper import user_agent
    USER_AGENT = user_agent('wifi-controller')
except ImportError:
    USER_AGENT = 'Boundgate (wifi-controller)'

ASU_URL = 'https://sysupgrade.openwrt.org'
DOWNLOAD_URL = 'https://downloads.openwrt.org'
CLIENT = 'boundgate-wifi-controller'     # "client" of the ASU build request (owut sends "owut")
MIN_VERSION = (24, 10)          # first release with owut and the current sysupgrade checks

STATE_DIR = '/var/db/ospolicy_wifi'
STATE = STATE_DIR + '/firmware.json'
STATE_LOCK = STATE_DIR + '/firmware.json.lock'
JOB_LOCK = STATE_DIR + '/firmware.job.lock'
IMAGE_DIR = STATE_DIR + '/firmware'
REMOTE_IMAGE = '/tmp/boundgate-firmware.bin'
OWUT_LOG = '/tmp/boundgate-owut.log'
MAX_EVENTS = 200

VERSION_RE = re.compile(r'^(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?$', re.IGNORECASE)


# -- versions ----------------------------------------------------------------------------------------------------

def parse_version(version):
    """
    OpenWrt release number -> sortable key, None for snapshots and anything that is not a release
    :param version: e.g. "24.10.2", "25.12.0-rc3", "SNAPSHOT", "24.10-SNAPSHOT"
    :return: (major, minor, patch, final, rc) with final 1 for releases, 0 for release candidates
    """
    match = VERSION_RE.match(str(version or '').strip())
    if not match:
        return None
    rc = match.group(4)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)), 0 if rc else 1, int(rc or 0))


def branch_of(version):
    """ release series of a version: "24.10.2" -> "24.10" """
    key = parse_version(version)
    return '%d.%02d' % (key[0], key[1]) if key else None


def is_final(version):
    key = parse_version(version)
    return bool(key and key[3] == 1)


def newer(a, b):
    """ version a is newer than version b """
    ka, kb = parse_version(a), parse_version(b)
    return bool(ka and kb and ka > kb)


def branches(overview):
    """
    release series of the ASU overview with their newest final release (snapshots and disabled series left out)
    :return: {branch: latest}
    """
    result = {}
    for name, data in ((overview or {}).get('branches') or {}).items():
        if not isinstance(data, dict) or data.get('enabled') is False or not branch_of(name + '.0'):
            continue
        finals = [v for v in data.get('versions') or [] if is_final(v)]
        if finals:
            result[name] = max(finals, key=parse_version)
    return result


def target_version(current, overview, series='release'):
    """
    version an access point should run
    :param current: installed release
    :param overview: ASU overview.json
    :param series: "release" = newest release of the installed series (default), "newest" = newest release series
    :return: dict branch_latest, newest (newest final release of all series), target ('' = none)
    """
    latest = branches(overview)
    branch = branch_of(current)
    branch_latest = latest.get(branch, '')
    newest = max(latest.values(), key=parse_version) if latest else ''
    target = branch_latest
    if series == 'newest' and newest:
        target = newest
    if not target or not newer(target, current):
        target = ''
    return {'branch_latest': branch_latest, 'newest': newest, 'target': target}


def classify(facts, overview, series='release'):
    """
    firmware state of one access point
    :param facts: parse_fw_facts()
    :return: dict state (current | available | manual | unknown), current, available, newest, method, reason
    """
    current = facts.get('release', '')
    row = {'current': current, 'available': '', 'newest': '', 'state': 'unknown', 'reason': '',
           'owut': bool(facts.get('owut')), 'target': facts.get('target', ''), 'board': facts.get('board', '')}
    key = parse_version(current)
    if key is None:
        row.update({'state': 'manual', 'reason': 'snapshot' if 'SNAPSHOT' in current.upper() else 'unknown_release'})
        return row
    if key[:2] < MIN_VERSION:
        row.update({'state': 'manual', 'reason': 'too_old'})
        return row
    if not overview:
        return row
    versions = target_version(current, overview, series)
    row.update({'available': versions['target'], 'newest': versions['newest'],
                'state': 'available' if versions['target'] else 'current'})
    if versions['target'] and branch_of(versions['target']) != branch_of(current) and not row['owut']:
        # a new release series renames and replaces packages: only owut (which applies the package changes
        # of the ASU overview) moves an access point to another series; without it the newest release of
        # the installed series is used
        row['available'] = versions['branch_latest'] if newer(versions['branch_latest'], current) else ''
        row['state'] = 'available' if row['available'] else 'current'
    return row


# -- facts of an access point ------------------------------------------------------------------------------------

FW_FACTS_SCRIPT = r'''
echo @@board; ubus call system board
echo @@owut; command -v owut
echo @@pm; if command -v apk >/dev/null 2>&1; then echo apk; elif command -v opkg >/dev/null 2>&1; then echo opkg; fi
echo @@efi; [ -d /sys/firmware/efi ] && echo efi
echo @@tmp; df -k /tmp | awk 'NR==2 {print $4}'
echo @@end
'''

PACKAGES_SCRIPT = r'''
echo @@world; [ -f /etc/apk/world ] && cat /etc/apk/world
echo @@opkg; [ -f /usr/lib/opkg/status ] && sed -n 's/^Package: //p' /usr/lib/opkg/status
echo @@end
'''

INTERNET_SCRIPT = r'''
echo @@asu
if uclient-fetch -q -T 15 -O /dev/null %s/json/v1/overview.json >/dev/null 2>&1; then echo ok; else echo failed; fi
echo @@end
''' % ASU_URL


def sections(text):
    result = {}
    name = None
    for line in (text or '').splitlines():
        if line.startswith('@@'):
            name = line[2:].strip()
            result[name] = ''
        elif name is not None:
            result[name] += line + '\n'
    return result


def parse_fw_facts(text):
    """ output of FW_FACTS_SCRIPT -> release, revision, target, board, rootfs, owut, pm, efi, tmp_free (KiB) """
    s = sections(text)
    try:
        board = json.loads(s.get('board') or '{}')
    except ValueError:
        board = {}
    release = board.get('release') or {}
    try:
        tmp_free = int((s.get('tmp') or '0').strip() or 0)
    except ValueError:
        tmp_free = 0
    return {
        'release': release.get('version', ''), 'revision': release.get('revision', ''),
        'target': release.get('target', ''), 'board': board.get('board_name', ''),
        'model': board.get('model', ''), 'rootfs': board.get('rootfs_type', '') or 'squashfs',
        'owut': bool((s.get('owut') or '').strip()), 'pm': (s.get('pm') or '').strip(),
        'efi': (s.get('efi') or '').strip() == 'efi', 'tmp_free': tmp_free, 'complete': 'end' in s,
    }


def parse_packages(text):
    """
    installed top level packages of an access point, as owut sends them: apk's world file (the complete set of
    requested packages), or every installed package of opkg (a complete set, dependencies included)
    :return: sorted names, without version pins and without kernel / libc (part of every image)
    """
    s = sections(text)
    names = set()
    source = s.get('world') if (s.get('world') or '').strip() else s.get('opkg')
    for line in (source or '').split():
        name = re.split(r'[=<>~]', line.strip(), 1)[0]
        if name and name not in ('kernel', 'libc') and re.match(r'^[A-Za-z0-9][A-Za-z0-9_.+\-]*$', name):
            names.add(name)
    return sorted(names)


def sysupgrade_type(target, efi):
    """ image type sysupgrade expects (owut: fix_image_type): combined[-efi] on x86 / armsr / loongarch """
    if re.match(r'^(armsr|loongarch|x86)/', target or ''):
        return 'combined-efi' if efi else 'combined'
    return 'sysupgrade'


def resolve_profile(board, profiles):
    """
    profile of the download server's profiles.json for a board name (owut: collect_platform): the board name
    with "," as "_", a profile listing it among its supported devices, or "generic"
    :return: profile name or None
    """
    available = (profiles or {}).get('profiles') or {}
    platform = (board or '').replace(',', '_')
    if platform in available:
        return platform
    for name, data in available.items():
        for alias in (data or {}).get('supported_devices') or []:
            if alias.replace(',', '_') == platform:
                return name
    return 'generic' if 'generic' in available else None


def select_image(images, rootfs, sutype):
    """ sysupgrade image of a build (ASU response or profiles.json): same file system, the device's image type """
    candidates = [i for i in images or [] if i.get('filesystem') == rootfs and 'factory' not in (i.get('type') or '')
                  and i.get('filesystem') != 'initramfs']
    for image in candidates:
        if image.get('type') == sutype:
            return image
    types = {i.get('type') for i in candidates}
    if sutype == 'sysupgrade' and len(types) == 1:
        return candidates[0]
    return None


def official_covers(packages, profiles, profile):
    """
    packages of the access point that the official image of the profile does not contain
    :return: list of missing package names ([] = the official image is enough)
    """
    data = ((profiles or {}).get('profiles') or {}).get(profile) or {}
    included = set()
    removed = set()
    for name in list((profiles or {}).get('default_packages') or []) + list(data.get('device_packages') or []):
        if name.startswith('-'):
            removed.add(name[1:])
        else:
            included.add(name)
    included -= removed
    # packages pulled in by those of the image (not listed separately in profiles.json): world files only list
    # requested packages, these are the ones every image has
    included |= {'base-files', 'libc', 'kernel', 'busybox', 'procd', 'ubus', 'ubusd', 'uci', 'netifd', 'opkg', 'apk'}
    return sorted(p for p in packages if p not in included)


def build_request(facts, profile, version, version_code, packages):
    """ ASU build request, the parameters owut sends (owut: blob()) """
    return {
        'client': CLIENT, 'target': facts['target'], 'profile': profile, 'version': version,
        'version_code': version_code or '', 'filesystem': facts.get('rootfs') or 'squashfs',
        'diff_packages': True, 'packages': packages,
    }


# -- HTTP (public ASU API and download server) -------------------------------------------------------------------

def http(url, data=None, timeout=60):
    """ :return: (status, body bytes); errors as status 0 with the reason """
    headers = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(url, data=body, headers=headers, method='POST' if data is not None else 'GET')
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return 0, str(getattr(exc, 'reason', exc)).encode()


def http_json(url, data=None, timeout=60):
    status, body = http(url, data, timeout)
    try:
        return status, json.loads(body.decode() or '{}')
    except ValueError:
        return status, {'detail': body.decode(errors='replace')[:300]}


def fetch_overview():
    status, data = http_json(ASU_URL + '/json/v1/overview.json', timeout=30)
    if status != 200 or not isinstance(data, dict) or 'branches' not in data:
        raise RuntimeError('the OpenWrt upgrade server did not answer (%s)' % (status or data.get('detail', '')))
    return data


def release_dir(overview, version):
    path = (((overview or {}).get('branches') or {}).get(branch_of(version)) or {}).get('path') or 'releases/{version}'
    return path.replace('{version}', version)


def fetch_profiles(overview, version, target):
    upstream = (overview or {}).get('upstream_url') or DOWNLOAD_URL
    url = '%s/%s/targets/%s/profiles.json' % (upstream.rstrip('/'), release_dir(overview, version), target)
    status, data = http_json(url, timeout=60)
    if status != 200 or not isinstance(data, dict) or 'profiles' not in data:
        raise RuntimeError('no profiles for %s %s on the download server (%s)' % (target, version, status))
    data['_base'] = url.rsplit('/', 1)[0]
    return data


def download(url, path, sha256, timeout=600):
    """ download to path and check the SHA-256; :return: size """
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    digest = hashlib.sha256()
    size = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, open(path, 'wb') as f:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
                f.write(chunk)
                size += len(chunk)
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError('download of %s failed: %s' % (url.rsplit('/', 1)[-1], getattr(exc, 'reason', exc)))
    if not sha256 or digest.hexdigest() != sha256.lower():
        os.unlink(path)
        raise RuntimeError('the image does not match its SHA-256 checksum')
    return size


def asu_build(request, progress=None, timeout=1800, poll=5):
    """
    request an image from the ASU server and wait for it
    :return: (image dict, store url of the build directory)
    """
    status, data = http_json(ASU_URL + '/api/v1/build', request, timeout=60)
    deadline = time.time() + timeout
    while status == 202:
        if progress:
            progress(data.get('detail') or 'queued')
        if time.time() > deadline:
            raise RuntimeError('the image was not built in time')
        time.sleep(poll)
        status, data = http_json('%s/api/v1/build/%s' % (ASU_URL, data.get('request_hash', '')), timeout=60)
    if status != 200:
        raise RuntimeError('the upgrade server could not build an image: %s' % (data.get('detail') or status))
    return data, '%s/store/%s' % (ASU_URL, data.get('bin_dir', ''))


# -- state file ----------------------------------------------------------------------------------------------------

def load_state():
    try:
        with open(STATE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_state(change):
    """ read, change and write the state file under a lock (check, jobs and the GUI share it) """
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    with open(STATE_LOCK, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = load_state()
        change(state)
        tmp = STATE + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(state, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, STATE)
        return state


# -- the run ---------------------------------------------------------------------------------------------------------

class UpgradeError(Exception):
    """ an upgrade step failed; kept_old: the access point still runs its previous firmware """

    def __init__(self, message, kept_old=True):
        super().__init__(message)
        self.kept_old = kept_old


class Runner:
    """
    upgrades access points one after the other
    ops: object with
        facts(ap) -> parse_fw_facts() dict or None (not reachable)
        run(ap, script, timeout) -> (rc, stdout, stderr)
        upload(ap, path, remote) -> (rc, stderr)
        push(ap) -> {'status': 'ok'|'failed', 'message'}
        ssids_up(ap) -> (bool, detail)
        event(ap, event, message)       log + state
        progress(ap, phase, message)    state only
        now() / sleep(seconds)
    """

    def __init__(self, ops, overview=None, series='release', down_timeout=1800, back_timeout=900, poll=10,
                 deadline=None):
        self.ops = ops
        self.overview = overview
        self.series = series
        self.down_timeout = down_timeout
        self.back_timeout = back_timeout
        self.poll = poll
        self.deadline = deadline

    # .. one access point ..........................................................................................

    def plan(self, ap):
        """ :return: (facts, target) of an access point; raises UpgradeError when it can not be upgraded """
        facts = self.ops.facts(ap)
        if not facts or not facts.get('complete'):
            raise UpgradeError('the access point is not reachable')
        row = classify(facts, self.overview, self.series)
        if row['state'] == 'manual':
            raise UpgradeError('manual upgrade needed (OpenWrt %s)' % (facts.get('release') or 'unknown'))
        if row['state'] != 'available':
            return facts, ''
        return facts, row['available']

    def start_owut(self, ap, target):
        """ owut on the access point: build, download, verify, sysupgrade (settings kept) in the background """
        script = r'''
rm -f %(log)s
( owut upgrade -V %(v)s > %(log)s 2>&1; echo "@@exit $?" >> %(log)s ) </dev/null >/dev/null 2>&1 &
echo @@started
''' % {'log': OWUT_LOG, 'v': target}
        rc, out, err = self.ops.run(ap, script, 30)
        if '@@started' not in out:
            raise UpgradeError('owut could not be started: %s' % (err or rc))

    def owut_ended(self, ap):
        """
        owut ends only when it did not start sysupgrade (sysupgrade replaces every process)
        :return: None while it runs, else the reason from its output
        """
        rc, out, err = self.ops.run(ap, 'cat %s 2>/dev/null; echo; echo @@end\n' % OWUT_LOG, 20)
        if rc != 0 or '@@end' not in out:
            return None
        match = re.search(r'@@exit (\d+)', out)
        if not match:
            return None
        lines = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith('@@')]
        errors = [l for l in lines if re.search(r'error|fail|cannot|could not|unsupported|no changes', l, re.I)]
        return 'owut stopped: %s' % ((errors or lines or ['exit code ' + match.group(1)])[-1][:300])

    def image_by_firewall(self, ap, facts, target):
        """ the firewall gets the image (ASU build with the installed packages, else the official image) """
        profiles = fetch_profiles(self.overview, target, facts['target'])
        profile = resolve_profile(facts['board'], profiles)
        if not profile:
            raise UpgradeError('OpenWrt %s has no image for this device (%s)' % (target, facts['board']))
        sutype = sysupgrade_type(facts['target'], facts.get('efi'))
        rc, out, err = self.ops.run(ap, PACKAGES_SCRIPT, 30)
        packages = parse_packages(out)
        if rc != 0 or not packages:
            raise UpgradeError('the installed packages could not be read: %s' % (err or rc))
        request = build_request(facts, profile, target, profiles.get('version_code', ''), packages)
        image = None
        try:
            self.ops.progress(ap, 'building', 'image requested from the OpenWrt upgrade server')
            build, store = asu_build(request, progress=lambda d: self.ops.progress(ap, 'building', d))
            found = select_image(build.get('images'), facts.get('rootfs') or 'squashfs', sutype)
            if found:
                image = {'url': '%s/%s' % (store, found['name']), 'sha256': found.get('sha256', ''),
                         'name': found['name'], 'source': 'asu'}
        except RuntimeError as exc:
            missing = official_covers(packages, profiles, profile)
            if missing:
                raise UpgradeError('%s; the official image lacks installed packages (%s)' % (exc, ', '.join(missing[:8])))
            self.ops.progress(ap, 'building', '%s; using the official image' % exc)
        if image is None:
            found = select_image(((profiles.get('profiles') or {}).get(profile) or {}).get('images'),
                                 facts.get('rootfs') or 'squashfs', sutype)
            if not found:
                raise UpgradeError('no sysupgrade image of OpenWrt %s for profile %s' % (target, profile))
            image = {'url': '%s/%s' % (profiles['_base'], found['name']), 'sha256': found.get('sha256', ''),
                     'name': found['name'], 'source': 'official'}
        return image

    def flash_from_firewall(self, ap, facts, image):
        os.makedirs(IMAGE_DIR, mode=0o700, exist_ok=True)
        path = '%s/%s.bin' % (IMAGE_DIR, ap['uuid'])
        try:
            self.ops.progress(ap, 'downloading', image['name'])
            size = download(image['url'], path, image['sha256'])
            if facts.get('tmp_free') and size // 1024 + 4096 > facts['tmp_free']:
                raise UpgradeError('not enough free memory on the access point for the image (%d KiB)' % (size // 1024))
            self.ops.progress(ap, 'uploading', image['name'])
            rc, err = self.ops.upload(ap, path, REMOTE_IMAGE)
            if rc != 0:
                raise UpgradeError('the image could not be copied to the access point: %s' % (err or rc))
        except RuntimeError as exc:
            raise UpgradeError(str(exc))
        finally:
            if os.path.exists(path):
                os.unlink(path)
        script = r'''
f=%(img)s
if [ "$(sha256sum $f | cut -d' ' -f1)" != "%(sha)s" ]; then rm -f $f; echo "@@error checksum mismatch on the access point"; exit 0; fi
if ! sysupgrade -T $f >/tmp/boundgate-sysupgrade-test.log 2>&1; then rm -f $f; echo "@@error $(tail -n 3 /tmp/boundgate-sysupgrade-test.log | tr '\n' ' ')"; exit 0; fi
( sleep 2; sysupgrade $f ) </dev/null >/dev/null 2>&1 &
echo @@started
''' % {'img': REMOTE_IMAGE, 'sha': image['sha256'].lower()}
        rc, out, err = self.ops.run(ap, script, 120)
        match = re.search(r'@@error (.*)', out)
        if match:
            raise UpgradeError('the access point refused the image: %s' % match.group(1).strip())
        if '@@started' not in out:
            raise UpgradeError('sysupgrade could not be started: %s' % (err or rc))

    def wait_down(self, ap, owut):
        """ until the access point restarts (unreachable); owut builds first, which may take several minutes """
        end = self.ops.now() + self.down_timeout
        ended_at = None
        while self.ops.now() < end:
            self.ops.sleep(self.poll)
            if owut:
                ended = self.owut_ended(ap)
                # a short grace period: sysupgrade may still be about to take the access point down
                if ended and ended_at is None:
                    ended_at = self.ops.now()
                if ended and self.ops.now() - ended_at >= 3 * self.poll:
                    raise UpgradeError(ended)
            rc, out, err = self.ops.run(ap, 'echo @@up\n', 15)
            if '@@up' not in out:
                return
        raise UpgradeError('the access point did not restart for the upgrade')

    def wait_back(self, ap):
        end = self.ops.now() + self.back_timeout
        while self.ops.now() < end:
            self.ops.sleep(self.poll)
            facts = self.ops.facts(ap)
            if facts and facts.get('complete'):
                return facts
        raise UpgradeError('the access point did not come back within %d minutes' % (self.back_timeout // 60),
                           kept_old=False)

    def upgrade(self, ap):
        """
        upgrade one access point and bring it back into service
        :return: dict status ok | current, from, to, method
        """
        facts, target = self.plan(ap)
        if not target:
            return {'status': 'current', 'from': facts.get('release', ''), 'to': facts.get('release', '')}
        before = facts['release']
        method = 'firewall'
        if facts.get('owut') and branch_of(target):
            rc, out, err = self.ops.run(ap, INTERNET_SCRIPT, 40)
            if 'ok' in sections(out).get('asu', ''):
                method = 'owut'
        if method == 'firewall' and branch_of(target) != branch_of(before):
            raise UpgradeError('OpenWrt %s is a new release series: it needs owut on the access point and access '
                               'to the upgrade server' % target)
        self.ops.event(ap, 'upgrading', 'OpenWrt %s to %s (%s)' % (before, target, 'owut' if method == 'owut' else
                                                                    'image from the firewall'))
        if method == 'owut':
            self.ops.progress(ap, 'building', 'owut on the access point gets, verifies and installs the image')
            self.start_owut(ap, target)
        else:
            image = self.image_by_firewall(ap, facts, target)
            self.flash_from_firewall(ap, facts, image)
            method = 'asu' if image['source'] == 'asu' else 'official'
            self.ops.progress(ap, 'flashing', 'sysupgrade %s' % image['name'])
        self.wait_down(ap, method == 'owut')
        self.ops.event(ap, 'rebooting', 'OpenWrt %s is being installed, the access point restarts' % target)
        self.ops.progress(ap, 'rebooting', '')
        after = self.wait_back(ap)
        if after.get('release') != target:
            raise UpgradeError('the access point came back with OpenWrt %s instead of %s' % (after.get('release'), target),
                               kept_old=after.get('release') == before)
        self.ops.progress(ap, 'configuring', 'pushing the configuration')
        pushed = self.ops.push(ap)
        if pushed.get('status') != 'ok':
            raise UpgradeError('upgraded to OpenWrt %s, but the configuration push failed: %s'
                               % (target, pushed.get('message', '')), kept_old=False)
        ok, detail = self.ssids_wait(ap)
        if not ok:
            raise UpgradeError('upgraded to OpenWrt %s, but the SSIDs did not come up: %s' % (target, detail),
                               kept_old=False)
        self.ops.event(ap, 'online', 'back online with OpenWrt %s, SSIDs up' % target)
        return {'status': 'ok', 'from': before, 'to': target, 'method': method}

    def ssids_wait(self, ap, attempts=9):
        detail = ''
        for _ in range(attempts):
            ok, detail = self.ops.ssids_up(ap)
            if ok:
                return True, detail
            self.ops.sleep(self.poll)
        return False, detail

    # .. rolling ..................................................................................................

    def run(self, aps):
        """
        rolling upgrade: one access point at a time, stop at the first failure (or at the end of the maintenance
        window before starting the next one)
        :return: list of results {uuid, name, status ok | current | failed | skipped, message}
        """
        results = []
        stopped = False
        for ap in aps:
            if stopped:
                results.append({'uuid': ap['uuid'], 'name': ap['name'], 'status': 'skipped',
                                'message': 'not started: an earlier access point failed'})
                continue
            if self.deadline is not None and self.ops.now() > self.deadline:
                results.append({'uuid': ap['uuid'], 'name': ap['name'], 'status': 'skipped',
                                'message': 'not started: the maintenance window has ended'})
                continue
            try:
                result = self.upgrade(ap)
                result.update({'uuid': ap['uuid'], 'name': ap['name'], 'message': ''})
            except UpgradeError as exc:
                message = str(exc)
                if exc.kept_old:
                    message += ' (the access point kept its firmware)'
                self.ops.event(ap, 'failed', message)
                result = {'uuid': ap['uuid'], 'name': ap['name'], 'status': 'failed', 'message': message,
                          'kept_old': exc.kept_old}
                stopped = True
            results.append(result)
        return results
