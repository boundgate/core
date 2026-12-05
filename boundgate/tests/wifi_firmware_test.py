"""
Offline checks of the access point firmware upgrades of the WiFi controller (scripts/policy_wifi/apfirmware.py and
the firmware helpers of wifictl.py): OpenWrt version parsing, the release an access point should get, owut / firewall
path, image and profile selection, the package list of the ASU request and the rolling run (one access point at a
time, wait until it is back with its SSIDs, stop at the first failure, maintenance window).
run: python3 boundgate/tests/wifi_firmware_test.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for _src in (os.path.join(HERE, '..', '..', 'src'), os.path.join(HERE, '..', '..', 'core', 'src')):
    if os.path.isdir(_src):
        sys.path.insert(0, os.path.join(_src, 'opnsense', 'scripts', 'policy_wifi'))
        break
import apfirmware as fw  # noqa: E402
import wifictl  # noqa: E402

# -- versions ---------------------------------------------------------------------------------------------------
assert fw.parse_version('24.10.2') == (24, 10, 2, 1, 0)
assert fw.parse_version('25.12.0-rc3') == (25, 12, 0, 0, 3)
assert fw.parse_version('SNAPSHOT') is None and fw.parse_version('24.10-SNAPSHOT') is None and fw.parse_version('') is None
assert fw.parse_version('25.12.0') > fw.parse_version('25.12.0-rc5') > fw.parse_version('25.12.0-rc1')
assert fw.parse_version('24.10.10') > fw.parse_version('24.10.9')
assert fw.branch_of('24.10.2') == '24.10' and fw.branch_of('25.12.0-rc1') == '25.12' and fw.branch_of('SNAPSHOT') is None
assert fw.newer('25.12.6', '25.12.5') and not fw.newer('25.12.5', '25.12.5') and not fw.newer('SNAPSHOT', '25.12.5')

OVERVIEW = {'branches': {
    'SNAPSHOT': {'enabled': True, 'versions': ['SNAPSHOT'], 'path': 'snapshots'},
    '25.12': {'enabled': True, 'versions': ['25.12.6', '25.12.5', '25.12.0-rc5', '25.12.0'], 'path': 'releases/{version}'},
    '24.10': {'enabled': True, 'versions': ['24.10.8', '24.10.7', '24.10.0-rc7'], 'path': 'releases/{version}'},
    '23.05': {'enabled': True, 'versions': ['23.05.6'], 'path': 'releases/{version}'},
    '22.03': {'enabled': False, 'versions': ['22.03.7']},
}}
assert fw.branches(OVERVIEW) == {'25.12': '25.12.6', '24.10': '24.10.8', '23.05': '23.05.6'}
assert fw.target_version('25.12.5', OVERVIEW)['target'] == '25.12.6'
assert fw.target_version('25.12.6', OVERVIEW)['target'] == ''
assert fw.target_version('24.10.7', OVERVIEW)['target'] == '24.10.8'
assert fw.target_version('24.10.8', OVERVIEW) == {'branch_latest': '24.10.8', 'newest': '25.12.6', 'target': ''}
assert fw.target_version('24.10.8', OVERVIEW, 'newest')['target'] == '25.12.6'
assert fw.target_version('25.12.0-rc5', OVERVIEW)['target'] == '25.12.6'


def facts(release, owut=False, **extra):
    row = {'release': release, 'owut': owut, 'target': 'ath79/generic', 'board': 'ubnt,unifiac-lite', 'complete': True,
           'rootfs': 'squashfs', 'pm': 'apk', 'efi': False, 'tmp_free': 60000, 'model': 'test'}
    row.update(extra)
    return row


# -- state per access point ---------------------------------------------------------------------------------------
assert fw.classify(facts('25.12.5'), OVERVIEW)['state'] == 'available'
assert fw.classify(facts('25.12.5'), OVERVIEW)['available'] == '25.12.6'
assert fw.classify(facts('25.12.6'), OVERVIEW)['state'] == 'current'
row = fw.classify(facts('23.05.5'), OVERVIEW)
assert (row['state'], row['reason']) == ('manual', 'too_old'), row
row = fw.classify(facts('SNAPSHOT'), OVERVIEW)
assert (row['state'], row['reason']) == ('manual', 'snapshot'), row
assert fw.classify(facts('25.12.5'), None)['state'] == 'unknown'        # upgrade server not reachable
# a new series only with owut: without it the newest release of the installed series
row = fw.classify(facts('24.10.7'), OVERVIEW, 'newest')
assert (row['state'], row['available']) == ('available', '24.10.8'), row
row = fw.classify(facts('24.10.8'), OVERVIEW, 'newest')
assert (row['state'], row['available']) == ('current', ''), row
row = fw.classify(facts('24.10.8', owut=True), OVERVIEW, 'newest')
assert (row['state'], row['available']) == ('available', '25.12.6'), row

# -- facts, packages, profiles, images ----------------------------------------------------------------------------
text = '''@@board
{"board_name": "qemu-standard-pc", "model": "QEMU", "rootfs_type": "squashfs",
 "release": {"version": "25.12.5", "revision": "r1-abc", "target": "x86/64"}}
@@owut
/usr/bin/owut
@@pm
apk
@@efi
@@tmp
118000
@@end
'''
f = fw.parse_fw_facts(text)
assert (f['release'], f['target'], f['board'], f['owut'], f['pm'], f['efi'], f['tmp_free'], f['complete']) == \
    ('25.12.5', 'x86/64', 'qemu-standard-pc', True, 'apk', False, 118000, True), f
assert fw.parse_fw_facts('@@board\n{}\n')['complete'] is False

world = '@@world\napk-mbedtls base-files=1718~981c978eff kernel=6.12.112~b412-r1 libc=1.2.5-r5 wpad-openssl kmod-mac80211-hwsim\n@@opkg\n@@end\n'
assert fw.parse_packages(world) == ['apk-mbedtls', 'base-files', 'kmod-mac80211-hwsim', 'wpad-openssl']
opkg = '@@world\n@@opkg\nbusybox\nkernel\nlibc\nluci\nwpad-basic-mbedtls\n@@end\n'
assert fw.parse_packages(opkg) == ['busybox', 'luci', 'wpad-basic-mbedtls']

assert fw.sysupgrade_type('x86/64', False) == 'combined' and fw.sysupgrade_type('x86/64', True) == 'combined-efi'
assert fw.sysupgrade_type('ath79/generic', False) == 'sysupgrade'

PROFILES = {'version_code': 'r33311-981c978eff', 'default_packages': ['base-files', 'dropbear', 'wpad-basic-mbedtls', 'firewall4'],
            'profiles': {
                'ubnt_unifiac-lite': {'supported_devices': ['ubnt,unifiac-lite'], 'device_packages': ['kmod-ath10k-ct', '-wpad-basic-mbedtls', 'wpad-mbedtls'],
                                      'images': [{'type': 'sysupgrade', 'filesystem': 'squashfs', 'name': 'ac-lite-sysupgrade.bin', 'sha256': 'aa'},
                                                 {'type': 'factory', 'filesystem': 'squashfs', 'name': 'ac-lite-factory.bin', 'sha256': 'bb'}]},
                'rpi': {'supported_devices': ['raspberrypi,model-b-plus', 'raspberrypi,model-b']},
                'generic': {'images': [{'type': 'combined', 'filesystem': 'squashfs', 'name': 'generic-squashfs-combined.img.gz', 'sha256': 'cc'},
                                       {'type': 'combined-efi', 'filesystem': 'squashfs', 'name': 'generic-squashfs-combined-efi.img.gz', 'sha256': 'dd'},
                                       {'type': 'combined', 'filesystem': 'ext4', 'name': 'generic-ext4-combined.img.gz', 'sha256': 'ee'}]}}}
assert fw.resolve_profile('ubnt,unifiac-lite', PROFILES) == 'ubnt_unifiac-lite'
assert fw.resolve_profile('raspberrypi,model-b', PROFILES) == 'rpi'
assert fw.resolve_profile('qemu-standard-pc-i440fx', PROFILES) == 'generic'
assert fw.resolve_profile('foo,bar', {'profiles': {'x': {}}}) is None
gen = PROFILES['profiles']['generic']['images']
assert fw.select_image(gen, 'squashfs', 'combined')['name'] == 'generic-squashfs-combined.img.gz'
assert fw.select_image(gen, 'squashfs', 'combined-efi')['name'] == 'generic-squashfs-combined-efi.img.gz'
assert fw.select_image(gen, 'ext4', 'combined')['sha256'] == 'ee'
assert fw.select_image(PROFILES['profiles']['ubnt_unifiac-lite']['images'], 'squashfs', 'sysupgrade')['sha256'] == 'aa'
assert fw.select_image(gen, 'ubifs', 'sysupgrade') is None
# official image: enough only when every installed package is part of it
assert fw.official_covers(['base-files', 'dropbear', 'kmod-ath10k-ct', 'wpad-mbedtls'], PROFILES, 'ubnt_unifiac-lite') == []
assert fw.official_covers(['wpad-basic-mbedtls', 'tcpdump'], PROFILES, 'ubnt_unifiac-lite') == ['tcpdump', 'wpad-basic-mbedtls']
req = fw.build_request(facts('25.12.5'), 'ubnt_unifiac-lite', '25.12.6', 'r1-x', ['a', 'b'])
assert req == {'client': fw.CLIENT, 'target': 'ath79/generic', 'profile': 'ubnt_unifiac-lite', 'version': '25.12.6',
               'version_code': 'r1-x', 'filesystem': 'squashfs', 'diff_packages': True, 'packages': ['a', 'b']}, req

# -- SSIDs up after the restart (wifictl.ssids_state) -------------------------------------------------------------
uci = "@@uci\nwireless.radio0=wifi-device\nwireless.osp_a_radio0=wifi-iface\nwireless.osp_a_radio1=wifi-iface\n" \
      "wireless.osp_b_radio1=wifi-iface\nwireless.osp_b_radio1.disabled='1'\nwireless.default_radio0=wifi-iface\n"
up = '@@status\n{"radio0": {"up": true, "interfaces": [{"section": "osp_a_radio0", "ifname": "phy0-ap0"}]},' \
     ' "radio1": {"up": true, "interfaces": [{"section": "osp_a_radio1", "ifname": "phy1-ap0"}]}}\n@@end\n'
assert wifictl.ssids_state(uci + up) == (True, '2 SSID interfaces up')
down = up.replace('"radio1": {"up": true', '"radio1": {"up": false')
ok, detail = wifictl.ssids_state(uci + down)
assert not ok and 'osp_a_radio1' in detail, detail
assert wifictl.ssids_state(uci + '@@status\n{}\n') == (False, 'not reachable')


# -- the rolling run with simulated access points -----------------------------------------------------------------
class FakeAp:
    def __init__(self, name, release, owut=False, internet=False, fail=None, comes_back=True):
        self.ap = {'uuid': 'uuid-' + name, 'name': name,
                   'address': '192.0.2.1', 'hostkey': 'ssh-ed25519 AAAA'}
        self.release = release
        self.owut = owut
        self.internet = internet
        self.fail = fail                  # 'owut' | 'refuse' | 'push' | 'ssids' | 'old' (comes back with the old release)
        self.comes_back = comes_back
        self.state = 'up'                 # up | flashing | down
        self.target = None
        self.downtime = 0


class FakeOps:
    def __init__(self, aps):
        self.aps = {a.ap['uuid']: a for a in aps}
        self.time = 1000.0
        self.events = []
        self.uploads = []
        self.pushed = []
        self.order = []

    def _ap(self, ap):
        return self.aps[ap['uuid']]

    def _tick(self, a):
        if a.state == 'flashing':
            a.state = 'down'
            a.downtime = self.time
        elif a.state == 'down' and a.comes_back and self.time - a.downtime >= 60:
            a.state = 'up'
            if a.fail != 'old':
                a.release = a.target

    def facts(self, ap):
        a = self._ap(ap)
        self._tick(a)
        if a.state != 'up':
            return None
        return facts(a.release, owut=a.owut, target='x86/64', board='qemu', pm='apk')

    def run(self, ap, script, timeout):
        a = self._ap(ap)
        if 'echo @@up' in script:
            self._tick(a)
            return (0, '@@up\n', '') if a.state == 'up' else (255, '', 'timeout')
        if a.state != 'up':
            return 255, '', 'timeout'
        if '@@asu' in script:
            return 0, '@@asu\n%s\n@@end\n' % ('ok' if a.internet else 'failed'), ''
        if 'owut upgrade' in script:
            a.target = script.split('-V ')[1].split()[0]
            self.order.append(('owut', a.ap['name'], a.target))
            if a.fail != 'owut':
                a.state = 'flashing'
            return 0, '@@started\n', ''
        if fw.OWUT_LOG in script:
            return 0, ('ERROR: build failed\n@@exit 1\n' if a.fail == 'owut' else '') + '\n@@end\n', ''
        if '@@world' in script:
            return 0, '@@world\nbase-files wpad-openssl kmod-mac80211-hwsim\n@@opkg\n@@end\n', ''
        if 'sysupgrade -T' in script:
            if a.fail == 'refuse':
                return 0, '@@error Image check failed\n', ''
            a.state = 'flashing'
            self.order.append(('sysupgrade', a.ap['name'], a.target))
            return 0, '@@started\n', ''
        return 0, '', ''

    def upload(self, ap, path, remote):
        self.uploads.append((ap['name'], os.path.getsize(path)))
        return 0, ''

    def push(self, ap):
        self.pushed.append(ap['name'])
        return {'status': 'failed', 'message': 'x'} if self._ap(ap).fail == 'push' else {'status': 'ok'}

    def ssids_up(self, ap):
        return (False, '1 of 2 SSID interfaces not up') if self._ap(ap).fail == 'ssids' else (True, '2 SSID interfaces up')

    def event(self, ap, event, message):
        self.events.append((ap['name'], event, message))

    def progress(self, ap, phase, message):
        pass

    def now(self):
        return self.time

    def sleep(self, seconds):
        self.time += seconds


# network of the firewall path, simulated: profiles.json, ASU build, download (sha256 of the bytes written)
import hashlib  # noqa: E402
import tempfile  # noqa: E402
IMAGE = b'image-bytes'
SHA = hashlib.sha256(IMAGE).hexdigest()
asu_calls = []


def fake_profiles(overview, version, target):
    return {'_base': 'https://dl/releases/%s/targets/%s' % (version, target), 'version_code': 'r9-x', 'default_packages': ['base-files'],
            'profiles': {'generic': {'images': [{'type': 'combined', 'filesystem': 'squashfs', 'name': 'official.img.gz', 'sha256': SHA}]}}}


def fake_asu(request, progress=None, **kw):
    asu_calls.append(request)
    if request.get('version') == 'broken':
        raise RuntimeError('the upgrade server could not build an image: Error: no')
    return {'images': [{'type': 'combined', 'filesystem': 'squashfs', 'name': 'asu.img.gz', 'sha256': SHA}]}, 'https://asu/store/abc'


def fake_download(url, path, sha256, timeout=600):
    with open(path, 'wb') as f:
        f.write(IMAGE)
    assert sha256 == SHA
    return len(IMAGE)


fw.fetch_profiles = fake_profiles
fw.asu_build = fake_asu
fw.download = fake_download
fw.IMAGE_DIR = tempfile.mkdtemp()

# the firewall path (fake): the access point installs the version the ASU request asked for sets the target from the version it asked for
_orig_run = FakeOps.run


def run_with_target(self, ap, script, timeout):
    a = self._ap(ap)
    if 'sysupgrade -T' in script and a.target is None:
        a.target = asu_calls[-1]['version'] if asu_calls else None
    return _orig_run(self, ap, script, timeout)


FakeOps.run = run_with_target

# 1. three access points, rolling: one at a time, each back online (configuration pushed, SSIDs checked) before the
#    next; owut with internet on the access point, the firewall path (ASU build) otherwise; current ones untouched
a1 = FakeAp('ap1', '25.12.5', owut=True, internet=True)
a2 = FakeAp('ap2', '25.12.5', owut=True, internet=False)
a3 = FakeAp('ap3', '25.12.6')
ops = FakeOps([a1, a2, a3])
res = fw.Runner(ops, overview=OVERVIEW, poll=10).run([a1.ap, a2.ap, a3.ap])
assert [r['status'] for r in res] == ['ok', 'ok', 'current'], res
assert [r.get('method') for r in res[:2]] == ['owut', 'asu'], res
assert ops.order == [('owut', 'ap1', '25.12.6'), ('sysupgrade', 'ap2', '25.12.6')], ops.order
assert a1.release == a2.release == '25.12.6' and a3.release == '25.12.6'
assert ops.pushed == ['ap1', 'ap2'] and ops.uploads == [('ap2', len(IMAGE))]
assert asu_calls[-1]['packages'] == ['base-files', 'kmod-mac80211-hwsim', 'wpad-openssl'] and asu_calls[-1]['profile'] == 'generic'
evs = [(n, e) for n, e, m in ops.events]
assert evs == [('ap1', 'upgrading'), ('ap1', 'rebooting'), ('ap1', 'online'), ('ap2', 'upgrading'), ('ap2', 'rebooting'), ('ap2', 'online')], evs
# ap2 started only after ap1 was back online
assert evs.index(('ap2', 'upgrading')) > evs.index(('ap1', 'online'))



# 2. a failure stops the run: the next access points are not started; the failed one kept its firmware
b1 = FakeAp('b1', '25.12.5', fail='refuse')
b2 = FakeAp('b2', '25.12.5')
ops = FakeOps([b1, b2])
res = fw.Runner(ops, overview=OVERVIEW).run([b1.ap, b2.ap])
assert [r['status'] for r in res] == ['failed', 'skipped'], res
assert res[0]['kept_old'] is True and 'kept its firmware' in res[0]['message'] and 'refused the image' in res[0]['message'], res
assert b2.release == '25.12.5' and ops.events[-1][1] == 'failed'

# 3. owut stops (build error): reported from its log, the access point kept its firmware, run stopped
c1 = FakeAp('c1', '25.12.5', owut=True, internet=True, fail='owut')
c2 = FakeAp('c2', '25.12.5')
ops = FakeOps([c1, c2])
res = fw.Runner(ops, overview=OVERVIEW).run([c1.ap, c2.ap])
assert res[0]['status'] == 'failed' and 'owut stopped: ERROR: build failed' in res[0]['message'], res
assert res[1]['status'] == 'skipped'

# 4. an access point that does not come back: failed, not "kept old"
d1 = FakeAp('d1', '25.12.5', comes_back=False)
ops = FakeOps([d1])
res = fw.Runner(ops, overview=OVERVIEW, back_timeout=600).run([d1.ap])
assert res[0]['status'] == 'failed' and 'did not come back within 10 minutes' in res[0]['message'] and res[0]['kept_old'] is False, res

# 5. back with the old release (sysupgrade refused the image at boot): failed, kept its firmware
e1 = FakeAp('e1', '25.12.5', fail='old')
ops = FakeOps([e1])
res = fw.Runner(ops, overview=OVERVIEW).run([e1.ap])
assert res[0]['status'] == 'failed' and res[0]['kept_old'] is True and 'instead of 25.12.6' in res[0]['message'], res

# 6. back with the new release but the SSIDs do not come up: failed (and the run stops)
f1 = FakeAp('f1', '25.12.5', fail='ssids')
f2 = FakeAp('f2', '25.12.5')
ops = FakeOps([f1, f2])
res = fw.Runner(ops, overview=OVERVIEW).run([f1.ap, f2.ap])
assert [r['status'] for r in res] == ['failed', 'skipped'] and 'SSIDs did not come up' in res[0]['message'], res
assert f1.release == '25.12.6'

# 7. maintenance window: no access point is started after its end
g1 = FakeAp('g1', '25.12.5')
g2 = FakeAp('g2', '25.12.5')
ops = FakeOps([g1, g2])
res = fw.Runner(ops, overview=OVERVIEW, deadline=ops.time + 30).run([g1.ap, g2.ap])
assert [r['status'] for r in res] == ['ok', 'skipped'] and 'maintenance window' in res[1]['message'], res

# 8. manual upgrade needed (older than 24.10) and a new series without owut
h1 = FakeAp('h1', '23.05.5')
ops = FakeOps([h1])
res = fw.Runner(ops, overview=OVERVIEW).run([h1.ap])
assert res[0]['status'] == 'failed' and 'manual upgrade needed' in res[0]['message'], res

# 9. ASU can not build: the official image only when the access point has no extra packages
fw.asu_build = lambda request, progress=None, **kw: (_ for _ in ()).throw(RuntimeError('the upgrade server could not build an image: busy'))
i1 = FakeAp('i1', '25.12.5')
ops = FakeOps([i1])
res = fw.Runner(ops, overview=OVERVIEW).run([i1.ap])
assert res[0]['status'] == 'failed' and 'official image lacks installed packages (kmod-mac80211-hwsim, wpad-openssl)' in res[0]['message'], res

print('wifi_firmware_test: all checks passed')
