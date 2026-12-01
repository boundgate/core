"""
Offline checks of the problem report collector (scripts/policy_report/issue_report.py): every redaction
pattern, deduplication of PHP errors, kernel panic summary, header and title.
run: python3 boundgate/tests/issue_report_test.py
"""
import os
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# the source tree: src/ of this repository, or core/src next to os-policy/ in the development tree
for _src in (os.path.join(HERE, '..', '..', 'src'), os.path.join(HERE, '..', '..', 'core', 'src')):
    if os.path.isdir(_src):
        sys.path.insert(0, os.path.join(_src, 'opnsense', 'scripts', 'policy_report'))
        break
import issue_report as ir  # noqa: E402


def red(text, names=(), users=()):
    r = ir.Redactor(names, users)
    return r.redact(text), r.counts


# IPv4: consistent tokens, loopback / unspecified kept, versions untouched
out, c = red('from 192.0.2.10 to 8.8.8.8, again 192.0.2.10, 10.0.0.0/8, lo 127.0.0.1, any 0.0.0.0, v 26.7.10')
assert out == 'from IPV4-1 to IPV4-2, again IPV4-1, IPV4-3, lo 127.0.0.1, any 0.0.0.0, v 26.7.10', out
assert c['IPV4'] == 3

# IPv6: real addresses only (times, PHP static calls and class names are not addresses)
out, c = red('2001:db8:0:5000::178 fe80::1%vtnet0 at 10:23:32 Config::getInstance() ::1 :: 2001:db8::/32')
assert out.startswith('IPV6-1 IPV6-2%vtnet0 at 10:23:32 Config::getInstance() ::1 :: IPV6-3'), out
assert c['IPV6'] == 3

# MAC addresses
out, c = red('ether 52:54:00:24:70:01 / 52-54-00-24-70-02, again 52:54:00:24:70:01')
assert out == 'ether MAC-1 / MAC-2, again MAC-1', out

# e-mail addresses
out, c = red('contact admin@example.org and Admin@Example.org')
assert out == 'contact EMAIL-1 and EMAIL-1', out

# secrets: key = value, key: value, PHP array syntax; the key name stays
out, c = red("password=hunter2 psk: abcdef 'apikey' => 'XYZ123' token=[REDACTED] secret = s3cr3t")
assert 'hunter2' not in out and 'abcdef' not in out and 'XYZ123' not in out and 's3cr3t' not in out, out
assert out.startswith('password=[REDACTED] psk: [REDACTED]'), out
assert c['SECRET'] == 4, c

# PEM blocks and long base64 data
pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----'
out, c = red('key:\n' + pem + '\nblob ' + 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq' + ' end')
assert '[PEM BLOCK REMOVED]' in out and 'MIIE' not in out and '[BASE64 REMOVED]' in out, out
# paths are not base64
out, c = red('/usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php')
assert out == '/usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php', out

# serial numbers (dmesg, SMBIOS)
out, c = red('ada0: Serial Number QM00001ABC\nsmbios: serial: VMW-1234')
assert 'QM00001ABC' not in out and 'VMW-1234' not in out and c['SERIAL'] == 2, out

# host names and users: whole words only, never inside paths or namespaces; product names never
out, c = red('on fw1.lab.example.net (fw1) user alice: /usr/local/opnsense/fw1/x OPNsense\\Base alice-2',
             names=['fw1', 'fw1.lab.example.net', 'OPNsense', 'opnsense.internal'], users=['alice'])
assert out == 'on HOST-1 (HOST-2) user USER-1: /usr/local/opnsense/fw1/x OPNsense\\Base alice-2', out

# configuration identity: host, domain, FQDNs in values, users
with tempfile.TemporaryDirectory() as tmp:
    cfg = os.path.join(tmp, 'config.xml')
    with open(cfg, 'w') as fh:
        fh.write('<opnsense><system><hostname>gw</hostname><domain>corp.example.com</domain>'
                 '<user><name>root</name></user><user><name>jdoe</name></user>'
                 '<timeservers>0.pool.ntp.org</timeservers></system>'
                 '<x><server>ldap.corp.example.com</server><file>index.php</file></x></opnsense>')
    names, users = ir.config_identity(cfg)
    assert {'gw', 'gw.corp.example.com', 'corp.example.com', 'ldap.corp.example.com'} <= names, names
    assert '0.pool.ntp.org' not in names and 'index.php' not in names, names
    assert users == {'jdoe'}, users

# PHP errors: deduplicated by message, newest first, counts, traces kept
LOG = """[01-Dec-2026 10:23:32 Europe/London] Phalcon\\Mvc\\View\\Exception: Syntax error, unexpected token COLON in /usr/local/opnsense/mvc/app/views/OPNsense/Policy/policy.volt on line 412 in /usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php:154
Stack trace:
#0 [internal function]: Phalcon\\Mvc\\View\\Engine\\Volt\\Compiler->compileSource('{#\\n # Copyright...', false)
#9 /usr/local/opnsense/www/index.php(66): OPNsense\\Mvc\\Router->routeRequest('/ui/policy/poli...', Array)
#10 {main}
[01-Dec-2026 09:00:00 Europe/London] PHP Warning:  Undefined variable $x in /usr/local/www/a.php on line 3
[01-Dec-2026 10:24:39 Europe/London] Phalcon\\Mvc\\View\\Exception: Syntax error, unexpected token COLON in /usr/local/opnsense/mvc/app/views/OPNsense/Policy/policy.volt on line 412 in /usr/local/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php:154
Stack trace:
#10 {main}
"""
errors, more = ir.php_errors(LOG)
assert len(errors) == 2 and more == 0, errors
assert errors[0]['count'] == 2 and errors[0]['last'] == '01-Dec-2026 10:24:39', errors[0]
assert errors[1]['message'].startswith('PHP Warning'), errors[1]
assert ir.failed_paths(errors) == ['/ui/policy/poli...'], ir.failed_paths(errors)

# kernel panic summary from a textdump and from a crashinfo file
with tempfile.TemporaryDirectory() as tmp:
    panic = os.path.join(tmp, 'panic.txt')
    with open(panic, 'w') as fh:
        fh.write('page fault while in kernel mode\n')
    ddb = os.path.join(tmp, 'ddb.txt')
    with open(ddb, 'w') as fh:
        fh.write('db:0:kdb.enter.panic> run lockinfo\nKDB: stack backtrace:\n#0 0xffffffff80b9 at kdb_backtrace+0x65\n'
                 '#1 0xffffffff80b4 at vpanic+0x175\n')
    tdump = os.path.join(tmp, 'textdump.tar.0')
    with tarfile.open(tdump, 'w') as tar:
        tar.add(panic, 'panic.txt')
        tar.add(ddb, 'ddb.txt')
    info = os.path.join(tmp, 'info.1')
    with open(info, 'w') as fh:
        fh.write('Dump header from device: /dev/ada0p3\n  Panic String: general protection fault\n')
    parts = ir.kernel_summary([tdump, info])
    assert [p[0] for p in parts] == ['textdump.tar.0', 'info.1'], parts
    assert parts[1][1] == 'general protection fault', parts
    assert parts[0][2][0].startswith('KDB: stack backtrace'), parts

    # whole report: header, sections, redaction, title, version string
    prod = {'product_name': 'Boundgate', 'product_version': '2026.12.011530', 'product_upstream_version': '26.7.10',
            'product_series': '26.7', 'product_arch': 'amd64', 'product_hash': 'abc'}
    res = ir.build(prod=prod, php_text=LOG + '[01-Dec-2026 11:00:00 UTC] login from 192.0.2.178 for jdoe\n',
                   crash=[tdump], dmesg='vtnet0: Ethernet address: 52:54:00:24:70:01\n',
                   identity=({'gw'}, {'jdoe'}))
    rep = res['report']
    assert rep.startswith('### System\nProduct:   Boundgate 2026.12.011530 (platform 26.7.10)'), rep[:200]
    assert '### PHP errors (3 distinct, newest first)' in rep and '(seen 2 times, last 01-Dec-2026 10:24:39)' in rep, rep
    assert '192.0.2.178' not in rep and 'jdoe' not in rep and 'IPV4-1' in rep and 'USER-1' in rep, rep
    assert '### Kernel panic (textdump.tar.0)' in rep, rep
    assert res['dmesg'].strip() == 'vtnet0: Ethernet address: MAC-1', res['dmesg']
    assert res['version'] == 'Boundgate 2026.12.011530, platform 26.7.10', res['version']
    assert res['title'] == 'login from IPV4-1 for USER-1', res['title']
    assert res['counts'] == {'IPv4 addresses': 1, 'MAC addresses': 1, 'user names': 1}, res['counts']

    # "Report a problem" without crash data: header only
    res = ir.build(no_crash=True, prod=prod, php_text=LOG, crash=[tdump], dmesg='', identity=(set(), set()))
    assert '### PHP errors' not in res['report'] and '### Kernel' not in res['report'] and res['title'] == ''

print('ok, issue report checks passed')
