#!/usr/local/bin/python3
"""
    Build FreeBSD packages (pkg(8)) of Python libraries, named and laid out like the FreeBSD ports (py<flavour>-<name>,
    origin of the port, files under the flavour's site-packages with byte-compiled __pycache__), so a later official
    package replaces them cleanly.

    Pure-Python libraries come from their pinned py3-none-any wheels: a wheel is a zip archive, its files are
    installed as they are (the same result as the port's PEP 517 build of the sdist for pure-Python code).
    Compiled libraries ("sdist" entries, e.g. pykerberos) are built from the pinned upstream source archive like a
    port with USE_PYTHON=pep517: setuptools' PEP 517 backend, the build tools ("build_requires", pinned pure-Python
    wheels) on a private PYTHONPATH so nothing is installed on the build host, the port's MAKE_ENV in "build_env".
    They are packaged for the host ABI and depend on the packages they link against ("system_depends", e.g. krb5,
    like the ports' option GSSAPI_MIT).
    Pure-Python builds of libraries that only publish an sdist with an optional C extension ("sdist" + "pure": true,
    e.g. maxminddb): the listed "pure_packages" directories and the sdist's PKG-INFO / licence become a
    py3-none-any wheel (what the port builds without the extension), packaged noarch.

    Runs on a FreeBSD host with the TARGET python (the interpreter running this script decides the flavour, e.g.
    python3.13 -> py313-*) and pkg(8); sdist entries also need cc(1), the python headers and the libraries they
    link against (installed packages, never changed by this script). No ports tree and no pip.

    usage: python3.13 -I build_pkgs.py packages.json OUTDIR [--wheels DIR]
        --wheels DIR   use the wheels found in DIR (offline build) instead of downloading them
    Every wheel is checked against the sha256 in packages.json before use. Prints the built package files.
"""

import argparse
import compileall
import hashlib
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import urllib.request
import zipfile

PREFIX = '/usr/local'


def flavour():
    return 'py%d%d' % sys.version_info[:2]


def system_depends(pkg):
    """ packages of the host a compiled package links against; {pyver} = 313 for python3.13 """
    return [dep.format(pyver=flavour()[2:]) for dep in pkg.get('system_depends', [])]


def fetch(url, dest, sha256):
    if not os.path.exists(dest):
        with urllib.request.urlopen(url, timeout=60) as resp, open(dest + '.part', 'wb') as out:
            shutil.copyfileobj(resp, out)
        os.rename(dest + '.part', dest)
    with open(dest, 'rb') as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    if digest != sha256:
        os.unlink(dest)
        raise SystemExit('%s: sha256 mismatch (%s, expected %s)' % (os.path.basename(dest), digest, sha256))


def entry_points(dist_info):
    """ console_scripts of the wheel -> {name: (module, function)} """
    path = os.path.join(dist_info, 'entry_points.txt')
    result = {}
    section = None
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line.startswith('['):
                section = line.strip('[]')
            elif section == 'console_scripts' and '=' in line:
                name, target = [x.strip() for x in line.split('=', 1)]
                module, _, func = target.partition(':')
                result[name] = (module.strip(), func.strip().split()[0])
    return result


def build_wheel(pkg, sdist, workdir, wheeldir):
    """ PEP 517 build of a pinned sdist (compiled extension) -> path of the wheel; build-only tools on PYTHONPATH """
    tools = os.path.join(workdir, 'buildtools')
    os.makedirs(tools, exist_ok=True)
    for req in pkg.get('build_requires', []):
        wheel = os.path.join(wheeldir, os.path.basename(req['wheel']))
        fetch(req['wheel'], wheel, req['sha256'])
        with zipfile.ZipFile(wheel) as zf:
            zf.extractall(tools)
    src = os.path.join(workdir, 'src')
    os.makedirs(src)
    subprocess.run(['tar', '-xzf', sdist, '-C', src, '--no-same-owner'], check=True)
    (top,) = os.listdir(src)
    top = os.path.join(src, top)
    dist = os.path.join(workdir, 'dist')
    os.makedirs(dist)
    env = {'PATH': '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'HOME': workdir,
           'PYTHONPATH': tools, 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': str(pkg.get('source_date_epoch', 0))}
    env.update(pkg.get('build_env', {}))
    subprocess.run([sys.executable, '-c',
                    'import sys, setuptools.build_meta as b; print(b.build_wheel(sys.argv[1]))', dist],
                   cwd=top, env=env, check=True)
    (wheel,) = [f for f in os.listdir(dist) if f.endswith('.whl')]
    return os.path.join(dist, wheel)


def pure_wheel(pkg, sdist, workdir):
    """ py3-none-any wheel from the pure-Python packages of a pinned sdist (no build backend, no compiler) """
    import base64
    src = os.path.join(workdir, 'src')
    os.makedirs(src)
    subprocess.run(['tar', '-xzf', sdist, '-C', src, '--no-same-owner'], check=True)
    (top,) = os.listdir(src)
    top = os.path.join(src, top)
    dist_info = '%s-%s.dist-info' % (pkg['name'], pkg['version'])
    entries = {}
    for package in pkg['pure_packages']:
        base = os.path.join(top, package)
        for root, _, names in os.walk(base):
            for item in sorted(names):
                if item.endswith(('.py', '.pyi', '.typed')):
                    full = os.path.join(root, item)
                    entries[os.path.relpath(full, top)] = open(full, 'rb').read()
    entries[dist_info + '/METADATA'] = open(os.path.join(top, 'PKG-INFO'), 'rb').read()
    entries[dist_info + '/WHEEL'] = b'Wheel-Version: 1.0\nGenerator: boundgate build_pkgs.py\nRoot-Is-Purelib: true\nTag: py3-none-any\n'
    for lic in pkg.get('license_files', []):
        entries[dist_info + '/licenses/' + os.path.basename(lic)] = open(os.path.join(top, lic), 'rb').read()
    record = []
    for name, content in sorted(entries.items()):
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b'=').decode()
        record.append('%s,sha256=%s,%d' % (name, digest, len(content)))
    record.append(dist_info + '/RECORD,,')
    entries[dist_info + '/RECORD'] = ('\n'.join(record) + '\n').encode()
    wheel = os.path.join(workdir, '%s-%s-py3-none-any.whl' % (pkg['name'], pkg['version']))
    with zipfile.ZipFile(wheel, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, content in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, content, zipfile.ZIP_DEFLATED)
    return wheel


def legacy_arch(abi):
    """ old-style 'arch' of the manifest: FreeBSD:15:* -> freebsd:15:*, FreeBSD:15:amd64 -> freebsd:15:x86:64 """
    arch = {'amd64': 'x86:64', 'aarch64': 'aarch64:64', 'i386': 'x86:32'}
    parts = abi.split(':')
    return ':'.join([parts[0].lower(), parts[1], arch.get(parts[2], parts[2])])


def build(pkg, wheel, outdir, abi, deps_versions):
    name = '%s-%s' % (flavour(), pkg['name'])
    site = sysconfig.get_paths()['purelib']           # /usr/local/lib/python3.13/site-packages
    if not site.startswith(PREFIX + '/'):
        raise SystemExit('unexpected site-packages %s' % site)
    with tempfile.TemporaryDirectory(prefix='ospkg.') as tmp:
        stage = os.path.join(tmp, 'stage')
        target = stage + site
        os.makedirs(target)
        with zipfile.ZipFile(wheel) as zf:
            for member in zf.namelist():
                if member.startswith('/') or '..' in member.split('/'):
                    raise SystemExit('%s: unsafe path %s' % (wheel, member))
            zf.extractall(target)
        dist_info = [d for d in os.listdir(target) if d.endswith('.dist-info')]
        if len(dist_info) != 1:
            raise SystemExit('%s: no single .dist-info' % wheel)
        dist_info = os.path.join(target, dist_info[0])
        # mark the installer like ports do; RECORD lists wheel files only (no .pyc), which is what ports ship too
        with open(os.path.join(dist_info, 'INSTALLER'), 'w') as handle:
            handle.write('pkg\n')
        bindir = os.path.join(stage + PREFIX, 'bin')
        for script, (module, func) in entry_points(dist_info).items():
            os.makedirs(bindir, exist_ok=True)
            path = os.path.join(bindir, script)
            with open(path, 'w') as handle:
                handle.write('#!%s\nimport sys\nfrom %s import %s\nif __name__ == "__main__":\n    sys.exit(%s())\n'
                             % (sys.executable, module, func, func))
            os.chmod(path, 0o755)
        if pkg.get('sdist') and not pkg.get('pure'):
            # like the port's post-install: strip the extension modules
            for root, _, names in os.walk(target):
                for item in names:
                    if item.endswith('.so'):
                        subprocess.run(['strip', os.path.join(root, item)], check=True)
        # byte-compile with the target interpreter (levels 0 and 1, like the ports' PEP 517 installs)
        for level in (0, 1):
            if not compileall.compile_dir(target, quiet=1, optimize=level, ddir=site, workers=1):
                raise SystemExit('%s: byte-compile failed' % wheel)
        files = []
        for root, _, names in os.walk(stage):
            for item in names:
                full = os.path.join(root, item)
                files.append(os.path.relpath(full, stage + PREFIX))
        files.sort()
        manifest = {
            'name': name,
            'origin': pkg['origin'],
            'version': pkg['version'],
            'comment': pkg['comment'],
            'desc': '%s\n\n%s\n\nBuilt from the pinned upstream file %s (sha256 %s) for %s, package layout of the '
                    'FreeBSD port %s; replaced by the official package once it is available.'
                    % (pkg['comment'], pkg['www'], os.path.basename(pkg.get('sdist') or pkg['wheel']), pkg['sha256'],
                       flavour(), pkg['origin']),
            'maintainer': 'maintainer@example.org',
            'www': pkg['www'],
            'abi': abi,
            'arch': legacy_arch(abi),
            'prefix': PREFIX,
            'licenselogic': 'single',
            'licenses': [pkg['license']],
            'categories': [pkg['origin'].split('/')[0], 'python'],
            'deps': {},
            'annotations': {'flavor': flavour(), 'built_by': 'boundgate/ports/' + pkg.get('built_by', 'winrm')},
        }
        for dep in pkg['depends']:
            dep_name = '%s-%s' % (flavour(), dep)
            manifest['deps'][dep_name] = deps_versions[dep_name]
        for dep in system_depends(pkg):
            manifest['deps'][dep] = deps_versions[dep]
        with open(os.path.join(tmp, '+MANIFEST'), 'w') as handle:
            json.dump(manifest, handle)
        with open(os.path.join(tmp, 'plist'), 'w') as handle:
            handle.write('\n'.join(files) + '\n')
        subprocess.run(['pkg', 'create', '-M', os.path.join(tmp, '+MANIFEST'), '-p', os.path.join(tmp, 'plist'),
                        '-r', stage, '-o', outdir], check=True)
        return os.path.join(outdir, '%s-%s.pkg' % (name, pkg['version']))


def installed_version(name):
    """ origin + version of a dependency on the build host (system packages, e.g. py313-requests): the installed
        package, else the one the configured repositories offer """
    out = subprocess.run(['pkg', 'query', '%o %v', name], capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        # not installed: the version the build host's repositories offer (what the target installs)
        out = subprocess.run(['pkg', 'rquery', '-U', '%o %v', name], capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        return None
    out.stdout = out.stdout.splitlines()[0]
    origin, version = out.stdout.split()
    return {'origin': origin, 'version': version}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('spec')
    parser.add_argument('outdir')
    parser.add_argument('--wheels', default=None)
    args = parser.parse_args()
    spec = json.load(open(args.spec))
    os.makedirs(args.outdir, exist_ok=True)
    host_abi = subprocess.run(['pkg', 'config', 'abi'], capture_output=True, text=True, check=True).stdout.strip()
    # noarch packages (pure Python), like the ports' NO_ARCH: FreeBSD:15:*; compiled ones get the host ABI
    noarch_abi = ':'.join(host_abi.split(':')[:2] + ['*'])
    built = {}
    for pkg in spec['packages']:
        for dep_name in ['%s-%s' % (flavour(), dep) for dep in pkg['depends']] + system_depends(pkg):
            if dep_name not in built:
                found = installed_version(dep_name)
                if found is None:
                    raise SystemExit('%s needs %s: not built here and not installed on the build host'
                                     % (pkg['name'], dep_name))
                built[dep_name] = found
        wheeldir = args.wheels or os.path.join(args.outdir, 'wheels')
        os.makedirs(wheeldir, exist_ok=True)
        if pkg.get('sdist'):
            sdist = os.path.join(wheeldir, os.path.basename(pkg['sdist']))
            fetch(pkg['sdist'], sdist, pkg['sha256'])
            with tempfile.TemporaryDirectory(prefix='ospkg.') as work:
                if pkg.get('pure'):
                    wheel = pure_wheel(pkg, sdist, work)
                    path = build(pkg, wheel, args.outdir, noarch_abi, built)
                else:
                    wheel = build_wheel(pkg, sdist, work, wheeldir)
                    path = build(pkg, wheel, args.outdir, host_abi, built)
        else:
            wheel = os.path.join(wheeldir, os.path.basename(pkg['wheel']))
            fetch(pkg['wheel'], wheel, pkg['sha256'])
            path = build(pkg, wheel, args.outdir, noarch_abi, built)
        built['%s-%s' % (flavour(), pkg['name'])] = {'origin': pkg['origin'], 'version': pkg['version']}
        print(path)


if __name__ == '__main__':
    main()
