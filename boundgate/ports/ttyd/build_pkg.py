#!/usr/local/bin/python3
"""
    Build the ttyd package (sysutils/ttyd) from the pinned upstream source release: compiled with cc against the
    libwebsockets, libuv and json-c packages of the build host (the build host has to match the target: FreeBSD
    ABI and the upstream package set of the series), the same sources and compiler flags as the port's CMake
    build (the generated web page src/html.h is part of the release). Installs nothing on the build host.

    usage: python3 -I build_pkg.py package.json OUTDIR
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

PREFIX = '/usr/local'


def query(fmt, name):
    """ installed package, else the one the configured repositories offer """
    for cmd in (['pkg', 'query', fmt, name], ['pkg', 'rquery', '-U', fmt, name]):
        out = subprocess.run(cmd, capture_output=True, text=True)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip().splitlines()
    return []


def main(spec_file, out):
    spec = json.load(open(spec_file))
    os.makedirs(out, exist_ok=True)
    work = tempfile.mkdtemp(prefix='ttyd.')
    try:
        archive = os.path.join(work, 'src.tar.gz')
        with urllib.request.urlopen(spec['url'], timeout=120) as resp, open(archive, 'wb') as fh:
            shutil.copyfileobj(resp, fh)
        digest = hashlib.sha256(open(archive, 'rb').read()).hexdigest()
        if digest != spec['sha256']:
            raise SystemExit('ttyd: sha256 mismatch (%s, expected %s)' % (digest, spec['sha256']))
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter='data')
        src = os.path.join(work, 'ttyd-%s' % spec['version'])
        # libwebsockets 5.1 runs a single loop turn in lws_service() on libuv, so ttyd would exit right after
        # it starts listening; ttyd owns the loop, so run it directly (same change as the FreeBSD port,
        # upstream ttyd pull request 1589)
        server_c = os.path.join(src, 'src', 'server.c')
        text = open(server_c).read()
        if text.count('  lws_service(context, 0);\n') != 1:
            raise SystemExit('ttyd: event loop change does not apply to src/server.c')
        with open(server_c, 'w') as fh:
            fh.write(text.replace('  lws_service(context, 0);\n', '  uv_run(server->loop, UV_RUN_DEFAULT);\n'))
        binary = os.path.join(work, 'ttyd')
        sources = [os.path.join(src, 'src', f) for f in ('utils.c', 'pty.c', 'protocol.c', 'http.c', 'server.c')]
        subprocess.run(['cc', '-O2', '-pipe', '-std=c99', '-D_GNU_SOURCE', '-DTTYD_VERSION="%s"' % spec['version'],
                        '-I%s/include' % PREFIX, '-I%s/include/json-c' % PREFIX] + sources +
                       ['-o', binary, '-L%s/lib' % PREFIX, '-Wl,-rpath,%s/lib' % PREFIX,
                        '-lwebsockets', '-ljson-c', '-luv', '-lssl', '-lcrypto', '-lz', '-lutil', '-lpthread'],
                       check=True)
        subprocess.run(['strip', binary], check=True)
        version = subprocess.run([binary, '--version'], capture_output=True, text=True).stdout.strip()
        if spec['version'] not in version:
            raise SystemExit('ttyd: the built binary reports %r' % version)

        stage = os.path.join(work, 'stage')
        files = {
            'bin/ttyd': (binary, '0555'),
            'share/man/man1/ttyd.1.gz': (None, '0444'),
            'share/licenses/ttyd/LICENSE': (os.path.join(src, 'LICENSE'), '0444'),
        }
        manifest_files = {}
        for rel, (path, mode) in files.items():
            dest = os.path.join(stage, PREFIX.lstrip('/'), rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if rel.endswith('.gz'):
                subprocess.run('gzip -9n < "%s" > "%s"' % (os.path.join(src, 'man', 'ttyd.1'), dest), shell=True,
                               check=True)
            else:
                shutil.copyfile(path, dest)
            manifest_files[PREFIX + '/' + rel] = {
                'sum': '1$' + hashlib.sha256(open(dest, 'rb').read()).hexdigest(),
                'uname': 'root', 'gname': 'wheel', 'perm': mode}

        deps = {}
        names = list(spec['depends'])
        # the OpenSSL package libwebsockets links against (the upstream set uses a versioned one)
        names += [n for n in query('%dn', 'libwebsockets') if n.startswith('openssl')]
        for name in names:
            found = query('%o %v', name)
            if not found:
                raise SystemExit('ttyd needs %s: not on the build host and not in its repositories' % name)
            origin, ver = found[0].split()
            deps[name] = {'origin': origin, 'version': ver}
        # the shared libraries of the packages it links against (e.g. libwebsockets.so.22): pkg reinstalls ttyd
        # when a newer build needs others, after an upstream release changed a library version
        shlibs = []
        for row in subprocess.run(['ldd', binary], capture_output=True, text=True, check=True).stdout.splitlines():
            parts = row.split()
            if len(parts) >= 3 and parts[1] == '=>' and parts[2].startswith(PREFIX + '/'):
                shlibs.append(parts[0])
        lws = [s for s in shlibs if s.startswith('libwebsockets.so.')]
        if not lws:
            raise SystemExit('ttyd: libwebsockets not found among the linked libraries %r' % shlibs)
        # package revision = the libwebsockets library version (only ever grows): a new libwebsockets library
        # gives a new ttyd version, so every firewall upgrades ttyd with it (pkg does not reinstall a package
        # of the same version for changed required libraries)
        pkg_version = '%s_%s' % (spec['version'], lws[0].split('.so.')[1].split('.')[0])
        abi = subprocess.run(['pkg', 'config', 'abi'], capture_output=True, text=True, check=True).stdout.strip()
        manifest = {
            'name': spec['name'], 'origin': spec['origin'], 'version': pkg_version,
            'comment': spec['comment_short'], 'desc': spec['comment'], 'www': spec['www'],
            'maintainer': '363544201+boundgate@users.noreply.github.com', 'prefix': PREFIX, 'abi': abi,
            'licenselogic': 'single', 'licenses': [spec['license']], 'categories': ['sysutils'],
            'deps': deps, 'shlibs_required': sorted(shlibs), 'files': manifest_files,
            'annotations': {'built_by': 'boundgate/ports/ttyd'},
        }
        mf = os.path.join(work, '+MANIFEST')
        json.dump(manifest, open(mf, 'w'), indent=1, sort_keys=True)
        subprocess.run(['pkg', 'create', '-M', mf, '-r', stage, '-o', out], check=True)
        print('built %s-%s (%s)' % (spec['name'], pkg_version, version))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
