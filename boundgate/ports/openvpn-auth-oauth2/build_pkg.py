#!/usr/local/bin/python3
"""
    Package a pinned upstream binary release as a FreeBSD package (pkg create with a generated manifest).
    usage: build_pkg.py package.json OUTDIR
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


def main(spec_file, out):
    spec = json.load(open(spec_file))
    os.makedirs(out, exist_ok=True)
    work = tempfile.mkdtemp(prefix='ospkg-oauth2.')
    try:
        archive = os.path.join(work, os.path.basename(spec['url']))
        with urllib.request.urlopen(spec['url'], timeout=120) as resp, open(archive, 'wb') as handle:
            shutil.copyfileobj(resp, handle)
        digest = hashlib.sha256(open(archive, 'rb').read()).hexdigest()
        if digest != spec['sha256']:
            raise SystemExit('sha256 mismatch: %s != %s' % (digest, spec['sha256']))
        src = os.path.join(work, 'src')
        os.makedirs(src)
        with tarfile.open(archive) as tar:
            tar.extractall(src, filter='data')
        stage = os.path.join(work, 'stage')
        files = {}
        mtime = None
        for name, target in spec['files'].items():
            path = os.path.join(src, name)
            dest = os.path.join(stage, 'usr/local', target)
            if os.path.isdir(path):
                shutil.copytree(path, dest)
            else:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copy2(path, dest)
        for root, dirs, names in os.walk(stage):
            dirs.sort()
            for name in sorted(names):
                full = os.path.join(root, name)
                rel = '/' + os.path.relpath(full, stage)
                mode = '0555' if os.access(full, os.X_OK) and not rel.endswith(('.txt', 'LICENSE', 'NOTICE')) else '0444'
                files[rel] = {'sum': '1$' + hashlib.sha256(open(full, 'rb').read()).hexdigest(), 'uname': 'root',
                              'gname': 'wheel', 'perm': mode}
                mtime = max(mtime or 0, int(os.stat(full).st_mtime))
        manifest = {
            'name': spec['name'], 'origin': spec['origin'], 'version': spec['version'], 'comment': spec['comment_short'],
            'desc': spec['comment'], 'www': spec['www'], 'maintainer': '363544201+boundgate@users.noreply.github.com', 'prefix': '/usr/local',
            'abi': spec['abi'], 'arch': spec['abi'].lower().replace('freebsd', 'freebsd').replace(':amd64', ':x86:64'),
            'licenselogic': 'single', 'licenses': [spec['license']],
            'deps': {name: {'origin': 'security/' + name, 'version': ver} for name, ver in spec.get('depends', {}).items()},
            'files': files,
        }
        mf = os.path.join(work, '+MANIFEST')
        json.dump(manifest, open(mf, 'w'), indent=1, sort_keys=True)
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(mtime or 0))
        subprocess.run(['/usr/sbin/pkg', 'create', '-M', mf, '-r', stage, '-o', out], check=True, env=env)
        print('built %s-%s (artifact sha256 %s)' % (spec['name'], spec['version'], digest))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
