#!/bin/sh
# Build the openvpn-auth-oauth2 package (daemon + OpenVPN plugin .so) from the pinned upstream FreeBSD release
# artifact (package.json: url, sha256). Reproducible: fixed file list, modes, owner and timestamp (the artifact's).
#
#   On a FreeBSD host with fetch(1), sha256(1), pkg(8) and python3:   ./build.sh OUTDIR
#   Remotely, from a workstation, through an ssh command:             ./build.sh --remote "ssh root@buildhost" OUTDIR
# Lab (2026-11-30): ./build.sh --remote "../../../vm/ssh.sh --raw" ../out
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-/usr/local/bin/python3}
if [ "$1" = "--remote" ]; then
	REMOTE=$2; OUT=$3
	[ -n "$OUT" ] || { echo "usage: $0 --remote CMD OUTDIR" >&2; exit 2; }
	mkdir -p "$OUT"
	tar -C "$HERE" -cf - package.json build_pkg.py | $REMOTE "/bin/sh -c 'set -e; D=\$(mktemp -d /tmp/ospkg.XXXXXX); trap \"rm -rf \$D\" EXIT; tar -C \$D -xf -; $PY -I \$D/build_pkg.py \$D/package.json \$D/out >&2; tar -C \$D/out -cf - \$(cd \$D/out && ls *.pkg)'" | tar -C "$OUT" -xf -
	ls -l "$OUT"/openvpn-auth-oauth2-*.pkg
	exit 0
fi
OUT=${1:?usage: $0 OUTDIR}
exec $PY -I "$HERE/build_pkg.py" "$HERE/package.json" "$OUT"
