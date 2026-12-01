#!/bin/sh
# Build the py<flavour>-maxminddb package (MaxMind DB reader, pure Python) with the shared builder of
# ../winrm/build_pkgs.py (pinned sdist, sha256 checked, FreeBSD port layout of net/py-maxminddb).
#
#   On a FreeBSD host with the target python3 and pkg(8):   ./build.sh OUTDIR
#   Remotely, from a workstation, through an ssh command:   ./build.sh --remote "ssh root@buildhost" OUTDIR
# Lab (2026-11-30): ./build.sh --remote "../../../vm/ssh.sh --raw" out
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-/usr/local/bin/python3}
BUILDER="$HERE/../winrm/build_pkgs.py"
if [ "$1" = "--remote" ]; then
	REMOTE=$2; OUT=$3
	[ -n "$OUT" ] || { echo "usage: $0 --remote CMD OUTDIR" >&2; exit 2; }
	mkdir -p "$OUT"
	tar -C "$HERE" -cf - packages.json -C "$HERE/../winrm" build_pkgs.py | $REMOTE "/bin/sh -c 'set -e; D=\$(mktemp -d /tmp/ospkg.XXXXXX); trap \"rm -rf \$D\" EXIT; tar -C \$D -xf -; $PY -I \$D/build_pkgs.py \$D/packages.json \$D/out >&2; tar -C \$D/out -cf - \$(cd \$D/out && ls *.pkg)'" | tar -C "$OUT" -xf -
	ls -l "$OUT"/*.pkg
	exit 0
fi
OUT=${1:?usage: $0 OUTDIR}
exec $PY -I "$BUILDER" "$HERE/packages.json" "$OUT"
