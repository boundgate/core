#!/bin/sh
# Build the ttyd package (web terminal of the CLI console) from the pinned upstream release, compiled against the
# build host's libwebsockets, libuv and json-c (the host must carry the upstream package set of the series).
#
#   On a FreeBSD host with cc, pkg(8), python3 and the libraries installed:   ./build.sh OUTDIR
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-/usr/local/bin/python3}
OUT=${1:?usage: $0 OUTDIR}
exec $PY -I "$HERE/build_pkg.py" "$HERE/package.json" "$OUT"
