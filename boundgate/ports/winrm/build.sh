#!/bin/sh
# Build the py<flavour>-{xmltodict,pyspnego,requests_ntlm,pywinrm,pykerberos} packages (logged-on user
# detection; pykerberos is compiled against the krb5 package, so the build host must match the target: same FreeBSD ABI,
# python flavour and krb5 version, plus cc and the python headers).
#
#   On a FreeBSD host with the target python3 and pkg(8):   ./build.sh OUTDIR
#   Remotely, from a workstation, through an ssh command:   ./build.sh --remote "ssh root@buildhost" OUTDIR
#       copies this directory into a scratch dir (mktemp) on the host, builds there, copies the .pkg files back
#       into OUTDIR and removes the scratch dir. Nothing is installed on the host.
# Lab (2026-11-30): ./build.sh --remote "../../../vm/ssh.sh --raw" out   (the lab firewall is the build host)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-/usr/local/bin/python3}
if [ "$1" = "--remote" ]; then
	REMOTE=$2; OUT=$3
	[ -n "$OUT" ] || { echo "usage: $0 --remote CMD OUTDIR" >&2; exit 2; }
	mkdir -p "$OUT"
	tar -C "$HERE" -cf - packages.json build_pkgs.py | $REMOTE "/bin/sh -c 'set -e; D=\$(mktemp -d /tmp/ospkg.XXXXXX); trap \"rm -rf \$D\" EXIT; tar -C \$D -xf -; $PY -I \$D/build_pkgs.py \$D/packages.json \$D/out >&2; tar -C \$D/out -cf - \$(cd \$D/out && ls *.pkg)'" | tar -C "$OUT" -xf -
	ls -l "$OUT"/*.pkg
	exit 0
fi
OUT=${1:?usage: $0 OUTDIR}
exec $PY -I "$HERE/build_pkgs.py" "$HERE/packages.json" "$OUT"
