#!/bin/sh
# The files of a GitHub Release, in OUTDIR:
#   Boundgate-VERSION-{dvd,vga,serial,nano}-amd64.*.bz2, Boundgate-VERSION-vm-amd64.qcow2   (from IMGDIR)
#   Boundgate-VERSION-packages-amd64.tar     every package of PKGDIR plus their SHA256SUMS (pkg.boundgate.org
#                                            unpacks it, see boundgate/pkg)
#   SHA256SUMS                               sha256 of every file above
#   SHA256SUMS.sig                           SSH signature (namespace "file") by the release key, verified with
#                                            allowed_signers (principal boundgate-release)
#
#   assets.sh VERSION PKGDIR IMGDIR OUTDIR
#
# Environment: RELEASE_KEY (private key file, default as written by git-identity.sh:
# $RUNNER_TEMP/release_signing_key). IMGDIR may be empty (no images: packages only).
set -eu

VERSION=${1:?usage: assets.sh VERSION PKGDIR IMGDIR OUTDIR}
PKGDIR=$(cd "${2:?usage: assets.sh VERSION PKGDIR IMGDIR OUTDIR}" && pwd)
IMGDIR=${3:-}
OUT=${4:?usage: assets.sh VERSION PKGDIR IMGDIR OUTDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
KEY=${RELEASE_KEY:-${RUNNER_TEMP:-/tmp}/release_signing_key}
mkdir -p "${OUT}"
OUT=$(cd "${OUT}" && pwd)

if [ -n "${IMGDIR}" ]; then
	for F in dvd-amd64.iso.bz2 vga-amd64.img.bz2 serial-amd64.img.bz2 nano-amd64.img.bz2 vm-amd64.qcow2; do
		cp "${IMGDIR}/Boundgate-${VERSION}-${F}" "${OUT}/"
	done
fi

STAGE=$(mktemp -d)
trap 'rm -rf "${STAGE}"' EXIT
cp "${PKGDIR}"/*.pkg "${STAGE}/"
(cd "${STAGE}" && sha256sum ./*.pkg | sed 's| \./| |' > SHA256SUMS)
ls "${STAGE}/boundgate-${VERSION}.pkg" "${STAGE}/boundgate-repo-${VERSION}.pkg" > /dev/null
tar -C "${STAGE}" --owner=0 --group=0 --numeric-owner --sort=name -cf "${OUT}/Boundgate-${VERSION}-packages-amd64.tar" .

cd "${OUT}"
rm -f SHA256SUMS SHA256SUMS.sig
sha256sum Boundgate-"${VERSION}"-* > SHA256SUMS
ssh-keygen -Y sign -q -f "${KEY}" -n file SHA256SUMS
ssh-keygen -Y verify -f "${HERE}/allowed_signers" -I boundgate-release -n file -s SHA256SUMS.sig < SHA256SUMS
cat SHA256SUMS
ls -l
