#!/bin/sh
# Build the Boundgate installer and disk images on your own Linux machine.
#
#   ./make-iso.sh [VERSION|latest] [OUTDIR]
#
# Downloads the packages of a published Boundgate release from GitHub (checked against the release's
# SHA256SUMS), installs the host tools once, and runs build-images.sh. The result is written to OUTDIR
# (default ./images):
#   Boundgate-VERSION-dvd-amd64.iso.bz2      installer ISO (VGA and serial console)
#   Boundgate-VERSION-serial-amd64.img.bz2   USB installer, serial console
#   Boundgate-VERSION-vga-amd64.img.bz2      USB installer, VGA console
#   Boundgate-VERSION-nano-amd64.img.bz2     pre-installed disk image
#   Boundgate-VERSION-vm-amd64.qcow2         virtual machine disk
#
# Requirements: Debian/Ubuntu (apt) with KVM (/dev/kvm), sudo, about 50 GB free disk, 4 GB RAM.
# Environment: BG_IMAGE_TYPES (default "serial vga nano"; vga also builds the dvd ISO, nano also the VM
# image), BG_IMAGE_DIR (work directory, default ~/.cache/boundgate-images), BG_MEM, BG_CPUS.
# Only the dvd ISO:  BG_IMAGE_TYPES=vga ./make-iso.sh
set -eu

REPO=boundgate/core
VERSION=${1:-latest}
OUT=${2:-./images}
HERE=$(cd "$(dirname "$0")" && pwd)
export BG_IMAGE_DIR=${BG_IMAGE_DIR:-${HOME}/.cache/boundgate-images}

command -v curl > /dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq curl; }
command -v python3 > /dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq python3; }

# release tag and asset list from the public GitHub API (no token needed)
if [ "${VERSION}" = latest ]; then
	API="https://api.github.com/repos/${REPO}/releases/latest"
else
	API="https://api.github.com/repos/${REPO}/releases/tags/v${VERSION#v}"
fi
JSON=$(curl -fsSL "${API}") || { echo "release ${VERSION} not found on github.com/${REPO}" >&2; exit 1; }
TAG=$(printf '%s' "${JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
VERSION=${TAG#v}
echo "==> Boundgate ${VERSION}"

PKGDIR=${BG_IMAGE_DIR}/packages-${VERSION}
mkdir -p "${PKGDIR}" "${OUT}"
printf '%s' "${JSON}" | python3 -c '
import json, sys
for a in json.load(sys.stdin)["assets"]:
    n = a["name"]
    if n == "SHA256SUMS" or n.endswith(".pkg") or n.endswith("-packages-amd64.tar"):
        print(n, a["browser_download_url"])
' | while read -r NAME URL; do
	[ -s "${PKGDIR}/${NAME}" ] || curl -fsSL --retry 3 -o "${PKGDIR}/${NAME}" "${URL}"
done

# verify, then unpack a packages archive if the release ships one
( cd "${PKGDIR}" && grep -E '\.(pkg|tar)$' SHA256SUMS | while read -r SUM FILE; do
	FILE=${FILE#\*}
	[ -f "${FILE}" ] || continue
	echo "${SUM}  ${FILE}" | sha256sum -c --quiet - || { echo "checksum mismatch: ${FILE}" >&2; exit 1; }
done )
for T in "${PKGDIR}"/*-packages-amd64.tar; do
	[ -f "${T}" ] && tar -xf "${T}" -C "${PKGDIR}"
done
ls "${PKGDIR}/boundgate-${VERSION}.pkg" > /dev/null

# host tools and KVM access (once)
if ! command -v qemu-system-x86_64 > /dev/null || ! command -v genisoimage > /dev/null || [ ! -w /dev/kvm ]; then
	sh "${HERE}/host-setup.sh"
fi
[ -w /dev/kvm ] || { echo "/dev/kvm is not usable: enable virtualisation (nested KVM for a VM host)" >&2; exit 1; }

sh "${HERE}/build-images.sh" "${VERSION}" "${PKGDIR}" "${OUT}"
echo
echo "==> images in $(cd "${OUT}" && pwd):"
ls -lh "${OUT}"/Boundgate-"${VERSION}"-* 2> /dev/null || true
