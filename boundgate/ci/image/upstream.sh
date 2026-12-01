#!/bin/sh
# Download the official upstream images of a platform series and check them: the release key must match the
# pinned sha256, the checksum file must carry a valid signature of that key, every image its checksum.
#
#   upstream.sh SERIES CACHEDIR TYPE...      TYPE: dvd serial vga nano
#
# The checked .bz2 files stay in CACHEDIR (OPNsense-SERIES-TYPE-amd64.{iso,img}.bz2); a file that does not
# match its checksum is removed. Host requirements: curl, openssl, sha256sum.
set -eu

SERIES=${1:?usage: upstream.sh SERIES CACHEDIR TYPE...}
CACHE=${2:?usage: upstream.sh SERIES CACHEDIR TYPE...}
shift 2
MIRROR=https://pkg.opnsense.org/releases/${SERIES}
# sha256 of the upstream release signing key OPNsense-<series>.pub (trust anchor of the image download)
case "${SERIES}" in
26.7) PIN=9f3b76ffef38fb6405595038b324b61043c9a2c375ae5c151d628508e9a845ce ;;
*) echo "upstream.sh: no pinned release key for series ${SERIES}" >&2; exit 1 ;;
esac

mkdir -p "${CACHE}"
cd "${CACHE}"
SUMS=OPNsense-${SERIES}-checksums-amd64.sha256
for F in "${SUMS}" "${SUMS}.sig" "OPNsense-${SERIES}.pub"; do
	[ -s "${F}" ] || curl -sSf --retry 3 -o "${F}" "${MIRROR}/${F}"
done
[ "$(sha256sum "OPNsense-${SERIES}.pub" | cut -d' ' -f1)" = "${PIN}" ] || {
	echo "upstream.sh: OPNsense-${SERIES}.pub does not match the pinned release key" >&2; exit 1; }
SIG=$(mktemp)
trap 'rm -f "${SIG}"' EXIT
openssl base64 -d -in "${SUMS}.sig" -out "${SIG}"
openssl dgst -sha256 -verify "OPNsense-${SERIES}.pub" -signature "${SIG}" "${SUMS}" > /dev/null || {
	echo "upstream.sh: signature of ${SUMS} is invalid" >&2; exit 1; }

for TYPE in "$@"; do
	case "${TYPE}" in
	dvd) IMG=OPNsense-${SERIES}-dvd-amd64.iso.bz2 ;;
	serial|vga|nano) IMG=OPNsense-${SERIES}-${TYPE}-amd64.img.bz2 ;;
	*) echo "upstream.sh: unknown image type ${TYPE}" >&2; exit 2 ;;
	esac
	WANT=$(sed -n "s/^SHA256 (${IMG}) = //p" "${SUMS}")
	[ -n "${WANT}" ] || { echo "upstream.sh: no checksum for ${IMG}" >&2; exit 1; }
	[ -s "${IMG}" ] || curl -sSf --retry 3 -o "${IMG}" "${MIRROR}/${IMG}"
	if [ "$(sha256sum "${IMG}" | cut -d' ' -f1)" != "${WANT}" ]; then
		rm -f "${IMG}"
		echo "upstream.sh: ${IMG}: sha256 mismatch (removed)" >&2
		exit 1
	fi
	echo "${IMG}: signed checksum ${WANT} verified"
done
