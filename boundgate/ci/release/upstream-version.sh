#!/bin/sh
# The version of the upstream core package the upstream repository ships for a series (releases and hotfixes,
# e.g. 26.7.10p1), read from the repository catalogue.
#
#   upstream-version.sh [SERIES] [ABI]       (defaults 26.7, FreeBSD:15:amd64)
#
# The version only decides when a merge is due; the code itself comes from the upstream git repository.
set -eu
SERIES=${1:-26.7}
ABI=${2:-FreeBSD:15:amd64}
URL="https://pkg.opnsense.org/${ABI}/${SERIES}/latest/packagesite.pkg"
TMP=$(mktemp -d)
trap 'rm -rf "${TMP}"' EXIT
curl -sSf --retry 3 -o "${TMP}/packagesite.pkg" "${URL}"
tar -xf "${TMP}/packagesite.pkg" -C "${TMP}" packagesite.yaml
VERSION=$(jq -r 'select(.name == "opnsense") | .version' "${TMP}/packagesite.yaml" | head -n 1)
echo "${VERSION}" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)?(_[0-9]+|p[0-9]+)*$' || {
	echo "unexpected upstream core version '${VERSION}' in ${URL}" >&2
	exit 1
}
echo "${VERSION}"
