#!/bin/sh
# Build the boundgate-repo package: repository configuration and signing key fingerprints of
# pkg.boundgate.org (/usr/local/etc/pkg/repos/Boundgate.conf, /usr/local/etc/pkg/fingerprints/Boundgate).
#
#   boundgate/bootstrap/build.sh VERSION SERIES OUTDIR
#
# Runs on the FreeBSD build machine (pkg(8)). The package is ABI independent (FreeBSD:<major>:*).
set -eu

VERSION=${1:?usage: build.sh VERSION SERIES OUTDIR}
SERIES=${2:?usage: build.sh VERSION SERIES OUTDIR}
OUT=${3:?usage: build.sh VERSION SERIES OUTDIR}
HERE=$(cd "$(dirname "$0")" && pwd)

echo "${VERSION}" | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{6}$' || { echo "invalid version: ${VERSION}" >&2; exit 1; }
echo "${SERIES}" | grep -Eq '^[0-9]+\.[0-9]+$' || { echo "invalid series: ${SERIES}" >&2; exit 1; }

WORK=$(mktemp -d -t boundgate-repo)
trap 'rm -rf "${WORK}"' EXIT
STAGE=${WORK}/stage
mkdir -p "${STAGE}/usr/local" "${OUT}"
cp -R "${HERE}/files/" "${STAGE}/usr/local/"
mkdir -p "${STAGE}/usr/local/etc/pkg/fingerprints/Boundgate/revoked"
sed -i '' "s/%%SERIES%%/${SERIES}/g" "${STAGE}/usr/local/etc/pkg/repos/Boundgate.conf"
find "${STAGE}" -name '.*' -type f -delete

ABI="$(pkg config abi | cut -d: -f1-2):*"

cat > "${WORK}/+MANIFEST" <<MANIFEST
name: boundgate-repo
version: "${VERSION}"
origin: boundgate/boundgate-repo
comment: "Boundgate package repository configuration and keys"
desc: "Repository configuration and signing key fingerprints of the Boundgate package repository (pkg.boundgate.org)."
maintainer: "363544201+boundgate@users.noreply.github.com"
www: "https://boundgate.org/"
prefix: /usr/local
abi: "${ABI}"
licenselogic: single
licenses: [ "BSD2CLAUSE" ]
categories: [ "ports-mgmt" ]
MANIFEST

(
	cd "${STAGE}"
	find usr -type f | sort | sed 's|^|/|'
	find usr/local/etc/pkg/fingerprints/Boundgate -type d | sort | sed 's|^|@dir /|'
) > "${WORK}/plist"

pkg create -M "${WORK}/+MANIFEST" -p "${WORK}/plist" -r "${STAGE}" -o "${OUT}"
ls -l "${OUT}/boundgate-repo-${VERSION}.pkg"
