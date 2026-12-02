#!/bin/sh
# Build every Boundgate package of one platform series on a FreeBSD build machine (CI: a FreeBSD
# VM of the series' base release). Nothing of the upstream package set is installed except the
# build tools of the extra packages (python, krb5); the core package's dependency versions are
# read from the upstream series repository.
#
#   boundgate/ci/build-packages.sh VERSION SERIES OUTDIR
#
# Environment (from the CI runner, which has the git history): CORE_HASH, CORE_TREE,
# CORE_UPSTREAM_VERSION. Writes OUTDIR/*.pkg and OUTDIR/packages.txt.
set -eu

VERSION=${1:?usage: build-packages.sh VERSION SERIES OUTDIR}
SERIES=${2:?usage: build-packages.sh VERSION SERIES OUTDIR}
OUT=${3:?usage: build-packages.sh VERSION SERIES OUTDIR}
: "${CORE_HASH:?}" "${CORE_TREE:?}" "${CORE_UPSTREAM_VERSION:?}"

HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "${HERE}/../.." && pwd)
mkdir -p "${OUT}"
OUT=$(cd "${OUT}" && pwd)

step()
{
	echo
	echo "==> ${*}"
}

step "Version ordering (pkg version -t)"
# versions are YYYY.MM.DDHHMM: pkg compares every component as a number, so the fixed six digit day + time
# component must order across minutes, hours, days, months and years, and above upstream style versions
PREV=
for V in 26.7.10 26.7.10p1 27.1 2026.12.010000 2026.12.010959 2026.12.011000 2026.12.011530 2026.12.012359 \
    2026.12.020000 2026.12.092359 2026.12.100000 2026.12.312359 2027.01.010000 2027.01.010000_1 2027.02.280001 \
    2028.02.290000 "${VERSION}"; do
	if [ -n "${PREV}" ] && [ "${V}" != "${VERSION}" ]; then
		R=$(pkg version -t "${PREV}" "${V}")
		[ "${R}" = "<" ] || { echo "pkg orders ${PREV} ${R} ${V}, expected <" >&2; exit 1; }
	fi
	PREV=${V}
done
R=$(pkg version -t 2026.12.011530 "${VERSION}")
[ "${R}" != ">" ] || { echo "version ${VERSION} orders below 2026.12.011530" >&2; exit 1; }
echo "ordering as expected"

step "Package repositories: upstream ${SERIES} only"
mkdir -p /usr/local/etc/pkg/repos /usr/local/etc/pkg/fingerprints
# every FreeBSD repository off (FreeBSD 15 names them FreeBSD-ports, FreeBSD-ports-kmods, FreeBSD-base)
for R in $(pkg -vv | sed -n 's/^  \([A-Za-z0-9_-]*\): {$/\1/p') FreeBSD FreeBSD-ports FreeBSD-ports-kmods FreeBSD-base; do
	case "${R}" in OPNsense|BoundgateBuild) continue ;; esac
	echo "${R}: { enabled: no }"
done | sort -u > /usr/local/etc/pkg/repos/zz-no-freebsd.conf
cat /usr/local/etc/pkg/repos/zz-no-freebsd.conf
rm -rf /usr/local/etc/pkg/fingerprints/OPNsense
cp -R "${TOP}/src/etc/pkg/fingerprints/OPNsense" /usr/local/etc/pkg/fingerprints/
cat > /usr/local/etc/pkg/repos/OPNsense.conf <<CONF
OPNsense: {
  url: "https://pkg.opnsense.org/\${ABI}/${SERIES}/latest",
  signature_type: "fingerprints",
  fingerprints: "/usr/local/etc/pkg/fingerprints/OPNsense",
  priority: 11,
  enabled: yes
}
CONF
pkg update -f
pkg -vv | sed -n '/^Repositories:/,$p'
UPSTREAM_CORE=$(pkg rquery -U -r OPNsense '%v' opnsense)
echo "upstream core package in the repository: opnsense-${UPSTREAM_CORE}"

# PHP and Python flavours of the series, from the upstream core package's dependencies
CORE_PHP=$(pkg rquery -U -r OPNsense '%dn' opnsense | sed -n 's/^php\([0-9]*\)-phalcon$/\1/p')
CORE_PYTHON=$(pkg rquery -U -r OPNsense '%dn' opnsense | sed -n 's/^py\([0-9]*\)-requests$/\1/p')
[ -n "${CORE_PHP}" ] && [ -n "${CORE_PYTHON}" ] || { echo "cannot determine PHP / Python flavour" >&2; exit 1; }
PYTHON=/usr/local/bin/python${CORE_PYTHON%??}.${CORE_PYTHON#?}
echo "PHP ${CORE_PHP}, Python ${CORE_PYTHON} (${PYTHON})"

step "Build tools"
# pkg itself first: a different pkg version in the repository ends the first run after its own upgrade
env ASSUME_ALWAYS_YES=yes pkg install -r OPNsense pkg || true
# (libwebsockets, json-c, libuv: headers and libraries ttyd is compiled against)
env ASSUME_ALWAYS_YES=yes pkg install -r OPNsense "python${CORE_PYTHON}" krb5 ca_root_nss libwebsockets json-c libuv
for T in "python${CORE_PYTHON}" krb5 ca_root_nss libwebsockets json-c libuv; do
	pkg info -e "${T}" || { echo "build tool ${T} is not installed" >&2; exit 1; }
done
export SSL_CERT_FILE=/usr/local/share/certs/ca-root-nss.crt
"${PYTHON}" -V

step "Extra packages (boundgate/ports)"
PYTHON=${PYTHON} sh "${TOP}/boundgate/ports/winrm/build.sh" "${OUT}"
PYTHON=${PYTHON} sh "${TOP}/boundgate/ports/maxminddb/build.sh" "${OUT}"
PYTHON=${PYTHON} sh "${TOP}/boundgate/ports/openvpn-auth-oauth2/build.sh" "${OUT}"
PYTHON=${PYTHON} sh "${TOP}/boundgate/ports/ttyd/build.sh" "${OUT}"
rm -rf "${OUT}/wheels"

step "boundgate-repo"
sh "${TOP}/boundgate/bootstrap/build.sh" "${VERSION}" "${SERIES}" "${OUT}"

step "Local repository of the packages built so far (dependency versions of the core package)"
LOCAL=$(mktemp -d -t boundgate-local)
cp "${OUT}"/*.pkg "${LOCAL}/"
pkg repo "${LOCAL}"
cat > /usr/local/etc/pkg/repos/BoundgateBuild.conf <<CONF
BoundgateBuild: {
  url: "file://${LOCAL}",
  signature_type: "none",
  priority: 20,
  enabled: yes
}
CONF
pkg update -f

step "Core package boundgate-${VERSION}"
cd "${TOP}"
# country database of Geo Blocking, shipped in the core package (boundgate/package/geoip.py)
GEOIP_DB=$(mktemp -d -t boundgate-geoip)/geoip-country-lite.csv.gz
"${PYTHON}" -I boundgate/package/geoip.py "${GEOIP_DB}"
BG_GEOIP=${GEOIP_DB} DEPS_FROM_REPO=1 sh boundgate/package/build.sh \
    CORE_VERSION="${VERSION}" CORE_ABI="${SERIES}" CORE_SERIES="${SERIES}" \
    CORE_PHP="${CORE_PHP}" CORE_PYTHON="${CORE_PYTHON}" CORE_ARCH=amd64 \
    CORE_HASH="${CORE_HASH}" CORE_TREE="${CORE_TREE}" CORE_UPSTREAM_VERSION="${CORE_UPSTREAM_VERSION}"
ls -l work/pkg
CORE_PKG=$(find work/pkg -name 'boundgate-[0-9]*.pkg' | head -n 1)
[ -n "${CORE_PKG}" ] || { echo "no core package in work/pkg" >&2; exit 1; }
[ "$(basename "${CORE_PKG}")" = "boundgate-${VERSION}.pkg" ] || { echo "unexpected core package ${CORE_PKG}" >&2; exit 1; }
cp "${CORE_PKG}" "${OUT}/"
rm -f /usr/local/etc/pkg/repos/BoundgateBuild.conf
rm -rf "${LOCAL}"

step "Result"
cd "${OUT}"
: > packages.txt
for P in *.pkg; do
	pkg query -F "${P}" '%n %v %At=%Av' | head -1 >> packages.txt || true
	echo "${P} $(pkg query -F "${P}" '%n-%v %q')"
done
pkg info -F "boundgate-${VERSION}.pkg" | head -20
pkg query -F "boundgate-${VERSION}.pkg" '%dn-%dv' | sort > core-depends.txt
echo "core package dependencies: $(wc -l < core-depends.txt)"
echo "upstream ${UPSTREAM_CORE}" > upstream.txt
