#!/bin/sh
# Build the boundgate core package: the steps of the upstream Makefile's "package" target, run
# with the product values of product.mk, minus the paths listed in exclude.list.
#
#   boundgate/package/build.sh CORE_VERSION=2026.12.011530 [VAR=value ...]
#
# Runs on the FreeBSD build machine (BSD make, pkg). VAR=value arguments are passed to every make
# call. The package is written to the Makefile's PKGDIR (work/pkg).
#
# DEPS_FROM_REPO=1: the dependencies are not installed on the build machine; their versions and
# origins for the package manifest are read from the configured repositories (pkg rquery), which
# must be the package set the firewalls install from (the upstream series repository plus the
# product's own packages).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$(cd "${HERE}/../.." && pwd)
cd "${CORE}"

PKGARG=
if [ "${DEPS_FROM_REPO:-0}" = 1 ]; then
	PKGARG="PKG=${HERE}/pkg-rquery.sh"
fi

# The Makefile's sub-makes (metadata, manifest, install) read only the Makefile: hand the product values
# to them through the environment, which the Makefile's "?=" defaults respect.
for VAR in $(sed -n 's/^\(CORE_[A-Z_]*\)?=.*/\1/p' "${HERE}/product.mk"); do
	# shellcheck disable=SC2034
	# with the command line values (CORE_PYTHON, CORE_ABI ...), whether or not make expands -V
	# shellcheck disable=SC2068
	VAL=$(make -f "${HERE}/product.mk" $@ -V "${VAR}")
	eval "${VAR}=\${VAL}"
	# shellcheck disable=SC2163
	export "${VAR}"
done

mk()
{
	# shellcheck disable=SC2086
	make -f boundgate/package/product.mk -f Makefile ${PKGARG} "$@"
}

ARGS="$*"
WRKSRC=$(mk ${ARGS} -V '${WRKSRC}')
PKGDIR=$(mk ${ARGS} -V '${PKGDIR}')
LOCALBASE=$(mk ${ARGS} -V '${LOCALBASE}')
NAME=$(mk ${ARGS} -V '${CORE_NAME}-${CORE_PKGVERSION}')

mk ${ARGS} lint-plist manifest-check package-check clean-wrksrc

for DEP in $(mk ${ARGS} -V '${CORE_DEPENDS}'); do
	if [ "${DEPS_FROM_REPO:-0}" = 1 ]; then
		[ -n "$(pkg rquery -U '%n' "${DEP}")" ] || { echo ">>> Dependency not in any repository: ${DEP}" >&2; exit 1; }
	else
		pkg info "${DEP}" > /dev/null 2>&1 || pkg install -yfA "${DEP}"
	fi
done

echo ">>> Staging files for ${NAME}"
mk ${ARGS} DESTDIR="${WRKSRC}" install

# drop the excluded paths from the staged tree
PATTERNS=$(mktemp -t boundgate-exclude)
trap 'rm -f "${PATTERNS}"' EXIT
while IFS= read -r ENTRY; do
	case "${ENTRY}" in
	''|'#'*)
		continue
		;;
	esac
	rm -rf "${WRKSRC:?}${LOCALBASE}/${ENTRY}"
	echo "${LOCALBASE}/${ENTRY}" >> "${PATTERNS}"
done < "${HERE}/exclude.list"

echo ">>> Generating metadata for ${NAME}"
mk ${ARGS} DESTDIR="${WRKSRC}" metadata

# and from the packing list (an entry matches the path itself or anything below it)
awk 'NR == FNR { ex[++n] = $0; next }
    { for (i = 1; i <= n; i++) if ($0 == ex[i] || index($0, ex[i] "/") == 1) next; print }' \
    "${PATTERNS}" "${WRKSRC}/plist" > "${WRKSRC}/plist.new"
mv "${WRKSRC}/plist.new" "${WRKSRC}/plist"

# the country database of Geo Blocking (geoip.py, DB-IP IP to Country Lite, CC BY 4.0): BG_GEOIP names the file
# geoip.py wrote; the GeoIP alias updater reads it while no other GeoIP source is configured
if [ -n "${BG_GEOIP:-}" ]; then
	GEODIR=${LOCALBASE}/share/boundgate
	mkdir -p "${WRKSRC}${GEODIR}"
	cp "${BG_GEOIP}" "${WRKSRC}${GEODIR}/geoip-country-lite.csv.gz"
	chmod 644 "${WRKSRC}${GEODIR}/geoip-country-lite.csv.gz"
	cat > "${WRKSRC}${GEODIR}/geoip-country-lite.LICENSE" <<'LICENSE'
geoip-country-lite.csv.gz: IP Geolocation by DB-IP (https://db-ip.com), "IP to Country Lite" database,
licensed under the Creative Commons Attribution 4.0 International License
(https://creativecommons.org/licenses/by/4.0/). Converted from address ranges to networks.
LICENSE
	chmod 644 "${WRKSRC}${GEODIR}/geoip-country-lite.LICENSE"
	printf '%s\n' "${GEODIR}/geoip-country-lite.csv.gz" "${GEODIR}/geoip-country-lite.LICENSE" >> "${WRKSRC}/plist"
fi

# the product theme must be the only theme left
THEMES=$(cd "${WRKSRC}${LOCALBASE}/opnsense/www/themes" && ls)
if [ "${THEMES}" != "slate" ]; then
	echo ">>> Expected only the slate theme, found: ${THEMES}" >&2
	exit 1
fi

echo ">>> Packaging files for ${NAME}"
mkdir -p "${PKGDIR}"
PORTSDIR="${CORE}" pkg create -v -m "${WRKSRC}" -r "${WRKSRC}" -p "${WRKSRC}/plist" -o "${PKGDIR}"
