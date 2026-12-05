#!/bin/sh
#
# Content check: the product must not carry the names of the reference firewall's vendor
# (company, product and service names, also as identifiers, CSS classes or config keys).
#
# Second part (brand-text-check.py --vendors): the names of other firewall and VPN vendors must not
# appear in user-visible text of the shipped files of a tree with src/ (GUI, API, console, man pages,
# templates). Factual names (protocol attributes, catalogues of real services and devices) are listed
# in vendor-text.allow.
#
# usage: content-check.sh [ROOT ...]
#   ROOT defaults to the core tree this script lives in, plus ../os-policy next to it
#   while the plugin is still a separate tree. Paths listed in content-check.allow
#   (shell globs relative to ROOT) are skipped. Exit 0: clean, 1: names found, 2: usage.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$(cd "${HERE}/../.." && pwd)
ALLOW="${HERE}/content-check.allow"

if [ $# -eq 0 ]; then
	set -- "${CORE}"
	if [ -d "${CORE}/../os-policy" ]; then
		set -- "$@" "$(cd "${CORE}/../os-policy" && pwd)"
	fi
fi

# "forti" followed by anything but the endings of ordinary words and identifiers
# (fortify, fortification, fortified, fortitude, forties, fortieth, fortissimo, getPixelForTick)
PATTERN='forti(?!(fy|fi(c|ed|er|es)|tude|es\b|eth|ssimo|ck))'

allowed()
{
	[ -f "${ALLOW}" ] || return 1
	while IFS= read -r GLOB; do
		case "${GLOB}" in
		''|'#'*)
			continue
			;;
		esac
		# shellcheck disable=SC2254
		case "$1" in
		${GLOB})
			return 0
			;;
		esac
	done < "${ALLOW}"
	return 1
}

FOUND=0
for ROOT in "$@"; do
	[ -d "${ROOT}" ] || { echo "content-check: no such directory: ${ROOT}" >&2; exit 2; }
	ROOT=$(cd "${ROOT}" && pwd)
	# cheap pre-filter (text files only, -I), then the exact pattern per line
	CANDIDATES=$(cd "${ROOT}" && LC_ALL=C command grep -rIil --exclude-dir='.?*' forti . || true)
	OLDIFS=${IFS}
	IFS='
'
	for FILE in ${CANDIDATES}; do
		REL=${FILE#./}
		allowed "${REL}" && continue
		HITS=$(LC_ALL=C perl -ne 'print "$.: $_" if /'"${PATTERN}"'/i' "${ROOT}/${REL}" | cut -c1-200)
		[ -n "${HITS}" ] || continue
		echo "${ROOT}/${REL}"
		echo "${HITS}" | sed 's/^/    /'
		FOUND=1
	done
	# file and directory names count too (hidden directories such as .git are skipped)
	NAMES=$(cd "${ROOT}" && find . -name '.?*' -prune -o -print | LC_ALL=C perl -ne 'print if m{[^/]*'"${PATTERN}"'[^/]*$}i' || true)
	for NAME in ${NAMES}; do
		REL=${NAME#./}
		allowed "${REL}" && continue
		echo "${ROOT}/${REL}: vendor name in the file name"
		FOUND=1
	done
	IFS=${OLDIFS}
	if [ -d "${ROOT}/src" ] && ! python3 "${HERE}/brand-text-check.py" --vendors "${ROOT}" "${HERE}/vendor-text.allow"; then
		echo "content-check: vendor names in user-visible text of ${ROOT} (see vendor-text.allow)" >&2
		FOUND=1
	fi
done

if [ ${FOUND} -ne 0 ]; then
	echo "content-check: vendor names found (rewrite neutrally, e.g. \"the reference firewall\"," >&2
	echo "or add a justified entry to ${ALLOW})" >&2
	exit 1
fi
echo "content-check: no vendor names in: $*"
