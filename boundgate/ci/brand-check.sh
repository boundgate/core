#!/bin/sh
#
# Brand check: shipped files must not send users, reports or requests to upstream project services
# (problem reports, forum, documentation, issue trackers). Every report goes to the Boundgate issue
# tracker; help links point to docs.boundgate.org or are removed (rebrand inventory, sections 7 and 17).
# Factual attribution and developer comments are listed in brand-check.allow.
#
# Second part (brand-text-check.py): the upstream product name "OPNsense" in user-visible text of
# shipped files (volt templates, JavaScript strings, XML labels and help, PHP/Python strings, console
# and rc script output, man pages, configd templates, *.in templates, data files). Identifiers (config root, namespace, paths, the repository name) and comments are
# skipped; attribution and third-party sources are listed in brand-text.allow.
#
# Third part (copied-text-check.py): distinctive phrases of the reference firewall's GUI and documentation
# that were rewritten in our own words once (copied-text.deny, stored as hashes) must not come back.
#
# usage: brand-check.sh [ROOT]   (ROOT defaults to the core tree this script lives in; only src/ is scanned)
# Exit 0: clean, 1: references found, 2: usage.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${1:-${HERE}/../..}" 2> /dev/null && pwd) || { echo "brand-check: no such directory: ${1:-}" >&2; exit 2; }
ALLOW="${HERE}/brand-check.allow"

PATTERN='crash\.opnsense\.org|forum\.opnsense\.org|docs\.opnsense\.org|reddit\.com/r/opnsense|github\.com/opnsense/[A-Za-z0-9_.-]+/issues'

allowed()
{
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
CANDIDATES=$(cd "${ROOT}" && LC_ALL=C grep -rIlE "${PATTERN}" src 2> /dev/null || true)
OLDIFS=${IFS}
IFS='
'
for FILE in ${CANDIDATES}; do
	allowed "${FILE}" && continue
	echo "${FILE}:"
	LC_ALL=C grep -nE "${PATTERN}" "${ROOT}/${FILE}" | cut -c1-200 | sed 's/^/    /'
	FOUND=1
done
IFS=${OLDIFS}

if [ "${FOUND}" -ne 0 ]; then
	echo "brand-check: upstream project services referenced in shipped files (see brand-check.allow)" >&2
fi

if ! python3 "${HERE}/brand-text-check.py" "${ROOT}" "${HERE}/brand-text.allow"; then
	echo "brand-check: upstream product name in user-visible text; use the product name (see brand-text.allow)" >&2
	FOUND=1
fi
if ! python3 "${HERE}/copied-text-check.py" "${HERE}/copied-text.deny" "${ROOT}/src"; then
	echo "brand-check: text copied from the reference firewall; write it in our own words (see copied-text.deny)" >&2
	FOUND=1
fi
exit "${FOUND}"
