#!/bin/sh
# Release notes (Markdown) of VERSION at SHA: our commit subjects since the previous release, the upstream
# release it includes, the packages and their checksums.
#
# Environment: VERSION, SHA, UPSTREAM_VERSION, PREVIOUS (empty for the first release), SERIES, RUNNER_TEMP
# (packages/SHA256SUMS).
set -eu

SUMS=${RUNNER_TEMP:-.}/packages/SHA256SUMS
UPSTREAM_URL=https://github.com/opnsense/core/releases/tag/${UPSTREAM_VERSION}

echo "Boundgate ${VERSION}, platform ${SERIES}."
echo
echo "Includes upstream OPNsense ${UPSTREAM_VERSION} (${UPSTREAM_URL})."
if [ -n "${PREVIOUS}" ]; then
	PREV_UPSTREAM=$(git describe --tags --abbrev=0 --match "${SERIES}*" "${PREVIOUS}")
	if [ "${PREV_UPSTREAM}" != "${UPSTREAM_VERSION}" ]; then
		echo "The previous release was based on OPNsense ${PREV_UPSTREAM}."
	fi
fi
echo
echo "## Changes"
echo
if [ -n "${PREVIOUS}" ]; then
	RANGE="${PREVIOUS}..${SHA}"
else
	RANGE="${UPSTREAM_VERSION}..${SHA}"
fi
# our commits only: upstream commits are reachable from the upstream release tag
CHANGES=$(git log --no-merges --format='- %s' "${RANGE}" --not "${UPSTREAM_VERSION}" -- . \
    ':(exclude).github' ':(exclude)boundgate/docs-internal' | head -n 300)
if [ -n "${CHANGES}" ]; then
	echo "${CHANGES}"
else
	echo "- Upstream update only."
fi
echo
echo "## Packages"
echo
echo "| Package | SHA-256 |"
echo "|---|---|"
while read -r SUM FILE; do
	echo "| \`${FILE}\` | \`${SUM}\` |"
done < "${SUMS}"
echo
echo "The packages are published in the signed package repository https://pkg.boundgate.org/ (series ${SERIES})."
