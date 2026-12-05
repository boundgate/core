#!/bin/sh
# Promote a Feature build to the Mature release, without rebuilding: the GitHub release of the build becomes a
# full release marked Latest, titled "Boundgate <version>M (Mature)", with release notes that list every change
# since the previous Mature release. boundgate/pkg then points its Mature channel at it.
#
#   promote.sh [VERSION]      VERSION: YYYY.MM.DDHHMM or vYYYY.MM.DDHHMM; empty: the newest build
#
# Only a build that passed the pipeline exists as a release, so every build may be promoted; it must be newer
# than the current Mature release. Promoting the current Mature release again changes nothing.
#
# Environment: GH_TOKEN, GITHUB_REPOSITORY, SERIES; GITHUB_OUTPUT (version, tag, previous). Runs in a clone of
# the product branch with all tags.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUTPUT=${GITHUB_OUTPUT:-/dev/null}
TAGRX='^v[0-9]{4}[.][0-9]{2}[.][0-9]{6}$'
REQ=${1:-}

if [ -z "${REQ}" ]; then
	TAG=$(sh "${HERE}/channel.sh" build)
	[ -n "${TAG}" ] || { echo "::error::there is no build to promote"; exit 1; }
else
	TAG=v${REQ#v}
fi
echo "${TAG}" | grep -Eq "${TAGRX}" || { echo "::error::invalid version ${REQ}"; exit 1; }
VERSION=${TAG#v}

INFO=$(gh release view "${TAG}" -R "${GITHUB_REPOSITORY}" --json isPrerelease,isDraft,assets) || {
	echo "::error::${TAG} is not a build of this repository"; exit 1; }
[ "$(echo "${INFO}" | jq -r .isDraft)" = false ] || { echo "::error::${TAG} is a draft"; exit 1; }

MATURE=$(sh "${HERE}/channel.sh" mature)
{ echo "version=${VERSION}"; echo "tag=${TAG}"; echo "previous=${MATURE}"; } >> "${OUTPUT}"
if [ "$(echo "${INFO}" | jq -r .isPrerelease)" = false ]; then
	if [ "${MATURE}" = "${TAG}" ]; then
		echo "${TAG} is the Mature release already"
		exit 0
	fi
	echo "::error::${TAG} is an earlier Mature release (current: ${MATURE})"
	exit 1
fi
if [ -n "${MATURE}" ] && [ "$(printf '%s\n%s\n' "${MATURE#v}" "${VERSION}" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" != "${VERSION}" ]; then
	echo "::error::${TAG} is older than the Mature release ${MATURE}"
	exit 1
fi

# release notes from the build's own tree (the notes script of this branch), changes since the previous Mature
# release; the download table needs the file sizes only
WORK=$(mktemp -d)
trap 'git worktree remove --force "${WORK}/tree" > /dev/null 2>&1 || true; rm -rf "${WORK}"' EXIT
git worktree add -q --detach "${WORK}/tree" "${TAG}"
mkdir -p "${WORK}/tree/boundgate/ci/release" "${WORK}/assets"
cp "${HERE}"/*.sh "${HERE}/allowed_signers" "${WORK}/tree/boundgate/ci/release/"
echo "${INFO}" | jq -r '.assets[] | "\(.size) \(.name)"' | while read -r SIZE NAME; do
	case "${NAME}" in */*|.*) continue ;; esac
	truncate -s "${SIZE}" "${WORK}/assets/${NAME}"
done
SHA=$(git rev-parse "${TAG}^{commit}")
(
	cd "${WORK}/tree"
	VERSION=${VERSION} SHA=${SHA} PREVIOUS=${MATURE} CHANNEL=mature ASSETS=${WORK}/assets \
	UPSTREAM_VERSION=$(sh boundgate/ci/release/upstream-record.sh version) \
	    sh boundgate/ci/release/notes.sh
) > "${WORK}/notes.md"
cat "${WORK}/notes.md"

gh release edit "${TAG}" -R "${GITHUB_REPOSITORY}" --prerelease=false --latest \
    --title "Boundgate ${VERSION}M (Mature)" --notes-file "${WORK}/notes.md" > /dev/null
echo "${TAG} is the Mature release (previous: ${MATURE:-none})"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	echo "Promoted ${VERSION} to the Mature release ${VERSION}M (previous: ${MATURE:-none})" >> "${GITHUB_STEP_SUMMARY}"
fi
