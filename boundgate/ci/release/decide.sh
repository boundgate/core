#!/bin/sh
# Is there anything to release, and under which version?
#
# A release is made when the product branch has changes since the last full release (v*) in what is
# shipped (source, packaging, extra packages, upstream record, image build), or when there is no release yet. The version is
# YYYY.MM.DDHHMM: UTC date, hour and minute of this step (the concurrency group allows one release run at
# a time; if a tag for that minute exists, the next minute is used, at most 3 tries).
#
# Output (GITHUB_OUTPUT): release=true|false, version, sha, upstream (upstream release merged), previous
set -eu

OUTPUT=${GITHUB_OUTPUT:-/dev/stdout}
SHA=$(git rev-parse HEAD)
UPSTREAM_VERSION=$(sh "$(dirname "$0")/upstream-record.sh" version)
# the last full release (pre-releases for the testing channel do not count)
PREVIOUS=$(gh release list -R "${GITHUB_REPOSITORY}" --exclude-drafts --exclude-pre-releases --limit 50 \
    --json tagName --jq '[.[].tagName | select(test("^v[0-9]{4}[.][0-9]{2}[.][0-9]{6}$"))] | sort | last // empty')

RELEASE=false
if [ -z "${PREVIOUS}" ]; then
	echo "no release yet"
	RELEASE=true
# only what ends up in the packages or the images counts (source, packaging, extra packages, the upstream
# record, image build); CI, release tooling, tests and design notes alone make no release
elif [ -n "$(git diff --name-only "${PREVIOUS}" HEAD -- src contrib Mk plist '+*' boundgate/package \
    boundgate/bootstrap boundgate/ports boundgate/UPSTREAM boundgate/ci/image boundgate/ci/build-packages.sh)" ]; then
	echo "changes since ${PREVIOUS}:"
	git log --oneline --no-merges "${PREVIOUS}..HEAD" | head -n 50
	RELEASE=true
else
	echo "nothing to release since ${PREVIOUS}"
fi

tag_exists()
{
	git rev-parse -q --verify "refs/tags/v${1}" > /dev/null || \
	    git ls-remote --exit-code --tags origin "refs/tags/v${1}" > /dev/null 2>&1
}
# a tag for this minute exists already: wait for the next minute and try again (at most 3 times)
TRY=1
VERSION=$(date -u +%Y.%m.%d%H%M)
while tag_exists "${VERSION}"; do
	if [ "${TRY}" -ge 3 ]; then
		echo "::error::tag v${VERSION} exists already and no free minute was found after ${TRY} tries"
		exit 1
	fi
	echo "tag v${VERSION} exists already, waiting for the next minute"
	sleep $((60 - $(date -u +%S | sed 's/^0//') + 3))
	TRY=$((TRY + 1))
	VERSION=$(date -u +%Y.%m.%d%H%M)
done
# versions must only ever increase: refuse a version that is not newer than the highest release tag
# (guards against a wrong clock on the build machine; the version is always UTC)
HIGHEST=$(git tag -l 'v[0-9]*' | sed 's/^v//' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
if [ -n "${HIGHEST}" ] && { [ "$(printf '%s\n%s\n' "${HIGHEST}" "${VERSION}" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" != "${VERSION}" ] || [ "${HIGHEST}" = "${VERSION}" ]; }; then
	echo "::error::version ${VERSION} (UTC) is not newer than the latest release ${HIGHEST}; check the build machine's clock"
	exit 1
fi

{
	echo "release=${RELEASE}"
	echo "version=${VERSION}"
	echo "sha=${SHA}"
	echo "upstream=${UPSTREAM_VERSION}"
	echo "previous=${PREVIOUS}"
} >> "${OUTPUT}"
echo "release=${RELEASE} version=${VERSION} commit=${SHA} upstream=${UPSTREAM_VERSION} previous=${PREVIOUS:-none}"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	echo "Release: ${RELEASE}, candidate ${VERSION} (${SHA}), upstream ${UPSTREAM_VERSION}, previous ${PREVIOUS:-none}" \
	    >> "${GITHUB_STEP_SUMMARY}"
fi
