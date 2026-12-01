#!/bin/sh
# Is there anything to release, and under which version?
#
# A release is made when the product branch has changes since the last full release (v*) outside
# .github/ and boundgate/docs-internal/, or when there is no release yet. The version is
# YYYY.MM.DDHHMM: UTC date, hour and minute of this step (the concurrency group allows one release run at
# a time; if a tag for that minute exists, the next minute is used, at most 3 tries).
#
# Output (GITHUB_OUTPUT): release=true|false, version, sha, upstream (upstream release merged), previous
set -eu

OUTPUT=${GITHUB_OUTPUT:-/dev/stdout}
SHA=$(git rev-parse HEAD)
UPSTREAM_VERSION=$(git describe --tags --abbrev=0 --match "${SERIES}*" HEAD)
# the last full release (pre-releases for the testing channel do not count)
PREVIOUS=$(gh release list -R "${GITHUB_REPOSITORY}" --exclude-drafts --exclude-pre-releases --limit 50 \
    --json tagName --jq '[.[].tagName | select(test("^v[0-9]{4}[.][0-9]{2}[.][0-9]{6}$"))] | sort | last // empty')

RELEASE=false
if [ -z "${PREVIOUS}" ]; then
	echo "no release yet"
	RELEASE=true
elif [ -n "$(git diff --name-only "${PREVIOUS}" HEAD -- . ':(exclude).github' ':(exclude)boundgate/docs-internal')" ]; then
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
