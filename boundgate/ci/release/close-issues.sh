#!/bin/sh
# After a successful release: close the "Upstream release X available" issues whose release is part of it
# and the open "Release pipeline failed" issue.
#
# Environment: VERSION, SHA, GH_TOKEN, GITHUB_REPOSITORY
set -eu
TAG=v${VERSION}
URL=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/releases/tag/${TAG}
BASED=$(sh "$(dirname "$0")/upstream-record.sh" version)
gh issue list -R "${GITHUB_REPOSITORY}" --state open --search 'in:title "Upstream release"' \
    --json number,title --jq '.[] | "\(.number) \(.title)"' |
while read -r NUM TITLE; do
	UP=$(echo "${TITLE}" | sed -n 's/^Upstream release \([0-9][0-9a-z._]*\) available$/\1/p')
	[ -n "${UP}" ] || continue
	# included when the upstream release this release is based on (boundgate/UPSTREAM) is the same or newer
	if [ "$(printf '%s\n%s\n' "${UP}" "${BASED}" | sort -V | tail -n 1)" = "${BASED}" ]; then
		gh issue close "${NUM}" -R "${GITHUB_REPOSITORY}" --comment "Included in ${TAG}: ${URL}"
	fi
done
# an upstream version that failed the tests before is fixed by this release
gh issue list -R "${GITHUB_REPOSITORY}" --state open --label upstream-test-failure --json number,title \
    --jq '.[] | "\(.number) \(.title)"' |
while read -r NUM TITLE; do
	UP=$(echo "${TITLE}" | sed -n 's/^Upstream \([0-9][0-9a-z._]*\) failed tests$/\1/p')
	[ -n "${UP}" ] || continue
	if [ "$(printf '%s\n%s\n' "${UP}" "${BASED}" | sort -V | tail -n 1)" = "${BASED}" ]; then
		gh issue close "${NUM}" -R "${GITHUB_REPOSITORY}" --comment "Passes the tests and is included in ${TAG}: ${URL}"
	fi
done
gh issue list -R "${GITHUB_REPOSITORY}" --state open --label release-failure --json number --jq '.[].number' |
while read -r NUM; do
	gh issue close "${NUM}" -R "${GITHUB_REPOSITORY}" --comment "The pipeline succeeded again with ${TAG}: ${URL}"
done
