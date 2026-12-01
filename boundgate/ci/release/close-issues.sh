#!/bin/sh
# After a successful release: close the "Upstream release X available" issues whose release is part of it
# and the open "Release pipeline failed" issue.
#
# Environment: VERSION, SHA, GH_TOKEN, GITHUB_REPOSITORY
set -eu
TAG=v${VERSION}
URL=${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/releases/tag/${TAG}
gh issue list -R "${GITHUB_REPOSITORY}" --state open --search 'in:title "Upstream release"' \
    --json number,title --jq '.[] | "\(.number) \(.title)"' |
while read -r NUM TITLE; do
	UP=$(echo "${TITLE}" | sed -n 's/^Upstream release \([0-9.]*\) available$/\1/p')
	[ -n "${UP}" ] || continue
	if git rev-parse -q --verify "refs/tags/${UP}" > /dev/null && git merge-base --is-ancestor "${UP}" "${SHA}"; then
		gh issue close "${NUM}" -R "${GITHUB_REPOSITORY}" --comment "Included in ${TAG}: ${URL}"
	fi
done
gh issue list -R "${GITHUB_REPOSITORY}" --state open --label release-failure --json number --jq '.[].number' |
while read -r NUM; do
	gh issue close "${NUM}" -R "${GITHUB_REPOSITORY}" --comment "The pipeline succeeded again with ${TAG}: ${URL}"
done
