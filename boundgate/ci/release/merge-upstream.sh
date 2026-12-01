#!/bin/sh
# Merge the newest upstream release of the series into the product branch and push it. On a conflict
# nothing is pushed: an issue "Merge conflict with upstream <tag>" (label upstream-conflict) lists the
# conflicting files and the run fails.
#
# Environment: SERIES, BRANCH, UPSTREAM, GH_TOKEN, GITHUB_REPOSITORY. Output (GITHUB_OUTPUT): merged=<tag>|""
set -eu

OUTPUT=${GITHUB_OUTPUT:-/dev/null}
git remote get-url upstream > /dev/null 2>&1 || git remote add upstream "${UPSTREAM}"
git fetch -q --no-tags upstream "+refs/tags/${SERIES}*:refs/tags/${SERIES}*"
PATTERN="^$(echo "${SERIES}" | sed 's/\./\\./g')\\.[0-9]+$"
LATEST=$(git tag -l "${SERIES}*" | grep -E "${PATTERN}" | sort -V | tail -n 1)
[ -n "${LATEST}" ] || { echo "no upstream release tag of ${SERIES}"; echo "merged=" >> "${OUTPUT}"; exit 0; }

if git merge-base --is-ancestor "${LATEST}" HEAD; then
	echo "upstream ${LATEST} is already merged"
	echo "merged=" >> "${OUTPUT}"
	exit 0
fi

echo "merging upstream ${LATEST}"
if ! git merge --no-ff --no-edit -m "Merge upstream release ${LATEST}" "${LATEST}"; then
	FILES=$(git diff --name-only --diff-filter=U)
	git merge --abort
	TITLE="Merge conflict with upstream ${LATEST}"
	BODY=$(printf '%s\n\n%s\n\n%s\n%s\n\n%s\n' \
	    "The release pipeline could not merge upstream release \`${LATEST}\` into \`${BRANCH}\` automatically." \
	    "Conflicting files:" \
	    "$(echo "${FILES}" | sed 's/^/- `/; s/$/`/')" \
	    "" \
	    "Resolve the conflict on a branch (\`git merge ${LATEST}\`, see boundgate/STOCK_CHANGES.md for the reason of every changed upstream file) and merge it into \`${BRANCH}\`; the next pipeline run releases it. Run: ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID:-}")
	gh label create upstream-conflict -R "${GITHUB_REPOSITORY}" --color D93F0B \
	    --description "An upstream release does not merge cleanly" 2> /dev/null || true
	NUM=$(gh issue list -R "${GITHUB_REPOSITORY}" --state open --search "in:title \"${TITLE}\"" \
	    --json number,title --jq "[.[] | select(.title == \"${TITLE}\")][0].number // empty")
	if [ -n "${NUM}" ]; then
		gh issue comment "${NUM}" -R "${GITHUB_REPOSITORY}" --body "${BODY}"
	else
		gh issue create -R "${GITHUB_REPOSITORY}" --title "${TITLE}" --label upstream-conflict --body "${BODY}"
	fi
	echo "::error::merge conflict with upstream ${LATEST}: ${FILES}"
	exit 1
fi
git push origin "HEAD:${BRANCH}"
echo "merged=${LATEST}" >> "${OUTPUT}"
