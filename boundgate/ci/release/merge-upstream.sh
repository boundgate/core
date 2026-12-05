#!/bin/sh
# Bring the product branch to the release the upstream package repository ships for the series: a release
# (tag, e.g. 26.7.11) is merged as its tag, a hotfix (e.g. 26.7.10p1, no public tag) as upstream stable/<series>
# at this moment, which carries the hotfix commits. The merge and the updated record boundgate/UPSTREAM go to
# the branch sync/<version>, never straight to the product branch: the release job fast-forwards the product
# branch only after the tests passed. On a conflict nothing is pushed: an issue "Merge conflict with upstream
# <version>" (label upstream-conflict) lists the conflicting files and the run fails.
#
# Environment: SERIES, BRANCH, UPSTREAM, GH_TOKEN, GITHUB_REPOSITORY; UPSTREAM_TARGET (optional: version to
# merge instead of the shipped one). Output (GITHUB_OUTPUT): merged=<version>|"", source=<description>
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUTPUT=${GITHUB_OUTPUT:-/dev/null}
TARGET=${UPSTREAM_TARGET:-$(sh "${HERE}/upstream-version.sh" "${SERIES}")}
CURRENT=$(sh "${HERE}/upstream-record.sh" version)
echo "upstream ships ${TARGET}, this tree is based on ${CURRENT}"

if [ "${TARGET}" = "${CURRENT}" ]; then
	echo "merged=" >> "${OUTPUT}"
	exit 0
fi
if [ "$(printf '%s\n%s\n' "${CURRENT}" "${TARGET}" | sort -V | tail -n 1)" != "${TARGET}" ]; then
	echo "upstream ${TARGET} is older than ${CURRENT}: nothing to merge"
	echo "merged=" >> "${OUTPUT}"
	exit 0
fi

git remote get-url upstream > /dev/null 2>&1 || git remote add upstream "${UPSTREAM}"
git fetch -q --no-tags upstream "+refs/tags/${SERIES}*:refs/tags/${SERIES}*" \
    "+refs/heads/stable/${SERIES}:refs/remotes/upstream/stable/${SERIES}"
if git rev-parse -q --verify "refs/tags/${TARGET}" > /dev/null; then
	REF="refs/tags/${TARGET}"
	COMMIT=$(git rev-parse "${REF}^{commit}")
	SOURCE="tag ${TARGET}"
else
	BASE=$(echo "${TARGET}" | sed 's/[p_].*$//')
	git rev-parse -q --verify "refs/tags/${BASE}" > /dev/null || {
		echo "::error::upstream ships ${TARGET}, but neither ${TARGET} nor ${BASE} is an upstream tag"
		exit 1
	}
	REF="refs/remotes/upstream/stable/${SERIES}"
	COMMIT=$(git rev-parse "${REF}^{commit}")
	git merge-base --is-ancestor "${BASE}" "${COMMIT}" || {
		echo "::error::upstream stable/${SERIES} does not contain ${BASE}"
		exit 1
	}
	SOURCE="stable/${SERIES} at ${COMMIT}"
fi

echo "merging upstream ${TARGET} (${SOURCE})"
# files that are entirely Boundgate's: the upstream version never replaces them (also on a conflict)
KEEP_OURS="README.md"
MERGED=1
git merge --no-ff --no-commit "${COMMIT}" || MERGED=0
for F in ${KEEP_OURS}; do
	git checkout -q HEAD -- "${F}" 2> /dev/null && git add "${F}"
done
if [ "${MERGED}" = 0 ] && [ -n "$(git diff --name-only --diff-filter=U)" ]; then
	FILES=$(git diff --name-only --diff-filter=U)
	git merge --abort
	TITLE="Merge conflict with upstream ${TARGET}"
	BODY=$(printf '%s\n\n%s\n\n%s\n%s\n\n%s\n' \
	    "The release pipeline could not merge upstream ${TARGET} (${SOURCE}) into \`${BRANCH}\` automatically." \
	    "Conflicting files:" \
	    "$(echo "${FILES}" | sed 's/^/- `/; s/$/`/')" \
	    "" \
	    "Resolve the conflict (see boundgate/STOCK_CHANGES.md for the reason of every changed upstream file); the next pipeline run releases it. Run: ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID:-}")
	gh label create upstream-conflict -R "${GITHUB_REPOSITORY}" --color D93F0B \
	    --description "An upstream release does not merge cleanly" 2> /dev/null || true
	NUM=$(gh issue list -R "${GITHUB_REPOSITORY}" --state open --search "in:title \"${TITLE}\"" \
	    --json number,title --jq "[.[] | select(.title == \"${TITLE}\")][0].number // empty")
	if [ -n "${NUM}" ]; then
		gh issue comment "${NUM}" -R "${GITHUB_REPOSITORY}" --body "${BODY}"
	else
		gh issue create -R "${GITHUB_REPOSITORY}" --title "${TITLE}" --label upstream-conflict --body "${BODY}"
	fi
	echo "::error::merge conflict with upstream ${TARGET}: ${FILES}"
	exit 1
fi
cat > boundgate/UPSTREAM <<RECORD
# Upstream OPNsense release this tree is based on, as shipped by the upstream package repository.
# Written by the release pipeline (boundgate/ci/release/merge-upstream.sh) with every upstream merge.
version=${TARGET}
commit=${COMMIT}
source=${SOURCE}
RECORD
git add boundgate/UPSTREAM
git commit -q -m "Merge upstream OPNsense ${TARGET} (${SOURCE})"
git push -q -f origin "HEAD:refs/heads/sync/${TARGET}"
echo "merged upstream ${TARGET} as $(git rev-parse --short=9 HEAD) on sync/${TARGET}"
{ echo "merged=${TARGET}"; echo "source=${SOURCE}"; } >> "${OUTPUT}"
