#!/bin/sh
# Release channels: every successful build is published as a Feature build (GitHub pre-release, package
# repository channel "feature"); a promoted build is a Mature release (full release marked Latest, package
# repository channel "mature", shown as <version>M). The version and the tag stay the same when a build is
# promoted: "M" is a display label only.
#
#   channel.sh mature                 tag of the current Mature release (newest full release), empty when none
#   channel.sh build                  tag of the newest build (Feature or Mature), empty when none
#   channel.sh upstream-only FROM TO  exit 0 when FROM..TO holds no product change of our own: only upstream
#                                     merges (and their record boundgate/UPSTREAM), CI, release tooling, tests
#                                     and design notes
#
# Environment: GH_TOKEN, GITHUB_REPOSITORY (mature, build); run in a clone with the tags (upstream-only).
set -eu

TAGRX='^v[0-9]{4}[.][0-9]{2}[.][0-9]{6}$'
# what is shipped in the packages or the images (decide.sh uses the same list); boundgate/UPSTREAM is left out
# here: it changes with every upstream merge
PRODUCT_PATHS="src contrib Mk plist +* boundgate/package boundgate/bootstrap boundgate/ports boundgate/ci/image
boundgate/ci/build-packages.sh"

case "${1:-}" in
mature)
	gh release list -R "${GITHUB_REPOSITORY}" --exclude-drafts --exclude-pre-releases --limit 100 \
	    --json tagName --jq "[.[].tagName | select(test(\"${TAGRX}\"))] | sort | last // empty"
	;;
build)
	gh release list -R "${GITHUB_REPOSITORY}" --exclude-drafts --limit 100 \
	    --json tagName --jq "[.[].tagName | select(test(\"${TAGRX}\"))] | sort | last // empty"
	;;
upstream-only)
	FROM=${2:?usage: channel.sh upstream-only FROM TO}
	TO=${3:?usage: channel.sh upstream-only FROM TO}
	UPSTREAM_COMMIT=$(sh "$(dirname "$0")/upstream-record.sh" commit "${TO}")
	# our own commits (upstream's history is reachable from the recorded upstream commit), merges left out:
	# an upstream merge carries upstream's changes, the conflict resolutions of a merge would show up in
	# boundgate/STOCK_CHANGES.md or src/ commits of our own
	# shellcheck disable=SC2086
	OWN=$(git log --no-merges --format='%h %s' "${FROM}..${TO}" --not "${UPSTREAM_COMMIT}" -- ${PRODUCT_PATHS})
	if [ -n "${OWN}" ]; then
		echo "product changes of our own since ${FROM}:"
		echo "${OWN}" | head -n 50
		exit 1
	fi
	echo "no product change of our own since ${FROM}: upstream changes only"
	;;
*)
	echo "usage: channel.sh mature | build | upstream-only FROM TO" >&2
	exit 2
	;;
esac
