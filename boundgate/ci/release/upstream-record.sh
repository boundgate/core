#!/bin/sh
# Read the upstream record (boundgate/UPSTREAM) of the tree or of a commit.
#
#   upstream-record.sh FIELD [COMMIT]     FIELD: version | commit | source
#
# Trees without the record (before it existed) answer with the newest upstream release tag they contain.
set -eu
FIELD=${1:?usage: upstream-record.sh version|commit|source [COMMIT]}
REV=${2:-}
TOP=$(cd "$(dirname "$0")/../../.." && pwd)
if [ -n "${REV}" ]; then
	TEXT=$(git -C "${TOP}" show "${REV}:boundgate/UPSTREAM" 2> /dev/null || true)
else
	TEXT=$(cat "${TOP}/boundgate/UPSTREAM" 2> /dev/null || true)
fi
VALUE=$(printf '%s\n' "${TEXT}" | sed -n "s/^${FIELD}=//p" | head -n 1)
if [ -z "${VALUE}" ]; then
	TAG=$(git -C "${TOP}" describe --tags --abbrev=0 --match '[0-9]*.[0-9]*' "${REV:-HEAD}")
	case "${FIELD}" in
	version) VALUE=${TAG} ;;
	commit) VALUE=$(git -C "${TOP}" rev-parse "${TAG}^{commit}") ;;
	source) VALUE="tag ${TAG}" ;;
	esac
fi
echo "${VALUE}"
