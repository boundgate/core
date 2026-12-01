#!/bin/sh
# Render a template with %%CORE_*%% placeholders (src/**/*.in) with the Boundgate product values,
# exactly as the package build does (the Makefile's SED_REPLACE), for checks and manual installs.
#
#   boundgate/package/render.sh TEMPLATE [VAR=value ...]
#   boundgate/package/render.sh src/opnsense/version/core.in CORE_VERSION=2026.12.011530
#
# Extra VAR=value arguments are passed to make (they win over product.mk). Needs BSD make
# (make on FreeBSD, bmake elsewhere). Output on stdout.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$(cd "${HERE}/../.." && pwd)
TEMPLATE=${1:?usage: render.sh TEMPLATE [VAR=value ...]}
shift
MAKE="make"
command -v bmake > /dev/null 2>&1 && MAKE=bmake
case "${TEMPLATE}" in /*) ;; *) TEMPLATE=$(pwd)/${TEMPLATE} ;; esac
cd "${CORE}"
SED_REPLACE=$(${MAKE} -f boundgate/package/product.mk -f Makefile CORE_PHP=${CORE_PHP:-84} \
    CORE_PYTHON=${CORE_PYTHON:-313} "$@" -V '${SED_REPLACE}')
eval "sed ${SED_REPLACE} -- \"\${TEMPLATE}\""
