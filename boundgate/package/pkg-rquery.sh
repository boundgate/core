#!/bin/sh
# pkg(8) stand-in for the core Makefile on a build machine without the dependencies installed:
# "pkg query" reads the package from the configured repositories instead (pkg rquery), everything
# else is passed through. Used by build.sh with DEPS_FROM_REPO=1.
if [ "${1:-}" = query ]; then
	shift
	exec /usr/local/sbin/pkg rquery -U "$@"
fi
exec /usr/local/sbin/pkg "$@"
