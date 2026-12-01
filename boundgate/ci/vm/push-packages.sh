#!/bin/sh
# Copy a directory of packages and the on-firewall install script into the test VM.
#
#   push-packages.sh LOCALDIR REMOTEDIR     packages to REMOTEDIR, install-packages.sh to /var/tmp/bgci
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=${1:?usage: push-packages.sh LOCALDIR REMOTEDIR}
DST=${2:?usage: push-packages.sh LOCALDIR REMOTEDIR}
sh "${HERE}/vm.sh" ssh "mkdir -p /var/tmp/bgci '${DST}' && rm -f '${DST}'/*.pkg"
sh "${HERE}/vm.sh" put "${HERE}/install-packages.sh" /var/tmp/bgci/install-packages.sh
for P in "${SRC}"/*.pkg; do
	sh "${HERE}/vm.sh" put "${P}" "${DST}/$(basename "${P}")"
done
sh "${HERE}/vm.sh" ssh "ls -l '${DST}'"
