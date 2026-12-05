#!/bin/sh

# Copyright (C) 2026 Boundgate contributors
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.


# Release channel of the product repository: Mature, the url of Boundgate.conf as installed by
# boundgate-repo (.../<series>/mature). Developer mode (scripts/firmware/developer.sh) uses the Feature
# channel instead: it points the same repository at .../<series>/feature through a file read after Boundgate.conf
# (pkg reads the files in name order, a later definition of a repository overrides its settings), so the
# package's own file stays unchanged.
#
# Also keeps the list of Mature releases (core.mature, published by the package repository) that the
# version displays use to show a Mature release as <version>M.
#
#   Boundgate.sh            apply the channel and refresh the list (firmware configuration)
#   Boundgate.sh mature     refresh the list only (firmware update check)

REPOSDIR=/usr/local/etc/pkg/repos
CONF=${REPOSDIR}/Boundgate.conf
OVERRIDE=${REPOSDIR}/zz-boundgate-channel.conf
MATURE=/usr/local/opnsense/version/core.mature

refresh_mature()
{
	URL=$(sed -n 's|^[[:space:]]*url:[[:space:]]*"\(https://[^/"]*\)/.*|\1|p' "${CONF}" 2> /dev/null | head -n 1)
	[ -n "${URL}" ] || return 0
	TMP=$(mktemp -t core.mature) || return 0
	if /usr/bin/fetch -q -T 20 -o "${TMP}" "${URL}/mature.json" 2> /dev/null &&
	    /usr/local/bin/jq -e '.mature | type == "array"' "${TMP}" > /dev/null 2>&1; then
		chmod 644 "${TMP}"
		mv "${TMP}" "${MATURE}"
	else
		rm -f "${TMP}"
	fi
}

if [ "${1:-}" = mature ]; then
	refresh_mature
	exit 0
fi

DEVELOPER=$(/usr/local/opnsense/scripts/firmware/developer.sh status 2> /dev/null)
BASE=$(sed -n 's|^[[:space:]]*url:[[:space:]]*"\(.*\)/[a-z]*",*[[:space:]]*$|\1|p' "${CONF}" 2> /dev/null | head -n 1)

if [ "${DEVELOPER}" = on ] && [ -n "${BASE}" ]; then
	TMP=$(mktemp "${REPOSDIR}/.channel.XXXXXX")
	cat > "${TMP}" <<CONFIG
# Feature channel (developer mode), written by
# /usr/local/opnsense/scripts/firmware/repos/Boundgate.sh: every build instead of Mature releases only.
Boundgate: {
  url: "${BASE}/feature"
}
CONFIG
	chmod 644 "${TMP}"
	mv "${TMP}" "${OVERRIDE}"
else
	rm -f "${OVERRIDE}"
fi

refresh_mature &
