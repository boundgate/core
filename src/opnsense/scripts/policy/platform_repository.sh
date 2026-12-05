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

# The platform package repository (base and kernel sets, the platform packages and plugins) under the
# product's name.
#
# The platform's update tools (opnsense-update, opnsense-verify) keep their repository configuration
# OPNsense.conf / OPNsense-aux.conf exactly as before: they rewrite it for mirrors, flavours and release types,
# verify the base and kernel sets against it and address it by name for release type switches and package
# sets. pkg itself uses a copy of each under the product's platform repository name (product file key
# product_platform_repository, e.g. Boundgate-Platform: same URL, signature type, fingerprints, priority
# and state), and the upstream names are switched off for pkg by an override file that is read after them.
# pkg still uses a switched-off repository when a tool names it explicitly (pkg -r), so the update tools
# work unchanged. pkg pins every package to the repository it was installed from (annotation "repository"),
# so the installed packages of the upstream names are annotated with the new names.
#
#   platform_repository.sh sync              write the copies and the override from the current upstream files
#   platform_repository.sh annotate          move installed packages from the upstream names to the new names
#                                            (in the background while a pkg process runs)
#   platform_repository.sh annotate --defer  always in the background, once no pkg process runs (package
#                                            scripts: the running pkg holds the package database)
#   platform_repository.sh restore [--defer] remove the copies and the override, annotate back (deinstall)
#   platform_repository.sh status            names, files and package counts per repository
#
# Without a product_platform_repository other than OPNsense (upstream core package) nothing is changed.
# Every step is idempotent.

REPOSDIR=/usr/local/etc/pkg/repos
OVERRIDE=${REPOSDIR}/zz-platform-repository.conf
VERSIONFILE=/usr/local/opnsense/version/core
PKG=/usr/local/sbin/pkg-static
UPSTREAM=OPNsense
SELF=$(realpath "${0}" 2> /dev/null || echo "${0}")

# PLATFORM_REPOSITORY (environment): the name to restore after the product's package is gone
PLATFORM=${PLATFORM_REPOSITORY:-$(/usr/local/bin/jq -r '.product_platform_repository // empty' "${VERSIONFILE}" 2> /dev/null)}
case "${PLATFORM}" in
''|"${UPSTREAM}")
	PLATFORM=
	;;
*[!A-Za-z0-9_-]*)
	echo "platform_repository: invalid repository name '${PLATFORM}'" >&2
	exit 1
	;;
esac

# the upstream names and the product's names: OPNsense -> PLATFORM, OPNsense-aux -> PLATFORM-aux
pairs()
{
	echo "${UPSTREAM} ${PLATFORM}"
	echo "${UPSTREAM}-aux ${PLATFORM}-aux"
}

# write FILE from stdin when the content differs (atomic, mode 644)
write_file()
{
	TMP=$(mktemp "${1}.XXXXXX") || return 1
	cat > "${TMP}"
	if cmp -s "${TMP}" "${1}"; then
		rm -f "${TMP}"
		return 0
	fi
	chmod 644 "${TMP}"
	mv -f "${TMP}" "${1}"
	echo "platform_repository: wrote ${1}"
}

sync_repos()
{
	[ -n "${PLATFORM}" ] || return 0
	mkdir -p "${REPOSDIR}"
	DISABLE=
	for PAIR in $(pairs | tr ' ' ':'); do
		FROM=${PAIR%%:*}
		TO=${PAIR#*:}
		SRC=${REPOSDIR}/${FROM}.conf
		DST=${REPOSDIR}/${TO}.conf
		if [ ! -f "${SRC}" ]; then
			# nothing to copy (no auxiliary repository on this release): no copy, no override
			rm -f "${DST}"
			continue
		fi
		if grep -q '^[[:space:]]*url:[[:space:]]*"file://' "${SRC}"; then
			# opnsense-update points the repository at a package set on the local disk while it installs
			# the set (major upgrade); it addresses the repository by its upstream name then, and the
			# next firmware configuration puts the mirror back: keep the copy as it is
			[ -f "${DST}" ] && DISABLE="${DISABLE} ${FROM}"
			continue
		fi
		# the file holds exactly one repository whose name is the file name (opnsense-update and
		# opnsense-verify rely on that too); anything else is left alone and stays the active repository
		if [ "$(grep -c '^[[:space:]]*[A-Za-z0-9_-][A-Za-z0-9_-]*[[:space:]]*:[[:space:]]*{' "${SRC}")" != 1 ] || \
		    ! grep -q "^[[:space:]]*${FROM}[[:space:]]*:[[:space:]]*{" "${SRC}"; then
			echo "platform_repository: unexpected format of ${SRC}, keeping ${FROM}" >&2
			rm -f "${DST}"
			continue
		fi
		{
			echo "# Platform package repository (base and kernel sets, platform packages and plugins)."
			echo "# Generated from ${FROM}.conf by ${SELF}: change the mirror and the release"
			echo "# type in the firmware settings, not here."
			sed "s/^\([[:space:]]*\)${FROM}\([[:space:]]*:\)/\1${TO}\2/" "${SRC}"
		} | write_file "${DST}" || continue
		# never switch the upstream name off unless pkg can parse the copy and knows the new name
		if ! ${PKG} -vv 2> /dev/null | grep -q "^  ${TO}: {"; then
			echo "platform_repository: pkg does not accept ${DST}, keeping ${FROM}" >&2
			rm -f "${DST}"
			continue
		fi
		DISABLE="${DISABLE} ${FROM}"
	done
	if [ -z "${DISABLE}" ]; then
		rm -f "${OVERRIDE}"
		return 0
	fi
	{
		echo "# The platform repositories are used under the product's names (${PLATFORM}.conf). pkg reads"
		echo "# this file after the upstream files and switches their names off; opnsense-update and"
		echo "# opnsense-verify keep using them by name. Generated by ${SELF}."
		for FROM in ${DISABLE}; do
			echo "${FROM}: { enabled: no }"
		done
	} | write_file "${OVERRIDE}"
}

# annotate_pkgs FROM TO: every installed package annotated with repository FROM gets TO
annotate_pkgs()
{
	N=0
	for NAME in $(${PKG} query -a '%R %n' 2> /dev/null | awk -v r="${1}" '$1 == r { print $2 }'); do
		if ${PKG} annotate -qMy "${NAME}" repository "${2}" > /dev/null 2>&1; then
			N=$((N + 1))
		else
			# the package database is busy or read-only: the next run (boot, firmware configuration) retries
			echo "platform_repository: could not annotate ${NAME}, stopping" >&2
			break
		fi
	done
	[ ${N} -eq 0 ] || echo "platform_repository: ${N} packages moved from ${1} to ${2}"
}

annotate()
{
	[ -n "${PLATFORM}" ] || return 0
	pairs | while read -r FROM TO; do
		# only once the copy is active: otherwise the packages stay with the upstream name pkg uses
		if [ ! -f "${REPOSDIR}/${TO}.conf" ] || ! grep -q "^${FROM}: { enabled: no }" "${OVERRIDE}" 2> /dev/null; then
			continue
		fi
		annotate_pkgs "${FROM}" "${TO}"
	done
}

restore()
{
	[ -n "${PLATFORM}" ] || return 0
	rm -f "${OVERRIDE}"
	pairs | while read -r FROM TO; do
		rm -f "${REPOSDIR}/${TO}.conf"
		annotate_pkgs "${TO}" "${FROM}"
	done
}

# run "SELF COMMAND" in the background once no pkg process is left (at most 30 minutes); the script may
# be removed with its package (restore on deinstall), so a copy runs
defer()
{
	COPY=$(mktemp /var/tmp/platform_repository.XXXXXX) || return 1
	cp "${SELF}" "${COPY}"
	chmod 700 "${COPY}"
	/usr/sbin/daemon -f /bin/sh -c "
		I=0
		while /bin/pgrep -qx 'pkg|pkg-static' && [ \${I} -lt 1800 ]; do sleep 5; I=\$((I + 5)); done
		sleep 2
		PLATFORM_REPOSITORY='${PLATFORM}' /bin/sh '${COPY}' ${1} 2>&1 | /usr/bin/logger -t platform_repository
		rm -f '${COPY}'"
}

status()
{
	echo "platform repository: ${PLATFORM:-${UPSTREAM} (upstream names in use)}"
	for F in "${REPOSDIR}"/*.conf; do
		[ -f "${F}" ] && echo "file: ${F}"
	done
	echo "packages per repository:"
	${PKG} query -a '%R' 2> /dev/null | sort | uniq -c
}

case "${1:-}" in
sync)
	sync_repos
	;;
annotate)
	if [ "${2:-}" = "--defer" ] || /bin/pgrep -qx 'pkg|pkg-static'; then
		# a running pkg holds the package database (e.g. the firmware configuration of a package
		# script): annotate once it has ended
		[ -z "${PLATFORM}" ] || defer annotate
	else
		annotate
	fi
	;;
restore)
	if [ "${2:-}" = "--defer" ]; then
		# the configuration files go now (pkg of the next run uses the upstream names again)
		if [ -n "${PLATFORM}" ]; then
			rm -f "${OVERRIDE}"
			pairs | while read -r FROM TO; do rm -f "${REPOSDIR}/${TO}.conf"; done
			defer restore
		fi
	else
		restore
	fi
	;;
status)
	status
	;;
*)
	echo "usage: ${0} sync | annotate [--defer] | restore [--defer] | status" >&2
	exit 2
	;;
esac
exit 0
