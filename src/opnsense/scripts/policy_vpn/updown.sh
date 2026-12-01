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

# updown hook of the IPsec tunnels (VPN > IPsec Tunnels), called by charon for every child SA.
#   $1  1: "Add route" is on for the tunnel (route to the remote selector while the child is up)
#   $2  "dialup": dial-up (remote access) tunnel, policy-based on enc0: the client's user is authorized and mapped
#       (scripts/policy_vpn/dialup.py, in the background so charon is not held up), "Add route" routes the
#       client's virtual address to enc0 while it is connected
# Environment (strongSwan): PLUTO_VERB, PLUTO_REQID, PLUTO_ME, PLUTO_PEER, PLUTO_PEER_CLIENT, PLUTO_CONNECTION
#
# up:   the tunnel interface ipsec<reqid> gets the outer addresses of the SA (they can differ from the configured
#       ones: dynamic DNS peer, address change of the outgoing interface), and the route to the remote selector
# down: the route goes again

ADD_ROUTE=${1:-0}
MODE=${2:-}
DEV="ipsec${PLUTO_REQID}"

if [ "${MODE}" = "dialup" ]; then
	VIPS=$(env | /usr/bin/awk -F= '$1 ~ /^PLUTO_PEER_SOURCEIP/ && $2 != "" { print $2 }' | /usr/bin/sort -u)
	case "${PLUTO_VERB}" in
	up-client*|up-host*)
		if [ "${ADD_ROUTE}" = "1" ]; then
			for VIP in ${VIPS}; do
				case "${VIP}" in
				*:*) /sbin/route -q add -inet6 -host "${VIP}" -interface enc0 >/dev/null 2>&1 ;;
				*) /sbin/route -q add -inet -host "${VIP}" -interface enc0 >/dev/null 2>&1 ;;
				esac
			done
		fi
		/usr/sbin/daemon -f /usr/local/opnsense/scripts/policy_vpn/dialup.py up
		;;
	down-client*|down-host*)
		for VIP in ${VIPS}; do
			case "${VIP}" in
			*:*) /sbin/route -q delete -inet6 -host "${VIP}" -interface enc0 >/dev/null 2>&1 ;;
			*) /sbin/route -q delete -inet -host "${VIP}" -interface enc0 >/dev/null 2>&1 ;;
			esac
		done
		/usr/sbin/daemon -f /usr/local/opnsense/scripts/policy_vpn/dialup.py down
		;;
	esac
	exit 0
fi

case "${PLUTO_REQID}" in
''|*[!0-9]*)
	exit 0
	;;
esac

FAMILY=inet
case "${PLUTO_ME}" in
*:*)
	FAMILY=inet6
	;;
esac

route_family() {
	case "$1" in
	*:*) echo inet6 ;;
	*) echo inet ;;
	esac
}

case "${PLUTO_VERB}" in
up-client*|up-host*)
	CURRENT=$(/sbin/ifconfig "${DEV}" 2>/dev/null | /usr/bin/awk '$1 == "tunnel" { print $3 " " $5; exit }')
	if [ -n "${PLUTO_ME}" -a -n "${PLUTO_PEER}" -a "${CURRENT}" != "${PLUTO_ME} ${PLUTO_PEER}" ]; then
		/sbin/ifconfig "${DEV}" "${FAMILY}" tunnel "${PLUTO_ME}" "${PLUTO_PEER}" up
		/usr/bin/logger -t charon -p local4.notice "[UPDOWN] ${PLUTO_CONNECTION}: ${DEV} tunnel ${PLUTO_ME} -> ${PLUTO_PEER}"
	fi
	if [ "${ADD_ROUTE}" = "1" -a -n "${PLUTO_PEER_CLIENT}" ]; then
		case "${PLUTO_PEER_CLIENT}" in
		0.0.0.0/0|::/0) ;;
		*)
			/sbin/route -q add -$(route_family "${PLUTO_PEER_CLIENT}") -net "${PLUTO_PEER_CLIENT}" -interface "${DEV}" >/dev/null 2>&1
			;;
		esac
	fi
	;;
down-client*|down-host*)
	if [ "${ADD_ROUTE}" = "1" -a -n "${PLUTO_PEER_CLIENT}" ]; then
		case "${PLUTO_PEER_CLIENT}" in
		0.0.0.0/0|::/0) ;;
		*)
			/sbin/route -q delete -$(route_family "${PLUTO_PEER_CLIENT}") -net "${PLUTO_PEER_CLIENT}" -interface "${DEV}" >/dev/null 2>&1
			;;
		esac
	fi
	;;
esac
exit 0
