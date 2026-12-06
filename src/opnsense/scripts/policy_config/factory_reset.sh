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

# Factory reset (System > Configuration > Restore, library PolicyConfig/FactoryReset.php), started through configd
# in the background so the request can answer first.
#
#   factory_reset.sh full   the stock factory reset (system.inc reset_factory_defaults(): /conf, /var/log and the
#                           shell history removed, then shut down without the shutdown hooks, so nothing writes
#                           the configuration back), with a restart instead of the power-off; plus the state the
#                           product keeps outside the configuration (identities, logs, device inventory, HA, VPN
#                           and confirmation snapshots). Downloaded data (ISDB, GeoIP, signatures) stays.
#   factory_reset.sh keep   the new configuration is already written (FactoryReset::keep()): the state that belongs
#                           to the former configuration is removed, the routing of the new one recorded as
#                           confirmed, then a normal restart.

MODE=${1}

# state of the product outside the configuration
STATE_DIRS="/var/db/ospolicy_user /var/db/policylog /var/db/policyha /var/db/ospolicy_wifi /var/db/ospolicy_wireguard
    /var/db/ospolicy_ovpn /var/db/policy_sdwan /var/db/policyadmin /var/db/ospolicy_dns /var/db/policynet
    /var/db/policy_generations.json /var/db/policy_lockout.json /var/db/policy_proxyarp.json
    /var/db/ospolicy_dns_upstream.json"
# /var/db/ospolicy: downloaded data kept, the rest (snapshots, rollback timers, counters, learnt state) removed
OSPOLICY_KEEP="isdb updates ipinfo ipinfo.attempt geocity public_ipv4_ranges.txt package-hooks.log"

clean_ospolicy()
{
	for F in /var/db/ospolicy/* /var/db/ospolicy/.[!.]*; do
		[ -e "${F}" ] || continue
		case " ${OSPOLICY_KEEP} " in
		*" $(basename "${F}") "*) ;;
		*) rm -rf "${F}" ;;
		esac
	done
}

case "${MODE}" in
full)
	sleep 3
	# shellcheck disable=SC2086
	rm -rf ${STATE_DIRS}
	clean_ospolicy
	# as system.inc reset_factory_defaults()
	rm -fr /conf/* /var/log/* /root/.history
	# the next boot loads /usr/local/etc/config.xml: the packaged factory configuration, not an older copy
	[ -r /usr/local/etc/config.xml.sample ] && cp /usr/local/etc/config.xml.sample /usr/local/etc/config.xml
	/usr/local/sbin/opnsense-beep stop
	/sbin/shutdown -or now
	while :; do sleep 1; done
	;;
keep)
	sleep 3
	rm -rf /var/db/ospolicy_user /var/db/policyha /var/db/ospolicy_wifi /var/db/ospolicy_wireguard \
	    /var/db/ospolicy_ovpn /var/db/policy_sdwan /var/db/policy_generations.json /var/db/policy_proxyarp.json
	rm -f /var/db/ospolicy/routes-rollback.json /var/db/ospolicy/localin-rollback.json \
	    /var/db/ospolicy/localin-rolledback.json /var/db/ospolicy/vpn-applied.json /var/db/ospolicy/policy_routes.json
	/usr/local/opnsense/scripts/policy_route/apply.php snapshot > /dev/null 2>&1 || \
	    rm -f /var/db/ospolicy/routes.confirmed.xml
	/usr/local/etc/rc.reboot
	;;
*)
	echo "usage: factory_reset.sh full|keep" >&2
	exit 1
	;;
esac
