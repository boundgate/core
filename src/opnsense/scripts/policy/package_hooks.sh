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

# Package install steps of the product, called from the core package's +POST_INSTALL (configd running)
# and +PRE_DEINSTALL:
#
#   package_hooks.sh install     migrations, product theme, filter reload, factory defaults
#                                (factory_defaults.php), takeover of the stock rules
#   package_hooks.sh deinstall   give the firewall back to the stock rules, stop the product's services

LOG=/var/db/ospolicy/package-hooks.log

# step NAME COMMAND...: run one install step; its output goes to the package log, a failure is reported on
# stderr (pkg shows it) and recorded as "FAILED <name>" in ${LOG}, which the CI integration test checks
step()
{
	NAME=${1}
	shift
	echo "== ${NAME}" >> "${LOG}"
	if "$@" >> "${LOG}" 2>&1; then
		echo "ok ${NAME}" >> "${LOG}"
	else
		echo "FAILED ${NAME} (exit $?)" >> "${LOG}"
		echo "Install step failed: ${NAME}, see ${LOG}" >&2
	fi
}

case "${1}" in
install)
	mkdir -p /var/db/ospolicy
	echo "== package install $(date)" > "${LOG}"
	# the ruleset needs the bogon tables; pkg creates them from their samples only after this script when
	# the core package replaces another one (@sample), so the filter reload below would fail without them
	for BOGONS in /usr/local/etc/bogons /usr/local/etc/bogonsv6; do
		[ -f "${BOGONS}" ] || [ ! -f "${BOGONS}.sample" ] || cp "${BOGONS}.sample" "${BOGONS}"
	done
	# model migrations (e.g. PolicySdwan M1_0_2: "Shared forwarding" off as product default), then apply the
	# system tunables they may have changed (net.pf.share_forward / share_forward6)
	step migrations /usr/local/opnsense/mvc/script/run_migrations.php
	step sysctl /usr/local/bin/php -r \
	    'require_once("config.inc"); require_once("util.inc"); require_once("system.inc"); system_sysctl_configure();'
	# only the product theme ships: point a missing or removed theme at it
	step theme /usr/local/opnsense/scripts/policy/theme_default.php
	# configd has to know the product's actions (takeover, Local-In rollback, menu) before they are used
	step configd /usr/sbin/service configd restart
	# recompile the policy anchors with the code that was just installed
	echo -n "Reloading firewall: "
	step filter /usr/local/sbin/configctl filter reload
	tail -n 2 "${LOG}" | head -n 1
	# factory defaults that need a running system (inspection CA, GeoIP country data), only where unset
	step factory-defaults /usr/local/opnsense/scripts/policy/factory_defaults.php
	# take over the firewall: convert the stock filter rules into Local-In / firewall policies, disable the
	# originals, enable the engine and Local-In, verify management access, roll back on failure (report in
	# /var/db/ospolicy/takeover-report.json, log in /var/db/ospolicy/takeover-install.log)
	if [ -x /usr/local/opnsense/scripts/policy/takeover.php ]; then
		echo "Taking over the stock filter rules"
		/usr/local/opnsense/scripts/policy/takeover.php --install --timeout 180 \
		    > /var/db/ospolicy/takeover-install.log 2>&1 || \
		    echo "Takeover failed and was rolled back, see /var/db/ospolicy/takeover-install.log" >&2
		tail -n 1 /var/db/ospolicy/takeover-install.log
	fi
	if grep -q '^FAILED ' "${LOG}"; then
		echo "Some install steps failed:" >&2
		grep '^FAILED ' "${LOG}" >&2
	fi
	;;
deinstall)
	# an upgrade keeps the policies: the new version's install step takes over again
	[ "${PKG_UPGRADE:-}" = "true" ] && exit 0
	# give the firewall back to the stock rules while the code still exists: re-enable exactly the rules
	# the takeover disabled, turn the policy engine and Local-In off
	if [ -x /usr/local/opnsense/scripts/policy/takeover.php ]; then
		echo "Restoring the stock filter rules"
		/usr/local/opnsense/scripts/policy/takeover.php --restore || true
	fi
	# stop the session log collector and remove its pflow exporter while its files still exist
	if [ -x /usr/local/opnsense/scripts/policylog/policylogd.sh ]; then
		echo "Stopping policylogd"
		/usr/local/opnsense/scripts/policylog/policylogd.sh stop || true
	fi
	# stop the proxy-based inspection engines and destroy the internal loopback of the inspection hop
	if [ -x /usr/local/opnsense/scripts/policy_proxy/proxyctl.sh ]; then
		echo "Stopping the proxy-based inspection engines"
		/usr/local/opnsense/scripts/policy_proxy/proxyctl.sh stop > /dev/null || true
	fi
	/sbin/ifconfig ospx0 > /dev/null 2>&1 && /sbin/ifconfig ospx0 destroy
	;;
*)
	echo "usage: ${0} install|deinstall" >&2
	exit 2
	;;
esac
exit 0
