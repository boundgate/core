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

# Product state that has to exist on every boot, first of all the first boot of a factory configuration
# (installer images: the package install steps ran while the image was built, against another configuration):
#   - factory defaults that need a running system (factory_defaults.php: inspection CA, GeoIP country data)
#   - the policy engine: while it is off and no takeover of the stock rules completed, the takeover runs
#     (stock rules -> Local-In / firewall policies, engine and Local-In on, management access verified,
#     rolled back automatically when the verification fails; log /var/db/ospolicy/takeover-install.log)

LOG=/var/db/ospolicy/firstboot.log
mkdir -p /var/db/ospolicy

{
	echo "== boot $(date)"
	/usr/local/opnsense/scripts/policy/factory_defaults.php || echo "factory defaults: some steps failed"
} >> "${LOG}" 2>&1

# a takeover counts as done for this configuration when the policies it created are in it: after the whole
# configuration was replaced (a configuration copied onto an installed image, an imported or restored one)
# the takeover state and the confirmed Local-In snapshot belong to the former configuration ("foreign")
STATE=$(/usr/local/opnsense/scripts/policy/takeover_state.php 2> /dev/null)

case "${STATE}" in
*" foreign")
	# the confirmed Local-In policies of the former configuration would be compiled in place of this one's
	# (unapplied changes) and could lock out the management access it grants: this configuration's Local-In
	# becomes the confirmed one (an engine left off is taken over below, which confirms again)
	echo "takeover: done for a former configuration, Local-In of this configuration confirmed" >> "${LOG}"
	rm -f /var/db/ospolicy/localin.active.pf
	/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot > /dev/null 2>&1 || \
	    rm -f /var/db/ospolicy/localin.confirmed.xml
	[ "${STATE}" = "on foreign" ] && /usr/local/sbin/configctl filter reload > /dev/null
	STATE="${STATE% foreign} none"
	;;
esac

if [ "${STATE}" = "off none" ]; then
	echo "Taking over the stock filter rules"
	echo "takeover: policy engine off, no takeover done: running it" >> "${LOG}"
	/usr/local/opnsense/scripts/policy/takeover.php --install --timeout 180 \
	    > /var/db/ospolicy/takeover-install.log 2>&1 || \
	    echo "Takeover failed and was rolled back, see /var/db/ospolicy/takeover-install.log"
	tail -n 1 /var/db/ospolicy/takeover-install.log | tee -a "${LOG}"
else
	echo "takeover: ${STATE:-state unknown}, nothing to do" >> "${LOG}"
fi
exit 0
