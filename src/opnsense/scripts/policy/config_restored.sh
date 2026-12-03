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

# The whole configuration was replaced while the system runs (System > Configuration: restore of a whole file,
# revision revert; the stock restore pages), called through configd once the new config.xml is in place:
#   - the restored configuration's Local-In becomes the confirmed one: the confirmed snapshot of the former
#     configuration would otherwise be compiled in place of it (unapplied changes) and could lock out the
#     management access the restored configuration grants
#   - a configuration whose stock rules were not taken over (policy engine off) is taken over as on the first
#     boot (takeover.php --install: management access verified, rolled back on failure); otherwise the filter
#     is reloaded
#
#   config_restored.sh apply    all of it
#   config_restored.sh reboot   the system restarts right away: only the Local-In snapshot, the first boot
#                               does the rest

LOG=/var/db/ospolicy/firstboot.log
mkdir -p /var/db/ospolicy

rm -f /var/db/ospolicy/localin.active.pf
/usr/local/opnsense/scripts/policy/localin_rollback.php snapshot > /dev/null 2>&1 || \
    rm -f /var/db/ospolicy/localin.confirmed.xml
STATE=$(/usr/local/opnsense/scripts/policy/takeover_state.php 2> /dev/null)
echo "== configuration restored $(date): ${STATE:-state unknown}, Local-In of the restored configuration confirmed" >> "${LOG}"
[ "${1:-apply}" = reboot ] && exit 0

case "${STATE}" in
"off none"|"off foreign")
	echo "takeover: policy engine off, no takeover done for this configuration: running it" >> "${LOG}"
	/usr/local/opnsense/scripts/policy/takeover.php --install --timeout 180 \
	    > /var/db/ospolicy/takeover-install.log 2>&1
	tail -n 1 /var/db/ospolicy/takeover-install.log >> "${LOG}"
	;;
*)
	/usr/local/sbin/configctl filter reload > /dev/null
	;;
esac
exit 0
