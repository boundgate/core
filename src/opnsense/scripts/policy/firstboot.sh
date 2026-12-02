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

STATE=$(/usr/local/bin/php -r '
require_once("script/load_phalcon.php");
$engine = (string)(new OPNsense\Policy\Policy())->general->enabled;
$done = in_array("done", array_column(OPNsense\Policy\Takeover::state()["runs"], "status"), true);
echo ($engine === "1" ? "on" : "off") . ($done ? " done" : " none");
' 2> /dev/null)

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
