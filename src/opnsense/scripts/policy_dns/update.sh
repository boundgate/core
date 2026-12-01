#!/bin/sh

# Copyright (c) 2026 Boundgate contributors
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.

# Rebuild the DNS filter lists: render the handler configuration, then run the stock blocklist update
# (same command as "configctl unbound dnsbl"). That script exits with 99 while another update runs, e.g. when
# the DNS service page and a firewall policy reload both apply at once: wait and run again, so the latest
# configuration is always built.

/usr/local/sbin/configctl template reload OPNsense/PolicyDns > /dev/null || exit 1

TRIES=0
while :; do
	/usr/local/opnsense/scripts/unbound/blocklists.py update
	RC=$?
	[ ${RC} -ne 99 ] && break
	TRIES=$((TRIES + 1))
	if [ ${TRIES} -ge 200 ]; then
		echo "blocklist update still busy, giving up" >&2
		exit 1
	fi
	sleep 3
done
[ ${RC} -eq 0 ] || exit ${RC}

if [ -f /var/unbound/data/dnsbl_format_warning ]; then
	/usr/local/sbin/pluginctl -c unbound_start
fi
/usr/local/opnsense/scripts/policy_dns/flush.sh -d
exit 0
