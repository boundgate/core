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

# Remove the custom / safe search names of the DNS filter profiles from the Unbound cache, so changed
# answers apply at once instead of after their TTL. When the category lists of a client network changed,
# the whole cache is flushed once (too many names to flush one by one).
# The dnsbl module reloads its list up to 60 seconds after a change, so this runs again after that
# (in the background, "-d").

STATE=/var/db/ospolicy_dns/state.json
UNBOUNDCTL="/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf"

PHASE=now
if [ "$1" = "-d" ]; then
	/usr/sbin/daemon -f /bin/sh -c "sleep 65; $0 delayed"
elif [ "$1" = "delayed" ]; then
	PHASE=delayed
fi

[ -f "${STATE}" ] || exit 0
pgrep -qx unbound || exit 0

/usr/local/bin/python3 -c '
import sys, ujson
state = ujson.load(open(sys.argv[1]))
if state.get("flush_all") and sys.argv[2] == "delayed":
    print(".")
else:
    for name in state.get("flush", [])[:1000]:
        print(name)
' "${STATE}" "${PHASE}" | while read -r NAME; do
	${UNBOUNDCTL} flush_zone "${NAME}" > /dev/null 2>&1
done
exit 0
