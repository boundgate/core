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


# control the WireGuard user mapping collector (wgidentity.py, VPN > WireGuard), supervised by daemon(8)

NAME=policy_wireguard_ident
PIDFILE=/var/run/${NAME}.pid
CHILDPIDFILE=/var/run/${NAME}.child.pid
COMMAND=/usr/local/opnsense/scripts/policy_wireguard/wgidentity.py

running()
{
	[ -f ${PIDFILE} ] && /bin/pgrep -qF ${PIDFILE} 2> /dev/null
}

case "${1}" in
start)
	if running; then
		exit 0
	fi
	/usr/sbin/daemon -f -r -R 5 -t ${NAME} -P ${PIDFILE} -p ${CHILDPIDFILE} /usr/local/bin/python3 ${COMMAND}
	;;
stop)
	if running; then
		/bin/pkill -TERM -F ${PIDFILE}
		for i in $(seq 1 50); do
			running || break
			sleep 0.1
		done
		running && /bin/pkill -KILL -F ${PIDFILE}
		[ -f ${CHILDPIDFILE} ] && /bin/pkill -KILL -F ${CHILDPIDFILE} 2> /dev/null
	fi
	rm -f ${PIDFILE} ${CHILDPIDFILE}
	;;
restart)
	${0} stop
	${0} start
	;;
reload)
	if running; then
		[ -f ${CHILDPIDFILE} ] && /bin/pkill -HUP -F ${CHILDPIDFILE}
	else
		${0} start
	fi
	;;
status)
	if running; then
		echo "${NAME} is running as pid $(cat ${PIDFILE})."
	else
		echo "${NAME} is not running."
	fi
	;;
*)
	echo "usage: ${0} start|stop|restart|reload|status"
	exit 1
	;;
esac

exit 0
