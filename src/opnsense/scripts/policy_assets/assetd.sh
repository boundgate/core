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

# control the passive device detection daemon of the Asset Identity Center, supervised by daemon(8)

NAME=policy_assetd
PIDFILE=/var/run/${NAME}.pid
CHILDPIDFILE=/var/run/${NAME}.child.pid
COMMAND=/usr/local/opnsense/scripts/policy_assets/assetd.py

running()
{
	[ -f ${PIDFILE} ] && /bin/pgrep -qF ${PIDFILE} 2> /dev/null
}

case "${1}" in
start)
	if running; then
		echo "${NAME} is already running"
		exit 0
	fi
	# low priority: detection is best effort, never compete with forwarding or the GUI
	/usr/sbin/daemon -f -r -R 10 -t ${NAME} -P ${PIDFILE} -p ${CHILDPIDFILE} /usr/bin/nice -n 15 /usr/local/bin/python3 ${COMMAND}
	;;
stop)
	if running; then
		/bin/pkill -TERM -F ${PIDFILE}
		for i in $(seq 1 100); do
			running || break
			sleep 0.1
		done
		if running; then
			[ -f ${CHILDPIDFILE} ] && /bin/pkill -KILL -F ${CHILDPIDFILE}
			/bin/pkill -KILL -F ${PIDFILE}
		fi
	fi
	# captures of a killed daemon
	/bin/pkill -f "^/usr/sbin/tcpdump -i [^ ]+ -Q in -p -n -U -s 1600 -B 256 -w -" 2> /dev/null
	rm -f ${PIDFILE} ${CHILDPIDFILE}
	;;
restart)
	${0} stop
	${0} start
	;;
status)
	if running; then
		echo "${NAME} is running as pid $(cat ${PIDFILE})."
	else
		echo "${NAME} is not running."
	fi
	;;
*)
	echo "usage: ${0} start|stop|restart|status"
	exit 1
	;;
esac

exit 0
