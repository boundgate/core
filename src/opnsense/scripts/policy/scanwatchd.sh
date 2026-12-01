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

# Scan protection log watcher (scanwatch.py run), supervised by daemon(8) which restarts it when it exits.
# Started / stopped when the firewall rules are loaded (\OPNsense\Policy\ScanProtection::load()) and at boot,
# only while the setting is on (the settings file written by load()).

NAME=scanwatch
PIDFILE=/var/run/${NAME}.pid
COMMAND=/usr/local/opnsense/scripts/policy/scanwatch.py
SETTINGS=/var/db/ospolicy/scan.json

running()
{
	[ -f ${PIDFILE} ] && /bin/pgrep -qF ${PIDFILE} 2> /dev/null
}

enabled()
{
	[ -f ${SETTINGS} ] && /usr/bin/grep -Eq '"enabled": *true' ${SETTINGS}
}

case "${1}" in
start)
	if ! enabled; then
		echo "${NAME} is not enabled"
		exit 0
	fi
	if running; then
		echo "${NAME} is already running"
		exit 0
	fi
	/usr/sbin/daemon -f -r -R 10 -t ${NAME} -P ${PIDFILE} /usr/local/bin/python3 ${COMMAND} run
	;;
stop)
	if running; then
		/bin/pkill -TERM -F ${PIDFILE}
		for i in $(seq 1 50); do
			running || break
			sleep 0.1
		done
	fi
	rm -f ${PIDFILE}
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
