#!/bin/sh
# System > SNMP events: usage in percent for the snmpd DISMAN monitors, printed and returned as exit status
# (NET-SNMP-EXTEND-MIB nsExtendResult, an integer the monitors compare with the thresholds).
#   usage.sh cpu   CPU usage of all cores since the previous call (kern.cp_time, the monitor polls every 60 s)
#   usage.sh mem   memory in use: physical memory without free and inactive pages
STATE=/var/run/ospolicy_snmp_cpu

case "$1" in
cpu)
	# kern.cp_time: user nice sys intr idle
	set -- $(/sbin/sysctl -n kern.cp_time)
	TOTAL=$(($1 + $2 + $3 + $4 + $5))
	IDLE=$5
	PTOTAL=0
	PIDLE=0
	[ -f "${STATE}" ] && read -r PTOTAL PIDLE < "${STATE}"
	echo "${TOTAL} ${IDLE}" > "${STATE}"
	DT=$((TOTAL - PTOTAL))
	DI=$((IDLE - PIDLE))
	PCT=0
	[ "${DT}" -gt 0 ] && PCT=$(((DT - DI) * 100 / DT))
	;;
mem)
	PAGES=$(($(/sbin/sysctl -n hw.physmem) / $(/sbin/sysctl -n hw.pagesize)))
	FREE=$(/sbin/sysctl -n vm.stats.vm.v_free_count)
	INACTIVE=$(/sbin/sysctl -n vm.stats.vm.v_inactive_count)
	PCT=0
	[ "${PAGES}" -gt 0 ] && PCT=$(((PAGES - FREE - INACTIVE) * 100 / PAGES))
	;;
*)
	echo "usage: $0 cpu|mem" >&2
	exit 255
	;;
esac
[ "${PCT}" -lt 0 ] && PCT=0
[ "${PCT}" -gt 100 ] && PCT=100
echo "${PCT}"
exit "${PCT}"
