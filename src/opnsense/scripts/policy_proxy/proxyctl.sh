#!/bin/sh

# Copyright (c) 2026 Boundgate contributors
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

# Service control of the proxy-based inspection engines (private instances, independent of os-squid,
# os-c-icap and os-clamav): proxy (squid -n ospolicy), antivirus (c-icap + clamd; clamd alone when only
# flow-based AntiVirus profiles scan extracted files), inspection hop (ipshop.py, IPS on decrypted traffic) with
# its internal loopback interface ospx0 (cloned at runtime, never assigned), file filter (filefilter.py, ICAP).
#
#   proxyctl.sh apply      write the configuration, start / reconfigure / stop what is (not) needed
#   proxyctl.sh start | stop | restart
#   proxyctl.sh status     json
#   proxyctl.sh freshclam  update the antivirus signatures (cron)
#   proxyctl.sh boot       apply at boot, then bring the loaded policy ruleset in line with the proxy's state
#   proxyctl.sh watchdog   (cron, every minute) start a proxy that is in use but not running (crashed, never
#                          started) unless it was stopped on purpose, and reload the policy ruleset when it was
#                          compiled with the proxy in another state (down: web traffic not redirected, uninspected)

ETC=/usr/local/etc/ospolicy_proxy
RUN=/var/run/ospolicy_proxy
# "stop" was requested (services page): the watchdog leaves the engines alone until the next apply / start
STOPPED=${RUN}/stopped
WATCHDOG_RETRY=${RUN}/watchdog.retry
# compiler notes of the loaded policy ruleset (Policy\Inspection::NOTES_FILE): "proxy_down" = compiled without
# the proxy redirects
NOTES=/var/run/ospolicy_inspection.json
SCRIPTS=/usr/local/opnsense/scripts/policy_proxy
SQUID="/usr/local/sbin/squid -n ospolicy -f ${ETC}/squid.conf"
SQUID_PID=${RUN}/squid.pid
ICAP_PID=${RUN}/icap/c-icap.pid
CLAMD_PID=${RUN}/clamd/clamd.pid
# shared malware hash list (built-in, feed, learned) as a custom hash database of clamd
MALWARE=/usr/local/opnsense/scripts/policy_ips/malware.py
HOP_PID=${RUN}/ipshop.pid
HOP_IF=ospx0
PORTAL_PID=${RUN}/portal.pid
FF_PID=${RUN}/filefilter.pid
FF_PORT=1348
# clamd needs ~1.2 GB for the signatures, keep this much free after loading them
CLAMD_MIN_FREE_MB=1600

running()
{
    [ -s "$1" ] && kill -0 "$(head -1 "$1")" 2>/dev/null
}

setting()
{
    /usr/local/bin/python3 -c "import json,sys; print('1' if json.load(open('${ETC}/settings.json')).get('$1') else '0')" 2>/dev/null
}

free_mb()
{
    pagesize=$(sysctl -n hw.pagesize)
    free=$(sysctl -n vm.stats.vm.v_free_count)
    inact=$(sysctl -n vm.stats.vm.v_inactive_count)
    echo $(( (free + inact) * pagesize / 1048576 ))
}

squid_start()
{
    running ${SQUID_PID} && return 0
    if ! ${SQUID} -k parse > /tmp/ospolicy_proxy_parse.log 2>&1; then
        echo "proxy configuration invalid, see /tmp/ospolicy_proxy_parse.log" >&2
        return 1
    fi
    # worker processes of this instance left without their master (master killed, e.g. out of memory) keep the
    # listening ports and the new instance could not open them; their helpers end with them
    if pkill -f -- "-n ospolicy -f ${ETC}/squid.conf"; then
        sleep 1
        pkill -9 -f -- "-n ospolicy -f ${ETC}/squid.conf"
    fi
    ${SQUID}
    for i in 1 2 3 4 5 6 7 8 9 10; do
        running ${SQUID_PID} && return 0
        sleep 0.5
    done
    echo "proxy did not start" >&2
    return 1
}

squid_stop()
{
    running ${SQUID_PID} || return 0
    ${SQUID} -k shutdown 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        running ${SQUID_PID} || return 0
        sleep 0.5
    done
    pkill -F ${SQUID_PID} 2>/dev/null
    return 0
}

clamd_start()
{
    running ${CLAMD_PID} && return 0
    if ! ls /var/db/clamav/main.c[lv]d > /dev/null 2>&1; then
        /usr/local/bin/freshclam --config-file=${ETC}/freshclam.conf --quiet --no-warnings
    fi
    if [ "$(free_mb)" -lt ${CLAMD_MIN_FREE_MB} ]; then
        echo "not enough free memory for the antivirus engine ($(free_mb) MB free, ${CLAMD_MIN_FREE_MB} MB needed)" >&2
        return 1
    fi
    [ -f ${MALWARE} ] && /usr/local/bin/python3 ${MALWARE} hsb --no-reload > /dev/null 2>&1
    /usr/local/sbin/clamd --config-file=${ETC}/clamd.conf
}

clamd_stop()
{
    running ${CLAMD_PID} && pkill -F ${CLAMD_PID}
    return 0
}

icap_start()
{
    running ${ICAP_PID} && return 0
    /usr/local/bin/c-icap -f ${ETC}/c-icap.conf
}

icap_stop()
{
    if running ${ICAP_PID}; then
        echo -n stop > ${RUN}/icap/c-icap.ctl 2>/dev/null || pkill -F ${ICAP_PID}
        sleep 1
        running ${ICAP_PID} && pkill -9 -F ${ICAP_PID}
    fi
    rm -f ${ICAP_PID}
    return 0
}

hop_value()
{
    /usr/local/bin/python3 -c "import json; print(json.load(open('${ETC}/ipshop.json')).get('$1', ''))" 2>/dev/null
}

# internal loopback of the inspection hop: pf skips lo0, the hop needs an interface pf filters (divert to the
# IPS instance). Idempotent; no checksum offload (the IPS instance checks the checksums), no IPv6.
hop_if_up()
{
    if ! /sbin/ifconfig ${HOP_IF} > /dev/null 2>&1; then
        # a fixed high unit (a plain "lo create" takes the next free unit, lo1, which would block the first loopback
        # interface an administrator creates); with an explicit unit ifconfig prints nothing, so the name is set here
        ifc=lo32767
        /sbin/ifconfig ${ifc} > /dev/null 2>&1 || /sbin/ifconfig ${ifc} create || return 1
        /sbin/ifconfig "${ifc}" name ${HOP_IF} > /dev/null || { /sbin/ifconfig "${ifc}" destroy; return 1; }
    fi
    # one option per call: combined, ifconfig takes the words after "inet6" as an address ("bad value")
    /sbin/ifconfig ${HOP_IF} -rxcsum -txcsum -rxcsum6 -txcsum6 > /dev/null 2>&1
    /sbin/ifconfig ${HOP_IF} inet6 ifdisabled > /dev/null 2>&1
    /sbin/ifconfig ${HOP_IF} up || return 1
    for addr in $(hop_value client) $(hop_value sink); do
        if ! /sbin/ifconfig ${HOP_IF} inet | grep -q "inet ${addr} "; then
            /sbin/ifconfig ${HOP_IF} inet "${addr}/32" alias || return 1
        fi
    done
    return 0
}

hop_if_down()
{
    /sbin/ifconfig ${HOP_IF} > /dev/null 2>&1 && /sbin/ifconfig ${HOP_IF} destroy
    return 0
}

hop_start()
{
    running ${HOP_PID} && return 0
    touch /var/log/ospolicy_proxy/ipshop.log && chown squid:proxy /var/log/ospolicy_proxy/ipshop.log
    /usr/sbin/daemon -f -r -u squid -P ${HOP_PID} /usr/local/bin/python3 ${SCRIPTS}/ipshop.py
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sockstat -4l -p $(hop_value icap_port) 2>/dev/null | grep -q python && return 0
        sleep 0.3
    done
    echo "inspection hop did not start" >&2
    return 1
}

hop_stop()
{
    running ${HOP_PID} && pkill -F ${HOP_PID}
    for i in 1 2 3 4 5 6 7 8 9 10; do
        running ${HOP_PID} || break
        sleep 0.3
    done
    rm -f ${HOP_PID} ${RUN}/ipshop.loaded
    return 0
}

# file filter service of the File Filter profiles (filefilter.py, ICAP on loopback, runs as the proxy user)
ff_start()
{
    running ${FF_PID} && return 0
    touch /var/log/ospolicy_proxy/filefilter.log && chown squid:proxy /var/log/ospolicy_proxy/filefilter.log
    /usr/sbin/daemon -f -r -u squid -P ${FF_PID} /usr/local/bin/python3 ${SCRIPTS}/filefilter.py
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sockstat -4l -p ${FF_PORT} 2>/dev/null | grep -q python && return 0
        sleep 0.3
    done
    echo "file filter service did not start" >&2
    return 1
}

ff_stop()
{
    running ${FF_PID} && pkill -F ${FF_PID}
    for i in 1 2 3 4 5 6 7 8 9 10; do
        running ${FF_PID} || break
        sleep 0.3
    done
    rm -f ${FF_PID} ${RUN}/filefilter.loaded
    return 0
}

# login portal of the web filter's Authenticate action (portal.py, loopback only; started as root to check the
# credentials, it runs as the proxy user otherwise)
portal_start()
{
    running ${PORTAL_PID} && return 0
    touch /var/log/ospolicy_proxy/portal.log && chown squid:proxy /var/log/ospolicy_proxy/portal.log
    /usr/sbin/daemon -f -r -P ${PORTAL_PID} /usr/local/bin/python3 ${SCRIPTS}/portal.py
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sockstat -4l -p 1347 2>/dev/null | grep -q python && return 0
        sleep 0.3
    done
    echo "login portal did not start" >&2
    return 1
}

portal_stop()
{
    running ${PORTAL_PID} && pkill -F ${PORTAL_PID}
    for i in 1 2 3 4 5 6 7 8 9 10; do
        running ${PORTAL_PID} || break
        sleep 0.3
    done
    rm -f ${PORTAL_PID} ${RUN}/portal.loaded
    return 0
}

# fingerprint of what an engine was (re)started with, so a configuration written by an earlier
# setup run (without restart) is still picked up
fingerprint()
{
    cat "$@" 2>/dev/null | /sbin/md5
}

apply()
{
    rm -f ${STOPPED}
    out=$(/usr/local/bin/php ${SCRIPTS}/setup.php)
    rc=0
    av_restarted=
    if [ "$(setting av)" = "1" ] || [ "$(setting clamd)" = "1" ]; then
        fp=$(fingerprint ${ETC}/clamd.conf)
        if running ${CLAMD_PID} && [ "$(cat ${RUN}/clamd.loaded 2>/dev/null)" != "${fp}" ]; then
            av_restarted=1
            clamd_stop
            sleep 2
        fi
        if clamd_start; then
            echo "${fp}" > ${RUN}/clamd.loaded
        else
            rc=1
        fi
        # the ICAP antivirus service only for proxy listeners, flow-based scans talk to clamd directly
        if [ "$(setting av)" = "1" ]; then
            fp=$(fingerprint ${ETC}/c-icap.conf)
            if running ${ICAP_PID} && [ "$(cat ${RUN}/icap.loaded 2>/dev/null)" != "${fp}" ]; then
                av_restarted=1
                icap_stop
            fi
            if icap_start; then
                echo "${fp}" > ${RUN}/icap.loaded
            else
                rc=1
            fi
        else
            icap_stop
        fi
    else
        icap_stop
        clamd_stop
    fi
    # inspection hop before the proxy, the proxy's icap services point at it
    if [ "$(setting proxy)" = "1" ] && [ "$(setting ipshop)" = "1" ]; then
        if hop_if_up; then
            fp=$(fingerprint ${ETC}/ipshop.json ${SCRIPTS}/ipshop.py)
            if running ${HOP_PID} && [ "$(cat ${RUN}/ipshop.loaded 2>/dev/null)" != "${fp}" ]; then
                hop_stop
            fi
            if hop_start; then
                echo "${fp}" > ${RUN}/ipshop.loaded
            else
                rc=1
            fi
        else
            echo "inspection hop interface ${HOP_IF} could not be set up" >&2
            rc=1
        fi
    else
        hop_stop
        hop_if_down
    fi
    if [ "$(setting proxy)" = "1" ] && [ "$(setting filefilter)" = "1" ]; then
        fp=$(fingerprint ${ETC}/filefilter.json ${SCRIPTS}/filefilter.py ${SCRIPTS}/filetypes.py ${SCRIPTS}/filetypes.json)
        if running ${FF_PID} && [ "$(cat ${RUN}/filefilter.loaded 2>/dev/null)" != "${fp}" ]; then
            ff_stop
        fi
        if ff_start; then
            echo "${fp}" > ${RUN}/filefilter.loaded
        else
            rc=1
        fi
    else
        ff_stop
    fi
    if [ "$(setting portal)" = "1" ]; then
        fp=$(fingerprint ${ETC}/portal.json ${SCRIPTS}/portal.py ${SCRIPTS}/ospx_state.py)
        if running ${PORTAL_PID} && [ "$(cat ${RUN}/portal.loaded 2>/dev/null)" != "${fp}" ]; then
            portal_stop
        fi
        if portal_start; then
            echo "${fp}" > ${RUN}/portal.loaded
        else
            rc=1
        fi
    else
        portal_stop
    fi
    if [ "$(setting proxy)" = "1" ]; then
        # with the url helper code: its processes only restart on a reconfigure
        fp=$(fingerprint ${ETC}/squid.conf ${ETC}/ca/*.pem ${ETC}/errors/ERR_OSPOLICY_* ${SCRIPTS}/urlcheck.py)
        if running ${SQUID_PID}; then
            # a restarted antivirus engine: reconfigure also resets the suspended icap service state
            if [ -n "${av_restarted}" ] || [ "$(cat ${RUN}/squid.loaded 2>/dev/null)" != "${fp}" ]; then
                if ${SQUID} -k parse > /tmp/ospolicy_proxy_parse.log 2>&1; then
                    if ${SQUID} -k reconfigure > /tmp/ospolicy_proxy_reconfigure.log 2>&1; then
                        echo "${fp}" > ${RUN}/squid.loaded
                    else
                        echo "proxy reconfigure failed, see /tmp/ospolicy_proxy_reconfigure.log" >&2
                        rc=1
                    fi
                else
                    echo "proxy configuration invalid, see /tmp/ospolicy_proxy_parse.log" >&2
                    rc=1
                fi
            fi
        elif squid_start; then
            echo "${fp}" > ${RUN}/squid.loaded
        else
            rc=1
        fi
    else
        squid_stop
        rm -f ${RUN}/squid.loaded
    fi
    echo "$out"
    return $rc
}

# the policy compiler leaves the web traffic of proxy-based policies uninspected while the proxy is down (no
# redirect, note proxy_down) and nothing recompiles when it comes up later (boot: the proxy starts in the background
# after the first compile; restart after a crash): reload the ruleset once the proxy runs. Once per proxy start (its
# pid file newer than the compiler notes), so a note with another cause (listener missing) never loops.
sync_ruleset()
{
    running ${SQUID_PID} || return 0
    [ -f ${NOTES} ] && grep -q '"proxy_down"' ${NOTES} || return 0
    [ ${SQUID_PID} -nt ${NOTES} ] || return 0
    logger -p daemon.notice -t ospolicy_proxy "proxy-based inspection is running, reloading the firewall policies to redirect web traffic to it"
    /usr/local/sbin/configctl -d filter reload > /dev/null
}

watchdog()
{
    [ "$(setting proxy)" = "1" ] || return 0
    if [ ! -f ${STOPPED} ] && ! running ${SQUID_PID}; then
        now=$(date +%s)
        if [ "$(cat ${WATCHDOG_RETRY} 2>/dev/null || echo 0)" -le "${now}" ]; then
            logger -p daemon.warning -t ospolicy_proxy "proxy-based inspection is not running, starting it"
            apply > /dev/null
            if running ${SQUID_PID}; then
                rm -f ${WATCHDOG_RETRY}
            else
                # a start that keeps failing (configuration, memory): next attempt in 5 minutes
                echo $((now + 300)) > ${WATCHDOG_RETRY}
                logger -p daemon.err -t ospolicy_proxy "proxy-based inspection did not start, next attempt in 5 minutes"
            fi
        fi
    fi
    sync_ruleset
}

status()
{
    p=false; i=false; c=false; h=false
    running ${SQUID_PID} && p=true
    running ${ICAP_PID} && i=true
    running ${CLAMD_PID} && c=true
    running ${HOP_PID} && h=true
    w=false
    running ${PORTAL_PID} && w=true
    f=false
    running ${FF_PID} && f=true
    echo "{\"proxy\": $p, \"icap\": $i, \"clamd\": $c, \"ipshop\": $h, \"portal\": $w, \"filefilter\": $f, \"free_mb\": $(free_mb)}"
}

case "$1" in
apply|start)
    apply
    ;;
boot)
    apply
    sync_ruleset
    ;;
stop)
    mkdir -p ${RUN} && touch ${STOPPED}
    squid_stop; icap_stop; clamd_stop; hop_stop; hop_if_down; portal_stop; ff_stop
    status
    ;;
restart)
    squid_stop; icap_stop; clamd_stop; hop_stop; portal_stop; ff_stop
    apply
    ;;
status)
    status
    ;;
freshclam)
    [ -f ${ETC}/freshclam.conf ] && /usr/local/bin/freshclam --config-file=${ETC}/freshclam.conf --quiet --no-warnings
    ;;
watchdog)
    watchdog
    ;;
*)
    echo "usage: $0 apply|start|stop|restart|status|freshclam|boot|watchdog" >&2
    exit 2
    ;;
esac
