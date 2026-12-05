#!/bin/sh
# Forced command of the cluster account (boundgate-ha, key only, heartbeat sshd): fixed verbs, nothing else.
#   push-config   configuration of the primary on stdin (see receive.php), applied through configd
#   status        this member's cluster status (JSON)
#   checksum      sha256 of the last configuration received from the primary
#   ping          "pong"
STATE=/var/db/policyha
case "$SSH_ORIGINAL_COMMAND" in
push-config)
    umask 077
    head -c 67108864 > "$STATE/incoming/config.xml.tmp" && mv "$STATE/incoming/config.xml.tmp" "$STATE/incoming/config.xml"
    exec /usr/local/sbin/configctl policy_ha receive
    ;;
status)
    exec /usr/local/sbin/configctl policy_ha status
    ;;
checksum)
    cat "$STATE/received.sha256" 2>/dev/null
    ;;
ping)
    echo pong
    ;;
*)
    echo "unknown request" >&2
    exit 1
    ;;
esac
