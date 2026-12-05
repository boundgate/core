#!/bin/sh
# Forced command of the join account (boundgate-join, heartbeat sshd, password derived from the HA password).
# The caller proved it knows the HA password (sshd checked it). It sends its identity (JSON, one line) on stdin;
# we store it for the cluster daemon (inbox) and answer with ours. Keys are only ever taken from such inbound
# joins, so both sides of a pair prove the password to each other (each logs in to the other).
STATE=/var/db/policyha
umask 077
line=$(head -c 16384 | head -n 1)
f=$(mktemp "$STATE/inbox/join.XXXXXX") || exit 1
printf '%s\n' "$line" > "$f"
chmod 0644 "$f"
cat "$STATE/identity.json"
echo
