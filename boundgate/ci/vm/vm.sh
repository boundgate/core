#!/bin/sh
# QEMU/KVM test firewall for CI (Linux runner): the official nano image of the platform series, booted with
# a generated first-boot configuration, reachable from the runner over SSH and HTTPS.
#
#   vm.sh image              download the nano image of the series (cached in BG_CACHE), check its signature
#                            chain against the pinned release key, create the run's disk (qcow2 overlay)
#   vm.sh creds              throw-away root password, SSH key and API key of this run (BG_VM_DIR/creds.env)
#   vm.sh provision          first boot with the stock configuration, copy the generated config.xml over the
#                            serial console, reboot, wait for SSH
#   vm.sh start | stop       boot / power off the VM
#   vm.sh wait               wait until SSH answers
#   vm.sh ssh CMD...         run a shell command as root (CMD is fed to /bin/sh)
#   vm.sh put SRC DST        copy a file to the VM
#   vm.sh get SRC DST        copy a file from the VM
#
# QEMU guest agent channel (org.qemu.guest_agent.0): socket BG_VM_DIR/qga.sock on the runner.
#
# Networks (QEMU user networking, documentation ranges):
#   vtnet0 LAN   192.0.2.0/25, firewall .1; runner 127.0.0.1:10443 -> 443 and 127.0.0.1:10022 -> 22
#   vtnet1 WAN   203.0.113.0/28, firewall .2, gateway .1 with NAT to the internet, DNS .3
#   vtnet2 WAN2  198.51.100.0/28 (isolated)
#   vtnet3 DMZ   192.0.2.128/27 (isolated)
#
# Environment: BG_VM_DIR (work directory, default $RUNNER_TEMP/bgvm), BG_CACHE (image cache directory),
# BG_SSH_PORT / BG_HTTPS_PORT (runner ports, default 10022 / 10443; another port pair runs a second VM),
# BG_SERIES (default 26.7), BG_MEM (MB, default 6144), BG_CPUS (default 4), BG_IMAGE (a Boundgate image to
# boot instead of the upstream nano image: nano .img[.bz2] or an installed disk .qcow2).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "${HERE}/../../.." && pwd)
D=${BG_VM_DIR:-${RUNNER_TEMP:-/tmp}/bgvm}
CACHE=${BG_CACHE:-${D}/cache}
SERIES=${BG_SERIES:-26.7}
MIRROR=https://pkg.opnsense.org/releases/${SERIES}
MEM=${BG_MEM:-6144}
CPUS=${BG_CPUS:-4}
SSH_PORT=${BG_SSH_PORT:-10022}
HTTPS_PORT=${BG_HTTPS_PORT:-10443}
# sha256 of the upstream release signing key OPNsense-<series>.pub (trust anchor of the image download)
PUBKEY_SHA256_26_7=9f3b76ffef38fb6405595038b324b61043c9a2c375ae5c151d628508e9a845ce

mkdir -p "${D}" "${CACHE}"

fail()
{
	echo "vm.sh: ERROR: ${*}" >&2
	exit 1
}

sshcmd()
{
	ssh -i "${D}/id_ed25519" -p "${SSH_PORT}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	    -o LogLevel=ERROR -o ServerAliveInterval=30 -o ConnectTimeout=10 -o BatchMode=yes root@127.0.0.1 "$@"
}

running()
{
	[ -f "${D}/vm.pid" ] && kill -0 "$(cat "${D}/vm.pid")" 2> /dev/null
}

image()
{
	if [ -n "${BG_IMAGE:-}" ]; then
		# a Boundgate image (nano .img[.bz2] or an installed disk .qcow2) instead of the upstream one
		rm -f "${D}/base.img" "${D}/base.qcow2"
		case "${BG_IMAGE}" in
		*.bz2) lbzip2 -dc "${BG_IMAGE}" > "${D}/base.img"; BASE=${D}/base.img; FMT=raw ;;
		*.qcow2) cp "${BG_IMAGE}" "${D}/base.qcow2"; BASE=${D}/base.qcow2; FMT=qcow2 ;;
		*) cp "${BG_IMAGE}" "${D}/base.img"; BASE=${D}/base.img; FMT=raw ;;
		esac
		qemu-img create -q -f qcow2 -F "${FMT}" -b "${BASE}" "${D}/disk.qcow2" 20G
		echo "disk ${D}/disk.qcow2 (20 GB overlay of ${BG_IMAGE})"
		return
	fi
	IMG=OPNsense-${SERIES}-nano-amd64.img
	case "${SERIES}" in
	26.7) PIN=${PUBKEY_SHA256_26_7} ;;
	*) fail "no pinned release key for series ${SERIES}" ;;
	esac
	cd "${CACHE}"
	for F in "${IMG}.bz2" "OPNsense-${SERIES}-checksums-amd64.sha256" \
	    "OPNsense-${SERIES}-checksums-amd64.sha256.sig" "OPNsense-${SERIES}.pub"; do
		[ -s "${F}" ] || curl -sSf --retry 3 -o "${F}" "${MIRROR}/${F}"
	done
	[ "$(sha256sum "OPNsense-${SERIES}.pub" | cut -d' ' -f1)" = "${PIN}" ] || \
	    fail "OPNsense-${SERIES}.pub does not match the pinned release key"
	openssl base64 -d -in "OPNsense-${SERIES}-checksums-amd64.sha256.sig" -out "${D}/checksums.sig"
	openssl dgst -sha256 -verify "OPNsense-${SERIES}.pub" -signature "${D}/checksums.sig" \
	    "OPNsense-${SERIES}-checksums-amd64.sha256" || fail "checksum file signature invalid"
	WANT=$(sed -n "s/^SHA256 (${IMG}.bz2) = //p" "OPNsense-${SERIES}-checksums-amd64.sha256")
	[ -n "${WANT}" ] || fail "no checksum for ${IMG}.bz2"
	[ "$(sha256sum "${IMG}.bz2" | cut -d' ' -f1)" = "${WANT}" ] || {
		rm -f "${IMG}.bz2"
		fail "${IMG}.bz2: sha256 mismatch (removed from the cache)"
	}
	echo "image ${IMG}.bz2 verified (sha256 ${WANT})"
	lbzip2 -dc "${IMG}.bz2" > "${D}/base.img"
	cd "${D}"
	qemu-img create -q -f qcow2 -F raw -b "${D}/base.img" "${D}/disk.qcow2" 20G
	echo "disk ${D}/disk.qcow2 (20 GB overlay)"
}

creds()
{
	umask 077
	[ -f "${D}/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C boundgate-ci -f "${D}/id_ed25519"
	ROOT_PASS=$(openssl rand -hex 16)
	API_KEY=$(openssl rand -hex 32)
	API_SECRET=$(openssl rand -hex 32)
	USER_PASS=$(openssl rand -hex 12)
	PSK1=$(openssl rand -hex 16)
	PSK2=$(openssl rand -hex 16)
	{
		echo "BG_SSH_PUBKEY=${D}/id_ed25519.pub"
		echo "BG_ROOT_PASS=${ROOT_PASS}"
		echo "BG_ROOT_HASH='$(openssl passwd -6 "${ROOT_PASS}")'"
		echo "BG_API_KEY=${API_KEY}"
		echo "BG_API_SECRET=${API_SECRET}"
		echo "BG_API_HASH='$(openssl passwd -6 "${API_SECRET}")'"
		echo "BG_USER_PASS=${USER_PASS}"
		echo "BG_PSK_BRANCH=${PSK1}"
		echo "BG_PSK_RA=${PSK2}"
		echo "BG_URL=https://127.0.0.1:${HTTPS_PORT}"
	} > "${D}/creds.env"
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		for V in "${ROOT_PASS}" "${API_SECRET}" "${USER_PASS}" "${PSK1}" "${PSK2}"; do
			echo "::add-mask::${V}"
		done
	fi
	echo "credentials in ${D}/creds.env"
}

start()
{
	running && { echo "already running"; return 0; }
	EXTRA=
	[ "${1:-}" = "--import" ] && EXTRA="-drive file=${D}/import.img,format=raw,if=virtio,readonly=on"
	rm -f "${D}/console.sock" "${D}/qga.sock"
	# shellcheck disable=SC2086
	qemu-system-x86_64 -enable-kvm -cpu host -m "${MEM}" -smp "${CPUS}" -name boundgate-ci \
	    -drive file="${D}/disk.qcow2",format=qcow2,if=virtio,cache=unsafe ${EXTRA} \
	    -netdev "user,id=lan,net=192.0.2.0/25,host=192.0.2.2,dhcpstart=192.0.2.100,ipv6=off,hostfwd=tcp:127.0.0.1:${HTTPS_PORT}-192.0.2.1:443,hostfwd=tcp:127.0.0.1:${SSH_PORT}-192.0.2.1:22" \
	    -device virtio-net-pci,netdev=lan,mac=52:54:00:b6:00:10 \
	    -netdev "user,id=wan,net=203.0.113.0/28,host=203.0.113.1,dns=203.0.113.3,dhcpstart=203.0.113.9,ipv6=off" \
	    -device virtio-net-pci,netdev=wan,mac=52:54:00:b6:00:11 \
	    -netdev "user,id=wan2,net=198.51.100.0/28,host=198.51.100.1,dhcpstart=198.51.100.9,ipv6=off,restrict=on" \
	    -device virtio-net-pci,netdev=wan2,mac=52:54:00:b6:00:12 \
	    -netdev "user,id=dmz,net=192.0.2.128/27,host=192.0.2.158,dhcpstart=192.0.2.140,ipv6=off,restrict=on" \
	    -device virtio-net-pci,netdev=dmz,mac=52:54:00:b6:00:13 \
	    -display none -chardev "socket,id=con,path=${D}/console.sock,server=on,wait=off,logfile=${D}/console.log,logappend=on" \
	    -serial chardev:con -monitor "unix:${D}/monitor.sock,server,nowait" \
	    -device virtio-serial -chardev "socket,id=qga,path=${D}/qga.sock,server=on,wait=off" \
	    -device virtserialport,chardev=qga,name=org.qemu.guest_agent.0 \
	    -pidfile "${D}/vm.pid" -daemonize
	echo "started (pid $(cat "${D}/vm.pid")), console log ${D}/console.log"
}

stop()
{
	running || { echo "not running"; return 0; }
	echo system_powerdown | python3 -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.read().encode()); s.close()" \
	    "${D}/monitor.sock"
	I=0
	while running && [ ${I} -lt 120 ]; do sleep 1; I=$((I + 1)); done
	running && kill "$(cat "${D}/vm.pid")"
	rm -f "${D}/vm.pid"
	echo stopped
}

wait_ssh()
{
	LIMIT=${1:-900}
	I=0
	until sshcmd true 2> /dev/null; do
		I=$((I + 10))
		if [ ${I} -ge "${LIMIT}" ]; then
			echo "--- last console output ---" >&2
			tail -n 60 "${D}/console.log" >&2 || true
			fail "SSH not reachable after ${LIMIT} s"
		fi
		sleep 10
	done
	echo "SSH reachable"
}

provision()
{
	[ -f "${D}/creds.env" ] || creds
	set -a
	# shellcheck disable=SC1091
	. "${D}/creds.env"
	set +a
	python3 "${HERE}/gen_config.py" "${TOP}/src/etc/config.xml.sample" "${D}/config.xml"
	rm -f "${D}/import.img"
	truncate -s 16M "${D}/import.img"
	mkfs.vfat -n BGCONF "${D}/import.img" > /dev/null
	mmd -i "${D}/import.img" ::/conf
	mcopy -i "${D}/import.img" "${D}/config.xml" ::/conf/config.xml
	start --import
	# the nano image boots with the stock configuration (LAN vtnet0, WAN vtnet1 over DHCP) to the login
	# prompt; log in with the factory password, open a shell, copy our configuration and reboot
	# BG_FACTORY_STATE=1: record the factory system's state first (policy anchors, filter rules)
	FACTORY="sleep=0"
	[ -n "${BG_FACTORY_STATE:-}" ] && FACTORY="send=sh -c 'echo FACTORY-\"\"BEGIN; echo POLICY \`pfctl -a ospolicy -sr | wc -l\`; echo LOCALIN \`pfctl -a ospolicy_local -sr | wc -l\`; echo RULES \`pfctl -s rules | wc -l\`; pfctl -s rules | head -n 40; echo FACTORY-\"\"STATE'\r"
	# factory password: the upstream image's, or Boundgate's on a Boundgate image, which must refuse the
	# upstream one (checked first)
	PASS=opnsense
	set -- "expect=login:@1100"
	if [ -n "${BG_IMAGE:-}" ]; then
		PASS=boundgate
		set -- "$@" "send=root\r" "expect=Password:@60" "send=opnsense\r" "expect=Login incorrect@60" "expect=login:@60"
	fi
	timeout 1200 python3 "${HERE}/console.py" "${D}/console.sock" \
	    "$@" "send=root\r" "expect=Password:@60" "send=${PASS}\r" \
	    "expect=Enter an option:@120" "send=8\r" "expect=# @60" "${FACTORY}" "sleep=5" \
	    "send=mkdir -p /tmp/imp; mount_msdosfs -o ro /dev/vtbd1 /tmp/imp && cp /tmp/imp/conf/config.xml /conf/config.xml && umount /tmp/imp && echo COPIED-\"\"OK\r" \
	    "expect=COPIED-OK@60" "send=shutdown -p now\r" "sleep=5" > "${D}/provision.log" 2>&1 || {
		tail -n 80 "${D}/provision.log" >&2
		fail "first boot did not reach the console shell"
	}
	I=0
	while running && [ ${I} -lt 180 ]; do sleep 1; I=$((I + 1)); done
	running && stop
	rm -f "${D}/vm.pid"
	start
	wait_ssh 900
}

CMD=${1:-}
[ $# -gt 0 ] && shift
case "${CMD}" in
image) image ;;
creds) creds ;;
provision) provision ;;
start) start "$@" ;;
stop) stop ;;
wait) wait_ssh "$@" ;;
ssh) printf '%s\n' "$*" | sshcmd /bin/sh -s ;;
put) sshcmd "cat > '${2}'" < "${1}" ;;
get) sshcmd "cat '${1}'" > "${2}" ;;
*) sed -n '2,25p' "$0"; exit 2 ;;
esac
