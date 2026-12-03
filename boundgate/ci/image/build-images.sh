#!/bin/sh
# Build the Boundgate installer and disk images of one release on a Linux host with KVM (CI runner or a
# local machine): the official upstream images of the series (signature checked, upstream.sh) are
# remastered in a FreeBSD VM (remaster.sh) with the release's packages.
#
#   build-images.sh VERSION PKGDIR OUTDIR
#
# Writes OUTDIR/Boundgate-VERSION-{dvd-amd64.iso,serial-amd64.img,vga-amd64.img,nano-amd64.img}.bz2 and
# OUTDIR/Boundgate-VERSION-vm-amd64.qcow2 (compressed qcow2).
#
# Environment: BG_SERIES (default 26.7), BG_IMAGE_DIR (work directory, default /tmp/bgimage), BG_CACHE
# (download cache, default BG_IMAGE_DIR/cache), BG_MEM (MB, default 2048), BG_CPUS (default 2),
# BG_IMAGE_TYPES (default "serial vga nano"; vga also builds dvd, dvd builds only the ISO, nano also builds vm), BG_MIN_FREE_GB (free
# space required in BG_IMAGE_DIR before starting, default 10 + 14 per type).
# Host requirements: qemu-system-x86_64 with KVM, qemu-img, lbzip2, xz, genisoimage, curl, openssl, ssh.
set -eu

VERSION=${1:?usage: build-images.sh VERSION PKGDIR OUTDIR}
PKGDIR=$(cd "${2:?usage: build-images.sh VERSION PKGDIR OUTDIR}" && pwd)
OUT=${3:?usage: build-images.sh VERSION PKGDIR OUTDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
SERIES=${BG_SERIES:-26.7}
D=${BG_IMAGE_DIR:-/tmp/bgimage}
CACHE=${BG_CACHE:-${D}/cache}
TYPES=${BG_IMAGE_TYPES:-serial vga nano}
REL=15.1-RELEASE
FBSD=FreeBSD-${REL}-amd64-BASIC-CLOUDINIT-ufs.qcow2
FBSD_URL=https://download.freebsd.org/releases/VM-IMAGES/${REL}/amd64/Latest
mkdir -p "${D}" "${CACHE}" "${OUT}"
OUT=$(cd "${OUT}" && pwd)
PRODUCT=Boundgate

echo "${VERSION}" | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{6}$' || { echo "invalid version ${VERSION}" >&2; exit 1; }
ls "${PKGDIR}/boundgate-${VERSION}.pkg" > /dev/null

step()
{
	echo
	echo "==> [$(date -u +%H:%M:%S)] ${*}"
}

# disk space: the build VM's disk grows to about 12 GB per image type (tree, images, packages), plus the
# decompressed upstream images and the results; refuse to start when the work directory's file system has
# less than that plus a reserve (shared hosts run other VMs on the same disk)
NTYPES=$(echo "${TYPES}" | wc -w)
NEED=${BG_MIN_FREE_GB:-$((10 + 14 * NTYPES))}
FREE=$(df -Pk "${D}" | awk 'NR == 2 { print int($4 / 1048576) }')
if [ "${FREE}" -lt "${NEED}" ]; then
	echo "build-images.sh: only ${FREE} GB free on the file system of ${D}, ${NEED} GB needed for '${TYPES}'" \
	    "(BG_MIN_FREE_GB overrides; build fewer types with BG_IMAGE_TYPES)" >&2
	exit 1
fi
echo "disk: ${FREE} GB free, ${NEED} GB needed"

step "Upstream ${SERIES} images"
# shellcheck disable=SC2046
sh "${HERE}/upstream.sh" "${SERIES}" "${CACHE}" $(echo " ${TYPES} " | sed 's/ dvd / vga /')
for T in serial vga nano; do
	rm -f "${D}/up-${T}.img"
	# the ISO is made from the vga image's tree
	case " ${TYPES} " in *" ${T} "*) ;; *" dvd "*) [ "${T}" = vga ] || { truncate -s 1M "${D}/up-${T}.img"; continue; } ;;
	*) truncate -s 1M "${D}/up-${T}.img"; continue ;; esac
	lbzip2 -dc "${CACHE}/OPNsense-${SERIES}-${T}-amd64.img.bz2" > "${D}/up-${T}.img"
done
ls -l "${D}"/up-*.img

step "FreeBSD ${REL} build machine"
cd "${CACHE}"
[ -s CHECKSUM.SHA256 ] || curl -sSfo CHECKSUM.SHA256 "${FBSD_URL}/CHECKSUM.SHA256"
if [ ! -s "${FBSD}" ]; then
	curl -sSfO "${FBSD_URL}/${FBSD}.xz"
	WANT=$(sed -n "s/^SHA256 (${FBSD}.xz) = //p" CHECKSUM.SHA256)
	[ "$(sha256sum "${FBSD}.xz" | cut -d' ' -f1)" = "${WANT}" ] || { echo "FreeBSD image checksum mismatch" >&2; rm -f "${FBSD}.xz"; exit 1; }
	xz -d "${FBSD}.xz"
fi
cd "${D}"
[ -f id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C boundgate-image -f id_ed25519
SSH="ssh -i ${D}/id_ed25519 -p 10322 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 root@127.0.0.1"
if [ -f vm.pid ] && kill -0 "$(cat vm.pid)" 2> /dev/null; then
	kill "$(cat vm.pid)"
	sleep 3
fi
rm -f disk.qcow2 seed.iso
qemu-img create -q -f qcow2 -F qcow2 -b "${CACHE}/${FBSD}" disk.qcow2 40G
mkdir -p seed
echo "instance-id: boundgate-image-$(date +%s)" > seed/meta-data
cat > seed/user-data <<EOF
#cloud-config
# no first-boot upgrade of the build machine's own base system (time and disk; it is thrown away)
package_update: false
package_upgrade: false
runcmd:
  - mkdir -p /root/.ssh
  - echo '$(cat id_ed25519.pub)' > /root/.ssh/authorized_keys
  - chmod 700 /root/.ssh
  - chmod 600 /root/.ssh/authorized_keys
  - echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config
  - service sshd enable
  - service sshd restart
EOF
genisoimage -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data
# disks: vtbd0 system, vtbd1 seed, vtbd2 serial, vtbd3 vga, vtbd4 nano
qemu-system-x86_64 -enable-kvm -cpu host -m "${BG_MEM:-2048}" -smp "${BG_CPUS:-2}" -name boundgate-image \
    -drive file=disk.qcow2,format=qcow2,if=virtio -drive file=seed.iso,format=raw,if=virtio,readonly=on \
    -drive file=up-serial.img,format=raw,if=virtio,readonly=on \
    -drive file=up-vga.img,format=raw,if=virtio,readonly=on \
    -drive file=up-nano.img,format=raw,if=virtio,readonly=on \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:10322-:22 -device virtio-net-pci,netdev=n0 \
    -display none -serial file:console.log -pidfile vm.pid -daemonize
trap 'kill "$(cat "${D}/vm.pid")" 2> /dev/null || true' EXIT
I=0
until ${SSH} true 2> /dev/null; do
	I=$((I + 10))
	[ ${I} -lt 600 ] || { tail -n 40 console.log >&2; echo "FreeBSD VM not reachable" >&2; exit 1; }
	sleep 10
done
echo "FreeBSD VM up: $(${SSH} freebsd-version)"

step "Remaster"
${SSH} 'rm -rf /root/bg && mkdir -p /root/bg/pkg'
(cd "${PKGDIR}" && tar -cf - ./*.pkg) | ${SSH} 'tar -C /root/bg/pkg -xf -'
${SSH} 'cat > /root/bg/remaster.sh' < "${HERE}/remaster.sh"
${SSH} "BG_IMAGE_TYPES='${TYPES}' sh /root/bg/remaster.sh ${VERSION} /root/bg/pkg /root/bg/out \
    serial=/dev/vtbd2p4 vga=/dev/vtbd3p4 nano=/dev/vtbd4a"

step "Compress"
rm -f "${D}"/up-*.img
for F in $(${SSH} 'cd /root/bg/out && ls'); do
	case "${F}" in
	*.qcow2)
		${SSH} "cat /root/bg/out/${F}" > "${D}/${F}"
		qemu-img convert -c -O qcow2 "${D}/${F}" "${OUT}/${F}"
		rm -f "${D}/${F}"
		;;
	*)
		${SSH} "cat /root/bg/out/${F}" | lbzip2 -9 > "${OUT}/${F}.bz2"
		;;
	esac
	${SSH} "rm -f /root/bg/out/${F}"
done
${SSH} 'shutdown -p now' > /dev/null 2>&1 || true
sleep 5
# the build VM's disk is not needed again
rm -f "${D}/disk.qcow2" "${D}"/up-*.img

step "Result"
cd "${OUT}"
ls -l ${PRODUCT}-"${VERSION}"-*
