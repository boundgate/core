#!/bin/sh
# Build the Boundgate packages in a local FreeBSD VM (QEMU/KVM) with the same script the CI build job runs
# in its FreeBSD VM (boundgate/ci/build-packages.sh), so a build can be reproduced without GitHub.
#
#   build-local.sh VERSION SERIES OUTDIR
#
# The VM is the official FreeBSD 15.1 BASIC-CLOUDINIT image (checksum checked), configured on first boot
# through a NoCloud seed (root SSH key). The source tree (git archive of HEAD plus uncommitted changes) is
# copied into the VM; the packages are copied back to OUTDIR.
#
# Environment: BG_BUILD_DIR (work directory, default /tmp/bgbuild), BG_MEM (MB, default 2048), BG_CPUS
# (default 2), BG_BUILD_PORT (SSH port of the build VM, default 10122), CORE_HASH / CORE_TREE (default: from git), CORE_UPSTREAM_VERSION (default: boundgate/UPSTREAM).
# Host requirements: qemu-system-x86_64 with KVM, qemu-img, xz, genisoimage, ssh, git.
set -eu

VERSION=${1:?usage: build-local.sh VERSION SERIES OUTDIR}
SERIES=${2:?usage: build-local.sh VERSION SERIES OUTDIR}
OUT=${3:?usage: build-local.sh VERSION SERIES OUTDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(cd "${HERE}/../.." && pwd)
D=${BG_BUILD_DIR:-/tmp/bgbuild}
REL=15.1-RELEASE
IMG=FreeBSD-${REL}-amd64-BASIC-CLOUDINIT-ufs.qcow2
URL=https://download.freebsd.org/releases/VM-IMAGES/${REL}/amd64/Latest
mkdir -p "${D}" "${OUT}"
OUT=$(cd "${OUT}" && pwd)

cd "${TOP}"
CORE_HASH=${CORE_HASH:-$(git rev-parse --short=9 HEAD)}
CORE_TREE=${CORE_TREE:-$(git rev-parse 'HEAD^{tree}')}
CORE_UPSTREAM_VERSION=${CORE_UPSTREAM_VERSION:-$(sh "${HERE}/release/upstream-record.sh" version)}

SSH="ssh -i ${D}/id_ed25519 -p ${BG_BUILD_PORT:-10122} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=10 root@127.0.0.1"

cd "${D}"
[ -s CHECKSUM.SHA256 ] || curl -sSfO "${URL}/CHECKSUM.SHA256"
if [ ! -s "${IMG}" ]; then
	curl -sSfO "${URL}/${IMG}.xz"
	WANT=$(sed -n "s/^SHA256 (${IMG}.xz) = //p" CHECKSUM.SHA256)
	[ "$(sha256sum "${IMG}.xz" | cut -d' ' -f1)" = "${WANT}" ] || { echo "image checksum mismatch" >&2; rm -f "${IMG}.xz"; exit 1; }
	xz -d "${IMG}.xz"
fi
[ -f id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -C boundgate-build -f id_ed25519

if [ -f vm.pid ] && kill -0 "$(cat vm.pid)" 2> /dev/null; then
	kill "$(cat vm.pid)"; sleep 3
fi
rm -f disk.qcow2 seed.iso
qemu-img create -q -f qcow2 -F qcow2 -b "${D}/${IMG}" disk.qcow2 30G
mkdir -p seed
echo "instance-id: boundgate-build-$(date +%s)" > seed/meta-data
cat > seed/user-data <<EOF
#cloud-config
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
qemu-system-x86_64 -enable-kvm -cpu host -m "${BG_MEM:-2048}" -smp "${BG_CPUS:-2}" -name boundgate-build \
    -drive file=disk.qcow2,format=qcow2,if=virtio -drive file=seed.iso,format=raw,if=virtio,readonly=on \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${BG_BUILD_PORT:-10122}-:22" -device virtio-net-pci,netdev=n0 \
    -display none -serial file:console.log -pidfile vm.pid -daemonize
trap 'kill "$(cat "${D}/vm.pid")" 2> /dev/null || true' EXIT

I=0
until ${SSH} true 2> /dev/null; do
	I=$((I + 10))
	[ ${I} -lt 600 ] || { tail -n 40 console.log >&2; echo "FreeBSD VM not reachable" >&2; exit 1; }
	sleep 10
done
echo "FreeBSD VM up: $(${SSH} 'freebsd-version; pkg -N 2>&1 | head -1')"
${SSH} 'pkg -N > /dev/null 2>&1 || env ASSUME_ALWAYS_YES=yes pkg bootstrap -f > /dev/null'

# the tree as it is (committed and uncommitted, no ignored files)
cd "${TOP}"
if git rev-parse --git-dir > /dev/null 2>&1; then
	git ls-files -co --exclude-standard -z | tar --null -T - -cf -
else
	tar --exclude=./work -cf - .
fi | ${SSH} 'rm -rf /root/src && mkdir -p /root/src && tar -C /root/src -xf -'
${SSH} "cd /root/src && CORE_HASH=${CORE_HASH} CORE_TREE=${CORE_TREE} CORE_UPSTREAM_VERSION=${CORE_UPSTREAM_VERSION} sh boundgate/ci/build-packages.sh ${VERSION} ${SERIES} /root/out"
${SSH} 'cd /root/out && tar -cf - *.pkg *.txt' | tar -C "${OUT}" -xf -
(cd "${OUT}" && sha256sum ./*.pkg | sed 's| \./| |' > SHA256SUMS && cat SHA256SUMS)
