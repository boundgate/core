#!/bin/sh
# Runs as root on a FreeBSD build machine (the VM build-images.sh starts). Turns the official upstream
# installer images of the platform series into Boundgate images:
#
#   remaster.sh VERSION PKGDIR OUTDIR serial=DEV vga=DEV nano=DEV
#
# DEV is the disk that holds the decompressed upstream image (serial / vga: GPT, root file system in
# partition 4; nano: BSD label, partition a). For every image type the upstream root file system is copied,
# then in a chroot:
#   * the base and kernel sets and every upstream package are brought to the newest version of the series
#     (signed upstream sets and repository, as a firmware update does);
#   * the upstream core package gives way to the Boundgate core package, boundgate-repo and the extra
#     packages of PKGDIR, installed as repository "Boundgate" (later updates come from pkg.boundgate.org);
#   * the factory configuration is the one of the Boundgate package, with the console settings upstream's
#     image build adds per type; boot loader settings are generated again (Boundgate brand and logo);
#   * the installer screens are titled "Boundgate Setup" (see BRANDING below);
#   * volume labels Boundgate_Install / BOUNDGATE_INSTALL / Boundgate_Nano, new entropy, new file list for
#     the installer's verification.
# BG_IMAGE_TYPES limits the run to some of serial, vga (also builds dvd), dvd (only the ISO), nano (also
# builds vm).
# The images are then built the way upstream's image build (opnsense/tools build/*.sh) builds them:
#   OUTDIR/Boundgate-VERSION-dvd-amd64.iso      UEFI + BIOS ISO, live system and installer, VGA console
#   OUTDIR/Boundgate-VERSION-vga-amd64.img      USB installer, VGA console
#   OUTDIR/Boundgate-VERSION-serial-amd64.img   USB installer, serial console 115200
#   OUTDIR/Boundgate-VERSION-nano-amd64.img     preinstalled system (4 GB, grows to the medium)
#   OUTDIR/Boundgate-VERSION-vm-amd64.qcow2     preinstalled virtual machine disk (20 GB, UEFI + BIOS)
set -eu

VERSION=${1:?usage: remaster.sh VERSION PKGDIR OUTDIR serial=DEV vga=DEV nano=DEV}
PKGDIR=$(cd "${2:?}" && pwd)
OUT=${3:?}
shift 3
SERIAL_DEV=''
VGA_DEV=''
NANO_DEV=''
for A in "$@"; do
	case "${A}" in
	serial=*) SERIAL_DEV=${A#serial=} ;;
	vga=*) VGA_DEV=${A#vga=} ;;
	nano=*) NANO_DEV=${A#nano=} ;;
	*) echo "unknown argument ${A}" >&2; exit 2 ;;
	esac
done
: "${SERIAL_DEV:?serial=DEV missing}" "${VGA_DEV:?vga=DEV missing}" "${NANO_DEV:?nano=DEV missing}"

PRODUCT=Boundgate
COMSPEED=115200
CONFIG_XML=/usr/local/etc/config.xml
WORK=${BG_IMAGE_WORK:-/work}
CACHE=${WORK}/pkgcache
mkdir -p "${OUT}" "${WORK}" "${CACHE}"
OUT=$(cd "${OUT}" && pwd)

echo "${VERSION}" | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{6}$' || { echo "invalid version ${VERSION}" >&2; exit 1; }
ls "${PKGDIR}/boundgate-${VERSION}.pkg" "${PKGDIR}/boundgate-repo-${VERSION}.pkg" > /dev/null

step()
{
	echo
	echo "==> [$(date -u +%H:%M:%S)] ${*}"
}

# chroot helpers -------------------------------------------------------------------------------------

enter()
{
	R=${1}
	mount -t devfs devfs "${R}/dev"
	mkdir -p "${R}/var/cache/pkg" "${R}/tmp/bgpkg"
	mount -t nullfs "${CACHE}" "${R}/var/cache/pkg"
	[ -f "${R}/etc/resolv.conf" ] && cp -p "${R}/etc/resolv.conf" "${R}/tmp/resolv.conf.image"
	cp /etc/resolv.conf "${R}/etc/resolv.conf"
}

leave()
{
	R=${1}
	umount "${R}/var/cache/pkg" 2> /dev/null || true
	umount "${R}/dev" 2> /dev/null || true
	if [ -f "${R}/tmp/resolv.conf.image" ]; then
		mv "${R}/tmp/resolv.conf.image" "${R}/etc/resolv.conf"
	else
		rm -f "${R}/etc/resolv.conf"
	fi
}

cleanup()
{
	set +e
	for R in "${WORK}"/tree-*; do
		[ -d "${R}" ] && leave "${R}"
	done
	for M in "${WORK}"/src-*; do
		umount "${M}" 2> /dev/null
	done
}
trap cleanup EXIT

in_root()
{
	R=${1}
	shift
	chroot "${R}" /usr/bin/env ASSUME_ALWAYS_YES=yes IGNORE_OSVERSION=yes /bin/sh -ec "$*"
}

# XML additions of upstream's image build (opnsense/tools config/<series>/extras.conf, *_hook)
xml_insert()
{
	R=${1}
	AFTER=${2}
	FILE=${3}
	grep -q "<${AFTER}>" "${R}${CONFIG_XML}" || { echo "config.xml has no <${AFTER}>" >&2; exit 1; }
	sed -i '' -e "/<${AFTER}>/r ${FILE}" "${R}${CONFIG_XML}"
}

# image types ---------------------------------------------------------------------------------------

copy_tree()
{
	TYPE=${1} DEV=${2}
	SRC=${WORK}/src-${TYPE}
	R=${WORK}/tree-${TYPE}
	step "${TYPE}: copy the upstream root file system from ${DEV}"
	mkdir -p "${SRC}"
	mount -o ro "${DEV}" "${SRC}"
	[ -f "${SRC}/usr/local/sbin/opnsense-version" ] || { echo "${DEV} holds no upstream root file system" >&2; exit 1; }
	echo "upstream: $(sed -n 's/.*"CORE_PRODUCT": "\(.*\)".*/\1/p; s/.*"CORE_PKGVERSION": "\(.*\)".*/\1/p' "${SRC}/usr/local/opnsense/version/core" | tr '\n' ' ')"
	[ -d "${R}" ] && chflags -R 0 "${R}"
	rm -rf "${R}"
	mkdir -p "${R}"
	tar -C "${SRC}" -cf - . | tar -C "${R}" -xpf -
	umount "${SRC}"
	rmdir "${SRC}"
}

customize()
{
	TYPE=${1}
	R=${WORK}/tree-${TYPE}
	enter "${R}"

	step "${TYPE}: packages"
	rm -rf "${R}/tmp/bgpkg"
	mkdir -p "${R}/tmp/bgpkg"
	cp "${PKGDIR}"/*.pkg "${R}/tmp/bgpkg/"
	# the packages of this release as repository "Boundgate" (installed packages remember the repository
	# name, so later updates come from pkg.boundgate.org through the configuration boundgate-repo installs)
	cat > "${R}/usr/local/etc/pkg/repos/zz-image.conf" <<CONF
Boundgate: {
  url: "file:///tmp/bgpkg",
  signature_type: "none",
  priority: 20,
  enabled: yes
}
CONF
	in_root "${R}" '
		pkg -N > /dev/null
		echo "upstream core: $(pkg query "%n-%v" opnsense)"
		pkg update -f -r OPNsense
		pkg upgrade -y -r OPNsense pkg
		NAMES=$(cd /tmp/bgpkg && for P in *.pkg; do pkg query -F "$P" "%n"; done)
		pkg repo /tmp/bgpkg > /dev/null
		pkg update -f
		pkg -vv | sed -n "/^Repositories:/,\$p"
		# the upstream core package is replaced without running its scripts (they manage a running
		# system); the Boundgate core package is installed with its scripts, as upstream images do
		pkg set -y -v 0 opnsense
		pkg delete -fy -D opnsense
		pkg upgrade -y -r OPNsense
		# dependencies come from the upstream repository; the priority of "Boundgate" (20 over 11) picks ours
		pkg install -y ${NAMES}
		for N in ${NAMES}; do [ "$(pkg query "%R" "$N")" = Boundgate ] || { echo "$N is not from Boundgate"; exit 1; }; done
		pkg set -y -v 1 boundgate
		if pkg rquery -r OPNsense "%n" ttyd > /dev/null 2>&1; then pkg install -y -r OPNsense ttyd; fi
		# hypervisor guest agents (dependencies of the core package; only the matching one starts at boot)
		for N in qemu-guest-agent open-vm-tools-nox11; do pkg info -e "$N" || pkg install -y -r OPNsense "$N"; pkg info -e "$N"; done
		pkg check -d -n -y
		echo "installed: $(pkg query "%n-%v (%R)" boundgate) $(pkg query "%n-%v" boundgate-repo)"
		opnsense-version
		# the package scripts start configd (and try the steps that need a running firewall; they run on
		# first boot): stop it again before the file system is copied
		/usr/local/etc/rc.d/configd stop || true
	'
	rm -f "${R}/usr/local/etc/pkg/repos/zz-image.conf"
	rm -rf "${R}/tmp/bgpkg"

	step "${TYPE}: base and kernel sets"
	in_root "${R}" '
		echo "before: base $(opnsense-version -v base) kernel $(opnsense-version -v kernel)"
		opnsense-update -bk
		rm -rf /boot/kernel.old
		echo "after: base $(opnsense-version -v base) kernel $(opnsense-version -v kernel)"
	'

	step "${TYPE}: factory configuration and boot loader"
	# the factory configuration (copied to /conf/config.xml on first boot) is the Boundgate package's
	# (pkg keeps the upstream image's modified copy, so it is replaced with the package's sample here)
	cp -p "${R}${CONFIG_XML}.sample" "${R}${CONFIG_XML}"
	cp -p "${R}${CONFIG_XML}" "${WORK}/config.xml.${TYPE}"
	grep -q '<hostname>boundgate</hostname>' "${R}${CONFIG_XML}" || { echo "factory configuration is not Boundgate's" >&2; exit 1; }
	case "${TYPE}" in
	serial)
		printf '    <serialspeed>%s</serialspeed>\n    <primaryconsole>serial</primaryconsole>\n' "${COMSPEED}" > "${WORK}/x.xml"
		xml_insert "${R}" system "${WORK}/x.xml"
		echo "-S${COMSPEED} -h" > "${R}/boot.config"
		;;
	vga)
		# beyond upstream: the VGA installers (USB and ISO) also run a login on the serial port, so they can be
		# used on machines without a screen (VGA first, serial second; the loader writes to both)
		printf '    <serialspeed>%s</serialspeed>\n    <primaryconsole>video</primaryconsole>\n    <secondaryconsole>serial</secondaryconsole>\n' "${COMSPEED}" > "${WORK}/x.xml"
		xml_insert "${R}" system "${WORK}/x.xml"
		;;
	nano)
		printf '    <use_mfs_tmp/>\n    <use_mfs_var/>\n    <serialspeed>%s</serialspeed>\n    <primaryconsole>serial</primaryconsole>\n    <secondaryconsole>video</secondaryconsole>\n' "${COMSPEED}" > "${WORK}/x.xml"
		xml_insert "${R}" system "${WORK}/x.xml"
		printf '    <Hostwatch>\n      <general>\n        <enabled>0</enabled>\n      </general>\n    </Hostwatch>\n' > "${WORK}/x.xml"
		xml_insert "${R}" OPNsense "${WORK}/x.xml"
		sed -i '' -e '/<rrd>/,/<\/rrd>/d' "${R}${CONFIG_XML}"
		echo "-S${COMSPEED} -h -D" > "${R}/boot.config"
		;;
	esac
	rm -f "${WORK}/x.xml"
	in_root "${R}" '/usr/local/etc/rc.loader'
	echo 'kern.cam.boot_delay="10000"' >> "${R}/boot/loader.conf"
	case "${TYPE}" in
	serial)
		printf 'comconsole_speed="%s"\nconsole="comconsole"\nboot_serial="YES"\n' "${COMSPEED}" >> "${R}/boot/loader.conf"
		;;
	vga)
		printf 'comconsole_speed="%s"\nconsole="vidconsole,comconsole"\nboot_multicons="YES"\n' "${COMSPEED}" >> "${R}/boot/loader.conf"
		;;
	nano)
		printf 'comconsole_speed="%s"\nconsole="comconsole,vidconsole"\nboot_multicons="YES"\nboot_serial="YES"\n' "${COMSPEED}" >> "${R}/boot/loader.conf"
		;;
	esac
	grep -q '^loader_brand="boundgate"' "${R}/boot/loader.conf" || { echo "loader.conf: no Boundgate brand" >&2; exit 1; }

	# BRANDING: the installer (package opnsense-installer, /usr/libexec/bsdinstall/opnsense*, and the partition
	# editor binaries partedit / scriptedpart of the upstream base set) titles every screen "OPNsense
	# Installer". Exactly that string becomes "Boundgate Setup" (in the binaries NUL-padded to the same
	# length, so the C string just ends earlier); the product name and version on the screens come from
	# opnsense-version. Nothing else of the installer changes.
	step "${TYPE}: installer title"
	in_root "${R}" "\$(ls /usr/local/bin/python3.* | grep -E 'python3[.][0-9]+\$' | head -n 1) -I -c '
import os
d = \"/usr/libexec/bsdinstall\"
old, new = b\"OPNsense Installer\", b\"Boundgate Setup\"
for n in sorted(os.listdir(d)):
    p = os.path.join(d, n)
    if os.path.islink(p) or not os.path.isfile(p):
        continue
    data = open(p, \"rb\").read()
    if old not in data:
        continue
    binary = data.startswith(b\"\\x7fELF\")
    data = data.replace(old, new + b\"\\0\" * (len(old) - len(new)) if binary else new)
    st = os.stat(p)
    open(p, \"wb\").write(data)
    os.chmod(p, st.st_mode)
    print(\"installer title:\", n, \"(binary)\" if binary else \"\")
'"
	# the FreeBSD parts of the installer (keymap, boot configuration, error dialogs) name the system by OSNAME
	# ("FreeBSD" by default): the product name, and their titles read the same as ours
	sed -i '' -e 's/^: \${OSNAME:=FreeBSD}$/: ${OSNAME:=Boundgate}/' "${R}/usr/share/bsdconfig/common.subr"
	grep -q '^: \${OSNAME:=Boundgate}$' "${R}/usr/share/bsdconfig/common.subr" || { echo "OSNAME default not set" >&2; exit 1; }
	for F in $(grep -rlF '$OSNAME Installer' "${R}/usr/libexec/bsdinstall/" || true); do
		sed -i '' -e 's/\$OSNAME Installer/Boundgate Setup/g' "${F}"
	done
	! grep -rl 'OPNsense Installer' "${R}/usr/libexec/bsdinstall/" || { echo "installer title not replaced" >&2; exit 1; }
	grep -rl 'OPNsense' "${R}/usr/libexec/bsdinstall/" | sed 's/^/installer: still names the upstream project (not shown as a title): /' || true

	step "${TYPE}: clean up"
	leave "${R}"
	# runtime state of the build (package caches, logs of the install steps that need a running firewall)
	rm -rf "${R}"/var/db/pkg/repos/* "${R}"/var/cache/opnsense-update/* "${R}"/tmp/* "${R}"/var/log/*.log \
	    "${R}"/var/db/ospolicy "${R}"/var/run/*.pid "${R}"/var/run/configd* 2> /dev/null || true
	umask 077
	dd if=/dev/random of="${R}/boot/entropy" bs=4096 count=1 status=none
	dd if=/dev/random of="${R}/entropy" bs=4096 count=1 status=none
	umask 022
}

mtree_list()
{
	R=${1}
	printf './dev\n./tmp\n' > "${R}/tmp/mtree.exclude"
	chroot "${R}" /usr/sbin/mtree -c -k uid,gid,mode,size,sha256digest -p / -X /tmp/mtree.exclude > "${R}/tmp/mtree"
	chmod 600 "${R}/tmp/mtree"
	mv "${R}/tmp/mtree" "${R}/etc/installed_filesystem.mtree"
	rm -f "${R}/tmp/mtree.exclude"
}

efiboot()
{
	# FAT image with the UEFI loader (opnsense/tools setup_efiboot); own variable names, the callers' IMG stays
	EFI_IMG=${1}
	EFI_LOADER=${2}
	EFI_SIZE=${3:-33292}
	EFI_BITS=${4:-32}
	rm -rf "${EFI_IMG}" "${EFI_IMG}.d"
	mkdir -p "${EFI_IMG}.d/efi/boot"
	cp "${EFI_LOADER}" "${EFI_IMG}.d/efi/boot/bootx64.efi"
	makefs -t msdos -o fat_type="${EFI_BITS}" -o sectors_per_cluster=1 -o volume_label=EFISYS -s "${EFI_SIZE}k" \
	    "${EFI_IMG}" "${EFI_IMG}.d"
	rm -rf "${EFI_IMG}.d"
}

memstick()
{
	TYPE=${1}
	R=${WORK}/tree-${TYPE}
	LABEL=${PRODUCT}_Install
	IMG=${OUT}/${PRODUCT}-${VERSION}-${TYPE}-amd64.img
	step "${TYPE}: image ${IMG}"
	printf '# Device\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n/dev/ufs/%s\t/\t\tufs\tro,noatime\t1\t1\ntmpfs\t\t\t/tmp\t\ttmpfs\trw,mode=01777\t0\t0\n' "${LABEL}" > "${R}/etc/fstab"
	mtree_list "${R}"
	makefs -B little -o label="${LABEL}" -o version=2 "${WORK}/root.part" "${R}"
	efiboot "${WORK}/efiboot.img" "${R}/boot/loader.efi"
	(cd "${WORK}" && mkimg -s gpt -o "${IMG}" -b "${R}/boot/pmbr" -p efi:=efiboot.img \
	    -p freebsd-boot:="${R}/boot/gptboot" -p freebsd-swap::512k -p freebsd-ufs:=root.part)
	rm -f "${WORK}/root.part" "${WORK}/efiboot.img"
	ls -l "${IMG}"
}

dvd()
{
	R=${WORK}/tree-vga
	LABEL=$(echo "${PRODUCT}_Install" | tr '[:lower:]' '[:upper:]')
	IMG=${OUT}/${PRODUCT}-${VERSION}-dvd-amd64.iso
	step "dvd: image ${IMG}"
	printf '# Device\tMountpoint\tFStype\tOptions\tDump\tPass #\n/dev/iso9660/%s\t/\tcd9660\tro\t0\t0\ntmpfs\t\t/tmp\t\ttmpfs\trw,mode=01777\t0\t0\n' "${LABEL}" > "${R}/etc/fstab"
	mtree_list "${R}"
	efiboot "${WORK}/efiboot.img" "${R}/boot/loader.efi" 2048 12
	makefs -t cd9660 -o "bootimage=i386;${R}/boot/cdboot" -o no-emul-boot \
	    -o "bootimage=i386;${WORK}/efiboot.img" -o label="${LABEL}" -o rockridge "${IMG}" "${R}"
	rm -f "${WORK}/efiboot.img"
	ls -l "${IMG}"
}

nano()
{
	R=${WORK}/tree-nano
	LABEL=${PRODUCT}_Nano
	IMG=${OUT}/${PRODUCT}-${VERSION}-nano-amd64.img
	step "nano: image ${IMG}"
	printf '# Device\t\tMountpoint\tFStype\tOptions\t\tDump\tPass#\n/dev/ufs/%s\t/\t\tufs\trw,noatime\t1\t1\t# notrim\n' "${LABEL}" > "${R}/etc/fstab"
	touch "${R}/.probe.for.growfs"
	makefs -s 4g -B little -f 400000 -o version=2 -o label="${LABEL}" "${IMG}" "${R}"
	MD=$(mdconfig -a -t vnode -f "${IMG}")
	gpart create -s BSD "${MD}"
	gpart bootcode -b "${R}/boot/boot" "${MD}"
	gpart add -t freebsd-ufs "${MD}"
	mdconfig -d -u "${MD}"
	ls -l "${IMG}"
}

vm()
{
	# preinstalled disk for virtual machines (opnsense/tools build/vm.sh, UFS): the nano system without its
	# memory disks and serial console settings, GPT with BIOS and UEFI boot, 1 GB swap, 20 GB disk
	R=${WORK}/tree-nano
	IMG=${OUT}/${PRODUCT}-${VERSION}-vm-amd64.qcow2
	step "vm: image ${IMG}"
	cp -p "${WORK}/config.xml.nano" "${R}${CONFIG_XML}"
	in_root "${R}" '/usr/local/etc/rc.loader'
	rm -f "${R}/boot.config"
	printf '# Device\tMountpoint\tFStype\tOptions\tDump\tPass#\n/dev/gpt/rootfs\t/\t\tufs\trw,noatime\t1\t1\n/dev/gpt/swapfs\tnone\t\tswap\tsw\t0\t0\n/dev/gpt/efifs\t/boot/efi\tmsdosfs\trw\t2\t2\n' > "${R}/etc/fstab"
	touch "${R}/.probe.for.growfs"
	rm -f "${WORK}/vmbase"
	truncate -s 20G "${WORK}/vmbase"
	MD=$(mdconfig -a -t vnode -f "${WORK}/vmbase")
	newfs -L rootfs "/dev/${MD}" > /dev/null
	mkdir -p "${WORK}/mnt"
	mount "/dev/${MD}" "${WORK}/mnt"
	tar -C "${R}" -cf - . | tar -C "${WORK}/mnt" -xpf -
	umount "${WORK}/mnt"
	mdconfig -d -u "${MD}"
	efiboot "${WORK}/efiboot.img" "${R}/boot/loader.efi" $((260 * 1024))
	(cd "${WORK}" && mkimg -s gpt -f qcow2 -o "${IMG}" -b "${R}/boot/pmbr" -p efi/efifs:=efiboot.img \
	    -p freebsd-boot/bootfs:="${R}/boot/gptboot" -p freebsd-swap/swapfs::1G -p freebsd-ufs/rootfs:=vmbase)
	rm -f "${WORK}/vmbase" "${WORK}/efiboot.img"
	ls -l "${IMG}"
}

# main -----------------------------------------------------------------------------------------------

step "Packages in ${PKGDIR}"
ls -l "${PKGDIR}"/*.pkg

for T in ${BG_IMAGE_TYPES:-serial vga nano}; do
	case "${T}" in
	serial)
		copy_tree serial "${SERIAL_DEV}"
		customize serial
		memstick serial
		;;
	vga)
		copy_tree vga "${VGA_DEV}"
		customize vga
		memstick vga
		dvd
		;;
	dvd)
		# only the ISO (from the vga image's tree)
		copy_tree vga "${VGA_DEV}"
		customize vga
		dvd
		T=vga
		;;
	nano)
		copy_tree nano "${NANO_DEV}"
		customize nano
		nano
		vm
		;;
	*)
		echo "unknown image type ${T}" >&2
		exit 2
		;;
	esac
	# system files carry schg flags
	chflags -R 0 "${WORK}/tree-${T}"
	rm -rf "${WORK}/tree-${T}"
done

step "Images"
ls -l "${OUT}"
