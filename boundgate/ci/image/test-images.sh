#!/bin/sh
# Boot tests of the Boundgate images (Linux host with KVM). Every scenario uses the published files
# (compressed) of IMGDIR, as a user would.
#
#   test-images.sh SCENARIO IMGDIR VERSION
#
# Scenarios:
#   nano     the nano image boots with the factory configuration; the test configuration is loaded over the
#            serial console; the integration checks of boundgate/ci/tests run; image checks (below)
#   serial   the serial installer installs onto a virtio disk (console driven, installer screens saved);
#            the installed system then gets the nano scenario's checks
#   dvd      the ISO boots (BIOS) to the live login on the VGA console (screenshots, OCR); on a machine without
#            a graphics device it offers the login and the installer on the serial console and installs onto a
#            virtio disk; the installed system boots with its VGA console (screenshot, OCR) and serves the
#            Boundgate login page on the factory LAN address with the factory login; the ISO also boots under
#            UEFI to the live login (screenshots)
#   vga      the USB installer boots to the live system's VGA login prompt (screenshots, OCR)
#   vm       the VM disk boots (UEFI) with its VGA console (screenshots, OCR) and serves the login page
#
# Image checks (nano, serial): product and version (opnsense-version), the core package comes from the
# Boundgate repository, pkg repositories = upstream + Boundgate latest and `pkg update` verifies both
# signed catalogues, boot loader brand, console banner, base and kernel sets of the newest upstream release,
# no "OPNsense" on the console except the licence credit.
#
# Environment: BG_TEST_DIR (work directory, default /tmp/bgimagetest), BG_LOGS (results, screenshots;
# default BG_TEST_DIR/logs/SCENARIO), BG_MEM (MB, default 4096), BG_CACHE.
# Host requirements: as vmtest.sh, plus python3-pyte (serial screens) and tesseract-ocr (VGA text), ovmf.
set -eu

SCENARIO=${1:?usage: test-images.sh nano|serial|dvd|vga|vm IMGDIR VERSION}
IMGDIR=$(cd "${2:?usage: test-images.sh SCENARIO IMGDIR VERSION}" && pwd)
VERSION=${3:?usage: test-images.sh SCENARIO IMGDIR VERSION}
HERE=$(cd "$(dirname "$0")" && pwd)
CI=$(cd "${HERE}/.." && pwd)
T=${BG_TEST_DIR:-/tmp/bgimagetest}
LOGS=${BG_LOGS:-${T}/logs/${SCENARIO}}
export BG_MEM=${BG_MEM:-4096}
P=${IMGDIR}/Boundgate-${VERSION}
# the factory LAN address (the product's config.xml.sample, interface lan)
LAN=$(sed -n '/<lan>/,/<\/lan>/s/.*<ipaddr>\([0-9.]*\)<\/ipaddr>.*/\1/p' "${CI}/../../src/etc/config.xml.sample" | head -n 1)
[ -n "${LAN}" ] || { echo "no factory LAN address in src/etc/config.xml.sample" >&2; exit 1; }
mkdir -p "${T}" "${LOGS}"
LOGS=$(cd "${LOGS}" && pwd)
# disk space: an unpacked image (up to 4 GB) and a 20 GB thin disk that grows to about 6 GB per scenario
FREE=$(df -Pk "${T}" | awk 'NR == 2 { print int($4 / 1048576) }')
if [ "${FREE}" -lt "${BG_MIN_FREE_GB:-20}" ]; then
	echo "test-images.sh: only ${FREE} GB free on the file system of ${T}, ${BG_MIN_FREE_GB:-20} GB needed" >&2
	exit 1
fi
cleanup()
{
	# a VM still running (a failed or interrupted test) is stopped before its disk goes: powered off, killed
	# after 2 minutes (vm.sh stop)
	if [ -f "${T}/vm-${SCENARIO}/vm.pid" ]; then
		BG_VM_DIR=${T}/vm-${SCENARIO} sh "${CI}/vm/vm.sh" stop > /dev/null 2>&1 ||
		    kill "$(cat "${T}/vm-${SCENARIO}/vm.pid")" 2> /dev/null || true
	fi
	# test disks and unpacked images are not kept (shared hosts)
	rm -rf "${T}/vm-${SCENARIO}" "${T}/installed-${SCENARIO}.qcow2" "${T}/vm.qcow2" \
	    "${T}/Boundgate-${VERSION}-${SCENARIO}"-amd64.img "${T}/Boundgate-${VERSION}-${SCENARIO}"-amd64.iso
}
trap cleanup EXIT

step()
{
	echo
	echo "==> [$(date -u +%H:%M:%S)] ${*}"
}

unpack()
{
	# unpack()  FILE.bz2 -> T/FILE (raw)
	OUTF=${T}/$(basename "${1}" .bz2)
	[ -s "${OUTF}" ] || lbzip2 -dc "${1}" > "${OUTF}"
	echo "${OUTF}"
}

image_checks()
{
	# runs against the VM vm.sh manages (BG_VM_DIR)
	VM="sh ${CI}/vm/vm.sh"
	step "Image checks"
	FAIL=0
	check()
	{
		NAME=${1}
		shift
		if OUTPUT=$("$@" 2>&1); then
			echo "PASS ${NAME}: $(echo "${OUTPUT}" | tail -n 3 | tr '\n' ' ')"
			echo "| ${NAME} | pass | $(echo "${OUTPUT}" | tail -n 1 | tr '|' '/') |" >> "${LOGS}/image-checks.md"
		else
			echo "FAIL ${NAME}:"
			echo "${OUTPUT}" | sed 's/^/    /'
			echo "| ${NAME} | **FAIL** | $(echo "${OUTPUT}" | tail -n 1 | tr '|' '/') |" >> "${LOGS}/image-checks.md"
			[ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=Image check ${NAME} (${SCENARIO})::$(echo "${OUTPUT}" | tail -n 1)"
			FAIL=$((FAIL + 1))
		fi
	}
	printf '| Check | Result | Detail |\n|---|---|---|\n' > "${LOGS}/image-checks.md"
	check version ${VM} ssh "opnsense-version | grep -x 'Boundgate ${VERSION} (amd64)'"
	check core-repository ${VM} ssh "pkg query '%R' boundgate | grep -x Boundgate && ! pkg info -e opnsense"
	check repositories ${VM} ssh "printf 'nameserver 203.0.113.3\n' > /etc/resolv.conf; pkg -vv | sed -n '/^Repositories:/,\$p' > /tmp/r; cat /tmp/r;
	    grep -A2 '^  Boundgate-Platform: {' /tmp/r | grep -Eq 'pkg.opnsense.org/FreeBSD:[0-9]+:amd64/26.7/latest' &&
	    grep -A2 '^  Boundgate: {' /tmp/r | grep -Eq 'pkg.boundgate.org/FreeBSD:[0-9]+:amd64/26.7/latest' &&
	    grep -A3 '^  OPNsense: {' /tmp/r | grep -Eq 'enabled *: no' &&
	    [ \$(grep -c 'enabled *: yes' /tmp/r) -eq 2 ] && echo 'Boundgate-Platform + Boundgate latest, upstream name off, nothing else enabled'"
	check signed-catalogues ${VM} ssh "pkg update -f 2>&1 | tee /tmp/u; grep -q 'Boundgate repository update completed' /tmp/u &&
	    grep -q 'Boundgate-Platform repository update completed' /tmp/u && ! grep -q 'OPNsense repository' /tmp/u &&
	    ! grep -qi 'signature\|error' /tmp/u && echo 'both catalogues verified'"
	check platform-packages ${VM} ssh "pkg query -a '%R' | sort | uniq -c | tee /tmp/a; ! grep -Eq ' OPNsense(-aux)?\$' /tmp/a && test \"\$(pkg query %R pkg)\" = Boundgate-Platform"
	check boundgate-current ${VM} ssh "pkg rquery -r Boundgate '%v' boundgate"
	check loader-brand ${VM} ssh "grep -E '^loader_(brand|logo)=\"boundgate\"' /boot/loader.conf | tr '\n' ' '; test \$(grep -cE '^loader_(brand|logo)=\"boundgate\"' /boot/loader.conf) -eq 2"
	check sets ${VM} ssh "B=\$(opnsense-version -v base); K=\$(opnsense-version -v kernel); U=\$(pkg query '%v' opnsense-update);
	    echo \"base \$B kernel \$K opnsense-update \$U\"; [ \"\$B\" = \"\${U%%_*}\" ] && [ \"\$K\" = \"\${U%%_*}\" ]"
	check hostname ${VM} ssh "hostname"
	check console-banner grep -E 'Boundgate' "${BG_VM_DIR}/console.log"
	check console-brand python3 "${HERE}/imagetest.py" text "${BG_VM_DIR}/console.log"
	cp "${BG_VM_DIR}/console.log" "${LOGS}/console-installed.log" 2> /dev/null || true
	return "${FAIL}"
}

integration()
{
	# the nano / installed system: test configuration, integration checks, image checks
	export BG_VM_DIR=${T}/vm-${SCENARIO}
	rm -rf "${BG_VM_DIR}"
	mkdir -p "${BG_VM_DIR}"
	sh "${CI}/vm/vm.sh" image
	sh "${CI}/vm/vm.sh" creds
	BG_FACTORY_STATE=1 sh "${CI}/vm/vm.sh" provision
	sed -n '/FACTORY-BEGIN/,/FACTORY-STATE/p' "${BG_VM_DIR}/provision.log" > "${LOGS}/factory-state.txt" || true
	set -a
	# shellcheck disable=SC1091
	. "${BG_VM_DIR}/creds.env"
	set +a
	R=0
	# the product's factory defaults as the first boot left them (policy engine, Local-In, DNS, GeoIP,
	# inspection CA ...), before the image checks touch resolv.conf and the test configuration changes settings
	step "Factory defaults"
	python3 -u "${CI}/tests/integration.py" --scenario install --factory --only defaults \
	    --report "${LOGS}/report-defaults.json" || R=$((R + $?))
	image_checks || R=$((R + $?))
	step "Test configuration"
	python3 -u "${CI}/vm/setup_config.py" || R=$((R + 1))
	step "Integration checks"
	python3 -u "${CI}/tests/integration.py" --expect-version "${VERSION}" --scenario install \
	    --only product,configd,filter,api,gui,natmode,nat,phplog --report "${LOGS}/report.json" || R=$((R + $?))
	for F in /var/lib/php/tmp/PHP_errors.log /var/log/system/latest.log /var/log/pkg.log; do
		sh "${CI}/vm/vm.sh" get "${F}" "${LOGS}/$(echo "${F}" | tr / _)" 2> /dev/null || true
	done
	sh "${CI}/vm/vm.sh" stop || true
	cp "${BG_VM_DIR}/console.log" "${BG_VM_DIR}/provision.log" "${LOGS}/" 2> /dev/null || true
	return "${R}"
}

case "${SCENARIO}" in
nano)
	step "nano image"
	export BG_IMAGE="${P}-nano-amd64.img.bz2"
	integration
	;;
serial)
	step "serial installer"
	MEDIA=$(unpack "${P}-serial-amd64.img.bz2")
	rm -f "${T}/installed-serial.qcow2"
	python3 -u "${HERE}/imagetest.py" install --media "${MEDIA}" --kind serial \
	    --disk "${T}/installed-serial.qcow2" --lan "${LAN}" --out "${LOGS}"
	rm -f "${MEDIA}"
	step "installed system"
	export BG_IMAGE="${T}/installed-serial.qcow2"
	integration
	;;
dvd)
	step "dvd: live system on the VGA console (BIOS)"
	MEDIA=$(unpack "${P}-dvd-amd64.iso.bz2")
	python3 -u "${HERE}/imagetest.py" boot --disk "${MEDIA}" --cdrom --name dvd-vga --port 10543 \
	    --lan "${LAN}" --out "${LOGS}/vga"
	step "dvd installer on a machine without a screen (serial console only, BIOS)"
	rm -f "${T}/installed-dvd.qcow2"
	python3 -u "${HERE}/imagetest.py" install --media "${MEDIA}" --kind dvd --serial-only \
	    --disk "${T}/installed-dvd.qcow2" --lan "${LAN}" --out "${LOGS}"
	step "installed system (VGA console, factory configuration)"
	python3 -u "${HERE}/imagetest.py" boot --disk "${T}/installed-dvd.qcow2" --name installed-dvd --port 10543 \
	    --https --lan "${LAN}" --out "${LOGS}/installed"
	if [ -e /usr/share/OVMF/OVMF_CODE_4M.fd ] || [ -e /usr/share/OVMF/OVMF_CODE.fd ]; then
		step "dvd under UEFI: loader and live system"
		python3 -u "${HERE}/imagetest.py" boot --disk "${MEDIA}" --cdrom --uefi --name dvd-uefi --port 10543 \
		    --lan "${LAN}" --out "${LOGS}/uefi"
	fi
	rm -f "${MEDIA}" "${T}/installed-dvd.qcow2"
	;;
vga)
	step "vga installer: live system"
	MEDIA=$(unpack "${P}-vga-amd64.img.bz2")
	python3 -u "${HERE}/imagetest.py" boot --disk "${MEDIA}" --ide --name vga --port 10544 --lan "${LAN}" --out "${LOGS}"
	rm -f "${MEDIA}"
	;;
vm)
	step "vm disk (UEFI)"
	cp "${P}-vm-amd64.qcow2" "${T}/vm.qcow2"
	python3 -u "${HERE}/imagetest.py" boot --disk "${T}/vm.qcow2" --uefi --https --name vm --port 10545 --lan "${LAN}" --out "${LOGS}"
	rm -f "${T}/vm.qcow2"
	;;
*)
	echo "unknown scenario ${SCENARIO}" >&2
	exit 2
	;;
esac
echo "scenario ${SCENARIO} passed"
