#!/bin/sh
# Integration test of a set of Boundgate packages on the official upstream nano image under QEMU/KVM.
# The CI workflow calls this script; it runs the same way on any Linux host with KVM.
#
#   vmtest.sh prepare                   only boot and configure the stock firewall (the CI job does this
#                                       while the packages are built); install / upgrade then continue on it
#   vmtest.sh install PKGDIR            stock firewall -> PKGDIR, test configuration, reboot, checks
#   vmtest.sh upgrade PKGDIR [PREVDIR]  stock firewall -> PREVDIR (previous release), test configuration,
#                                       upgrade to PKGDIR, reboot, checks; without PREVDIR: PKGDIR, test
#                                       configuration, reinstall of PKGDIR, reboot, checks
#
# Environment: BG_VM_DIR (work directory), BG_CACHE (image cache), BG_MEM / BG_CPUS (VM size),
# EXPECT_VERSION (version the checks expect, default: the boundgate package in PKGDIR),
# BG_LOGS (directory for logs and report.json, default BG_VM_DIR/logs).
# Host requirements: qemu-system-x86_64 with KVM, qemu-img, lbzip2, mkfs.vfat (dosfstools), mtools,
# openssl, ssh, python3.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
SCENARIO=${1:?usage: vmtest.sh prepare | install|upgrade PKGDIR [PREVDIR]}
export BG_VM_DIR=${BG_VM_DIR:-${RUNNER_TEMP:-/tmp}/bgvm}
LOGS=${BG_LOGS:-${BG_VM_DIR}/logs}
VM="sh ${HERE}/vm/vm.sh"
mkdir -p "${BG_VM_DIR}" "${LOGS}"

step()
{
	echo
	echo "==> [$(date -u +%H:%M:%S)] ${*}"
}

prepare()
{
	step "Test firewall: stock image"
	${VM} stop > /dev/null 2>&1 || true
	rm -f "${BG_VM_DIR}/creds.env" "${BG_VM_DIR}/console.log" "${BG_VM_DIR}/prepared"
	${VM} image
	${VM} creds
	${VM} provision
	${VM} ssh 'opnsense-version; uname -r'
	touch "${BG_VM_DIR}/prepared"
}

if [ "${SCENARIO}" = prepare ]; then
	prepare
	exit 0
fi
PKGDIR=$(cd "${2:?usage: vmtest.sh install|upgrade PKGDIR [PREVDIR]}" && pwd)
PREVDIR=${3:-}

if [ -z "${EXPECT_VERSION:-}" ]; then
	EXPECT_VERSION=$(cd "${PKGDIR}" && ls boundgate-[0-9]*.pkg | sed 's/^boundgate-//; s/\.pkg$//')
fi

collect()
{
	set +e
	step "Collecting logs in ${LOGS}"
	cp "${BG_VM_DIR}/console.log" "${BG_VM_DIR}/provision.log" "${LOGS}/" 2> /dev/null
	for F in /var/lib/php/tmp/PHP_errors.log /var/db/ospolicy/package-hooks.log /var/db/ospolicy/firstboot.log \
	    /var/log/system/latest.log /var/log/configd/latest.log /var/log/pkg.log; do
		${VM} get "${F}" "${LOGS}/$(echo "${F}" | tr / _)" 2> /dev/null
	done
	${VM} stop > /dev/null 2>&1
}
trap collect EXIT

if [ -f "${BG_VM_DIR}/prepared" ] && ${VM} ssh true > /dev/null 2>&1; then
	echo "using the prepared test firewall"
else
	prepare
fi

set -a
# shellcheck disable=SC1091
. "${BG_VM_DIR}/creds.env"
set +a

FIRST=${PKGDIR}
FACTORY_FAILED=
[ "${SCENARIO}" = upgrade ] && [ -n "${PREVDIR}" ] && FIRST=$(cd "${PREVDIR}" && pwd)

step "Install $(cd "${FIRST}" && ls boundgate-[0-9]*.pkg)"
sh "${HERE}/vm/push-packages.sh" "${FIRST}" /var/tmp/bgpkg
${VM} ssh 'sh /var/tmp/bgci/install-packages.sh install /var/tmp/bgpkg'

if [ "${SCENARIO}" = install ]; then
	# the factory defaults as the installation left them, before the test configuration changes settings
	step "Factory defaults"
	python3 -u "${HERE}/tests/integration.py" --scenario install --only defaults --report "${LOGS}/report-defaults.json" || \
	    FACTORY_FAILED=1
fi

step "Test configuration"
python3 -u "${HERE}/vm/setup_config.py"

if [ "${SCENARIO}" = upgrade ]; then
	if [ -n "${PREVDIR}" ]; then
		step "Upgrade to $(cd "${PKGDIR}" && ls boundgate-[0-9]*.pkg)"
		sh "${HERE}/vm/push-packages.sh" "${PKGDIR}" /var/tmp/bgpkg
		${VM} ssh 'sh /var/tmp/bgci/install-packages.sh upgrade /var/tmp/bgpkg'
	else
		step "No previous release: reinstall of the same packages"
		${VM} ssh 'pkg install -fy boundgate'
	fi
fi

step "Reboot"
${VM} ssh 'shutdown -r now' || true
sleep 20
${VM} wait 600

step "Integration checks (expected version ${EXPECT_VERSION})"
R=0
# install: the factory defaults were checked before the test configuration changed them
SKIP=""
[ "${SCENARIO}" = install ] && SKIP=defaults
python3 -u "${HERE}/tests/integration.py" --expect-version "${EXPECT_VERSION}" --scenario "${SCENARIO}" --skip "${SKIP}" \
    --report "${LOGS}/report.json" || R=$?
[ -z "${FACTORY_FAILED:-}" ] || { echo "factory defaults check failed (before the test configuration)"; R=$((R + 1)); }
exit "${R}"
