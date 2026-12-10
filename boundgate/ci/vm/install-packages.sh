#!/bin/sh
# Runs ON the test firewall (fed by the CI workflow through vm.sh ssh). Installs or upgrades the Boundgate
# packages in PKGDIR the way a firewall switches to Boundgate (fork design 2.6): the upstream packages are
# brought up to date first, the packages are served as a local repository with the priority of the
# Boundgate repository, the upstream core package gives way to the boundgate core package.
#
#   install-packages.sh install PKGDIR     stock firewall -> Boundgate
#   install-packages.sh upgrade PKGDIR     installed Boundgate -> the packages in PKGDIR
set -eu

MODE=${1:?usage: install-packages.sh install|upgrade PKGDIR}
DIR=${2:?usage: install-packages.sh install|upgrade PKGDIR}
export ASSUME_ALWAYS_YES=yes

# the QEMU user network's resolver, so package downloads do not depend on the firewall's own DNS service
printf 'nameserver 203.0.113.3\n' > /etc/resolv.conf

echo "==> serving ${DIR} as repository BoundgateCI"
ls -l "${DIR}"/*.pkg
pkg repo "${DIR}" > /dev/null
cat > /usr/local/etc/pkg/repos/BoundgateCI.conf <<CONF
BoundgateCI: {
  url: "file://${DIR}",
  signature_type: "none",
  priority: 20,
  enabled: yes
}
CONF
# the public Boundgate repository (written by boundgate-repo) is not used by the tests: only the packages
# under test and the upstream repository
cat > /usr/local/etc/pkg/repos/zz-ci.conf <<CONF
Boundgate: { enabled: no }
CONF
pkg update -f

case "${MODE}" in
install)
	echo "==> upstream packages up to date"
	# pkg itself first, then the rest (two passes, like the firmware update)
	pkg upgrade -y pkg || true
	pkg upgrade -y
	echo "==> upstream core: $(pkg query '%n-%v' opnsense 2>/dev/null || echo none)"
	echo "==> fetching boundgate and its dependencies"
	pkg fetch -y -d boundgate
	echo "==> replacing the upstream core package"
	if pkg info -e opnsense; then
		pkg set -y -v 0 opnsense
	fi
	pkg install -y boundgate
	if ! pkg info -e boundgate; then
		# the upstream core is newer than the one these packages were built on (an upstream release came
		# out after the previous Boundgate release): pkg keeps the newer upstream core, so it is removed
		# first, the way an installed Boundgate core has replaced it on a firewall that switched earlier
		echo "==> upstream core newer than the packages' base: removing it before the install"
		pkg delete -fy opnsense
		pkg install -y boundgate
	fi
	pkg set -y -v 1 boundgate
	;;
upgrade)
	echo "==> upgrading from $(pkg query '%n-%v' boundgate)"
	pkg upgrade -y
	;;
*)
	echo "unknown mode ${MODE}" >&2
	exit 2
	;;
esac

echo "==> installed: $(pkg query '%n-%v (%R)' boundgate)"
pkg query '%n-%v (%R)' boundgate-repo py313-pywinrm py313-maxminddb openvpn-auth-oauth2 2>/dev/null || true
opnsense-version
