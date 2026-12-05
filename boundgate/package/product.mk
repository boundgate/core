# Boundgate product identity for the core package build.
#
# Read before the upstream Makefile, so every value here wins over the "?=" defaults in
# Mk/version.mk and Mk/defaults.mk without editing them:
#
#   make -f boundgate/package/product.mk -f Makefile package CORE_VERSION=2026.12.011530
#
# Values given on the make command line still win over this file. CORE_VERSION is set per
# release by the release pipeline (calendar version, see boundgate-fork-and-ci.md 2.3).

CORE_NAME?=		boundgate
CORE_PRODUCT?=		Boundgate
CORE_WWW?=		https://boundgate.org/
CORE_MAINTAINER?=	363544201+boundgate@users.noreply.github.com
CORE_ORIGIN?=		boundgate/boundgate
CORE_COMMENT?=		Boundgate release
CORE_NICKNAME?=		# empty
CORE_MESSAGE?=		# empty

CORE_COPYRIGHT_HOLDER?=	Boundgate contributors
CORE_COPYRIGHT_WWW?=	https://boundgate.org/
CORE_COPYRIGHT_YEARS?=	2026

# repository the core package is installed from (firmware scripts, boot selftest)
CORE_REPOSITORY?=	Boundgate
# name under which pkg uses the platform repository (upstream OPNsense.conf: base and kernel sets, platform
# packages and plugins, same URL and keys); src/opnsense/scripts/policy/platform_repository.sh
CORE_PLATFORM_REPOSITORY?=	Boundgate-Platform

# the platform series stays the upstream series (26.7), not the first two parts of the
# calendar version; CORE_UPSTREAM_VERSION is the upstream release the tree is based on (boundgate/UPSTREAM, set by
# the build; without it the upstream tag from git describe)
CORE_SERIES?=		${CORE_ABI}
CORE_REVISION?=		# empty

# upstream list (plugins migrated to core) plus the theme plugins: only the Boundgate
# theme ships; the Makefile adds the "os-" prefix and the "-devel" variants
CORE_CONFLICTS?=	firewall wireguard wireguard-go \
			theme-advanced theme-cicada theme-flexcolor theme-rebellion theme-tukan

# dependencies of the product's modules, appended to CORE_DEPENDS by Mk/version.mk:
# - engines of the security profiles, DNS over HTTPS upstream, the virtual servers (load balancer), the SNMP
#   agent (upstream repository)
# - logged-on user detection (WinRM client, NTLM or Kerberos), city level locations of the VPN Location Map,
#   OIDC single sign-on of OpenVPN and the CLI console (ttyd): not in the upstream package set yet, built from
#   boundgate/ports and
#   published in the Boundgate repository
# - hypervisor guest agents (QEMU, VMware; upstream repository): installed everywhere, started only on the
#   matching hypervisor (scripts/policy/guest_agent.php); as dependencies firmware updates bring them to existing
#   installations too
# - boundgate-repo: the configuration and keys of the Boundgate repository
CORE_ADDITIONS?=	squid c-icap c-icap-modules clamav dnscrypt-proxy2 \
			os-acme-client os-lldpd os-haproxy os-net-snmp \
			py${CORE_PYTHON}-pywinrm py${CORE_PYTHON}-requests_ntlm py${CORE_PYTHON}-pyspnego \
			py${CORE_PYTHON}-xmltodict py${CORE_PYTHON}-pykerberos krb5 \
			py${CORE_PYTHON}-maxminddb openvpn-auth-oauth2 ttyd \
			qemu-guest-agent open-vm-tools-nox11 boundgate-repo
