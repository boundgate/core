#!/bin/sh
# Release notes (Markdown) of VERSION at SHA, written for the people who install and run Boundgate:
# downloads (the image files in ASSETS), verification, upgrade, the user-visible changes since the previous
# release, the upstream release it includes. Checksums are in the SHA256SUMS asset, not in the notes.
#
# Changes: our commits since the previous release (upstream commits are reachable from the upstream tag).
# A commit is listed with its subject when it changes the product (src/) and its subject does not start
# with an internal prefix (Build:, CI:, Release:, Test:, Tests:, Docs:, Images:). A line
# "Changelog: <text>" in the commit message replaces the subject; "Changelog: none" leaves the commit out.
#
# CHANNEL: feature (a build, the default: changes since the previous build) or mature (a promoted build:
# changes since the previous Mature release, PREVIOUS is that release).
#
# Environment: VERSION, SHA, UPSTREAM_VERSION, PREVIOUS (empty for the first release), SERIES, CHANNEL,
# ASSETS (directory with the release files; optional), CHANGES_FILE (use this Markdown list as the changes
# instead of the commit log; optional), GITHUB_REPOSITORY.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=${GITHUB_REPOSITORY:-boundgate/core}
DL=https://github.com/${REPO}/releases/download/v${VERSION}
# the upstream release the tree is based on (boundgate/UPSTREAM): a tag, or stable/<series> at a commit for
# a hotfix release (e.g. 26.7.10p1)
UPSTREAM_COMMIT=$(sh "${HERE}/upstream-record.sh" commit)
UPSTREAM_SOURCE=$(sh "${HERE}/upstream-record.sh" source)
case "${UPSTREAM_SOURCE}" in
tag\ *) UPSTREAM_URL=https://github.com/opnsense/core/releases/tag/${UPSTREAM_VERSION} ;;
*) UPSTREAM_URL=https://github.com/opnsense/core/commit/${UPSTREAM_COMMIT} ;;
esac

size()
{
	# bytes -> "612 MB"
	awk -v b="$(wc -c < "${1}")" 'BEGIN { if (b >= 1000000) printf "%d MB", (b + 500000) / 1000000; else printf "%d kB", (b + 500) / 1000 }'
}

CHANNEL=${CHANNEL:-feature}
if [ "${CHANNEL}" = mature ]; then
	echo "Boundgate ${VERSION}M, Mature release, platform ${SERIES}. Firewalls update to this release."
else
	echo "Boundgate ${VERSION}, Feature build, platform ${SERIES}. Firewalls update to it when it is promoted to"
	echo "a Mature release."
fi
echo

if [ -n "${ASSETS:-}" ] && ls "${ASSETS}"/Boundgate-"${VERSION}"-*-amd64.* > /dev/null 2>&1; then
	echo "## Download"
	echo
	echo "| File | Size | For |"
	echo "|---|---|---|"
	for KIND in dvd vga serial nano vm packages; do
		case "${KIND}" in
		dvd) F=Boundgate-${VERSION}-dvd-amd64.iso.bz2
		     USE="Installer and live system on DVD or virtual media (ISO, UEFI and BIOS), VGA and serial console (115200 baud)" ;;
		vga) F=Boundgate-${VERSION}-vga-amd64.img.bz2
		     USE="Installer and live system on a USB stick (UEFI and BIOS), VGA and serial console (115200 baud)" ;;
		serial) F=Boundgate-${VERSION}-serial-amd64.img.bz2
		     USE="Installer and live system on a USB stick (UEFI and BIOS), serial console 115200 baud" ;;
		nano) F=Boundgate-${VERSION}-nano-amd64.img.bz2
		     USE="Preinstalled system for a USB stick, SD/CF card or SSD (4 GB, grows to the size of the medium on first boot), serial console with VGA as second console" ;;
		vm) F=Boundgate-${VERSION}-vm-amd64.qcow2
		     USE="Preinstalled virtual machine disk (qcow2, 20 GB, UEFI and BIOS, VGA console) for KVM, Proxmox VE and others (convert with qemu-img for other hypervisors)" ;;
		packages) F=Boundgate-${VERSION}-packages-amd64.tar
		     USE="The packages of this release (firewalls install them from the package repository)" ;;
		esac
		[ -f "${ASSETS}/${F}" ] || continue
		echo "| [\`${F}\`](${DL}/${F}) | $(size "${ASSETS}/${F}") | ${USE} |"
	done
	echo
	echo "Decompress a \`.bz2\` image before use (\`bunzip2\`, or 7-Zip on Windows) and write the USB images to the"
	echo "whole stick (for example \`dd if=Boundgate-${VERSION}-vga-amd64.img of=/dev/<stick> bs=1M\`). The installer"
	echo "starts after logging in as \`installer\` (password \`boundgate\`); the factory login of the installed system"
	LAN=$(sed -n '/<lan>/,/<\/lan>/s/.*<ipaddr>\([0-9.]*\)<\/ipaddr>.*/\1/p' "${HERE}/../../../src/etc/config.xml.sample" | head -n 1)
	echo "is \`root\` with password \`boundgate\`, the web interface is on https://${LAN} (LAN)."
	echo
	echo "## Verify your download"
	echo
	echo "\`SHA256SUMS\` lists the SHA-256 checksum of every file; \`SHA256SUMS.sig\` is its signature by the"
	echo "Boundgate release key. Check the signature, then the files you downloaded:"
	echo
	echo '```sh'
	echo "curl -LO ${DL}/SHA256SUMS -LO ${DL}/SHA256SUMS.sig"
	echo "curl -LO https://raw.githubusercontent.com/${REPO}/boundgate/boundgate/ci/release/allowed_signers"
	echo "ssh-keygen -Y verify -f allowed_signers -I boundgate-release -n file -s SHA256SUMS.sig < SHA256SUMS"
	echo "sha256sum -c --ignore-missing SHA256SUMS      # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS"
	echo '```'
	echo
	FP=$(awk '{print $3" "$4}' "${HERE}/allowed_signers" | ssh-keygen -l -f - 2> /dev/null | awk '{print $2}' || true)
	echo "The release key is the SSH key \`${FP}\`, also listed as \"Boundgate release signing\" among the"
	echo "account's signing keys (https://api.github.com/users/boundgate/ssh_signing_keys)."
	echo
fi

echo "## Upgrade"
echo
echo "Default login: root / boundgate (change it in the setup wizard)"
echo
echo "Firewalls running Boundgate update from **System > Firmware** (or option 12 on the console). The update"
echo "comes from the signed package repository https://pkg.boundgate.org/ together with the upstream packages."
echo "Firewalls update to Mature releases."
echo

if [ "${CHANNEL}" = mature ] && [ -n "${PREVIOUS}" ]; then
	echo "## Changes since ${PREVIOUS#v}M"
else
	echo "## Changes"
fi
echo
if [ -n "${CHANGES_FILE:-}" ]; then
	cat "${CHANGES_FILE}"
else
	if [ -n "${PREVIOUS}" ]; then
		RANGE="${PREVIOUS}..${SHA}"
	else
		RANGE="${UPSTREAM_COMMIT}..${SHA}"
	fi
	CHANGES=$(git log --no-merges --format='%H' "${RANGE}" --not "${UPSTREAM_COMMIT}" | while read -r C; do
		LINE=$(git log -1 --format=%B "${C}" | sed -n 's/^Changelog: *//p' | head -n 1)
		if [ -n "${LINE}" ]; then
			[ "${LINE}" = none ] || echo "- ${LINE}"
			continue
		fi
		SUBJECT=$(git log -1 --format=%s "${C}")
		case "${SUBJECT}" in
		Build:*|CI:*|Release:*|Test:*|Tests:*|Docs:*|Images:*) continue ;;
		esac
		git diff-tree --no-commit-id --name-only -r "${C}" -- src | grep -q . || continue
		echo "- ${SUBJECT}"
	done | head -n 200)
	if [ -n "${CHANGES}" ]; then
		echo "${CHANGES}"
	else
		echo "- Upstream update only."
	fi
fi
echo

echo "## Includes upstream OPNsense ${UPSTREAM_VERSION}"
echo
case "${UPSTREAM_SOURCE}" in
tag\ *) echo "Upstream release ${UPSTREAM_VERSION}: ${UPSTREAM_URL}" ;;
*) echo "Upstream ${UPSTREAM_VERSION}: ${UPSTREAM_SOURCE} (${UPSTREAM_URL})" ;;
esac
if [ -n "${PREVIOUS}" ]; then
	PREV_UPSTREAM=$(sh "${HERE}/upstream-record.sh" version "${PREVIOUS}" 2> /dev/null || true)
	if [ -n "${PREV_UPSTREAM}" ] && [ "${PREV_UPSTREAM}" != "${UPSTREAM_VERSION}" ]; then
		echo
		echo "${PREVIOUS#v} was based on OPNsense ${PREV_UPSTREAM}."
	fi
fi
