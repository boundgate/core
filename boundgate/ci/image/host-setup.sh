#!/bin/sh
# CI runner (Ubuntu): KVM for the runner user and the host tools of build-images.sh / test-images.sh.
set -eu
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | \
    sudo tee /etc/udev/rules.d/99-kvm4all.rules > /dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
sudo udevadm settle
[ -e /dev/kvm ] || { echo "::error::/dev/kvm does not exist on this runner"; exit 1; }
[ -w /dev/kvm ] || sudo chmod 0666 /dev/kvm
[ -w /dev/kvm ] || { echo "::error::/dev/kvm is not usable on this runner"; exit 1; }
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils lbzip2 xz-utils dosfstools mtools \
    genisoimage ovmf tesseract-ocr tesseract-ocr-eng > /dev/null
sudo apt-get install -y -qq python3-pyte > /dev/null 2>&1 || python3 -m pip install -q --user --break-system-packages pyte
qemu-system-x86_64 --version | head -1
tesseract --version 2>&1 | head -1
