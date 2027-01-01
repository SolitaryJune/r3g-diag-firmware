#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

rm -rf work/sdk/package/r3g-capd
cp -a src/package/r3g-capd work/sdk/package/r3g-capd

docker run --rm --platform linux/amd64 \
  -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/work/sdk:/build/sdk" -w /build/sdk \
  r3g-openwrt-builder:23.05 \
  bash -euo pipefail -c 'make package/r3g-capd/clean && make package/r3g-capd/compile V=s'

IPK=$(ls work/sdk/bin/packages/mipsel_24kc/base/r3g-capd_*.ipk)
cp -f "$IPK" work/ib/packages/

docker run --rm --platform linux/amd64 \
  -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/work/ib:/build/ib" -v "$PWD/src/files:/build/files:ro" -w /build/ib \
  r3g-openwrt-builder:23.05 \
  make image PROFILE="xiaomi_mi-router-3g" PACKAGES="luci-light luci-i18n-base-zh-cn luci-i18n-firewall-zh-cn iw-full r3g-capd -ppp -ppp-mod-pppoe" FILES="/build/files"

K1=$(ls work/ib/bin/targets/ramips/mt7621/*xiaomi_mi-router-3g-squashfs-kernel1.bin)
K1_SIZE=$(stat -c%s "$K1")
[ "$K1_SIZE" -lt 4194304 ] || { echo "FATAL: kernel1.bin >= 4MB ($K1_SIZE)"; exit 1; }

mkdir -p out
cp -f "$K1" out/r3g-diag-v5.1-squashfs-kernel1.bin
cp -f work/ib/bin/targets/ramips/mt7621/*xiaomi_mi-router-3g-squashfs-rootfs0.bin out/r3g-diag-v5.1-squashfs-rootfs0.bin
cp -f work/ib/bin/targets/ramips/mt7621/*xiaomi_mi-router-3g-squashfs-sysupgrade.bin out/r3g-diag-v5.1-squashfs-sysupgrade.bin
cp -f dl/openwrt-23.05.5-ramips-mt7621-xiaomi_mi-router-3g-initramfs-kernel.bin out/r3g-diag-v5.1-rescue-initramfs-kernel.bin
cp -f "$IPK" out/
(cd out && sha256sum * > SHA256SUMS)
echo "BUILD COMPLETE (kernel1=$K1_SIZE bytes < 4MB):"
ls -lh out/
