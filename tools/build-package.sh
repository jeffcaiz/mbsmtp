#!/bin/sh
# Build the mbsmtp OpenWrt packages (.apk on OpenWrt 25.x, .ipk on OpenWrt 24.x)
# using the official SDK package system and openwrt/Makefile.
#
# Packages built:
#   mbsmtp      - /usr/bin/mbsmtp + /etc/mbsmtprc (0600, conffiles)
#   mbsmtp-mta  - sendmail alternatives links via OpenWrt ALTERNATIVES
#
# Prerequisites: OpenWrt SDK, with libmbedtls built into staging
# (workflow does this before calling this script).
#
# Env: OPENWRT_SDK (SDK root; defaults to first /tmp/sdk/openwrt-sdk-*),
#      OPENWRT_ARCH (package arch label, default aarch64_cortex-a53),
#      OPENWRT_RELEASE (OpenWrt version used for naming, default from SDK).
set -e
cd "$(dirname "$0")/.."

SDK="${OPENWRT_SDK:-$(ls -d /tmp/sdk/openwrt-sdk-* 2>/dev/null | head -1)}"
if [ -z "$SDK" ] || [ ! -d "$SDK/staging_dir" ]; then
  echo "OpenWrt SDK not found: set OPENWRT_SDK" >&2
  exit 1
fi
ARCH="${OPENWRT_ARCH:-aarch64_cortex-a53}"
OPENWRT_RELEASE="${OPENWRT_RELEASE:-$(basename "$SDK" | sed -n 's/^openwrt-sdk-\([^-]*\)-.*/\1/p')}"
[ -n "$OPENWRT_RELEASE" ] || OPENWRT_RELEASE="unknown"

PKGDIR="$SDK/package/mbsmtp"
rm -rf "$PKGDIR"
mkdir -p "$PKGDIR/src"
cp -a openwrt/. "$PKGDIR/"
# OpenWrt's default Build/Prepare copies ./src/ into $(PKG_BUILD_DIR).
cp mbsmtp.c Makefile LICENSE "$PKGDIR/src/"

(
  cd "$SDK"
  grep -q '^CONFIG_PACKAGE_mbsmtp=' .config 2>/dev/null || echo "CONFIG_PACKAGE_mbsmtp=m" >> .config
  grep -q '^CONFIG_PACKAGE_mbsmtp-mta=' .config 2>/dev/null || echo "CONFIG_PACKAGE_mbsmtp-mta=m" >> .config
  make defconfig >/dev/null
  make package/mbsmtp/check V=s
  make package/mbsmtp/compile V=s
)

mkdir -p dist
found=0
for PKG in $(find "$SDK/bin" -type f \( -name 'mbsmtp*.apk' -o -name 'mbsmtp*.ipk' \) | sort); do
  BASE=$(basename "$PKG")
  case "$BASE" in
    *.apk) OUT="dist/${BASE%.apk}-${ARCH}-openwrt${OPENWRT_RELEASE}.apk" ;;
    *.ipk) OUT="dist/${BASE%.ipk}-openwrt${OPENWRT_RELEASE}.ipk" ;;
  esac
  cp "$PKG" "$OUT"
  echo "built $OUT"
  found=1
done
[ "$found" = 1 ] || { echo "mbsmtp packages not found under $SDK/bin" >&2; exit 1; }
