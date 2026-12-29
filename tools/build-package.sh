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
cp -R src Makefile LICENSE "$PKGDIR/src/"

(
  cd "$SDK"
  grep -q '^CONFIG_PACKAGE_mbsmtp=' .config 2>/dev/null || echo "CONFIG_PACKAGE_mbsmtp=m" >> .config
  grep -q '^CONFIG_PACKAGE_mbsmtp-mta=' .config 2>/dev/null || echo "CONFIG_PACKAGE_mbsmtp-mta=m" >> .config
  make defconfig >/dev/null
  make package/mbsmtp/check V=s
  make package/mbsmtp/clean V=s
  touch "$PKGDIR/.build-start"
  make package/mbsmtp/compile V=s
)

mkdir -p dist
VERSION=$(sed -n 's/^PKG_VERSION:=//p' openwrt/Makefile)
REV=$(sed -n 's/^PKG_RELEASE:=//p' openwrt/Makefile)
for name in mbsmtp mbsmtp-mta; do
  PKG=$(find "$SDK/bin/packages/$ARCH" -type f -newer "$PKGDIR/.build-start" \
    \( -name "$name-$VERSION-r$REV.apk" -o -name "${name}_$VERSION-r${REV}_$ARCH.ipk" \))
  # Multiple results form a newline-separated string, which is not a file.
  [ -f "$PKG" ] || { echo "Expected one fresh $name $VERSION package" >&2; exit 1; }
  BASE=$(basename "$PKG")
  case "$BASE" in
    *.apk) OUT="dist/${BASE%.apk}-$ARCH-openwrt$OPENWRT_RELEASE.apk" ;;
    *.ipk) OUT="dist/${BASE%.ipk}-openwrt$OPENWRT_RELEASE.ipk" ;;
  esac
  cp "$PKG" "$OUT"
  echo "built $OUT"
done
