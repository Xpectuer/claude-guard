#!/bin/bash
# Claude Guard MVP — build a single ad-hoc signed .app bundle with swiftc.
#
# No Xcode project, no package manager, no network access. The mihomo core and
# the admin public key are taken from the local admin staging directory; neither
# is committed to git.
#
# Usage:
#   ./build.sh                     # build + zip into ~/Downloads/ClaudeGuardMVP-20261213
#   MIHOMO_SRC=... ADMIN_PUB_SRC=... OUT_DIR=... ./build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MIHOMO_SRC="${MIHOMO_SRC:-$HOME/.claude-guard-admin/stage-arm64/mihomo}"
ADMIN_PUB_SRC="${ADMIN_PUB_SRC:-$HOME/.claude-guard-admin/admin.pub}"
MIHOMO_SHA256_EXPECTED="a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
OUT_DIR="${OUT_DIR:-$HOME/Downloads/ClaudeGuardMVP-20261213}"
APP="$OUT_DIR/ClaudeGuardMVP.app"
ZIP="$OUT_DIR/ClaudeGuardMVP.app.zip"
BUILD="$HERE/.build"
RUNTIME_DIR="$HOME/Library/Application Support/ClaudeGuardMVP"

step() { printf '\n== %s\n' "$*"; }

step "preflight"
command -v swiftc >/dev/null || { echo "swiftc not found (install Xcode Command Line Tools)"; exit 1; }
[ -f "$MIHOMO_SRC" ] || { echo "mihomo not found: $MIHOMO_SRC"; exit 1; }
[ -f "$ADMIN_PUB_SRC" ] || { echo "admin.pub not found: $ADMIN_PUB_SRC"; exit 1; }

actual_sha="$(shasum -a 256 "$MIHOMO_SRC" | awk '{print $1}')"
if [ "$actual_sha" != "$MIHOMO_SHA256_EXPECTED" ]; then
  echo "mihomo sha256 mismatch"
  echo "  expected: $MIHOMO_SHA256_EXPECTED"
  echo "  actual:   $actual_sha"
  echo "refusing to bundle an unverified core (override with MIHOMO_ALLOW_ANY_SHA=1 if intentional)"
  [ "${MIHOMO_ALLOW_ANY_SHA:-0}" = "1" ] || exit 1
fi
echo "mihomo sha256 ok ($actual_sha)"

step "compile"
rm -rf "$BUILD"
mkdir -p "$BUILD"
swiftc -O -parse-as-library \
  -target arm64-apple-macos13.0 \
  -o "$BUILD/ClaudeGuardMVP" \
  "$HERE/app/main.swift"

step "assemble bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/ClaudeGuardMVP" "$APP/Contents/MacOS/ClaudeGuardMVP"
cp "$HERE/app/Info.plist" "$APP/Contents/Info.plist"
cp "$MIHOMO_SRC" "$APP/Contents/Resources/mihomo"
cp "$ADMIN_PUB_SRC" "$APP/Contents/Resources/admin.pub"
chmod 755 "$APP/Contents/MacOS/ClaudeGuardMVP" "$APP/Contents/Resources/mihomo"

for s in start-mihomo.sh stop-mihomo.sh; do
  sed "s#__RUNTIME_DIR__#${RUNTIME_DIR}#g" "$HERE/app/Resources/$s" > "$APP/Contents/Resources/$s"
  chmod 755 "$APP/Contents/Resources/$s"
done

printf 'APPL????' > "$APP/Contents/PkgInfo"

step "ad-hoc codesign"
codesign --force --deep -s - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

step "package"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"

step "result"
echo "app:  $APP"
echo "zip:  $ZIP"
echo "zip sha256: $(shasum -a 256 "$ZIP" | awk '{print $1}')"
echo "app sha256 (main binary): $(shasum -a 256 "$APP/Contents/MacOS/ClaudeGuardMVP" | awk '{print $1}')"
