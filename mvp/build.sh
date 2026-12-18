#!/bin/bash
# Claude Guard MVP — build a single ad-hoc signed .app bundle with swiftc.
#
# No Xcode project, no package manager, no network access. The mihomo core and
# the admin public key are taken from the local admin staging directory; neither
# is committed to git.
#
# The bundle is machine-independent: the root helper scripts derive the runtime
# directory from the console user at run time, so nothing in the bundle may carry
# this build machine's $HOME. The build fails if it finds one.
#
# Usage:
#   ./build.sh                     # build + zip into ~/Downloads/ClaudeGuardMVP-0.3.6
#   MIHOMO_SRC=... ADMIN_PUB_SRC=... OUT_DIR=... ./build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MIHOMO_SRC="${MIHOMO_SRC:-$HOME/.claude-guard-admin/stage-arm64/mihomo}"
ADMIN_PUB_SRC="${ADMIN_PUB_SRC:-$HOME/.claude-guard-admin/admin.pub}"
MIHOMO_SHA256_EXPECTED="a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
check_core_anchor() {
  [[ "$(grep '^CORE_SHA48=' "$1")" == "CORE_SHA48=\"$MIHOMO_SHA256_EXPECTED\"" ]] || {
    echo "GUI core SHA anchor missing, duplicated or mismatched" >&2
    exit 1
  }
}
check_core_anchor "$HERE/app/Resources/start-mihomo.sh"
OUT_DIR="${OUT_DIR:-$HOME/Downloads/ClaudeGuardMVP-0.3.6}"
PLIST="$HERE/app/Info.plist"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PLIST")"
ICON_FILE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$PLIST")"
APP_ICON_SRC="$HERE/app/Resources/ClaudeGuard.icns"
MENU_ICON_DIR="$HERE/app/Resources/Menu/18"
MENU_ICONS=(
  CheckingTemplate
  IdleTemplate
  ConnectingTemplate
  ConnectedTemplate
  DisconnectingTemplate
  WarningTemplate
  PausedTemplate
  UnconfirmedTemplate
)
APP="$OUT_DIR/ClaudeGuardMVP.app"
ZIP="$OUT_DIR/ClaudeGuardMVP-$VERSION.zip"
BUILD="$HERE/.build"

step() { printf '\n== %s\n' "$*"; }

step "preflight"
command -v swiftc >/dev/null || { echo "swiftc not found (install Xcode Command Line Tools)"; exit 1; }
[ -f "$MIHOMO_SRC" ] || { echo "mihomo not found: $MIHOMO_SRC"; exit 1; }
[ -f "$ADMIN_PUB_SRC" ] || { echo "admin.pub not found: $ADMIN_PUB_SRC"; exit 1; }
[ -n "$VERSION" ] || { echo "cannot read CFBundleShortVersionString from $PLIST"; exit 1; }
[ "${ICON_FILE%.icns}" = "ClaudeGuard" ] || { echo "unexpected CFBundleIconFile in $PLIST: ${ICON_FILE:-<empty>}"; exit 1; }
[ -s "$APP_ICON_SRC" ] || { echo "app icon not found: $APP_ICON_SRC"; exit 1; }
for icon in "${MENU_ICONS[@]}"; do
  [ -s "$MENU_ICON_DIR/${icon}.png" ] || { echo "menu icon 1x not found: $MENU_ICON_DIR/${icon}.png"; exit 1; }
  [ -s "$MENU_ICON_DIR/${icon}@2x.png" ] || { echo "menu icon 2x not found: $MENU_ICON_DIR/${icon}@2x.png"; exit 1; }
done
ICONSET_CHECK="$(mktemp -d)"
trap 'rm -rf "$ICONSET_CHECK"' EXIT
iconutil -c iconset -o "$ICONSET_CHECK/ClaudeGuard.iconset" "$APP_ICON_SRC"
for slot in 16x16 16x16@2x 32x32 32x32@2x 128x128 128x128@2x 256x256 256x256@2x 512x512 512x512@2x; do
  [ -s "$ICONSET_CHECK/ClaudeGuard.iconset/icon_${slot}.png" ] || { echo "missing macOS icon size in $APP_ICON_SRC: icon_${slot}.png"; exit 1; }
done
rm -rf "$ICONSET_CHECK"
trap - EXIT

actual_sha="$(shasum -a 256 "$MIHOMO_SRC" | awk '{print $1}')"
if [ "$actual_sha" != "$MIHOMO_SHA256_EXPECTED" ]; then
  echo "mihomo sha256 mismatch"
  echo "  expected: $MIHOMO_SHA256_EXPECTED"
  echo "  actual:   $actual_sha"
  echo "refusing to bundle an unverified core (override with MIHOMO_ALLOW_ANY_SHA=1 if intentional)"
  [ "${MIHOMO_ALLOW_ANY_SHA:-0}" = "1" ] || exit 1
fi
echo "mihomo sha256 ok ($actual_sha)"
echo "version: $VERSION"

step "compile"
rm -rf "$BUILD"
mkdir -p "$BUILD"
# Freeze one plist for both diagnostics sections and the packaged app.
cp "$PLIST" "$BUILD/Info.plist"
DIAG_INFO=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker "$BUILD/Info.plist")
swiftc -O -parse-as-library \
  -target arm64-apple-macos13.0 \
  "${DIAG_INFO[@]}" -o "$BUILD/ClaudeGuardMVP" \
  "$HERE/app/main.swift" "$HERE/app/Menu036Core.swift" \
  "$HERE/app/Diagnostics40.swift" "$HERE/app/Diagnostics40Publisher.swift" \
  "$HERE/app/Diagnostics40Recorder.swift" "$HERE/app/Diagnostics40Runtime.swift" \
  "$HERE/app/Diagnostics40Bridge.swift" "$HERE/app/Diagnostics40GUI.swift"

step "assemble bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/ClaudeGuardMVP" "$APP/Contents/MacOS/ClaudeGuardMVP"
cp "$BUILD/Info.plist" "$APP/Contents/Info.plist"
cp "$MIHOMO_SRC" "$APP/Contents/Resources/mihomo"
cp "$ADMIN_PUB_SRC" "$APP/Contents/Resources/admin.pub"
chmod 755 "$APP/Contents/MacOS/ClaudeGuardMVP" "$APP/Contents/Resources/mihomo"

for s in start-mihomo.sh stop-mihomo.sh; do
  cp "$HERE/app/Resources/$s" "$APP/Contents/Resources/$s"
  chmod 755 "$APP/Contents/Resources/$s"
done

cp "$APP_ICON_SRC" "$APP/Contents/Resources/ClaudeGuard.icns"
chmod 644 "$APP/Contents/Resources/ClaudeGuard.icns"
for icon in "${MENU_ICONS[@]}"; do
  cp "$MENU_ICON_DIR/${icon}.png" "$APP/Contents/Resources/${icon}.png"
  cp "$MENU_ICON_DIR/${icon}@2x.png" "$APP/Contents/Resources/${icon}@2x.png"
  chmod 644 "$APP/Contents/Resources/${icon}.png" "$APP/Contents/Resources/${icon}@2x.png"
done

CLI="$APP/Contents/Resources/cli"
mkdir "$CLI"
swiftc -O -parse-as-library -D AGENT_CLI -target arm64-apple-macos13.0 \
  "${DIAG_INFO[@]}" -o "$CLI/guard-cli" "$HERE/app/main.swift" "$HERE/app/Menu036Core.swift" "$HERE/cli/AgentCLI.swift" \
  "$HERE/app/Diagnostics40.swift" "$HERE/app/Diagnostics40Publisher.swift" \
  "$HERE/app/Diagnostics40Recorder.swift" "$HERE/app/Diagnostics40Runtime.swift" "$HERE/cli/Diagnostics40CLI.swift"
swiftc -O -parse-as-library -D VERIFY_ONLY -target arm64-apple-macos13.0 \
  -o "$CLI/verify-runtime" "$HERE/app/main.swift"
cp "$HERE/cli/"{claude-guard-mvp,session.sh,install.sh} "$CLI/"
# Share the GUI route implementation. Strip its user-directory prologue,
# ownership transfers and broad process scan for the isolated root session.
# Freeze the b46 inputs and outputs independently of GUI-only changes.
check_core_anchor "$APP/Contents/Resources/start-mihomo.sh"
check_b46() {
  [[ "$(shasum -a 256 "$1" | awk '{print $1}')" == "$2" ]] || {
    echo "b46 CLI isolation failed: ${1##*/}" >&2
    exit 1
  }
}
for action in start stop; do
  stripped="$BUILD/$action-b46.sh"
  awk '
    /^# GUI_ONLY_BEGIN$/ { if (inside) exit 1; inside=1; next }
    /^# GUI_ONLY_END$/   { if (!inside) exit 1; inside=0; next }
    !inside { print }
    END { if (inside) exit 1 }
  ' "$APP/Contents/Resources/$action-mihomo.sh" > "$stripped"
  case "$action" in
    start) check_b46 "$stripped" 18c05afc7e5645f7c65dfd72299de0882390fd489239fb25f03573b888277f81 ;;
    stop)  check_b46 "$stripped" f5847b5f6f0c4e5723f55bb229b407091dd16a437afffa762d3975b93d270340 ;;
  esac
  sed "s/ACTION/$action/" "$HERE/cli/helper.sh" > "$CLI/$action-helper"
  sed -e '1,/^RUNTIME_DIR=/d' -e '/^RES=/d' -e '/^[[:space:]]*chown /d' \
    -e 's/if \[ "$CFG_OWNER" != "$CONSOLE_USER" \]/if [ "$CFG_OWNER" != root ]/' \
    -e '/^for p in .*ps -axo/,/^done/d' -e '/tail -n 20/d' \
    "$stripped" > "$CLI/$action-body"
  grep -q '^CFG=' "$CLI/$action-body"
  /bin/bash -n "$CLI/$action-body"
done
grep -Fq 'if [ "$CFG_OWNER" != root ]' "$CLI/start-body"
check_b46 "$CLI/start-body" ba66132747c698f9ca15638b055a04b90105522814c5dbba4bc0a723690a6815
check_b46 "$CLI/stop-body" a977ee3b5db09ee503a255c948b7253d2dbef05bdec60cb0ad26d1e048f154de
check_b46 "$CLI/start-helper" 0ed1f0d2e5cd75053959d873193e9996c287956912a9f91d77ba53900c7fa531
check_b46 "$CLI/stop-helper" f6b72fc78f284d73b0f136329455580cfd4aa8bcda28f3bd247831763a2adab7
chmod 755 "$CLI"/*

DOCS="$APP/Contents/Resources/docs"
mkdir "$DOCS"
cp "$HERE/README.md" "$HERE/VERIFY.md" "$DOCS/"

printf 'APPL????' > "$APP/Contents/PkgInfo"

step "check the bundle carries no build-machine path"
# A baked-in $HOME is exactly the bug that made 0.2.0 fail on every other user:
# the app writes runtime.yaml under the console user's home, while the root
# helper looked under the builder's home. Literal `/Users/<name>/` paths are
# rejected; `/Users/$CONSOLE_USER` (resolved at run time) is not a match.
leaks="$(grep -R -a -l -E '/Users/[A-Za-z0-9._-]+/' "$APP" 2>/dev/null || true)"
if [ -n "$leaks" ]; then
  echo "FAIL: bundled files contain an absolute /Users/<name>/ path:"
  printf '  %s\n' $leaks
  exit 1
fi
leaks="$(grep -R -a -l -F "$HOME" "$APP" 2>/dev/null || true)"
if [ -n "$leaks" ]; then
  echo "FAIL: bundled files contain this build machine's \$HOME ($HOME):"
  printf '  %s\n' $leaks
  exit 1
fi
leaks="$(grep -R -a -l -F "/Users/$(id -un)" "$APP" 2>/dev/null || true)"
if [ -n "$leaks" ]; then
  echo "FAIL: bundled files contain the build user's home:"
  printf '  %s\n' $leaks
  exit 1
fi
if grep -a -Fq '__RUNTIME_DIR__' "$APP/Contents/Resources/start-mihomo.sh" \
   || grep -a -Fq '__RUNTIME_DIR__' "$APP/Contents/Resources/stop-mihomo.sh"; then
  echo "FAIL: build-time placeholder left in a helper script"
  exit 1
fi
echo "ok: no /Users/<name>/ path, no \$HOME, no __RUNTIME_DIR__ placeholder in the bundle"

step "ad-hoc codesign"
codesign --force --deep -s - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

step "package"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"

for doc in README.md VERIFY.md; do
  unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Resources/docs/$doc" | cmp - "$HERE/$doc"
done
unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Info.plist" | cmp - "$PLIST"
unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Resources/ClaudeGuard.icns" | cmp - "$APP_ICON_SRC"
for icon in "${MENU_ICONS[@]}"; do
  unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Resources/${icon}.png" | cmp - "$MENU_ICON_DIR/${icon}.png"
  unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Resources/${icon}@2x.png" | cmp - "$MENU_ICON_DIR/${icon}@2x.png"
done

step "result"
echo "version: $VERSION"
echo "app:  $APP"
echo "zip:  $ZIP"
echo "zip sha256: $(shasum -a 256 "$ZIP" | awk '{print $1}')"
echo "app sha256 (main binary): $(shasum -a 256 "$APP/Contents/MacOS/ClaudeGuardMVP" | awk '{print $1}')"
