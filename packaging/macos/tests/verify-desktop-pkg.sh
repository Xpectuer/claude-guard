#!/bin/bash
set -euo pipefail

# Run from verify-acl-and-lifecycle.sh with its isolated test inputs.
TEST_ROOT="$1"
ARCH="$2"
PINNED_STAGE="$3"
SERVICE_BIN="$4"
PUBLIC_KEY_DIGEST="$5"
UI_FIXTURE="$6"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MACOS_PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK="$(mktemp -d "${TEST_ROOT}/desktop.XXXXXX")"
APP="${WORK}/fixture/Claude Guard.app"
UI_REL="Contents/MacOS/claude-guard-ui"
PKG="${WORK}/ClaudeGuard-0.1.0-macos-${ARCH}.pkg"
COMPONENT="ClaudeGuardCore-${ARCH}.pkg"

mkdir -p "${APP}/Contents/MacOS"
install -m 0755 "${UI_FIXTURE}" "${APP}/${UI_REL}"
python3 -c 'import plistlib, sys
with open(sys.argv[1], "wb") as out:
    plistlib.dump(dict(CFBundleIdentifier="com.team.claude-guard", CFBundleVersion="0.1.0",
                       CFBundleShortVersionString="0.1.0", CFBundlePackageType="APPL",
                       CFBundleExecutable="claude-guard-ui"), out)
' "${APP}/Contents/Info.plist"
# pkgbuild discovers this separately in the app's ChildBundles.
HELPER="${APP}/Contents/Helpers/Fixture.app"
mkdir -p "${APP}/Contents/Helpers"
ditto "${APP}/Contents/MacOS" "${HELPER}/Contents/MacOS"
cp "${APP}/Contents/Info.plist" "${HELPER}/Contents/Info.plist"
plutil -replace CFBundleIdentifier -string com.claudeguard.fixture-helper "${HELPER}/Contents/Info.plist"
bash "${MACOS_PKG_DIR}/build-pkg.sh" \
    --arch "${ARCH}" --stage-dir "${PINNED_STAGE}" --service-bin "${SERVICE_BIN}" \
    --app-bundle "${APP}" --expected-pubkey-sha256 "${PUBLIC_KEY_DIGEST}" \
    --skip-archives --output-dir "${WORK}"

expect_failure() {
    local message="$1"
    shift
    if "$@" >"${WORK}/negative.log" 2>&1; then
        echo "ERROR: expected rejection containing: ${message}" >&2
        exit 1
    fi
    if ! grep -F "${message}" "${WORK}/negative.log"; then
        cat "${WORK}/negative.log" >&2
        exit 1
    fi
}

for regression in relocate empty-relocate install-location; do
    expanded="${WORK}/negative-${regression}"
    pkgutil --expand "${PKG}" "${expanded}"
    python3 -c 'import sys, xml.etree.ElementTree as ET
path, regression = sys.argv[1:]
tree = ET.parse(path)
if regression in ("relocate", "empty-relocate"):
    relocation = ET.SubElement(tree.getroot(), "relocate")
    if regression == "relocate":
        ET.SubElement(relocation, "bundle", id="com.team.claude-guard")
else:
    tree.getroot().set("install-location", "/Users/Shared")
tree.write(path, encoding="utf-8", xml_declaration=True)
' "${expanded}/${COMPONENT}/PackageInfo" "${regression}"
    pkgutil --flatten "${expanded}" "${expanded}.pkg"
    case "${regression}" in
        relocate|empty-relocate) diagnostic='<relocate> elements=1; expected 0' ;;
        install-location) diagnostic="install-location='/Users/Shared'; expected '/'" ;;
    esac
    expect_failure "${diagnostic}" python3 "${MACOS_PKG_DIR}/verify-pkg.py" verify "${expanded}.pkg"
done
echo "PASS pkgutil --expand negative: rejected relocation and incorrect install-location"

EXPANDED="${WORK}/desktop-expanded"
pkgutil --expand-full "${PKG}" "${EXPANDED}"
CORE="${EXPANDED}/${COMPONENT}"
bash "${SCRIPT_DIR}/log-payload-sha256.sh" "macos-${ARCH}" "${CORE}/Payload"

# Apply the real payload in a disposable root. The sandbox supplies simulated
# launchd, receipt and ownership state while running the package's rendered scripts.
BASE="${WORK}/half-installed"
SUPPORT="${BASE}/Library/Application Support/ClaudeGuard"
TARGET_APP="${BASE}/Applications/Claude Guard.app"
OLD_APP="${BASE}/old-build/Claude Guard.app"
DAEMON="${BASE}/Library/LaunchDaemons/.bootstrapped"
mkdir -p "${BASE}/Library/Logs" "${BASE}/private/var/run" "${BASE}/old-build"
ditto "${CORE}/Payload" "${BASE}"
mv "${TARGET_APP}" "${OLD_APP}"
printf 'stale\n' > "${OLD_APP}/Contents/PkgInfo"
shasum -a 256 "${OLD_APP}/Contents/Info.plist" "${OLD_APP}/${UI_REL}" \
    "${OLD_APP}/Contents/PkgInfo" > "${WORK}/old-app.sha256"
printf 'claude-guard-product-root-v1\n' > "${SUPPORT}/.claude-guard-product-root"
printf 'mode: rule\nrules:\n  - MATCH,DIRECT\n' > "${SUPPORT}/data/runtime.yaml"
cp "${TEST_ROOT}/tk_valid.json" "${SUPPORT}/teamkey.bin"
chmod 0600 "${SUPPORT}/.claude-guard-product-root" "${SUPPORT}/data/runtime.yaml" "${SUPPORT}/teamkey.bin"
shasum -a 256 "${SUPPORT}/data/runtime.yaml" "${SUPPORT}/teamkey.bin" > "${WORK}/upgrade-data.sha256"

export FAKE_PKGUTIL_RECEIPT_FILE="${WORK}/half-receipt.plist"
python3 -c 'import plistlib, sys, xml.etree.ElementTree as ET
assert ET.parse(sys.argv[2]).getroot().attrib["version"] == "0.1.0"
with open(sys.argv[1], "wb") as out:
    plistlib.dump({"pkgid": "com.claudeguard.pkg.core", "pkg-version": "0.1.0",
                   "install-location": "/", "volume": sys.argv[3]}, out)
' "${FAKE_PKGUTIL_RECEIPT_FILE}" "${CORE}/PackageInfo" "${BASE}"
export FAKE_PKGUTIL_FILES
FAKE_PKGUTIL_FILES="$(lsbom -s "${CORE}/Bom" | sed 's|^\./||')"
for entry in preinstall postinstall uninstall.sh; do
    case "${entry}" in
        uninstall.sh) rendered="${CORE}/Payload/Library/Application Support/ClaudeGuard/scripts/uninstall.sh" ;;
        *) rendered="${CORE}/Scripts/${entry}" ;;
    esac
    python3 "${SCRIPT_DIR}/sandbox-lifecycle.py" "${rendered}" "${WORK}/${entry}" \
        "${BASE}" "${TEST_ROOT}/common_shims.sh"
done

printf 'old daemon\n' > "${DAEMON}"
[ ! -e "${TARGET_APP}" ]
bash "${WORK}/preinstall"
[ ! -e "${DAEMON}" ]
shasum -a 256 -c "${WORK}/upgrade-data.sha256"
expect_failure "missing required desktop payload" bash "${WORK}/postinstall"
[ ! -e "${DAEMON}" ]

ditto "${CORE}/Payload" "${BASE}"
bash "${WORK}/postinstall"
[ -f "${TARGET_APP}/${UI_REL}" ]
[ -x "${TARGET_APP}/${UI_REL}" ]
[ "$(/usr/bin/stat -f '%OLp' "${TARGET_APP}/${UI_REL}")" = 755 ]
grep -Fxq reloaded "${DAEMON}"
[ -f "${FAKE_PKGUTIL_RECEIPT_FILE}" ]
shasum -a 256 -c "${WORK}/upgrade-data.sha256"
shasum -a 256 -c "${WORK}/old-app.sha256"
echo "PASS half-installed same-version upgrade: UI restored, service reloaded, data and old app preserved"

# Reproduce the missing standard App before invoking the rendered uninstaller.
mv "${TARGET_APP}" "${WORK}/restored-desktop.app"
bash "${WORK}/uninstall.sh"
[ ! -e "${DAEMON}" ]
[ ! -e "${FAKE_PKGUTIL_RECEIPT_FILE}" ]
[ ! -e "${SUPPORT}" ]
[ ! -e "${BASE}/Library/LaunchDaemons/com.claudeguard.service.plist" ]
shasum -a 256 -c "${WORK}/old-app.sha256"
echo "PASS half-installed uninstall: service unloaded, receipt forgotten, old app preserved"
