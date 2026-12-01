#!/bin/bash
set -euo pipefail

# Build Claude Guard macOS installer (.pkg) for arm64 or x86_64.
# Aligns with Item #7 Decisions:
# - #2: Supports both Apple Silicon (arm64) and Intel (x86_64).
#       Intel x86_64 packages MUST pass all 10 physical Intel Mac acceptance tests (SPEC §10)
#       before general distribution.
# - #3: Production builds MUST compile claude-guard-service with `--features release-trust-root`
#       and real CLAUDE_GUARD_ADMIN_PUBKEY_B64.
# - #4: Embeds pinned mihomo v1.19.34 + geoip.metadb + geosite.dat verified via assets-manifest.json.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGING_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${PACKAGING_DIR}/assets-manifest.json"
VERIFY_SCRIPT="${PACKAGING_DIR}/scripts/verify-assets-manifest.py"
PLIST_TEMPLATE="${SCRIPT_DIR}/com.claudeguard.service.plist"
POSTINSTALL_SRC="${SCRIPT_DIR}/postinstall"

ARCH=""
STAGE_DIR="/tmp/claude-guard-assets-stage"
SERVICE_BIN=""
APP_BUNDLE=""
OUTPUT_DIR="${PACKAGING_DIR}/dist/macos"
VERSION="0.1.0"
VALIDATE_ONLY=0

usage() {
    cat <<'EOF'
Usage: build-pkg.sh --arch <arm64|x86_64> [OPTIONS]

Options:
  --arch <arm64|x86_64>     Target macOS architecture (required)
  --stage-dir <dir>         Directory containing verified mihomo, geoip.metadb, geosite.dat
                            (default: /tmp/claude-guard-assets-stage)
  --service-bin <path>      Path to compiled claude-guard-service binary
                            (required unless --validate-only is set)
  --app-bundle <path>       Optional path to "Claude Guard.app" bundle
  --output-dir <dir>        Output directory for built .pkg (default: packaging/dist/macos)
  --version <ver>           Package version string (default: 0.1.0)
  --validate-only           Verify manifest, render plist, lint with plutil, and stage layout
                            without requiring compiled Rust/Tauri binaries
  -h, --help                Show help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --stage-dir)
            STAGE_DIR="${2:-}"
            shift 2
            ;;
        --service-bin)
            SERVICE_BIN="${2:-}"
            shift 2
            ;;
        --app-bundle)
            APP_BUNDLE="${2:-}"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;
        --version)
            VERSION="${2:-}"
            shift 2
            ;;
        --validate-only)
            VALIDATE_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${ARCH}" in
    arm64)
        MANIFEST_TARGET="darwin-arm64"
        PKG_HOST_ARCH="arm64"
        ;;
    x86_64)
        MANIFEST_TARGET="darwin-amd64"
        PKG_HOST_ARCH="x86_64"
        echo "========================================================================"
        echo "WARNING [Item #7 Decision #2 Release Gate]:"
        echo "  Building macOS Intel (x86_64) installer."
        echo "  This package MUST NOT be released to users until all 10 checks in"
        echo "  SPEC.md Section 10 pass on a physical Intel x86_64 Mac!"
        echo "========================================================================"
        ;;
    *)
        echo "ERROR: --arch must be 'arm64' or 'x86_64' (got '${ARCH}')" >&2
        usage >&2
        exit 2
        ;;
esac

if [ "${VALIDATE_ONLY}" -eq 0 ] && [ -z "${SERVICE_BIN}" ]; then
    echo "ERROR: --service-bin is required unless --validate-only is specified" >&2
    exit 2
fi

if [ -n "${SERVICE_BIN}" ] && [ ! -f "${SERVICE_BIN}" ]; then
    echo "ERROR: --service-bin not found: ${SERVICE_BIN}" >&2
    exit 1
fi

if [ -n "${APP_BUNDLE}" ] && [ ! -d "${APP_BUNDLE}" ]; then
    echo "ERROR: --app-bundle directory not found: ${APP_BUNDLE}" >&2
    exit 1
fi

echo "==> Verifying staged assets against ${MANIFEST_PATH} (${MANIFEST_TARGET})..."
PINS_JSON="$(python3 "${VERIFY_SCRIPT}" --manifest "${MANIFEST_PATH}" --stage-dir "${STAGE_DIR}" --target "${MANIFEST_TARGET}" --skip-archives --print-pins)"

read_pin() {
    local field="$1"
    python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "${PINS_JSON}" "${field}"
}

MIHOMO_BIN_SRC="$(read_pin "mihomo_binary_path")"
MIHOMO_SHA256="$(read_pin "mihomo_sha256")"
GEOIP_SRC="$(read_pin "geoip_path")"
GEOIP_SHA256="$(read_pin "geoip_sha256")"
GEOSITE_SRC="$(read_pin "geosite_path")"
GEOSITE_SHA256="$(read_pin "geosite_sha256")"

WORK_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

PAYLOAD_ROOT="${WORK_DIR}/payload"
SCRIPTS_DIR="${WORK_DIR}/scripts"
COMPONENT_DIR="${WORK_DIR}/components"

mkdir -p \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin" \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data" \
    "${PAYLOAD_ROOT}/Library/LaunchDaemons" \
    "${SCRIPTS_DIR}" \
    "${COMPONENT_DIR}"

cp "${MIHOMO_BIN_SRC}" "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/mihomo"
chmod 0755 "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/mihomo"
cp "${GEOIP_SRC}" "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geoip.metadb"
cp "${GEOSITE_SRC}" "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geosite.dat"
chmod 0644 \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geoip.metadb" \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geosite.dat"

if [ -n "${SERVICE_BIN}" ]; then
    cp "${SERVICE_BIN}" "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/claude-guard-service"
    chmod 0755 "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/claude-guard-service"
fi

if [ -n "${APP_BUNDLE}" ]; then
    mkdir -p "${PAYLOAD_ROOT}/Applications"
    ditto "${APP_BUNDLE}" "${PAYLOAD_ROOT}/Applications/Claude Guard.app"
fi

RENDERED_PLIST="${PAYLOAD_ROOT}/Library/LaunchDaemons/com.claudeguard.service.plist"
python3 - "${PLIST_TEMPLATE}" "${RENDERED_PLIST}" "${MIHOMO_SHA256}" "${GEOIP_SHA256}" "${GEOSITE_SHA256}" <<'PY'
import sys
from pathlib import Path

tpl_path, out_path, mihomo_sha, geoip_sha, geosite_sha = sys.argv[1:6]
text = Path(tpl_path).read_text(encoding="utf-8")
text = text.replace("__MIHOMO_SHA256__", mihomo_sha)
text = text.replace(
    "5285c75515d034b561dd42561ae8256fe0ed0f2b3f3575eb1f34e17143022df0", geoip_sha
)
text = text.replace(
    "914d35ee8b753bf9d752219b158fa0e5938826a109cbf7f17c52d5e7a716d1a4", geosite_sha
)
Path(out_path).write_text(text, encoding="utf-8")
PY

plutil -lint "${RENDERED_PLIST}"
cp "${POSTINSTALL_SRC}" "${SCRIPTS_DIR}/postinstall"
chmod 0755 "${SCRIPTS_DIR}/postinstall"

if [ "${VALIDATE_ONLY}" -eq 1 ]; then
    echo "Validation dry-run succeeded for ${ARCH}:"
    echo "  mihomo_sha256  = ${MIHOMO_SHA256}"
    echo "  geoip_sha256   = ${GEOIP_SHA256}"
    echo "  geosite_sha256 = ${GEOSITE_SHA256}"
    echo "  rendered plist = lint OK"
    exit 0
fi

mkdir -p "${OUTPUT_DIR}"
COMPONENT_PKG="${COMPONENT_DIR}/ClaudeGuardCore-${ARCH}.pkg"
DIST_XML="${WORK_DIR}/distribution.xml"
FINAL_PKG="${OUTPUT_DIR}/ClaudeGuard-${VERSION}-macos-${ARCH}.pkg"

pkgbuild \
    --root "${PAYLOAD_ROOT}" \
    --scripts "${SCRIPTS_DIR}" \
    --identifier "com.claudeguard.pkg.core" \
    --version "${VERSION}" \
    --install-location "/" \
    "${COMPONENT_PKG}"

cat > "${DIST_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>Claude Guard (${ARCH})</title>
    <options customize="never" require-scripts="false" hostArchitectures="${PKG_HOST_ARCH}"/>
    <choices-outline>
        <line choice="default">
            <line choice="com.claudeguard.pkg.core"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.claudeguard.pkg.core" visible="false">
        <pkg-ref id="com.claudeguard.pkg.core"/>
    </choice>
    <pkg-ref id="com.claudeguard.pkg.core" version="${VERSION}" onConclusion="none">ClaudeGuardCore-${ARCH}.pkg</pkg-ref>
</installer-gui-script>
EOF

productbuild \
    --distribution "${DIST_XML}" \
    --package-path "${COMPONENT_DIR}" \
    "${FINAL_PKG}"

echo "Built unsigned beta macOS installer: ${FINAL_PKG}"
echo "Reminder: see packaging/BETA-INSTALL-GUIDE.md for first-run quarantine removal / Gatekeeper instructions."
