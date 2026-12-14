#!/bin/bash
set -euo pipefail

# Build Claude Guard macOS installer (.pkg) for arm64 or x86_64.
# Aligns with Item #7 Decisions & Review R1 Hardening (P1-05, P2-01, P2-04):
# - Dual macOS architectures: arm64 & x86_64 (Intel gated on 10 physical Mac checks).
# - Default Beta .pkg MUST bundle the desktop GUI app (`--app-bundle`); service-only packaging
#   requires explicit `--service-only` and emits `ClaudeGuard-service-only-*.pkg`.
# - Release packages require a `claude-guard-service` built with `--features release-trust-root`
#   and non-placeholder Ed25519 trust root (verified via `--print-build-info` + binary scan);
#   dev builds require explicit `--allow-dev-service` and emit `*-dev.pkg`.
# - Embeds pinned mihomo v1.19.34 + geoip.metadb + geosite.dat verified via assets-manifest.json
#   AND re-hashes the final copied payload files right before `pkgbuild`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGING_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_PATH="${PACKAGING_DIR}/assets-manifest.json"
VERIFY_SCRIPT="${PACKAGING_DIR}/scripts/verify-assets-manifest.py"
PKG_METADATA="${SCRIPT_DIR}/verify-pkg.py"
PLIST_TEMPLATE="${SCRIPT_DIR}/com.claudeguard.service.plist"
TEMPLATE_SCRIPTS_DIR="${SCRIPT_DIR}"

ARCH=""
STAGE_DIR="/tmp/claude-guard-assets-stage"
SERVICE_BIN=""
APP_BUNDLE=""
SERVICE_ONLY=0
ALLOW_DEV_SERVICE=0
SKIP_ARCHIVES=0
EXPECTED_PUBKEY_SHA256=""
ADMIN_PUBKEY_B64_ARG=""
RENDER_SCRIPTS_DIR=""
OUTPUT_DIR="${PACKAGING_DIR}/dist/macos"
VERSION="0.1.0"
VALIDATE_ONLY=0

usage() {
    cat <<'EOF'
Usage: build-pkg.sh --arch <arm64|x86_64> [OPTIONS]

Options:
  --arch <arm64|x86_64>          Target macOS architecture (required)
  --stage-dir <dir>              Directory containing verified mihomo, geoip.metadb, geosite.dat
                                 (default: /tmp/claude-guard-assets-stage)
  --service-bin <path>           Path to compiled claude-guard-service binary
                                 (required unless --validate-only is set)
  --app-bundle <path>            Path to "Claude Guard.app" bundle
                                 (required for Beta .pkg unless --service-only or --validate-only)
  --service-only                 Explicitly build a service-only .pkg without Claude Guard.app
                                 (outputs ClaudeGuard-service-only-<ver>-macos-<arch>.pkg)
  --allow-dev-service            Explicitly allow packaging a non-release-trust-root service
                                 binary (outputs *-dev.pkg; NEVER ship to end users)
  --expected-pubkey-sha256 <hex> Optional 64-hex SHA-256 of expected embedded admin pubkey bytes
  --admin-pubkey-b64 <b64>       Explicit 32-byte Ed25519 admin public key Base64 (must match
                                 --service-bin when both are given)
  --template-scripts-dir <dir>   Directory holding preinstall/postinstall/uninstall.sh templates
  --render-scripts-dir <dir>     Optional output directory receiving rendered preinstall,
                                 postinstall, and uninstall.sh scripts
  --skip-archives                Skip .gz/.zip archive verification during asset verification
  --output-dir <dir>             Output directory for built .pkg (default: packaging/dist/macos)
  --version <ver>                Package version string (default: 0.1.0)
  --validate-only                Verify manifest, render plist & scripts, lint with plutil, and
                                 verify staged payload layout without building a .pkg
  -h, --help                     Show help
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
        --service-only)
            SERVICE_ONLY=1
            shift
            ;;
        --allow-dev-service)
            ALLOW_DEV_SERVICE=1
            shift
            ;;
        --expected-pubkey-sha256)
            EXPECTED_PUBKEY_SHA256="${2:-}"
            shift 2
            ;;
        --admin-pubkey-b64)
            ADMIN_PUBKEY_B64_ARG="${2:-}"
            shift 2
            ;;
        --template-scripts-dir)
            TEMPLATE_SCRIPTS_DIR="${2:-}"
            shift 2
            ;;
        --render-scripts-dir)
            RENDER_SCRIPTS_DIR="${2:-}"
            shift 2
            ;;
        --skip-archives)
            SKIP_ARCHIVES=1
            shift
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

PREINSTALL_SRC="${TEMPLATE_SCRIPTS_DIR}/preinstall"
POSTINSTALL_SRC="${TEMPLATE_SCRIPTS_DIR}/postinstall"
UNINSTALL_SRC="${TEMPLATE_SCRIPTS_DIR}/uninstall.sh"
for tmpl_f in "${PREINSTALL_SRC}" "${POSTINSTALL_SRC}" "${UNINSTALL_SRC}"; do
    if [ ! -f "${tmpl_f}" ] || [ -L "${tmpl_f}" ]; then
        echo "ERROR: missing non-symlink packaging script template: ${tmpl_f}" >&2
        exit 1
    fi
done

case "${ARCH}" in
    arm64)
        MANIFEST_TARGET="darwin-arm64"
        PKG_HOST_ARCH="arm64"
        EXPECTED_RUST_ARCH="aarch64"
        ;;
    x86_64)
        MANIFEST_TARGET="darwin-amd64"
        PKG_HOST_ARCH="x86_64"
        EXPECTED_RUST_ARCH="x86_64"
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

if [ "${SERVICE_ONLY}" -eq 1 ] && [ -n "${APP_BUNDLE}" ]; then
    echo "ERROR: --service-only cannot be combined with --app-bundle" >&2
    exit 2
fi

if [ "${VALIDATE_ONLY}" -eq 0 ]; then
    if [ -z "${SERVICE_BIN}" ]; then
        echo "ERROR: --service-bin is required unless --validate-only is specified" >&2
        exit 2
    fi
    if [ "${SERVICE_ONLY}" -eq 0 ] && [ -z "${APP_BUNDLE}" ]; then
        echo "ERROR: --app-bundle is required to build a Beta desktop installer (or pass --service-only explicitly)" >&2
        exit 2
    fi
fi

if [ -n "${SERVICE_BIN}" ] && { [ -L "${SERVICE_BIN}" ] || [ ! -f "${SERVICE_BIN}" ]; }; then
    echo "ERROR: --service-bin must be an existing regular non-symlink file: ${SERVICE_BIN}" >&2
    exit 1
fi

if [ -n "${APP_BUNDLE}" ]; then
    if [ -L "${APP_BUNDLE}" ] || [ ! -d "${APP_BUNDLE}" ]; then
        echo "ERROR: --app-bundle must be an existing non-symlink directory: ${APP_BUNDLE}" >&2
        exit 1
    fi
    if [ ! -f "${APP_BUNDLE}/Contents/Info.plist" ] || [ ! -d "${APP_BUNDLE}/Contents/MacOS" ]; then
        echo "ERROR: invalid .app bundle (missing Contents/Info.plist or Contents/MacOS): ${APP_BUNDLE}" >&2
        exit 1
    fi
fi

if [ -n "${EXPECTED_PUBKEY_SHA256}" ]; then
    # Use process substitution to preserve printf '%s' (no trailing newline)
    # while avoiding grep -Eq early-exit SIGPIPE under pipefail (not merely for lint).
    if ! grep -Eq '^[0-9a-fA-F]{64}$' < <(printf '%s' "${EXPECTED_PUBKEY_SHA256}"); then
        echo "ERROR: --expected-pubkey-sha256 must be a 64-character hex string" >&2
        exit 2
    fi
fi

echo "==> Verifying staged assets against ${MANIFEST_PATH} (${MANIFEST_TARGET})..."
VERIFY_ARGS=(--manifest "${MANIFEST_PATH}" --stage-dir "${STAGE_DIR}" --target "${MANIFEST_TARGET}" --print-pins)
if [ "${SKIP_ARCHIVES}" -eq 1 ]; then
    VERIFY_ARGS+=(--skip-archives)
fi
PINS_JSON="$(python3 "${VERIFY_SCRIPT}" "${VERIFY_ARGS[@]}")"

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
COMPONENT_PLIST="${WORK_DIR}/component.plist"
APP_RELATIVE_PATH="Applications/Claude Guard.app"
INSTALL_LOCATION="/"
PACKAGE_MODE=()
if [ "${SERVICE_ONLY}" -eq 1 ]; then
    PACKAGE_MODE+=(--service-only)
fi

mkdir -p \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin" \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data" \
    "${PAYLOAD_ROOT}/Library/LaunchDaemons" \
    "${SCRIPTS_DIR}" \
    "${COMPONENT_DIR}"
chmod 0755 \
    "${PAYLOAD_ROOT}/Library" \
    "${PAYLOAD_ROOT}/Library/Application Support" \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard" \
    "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin" \
    "${PAYLOAD_ROOT}/Library/LaunchDaemons"
chmod 0700 "${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data"

PAYLOAD_MIHOMO="${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/mihomo"
PAYLOAD_GEOIP="${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geoip.metadb"
PAYLOAD_GEOSITE="${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/data/geosite.dat"
PAYLOAD_SERVICE="${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/bin/claude-guard-service"

cp "${MIHOMO_BIN_SRC}" "${PAYLOAD_MIHOMO}"
chmod 0755 "${PAYLOAD_MIHOMO}"
cp "${GEOIP_SRC}" "${PAYLOAD_GEOIP}"
cp "${GEOSITE_SRC}" "${PAYLOAD_GEOSITE}"
chmod 0644 "${PAYLOAD_GEOIP}" "${PAYLOAD_GEOSITE}"

# R2-P1-06: Copy claude-guard-service ONCE into the isolated build directory BEFORE running all
# architecture, `--print-build-info`, placeholder, and SHA-256 checks exclusively on `${PAYLOAD_SERVICE}`.
EXPECTED_SERVICE_SHA256=""
SERVICE_ADMIN_PUBKEY_B64=""
if [ -n "${SERVICE_BIN}" ]; then
    cp "${SERVICE_BIN}" "${PAYLOAD_SERVICE}"
    chmod 0755 "${PAYLOAD_SERVICE}"
    EXPECTED_SERVICE_SHA256="$(shasum -a 256 "${PAYLOAD_SERVICE}" | awk '{print $1}')"

    echo "==> Verifying copied payload claude-guard-service architecture and release-trust-root metadata..."
    if command -v lipo >/dev/null 2>&1; then
        BIN_ARCHS="$(lipo -archs "${PAYLOAD_SERVICE}")"
        case " ${BIN_ARCHS} " in
            *" ${ARCH} "*) ;;
            *)
                echo "ERROR: copied ${PAYLOAD_SERVICE} architectures (${BIN_ARCHS}) do not include ${ARCH}" >&2
                exit 1
                ;;
        esac
    fi

    if ! BUILD_INFO_JSON="$("${PAYLOAD_SERVICE}" --print-build-info)"; then
        echo "ERROR: failed executing '${PAYLOAD_SERVICE} --print-build-info' to verify release trust-root provenance" >&2
        exit 1
    fi

    SERVICE_ADMIN_PUBKEY_B64="$(python3 - "${BUILD_INFO_JSON}" "${EXPECTED_RUST_ARCH}" "${ALLOW_DEV_SERVICE}" "${EXPECTED_PUBKEY_SHA256}" <<'PY'
import json
import sys

info = json.loads(sys.argv[1])
expected_arch = sys.argv[2]
allow_dev = sys.argv[3] == "1"
expected_sha = sys.argv[4].lower()

if info.get("target_os") != "macos":
    raise SystemExit(f"ERROR: service target_os mismatch: {info.get('target_os')!r} (expected 'macos')")
if info.get("target_arch") != expected_arch:
    raise SystemExit(f"ERROR: service target_arch mismatch: {info.get('target_arch')!r} (expected {expected_arch!r})")

is_release = bool(info.get("release_trust_root")) and info.get("trust_root_mode") == "release"
is_placeholder = bool(info.get("is_placeholder_pubkey"))
actual_sha = str(info.get("pubkey_sha256", "")).lower()
actual_b64 = str(info.get("builtin_pubkey_b64", "")).strip()
placeholder_b64 = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="
placeholder_sha = "532ee095a3dde52f3f0844fa061f8d717986e141cd6e2ebaaaebc49c86867927"

if not allow_dev:
    if not is_release:
        raise SystemExit(
            "ERROR: service binary was NOT built with `--features release-trust-root`; "
            "pass --allow-dev-service only for internal dev packages"
        )
    if is_placeholder or actual_b64 == placeholder_b64 or actual_sha == placeholder_sha:
        raise SystemExit("ERROR: service binary still embeds placeholder admin Ed25519 key")

if expected_sha and actual_sha != expected_sha:
    raise SystemExit(
        f"ERROR: service pubkey_sha256 mismatch: got {actual_sha}, expected {expected_sha}"
    )

print(
    f"  OK  service build-info: os={info['target_os']} arch={info['target_arch']} "
    f"mode={info.get('trust_root_mode')} release_trust_root={info.get('release_trust_root')} pubkey_sha256={actual_sha[:16]}...",
    file=sys.stderr,
)
print(actual_b64)
PY
)"
fi

if [ -n "${APP_BUNDLE}" ]; then
    mkdir -p "${PAYLOAD_ROOT}/Applications"
    ditto "${APP_BUNDLE}" "${PAYLOAD_ROOT}/${APP_RELATIVE_PATH}"
fi

if [ "${VALIDATE_ONLY}" -eq 0 ] || [ -n "${APP_BUNDLE}" ]; then
    pkgbuild --analyze --root "${PAYLOAD_ROOT}" "${COMPONENT_PLIST}"
    python3 "${PKG_METADATA}" prepare-components "${COMPONENT_PLIST}" ${PACKAGE_MODE[@]+"${PACKAGE_MODE[@]}"}
    plutil -lint "${COMPONENT_PLIST}"
fi

RENDERED_PLIST="${PAYLOAD_ROOT}/Library/LaunchDaemons/com.claudeguard.service.plist"
python3 - "${PLIST_TEMPLATE}" "${RENDERED_PLIST}" "${MIHOMO_SHA256}" "${GEOIP_SHA256}" "${GEOSITE_SHA256}" <<'PY'
import sys
from pathlib import Path

tpl_path, out_path, mihomo_sha, geoip_sha, geosite_sha = sys.argv[1:6]
text = Path(tpl_path).read_text(encoding="utf-8")
text = text.replace("__MIHOMO_SHA256__", mihomo_sha)
text = text.replace(
    "4fdca2eb5c8a8f90734b606ec37e83fd4a08076a9cd2e29f9ac26a9f99078527", geoip_sha
)
text = text.replace(
    "65252ad08ae26b88b95e49b5fdf3f0dde7ff096eb39406372c8d8149cccf62e2", geosite_sha
)
Path(out_path).write_text(text, encoding="utf-8")
PY

plutil -lint "${RENDERED_PLIST}"

# P2-01 + P1-05: Final verification of the ACTUAL copied payload bytes prior to pkgbuild!
echo "==> Verifying final copied payload hashes inside ${PAYLOAD_ROOT}..."
python3 - "${PAYLOAD_MIHOMO}" "${MIHOMO_SHA256}" "${PAYLOAD_GEOIP}" "${GEOIP_SHA256}" "${PAYLOAD_GEOSITE}" "${GEOSITE_SHA256}" "${SERVICE_BIN}" "${PAYLOAD_SERVICE}" "${EXPECTED_SERVICE_SHA256}" "${ALLOW_DEV_SERVICE}" <<'PY'
import hashlib
import os
import stat
import sys

(
    mihomo_p, mihomo_exp,
    geoip_p, geoip_exp,
    geosite_p, geosite_exp,
    svc_src, svc_p, svc_exp,
    allow_dev_flag,
) = sys.argv[1:11]

def check_regular_hash(path_str: str, expected: str, label: str) -> bytes:
    st = os.lstat(path_str)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"ERROR: payload {label} is not a regular non-symlink file: {path_str}")
    h = hashlib.sha256()
    with open(path_str, "rb") as f:
        data = f.read()
    h.update(data)
    actual = h.hexdigest()
    if actual.lower() != expected.lower():
        raise SystemExit(f"ERROR: payload {label} SHA-256 mismatch: expected {expected}, got {actual}")
    return data

check_regular_hash(mihomo_p, mihomo_exp, "mihomo")
check_regular_hash(geoip_p, geoip_exp, "geoip.metadb")
check_regular_hash(geosite_p, geosite_exp, "geosite.dat")
if svc_src:
    _ = check_regular_hash(svc_p, svc_exp, "claude-guard-service")
    _ = allow_dev_flag
print("  OK  all final payload hashes verified")
PY

RENDERED_UNINSTALL="${WORK_DIR}/rendered/uninstall.sh"
mkdir -p "${WORK_DIR}/rendered"

EFFECTIVE_ADMIN_PUBKEY_B64="$(python3 - "${SERVICE_ADMIN_PUBKEY_B64}" "${ADMIN_PUBKEY_B64_ARG}" "${EXPECTED_PUBKEY_SHA256}" "${ALLOW_DEV_SERVICE}" "${VALIDATE_ONLY}" <<'PY'
import base64
import hashlib
import os
import sys

svc_b64, arg_b64, expected_sha, allow_dev_s, validate_only_s = sys.argv[1:6]
allow_dev = allow_dev_s == "1"
validate_only = validate_only_s == "1"
placeholder_b64 = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78="

def check_key(val: str, src: str) -> str:
    val = val.strip()
    try:
        raw = base64.b64decode(val, validate=True)
    except Exception as exc:
        raise SystemExit(f"ERROR: invalid Base64 Ed25519 admin pubkey from {src}: {exc}")
    if len(raw) != 32:
        raise SystemExit(f"ERROR: Ed25519 admin pubkey from {src} decoded to {len(raw)} bytes (expected 32)")
    if not allow_dev and val == placeholder_b64:
        raise SystemExit(f"ERROR: refusing dev placeholder Ed25519 admin pubkey from {src} in non-dev package")
    if expected_sha and hashlib.sha256(raw).hexdigest().lower() != expected_sha.lower():
        raise SystemExit(f"ERROR: admin pubkey from {src} does not match --expected-pubkey-sha256={expected_sha}")
    return val

effective = ""
if svc_b64:
    effective = check_key(svc_b64, "--service-bin")
if arg_b64:
    arg_checked = check_key(arg_b64, "--admin-pubkey-b64")
    if effective and arg_checked != effective:
        raise SystemExit("ERROR: --admin-pubkey-b64 does not match --service-bin embedded pubkey")
    effective = arg_checked
if not effective:
    if not validate_only:
        raise SystemExit("ERROR: missing 32-byte Ed25519 admin public key for installer script injection")
    # In --validate-only dry-runs without --service-bin, generate a synthetic non-default
    # 32-byte key to exercise full single-substitution & runtime extraction checks.
    effective = base64.b64encode(os.urandom(32)).decode("ascii")
    while effective == placeholder_b64:
        effective = base64.b64encode(os.urandom(32)).decode("ascii")

print(effective)
PY
)"

cp "${PREINSTALL_SRC}" "${SCRIPTS_DIR}/preinstall"
cp "${POSTINSTALL_SRC}" "${SCRIPTS_DIR}/postinstall"
cp "${UNINSTALL_SRC}" "${RENDERED_UNINSTALL}"
python3 - "${SCRIPTS_DIR}/preinstall" "${SCRIPTS_DIR}/postinstall" "${RENDERED_UNINSTALL}" "${EFFECTIVE_ADMIN_PUBKEY_B64}" "${MIHOMO_SHA256}" "${GEOIP_SHA256}" "${GEOSITE_SHA256}" "${SERVICE_ONLY}" <<'PY'
import re
import sys
from pathlib import Path

pre_p, post_p, uninst_p, pub_b64, mihomo_sha, geoip_sha, geosite_sha, service_only = sys.argv[1:]
for digest_name, digest_val in (("mihomo", mihomo_sha), ("geoip", geoip_sha), ("geosite", geosite_sha)):
    if not re.fullmatch(r"[0-9a-f]{64}", digest_val.lower()):
        raise SystemExit(f"ERROR: invalid 64-hex pinned {digest_name} digest: {digest_val!r}")

placeholders = (
    ("__CLAUDE_GUARD_ADMIN_PUBKEY_B64__", pub_b64),
    ("__PINNED_MIHOMO_SHA256__", mihomo_sha.lower()),
    ("__PINNED_GEOIP_SHA256__", geoip_sha.lower()),
    ("__PINNED_GEOSITE_SHA256__", geosite_sha.lower()),
)
residual_markers = (
    "__CLAUDE_GUARD_",
    "__PINNED_",
    "__MIHOMO_SHA256__",
)

for p_str in (pre_p, post_p, uninst_p):
    p = Path(p_str)
    text = p.read_text(encoding="utf-8")
    script_placeholders = placeholders
    if p_str == post_p:
        script_placeholders += (("__CLAUDE_GUARD_SERVICE_ONLY__", service_only),)
    for token, replacement in script_placeholders:
        cnt = text.count(token)
        if cnt != 1:
            raise SystemExit(
                f"ERROR: template {p} must contain exact single placeholder {token} (found {cnt})"
            )
        text = text.replace(token, replacement, 1)
    for leftover in residual_markers:
        if leftover in text:
            raise SystemExit(f"ERROR: residual unreplaced placeholder marker {leftover!r} in {p}")
    p.write_text(text, encoding="utf-8")
PY
chmod 0755 "${SCRIPTS_DIR}/preinstall" "${SCRIPTS_DIR}/postinstall" "${RENDERED_UNINSTALL}"
bash -n "${SCRIPTS_DIR}/preinstall" "${SCRIPTS_DIR}/postinstall" "${RENDERED_UNINSTALL}"

echo "==> Verifying rendered preinstall, postinstall, and uninstall.sh runtime pubkey & pinned digests..."
VERIFY_ROOT="${WORK_DIR}/verify-rendered-root"
BAD_GEO_ROOT="${WORK_DIR}/verify-bad-geo-root"
mkdir -p "${VERIFY_ROOT}/bin" "${VERIFY_ROOT}/data" "${BAD_GEO_ROOT}/bin" "${BAD_GEO_ROOT}/data"
ln "${PAYLOAD_MIHOMO}" "${VERIFY_ROOT}/bin/mihomo"
ln "${PAYLOAD_GEOIP}" "${VERIFY_ROOT}/data/geoip.metadb"
ln "${PAYLOAD_GEOSITE}" "${VERIFY_ROOT}/data/geosite.dat"
ln "${PAYLOAD_MIHOMO}" "${BAD_GEO_ROOT}/bin/mihomo"
printf 'corrupt-geoip\n' > "${BAD_GEO_ROOT}/data/geoip.metadb"
ln "${PAYLOAD_GEOSITE}" "${BAD_GEO_ROOT}/data/geosite.dat"

for rendered_script in "${SCRIPTS_DIR}/preinstall" "${SCRIPTS_DIR}/postinstall" "${RENDERED_UNINSTALL}"; do
    bash -s -- "${rendered_script}" "${EFFECTIVE_ADMIN_PUBKEY_B64}" "${VERIFY_ROOT}" "${BAD_GEO_ROOT}" <<'SH'
set -euo pipefail
script_path="$1"
expected_pk="$2"
good_root="$3"
bad_root="$4"

eval_lib="$(mktemp)"
trap 'rm -f "${eval_lib}"' EXIT
awk '
    /^(resolve_trusted_admin_pubkey_b64|verify_pinned_official_assets_in_root)\(\) \{/ { in_fn = 1 }
    in_fn { print }
    in_fn && /^\}$/ { in_fn = 0; print "" }
' "${script_path}" > "${eval_lib}"

verify_static_root_service_binary() { return 0; }
# shellcheck source=/dev/null
source "${eval_lib}"

actual_pk="$(resolve_trusted_admin_pubkey_b64)"
if [ "${actual_pk}" != "${expected_pk}" ]; then
    echo "ERROR: ${script_path} resolved pubkey '${actual_pk}' != expected '${expected_pk}'" >&2
    exit 1
fi
decoded_len="$(python3 -c 'import base64,sys; print(len(base64.b64decode(sys.argv[1], validate=True)))' "${actual_pk}")"
if [ "${decoded_len}" -ne 32 ]; then
    echo "ERROR: ${script_path} resolved pubkey byte length ${decoded_len} != 32" >&2
    exit 1
fi
if ! verify_pinned_official_assets_in_root "${good_root}"; then
    echo "ERROR: ${script_path} rejected valid staged pinned mihomo/geoip/geosite hashes" >&2
    exit 1
fi
if verify_pinned_official_assets_in_root "${bad_root}"; then
    echo "ERROR: ${script_path} accepted mismatched geoip digest!" >&2
    exit 1
fi
SH
done

if [ -n "${RENDER_SCRIPTS_DIR}" ]; then
    mkdir -p "${RENDER_SCRIPTS_DIR}"
    cp "${SCRIPTS_DIR}/preinstall" "${RENDER_SCRIPTS_DIR}/preinstall"
    cp "${SCRIPTS_DIR}/postinstall" "${RENDER_SCRIPTS_DIR}/postinstall"
    cp "${RENDERED_UNINSTALL}" "${RENDER_SCRIPTS_DIR}/uninstall.sh"
    chmod 0755 "${RENDER_SCRIPTS_DIR}/preinstall" "${RENDER_SCRIPTS_DIR}/postinstall" "${RENDER_SCRIPTS_DIR}/uninstall.sh"
fi

PAYLOAD_SCRIPTS_DIR="${PAYLOAD_ROOT}/Library/Application Support/ClaudeGuard/scripts"
PAYLOAD_UNINSTALL="${PAYLOAD_SCRIPTS_DIR}/uninstall.sh"
mkdir -p "${PAYLOAD_SCRIPTS_DIR}"
chmod 0700 "${PAYLOAD_SCRIPTS_DIR}"
cp "${RENDERED_UNINSTALL}" "${PAYLOAD_UNINSTALL}"
chmod 0700 "${PAYLOAD_UNINSTALL}"
if [ -L "${PAYLOAD_UNINSTALL}" ] || [ ! -f "${PAYLOAD_UNINSTALL}" ] || ! cmp -s "${RENDERED_UNINSTALL}" "${PAYLOAD_UNINSTALL}"; then
    echo "ERROR: staged payload uninstall.sh verification failed at ${PAYLOAD_UNINSTALL}" >&2
    exit 1
fi

if [ "${VALIDATE_ONLY}" -eq 1 ]; then
    echo "Validation dry-run succeeded for ${ARCH}:"
    echo "  mihomo_sha256     = ${MIHOMO_SHA256}"
    echo "  geoip_sha256      = ${GEOIP_SHA256}"
    echo "  geosite_sha256    = ${GEOSITE_SHA256}"
    echo "  scripts           = preinstall, postinstall, uninstall.sh"
    echo "  payload_uninstall = /Library/Application Support/ClaudeGuard/scripts/uninstall.sh"
    echo "  rendered plist    = lint OK"
    exit 0
fi

mkdir -p "${OUTPUT_DIR}"
PKG_PREFIX="ClaudeGuard"
if [ "${SERVICE_ONLY}" -eq 1 ]; then
    PKG_PREFIX="ClaudeGuard-service-only"
fi
PKG_SUFFIX=""
if [ "${ALLOW_DEV_SERVICE}" -eq 1 ]; then
    PKG_SUFFIX="-dev"
fi

COMPONENT_PKG="${COMPONENT_DIR}/ClaudeGuardCore-${ARCH}.pkg"
RAW_COMPONENT="${WORK_DIR}/core.pkg"
EXPANDED_COMPONENT="${WORK_DIR}/expanded-core"
DIST_XML="${WORK_DIR}/distribution.xml"
FINAL_PKG="${OUTPUT_DIR}/${PKG_PREFIX}-${VERSION}-macos-${ARCH}${PKG_SUFFIX}.pkg"
FINAL_UNINSTALL="${OUTPUT_DIR}/${PKG_PREFIX}-${VERSION}-macos-${ARCH}${PKG_SUFFIX}-uninstall.sh"
STAGED_PKG="${WORK_DIR}/product.pkg"

pkgbuild \
    --root "${PAYLOAD_ROOT}" \
    --component-plist "${COMPONENT_PLIST}" \
    --scripts "${SCRIPTS_DIR}" \
    --identifier "com.claudeguard.pkg.core" \
    --version "${VERSION}" \
    --install-location "${INSTALL_LOCATION}" \
    "${RAW_COMPONENT}"

pkgutil --expand "${RAW_COMPONENT}" "${EXPANDED_COMPONENT}"
python3 "${PKG_METADATA}" normalize-component "${EXPANDED_COMPONENT}/PackageInfo"
pkgutil --flatten "${EXPANDED_COMPONENT}" "${COMPONENT_PKG}"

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
    "${STAGED_PKG}"

python3 "${PKG_METADATA}" verify "${STAGED_PKG}" ${PACKAGE_MODE[@]+"${PACKAGE_MODE[@]}"}
cp "${RENDERED_UNINSTALL}" "${FINAL_UNINSTALL}"
chmod 0755 "${FINAL_UNINSTALL}"
mv -f "${STAGED_PKG}" "${FINAL_PKG}"

echo "Built unsigned beta macOS installer: ${FINAL_PKG}"
echo "Rendered companion uninstall script: ${FINAL_UNINSTALL}"
echo "Installed in-package uninstall script: /Library/Application Support/ClaudeGuard/scripts/uninstall.sh"
echo "Reminder: see packaging/BETA-INSTALL-GUIDE.md for first-run quarantine removal / Gatekeeper instructions."
