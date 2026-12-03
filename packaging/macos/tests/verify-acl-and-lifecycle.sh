#!/bin/bash
set -euo pipefail

# Regression tests for packaging/macos/{preinstall,postinstall,uninstall.sh}.
# Extracts the actual helper functions verbatim from the packaging scripts and exercises them
# against real macOS extended ACLs (`chmod +a`), permissions, and simulated UID/GID boundaries.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MACOS_PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_PACKAGING_DIR="$(cd "${MACOS_PKG_DIR}/.." && pwd)"

ASSETS_DIR=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --assets-dir)
            ASSETS_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 --assets-dir <private-pinned-assets-dir>"
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [ -z "${ASSETS_DIR}" ]; then
    echo "ERROR: --assets-dir <private-pinned-assets-dir> is required (refusing implicit shared /tmp binary discovery)" >&2
    exit 2
fi
if [ -L "${ASSETS_DIR}" ] || [ ! -d "${ASSETS_DIR}" ]; then
    echo "ERROR: --assets-dir must be an existing non-symlink directory: ${ASSETS_DIR}" >&2
    exit 1
fi
MY_UID="$(id -u)"
ASSETS_UID="$(/usr/bin/stat -f '%u' "${ASSETS_DIR}")"
ASSETS_MODE_OCT="$(/usr/bin/stat -f '%OLp' "${ASSETS_DIR}")"
ASSETS_MODE_DEC=$((8#${ASSETS_MODE_OCT}))
if { [ "${ASSETS_UID}" -ne "${MY_UID}" ] && [ "${ASSETS_UID}" -ne 0 ]; } || [ $((ASSETS_MODE_DEC & 0022)) -ne 0 ]; then
    echo "ERROR: untrusted or group/world-writable --assets-dir ${ASSETS_DIR} (uid=${ASSETS_UID}, mode=${ASSETS_MODE_OCT})" >&2
    exit 1
fi

HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
    arm64) MANIFEST_TARGET="darwin-arm64"; PKG_ARCH="arm64" ;;
    x86_64) MANIFEST_TARGET="darwin-amd64"; PKG_ARCH="x86_64" ;;
    *)
        echo "ERROR: unsupported macOS host arch '${HOST_ARCH}'" >&2
        exit 1
        ;;
esac
for req_asset in "mihomo" "geoip.metadb" "geosite.dat"; do
    if [ -L "${ASSETS_DIR}/${req_asset}" ] || [ ! -f "${ASSETS_DIR}/${req_asset}" ]; then
        echo "ERROR: missing non-symlink required pinned asset: ${ASSETS_DIR}/${req_asset}" >&2
        exit 1
    fi
done
python3 "${REPO_PACKAGING_DIR}/scripts/verify-assets-manifest.py" \
    --manifest "${REPO_PACKAGING_DIR}/assets-manifest.json" \
    --stage-dir "${ASSETS_DIR}" \
    --target "${MANIFEST_TARGET}" \
    --skip-archives >/dev/null
echo "Verified private pinned assets dir (${ASSETS_DIR}, target=${MANIFEST_TARGET}) via SHA-256 manifest before running tests."

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

SUPPORT_DIR="${TMP_ROOT}/ClaudeGuard"
BIN_DIR="${SUPPORT_DIR}/bin"
DATA_DIR="${SUPPORT_DIR}/data"
LOG_DIR="${TMP_ROOT}/Logs/ClaudeGuard"
APP_PATH="${TMP_ROOT}/Applications/Claude Guard.app"
ANCESTOR_DIR="${TMP_ROOT}/AppSupportAncestor"
RUN_DIR="${TMP_ROOT}/var_run"
mkdir -p "${BIN_DIR}" "${DATA_DIR}" "${LOG_DIR}" "${ANCESTOR_DIR}" "${RUN_DIR}" "$(dirname "${APP_PATH}")"
chmod 0755 "${SUPPORT_DIR}" "${BIN_DIR}" "${ANCESTOR_DIR}" "${RUN_DIR}" "$(dirname "${APP_PATH}")"
chmod 0700 "${DATA_DIR}" "${LOG_DIR}"

extract_bash_funcs() {
    local src="$1"
    shift
    local pattern
    pattern="^($(IFS='|'; echo "$*"))[(][)] [{]"
    awk -v pat="${pattern}" '
        $0 ~ pat { in_fn = 1 }
        in_fn { print }
        in_fn && /^\}$/ { in_fn = 0; print "" }
    ' "${src}" | sed 's|/usr/bin/stat|fake_stat|g; s|/bin/ls|fake_ls|g; s|/usr/sbin/pkgutil|fake_pkgutil|g'
}

PRE_LIB="${TMP_ROOT}/pre_lib.sh"
POST_LIB="${TMP_ROOT}/post_lib.sh"
UNINST_LIB="${TMP_ROOT}/uninst_lib.sh"

{
    echo "set -euo pipefail"
    echo "chown() { :; }"
    extract_bash_funcs "${MACOS_PKG_DIR}/preinstall" \
        verify_no_symlink_if_exists inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component verify_root_file_if_exists \
        verify_secret_file_if_exists verify_product_root_marker_exact \
        is_valid_macos_macho_binary is_exact_hex24_temp_name resolve_trusted_admin_pubkey_b64 \
        verify_sip_system_tool \
        verify_pkg_receipt_bound_to_root verify_static_root_service_binary \
        verify_launchdaemon_bound_to_root verify_pinned_official_assets_in_root \
        verify_signed_teamkey_for_trust_root verify_known_support_tree_entries \
        verify_known_log_dir_entries verify_unmarked_legacy_support_proof \
        verify_product_root_ownership_if_exists verify_handshake_token_file_if_exists \
        verify_dir_files_if_exists verify_app_bundle_receipt_entries_clean \
        verify_app_bundle_no_receipt_entries_clean \
        verify_app_cleanup_transaction_for_path ensure_product_root_marker_for_preinstall \
        verify_app_bundle_identity_if_exists verify_existing_app_bundle
} > "${PRE_LIB}"

{
    echo "set -euo pipefail"
    echo "chown() { :; }"
    cat <<'SHIM'
install() {
    local -a args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -o|-g) shift 2 ;;
            *) args+=("$1"); shift ;;
        esac
    done
    command install "${args[@]}"
}
SHIM
    extract_bash_funcs "${MACOS_PKG_DIR}/postinstall" \
        verify_no_symlink inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component \
        verify_product_root_marker_exact is_valid_macos_macho_binary \
        is_exact_hex24_temp_name resolve_trusted_admin_pubkey_b64 \
        verify_sip_system_tool \
        verify_pkg_receipt_bound_to_root verify_static_root_service_binary \
        verify_launchdaemon_bound_to_root verify_pinned_official_assets_in_root \
        verify_signed_teamkey_for_trust_root verify_known_support_tree_entries \
        verify_known_log_dir_entries verify_unmarked_legacy_support_proof \
        verify_product_root_ownership_if_exists verify_existing_support_children_before_ownership \
        verify_existing_install_dirs_and_ownership_before_mutate \
        ensure_trusted_dir harden_regular_file create_product_root_marker_atomic \
        verify_app_bundle_receipt_entries_clean verify_app_bundle_no_receipt_entries_clean \
        verify_app_bundle_identity_independently lockdown_app_bundle_and_settle_tx
} > "${POST_LIB}"

{
    echo "set -euo pipefail"
    echo "chown() { :; }"
    extract_bash_funcs "${MACOS_PKG_DIR}/uninstall.sh" \
        verify_no_symlink_if_exists inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component verify_root_file_if_exists \
        is_valid_macos_macho_binary is_exact_hex24_temp_name resolve_trusted_admin_pubkey_b64 \
        verify_sip_system_tool \
        resolve_pkg_receipt_rel_for_path verify_app_bundle_receipt_entries_clean \
        verify_app_bundle_no_receipt_entries_clean \
        verify_app_bundle_identity_if_exists verify_app_bundle_if_exists \
        verify_product_root_marker_exact verify_pkg_receipt_bound_to_root \
        verify_static_root_service_binary verify_launchdaemon_bound_to_root \
        verify_pinned_official_assets_in_root verify_signed_teamkey_for_trust_root \
        verify_known_support_tree_entries verify_unmarked_legacy_support_proof \
        ensure_product_root_marker_for_uninstall \
        verify_app_cleanup_transaction_for_path persist_app_cleanup_transaction_for_path \
        prune_support_volatile_artifacts remove_known_claude_guard_support_tree \
        remove_known_claude_guard_log_dir remove_verified_app_bundle \
        perform_uninstall_cleanup_transaction verify_product_root_ownership_if_exists \
        verify_handshake_token_for_uninstall_if_exists verify_protected_subtree_if_exists \
        persist_entry_progress
} > "${UNINST_LIB}"

cat > "${TMP_ROOT}/common_shims.sh" <<EOF
fake_stat() {
    local fmt="\$2"
    local path="\$3"
    local real_val
    real_val="\$(/usr/bin/stat -f "\${fmt}" "\${path}")"
    case "\${fmt}" in
        "%u")
            case "\${path}" in
                /System/*|/usr/bin/*|/usr/bin) printf '%s\n' "\${real_val}" ;;
                *)
                    if [ -n "\${FAKE_UID_OVERRIDE:-}" ]; then
                        printf '%s\n' "\${FAKE_UID_OVERRIDE}"
                    elif [ "\${real_val}" = "${MY_UID}" ]; then
                        printf '0\n'
                    else
                        printf '%s\n' "\${real_val}"
                    fi
                    ;;
            esac
            ;;
        "%g")
            case "\${path}" in
                /System/*|/usr/bin/*|/usr/bin) printf '%s\n' "\${real_val}" ;;
                *)
                    if [ -n "\${FAKE_TOKEN_GID:-}" ] && [ "\${path}" = "\${SUPPORT_DIR}/ipc-handshake.token" ]; then
                        printf '%s\n' "\${FAKE_TOKEN_GID}"
                    elif [ -n "\${FAKE_GID_OVERRIDE:-}" ]; then
                        printf '%s\n' "\${FAKE_GID_OVERRIDE}"
                    else
                        printf '0\n'
                    fi
                    ;;
            esac
            ;;
        *)
            printf '%s\n' "\${real_val}"
            ;;
    esac
}

fake_ls() {
    if [ -n "\${FAKE_LS_UUID_ACL:-}" ] && [ "\${1:-}" = "-lde" ] && [ "\${2:-}" = "\${FAKE_LS_UUID_TARGET:-}" ]; then
        printf '%s\n' "-r--------+ 1 root wheel 0 Jan  1 00:00 \${2}"
        printf ' 0: %s\n' "\${FAKE_LS_UUID_ACL}"
        return 0
    fi
    /bin/ls "\$@"
}

fake_pkgutil() {
    if [ -z "\${FAKE_PKGUTIL_PLIST:-}" ]; then
        return 1
    fi
    case "\${1:-}" in
        --pkg-info-plist)
            printf '%s\n' "\${FAKE_PKGUTIL_PLIST}"
            return 0
            ;;
        --files)
            printf '%s\n' "\${FAKE_PKGUTIL_FILES:-}"
            return 0
            ;;
        --pkg-info)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}
EOF

assert_pass() {
    local desc="$1"
    shift
    if ( "$@" ) >/dev/null 2>"${TMP_ROOT}/err.log"; then
        echo "  PASS: ${desc}"
    else
        echo "  FAIL (expected PASS): ${desc}" >&2
        cat "${TMP_ROOT}/err.log" >&2 || true
        exit 1
    fi
}

assert_fail() {
    local desc="$1"
    shift
    if ( "$@" ) >/dev/null 2>"${TMP_ROOT}/err.log"; then
        echo "  FAIL (expected FAIL): ${desc}" >&2
        exit 1
    else
        echo "  PASS (rejected): ${desc}"
    fi
}

run_pre_fn() {
    local uid_ov="$1"
    local gid_ov="$2"
    local fn="$3"
    shift 3
    FAKE_UID_OVERRIDE="${uid_ov}" FAKE_GID_OVERRIDE="${gid_ov}" \
    bash -c "
        # shellcheck disable=SC1090
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        APP_PATH='${APP_PATH}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        # shellcheck disable=SC1090
        source '${PRE_LIB}'
        if [ -n \"\${FAKE_TRUSTED_PUBKEY_B64:-}\" ]; then
            resolve_trusted_admin_pubkey_b64() { printf '%s\n' \"\${FAKE_TRUSTED_PUBKEY_B64}\"; }
        fi
        ${fn} \"\$@\"
    " -- "$@"
}

run_post_fn() {
    local gid_ov="$1"
    local fn="$2"
    shift 2
    FAKE_GID_OVERRIDE="${gid_ov}" \
    bash -c "
        # shellcheck disable=SC1090
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        APP_PATH='${APP_PATH}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        # shellcheck disable=SC1090
        source '${POST_LIB}'
        if [ -n \"\${FAKE_TRUSTED_PUBKEY_B64:-}\" ]; then
            resolve_trusted_admin_pubkey_b64() { printf '%s\n' \"\${FAKE_TRUSTED_PUBKEY_B64}\"; }
        fi
        ${fn} \"\$@\"
    " -- "$@"
}

run_uninst_fn() {
    local uid_ov="$1"
    local gid_ov="$2"
    local fn="$3"
    shift 3
    FAKE_UID_OVERRIDE="${uid_ov}" FAKE_GID_OVERRIDE="${gid_ov}" \
    bash -c "
        # shellcheck disable=SC1090
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        APP_PATH='${APP_PATH}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        # shellcheck disable=SC1090
        source '${UNINST_LIB}'
        if [ -n \"\${FAKE_TRUSTED_PUBKEY_B64:-}\" ]; then
            resolve_trusted_admin_pubkey_b64() { printf '%s\n' \"\${FAKE_TRUSTED_PUBKEY_B64}\"; }
        fi
        ${fn} \"\$@\"
    " -- "$@"
}

echo "== 1. Secret file checks & postinstall tightening (teamkey.bin / runtime.yaml / mihomo.state.json / product marker) =="
printf 'claude-guard-product-root-v1\n' > "${SUPPORT_DIR}/.claude-guard-product-root"
chmod 0644 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_fail "preinstall rejects 0644 product root marker" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"

touch "${SUPPORT_DIR}/teamkey.bin"
chmod 0644 "${SUPPORT_DIR}/teamkey.bin"
assert_fail "preinstall rejects 0644 teamkey.bin" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"

chmod +a "user:$(id -un) allow read,readattr" "${SUPPORT_DIR}/teamkey.bin"
run_post_fn "0" harden_regular_file "${SUPPORT_DIR}/teamkey.bin" 0600
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}/teamkey.bin")" = "600" ]
assert_pass "postinstall tightened 0644+ACL teamkey.bin -> 0600 accepted by preinstall" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"

touch "${DATA_DIR}/runtime.yaml"
chmod 0644 "${DATA_DIR}/runtime.yaml"
assert_fail "preinstall rejects 0644 runtime.yaml" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
chmod 0600 "${DATA_DIR}/runtime.yaml"

touch "${DATA_DIR}/mihomo.state.json"
chmod 0644 "${DATA_DIR}/mihomo.state.json"
assert_fail "preinstall rejects 0644 mihomo.state.json" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
chmod 0600 "${DATA_DIR}/mihomo.state.json"
assert_pass "preinstall accepts 0600 secret tree" run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"

echo "== 2. Handshake token matrix (root:wheel 0440, socket-group 0440, single-UID & cross-user ACL) =="
TOK="${SUPPORT_DIR}/ipc-handshake.token"
touch "${TOK}"

# Valid `--socket-group wheel` (`gid=0`, mode `0440`, ZERO extended ACLs) MUST PASS!
chmod 0440 "${TOK}"
assert_pass "preinstall accepts legitimate root:wheel 0440 (--socket-group wheel) token without ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

# Valid `--socket-group staff` (`gid=20`, mode `0440`, ZERO extended ACLs) MUST PASS!
assert_pass "preinstall accepts root:staff 0440 (--socket-group staff) token without ACL" \
    run_pre_fn "" "20" verify_handshake_token_file_if_exists "${TOK}"

# `0440` with ANY extended ACL (allow OR deny) MUST FAIL!
chmod +a "user:$(id -un) allow read,readattr" "${TOK}"
assert_fail "preinstall rejects 0440 root:wheel token combined with allow ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
assert_fail "preinstall rejects 0440 root:staff token combined with allow ACL" \
    run_pre_fn "" "20" verify_handshake_token_file_if_exists "${TOK}"
chmod -N "${TOK}"

chmod +a "everyone deny delete" "${TOK}"
assert_fail "preinstall rejects 0440 root:wheel token with deny-only ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
chmod -N "${TOK}"

chmod 0660 "${TOK}"
assert_fail "preinstall rejects 0660 group token" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

# Exact mode enumeration without ACL (Item 8):
# - Strictly permit 0400/0600 (root:wheel gid=0 only) and 0440 (socket-group, including wheel)
# - Reject unexpected permission bit combinations such as 0410 (group-exec!), 0640, 0444, 0500, 0700!
chmod 0400 "${TOK}"
assert_pass "preinstall accepts 0400 root:wheel token without ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
assert_fail "preinstall rejects 0400 non-wheel gid=20 token without ACL" \
    run_pre_fn "" "20" verify_handshake_token_file_if_exists "${TOK}"

chmod 0600 "${TOK}"
assert_pass "preinstall accepts 0600 root:wheel token without ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
assert_fail "preinstall rejects 0600 non-wheel gid=20 token without ACL" \
    run_pre_fn "" "20" verify_handshake_token_file_if_exists "${TOK}"

for bad_noacl_mode in 0410 0640 0444 0500 0700 1440; do
    chmod "${bad_noacl_mode}" "${TOK}"
    assert_fail "preinstall rejects no-ACL mode ${bad_noacl_mode} (gid=0)" \
        run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
    assert_fail "preinstall rejects no-ACL mode ${bad_noacl_mode} (gid=20)" \
        run_pre_fn "" "20" verify_handshake_token_file_if_exists "${TOK}"
done
chmod 0440 "${TOK}"

# Unreadable by owner (`0040`) -> FAIL
chmod 0040 "${TOK}"
assert_fail "preinstall rejects 0040 token unreadable by root" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

# Single-UID ACL (`0400 root:wheel` + read ACL) across current user, cross-user `nobody`, and UUID -> PASS!
chmod 0400 "${TOK}"
chmod +a "user:$(id -un) allow read,readattr" "${TOK}"
assert_pass "preinstall accepts 0400 root:wheel + current user read ACL" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

chmod -N "${TOK}"
chmod +a "user:nobody allow read,readattr" "${TOK}"
assert_pass "preinstall accepts cross-user 0400 + single-UID ACL (nobody)" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

chmod -N "${TOK}"
FAKE_LS_UUID_TARGET="${TOK}" FAKE_LS_UUID_ACL="FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5 allow read,readattr" \
    assert_pass "preinstall accepts orphaned UUID 0400 + read ACL (cross-user deleted account)" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"

# Extra / write / deny-only ACL on 0400 token -> FAIL!
chmod +a "user:nobody allow read,readattr" "${TOK}"
chmod +a "user:$(id -un) allow read,readattr" "${TOK}"
assert_fail "preinstall rejects multi-entry ACL on token" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
chmod -N "${TOK}"

chmod +a "user:$(id -un) allow write" "${TOK}"
assert_fail "preinstall rejects write ACL on token" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
chmod -N "${TOK}"

chmod +a "everyone deny delete" "${TOK}"
assert_fail "preinstall rejects deny-only ACL on 0400 token" \
    run_pre_fn "" "0" verify_handshake_token_file_if_exists "${TOK}"
chmod -N "${TOK}"

assert_fail "preinstall rejects non-root owner token" \
    run_pre_fn "501" "0" verify_handshake_token_file_if_exists "${TOK}"

echo "== 3. Deny-only ACL & non-group-writable GID parity with fs_trust.rs =="
# Deny-only ACL allowed on intermediate OS ancestor (`allow_deny_only`), REJECTED on protected leaf dirs/files (`forbid_all`)!
chmod +a "everyone deny delete" "${ANCESTOR_DIR}"
assert_pass "intermediate OS ancestor permits OS deny-only ACL (allow_deny_only)" \
    run_pre_fn "" "80" verify_root_dir_component "${ANCESTOR_DIR}" '^0$' 0 0 allow_deny_only
chmod +a "user:$(id -un) allow read" "${ANCESTOR_DIR}"
assert_fail "intermediate OS ancestor rejects allow ACL" \
    run_pre_fn "" "80" verify_root_dir_component "${ANCESTOR_DIR}" '^0$' 0 0 allow_deny_only
chmod -N "${ANCESTOR_DIR}"

chmod +a "everyone deny delete" "${DATA_DIR}"
assert_fail "preinstall rejects deny-only ACL on protected leaf dir DATA_DIR" \
    run_pre_fn "" "0" verify_root_dir_component "${DATA_DIR}" '^0$' 0 1 forbid_all
assert_fail "postinstall rejects deny-only ACL on protected leaf dir DATA_DIR" \
    run_post_fn "0" verify_root_dir_component "${DATA_DIR}" '^0$' 0 1 forbid_all
chmod -N "${DATA_DIR}"

chmod +a "everyone deny delete" "${SUPPORT_DIR}/teamkey.bin"
assert_fail "preinstall rejects deny-only ACL on teamkey.bin" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
chmod -N "${SUPPORT_DIR}/teamkey.bin"

# RUN_DIR GID checks:
# - Group-writable (0775): ONLY gid 0 or 1 permitted!
chmod 0775 "${RUN_DIR}"
assert_pass "RUN_DIR 0775 gid=0 accepted" run_pre_fn "" "0" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
assert_pass "RUN_DIR 0775 gid=1 accepted" run_pre_fn "" "1" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
assert_fail "RUN_DIR 0775 gid=80 rejected" run_pre_fn "" "80" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
# - NOT group-writable (0755): other GIDs accepted (matches fs_trust.rs)!
chmod 0755 "${RUN_DIR}"
assert_pass "RUN_DIR 0755 non-group-writable gid=80 accepted" \
    run_pre_fn "" "80" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
assert_pass "RUN_DIR 0755 non-group-writable gid=20 accepted" \
    run_pre_fn "" "20" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
chmod +a "everyone deny delete" "${RUN_DIR}"
assert_fail "RUN_DIR rejects deny-only ACL (forbid_all)" \
    run_pre_fn "" "1" verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
chmod -N "${RUN_DIR}"

# Confirm all 3 packaging scripts declare matching RUN_DIR rule.
for pkg_script in "${MACOS_PKG_DIR}/preinstall" "${MACOS_PKG_DIR}/postinstall" "${MACOS_PKG_DIR}/uninstall.sh"; do
    # shellcheck disable=SC2016
    grep -Fq 'verify_root_dir_component "${RUN_DIR}" '\''^(0|1)$'\'' 1 0 forbid_all' "${pkg_script}"
done
echo "  PASS: preinstall, postinstall, and uninstall.sh all enforce identical RUN_DIR rule"

echo "== 4. uninstall.sh cross-user ACL, root:wheel/staff 0440, deny-only subtree, and repeated uninstall =="
chmod 0400 "${TOK}"
chmod +a "user:nobody allow read,readattr" "${TOK}"
assert_pass "uninstall allows cross-user ACL on controlled token" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

chmod -N "${TOK}"
chmod 0440 "${TOK}"
assert_pass "uninstall allows root:wheel 0440 token" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
FAKE_TOKEN_GID=20 assert_pass "uninstall allows 0440 root:staff (--socket-group) token in root:wheel tree" \
    run_uninst_fn "" "" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

chmod +a "everyone deny delete" "${DATA_DIR}"
assert_fail "uninstall rejects deny-only ACL on protected subtree dir" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
chmod -N "${DATA_DIR}"

assert_fail "uninstall rejects uncontrolled token path" \
    run_uninst_fn "" "0" verify_handshake_token_for_uninstall_if_exists "${DATA_DIR}/ipc-handshake.token"
assert_fail "uninstall rejects uid!=0 token" \
    run_uninst_fn "501" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

chmod 0666 "${TOK}"
assert_fail "uninstall rejects 0666 writable token" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

rm -f "${TOK}"
ln -s "${DATA_DIR}/runtime.yaml" "${TOK}"
assert_fail "uninstall rejects symlinked token" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

rm -rf "${SUPPORT_DIR}"
assert_pass "repeated uninstall succeeds when SUPPORT_DIR already absent" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
assert_pass "repeated uninstall succeeds when token already absent" \
    run_uninst_fn "" "0" verify_handshake_token_for_uninstall_if_exists "${SUPPORT_DIR}/ipc-handshake.token"

echo "== 5. Strict product-root marker & ownership checks across preinstall, postinstall, and uninstall.sh =="
# 5a. Completely empty existing SUPPORT_DIR (absent marker) -> accepted by all three scripts.
mkdir -p "${SUPPORT_DIR}"
chmod 0700 "${SUPPORT_DIR}"
assert_pass "preinstall accepts empty SUPPORT_DIR" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts empty SUPPORT_DIR" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts empty SUPPORT_DIR" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

# 5b. Unrelated file inside unmarked SUPPORT_DIR MUST be rejected WITHOUT chmod, marker creation, or deletion!
printf 'keep-this-intact\n' > "${SUPPORT_DIR}/unrelated-root-file.txt"
chmod 0600 "${SUPPORT_DIR}/unrelated-root-file.txt"
assert_fail "preinstall rejects unmarked SUPPORT_DIR containing only unrelated file" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_fail "postinstall rejects unmarked SUPPORT_DIR containing only unrelated file BEFORE ensure_trusted_dir" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${SUPPORT_DIR}' 0755
    "
assert_fail "uninstall rejects unmarked SUPPORT_DIR containing only unrelated file" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ ! -e "${SUPPORT_DIR}/.claude-guard-product-root" ]
[ "$(cat "${SUPPORT_DIR}/unrelated-root-file.txt")" = "keep-this-intact" ]
echo "  PASS: rejected unmarked dir retained 0700 mode, unrelated file intact, and no marker written"

# 5b-mixed. REAL MIXED TREE (genuine product binary + secrets + unrelated sibling file AND unknown subdir)!
# Must NOT delete unrelated file before creating stub product files: test BOTH together!
mkdir -p "${BIN_DIR}" "${SUPPORT_DIR}/foreign-app-dir"
chmod 0755 "${BIN_DIR}" "${SUPPORT_DIR}/foreign-app-dir"
printf 'binary-stub' > "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
printf 'foreign-sub-data\n' > "${SUPPORT_DIR}/foreign-app-dir/notes.txt"
chmod 0600 "${SUPPORT_DIR}/foreign-app-dir/notes.txt"

assert_fail "preinstall rejects mixed unmarked dir (claude-guard-service + unrelated file/dir)" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_fail "postinstall rejects mixed unmarked dir BEFORE ensure_trusted_dir or marker write" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${SUPPORT_DIR}' 0755
    "
assert_fail "uninstall rejects mixed unmarked dir without deleting anything" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
assert_fail "remove_known_claude_guard_support_tree refuses to delete mixed dir with unknown sibling" \
    run_uninst_fn "" "0" remove_known_claude_guard_support_tree "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ ! -e "${SUPPORT_DIR}/.claude-guard-product-root" ]
[ "$(cat "${SUPPORT_DIR}/unrelated-root-file.txt")" = "keep-this-intact" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${SUPPORT_DIR}/unrelated-root-file.txt")" = "0600" ]
[ "$(cat "${SUPPORT_DIR}/foreign-app-dir/notes.txt")" = "foreign-sub-data" ]
[ -f "${BIN_DIR}/claude-guard-service" ]
echo "  PASS: mixed unmarked tree rejected across all 3 scripts with unrelated file & dir 100% intact"

# Compile a Mach-O canary binary embedding `release_trust_root` + `builtin_pubkey_b64` strings and
# valid-looking `--print-build-info` output that writes `${CANARY_EXECUTED_FLAG}` if EVER spawned.
# Proves install/upgrade/uninstall NEVER execute unverified candidate binaries!
CANARY_EXECUTED_FLAG="${TMP_ROOT}/canary-executed.flag"
CANARY_SVC_BIN="${TMP_ROOT}/canary-cg-service"
cat > "${TMP_ROOT}/canary_svc.c" <<EOF
#include <stdio.h>
#include <string.h>
const char *m1 = "release_trust_root";
const char *m2 = "builtin_pubkey_b64";
int main(int argc, char **argv) {
    FILE *f = fopen("${CANARY_EXECUTED_FLAG}", "w");
    if (f) {
        fputs("EXECUTED\\n", f);
        fclose(f);
    }
    if (argc > 1 && strcmp(argv[1], "--print-build-info") == 0) {
        printf("{\\"target_os\\":\\"macos\\",\\"trust_root_mode\\":\\"dev\\",\\"release_trust_root\\":false,\\"pubkey_sha256\\":\\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\",\\"builtin_pubkey_b64\\":\\"WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=\\"}\\n");
    }
    return 0;
}
EOF
cc -O2 -o "${CANARY_SVC_BIN}" "${TMP_ROOT}/canary_svc.c"
chmod 0755 "${CANARY_SVC_BIN}"

# Generate real RFC 8032 Ed25519 keypair + valid TeamKeyEnvelope signatures (trusted vs foreign key).
HEX24_A="0123456789abcdef01234567"
HEX24_B="fedcba987654321001234567"
CRYPTO_OUT="$(/usr/bin/python3 - <<'PY'
import base64, hashlib, json

q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, q - 2, q)) % q
I = pow(2, (q - 1) // 4, q)

def xrecover(y):
    xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q)
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if x % 2 != 0:
        x = q - x
    return x

By = (4 * pow(5, q - 2, q)) % q
Bx = xrecover(By)

def edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = ((y1 - x1) * (y2 - x2)) % q
    B = ((y1 + x1) * (y2 + x2)) % q
    C = (t1 * 2 * d * t2) % q
    D = (z1 * 2 * z2) % q
    E = (B - A) % q
    F = (D - C) % q
    G = (D + C) % q
    H = (B + A) % q
    return ((E * F) % q, (G * H) % q, (F * G) % q, (E * H) % q)

def scalarmult(P, e):
    R = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            R = edwards_add(R, P)
        P = edwards_add(P, P)
        e >>= 1
    return R

def encode_point(P):
    x, y, z, _ = P
    zi = pow(z, q - 2, q)
    x = (x * zi) % q
    y = (y * zi) % q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

B = (Bx, By, 1, (Bx * By) % q)

def keygen_and_sign(seed, nonce, ct):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pk = encode_point(scalarmult(B, a))
    msg = b"claude-guard.teamkey.v1\0" + (1).to_bytes(4, "big") + len(nonce).to_bytes(4, "big") + nonce + len(ct).to_bytes(4, "big") + ct
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % L
    R = encode_point(scalarmult(B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % L
    s = (r + k * a) % L
    sig = R + s.to_bytes(32, "little")
    env = json.dumps({
        "v": 1,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
        "signature": base64.b64encode(sig).decode(),
    })
    return base64.b64encode(pk).decode(), env

pk1, env1 = keygen_and_sign(b"\x11" * 32, b"N" * 12, b"C" * 32)
_, env_wrong = keygen_and_sign(b"\x22" * 32, b"N" * 12, b"C" * 32)
print(pk1)
print(env1)
print(env_wrong)
PY
)"
TRUSTED_PK_B64="$(printf '%s\n' "${CRYPTO_OUT}" | sed -n '1p')"
VALID_TEAMKEY_JSON="$(printf '%s\n' "${CRYPTO_OUT}" | sed -n '2p')"
WRONG_TEAMKEY_JSON="$(printf '%s\n' "${CRYPTO_OUT}" | sed -n '3p')"

PINNED_STAGE_DIR="${ASSETS_DIR}"

generate_cache_db() {
    local out_cache_db="$1"
    local mdir
    mdir="$(mktemp -d "${TMP_ROOT}/mihomo-cache-gen.XXXXXX")"
    cp "${PINNED_STAGE_DIR}/geoip.metadb" "${mdir}/geoip.metadb"
    cp "${PINNED_STAGE_DIR}/geosite.dat" "${mdir}/geosite.dat"
    cat > "${mdir}/config.yaml" <<'YAML'
mixed-port: 0
external-controller: 127.0.0.1:0
profile:
  store-selected: true
  store-fake-ip: true
proxies:
  - name: direct-out
    type: direct
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - direct-out
rules:
  - MATCH,PROXY
YAML
    "${PINNED_STAGE_DIR}/mihomo" -d "${mdir}" -f "${mdir}/config.yaml" >/dev/null 2>&1 &
    local mpid=$!
    local w=0
    while [ "${w}" -lt 25 ]; do
        if [ -s "${mdir}/cache.db" ]; then
            break
        fi
        sleep 0.2
        w=$((w + 1))
    done
    kill "${mpid}" >/dev/null 2>&1 || true
    wait "${mpid}" >/dev/null 2>&1 || true
    if [ -s "${mdir}/cache.db" ]; then
        cp "${mdir}/cache.db" "${out_cache_db}"
        rm -rf "${mdir}"
        return 0
    fi
    rm -rf "${mdir}"
    echo "ERROR: real mihomo binary failed to materialize cache.db" >&2
    exit 1
}

# 5b-negative: Plain `data/runtime.yaml` + real `data/cache.db` + exact 24-hex temps WITHOUT pkg
# receipt or cryptographic/pinned proof MUST be rejected with bytes & permissions untouched!
rm -rf "${BIN_DIR}" "${SUPPORT_DIR}/foreign-app-dir" "${SUPPORT_DIR}/unrelated-root-file.txt"
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}" "${SUPPORT_DIR}"
printf 'mixed-port: 7890\n' > "${DATA_DIR}/runtime.yaml"
chmod 0600 "${DATA_DIR}/runtime.yaml"
generate_cache_db "${DATA_DIR}/cache.db"
chmod 0644 "${DATA_DIR}/cache.db"
printf 'tmp-bytes' > "${DATA_DIR}/runtime.yaml.tmp.${HEX24_A}"
chmod 0600 "${DATA_DIR}/runtime.yaml.tmp.${HEX24_A}"
printf 'tmp-prot' > "${DATA_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
chmod 0600 "${DATA_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
rm -f "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
printf 'hs-tmp' > "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
chmod 0400 "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
assert_fail "preinstall rejects plain data/runtime.yaml + real cache.db + 24-hex temps without receipt or crypto proof" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_fail "postinstall rejects plain data/runtime.yaml WITHOUT taking over or chmodding SUPPORT_DIR" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${SUPPORT_DIR}' 0755
    "
assert_fail "uninstall rejects plain data/runtime.yaml without deleting" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${DATA_DIR}/runtime.yaml")" = "0600" ]
[ "$(cat "${DATA_DIR}/runtime.yaml")" = "mixed-port: 7890" ]
[ ! -e "${SUPPORT_DIR}/.claude-guard-product-root" ]
echo "  PASS: plain data/runtime.yaml (+ real mihomo cache.db / 24-hex temps) without proof rejected with zero mutations"

# Text script stub in `bin/claude-guard-service` alongside valid signed `teamkey.bin` MUST reject!
rm -rf "${DATA_DIR}"
mkdir -p "${BIN_DIR}"
chmod 0755 "${BIN_DIR}"
printf '#!/bin/sh\necho stub\n' > "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${SUPPORT_DIR}/teamkey.bin"
chmod 0600 "${SUPPORT_DIR}/teamkey.bin"
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "preinstall rejects text script stub at bin/claude-guard-service without pkg receipt" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"

# 5c. Canary candidate binary + WRONG-key teamkey.bin OR self-reported key or fake geoip MUST FAIL and NEVER execute canary!
cp "${CANARY_SVC_BIN}" "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}"
printf '%s\n' "${WRONG_TEAMKEY_JSON}" > "${SUPPORT_DIR}/teamkey.bin"
chmod 0600 "${SUPPORT_DIR}/teamkey.bin"
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "preinstall rejects canary binary + untrusted-key teamkey.bin" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "postinstall rejects canary binary + untrusted-key teamkey.bin" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "uninstall rejects canary binary + untrusted-key teamkey.bin" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]

# Fake MaxMind geoip + dummy Mach-O mihomo alongside canary MUST reject (pinned SHA-256 required!) and NEVER execute canary!
cp "${CANARY_SVC_BIN}" "${BIN_DIR}/mihomo"
chmod 0755 "${BIN_DIR}/mihomo"
printf 'fake\xab\xcd\xefMaxMind.com' > "${DATA_DIR}/geoip.metadb"
printf 'fake-geosite' > "${DATA_DIR}/geosite.dat"
chmod 0644 "${DATA_DIR}/geoip.metadb" "${DATA_DIR}/geosite.dat"
rm -f "${SUPPORT_DIR}/teamkey.bin"
assert_fail "preinstall rejects unpinned fake MaxMind geoip + canary without receipt or signed teamkey" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]
rm -f "${BIN_DIR}/mihomo" "${DATA_DIR}/geoip.metadb" "${DATA_DIR}/geosite.dat"

# Genuine signed teamkey.bin for independent TRUSTED_PK_B64 + canary native Mach-O + real cache.db + ALL 24-hex temp files -> PASSES AND NEVER EXECUTES CANARY!
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${SUPPORT_DIR}/teamkey.bin"
chmod 0600 "${SUPPORT_DIR}/teamkey.bin"
generate_cache_db "${DATA_DIR}/cache.db"
chmod 0644 "${DATA_DIR}/cache.db"
printf 'yaml-tmp' > "${DATA_DIR}/runtime.yaml.tmp.${HEX24_A}"
chmod 0600 "${DATA_DIR}/runtime.yaml.tmp.${HEX24_A}"
printf 'prot-data-tmp' > "${DATA_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
chmod 0600 "${DATA_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
printf 'mns-tmp' > "${DATA_DIR}/.managed-network-state.tmp.${HEX24_A}"
chmod 0600 "${DATA_DIR}/.managed-network-state.tmp.${HEX24_A}"
rm -f "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
printf 'hs-tmp' > "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
chmod 0400 "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
chmod +a "user:nobody allow read,readattr" "${SUPPORT_DIR}/.cg-hs-token.${HEX24_A}"
printf 'prot-root-tmp' > "${SUPPORT_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-protected.tmp.${HEX24_B}"
printf 'mrk-tmp' > "${SUPPORT_DIR}/.cg-root-marker.${HEX24_A}"
chmod 0600 "${SUPPORT_DIR}/.cg-root-marker.${HEX24_A}"

FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_pass "preinstall accepts canary Mach-O + offline Ed25519 teamkey + real cache.db + 24-hex temps (ZERO execution)" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_pass "postinstall accepts canary Mach-O + offline Ed25519 teamkey + real cache.db + 24-hex temps (ZERO execution)" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_pass "uninstall accepts canary Mach-O + offline Ed25519 teamkey + real cache.db + 24-hex temps (ZERO execution)" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]
echo "  PASS: independent offline Ed25519 teamkey verification passed with ZERO candidate binary execution"

# Non-24-hex temp names AND embedded-newline filenames MUST be rejected and preserved untouched!
NL_BAD_SUFFIX="${HEX24_A}"$'\n'"evil-tail"
NL_BAD_PREFIX="evil"$'\n'"${HEX24_A}"
for bad_tmp in \
    "${DATA_DIR}/runtime.yaml.tmp.9876" \
    "${DATA_DIR}/runtime.yaml.tmp.1111111111ABCDEF11111111" \
    "${DATA_DIR}/runtime.yaml.tmp.${HEX24_A%7}z" \
    "${DATA_DIR}/runtime.yaml.tmp.${NL_BAD_SUFFIX}" \
    "${DATA_DIR}/runtime.yaml.tmp.${NL_BAD_PREFIX}" \
    "${DATA_DIR}/.claude-guard-protected.tmp.42" \
    "${SUPPORT_DIR}/.cg-hs-token.short" \
    "${SUPPORT_DIR}/.claude-guard-protected.tmp.short" \
    "${SUPPORT_DIR}/.cg-root-marker.short"; do
    printf 'bad' > "${bad_tmp}"
    chmod 0600 "${bad_tmp}"
    FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "rejects invalid/newline temp file $(printf '%s' "$(basename "${bad_tmp}")" | tr '\n' '_')" \
        run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
    FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "postinstall rejects invalid/newline temp file" \
        run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
    FAKE_TRUSTED_PUBKEY_B64="${TRUSTED_PK_B64}" assert_fail "uninstall rejects invalid/newline temp file" \
        run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
    [ -f "${bad_tmp}" ]
    rm -f "${bad_tmp}"
done

# Real pinned assets (when staged in CI or local) verify passively WITHOUT teamkey OR receipt OR executing canary!
if [ -n "${PINNED_STAGE_DIR}" ]; then
    rm -f "${SUPPORT_DIR}/teamkey.bin"
    cp "${PINNED_STAGE_DIR}/mihomo" "${BIN_DIR}/mihomo"
    chmod 0755 "${BIN_DIR}/mihomo"
    cp "${PINNED_STAGE_DIR}/geoip.metadb" "${DATA_DIR}/geoip.metadb"
    cp "${PINNED_STAGE_DIR}/geosite.dat" "${DATA_DIR}/geosite.dat"
    chmod 0644 "${DATA_DIR}/geoip.metadb" "${DATA_DIR}/geosite.dat"
    assert_pass "pinned official assets SHA-256 + canary Mach-O passes without teamkey/receipt or executing binary" \
        run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
    [ ! -e "${CANARY_EXECUTED_FLAG}" ]
    rm -f "${BIN_DIR}/mihomo" "${DATA_DIR}/geoip.metadb" "${DATA_DIR}/geosite.dat"
fi

# Clean unmarked legacy installation WITH bound pkgutil receipt OR LaunchDaemon plist (no teamkey.bin) -> PASS, unbound -> FAIL!
rm -f "${SUPPORT_DIR}/teamkey.bin"
assert_fail "unmarked binary alone without teamkey/pinned-assets/receipt/LaunchDaemon rejects" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]
CANON_TMP_ROOT="$(cd "${TMP_ROOT}" && pwd -P)"
BOUND_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>${CANON_TMP_ROOT}</string></dict></plist>"
BOUND_FILES="ClaudeGuard/bin/claude-guard-service"
UNBOUND_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>/OtherPrefix</string></dict></plist>"
FAKE_PKGUTIL_PLIST="${UNBOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_fail "unbound pkgutil receipt pointing elsewhere rejects unmarked root" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "bound pkgutil receipt + canary payload + real cache.db + 24-hex temps passes upgrade (ZERO execution)" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "postinstall accepts bound pkgutil receipt legacy root + real cache.db (ZERO execution)" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "uninstall accepts bound pkgutil receipt legacy root + real cache.db (ZERO execution)" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]

printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${SUPPORT_DIR}/teamkey.bin"
chmod 0600 "${SUPPORT_DIR}/teamkey.bin"

# 5d. Corrupt or wrong-content marker EVEN alongside legacy artifacts MUST fail before chmod/overwrite/removal!
chmod 0700 "${SUPPORT_DIR}"
printf 'claude-guard-product-root-v1' > "${SUPPORT_DIR}/.claude-guard-product-root" # missing trailing newline!
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_fail "preinstall rejects marker missing trailing newline even with legacy artifacts" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_fail "postinstall rejects corrupt marker BEFORE ensure_trusted_dir or overwriting" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${SUPPORT_DIR}' 0755
    "
assert_fail "uninstall rejects corrupt marker before rm" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ "$(/usr/bin/stat -f '%z' "${SUPPORT_DIR}/.claude-guard-product-root")" = "28" ]
echo "  PASS: corrupt marker left dir mode 0700 and corrupt bytes untouched"

# 5e. Exact valid marker + real mihomo data/cache.db + ALL 24-hex temp files passes upgrade & uninstall, and targeted cleanup deletes everything cleanly via rmdir!
printf 'claude-guard-product-root-v1\n' > "${SUPPORT_DIR}/.claude-guard-product-root"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_pass "preinstall accepts marked root with real cache.db and all 24-hex temp files" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts marked root with real cache.db and all 24-hex temp files" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts marked root with real cache.db and all 24-hex temp files" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
assert_pass "uninstall targeted cleanup removes marked SUPPORT_DIR including real cache.db & all 24-hex temps cleanly via rmdir" \
    run_uninst_fn "" "0" remove_known_claude_guard_support_tree "${SUPPORT_DIR}"
[ ! -e "${SUPPORT_DIR}" ]
[ ! -e "${CANARY_EXECUTED_FLAG}" ]
echo "  PASS: targeted uninstall removed marked SUPPORT_DIR + real cache.db + 24-hex temps via rmdir without executing candidate binary"

echo "== 6. Targeted LOG_DIR & APP_PATH cleanup protecting unrelated files & preventing mixed-bundle deadlock =="
# 6a. LOG_DIR containing unrelated regular file MUST NOT be hijacked by postinstall/preinstall or deleted by uninstall.sh!
chmod 0750 "${LOG_DIR}"
printf 'external-service-log\n' > "${LOG_DIR}/foreign-other.log"
chmod 0644 "${LOG_DIR}/foreign-other.log"
assert_fail "preinstall rejects LOG_DIR containing unrelated foreign file" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${LOG_DIR}"
assert_fail "postinstall rejects LOG_DIR containing unrelated foreign file BEFORE ensure_trusted_dir 0700" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${SUPPORT_DIR}'
        BIN_DIR='${BIN_DIR}'
        DATA_DIR='${DATA_DIR}'
        LOG_DIR='${LOG_DIR}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${LOG_DIR}' 0700
    "
[ "$(/usr/bin/stat -f '%OLp' "${LOG_DIR}")" = "750" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${LOG_DIR}/foreign-other.log")" = "0644" ]
[ "$(cat "${LOG_DIR}/foreign-other.log")" = "external-service-log" ]

# During uninstall, if LOG_DIR has known product logs + compliant unrelated file, delete ONLY product logs!
printf 'stdout\n' > "${LOG_DIR}/service.stdout.log"
printf 'stderr\n' > "${LOG_DIR}/service.stderr.log"
chmod 0600 "${LOG_DIR}/service.stdout.log" "${LOG_DIR}/service.stderr.log"
assert_pass "uninstall removes only known product log files and preserves unrelated compliant file in LOG_DIR" \
    run_uninst_fn "" "0" remove_known_claude_guard_log_dir "${LOG_DIR}"
[ ! -e "${LOG_DIR}/service.stdout.log" ]
[ ! -e "${LOG_DIR}/service.stderr.log" ]
[ -d "${LOG_DIR}" ]
[ "$(cat "${LOG_DIR}/foreign-other.log")" = "external-service-log" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${LOG_DIR}/foreign-other.log")" = "0644" ]
rm -f "${LOG_DIR}/foreign-other.log"
printf 'stdout\n' > "${LOG_DIR}/service.stdout.log"
assert_pass "uninstall removes clean LOG_DIR via rmdir once only product logs remain" \
    run_uninst_fn "" "0" remove_known_claude_guard_log_dir "${LOG_DIR}"
[ ! -e "${LOG_DIR}" ]
echo "  PASS: LOG_DIR targeted cleanup preserved unrelated file bytes/perms and cleanly removed empty product log dir"

# 6b. APP_PATH foreign bundle vs receipt-manifest cleanup vs unreceipted mixed-bundle protection!
mkdir -p "${APP_PATH}/Contents/MacOS" "${APP_PATH}/Contents/Resources"
cat > "${APP_PATH}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.unrelated.foreignapp</string><key>CFBundleExecutable</key><string>other-bin</string></dict></plist>
PLIST
printf 'foreign-note\n' > "${APP_PATH}/Contents/Resources/user-note.txt"
chmod 0644 "${APP_PATH}/Contents/Resources/user-note.txt"
assert_fail "preinstall refuses to overwrite foreign app bundle at APP_PATH" \
    run_pre_fn "" "0" verify_existing_app_bundle "${APP_PATH}"
assert_fail "uninstall refuses to delete foreign app bundle at APP_PATH" \
    run_uninst_fn "" "0" verify_app_bundle_if_exists "${APP_PATH}"
assert_fail "remove_verified_app_bundle refuses foreign bundle" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ -f "${APP_PATH}/Contents/Resources/user-note.txt" ]

# Receipt-backed bundle containing a foreign file (nested OR at .app root) MUST reject
# BEFORE stripping Info.plist / claude-guard-ui, preventing mixed-bundle dead-end on retry!
cat > "${APP_PATH}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${CANARY_SVC_BIN}" "${APP_PATH}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${APP_PATH}/Contents/MacOS/claude-guard-ui"
APP_FILES=$'Applications\nApplications/Claude Guard.app\nApplications/Claude Guard.app/Contents\nApplications/Claude Guard.app/Contents/Info.plist\nApplications/Claude Guard.app/Contents/MacOS\nApplications/Claude Guard.app/Contents/MacOS/claude-guard-ui\nApplications/Claude Guard.app/Contents/Resources'
APP_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>${CANON_TMP_ROOT}</string></dict></plist>"
FAKE_PKGUTIL_PLIST="${APP_PLIST}" FAKE_PKGUTIL_FILES="${APP_FILES}" \
    assert_fail "uninstall rejects receipted APP_PATH mixed with nested user-note.txt BEFORE mutating Info.plist" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
rm -f "${APP_PATH}/Contents/Resources/user-note.txt"
printf 'root-foreign-note\n' > "${APP_PATH}/foreign-root.txt"
chmod 0644 "${APP_PATH}/foreign-root.txt"
for attempt_no in 1 2; do
    FAKE_PKGUTIL_PLIST="${APP_PLIST}" FAKE_PKGUTIL_FILES="${APP_FILES}" \
        assert_fail "attempt #${attempt_no}: uninstall rejects receipted APP_PATH with root foreign-root.txt BEFORE destroying identity" \
        run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
    FAKE_PKGUTIL_PLIST="${APP_PLIST}" FAKE_PKGUTIL_FILES="${APP_FILES}" \
        assert_fail "attempt #${attempt_no}: reinstall preinstall rejects receipted APP_PATH with root foreign-root.txt WITHOUT dead-end" \
        run_pre_fn "" "0" verify_existing_app_bundle "${APP_PATH}"
    [ -f "${APP_PATH}/Contents/Info.plist" ]
    [ -f "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
    [ "$(cat "${APP_PATH}/foreign-root.txt")" = "root-foreign-note" ]
done
rm -f "${APP_PATH}/foreign-root.txt"
FAKE_PKGUTIL_PLIST="${APP_PLIST}" FAKE_PKGUTIL_FILES="${APP_FILES}" \
    assert_pass "uninstall cleanly removes receipted APP_PATH once foreign root file is cleared" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ ! -e "${APP_PATH}" ]
printf 'foreign-note\n' > "${APP_PATH}-saved-note.txt"
mkdir -p "${APP_PATH}/Contents/MacOS" "${APP_PATH}/Contents/Resources"
mv "${APP_PATH}-saved-note.txt" "${APP_PATH}/Contents/Resources/user-note.txt"
chmod 0644 "${APP_PATH}/Contents/Resources/user-note.txt"

# Without a receipt: mixed bundle containing foreign file/other.icns/en.lproj MUST be rejected BEFORE
# deleting Info.plist or claude-guard-ui (zero wildcard deletion AND zero mixed-bundle dead-end!).
mkdir -p "${APP_PATH}/Contents/MacOS" "${APP_PATH}/Contents/Resources/en.lproj"
cat > "${APP_PATH}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${CANARY_SVC_BIN}" "${APP_PATH}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${APP_PATH}/Contents/MacOS/claude-guard-ui"
printf 'icon' > "${APP_PATH}/Contents/Resources/icon.icns"
printf 'foreign-icon' > "${APP_PATH}/Contents/Resources/other-foreign.icns"
printf 'foreign-lproj' > "${APP_PATH}/Contents/Resources/en.lproj/InfoPlist.strings"
chmod 0644 "${APP_PATH}/Contents/Resources/icon.icns" "${APP_PATH}/Contents/Resources/other-foreign.icns" "${APP_PATH}/Contents/Resources/en.lproj/InfoPlist.strings"
assert_fail "preinstall refuses unreceipted mixed APP_PATH containing foreign icns/lproj/note" \
    run_pre_fn "" "0" verify_existing_app_bundle "${APP_PATH}"
assert_fail "uninstall refuses unreceipted mixed APP_PATH BEFORE stripping Info.plist or UI binary" \
    run_uninst_fn "" "0" verify_app_bundle_if_exists "${APP_PATH}"
assert_fail "remove_verified_app_bundle refuses unreceipted mixed APP_PATH BEFORE mutating" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ -f "${APP_PATH}/Contents/Info.plist" ]
[ -f "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
[ -f "${APP_PATH}/Contents/Resources/icon.icns" ]
[ -f "${APP_PATH}/Contents/Resources/other-foreign.icns" ]
[ -f "${APP_PATH}/Contents/Resources/en.lproj/InfoPlist.strings" ]
[ "$(cat "${APP_PATH}/Contents/Resources/user-note.txt")" = "foreign-note" ]

# R10 #7 Case 1: Once foreign files are removed, without a verified SUPPORT_DIR/.claude-guard-product-root,
# uninstall MUST refuse BEFORE deleting the very first file (leaving Info.plist, PkgInfo, binary, and resources 100% intact).
rm -rf "${APP_PATH}/Contents/Resources/other-foreign.icns" "${APP_PATH}/Contents/Resources/en.lproj" "${APP_PATH}/Contents/Resources/user-note.txt"
[ ! -e "${SUPPORT_DIR}" ]
assert_fail "uninstall refuses pure unreceipted APP_PATH BEFORE mutating when SUPPORT_DIR is absent" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ -f "${APP_PATH}/Contents/Info.plist" ]
[ -f "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
[ -f "${APP_PATH}/Contents/Resources/icon.icns" ]

# Also reject when SUPPORT_DIR exists WITHOUT .claude-guard-product-root marker!
mkdir -p "${SUPPORT_DIR}"
chmod 0755 "${SUPPORT_DIR}"
assert_fail "uninstall refuses pure unreceipted APP_PATH BEFORE mutating when .claude-guard-product-root is absent" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ -f "${APP_PATH}/Contents/Info.plist" ]
[ -f "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
[ -f "${APP_PATH}/Contents/Resources/icon.icns" ]

# Once foreign files are removed AND verified product root marker exists, Info.plist & claude-guard-ui
# were preserved intact so repeated uninstall succeeds cleanly and clears .app-cleanup-tx!
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}"
printf 'claude-guard-product-root-v1\n' > "${SUPPORT_DIR}/.claude-guard-product-root"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_pass "repeated uninstall succeeds after foreign files removed (Info.plist preserved until clean)" \
    run_uninst_fn "" "0" verify_app_bundle_if_exists "${APP_PATH}"
assert_pass "uninstall removes pure unreceipted Tauri bundle completely via rmdir" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ ! -e "${APP_PATH}" ]
[ ! -e "${DATA_DIR}/.app-cleanup-tx" ]
rm -rf "${SUPPORT_DIR}"
[ ! -e "${CANARY_EXECUTED_FLAG}" ]

echo "== 7. Clean-Mac python3-free marker/plutil, build-pkg single-placeholder injection (positive+negative), and recoverable uninstall ordering =="
# 7a. Fresh-install marker creation & uninstall progress persistence run with ZERO python3 usage!
NO_PY_DIR="${TMP_ROOT}/NoPySupport/ClaudeGuard"
NO_PY_DATA="${NO_PY_DIR}/data"
mkdir -p "${NO_PY_DATA}" "${TMP_ROOT}/trap_bin"
chmod 0755 "${NO_PY_DIR}"
chmod 0700 "${NO_PY_DATA}"
PY_TRAP_FLAG="${TMP_ROOT}/trap-python3-executed.flag"
cat > "${TMP_ROOT}/trap_bin/python3" <<SH
#!/bin/sh
printf 'TRAPPED\n' > "${PY_TRAP_FLAG}"
exit 99
SH
chmod 0755 "${TMP_ROOT}/trap_bin/python3"
OWNERSHIP_TEST_JSON="${NO_PY_DATA}/managed-network-state.json"
printf '{"owned_system_proxies":[{"service":"Wi-Fi","in_progress":false,"restored":false}]}\n' > "${OWNERSHIP_TEST_JSON}"
chmod 0600 "${OWNERSHIP_TEST_JSON}"
assert_pass "postinstall create_product_root_marker_atomic succeeds cleanly with zero python3 calls" \
    bash -c "
        export PATH='${TMP_ROOT}/trap_bin:/bin:/usr/bin:/usr/sbin'
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${NO_PY_DIR}'
        BIN_DIR='${NO_PY_DIR}/bin'
        DATA_DIR='${NO_PY_DATA}'
        LOG_DIR='${LOG_DIR}'
        PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${TMP_ROOT}/LaunchDaemons/com.team.claude-guard.plist'
        source '${POST_LIB}'
        create_product_root_marker_atomic '${NO_PY_DIR}'
    "
[ ! -e "${PY_TRAP_FLAG}" ]
[ -f "${NO_PY_DIR}/.claude-guard-product-root" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${NO_PY_DIR}/.claude-guard-product-root")" = "0600" ]
printf 'claude-guard-product-root-v1\n' | cmp -s - "${NO_PY_DIR}/.claude-guard-product-root"
assert_pass "uninstall persist_entry_progress updates JSON via plutil with zero python3 calls" \
    bash -c "
        export PATH='${TMP_ROOT}/trap_bin:/bin:/usr/bin:/usr/sbin'
        source '${TMP_ROOT}/common_shims.sh'
        OWNERSHIP_MARKER='${OWNERSHIP_TEST_JSON}'
        source '${UNINST_LIB}'
        persist_entry_progress 'owned_system_proxies.0' 'YES' 'NO'
    "
[ ! -e "${PY_TRAP_FLAG}" ]
[ "$(/usr/bin/plutil -extract owned_system_proxies.0.in_progress raw -o - "${OWNERSHIP_TEST_JSON}")" = "true" ]

# 7a-sip: SIP-only jsc Ed25519 verification runs with ZERO python3/Homebrew fallback and rejects non-SIP tools!
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${TMP_ROOT}/tk_sip_valid.json"
printf '%s\n' "${WRONG_TEAMKEY_JSON}" > "${TMP_ROOT}/tk_sip_wrong.json"
for s_file in "${MACOS_PKG_DIR}/preinstall" "${MACOS_PKG_DIR}/postinstall" "${MACOS_PKG_DIR}/uninstall.sh"; do
    if grep -Eq '/usr/local/bin/python3|/opt/homebrew/bin/python3|/usr/bin/python3|CommandLineTools' "${s_file}"; then
        echo "FAIL: untrusted or python3 fallback path still referenced in ${s_file}" >&2
        exit 1
    fi
done
assert_fail "verify_sip_system_tool rejects non-SIP executable outside /System" \
    run_pre_fn "" "0" verify_sip_system_tool "${TMP_ROOT}/trap_bin/python3"
assert_fail "verify_sip_system_tool rejects non-SIP native executable in temp dir" \
    run_pre_fn "" "0" verify_sip_system_tool "${CANARY_SVC_BIN}"
if [ -e "/System/Volumes/Data/tmp" ]; then
    assert_fail "verify_sip_system_tool rejects non-SIP path under /System/Volumes/Data" \
        run_pre_fn "" "0" verify_sip_system_tool "/System/Volumes/Data/tmp"
fi
for lib_under_test in "${PRE_LIB}" "${POST_LIB}" "${UNINST_LIB}"; do
    assert_pass "verify_sip_system_tool accepts macOS 15 0777 /System/Volumes/Preboot/Cryptexes with SF_NOUNLINK SSV-bound OS ($(basename "${lib_under_test}"))" \
        bash -c "
            source '${TMP_ROOT}/common_shims.sh'
            _orig_fn=\$(declare -f fake_stat)
            eval \"orig_\${_orig_fn}\"
            fake_stat() {
                if [ \"\${2:-}\" = '%OLp' ] && [ \"\${3:-}\" = '/System/Volumes/Preboot/Cryptexes' ]; then
                    printf '777\n'
                    return 0
                fi
                orig_fake_stat \"\$@\"
            }
            source '${lib_under_test}'
            verify_sip_system_tool '/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc' >/dev/null
        "
done
assert_fail "verify_sip_system_tool rejects 0777 /System/Volumes/Preboot/Cryptexes if OS child lacks SF_NOUNLINK" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        _orig_fn=\$(declare -f fake_stat)
        eval \"orig_\${_orig_fn}\"
        fake_stat() {
            if [ \"\${2:-}\" = '%OLp' ] && [ \"\${3:-}\" = '/System/Volumes/Preboot/Cryptexes' ]; then
                printf '777\n'
                return 0
            fi
            if [ \"\${2:-}\" = '%Xf' ] && [ \"\${3:-}\" = '/System/Volumes/Preboot/Cryptexes/OS' ]; then
                printf '0\n'
                return 0
            fi
            orig_fake_stat \"\$@\"
        }
        source '${PRE_LIB}'
        verify_sip_system_tool '/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc' >/dev/null
    "
assert_fail "verify_sip_system_tool rejects 0777 /System/Volumes/Preboot parent directory" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        _orig_fn=\$(declare -f fake_stat)
        eval \"orig_\${_orig_fn}\"
        fake_stat() {
            if [ \"\${2:-}\" = '%OLp' ] && [ \"\${3:-}\" = '/System/Volumes/Preboot' ]; then
                printf '777\n'
                return 0
            fi
            orig_fake_stat \"\$@\"
        }
        source '${PRE_LIB}'
        verify_sip_system_tool '/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc' >/dev/null
    "
assert_pass "preinstall verifies signed teamkey via SIP-protected jsc with zero python3 calls" \
    bash -c "export PATH='${TMP_ROOT}/trap_bin:/bin:/usr/bin:/usr/sbin'; source '${TMP_ROOT}/common_shims.sh'; source '${PRE_LIB}'; verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_sip_valid.json' '${TRUSTED_PK_B64}' && ! verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_sip_wrong.json' '${TRUSTED_PK_B64}'"
[ ! -e "${PY_TRAP_FLAG}" ]

# 7a-unrendered: Running unrendered packaging scripts (especially uninstall.sh!) NEVER falls back to dev placeholder!
assert_fail "unrendered source uninstall.sh fails immediately instead of falling back to dev placeholder key" \
    bash "${MACOS_PKG_DIR}/uninstall.sh"
assert_fail "unrendered preinstall resolve_trusted_admin_pubkey_b64 fails closed" \
    run_pre_fn "" "0" resolve_trusted_admin_pubkey_b64
assert_fail "unrendered postinstall resolve_trusted_admin_pubkey_b64 fails closed" \
    run_post_fn "0" resolve_trusted_admin_pubkey_b64
assert_fail "unrendered uninstall.sh resolve_trusted_admin_pubkey_b64 fails closed" \
    run_uninst_fn "" "0" resolve_trusted_admin_pubkey_b64
echo "  PASS: SIP-only Ed25519 verification passed with zero python3/Homebrew fallback and unrendered templates refused placeholder keys"
rm -rf "${TMP_ROOT}/NoPySupport" "${TMP_ROOT}/trap_bin"

# 7b. build-pkg.sh single-placeholder injection + positive/negative verification across ALL 3 rendered scripts!
MOCK_REL_BIN="${TMP_ROOT}/mock-release-cg-service"
TRUSTED_PK_SHA256="$(python3 -c 'import base64,hashlib,sys; print(hashlib.sha256(base64.b64decode(sys.argv[1])).hexdigest())' "${TRUSTED_PK_B64}")"
cat > "${TMP_ROOT}/mock_rel_svc.c" <<EOF
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--print-build-info") == 0) {
        printf("{\\"target_os\\":\\"macos\\",\\"target_arch\\":\\"${HOST_ARCH/arm64/aarch64}\\",\\"trust_root_mode\\":\\"release\\",\\"release_trust_root\\":true,\\"is_placeholder_pubkey\\":false,\\"pubkey_sha256\\":\\"${TRUSTED_PK_SHA256}\\",\\"builtin_pubkey_b64\\":\\"${TRUSTED_PK_B64}\\"}\\n");
        return 0;
    }
    return 0;
}
EOF
cc -O2 -o "${MOCK_REL_BIN}" "${TMP_ROOT}/mock_rel_svc.c"
chmod 0755 "${MOCK_REL_BIN}"
RENDERED_SCRIPTS_OUT="${TMP_ROOT}/rendered_scripts"
assert_pass "build-pkg.sh --validate-only renders & verifies non-default pubkey and Geo hashes across all 3 scripts" \
    bash "${MACOS_PKG_DIR}/build-pkg.sh" \
        --arch "${PKG_ARCH}" \
        --stage-dir "${PINNED_STAGE_DIR}" \
        --service-bin "${MOCK_REL_BIN}" \
        --service-only \
        --expected-pubkey-sha256 "${TRUSTED_PK_SHA256}" \
        --skip-archives \
        --render-scripts-dir "${RENDERED_SCRIPTS_OUT}" \
        --validate-only

# Verify the ACTUAL rendered scripts (NO FAKE_TRUSTED_PUBKEY_B64 override!) accept non-default VALID_TEAMKEY_JSON
# and REJECT wrong-key JSON (proving double-substitution fallback to dev placeholder never occurs!).
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${TMP_ROOT}/tk_valid.json"
printf '%s\n' "${WRONG_TEAMKEY_JSON}" > "${TMP_ROOT}/tk_wrong.json"
for rendered_s in "${RENDERED_SCRIPTS_OUT}/preinstall" "${RENDERED_SCRIPTS_OUT}/postinstall" "${RENDERED_SCRIPTS_OUT}/uninstall.sh"; do
    R_LIB="${TMP_ROOT}/r_lib_$(basename "${rendered_s}").sh"
    {
        echo "set -euo pipefail"
        extract_bash_funcs "${rendered_s}" \
            verify_no_symlink verify_no_symlink_if_exists verify_sip_system_tool resolve_trusted_admin_pubkey_b64 verify_signed_teamkey_for_trust_root
    } > "${R_LIB}"
    if ! bash -c "source '${TMP_ROOT}/common_shims.sh'; source '${R_LIB}'; [ \"\$(resolve_trusted_admin_pubkey_b64)\" = '${TRUSTED_PK_B64}' ] && verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_valid.json' && ! verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_wrong.json'"; then
        echo "FAIL: rendered $(basename "${rendered_s}") fell back to wrong pubkey or failed verifying injected non-default pubkey" >&2
        exit 1
    fi
done
echo "  PASS: rendered preinstall, postinstall, and uninstall.sh use exact injected non-default pubkey (never placeholder)"

# 7b-R11 P3: decodeBase64Strict MUST NOT trim. Like Rust's strict envelope decoding, any Base64 field (nonce /
# ciphertext / signature, and the trusted pubkey argument) with leading or trailing whitespace (space, LF, TAB, CRLF)
# MUST be rejected by all 3 rendered scripts, while the untouched valid envelope keeps verifying.
WS_VARIANT_DIR="${TMP_ROOT}/b64_ws_variants"
mkdir -p "${WS_VARIANT_DIR}"
ws_generated="$(VALID_TEAMKEY_JSON="${VALID_TEAMKEY_JSON}" /usr/bin/python3 - "${WS_VARIANT_DIR}" <<'PY'
import json, os, sys
out_dir = sys.argv[1]
env = json.loads(os.environ["VALID_TEAMKEY_JSON"])
count = 0
for field in ("nonce", "ciphertext", "signature"):
    for ws_name, ws in (("sp", " "), ("lf", "\n"), ("tab", "\t"), ("crlf", "\r\n")):
        for pos in ("lead", "trail"):
            variant = dict(env)
            variant[field] = (ws + env[field]) if pos == "lead" else (env[field] + ws)
            with open(os.path.join(out_dir, "tk_%s_%s_%s.json" % (field, pos, ws_name)), "w") as fh:
                fh.write(json.dumps(variant) + "\n")
            count += 1
print(count)
PY
)"
[ "${ws_generated}" = "24" ]
ws_rejected=0
for rendered_s in "${RENDERED_SCRIPTS_OUT}/preinstall" "${RENDERED_SCRIPTS_OUT}/postinstall" "${RENDERED_SCRIPTS_OUT}/uninstall.sh"; do
    R_LIB="${TMP_ROOT}/r_lib_$(basename "${rendered_s}").sh"
    for ws_tk in "${WS_VARIANT_DIR}"/tk_*.json; do
        if bash -c "source '${TMP_ROOT}/common_shims.sh'; source '${R_LIB}'; verify_signed_teamkey_for_trust_root '${ws_tk}'"; then
            echo "FAIL (R11 P3): rendered $(basename "${rendered_s}") accepted whitespace-padded Base64 envelope field: $(basename "${ws_tk}")" >&2
            exit 1
        fi
        ws_rejected=$((ws_rejected + 1))
    done
    for ws_pk in " ${TRUSTED_PK_B64}" "${TRUSTED_PK_B64} " "${TRUSTED_PK_B64}"$'\n' $'\t'"${TRUSTED_PK_B64}" "${TRUSTED_PK_B64}"$'\r\n'; do
        if bash -c "source '${TMP_ROOT}/common_shims.sh'; source '${R_LIB}'; verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_valid.json' \"\$1\"" _ "${ws_pk}"; then
            echo "FAIL (R11 P3): rendered $(basename "${rendered_s}") accepted whitespace-padded trusted pubkey Base64" >&2
            exit 1
        fi
        ws_rejected=$((ws_rejected + 1))
    done
    if ! bash -c "source '${TMP_ROOT}/common_shims.sh'; source '${R_LIB}'; verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_valid.json' '${TRUSTED_PK_B64}'"; then
        echo "FAIL (R11 P3): rendered $(basename "${rendered_s}") rejected the untouched valid envelope (positive control)" >&2
        exit 1
    fi
done
[ "${ws_rejected}" -eq 87 ]
echo "  PASS (R11 P3): decodeBase64Strict rejected all ${ws_rejected} leading/trailing-whitespace Base64 inputs across preinstall/postinstall/uninstall.sh; untouched envelope still verifies"

# Negative template tests: missing placeholder or duplicate placeholder MUST fail immediately!
BAD_TMPL_DIR="${TMP_ROOT}/bad_templates"
mkdir -p "${BAD_TMPL_DIR}"
cp "${MACOS_PKG_DIR}/preinstall" "${MACOS_PKG_DIR}/postinstall" "${MACOS_PKG_DIR}/uninstall.sh" "${BAD_TMPL_DIR}/"
python3 -c 'from pathlib import Path; p = Path("'"${BAD_TMPL_DIR}/uninstall.sh"'"); p.write_text(p.read_text().replace("__CLAUDE_GUARD_ADMIN_PUBKEY_B64__", "MISSING"))'
assert_fail "build-pkg.sh fails when uninstall.sh is missing __CLAUDE_GUARD_ADMIN_PUBKEY_B64__ placeholder" \
    bash "${MACOS_PKG_DIR}/build-pkg.sh" --arch "${PKG_ARCH}" --stage-dir "${PINNED_STAGE_DIR}" --service-bin "${MOCK_REL_BIN}" --service-only --skip-archives --template-scripts-dir "${BAD_TMPL_DIR}" --validate-only

cp "${MACOS_PKG_DIR}/uninstall.sh" "${BAD_TMPL_DIR}/uninstall.sh"
python3 -c 'from pathlib import Path; p = Path("'"${BAD_TMPL_DIR}/preinstall"'"); t = p.read_text(); p.write_text(t + "\n# duplicate: __CLAUDE_GUARD_ADMIN_PUBKEY_B64__\n")'
assert_fail "build-pkg.sh fails when preinstall contains duplicate __CLAUDE_GUARD_ADMIN_PUBKEY_B64__ placeholder" \
    bash "${MACOS_PKG_DIR}/build-pkg.sh" --arch "${PKG_ARCH}" --stage-dir "${PINNED_STAGE_DIR}" --service-bin "${MOCK_REL_BIN}" --service-only --skip-archives --template-scripts-dir "${BAD_TMPL_DIR}" --validate-only

cp "${MACOS_PKG_DIR}/preinstall" "${BAD_TMPL_DIR}/preinstall"
python3 -c 'from pathlib import Path; p = Path("'"${BAD_TMPL_DIR}/postinstall"'"); p.write_text(p.read_text() + "\n# __PINNED_RESIDUAL__\n")'
assert_fail "build-pkg.sh fails when residual __PINNED_ marker remains in postinstall" \
    bash "${MACOS_PKG_DIR}/build-pkg.sh" --arch "${PKG_ARCH}" --stage-dir "${PINNED_STAGE_DIR}" --service-bin "${MOCK_REL_BIN}" --service-only --skip-archives --template-scripts-dir "${BAD_TMPL_DIR}" --validate-only

# 7c. macOS uninstall preserves .claude-guard-product-root, teamkey.bin, service binary, & LaunchDaemon plist
# across peripheral/APP_PATH failure so retry after fixing the failure completes cleanly!
REC_ROOT="${TMP_ROOT}/RecovSupport/ClaudeGuard"
REC_LOG="${TMP_ROOT}/RecovLogs/ClaudeGuard"
REC_APP="${TMP_ROOT}/RecovApps/Claude Guard.app"
REC_PLIST_DIR="${TMP_ROOT}/RecovLaunchDaemons"
REC_RUN_DIR="${TMP_ROOT}/RecovRun"
mkdir -p "${REC_ROOT}/bin" "${REC_ROOT}/data" "${REC_LOG}" "${REC_APP}/Contents/MacOS" "${REC_APP}/Contents/Resources" "${REC_PLIST_DIR}" "${REC_RUN_DIR}"
chmod 0755 "${REC_ROOT}" "${REC_ROOT}/bin"
chmod 0700 "${REC_ROOT}/data" "${REC_LOG}"
printf 'claude-guard-product-root-v1\n' > "${REC_ROOT}/.claude-guard-product-root"
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${REC_ROOT}/teamkey.bin"
printf 'tok' > "${REC_ROOT}/ipc-handshake.token"
printf 'hs' > "${REC_ROOT}/.cg-hs-token.${HEX24_A}"
cp "${CANARY_SVC_BIN}" "${REC_ROOT}/bin/claude-guard-service"
cp "${PINNED_STAGE_DIR}/mihomo" "${REC_ROOT}/bin/mihomo"
cp "${PINNED_STAGE_DIR}/geoip.metadb" "${REC_ROOT}/data/geoip.metadb"
cp "${PINNED_STAGE_DIR}/geosite.dat" "${REC_ROOT}/data/geosite.dat"
printf 'mixed-port: 0\n' > "${REC_ROOT}/data/runtime.yaml"
generate_cache_db "${REC_ROOT}/data/cache.db"
printf 'out\n' > "${REC_LOG}/service.stdout.log"
printf 'plist' > "${REC_PLIST_DIR}/com.claudeguard.service.plist"
chmod 0755 "${REC_ROOT}/bin/claude-guard-service" "${REC_ROOT}/bin/mihomo"
chmod 0644 "${REC_ROOT}/data/geoip.metadb" "${REC_ROOT}/data/geosite.dat" "${REC_PLIST_DIR}/com.claudeguard.service.plist"
chmod 0600 "${REC_ROOT}/.claude-guard-product-root" "${REC_ROOT}/teamkey.bin" "${REC_ROOT}/data/runtime.yaml" "${REC_ROOT}/data/cache.db"
chmod 0400 "${REC_ROOT}/ipc-handshake.token" "${REC_ROOT}/.cg-hs-token.${HEX24_A}"
cat > "${REC_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${CANARY_SVC_BIN}" "${REC_APP}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${REC_APP}/Contents/MacOS/claude-guard-ui"
printf 'blocker\n' > "${REC_APP}/blocker.txt"

assert_fail "uninstall transaction fails when APP_PATH is mixed (preserves ownership proof)" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${REC_ROOT}'; BIN_DIR='${REC_ROOT}/bin'; DATA_DIR='${REC_ROOT}/data'
        LOG_DIR='${REC_LOG}'; APP_PATH='${REC_APP}'
        PLIST_PATH='${REC_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${REC_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${REC_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${REC_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${REC_ROOT}' '${REC_LOG}' '${REC_APP}'
    "
# Volatile files & logs pruned, WHILE ownership marker, teamkey, binaries, pinned assets, & LaunchDaemon plist remain!
[ ! -e "${REC_ROOT}/data/runtime.yaml" ]
[ ! -e "${REC_ROOT}/data/cache.db" ]
[ ! -e "${REC_ROOT}/.cg-hs-token.${HEX24_A}" ]
[ -f "${REC_ROOT}/.claude-guard-product-root" ]
[ -f "${REC_ROOT}/teamkey.bin" ]
[ -f "${REC_ROOT}/bin/claude-guard-service" ]
[ -f "${REC_PLIST_DIR}/com.claudeguard.service.plist" ]
# Ownership check STILL passes on partial state before retry!
assert_pass "uninstall ownership check still passes after mid-cleanup failure" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${REC_ROOT}'; BIN_DIR='${REC_ROOT}/bin'; DATA_DIR='${REC_ROOT}/data'; source '${UNINST_LIB}'; verify_protected_subtree_if_exists '${REC_ROOT}'"
# Clear blocker and retry transaction -> everything removed cleanly!
rm -f "${REC_APP}/blocker.txt"
assert_pass "retry uninstall transaction completes full removal cleanly after blocker cleared" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${REC_ROOT}'; BIN_DIR='${REC_ROOT}/bin'; DATA_DIR='${REC_ROOT}/data'
        LOG_DIR='${REC_LOG}'; APP_PATH='${REC_APP}'
        PLIST_PATH='${REC_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${REC_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${REC_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${REC_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${REC_ROOT}' '${REC_LOG}' '${REC_APP}'
    "
[ ! -e "${REC_ROOT}" ]
[ ! -e "${REC_APP}" ]
[ ! -e "${REC_PLIST_DIR}/com.claudeguard.service.plist" ]
[ ! -e "${CANARY_EXECUTED_FLAG}" ]

# 7d. R8 Item 6: Unmarked LaunchDaemon-plist-only legacy tree (no marker, no teamkey.bin, no pinned assets,
#     no pkgutil receipt) MUST solidify `.claude-guard-product-root` BEFORE deleting plist/children, and
#     keep `.claude-guard-product-root` until ALL subdirs/children are removed cleanly (late rmdir failure recovery!).
P6_ROOT="${TMP_ROOT}/P6PlistOnly/ClaudeGuard"
P6_LOG="${TMP_ROOT}/P6Logs/ClaudeGuard"
P6_APP="${TMP_ROOT}/P6Apps/Claude Guard.app"
P6_PLIST_DIR="${TMP_ROOT}/P6LaunchDaemons"
P6_RUN_DIR="${TMP_ROOT}/P6Run"
mkdir -p "${P6_ROOT}/bin" "${P6_ROOT}/data" "${P6_ROOT}/scripts" "${P6_LOG}" "${P6_PLIST_DIR}" "${P6_RUN_DIR}" "$(dirname "${P6_APP}")"
chmod 0755 "${P6_ROOT}" "${P6_ROOT}/bin"
chmod 0700 "${P6_ROOT}/data" "${P6_ROOT}/scripts" "${P6_LOG}"
cp "${CANARY_SVC_BIN}" "${P6_ROOT}/bin/claude-guard-service"
cp "${PINNED_STAGE_DIR}/geoip.metadb" "${P6_ROOT}/data/geoip.metadb"
printf 'mixed-port: 0\n' > "${P6_ROOT}/data/runtime.yaml"
cp "${RENDERED_SCRIPTS_OUT}/uninstall.sh" "${P6_ROOT}/scripts/uninstall.sh"
chmod 0755 "${P6_ROOT}/bin/claude-guard-service"
chmod 0644 "${P6_ROOT}/data/geoip.metadb"
chmod 0600 "${P6_ROOT}/data/runtime.yaml"
chmod 0700 "${P6_ROOT}/scripts/uninstall.sh"
cat > "${P6_PLIST_DIR}/com.claudeguard.service.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.claudeguard.service</string><key>ProgramArguments</key><array><string>${P6_ROOT}/bin/claude-guard-service</string></array></dict></plist>
PLIST
chmod 0644 "${P6_PLIST_DIR}/com.claudeguard.service.plist"
[ ! -e "${P6_ROOT}/.claude-guard-product-root" ]

assert_fail "unmarked LaunchDaemon-plist-only uninstall fails late in final subdir rmdir after plist deleted (preserves solidified product marker!)" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${P6_ROOT}'; BIN_DIR='${P6_ROOT}/bin'; DATA_DIR='${P6_ROOT}/data'
        LOG_DIR='${P6_LOG}'; APP_PATH='${P6_APP}'
        PLIST_PATH='${P6_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${P6_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${P6_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${P6_RUN_DIR}/claude-guard.sock.lock'
        rmdir() {
            if [ \"\$1\" = \"${P6_ROOT}/bin\" ]; then
                echo 'Simulated late rmdir lock on bin' >&2
                return 1
            fi
            command rmdir \"\$@\"
        }
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${P6_ROOT}' '${P6_LOG}' '${P6_APP}'
    "
[ ! -e "${P6_PLIST_DIR}/com.claudeguard.service.plist" ]
[ ! -e "${P6_ROOT}/bin/claude-guard-service" ]
[ ! -e "${P6_ROOT}/data/geoip.metadb" ]
[ ! -e "${P6_ROOT}/scripts/uninstall.sh" ]
[ -d "${P6_ROOT}/bin" ]
[ -f "${P6_ROOT}/.claude-guard-product-root" ]
printf 'claude-guard-product-root-v1\n' | cmp -s - "${P6_ROOT}/.claude-guard-product-root"
assert_pass "uninstall ownership check STILL passes after plist deleted + late rmdir failure via solidified marker" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${P6_ROOT}'; BIN_DIR='${P6_ROOT}/bin'; DATA_DIR='${P6_ROOT}/data'; PLIST_PATH='${P6_PLIST_DIR}/com.claudeguard.service.plist'; LEGACY_PLIST_PATH='${P6_PLIST_DIR}/com.team.claude-guard.plist'; source '${UNINST_LIB}'; verify_protected_subtree_if_exists '${P6_ROOT}'"
assert_pass "preinstall ownership check STILL passes after late rmdir failure via solidified marker" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${P6_ROOT}'; BIN_DIR='${P6_ROOT}/bin'; DATA_DIR='${P6_ROOT}/data'; PLIST_PATH='${P6_PLIST_DIR}/com.claudeguard.service.plist'; LEGACY_PLIST_PATH='${P6_PLIST_DIR}/com.team.claude-guard.plist'; source '${PRE_LIB}'; verify_dir_files_if_exists '${P6_ROOT}'"
assert_pass "retry uninstall transaction after late rmdir fault clears finishes full removal cleanly" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${P6_ROOT}'; BIN_DIR='${P6_ROOT}/bin'; DATA_DIR='${P6_ROOT}/data'
        LOG_DIR='${P6_LOG}'; APP_PATH='${P6_APP}'
        PLIST_PATH='${P6_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${P6_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${P6_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${P6_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${P6_ROOT}' '${P6_LOG}' '${P6_APP}'
    "
[ ! -e "${P6_ROOT}" ]
[ ! -e "${CANARY_EXECUTED_FLAG}" ]
echo "  PASS: Unmarked LaunchDaemon-plist-only root solidified durable marker & survived late final-phase failure"

# 7e. R9 P1 #1: Lock system PATH & prefer absolute /usr/bin tools (immune to poisoned PATH entries).
POISON_BIN="${TMP_ROOT}/poison_bin"
POISON_HIT_FLAG="${TMP_ROOT}/poison_path_hit.flag"
mkdir -p "${POISON_BIN}"
for poison_tool in id dirname basename jsc; do
    cat > "${POISON_BIN}/${poison_tool}" <<EOF
#!/bin/sh
printf '%s\n' "${poison_tool}" >> "${POISON_HIT_FLAG}"
exit 99
EOF
    chmod 0755 "${POISON_BIN}/${poison_tool}"
done

# R10 #4: Hard-refuse UID == 0 BEFORE launching whole-script PATH poisoning test so root can NEVER touch real /Library!
if [ "$(/usr/bin/id -u)" -eq 0 ]; then
    echo "ERROR: refusing to run whole-script PATH poisoning test as UID 0 (would touch real /Library paths)" >&2
    exit 1
fi

check_poison_entrypoint_denial() {
    local script_path="$1"
    local expected_err="$2"
    local out_msg out_rc
    set +e
    out_msg="$(env -i PATH="${POISON_BIN}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" bash "${script_path}" 2>&1)"
    out_rc=$?
    set -e
    if [ "${out_rc}" -ne 1 ] || [ -e "${POISON_HIT_FLAG}" ]; then
        echo "FAIL: ${script_path} invoked poisoned PATH binary or returned unexpected exit code (rc=${out_rc}): ${out_msg}" >&2
        exit 1
    fi
    case "${out_msg}" in
        *"${expected_err}"*) ;;
        *)
            echo "FAIL: ${script_path} did not emit expected permission-denial error '${expected_err}' (got: ${out_msg})" >&2
            exit 1
            ;;
    esac
}

check_poison_entrypoint_denial "${RENDERED_SCRIPTS_OUT}/preinstall" "ERROR: preinstall must run as root"
check_poison_entrypoint_denial "${RENDERED_SCRIPTS_OUT}/postinstall" "ERROR: postinstall must run as root"
check_poison_entrypoint_denial "${RENDERED_SCRIPTS_OUT}/uninstall.sh" "ERROR: uninstall.sh must be run with root privileges"
# Extracted helpers inside PRE_LIB / POST_LIB / UNINST_LIB must ALSO ignore poisoned PATH for dirname/basename/jsc!
JSC_SYS_BIN="/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
assert_pass "extracted preinstall verify_sip_system_tool & verify_signed_teamkey_for_trust_root ignore poisoned dirname/basename/jsc on PATH" \
    bash -c "
        export PATH='${POISON_BIN}:${PATH}'
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${TMP_ROOT}/PathTestRoot'; BIN_DIR='${TMP_ROOT}/PathTestRoot/bin'; DATA_DIR='${TMP_ROOT}/PathTestRoot/data'
        source '${PRE_LIB}'
        verify_sip_system_tool '${JSC_SYS_BIN}' >/dev/null
        verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_valid.json' '${TRUSTED_PK_B64}'
    "
assert_pass "postinstall verify_sip_system_tool ignores poisoned dirname/basename/jsc on PATH" \
    bash -c "
        export PATH='${POISON_BIN}:${PATH}'
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${TMP_ROOT}/PathTestRoot'; BIN_DIR='${TMP_ROOT}/PathTestRoot/bin'; DATA_DIR='${TMP_ROOT}/PathTestRoot/data'
        source '${POST_LIB}'
        verify_sip_system_tool '${JSC_SYS_BIN}' >/dev/null
    "
assert_pass "uninstall verify_sip_system_tool & verify_signed_teamkey_for_trust_root ignore poisoned dirname/basename/jsc on PATH" \
    bash -c "
        export PATH='${POISON_BIN}:${PATH}'
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${TMP_ROOT}/PathTestRoot'; BIN_DIR='${TMP_ROOT}/PathTestRoot/bin'; DATA_DIR='${TMP_ROOT}/PathTestRoot/data'
        source '${UNINST_LIB}'
        verify_sip_system_tool '${JSC_SYS_BIN}' >/dev/null
        verify_signed_teamkey_for_trust_root '${TMP_ROOT}/tk_valid.json' '${TRUSTED_PK_B64}'
    "
[ ! -e "${POISON_HIT_FLAG}" ]
echo "  PASS (R9 #1): macOS root entrypoints and helpers locked PATH and ignored poisoned id/dirname/basename/jsc"

# 7f. R9 P2 #4a: Unreceipted .app cleanup interrupted right after deleting Contents/Info.plist
# must persist data/.app-cleanup-tx so retry uninstall AND pkg upgrade preinstall/postinstall recover cleanly,
# while missing/tampered tx or mixed foreign files inside .app continue rejecting.
A4_ROOT="${TMP_ROOT}/A4Support/ClaudeGuard"
A4_LOG="${TMP_ROOT}/A4Logs/ClaudeGuard"
A4_APP="${TMP_ROOT}/A4Apps/Claude Guard.app"
A4_PLIST_DIR="${TMP_ROOT}/A4LaunchDaemons"
A4_RUN_DIR="${TMP_ROOT}/A4Run"
mkdir -p "${A4_ROOT}/bin" "${A4_ROOT}/data" "${A4_ROOT}/scripts" "${A4_LOG}" \
    "${A4_APP}/Contents/MacOS" "${A4_APP}/Contents/Resources" "${A4_PLIST_DIR}" "${A4_RUN_DIR}"
chmod 0755 "${A4_ROOT}" "${A4_ROOT}/bin"
chmod 0700 "${A4_ROOT}/data" "${A4_ROOT}/scripts" "${A4_LOG}"
printf 'claude-guard-product-root-v1\n' > "${A4_ROOT}/.claude-guard-product-root"
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${A4_ROOT}/teamkey.bin"
cp "${CANARY_SVC_BIN}" "${A4_ROOT}/bin/claude-guard-service"
cp "${RENDERED_SCRIPTS_OUT}/uninstall.sh" "${A4_ROOT}/scripts/uninstall.sh"
chmod 0755 "${A4_ROOT}/bin/claude-guard-service"
chmod 0700 "${A4_ROOT}/scripts/uninstall.sh"
chmod 0600 "${A4_ROOT}/.claude-guard-product-root" "${A4_ROOT}/teamkey.bin"

cat > "${A4_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
printf 'APPL????' > "${A4_APP}/Contents/PkgInfo"
cp "${CANARY_SVC_BIN}" "${A4_APP}/Contents/MacOS/claude-guard-ui"
printf 'icon' > "${A4_APP}/Contents/Resources/icon.icns"
chmod 0755 "${A4_APP}/Contents/MacOS/claude-guard-ui"
chmod 0644 "${A4_APP}/Contents/Info.plist" "${A4_APP}/Contents/PkgInfo" "${A4_APP}/Contents/Resources/icon.icns"

# Simulate interruption immediately AFTER Contents/Info.plist deletion (fault-inject rm on Contents/PkgInfo)!
assert_fail "unreceipted .app uninstall interrupted right after Info.plist leaves data/.app-cleanup-tx" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${A4_ROOT}'; BIN_DIR='${A4_ROOT}/bin'; DATA_DIR='${A4_ROOT}/data'
        LOG_DIR='${A4_LOG}'; APP_PATH='${A4_APP}'
        PLIST_PATH='${A4_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${A4_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${A4_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${A4_RUN_DIR}/claude-guard.sock.lock'
        rm() {
            case \"\$*\" in
                *Contents/PkgInfo)
                    echo 'Simulated crash after Info.plist removal' >&2
                    return 1
                    ;;
            esac
            command rm \"\$@\"
        }
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${A4_ROOT}' '${A4_LOG}' '${A4_APP}'
    "
[ ! -e "${A4_APP}/Contents/Info.plist" ]
[ -f "${A4_APP}/Contents/MacOS/claude-guard-ui" ]
[ -f "${A4_ROOT}/data/.app-cleanup-tx" ]

# Negative checks on interrupted .app:
# 1) Missing tx fails both uninstall and preinstall
mv "${A4_ROOT}/data/.app-cleanup-tx" "${TMP_ROOT}/a4_saved_tx"
assert_fail "uninstall rejects unreceipted headless .app when .app-cleanup-tx is missing" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${UNINST_LIB}'; verify_app_bundle_identity_if_exists '${A4_APP}'"
assert_fail "preinstall rejects unreceipted headless .app when .app-cleanup-tx is missing" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${PRE_LIB}'; verify_existing_app_bundle '${A4_APP}'"
mv "${TMP_ROOT}/a4_saved_tx" "${A4_ROOT}/data/.app-cleanup-tx"

# 2) Foreign file inside .app fails even WITH valid .app-cleanup-tx
printf 'foreign' > "${A4_APP}/Contents/rogue.txt"
assert_fail "uninstall rejects headless .app containing foreign file even with .app-cleanup-tx" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${UNINST_LIB}'; verify_app_bundle_identity_if_exists '${A4_APP}'"
assert_fail "preinstall rejects headless .app containing foreign file even with .app-cleanup-tx" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${PRE_LIB}'; verify_existing_app_bundle '${A4_APP}'"
rm -f "${A4_APP}/Contents/rogue.txt"

# 3) Overly permissive mode 0644 on .app-cleanup-tx fails both preinstall & uninstall
chmod 0644 "${A4_ROOT}/data/.app-cleanup-tx"
assert_fail "preinstall rejects permissive 0644 .app-cleanup-tx" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${PRE_LIB}'; verify_dir_files_if_exists '${A4_ROOT}'"
assert_fail "uninstall rejects permissive 0644 .app-cleanup-tx" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; DATA_DIR='${A4_ROOT}/data'; source '${UNINST_LIB}'; verify_protected_subtree_if_exists '${A4_ROOT}'"
chmod 0600 "${A4_ROOT}/data/.app-cleanup-tx"

# Positive Recovery Path A: preinstall & postinstall checks PASS across interrupted .app cleanup!
assert_pass "preinstall accepts interrupted unreceipted .app cleanup via verified .app-cleanup-tx" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; BIN_DIR='${A4_ROOT}/bin'; DATA_DIR='${A4_ROOT}/data'; source '${PRE_LIB}'; verify_dir_files_if_exists '${A4_ROOT}'; verify_existing_app_bundle '${A4_APP}'"
assert_pass "postinstall accepts data/.app-cleanup-tx inside existing support dir" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${A4_ROOT}'; BIN_DIR='${A4_ROOT}/bin'; DATA_DIR='${A4_ROOT}/data'; LOG_DIR='${A4_LOG}'; source '${POST_LIB}'; verify_existing_install_dirs_and_ownership_before_mutate"

# Positive Recovery Path B: retry uninstall completes full removal cleanly including .app-cleanup-tx AFTER .app gone!
assert_pass "retry uninstall finishes removing headless .app and clears .app-cleanup-tx cleanly" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${A4_ROOT}'; BIN_DIR='${A4_ROOT}/bin'; DATA_DIR='${A4_ROOT}/data'
        LOG_DIR='${A4_LOG}'; APP_PATH='${A4_APP}'
        PLIST_PATH='${A4_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${A4_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${A4_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${A4_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${A4_ROOT}' '${A4_LOG}' '${A4_APP}'
    "
[ ! -e "${A4_APP}" ]
[ ! -e "${A4_ROOT}" ]
echo "  PASS (R9 #4a): Unreceipted .app cleanup tx survived mid-deletion crash & recovered via both preinstall/postinstall and retry uninstall"

# 7f-r10: R10 #7 Case 1 & Case 2:
# - Case 1: No SUPPORT_DIR (or unmarked SUPPORT_DIR) with valid unreceipted App MUST fail BEFORE deleting Info.plist / first file (zero headless residue).
# - Case 2: Interrupted .app cleanup (after Info.plist deleted) -> run ACTUAL rendered postinstall (--service-only, does not restore .app)
#           -> .app-cleanup-tx MUST be preserved -> retry uninstall succeeds completely!
S7_BASE="${TMP_ROOT}/S7ServiceOnlyRecovery"
S7_LIB_DIR="${S7_BASE}/Library"
S7_APPSUP="${S7_LIB_DIR}/Application Support"
S7_ROOT="${S7_APPSUP}/ClaudeGuard"
S7_LOGS_ANC="${S7_LIB_DIR}/Logs"
S7_LOG="${S7_LOGS_ANC}/ClaudeGuard"
S7_PLIST_DIR="${S7_LIB_DIR}/LaunchDaemons"
S7_APPS_DIR="${S7_BASE}/Applications"
S7_APP="${S7_APPS_DIR}/Claude Guard.app"
S7_PRIV="${S7_BASE}/private"
S7_VAR="${S7_PRIV}/var"
S7_RUN_DIR="${S7_VAR}/run"
mkdir -p "${S7_APPSUP}" "${S7_LOGS_ANC}" "${S7_PLIST_DIR}" "${S7_APPS_DIR}" "${S7_RUN_DIR}"
mkdir -p "${S7_APP}/Contents/MacOS" "${S7_APP}/Contents/Resources"
cat > "${S7_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
printf 'APPL????' > "${S7_APP}/Contents/PkgInfo"
cp "${CANARY_SVC_BIN}" "${S7_APP}/Contents/MacOS/claude-guard-ui"
printf 'icon' > "${S7_APP}/Contents/Resources/icon.icns"
chmod 0755 "${S7_APP}/Contents/MacOS/claude-guard-ui"
chmod 0644 "${S7_APP}/Contents/Info.plist" "${S7_APP}/Contents/PkgInfo" "${S7_APP}/Contents/Resources/icon.icns"

# Case 1 (perform_uninstall_cleanup_transaction without SUPPORT_DIR):
assert_fail "R10 #7 Case 1: uninstall without SUPPORT_DIR rejects unreceipted App BEFORE deleting first file" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${S7_ROOT}'; BIN_DIR='${S7_ROOT}/bin'; DATA_DIR='${S7_ROOT}/data'
        LOG_DIR='${S7_LOG}'; APP_PATH='${S7_APP}'
        PLIST_PATH='${S7_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${S7_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${S7_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${S7_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${S7_ROOT}' '${S7_LOG}' '${S7_APP}'
    "
[ -f "${S7_APP}/Contents/Info.plist" ]
[ -f "${S7_APP}/Contents/PkgInfo" ]
[ -f "${S7_APP}/Contents/MacOS/claude-guard-ui" ]
[ -f "${S7_APP}/Contents/Resources/icon.icns" ]

# Case 2: Interrupt after Info.plist removal -> run ACTUAL rendered postinstall (--service-only) -> retry uninstall!
mkdir -p "${S7_ROOT}/bin" "${S7_ROOT}/data" "${S7_ROOT}/scripts" "${S7_LOG}"
chmod 0755 "${S7_ROOT}" "${S7_ROOT}/bin"
chmod 0700 "${S7_ROOT}/data" "${S7_ROOT}/scripts" "${S7_LOG}"
printf 'claude-guard-product-root-v1\n' > "${S7_ROOT}/.claude-guard-product-root"
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${S7_ROOT}/teamkey.bin"
cp "${CANARY_SVC_BIN}" "${S7_ROOT}/bin/claude-guard-service"
cp "${PINNED_STAGE_DIR}/mihomo" "${S7_ROOT}/bin/mihomo"
cp "${PINNED_STAGE_DIR}/geoip.metadb" "${S7_ROOT}/data/geoip.metadb"
cp "${PINNED_STAGE_DIR}/geosite.dat" "${S7_ROOT}/data/geosite.dat"
cp "${RENDERED_SCRIPTS_OUT}/uninstall.sh" "${S7_ROOT}/scripts/uninstall.sh"
cp "${MACOS_PKG_DIR}/com.claudeguard.service.plist" "${S7_PLIST_DIR}/com.claudeguard.service.plist"
chmod 0755 "${S7_ROOT}/bin/claude-guard-service" "${S7_ROOT}/bin/mihomo"
chmod 0700 "${S7_ROOT}/scripts/uninstall.sh"
chmod 0644 "${S7_ROOT}/data/geoip.metadb" "${S7_ROOT}/data/geosite.dat" "${S7_PLIST_DIR}/com.claudeguard.service.plist"
chmod 0600 "${S7_ROOT}/.claude-guard-product-root" "${S7_ROOT}/teamkey.bin"

assert_fail "R10 #7 Case 2 setup: interrupt unreceipted .app removal right after deleting Info.plist" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${S7_ROOT}'; BIN_DIR='${S7_ROOT}/bin'; DATA_DIR='${S7_ROOT}/data'
        LOG_DIR='${S7_LOG}'; APP_PATH='${S7_APP}'
        PLIST_PATH='${S7_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${S7_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${S7_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${S7_RUN_DIR}/claude-guard.sock.lock'
        rm() {
            case \"\$*\" in
                *Contents/PkgInfo)
                    echo 'Simulated crash after Info.plist removal' >&2
                    return 1
                    ;;
            esac
            command rm \"\$@\"
        }
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${S7_ROOT}' '${S7_LOG}' '${S7_APP}'
    "
[ ! -e "${S7_APP}/Contents/Info.plist" ]
[ -f "${S7_APP}/Contents/MacOS/claude-guard-ui" ]
[ -f "${S7_ROOT}/data/.app-cleanup-tx" ]

# Build sandboxed runner around the ACTUAL rendered postinstall (--service-only install leaves S7_APP untouched!)
S7_SHIM_BIN="${TMP_ROOT}/s7_shim_bin"
mkdir -p "${S7_SHIM_BIN}"
printf '#!/bin/sh\nexit 0\n' > "${S7_SHIM_BIN}/chown"
printf '#!/bin/sh\nexit 1\n' > "${S7_SHIM_BIN}/lsof"
chmod 0755 "${S7_SHIM_BIN}/chown" "${S7_SHIM_BIN}/lsof"

S7_POST_SANDBOX="${TMP_ROOT}/s7_postinstall_service_only.sh"
python3 - "${RENDERED_SCRIPTS_OUT}/postinstall" "${S7_POST_SANDBOX}" "${S7_BASE}" "${TMP_ROOT}/common_shims.sh" "${S7_SHIM_BIN}" <<'PY'
import re
import sys
from pathlib import Path

src, out, base, shims, shim_bin = sys.argv[1:6]
text = Path(src).read_text(encoding="utf-8")
replacements = [
    ('PATH="/usr/bin:/bin:/usr/sbin:/sbin"', f'PATH="{shim_bin}:/usr/bin:/bin:/usr/sbin:/sbin"'),
    ('verify_root_dir_component "/Applications"', f'verify_root_dir_component "{base}/Applications"'),
    ('verify_root_dir_component "/Library"', f'verify_root_dir_component "{base}/Library"'),
    ('verify_root_dir_component "/private/var"', f'verify_root_dir_component "{base}/private/var"'),
    ('verify_root_dir_component "/private"', f'verify_root_dir_component "{base}/private"'),
    ("/Library/Application Support/ClaudeGuard", f"{base}/Library/Application Support/ClaudeGuard"),
    ("/Library/Application Support", f"{base}/Library/Application Support"),
    ("/Library/Logs/ClaudeGuard", f"{base}/Library/Logs/ClaudeGuard"),
    ("/Library/Logs", f"{base}/Library/Logs"),
    ("/Library/LaunchDaemons", f"{base}/Library/LaunchDaemons"),
    ("/Applications/Claude Guard.app", f"{base}/Applications/Claude Guard.app"),
    ("/private/var/run", f"{base}/private/var/run"),
    ("/usr/bin/id", "fake_id"),
    ("/usr/bin/stat", "fake_stat"),
    ("/bin/ls", "fake_ls"),
    ("/usr/sbin/pkgutil", "fake_pkgutil"),
    ("/usr/sbin/lsof", f"{shim_bin}/lsof"),
]
rep_map = dict(replacements)
pattern = re.compile("|".join(re.escape(k) for k in sorted(rep_map, key=len, reverse=True)))
text = pattern.sub(lambda m: rep_map[m.group(0)], text)

preamble = f"""
source '{shims}'
fake_id() {{
    if [ "${{1:-}}" = "-u" ]; then printf '0\\n'; return 0; fi
    /usr/bin/id "$@"
}}
chown() {{ :; }}
install() {{
    local -a args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -o|-g) shift 2 ;;
            *) args+=("$1"); shift ;;
        esac
    done
    command install "${{args[@]}}"
}}
launchctl() {{
    case "${{1:-}}" in
        print)
            if [ -e '{base}/Library/LaunchDaemons/.bootstrapped' ]; then return 0; fi
            return 1
            ;;
        bootstrap)
            touch '{base}/Library/LaunchDaemons/.bootstrapped'
            return 0
            ;;
        bootout)
            rm -f '{base}/Library/LaunchDaemons/.bootstrapped'
            return 0
            ;;
        enable) return 0 ;;
    esac
    return 0
}}
"""
text = text.replace("set -euo pipefail\n", "set -euo pipefail\n" + preamble, 1)
Path(out).write_text(text, encoding="utf-8")
PY

assert_pass "R10 #7 Case 2: ACTUAL rendered postinstall (--service-only, no App payload) succeeds AND preserves .app-cleanup-tx" \
    bash "${S7_POST_SANDBOX}"
rm -f "${S7_PLIST_DIR}/.bootstrapped"
[ -f "${S7_ROOT}/data/.app-cleanup-tx" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${S7_ROOT}/data/.app-cleanup-tx")" = "0600" ]
[ ! -e "${S7_APP}/Contents/Info.plist" ]
[ -f "${S7_APP}/Contents/MacOS/claude-guard-ui" ]

# Now retry uninstall.sh -> MUST remove headless .app, .app-cleanup-tx, and S7_ROOT completely!
assert_pass "R10 #7 Case 2: retry uninstall after --service-only postinstall completes full removal cleanly" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${S7_ROOT}'; BIN_DIR='${S7_ROOT}/bin'; DATA_DIR='${S7_ROOT}/data'
        LOG_DIR='${S7_LOG}'; APP_PATH='${S7_APP}'
        PLIST_PATH='${S7_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${S7_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${S7_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${S7_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${S7_ROOT}' '${S7_LOG}' '${S7_APP}'
    "
[ ! -e "${S7_APP}" ]
[ ! -e "${S7_ROOT}" ]
[ ! -e "${S7_PLIST_DIR}/com.claudeguard.service.plist" ]

# Also verify full-package postinstall DOES clear .app-cleanup-tx once complete App identity is restored!
mkdir -p "${S7_ROOT}/data" "${S7_APP}/Contents/MacOS"
printf 'v=1\naction=remove-unreceipted-app\napp_path=%s\n' "$(cd "${S7_APPS_DIR}" && pwd -P)/Claude Guard.app" > "${S7_ROOT}/data/.app-cleanup-tx"
chmod 0600 "${S7_ROOT}/data/.app-cleanup-tx"
cat > "${S7_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${CANARY_SVC_BIN}" "${S7_APP}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${S7_APP}/Contents/MacOS/claude-guard-ui"
assert_pass "postinstall clears .app-cleanup-tx when full package restores independently verified App bundle" \
    bash -c "
        export PATH='${S7_SHIM_BIN}':\"\${PATH}\"
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${S7_ROOT}'; BIN_DIR='${S7_ROOT}/bin'; DATA_DIR='${S7_ROOT}/data'
        LOG_DIR='${S7_LOG}'; APP_PATH='${S7_APP}'
        PLIST_PATH='${S7_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${S7_PLIST_DIR}/com.team.claude-guard.plist'
        source '${POST_LIB}'
        lockdown_app_bundle_and_settle_tx '${S7_APP}' '${S7_ROOT}/data'
    "
[ ! -e "${S7_ROOT}/data/.app-cleanup-tx" ]
rm -rf "${S7_BASE}"
echo "  PASS (R10 #7): Unreceipted .app cleanup refuses missing/unmarked support root, survives --service-only postinstall, and settles cleanly"

# 7g. R9 P2 #4b: preinstall on unmarked LaunchDaemon-plist-only root solidifies .claude-guard-product-root
# BEFORE deleting LEGACY_PLIST_PATH so interruption between preinstall and postinstall remains recoverable!
L4_ROOT="${TMP_ROOT}/L4LegacySupport/ClaudeGuard"
L4_LOG="${TMP_ROOT}/L4LegacyLogs/ClaudeGuard"
L4_APP="${TMP_ROOT}/L4LegacyApps/Claude Guard.app"
L4_PLIST_DIR="${TMP_ROOT}/L4LaunchDaemons"
L4_RUN_DIR="${TMP_ROOT}/L4Run"
mkdir -p "${L4_ROOT}/bin" "${L4_ROOT}/data" "${L4_ROOT}/scripts" "${L4_LOG}" "${L4_PLIST_DIR}" "${L4_RUN_DIR}"
chmod 0755 "${L4_ROOT}" "${L4_ROOT}/bin"
chmod 0700 "${L4_ROOT}/data" "${L4_ROOT}/scripts" "${L4_LOG}"
cp "${CANARY_SVC_BIN}" "${L4_ROOT}/bin/claude-guard-service"
printf 'mixed-port: 0\n' > "${L4_ROOT}/data/runtime.yaml"
cp "${RENDERED_SCRIPTS_OUT}/uninstall.sh" "${L4_ROOT}/scripts/uninstall.sh"
chmod 0755 "${L4_ROOT}/bin/claude-guard-service"
chmod 0600 "${L4_ROOT}/data/runtime.yaml"
chmod 0700 "${L4_ROOT}/scripts/uninstall.sh"
cat > "${L4_PLIST_DIR}/com.team.claude-guard.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.team.claude-guard</string><key>ProgramArguments</key><array><string>${L4_ROOT}/bin/claude-guard-service</string></array></dict></plist>
PLIST
chmod 0644 "${L4_PLIST_DIR}/com.team.claude-guard.plist"
[ ! -e "${L4_ROOT}/.claude-guard-product-root" ]

assert_pass "preinstall validates unmarked legacy plist root and solidifies .claude-guard-product-root before removing LEGACY_PLIST_PATH" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${L4_ROOT}'; BIN_DIR='${L4_ROOT}/bin'; DATA_DIR='${L4_ROOT}/data'
        LOG_DIR='${L4_LOG}'; PLIST_PATH='${L4_PLIST_DIR}/com.claudeguard.service.plist'; LEGACY_PLIST_PATH='${L4_PLIST_DIR}/com.team.claude-guard.plist'
        source '${PRE_LIB}'
        verify_dir_files_if_exists '${L4_ROOT}'
        ensure_product_root_marker_for_preinstall '${L4_ROOT}'
    "
[ -f "${L4_ROOT}/.claude-guard-product-root" ]
printf 'claude-guard-product-root-v1\n' | cmp -s - "${L4_ROOT}/.claude-guard-product-root"

# Simulate interruption RIGHT AFTER preinstall deleted LEGACY_PLIST_PATH before postinstall runs:
rm -f "${L4_PLIST_DIR}/com.team.claude-guard.plist"
assert_pass "re-running preinstall after LEGACY_PLIST_PATH removal passes via solidified marker" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${L4_ROOT}'; BIN_DIR='${L4_ROOT}/bin'; DATA_DIR='${L4_ROOT}/data'; PLIST_PATH='${L4_PLIST_DIR}/com.claudeguard.service.plist'; LEGACY_PLIST_PATH='${L4_PLIST_DIR}/com.team.claude-guard.plist'; source '${PRE_LIB}'; verify_dir_files_if_exists '${L4_ROOT}'"
assert_pass "postinstall after LEGACY_PLIST_PATH removal passes via solidified marker" \
    bash -c "source '${TMP_ROOT}/common_shims.sh'; SUPPORT_DIR='${L4_ROOT}'; BIN_DIR='${L4_ROOT}/bin'; DATA_DIR='${L4_ROOT}/data'; LOG_DIR='${L4_LOG}'; PLIST_PATH='${L4_PLIST_DIR}/com.claudeguard.service.plist'; LEGACY_PLIST_PATH='${L4_PLIST_DIR}/com.team.claude-guard.plist'; source '${POST_LIB}'; verify_existing_install_dirs_and_ownership_before_mutate"
assert_pass "uninstall after preinstall+LEGACY_PLIST_PATH interruption cleans everything cleanly via solidified marker" \
    bash -c "
        source '${TMP_ROOT}/common_shims.sh'
        SUPPORT_DIR='${L4_ROOT}'; BIN_DIR='${L4_ROOT}/bin'; DATA_DIR='${L4_ROOT}/data'
        LOG_DIR='${L4_LOG}'; APP_PATH='${L4_APP}'
        PLIST_PATH='${L4_PLIST_DIR}/com.claudeguard.service.plist'
        LEGACY_PLIST_PATH='${L4_PLIST_DIR}/com.team.claude-guard.plist'
        SOCKET_PATH='${L4_RUN_DIR}/claude-guard.sock'; SOCKET_LOCK_PATH='${L4_RUN_DIR}/claude-guard.sock.lock'
        source '${UNINST_LIB}'
        perform_uninstall_cleanup_transaction '${L4_ROOT}' '${L4_LOG}' '${L4_APP}'
    "
[ ! -e "${L4_ROOT}" ]
echo "  PASS (R9 #4b): preinstall solidified .claude-guard-product-root before LEGACY_PLIST_PATH removal"

echo "ALL_MACOS_PKG_LIFECYCLE_TESTS_PASSED"
