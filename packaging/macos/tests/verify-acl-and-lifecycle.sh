#!/bin/bash
set -euo pipefail

# Regression tests for packaging/macos/{preinstall,postinstall,uninstall.sh}.
# Extracts the actual helper functions verbatim from the packaging scripts and exercises them
# against real macOS extended ACLs (`chmod +a`), permissions, and simulated UID/GID boundaries.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MACOS_PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

TMP_ROOT="$(mktemp -d /tmp/cg-macos-pkg-tests.XXXXXX)"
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
        in_fn && /^\}/ { in_fn = 0; print "" }
    ' "${src}" | sed 's|/usr/bin/stat|fake_stat|g; s|/bin/ls|fake_ls|g; s|/usr/sbin/pkgutil|fake_pkgutil|g'
}

PRE_LIB="${TMP_ROOT}/pre_lib.sh"
POST_LIB="${TMP_ROOT}/post_lib.sh"
UNINST_LIB="${TMP_ROOT}/uninst_lib.sh"

{
    echo "set -euo pipefail"
    extract_bash_funcs "${MACOS_PKG_DIR}/preinstall" \
        verify_no_symlink_if_exists inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component verify_root_file_if_exists \
        verify_secret_file_if_exists verify_product_root_marker_exact \
        is_valid_macos_macho_binary verify_pkg_receipt_bound_to_root \
        verify_native_service_binary_for_legacy verify_signed_teamkey_envelope_if_exists \
        verify_known_support_tree_entries verify_known_log_dir_entries \
        verify_unmarked_legacy_support_proof verify_product_root_ownership_if_exists \
        verify_handshake_token_file_if_exists verify_dir_files_if_exists \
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
        verify_pkg_receipt_bound_to_root verify_native_service_binary_for_legacy \
        verify_signed_teamkey_envelope_if_exists verify_known_support_tree_entries \
        verify_known_log_dir_entries verify_unmarked_legacy_support_proof \
        verify_product_root_ownership_if_exists \
        verify_existing_install_dirs_and_ownership_before_mutate \
        ensure_trusted_dir harden_regular_file
} > "${POST_LIB}"

{
    echo "set -euo pipefail"
    extract_bash_funcs "${MACOS_PKG_DIR}/uninstall.sh" \
        verify_no_symlink_if_exists inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component verify_root_file_if_exists \
        is_valid_macos_macho_binary resolve_pkg_receipt_rel_for_path \
        verify_app_bundle_identity_if_exists verify_app_bundle_if_exists \
        verify_product_root_marker_exact verify_pkg_receipt_bound_to_root \
        verify_native_service_binary_for_legacy verify_signed_teamkey_envelope_if_exists \
        verify_known_support_tree_entries verify_unmarked_legacy_support_proof \
        remove_known_claude_guard_support_tree remove_known_claude_guard_log_dir \
        remove_verified_app_bundle verify_product_root_ownership_if_exists \
        verify_handshake_token_for_uninstall_if_exists verify_protected_subtree_if_exists
} > "${UNINST_LIB}"

MY_UID="$(id -u)"

cat > "${TMP_ROOT}/common_shims.sh" <<EOF
fake_stat() {
    local fmt="\$2"
    local path="\$3"
    local real_val
    real_val="\$(/usr/bin/stat -f "\${fmt}" "\${path}")"
    case "\${fmt}" in
        "%u")
            if [ -n "\${FAKE_UID_OVERRIDE:-}" ]; then
                printf '%s\n' "\${FAKE_UID_OVERRIDE}"
            elif [ "\${real_val}" = "${MY_UID}" ]; then
                printf '0\n'
            else
                printf '%s\n' "\${real_val}"
            fi
            ;;
        "%g")
            if [ -n "\${FAKE_TOKEN_GID:-}" ] && [ "\${path}" = "\${SUPPORT_DIR}/ipc-handshake.token" ]; then
                printf '%s\n' "\${FAKE_TOKEN_GID}"
            elif [ -n "\${FAKE_GID_OVERRIDE:-}" ]; then
                printf '%s\n' "\${FAKE_GID_OVERRIDE}"
            else
                printf '0\n'
            fi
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
        # shellcheck disable=SC1090
        source '${PRE_LIB}'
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
        # shellcheck disable=SC1090
        source '${POST_LIB}'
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
        # shellcheck disable=SC1090
        source '${UNINST_LIB}'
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

# Build a tiny real Mach-O binary stub implementing `--print-build-info` and embedding static
# identity markers (without any test hooks inside production scripts).
REAL_SVC_BIN="${TMP_ROOT}/real-cg-service"
cat > "${TMP_ROOT}/mock_svc.c" <<'EOF'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--print-build-info") == 0) {
        printf("{\"target_os\":\"macos\",\"trust_root_mode\":\"dev\",\"release_trust_root\":false,\"pubkey_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"builtin_pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}\n");
        return 0;
    }
    return 0;
}
EOF
cc -O2 -o "${REAL_SVC_BIN}" "${TMP_ROOT}/mock_svc.c"
chmod 0755 "${REAL_SVC_BIN}"

FAKE_SIG_B64="$(python3 -c 'import base64; print(base64.b64encode(b"S"*64).decode())')"
FAKE_NONCE_B64="$(python3 -c 'import base64; print(base64.b64encode(b"N"*12).decode())')"
FAKE_CT_B64="$(python3 -c 'import base64; print(base64.b64encode(b"C"*32).decode())')"
VALID_TEAMKEY_JSON="{\"v\":1,\"nonce\":\"${FAKE_NONCE_B64}\",\"ciphertext\":\"${FAKE_CT_B64}\",\"signature\":\"${FAKE_SIG_B64}\"}"

# 5b-negative: Plain `data/runtime.yaml` + `data/cache.db` + `data/runtime.yaml.tmp.*` WITHOUT pkg
# receipt OR verified binary MUST be rejected with bytes & permissions untouched!
rm -rf "${BIN_DIR}" "${SUPPORT_DIR}/foreign-app-dir" "${SUPPORT_DIR}/unrelated-root-file.txt"
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}" "${SUPPORT_DIR}"
printf 'mixed-port: 7890\n' > "${DATA_DIR}/runtime.yaml"
chmod 0600 "${DATA_DIR}/runtime.yaml"
printf 'cache-bytes' > "${DATA_DIR}/cache.db"
chmod 0600 "${DATA_DIR}/cache.db"
printf 'tmp-bytes' > "${DATA_DIR}/runtime.yaml.tmp.12345"
chmod 0600 "${DATA_DIR}/runtime.yaml.tmp.12345"
printf '{}' > "${SUPPORT_DIR}/assets-manifest.json"
chmod 0600 "${SUPPORT_DIR}/assets-manifest.json"
assert_fail "preinstall rejects plain data/runtime.yaml + cache.db + runtime.yaml.tmp.* without receipt or binary" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_fail "postinstall rejects plain data/runtime.yaml WITHOUT taking over or chmodding SUPPORT_DIR" \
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
assert_fail "uninstall rejects plain data/runtime.yaml without deleting" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${DATA_DIR}/runtime.yaml")" = "0600" ]
[ "$(cat "${DATA_DIR}/runtime.yaml")" = "mixed-port: 7890" ]
[ ! -e "${SUPPORT_DIR}/.claude-guard-product-root" ]
echo "  PASS: plain data/runtime.yaml (+ cache.db / tmp / manifest) without receipt/binary rejected with zero mutations"

# Also reject plain text stub in `bin/claude-guard-service` even alongside `teamkey.bin`!
rm -rf "${DATA_DIR}" "${SUPPORT_DIR}/assets-manifest.json"
mkdir -p "${BIN_DIR}"
chmod 0755 "${BIN_DIR}"
printf '#!/bin/sh\necho stub\n' > "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
printf '%s\n' "${VALID_TEAMKEY_JSON}" > "${SUPPORT_DIR}/teamkey.bin"
chmod 0600 "${SUPPORT_DIR}/teamkey.bin"
assert_fail "preinstall rejects text script stub at bin/claude-guard-service without pkg receipt" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"

# 5c. Clean unmarked legacy installation WITH verified Mach-O binary + signed teamkey.bin + cache.db + runtime.yaml.tmp.* -> PASS!
cp "${REAL_SVC_BIN}" "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}"
printf 'legacy-cache' > "${DATA_DIR}/cache.db"
chmod 0600 "${DATA_DIR}/cache.db"
printf 'legacy-tmp' > "${DATA_DIR}/runtime.yaml.tmp.9876"
chmod 0600 "${DATA_DIR}/runtime.yaml.tmp.9876"
assert_pass "preinstall accepts clean legacy Mach-O binary + signed teamkey + cache.db + runtime.yaml.tmp.*" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts clean legacy Mach-O binary + signed teamkey + cache.db + runtime.yaml.tmp.*" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts clean legacy Mach-O binary + signed teamkey + cache.db + runtime.yaml.tmp.*" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

# Clean unmarked legacy installation WITH bound pkgutil receipt (even without teamkey.bin) -> PASS, unbound -> FAIL!
rm -f "${SUPPORT_DIR}/teamkey.bin"
assert_fail "unmarked binary alone without teamkey/mihomo/receipt rejects" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
CANON_TMP_ROOT="$(cd "${TMP_ROOT}" && pwd -P)"
BOUND_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>${CANON_TMP_ROOT}</string></dict></plist>"
BOUND_FILES="ClaudeGuard/bin/claude-guard-service"
UNBOUND_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>/OtherPrefix</string></dict></plist>"
FAKE_PKGUTIL_PLIST="${UNBOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_fail "unbound pkgutil receipt pointing elsewhere rejects unmarked root" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "bound pkgutil receipt + real payload + cache.db + runtime.yaml.tmp.* passes upgrade across pre/post/uninstall" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "postinstall accepts bound pkgutil receipt legacy root + cache.db" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
FAKE_PKGUTIL_PLIST="${BOUND_PLIST}" FAKE_PKGUTIL_FILES="${BOUND_FILES}" \
    assert_pass "uninstall accepts bound pkgutil receipt legacy root + cache.db" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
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
        source '${POST_LIB}'
        verify_existing_install_dirs_and_ownership_before_mutate
        ensure_trusted_dir '${SUPPORT_DIR}' 0755
    "
assert_fail "uninstall rejects corrupt marker before rm" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
[ "$(/usr/bin/stat -f '%OLp' "${SUPPORT_DIR}")" = "700" ]
[ "$(/usr/bin/stat -f '%z' "${SUPPORT_DIR}/.claude-guard-product-root")" = "28" ]
echo "  PASS: corrupt marker left dir mode 0700 and corrupt bytes untouched"

# 5e. Exact valid marker + data/cache.db + data/runtime.yaml.tmp.* passes upgrade & uninstall, and targeted cleanup deletes everything via rmdir!
printf 'claude-guard-product-root-v1\n' > "${SUPPORT_DIR}/.claude-guard-product-root"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_pass "preinstall accepts marked root with data/cache.db and data/runtime.yaml.tmp.*" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts marked root with data/cache.db and data/runtime.yaml.tmp.*" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts marked root with data/cache.db and data/runtime.yaml.tmp.*" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
assert_pass "uninstall targeted cleanup removes marked SUPPORT_DIR including cache.db & runtime.yaml.tmp.* cleanly via rmdir" \
    run_uninst_fn "" "0" remove_known_claude_guard_support_tree "${SUPPORT_DIR}"
[ ! -e "${SUPPORT_DIR}" ]
echo "  PASS: targeted uninstall removed marked SUPPORT_DIR + cache.db + runtime.yaml.tmp.* via rmdir without blind rm -rf"

echo "== 6. Targeted LOG_DIR & APP_PATH cleanup protecting unrelated files =="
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

# 6b. APP_PATH foreign bundle vs receipt-manifest cleanup protecting unrelated file!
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

# Switch to valid Claude Guard Info.plist + receipt manifest + extra unrelated file -> removes ONLY receipt files!
cat > "${APP_PATH}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${REAL_SVC_BIN}" "${APP_PATH}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${APP_PATH}/Contents/MacOS/claude-guard-ui"
APP_FILES=$'Applications\nApplications/Claude Guard.app\nApplications/Claude Guard.app/Contents\nApplications/Claude Guard.app/Contents/Info.plist\nApplications/Claude Guard.app/Contents/MacOS\nApplications/Claude Guard.app/Contents/MacOS/claude-guard-ui\nApplications/Claude Guard.app/Contents/Resources'
APP_PLIST="<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>volume</key><string>/</string><key>install-location</key><string>${CANON_TMP_ROOT}</string></dict></plist>"
FAKE_PKGUTIL_PLIST="${APP_PLIST}" FAKE_PKGUTIL_FILES="${APP_FILES}" \
    assert_pass "uninstall removes only pkgutil-receipt bundle files and preserves unrelated file inside APP_PATH" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ ! -e "${APP_PATH}/Contents/Info.plist" ]
[ ! -e "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
[ ! -e "${APP_PATH}/Contents/MacOS" ]
[ "$(cat "${APP_PATH}/Contents/Resources/user-note.txt")" = "foreign-note" ]
[ "$(/usr/bin/stat -f '%Mp%OLp' "${APP_PATH}/Contents/Resources/user-note.txt")" = "0644" ]

# Also test non-receipt fallback bundle cleanup preserves unrelated files inside APP_PATH.
mkdir -p "${APP_PATH}/Contents/MacOS" "${APP_PATH}/Contents/Resources"
cat > "${APP_PATH}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.team.claude-guard</string><key>CFBundleExecutable</key><string>claude-guard-ui</string></dict></plist>
PLIST
cp "${REAL_SVC_BIN}" "${APP_PATH}/Contents/MacOS/claude-guard-ui"
chmod 0755 "${APP_PATH}/Contents/MacOS/claude-guard-ui"
printf 'icon' > "${APP_PATH}/Contents/Resources/icon.icns"
chmod 0644 "${APP_PATH}/Contents/Resources/icon.icns"
assert_pass "uninstall non-receipt fallback removes only known Tauri bundle files and preserves user-note.txt" \
    run_uninst_fn "" "0" remove_verified_app_bundle "${APP_PATH}"
[ ! -e "${APP_PATH}/Contents/Info.plist" ]
[ ! -e "${APP_PATH}/Contents/MacOS/claude-guard-ui" ]
[ ! -e "${APP_PATH}/Contents/Resources/icon.icns" ]
[ "$(cat "${APP_PATH}/Contents/Resources/user-note.txt")" = "foreign-note" ]
rm -rf "${APP_PATH}"

echo "ALL_MACOS_PKG_LIFECYCLE_TESTS_PASSED"
