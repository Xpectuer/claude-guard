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
ANCESTOR_DIR="${TMP_ROOT}/AppSupportAncestor"
RUN_DIR="${TMP_ROOT}/var_run"
mkdir -p "${BIN_DIR}" "${DATA_DIR}" "${LOG_DIR}" "${ANCESTOR_DIR}" "${RUN_DIR}"
chmod 0755 "${SUPPORT_DIR}" "${BIN_DIR}" "${ANCESTOR_DIR}" "${RUN_DIR}"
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
    ' "${src}" | sed 's|/usr/bin/stat|fake_stat|g; s|/bin/ls|fake_ls|g'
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
        verify_known_support_tree_entries verify_product_root_ownership_if_exists \
        verify_handshake_token_file_if_exists verify_dir_files_if_exists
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
        verify_product_root_marker_exact verify_known_support_tree_entries \
        verify_product_root_ownership_if_exists \
        verify_existing_install_dirs_and_ownership_before_mutate \
        ensure_trusted_dir harden_regular_file
} > "${POST_LIB}"

{
    echo "set -euo pipefail"
    extract_bash_funcs "${MACOS_PKG_DIR}/uninstall.sh" \
        verify_no_symlink_if_exists inspect_extended_acl_lines check_no_allow_acl \
        check_no_extended_acl verify_root_dir_component verify_root_file_if_exists \
        verify_product_root_marker_exact verify_known_support_tree_entries \
        remove_known_claude_guard_support_tree verify_product_root_ownership_if_exists \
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

# Also reject generic assets-manifest.json even alone (must never be treated as Claude Guard ownership proof).
rm -rf "${BIN_DIR}" "${SUPPORT_DIR}/foreign-app-dir" "${SUPPORT_DIR}/unrelated-root-file.txt"
printf '{}' > "${SUPPORT_DIR}/assets-manifest.json"
chmod 0600 "${SUPPORT_DIR}/assets-manifest.json"
assert_fail "preinstall rejects generic assets-manifest.json inside SUPPORT_DIR" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
rm -f "${SUPPORT_DIR}/assets-manifest.json"

# 5c. Clean legacy genuine Claude Guard installation (no unknown sibling entries) without marker -> accepted!
mkdir -p "${BIN_DIR}"
chmod 0755 "${BIN_DIR}"
printf 'binary-stub' > "${BIN_DIR}/claude-guard-service"
chmod 0755 "${BIN_DIR}/claude-guard-service"
assert_pass "preinstall accepts clean genuine legacy installation without marker yet" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts clean genuine legacy/unpacked installation before sealing marker" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts clean genuine legacy installation without marker yet" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"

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

# 5e. Exact valid marker passes across all three scripts and remove_known_claude_guard_support_tree cleans up cleanly.
printf 'claude-guard-product-root-v1\n' > "${SUPPORT_DIR}/.claude-guard-product-root"
chmod 0600 "${SUPPORT_DIR}/.claude-guard-product-root"
assert_pass "preinstall accepts exact 29-byte marker" \
    run_pre_fn "" "0" verify_dir_files_if_exists "${SUPPORT_DIR}"
assert_pass "postinstall accepts exact 29-byte marker" \
    run_post_fn "0" verify_existing_install_dirs_and_ownership_before_mutate
assert_pass "uninstall accepts exact 29-byte marker" \
    run_uninst_fn "" "0" verify_protected_subtree_if_exists "${SUPPORT_DIR}"
assert_pass "uninstall targeted cleanup removes clean known tree completely via rmdir" \
    run_uninst_fn "" "0" remove_known_claude_guard_support_tree "${SUPPORT_DIR}"
[ ! -e "${SUPPORT_DIR}" ]
echo "  PASS: targeted uninstall removed clean SUPPORT_DIR via rmdir without blind rm -rf"

echo "ALL_MACOS_PKG_LIFECYCLE_TESTS_PASSED"
