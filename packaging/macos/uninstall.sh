#!/bin/bash
set -euo pipefail
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

# Claude Guard macOS uninstaller:
# 1) Validates full path trust boundaries (uid, gid, perms, ACLs, symlinks) BEFORE cleanup (R2-P2-01)
# 2) Unloads LaunchDaemon (com.claudeguard.service) and verifies exact-binary exit (`lsof -a` + lstart) BEFORE deleting files (R2-P0-01, P1-07)
# 3) Restores ONLY provably owned proxies from verified managed-network-state.json (comparing current vs written_state), retaining marker on failure (R2-P1-04)
# 4) Removes service files cleanly and flushes DNS cache.

SUPPORT_DIR="/Library/Application Support/ClaudeGuard"
BIN_DIR="${SUPPORT_DIR}/bin"
DATA_DIR="${SUPPORT_DIR}/data"
LOG_DIR="/Library/Logs/ClaudeGuard"
PLIST_PATH="/Library/LaunchDaemons/com.claudeguard.service.plist"
LEGACY_PLIST_PATH="/Library/LaunchDaemons/com.team.claude-guard.plist"
LEGACY_HELPER_PATH="/Library/PrivilegedHelperTools/com.team.claude-guard"
APP_PATH="/Applications/Claude Guard.app"
RUN_DIR="/private/var/run"
SOCKET_PATH="${RUN_DIR}/claude-guard.sock"
SOCKET_LOCK_PATH="${RUN_DIR}/claude-guard.sock.lock"
OWNERSHIP_MARKER="${DATA_DIR}/managed-network-state.json"
SERVICE_LABEL="com.claudeguard.service"
LEGACY_LABEL="com.team.claude-guard"

resolve_trusted_admin_pubkey_b64() {
    local pinned="__CLAUDE_GUARD_ADMIN_PUBKEY_B64__"
    local pfx="__"
    if [ -n "${pinned}" ] && [ "${pinned}" != "${pfx}CLAUDE_GUARD_ADMIN_PUBKEY_B64__" ]; then
        printf '%s\n' "${pinned}"
        return 0
    fi
    echo "ERROR: uninstall.sh template has not been rendered with an injected admin verifying key; run /Library/Application Support/ClaudeGuard/scripts/uninstall.sh or the build companion *-uninstall.sh script" >&2
    return 1
}

if ! resolve_trusted_admin_pubkey_b64 >/dev/null; then
    exit 1
fi

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
    echo "ERROR: uninstall.sh must be run with root privileges (e.g., sudo /bin/bash $0)" >&2
    exit 1
fi

verify_no_symlink_if_exists() {
    local target="$1"
    if [ -L "${target}" ]; then
        echo "ERROR: refusing to follow symlink during uninstall: ${target}" >&2
        exit 1
    fi
}

inspect_extended_acl_lines() {
    local target="$1"
    local acl_out acl_rc
    set +e
    acl_out="$(/bin/ls -lde "${target}" 2>&1)"
    acl_rc=$?
    set -e
    if [ "${acl_rc}" -ne 0 ]; then
        echo "ERROR: security boundary violation: failed inspecting ACL on ${target} (rc=${acl_rc}): ${acl_out}" >&2
        exit 1
    fi
    printf '%s\n' "${acl_out}" | sed -n '2,$p'
}

# Feed grep -Eq via here-string (<<<) rather than a pipe so early-match exit
# cannot trigger SIGPIPE (rc=141) under pipefail and distort conditional checks
# (not merely to silence linter warnings).
check_no_allow_acl() {
    local target="$1"
    local acl_lines
    acl_lines="$(inspect_extended_acl_lines "${target}")"
    if grep -Eq '^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]' <<< "${acl_lines}"; then
        echo "ERROR: security boundary violation: unexpected allow ACL entry on ${target}" >&2
        exit 1
    fi
}

check_no_extended_acl() {
    local target="$1"
    local acl_lines
    acl_lines="$(inspect_extended_acl_lines "${target}")"
    if grep -Eq '[^[:space:]]' <<< "${acl_lines}"; then
        echo "ERROR: security boundary violation: unexpected extended ACL entry on ${target}" >&2
        exit 1
    fi
}

verify_root_dir_component() {
    local dir_path="$1"
    local allowed_gid_regex="$2"
    local allow_group_write="$3"
    local require_gid_when_ro="${4:-1}"
    local acl_policy="${5:-forbid_all}"
    verify_no_symlink_if_exists "${dir_path}"
    if [ ! -e "${dir_path}" ]; then
        return 0
    fi
    if [ ! -d "${dir_path}" ]; then
        echo "ERROR: expected directory at ${dir_path}" >&2
        exit 1
    fi
    local uid gid mode_oct mode_dec
    uid="$(/usr/bin/stat -f '%u' "${dir_path}")"
    gid="$(/usr/bin/stat -f '%g' "${dir_path}")"
    mode_oct="$(/usr/bin/stat -f '%OLp' "${dir_path}")"
    if [ "${uid}" -ne 0 ]; then
        echo "ERROR: untrusted owner uid=${uid} at ${dir_path}" >&2
        exit 1
    fi
    mode_dec=$((8#${mode_oct}))
    if [ $((mode_dec & 0002)) -ne 0 ]; then
        echo "ERROR: world-writable directory ${dir_path} (mode=${mode_oct})" >&2
        exit 1
    fi
    if [ $((mode_dec & 0020)) -ne 0 ]; then
        if [ "${allow_group_write}" -eq 0 ]; then
            echo "ERROR: group-writable directory ${dir_path} (mode=${mode_oct})" >&2
            exit 1
        fi
        # Use process substitution to preserve printf '%s' (no trailing newline)
        # while avoiding grep -Eq early-exit SIGPIPE under pipefail (not merely for lint).
        if ! grep -Eq "${allowed_gid_regex}" < <(printf '%s' "${gid}"); then
            echo "ERROR: untrusted group gid=${gid} on group-writable directory ${dir_path}" >&2
            exit 1
        fi
    elif [ "${require_gid_when_ro}" -eq 1 ]; then
        if ! grep -Eq "${allowed_gid_regex}" < <(printf '%s' "${gid}"); then
            echo "ERROR: untrusted group gid=${gid} at ${dir_path}" >&2
            exit 1
        fi
    fi
    if [ "${acl_policy}" = "allow_deny_only" ]; then
        check_no_allow_acl "${dir_path}"
    else
        check_no_extended_acl "${dir_path}"
    fi
}

verify_root_file_if_exists() {
    local file_path="$1"
    local allowed_gid_regex="$2"
    verify_no_symlink_if_exists "${file_path}"
    if [ ! -e "${file_path}" ]; then
        return 0
    fi
    if [ ! -f "${file_path}" ]; then
        echo "ERROR: expected regular file at ${file_path}" >&2
        exit 1
    fi
    local uid gid mode_oct mode_dec
    uid="$(/usr/bin/stat -f '%u' "${file_path}")"
    gid="$(/usr/bin/stat -f '%g' "${file_path}")"
    mode_oct="$(/usr/bin/stat -f '%OLp' "${file_path}")"
    if [ "${uid}" -ne 0 ] || ! grep -Eq "${allowed_gid_regex}" < <(printf '%s' "${gid}"); then
        echo "ERROR: untrusted file owner/group (${uid}:${gid}) at ${file_path}" >&2
        exit 1
    fi
    mode_dec=$((8#${mode_oct}))
    if [ $((mode_dec & 0022)) -ne 0 ]; then
        echo "ERROR: writable file ${file_path} (mode=${mode_oct})" >&2
        exit 1
    fi
    check_no_extended_acl "${file_path}"
}

verify_handshake_token_for_uninstall_if_exists() {
    local file_path="$1"
    if [ "${file_path}" != "${SUPPORT_DIR}/ipc-handshake.token" ] && ! is_exact_hex24_temp_name "${file_path}" "${SUPPORT_DIR}/.cg-hs-token."; then
        echo "ERROR: security boundary violation: unexpected handshake token path ${file_path}" >&2
        exit 1
    fi
    verify_no_symlink_if_exists "${file_path}"
    if [ ! -e "${file_path}" ]; then
        return 0
    fi
    if [ ! -f "${file_path}" ]; then
        echo "ERROR: expected regular file at ${file_path}" >&2
        exit 1
    fi
    local uid mode_oct mode_dec
    uid="$(/usr/bin/stat -f '%u' "${file_path}")"
    mode_oct="$(/usr/bin/stat -f '%OLp' "${file_path}")"
    if [ "${uid}" -ne 0 ]; then
        echo "ERROR: untrusted owner uid=${uid} at ${file_path} (expected root)" >&2
        exit 1
    fi
    mode_dec=$((8#${mode_oct}))
    if [ $((mode_dec & 0022)) -ne 0 ]; then
        echo "ERROR: group/world-writable token file ${file_path} (mode=${mode_oct})" >&2
        exit 1
    fi
}

is_valid_macos_macho_binary() {
    local bin_path="$1"
    verify_no_symlink_if_exists "${bin_path}"
    [ -f "${bin_path}" ] && [ -x "${bin_path}" ] || return 1
    local size_bytes magic_hex
    size_bytes="$(/usr/bin/stat -f '%z' "${bin_path}" 2>/dev/null || echo 0)"
    [ "${size_bytes}" -ge 64 ] || return 1
    magic_hex="$(/usr/bin/od -An -tx1 -N4 "${bin_path}" 2>/dev/null | tr -d ' \n' || true)"
    case "${magic_hex}" in
        cffaedfe|feedfacf|cefaedfe|feedface|cafebabe|bebafeca) return 0 ;;
        *) return 1 ;;
    esac
}

resolve_pkg_receipt_rel_for_path() {
    local target_path="$1"
    local info_plist pkg_vol pkg_loc pkg_base canon_base canon_target
    info_plist="$(mktemp /tmp/cg-uninst-pkginfo.XXXXXX)"
    if ! /usr/sbin/pkgutil --pkg-info-plist com.claudeguard.pkg.core >"${info_plist}" 2>/dev/null; then
        rm -f "${info_plist}"
        return 1
    fi
    pkg_vol="$(/usr/bin/plutil -extract volume raw -o - "${info_plist}" 2>/dev/null || true)"
    pkg_loc="$(/usr/bin/plutil -extract install-location raw -o - "${info_plist}" 2>/dev/null || true)"
    rm -f "${info_plist}"
    pkg_vol="${pkg_vol%/}"
    pkg_loc="${pkg_loc#/}"
    pkg_loc="${pkg_loc%/}"
    if [ -n "${pkg_loc}" ]; then
        pkg_base="${pkg_vol}/${pkg_loc}"
    else
        pkg_base="${pkg_vol:-/}"
    fi
    canon_base="$(cd "${pkg_base}" 2>/dev/null && pwd -P || true)"
    canon_target="$(cd "${target_path}" 2>/dev/null && pwd -P || true)"
    if [ -z "${canon_base}" ] || [ -z "${canon_target}" ]; then
        return 1
    fi
    if [ "${canon_base}" = "/" ]; then
        printf '%s\n' "${canon_target#/}"
        return 0
    fi
    case "${canon_target}" in
        "${canon_base}/"*)
            printf '%s\n' "${canon_target#"${canon_base}/"}"
            return 0
            ;;
        *) return 1 ;;
    esac
}

verify_app_bundle_receipt_entries_clean() {
    local app_path="$1"
    local rel_app="$2"
    local pkg_files="$3"
    local -a receipt_subs=()
    local rline rtrim sub_rel
    while IFS= read -r rline; do
        rtrim="${rline#/}"
        rtrim="${rtrim%/}"
        case "${rtrim}" in
            "${rel_app}/"*)
                sub_rel="${rtrim#"${rel_app}/"}"
                [ -n "${sub_rel}" ] && receipt_subs+=("${sub_rel}")
                ;;
        esac
    done < "${pkg_files}"

    local scan_list scan_err="" entry rel matched_entry r_item
    scan_list="$(mktemp /tmp/cg-uninst-app-rcpt-scan.XXXXXX)"
    if ! find "${app_path}" -mindepth 1 -print0 >"${scan_list}"; then
        rm -f "${scan_list}"
        echo "ERROR: security boundary violation: failed enumerating ${app_path}" >&2
        return 1
    fi
    while IFS= read -r -d '' entry; do
        if [ -L "${entry}" ]; then
            scan_err="ERROR: security boundary violation: unexpected symlink inside receipt-backed ${app_path}: ${entry}"
            break
        fi
        if [ ! -d "${entry}" ] && [ ! -f "${entry}" ]; then
            scan_err="ERROR: security boundary violation: unexpected non-regular entry inside receipt-backed ${app_path}: ${entry}"
            break
        fi
        rel="${entry#"${app_path}/"}"
        matched_entry=0
        if [ "${#receipt_subs[@]}" -gt 0 ]; then
            for r_item in "${receipt_subs[@]}"; do
                if [ "${rel}" = "${r_item}" ]; then
                    matched_entry=1
                    break
                fi
            done
        fi
        if [ "${matched_entry}" -eq 0 ]; then
            scan_err="ERROR: security boundary violation: mixed unknown entry '${rel}' inside receipt-backed ${app_path}; refusing partial removal"
            break
        fi
    done < "${scan_list}"
    rm -f "${scan_list}"
    if [ -n "${scan_err}" ]; then
        echo "${scan_err}" >&2
        return 1
    fi
    return 0
}

verify_app_bundle_no_receipt_entries_clean() {
    local app_path="$1"
    local scan_list scan_err="" entry rel
    scan_list="$(mktemp /tmp/cg-uninst-app-known-scan.XXXXXX)"
    if ! find "${app_path}" -mindepth 1 -print0 >"${scan_list}"; then
        rm -f "${scan_list}"
        echo "ERROR: security boundary violation: failed enumerating ${app_path}" >&2
        exit 1
    fi
    while IFS= read -r -d '' entry; do
        if [ -L "${entry}" ]; then
            scan_err="ERROR: security boundary violation: unexpected symlink inside unreceipted ${app_path}: ${entry}"
            break
        fi
        rel="${entry#"${app_path}/"}"
        if [ -d "${entry}" ]; then
            case "${rel}" in
                Contents|Contents/MacOS|Contents/Resources|Contents/_CodeSignature) ;;
                *)
                    scan_err="ERROR: security boundary violation: mixed unknown directory '${rel}' inside unreceipted ${app_path}; refusing partial removal"
                    break
                    ;;
            esac
        elif [ -f "${entry}" ]; then
            case "${rel}" in
                Contents/Info.plist|Contents/PkgInfo|Contents/MacOS/claude-guard-ui|Contents/_CodeSignature/CodeResources|Contents/Resources/icon.icns|Contents/Resources/Assets.car) ;;
                *)
                    scan_err="ERROR: security boundary violation: mixed unknown file '${rel}' inside unreceipted ${app_path}; refusing partial removal"
                    break
                    ;;
            esac
        else
            scan_err="ERROR: security boundary violation: unexpected entry '${rel}' inside ${app_path}"
            break
        fi
    done < "${scan_list}"
    rm -f "${scan_list}"
    if [ -n "${scan_err}" ]; then
        echo "${scan_err}" >&2
        return 1
    fi
    return 0
}

verify_app_bundle_identity_if_exists() {
    local app_path="${1:-${APP_PATH}}"
    verify_no_symlink_if_exists "${app_path}"
    if [ ! -e "${app_path}" ]; then
        return 0
    fi
    if [ ! -d "${app_path}" ]; then
        echo "ERROR: ${app_path} exists and is not a directory" >&2
        exit 1
    fi
    local first_entry
    if ! first_entry="$(find "${app_path}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)"; then
        echo "ERROR: security boundary violation: failed inspecting ${app_path}" >&2
        exit 1
    fi
    [ -z "${first_entry}" ] && return 0

    local rel_app files_list matched_app=0 rline rtrim sub_rel
    if rel_app="$(resolve_pkg_receipt_rel_for_path "${app_path}")" && [ -n "${rel_app}" ]; then
        files_list="$(mktemp /tmp/cg-uninst-app-pkgfiles.XXXXXX)"
        if /usr/sbin/pkgutil --files com.claudeguard.pkg.core >"${files_list}" 2>/dev/null; then
            while IFS= read -r rline; do
                rtrim="${rline#/}"
                case "${rtrim}" in
                    "${rel_app}/"*)
                        sub_rel="${rtrim#"${rel_app}/"}"
                        if [ -e "${app_path}/${sub_rel}" ]; then
                            matched_app=1
                            break
                        fi
                        ;;
                esac
            done < "${files_list}"
        fi
        if [ "${matched_app}" -eq 1 ]; then
            local info_plist_r="${app_path}/Contents/Info.plist"
            local bid_r=""
            if [ ! -L "${info_plist_r}" ] && [ -f "${info_plist_r}" ]; then
                bid_r="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "${info_plist_r}" 2>/dev/null || true)"
            fi
            if [ -n "${bid_r}" ] && [ "${bid_r}" != "com.team.claude-guard" ]; then
                rm -f "${files_list}"
                echo "ERROR: security boundary violation: ${app_path} belongs to foreign bundle '${bid_r}'; refusing to remove" >&2
                exit 1
            fi
            if ! verify_app_bundle_receipt_entries_clean "${app_path}" "${rel_app}" "${files_list}"; then
                rm -f "${files_list}"
                exit 1
            fi
            rm -f "${files_list}"
            return 0
        fi
        rm -f "${files_list}"
    fi

    local info_plist="${app_path}/Contents/Info.plist"
    local bundle_id="" bundle_exe=""
    if [ ! -L "${info_plist}" ] && [ -f "${info_plist}" ]; then
        bundle_id="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "${info_plist}" 2>/dev/null || true)"
        bundle_exe="$(/usr/bin/plutil -extract CFBundleExecutable raw -o - "${info_plist}" 2>/dev/null || true)"
    fi
    if [ -n "${bundle_id}" ] && [ "${bundle_id}" != "com.team.claude-guard" ]; then
        echo "ERROR: security boundary violation: ${app_path} belongs to foreign bundle '${bundle_id}'; refusing to remove" >&2
        exit 1
    fi
    if [ "${bundle_id}" = "com.team.claude-guard" ] && [ "${bundle_exe}" = "claude-guard-ui" ] && is_valid_macos_macho_binary "${app_path}/Contents/MacOS/claude-guard-ui"; then
        verify_app_bundle_no_receipt_entries_clean "${app_path}" || exit 1
        return 0
    fi
    if verify_app_cleanup_transaction_for_path "${app_path}" "${SUPPORT_DIR}" "${DATA_DIR}"; then
        return 0
    fi

    echo "ERROR: security boundary violation: ${app_path} lacks verified Claude Guard bundle identity or bound pkg receipt; refusing to remove external directory" >&2
    exit 1
}

verify_app_cleanup_transaction_for_path() {
    local app_path="$1"
    local support_dir="${2:-${SUPPORT_DIR}}"
    local data_dir="${3:-${DATA_DIR}}"
    local marker_path="${support_dir}/.claude-guard-product-root"
    local tx_path="${data_dir}/.app-cleanup-tx"

    verify_no_symlink_if_exists "${app_path}"
    [ -d "${app_path}" ] || return 1
    verify_no_symlink_if_exists "${support_dir}"
    verify_no_symlink_if_exists "${data_dir}"
    verify_no_symlink_if_exists "${marker_path}"
    verify_no_symlink_if_exists "${tx_path}"
    [ -d "${support_dir}" ] && [ -d "${data_dir}" ] || return 1
    [ -f "${marker_path}" ] && [ -f "${tx_path}" ] || return 1

    verify_root_dir_component "${support_dir}" '^0$' 0 1 forbid_all
    verify_root_dir_component "${data_dir}" '^0$' 0 1 forbid_all
    verify_product_root_marker_exact "${marker_path}"
    verify_root_file_if_exists "${tx_path}" '^0$'

    local tx_mode tx_size
    tx_mode="$(/usr/bin/stat -f '%Mp%OLp' "${tx_path}")"
    case "${tx_mode}" in
        0600|0400) ;;
        *)
            echo "ERROR: security boundary violation: unexpected mode ${tx_mode} on ${tx_path}" >&2
            return 1
            ;;
    esac
    tx_size="$(/usr/bin/stat -f '%z' "${tx_path}")"
    if [ "${tx_size}" -le 0 ] || [ "${tx_size}" -gt 4096 ]; then
        return 1
    fi

    local app_real
    app_real="$(cd "${app_path}" && pwd -P)"
    if ! printf 'v=1\naction=remove-unreceipted-app\napp_path=%s\n' "${app_real}" | cmp -s - "${tx_path}"; then
        return 1
    fi

    verify_app_bundle_no_receipt_entries_clean "${app_path}" || return 1
    return 0
}

persist_app_cleanup_transaction_for_path() {
    local app_path="$1"
    local support_dir="${2:-${SUPPORT_DIR}}"
    local data_dir="${3:-${DATA_DIR}}"
    verify_no_symlink_if_exists "${support_dir}"
    if [ ! -d "${support_dir}" ]; then
        echo "ERROR: security boundary violation: cannot persist verifiable app cleanup transaction for ${app_path} without existing product root ${support_dir}" >&2
        return 1
    fi
    local marker_path="${support_dir}/.claude-guard-product-root"
    verify_no_symlink_if_exists "${marker_path}"
    if [ ! -e "${marker_path}" ]; then
        echo "ERROR: security boundary violation: cannot persist verifiable app cleanup transaction for ${app_path} without verified product marker ${marker_path}" >&2
        return 1
    fi
    verify_root_dir_component "${support_dir}" '^0$' 0 1 forbid_all
    verify_product_root_marker_exact "${marker_path}"
    verify_no_symlink_if_exists "${data_dir}"
    if [ ! -e "${data_dir}" ]; then
        mkdir -m 0700 "${data_dir}"
        chown -h root:wheel "${data_dir}"
        chmod -h 0700 "${data_dir}"
        chmod -N "${data_dir}" >/dev/null 2>&1 || true
    elif [ ! -d "${data_dir}" ]; then
        echo "ERROR: expected directory at ${data_dir}, found non-directory" >&2
        exit 1
    fi
    verify_root_dir_component "${data_dir}" '^0$' 0 1 forbid_all

    local app_real
    app_real="$(cd "${app_path}" && pwd -P)"
    case "${app_real}" in
        *$'\n'*|*$'\r'*)
            echo "ERROR: security boundary violation: newline in app path ${app_real}" >&2
            exit 1
            ;;
    esac
    local tx_path="${data_dir}/.app-cleanup-tx"
    verify_no_symlink_if_exists "${tx_path}"
    if [ -d "${tx_path}" ]; then
        echo "ERROR: expected regular file at ${tx_path}, found directory" >&2
        exit 1
    fi

    local attempt=0 rand_hex tmp_path=""
    while [ "${attempt}" -lt 16 ]; do
        rand_hex="$(LC_ALL=C /usr/bin/od -An -N12 -tx1 /dev/urandom | LC_ALL=C /usr/bin/tr -d ' \t\r\n')"
        if [ "${#rand_hex}" -ne 24 ]; then
            attempt=$((attempt + 1))
            continue
        fi
        tmp_path="${data_dir}/.claude-guard-protected.tmp.${rand_hex}"
        if ( umask 0177; set -C; printf 'v=1\naction=remove-unreceipted-app\napp_path=%s\n' "${app_real}" > "${tmp_path}" ) 2>/dev/null; then
            chown -h root:wheel "${tmp_path}"
            chmod -h 0600 "${tmp_path}"
            chmod -N "${tmp_path}" >/dev/null 2>&1 || true
            mv -f "${tmp_path}" "${tx_path}" || { rm -f "${tmp_path}"; exit 1; }
            verify_root_file_if_exists "${tx_path}" '^0$'
            return 0
        fi
        attempt=$((attempt + 1))
    done
    echo "ERROR: failed materializing app cleanup transaction at ${tx_path}" >&2
    exit 1
}

verify_app_bundle_if_exists() {
    local app_path="$1"
    verify_no_symlink_if_exists "${app_path}"
    if [ ! -e "${app_path}" ]; then
        return 0
    fi
    if [ ! -d "${app_path}" ]; then
        echo "ERROR: ${app_path} exists and is not a directory" >&2
        exit 1
    fi
    verify_root_dir_component "${app_path}" '^(0|80)$' 0
    local app_real scan_list scan_err=""
    app_real="$(cd "${app_path}" && pwd -P)"
    scan_list="$(mktemp /tmp/cg-uninst-app-scan.XXXXXX)"
    if ! find "${app_path}" -mindepth 1 -print0 >"${scan_list}"; then
        rm -f "${scan_list}"
        echo "ERROR: security boundary violation: failed enumerating ${app_path}" >&2
        exit 1
    fi
    while IFS= read -r -d '' entry; do
        local uid gid
        uid="$(/usr/bin/stat -f '%u' "${entry}")"
        gid="$(/usr/bin/stat -f '%g' "${entry}")"
        if [ "${uid}" -ne 0 ] || ! grep -Eq '^(0|80)$' < <(printf '%s' "${gid}"); then
            scan_err="ERROR: untrusted owner/group (${uid}:${gid}) inside ${app_path}: ${entry}"
            break
        fi
        if [ -L "${entry}" ]; then
            local link_dir link_dest dest_parent resolved_parent
            link_dir="$(/usr/bin/dirname "${entry}")"
            link_dest="$(readlink "${entry}")"
            case "${link_dest}" in
                /*)
                    scan_err="ERROR: absolute symlink inside ${app_path}: ${entry} -> ${link_dest}"
                    break
                    ;;
            esac
            dest_parent="$(/usr/bin/dirname -- "${link_dest}")"
            resolved_parent="$(cd "${link_dir}" 2>/dev/null && cd "${dest_parent}" 2>/dev/null && pwd -P || true)"
            if [ -z "${resolved_parent}" ]; then
                scan_err="ERROR: broken symlink inside ${app_path}: ${entry} -> ${link_dest}"
                break
            fi
            case "${resolved_parent}" in
                "${app_real}"|"${app_real}/"*) ;;
                *)
                    scan_err="ERROR: escaping symlink inside ${app_path}: ${entry} -> ${resolved_parent}"
                    break
                    ;;
            esac
        elif [ -d "${entry}" ] || [ -f "${entry}" ]; then
            local mode_oct mode_dec
            mode_oct="$(/usr/bin/stat -f '%OLp' "${entry}")"
            mode_dec=$((8#${mode_oct}))
            if [ $((mode_dec & 0022)) -ne 0 ]; then
                scan_err="ERROR: writable entry inside ${app_path} (mode=${mode_oct}): ${entry}"
                break
            fi
            check_no_allow_acl "${entry}"
        else
            scan_err="ERROR: special file inside ${app_path}: ${entry}"
            break
        fi
    done < "${scan_list}"
    rm -f "${scan_list}"
    if [ -n "${scan_err}" ]; then
        echo "${scan_err}" >&2
        exit 1
    fi
    verify_app_bundle_identity_if_exists "${app_path}"
}

verify_product_root_marker_exact() {
    local marker_path="$1"
    verify_no_symlink_if_exists "${marker_path}"
    if [ ! -f "${marker_path}" ]; then
        echo "ERROR: expected regular file for product marker at ${marker_path}" >&2
        exit 1
    fi
    verify_root_file_if_exists "${marker_path}" '^0$'
    local mode_oct
    mode_oct="$(/usr/bin/stat -f '%Mp%OLp' "${marker_path}")"
    case "${mode_oct}" in
        0600|0400) ;;
        *)
            echo "ERROR: overly permissive or unexpected mode on product marker ${marker_path} (mode=${mode_oct}, expected 0600/0400)" >&2
            exit 1
            ;;
    esac
    if ! printf 'claude-guard-product-root-v1\n' | cmp -s - "${marker_path}"; then
        echo "ERROR: invalid or unrecognized Claude Guard product marker content at ${marker_path}" >&2
        exit 1
    fi
}

verify_pkg_receipt_bound_to_root() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local rel_support files_list matched=0 line trimmed
    rel_support="$(resolve_pkg_receipt_rel_for_path "${support_dir}")" || return 1
    [ -n "${rel_support}" ] || return 1
    files_list="$(mktemp /tmp/cg-uninst-pkgfiles.XXXXXX)"
    if ! /usr/sbin/pkgutil --files com.claudeguard.pkg.core >"${files_list}" 2>/dev/null; then
        rm -f "${files_list}"
        return 1
    fi
    while IFS= read -r line; do
        trimmed="${line#/}"
        if [ "${trimmed}" = "${rel_support}/bin/claude-guard-service" ] && is_valid_macos_macho_binary "${support_dir}/bin/claude-guard-service"; then
            matched=1
            break
        fi
        if [ "${trimmed}" = "${rel_support}/bin/mihomo" ] && is_valid_macos_macho_binary "${support_dir}/bin/mihomo"; then
            matched=1
            break
        fi
    done < "${files_list}"
    rm -f "${files_list}"
    [ "${matched}" -eq 1 ]
}

is_exact_hex24_temp_name() {
    local name="$1"
    local prefix="$2"
    local suffix=""
    case "${name}" in
        "${prefix}"*) suffix="${name#"${prefix}"}" ;;
        *) return 1 ;;
    esac
    local old_lc_all="${LC_ALL-}"
    local had_lc_all="${LC_ALL+set}"
    LC_ALL=C
    local ok=1
    if [ "${#suffix}" -eq 24 ]; then
        case "${suffix}" in
            *[!0-9a-f]*) ok=1 ;;
            *) ok=0 ;;
        esac
    fi
    if [ -n "${had_lc_all}" ]; then
        LC_ALL="${old_lc_all}"
    else
        unset LC_ALL
    fi
    return "${ok}"
}

verify_sip_system_tool() {
    local tool_path="$1"
    [ -n "${tool_path}" ] && [ -e "${tool_path}" ] && [ -x "${tool_path}" ] || return 1
    case "${tool_path}" in
        /System/*) ;;
        *) return 1 ;;
    esac
    local walk="${tool_path}" uid gid mode_oct mode_dec ssv_restricted_seen=0 comp_flags
    while [ "${walk}" != "/" ]; do
        [ -e "${walk}" ] || [ -L "${walk}" ] || return 1
        uid="$(/usr/bin/stat -f '%u' "${walk}" 2>/dev/null || echo 99999)"
        gid="$(/usr/bin/stat -f '%g' "${walk}" 2>/dev/null || echo 99999)"
        mode_oct="$(/usr/bin/stat -f '%OLp' "${walk}" 2>/dev/null || echo 777)"
        mode_dec=$((8#${mode_oct}))
        [ "${uid}" -eq 0 ] && [ "${gid}" -eq 0 ] && [ $((mode_dec & 0022)) -eq 0 ] || return 1
        comp_flags="$(/usr/bin/stat -f '%Xf' "${walk}" 2>/dev/null || echo 0)"
        if [ "${walk}" != "/System" ] && [ $((16#${comp_flags} & 0x80000)) -ne 0 ]; then
            ssv_restricted_seen=1
        fi
        walk="$(/usr/bin/dirname "${walk}")"
    done
    local tool_dir tool_base resolved_dir resolved_tool
    tool_dir="$(/usr/bin/dirname "${tool_path}")"
    tool_base="$(/usr/bin/basename "${tool_path}")"
    resolved_dir="$(cd "${tool_dir}" 2>/dev/null && pwd -P)" || return 1
    resolved_tool="${resolved_dir}/${tool_base}"
    [ ! -L "${resolved_tool}" ] && [ -f "${resolved_tool}" ] && [ -x "${resolved_tool}" ] || return 1
    case "${resolved_tool}" in
        /System/*) ;;
        *) return 1 ;;
    esac
    walk="${resolved_tool}"
    while [ "${walk}" != "/" ]; do
        uid="$(/usr/bin/stat -f '%u' "${walk}" 2>/dev/null || echo 99999)"
        gid="$(/usr/bin/stat -f '%g' "${walk}" 2>/dev/null || echo 99999)"
        mode_oct="$(/usr/bin/stat -f '%OLp' "${walk}" 2>/dev/null || echo 777)"
        mode_dec=$((8#${mode_oct}))
        [ "${uid}" -eq 0 ] && [ "${gid}" -eq 0 ] || return 1
        if [ $((mode_dec & 0022)) -ne 0 ]; then
            if [ "${walk}" = "/System/Volumes/Preboot/Cryptexes" ]; then
                case "${resolved_tool}" in
                    /System/Volumes/Preboot/Cryptexes/OS/System/*) ;;
                    *) return 1 ;;
                esac
                [ ! -L "${walk}" ] && [ -d "${walk}" ] || return 1
                local cryptex_os="/System/Volumes/Preboot/Cryptexes/OS"
                [ ! -L "${cryptex_os}" ] && [ -d "${cryptex_os}" ] || return 1
                local os_uid os_gid os_mode os_flags ssv_cx_flags ssv_cx_real
                os_uid="$(/usr/bin/stat -f '%u' "${cryptex_os}" 2>/dev/null || echo 99999)"
                os_gid="$(/usr/bin/stat -f '%g' "${cryptex_os}" 2>/dev/null || echo 99999)"
                os_mode="$(/usr/bin/stat -f '%OLp' "${cryptex_os}" 2>/dev/null || echo 777)"
                os_flags="$(/usr/bin/stat -f '%Xf' "${cryptex_os}" 2>/dev/null || echo 0)"
                [ "${os_uid}" -eq 0 ] && [ "${os_gid}" -eq 0 ] && [ $((8#${os_mode} & 0022)) -eq 0 ] || return 1
                [ $((16#${os_flags} & 0x100000)) -ne 0 ] || return 1
                ssv_cx_flags="$(/usr/bin/stat -f '%Xf' "/System/Cryptexes/OS" 2>/dev/null || echo 0)"
                [ $((16#${ssv_cx_flags} & 0x80000)) -ne 0 ] || return 1
                ssv_cx_real="$(cd "/System/Cryptexes/OS" 2>/dev/null && pwd -P || true)"
                [ "${ssv_cx_real}" = "${cryptex_os}" ] || return 1
            else
                return 1
            fi
        fi
        walk="$(/usr/bin/dirname "${walk}")"
    done
    local flags_hex parent_flags_hex
    flags_hex="$(/usr/bin/stat -f '%Xf' "${resolved_tool}" 2>/dev/null || echo 0)"
    parent_flags_hex="$(/usr/bin/stat -f '%Xf' "${resolved_dir}" 2>/dev/null || echo 0)"
    # 0x80000 = SF_RESTRICTED (SIP protected)
    if [ $((16#${flags_hex} & 0x80000)) -eq 0 ] || [ $((16#${parent_flags_hex} & 0x80000)) -eq 0 ]; then
        case "${resolved_tool}" in
            /System/Volumes/Preboot/Cryptexes/OS/System/*|/System/Cryptexes/OS/System/*) ;;
            *) return 1 ;;
        esac
        [ "${ssv_restricted_seen}" -eq 1 ] || return 1
        local cx_flags cs_bin="/usr/bin/codesign" cs_uid cs_gid cs_mode cs_flags cs_dir_flags
        cx_flags="$(/usr/bin/stat -f '%Xf' "/System/Cryptexes/OS" 2>/dev/null || echo 0)"
        [ $((16#${cx_flags} & 0x80000)) -ne 0 ] || return 1
        [ ! -L "${cs_bin}" ] && [ -f "${cs_bin}" ] && [ -x "${cs_bin}" ] || return 1
        cs_uid="$(/usr/bin/stat -f '%u' "${cs_bin}" 2>/dev/null || echo 99999)"
        cs_gid="$(/usr/bin/stat -f '%g' "${cs_bin}" 2>/dev/null || echo 99999)"
        cs_mode="$(/usr/bin/stat -f '%OLp' "${cs_bin}" 2>/dev/null || echo 777)"
        cs_flags="$(/usr/bin/stat -f '%Xf' "${cs_bin}" 2>/dev/null || echo 0)"
        cs_dir_flags="$(/usr/bin/stat -f '%Xf' "/usr/bin" 2>/dev/null || echo 0)"
        [ "${cs_uid}" -eq 0 ] && [ "${cs_gid}" -eq 0 ] && [ $((8#${cs_mode} & 0022)) -eq 0 ] || return 1
        [ $((16#${cs_flags} & 0x80000)) -ne 0 ] && [ $((16#${cs_dir_flags} & 0x80000)) -ne 0 ] || return 1
        "${cs_bin}" --verify --strict -R='anchor apple' "${resolved_tool}" >/dev/null 2>&1 || return 1
    fi
    printf '%s\n' "${resolved_tool}"
}

verify_static_root_service_binary() {
    local svc_bin="$1"
    is_valid_macos_macho_binary "${svc_bin}" || return 1
    local uid gid mode_oct mode_dec
    uid="$(/usr/bin/stat -f '%u' "${svc_bin}")"
    gid="$(/usr/bin/stat -f '%g' "${svc_bin}")"
    mode_oct="$(/usr/bin/stat -f '%OLp' "${svc_bin}")"
    mode_dec=$((8#${mode_oct}))
    [ "${uid}" -eq 0 ] && [ "${gid}" -eq 0 ] && [ $((mode_dec & 0022)) -eq 0 ] || return 1
    local acl_lines
    acl_lines="$(inspect_extended_acl_lines "${svc_bin}")"
    if grep -Eq '[^[:space:]]' <<< "${acl_lines}"; then
        return 1
    fi
    return 0
}

verify_launchdaemon_bound_to_root() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local canon_support target_svc plist_candidate prog0 prog_dir prog_real
    canon_support="$(cd "${support_dir}" 2>/dev/null && pwd -P || true)"
    [ -n "${canon_support}" ] || return 1
    target_svc="${canon_support}/bin/claude-guard-service"
    for plist_candidate in "${PLIST_PATH}" "${LEGACY_PLIST_PATH}"; do
        [ -L "${plist_candidate}" ] && continue
        [ -f "${plist_candidate}" ] || continue
        local uid gid mode_oct mode_dec acl_lines
        uid="$(/usr/bin/stat -f '%u' "${plist_candidate}")"
        gid="$(/usr/bin/stat -f '%g' "${plist_candidate}")"
        mode_oct="$(/usr/bin/stat -f '%OLp' "${plist_candidate}")"
        mode_dec=$((8#${mode_oct}))
        [ "${uid}" -eq 0 ] && [ "${gid}" -eq 0 ] && [ $((mode_dec & 0022)) -eq 0 ] || continue
        acl_lines="$(inspect_extended_acl_lines "${plist_candidate}")"
        if grep -Eq '[^[:space:]]' <<< "${acl_lines}"; then
            continue
        fi
        prog0="$(/usr/bin/plutil -extract ProgramArguments.0 raw -o - "${plist_candidate}" 2>/dev/null || true)"
        [ -n "${prog0}" ] || continue
        prog_dir="$(/usr/bin/dirname "${prog0}")"
        prog_real="$(cd "${prog_dir}" 2>/dev/null && pwd -P || true)"
        if [ -n "${prog_real}" ] && [ "${prog_real}/$(/usr/bin/basename "${prog0}")" = "${target_svc}" ]; then
            if verify_static_root_service_binary "${support_dir}/bin/claude-guard-service"; then
                return 0
            fi
        fi
    done
    return 1
}

verify_pinned_official_assets_in_root() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local mihomo_bin="${support_dir}/bin/mihomo"
    local geoip_file="${support_dir}/data/geoip.metadb"
    local geosite_file="${support_dir}/data/geosite.dat"
    verify_static_root_service_binary "${support_dir}/bin/claude-guard-service" || return 1
    verify_static_root_service_binary "${mihomo_bin}" || return 1
    [ ! -L "${geoip_file}" ] && [ -f "${geoip_file}" ] || return 1
    [ ! -L "${geosite_file}" ] && [ -f "${geosite_file}" ] || return 1
    local pfx="__"
    local pinned_mihomo="__PINNED_MIHOMO_SHA256__"
    local mihomo_arm64="a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
    local mihomo_amd64="47e7907accf265c611d7a16ff1e922b25c080bb18f42de7d51f6714ac52065f9"
    local pinned_geoip="__PINNED_GEOIP_SHA256__"
    [ "${pinned_geoip}" = "${pfx}PINNED_GEOIP_SHA256__" ] && pinned_geoip="4fdca2eb5c8a8f90734b606ec37e83fd4a08076a9cd2e29f9ac26a9f99078527"
    local pinned_geosite="__PINNED_GEOSITE_SHA256__"
    [ "${pinned_geosite}" = "${pfx}PINNED_GEOSITE_SHA256__" ] && pinned_geosite="65252ad08ae26b88b95e49b5fdf3f0dde7ff096eb39406372c8d8149cccf62e2"
    local actual_mihomo actual_geoip actual_geosite
    actual_mihomo="$(/usr/bin/shasum -a 256 "${mihomo_bin}" 2>/dev/null | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
    actual_geoip="$(/usr/bin/shasum -a 256 "${geoip_file}" 2>/dev/null | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
    actual_geosite="$(/usr/bin/shasum -a 256 "${geosite_file}" 2>/dev/null | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
    if [ "${pinned_mihomo}" != "${pfx}PINNED_MIHOMO_SHA256__" ] && [ -n "${pinned_mihomo}" ]; then
        if [ "${actual_mihomo}" != "${pinned_mihomo}" ] && [ "${actual_mihomo}" != "${mihomo_arm64}" ] && [ "${actual_mihomo}" != "${mihomo_amd64}" ]; then
            return 1
        fi
    elif [ "${actual_mihomo}" != "${mihomo_arm64}" ] && [ "${actual_mihomo}" != "${mihomo_amd64}" ]; then
        return 1
    fi
    [ "${actual_geoip}" = "${pinned_geoip}" ] && [ "${actual_geosite}" = "${pinned_geosite}" ]
}

verify_signed_teamkey_for_trust_root() {
    local tk_path="$1"
    local trusted_pubkey_b64="${2:-}"
    if [ -z "${trusted_pubkey_b64}" ]; then
        trusted_pubkey_b64="$(resolve_trusted_admin_pubkey_b64 2>/dev/null)" || return 1
    fi
    verify_no_symlink_if_exists "${tk_path}"
    [ -f "${tk_path}" ] || return 1
    local tk_size
    tk_size="$(/usr/bin/stat -f '%z' "${tk_path}" 2>/dev/null || echo 0)"
    [ "${tk_size}" -gt 0 ] && [ "${tk_size}" -le 1048576 ] || return 1
    local jsc_bin
    jsc_bin="$(verify_sip_system_tool "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc")" || return 1
    local js_code
    read -r -d '' js_code <<'JS' || true
(function(cliArgs) {
  const M64 = (1n << 64n) - 1n;
  function rotr(x, n) { return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64; }
  const K = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ];
  function sha512(bytes) {
    const bitLen = BigInt(bytes.length) * 8n;
    const rem = (bytes.length + 17) % 128;
    const zeroPad = rem === 0 ? 0 : 128 - rem;
    const total = bytes.length + 1 + zeroPad + 16;
    const buf = new Uint8Array(total);
    buf.set(bytes, 0);
    buf[bytes.length] = 0x80;
    let bl = bitLen;
    for (let i = 0; i < 16; i++) { buf[total - 1 - i] = Number(bl & 0xffn); bl >>= 8n; }
    let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn, h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
    let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn, h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
    const W = new Array(80);
    for (let off = 0; off < total; off += 128) {
      for (let i = 0; i < 16; i++) {
        let v = 0n;
        for (let b = 0; b < 8; b++) v = (v << 8n) | BigInt(buf[off + i * 8 + b]);
        W[i] = v;
      }
      for (let i = 16; i < 80; i++) {
        const s0 = rotr(W[i - 15], 1) ^ rotr(W[i - 15], 8) ^ (W[i - 15] >> 7n);
        const s1 = rotr(W[i - 2], 19) ^ rotr(W[i - 2], 61) ^ (W[i - 2] >> 6n);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & M64;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 80; i++) {
        const S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const ch = (e & f) ^ ((~e & M64) & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) & M64;
        const S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & M64;
        h = g; g = f; f = e; e = (d + t1) & M64;
        d = c; c = b; b = a; a = (t1 + t2) & M64;
      }
      h0 = (h0 + a) & M64; h1 = (h1 + b) & M64; h2 = (h2 + c) & M64; h3 = (h3 + d) & M64;
      h4 = (h4 + e) & M64; h5 = (h5 + f) & M64; h6 = (h6 + g) & M64; h7 = (h7 + h) & M64;
    }
    const out = new Uint8Array(64);
    const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (let i = 0; i < 8; i++) {
      let v = hs[i];
      for (let b = 7; b >= 0; b--) { out[i * 8 + b] = Number(v & 0xffn); v >>= 8n; }
    }
    return out;
  }
  function modPow(base, exp, mod) {
    let res = 1n, b = ((base % mod) + mod) % mod, e = exp;
    while (e > 0n) { if (e & 1n) res = (res * b) % mod; b = (b * b) % mod; e >>= 1n; }
    return res;
  }
  function invMod(x, mod) { return modPow(x, mod - 2n, mod); }
  const q = (1n << 255n) - 19n;
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const d = ((-121665n * invMod(121666n, q)) % q + q) % q;
  const I = modPow(2n, (q - 1n) >> 2n, q);
  function xrecover(y) {
    const yy = (y * y) % q;
    const xx = (((yy - 1n + q) % q) * invMod((d * yy + 1n) % q, q)) % q;
    let x = modPow(xx, (q + 3n) >> 3n, q);
    if ((x * x - xx) % q !== 0n) x = (x * I) % q;
    if ((x & 1n) !== 0n) x = q - x;
    return x;
  }
  const By = (4n * invMod(5n, q)) % q;
  const Bx = xrecover(By);
  const B = [Bx, By, 1n, (Bx * By) % q];
  function edAdd(P, Q) {
    const [x1, y1, z1, t1] = P, [x2, y2, z2, t2] = Q;
    const A = ((y1 - x1 + q) * (y2 - x2 + q)) % q;
    const B_ = ((y1 + x1) * (y2 + x2)) % q;
    const C = (t1 * 2n * d % q * t2) % q;
    const D = (z1 * 2n * z2) % q;
    const E = (B_ - A + q) % q;
    const F = (D - C + q) % q;
    const G = (D + C) % q;
    const H = (B_ + A) % q;
    return [(E * F) % q, (G * H) % q, (F * G) % q, (E * H) % q];
  }
  function scalarmult(P, e) {
    let R = [0n, 1n, 1n, 0n], Q = P, k = e;
    while (k > 0n) { if (k & 1n) R = edAdd(R, Q); Q = edAdd(Q, Q); k >>= 1n; }
    return R;
  }
  function intLE(bytes) {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  }
  function encodePoint(P) {
    const zi = invMod(P[2], q);
    const x = (P[0] * zi) % q;
    const y = (P[1] * zi) % q;
    let n = y | ((x & 1n) << 255n);
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { out[i] = Number(n & 0xffn); n >>= 8n; }
    return out;
  }
  function decodePoint(bytes) {
    if (bytes.length !== 32) return null;
    const y = intLE(bytes) & ((1n << 255n) - 1n);
    if (y >= q) return null;
    const signBit = (bytes[31] >> 7) & 1;
    const yy = (y * y) % q;
    const u = (yy - 1n + q) % q;
    const v = (d * yy + 1n) % q;
    let x = (u * modPow(v, 3n, q) % q * modPow((u * modPow(v, 7n, q)) % q, (q - 5n) >> 3n, q)) % q;
    const vx2 = (v * x % q * x) % q;
    if (vx2 !== u) {
      if (vx2 === ((-u % q) + q) % q) x = (x * I) % q;
      else return null;
    }
    if (x === 0n && signBit === 1) return null;
    if (Number(x & 1n) !== signBit) x = q - x;
    return [x, y, 1n, (x * y) % q];
  }
  function bytesEq(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= (a[i] ^ b[i]);
    return diff === 0;
  }
  function isSmallOrder(P) {
    const Q = scalarmult(P, 8n);
    const enc = encodePoint(Q);
    const id = new Uint8Array(32); id[0] = 1;
    return bytesEq(enc, id);
  }
  function verifyStrict(pk, msg, sig) {
    if (pk.length !== 32 || sig.length !== 64) return false;
    const A = decodePoint(pk);
    const rBytes = sig.slice(0, 32);
    const R = decodePoint(rBytes);
    const s = intLE(sig.slice(32, 64));
    if (!A || !R || s >= L) return false;
    if (isSmallOrder(A) || isSmallOrder(R)) return false;
    if (!bytesEq(encodePoint(A), pk) || !bytesEq(encodePoint(R), rBytes)) return false;
    const hIn = new Uint8Array(64 + msg.length);
    hIn.set(rBytes, 0); hIn.set(pk, 32); hIn.set(msg, 64);
    const h = intLE(sha512(hIn)) % L;
    const lhs1 = encodePoint(scalarmult(B, s));
    const rhs1Pt = edAdd(R, scalarmult(A, h));
    const rhs1 = encodePoint(rhs1Pt);
    if (!bytesEq(lhs1, rhs1)) return false;
    const lhs8 = encodePoint(scalarmult(B, 8n * s));
    const rhs8 = encodePoint(scalarmult(rhs1Pt, 8n));
    return bytesEq(lhs8, rhs8);
  }
  const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_LUT = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHA.length; i++) B64_LUT[B64_ALPHA.charCodeAt(i)] = i;
  function decodeBase64Strict(str) {
    if (typeof str !== "string") throw new Error("b64");
    const s = str; // R11 P3: no trim; match Rust strict envelope Base64 decoding (any leading/trailing whitespace is rejected)
    if (s.length === 0 || (s.length % 4) !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("b64fmt");
    const pad = s.endsWith("==") ? 2 : (s.endsWith("=") ? 1 : 0);
    if (pad > 0 && s.indexOf("=") < s.length - pad) throw new Error("b64pad");
    const outLen = (s.length / 4) * 3 - pad;
    const out = new Uint8Array(outLen);
    let oi = 0;
    for (let i = 0; i < s.length; i += 4) {
      const c0 = B64_LUT[s.charCodeAt(i)];
      const c1 = B64_LUT[s.charCodeAt(i + 1)];
      const isLast = (i + 4 === s.length);
      const c2 = (isLast && pad >= 2) ? 0 : B64_LUT[s.charCodeAt(i + 2)];
      const c3 = (isLast && pad >= 1) ? 0 : B64_LUT[s.charCodeAt(i + 3)];
      if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) throw new Error("b64char");
      if (isLast && pad === 2 && (c1 & 0x0f) !== 0) throw new Error("b64canon");
      if (isLast && pad === 1 && (c2 & 0x03) !== 0) throw new Error("b64canon");
      const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
      out[oi++] = (n >>> 16) & 0xff;
      if (oi < outLen) out[oi++] = (n >>> 8) & 0xff;
      if (oi < outLen) out[oi++] = n & 0xff;
    }
    return out;
  }
  function decodeUtf8(bytes) {
    let out = "", i = 0;
    while (i < bytes.length) {
      const b0 = bytes[i++];
      if (b0 < 0x80) { out += String.fromCharCode(b0); }
      else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
        const b1 = bytes[i++]; if ((b1 & 0xc0) !== 0x80) throw new Error("utf8");
        const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f); if (cp < 0x80) throw new Error("utf8");
        out += String.fromCharCode(cp);
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
        const b1 = bytes[i++], b2 = bytes[i++];
        if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) throw new Error("utf8");
        const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) throw new Error("utf8");
        out += String.fromCharCode(cp);
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
        const b1 = bytes[i++], b2 = bytes[i++], b3 = bytes[i++];
        if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) throw new Error("utf8");
        const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
        if (cp < 0x10000 || cp > 0x10ffff) throw new Error("utf8");
        const u = cp - 0x10000;
        out += String.fromCharCode(0xd800 | (u >> 10), 0xdc00 | (u & 0x3ff));
      } else throw new Error("utf8");
    }
    return out;
  }
  function pushBe32(arr, off, val) {
    arr[off] = (val >>> 24) & 0xff; arr[off + 1] = (val >>> 16) & 0xff;
    arr[off + 2] = (val >>> 8) & 0xff; arr[off + 3] = val & 0xff;
  }

  const tkPath = cliArgs[0], pkB64 = cliArgs[1];
  const pkBytes = decodeBase64Strict(pkB64);
  if (pkBytes.length !== 32) throw new Error("pklen");
  const raw = read(tkPath, "binary");
  const env = JSON.parse(decodeUtf8(raw));
  if (!env || typeof env !== "object" || Array.isArray(env) || env.v !== 1 || typeof env.v !== "number") throw new Error("v");
  const nonce = decodeBase64Strict(env.nonce);
  const ct = decodeBase64Strict(env.ciphertext);
  const sig = decodeBase64Strict(env.signature);
  if (nonce.length !== 12 || ct.length < 16 || sig.length !== 64) throw new Error("len");
  const dom = "claude-guard.teamkey.v1\0";
  const msg = new Uint8Array(dom.length + 12 + nonce.length + ct.length);
  for (let i = 0; i < dom.length; i++) msg[i] = dom.charCodeAt(i);
  let off = dom.length;
  pushBe32(msg, off, 1); off += 4;
  pushBe32(msg, off, nonce.length); off += 4;
  msg.set(nonce, off); off += nonce.length;
  pushBe32(msg, off, ct.length); off += 4;
  msg.set(ct, off);
  if (!verifyStrict(pkBytes, msg, sig)) throw new Error("sig");
  })(typeof arguments !== "undefined" ? arguments : []);
JS
    /usr/bin/env -i LC_ALL=C PATH=/bin:/usr/bin:/usr/sbin "${jsc_bin}" -e "${js_code}" -- "${tk_path}" "${trusted_pubkey_b64}" >/dev/null 2>&1
}

verify_known_support_tree_entries() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local scan_list scan_err="" entry rel
    scan_list="$(mktemp /tmp/cg-uninst-known-scan.XXXXXX)"
    if ! find "${support_dir}" -mindepth 1 -print0 >"${scan_list}"; then
        rm -f "${scan_list}"
        echo "ERROR: security boundary violation: failed enumerating ${support_dir}" >&2
        exit 1
    fi
    while IFS= read -r -d '' entry; do
        if [ -L "${entry}" ]; then
            scan_err="ERROR: security boundary violation: unexpected symlink inside ${support_dir}: ${entry}"
            break
        fi
        rel="${entry#"${support_dir}/"}"
        if [ -d "${entry}" ]; then
            case "${rel}" in
                bin|data|scripts) ;;
                *)
                    scan_err="ERROR: security boundary violation: unexpected subdirectory '${rel}' inside ${support_dir}"
                    break
                    ;;
            esac
        elif [ -f "${entry}" ]; then
            case "${rel}" in
                .claude-guard-product-root|teamkey.bin|ipc-handshake.token|bin/claude-guard-service|bin/mihomo|data/geoip.metadb|data/geosite.dat|data/runtime.yaml|data/mihomo.state.json|data/managed-network-state.json|data/cache.db|data/.app-cleanup-tx|scripts/uninstall.sh) ;;
                data/runtime.yaml.tmp.*)
                    is_exact_hex24_temp_name "${rel}" "data/runtime.yaml.tmp." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                data/.claude-guard-protected.tmp.*)
                    is_exact_hex24_temp_name "${rel}" "data/.claude-guard-protected.tmp." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                data/.managed-network-state.tmp.*)
                    is_exact_hex24_temp_name "${rel}" "data/.managed-network-state.tmp." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                .cg-hs-token.*)
                    is_exact_hex24_temp_name "${rel}" ".cg-hs-token." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                .claude-guard-protected.tmp.*)
                    is_exact_hex24_temp_name "${rel}" ".claude-guard-protected.tmp." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                .cg-root-marker.*)
                    is_exact_hex24_temp_name "${rel}" ".cg-root-marker." || scan_err="ERROR: security boundary violation: invalid temp filename '${rel}' inside ${support_dir}"
                    ;;
                *)
                    scan_err="ERROR: security boundary violation: unexpected unknown file '${rel}' inside ${support_dir}; refusing to uninstall or delete mixed directory"
                    ;;
            esac
            [ -n "${scan_err}" ] && break
        else
            scan_err="ERROR: security boundary violation: unexpected non-regular entry '${rel}' inside ${support_dir}"
            break
        fi
    done < "${scan_list}"
    rm -f "${scan_list}"
    if [ -n "${scan_err}" ]; then
        echo "${scan_err}" >&2
        exit 1
    fi
}

verify_unmarked_legacy_support_proof() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local trusted_pubkey_b64="${2:-}"
    if verify_pkg_receipt_bound_to_root "${support_dir}"; then
        return 0
    fi
    if verify_launchdaemon_bound_to_root "${support_dir}"; then
        return 0
    fi
    if verify_static_root_service_binary "${support_dir}/bin/claude-guard-service"; then
        if [ -z "${trusted_pubkey_b64}" ]; then
            trusted_pubkey_b64="$(resolve_trusted_admin_pubkey_b64 2>/dev/null || true)"
        fi
        if [ -n "${trusted_pubkey_b64}" ] && verify_signed_teamkey_for_trust_root "${support_dir}/teamkey.bin" "${trusted_pubkey_b64}"; then
            return 0
        fi
        if verify_pinned_official_assets_in_root "${support_dir}"; then
            return 0
        fi
    fi
    return 1
}

ensure_product_root_marker_for_uninstall() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    verify_no_symlink_if_exists "${support_dir}"
    [ -d "${support_dir}" ] || return 0
    local first_entry
    first_entry="$(find "${support_dir}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)"
    [ -n "${first_entry}" ] || return 0

    local marker_path="${support_dir}/.claude-guard-product-root"
    verify_no_symlink_if_exists "${marker_path}"
    if [ -e "${marker_path}" ]; then
        verify_product_root_marker_exact "${marker_path}"
        return 0
    fi

    # Solidify verified legacy/receipt/LaunchDaemon proof into durable marker BEFORE unloading/deleting
    # plists, binaries, or child directories so any downstream failure remains safely retryable.
    local attempt=0 rand_hex tmp_path=""
    while [ "${attempt}" -lt 16 ]; do
        rand_hex="$(LC_ALL=C /usr/bin/od -An -N12 -tx1 /dev/urandom | LC_ALL=C /usr/bin/tr -d ' \t\r\n')"
        if [ "${#rand_hex}" -ne 24 ]; then
            attempt=$((attempt + 1))
            continue
        fi
        tmp_path="${support_dir}/.cg-root-marker.${rand_hex}"
        if ( umask 0177; set -C; printf 'claude-guard-product-root-v1\n' > "${tmp_path}" ) 2>/dev/null; then
            chown -h root:wheel "${tmp_path}" 2>/dev/null || true
            chmod -h 0600 "${tmp_path}"
            mv -f "${tmp_path}" "${marker_path}" || { rm -f "${tmp_path}"; return 1; }
            verify_product_root_marker_exact "${marker_path}"
            return 0
        fi
        attempt=$((attempt + 1))
    done
    echo "ERROR: failed materializing product root marker inside ${support_dir}" >&2
    return 1
}

prune_support_volatile_artifacts() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    verify_no_symlink_if_exists "${support_dir}"
    if [ ! -e "${support_dir}" ]; then
        return 0
    fi
    if [ ! -d "${support_dir}" ]; then
        echo "ERROR: expected directory at ${support_dir}, found non-directory" >&2
        exit 1
    fi
    verify_known_support_tree_entries "${support_dir}"

    local rel tmp_entry
    # Remove runtime/generated volatile files and temps first, strictly retaining all
    # ownership proof files (.claude-guard-product-root, teamkey.bin, binaries, pinned assets)
    # until every peripheral/log/app/service step completes.
    for rel in \
        "ipc-handshake.token" \
        "data/runtime.yaml" \
        "data/mihomo.state.json" \
        "data/managed-network-state.json" \
        "data/cache.db"; do
        if [ -e "${support_dir}/${rel}" ]; then
            rm -f "${support_dir}/${rel}"
        fi
    done
    local rm_list
    rm_list="$(mktemp /tmp/cg-uninst-rm-temps.XXXXXX)"
    find "${support_dir}" -mindepth 1 -type f -print0 >"${rm_list}"
    while IFS= read -r -d '' tmp_entry; do
        verify_no_symlink_if_exists "${tmp_entry}"
        rel="${tmp_entry#"${support_dir}/"}"
        if is_exact_hex24_temp_name "${rel}" ".cg-hs-token." || \
           is_exact_hex24_temp_name "${rel}" ".claude-guard-protected.tmp." || \
           is_exact_hex24_temp_name "${rel}" ".cg-root-marker." || \
           is_exact_hex24_temp_name "${rel}" "data/runtime.yaml.tmp." || \
           is_exact_hex24_temp_name "${rel}" "data/.claude-guard-protected.tmp." || \
           is_exact_hex24_temp_name "${rel}" "data/.managed-network-state.tmp."; then
            rm -f "${tmp_entry}"
        fi
    done < "${rm_list}"
    rm -f "${rm_list}"
}

remove_known_claude_guard_support_tree() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    verify_no_symlink_if_exists "${support_dir}"
    if [ ! -e "${support_dir}" ]; then
        return 0
    fi
    if [ ! -d "${support_dir}" ]; then
        echo "ERROR: expected directory at ${support_dir}, found non-directory" >&2
        exit 1
    fi
    prune_support_volatile_artifacts "${support_dir}"

    # Remove child binaries, assets, teamkey, and companion uninstall script BEFORE removing subdirs
    # and strictly remove .claude-guard-product-root ONLY after all subdirs & children are deleted.
    local rel
    for rel in \
        "data/geoip.metadb" \
        "data/geosite.dat" \
        "bin/mihomo" \
        "scripts/uninstall.sh" \
        "teamkey.bin" \
        "bin/claude-guard-service"; do
        if [ -e "${support_dir}/${rel}" ]; then
            rm -f "${support_dir}/${rel}"
        fi
    done
    local tx_file="${support_dir}/data/.app-cleanup-tx"
    verify_no_symlink_if_exists "${tx_file}"
    if [ -e "${tx_file}" ]; then
        verify_root_file_if_exists "${tx_file}" '^0$'
        local recorded_app
        recorded_app="$(sed -n 's/^app_path=//p' "${tx_file}" | head -n 1 || true)"
        if [ -n "${recorded_app}" ] && { [ -e "${recorded_app}" ] || [ -L "${recorded_app}" ]; }; then
            echo "ERROR: refusing to remove ${tx_file} while recorded app bundle ${recorded_app} still exists" >&2
            exit 1
        fi
        rm -f "${tx_file}"
    fi
    local sub
    for sub in "bin" "data" "scripts"; do
        if [ -d "${support_dir}/${sub}" ]; then
            rmdir "${support_dir}/${sub}"
        fi
    done
    if [ -e "${support_dir}/.claude-guard-product-root" ]; then
        rm -f "${support_dir}/.claude-guard-product-root"
    fi
    rmdir "${support_dir}"
}

remove_known_claude_guard_log_dir() {
    local log_dir="${1:-${LOG_DIR}}"
    verify_no_symlink_if_exists "${log_dir}"
    if [ ! -e "${log_dir}" ]; then
        return 0
    fi
    if [ ! -d "${log_dir}" ]; then
        echo "ERROR: expected directory at ${log_dir}, found non-directory" >&2
        exit 1
    fi
    local log_name log_file
    for log_name in "service.stdout.log" "service.stderr.log"; do
        log_file="${log_dir}/${log_name}"
        if [ -L "${log_file}" ]; then
            echo "ERROR: refusing to remove symlinked log file ${log_file}" >&2
            exit 1
        fi
        if [ -f "${log_file}" ]; then
            rm -f "${log_file}"
        fi
    done
    local remaining
    remaining="$(find "${log_dir}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)"
    if [ -z "${remaining}" ]; then
        rmdir "${log_dir}"
    else
        echo "INFO: preserved non-product compliant files in ${log_dir}; leaving directory intact."
    fi
}

remove_verified_app_bundle() {
    local app_path="${1:-${APP_PATH}}"
    verify_no_symlink_if_exists "${app_path}"
    if [ ! -e "${app_path}" ]; then
        return 0
    fi
    if [ ! -d "${app_path}" ]; then
        echo "ERROR: expected directory at ${app_path}, found non-directory" >&2
        exit 1
    fi
    verify_app_bundle_identity_if_exists "${app_path}"

    local rel_app="" files_list="" receipt_matched=0
    if rel_app="$(resolve_pkg_receipt_rel_for_path "${app_path}")" && [ -n "${rel_app}" ]; then
        files_list="$(mktemp /tmp/cg-uninst-app-rm-files.XXXXXX)"
        if /usr/sbin/pkgutil --files com.claudeguard.pkg.core >"${files_list}" 2>/dev/null; then
            local dirs_list rline rtrim sub_rel target_entry
            dirs_list="$(mktemp /tmp/cg-uninst-app-rm-dirs.XXXXXX)"
            while IFS= read -r rline; do
                rtrim="${rline#/}"
                rtrim="${rtrim%/}"
                case "${rtrim}" in
                    "${rel_app}/"*)
                        sub_rel="${rtrim#"${rel_app}/"}"
                        if [ -e "${app_path}/${sub_rel}" ]; then
                            receipt_matched=1
                            break
                        fi
                        ;;
                esac
            done < "${files_list}"
            if [ "${receipt_matched}" -eq 1 ]; then
                verify_app_bundle_receipt_entries_clean "${app_path}" "${rel_app}" "${files_list}" || {
                    rm -f "${dirs_list}" "${files_list}"
                    exit 1
                }
                while IFS= read -r rline; do
                    rtrim="${rline#/}"
                    rtrim="${rtrim%/}"
                    case "${rtrim}" in
                        "${rel_app}/"*)
                            sub_rel="${rtrim#"${rel_app}/"}"
                            target_entry="${app_path}/${sub_rel}"
                            if [ -L "${target_entry}" ] || [ -f "${target_entry}" ]; then
                                rm -f "${target_entry}"
                            elif [ -d "${target_entry}" ]; then
                                printf '%s\n' "${target_entry}" >> "${dirs_list}"
                            fi
                            ;;
                    esac
                done < "${files_list}"
            fi
            if [ "${receipt_matched}" -eq 1 ]; then
                local sorted_dirs d_item rem_item
                sorted_dirs="$(mktemp /tmp/cg-uninst-app-rm-dirs-sorted.XXXXXX)"
                LC_ALL=C sort -r -u "${dirs_list}" > "${sorted_dirs}"
                while IFS= read -r d_item; do
                    [ -n "${d_item}" ] && [ -d "${d_item}" ] || continue
                    rem_item="$(find "${d_item}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)"
                    if [ -z "${rem_item}" ]; then
                        rmdir "${d_item}"
                    fi
                done < "${sorted_dirs}"
                rm -f "${sorted_dirs}"
            fi
            rm -f "${dirs_list}"
        fi
        rm -f "${files_list}"
    fi

    if [ "${receipt_matched}" -eq 0 ]; then
        # Refuse partial deletion BEFORE mutating Info.plist / binary if an unreceipted bundle
        # contains any foreign files, and persist `.app-cleanup-tx` BEFORE removing the first file
        # so an interrupted cleanup remains retryable across uninstall or pkg reinstall.
        verify_app_bundle_no_receipt_entries_clean "${app_path}" || exit 1
        persist_app_cleanup_transaction_for_path "${app_path}" "${SUPPORT_DIR}" "${DATA_DIR}" || exit 1
        verify_app_cleanup_transaction_for_path "${app_path}" "${SUPPORT_DIR}" "${DATA_DIR}" || {
            echo "ERROR: security boundary violation: failed verifying persisted app cleanup transaction for ${app_path}" >&2
            exit 1
        }
        local rel_f f_item
        for rel_f in \
            "Contents/Info.plist" \
            "Contents/PkgInfo" \
            "Contents/MacOS/claude-guard-ui" \
            "Contents/_CodeSignature/CodeResources" \
            "Contents/Resources/icon.icns" \
            "Contents/Resources/Assets.car"; do
            f_item="${app_path}/${rel_f}"
            if [ -f "${f_item}" ]; then
                rm -f "${f_item}"
            fi
        done
        for d_rel in "Contents/_CodeSignature" "Contents/MacOS" "Contents/Resources" "Contents"; do
            d_item="${app_path}/${d_rel}"
            if [ -d "${d_item}" ] && [ -z "$(find "${d_item}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]; then
                rmdir "${d_item}"
            fi
        done
    fi

    if [ -d "${app_path}" ]; then
        if [ -z "$(find "${app_path}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]; then
            rmdir "${app_path}"
        else
            echo "INFO: preserved non-product compliant files in ${app_path}; leaving directory intact."
        fi
    fi
    if [ ! -e "${app_path}" ] && [ ! -L "${app_path}" ]; then
        local tx_cleanup_file="${DATA_DIR}/.app-cleanup-tx"
        verify_no_symlink_if_exists "${tx_cleanup_file}"
        if [ -e "${tx_cleanup_file}" ]; then
            rm -f "${tx_cleanup_file}"
        fi
    fi
}

verify_product_root_ownership_if_exists() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    verify_no_symlink_if_exists "${support_dir}"
    if [ ! -e "${support_dir}" ]; then
        return 0
    fi
    if [ ! -d "${support_dir}" ]; then
        echo "ERROR: expected directory at ${support_dir}, found non-directory" >&2
        exit 1
    fi
    local marker_path="${support_dir}/.claude-guard-product-root"
    if [ -L "${marker_path}" ] || [ -e "${marker_path}" ]; then
        verify_product_root_marker_exact "${marker_path}"
        verify_known_support_tree_entries "${support_dir}"
        return 0
    fi

    # Marker absent: allow ONLY (a) completely empty directory, OR (b) clean legacy installation
    # with zero unknown sibling files/dirs AND bound pkgutil receipt or verified binary/signed-config combo.
    local first_entry
    if ! first_entry="$(find "${support_dir}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)"; then
        echo "ERROR: security boundary violation: failed checking contents of ${support_dir}" >&2
        exit 1
    fi
    if [ -z "${first_entry}" ]; then
        return 0
    fi

    verify_known_support_tree_entries "${support_dir}"

    if verify_unmarked_legacy_support_proof "${support_dir}"; then
        return 0
    fi

    echo "ERROR: security boundary violation: ${support_dir} lacks verified .claude-guard-product-root, bound pkgutil receipt, or verifiable binary/signed-config proof; refusing to uninstall or remove external directory" >&2
    exit 1
}

verify_protected_subtree_if_exists() {
    local dir_path="$1"
    verify_no_symlink_if_exists "${dir_path}"
    if [ ! -d "${dir_path}" ]; then
        return 0
    fi
    local scan_list scan_err=""
    scan_list="$(mktemp /tmp/cg-uninst-tree-scan.XXXXXX)"
    if ! find "${dir_path}" -mindepth 1 -print0 >"${scan_list}"; then
        rm -f "${scan_list}"
        echo "ERROR: security boundary violation: failed enumerating ${dir_path}" >&2
        exit 1
    fi
    while IFS= read -r -d '' entry; do
        if [ -L "${entry}" ]; then
            scan_err="ERROR: unexpected symlink during uninstall: ${entry}"
            break
        fi
        if [ -d "${entry}" ]; then
            verify_root_dir_component "${entry}" '^0$' 0 1 forbid_all
        elif [ -f "${entry}" ]; then
            if [ "${entry}" = "${SUPPORT_DIR}/ipc-handshake.token" ] || is_exact_hex24_temp_name "${entry}" "${SUPPORT_DIR}/.cg-hs-token."; then
                verify_handshake_token_for_uninstall_if_exists "${entry}"
            else
                verify_root_file_if_exists "${entry}" '^0$'
                if [ "${entry}" = "${DATA_DIR}/.app-cleanup-tx" ]; then
                    local tx_mode
                    tx_mode="$(/usr/bin/stat -f '%Mp%OLp' "${entry}")"
                    case "${tx_mode}" in
                        0600|0400) ;;
                        *)
                            scan_err="ERROR: overly permissive mode on ${entry} (mode=${tx_mode}, expected 0600/0400)"
                            break
                            ;;
                    esac
                fi
            fi
        else
            scan_err="ERROR: unexpected non-regular entry during uninstall: ${entry}"
            break
        fi
    done < "${scan_list}"
    rm -f "${scan_list}"
    if [ -n "${scan_err}" ]; then
        echo "${scan_err}" >&2
        exit 1
    fi
    if [ "${dir_path}" = "${SUPPORT_DIR}" ]; then
        verify_product_root_ownership_if_exists "${SUPPORT_DIR}"
    fi
}

verify_root_dir_component "/Library" '^0$' 0 0 allow_deny_only
verify_root_dir_component "/Library/Application Support" '^0$' 0 0 allow_deny_only
verify_root_dir_component "${SUPPORT_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "${BIN_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "${DATA_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "${SUPPORT_DIR}/scripts" '^0$' 0 1 forbid_all
verify_root_dir_component "/Library/Logs" '^0$' 0 0 allow_deny_only
verify_root_dir_component "${LOG_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "/Library/LaunchDaemons" '^0$' 0 0 allow_deny_only
verify_root_dir_component "/Applications" '^(0|80)$' 1 0 allow_deny_only
verify_root_dir_component "/private" '^0$' 0 0 allow_deny_only
verify_root_dir_component "/private/var" '^0$' 0 0 allow_deny_only
verify_root_dir_component "${RUN_DIR}" '^(0|1)$' 1 0 forbid_all
verify_root_file_if_exists "${PLIST_PATH}" '^0$'
verify_root_file_if_exists "${LEGACY_PLIST_PATH}" '^0$'
verify_protected_subtree_if_exists "${SUPPORT_DIR}"
verify_protected_subtree_if_exists "${LOG_DIR}"
verify_app_bundle_if_exists "${APP_PATH}"
verify_no_symlink_if_exists "${SOCKET_PATH}"
verify_no_symlink_if_exists "${SOCKET_LOCK_PATH}"
verify_root_file_if_exists "${OWNERSHIP_MARKER}" '^0$'
ensure_product_root_marker_for_uninstall "${SUPPORT_DIR}"

resolve_real_path() {
    local p="$1"
    local d base
    d="$(/usr/bin/dirname "${p}")"
    base="$(/usr/bin/basename "${p}")"
    if [ -d "${d}" ]; then
        printf '%s/%s\n' "$(cd "${d}" && pwd -P)" "${base}"
    else
        printf '%s\n' "${p}"
    fi
}

pid_matches_exact_binary() {
    local pid="$1"
    local target_path="$2"
    local target_real="$3"
    local err_file out_text rc
    err_file="$(mktemp /tmp/cg-lsof-uninst-pid.XXXXXX)"
    set +e
    out_text="$(/usr/sbin/lsof -a -nP -p "${pid}" -d txt -F n 2>"${err_file}")"
    rc=$?
    set -e
    rm -f "${err_file}"
    if [ "${rc}" -ne 0 ]; then
        return 1
    fi
    while IFS= read -r line; do
        case "${line}" in
            n*)
                local mapped="${line#n}"
                if [ "${mapped}" = "${target_path}" ] || [ "${mapped}" = "${target_real}" ]; then
                    return 0
                fi
                ;;
        esac
    done <<< "${out_text}"
    return 1
}

pids_for_exact_binary() {
    local target_path="$1"
    if [ ! -e "${target_path}" ]; then
        return 0
    fi
    if [ ! -x /usr/sbin/lsof ]; then
        echo "ERROR: /usr/sbin/lsof unavailable to enumerate exact binary processes" >&2
        exit 1
    fi
    local target_real err_file out_text rc
    target_real="$(resolve_real_path "${target_path}")"
    err_file="$(mktemp /tmp/cg-lsof-uninst-err.XXXXXX)"
    set +e
    out_text="$(/usr/sbin/lsof -a -nP -d txt -F pn -- "${target_path}" 2>"${err_file}")"
    rc=$?
    set -e
    local err_text
    err_text="$(cat "${err_file}")"
    rm -f "${err_file}"

    if [ "${rc}" -eq 1 ] && [ -z "${out_text}" ] && [ -z "${err_text}" ]; then
        return 0
    fi
    if [ "${rc}" -ne 0 ]; then
        echo "ERROR: lsof enumeration failed for ${target_path} (rc=${rc}): ${err_text}" >&2
        exit 1
    fi

    local cur_pid=""
    while IFS= read -r line; do
        case "${line}" in
            p*)
                cur_pid="${line#p}"
                ;;
            n*)
                local mapped="${line#n}"
                if [ -n "${cur_pid}" ] && { [ "${mapped}" = "${target_path}" ] || [ "${mapped}" = "${target_real}" ]; }; then
                    printf '%s\n' "${cur_pid}"
                fi
                ;;
        esac
    done <<< "${out_text}" | sort -u
}

pid_lstart() {
    local pid="$1"
    /bin/ps -p "${pid}" -o lstart= 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' || true
}

signal_if_identity_matches() {
    local sig="$1"
    local pid="$2"
    local expected_lstart="$3"
    local target_path="$4"
    local target_real="$5"
    local current_lstart
    current_lstart="$(pid_lstart "${pid}")"
    if [ -z "${current_lstart}" ] || [ "${current_lstart}" != "${expected_lstart}" ]; then
        return 0
    fi
    if ! pid_matches_exact_binary "${pid}" "${target_path}" "${target_real}"; then
        return 0
    fi
    kill "-${sig}" "${pid}" >/dev/null 2>&1 || true
}

wait_launchd_unloaded() {
    local label="$1"
    for _ in $(seq 1 25); do
        if ! launchctl print "system/${label}" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "ERROR: LaunchDaemon system/${label} failed to unload within timeout; binaries left intact for retry" >&2
    exit 1
}

terminate_and_confirm_binary_exit() {
    local target_path="$1"
    local target_real
    target_real="$(resolve_real_path "${target_path}")"

    local pids
    pids="$(pids_for_exact_binary "${target_path}")"
    if [ -z "${pids}" ]; then
        return 0
    fi

    local tracked_pairs=""
    local pid lstart
    for pid in ${pids}; do
        lstart="$(pid_lstart "${pid}")"
        if [ -n "${lstart}" ] && pid_matches_exact_binary "${pid}" "${target_path}" "${target_real}"; then
            tracked_pairs="${tracked_pairs}${pid}|${lstart}"$'\n'
        fi
    done

    if [ -z "${tracked_pairs}" ]; then
        return 0
    fi

    echo "==> Terminating lingering processes running ${target_path}..."
    while IFS='|' read -r pid lstart; do
        [ -z "${pid}" ] && continue
        signal_if_identity_matches "TERM" "${pid}" "${lstart}" "${target_path}" "${target_real}"
    done <<< "${tracked_pairs}"

    for _ in $(seq 1 25); do
        pids="$(pids_for_exact_binary "${target_path}")"
        if [ -z "${pids}" ]; then
            return 0
        fi
        sleep 0.2
    done

    echo "==> Escalating SIGKILL for ${target_path}..."
    while IFS='|' read -r pid lstart; do
        [ -z "${pid}" ] && continue
        signal_if_identity_matches "KILL" "${pid}" "${lstart}" "${target_path}" "${target_real}"
    done <<< "${tracked_pairs}"

    for _ in $(seq 1 15); do
        pids="$(pids_for_exact_binary "${target_path}")"
        if [ -z "${pids}" ]; then
            return 0
        fi
        sleep 0.2
    done

    echo "ERROR: process(es) running ${target_path} did not exit (pids=${pids}); aborting file deletion for retry" >&2
    exit 1
}

echo "==> Stopping and unloading LaunchDaemon ${SERVICE_LABEL}..."
if launchctl print "system/${SERVICE_LABEL}" >/dev/null 2>&1; then
    launchctl bootout "system/${SERVICE_LABEL}"
    wait_launchd_unloaded "${SERVICE_LABEL}"
fi
if launchctl print "system/${LEGACY_LABEL}" >/dev/null 2>&1; then
    launchctl bootout "system/${LEGACY_LABEL}" >/dev/null 2>&1 || true
    launchctl disable "system/${LEGACY_LABEL}" >/dev/null 2>&1 || true
    wait_launchd_unloaded "${LEGACY_LABEL}"
fi

terminate_and_confirm_binary_exit "${BIN_DIR}/claude-guard-service"
terminate_and_confirm_binary_exit "${BIN_DIR}/mihomo"
terminate_and_confirm_binary_exit "${LEGACY_HELPER_PATH}"

# Restore ONLY provably owned network proxy settings BEFORE deleting ${OWNERSHIP_MARKER} (R2-P1-04 / R3-P1-03).
require_marker_type() {
    local keypath="$1"
    local expected_type="$2"
    local actual_type
    actual_type="$(/usr/bin/plutil -type "${keypath}" "${OWNERSHIP_MARKER}" 2>/dev/null)" || return 1
    [ "${actual_type}" = "${expected_type}" ]
}

extract_typed_marker_field() {
    local keypath="$1"
    local expected_type="$2"
    require_marker_type "${keypath}" "${expected_type}" || return 1
    /usr/bin/plutil -extract "${keypath}" raw -o - "${OWNERSHIP_MARKER}" 2>/dev/null
}

normalize_strict_bool() {
    case "$1" in
        true|1) printf 'true' ;;
        false|0) printf 'false' ;;
        *) return 1 ;;
    esac
}

normalize_networksetup_enabled() {
    case "$1" in
        Yes|yes|YES|true|1) printf 'true' ;;
        No|no|NO|false|0) printf 'false' ;;
        *) return 1 ;;
    esac
}

parse_networksetup_required_kv() {
    local output="$1"
    local field="$2"
    local line
    line="$(printf '%s\n' "${output}" | grep -E "^${field}:" | head -n 1 || true)"
    [ -n "${line}" ] || return 1
    printf '%s' "${line}" | sed -n "s/^${field}:[[:space:]]*//p" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

verify_macos_service_identity() {
    local service_order="$1"
    local svc_id="$2"
    local svc_name="$3"
    local hw_port="$4"
    local sc_prefs="/Library/Preferences/SystemConfiguration/preferences.plist"

    if [ ! -f "${sc_prefs}" ]; then
        echo "ERROR: ${sc_prefs} missing; cannot verify stable macOS network_service_id '${svc_id}'" >&2
        return 1
    fi

    local plist_name
    plist_name="$(/usr/bin/plutil -extract "NetworkServices.${svc_id}.UserDefinedName" raw -o - "${sc_prefs}" 2>/dev/null)" || {
        echo "ERROR: network_service_id '${svc_id}' not found in SystemConfiguration; refusing proxy mutation" >&2
        return 1
    }
    if [ "${plist_name}" != "${svc_name}" ]; then
        echo "ERROR: network_service_id '${svc_id}' resolves to '${plist_name}', expected '${svc_name}'" >&2
        return 1
    fi

    printf '%s\n' "${service_order}" | awk -v tgt_name="${svc_name}" -v tgt_hw="${hw_port}" '
        /^\([0-9]+\) / {
            name = $0
            sub(/^\([0-9]+\) /, "", name)
            sub(/^\*/, "", name)
            if (getline hwline > 0) {
                if (name == tgt_name) {
                    sub(/^\(Hardware Port: /, "", hwline)
                    sub(/, Device: .*$/, "", hwline)
                    if (hwline == tgt_hw) {
                        matched++
                    } else {
                        mismatch = 1
                    }
                }
            }
        }
        END {
            if (mismatch || matched != 1) exit 1
        }
    ' || {
        echo "ERROR: service '${svc_name}' failed stable hardware_port ('${hw_port}') check in networksetup -listnetworkserviceorder" >&2
        return 1
    }
}

parse_proxy_state_tuple() {
    local base_path="$1"
    local mode="$2" # hostport | auto
    local en_raw srv port_raw url

    en_raw="$(extract_typed_marker_field "${base_path}.enabled" "bool")" || return 1
    en_raw="$(normalize_strict_bool "${en_raw}")" || return 1

    if [ "${mode}" = "hostport" ]; then
        srv="$(extract_typed_marker_field "${base_path}.server" "string")" || return 1
        port_raw="$(extract_typed_marker_field "${base_path}.port" "integer")" || return 1
        grep -Eq '^[0-9]+$' < <(printf '%s' "${port_raw}") || return 1
        if [ "${port_raw}" -lt 0 ] || [ "${port_raw}" -gt 65535 ]; then
            return 1
        fi
        if [ "${en_raw}" = "true" ] && { [ -z "${srv}" ] || [ "${port_raw}" -lt 1 ]; }; then
            return 1
        fi
        printf '%s|%s|%s\n' "${en_raw}" "${srv}" "${port_raw}"
    else
        url="$(extract_typed_marker_field "${base_path}.url" "string")" || return 1
        if [ "${en_raw}" = "true" ] && { [ -z "${url}" ] || [ "${url}" = "(null)" ]; }; then
            return 1
        fi
        printf '%s|%s\n' "${en_raw}" "${url}"
    fi
}

extract_optional_bool_flag() {
    local keypath="$1"
    local actual_type raw_val
    if ! actual_type="$(/usr/bin/plutil -type "${keypath}" "${OWNERSHIP_MARKER}" 2>/dev/null)"; then
        printf 'false\n'
        return 0
    fi
    if [ "${actual_type}" != "bool" ]; then
        echo "ERROR: expected bool for '${keypath}' in ${OWNERSHIP_MARKER}, got '${actual_type}'" >&2
        return 1
    fi
    raw_val="$(/usr/bin/plutil -extract "${keypath}" raw -o - "${OWNERSHIP_MARKER}" 2>/dev/null)" || return 1
    normalize_strict_bool "${raw_val}"
}

persist_entry_progress() {
    local entry_prefix="$1"
    local in_prog_val="$2" # YES | NO
    local restored_val="$3" # YES | NO
    local marker_dir attempt=0 rand_hex tmp_marker=""
    if [ -L "${OWNERSHIP_MARKER}" ]; then
        echo "ERROR: refusing to update symlinked ownership marker ${OWNERSHIP_MARKER}" >&2
        return 1
    fi
    if [ ! -f "${OWNERSHIP_MARKER}" ]; then
        echo "ERROR: ownership marker ${OWNERSHIP_MARKER} missing during progress update" >&2
        return 1
    fi
    case "${entry_prefix}" in
        owned_system_proxies.[0-9]*) ;;
        *)
            echo "ERROR: invalid ownership entry prefix '${entry_prefix}'" >&2
            return 1
            ;;
    esac
    marker_dir="$(/usr/bin/dirname "${OWNERSHIP_MARKER}")"
    while [ "${attempt}" -lt 16 ]; do
        rand_hex="$(LC_ALL=C /usr/bin/od -An -N12 -tx1 /dev/urandom | LC_ALL=C /usr/bin/tr -d ' \t\r\n')"
        if [ "${#rand_hex}" -ne 24 ]; then
            attempt=$((attempt + 1))
            continue
        fi
        tmp_marker="${marker_dir}/.managed-network-state.tmp.${rand_hex}"
        if ( umask 0177; set -C; : > "${tmp_marker}" ) 2>/dev/null; then
            break
        fi
        tmp_marker=""
        attempt=$((attempt + 1))
    done
    if [ -z "${tmp_marker}" ]; then
        echo "ERROR: failed allocating atomic temp file inside ${marker_dir}" >&2
        return 1
    fi
    if ! cat "${OWNERSHIP_MARKER}" > "${tmp_marker}" || \
       ! /usr/bin/plutil -replace "${entry_prefix}.in_progress" -bool "${in_prog_val}" -r "${tmp_marker}" >/dev/null 2>&1 || \
       ! /usr/bin/plutil -replace "${entry_prefix}.restored" -bool "${restored_val}" -r "${tmp_marker}" >/dev/null 2>&1 || \
       ! /usr/bin/plutil -convert json -o /dev/null "${tmp_marker}" >/dev/null 2>&1; then
        rm -f "${tmp_marker}"
        return 1
    fi
    chown -h root:wheel "${tmp_marker}" 2>/dev/null || true
    chmod -h 0600 "${tmp_marker}"
    mv -f "${tmp_marker}" "${OWNERSHIP_MARKER}" || { rm -f "${tmp_marker}"; return 1; }
}

restore_owned_system_proxies() {
    if [ ! -e "${OWNERSHIP_MARKER}" ]; then
        echo "INFO: no Claude Guard managed-network-state.json ownership record found; preserving existing system proxy and third-party network configuration."
        return 0
    fi
    if [ ! -f "${OWNERSHIP_MARKER}" ]; then
        echo "ERROR: ${OWNERSHIP_MARKER} is not a regular file; retaining for inspection" >&2
        return 1
    fi

    if ! /usr/bin/plutil -convert json -o /dev/null "${OWNERSHIP_MARKER}" >/dev/null 2>&1; then
        echo "ERROR: invalid managed-network-state.json syntax at ${OWNERSHIP_MARKER}; retaining marker for inspection" >&2
        return 1
    fi

    if ! require_marker_type "owned_system_proxies" "array"; then
        echo "ERROR: invalid schema in ${OWNERSHIP_MARKER}: owned_system_proxies array missing; retaining marker" >&2
        return 1
    fi

    local entry_count
    entry_count="$(/usr/bin/plutil -extract "owned_system_proxies" raw -o - "${OWNERSHIP_MARKER}" 2>/dev/null)" || return 1
    if ! grep -Eq '^[0-9]+$' < <(printf '%s' "${entry_count}"); then
        echo "ERROR: invalid owned_system_proxies count '${entry_count}' in ${OWNERSHIP_MARKER}; retaining marker" >&2
        return 1
    fi
    if [ "${entry_count}" -eq 0 ]; then
        echo "INFO: managed-network-state.json records zero Claude Guard owned proxies; preserving existing network configuration."
        return 0
    fi

    if ! command -v networksetup >/dev/null 2>&1; then
        echo "ERROR: networksetup unavailable to restore owned proxies recorded in ${OWNERSHIP_MARKER}; retaining marker" >&2
        return 1
    fi

    local service_order
    service_order="$(networksetup -listnetworkserviceorder)" || {
        echo "ERROR: networksetup -listnetworkserviceorder failed; retaining ${OWNERSHIP_MARKER}" >&2
        return 1
    }

    local idx=0
    while [ "${idx}" -lt "${entry_count}" ]; do
        local prefix svc_id svc_name hw_port ptype
        prefix="owned_system_proxies.${idx}"
        svc_id="$(extract_typed_marker_field "${prefix}.network_service_id" "string")" || {
            echo "ERROR: entry #${idx} missing string network_service_id in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        svc_name="$(extract_typed_marker_field "${prefix}.service_name" "string")" || {
            echo "ERROR: entry #${idx} missing string service_name in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        hw_port="$(extract_typed_marker_field "${prefix}.hardware_port" "string")" || {
            echo "ERROR: entry #${idx} missing string hardware_port in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        ptype="$(extract_typed_marker_field "${prefix}.proxy_type" "string")" || {
            echo "ERROR: entry #${idx} missing string proxy_type in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        if [ -z "${svc_id}" ] || [ -z "${svc_name}" ] || [ -z "${hw_port}" ] || [ -z "${ptype}" ]; then
            echo "ERROR: incomplete proxy identity fields in entry #${idx} of ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        fi
        require_marker_type "${prefix}.written_state" "dictionary" || {
            echo "ERROR: entry #${idx} missing dictionary written_state in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        require_marker_type "${prefix}.previous_state" "dictionary" || {
            echo "ERROR: entry #${idx} missing dictionary previous_state in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }

        verify_macos_service_identity "${service_order}" "${svc_id}" "${svc_name}" "${hw_port}" || return 1

        local state_mode get_cmd set_cmd set_state_cmd
        case "${ptype}" in
            web)
                state_mode="hostport"; get_cmd="-getwebproxy"; set_cmd="-setwebproxy"; set_state_cmd="-setwebproxystate" ;;
            secureweb)
                state_mode="hostport"; get_cmd="-getsecurewebproxy"; set_cmd="-setsecurewebproxy"; set_state_cmd="-setsecurewebproxystate" ;;
            socksfirewall)
                state_mode="hostport"; get_cmd="-getsocksfirewallproxy"; set_cmd="-setsocksfirewallproxy"; set_state_cmd="-setsocksfirewallproxystate" ;;
            auto|autoproxy)
                state_mode="auto"; get_cmd="-getautoproxyurl"; set_cmd="-setautoproxyurl"; set_state_cmd="-setautoproxystate" ;;
            *)
                echo "ERROR: unrecognized proxy_type '${ptype}' in entry #${idx} of ${OWNERSHIP_MARKER}; retaining marker" >&2
                return 1
                ;;
        esac

        local entry_in_progress entry_restored
        entry_in_progress="$(extract_optional_bool_flag "${prefix}.in_progress")" || return 1
        entry_restored="$(extract_optional_bool_flag "${prefix}.restored")" || return 1
        if [ "${entry_restored}" = "true" ]; then
            echo "INFO: proxy ownership entry #${idx} ('${svc_name}' ${ptype}) already marked restored; verifying remaining entries."
            idx=$((idx + 1))
            continue
        fi

        local w_tuple p_tuple cur_out cur_en_raw cur_en
        w_tuple="$(parse_proxy_state_tuple "${prefix}.written_state" "${state_mode}")" || {
            echo "ERROR: invalid written_state schema in entry #${idx} of ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }
        p_tuple="$(parse_proxy_state_tuple "${prefix}.previous_state" "${state_mode}")" || {
            echo "ERROR: invalid previous_state schema in entry #${idx} of ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        }

        cur_out="$(networksetup "${get_cmd}" "${svc_name}")" || {
            echo "ERROR: networksetup ${get_cmd} failed for '${svc_name}'; retaining ${OWNERSHIP_MARKER}" >&2
            return 1
        }
        cur_en_raw="$(parse_networksetup_required_kv "${cur_out}" "Enabled")" || {
            echo "ERROR: missing Enabled line from networksetup ${get_cmd} for '${svc_name}'; retaining marker" >&2
            return 1
        }
        cur_en="$(normalize_networksetup_enabled "${cur_en_raw}")" || {
            echo "ERROR: unrecognized Enabled value '${cur_en_raw}' from networksetup ${get_cmd}; retaining marker" >&2
            return 1
        }

        if [ "${state_mode}" = "hostport" ]; then
            local w_en w_srv w_port p_en p_srv p_port cur_srv cur_port
            IFS='|' read -r w_en w_srv w_port <<< "${w_tuple}"
            IFS='|' read -r p_en p_srv p_port <<< "${p_tuple}"
            cur_srv="$(parse_networksetup_required_kv "${cur_out}" "Server")" || return 1
            cur_port="$(parse_networksetup_required_kv "${cur_out}" "Port")" || return 1
            grep -Eq '^[0-9]+$' < <(printf '%s' "${cur_port}") || return 1
            [ "${cur_srv}" = "(null)" ] && [ "${cur_en}" = "false" ] && cur_srv=""

            local is_written=0 is_half_done=0 is_previous=0
            if [ "${cur_en}" = "${w_en}" ] && [ "${cur_srv}" = "${w_srv}" ] && [ "${cur_port}" = "${w_port}" ]; then
                is_written=1
            fi
            if [ "${p_en}" = "true" ] && [ "${cur_srv}" = "${p_srv}" ] && [ "${cur_port}" = "${p_port}" ] && [ "${cur_en}" = "${w_en}" ]; then
                is_half_done=1
            fi
            if [ "${cur_en}" = "${p_en}" ] && [ "${cur_srv}" = "${p_srv}" ] && [ "${cur_port}" = "${p_port}" ]; then
                is_previous=1
            fi

            if [ "${entry_in_progress}" = "true" ] && [ "${is_previous}" -eq 1 ]; then
                echo "INFO: proxy ownership entry #${idx} ('${svc_name}' ${ptype}) already matches previous_state; finalizing restored=true."
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            elif [ "${is_written}" -eq 1 ] || { [ "${entry_in_progress}" = "true" ] && [ "${is_half_done}" -eq 1 ]; }; then
                if [ "${entry_in_progress}" != "true" ]; then
                    persist_entry_progress "${prefix}" "YES" "NO" || return 1
                fi
                if [ "${p_en}" = "true" ]; then
                    networksetup "${set_cmd}" "${svc_name}" "${p_srv}" "${p_port}" || return 1
                    networksetup "${set_state_cmd}" "${svc_name}" on || return 1
                else
                    networksetup "${set_state_cmd}" "${svc_name}" off || return 1
                fi
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            else
                echo "INFO: preserving third-party modified ${ptype} proxy on '${svc_name}' (current does not match Claude Guard owned state)."
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            fi
        else
            local w_en w_url p_en p_url cur_url
            IFS='|' read -r w_en w_url <<< "${w_tuple}"
            IFS='|' read -r p_en p_url <<< "${p_tuple}"
            cur_url="$(parse_networksetup_required_kv "${cur_out}" "URL")" || return 1
            [ "${cur_url}" = "(null)" ] && [ "${cur_en}" = "false" ] && cur_url=""

            local is_written=0 is_half_done=0 is_previous=0
            if [ "${cur_en}" = "${w_en}" ] && [ "${cur_url}" = "${w_url}" ]; then
                is_written=1
            fi
            if [ "${p_en}" = "true" ] && [ "${cur_url}" = "${p_url}" ] && [ "${cur_en}" = "${w_en}" ]; then
                is_half_done=1
            fi
            if [ "${cur_en}" = "${p_en}" ] && [ "${cur_url}" = "${p_url}" ]; then
                is_previous=1
            fi

            if [ "${entry_in_progress}" = "true" ] && [ "${is_previous}" -eq 1 ]; then
                echo "INFO: proxy ownership entry #${idx} ('${svc_name}' auto) already matches previous_state; finalizing restored=true."
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            elif [ "${is_written}" -eq 1 ] || { [ "${entry_in_progress}" = "true" ] && [ "${is_half_done}" -eq 1 ]; }; then
                if [ "${entry_in_progress}" != "true" ]; then
                    persist_entry_progress "${prefix}" "YES" "NO" || return 1
                fi
                if [ "${p_en}" = "true" ]; then
                    networksetup "${set_cmd}" "${svc_name}" "${p_url}" || return 1
                    networksetup "${set_state_cmd}" "${svc_name}" on || return 1
                else
                    networksetup "${set_state_cmd}" "${svc_name}" off || return 1
                fi
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            else
                echo "INFO: preserving third-party modified auto proxy on '${svc_name}' (current does not match Claude Guard owned state)."
                persist_entry_progress "${prefix}" "NO" "YES" || return 1
            fi
        fi

        idx=$((idx + 1))
    done

    # R4-P1-03: Final gate verifying EVERY entry is strictly marked restored=true & in_progress=false before marker removal.
    local verify_idx=0
    while [ "${verify_idx}" -lt "${entry_count}" ]; do
        local v_in_prog v_restored
        v_in_prog="$(extract_optional_bool_flag "owned_system_proxies.${verify_idx}.in_progress")" || return 1
        v_restored="$(extract_optional_bool_flag "owned_system_proxies.${verify_idx}.restored")" || return 1
        if [ "${v_in_prog}" != "false" ] || [ "${v_restored}" != "true" ]; then
            echo "ERROR: entry #${verify_idx} not cleanly settled (in_progress=${v_in_prog}, restored=${v_restored}); retaining ${OWNERSHIP_MARKER}" >&2
            return 1
        fi
        verify_idx=$((verify_idx + 1))
    done
    return 0
}

set +e
restore_owned_system_proxies
proxy_restore_rc=$?
set -e
if [ "${proxy_restore_rc}" -ne 0 ]; then
    echo "ERROR: proxy restoration failed (rc=${proxy_restore_rc}); keeping ${OWNERSHIP_MARKER} and state directory for retry" >&2
    exit 1
fi

perform_uninstall_cleanup_transaction() {
    local support_dir="${1:-${SUPPORT_DIR}}"
    local log_dir="${2:-${LOG_DIR}}"
    local app_path="${3:-${APP_PATH}}"

    verify_product_root_ownership_if_exists "${support_dir}"
    ensure_product_root_marker_for_uninstall "${support_dir}"

    # Remove volatile runtime state, logs, app bundle, and sockets BEFORE deleting
    # LaunchDaemon plists, ownership proof files, or the .claude-guard-product-root marker.
    prune_support_volatile_artifacts "${support_dir}"
    remove_known_claude_guard_log_dir "${log_dir}"
    remove_verified_app_bundle "${app_path}"
    rm -f "${SOCKET_PATH}" "${SOCKET_LOCK_PATH}"
    rm -f "${PLIST_PATH}" "${LEGACY_PLIST_PATH}"
    remove_known_claude_guard_support_tree "${support_dir}"
    if [ ! -e "${support_dir}" ] && [ ! -e "${app_path}" ] && /usr/sbin/pkgutil --pkg-info com.claudeguard.pkg.core >/dev/null 2>&1; then
        /usr/sbin/pkgutil --forget com.claudeguard.pkg.core >/dev/null 2>&1 || true
    fi
}

echo "==> Removing volatile runtime artifacts, logs, app bundle, plists, and protected ownership root..."
perform_uninstall_cleanup_transaction "${SUPPORT_DIR}" "${LOG_DIR}" "${APP_PATH}"

echo "==> Flushing macOS DNS cache..."
dscacheutil -flushcache >/dev/null 2>&1 || true
killall -HUP mDNSResponder >/dev/null 2>&1 || true

echo "Claude Guard uninstall complete."
