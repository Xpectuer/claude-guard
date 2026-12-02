#!/bin/bash
set -euo pipefail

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

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: uninstall.sh must be run with root privileges (e.g., sudo bash $0)" >&2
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

check_no_allow_acl() {
    local target="$1"
    local acl_lines
    acl_lines="$(inspect_extended_acl_lines "${target}")"
    if printf '%s\n' "${acl_lines}" | grep -Eq '^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]'; then
        echo "ERROR: security boundary violation: unexpected allow ACL entry on ${target}" >&2
        exit 1
    fi
}

check_no_extended_acl() {
    local target="$1"
    local acl_lines
    acl_lines="$(inspect_extended_acl_lines "${target}")"
    if printf '%s\n' "${acl_lines}" | grep -Eq '[^[:space:]]'; then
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
        if ! printf '%s' "${gid}" | grep -Eq "${allowed_gid_regex}"; then
            echo "ERROR: untrusted group gid=${gid} on group-writable directory ${dir_path}" >&2
            exit 1
        fi
    elif [ "${require_gid_when_ro}" -eq 1 ]; then
        if ! printf '%s' "${gid}" | grep -Eq "${allowed_gid_regex}"; then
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
    if [ "${uid}" -ne 0 ] || ! printf '%s' "${gid}" | grep -Eq "${allowed_gid_regex}"; then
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
    if [ "${file_path}" != "${SUPPORT_DIR}/ipc-handshake.token" ]; then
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
        return 0
    fi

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
        rm -f "${files_list}"
        [ "${matched_app}" -eq 1 ] && return 0
    fi

    echo "ERROR: security boundary violation: ${app_path} lacks verified Claude Guard bundle identity or bound pkg receipt; refusing to remove external directory" >&2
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
    verify_app_bundle_identity_if_exists "${app_path}"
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
        if [ "${uid}" -ne 0 ] || ! printf '%s' "${gid}" | grep -Eq '^(0|80)$'; then
            scan_err="ERROR: untrusted owner/group (${uid}:${gid}) inside ${app_path}: ${entry}"
            break
        fi
        if [ -L "${entry}" ]; then
            local link_dir link_dest dest_parent resolved_parent
            link_dir="$(dirname "${entry}")"
            link_dest="$(readlink "${entry}")"
            case "${link_dest}" in
                /*)
                    scan_err="ERROR: absolute symlink inside ${app_path}: ${entry} -> ${link_dest}"
                    break
                    ;;
            esac
            dest_parent="$(dirname -- "${link_dest}")"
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

verify_native_service_binary_for_legacy() {
    local svc_bin="$1"
    is_valid_macos_macho_binary "${svc_bin}" || return 1
    local uid mode_oct mode_dec
    uid="$(/usr/bin/stat -f '%u' "${svc_bin}")"
    mode_oct="$(/usr/bin/stat -f '%OLp' "${svc_bin}")"
    mode_dec=$((8#${mode_oct}))
    [ "${uid}" -eq 0 ] && [ $((mode_dec & 0022)) -eq 0 ] || return 1
    if ! LANG=C grep -aq "release_trust_root" "${svc_bin}" 2>/dev/null || ! LANG=C grep -aq "builtin_pubkey_b64" "${svc_bin}" 2>/dev/null; then
        return 1
    fi
    local out_json build_os build_mode pub_sha pub_b64
    if ! out_json="$("${svc_bin}" --print-build-info </dev/null 2>/dev/null)"; then
        return 1
    fi
    if ! printf '%s\n' "${out_json}" | /usr/bin/plutil -convert json -o /dev/null - >/dev/null 2>&1; then
        return 1
    fi
    build_os="$(printf '%s\n' "${out_json}" | /usr/bin/plutil -extract target_os raw -o - - 2>/dev/null || true)"
    build_mode="$(printf '%s\n' "${out_json}" | /usr/bin/plutil -extract trust_root_mode raw -o - - 2>/dev/null || true)"
    pub_sha="$(printf '%s\n' "${out_json}" | /usr/bin/plutil -extract pubkey_sha256 raw -o - - 2>/dev/null || true)"
    pub_b64="$(printf '%s\n' "${out_json}" | /usr/bin/plutil -extract builtin_pubkey_b64 raw -o - - 2>/dev/null || true)"
    [ "${build_os}" = "macos" ] || return 1
    case "${build_mode}" in
        release|dev) ;;
        *) return 1 ;;
    esac
    printf '%s' "${pub_sha}" | grep -Eq '^[0-9a-fA-F]{64}$' || return 1
    [ -n "${pub_b64}" ] || return 1
    return 0
}

verify_signed_teamkey_envelope_if_exists() {
    local tk_path="$1"
    verify_no_symlink_if_exists "${tk_path}"
    [ -f "${tk_path}" ] || return 1
    local v_type v_val n_b64 c_b64 s_b64 n_len c_len s_len
    /usr/bin/plutil -convert json -o /dev/null "${tk_path}" >/dev/null 2>&1 || return 1
    v_type="$(/usr/bin/plutil -type v "${tk_path}" 2>/dev/null || true)"
    v_val="$(/usr/bin/plutil -extract v raw -o - "${tk_path}" 2>/dev/null || true)"
    [ "${v_type}" = "integer" ] && [ "${v_val}" = "1" ] || return 1
    n_b64="$(/usr/bin/plutil -extract nonce raw -o - "${tk_path}" 2>/dev/null || true)"
    c_b64="$(/usr/bin/plutil -extract ciphertext raw -o - "${tk_path}" 2>/dev/null || true)"
    s_b64="$(/usr/bin/plutil -extract signature raw -o - "${tk_path}" 2>/dev/null || true)"
    [ -n "${n_b64}" ] && [ -n "${c_b64}" ] && [ -n "${s_b64}" ] || return 1
    n_len="$(printf '%s' "${n_b64}" | /usr/bin/base64 -d 2>/dev/null | wc -c | tr -d '[:space:]' || echo 0)"
    c_len="$(printf '%s' "${c_b64}" | /usr/bin/base64 -d 2>/dev/null | wc -c | tr -d '[:space:]' || echo 0)"
    s_len="$(printf '%s' "${s_b64}" | /usr/bin/base64 -d 2>/dev/null | wc -c | tr -d '[:space:]' || echo 0)"
    [ "${n_len}" -eq 12 ] && [ "${c_len}" -ge 16 ] && [ "${s_len}" -eq 64 ]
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
                bin|data) ;;
                *)
                    scan_err="ERROR: security boundary violation: unexpected subdirectory '${rel}' inside ${support_dir}"
                    break
                    ;;
            esac
        elif [ -f "${entry}" ]; then
            case "${rel}" in
                .claude-guard-product-root|teamkey.bin|ipc-handshake.token|bin/claude-guard-service|bin/mihomo|data/geoip.metadb|data/geosite.dat|data/runtime.yaml|data/mihomo.state.json|data/managed-network-state.json|data/cache.db) ;;
                data/runtime.yaml.tmp.?*) ;;
                *)
                    scan_err="ERROR: security boundary violation: unexpected unknown file '${rel}' inside ${support_dir}; refusing to uninstall or delete mixed directory"
                    break
                    ;;
            esac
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
    if verify_pkg_receipt_bound_to_root "${support_dir}"; then
        return 0
    fi
    if verify_native_service_binary_for_legacy "${support_dir}/bin/claude-guard-service"; then
        if verify_signed_teamkey_envelope_if_exists "${support_dir}/teamkey.bin"; then
            return 0
        fi
        if is_valid_macos_macho_binary "${support_dir}/bin/mihomo" && [ ! -L "${support_dir}/data/geoip.metadb" ] && [ -f "${support_dir}/data/geoip.metadb" ] && LANG=C grep -aq "MaxMind.com" "${support_dir}/data/geoip.metadb" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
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
    verify_known_support_tree_entries "${support_dir}"

    local rel tmp_yaml
    for rel in \
        ".claude-guard-product-root" \
        "teamkey.bin" \
        "ipc-handshake.token" \
        "bin/claude-guard-service" \
        "bin/mihomo" \
        "data/geoip.metadb" \
        "data/geosite.dat" \
        "data/runtime.yaml" \
        "data/mihomo.state.json" \
        "data/managed-network-state.json" \
        "data/cache.db"; do
        if [ -e "${support_dir}/${rel}" ]; then
            rm -f "${support_dir}/${rel}"
        fi
    done
    if [ -d "${support_dir}/data" ]; then
        for tmp_yaml in "${support_dir}/data"/runtime.yaml.tmp.*; do
            [ -e "${tmp_yaml}" ] || continue
            verify_no_symlink_if_exists "${tmp_yaml}"
            if [ -f "${tmp_yaml}" ]; then
                rm -f "${tmp_yaml}"
            fi
        done
    fi
    for sub in "bin" "data"; do
        if [ -d "${support_dir}/${sub}" ]; then
            rmdir "${support_dir}/${sub}"
        fi
    done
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
                case "${rtrim}" in
                    "${rel_app}/"*)
                        receipt_matched=1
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
        local rel_f f_item lproj_dir
        for rel_f in \
            "Contents/Info.plist" \
            "Contents/PkgInfo" \
            "Contents/MacOS/claude-guard-ui" \
            "Contents/_CodeSignature/CodeResources" \
            "Contents/Resources/Assets.car"; do
            f_item="${app_path}/${rel_f}"
            if [ -L "${f_item}" ] || [ -f "${f_item}" ]; then
                rm -f "${f_item}"
            fi
        done
        if [ -d "${app_path}/Contents/Resources" ]; then
            for f_item in "${app_path}/Contents/Resources"/*.icns; do
                [ -e "${f_item}" ] || [ -L "${f_item}" ] || continue
                [ -f "${f_item}" ] || [ -L "${f_item}" ] || continue
                rm -f "${f_item}"
            done
            for lproj_dir in "${app_path}/Contents/Resources"/*.lproj; do
                [ -d "${lproj_dir}" ] || continue
                if [ -f "${lproj_dir}/InfoPlist.strings" ] || [ -L "${lproj_dir}/InfoPlist.strings" ]; then
                    rm -f "${lproj_dir}/InfoPlist.strings"
                fi
                if [ -z "$(find "${lproj_dir}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]; then
                    rmdir "${lproj_dir}"
                fi
            done
        fi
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
    if [ "${dir_path}" = "${SUPPORT_DIR}" ]; then
        verify_product_root_ownership_if_exists "${SUPPORT_DIR}"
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
            if [ "${entry}" = "${SUPPORT_DIR}/ipc-handshake.token" ]; then
                verify_handshake_token_for_uninstall_if_exists "${entry}"
            else
                verify_root_file_if_exists "${entry}" '^0$'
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
}

verify_root_dir_component "/Library" '^0$' 0 0 allow_deny_only
verify_root_dir_component "/Library/Application Support" '^0$' 0 0 allow_deny_only
verify_root_dir_component "${SUPPORT_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "${BIN_DIR}" '^0$' 0 1 forbid_all
verify_root_dir_component "${DATA_DIR}" '^0$' 0 1 forbid_all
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

resolve_real_path() {
    local p="$1"
    local d base
    d="$(dirname "${p}")"
    base="$(basename "${p}")"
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
        printf '%s' "${port_raw}" | grep -Eq '^[0-9]+$' || return 1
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
    local marker_dir tmp_marker
    if [ -L "${OWNERSHIP_MARKER}" ]; then
        echo "ERROR: refusing to update symlinked ownership marker ${OWNERSHIP_MARKER}" >&2
        return 1
    fi
    marker_dir="$(dirname "${OWNERSHIP_MARKER}")"
    tmp_marker="$(mktemp "${marker_dir}/.managed-network-state.tmp.XXXXXX")" || return 1
    cp -f "${OWNERSHIP_MARKER}" "${tmp_marker}" || { rm -f "${tmp_marker}"; return 1; }
    chmod 0600 "${tmp_marker}" || { rm -f "${tmp_marker}"; return 1; }
    /usr/bin/plutil -replace "${entry_prefix}.in_progress" -bool "${in_prog_val}" "${tmp_marker}" >/dev/null || { rm -f "${tmp_marker}"; return 1; }
    /usr/bin/plutil -replace "${entry_prefix}.restored" -bool "${restored_val}" "${tmp_marker}" >/dev/null || { rm -f "${tmp_marker}"; return 1; }
    /usr/bin/plutil -convert json -o "${tmp_marker}.json" "${tmp_marker}" >/dev/null || { rm -f "${tmp_marker}" "${tmp_marker}.json"; return 1; }
    chmod 0600 "${tmp_marker}.json" || { rm -f "${tmp_marker}" "${tmp_marker}.json"; return 1; }
    rm -f "${tmp_marker}"
    mv -f "${tmp_marker}.json" "${OWNERSHIP_MARKER}" || { rm -f "${tmp_marker}.json"; return 1; }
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
    if ! printf '%s' "${entry_count}" | grep -Eq '^[0-9]+$'; then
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
            printf '%s' "${cur_port}" | grep -Eq '^[0-9]+$' || return 1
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

echo "==> Removing LaunchDaemon plists, socket, protected state, logs, and app bundle..."
rm -f "${PLIST_PATH}" "${LEGACY_PLIST_PATH}" "${SOCKET_PATH}" "${SOCKET_LOCK_PATH}"
remove_known_claude_guard_support_tree "${SUPPORT_DIR}"
remove_known_claude_guard_log_dir "${LOG_DIR}"
remove_verified_app_bundle "${APP_PATH}"
if [ ! -e "${SUPPORT_DIR}" ] && [ ! -e "${APP_PATH}" ] && /usr/sbin/pkgutil --pkg-info com.claudeguard.pkg.core >/dev/null 2>&1; then
    /usr/sbin/pkgutil --forget com.claudeguard.pkg.core >/dev/null 2>&1 || true
fi

echo "==> Flushing macOS DNS cache..."
dscacheutil -flushcache >/dev/null 2>&1 || true
killall -HUP mDNSResponder >/dev/null 2>&1 || true

echo "Claude Guard uninstall complete."
