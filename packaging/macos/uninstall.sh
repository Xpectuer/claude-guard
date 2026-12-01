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

check_no_allow_acl() {
    local target="$1"
    local acl_out
    acl_out="$(/bin/ls -lde "${target}" 2>/dev/null || true)"
    if printf '%s\n' "${acl_out}" | grep -Eq '^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]'; then
        echo "ERROR: security boundary violation: unexpected allow ACL entry on ${target}" >&2
        exit 1
    fi
}

verify_root_dir_component() {
    local dir_path="$1"
    local allowed_gid_regex="$2"
    local allow_group_write="$3"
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
    if [ "${uid}" -ne 0 ] || ! printf '%s' "${gid}" | grep -Eq "${allowed_gid_regex}"; then
        echo "ERROR: untrusted owner/group (${uid}:${gid}) at ${dir_path}" >&2
        exit 1
    fi
    mode_dec=$((8#${mode_oct}))
    if [ $((mode_dec & 0002)) -ne 0 ]; then
        echo "ERROR: world-writable directory ${dir_path} (mode=${mode_oct})" >&2
        exit 1
    fi
    if [ "${allow_group_write}" -eq 0 ] && [ $((mode_dec & 0020)) -ne 0 ]; then
        echo "ERROR: group-writable directory ${dir_path} (mode=${mode_oct})" >&2
        exit 1
    fi
    check_no_allow_acl "${dir_path}"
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
    check_no_allow_acl "${file_path}"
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
    local app_real
    app_real="$(cd "${app_path}" && pwd -P)"
    while IFS= read -r -d '' entry; do
        local uid gid
        uid="$(/usr/bin/stat -f '%u' "${entry}")"
        gid="$(/usr/bin/stat -f '%g' "${entry}")"
        if [ "${uid}" -ne 0 ] || ! printf '%s' "${gid}" | grep -Eq '^(0|80)$'; then
            echo "ERROR: untrusted owner/group (${uid}:${gid}) inside ${app_path}: ${entry}" >&2
            exit 1
        fi
        if [ -L "${entry}" ]; then
            local link_dir link_dest dest_parent resolved_parent
            link_dir="$(dirname "${entry}")"
            link_dest="$(readlink "${entry}")"
            case "${link_dest}" in
                /*)
                    echo "ERROR: absolute symlink inside ${app_path}: ${entry} -> ${link_dest}" >&2
                    exit 1
                    ;;
            esac
            dest_parent="$(dirname -- "${link_dest}")"
            resolved_parent="$(cd "${link_dir}" 2>/dev/null && cd "${dest_parent}" 2>/dev/null && pwd -P || true)"
            if [ -z "${resolved_parent}" ]; then
                echo "ERROR: broken symlink inside ${app_path}: ${entry} -> ${link_dest}" >&2
                exit 1
            fi
            case "${resolved_parent}" in
                "${app_real}"|"${app_real}/"*) ;;
                *)
                    echo "ERROR: escaping symlink inside ${app_path}: ${entry} -> ${resolved_parent}" >&2
                    exit 1
                    ;;
            esac
        elif [ -d "${entry}" ] || [ -f "${entry}" ]; then
            local mode_oct mode_dec
            mode_oct="$(/usr/bin/stat -f '%OLp' "${entry}")"
            mode_dec=$((8#${mode_oct}))
            if [ $((mode_dec & 0022)) -ne 0 ]; then
                echo "ERROR: writable entry inside ${app_path} (mode=${mode_oct}): ${entry}" >&2
                exit 1
            fi
            check_no_allow_acl "${entry}"
        else
            echo "ERROR: special file inside ${app_path}: ${entry}" >&2
            exit 1
        fi
    done < <(find "${app_path}" -mindepth 1 -print0)
}

verify_protected_subtree_if_exists() {
    local dir_path="$1"
    if [ ! -d "${dir_path}" ]; then
        return 0
    fi
    while IFS= read -r -d '' entry; do
        if [ -L "${entry}" ]; then
            echo "ERROR: unexpected symlink during uninstall: ${entry}" >&2
            exit 1
        fi
        if [ -d "${entry}" ]; then
            verify_root_dir_component "${entry}" '^0$' 0
        elif [ -f "${entry}" ]; then
            verify_root_file_if_exists "${entry}" '^0$'
        else
            echo "ERROR: unexpected non-regular entry during uninstall: ${entry}" >&2
            exit 1
        fi
    done < <(find "${dir_path}" -mindepth 1 -print0)
}

verify_root_dir_component "/Library" '^0$' 0
verify_root_dir_component "/Library/Application Support" '^(0|80)$' 0
verify_root_dir_component "${SUPPORT_DIR}" '^0$' 0
verify_root_dir_component "${BIN_DIR}" '^0$' 0
verify_root_dir_component "${DATA_DIR}" '^0$' 0
verify_root_dir_component "/Library/Logs" '^(0|80)$' 0
verify_root_dir_component "${LOG_DIR}" '^0$' 0
verify_root_dir_component "/Library/LaunchDaemons" '^0$' 0
verify_root_dir_component "/Applications" '^(0|80)$' 1
verify_root_dir_component "/private" '^0$' 0
verify_root_dir_component "/private/var" '^0$' 0
verify_root_dir_component "${RUN_DIR}" '^(0|1|80)$' 1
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

# Restore ONLY provably owned network proxy settings BEFORE deleting ${OWNERSHIP_MARKER} (R2-P1-04).
extract_marker_field() {
    local keypath="$1"
    /usr/bin/plutil -extract "${keypath}" raw -o - "${OWNERSHIP_MARKER}" 2>/dev/null || true
}

normalize_enabled() {
    case "$1" in
        1|true|True|TRUE|yes|Yes|YES) printf 'true' ;;
        0|false|False|FALSE|no|No|NO|'') printf 'false' ;;
        *) printf '%s' "$1" ;;
    esac
}

parse_networksetup_kv() {
    local output="$1"
    local field="$2"
    printf '%s\n' "${output}" | sed -n "s/^${field}:[[:space:]]*//p" | head -n 1 | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

restore_owned_system_proxies() {
    if [ ! -f "${OWNERSHIP_MARKER}" ]; then
        echo "INFO: no Claude Guard managed-network-state.json ownership record found; preserving existing system proxy and third-party network configuration."
        return 0
    fi

    if ! /usr/bin/plutil -lint -s "${OWNERSHIP_MARKER}" >/dev/null 2>&1; then
        echo "ERROR: invalid managed-network-state.json syntax at ${OWNERSHIP_MARKER}; retaining marker for inspection" >&2
        return 1
    fi

    local entry_count
    entry_count="$(extract_marker_field "owned_system_proxies")"
    if [ -z "${entry_count}" ] || ! printf '%s' "${entry_count}" | grep -Eq '^[0-9]+$' || [ "${entry_count}" -eq 0 ]; then
        echo "INFO: managed-network-state.json records zero Claude Guard owned proxies; preserving existing network configuration."
        return 0
    fi

    if ! command -v networksetup >/dev/null 2>&1; then
        echo "ERROR: networksetup unavailable to restore owned proxies recorded in ${OWNERSHIP_MARKER}; retaining marker" >&2
        return 1
    fi

    local idx=0
    while [ "${idx}" -lt "${entry_count}" ]; do
        local svc_name ptype
        svc_name="$(extract_marker_field "owned_system_proxies.${idx}.service_name")"
        ptype="$(extract_marker_field "owned_system_proxies.${idx}.proxy_type")"
        if [ -z "${svc_name}" ] || [ -z "${ptype}" ]; then
            echo "ERROR: incomplete proxy ownership entry #${idx} in ${OWNERSHIP_MARKER}; retaining marker" >&2
            return 1
        fi

        local w_en w_srv w_port w_url p_en p_srv p_port p_url
        w_en="$(normalize_enabled "$(extract_marker_field "owned_system_proxies.${idx}.written_state.enabled")")"
        w_srv="$(extract_marker_field "owned_system_proxies.${idx}.written_state.server")"
        w_port="$(extract_marker_field "owned_system_proxies.${idx}.written_state.port")"
        w_url="$(extract_marker_field "owned_system_proxies.${idx}.written_state.url")"
        p_en="$(normalize_enabled "$(extract_marker_field "owned_system_proxies.${idx}.previous_state.enabled")")"
        p_srv="$(extract_marker_field "owned_system_proxies.${idx}.previous_state.server")"
        p_port="$(extract_marker_field "owned_system_proxies.${idx}.previous_state.port")"
        p_url="$(extract_marker_field "owned_system_proxies.${idx}.previous_state.url")"

        local cur_out cur_en cur_srv cur_port cur_url
        case "${ptype}" in
            web)
                cur_out="$(networksetup -getwebproxy "${svc_name}")"
                cur_en="$(normalize_enabled "$(parse_networksetup_kv "${cur_out}" "Enabled")")"
                cur_srv="$(parse_networksetup_kv "${cur_out}" "Server")"
                cur_port="$(parse_networksetup_kv "${cur_out}" "Port")"
                if [ "${cur_en}" = "${w_en}" ] && [ "${cur_srv}" = "${w_srv}" ] && [ "${cur_port:-0}" = "${w_port:-0}" ]; then
                    if [ "${p_en}" = "true" ] && [ -n "${p_srv}" ] && [ -n "${p_port}" ]; then
                        networksetup -setwebproxy "${svc_name}" "${p_srv}" "${p_port}"
                        networksetup -setwebproxystate "${svc_name}" on
                    else
                        networksetup -setwebproxystate "${svc_name}" off
                    fi
                else
                    echo "INFO: preserving third-party modified web proxy on '${svc_name}' (no longer matches Claude Guard written state)."
                fi
                ;;
            secureweb)
                cur_out="$(networksetup -getsecurewebproxy "${svc_name}")"
                cur_en="$(normalize_enabled "$(parse_networksetup_kv "${cur_out}" "Enabled")")"
                cur_srv="$(parse_networksetup_kv "${cur_out}" "Server")"
                cur_port="$(parse_networksetup_kv "${cur_out}" "Port")"
                if [ "${cur_en}" = "${w_en}" ] && [ "${cur_srv}" = "${w_srv}" ] && [ "${cur_port:-0}" = "${w_port:-0}" ]; then
                    if [ "${p_en}" = "true" ] && [ -n "${p_srv}" ] && [ -n "${p_port}" ]; then
                        networksetup -setsecurewebproxy "${svc_name}" "${p_srv}" "${p_port}"
                        networksetup -setsecurewebproxystate "${svc_name}" on
                    else
                        networksetup -setsecurewebproxystate "${svc_name}" off
                    fi
                else
                    echo "INFO: preserving third-party modified secureweb proxy on '${svc_name}'."
                fi
                ;;
            socksfirewall)
                cur_out="$(networksetup -getsocksfirewallproxy "${svc_name}")"
                cur_en="$(normalize_enabled "$(parse_networksetup_kv "${cur_out}" "Enabled")")"
                cur_srv="$(parse_networksetup_kv "${cur_out}" "Server")"
                cur_port="$(parse_networksetup_kv "${cur_out}" "Port")"
                if [ "${cur_en}" = "${w_en}" ] && [ "${cur_srv}" = "${w_srv}" ] && [ "${cur_port:-0}" = "${w_port:-0}" ]; then
                    if [ "${p_en}" = "true" ] && [ -n "${p_srv}" ] && [ -n "${p_port}" ]; then
                        networksetup -setsocksfirewallproxy "${svc_name}" "${p_srv}" "${p_port}"
                        networksetup -setsocksfirewallproxystate "${svc_name}" on
                    else
                        networksetup -setsocksfirewallproxystate "${svc_name}" off
                    fi
                else
                    echo "INFO: preserving third-party modified SOCKS proxy on '${svc_name}'."
                fi
                ;;
            auto|autoproxy)
                cur_out="$(networksetup -getautoproxyurl "${svc_name}")"
                cur_en="$(normalize_enabled "$(parse_networksetup_kv "${cur_out}" "Enabled")")"
                cur_url="$(parse_networksetup_kv "${cur_out}" "URL")"
                if [ "${cur_en}" = "${w_en}" ] && [ "${cur_url}" = "${w_url}" ]; then
                    if [ "${p_en}" = "true" ] && [ -n "${p_url}" ]; then
                        networksetup -setautoproxyurl "${svc_name}" "${p_url}"
                        networksetup -setautoproxystate "${svc_name}" on
                    else
                        networksetup -setautoproxystate "${svc_name}" off
                    fi
                else
                    echo "INFO: preserving third-party modified auto proxy on '${svc_name}'."
                fi
                ;;
            *)
                echo "ERROR: unrecognized proxy_type '${ptype}' in ${OWNERSHIP_MARKER}; retaining marker" >&2
                return 1
                ;;
        esac
        idx=$((idx + 1))
    done
    return 0
}

if ! restore_owned_system_proxies; then
    echo "ERROR: proxy restoration failed; keeping ${OWNERSHIP_MARKER} and state directory for retry" >&2
    exit 1
fi

echo "==> Removing LaunchDaemon plists, socket, protected state, logs, and app bundle..."
rm -f "${PLIST_PATH}" "${LEGACY_PLIST_PATH}" "${SOCKET_PATH}" "${SOCKET_LOCK_PATH}"
rm -rf "${SUPPORT_DIR}" "${LOG_DIR}" "${APP_PATH}"

echo "==> Flushing macOS DNS cache..."
dscacheutil -flushcache >/dev/null 2>&1 || true
killall -HUP mDNSResponder >/dev/null 2>&1 || true

echo "Claude Guard uninstall complete."
