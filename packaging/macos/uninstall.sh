#!/bin/bash
set -euo pipefail

# Claude Guard macOS uninstaller:
# 1) Validates path trust boundaries before touching targets (P2-02)
# 2) Unloads LaunchDaemon (com.claudeguard.service) and waits/verifies process exit BEFORE deleting files (P1-07)
# 3) Preserves third-party OS proxies unless verified managed-network-state.json ownership exists (P1-06)
# 4) Removes service socket, protected service directory, logs, plist, and app bundle cleanly (fails loudly on error)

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

verify_no_symlink_if_exists "/Library"
verify_no_symlink_if_exists "/Library/Application Support"
verify_no_symlink_if_exists "${SUPPORT_DIR}"
verify_no_symlink_if_exists "${BIN_DIR}"
verify_no_symlink_if_exists "${DATA_DIR}"
verify_no_symlink_if_exists "/Library/Logs"
verify_no_symlink_if_exists "${LOG_DIR}"
verify_no_symlink_if_exists "/Library/LaunchDaemons"
verify_no_symlink_if_exists "${PLIST_PATH}"
verify_no_symlink_if_exists "${LEGACY_PLIST_PATH}"
verify_no_symlink_if_exists "/Applications"
verify_no_symlink_if_exists "${APP_PATH}"
verify_no_symlink_if_exists "/private"
verify_no_symlink_if_exists "/private/var"
verify_no_symlink_if_exists "${RUN_DIR}"
verify_no_symlink_if_exists "${SOCKET_PATH}"
verify_no_symlink_if_exists "${SOCKET_LOCK_PATH}"
verify_no_symlink_if_exists "${OWNERSHIP_MARKER}"

# Capture ownership state BEFORE deleting ${SUPPORT_DIR} (P1-06).
MANAGED_PROXY_SERVICES=""
if [ -f "${OWNERSHIP_MARKER}" ]; then
    marker_uid="$(/usr/bin/stat -f '%u' "${OWNERSHIP_MARKER}")"
    marker_mode_oct="$(/usr/bin/stat -f '%OLp' "${OWNERSHIP_MARKER}")"
    marker_mode_dec=$((8#${marker_mode_oct}))
    if [ "${marker_uid}" -ne 0 ] || [ $((marker_mode_dec & 0022)) -ne 0 ]; then
        echo "WARNING: ignoring untrusted ownership marker ${OWNERSHIP_MARKER} (uid=${marker_uid}, mode=${marker_mode_oct})" >&2
    elif command -v plutil >/dev/null 2>&1; then
        # Read newline-delimited owned network service names if present (only when explicitly owned).
        if grep -q '"system_proxy_owned_by_claude_guard"[[:space:]]*:[[:space:]]*true' "${OWNERSHIP_MARKER}"; then
            MANAGED_PROXY_SERVICES="explicit-marker"
        fi
    fi
fi

pids_for_exact_binary() {
    local target_path="$1"
    if [ ! -e "${target_path}" ] || [ ! -x /usr/sbin/lsof ]; then
        return 0
    fi
    /usr/sbin/lsof -nP -d txt -F p -- "${target_path}" 2>/dev/null \
        | sed -n 's/^p//p' \
        | sort -u || true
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
    local pids
    pids="$(pids_for_exact_binary "${target_path}")"
    if [ -z "${pids}" ]; then
        return 0
    fi

    echo "==> Terminating lingering processes running ${target_path}..."
    for pid in ${pids}; do
        kill -TERM "${pid}" >/dev/null 2>&1 || true
    done

    for _ in $(seq 1 25); do
        pids="$(pids_for_exact_binary "${target_path}")"
        if [ -z "${pids}" ]; then
            return 0
        fi
        sleep 0.2
    done

    echo "==> Escalating SIGKILL for ${target_path}..."
    for pid in ${pids}; do
        kill -KILL "${pid}" >/dev/null 2>&1 || true
    done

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

echo "==> Removing LaunchDaemon plists, socket, protected state, logs, and app bundle..."
rm -f "${PLIST_PATH}" "${LEGACY_PLIST_PATH}" "${SOCKET_PATH}" "${SOCKET_LOCK_PATH}"
rm -rf "${SUPPORT_DIR}" "${LOG_DIR}" "${APP_PATH}"

if [ -n "${MANAGED_PROXY_SERVICES}" ]; then
    echo "INFO: found Claude Guard system-proxy ownership marker (${OWNERSHIP_MARKER}); restoring system proxies..."
    if command -v networksetup >/dev/null 2>&1; then
        while IFS= read -r service_name; do
            [ -z "${service_name}" ] && continue
            if [[ "${service_name}" == An\ asterisk* ]] || [[ "${service_name}" == \** ]]; then
                continue
            fi
            networksetup -setwebproxystate "${service_name}" off
            networksetup -setsecurewebproxystate "${service_name}" off
            networksetup -setsocksfirewallproxystate "${service_name}" off
            networksetup -setautoproxystate "${service_name}" off
        done < <(networksetup -listallnetworkservices 2>/dev/null || true)
    fi
else
    echo "INFO: no Claude Guard managed-network-state.json ownership record found; preserving existing system proxy and third-party network configuration."
fi

echo "==> Flushing macOS DNS cache..."
dscacheutil -flushcache >/dev/null 2>&1 || true
killall -HUP mDNSResponder >/dev/null 2>&1 || true

echo "Claude Guard uninstall complete."
