#!/bin/bash
set -euo pipefail

# Claude Guard macOS uninstaller:
# 1) Unloads LaunchDaemon (com.claudeguard.service)
# 2) Terminates any lingering managed mihomo / claude-guard-service processes
# 3) Removes service socket, protected service directory, logs, plist, and app bundle
# 4) Disables OS system proxies across active network services and flushes macOS DNS cache

SUPPORT_DIR="/Library/Application Support/ClaudeGuard"
BIN_DIR="${SUPPORT_DIR}/bin"
LOG_DIR="/Library/Logs/ClaudeGuard"
PLIST_PATH="/Library/LaunchDaemons/com.claudeguard.service.plist"
LEGACY_PLIST_PATH="/Library/LaunchDaemons/com.team.claude-guard.plist"
APP_PATH="/Applications/Claude Guard.app"
SOCKET_PATH="/var/run/claude-guard.sock"
SOCKET_LOCK_PATH="/var/run/claude-guard.sock.lock"
SERVICE_LABEL="com.claudeguard.service"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: uninstall.sh must be run with root privileges (e.g., sudo bash $0)" >&2
    exit 1
fi

echo "==> Stopping and unloading LaunchDaemon ${SERVICE_LABEL}..."
launchctl bootout "system/${SERVICE_LABEL}" >/dev/null 2>&1 || true
launchctl bootout "system/com.team.claude-guard" >/dev/null 2>&1 || true
if [ -f "${PLIST_PATH}" ]; then
    launchctl unload -w "${PLIST_PATH}" >/dev/null 2>&1 || true
fi
if [ -f "${LEGACY_PLIST_PATH}" ]; then
    launchctl unload -w "${LEGACY_PLIST_PATH}" >/dev/null 2>&1 || true
fi

terminate_managed_binary() {
    local target_path="$1"
    local pids=""
    pids="$(pgrep -f -- "^${target_path}([[:space:]]|$)" 2>/dev/null || true)"
    if [ -n "${pids}" ]; then
        echo "==> Terminating lingering processes for ${target_path}..."
        for pid in ${pids}; do
            kill -TERM "${pid}" >/dev/null 2>&1 || true
        done
        sleep 2
        pids="$(pgrep -f -- "^${target_path}([[:space:]]|$)" 2>/dev/null || true)"
        if [ -n "${pids}" ]; then
            for pid in ${pids}; do
                kill -KILL "${pid}" >/dev/null 2>&1 || true
            done
        fi
    fi
}

terminate_managed_binary "${BIN_DIR}/claude-guard-service"
terminate_managed_binary "${BIN_DIR}/mihomo"

echo "==> Removing LaunchDaemon plists, socket, protected state, and app bundle..."
rm -f "${PLIST_PATH}" "${LEGACY_PLIST_PATH}" "${SOCKET_PATH}" "${SOCKET_LOCK_PATH}"
rm -rf "${SUPPORT_DIR}" "${LOG_DIR}" "${APP_PATH}"

echo "==> Resetting macOS system proxy settings on active network services..."
if command -v networksetup >/dev/null 2>&1; then
    while IFS= read -r service_name; do
        [ -z "${service_name}" ] && continue
        case "${service_name}" in
            An\ asterisk*|*\*|*"*"*)
                # Skip header or disabled services prefixed with '*'.
                if [[ "${service_name}" == An\ asterisk* ]] || [[ "${service_name}" == \** ]]; then
                    continue
                fi
                ;;
        esac
        networksetup -setwebproxystate "${service_name}" off >/dev/null 2>&1 || true
        networksetup -setsecurewebproxystate "${service_name}" off >/dev/null 2>&1 || true
        networksetup -setsocksfirewallproxystate "${service_name}" off >/dev/null 2>&1 || true
        networksetup -setautoproxystate "${service_name}" off >/dev/null 2>&1 || true
    done < <(networksetup -listallnetworkservices 2>/dev/null || true)
fi

echo "==> Flushing macOS DNS cache..."
dscacheutil -flushcache >/dev/null 2>&1 || true
killall -HUP mDNSResponder >/dev/null 2>&1 || true

echo "Claude Guard uninstall complete."
