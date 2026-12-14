#!/bin/bash -p
set -eu
umask 077
base='/Library/Application Support/ClaudeGuardMVP'
RES="$base/helper"
cd "$RES"
CONSOLE_USER=$(stat -f %Su /dev/console)
[[ "$CONSOLE_USER" == "$(cat account)" && "$2" == "$(stat -f %u /dev/console)" ]] || exit 15
RUNTIME_DIR="$base/session"
mkdir "$base/lock" || exit 18
trap 'rmdir "$base/lock"' EXIT
[[ ! -L "$RUNTIME_DIR" ]] || exit 15
mkdir -p "$RUNTIME_DIR"
[[ "$(stat -f %u "$RUNTIME_DIR")" == 0 ]] || exit 15
# State and credentials are root-only. Only expose selected diagnostics.
chmod 711 "$RUNTIME_DIR"
finish() {
  rm -f "$RUNTIME_DIR/runtime.tmp"
  if [[ ! -e "$RUNTIME_DIR/mihomo.pid" ]]; then rm -f "$RUNTIME_DIR/runtime.yaml"; fi
  for file in mihomo.log routes-owned; do
    if [[ -f "$RUNTIME_DIR/$file" ]]; then
      chmod -N "$RUNTIME_DIR/$file" 2>/dev/null || :
      chmod +a "user:$CONSOLE_USER allow read,readattr" "$RUNTIME_DIR/$file" || :
    fi
  done
  rmdir "$base/lock"
}
trap finish EXIT
case "$1" in
  start)
    home=$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory | cut -d' ' -f2-)
    [[ "$home" == /* ]] || exit 15
    input="$home/Library/Application Support/ClaudeGuardMVP"
    for file in "$input" "$input/runtime.yaml" "$input/cli-input.teamkey"; do
      [[ ! -L "$file" && "$(stat -f %u "$file")" == "$2" ]] || exit 15
    done
    for file in mihomo.pid routes-owned dns-session tun.name; do
      [[ ! -e "$RUNTIME_DIR/$file" ]] || exit 18
    done
    phys=$(route -n get default | awk '/interface:/{print $2;exit}')
    # Read as the caller. Only canonical bytes made from a signed envelope
    # ever reach root mihomo. Never open a user-controlled output as root.
    set -o pipefail
    sudo -n -u "$CONSOLE_USER" -- /usr/bin/head -c 1048576 "$input/cli-input.teamkey" |
      ./verify-runtime "$phys" > "$RUNTIME_DIR/runtime.tmp" || exit 15
    sudo -n -u "$CONSOLE_USER" -- /usr/bin/cmp -s "$input/runtime.yaml" - < "$RUNTIME_DIR/runtime.tmp" || exit 15
    mv "$RUNTIME_DIR/runtime.tmp" "$RUNTIME_DIR/runtime.yaml"
    set +o pipefail
    trap '' HUP
    set +e
    . ./start-body
    ;;
  stop)
    set +e
    . ./stop-body
    ;;
  *) exit 64 ;;
esac
