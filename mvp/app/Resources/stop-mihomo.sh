#!/bin/sh
# Claude Guard MVP — stop mihomo with root privileges.
#
# Invoked by the app as:
#   osascript -e 'do shell script "<bundle>/Contents/Resources/stop-mihomo.sh" with administrator privileges'
#
# Fixed paths only, no arguments. Kills only the mihomo process that runs our
# own runtime.yaml, then removes runtime.yaml so nothing can be restarted by
# accident.
set -u

RUNTIME_DIR="__RUNTIME_DIR__"
CFG="$RUNTIME_DIR/runtime.yaml"
ENGINE="$RUNTIME_DIR/engine"
PIDF="$RUNTIME_DIR/mihomo.pid"

kill_wait() {
  pid="$1"
  kill -TERM "$pid" 2>/dev/null || true
  i=0
  while [ "$i" -lt 40 ]; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.2
    i=$((i + 1))
  done
  kill -KILL "$pid" 2>/dev/null || true
  sleep 0.5
  kill -0 "$pid" 2>/dev/null && return 1
  return 0
}

if [ -f "$PIDF" ]; then
  PID="$(cat "$PIDF" 2>/dev/null || true)"
  case "${PID:-}" in
    ''|*[!0-9]*) ;;
    *)
      if kill -0 "$PID" 2>/dev/null && ps -p "$PID" -o command= 2>/dev/null | grep -Fq "runtime.yaml"; then
        kill_wait "$PID" || {
          echo "ERROR: mihomo $PID did not exit" >&2
          exit 21
        }
      fi
      ;;
  esac
  rm -f "$PIDF"
fi

# Safety net: any mihomo still bound to our exact config path.
for p in $(ps -axo pid=,command= 2>/dev/null | grep -F "ClaudeGuardMVP" | grep -F "runtime.yaml" | grep -v grep | awk '{print $1}'); do
  kill_wait "$p" || true
done

rm -f "$CFG"
rm -rf "$ENGINE" 2>/dev/null || true

if ps -axo command= 2>/dev/null | grep -F "ClaudeGuardMVP" | grep -F "runtime.yaml" | grep -v grep >/dev/null 2>&1; then
  echo "ERROR: mihomo still running for $RUNTIME_DIR" >&2
  exit 22
fi

echo "stopped"
exit 0
