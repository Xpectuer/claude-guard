#!/bin/sh
# Claude Guard MVP — start mihomo with root privileges.
#
# Invoked by the app as:
#   osascript -e 'do shell script "<bundle>/Contents/Resources/start-mihomo.sh" with administrator privileges'
#
# Fixed paths only. This script accepts no arguments on purpose: the app writes
# runtime.yaml first and then asks for one admin prompt to run exactly this file.
set -u

RUNTIME_DIR="__RUNTIME_DIR__"
RES="$(cd "$(dirname "$0")" && pwd)"
MIHOMO="$RES/mihomo"
CFG="$RUNTIME_DIR/runtime.yaml"
ENGINE="$RUNTIME_DIR/engine"
PIDF="$RUNTIME_DIR/mihomo.pid"
LOG="$RUNTIME_DIR/mihomo.log"

if [ ! -x "$MIHOMO" ]; then
  echo "ERROR: mihomo binary missing in app bundle" >&2
  exit 11
fi
if [ ! -f "$CFG" ]; then
  echo "ERROR: runtime.yaml missing" >&2
  exit 12
fi

mkdir -p "$ENGINE" 2>/dev/null || {
  echo "ERROR: cannot create $ENGINE" >&2
  exit 13
}
chmod 700 "$ENGINE" 2>/dev/null || true

# Already running for our exact config path? Nothing to do.
if [ -f "$PIDF" ]; then
  OLD="$(cat "$PIDF" 2>/dev/null || true)"
  case "${OLD:-}" in
    ''|*[!0-9]*) ;;
    *)
      if kill -0 "$OLD" 2>/dev/null && ps -p "$OLD" -o command= 2>/dev/null | grep -Fq "runtime.yaml"; then
        echo "already running pid $OLD"
        exit 0
      fi
      ;;
  esac
  rm -f "$PIDF"
fi

if ! "$MIHOMO" -t -d "$ENGINE" -f "$CFG" >/dev/null 2>&1; then
  echo "ERROR: mihomo config validation failed" >&2
  exit 14
fi

: >"$LOG" 2>/dev/null || true
chmod 600 "$LOG" 2>/dev/null || true
nohup "$MIHOMO" -d "$ENGINE" -f "$CFG" >>"$LOG" 2>&1 &
NEWPID=$!
echo "$NEWPID" >"$PIDF"

sleep 3
if ! kill -0 "$NEWPID" 2>/dev/null; then
  echo "ERROR: mihomo exited during startup" >&2
  tail -n 20 "$LOG" >&2 2>/dev/null || true
  rm -f "$PIDF"
  exit 20
fi

echo "started pid $NEWPID"
exit 0
