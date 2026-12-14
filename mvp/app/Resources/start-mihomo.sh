#!/bin/sh
# Claude Guard MVP — start mihomo with root privileges.
#
# Invoked by the app as:
#   osascript -e 'do shell script "<bundle>/Contents/Resources/start-mihomo.sh" with administrator privileges'
#
# Fixed paths only. This script accepts no arguments on purpose: the app writes
# runtime.yaml first and then asks for one admin prompt to run exactly this file.
#
# The runtime directory is derived at run time from the GUI console user. Never
# bake the build machine's $HOME in here: the same .app is handed to another Mac,
# where the console user — the one the app itself writes runtime.yaml as — is
# somebody else.
set -u

CONSOLE_USER="$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)"
case "$CONSOLE_USER" in
  ''|root|*[!A-Za-z0-9._-]*)
    echo "ERROR: cannot determine console user" >&2
    exit 10
    ;;
esac
CONSOLE_HOME="$(/usr/bin/dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}')"
case "$CONSOLE_HOME" in
  /?*) ;;
  *) CONSOLE_HOME="/Users/$CONSOLE_USER" ;;
esac
RUNTIME_DIR="$CONSOLE_HOME/Library/Application Support/ClaudeGuardMVP"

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
  echo "ERROR: runtime.yaml missing (looked in $CFG)" >&2
  exit 12
fi

# Only run a config the console user wrote (the app writes it 600 as that user).
# Anything else means the GUI user and the admin session disagree: refuse.
CFG_OWNER="$(/usr/bin/stat -f '%Su' "$CFG" 2>/dev/null || true)"
if [ "$CFG_OWNER" != "$CONSOLE_USER" ]; then
  echo "ERROR: runtime.yaml is not owned by $CONSOLE_USER (owner: ${CFG_OWNER:-unknown})" >&2
  exit 15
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
      if kill -0 "$OLD" 2>/dev/null && ps -p "$OLD" -o command= 2>/dev/null | grep -Fq "$CFG"; then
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

# mihomo runs as root, but the app (a normal user) shows the tail of this log,
# so hand the file to the console user instead of leaving it 600 root.
: >"$LOG" 2>/dev/null || true
chown "$CONSOLE_USER" "$LOG" 2>/dev/null || true
chmod 600 "$LOG" 2>/dev/null || true

# Start mihomo detached, without nohup (0.2.2).
#
# Under `osascript … do shell script` — and even more so with administrator
# privileges — this script has no tty. macOS nohup is fatal there: it calls
# vproc_detach_from_console() unconditionally and, when that fails, does
# `err(127, "can't detach from console")` *before* exec'ing the utility. That
# is the 0.2.1 Air failure: mihomo never started and mihomo.log held only
#   nohup: can't detach from console: Inappropriate ioctl for device
#
# A background child of a non-interactive shell gets no SIGHUP when the shell
# exits and is re-parented to launchd; `</dev/null` keeps it off any console or
# tty. macOS ships no /usr/bin/setsid (checked with `command -v setsid`), and a
# brew-installed setsid is deliberately not used: `$!` would then be the
# wrapper's pid instead of mihomo's, breaking mihomo.pid and the kill -0 check.
"$MIHOMO" -d "$ENGINE" -f "$CFG" </dev/null >>"$LOG" 2>&1 &
NEWPID=$!
echo "$NEWPID" > "$PIDF"
chmod 644 "$PIDF" 2>/dev/null || true

sleep 3
if ! kill -0 "$NEWPID" 2>/dev/null; then
  echo "ERROR: mihomo exited during startup" >&2
  tail -n 20 "$LOG" >&2 2>/dev/null || true
  rm -f "$PIDF"
  exit 20
fi

echo "started pid $NEWPID"
exit 0
