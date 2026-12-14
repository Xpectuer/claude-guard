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

# Interface that owns the MVP TUN address (fake-ip range 198.18.0.1/16).
tun_iface() {
  /sbin/ifconfig -a 2>/dev/null | /usr/bin/awk '
    /^[A-Za-z0-9_.]+:/ { iface = $1; sub(":$", "", iface) }
    $1 == "inet" && $2 ~ /^198[.]18[.]0[.]1(:|$)/ { print iface; exit }'
}

# The interface the routing table really picks for a destination. This is the
# only check that matters: a route can sit in `netstat -rn` and still lose the
# lookup (scoped routes installed by the core do exactly that).
route_iface() {
  /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}'
}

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

# A start that cannot route must fail here, with mihomo already gone: leaving a
# half-taken-over machine is worse than not connecting at all.
abort_start() {
  why="$1"
  echo "ERROR: $why" >&2
  kill -TERM "$NEWPID" 2>/dev/null || true
  i=0
  while [ "$i" -lt 20 ]; do
    kill -0 "$NEWPID" 2>/dev/null || break
    sleep 0.2
    i=$((i + 1))
  done
  kill -KILL "$NEWPID" 2>/dev/null || true
  rm -f "$PIDF"
  tail -n 20 "$LOG" >&2 2>/dev/null || true
  exit 16
}

# ---- 0.2.3: take over IPv4 routing, and prove the lookup -------------------
# mihomo's auto-route left the Air with `netstat -rn` showing 128.0.0.0/1 via
# utun11 while `route -n get 1.1.1.1` and `route -n get 128.1.1.1` both answered
# en0: the route existed but was never selected, and 0.0.0.0/1 was missing
# entirely. So install both halves of IPv4 ourselves and verify with the only
# authority that matters — the routing table lookup, not netstat.
TUN=""
i=0
while [ "$i" -lt 25 ]; do
  TUN="$(tun_iface)"
  [ -n "$TUN" ] && break
  sleep 0.2
  i=$((i + 1))
done
if [ -z "$TUN" ]; then
  abort_start "MVP TUN interface (inet 198.18.0.1) not found after 5s"
fi

ensure_route() {
  net="$1"
  probe="$2"
  # `change` keeps an existing entry's flags, so it may "succeed" on a scoped
  # route that still loses the lookup. Fall back to delete + add, which yields
  # a plain interface route that unbound sockets actually follow.
  /sbin/route change -net "$net" -interface "$TUN" >/dev/null 2>&1 || \
    /sbin/route add -net "$net" -interface "$TUN" >/dev/null 2>&1 || true
  if [ "$(route_iface "$probe")" != "$TUN" ]; then
    /sbin/route delete -net "$net" >/dev/null 2>&1 || true
    /sbin/route add -net "$net" -interface "$TUN" >/dev/null 2>&1 || true
  fi
  picked="$(route_iface "$probe")"
  if [ "$picked" != "$TUN" ]; then
    abort_start "route lookup for $probe uses ${picked:-none}, expected $TUN ($net)"
  fi
}

ensure_route 0.0.0.0/1 1.1.1.1
ensure_route 128.0.0.0/1 128.1.1.1

echo "routes: 0.0.0.0/1 + 128.0.0.0/1 -> $TUN (route -n get verified)"
echo "started pid $NEWPID"
exit 0
