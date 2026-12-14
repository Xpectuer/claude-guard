#!/bin/sh
# Claude Guard MVP — stop mihomo with root privileges.
#
# Invoked by the app as:
#   osascript -e 'do shell script "<bundle>/Contents/Resources/stop-mihomo.sh" with administrator privileges'
#
# Fixed paths only, no arguments. Kills only the mihomo process that runs our
# own runtime.yaml, removes the TUN interface recorded at start, then removes
# runtime.yaml so nothing can be restarted by accident.
#
# Same rule as start-mihomo.sh: the runtime directory comes from the GUI console
# user at run time, never from the build machine's $HOME.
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

CFG="$RUNTIME_DIR/runtime.yaml"
ENGINE="$RUNTIME_DIR/engine"
PIDF="$RUNTIME_DIR/mihomo.pid"
LOG="$RUNTIME_DIR/mihomo.log"
TUN_NAME_FILE="$RUNTIME_DIR/tun.name"

# 0.2.5: the system DNS is a per-session change too. start-mihomo.sh writes
# dns-session before it points the physical service at 223.5.5.5/119.29.29.29;
# stop restores exactly that file and deletes it. An old or broken file is
# renamed `.stale` and never applied.
NETSETUP="/usr/sbin/networksetup"
DNS_SESSION="$RUNTIME_DIR/dns-session"
DNS_SESSION_STALE="$RUNTIME_DIR/dns-session.stale"

say() {
  printf '%s\n' "$*" >&2
  if [ -f "$LOG" ]; then
    printf '[stop %s] %s\n' "$(/bin/date '+%H:%M:%S')" "$*" >>"$LOG" 2>/dev/null || true
  fi
}

# Interface that owns the MVP TUN address (fake-ip range 198.18.0.1/16).
tun_iface() {
  /sbin/ifconfig -a 2>/dev/null | /usr/bin/awk '
    /^[A-Za-z0-9_.]+:/ { iface = $1; sub(":$", "", iface) }
    $1 == "inet" && $2 ~ /^198[.]18[.]0[.]1(:|$)/ { print iface; exit }'
}

owns_mvp_v4() {
  /sbin/ifconfig "$1" 2>/dev/null | /usr/bin/awk '
    $1 == "inet" && $2 ~ /^198[.]18[.]0[.]1(:|$)/ { found = 1 }
    END { exit found ? 0 : 1 }'
}

route_iface() {
  /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}'
}

route_gateway() {
  /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk '/gateway:/{print $2; exit}'
}

# Negative DNS cache survives a route change: the Air had `dig` answering while
# `curl` still said "Could not resolve host". Flush before and after the restore.
flush_dns() {
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

dns_session_field() {
  /usr/bin/awk -v k="$1" 'index($0, k ":") == 1 { print substr($0, length(k) + 3); exit }' \
    "$DNS_SESSION" 2>/dev/null
}

dns_session_servers() {
  /usr/bin/awk 'index($0, "dns:") == 1 { print substr($0, 6) }' "$DNS_SESSION" 2>/dev/null
}

restore_dns_session() {
  why="$1"
  [ -f "$DNS_SESSION" ] || return 0
  now="$(/bin/date +%s)"
  created="$(dns_session_field created)"
  svc="$(dns_session_field service)"
  empty="$(dns_session_field empty)"
  case "${created:-}" in
    ''|*[!0-9]*) created=0 ;;
  esac
  age=$((now - created))
  if [ -z "$svc" ] || [ "$created" -eq 0 ] || [ "$age" -gt 43200 ] || [ "$age" -lt -300 ]; then
    mv -f "$DNS_SESSION" "$DNS_SESSION_STALE" 2>/dev/null || rm -f "$DNS_SESSION"
    say "WARN: ignored stale DNS session (service: ${svc:-unknown}, ${age}s old); it was not applied"
    flush_dns
    return 0
  fi
  servers="$(dns_session_servers | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ *$//')"
  if [ "$empty" = "1" ] || [ -z "$servers" ]; then
    if "$NETSETUP" -setdnsservers "$svc" Empty >/dev/null 2>&1; then
      say "system DNS restored on $svc: Empty ($why)"
      rm -f "$DNS_SESSION"
    else
      say "WARN: cannot restore system DNS on $svc (networksetup failed); session file kept at $DNS_SESSION"
    fi
  else
    # shellcheck disable=SC2086 # one argument per saved server, names may have spaces
    if "$NETSETUP" -setdnsservers "$svc" $servers >/dev/null 2>&1; then
      say "system DNS restored on $svc: $servers ($why)"
      rm -f "$DNS_SESSION"
    else
      say "WARN: cannot restore system DNS on $svc (networksetup failed); session file kept at $DNS_SESSION"
    fi
  fi
  flush_dns
  return 0
}

# Destroy exactly the interface we recorded, and only while it owns
# 198.18.0.1. Tailscale (utun10, 100.x) and every other VPN are out of scope.
#
# On the Air `ifconfig utun11 destroy` returns
#   ifconfig: SIOCIFDESTROY: Invalid argument
# even after `down`. That must not turn a successful stop into a failure: the
# interface is only reclaimable at reboot, `down` already keeps traffic off it,
# and the route cleanup below still runs.
destroy_tun() {
  gone="$1"
  [ -n "$gone" ] || return 0
  if ! /sbin/ifconfig "$gone" >/dev/null 2>&1; then
    return 0
  fi
  if ! owns_mvp_v4 "$gone"; then
    say "not destroying $gone: no MVP address 198.18.0.1"
    return 0
  fi
  /sbin/ifconfig "$gone" down >/dev/null 2>&1 || true
  /bin/sleep 0.2
  if /sbin/ifconfig "$gone" destroy >/dev/null 2>&1 || ! owns_mvp_v4 "$gone"; then
    say "TUN $gone destroyed"
  else
    say "WARN: TUN $gone survived destroy (SIOCIFDESTROY), left down; reboot reclaims it (networking is unaffected)"
  fi
}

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
      if kill -0 "$PID" 2>/dev/null && ps -p "$PID" -o command= 2>/dev/null | grep -Fq "$CFG"; then
        kill_wait "$PID" || {
          restore_dns_session "stop: mihomo $PID did not exit"
          flush_dns
          echo "ERROR: mihomo $PID did not exit" >&2
          exit 21
        }
      fi
      ;;
  esac
  rm -f "$PIDF"
fi

flush_dns

# Safety net: any mihomo still bound to our exact config path (never another
# user's, never FlClash/ClashX, never the old ClaudeGuard daemon).
for p in $(ps -axo pid=,command= 2>/dev/null | grep -F "$CFG" | grep -v grep | awk '{print $1}'); do
  kill_wait "$p" || true
done

# ---- 0.2.4: remove the MVP TUN, prove it is ours --------------------------
# Killing mihomo normally destroys utun and macOS drops its routes with it.
# 0.2.3 left utun11 alive after mihomo was gone, so stop now owns the cleanup:
# a recorded tun.name is authoritative; without it, only an interface carrying
# 198.18.0.1 may be considered at all.
i=0
while [ "$i" -lt 15 ] && [ -n "$(tun_iface)" ]; do
  sleep 0.2
  i=$((i + 1))
done

TUN=""
if [ -f "$TUN_NAME_FILE" ]; then
  TUN="$(/bin/cat "$TUN_NAME_FILE" 2>/dev/null || true)"
fi
if [ -z "$TUN" ]; then
  TUN="$(tun_iface)"
fi
case "${TUN:-}" in
  utun[0-9]*) destroy_tun "$TUN" ;;
  '') ;;
  *) say "not destroying ${TUN}: not a utun interface" ;;
esac
rm -f "$TUN_NAME_FILE"

# ---- 0.2.3: undo the IPv4 takeover without touching anyone else's routes ----
# Only a route that still provably belongs to the MVP tunnel — the interface is
# alive and owns 198.18.0.1, or its gateway is 198.18.0.1 — may be removed. en0's
# default, Tailscale's 100.64/10 and every other VPN's routes are left alone,
# even if 0.0.0.0/1 happened to be taken over from them at start.
route_is_mvp() {
  probe="$1"
  [ "$(route_gateway "$probe")" = "198.18.0.1" ] && return 0
  iface="$(route_iface "$probe")"
  case "${iface:-}" in
    utun*) ;;
    *) return 1 ;;
  esac
  owns_mvp_v4 "$iface"
}

ROUTE_PROBLEM=""
for pair in "0.0.0.0/1:1.1.1.1" "128.0.0.0/1:128.1.1.1"; do
  net="${pair%%:*}"
  probe="${pair##*:}"
  route_is_mvp "$probe" || continue
  iface="$(route_iface "$probe")"
  if [ -n "$iface" ] && [ "$iface" = "$(tun_iface)" ]; then
    /sbin/route delete -net "$net" -interface "$iface" >/dev/null 2>&1 || \
      /sbin/route delete -net "$net" >/dev/null 2>&1 || true
  else
    # Gateway says 198.18.0.1 but the interface is not the MVP tunnel (or is
    # already gone): report instead of deleting a route we cannot prove is ours.
    ROUTE_PROBLEM="$probe still resolves through ${iface:-none} ($net)"
    continue
  fi
  route_is_mvp "$probe" && ROUTE_PROBLEM="$probe still resolves through $net"
done

rm -f "$CFG"
rm -rf "$ENGINE" 2>/dev/null || true

# 0.2.5: put the system DNS back even when the route cleanup found a problem
# (and even if mihomo is still around, handled above), so a failed stop cannot
# leave the owner without DNS.
restore_dns_session "stop"
flush_dns

if ps -axo command= 2>/dev/null | grep -F "$CFG" | grep -v grep >/dev/null 2>&1; then
  echo "ERROR: mihomo still running for $RUNTIME_DIR" >&2
  exit 22
fi

if [ -n "$ROUTE_PROBLEM" ]; then
  echo "ERROR: route not restored: $ROUTE_PROBLEM" >&2
  exit 23
fi

echo "stopped (console user $CONSOLE_USER), no MVP route left"
exit 0
