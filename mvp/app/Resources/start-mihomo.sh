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
TUN_NAME_FILE="$RUNTIME_DIR/tun.name"
# 0.2.7: what this session installed, so stop removes exactly its own
# 0/1 + 128/1 and /32 host routes — and reports, never deletes, a foreign half.
ROUTES_OWNED="$RUNTIME_DIR/routes-owned"
ROUTES_OWNED_STALE="$RUNTIME_DIR/routes-owned.stale"

# 0.2.5: the system resolver is per-session too. The Air kept 100.100.100.100
# (Tailscale DNS) as its default resolver while the TUN was up, so every app
# lookup bypassed the tunnel and died on Tailscale's unreachable old upstream.
# The physical service's DNS is saved here, set to 223.5.5.5/119.29.29.29 for
# the session, and restored by stop-mihomo.sh (or by abort_start below).
NETSETUP="/usr/sbin/networksetup"
DNS_SESSION="$RUNTIME_DIR/dns-session"
DNS_SESSION_STALE="$RUNTIME_DIR/dns-session.stale"
# 0.2.9: two resolver modes for the session.
#   tun-fakeip  -> 198.18.0.1 (the TUN itself). mihomo answers fake-ip, so
#                  every app resolves names without depending on a sniffable
#                  SNI (ECH/QUIC still match DOMAIN-SUFFIX after fake-ip
#                  mapping). Verified at start; falls back on any doubt.
#   upstream    -> 223.5.5.5/119.29.29.29, the 0.2.5-0.2.7 behaviour, where a
#                  bare-IP flow is recovered by the sniffer.
# 198.18.0.1 is the TUN address itself; on macOS a packet to the interface's
# own address can be looped back locally, so also try 198.18.0.2 (inside the
# /30, not the fake-ip pool's first answer .4.. and still hijacked by
# dns-hijack any:53). Whichever answers is the session resolver.
TUN_DNS_CANDIDATES="198.18.0.1 198.18.0.2"
DNS_SET_TUN="198.18.0.1"
DNS_SET_FALLBACK="223.5.5.5 119.29.29.29"
DNS_SET="$DNS_SET_FALLBACK"
DNS_MODE="upstream"
SERVICE=""
# Only a file this run wrote may be restored here; a leftover is renamed later.
DNS_SESSION_OURS=0

# DNS upstreams and the proxy server must not be pulled into the TUN. The
# default physical interface is read from the kernel at run time (the Air's
# gateway moved from 10.26.0.1 to 10.26.20.1 between two boots — never hardcode).
PHYS_IF=""
PHYS_GW=""
TUN=""
PRE_TUN=""
OWN_TUN=0
HOST_ROUTE_IPS=""
# 0.2.9: track exactly which /32 host routes (scoped vs unscoped), the gateway
# /32, and fallback net routes this run added, so abort_start rolls them back
# and stop-mihomo.sh deletes them with the matching modifier.
ADDED_SCOPED_HOSTS=""
ADDED_UNSCOPED_HOSTS=""
ADDED_NET_ROUTES=""
# Only claim a gateway /32 if our own add succeeded.
GW_HOST_ADDED=0

# One line to the caller (osascript output) and to mihomo.log, which is the only
# artifact left on the owner's machine after the window is closed.
say() {
  printf '%s\n' "$*" >&2
  if [ -f "$LOG" ]; then
    printf '[start %s] %s\n' "$(/bin/date '+%H:%M:%S')" "$*" >>"$LOG" 2>/dev/null || true
  fi
}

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

# An ordinary lookup can select an IFSCOPE route on macOS. Check the
# selected interface for both on-link and via-gateway replies. A bare
# unscoped WASCLONED cache entry still does not prove a durable route.
host_route_check() {
  if [ "$2" = scoped ]; then
    hrc_out="$(/sbin/route -n get -ifscope "$PHYS_IF" "$1" 2>/dev/null)" || return 1
  else
    hrc_out="$(/sbin/route -n get "$1" 2>/dev/null)" || return 1
  fi
  printf '%s\n' "$hrc_out" | /usr/bin/awk -v want="$PHYS_IF" '
    $1 == "interface:" { iface = $2 }
    $1 == "flags:" { flags = $0 }
    END {
      if (iface != want) {
        print "interface=" (iface ? iface : "none")
        exit 1
      }
      if (flags ~ /WASCLONED/ && flags !~ /IFSCOPE|STATIC/) {
        print "unscoped WASCLONED flags missing STATIC"
        exit 1
      }
    }'
}

# 0.2.7/0.2.9: exact /1 or /2 entry from the kernel table. `netstat` prints
# 0.0.0.0/1 as "0/1", 64.0.0.0/2 as "64.0/2", and 128.0.0.0/1 as "128.0/1"
# (short forms); long forms are accepted too. Output is "<iface> <gateway>" on
# one line, empty when no explicit entry exists.
half_route_entry() {
  /usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk -v want="$1" '
    function is_want(d) {
      if (want == "0.0.0.0/1")
        return d == "0/1" || d == "0.0/1" || d == "0.0.0/1" || d == "0.0.0.0/1"
      if (want == "64.0.0.0/2")
        return d == "64/2" || d == "64.0/2" || d == "64.0.0/2" || d == "64.0.0.0/2"
      return d == "128/1" || d == "128.0/1" || d == "128.0.0/1" || d == "128.0.0.0/1"
    }
    NF >= 4 && is_want($1) { print $4, $2; exit }'
}

# Exact /32 entry from the kernel table (<iface> <gateway>), empty when absent.
host_route_entry() {
  /usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk -v ip="$1" '
    $1 == ip || $1 == ip "/32" { print $4, $2; exit }'
}

is_ipv4() {
  case "${1:-}" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  printf '%s\n' "$1" | /usr/bin/awk -F. '
    NF != 4 { exit 1 }
    { for (i = 1; i <= 4; i++) { if ($i !~ /^[0-9]+$/ || $i + 0 > 255) exit 1 } }
    { exit 0 }'
}

# 0.2.5: negative answers survive a route/DNS change, and the Air showed
# `dig ipinfo.io` answering while `curl` still said "Could not resolve host".
# Flush on start, on stop and on every failed start (abort_start).
flush_dns() {
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

# 0.2.9: ask the MVP TUN's own DNS listener for a fake-ip answer. The generated
# runtime.yaml uses enhanced-mode fake-ip + dns-hijack any:53, so a query to
# 198.18.0.1 must answer 198.18.x.x without depending on the upstream. Empty
# output means "not ready"; the caller then keeps the real upstream resolvers
# and relies on the sniffer, as 0.2.5-0.2.7 did.
tun_dns_fakeip() {
  tdf_server="$1"
  tdf_name="$2"
  command -v dig >/dev/null 2>&1 || return 1
  tdf_out="$(dig @"$tdf_server" +time=1 +tries=1 +short A "$tdf_name" 2>/dev/null || true)"
  printf '%s\n' "$tdf_out" | /usr/bin/awk '/^198[.]18[.][0-9]+\.[0-9]+$/ { print; exit }'
}

# Returns 0 and sets DNS_SET_TUN to the first candidate that answers fake-ip.
tun_dns_ready() {
  # Three rounds, each query bounded by dig +time=1, so a dead listener costs
  # at most a few seconds before the upstream fallback — not 20 s.
  tdr_i=0
  while [ "$tdr_i" -lt 3 ]; do
    for tdr_srv in $TUN_DNS_CANDIDATES; do
      tdr_ans="$(tun_dns_fakeip "$tdr_srv" claude.ai 2>/dev/null || true)"
      if [ -n "$tdr_ans" ]; then
        DNS_SET_TUN="$tdr_srv"
        return 0
      fi
    done
    sleep 0.2
    tdr_i=$((tdr_i + 1))
  done
  return 1
}

# Which network service owns the physical interface? The DNS is set per
# service (`networksetup -setdnsservers`), never per interface.
service_for_iface() {
  [ -n "${1:-}" ] || return 0
  "$NETSETUP" -listnetworkserviceorder 2>/dev/null | /usr/bin/awk -v dev="$1" '
    /^\(([0-9]+|\*)\) / { svc = $0; sub(/^\(([0-9]+|\*)\) /, "", svc); next }
    /Device: / {
      d = $0
      sub(/.*Device: /, "", d)
      sub(/\).*/, "", d)
      gsub(/[ \t]+$/, "", d)
      if (d == dev && svc != "") { print svc; exit }
    }'
}

# DNS servers currently set on a service, one per line. Empty when the service
# inherits DHCP/Tailscale DNS.
service_dns() {
  "$NETSETUP" -getdnsservers "$1" 2>/dev/null | /usr/bin/awk '
    /There aren.t any DNS Servers/ { next }
    /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print; next }
    /^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$/ { print }'
}

# The session file is line based (no jq, no plistbuddy):
#   protocol/ session/ created/ service/ iface/ dns: one per server | empty: 1
dns_session_field() {
  /usr/bin/awk -v k="$1" 'index($0, k ":") == 1 { print substr($0, length(k) + 3); exit }' \
    "$DNS_SESSION" 2>/dev/null
}

dns_session_servers() {
  /usr/bin/awk 'index($0, "dns:") == 1 { print substr($0, 6) }' "$DNS_SESSION" 2>/dev/null
}

save_dns_session() {
  svc="$1"
  tmp="$DNS_SESSION.tmp.$$"
  {
    printf '# Claude Guard MVP DNS session — stop-mihomo.sh restores and deletes this file.\n'
    printf 'protocol: 1\n'
    printf 'session: %s-%s\n' "$$" "$(/bin/date +%s)"
    printf 'created: %s\n' "$(/bin/date +%s)"
    printf 'service: %s\n' "$svc"
    printf 'iface: %s\n' "$PHYS_IF"
    saved="$(service_dns "$svc")"
    if [ -n "$saved" ]; then
      printf '%s\n' "$saved" | while IFS= read -r ip; do
        [ -n "$ip" ] && printf 'dns: %s\n' "$ip"
      done
    else
      printf 'empty: 1\n'
    fi
  } >"$tmp" 2>/dev/null || return 1
  chown "$CONSOLE_USER" "$tmp" 2>/dev/null || true
  chmod 600 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$DNS_SESSION" 2>/dev/null || return 1
  return 0
}

# Restore only this round's file: a session older than 12h, without a service,
# or with a broken timestamp is renamed `.stale` and never applied (same rule as
# the 0.2.4 system-proxy backup). Safe to call with no file (no-op).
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
# GUI_ONLY_BEGIN
    return 1
# GUI_ONLY_END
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
      say "WARN: cannot restore system DNS on $svc (networksetup failed); session file kept"
    fi
  else
    # shellcheck disable=SC2086 # one argument per saved server, names may have spaces
    if "$NETSETUP" -setdnsservers "$svc" $servers >/dev/null 2>&1; then
      say "system DNS restored on $svc: $servers ($why)"
      rm -f "$DNS_SESSION"
    else
      say "WARN: cannot restore system DNS on $svc (networksetup failed); session file kept"
    fi
  fi
  flush_dns
  return 0
}

# 0.2.7: record exactly what this session installed. stop may only remove
# entries listed here (or, for an upgraded 0.2.6 session with no record, an
# entry that provably resolves into the MVP TUN). The file is line based:
#   protocol/ session/ created/ tun/ iface/ half: <net>/ host: <ip>
write_routes_owned() {
# GUI_ONLY_BEGIN
  local prefixes48
  # For abort, journal only confirmed successful additions, before any
  # rollback lookup. A failed observation must never manufacture ownership.
  if [ "${1:-}" = abort ]; then
    prefixes48=""
    for net48 in $ADDED_NET_ROUTES; do prefixes48="$prefixes48$net48 $TUN
"; done
  else
    prefixes48=$(short_prefix_entries) || return 1
  fi
# GUI_ONLY_END
  tmp="$ROUTES_OWNED.tmp.$$"
  {
    printf '# Claude Guard MVP owned routes — stop removes only what is listed here.\n'
    printf 'protocol: 1\n'
    printf 'session: %s-%s\n' "$$" "$(/bin/date +%s)"
    printf 'created: %s\n' "$(/bin/date +%s)"
    printf 'tun: %s\n' "$TUN"
    printf 'iface: %s\n' "$PHYS_IF"
    if [ "$GW_HOST_ADDED" = "1" ]; then
      printf 'gateway: %s\n' "$PHYS_GW"
    fi
    printf 'via: %s\n' "$PHYS_GW"
    for ip in $HOST_ROUTE_IPS; do printf 'target: %s\n' "$ip"; done
# GUI_ONLY_BEGIN
    printf '%s\n' "$prefixes48" | /usr/bin/awk -v tun="$TUN" '$2 == tun { print "half: " $1 }' || return 1
    : <<'CLI_HALF_RECORD'
# GUI_ONLY_END
    short_prefix_entries | /usr/bin/awk -v tun="$TUN" '$2 == tun { print "half: " $1 }'
# GUI_ONLY_BEGIN
CLI_HALF_RECORD
# GUI_ONLY_END
    for ip in $ADDED_SCOPED_HOSTS; do
      printf 'host: %s\n' "$ip"
      printf 'host-scoped: %s\n' "$ip"
    done
    for ip in $ADDED_UNSCOPED_HOSTS; do
      printf 'host: %s\n' "$ip"
      printf 'host-unscoped: %s\n' "$ip"
    done
  } >"$tmp" 2>/dev/null || return 1
  chown "$CONSOLE_USER" "$tmp" 2>/dev/null || true
  chmod 600 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$ROUTES_OWNED" 2>/dev/null || return 1
  return 0
}

# Tailscale's "override local DNS" installs 100.100.100.100 as the *default*
# resolver. Supplemental/scoped resolvers (ts.net, en0) are harmless: only a
# default block without a domain and without the Supplemental/Scoped flags
# bypasses the TUN. Never change Tailscale here; the owner decides.
tailscale_dns_override() {
  /usr/sbin/scutil --dns 2>/dev/null | /usr/bin/awk '
    /^resolver #[0-9]+/ { sup = 0; scoped = 0; hasdomain = 0; ts = 0; next }
    /flags.*Supplemental/ { sup = 1 }
    /flags.*Scoped/ { scoped = 1 }
    /domain[[:space:]]*:/ { hasdomain = 1 }
    /nameserver\[[0-9]+\][[:space:]]*:[[:space:]]*100[.]100[.]100[.]100/ { ts = 1 }
    /^$/ {
      if (ts && !sup && !scoped && !hasdomain) found = 1
      sup = 0; scoped = 0; hasdomain = 0; ts = 0
    }
    END {
      if (ts && !sup && !scoped && !hasdomain) found = 1
      exit found ? 0 : 1
    }'
}

warn_dns_environment() {
  if tailscale_dns_override; then
    say "WARN: Tailscale DNS 100.100.100.100 is still the default resolver; queries bypass the TUN and the Tailscale upstream may be unreachable (Air 0.2.4 SERVFAIL)"
    say "      turn off Tailscale DNS (tailscale set --accept-dns=false) or set the Wi-Fi DNS to 223.5.5.5; 0.2.5 does not change Tailscale"
  fi
}

# The old product's daemon manages the same routes/DNS. Detect, never kill:
# stopping it is the owner's call (and needs its own admin approval).
#
# 0.2.6: do not infer anything from
# /Library/LaunchDaemons/com.claudeguard.service.plist. After `launchctl
# bootout` the plist stays on disk while nothing is loaded, which is exactly the
# Air retest setup; the plist alone is not evidence. Ask launchd's system
# domain (`launchctl print system/<label>`) and the process table instead.
warn_legacy_service() {
  legacy_pids="$(/usr/bin/pgrep -f 'claude-guard-service' 2>/dev/null | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ *$//')"
  legacy_loaded=""
  if /bin/launchctl print system/com.claudeguard.service >/dev/null 2>&1; then
    legacy_loaded="com.claudeguard.service"
  fi
  if [ -n "$legacy_pids" ] || [ -n "$legacy_loaded" ]; then
    say "WARN: old ClaudeGuard service is still loaded/running (pids: ${legacy_pids:-none}${legacy_loaded:+; launchd: $legacy_loaded}); it may also manage routes/DNS and conflict with the TUN"
    say "      stop the old service first (launchctl bootout system/com.claudeguard.service) or test on a clean machine; 0.2.6 does not kill it"
  fi
}

# Resolve a proxy server given as a name. The TUN does not exist yet, so this
# uses the system resolver; a failure is fatal because a proxy without a host
# route would be pulled into the TUN and loop back into mihomo.
resolve_v4_all() {
  name="$1"
  out="$(/usr/bin/dscacheutil -q host -a name "$name" 2>/dev/null | /usr/bin/awk '/ip_address:/{print $2}')"
  if [ -z "$out" ] && [ -x /usr/bin/dig ]; then
    out="$(/usr/bin/dig +short +time=2 +tries=1 A "$name" 2>/dev/null || true)"
  fi
  for ip in $out; do
    is_ipv4 "$ip" && printf '%s\n' "$ip"
  done
}

# DNS upstreams from runtime.yaml (nameserver / default-nameserver /
# proxy-server-nameserver / fallback). Block lists only — the app writes them.
config_dns_ips() {
  /usr/bin/awk '
    function clean(s) {
      sub(/[ \t]+#.*$/, "", s)
      gsub(/^[ \t]+|[ \t]+$/, "", s)
      sub(/^"/, "", s); sub(/"$/, "", s)
      return s
    }
    /^[[:space:]]*#/ { next }
    /^dns:[[:space:]]*$/ { in_dns = 1; next }
    /^[^[:space:]]/ { in_dns = 0; list = 0 }
    in_dns && /^[[:space:]]+(default-nameserver|nameserver|proxy-server-nameserver|fallback):[[:space:]]*$/ {
      list = 1
      next
    }
    in_dns && list && /^[[:space:]]+-[[:space:]]+/ {
      v = $0
      sub(/^[[:space:]]+-[[:space:]]+/, "", v)
      print clean(v)
      next
    }
    in_dns && list { list = 0 }
  ' "$CFG"
}

# Proxy servers from runtime.yaml (`proxies[].server`), IP or name.
config_proxy_servers() {
  /usr/bin/awk '
    function clean(s) {
      sub(/[ \t]+#.*$/, "", s)
      gsub(/^[ \t]+|[ \t]+$/, "", s)
      sub(/^"/, "", s); sub(/"$/, "", s)
      return s
    }
    /^[[:space:]]*#/ { next }
    /^proxies:[[:space:]]*$/ { in_p = 1; next }
    /^[^[:space:]]/ { in_p = 0 }
    in_p && /^[[:space:]]+server:[[:space:]]*/ {
      v = $0
      sub(/^[[:space:]]+server:[[:space:]]*/, "", v)
      print clean(v)
    }
  ' "$CFG"
}

owns_mvp_v4() {
  /sbin/ifconfig "$1" 2>/dev/null | /usr/bin/awk '
    $1 == "inet" && $2 ~ /^198[.]18[.]0[.]1(:|$)/ { found = 1 }
    END { exit found ? 0 : 1 }'
}

# 0.2.9: every explicit /1 or /2 entry from the kernel table, printed as
# "<net> <iface> <gateway>". netstat shortens them (0/1, 64.0/2, 128.0/1);
# these are exactly the prefixes that must all point into the MVP TUN while
# the tunnel owns IPv4. A foreign one leaks a quarter or half of the space
# (the Air's 64.0.0.0/2 -> en0 swallowed claude.ai's 117.131.35.214 answer).
short_prefix_entries() {
  table="$(/usr/sbin/netstat -rn -f inet 2>/dev/null)" || return 1
  [ -n "$table" ] || return 1
  printf '%s\n' "$table" | /usr/bin/awk '
    function norm(d,   parts, n, oct, addr, i, pad, plen) {
      n = split(d, parts, "/")
      if (n != 2) return ""
      plen = parts[2] + 0
      if (plen != 1 && plen != 2) return ""
      oct = split(parts[1], addr, ".")
      if (oct < 1 || oct > 4) return ""
      for (i = 1; i <= oct; i++) {
        if (addr[i] !~ /^[0-9]+$/ || addr[i] + 0 > 255) return ""
      }
      pad = parts[1]
      for (i = oct; i < 4; i++) pad = pad ".0"
      return pad "/" plen
    }
    NF >= 4 {
      e = norm($1)
      if (e != "") print e, $4, $2
    }'
}

# 0.2.7: a stale/foreign 0/1 or 128/1 route is the Air 0.2.6 leak. mihomo's
# auto-route can be replaced by another daemon (old ClaudeGuard killswitch,
# FlClash) *after* the core installed it: 128/1 -> en0 sends every 128–255
# destination — including Claude's 160.79.104.x — outside the tunnel while the
# lower-half ipinfo probe still returns the team exit. Fail closed before any
# DNS change or launch, and never delete a route this MVP did not install.
# One human-readable range per short prefix, used by the fail-closed message.
short_prefix_range() {
  case "$1" in
    0.0.0.0/1) printf '0–127' ;;
    0.0.0.0/2) printf '0–63' ;;
    64.0.0.0/2) printf '64–127' ;;
    128.0.0.0/1) printf '128–255' ;;
    128.0.0.0/2) printf '128–191' ;;
    192.0.0.0/2) printf '192–255' ;;
    *) printf '' ;;
  esac
}

preflight_foreign_halves() {
  entries="$(short_prefix_entries)" || { echo "ERROR: cannot inspect IPv4 routing table" >&2; exit 17; }
  [ -n "$entries" ] || return 0
  found=0
  while IFS=' ' read -r e_net e_iface e_gw; do
    [ -n "$e_net" ] || continue
    # A live MVP session returned above. No remaining prefix belongs to this launch.
    found=1
    if [ "$e_net" = "128.0.0.0/1" ]; then
      echo "ERROR: 128/1 已被 ${e_iface:-unknown} 路由占用（可能旧服务 killswitch/FlClash 或 0.2.6 残留），upper-half 会泄漏；请先清理该路由或重启后再试。foreign 128.0.0.0/1 -> ${e_gw:-link} ${e_iface:-unknown} is not the MVP TUN; not deleting it (sudo route delete -net 128.0.0.0/1, or reboot)" >&2
    elif [ "$e_net" = "64.0.0.0/2" ]; then
      echo "ERROR: 64/2 已被 ${e_iface:-unknown} 路由占用（可能旧版残留），64–127 段会绕过 TUN；请先清理该路由或重启后再试。foreign 64.0.0.0/2 -> ${e_gw:-link} ${e_iface:-unknown} is not the MVP TUN; not deleting it (sudo route delete -net 64.0.0.0/2, or reboot)" >&2
    elif [ "$e_net" = "0.0.0.0/1" ]; then
      echo "ERROR: 0/1 已被 ${e_iface:-unknown} 路由占用（可能旧服务 killswitch/FlClash），0–127 段会绕过 TUN；请先清理该路由或重启后再试。foreign 0.0.0.0/1 -> ${e_gw:-link} ${e_iface:-unknown} is not the MVP TUN; not deleting it (sudo route delete -net 0.0.0.0/1, or reboot)" >&2
    else
      e_range="$(short_prefix_range "$e_net")"
      echo "ERROR: ${e_net} 已被 ${e_iface:-unknown} 路由占用${e_range:+（${e_range} 段会绕过 TUN）}（比 default 更具体的 /1 或 /2，不是 MVP TUN）；请先清理该路由或重启后再试。foreign ${e_net} -> ${e_gw:-link} ${e_iface:-unknown} is not the MVP TUN; not deleting it (sudo route delete -net ${e_net}, or reboot)" >&2
    fi
  done <<EOF
$entries
EOF
  if [ "$found" = "1" ]; then
    exit 17
  fi
  return 0
}

# Destroy exactly one interface, and only when it still owns 198.18.0.1.
# 0.2.3 left utun11 alive after mihomo exited; that interface is the one thing
# that may keep a route (or a default) pointing into a dead tunnel.
#
# The Air taught us that `ifconfig utunN destroy` can answer
#   ifconfig: SIOCIFDESTROY: Invalid argument
# even after `down`. A failed destroy must not fail the start/stop path: the
# interface is dropped at the next boot, and until then `down` keeps traffic off
# it. Never touch an interface without the MVP address (Tailscale is 100.x).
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
  # A Darwin utun can survive close. Only remove our two exact,
  # unscoped reject routes while both MVP addresses still identify it.
  if /sbin/ifconfig "$gone" | grep -Fq 'inet6 fdca:6a75:6172::1 '; then
    for half6 in ::/1 8000::/1; do
# GUI_ONLY_BEGIN
      releaseReject48 "$half6" "$gone" || { rollbackProblem48=1; return 1; }
      : <<'CLI_REJECT_46'
# GUI_ONLY_END
      if /usr/sbin/netstat -rn -f inet6 | /usr/bin/awk -v p="$half6" -v dev="$gone" '
        $1==p && $3 ~ /R/ && $3 !~ /I/ && $4==dev { found=1 }
        END { exit !found }'; then
        /sbin/route -n delete -inet6 "$half6" -interface "$gone" ||
          say "WARN: could not remove IPv6 reject $half6 on $gone"
      fi
# GUI_ONLY_BEGIN
CLI_REJECT_46
# GUI_ONLY_END
    done
    /sbin/ifconfig "$gone" inet6 fdca:6a75:6172::1 -alias || say "WARN: IPv6 alias cleanup failed"
  fi
  /sbin/ifconfig "$gone" down >/dev/null 2>&1 || true
  /bin/sleep 0.2
  if /sbin/ifconfig "$gone" destroy >/dev/null 2>&1 || ! owns_mvp_v4 "$gone"; then
    say "TUN $gone destroyed"
  else
    say "WARN: TUN $gone survived destroy (SIOCIFDESTROY), left down; reboot reclaims it"
  fi
}

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_573'
# GUI_ONLY_END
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
# GUI_ONLY_BEGIN
CLI_ONLY_573
CORE_SHA48="a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
. "$RES/stop-mihomo.sh" || exit 18
enter48 || { echo 'ERROR: GUI session unavailable' >&2; exit 18; }

# GUI_READERS_BEGIN
# These replace the CLI-compatible readers before the first GUI route probe.
route_iface() { checkIface48 "$1"; }
short_prefix_entries() { lookup48 "" prefixes "" ""; }
half_route_entry() { lookup48 "$1" exact "" ""; }
host_route_entry() { lookup48 "$1" exact "" ""; }
host_route_check() {
  local result picked
  if [ "$2" = scoped ]; then
    result=$(/sbin/route -n get -ifscope "$PHYS_IF" "$1" 2>/dev/null && printf .) || return 2
  else
    result=$(/sbin/route -n get "$1" 2>/dev/null && printf .) || return 2
  fi
  picked=$(printf '%s' "${result%.}" | parseRoute48 "$1" get "" host) || return 2
  [ "$picked" = "$PHYS_IF" ]
}
routeUnknown48() {
  rollbackProblem48=1
  abort_start "route ownership or selection unconfirmed"
}
# GUI_READERS_END
migrate48() {
  # No copy fallback. Destination is in a private directory, under both locks.
  /usr/bin/perl -MFcntl=:DEFAULT,:mode -e '
    use strict;
    my ($src,$pending,$dst,$uid)=@ARGV;
    sub opened {
      my ($name,$who)=@_;
      sysopen(my $f,$name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK) or die;
      my @s=stat $f;
      die unless @s && S_ISREG($s[2]) && ($s[2]&07777)==0600 && $s[3]==1 && $s[4]==$who;
      return ($f,@s[0,1]);
    }
    my ($p,$pd,$pi)=opened($pending,$uid);
    my ($f,$dev,$ino)=opened($src,$uid);
    my $v;
    die unless sysread($p,$v,64) && $v eq "$ino\n";
    die if lstat($dst) || !$!{ENOENT};
    rename($src,$dst) or die;
    my ($g,$d,$i)=opened($dst,$uid);
    die unless $d==$dev && $i==$ino;
    chown(0,0,$g)==1 && chmod(0600,$g)==1 or die;
    my ($h,$dd,$ii)=opened($dst,0);
    die unless $dd==$dev && $ii==$ino;
  ' "$RUNTIME_DIR/runtime.yaml" "$RUNTIME_DIR/gui-start.pending" "$CFG" "$UID48" 2>/dev/null
}
prepare48() {
  local src p
  src="$RES/mihomo"
  query48 com.claudeguard.service && [ -z "$info48" ] || return 1
  /usr/bin/pgrep -f 'claude-guard-service' >/dev/null 2>&1
  [ "$?" = 1 ] || return 1
  query48 "$LABEL48" && [ -z "$info48" ] && quiet48 || return 1
  for p in "$META48/"*.plist "$MARK48" "$CFG" "$ENGINE" "$RUN48/identity" "$PIDF" "$ROUTES_OWNED" "$DNS_SESSION" "$TUN_NAME_FILE"; do absent48 "$p" || return 1; done
  for p in "$CONSOLE_HOME" "$CONSOLE_HOME/Library" "$CONSOLE_HOME/Library/Application Support" "$RUNTIME_DIR"; do
    [ -d "$p" ] && [ ! -L "$p" ] || return 1
  done
  [ "$(stat -f %u "$RUNTIME_DIR")" = "$UID48" ] || return 1
  [ -f "$src" ] && [ ! -L "$src" ] && digest48 "$src" &&
    acl48 "$RUNTIME_DIR/runtime.yaml" && acl48 "$RUNTIME_DIR/gui-start.pending" || return 1
  if ! absent48 "$MIHOMO"; then file48 "$MIHOMO" 755 && digest48 "$MIHOMO" || return 1; else
    (umask 077; set -C; cat "$src" >"$MIHOMO") && chmod 755 "$MIHOMO" || return 1
  fi
  file48 "$MIHOMO" 755 && digest48 "$MIHOMO" && digest48 "$src" || return 1
  if ! absent48 "$LOG"; then /bin/rm "$LOG" || return 1; fi
  (umask 077; set -C; : >"$LOG") && chmod -N "$LOG" && file48 "$LOG" 600 &&
    chmod +a "user:$CONSOLE_USER allow read,readattr" "$LOG" || return 1
  [ "$(stat -f %u /dev/console)" = "$UID48" ] && absent48 "$ENGINE" || return 1
  token48=$(/usr/bin/uuidgen) && (umask 022; set -C; printf '%s\n' "$token48" >"$MARK48") &&
    ticket48 && absent48 "$plist48" || return 1
  issued48="$ticketValue48"
  rollback48=1
  ensure48 "$ENGINE" 700 && migrate48 && file48 "$CFG" 600 && absent48 "$RUNTIME_DIR/runtime.yaml" || return 1
  (umask 022; set -C; cat >"$plist48" <<PLIST48
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL48</string>
<key>Program</key><string>$MIHOMO</string>
<key>ProgramArguments</key><array><string>$MIHOMO</string><string>-d</string><string>$ENGINE</string><string>-f</string><string>$CFG</string></array>
<key>WorkingDirectory</key><string>$ENGINE</string>
<key>UserName</key><string>root</string><key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>$LOG</string><key>StandardErrorPath</key><string>$LOG</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><false/><key>EnablePressuredExit</key><false/>
</dict></plist>
PLIST48
  ) && file48 "$plist48" 644 && /usr/bin/plutil -lint "$plist48" >/dev/null
}
launch48() {
  local n
  digest48 "$MIHOMO" && digest48 "$RES/mihomo" && file48 "$CFG" 600 &&
    file48 "$plist48" 644 && [ "$(stat -f %u /dev/console)" = "$UID48" ] || return 1
  registering48=1
  ctl48 bootstrap system "$plist48" >/dev/null 2>&1 || {
    local code=$?
    # An interrupted registration can outlive this script. Leave an unresolved
    # reservation unless a loaded job can already be attributed and unloaded.
    if [ "$code" -gt 128 ] && ! (inspect48 && [ -n "$info48" ]); then rollback48=0; fi
    return 1
  }
  n=0
  while [ "$n" -lt 20 ]; do
    if inspect48 && [ -n "$fingerprint48" ]; then
      NEWPID=$pid48
      (umask 077; set -C; printf '%s %s\n' "$issued48" "$fingerprint48" >"$RUN48/identity") &&
      ready48 && digest48 "$RES/mihomo" &&
      # User-directory group inheritance varies. The hint never authorizes a stop.
      (umask 022; set -C; printf '%s\n' "$NEWPID" >"$PIDF") &&
      [ ! -L "$PIDF" ] && [ "$(stat -f '%u:%l:%Lp' "$PIDF")" = 0:1:644 ]
      return
    fi
    n=$((n+1)); sleep 0.1
  done
  return 1
}
prepare48 || { echo 'ERROR: GUI handoff rejected' >&2; exit 18; }
# GUI_ONLY_END

# A leftover TUN recorded by a previous 0.2.4 run is the only interface we can
# prove is ours. It may still own the default route; destroy it before reading
# the physical default, otherwise PHYS_IF would be the dead tunnel.
if [ -f "$TUN_NAME_FILE" ]; then
  STALE_TUN="$(/bin/cat "$TUN_NAME_FILE" 2>/dev/null || true)"
  case "${STALE_TUN:-}" in
    utun[0-9]*)
      say "leftover tun.name: $STALE_TUN (no mihomo for our config)"
      destroy_tun "$STALE_TUN"
      /bin/sleep 1
      ;;
  esac
  rm -f "$TUN_NAME_FILE"
fi

# A routes-owned file from a crashed run must never describe this new session.
# Rename it out of the way; stop's provable-MVP fallback still covers an
# upgraded 0.2.6 session that has no record at all.
if [ -f "$ROUTES_OWNED" ]; then
  mv -f "$ROUTES_OWNED" "$ROUTES_OWNED_STALE" 2>/dev/null || rm -f "$ROUTES_OWNED"
  say "leftover routes-owned from an earlier run renamed to routes-owned.stale (not applied)"
fi

if ! "$MIHOMO" -t -d "$ENGINE" -f "$CFG" >/dev/null 2>&1; then
  echo "ERROR: mihomo config validation failed" >&2
  exit 14
fi

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_639'
# GUI_ONLY_END
# mihomo runs as root, but the app (a normal user) shows the tail of this log,
# so hand the file to the console user instead of leaving it 600 root.
: >"$LOG" 2>/dev/null || true
chown "$CONSOLE_USER" "$LOG" 2>/dev/null || true
chmod 600 "$LOG" 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_639
:
# GUI_ONLY_END

# ---- 0.2.4: DNS upstreams and the proxy server stay on the physical NIC -----
# On the Air, once 0/1 + 128/1 pointed at the TUN, mihomo auto-detected the
# outbound interface for 223.5.5.5/119.29.29.29, found the TUN, refused it
# ("get same name with tun" -> "return '<invalid>' to avoid lookback"), and all
# DNS died before any domain rule could match. Pin the physical interface in the
# config (dns.interface-name / proxies[].interface-name) *and* install /32 host
# routes, so even unbound dialers keep going out of en0.
# GUI_ONLY_BEGIN
DEFAULT_ROUTE=$(checkIface48 default "" default) || exit 16
PHYS_IF="${DEFAULT_ROUTE%% *}"
PHYS_GW="${DEFAULT_ROUTE#* }"
is_ipv4 "$PHYS_GW" || exit 16
: <<'CLI_DEFAULT_46'
# GUI_ONLY_END
DEFAULT_ROUTE="$(/sbin/route -n get default 2>/dev/null || true)"
PHYS_IF="$(printf '%s\n' "$DEFAULT_ROUTE" | /usr/bin/awk '/interface:/{print $2; exit}')"
PHYS_GW="$(printf '%s\n' "$DEFAULT_ROUTE" | /usr/bin/awk '/gateway:/{print $2; exit}')"
# GUI_ONLY_BEGIN
CLI_DEFAULT_46
# GUI_ONLY_END
if [ -z "$PHYS_IF" ]; then
  echo "ERROR: no physical default interface" >&2
  exit 16
fi
case "$PHYS_IF" in
  utun*|lo*|gif*|stf*)
    echo "ERROR: default route uses $PHYS_IF, which is a tunnel, not a physical interface" >&2
    exit 16
    ;;
esac
say "physical default: $PHYS_IF${PHYS_GW:+ via $PHYS_GW}"

# 0.2.7 preflight, before any DNS change or process launch: an explicit half
# route outside the MVP TUN is a leak that the start script cannot safely
# repair (deleting it would delete somebody else's route). The lookups are
# logged for the record; the explicit entries are what fail closed.
# GUI_ONLY_BEGIN
pre_a=$(route_iface 1.1.1.1) || exit 17
pre_b=$(route_iface 128.1.1.1) || exit 17
: <<'CLI_PRE_46'
# GUI_ONLY_END
pre_a="$(route_iface 1.1.1.1)"
pre_b="$(route_iface 128.1.1.1)"
# GUI_ONLY_BEGIN
CLI_PRE_46
# GUI_ONLY_END
say "preflight lookups: 1.1.1.1 -> ${pre_a:-none}, 128.1.1.1 -> ${pre_b:-none} (default-route answers are normal here)"
preflight_foreign_halves

# 0.2.5 preflight: the old product's daemon may still own routes/DNS, and the
# system resolver may be pinned to Tailscale. Both are warnings, never actions.
# GUI_ONLY_BEGIN
: <<'CLI_ONLY_678'
# GUI_ONLY_END
warn_legacy_service
# GUI_ONLY_BEGIN
CLI_ONLY_678
:
# GUI_ONLY_END
flush_dns

add_target() {
  case " $HOST_ROUTE_IPS " in
    *" $1 "*) ;;
    *) HOST_ROUTE_IPS="${HOST_ROUTE_IPS:+$HOST_ROUTE_IPS }$1" ;;
  esac
}

# Always cover the two resolvers the generated config uses, even if the YAML
# parser ever misses them; plus whatever runtime.yaml declares.
for ip in 223.5.5.5 119.29.29.29 $(config_dns_ips); do
  is_ipv4 "$ip" && add_target "$ip"
done

PROXY_TARGETS=""
for server in $(config_proxy_servers); do
  if is_ipv4 "$server"; then
    ip_list="$server"
  else
    ip_list="$(resolve_v4_all "$server")"
    if [ -z "$ip_list" ]; then
      echo "ERROR: cannot resolve proxy server $server before TUN; refusing to start" >&2
      exit 16
    fi
    say "proxy server $server resolved to $(printf '%s' "$ip_list" | /usr/bin/tr '\n' ' ')"
  fi
  for ip in $ip_list; do
    is_ipv4 "$ip" || continue
    add_target "$ip"
    case " $PROXY_TARGETS " in
      *" $ip "*) ;;
      *) PROXY_TARGETS="${PROXY_TARGETS:+$PROXY_TARGETS }$ip" ;;
    esac
  done
done
[ -n "$PROXY_TARGETS" ] || { echo "ERROR: no IPv4 proxy server in runtime.yaml" >&2; exit 16; }

add_tracked_net() {
  case " $ADDED_NET_ROUTES " in
    *" $1 "*) ;;
    *) ADDED_NET_ROUTES="${ADDED_NET_ROUTES:+$ADDED_NET_ROUTES }$1" ;;
  esac
}

# RTM_CHANGE can rewrite a covering prefix. Never delete or adopt a
# pre-existing entry. Only successful adds belong to this session.
install_host_route() {
  route_ip="$1"
# GUI_ONLY_BEGIN
  local state rc
  state=$(lookup48 "$route_ip" scoped "$PHYS_IF" "$PHYS_GW") || routeUnknown48
  if [ "$state" = absent ] &&
     /sbin/route -n add -host "$route_ip" "$PHYS_GW" -ifscope "$PHYS_IF" >/dev/null 2>&1; then
    ADDED_SCOPED_HOSTS="$ADDED_SCOPED_HOSTS $route_ip"
  fi
  rc=0
  host_route_check "$route_ip" unscoped || rc=$?
  case "$rc" in
    0) ;;
    1) if /sbin/route -n add -host "$route_ip" "$PHYS_GW" >/dev/null 2>&1; then
         ADDED_UNSCOPED_HOSTS="$ADDED_UNSCOPED_HOSTS $route_ip"
       fi;;
    *) routeUnknown48;;
  esac
: <<'CLI_HOST_ADD_46'
# GUI_ONLY_END
  if ! same_host "$route_ip" scoped "$PHYS_IF" "$PHYS_GW" &&
     /sbin/route -n add -host "$route_ip" "$PHYS_GW" -ifscope "$PHYS_IF" >/dev/null 2>&1; then
    ADDED_SCOPED_HOSTS="$ADDED_SCOPED_HOSTS $route_ip"
  fi
  if ! host_route_check "$route_ip" unscoped >/dev/null &&
     /sbin/route -n add -host "$route_ip" "$PHYS_GW" >/dev/null 2>&1; then
    ADDED_UNSCOPED_HOSTS="$ADDED_UNSCOPED_HOSTS $route_ip"
  fi
# GUI_ONLY_BEGIN
CLI_HOST_ADD_46
# GUI_ONLY_END
}

# On-link gateways can appear as IFSCOPE/WASCLONED even for an ordinary
# lookup. Only the selected interface matters for this next hop.
ensure_gateway_route() {
  is_ipv4 "$PHYS_GW" || abort_start "missing physical IPv4 gateway on $PHYS_IF"
  gw_selected="$(route_iface "$PHYS_GW")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  if [ "$gw_selected" = "$PHYS_IF" ]; then
    say "gateway route: $PHYS_GW -> $PHYS_IF (existing)"
    return 0
  fi
  gw_entry="$(host_route_entry "$PHYS_GW")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  if [ -n "$gw_entry" ]; then
    gw_if="$(printf '%s\n' "$gw_entry" | /usr/bin/awk '{print $1}')"
    if [ "$gw_if" != "$PHYS_IF" ]; then
      abort_start "gateway $PHYS_GW has a /32 on ${gw_if:-unknown}, not $PHYS_IF; not deleting another route"
    fi
    say "gateway host route: $PHYS_GW exists but the unscoped lookup is ${gw_selected:-none}; adding the unscoped /32"
  fi
  gw_out="$(/sbin/route -n add -host "$PHYS_GW" -interface "$PHYS_IF" 2>&1)"
  gw_rc=$?
  if [ "$gw_rc" -eq 0 ]; then
    GW_HOST_ADDED=1
  fi
  gw_selected="$(route_iface "$PHYS_GW")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  if [ "$gw_selected" != "$PHYS_IF" ]; then
    abort_start "gateway $PHYS_GW uses ${gw_selected:-none}, expected $PHYS_IF (add exit $gw_rc: ${gw_out:-no output})"
  fi
  say "gateway route: $PHYS_GW -> $PHYS_IF (after add)"
}

# Check ordinary sockets and mihomo sockets bound to the physical device.
verify_host_routes() {
  stage="$1"
  gw_selected="$(route_iface "$PHYS_GW")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  if [ "$gw_selected" != "$PHYS_IF" ]; then
    abort_start "gateway $PHYS_GW uses ${gw_selected:-none} $stage, expected $PHYS_IF"
  fi
  for ip in $HOST_ROUTE_IPS; do
    for mode in unscoped scoped; do
# GUI_ONLY_BEGIN
      if check_err=$(host_route_check "$ip" "$mode"); then continue; else
        [ "$?" = 1 ] || routeUnknown48
      : <<'CLI_CHECK_46'
# GUI_ONLY_END
      if ! check_err="$(host_route_check "$ip" "$mode")"; then
# GUI_ONLY_BEGIN
CLI_CHECK_46
# GUI_ONLY_END
        picked="$(route_iface "$ip")"
# GUI_ONLY_BEGIN
        [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
        abort_start "DNS/proxy host route for $ip uses ${picked:-none} $stage, expected $PHYS_IF ($mode; ${check_err:-lookup failed})"
      fi
    done
  done
}

# 0.2.9: after installing /32 host routes, re-verify that all key IPv4 prefixes
# (covering every mihomo auto-route prefix 1/8..128/1 plus ipinfo and claude.ai)
# still resolve into $TUN. Any escape fails closed and rolls back this session.
TUN_VERIFY_PROBES="1.1.1.1 2.1.1.1 4.1.1.1 8.1.1.1 16.1.1.1 34.117.59.81 64.1.1.1 128.1.1.1 160.79.104.10"
verify_tun_prefixes() {
  stage="$1"
  bad=""
  for probe in $TUN_VERIFY_PROBES; do
    case " $HOST_ROUTE_IPS " in
      *" $probe "*) continue ;;
    esac
    got="$(route_iface "$probe")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
    if [ "$got" != "$TUN" ]; then
      bad="${bad:+$bad, }$probe -> ${got:-none}"
    fi
  done
  if [ -n "$bad" ]; then
    abort_start "key IPv4 prefixes left TUN $TUN $stage: $bad (expected $TUN); rolled back session changes"
  fi
}

# Compare scope, interface and next hop before removing an added /32.
same_host() {
  /usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk -v ip="$1" -v mode="$2" -v iface="$3" -v via="$4" '
    ($1 == ip || $1 == ip "/32") && $4 == iface && $3 ~ /H/ && $3 ~ /S/ &&
    (($3 ~ /I/) == (mode == "scoped")) &&
    ((via != "" && $2 == via) || (via == "" && $2 ~ /^link#/)) { found = 1 }
    END { exit !found }'
}

rollback_host_routes() {
  rb=""
  for ip in $ADDED_SCOPED_HOSTS; do
# GUI_ONLY_BEGIN
    releaseHost48 "$ip" scoped "$PHYS_IF" "$PHYS_GW" || { rollbackProblem48=1; return 1; }
    : <<'CLI_HOST_scoped'
# GUI_ONLY_END
    same_host "$ip" scoped "$PHYS_IF" "$PHYS_GW" &&
      /sbin/route -n delete -host "$ip" -ifscope "$PHYS_IF" >/dev/null 2>&1 || true
# GUI_ONLY_BEGIN
CLI_HOST_scoped
# GUI_ONLY_END
    rb="${rb:+$rb }${ip}(ifscope:$PHYS_IF)"
  done
  for ip in $ADDED_UNSCOPED_HOSTS; do
# GUI_ONLY_BEGIN
    releaseHost48 "$ip" unscoped "$PHYS_IF" "$PHYS_GW" || { rollbackProblem48=1; return 1; }
    : <<'CLI_HOST_unscoped'
# GUI_ONLY_END
    same_host "$ip" unscoped "$PHYS_IF" "$PHYS_GW" &&
      /sbin/route -n delete -host "$ip" >/dev/null 2>&1 || true
# GUI_ONLY_BEGIN
CLI_HOST_unscoped
# GUI_ONLY_END
    rb="${rb:+$rb }${ip}"
  done
  if [ "$GW_HOST_ADDED" = "1" ] && [ -n "$PHYS_GW" ]; then
# GUI_ONLY_BEGIN
    releaseHost48 "$PHYS_GW" unscoped "$PHYS_IF" "" || { rollbackProblem48=1; return 1; }
    : <<'CLI_HOST_gateway'
# GUI_ONLY_END
    same_host "$PHYS_GW" unscoped "$PHYS_IF" "" &&
      /sbin/route -n delete -host "$PHYS_GW" >/dev/null 2>&1 || true
# GUI_ONLY_BEGIN
CLI_HOST_gateway
# GUI_ONLY_END
    rb="${rb:+$rb }${PHYS_GW}(gateway)"
    GW_HOST_ADDED=0
  fi
  ADDED_SCOPED_HOSTS=""
  ADDED_UNSCOPED_HOSTS=""
  if [ -n "$rb" ]; then
    say "rolled back host routes: $rb"
  fi
}

rollback_net_routes() {
  for net in $ADDED_NET_ROUTES; do
# GUI_ONLY_BEGIN
    releaseHalf48 "$net" "$TUN" yes "" || { rollbackProblem48=1; return 1; }
    : <<'CLI_NET_46'
# GUI_ONLY_END
    entry="$(half_route_entry "$net")"
    [ -n "$entry" ] || continue
    e_iface="$(printf '%s\n' "$entry" | /usr/bin/awk '{print $1}')"
    if [ -n "$TUN" ] && [ "${e_iface:-}" = "$TUN" ]; then
      /sbin/route delete -net "$net" -interface "$TUN" >/dev/null 2>&1 || true
      say "rolled back fallback net route: $net"
    fi
# GUI_ONLY_BEGIN
CLI_NET_46
# GUI_ONLY_END
  done
  ADDED_NET_ROUTES=""
}

# Start mihomo detached, without nohup (0.2.2).
#
# Under `osascript … do shell script` — and even more so with administrator
# privileges — this script has no tty. macOS nohup is fatal there: it calls
# vproc_detach_from_console() unconditionally and, when that fails, does
# `err(127, "can't detach from console")` *before* exec'ing the utility. That
# is the 0.2.1 Air failure: mihomo never started and mihomo.log held only
#   nohup: can't detach from console: Inappropriate ioctl for device
#
# Snapshot the interfaces before the launch: anything with 198.18.0.1 that is
# already here belongs to another client and must never be destroyed by us.
PRE_TUN="$(tun_iface)"

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_865'
# GUI_ONLY_END
# A background child of a non-interactive shell gets no SIGHUP when the shell
# exits and is re-parented to launchd; `</dev/null` keeps it off any console or
# tty. macOS ships no /usr/bin/setsid (checked with `command -v setsid`), and a
# brew-installed setsid is deliberately not used: `$!` would then be the
# wrapper's pid instead of mihomo's, breaking mihomo.pid and the kill -0 check.
"$MIHOMO" -d "$ENGINE" -f "$CFG" </dev/null >>"$LOG" 2>&1 &
NEWPID=$!
echo "$NEWPID" > "$PIDF"
chmod 644 "$PIDF" 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_865
launch48 || { echo "ERROR: GUI bootstrap failed" >&2; exit 20; }
# GUI_ONLY_END

sleep 3
# GUI_ONLY_BEGIN
: <<'CLI_ONLY_876'
# GUI_ONLY_END
if ! kill -0 "$NEWPID" 2>/dev/null; then
  echo "ERROR: mihomo exited during startup" >&2
  tail -n 20 "$LOG" >&2 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_876
# Record a newly observed interface before attempting teardown. Never
# adopt an interface that was present at launch.
rememberTun48() {
  cleanupTun48=$(tun_iface)
  if [ "$OWN_TUN" = 1 ]; then cleanupTun48=$TUN
  elif [ "$cleanupTun48" = "$PRE_TUN" ]; then cleanupTun48=""; fi
  [ -n "$cleanupTun48" ] || return 0
  case "$cleanupTun48" in utun[0-9]*) ;; *) return 1;; esac
  if absent48 "$TUN_NAME_FILE"; then
    (umask 022; set -C; printf '%s\n' "$cleanupTun48" >"$TUN_NAME_FILE") || return 1
  fi
  [ -f "$TUN_NAME_FILE" ] && [ ! -L "$TUN_NAME_FILE" ] &&
    [ "$(cat "$TUN_NAME_FILE")" = "$cleanupTun48" ]
}
if ! ready48; then
  rememberTun48 || rollbackProblem48=1
  unload48 "$issued48" || exit 21
  echo "ERROR: mihomo exited during startup" >&2
# GUI_ONLY_END
  rm -f "$PIDF"
  STALE_TUN="$(tun_iface)"
  if [ -n "$STALE_TUN" ] && [ "$STALE_TUN" != "$PRE_TUN" ]; then
    destroy_tun "$STALE_TUN"
  elif [ -n "$STALE_TUN" ]; then
    say "not destroying $STALE_TUN: it existed before this launch"
  fi
# GUI_ONLY_BEGIN
  [ "${rollbackProblem48:-0}" = 0 ] && tunGone48 "$cleanupTun48" || exit 21
# GUI_ONLY_END
  rm -f "$TUN_NAME_FILE"
  flush_dns
# GUI_ONLY_BEGIN
  finalize48 "$issued48" || exit 21
# GUI_ONLY_END
  exit 20
fi

# A start that cannot route must fail here, with mihomo already gone: leaving a
# half-taken-over machine is worse than not connecting at all.
abort_start() {
  why="$1"
  say "ERROR: $why"
# GUI_ONLY_BEGIN
: <<'CLI_ONLY_896'
# GUI_ONLY_END
  kill -TERM "$NEWPID" 2>/dev/null || true
  i=0
  while [ "$i" -lt 20 ]; do
    kill -0 "$NEWPID" 2>/dev/null || break
    sleep 0.2
    i=$((i + 1))
  done
  kill -KILL "$NEWPID" 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_896
  rememberTun48 || rollbackProblem48=1
  if [ -n "$ADDED_NET_ROUTES$ADDED_SCOPED_HOSTS$ADDED_UNSCOPED_HOSTS" ] || [ "$GW_HOST_ADDED" = 1 ]; then
    if absent48 "$ROUTES_OWNED"; then write_routes_owned abort || rollbackProblem48=1; fi
  fi
  unload48 "$issued48" || exit 21
# GUI_ONLY_END
  rm -f "$PIDF"
# GUI_ONLY_BEGIN
  if [ "${rollbackProblem48:-0}" = 0 ]; then
# GUI_ONLY_END
  rollback_net_routes
# GUI_ONLY_BEGIN
  fi
  if [ "${rollbackProblem48:-0}" = 0 ]; then
# GUI_ONLY_END
  # 0.2.4: a failed start must not leave its own utun behind (0.2.3 did, and the
  # routeless interface stayed as the default route).
  if [ "$OWN_TUN" = "1" ] && [ -n "$TUN" ]; then
    destroy_tun "$TUN"
  else
    FAILED_TUN="$(tun_iface)"
    if [ -n "$FAILED_TUN" ] && [ "$FAILED_TUN" != "$PRE_TUN" ]; then
      destroy_tun "$FAILED_TUN"
    fi
  fi
# GUI_ONLY_BEGIN
  fi
  if [ "${rollbackProblem48:-0}" = 0 ] && tunGone48 "$cleanupTun48"; then
# GUI_ONLY_END
  rm -f "$TUN_NAME_FILE"
# GUI_ONLY_BEGIN
  else rollbackProblem48=1; fi
  if [ "${rollbackProblem48:-0}" = 0 ]; then
# GUI_ONLY_END
  rollback_host_routes
# GUI_ONLY_BEGIN
  fi
  if [ "${rollbackProblem48:-0}" = 0 ]; then
# GUI_ONLY_END
  rm -f "$ROUTES_OWNED"
# GUI_ONLY_BEGIN
  fi
# GUI_ONLY_END
  if [ "$DNS_SESSION_OURS" = "1" ]; then
    restore_dns_session "start aborted"
  fi
  flush_dns
# GUI_ONLY_BEGIN
  finalize48 "$issued48" || exit 21
: <<'CLI_ONLY_923'
# GUI_ONLY_END
  tail -n 20 "$LOG" >&2 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_923
:
# GUI_ONLY_END
  exit 16
}

# ---- 0.2.6: wait for IPv4 takeover, and prove the lookup --------------------
# 0.2.2's netstat could show 128.0.0.0/1 via utun11 while `route -n get 1.1.1.1`
# and `route -n get 128.1.1.1` both answered en0: the route existed but was
# never selected, and 0.0.0.0/1 was missing entirely. mihomo's auto-route owns
# both halves in 0.2.6, so wait for the lookups (not the log or netstat) and
# keep a loud, verified `route add` fallback for a core that does not deliver.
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
if [ -n "$PRE_TUN" ] && [ "$TUN" = "$PRE_TUN" ]; then
  abort_start "TUN $TUN existed before this launch; refusing to treat it as ours"
fi
OWN_TUN=1

# Record ownership so a later stop (or the next start) can prove this interface
# is ours instead of guessing from the address alone.
printf '%s\n' "$TUN" > "$TUN_NAME_FILE" 2>/dev/null || true
chown "$CONSOLE_USER" "$TUN_NAME_FILE" 2>/dev/null || true
chmod 644 "$TUN_NAME_FILE" 2>/dev/null || true
say "TUN $TUN up, recorded in tun.name"

# Kernel rejection covers TCP, UDP and cached AAAA answers independently of
# mihomo DNS/sniffing. Bind to this new utun so detach reclaims both routes.
verify_ipv6() {
  for v6 in 2606:4700::1111 2607:6bc0::10 8000::1; do
    lookup="$(/sbin/route -n get -inet6 "$v6" 2>&1)" || abort_start "IPv6 lookup failed: $v6 ($lookup)"
    printf '%s\n' "$lookup" | /usr/bin/awk -v tun="$TUN" '
      $1=="interface:" && $2==tun { own=1 }
      $1=="flags:" && $2 ~ /[<,]REJECT[,>]/ { reject=1 }
      END { exit !(own && reject) }
    ' || abort_start "IPv6 leak: expected REJECT on $TUN for $v6 ($lookup)"
  done
  say "IPv6 REJECT verified on $TUN"
}

/sbin/ifconfig "$TUN" inet6 fdca:6a75:6172::1 prefixlen 128 alias || abort_start "cannot configure IPv6 on $TUN"
for prefix in ::/1 8000::/1; do
  /sbin/route -n add -inet6 "$prefix" -interface "$TUN" -reject ||
    abort_start "IPv6 REJECT install failed for $prefix; leaving foreign routes intact"
done
verify_ipv6

# ---- 0.2.6: mihomo's auto-route owns 0/1 + 128/1 again ---------------------
# 0.2.5 set tun.auto-route: false and installed both halves here. On the Air
# neither half appeared, the script printed no ERROR, and the app's exit probe
# failed 25 s later; the /32 host routes and the DNS session were fine. 0.2.3 /
# 0.2.4 proved mihomo's auto-route does install both halves, so it owns them.
#
# The log is not evidence. Poll the routing lookup itself (`route -n get`), the
# only authority for what traffic actually selects, and require both halves
# before touching the /32 routes.
auto_route_ready() {
# GUI_ONLY_BEGIN
  local first second
  first=$(route_iface 1.1.1.1) && second=$(route_iface 128.1.1.1) || routeUnknown48
  [ "$first" = "$TUN" ] && [ "$second" = "$TUN" ]
  return $?
: <<'CLI_AUTO_46'
# GUI_ONLY_END
  [ "$(route_iface 1.1.1.1)" = "$TUN" ] && [ "$(route_iface 128.1.1.1)" = "$TUN" ]
# GUI_ONLY_BEGIN
CLI_AUTO_46
# GUI_ONLY_END
}

say "waiting for auto-route: 0.0.0.0/1 + 128.0.0.0/1 -> $TUN (max 10s)"
i=0
while [ "$i" -lt 40 ]; do
  auto_route_ready && break
  sleep 0.25
  i=$((i + 1))
done

if auto_route_ready; then
  say "auto-route took 0.0.0.0/1 + 128.0.0.0/1 -> $TUN"
else
  got_a="$(route_iface 1.1.1.1)"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  got_b="$(route_iface 128.1.1.1)"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
  say "WARN: auto-route did not take both halves after 10s (1.1.1.1 -> ${got_a:-none}, 128.1.1.1 -> ${got_b:-none}); installing them with route add"
  for pair in "0.0.0.0/1:1.1.1.1" "128.0.0.0/1:128.1.1.1"; do
    net="${pair%%:*}"
    probe="${pair##*:}"
# GUI_ONLY_BEGIN
    selected48=$(route_iface "$probe") || routeUnknown48
    [ "$selected48" = "$TUN" ] && continue
: <<'CLI_PROBE_46'
# GUI_ONLY_END
    [ "$(route_iface "$probe")" = "$TUN" ] && continue
# GUI_ONLY_BEGIN
CLI_PROBE_46
# GUI_ONLY_END
    out="$(/sbin/route add -net "$net" -interface "$TUN" 2>&1)"
    rc=$?
    if [ "$rc" -ne 0 ]; then
      # 0.2.7: a foreign daemon may have replaced this half after the preflight.
      # Only a route that is provably on our TUN may be deleted and re-added.
      entry="$(half_route_entry "$net")"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
      if [ -n "$entry" ]; then
        e_iface="$(printf '%s\n' "$entry" | /usr/bin/awk '{print $1}')"
        if [ "${e_iface:-}" != "$TUN" ]; then
          e_gw="$(printf '%s\n' "$entry" | /usr/bin/awk '{print $2}')"
          if [ "$net" = "128.0.0.0/1" ]; then
            abort_start "128/1 被 ${e_iface:-unknown} 重新占用（${e_gw:-link}），upper-half 会泄漏；未删除外来路由，请清理后重试"
          else
            abort_start "0/1 被 ${e_iface:-unknown} 重新占用（${e_gw:-link}）；未删除外来路由，请清理后重试"
          fi
        fi
      fi
      [ -n "$entry" ] || { say "ERROR: route add -net $net -interface $TUN failed (exit $rc): ${out:-no output}; no owned route to retry"; continue; }
      # "File exists" means an entry is present but the lookup does not select
      # it (a scoped route from the core). Drop and re-add: a plain interface
      # route is what unbound sockets actually follow.
      say "route add -net $net -interface $TUN failed (exit $rc): ${out:-no output}; deleting and retrying"
      dout="$(/sbin/route delete -net "$net" 2>&1)"
      drc=$?
      say "route delete -net $net (exit $drc): ${dout:-no output}"
      out="$(/sbin/route add -net "$net" -interface "$TUN" 2>&1)"
      rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
      say "ERROR: route add -net $net -interface $TUN failed (exit $rc): ${out:-no output}"
    else
      add_tracked_net "$net"
      say "fallback route installed: $net -> $TUN"
    fi
  done
  if ! auto_route_ready; then
    got_a="$(route_iface 1.1.1.1)"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
    got_b="$(route_iface 128.1.1.1)"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] || routeUnknown48
# GUI_ONLY_END
    abort_start "IPv4 takeover failed after the auto-route fallback: 1.1.1.1 -> ${got_a:-none}, 128.1.1.1 -> ${got_b:-none}, expected $TUN"
  fi
  say "fallback routes verified: 0.0.0.0/1 + 128.0.0.0/1 -> $TUN"
fi

# The /32 host routes go in only after the takeover. 0.2.4 installed them
# first; auto-route then rewrote the gateway hop and moved them into the TUN.
# Reuse or pin the physical gateway first, then install DNS/proxy /32s so
# both `route -n get 223.5.5.5` and the interface-bound lookup answer en0.
ensure_gateway_route
for ip in $HOST_ROUTE_IPS; do
  install_host_route "$ip"
done
say "host routes: $HOST_ROUTE_IPS -> $PHYS_IF (physical gateway $PHYS_GW)"

# "Installed" is not "selected" on macOS (0.2.2). Verify every DNS/proxy target
# after the takeover; a TUN answer here means DNS will loop back into mihomo and
# die. Both lookup modes must pass. The
# error names the target and the interface actually selected.
verify_host_routes "after TUN takeover"

# ---- 0.2.5/0.2.9: system DNS for this session ---------------------------
# The Air's default resolver was still Tailscale's 100.100.100.100, which the
# TUN cannot see (dns-hijack only catches packets inside utunN). Point the
# physical service at a working resolver for the session and save what was
# there so stop (or abort_start) can put it back. Never touch Tailscale.
#
# 0.2.9 prefers the TUN's own fake-ip DNS (198.18.0.1). Then a name lookup
# returns 198.18.x.x and mihomo maps the fake IP back to the domain, so
# DOMAIN-SUFFIX rules apply even when no SNI can be parsed (ECH/QUIC). It is
# only used after the listener demonstrably answers; otherwise the session
# keeps 223.5.5.5/119.29.29.29 and the sniffer-only path from 0.2.5-0.2.7.
SERVICE="$(service_for_iface "$PHYS_IF")"
if [ -z "$SERVICE" ]; then
  say "WARN: cannot map $PHYS_IF to a network service; system DNS left unchanged"
else
  # A leftover session file from a crashed run is never applied; it can only
  # confuse a later stop, so rename it out of the way.
  if [ -f "$DNS_SESSION" ]; then
    mv -f "$DNS_SESSION" "$DNS_SESSION_STALE" 2>/dev/null || rm -f "$DNS_SESSION"
    say "WARN: leftover DNS session from an earlier run renamed to dns-session.stale (not applied)"
  fi
  if save_dns_session "$SERVICE"; then
    DNS_SESSION_OURS=1
    if tun_dns_ready; then
      DNS_SET="$DNS_SET_TUN"
      DNS_MODE="tun-fakeip"
    else
      DNS_SET="$DNS_SET_FALLBACK"
      DNS_MODE="upstream"
      if command -v dig >/dev/null 2>&1; then
        say "WARN: MVP TUN DNS ($TUN_DNS_CANDIDATES) 未在探测窗口内返回 claude.ai 的 fake-ip；使用 ${DNS_SET}（域名只靠 sniffer 恢复）"
      else
        say "WARN: dig 不存在，无法验证 MVP TUN DNS ($TUN_DNS_CANDIDATES)；使用 ${DNS_SET}（域名只靠 sniffer 恢复）"
      fi
    fi
    # shellcheck disable=SC2086 # one or two servers, no spaces in any
    if "$NETSETUP" -setdnsservers "$SERVICE" $DNS_SET >/dev/null 2>&1; then
      flush_dns
      say "system DNS: $SERVICE -> $DNS_SET ($DNS_MODE; session saved, stop restores it)"
      if [ "$DNS_MODE" = "tun-fakeip" ]; then
        # The direct query above proved the listener; now prove the *system*
        # resolver actually uses it. Cached real answers or a resolver that
        # rejects a DNS server on another interface must fall back, not leave
        # the machine with a DNS setting nobody answers.
        rdns="$(/usr/bin/dscacheutil -q host -a name claude.ai 2>/dev/null | /usr/bin/awk '/ip_address:/{print $2; exit}')"
        case "${rdns:-}" in
          198.18.*)
            say "system resolver: claude.ai -> $rdns (fake-ip; DOMAIN-SUFFIX applies without SNI)"
            ;;
          *)
            DNS_SET="$DNS_SET_FALLBACK"
            DNS_MODE="upstream-fallback"
            # shellcheck disable=SC2086
            "$NETSETUP" -setdnsservers "$SERVICE" $DNS_SET >/dev/null 2>&1 || true
            flush_dns
            say "WARN: system resolver returned '${rdns:-nothing}' for claude.ai, not a fake-ip; fell back to $DNS_SET (域名只靠 sniffer 恢复)"
            ;;
        esac
      fi
    else
      say "WARN: cannot set system DNS on $SERVICE; the resolver may still bypass the TUN"
    fi
  else
    say "WARN: cannot save the DNS session for $SERVICE; system DNS left unchanged"
  fi
fi
warn_dns_environment


sleep 2
# GUI_ONLY_BEGIN
: <<'CLI_ONLY_1136'
# GUI_ONLY_END
kill -0 "$NEWPID" 2>/dev/null || abort_start "mihomo exited during route verification"
# GUI_ONLY_BEGIN
CLI_ONLY_1136
ready48 || abort_start "mihomo exited during route verification"
# GUI_ONLY_END
verify_host_routes "2s after TUN takeover"
say "host routes survived TUN takeover: $HOST_ROUTE_IPS -> $PHYS_IF"

# 0.2.7/0.2.9: immediately after installing /32 host routes (and before
# reporting success), re-verify that ALL key IPv4 prefixes — 1/8..128/1,
# ipinfo (34.117.59.81), 64.1.1.1, 128.1.1.1, claude.ai (160.79.104.10) —
# still resolve into $TUN. Any prefix that left $TUN aborts and rolls back
# every route/DNS/TUN change from this run.
verify_tun_prefixes "after host route install"
verify_ipv6
# GUI_ONLY_BEGIN
foreign=$(short_prefix_entries) || routeUnknown48
: <<'CLI_FINAL_46'
# GUI_ONLY_END
foreign="$(short_prefix_entries)" || abort_start "cannot read IPv4 routes after takeover"
# GUI_ONLY_BEGIN
CLI_FINAL_46
# GUI_ONLY_END
foreign="$(printf '%s\n' "$foreign" | /usr/bin/awk -v tun="$TUN" 'NF && $2 != tun { print $1 " -> " $2 }')"
[ -z "$foreign" ] || abort_start "foreign prefix after takeover: $foreign"
say "final lookup check: 1.1.1.1 + 128.1.1.1 -> $TUN (all key prefixes verified: $TUN_VERIFY_PROBES)"
if ! write_routes_owned; then
# GUI_ONLY_BEGIN
  rollbackProblem48=1
# GUI_ONLY_END
  abort_start "cannot record routes-owned; refusing to leave a tunnel whose routes stop cannot prove it owns"
fi
say "owned routes recorded: 0.0.0.0/1 + 128.0.0.0/1 + host routes -> $PHYS_IF (stop removes only these)"
# The takeover may have failed a mihomo DNS dial before the /32 routes existed;
# start (and abort_start) already flush, this clears anything from that window.
flush_dns

# GUI_ONLY_BEGIN
ready48 || abort_start "GUI job changed before commit"
rollback48=0
# GUI_ONLY_END
# From here on the machine is fully taken over: everything below is read-only
# reporting. A failure after this point would leave DNS on the session value,
# so keep it to echoes.
echo "dns: ${SERVICE:-unknown service} -> $(service_dns "${SERVICE:-}" 2>/dev/null | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ *$//')"
echo "routes: 0.0.0.0/1 + 128.0.0.0/1 -> $TUN (route -n get verified)"
echo "started pid $NEWPID"
exit 0
