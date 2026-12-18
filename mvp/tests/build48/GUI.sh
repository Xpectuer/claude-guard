#!/bin/bash
# Execute extracted functions only. Never source or invoke a product entry point.
set -euo pipefail
cd "$(dirname "$0")/../../.."
d=$(mktemp -d /tmp/b48gui.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
r=mvp/app/Resources
for kind in start stop; do
  path="$r/$kind-mihomo.sh"
  /bin/sh -n "$path"
  sed '/^# GUI_ONLY_BEGIN$/,/^# GUI_ONLY_END$/d' "$path" > "$d/body"
  git show "2a9f4229:$path" | cmp - "$d/body"
done
# No system calls to launchd or the process table. Non-root ownership substitutions
# are confined to this temp copy. Fail if extraction would include an entry point.
sed -n '/^absent48()/,/^if .*0##/p' "$r/stop-mihomo.sh" | sed '$d' > "$d/f"
sed -n '/^migrate48()/,/^prepare48 ||/p' "$r/start-mihomo.sh" | sed '$d' >> "$d/f"
sed -e '/\/usr\/bin\/perl .*alarm 10/c\
  fake_launch "$@"' -e '/^enter48() {$/,/^}$/d' -e '/^ensure48() {$/,/^}$/d' \
    -e 's|/usr/sbin/netstat |fake_netstat |g' -e 's|/sbin/route |fake_route |g' \
    -e 's|/sbin/ifconfig |fake_ifconfig |g' -e 's|/bin/ps |fake_ps |g' \
    -e 's|/usr/bin/pgrep |fake_pgrep |g' -e 's|/dev/console|mock_console|g' \
    -e 's|= 0:1:644|= "$UID48:1:644"|' -e 's|chmod -N |true |' -e 's|chmod +a |true |' \
    -e 's|chown(0,0,$g)==1|1|' -e 's|opened($dst,0)|opened($dst,$uid)|' "$d/f" > "$d/mock"
! grep -Eq '/(ps|launchctl|pgrep) |^enter48 \|\||^prepare48 \|\|' "$d/mock" || exit 1
# Replay actual GUI teardown branches with synthetic network functions only.
sed -n '/^restore_dns_session() {$/,/^}$/p' "$r/stop-mihomo.sh" | sed 's/(networksetup failed)/(mock failure)/g' >"$d/dns"
sed -n '/^unload48 "\$requested48"/,$p' "$r/stop-mihomo.sh" | sed 's|/sbin/route |fake_route |g' | sed "/^: <<'CLI_ONLY_437'$/,/^CLI_ONLY_437$/d" >"$d/stop"
sed -n '/^rememberTun48()/,/^abort_start() {/p' "$r/start-mihomo.sh" | sed '$d' >"$d/ready"
sed -n '/^abort_start() {$/,/^}$/p' "$r/start-mihomo.sh" | sed "/^: <<'CLI_ONLY_896'$/,/^CLI_ONLY_896$/d" >"$d/abort"
sed -n '/^owned_field()/,/^# Negative DNS/p' "$r/stop-mihomo.sh" >"$d/records"
sed -n '/^rollback_net_routes() {$/,/^}$/p' "$r/start-mihomo.sh" | sed 's|/sbin/route |fake_route |g' >>"$d/abort"
sed -n '/^rollback_host_routes() {$/,/^}$/p' "$r/start-mihomo.sh" | sed 's|/sbin/route |fake_route |g' >>"$d/abort"
! grep -E '/(sbin|usr/sbin)/|launchctl ' "$d/stop" "$d/ready" "$d/dns" "$d/abort" || exit 1
test -s "$d/stop" && test -s "$d/ready" || exit 1
sed -n '/^CORRUPTED_PREFIXES=""/,/^: <<.CLI_ONLY_267./p' "$r/stop-mihomo.sh" |
  sed '$d' >"$d/pre"
sed -n -e '/^# GUI_READERS_BEGIN$/,/^# GUI_READERS_END$/p' \
  -e '/^auto_route_ready() {$/,/^}$/p' -e '/^install_host_route() {$/,/^}$/p' \
  -e '/^ensure_gateway_route() {$/,/^}$/p' -e '/^preflight_foreign_halves() {$/,/^}$/p' \
  -e '/^write_routes_owned() {$/,/^}$/p' "$r/start-mihomo.sh" |
  sed -e '/^      echo "ERROR: .*not deleting it /s/(sudo route delete -net /(mock /g' -e 's|/sbin/route |fake_route |g' -e 's|  chown |  fake_chown |g' >"$d/startread"
# Remove only the unexecuted derivation inputs. Every remaining file must
# pass syntax and tool checks before the first source, including new fragments.
rm "$d/body" "$d/f"
for file in "$d"/*; do bash -n "$file" || exit 1; done
python3 -B mvp/tests/build48/Fence.py "$d"/* || exit 1
[ "${1:-}" != --check-only ] || exit 0
# Bare names (including the shell builtin kill) cannot fall back to the host.
for name in netstat route ifconfig launchctl kill killall pkill ps pgrep networksetup scutil dscacheutil sudo osascript dscl pfctl; do
  eval "$name() { echo forbidden >\"\$d/blocked\"; exit 99; }"
done
trap 'if [ -e "$d/blocked" ]; then rm -rf "$d"; exit 99; fi; rm -rf "$d"' EXIT
. "$d/mock"
cd "$d"
mkdir meta run user bundle
BASE48="$d"; RUN48="$d/run"; META48="$d/meta"; RES="$d/bundle"; UID48=$(id -u)
LABEL48=com.claudeguard.mvp.core
RUNTIME_DIR="$d/user"; PIDF="$RUNTIME_DIR/mihomo.pid"
TUN_NAME_FILE="$RUNTIME_DIR/tun.name"; DNS_SESSION="$RUNTIME_DIR/dns-session"
ROUTES_OWNED="$RUNTIME_DIR/routes-owned"
MARK48="$META48/config.present"; MIHOMO="$META48/mihomo"
CFG="$RUN48/runtime.yaml"; ENGINE="$RUN48/engine"; LOG="$META48/mihomo.log"
# FD kernel lock: contention, non-unlinking release, inherited holder and reacquisition.
(umask 077; : > root.lock)
inode=$(stat -f '%i' root.lock)
(
  exec 9<>root.lock
  /usr/bin/lockf -s -t 0 9
  /usr/bin/perl -e 'my @a=stat STDIN; my @b=lstat $ARGV[0]; exit unless $a[0]!=$b[0] || $a[1]!=$b[1]; die' root.lock <&9
  mkdir lock
  if mkdir lock 2>/dev/null; then exit 1; fi
  ( exec 9>&-; /usr/bin/lockf -k -s -t 0 root.lock /usr/bin/true ) && exit 1 || [ "$?" = 75 ]
  rmdir lock
)
/usr/bin/lockf -k -s -t 0 root.lock /usr/bin/true
[ "$inode" = "$(stat -f '%i' root.lock)" ]
# Exercise same-inode migration, owner/permissions, duplicates, links, stale ticket.
src="$RUNTIME_DIR/runtime.yaml"; pending="$RUNTIME_DIR/gui-start.pending"
(umask 077; printf 'test\n' >"$src"; : > "$pending")
denied() { if "$@"; then echo "expected rejection: $1" >&2; exit 1; fi; }
denied migrate48
stat -f %i "$src" > "$pending"
ln "$src" twin
denied migrate48
rm twin
ln -s nowhere "$CFG"
denied migrate48
rm "$CFG"
chmod 644 "$src"
denied migrate48
chmod 600 "$src"
migrate48
[ ! -e "$src" ] && [ "$(cat "$pending")" = "$(stat -f %i "$CFG")" ] || exit 1
rm "$CFG"
echo 'FD lock and migration controls passed'
# A file-backed mock preserves effects in command substitutions.
fake_launch() {
  local state
  state=$(cat state)
  case "$1" in
    print)
      if [ "$2" = system/com.claudeguard.service ]; then
        [ "$mode" = legacy ] && return 0
        echo 'Could not find service "com.claudeguard.service" in domain for system'; return 113
      fi
      [ "$2" = "system/$LABEL48" ] || return 77
      case "$state" in
        absent) echo "Could not find service \"$LABEL48\" in domain for system"; return 113;;
        unreadable) return 77;;
        denied) echo 'permission denied'; return 113;;
        replaced) printf '\tpath = foreign\n'; return;;
        exited) printf '\tpath = %s\n\tprogram = %s\n\tstate = not running\n' "$plist48" "$MIHOMO"; return;;
      esac
      printf '\tpath = %s\n\tprogram = %s\n\tstate = running\n\tpid = 456\n' "$plist48" "$MIHOMO";;
    bootstrap)
      [ "$2" = system ] && [ "$3" = "$plist48" ] || return 99
      echo bootstrap >>calls
      case "$mode" in
        fail) return 5;;
        early) echo exited >state;;
        lost) echo running >state; return 5;;
        *) echo running >state;;
      esac;;
    bootout)
      [ "$2" = "system/$LABEL48" ] || return 99
      echo bootout >>calls
      [ "$mode" != stuck ] || return 5
      echo absent >state;;
    *) return 99;;
  esac
}
fake_ps() {
  case "$*" in
    '-axww -o command=') [ "$mode" != orphan ] && echo other || echo "$MIHOMO -d $ENGINE -f $CFG";;
    *comm=) echo "$MIHOMO";;
    *command=) echo "$MIHOMO -d $ENGINE -f $CFG";;
    *lstart=) echo "$birth";;
    *uid=) echo 0;;
    *) return 1;;
  esac
}
file48() { [ -f "$1" ] && [ ! -L "$1" ]; }
digest48() { [ "$mode" != mismatch ]; }
sleep() { :; }
: >mock_console
: >"$MIHOMO"
birth=first
reset48() {
  rm -f "$PIDF" "$RUN48/identity"
  echo absent >state
  : >calls
  /usr/bin/uuidgen >"$MARK48"
  ticket48
  issued48=$ticketValue48
  : >"$plist48"; : >"$CFG"
  registering48=0
  mode=$1
}
clear48() {
  unload48 "$issued48"
  matches48 "$issued48" && [ -f "$CFG" ] || exit 1
  rm -f "$PIDF"
  finalize48 "$issued48"
  [ ! -e "$CFG" ] && [ ! -e "$MARK48" ] && [ ! -e "$plist48" ] || exit 1
  denied unload48 "$issued48"
  [ "$(tr '\n' ' ' <calls)" = "$1" ] || exit 1
}
fake_pgrep() { return 1; }
ensure48() { mkdir -m "$2" "$1"; }
dir48() { [ -d "$1" ]; }
CONSOLE_HOME=$d; CONSOLE_USER=fixture
mkdir -p "$d/Library/Application Support"
: >"$RES/mihomo"
echo absent >state
mode=legacy
denied prepare48
mode=success
(umask 077; echo synthetic >"$src")
stat -f %i "$src" > "$pending"
prepare48 || exit 1
[ -f "$MARK48" ] && [ -f "$CFG" ] && [ ! -e "$src" ] || exit 1
denied prepare48
/usr/bin/python3 - "$plist48" <<'PY'
import plistlib, sys
p = plistlib.load(open(sys.argv[1], 'rb'))
assert p['RunAtLoad'] and not p['KeepAlive'] and not p['EnablePressuredExit']
assert 'ProcessType' not in p and 'synthetic' not in str(p)
assert p['ProgramArguments'][0] == p['Program'] and p['ProgramArguments'][-1].endswith('/run/runtime.yaml')
PY
unload48 "$issued48"
finalize48 "$issued48"
echo 'synthetic handoff, duplicate start, plist, pre-bootstrap abort passed'
reset48 success
launch48
ready48
birth=reused
denied unload48 "$issued48"
birth=first
for s in unreadable denied replaced; do
  echo "$s" >state; denied unload48 "$issued48"
  [ -f "$MARK48" ] && [ -f "$CFG" ] && [ "$(cat calls)" = bootstrap ] || exit 1
done
echo running >state
clear48 'bootstrap bootout '
# A is cleaned by a second caller while the first authorization is delayed.
reset48 success
launch48
registering48=0
A=$issued48
clear48 'bootstrap bootout '
reset48 success
birth=generationB
launch48
registering48=0
B=$issued48
[ "$B" != "$A" ] || exit 1
denied unload48
denied unload48 "$A"
denied unload48 unknown
denied unload48 "$B" extra
# Recreate the marker with identical bytes but another inode, then put it back.
mv "$MARK48" held
cp held "$MARK48"
denied unload48 "$B"
mv held "$MARK48"
# A changed identity with the same PID is not the originally observed instance.
birth=reused
denied unload48 "$B"
birth=generationB
[ "$(cat calls)" = bootstrap ] && [ "$(cat state)" = running ] &&
  [ -f "$CFG" ] && [ -f "$plist48" ] && matches48 "$B" || exit 1
clear48 'bootstrap bootout '
echo 'stale same-UID stop, no ticket, ABA and PID reuse rejected without cleanup'
for m in fail lost early mismatch; do
  reset48 "$m"
  denied launch48
  case "$m" in
    mismatch) clear48 '';;
    fail) clear48 'bootstrap ';;
    *) clear48 'bootstrap bootout ';;
  esac
done
(
  . ./dns
  . ./abort
  say() { :; }
  flush_dns() { :; }
  dns_session_field() { case "$1" in created) date +%s;; service) echo fixture;; empty) echo 1;; esac; }
  dns_session_servers() { :; }
  NETSETUP=fake_dns
  fake_dns() { [[ "$fault" != *dns* ]]; }
  fake_netstat() {
    echo 'Destination Gateway Flags Netif'
    echo 'default 192.0.2.1 UGSc mock'
    if [ -f live-route ]; then echo '192.0.2.2 192.0.2.1 UHSI mock'; fi
  }
  fake_route() { [[ "$fault" != *route* ]] && rm -f live-route; }
  . ./records
  ROUTES_OWNED_VALID=0; OWNED_TUN=""; OWNED_IFACE=""; OWNED_GW=""
  tun_iface() { if [ -f live-tun ]; then echo utun42; fi; }
  destroy_tun() { if [[ "$fault" != *tun* ]]; then rm -f live-tun; fi; }
  tunGone48() { [ ! -f live-tun ]; }
  write_routes_owned() {
    printf 'protocol: 1\ncreated: %s\ntun: utun42\niface: mock\nvia: 192.0.2.1\nhost-scoped: 192.0.2.2\n' "$(date +%s)" >"$ROUTES_OWNED"
  }
  CORRUPTED_PREFIXES=""; OWN_TUN=1; TUN=utun42; PRE_TUN=""
  DNS_SESSION_OURS=1; GW_HOST_ADDED=0; PHYS_GW=192.0.2.1; PHYS_IF=mock
  ADDED_NET_ROUTES=""; ADDED_SCOPED_HOSTS=192.0.2.2; ADDED_UNSCOPED_HOSTS=""
  for scenario in normal route dns route-dns tun interrupted abort-route abort-dns abort-tun ready-tun; do
    fault=$scenario
    reset48 success
    mkdir "$ENGINE"
    launch48
    requested48=$issued48
    touch live-tun
    if [ "$scenario" != ready-tun ]; then
      touch "$DNS_SESSION" live-route
      echo utun42 >"$TUN_NAME_FILE"
      [[ "$scenario" = abort-* ]] || write_routes_owned
    fi
    rc=0
    case "$scenario" in
      normal) (set +e; . ./stop) || exit 1;;
      interrupted) (unload48 "$issued48" && exit 92) || rc=$?; [ "$rc" = 92 ] || exit 1;;
      ready-*) (set +e; ready48() { return 1; }; . ./ready) || rc=$?; [ "$rc" = 21 ] || exit 1;;
      abort-*) (set +e; ready48() { return 0; }; . ./ready; abort_start test) || rc=$?; [ "$rc" = 21 ] || exit 1;;
      *) (set +e; . ./stop) || rc=$?; [ "$rc" = 23 ] || exit 1;;
    esac
    if [ "$scenario" != normal ]; then
      [ -f "$CFG" ] && [ -d "$ENGINE" ] && [ -f "$RUN48/identity" ] &&
        [ -f "$plist48" ] && matches48 "$issued48" && [ "$(cat state)" = absent ] || exit 1
      case "$fault" in *route*) test -f "$ROUTES_OWNED" || exit 1;; esac
      case "$fault" in *dns*) test -f "$DNS_SESSION" || exit 1;; esac
      case "$fault" in *tun*) test -f "$TUN_NAME_FILE" || exit 1;; esac
      denied prepare48
      denied unload48 "$A"
      denied unload48 ""
      denied finalize48 "$A"
      denied finalize48 "$issued48"
      matches48 "$issued48" && [ -f "$CFG" ] || exit 1
      fault=none
      (set +e; . ./stop) || exit 1
    fi
    for path in "$CFG" "$MARK48" "$ENGINE" "$plist48" "$RUN48/identity" "$ROUTES_OWNED" "$DNS_SESSION" "$TUN_NAME_FILE" live-route live-tun; do
      [ ! -e "$path" ] || exit 1
    done
    [ "$(tr '\n' ' ' <calls)" = 'bootstrap bootout ' ] || exit 1
    echo "$scenario passed, one bootout"
  done

  # Use the real record parser and GUI lookup/release code. Failures after
  # a delete can leave the route live despite an acknowledgement.
  fake_netstat() {
    case "$fault" in
      empty) return 0;;
      malformed) echo 'not a table'; return 0;;
      initial) return 1;;
      targeted)
        # Reach the actual host/gateway probe after all six half checks.
        if [ "${2:-}" = -f ]; then
          echo x >>reads
          if [ "$(wc -l <reads)" -gt 6 ]; then return 1; fi
        fi;;
      post) [ ! -e deleted ] || return 1;;
    esac
    echo 'Destination Gateway Flags Netif'
    case "$fault" in
      header) return 0;;
      postheader) if [ -e deleted ]; then return 0; fi;;
    esac
    echo 'default 192.0.2.1 UGSc mock'
    case "$fault" in
      cut) printf '192.0.2.2 192.0.2.1 UHSI moc'; return;;
      missing) echo '192.0.2.2 192.0.2.1 UHSI'; return;;
      badvia) echo '192.0.2.2 ??? UHSI mock'; return;;
      badmask) echo '192.0.2.2/99 192.0.2.1 UHSI mock'; return;;
      badip) echo '192.0.2.256 192.0.2.1 UHSI mock'; return;;
      badhalf) echo '128.0/99 link#4 UCS utun42'; return;;
      badlink) echo '0/1 link#x UCS utun42'; return;;
    esac
    if [ -f live-route ]; then
      case "$kind" in
        scoped) echo '192.0.2.2 192.0.2.1 UHSI mock';;
        unscoped) echo '192.0.2.2 192.0.2.1 UHS mock';;
        gateway) echo '192.0.2.1 link#2 UHS mock';;
        low) echo '0/1 link#4 UCS utun42';;
        high) echo '128.0/1 link#4 UCS utun42';;
        foreign) echo '128.0/1 link#4 UCS other';;
      esac
    fi
    [ "$fault" != partial ]
  }
  fake_route() {
    if [[ "$*" == "-n get "* ]]; then
      [ "$fault" != get ] || return 1
      echo "route to: $3"
      echo 'destination: default'
      echo 'mask: default'
      case "$fault" in
        dupdest) echo 'destination: 192.0.2.4';;
        badto) echo 'route to:???';;
        badflags) echo 'flags: <NOT_REAL>';;
        badgetmask) echo 'mask: ???';;
      esac
      case "$fault" in
        badif) echo 'interface: ???'; return;;
        badgw) echo 'gateway: 999.0.0.1';;
        dupif) echo 'interface: en1';;
      esac
      echo 'gateway: 192.0.2.1'
      echo 'interface: mock'
      return
    fi
    echo delete >>deletes
    [ "$fault" != route ] || return 1
    touch deleted
    case "$fault" in post|postheader|remains) return 0;; esac
    rm -f live-route
  }
  for kind in scoped unscoped gateway low high; do
    ADDED_NET_ROUTES=""; ADDED_SCOPED_HOSTS=""; ADDED_UNSCOPED_HOSTS=""; GW_HOST_ADDED=0
    case "$kind" in
      scoped) ADDED_SCOPED_HOSTS=192.0.2.2; record='host-scoped: 192.0.2.2';;
      unscoped) ADDED_UNSCOPED_HOSTS=192.0.2.2; record='host-unscoped: 192.0.2.2';;
      gateway) GW_HOST_ADDED=1; record='gateway: 192.0.2.1';;
      low) ADDED_NET_ROUTES=0.0.0.0/1; record="half: $ADDED_NET_ROUTES";;
      high) ADDED_NET_ROUTES=128.0.0.0/1; record="half: $ADDED_NET_ROUTES";;
    esac
    for origin in stop abort; do
      reset48 success
      mkdir "$ENGINE"
      launch48
      requested48=$issued48
      touch live-route; echo utun42 >"$TUN_NAME_FILE"
      printf 'protocol: 1\ncreated: %s\ntun: utun42\niface: mock\nvia: 192.0.2.1\n%s\n' "$(date +%s)" "$record" >"$ROUTES_OWNED"
      cp "$ROUTES_OWNED" expected
      extra=""
      case "$kind" in
        scoped) extra="header badvia badmask badip postheader cut missing";;
        low) extra="badlink postheader";;
        high) extra="badhalf postheader";;
      esac
      case "$origin:$kind" in stop:low|stop:high) extra="$extra badif badgw dupif dupdest badto badflags badgetmask";; esac
      for fault in route initial targeted empty malformed partial post remains $extra get none; do
        case "$origin:$kind:$fault" in stop:low:get|stop:high:get) ;; *:get) continue;; esac
        case "$origin:$kind:$fault" in stop:scoped:targeted|stop:unscoped:targeted|stop:gateway:targeted) ;; *:targeted) continue;; esac
        : >reads; : >deletes; rm -f deleted; rc=0
        if [ "$origin" = abort ] && [ "$fault" != none ]; then
          (set +e; ready48() { return 0; }; . ./ready; abort_start test) || rc=$?
          expectedRC=21
        else
          (set +e; . ./stop) || rc=$?
          expectedRC=23
        fi
        if [ "$fault" = none ]; then
          [ "$rc" = 0 ] && [ ! -e live-route ] && [ ! -e "$MARK48" ] && [ ! -e "$CFG" ] || exit 1
          break
        fi
        [ "$rc" = "$expectedRC" ] && matches48 "$issued48" && [ -f "$CFG" ] &&
          cmp expected "$ROUTES_OWNED" || { echo "failed: $kind $origin $fault $rc"; exit 1; }
        case "$fault" in
          initial|targeted|empty|malformed|partial|header|cut|missing|badvia|badmask|badip|badlink|badhalf) [ ! -s deletes ] || exit 1;;
          post|postheader|remains) [ -s deletes ] && [ -e live-route ] || exit 1;;
        esac
        echo "$origin $kind $fault retained"
      done
      [ "$(tr '\n' ' ' <calls)" = 'bootstrap bootout ' ] || exit 1
      echo "$origin $kind readable retry passed"
    done
  done
  # Reset the synthetic route before each fault, so each bad get follows
  # a successful delete and netstat readback in this very invocation.
  kind=low
  for fault in dupdest badto badflags badgetmask none; do
    touch live-route
    : >deletes
    rc=0
    releaseHalf48 0.0.0.0/1 utun42 yes 64.1.1.1 || rc=$?
    [ ! -e live-route ] && [ "$(cat deletes)" = delete ] || exit 1
    if [ "$fault" = none ]; then [ "$rc" = 0 ] || exit 1; else [ "$rc" = 1 ] || exit 1; fi
    echo "post-delete selection $fault rc=$rc"
  done
  kind=foreign; fault=none
  : >deletes; touch live-route
  releaseHalf48 128.0.0.0/1 utun42 yes 128.1.1.1
  [ ! -s deletes ] && [ -f live-route ] || exit 1
  echo 'foreign half untouched'
  fake_netstat() {
    [ "$3" = inet6 ] || return 1
    [ "$fault" != initial ] || return 1
    if [ "$fault" = post ] && [ -e deleted ]; then return 1; fi
    echo 'Destination Gateway Flags Netif'
    [ "$fault" != header ] || return 0
    if [ "$fault" = postheader ] && [ -e deleted ]; then return 0; fi
    echo 'fe80::%en0/64 link#4 UCS en0'
    case "$fault" in
      badmask) echo '::/129 link#4 URS utun42'; return;;
      badip) echo '2001:db8:::1 link#4 URS utun42'; return;;
      badvia) echo '::/1 ??? URS utun42'; return;;
      zone) echo 'fe80::%en7/64 link#3 UCS en0'; return;;
    esac
    echo 'default fe80::1%en0 UGcg en0'
    if [ -f live-route ]; then
      if [ "$fault" = darwin ]; then
        echo "::/1 $via6 URScg utun13"
        echo "8000::/1 $via6 URSc utun13"
      else
        echo '::/1 link#4 URS utun42'
      fi
    fi
  }
  for fault in initial post remains header postheader badmask badip badvia zone; do
    rm -f deleted
    : >deletes
    denied releaseReject48 ::/1 utun42
    case "$fault" in post|remains|postheader) test -s deletes || exit 1;; *) test ! -s deletes || exit 1;; esac
    test -f live-route || exit 1
  done
  fault=none
  releaseReject48 ::/1 utun42 || exit 1
  [ ! -e live-route ] || exit 1
  echo 'IPv6 reject lookup, postcheck and retry passed'
  fault=darwin
  for net6 in ::/1 8000::/1; do
    touch live-route
    : >deletes
    for via6 in utun14 '???' 'utun13!'; do
      denied releaseReject48 "$net6" utun13
      [ ! -s deletes ] && [ -f live-route ] || exit 1
    done
    for via6 in utun13 link#4 fe80::1%utun13; do
      touch live-route
      : >deletes
      releaseReject48 "$net6" utun13 || exit 1
      [ ! -e live-route ] && [ "$(cat deletes)" = delete ] || exit 1
    done
  done
  echo 'Darwin IPv6 reject interface gateway and both halves passed'
  # Parser controls independent of the fixture state above.
  reply='   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0'
  printf '%s\n' "$reply" | parseRoute48 default get "" default | grep -qx 'en0 192.0.2.1'
  for edit in 's/mask: default/mask: ???/' 's/mask: default/mask: 255.255.0.0/' \
    's/mask: default/mask: 255.0.255.0/' '/mask:/d' 's/destination: default/destination: 192.0.2.4/' \
    's/to: default/to: 192.0.2.4/' 's/UP,GATEWAY/UP,NOT_REAL/' 's/UP,GATEWAY/UP,UP/'; do
    if printf '%s\n' "$reply" | sed "$edit" | parseRoute48 default get "" default; then exit 1; fi
  done
  for extra in 'destination: default' 'route to: default' 'route to:???' 'mask: default' 'flags: <UP>'; do
    if printf '%s\n%s\n' "$reply" "$extra" | parseRoute48 default get "" default; then exit 1; fi
  done
  printf 'route to: 192.0.2.3\ndestination: 128.0.0.0\nmask: 128.0.0.0\ngateway: 192.0.2.1\ninterface: en0\n' |
    parseRoute48 192.0.2.3 get "" "" | grep -qx en0
  printf 'route to: 192.0.2.3\ndestination: 192.0.2.3\ngateway: 192.0.2.1\ninterface: en0\nflags: <UP,HOST,STATIC>\n' |
    parseRoute48 192.0.2.3 get "" host | grep -qx en0
  printf 'route to: 192.0.2.3\ndestination: default\ngateway: 192.0.2.1\ninterface: en0\n' |
    parseRoute48 192.0.2.3 get utun42 "" | grep -qx en0
  for invalid in 'interface: en0 extra' 'interface: ???' 'destination: 192.0.2.3/99' 'gateway: ???' 'route to: 192.0.2.4'; do
    if printf '%s\ninterface: en0\n' "$invalid" | parseRoute48 192.0.2.3 get utun42 ""; then exit 1; fi
  done
  if printf 'interface: en' | parseRoute48 192.0.2.3 get utun42 ""; then exit 1; fi
  echo 'route get valid selection and malformed/truncated input controls passed'
  . ./startread
  fake_chown() { return 1; }
  fake_netstat() {
    if [ "$fault" = failure ]; then return 1; fi
    echo 'Destination Gateway Flags Netif'
    if [ "$fault" = header ]; then return 0; fi
    echo 'default 192.0.2.1 UGSc mock'
    case "$fault" in
      malformed) echo '128.0/99 link#3 UCS utun42';;
      duplicate) echo 'Destination Gateway Flags Netif';;
      conflict)
        echo '0/1 link#3 UCS utun42'; echo '0/1 link#4 UCS other'
        echo '192.0.2.1 link#3 UHS mock'; echo '192.0.2.1 link#4 UHS other';;
      prefix) echo '128.0/1 link#3 UCS utun42';;
    esac
  }
  fake_route() {
    [[ "$*" == "-n get "* ]] || { touch mutation; return 1; }
    if [ "$fault" = failure ]; then return 1; fi
    if [ "$fault" = header ]; then echo 'Routing tables'; return; fi
    echo "route to: ${!#}"
    echo 'destination: default'
    if [ "$fault" = badgetmask ]; then echo 'mask: ???'; else echo 'mask: default'; fi
    case "$fault" in
      dupdest) echo 'destination: 192.0.2.4';;
      badto) echo 'route to:???';;
      badflags) echo 'flags: <NOT_REAL>'; echo 'gateway: 192.0.2.1'; echo 'interface: utun42'; return;;
      badif) echo 'interface: ???'; return;;
      missinggw) echo 'interface: en0'; return;;
      missingif) echo 'gateway: 192.0.2.1'; return;;
      duplicate) echo 'interface: en0';;
      dupgw) echo 'gateway: 192.0.2.2';;
      badgw) echo 'gateway: ???'; return;;
    esac
    echo 'gateway: 192.0.2.1'
    echo 'interface: utun42'
    echo 'flags: <UP,GATEWAY,DONE,STATIC>'
  }
  owns_mvp_v4() { return 0; }
  is_ipv4() { return 0; }
  fault=prefix
  [ "$(checkIface48 default "" default)" = 'utun42 192.0.2.1' ] || exit 1
  [ "$(short_prefix_entries)" = '128.0.0.0/1 utun42 link#3' ] || exit 1
  [ "$(half_route_entry 128.0.0.0/1)" = 'utun42 link#3' ] || exit 1
  [ -z "$(host_route_entry 192.0.2.1)" ] || exit 1
  auto_route_ready || exit 1
  for fault in failure header malformed duplicate conflict; do
    denied short_prefix_entries
    denied half_route_entry 0.0.0.0/1
    denied host_route_entry 192.0.2.1
    denied write_routes_owned
    test ! -e "$ROUTES_OWNED" || exit 1
    rc=0; (set +e; preflight_foreign_halves) >/dev/null 2>&1 || rc=$?
    [ "$rc" = 17 ] || exit 1
    echo "start $fault rejected before recording"
  done
  for fault in failure header badif missinggw missingif duplicate dupgw badgw dupdest badto badflags badgetmask; do
    denied checkIface48 default "" default
    reset48 success; mkdir "$ENGINE"; launch48; requested48=$issued48
    touch live-tun
    echo utun42 >"$TUN_NAME_FILE"
    printf 'protocol: 1\ncreated: %s\ntun: utun42\niface: mock\nvia: 192.0.2.1\n' "$(date +%s)" >"$ROUTES_OWNED"
    cp "$ROUTES_OWNED" expected
    rc=0; (set +e; . ./pre; . ./stop) || rc=$?
    [ "$rc" = 23 ] && matches48 "$issued48" && [ -e "$CFG" ] &&
      [ -f live-tun ] && cmp expected "$ROUTES_OWNED" || exit 1
    for reader in auto_route_ready ensure_gateway_route; do
      rc=0
      (set +e; abort_start() { [ "$rollbackProblem48" = 1 ] && exit 81; exit 82; }; "$reader") || rc=$?
      [ "$rc" = 81 ] || exit 1
    done
    echo "pre-stop and start $fault rejected"
    fault=none
    (set +e; . ./pre; . ./stop) || exit 1
    [ ! -e "$MARK48" ] && [ "$(tr '\n' ' ' <calls)" = 'bootstrap bootout ' ] || exit 1
  done
  fault=failure
  rc=0
  (set +e; abort_start() { [ "$rollbackProblem48" = 1 ] && exit 81; exit 82; }; install_host_route 192.0.2.2) || rc=$?
  [ "$rc" = 81 ] && [ ! -e mutation ] || exit 1
  echo 'pre-stop and GUI start route failures retained; no unproven writes'
)
for m in stuck orphan; do
  reset48 "$m"
  launch48
  denied unload48 "$issued48"
  [ -f "$MARK48" ] && [ -f "$CFG" ] && [ -f "$plist48" ] || exit 1
  [ "$(tr '\n' ' ' <calls)" = 'bootstrap bootout ' ] || exit 1
done
echo 'GUI launch/early exit/lost reply, unload, conflict and retention controls passed'
