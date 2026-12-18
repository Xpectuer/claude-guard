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
  fake_launch "$@"' -e 's|/bin/ps |fake_ps |g' \
    -e 's|/usr/bin/pgrep |fake_pgrep |g' -e 's|/dev/console|mock_console|g' \
    -e 's|= 0:1:644|= "$UID48:1:644"|' -e 's|chmod -N |true |' -e 's|chmod +a |true |' \
    -e 's|chown(0,0,$g)==1|1|' -e 's|opened($dst,0)|opened($dst,$uid)|' "$d/f" > "$d/mock"
! grep -Eq '/(ps|launchctl|pgrep) |^enter48 \|\||^prepare48 \|\|' "$d/mock" || exit 1
. "$d/mock"
cd "$d"
mkdir meta run user bundle
BASE48="$d"; RUN48="$d/run"; META48="$d/meta"; RES="$d/bundle"; UID48=$(id -u)
LABEL48=com.claudeguard.mvp.core
RUNTIME_DIR="$d/user"; PIDF="$RUNTIME_DIR/mihomo.pid"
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
  dispose48 "$issued48"
  [ ! -e "$CFG" ] && [ ! -e "$MARK48" ] && [ ! -e "$plist48" ] || exit 1
  denied dispose48 "$issued48"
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
dispose48 "$issued48"
echo 'synthetic handoff, duplicate start, plist, pre-bootstrap abort passed'
reset48 success
launch48
ready48
birth=reused
denied dispose48 "$issued48"
birth=first
for s in unreadable denied replaced; do
  echo "$s" >state; denied dispose48 "$issued48"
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
denied dispose48
denied dispose48 "$A"
denied dispose48 unknown
denied dispose48 "$B" extra
# Recreate the marker with identical bytes but another inode, then put it back.
mv "$MARK48" held
cp held "$MARK48"
denied dispose48 "$B"
mv held "$MARK48"
# A changed identity with the same PID is not the originally observed instance.
birth=reused
denied dispose48 "$B"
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
for m in stuck orphan; do
  reset48 "$m"
  launch48
  denied dispose48 "$issued48"
  [ -f "$MARK48" ] && [ -f "$CFG" ] && [ -f "$plist48" ] || exit 1
  [ "$(tr '\n' ' ' <calls)" = 'bootstrap bootout ' ] || exit 1
done
echo 'GUI launch/early exit/lost reply, unload, conflict and retention controls passed'
