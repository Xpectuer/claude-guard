#!/bin/bash -p
# Interactive administrator authorization only. Never grant this file NOPASSWD.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077

# Return a stable step code through AppleScript, without relaying arbitrary
# command output (which may contain account data or local paths).
step=40
trap 'exit "$step"' EXIT
[[ $EUID == 0 && $# == 2 ]] || exit 1
case "$1" in install-helper|uninstall-helper) ;; *) exit 1 ;; esac
src=$(cd "$(dirname "$0")" && pwd -P)
base='/Library/Application Support/ClaudeGuardMVP'
dest="$base/helper"
dir=/etc/sudoers.d
rule="$dir/claudeguard-mvp"
caller=$2
check_console() {
  step=41
  user=$(stat -f %Su /dev/console)
  [[ "$user" =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ && "$user" != root &&
     "$caller" == "$(stat -f %u /dev/console)" && "$caller" == "$(id -u "$user")" ]] || exit 1
}
check_console
secure_dir() {
  [[ ! -L "$1" && -d "$1" && "$(stat -f %u "$1")" == 0 ]] || exit 1
  [[ $(stat -f %Sp "$1") != ?????w???? && $(stat -f %Sp "$1") != ????????w? ]] || exit 1
  [[ $(ls -lde "$1" | wc -l) -eq 1 ]] || exit 1
}
step=42
for path in "$base" "$dir"; do
  if [[ ! -e "$path" ]]; then mkdir -m 755 "$path"; fi
  secure_dir "$path"
done
[[ ! -L "$dest" && ! -L "$rule" ]] || exit 1
step=43
mkdir "$base/lock"
stage=
tmp="$dir/.claudeguard-mvp.$$"
commit=0
newhelper=0
newrule=0
cleanup() {
  local result=$step
  trap - EXIT
  if [[ $commit == 0 && -n "$stage" ]]; then
    if [[ $newrule == 1 ]]; then rm -f "$rule" || exit 54; fi
    if [[ $newhelper == 1 ]]; then rm -rf "$dest" || exit 54; fi
    if [[ -d "$stage/old" ]]; then mv "$stage/old" "$dest" || exit 54; fi
    if [[ -f "$stage/rule" ]]; then mv "$stage/rule" "$rule" || exit 54; fi
  fi
  if [[ -n "$stage" ]]; then rm -rf "$stage" || exit 54; fi
  rm -f "$tmp" || exit 54
  rmdir "$base/lock" || exit 54
  if [[ $commit == 1 ]]; then exit 0; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
step=44
for f in mihomo.pid tun.name routes-owned dns-session; do
  [[ ! -e "$base/session/$f" ]] || exit 1
done
step=45
stage=$(mktemp -d "$base/.stage.XXXXXXXX")
files=(start-helper stop-helper session.sh verify-runtime start-body stop-body ../mihomo ../admin.pub)
if [[ $1 == install-helper ]]; then
  mkdir -m 755 "$stage/new"
  chown root:wheel "$stage/new"
  for file in "${files[@]}"; do
    install -o root -g wheel -m 755 "$src/$file" "$stage/new/${file##*/}"
  done
  printf '%s\n' "$user" > "$stage/new/account"
  chown root:wheel "$stage/new/account"
  chmod 600 "$stage/new/account"
  step=46
  escaped=${dest// /\\ }
  printf '%s ALL=(root) NOPASSWD: NOSETENV: %s/start-helper "", %s/stop-helper ""\n' "$user" "$escaped" "$escaped" > "$tmp"
  chown root:wheel "$tmp"
  chmod 440 "$tmp"
  step=47
  visudo -cf "$tmp"
fi
check_console
step=48
if [[ -f "$rule" ]]; then mv "$rule" "$stage/rule"; fi
if [[ -d "$dest" ]]; then mv "$dest" "$stage/old"; fi
if [[ $1 == install-helper ]]; then
  newhelper=1
  mv "$stage/new" "$dest"
  newrule=1
  mv "$tmp" "$rule"
  step=49
  secure_dir "$dest"
  [[ $(stat -f '%u:%g:%Lp' "$dest") == 0:0:755 ]] || exit 1
  for file in "${files[@]}"; do
    path="$dest/${file##*/}"
    [[ -f "$path" && ! -L "$path" && $(stat -f '%u:%g:%Lp' "$path") == 0:0:755 ]] || exit 1
  done
  [[ $(stat -f '%u:%g:%Lp' "$dest/account") == 0:0:600 ]] || exit 1
  step=50
  [[ ! -L "$rule" && $(stat -f '%u:%g:%Lp' "$rule") == 0:0:440 ]] || exit 1
  visudo -cf "$rule"
  step=51
  # Check effective access after publication, including ACLs and parents.
  sudo -n -u "$user" -- /bin/bash -p -c '
    for path do
      [[ -e "$path" && ! -w "$path" ]] || exit 1
    done
  ' check "$base" "$dest" "$dest"/* "$dir" "$rule"
else
  [[ ! -e "$rule" && ! -e "$dest" ]] || exit 1
fi
step=52
visudo -cf /etc/sudoers
if [[ $1 == install-helper ]]; then
  step=53
  listing=$(sudo -n -l -U "$user")
  [[ $listing == *start-helper* && $listing == *stop-helper* && $listing == *NOPASSWD:* ]] || exit 1
fi
check_console
commit=1
