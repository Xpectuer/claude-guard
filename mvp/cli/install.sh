#!/bin/bash -p
# Invoked interactively by an administrator, never in the NOPASSWD rule.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
[[ $EUID == 0 && $# == 1 ]] || exit 15
src=$(cd "$(dirname "$0")" && pwd -P)
base='/Library/Application Support/ClaudeGuardMVP'
dest="$base/helper"
dir=/etc/sudoers.d
rule="$dir/claudeguard-mvp"
user=$(stat -f %Su /dev/console)
[[ "$user" =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ && "$user" != root && "$(id -u "$user")" == "$SUDO_UID" ]] || exit 15
secure_dir() {
  [[ ! -L "$1" && -d "$1" && "$(stat -f %u "$1")" == 0 ]] || exit 15
  [[ $(stat -f %Sp "$1") != ?????w???? && $(stat -f %Sp "$1") != ????????w? ]] || exit 15
  [[ $(ls -lde "$1" | wc -l) -eq 1 ]] || exit 15
}
for path in "$base" "$dir"; do
  if [[ ! -e "$path" ]]; then mkdir -m 755 "$path"; fi
  secure_dir "$path"
done
[[ ! -L "$dest" && ! -L "$rule" ]] || exit 15
mkdir "$base/lock"
trap 'rmdir "$base/lock"' EXIT
for f in mihomo.pid tun.name routes-owned dns-session; do
  [[ ! -e "$base/session/$f" ]] || exit 18
done
stage=$(mktemp -d "$base/.stage.XXXXXXXX")
tmp="$dir/.claudeguard-mvp.$$"
commit=0
newhelper=0
newrule=0
cleanup() {
  if [[ $commit == 0 ]]; then
    if [[ $newrule == 1 ]]; then rm -f "$rule"; fi
    if [[ $newhelper == 1 ]]; then rm -rf "$dest"; fi
    if [[ -d "$stage/old" ]]; then mv "$stage/old" "$dest"; fi
    if [[ -f "$stage/rule" ]]; then mv "$stage/rule" "$rule"; fi
  fi
  rm -rf "$stage"
  rm -f "$tmp"
  rmdir "$base/lock"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
case "$1" in
  install-helper)
    mkdir -m 755 "$stage/new"
    for file in start-helper stop-helper session.sh verify-runtime start-body stop-body ../mihomo ../admin.pub; do
      install -o root -g wheel -m 755 "$src/$file" "$stage/new/${file##*/}"
    done
    printf '%s\n' "$user" > "$stage/new/account"
    escaped=${dest// /\\ }
    printf '%s ALL=(root) NOPASSWD: NOSETENV: %s/start-helper "", %s/stop-helper ""\n' "$user" "$escaped" "$escaped" > "$tmp"
    chown root:wheel "$tmp"
    chmod 440 "$tmp"
    visudo -cf "$tmp"
    ;;
  uninstall-helper) ;;
  *) exit 64 ;;
esac
if [[ -f "$rule" ]]; then mv "$rule" "$stage/rule"; fi
if [[ -d "$dest" ]]; then mv "$dest" "$stage/old"; fi
if [[ $1 == install-helper ]]; then
  newhelper=1
  mv "$stage/new" "$dest"
  newrule=1
  mv "$tmp" "$rule"
fi
visudo -cf /etc/sudoers
if [[ $1 == install-helper ]]; then
  sudo -l -U "$user" | grep -F 'start-helper' >/dev/null
fi
commit=1
