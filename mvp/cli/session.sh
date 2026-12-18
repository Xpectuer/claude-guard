#!/bin/bash -p
set -eu
umask 077
base='/Library/Application Support/ClaudeGuardMVP'
RES="$base/helper"
# Reject ACL grants as well as writable modes. System ancestors may have
# deny-only ACLs. Do not trust the helper directory before checking its chain.
secure_path() {
  local acl mode
  [[ ! -L "$1" && "$(stat -f %u "$1")" == 0 ]] || return 15
  mode=$(stat -f %Lp "$1") || return 15
  (( (8#$mode & 0022) == 0 )) || return 15
  acl=$(ls -lden "$1") || return 15
  [[ "$acl" != *" allow "* ]] || return 15
}
for path in / /Library '/Library/Application Support' "$base" "$RES"; do
  [[ -d "$path" ]] || exit 15
  secure_path "$path"
done
[[ "$(stat -f %g "$base")" == 0 && "$(stat -f %g "$RES")" == 0 ]] || exit 15

# Only ENOENT proves absence (including for the user-owned reservation).
absent() {
  /usr/bin/perl -e 'for (@ARGV) { exit 1 if lstat($_) || !$!{ENOENT} }' -- "$@"
}
root_lock="$base/root.lock"
if [[ $# == 2 ]]; then
  if absent "$root_lock"; then
    (set -C; : > "$root_lock") 2>/dev/null || exit 18
  fi
  [[ -f "$root_lock" && "$(stat -f '%g:%Lp:%l' "$root_lock")" == 0:600:1 ]] || exit 15
  secure_path "$root_lock"
  exec 9<> "$root_lock"
  /usr/bin/lockf -s -t 0 9 || exit 18
  absent "$base/lock" || exit 18
  case "$1" in start|stop) ;; *) exit 64 ;; esac
  # install.sh still uses mkdir. Never reclaim a lock left by another process.
  mkdir "$base/lock" || exit 18
  trap 'rmdir "$base/lock"' EXIT
  # macOS /bin/bash keeps the executing script on fd 255 (close-on-exec).
  # Duplicate it in the shell, then fstat without consuming any script bytes.
  # An installer may have replaced the whole helper since bash opened it.
  cd "$RES" || exit 15
  secure_path "$RES"
  [[ "$(stat -f %g "$RES")" == 0 ]] || exit 15
  secure_path "$RES/session.sh"
  [[ -f session.sh && "$(stat -f '%g:%Lp:%l' session.sh)" == 0:755:1 ]] || exit 15
  lock_id=$(stat -f '%d:%i' "$base/lock") || exit 15
  # Duplicating the shell input can disturb bash 3.2 buffering. Reopen
  # the verified script under both locks before reading the transaction.
  exec 8<&255
  /usr/bin/perl -e '
    sub same {
      my ($fh, $path) = @_;
      my @fd = stat($fh);
      my @file = lstat($path);
      return @fd && @file && $fd[0] == $file[0] && $fd[1] == $file[1];
    }
    open(my $lock, "<&=9") or exit 1;
    exit 1 unless same(\*STDIN, "session.sh") && same($lock, $ARGV[0]);
  ' "$root_lock" <&8 || exit 15
  exec 8<&-
  exec /bin/bash -p "$RES/session.sh" "$@" "$lock_id"
fi
[[ $# == 3 && -d "$base/lock" && ! -L "$base/lock" &&
   "$3" =~ ^[0-9]+:[0-9]+$ && "$3" == "$(stat -f '%d:%i' "$base/lock")" ]] || exit 15
/usr/bin/perl -e '
  my @fd = stat(STDIN);
  my @file = lstat($ARGV[0]);
  exit 1 unless @fd && @file && $fd[0] == $file[0] && $fd[1] == $file[1];
' "$root_lock" <&9 || exit 15
/usr/bin/lockf -s -t 0 9 || exit 18
set -- "$1" "$2"
trap 'rmdir "$base/lock"' EXIT
trap 'trap - EXIT; exit 18' HUP INT TERM
cd "$RES" || exit 15
check_console() {
  [[ "$CONSOLE_USER" =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ && "$CONSOLE_USER" != root &&
     "$CONSOLE_USER" == "$(cat account)" && "$CONSOLE_USER" == "$(stat -f %Su /dev/console)" &&
     "$1" =~ ^[1-9][0-9]*$ && "$1" == "$(stat -f %u /dev/console)" &&
     "$1" == "$(id -u "$CONSOLE_USER")" ]] || exit 15
}
CONSOLE_USER=$(stat -f %Su /dev/console) || exit 15
check_console "$2"
home=$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory) || exit 15
[[ "$home" == "NFSHomeDirectory: /"?* && "$home" != *$'\n'* ]] || exit 15
input="${home#NFSHomeDirectory: }/Library/Application Support/ClaudeGuardMVP"
for path in "$base/gui-meta" "$base/gui-run"; do
  if ! absent "$path"; then
    [[ -d "$path" && "$(stat -f %g "$path")" == 0 ]] || exit 15
    secure_path "$path"
  fi
done
gui_clear() {
  local p
  for p in "$base/gui-meta/"*.plist; do
    absent "$p" || exit 18
  done
  local paths=("$input/gui-start.pending" "$base/gui-meta/config.present" \
    "$base/gui-meta/"*.plist)
  for file in runtime.yaml mihomo.pid routes-owned dns-session tun.name; do
    paths+=("$base/gui-run/$file")
    [[ "$file" == runtime.yaml ]] || paths+=("$input/$file")
  done
  absent "${paths[@]}" || exit 18
}
gui_clear
status=0
reply=$(/bin/launchctl print system/com.claudeguard.mvp.core 2>&1) || status=$?
missing='Could not find service "com.claudeguard.mvp.core" in domain for system'
[[ $status == 113 && ( "$reply" == "$missing" || "$reply" == $'Bad request.\n'"$missing" ) ]] || exit 18
# The legacy GUI used the user directory. Never signal a process here.
set -o pipefail
ps -axww -o command= | GUI_INPUT="$input" GUI_BASE="$base" awk '
  NF { seen=1 }
  index($0, ENVIRON["GUI_INPUT"] "/runtime.yaml") ||
  index($0, ENVIRON["GUI_BASE"] "/gui-run/") { busy=1 }
  END { exit (!seen || busy) }
' || exit 18
set +o pipefail
check_console "$2"
gui_clear
RUNTIME_DIR="$base/session"
ticket="$RUNTIME_DIR/stop.ticket"
# The immutable helper accepts no arguments. Read one bounded control line from
# its inherited input, inside both locks, before any session mutation or trap.
ticket_matches() {
  local key inode
  [[ -f "$ticket" && ! -L "$ticket" &&
     "$(stat -f '%u:%g:%Lp:%l:%z' "$ticket")" == 0:0:644:1:37 ]] || return 1
  secure_path "$ticket" || return 1
  IFS= read -r key <"$ticket" || return 1
  [[ "$key" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] || return 1
  inode=$(stat -f %i "$ticket") || return 1
  [[ "$control" == "$key.$inode" ]]
}
IFS= read -r -t 2 -n 129 control || exit 18
if ! absent "$RUNTIME_DIR"; then
  [[ -d "$RUNTIME_DIR" && "$(stat -f %g "$RUNTIME_DIR")" == 0 ]] || exit 15
  secure_path "$RUNTIME_DIR"
fi
case "$1" in
  start)
    [[ "$control" =~ ^[0-9a-f]{64}$ ]] || exit 18
    absent "$input/runtime.yaml" || exit 18
    for file in mihomo.pid routes-owned dns-session tun.name runtime.yaml runtime.tmp stop.ticket; do
      absent "$RUNTIME_DIR/$file" || exit 18
    done
    mkdir -p "$RUNTIME_DIR"
    chmod 711 "$RUNTIME_DIR"
    ;;
  stop)
    ticket_matches && absent "$RUNTIME_DIR/runtime.tmp" || exit 18
    ;;
  *) exit 64 ;;
esac
finish() {
  local status=$?
  if [[ "$action" == stop ]] && ! ticket_matches; then
    rmdir "$base/lock" || exit 18
    exit 18
  fi
  if [[ "$action" == stop && "$status" != 0 ]]; then
    rmdir "$base/lock" || exit 18
    exit "$status"
  fi
  rm -f "$RUNTIME_DIR/runtime.tmp"
  if absent "$RUNTIME_DIR/mihomo.pid" "$RUNTIME_DIR/routes-owned" "$RUNTIME_DIR/dns-session" "$RUNTIME_DIR/tun.name"; then
    rm -f "$RUNTIME_DIR/runtime.yaml" && rm -f "$ticket" || exit 18
  fi
  for file in mihomo.log routes-owned; do
    if [[ -f "$RUNTIME_DIR/$file" ]]; then
      chmod -N "$RUNTIME_DIR/$file" 2>/dev/null || :
      chmod +a "user:$CONSOLE_USER allow read,readattr" "$RUNTIME_DIR/$file" || :
    fi
  done
  rmdir "$base/lock"
}
action=$1
trap finish EXIT
case "$1" in
  start)
    for file in "$input" "$input/cli-input.teamkey"; do
      [[ ! -L "$file" && "$(stat -f %u "$file")" == "$2" ]] || exit 15
    done
    for file in mihomo.pid routes-owned dns-session tun.name runtime.yaml; do
      [[ ! -e "$RUNTIME_DIR/$file" ]] || exit 18
    done
    phys=$(route -n get default | awk '/interface:/{print $2;exit}')
    # Read as the caller. Only canonical bytes made from a signed envelope
    # ever reach root mihomo. Never open a user-controlled output as root.
    set -o pipefail
    sudo -n -u "$CONSOLE_USER" -- /usr/bin/head -c 1048576 "$input/cli-input.teamkey" |
      ./verify-runtime "$phys" > "$RUNTIME_DIR/runtime.tmp" || exit 15
    digest=$(/usr/bin/shasum -a 256 <"$RUNTIME_DIR/runtime.tmp") || exit 15
    [[ "${digest%% *}" == "$control" ]] && absent "$input/runtime.yaml" || exit 15
    (umask 022; set -C; /usr/bin/uuidgen >"$ticket") || exit 18
    mv "$RUNTIME_DIR/runtime.tmp" "$RUNTIME_DIR/runtime.yaml"
    set +o pipefail
    trap '' HUP
    set +e
    # Do not pass the permanent lock to the detached core.
    ( . ./start-body ) 9>&-
    ;;
  stop)
    set +e
    ticket_matches || exit 18
    ( . ./stop-body ) 9>&-
    ;;
  *) exit 64 ;;
esac
