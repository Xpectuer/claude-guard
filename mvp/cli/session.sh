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
# Kept identical in the two standalone entry points (Runtime50.py).
# prepare only provisions missing infrastructure. acquire holds no-follow
# descriptors across both locks. fd 9 shares its kernel lock with the shell.
gate50() {
  /usr/bin/perl -MFcntl=:DEFAULT,:mode,:flock -MDigest::SHA=sha256_hex -e '
    use strict;
    my ($phase,$base,$bundle,$user,$expected)=@ARGV;
    my $helper="$base/helper";
    my $outer="$base/root.lock";
    my $inner="$base/lock";
    my @held;
    my $baseID;
    sub missing {
      return 0 if lstat($_[0]);
      die unless $!{ENOENT};
      return 1;
    }
    sub identity {
      my @s=stat($_[0]);
      die unless @s;
      return join(":",@s[0,1,2,4,5]);
    }
    sub checked {
      my ($p,$dir,$mode,$top)=@_;
      my @s=lstat($p);
      die unless @s && !$s[4] && !($s[2]&022);
      if (defined $mode) {
        die unless ($s[2]&07777)==$mode && (!$s[5] || ($top && $s[5]==80));
      }
      die unless $dir ? S_ISDIR($s[2]) : S_ISREG($s[2]) && $s[3]==1;
      my $flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK;
      $flags |= O_DIRECTORY if $dir;
      sysopen(my $fd,$p,$flags) or die;
      my $id=join(":",@s[0,1,2,4,5]);
      die unless identity($fd) eq $id;
      open(my $ls,"-|","/bin/ls","-lden",$p) or die;
      my $header=<$ls>;
      die unless defined $header && $header =~ /^[d-]\S{9}[+@ ]/ && $header =~ /\n\z/;
      my $count=0;
      while (1) {
        $!=0;
        my $entry=<$ls>;
        if (!defined $entry) { die if $!; last }
        die unless $entry =~ /^\s*(\d+):\s+.+ deny \S.*\n\z/ && $1==$count && $entry !~ /\ballow\b/;
        ++$count;
      }
      close($ls) or die;
      die if !$count && $header =~ /^\S{10}\+/;
      my @after=lstat($p);
      die if !$dir && (!@after || $after[3]!=1);
      die unless @after && join(":",@after[0,1,2,4,5]) eq $id && identity($fd) eq $id;
      push @held,$fd;
      return ($id,$fd);
    }
    sub directory {
      my ($id)=checked($_[0],1,$_[1],$_[2]);
      return $id;
    }
    sub newdir {
      my ($p,$mode)=@_;
      umask 0022;
      mkdir($p,$mode) or die;
      sysopen(my $d,$p,O_DIRECTORY|O_NOFOLLOW|O_RDONLY) or die;
      chown(0,0,$d)==1 or die;
      die unless identity($d) eq directory($p,$mode);
    }
    sub entries {
      my ($id)=@_;
      opendir(my $d,$helper) or die;
      die unless identity($d) eq $id;
      my @names;
      while (1) {
        $!=0;
        my $name=readdir($d);
        if (!defined $name) { die if $!; last }
        die if $name =~ /,/;
        push @names,$name unless $name eq "." || $name eq "..";
      }
      closedir($d) or die;
      return join(",",sort @names);
    }
    sub digest {
      my ($f)=@_;
      return Digest::SHA->new(256)->addfile($f)->hexdigest;
    }
    sub installed {
      if (missing($helper)) { die unless length $bundle; return "-" }
      my $id=directory($helper,0755);
      my $names=entries($id);
      if (!length $names) {
        die unless length $bundle && directory($helper,0755) eq $id;
        return $id;
      }
      my @files=sort qw(account start-helper stop-helper session.sh start-body stop-body verify-runtime mihomo admin.pub);
      die unless $names eq join(",",@files);
      my %fixed=(
        "start-body"=>"ba66132747c698f9ca15638b055a04b90105522814c5dbba4bc0a723690a6815",
        "stop-body"=>"a977ee3b5db09ee503a255c948b7253d2dbef05bdec60cb0ad26d1e048f154de",
        "start-helper"=>"0ed1f0d2e5cd75053959d873193e9996c287956912a9f91d77ba53900c7fa531",
        "stop-helper"=>"f6b72fc78f284d73b0f136329455580cfd4aa8bcda28f3bd247831763a2adab7",
        "mihomo"=>"a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
      );
      my @state=($id);
      for my $name (@files) {
        my ($key,$fd)=checked("$helper/$name",0,$name eq "account" ? 0600 : 0755);
        die unless -s $fd;
        my $sum=digest($fd);
        die if exists $fixed{$name} && $fixed{$name} ne $sum;
        if ($name eq "account") {
          die unless $user =~ /\A[A-Za-z_][A-Za-z0-9._-]*\z/ && $user ne "root" && $sum eq sha256_hex("$user\n");
        } elsif (length $bundle) {
          my $src=($name eq "mihomo" || $name eq "admin.pub") ? "$bundle/$name" : "$bundle/cli/$name";
          sysopen(my $ref,$src,O_RDONLY|O_NOFOLLOW|O_NONBLOCK) or die;
          die unless -f $ref && digest($ref) eq $sum;
        }
        push @state,$key,$sum;
      }
      die unless entries($id) eq $names && directory($helper,0755) eq $id;
      return join(";",@state);
    }
    sub snapshot {
      my @ids=map { directory($_) } ("/","/Library","/Library/Application Support");
      if (missing($base)) {
        die unless $phase eq "prepare" && length $bundle;
        newdir($base,0755);
      }
      my $current=directory($base,0755,1);
      $baseID //= $current;
      die unless $baseID eq $current;
      push @ids,$current;
      for my $pair (["gui-meta",0755],["gui-run",0700],["gui-run/engine",0700],["session",0711]) {
        my $p="$base/$pair->[0]";
        push @ids,missing($p) ? "-" : directory($p,$pair->[1]);
      }
      push @ids,installed();
      return sha256_hex(join("/",@ids));
    }
    if ($phase eq "release") {
      my ($bid,$lid)=$expected =~ m{^[0-9a-f]{64}/([0-9:]+)/([0-9:]+)$};
      die unless $bid && directory($base,0755,1) eq $bid;
      die unless $lid && directory($inner,0700) eq $lid;
      open(my $lock,"<&=9") or die;
      die unless (checked($outer,0,0600))[0] eq identity($lock);
      rmdir($inner) or die;
      exit;
    }
    my $state=snapshot();
    if ($phase eq "prepare") {
      exit 18 unless missing($inner);
      if (missing($outer)) {
        sysopen(my $f,$outer,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600) or die;
        chown(0,0,$f)==1 or die;
      }
    }
    my ($oid)=checked($outer,0,0600);
    $state=sha256_hex($state.$oid);
    if ($phase eq "prepare") { print $state; exit }
    open(my $lock,"<&=9") or die;
    die unless identity($lock) eq $oid;
    flock($lock,LOCK_EX|LOCK_NB) or exit 18;
    if ($phase eq "acquire") {
      die unless $state eq $expected && directory($base,0755,1) eq $baseID &&
        (checked($outer,0,0600))[0] eq $oid;
      exit 18 unless missing($inner);
      newdir($inner,0700);
    }
    my $lid=directory($inner,0700);
    my $token="$state/$baseID/$lid";
    if ($phase eq "acquire") {
      my $ok=eval {
        die unless sha256_hex(snapshot().$oid) eq $state;
        die unless (checked($outer,0,0600))[0] eq $oid && directory($inner,0700) eq $lid;
        1;
      };
      if (!$ok) {
        eval {
          rmdir($inner) if directory($base,0755,1) eq $baseID &&
            (checked($outer,0,0600))[0] eq $oid && directory($inner,0700) eq $lid;
        };
        exit 15;
      }
      print $token;
    } else {
      die unless $phase eq "resume" && $token eq $expected;
    }
  ' "$@" 2>/dev/null
}
# End gate50

# Only ENOENT proves absence (including for the user-owned reservation).
absent() {
  /usr/bin/perl -e 'for (@ARGV) { exit 1 if lstat($_) || !$!{ENOENT} }' -- "$@"
}
root_lock="$base/root.lock"
CONSOLE_USER=$(stat -f %Su /dev/console) || exit 15
release50() {
  gate50 release "$base" "" "" "$token50" || exit 18
}
if [[ $# == 2 ]]; then
  case "$1" in start|stop) ;; *) exit 64 ;; esac
  before50=$(gate50 prepare "$base" "" "$CONSOLE_USER" "") || exit 18
  exec 9< "$root_lock"
  token50=$(gate50 acquire "$base" "" "$CONSOLE_USER" "$before50") || exit 18
  trap release50 EXIT
  # macOS /bin/bash keeps the executing script on fd 255 (close-on-exec).
  # Duplicate it in the shell, then fstat without consuming any script bytes.
  # An installer may have replaced the whole helper since bash opened it.
  cd "$RES" || exit 15
  secure_path "$RES"
  [[ "$(stat -f %g "$RES")" == 0 ]] || exit 15
  secure_path "$RES/session.sh"
  [[ -f session.sh && "$(stat -f '%g:%Lp:%l' session.sh)" == 0:755:1 ]] || exit 15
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
  exec /bin/bash -p "$RES/session.sh" "$@" "$token50"
fi
[[ $# == 3 ]] || exit 15
token50=$3
gate50 resume "$base" "" "$CONSOLE_USER" "$token50" || exit 15
set -- "$1" "$2"
trap release50 EXIT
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
missing_service50() {
  local status=0 reply missing
  reply=$(/bin/launchctl print "system/$1" 2>&1) || status=$?
  missing="Could not find service \"$1\" in domain for system"
  [[ $status == 113 && ( "$reply" == "$missing" || "$reply" == $'Bad request.\n'"$missing" ) ]]
}
missing_service50 com.claudeguard.mvp.core || exit 18
if [[ $1 == start ]]; then
  absent "$base/gui-run/identity" "$base/gui-run/engine" || exit 18
  missing_service50 com.claudeguard.service || exit 18
  status=0
  /usr/bin/pgrep -f claude-guard-service >/dev/null 2>&1 || status=$?
  [[ $status == 1 ]] || exit 18
fi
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
    if absent "$RUNTIME_DIR"; then
      mkdir -m 711 "$RUNTIME_DIR" && chown root:wheel "$RUNTIME_DIR" || exit 15
    fi
    [[ ! -L "$RUNTIME_DIR" && -d "$RUNTIME_DIR" &&
       "$(stat -f '%u:%g:%Lp' "$RUNTIME_DIR")" == 0:0:711 ]] || exit 15
    secure_path "$RUNTIME_DIR"
    ;;
  stop)
    ticket_matches && absent "$RUNTIME_DIR/runtime.tmp" || exit 18
    ;;
  *) exit 64 ;;
esac
finish() {
  local status=$?
  if [[ "$action" == stop ]] && ! ticket_matches; then
    release50
    exit 18
  fi
  if [[ "$action" == stop && "$status" != 0 ]]; then
    release50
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
  release50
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
