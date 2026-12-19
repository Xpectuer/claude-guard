#!/bin/sh
# GUI_ONLY_BEGIN
# Shared GUI transaction. start sources only this section. CLI generation strips it.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset PERL5LIB PERL5OPT PERLLIB CDPATH ENV BASH_ENV
BASE48='/Library/Application Support/ClaudeGuardMVP'
META48="$BASE48/gui-meta"
RUN48="$BASE48/gui-run"
MARK48="$META48/config.present"
LABEL48=com.claudeguard.mvp.core
if [ "${0##*/}" != start-mihomo.sh ]; then
  CORE_SHA48="a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
fi
readonly CORE_SHA48
rollback48=0
registering48=0

absent48() {
  /usr/bin/perl -e 'exit((!lstat($ARGV[0]) && $!{ENOENT}) ? 0 : 1)' "$1"
}
acl48() {
  local list
  list=$(/bin/ls -lde "$1") || return 1
  case "$list" in *" allow "*) return 1;; esac
}
file48() {
  [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(/usr/bin/stat -f '%u:%g:%l:%Lp' "$1")" = "0:0:1:$2" ] && acl48 "$1"
}
dir48() {
  [ -d "$1" ] && [ ! -L "$1" ] &&
    [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$1")" = "0:0:$2" ] && acl48 "$1"
}
ensure48() {
  if absent48 "$1"; then
    /bin/mkdir -m "$2" "$1" && /usr/sbin/chown root:wheel "$1" || return 1
  fi
  dir48 "$1" "$2"
}
digest48() {
  local sum
  sum=$(/usr/bin/shasum -a 256 <"$1") || return 1
  [ "${sum%% *}" = "$CORE_SHA48" ]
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
finish48() {
  local status=$?
  trap - EXIT
  if [ "$rollback48" = 1 ]; then
    unload48 "$issued48" && finalize48 "$issued48" || { echo 'ERROR: incomplete GUI cleanup' >&2; status=21; }
  fi
  gate50 release "$BASE48" "" "" "$token50" || status=18
  exec 9>&-
  exit "$status"
}
enter48() {
  local p before50
  [ "$(id -u)" = 0 ] && [ -n "$RES" ] || return 1
  before50=$(gate50 prepare "$BASE48" "$RES" "$CONSOLE_USER" "") || return 1
  exec 9<"$BASE48/root.lock"
  token50=$(gate50 acquire "$BASE48" "$RES" "$CONSOLE_USER" "$before50") || return 1
  trap finish48 EXIT
  trap 'trap - EXIT; exit 18' HUP INT TERM
  [ "$(/usr/bin/dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory)" = "NFSHomeDirectory: $CONSOLE_HOME" ] || return 1
  UID48=$(id -u "$CONSOLE_USER") && [ "$UID48" = "$(stat -f %u /dev/console)" ] || return 1
  if ! absent48 "$BASE48/session"; then
    dir48 "$BASE48/session" 711 || return 1
    for p in mihomo.pid routes-owned dns-session tun.name runtime.yaml runtime.tmp stop.ticket; do
      absent48 "$BASE48/session/$p" || return 1
    done
  fi
  ensure48 "$META48" 755 && ensure48 "$RUN48" 700 || return 1
  CFG="$RUN48/runtime.yaml"
  ENGINE="$RUN48/engine"
  MIHOMO="$META48/mihomo"
  LOG="$META48/mihomo.log"
  if ! absent48 "$LOG"; then
    [ ! -L "$LOG" ] && [ -f "$LOG" ] && [ "$(stat -f '%u:%g:%l:%Lp' "$LOG")" = 0:0:1:600 ] || return 1
  fi
}
# Bound the command, not the service. A lost reply never proves absence.
ctl48() {
  /usr/bin/perl -e 'alarm 10; exec "/bin/launchctl", @ARGV; exit 127' -- "$@"
}
# Return success only for a readable service or an explicit not-found response.
query48() {
  local rc
  info48=$(ctl48 print "system/$1" 2>&1) && { [ -n "$info48" ]; return; }
  rc=$?
  [ "$rc" = 113 ] || return 1
  local missing="Could not find service \"$1\" in domain for system"
  [ "$info48" = "$missing" ] || [ "$info48" = "$(printf 'Bad request.\n%s' "$missing")" ] || return 1
  info48=''
}
field48() {
  printf '%s\n' "$info48" | /usr/bin/awk -v k="$1" '
    index($0,"\t"k" = ")==1 {n++; print substr($0,length(k)+5)}
    END {if(n!=1)exit 1}'
}
quiet48() {
  local snapshot
  snapshot=$(/bin/ps -axww -o command=) && [ -n "$snapshot" ] || return 1
  case "$snapshot" in
    *" -f $CFG"*|*" -f $RUNTIME_DIR/runtime.yaml"*|*" -f $BASE48/session/runtime.yaml"*|*"$MIHOMO "*) return 1;;
  esac
}
identity48() {
  local cmd born exe
  case "$1" in ''|0*|1|*[!0-9]*) return 1;; esac
  born=$(/bin/ps -p "$1" -o lstart=) && [ -n "$born" ] &&
    exe=$(/bin/ps -ww -p "$1" -o comm=) && [ "$exe" = "$MIHOMO" ] &&
    cmd=$(/bin/ps -ww -p "$1" -o command=) && [ "$cmd" = "$MIHOMO -d $ENGINE -f $CFG" ] &&
    [ "$(/bin/ps -p "$1" -o uid= | tr -d ' ')" = 0 ] &&
    [ "$born" = "$(/bin/ps -p "$1" -o lstart=)" ] || return 1
  printf '%s %s\n' "$1" "$born"
}
ticket48() {
  file48 "$MARK48" 644 || return 1
  token48=$(cat "$MARK48") && printf '%s\n' "$token48" | /usr/bin/grep -Eq '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' &&
    [ "$(stat -f %z "$MARK48")" = 37 ] || return 1
  inode48=$(stat -f %i "$MARK48") || return 1
  ticketValue48="$token48.$inode48"
  plist48="$META48/$token48.plist"
}
inspect48() {
  local state
  fingerprint48=''
  query48 "$LABEL48" || return 1
  [ -n "$info48" ] || return 0
  file48 "$plist48" 644 && file48 "$MIHOMO" 755 && digest48 "$MIHOMO" &&
    [ "$(field48 path)" = "$plist48" ] && [ "$(field48 program)" = "$MIHOMO" ] || return 1
  state=$(field48 state) || return 1
  case "$state" in
    running)
      pid48=$(field48 pid) && fingerprint48=$(identity48 "$pid48") || return 1
      if ! absent48 "$RUN48/identity"; then
        file48 "$RUN48/identity" 600 && [ "$(cat "$RUN48/identity")" = "$ticketValue48 $fingerprint48" ] || return 1
      else
        [ "$registering48" = 1 ] || return 1
      fi;;
    'not running'|exited)
      case "$info48" in *"$(printf '\t')pid = "*) return 1;; esac
      quiet48 || return 1;;
    *) return 1;;
  esac
}
ready48() {
  inspect48 && [ -n "$fingerprint48" ] && [ "$pid48" = "$NEWPID" ] && file48 "$RUN48/identity" 600
}
# The caller supplies a snapshot taken BEFORE the authorization delay.
# Never infer the intended generation from the current occupant of the label.
matches48() {
  [ "$#" = 1 ] && ticket48 && [ "$ticketValue48" = "$1" ]
}
unload48() {
  local first n
  rollback48=0
  [ "$#" = 1 ] && matches48 "$1" && inspect48 || return 1
  if [ -n "$info48" ]; then
    first=$fingerprint48
    matches48 "$1" && inspect48 && [ -n "$info48" ] && [ "$first" = "$fingerprint48" ] || return 1
    ctl48 bootout "system/$LABEL48" >/dev/null 2>&1 || return 1
  fi
  n=0
  while [ "$n" -lt 40 ]; do
    query48 "$LABEL48" || return 1
    if [ -z "$info48" ] && quiet48; then break; fi
    n=$((n+1)); sleep 0.2
  done
  [ "$n" -lt 40 ] && matches48 "$1"
}
# No destructive finalization on a failed or interrupted network rollback.
# An unloaded job can re-enter unload48 with the original ticket.
finalize48() {
  local f
  [ "$#" = 1 ] && matches48 "$1" && [ -z "${ROUTE_PROBLEM:-}" ] &&
    [ "${rollbackProblem48:-0}" = 0 ] || return 1
  for f in "$PIDF" "$TUN_NAME_FILE" "$ROUTES_OWNED" "$DNS_SESSION"; do
    absent48 "$f" || return 1
  done
  query48 "$LABEL48" && [ -z "$info48" ] && quiet48 && matches48 "$1" || return 1
  if ! absent48 "$RUN48/identity"; then file48 "$RUN48/identity" 600 || return 1; fi
  if ! absent48 "$CFG"; then file48 "$CFG" 600 || return 1; fi
  if ! absent48 "$plist48"; then file48 "$plist48" 644 || return 1; fi
  if ! absent48 "$ENGINE"; then dir48 "$ENGINE" 700 && rm -rf "$ENGINE" || return 1; fi
  rm -f "$CFG" "$plist48" "$RUN48/identity" &&
    absent48 "$CFG" && absent48 "$ENGINE" && absent48 "$RUN48/identity" &&
    absent48 "$plist48" && matches48 "$1" && rm "$MARK48" && absent48 "$MARK48"
}
# A failed interface lookup alone does not prove removal.
tunGone48() {
  local names
  [ -n "$1" ] || return 0
  names=$(/sbin/ifconfig -l) && [ -n "$names" ] || return 1
  case " $names " in *" $1 "*) return 1;; esac
}
# GUI cleanup only. Never interpret failed netstat, parser failure or a
# truncated/ambiguous table as a negative match. Capture before parsing:
# the shell's pipeline status would otherwise hide the producer's failure.
# Parse the captured bytes only. No resolver calls. A syntactically valid
# header alone is not evidence that a route is absent.
parseRoute48() {
  /usr/bin/perl -MSocket=AF_INET,AF_INET6,inet_pton,inet_ntop -e '
    use strict;
    my ($dst,$scope,$dev,$via)=@ARGV;
    my $v6=$scope eq "reject6";
    my $af=$v6 ? AF_INET6 : AF_INET;
    sub iface { return $_[0] =~ /\A[A-Za-z][A-Za-z0-9_.-]{0,14}\z/ }
    sub address {
      my ($a,$if)=@_;
      if ($v6 && $a =~ s/%([^%]+)$//) {
        my $zone=$1;
        exit 2 unless iface($zone) && $zone eq $if;
      }
      my $bin=inet_pton($af,$a);
      exit 2 unless defined $bin;
      return inet_ntop($af,$bin);
    }
    sub gateway {
      my ($g,$if)=@_;
      return $g if $g =~ /\Alink#[1-9][0-9]{0,8}\z/ ||
        $g =~ /\A(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}\z/;
      # Darwin may render an IPv6 interface route with the Netif as gateway.
      return $g if $v6 && $g eq $if && iface($if) && $if =~ /\A[A-Za-z]+[0-9]+\z/;
      return address($g,$if);
    }
    sub destination {
      my ($d,$if)=@_;
      return $d if $d eq "default";
      my ($a,$bits)=split m{/},$d,-1;
      exit 2 if $d =~ m{/.*?/};
      if (defined $bits) {
        exit 2 unless $bits =~ /\A(?:0|[1-9][0-9]{0,2})\z/ && $bits<=($v6 ? 128 : 32);
      }
      if (!$v6) {
        my @oct=split /\./,$a,-1;
        exit 2 if !@oct || @oct>4 || grep { !/\A(?:0|[1-9][0-9]{0,2})\z/ || $_>255 } @oct;
        if (@oct<4) {
          $bits=8*@oct unless defined $bits;
          exit 2 if $bits>8*@oct;
          $a.=".0" x (4-@oct);
        }
      }
      $a=address($a,$if);
      return $a unless defined $bits;
      my $binary=unpack("B*",inet_pton($af,$a));
      exit 2 if substr($binary,$bits) =~ /1/;
      return "$a/$bits";
    }
    if ($scope eq "get") {
      my ($if,$gw,$flags,$to,$dest,$mask);
      my %known=map { $_ => 1 } qw(UP GATEWAY HOST REJECT DYNAMIC MODIFIED DONE
        DELCLONE CLONING XRESOLVE LLINFO STATIC BLACKHOLE NOIFREF PROTO1 PROTO2
        PROTO3 PRCLONING WASCLONED PINNED LOCAL BROADCAST MULTICAST IFSCOPE
        CONDEMNED IFREF PROXY ROUTER DEAD GLOBAL);
      while (<STDIN>) {
        exit 2 unless chomp;
        my @f=split;
        next unless @f;
        if ($f[0] eq "interface:") {
          exit 2 if defined $if || @f!=2 || !iface($f[1]);
          $if=$f[1];
        } elsif ($f[0] eq "gateway:") {
          exit 2 if defined $gw || @f!=2;
          $gw=$f[1];
        } elsif ($f[0] eq "destination:") {
          exit 2 if defined $dest || @f!=2;
          $dest=destination($f[1],"");
        } elsif ($f[0] eq "route" && ($f[1] // "") eq "to:") {
          exit 2 if defined $to || @f!=3;
          $to=$f[2] eq "default" ? "0.0.0.0" : address($f[2],"");
          exit 2 unless $to eq ($dst eq "default" ? "0.0.0.0" : $dst);
        } elsif ($f[0] eq "flags:") {
          exit 2 if defined $flags || @f!=2 || $f[1] !~ /\A<([A-Z0-9_]+(?:,[A-Z0-9_]+)*)>\z/;
          my %seen;
          for my $flag (split /,/, $1) {
            exit 2 unless $known{$flag} && !$seen{$flag}++;
          }
          exit 2 unless $seen{UP};
          $flags=$f[1];
        } elsif ($f[0] eq "mask:") {
          exit 2 if defined $mask || @f!=2;
          $mask=$f[1] eq "default" ? "0.0.0.0" : address($f[1],"");
        } elsif ($f[0] =~ /^(?:route|destination|mask|gateway|interface|flags)/i) {
          exit 2;
        }
      }
      exit 2 unless defined $if && defined $gw && defined $to && defined $dest;
      # A numeric probe may select the default, a subnet or an exact host.
      # A default query must explicitly identify the zero mask.
      my ($network,$bits)=split m{/},($dest eq "default" ? "0.0.0.0/0" : $dest);
      if (defined $mask) {
        my $binary=unpack("B*",inet_pton(AF_INET,$mask));
        exit 2 unless $binary =~ /\A(1*)0*\z/;
        my $width=length($1);
        exit 2 if defined $bits && $bits!=$width;
        $bits=$width;
      }
      $bits=32 unless defined $bits;
      exit 2 if $dst eq "default" && (!defined $mask || $bits!=0);
      my $query=unpack("B*",inet_pton(AF_INET,$to));
      my $selected=unpack("B*",inet_pton(AF_INET,$network));
      exit 2 unless $selected eq (substr($query,0,$bits).("0" x (32-$bits)));
      {
        $gw=gateway($gw,$if);
        exit 2 if length($dev) && $gw eq "198.18.0.1";
      }
      exit 2 if $if eq $dev;
      if ($via eq "default") { print "$if $gw\n" }
      elsif ($via eq "host") {
        exit 2 unless defined $flags;
        print ($flags =~ /WASCLONED/ && $flags !~ /IFSCOPE|STATIC/ ? "cloned\n" : "$if\n");
      } else { print "$if\n" }
      exit 0;
    }
    my (@entries,%seen);
    my ($header,$rows,$hits,$state)=(0,0,0,"absent");
    while (<STDIN>) {
      exit 2 unless chomp;
      next if /^\s*$/;
      next if !$header && ($_ eq "Routing tables" || $_ eq ($v6 ? "Internet6:" : "Internet:"));
      my @f=split;
      if (!$header && @f>=4 && join(" ",@f[0..3]) eq "Destination Gateway Flags Netif") {
        exit 2 unless @f==4 || (@f==5 && $f[4] eq "Expire");
        $header=1; next;
      }
      exit 2 unless $header && (@f==4 || (@f==5 && $f[4]=~/\A(?:[0-9]+|!)\z/));
      my ($d,$g,$flags,$if)=@f;
      exit 2 unless iface($if) && $flags =~ /\AU[GHDRMCLXS12cWImbpirglY!]*\z/;
      $d=destination($d,$if);
      $g=gateway($g,$if);
      $rows++;
      if ($scope eq "prefixes") {
        next unless $d =~ m{/[12]$};
        exit 2 if $seen{$d}++;
        push @entries, "$d $if $g";
        next;
      }
      if ($scope eq "exact") {
        next unless $d eq $dst || $d eq "$dst/32";
        exit 2 if @entries || ($dst =~ m{/} && $flags =~ /I/);
        push @entries, "$if $g";
        next;
      }
      if ($scope eq "reject6") {
        next unless $d eq $dst && $if eq $dev && $flags !~ /I/;
        exit 2 if ++$seen{"candidate"}>1;
        next unless $flags =~ /R/;
      } elsif ($scope eq "half") {
        next unless $d eq $dst;
        if ($if ne $dev || $flags =~ /I/) { exit 2 if ++$hits>1; $state="foreign"; next }
      } else {
        next unless ($d eq $dst || $d eq "$dst/32") && $if eq $dev &&
          (($flags =~ /I/ ? 1 : 0)==($scope eq "scoped" ? 1 : 0));
        exit 2 if ++$seen{"candidate"}>1;
        next unless $flags =~ /H/ && $flags =~ /S/ && (length($via) ? $g eq $via : $g =~ /^link#/);
      }
      exit 2 if ++$hits>1;
      $state="owned";
    }
    exit 2 unless $header && $rows;
    if ($scope eq "prefixes" || $scope eq "exact") {
      print "$_\n" for @entries;
    } else { print "$state\n" }
  ' -- "$@"
}
lookup48() {
  local table family
  family=inet
  if [ "$2" = reject6 ]; then family=inet6; fi
  # Preserve the final newline through shell command substitution.
  table=$(/usr/sbin/netstat -rn -f "$family" 2>/dev/null && printf .) || return 2
  printf '%s' "${table%.}" | parseRoute48 "$@"
}
checkIface48() {
  local result
  result=$(/sbin/route -n get "$1" 2>/dev/null && printf .) || return 2
  printf '%s' "${result%.}" | parseRoute48 "$1" get "${2:-}" "${3:-}"
}
releaseReject48() {
  local state
  state=$(lookup48 "$1" reject6 "$2" "") || return 1
  case "$state" in absent) return 0;; owned) ;; *) return 1;; esac
  /sbin/route -n delete -inet6 "$1" -interface "$2" >/dev/null 2>&1 || return 1
  state=$(lookup48 "$1" reject6 "$2" "") && [ "$state" = absent ]
}
releaseHost48() {
  local state
  state=$(lookup48 "$@") || return 1
  case "$state" in absent) return 0;; owned) ;; *) return 1;; esac
  if [ "$2" = scoped ]; then
    /sbin/route -n delete -host "$1" -ifscope "$3" >/dev/null 2>&1 || return 1
  else
    /sbin/route -n delete -host "$1" >/dev/null 2>&1 || return 1
  fi
  state=$(lookup48 "$@") && [ "$state" = absent ]
}
releaseHalf48() {
  local state
  state=$(lookup48 "$1" half "$2" "") || return 1
  case "$state" in
    absent) [ "$3" = yes ] || return 0;;
    foreign) FOREIGN_HALVES="${FOREIGN_HALVES:-}$1 -> foreign
"; return 0;;
    owned) [ -n "$2" ] && [ "$3" = yes ] || return 1;;
    *) return 1;;
  esac
  if [ "$state" = owned ]; then
    /sbin/route delete -net "$1" -interface "$2" >/dev/null 2>&1 || return 1
    state=$(lookup48 "$1" half "$2" "") && [ "$state" = absent ] || return 1
  fi
  if [ -n "$4" ]; then
    checkIface48 "$4" "$2" >/dev/null || return 1
  fi
}
if [ "${0##*/}" = start-mihomo.sh ]; then return 0; fi
# GUI_ONLY_END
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
# 0.2.7: what start recorded as this session's own routes. stop removes only
# those (or, when no record exists, a route that provably resolves into the
# MVP TUN) and reports — never deletes — a foreign 0/1 or 128/1.
ROUTES_OWNED="$RUNTIME_DIR/routes-owned"
ROUTES_OWNED_STALE="$RUNTIME_DIR/routes-owned.stale"
ROUTES_OWNED_VALID=0
OWNED_TUN=""
OWNED_IFACE=""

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

# GUI_ONLY_BEGIN
: <<'CLI_READERS_46'
# GUI_ONLY_END
route_iface() {
  /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}'
}

route_gateway() {
  /sbin/route -n get "$1" 2>/dev/null | /usr/bin/awk '/gateway:/{print $2; exit}'
}

# Exact /1 or /2 entry from the kernel table (netstat prints 0/1, 64.0/2, and
# 128.0/1); see start-mihomo.sh. Output "<iface> <gateway>" or empty.
half_route_entry() {
  /usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk -v want="$1" '
    function is_want(d, parts, n) {
      split(d, parts, "/")
      n = split(parts[1], octets, "[.]")
      while (n++ < 4) parts[1] = parts[1] ".0"
      return parts[1] "/" parts[2] == want
    }
    NF >= 4 && is_want($1) { print $4, $2; exit }'
}

# Compare scope, interface and next hop before removing an added /32.
same_host() {
  /usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk -v ip="$1" -v mode="$2" -v iface="$3" -v via="$4" '
    ($1 == ip || $1 == ip "/32") && $4 == iface && $3 ~ /H/ && $3 ~ /S/ &&
    (($3 ~ /I/) == (mode == "scoped")) &&
    ((via != "" && $2 == via) || (via == "" && $2 ~ /^link#/)) { found = 1 }
    END { exit !found }'
}

# GUI_ONLY_BEGIN
CLI_READERS_46
# GUI_ONLY_END
# The routes-owned file is line based: protocol/ session/ created/ tun/ iface/
# gateway: <ip>/ half: <net>/ host: <ip>/ host-scoped:/host-unscoped: <ip>.
# Only a fresh, well-formed file may drive deletion.
owned_field() {
  /usr/bin/awk -v k="$1" 'index($0, k ":") == 1 { print substr($0, length(k) + 3); exit }' \
    "$ROUTES_OWNED" 2>/dev/null
}

owned_list() {
  /usr/bin/awk -v k="$1" 'index($0, k ":") == 1 { print substr($0, length(k) + 3) }' \
    "$ROUTES_OWNED" 2>/dev/null
}

load_routes_owned() {
  [ -f "$ROUTES_OWNED" ] || return 0
  proto="$(owned_field protocol)"
  created="$(owned_field created)"
  case "${created:-}" in
    ''|*[!0-9]*) created=0 ;;
  esac
  now="$(/bin/date +%s)"
  age=$((now - created))
  if [ "${proto:-}" != "1" ] || [ "$created" -eq 0 ] || [ "$age" -gt 43200 ] || [ "$age" -lt -300 ]; then
# GUI_ONLY_BEGIN
    return 1
# GUI_ONLY_END
    mv -f "$ROUTES_OWNED" "$ROUTES_OWNED_STALE" 2>/dev/null || rm -f "$ROUTES_OWNED"
    say "WARN: ignored stale routes-owned (protocol ${proto:-none}, ${age}s old); only provable MVP routes are removed"
    return 0
  fi
  ROUTES_OWNED_VALID=1
  OWNED_TUN="$(owned_field tun)"
  OWNED_IFACE="$(owned_field iface)"
  OWNED_GW="$(owned_field gateway)"
# GUI_ONLY_BEGIN
  [ "$?" = 0 ] && [ -n "$OWNED_TUN" ] && [ -n "$OWNED_IFACE" ] || { ROUTES_OWNED_VALID=0; return 1; }
# GUI_ONLY_END
  say "owned routes from start: tun ${OWNED_TUN:-unknown}, iface ${OWNED_IFACE:-unknown}, gateway ${OWNED_GW:-none}, halves $(owned_list half | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ *$//'), hosts $(owned_list host | /usr/bin/tr '\n' ' ' | /usr/bin/sed 's/ *$//')"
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
    say "WARN: TUN $gone survived destroy (SIOCIFDESTROY), left down; reboot reclaims it (networking is unaffected)"
  fi
}

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_229'
# GUI_ONLY_END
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
# GUI_ONLY_BEGIN
CLI_ONLY_229
# GUI stop takes exactly one opaque generation. Legacy CLI sees no GUI blocks.
[ "$#" = 1 ] || exit 18
readonly requested48="$1"
RES="$(cd "$(dirname "$0")" && pwd)" || exit 18
enter48 && matches48 "$requested48" || { echo "ERROR: GUI session unavailable" >&2; exit 18; }
# GUI_ONLY_END

# 0.2.9: before killing mihomo (while the MVP TUN is still up), check whether
# 64.0.0.0/2 and 128.0.0.0/1 still resolve to the TUN. If either was corrupted
# during the session (e.g. overwritten to en0), report it loudly — never silent.
CORRUPTED_PREFIXES=""
PRE_STOP_TUN="$(tun_iface)"
if [ -n "$PRE_STOP_TUN" ] && owns_mvp_v4 "$PRE_STOP_TUN"; then
# GUI_ONLY_BEGIN
  pre64=$(checkIface48 64.1.1.1) || invalidRoutes48=1
  pre128=$(checkIface48 128.1.1.1) || invalidRoutes48=1
  : <<'CLI_PRE_46'
# GUI_ONLY_END
  pre64="$(route_iface 64.1.1.1)"
  pre128="$(route_iface 128.1.1.1)"
# GUI_ONLY_BEGIN
CLI_PRE_46
# GUI_ONLY_END
  if [ "$pre64" != "$PRE_STOP_TUN" ]; then
    say "WARN: pre-stop check: 64.0.0.0/2 (64.1.1.1) pointed to ${pre64:-none} instead of TUN $PRE_STOP_TUN (prefix corrupted/hijacked during session)"
    CORRUPTED_PREFIXES="${CORRUPTED_PREFIXES}64.0.0.0/2 (64.1.1.1 -> ${pre64:-none}, expected $PRE_STOP_TUN)
"
  fi
  if [ "$pre128" != "$PRE_STOP_TUN" ]; then
    say "WARN: pre-stop check: 128.0.0.0/1 (128.1.1.1) pointed to ${pre128:-none} instead of TUN $PRE_STOP_TUN (prefix corrupted/hijacked during session)"
    CORRUPTED_PREFIXES="${CORRUPTED_PREFIXES}128.0.0.0/1 (128.1.1.1 -> ${pre128:-none}, expected $PRE_STOP_TUN)
"
  fi
  if [ -z "$CORRUPTED_PREFIXES" ]; then
    say "pre-stop check: 64/2 (64.1.1.1) + 128/1 (128.1.1.1) -> $PRE_STOP_TUN (intact)"
  fi
fi

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_267'
# GUI_ONLY_END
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
# GUI_ONLY_BEGIN
CLI_ONLY_267
unload48 "$requested48" || { echo "ERROR: GUI ownership or unload unconfirmed" >&2; exit 21; }
rm -f "$PIDF"
flush_dns
# GUI_ONLY_END

# 0.2.7: read what start installed before touching the routing table. A file
# from another day is renamed .stale and never used for deletion.
load_routes_owned
# GUI_ONLY_BEGIN
if [ "$?" != 0 ]; then invalidRoutes48=1; fi
# GUI_ONLY_END

# ---- 0.2.4: remove the MVP TUN, prove it is ours --------------------------
# Killing mihomo normally destroys utun and macOS drops its routes with it.
# 0.2.3 left utun11 alive after mihomo was gone, so stop now owns the cleanup:
# a recorded tun.name is authoritative; without it require routes-owned. Other clients can also use 198.18.0.1.
i=0
while [ "$i" -lt 15 ] && [ -n "$(tun_iface)" ]; do
  sleep 0.2
  i=$((i + 1))
done

TUN=""
if [ -f "$TUN_NAME_FILE" ]; then
  TUN="$(/bin/cat "$TUN_NAME_FILE" 2>/dev/null || true)"
fi
if [ -z "$TUN" ] && [ "$ROUTES_OWNED_VALID" = "1" ]; then
  TUN="$OWNED_TUN"
fi
# GUI_ONLY_BEGIN
if [ "${invalidRoutes48:-0}" = 0 ]; then
# GUI_ONLY_END
case "${TUN:-}" in
  utun[0-9]*) destroy_tun "$TUN" ;;
  '') ;;
  *) say "not destroying ${TUN}: not a utun interface" ;;
esac
# GUI_ONLY_BEGIN
fi
if [ "${invalidRoutes48:-0}" = 0 ] && tunGone48 "$TUN"; then
# GUI_ONLY_END
rm -f "$TUN_NAME_FILE"
# GUI_ONLY_BEGIN
else
  rollbackProblem48=1
fi
# GUI_ONLY_END

# ---- 0.2.3/0.2.7: undo the IPv4 takeover without touching anyone else's ----
# Only a route that still provably belongs to the MVP tunnel — the interface is
# alive and owns 198.18.0.1, or its gateway is 198.18.0.1 — may be removed. en0's
# default, Tailscale's 100.64/10 and every other VPN's routes are left alone,
# even if 0.0.0.0/1 happened to be taken over from them at start.
#
# 0.2.7 adds the foreign-route report. The Air kept `128.0.0.0/1 -> 10.26.0.1
# en0` after stop; it is not ours, so it is not deleted, but leaving it silent
# would hand the next session the exact upper-half leak 0.2.7 exists to stop.
# GUI_ONLY_BEGIN
cleanupRoutes48() {
  local halves pair net permit mode hosts ip via
  [ "$ROUTES_OWNED_VALID" = 1 ] || { absent48 "$ROUTES_OWNED"; return; }
  [ -n "$OWNED_IFACE" ] || return 1
  halves=$(owned_list half) && via=$(owned_field via) || return 1
  for pair in "0.0.0.0/2:1.1.1.1" "128.0.0.0/2:128.1.1.1" "192.0.0.0/2:192.1.1.1" "0.0.0.0/1:1.1.1.1" "64.0.0.0/2:64.1.1.1" "128.0.0.0/1:128.1.1.1"; do
    net="${pair%%:*}"
    permit=no
    case "
$halves
" in *"
$net
"*) permit=yes;; esac
    releaseHalf48 "$net" "$OWNED_TUN" "$permit" "${pair##*:}" || return 1
  done
  for mode in scoped unscoped; do
    hosts=$(owned_list "host-$mode") || return 1
    for ip in $hosts; do
      [ -n "$via" ] && releaseHost48 "$ip" "$mode" "$OWNED_IFACE" "$via" || return 1
    done
  done
  if [ -n "$OWNED_GW" ]; then
    releaseHost48 "$OWNED_GW" unscoped "$OWNED_IFACE" "" || return 1
  fi
}
ROUTE_PROBLEM=""
FOREIGN_HALVES=""
[ "${invalidRoutes48:-0}" = 0 ] && cleanupRoutes48 || ROUTE_PROBLEM="route removal or readback unconfirmed"
: <<'CLI_ROUTES_46'
# GUI_ONLY_END
route_is_mvp() {
  [ "$ROUTES_OWNED_VALID" = 1 ] && [ -n "$OWNED_TUN" ] &&
    [ "${entry%% *}" = "$OWNED_TUN" ] && owned_list half | grep -Fxq "$2"
}

ROUTE_PROBLEM=""
FOREIGN_HALVES=""
for pair in "0.0.0.0/2:1.1.1.1" "128.0.0.0/2:128.1.1.1" "192.0.0.0/2:192.1.1.1" "0.0.0.0/1:1.1.1.1" "64.0.0.0/2:64.1.1.1" "128.0.0.0/1:128.1.1.1"; do
  net="${pair%%:*}"
  probe="${pair##*:}"
  entry="$(half_route_entry "$net")"
  if ! route_is_mvp "$probe" "$net"; then
    if [ -n "$entry" ]; then
      e_iface="$(printf '%s\n' "$entry" | /usr/bin/awk '{print $1}')"
      e_gw="$(printf '%s\n' "$entry" | /usr/bin/awk '{print $2}')"
      FOREIGN_HALVES="${FOREIGN_HALVES}${net} -> ${e_iface:-unknown} (gateway ${e_gw:-link})
"
    else
      # 0.2.7/0.2.9: macOS (or mihomo on exit) normally removes the prefix with
      # the TUN. Say so explicitly instead of leaving the owner to infer it.
      say "MVP route $net already gone (TUN teardown)"
    fi
    continue
  fi
  /sbin/route delete -net "$net" -interface "$OWNED_TUN" >/dev/null 2>&1 || true
  after="$(half_route_entry "$net")"
  if [ "$(route_gateway "$probe")" = "198.18.0.1" ]; then
    ROUTE_PROBLEM="$probe still resolves through 198.18.0.1 ($net)"
  elif [ -n "$after" ]; then
    a_iface="$(printf '%s\n' "$after" | /usr/bin/awk '{print $1}')"
    a_gw="$(printf '%s\n' "$after" | /usr/bin/awk '{print $2}')"
    if [ "$a_gw" = "198.18.0.1" ]; then
      ROUTE_PROBLEM="$net still present on ${a_iface:-unknown}"
    else
      case "${a_iface:-}" in
        utun*) owns_mvp_v4 "$a_iface" && ROUTE_PROBLEM="$net still present on $a_iface" ;;
        *) FOREIGN_HALVES="${FOREIGN_HALVES}${net} -> ${a_iface:-unknown} (gateway ${a_gw:-link})
" ;;
      esac
    fi
  else
    say "removed MVP route $net"
  fi
done

# 0.2.7/0.2.9: explicitly remove every /32 host route this session installed,
# using -ifscope "$OWNED_IFACE" for scoped entries and unscoped delete for
# unscoped entries (RTM_DELETE uses exact rnh_deladdr match). Only touch routes
# on the recorded interface.
HOSTS_REMOVED=""
if [ "$ROUTES_OWNED_VALID" = "1" ] && [ -n "$OWNED_IFACE" ]; then
  via="$(owned_field via)"
  for mode in scoped unscoped; do
    for ip in $(owned_list "host-$mode"); do
      if [ -z "$via" ] || ! same_host "$ip" "$mode" "$OWNED_IFACE" "$via"; then
        say "host route $ip ($mode) missing or changed; left alone"
        continue
      fi
      if [ "$mode" = scoped ]; then
        /sbin/route -n delete -host "$ip" -ifscope "$OWNED_IFACE" >/dev/null 2>&1
      else
        /sbin/route -n delete -host "$ip" >/dev/null 2>&1
      fi
      if [ "$?" = 0 ]; then
        HOSTS_REMOVED="$HOSTS_REMOVED $ip"
      else
        ROUTE_PROBLEM="failed to remove $mode host route $ip"
        say "WARN: $ROUTE_PROBLEM"
      fi
    done
  done
  [ -z "$HOSTS_REMOVED" ] || say "removed owned host routes: $HOSTS_REMOVED"
  if [ -n "$OWNED_GW" ]; then
    if ! same_host "$OWNED_GW" unscoped "$OWNED_IFACE" ""; then
      say "gateway host route $OWNED_GW missing or changed; left alone"
    elif /sbin/route -n delete -host "$OWNED_GW" >/dev/null 2>&1; then
      say "removed owned gateway host route: $OWNED_GW"
    else
      ROUTE_PROBLEM="failed to remove gateway host route $OWNED_GW"
    fi
  fi
fi

# GUI_ONLY_BEGIN
CLI_ROUTES_46
# GUI_ONLY_END
if [ -n "$FOREIGN_HALVES" ]; then
  printf '%s' "$FOREIGN_HALVES" | while IFS= read -r item; do
    [ -n "$item" ] || continue
    say "WARN: 残留外来 ${item}，可能泄漏（不是 MVP 安装的，未删除；清理：sudo route delete -net ${item%% *} 或重启）。foreign prefix route left in place"
  done
fi

if [ -f "$ROUTES_OWNED" ]; then
# GUI_ONLY_BEGIN
  if [ "${invalidRoutes48:-0}" = 1 ]; then ROUTE_PROBLEM="unverified route record"; fi
  if [ "${rollbackProblem48:-0}" != 0 ]; then ROUTE_PROBLEM="TUN cleanup unconfirmed"; fi
# GUI_ONLY_END
  if [ -n "$ROUTE_PROBLEM" ]; then
    say "WARN: keeping routes-owned for a retry (an MVP half route is still present)"
  else
    rm -f "$ROUTES_OWNED"
  fi
fi

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_428'
# GUI_ONLY_END
rm -f "$CFG"
rm -rf "$ENGINE" 2>/dev/null || true
# GUI_ONLY_BEGIN
CLI_ONLY_428
:
# GUI_ONLY_END

# 0.2.5: put the system DNS back even when the route cleanup found a problem
# (and even if mihomo is still around, handled above), so a failed stop cannot
# leave the owner without DNS.
restore_dns_session "stop"
flush_dns

# GUI_ONLY_BEGIN
: <<'CLI_ONLY_437'
# GUI_ONLY_END
if ps -axo command= 2>/dev/null | grep -F "$CFG" | grep -v grep >/dev/null 2>&1; then
  echo "ERROR: mihomo still running for $RUNTIME_DIR" >&2
  exit 22
fi
# GUI_ONLY_BEGIN
CLI_ONLY_437
quiet48 || exit 22
# GUI_ONLY_END

if [ -n "$ROUTE_PROBLEM" ]; then
  echo "ERROR: route not restored: $ROUTE_PROBLEM" >&2
  exit 23
fi

# GUI_ONLY_BEGIN
finalize48 "$requested48" || { echo "ERROR: GUI cleanup pending" >&2; exit 23; }
# GUI_ONLY_END
if [ -n "$FOREIGN_HALVES" ]; then
  echo "WARN: foreign 0/1 or 128/1 route left in place (not MVP-owned; check 64/2 and 128/1 in log)" >&2
elif [ -n "$CORRUPTED_PREFIXES" ]; then
  echo "WARN: 64/2 or 128/1 was not pointing to MVP TUN before stop; see log" >&2
fi
echo "stopped (console user $CONSOLE_USER), no MVP route left"
exit 0
