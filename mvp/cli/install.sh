#!/bin/bash -p
# Administrator only, from an independently verified, stable release copy.
# install.sh install-helper <console uid> --fresh-only
# Deliberately reject the old AgentCLI invocation. This switch is not proof
# of origin. Never grant the installer NOPASSWD.
set -eu
umask 077
unset CDPATH
[[ $EUID == 0 && $# == 3 && $1 == install-helper && $2 =~ ^[1-9][0-9]*$ &&
   $3 == --fresh-only && $0 == /* && ! -L $0 ]] || exit 40
exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C HOME=/var/root \
  /usr/bin/perl -f - "${0%/*}" "$2" <<'PERL'
use strict;
use warnings;
use Fcntl qw(:DEFAULT :mode :flock);
use IO::Handle;
umask 0077;
my ($src, $uid) = @ARGV;
my $support = '/Library/Application Support';
my $base = "$support/ClaudeGuardMVP";
my $helper = "$base/helper";
my $outer = "$base/root.lock";
my $inner = "$base/lock";
# /etc is a system symlink. Walk the physical chain instead.
my $sudo = '/private/etc/sudoers.d';
my $rule = "$sudo/claudeguard-mvp";
my $tmp = "$sudo/.claudeguard-mvp.$$";
my @files = qw(start-helper stop-helper session.sh verify-runtime start-body stop-body mihomo admin.pub);
my @parents = ('/', '/Library', $support, '/private', '/private/etc');
my ($user, $home, $input, $policy, $cli, $step);
my (%pins, %sources, %created, %published, %initial);
my %made;
my ($own_lock, $fixed, $committed);
my $interrupted;
# Darwin O_DIRECTORY (not exported by every system Perl).
use constant DIRECTORY => 0x100000;

# Command boundary. No shell expansion, no inherited environment or stdin.
sub capture {
    my $pid = open(my $pipe, '-|');
    defined $pid or die;
    if (!$pid) {
        open STDIN, '<', '/dev/null' or exit 127;
        open STDERR, '>&', STDOUT or exit 127;
        alarm 15;
        exec {$_[0]} @_ or exit 127;
    }
    my $out = '';
    while (1) {
        my $n = sysread($pipe, my $part, 65536);
        defined $n or die;
        last unless $n;
        $out .= $part;
    }
    close $pipe;
    my $status = $?;
    $status >= 0 && !($status & 127) or die;
    $out =~ s/\n\z//;
    return ($status >> 8, $out);
}
sub checked {
    my ($status, $out) = capture(@_);
    !$status or die;
    return $out;
}
sub console {
    my @s = stat('/dev/console');
    @s && $s[4] == $uid or die;
    my ($name, undef, $id, undef, undef, undef, undef, $dir) = getpwuid($uid);
    defined $name && $name =~ /\A[A-Za-z_][A-Za-z0-9._-]*\z/ &&
        $name ne 'root' && $name ne 'ALL' && $id == $uid &&
        scalar(getpwnam($name)) == $uid &&
        $dir =~ m{\A/[^\0\r\n]+\z} && $dir !~ m{/(?:\.{0,2})(?:/|$)} or die;
    return ($name, $dir);
}
sub acl {
    my ($path) = @_;
    my @lines = split /\n/, checked('/bin/ls', '-lden', $path), -1;
    my $header = shift @lines;
    defined $header && $header =~ /\A[drwxsStT-]{10}([+@]?)\s/ or die;
    $1 ne '+' || @lines or die;
    for (@lines) {
        /\A\s*\d+:\s+\S+\s+(?:inherited\s+)?deny\s+\S+/ && !/\ballow\b/ or die;
    }
}
sub absent {
    my @st = lstat($_[0]);
    return 0 if @st;
    $!{ENOENT} or die;
    return 1;
}
sub attributes {
    my @s = ref($_[0]) ? stat($_[0]) : lstat($_[0]);
    @s or die;
    return @s[0,1,2,3,4,5];
}
sub identity {
    my ($path, $fh) = @_;
    my @a = attributes($path);
    my @b = attributes($fh);
    "@a" eq "@b" or die;
    return @a;
}
sub group {
    chown(-1, $_[1], $_[0]) == 1 or die;
}
sub entries {
    my ($path) = @_;
    opendir(my $dir, $path) or die;
    identity($path, $dir);
    my @names;
    while (1) {
        $! = 0;
        my $name = readdir $dir;
        if (!defined $name) { !$! or die; last }
        push @names, $name unless $name eq '.' || $name eq '..';
    }
    identity($path, $dir);
    closedir $dir or die;
    return @names;
}
# End platform boundary.

sub open_dir {
    sysopen(my $fh, $_[0], O_RDONLY | O_NOFOLLOW | DIRECTORY) or die;
    return $fh;
}
sub inspect {
    my ($path, $fh, $mode, $file, $links) = @_;
    my @s = identity($path, $fh);
    !$s[4] && ($file ? S_ISREG($s[2]) && $s[3] == ($links // 1) : S_ISDIR($s[2])) or die;
    if (defined $mode) {
        ($s[2] & 07777) == $mode && (!$s[5] || ($path eq $base && $s[5] == 80)) or die;
    } else {
        !($s[2] & 0022) or die;
    }
    acl($path);
    my @after = identity($path, $fh);
    "@s" eq "@after" or die;
    return $s[5];
}
sub directory {
    my ($path, $mode) = @_;
    my $fh = $pins{$path} //= open_dir($path);
    inspect($path, $fh, $mode, 0);
    return $fh;
}
sub listing {
    my ($path, @allowed) = @_;
    my %ok = map { $_ => 1 } @allowed;
    for (entries($path)) { delete $ok{$_} or die }
    identity($path, $pins{$path});
}
sub make_dir {
    my ($path, $mode) = @_;
    # Intent is not ownership. Record mkdir success and pin the new inode
    # before any ACL check, chown or chmod can fail.
    die if $interrupted || exists $made{$path} || $pins{$path};
    my $entry = $made{$path} = {};
    mkdir($path, 0700) or die;
    $entry->{created} = 1;
    my @born = attributes($path);
    my $fh = $entry->{fd} = open_dir($path);
    my @s = identity($path, $fh);
    "@born" eq "@s" && !$s[4] && ($s[2] & 07777) == 0700 or die;
    $entry->{mode} = 0700;
    $entry->{gid} = $s[5];
    die if $interrupted;
    acl($path);
    group($fh, 0);
    $entry->{gid} = 0;
    chmod($mode, $fh) == 1 or die;
    $entry->{mode} = $mode;
    !inspect($path, $fh, $mode, 0) or die;
    die if $interrupted;
    $pins{$path} = $fh;
}
sub remove_made {
    my ($path) = @_;
    my $entry = $made{$path};
    return unless $entry && $entry->{created};
    my $fh = $entry->{fd};
    $fh && defined $entry->{mode} or die;
    directory($_) for @parents;
    if ($path ne $base) {
        directory($base, 0755);
        inspect($outer, $pins{$outer}, 0600, 1);
        directory($inner, 0700) unless $path eq $inner;
    }
    flock($fh, LOCK_EX | LOCK_NB) or die;
    my @s = identity($path, $fh);
    !$s[4] && S_ISDIR($s[2]) && ($s[2] & 07777) == $entry->{mode} &&
        $s[5] == $entry->{gid} or die;
    acl($path);
    my @names = entries($path);
    !@names or die;
    my @last = identity($path, $fh);
    "@last" eq "@s" or die;
    rmdir($path) or die;
}
sub regular {
    my ($path, $flags) = @_;
    if (!($flags & O_CREAT)) {
        my @st = attributes($path);
        S_ISREG($st[2]) && $st[3] == 1 or die;
    }
    sysopen(my $fh, $path, $flags | O_NOFOLLOW | O_NONBLOCK, 0600) or die;
    my @s = identity($path, $fh);
    S_ISREG($s[2]) && $s[3] == 1 or die;
    return $fh;
}
sub quiet {
    my ($now, $dir) = console();
    $now eq $user && $dir eq $home or die;
    for my $label ('com.claudeguard.service', 'com.claudeguard.mvp.core') {
        my ($rc, $out) = capture('/bin/launchctl', 'print', "system/$label");
        my $missing = qq{Could not find service "$label" in domain for system};
        $rc == 113 && ($out eq $missing || $out eq "Bad request.\n$missing") or die;
    }
    my $ps = checked('/bin/ps', '-axww', '-o', 'command=');
    $ps =~ /\S/ && $ps !~ /claude-guard-service|\Q$base\E\/(?:gui-run|gui-meta|session|helper)\/|\Q$input\E\/runtime\.yaml/ or die;
    for my $p ($home, "$home/Library", "$home/Library/Application Support", $input) {
        next if absent($p) && $p ne $home && !$pins{$p};
        my @s = identity($p, $pins{$p} //= open_dir($p));
        $s[4] == $uid or die;
    }
    for (qw(gui-start.pending mihomo.pid routes-owned dns-session tun.name runtime.yaml runtime.tmp stop.ticket)) {
        absent("$input/$_") or die;
    }
    my $path = "$input/cli.lock";
    if ($cli || !absent($path)) {
        $cli //= regular($path, O_RDONLY);
        my @s = identity($path, $cli);
        $s[4] == $uid && $s[3] == 1 && ($s[2] & 07777) == 0600 &&
            flock($cli, LOCK_EX | LOCK_NB) or die;
    }
}
sub chain {
    die if $interrupted;
    directory($_) for @parents;
    if ($pins{$base}) {
        directory($base, 0755);
        (attributes($pins{$base}))[5] == $initial{gid} or die;
    } else { absent($base) or die }
    if ($pins{$sudo}) { directory($sudo) } else { absent($sudo) or die }
    if ($pins{$outer}) {
        inspect($outer, $pins{$outer}, 0600, 1);
        -z $pins{$outer} or die;
    }
    directory($inner, 0700) if $own_lock;
}
sub inventory {
    directory($helper, 0755);
    listing($helper, grep { $published{"$helper/$_"} } @files, 'account');
    for my $path (keys %published) {
        identity($path, $published{$path}[0]);
    }
}
sub check {
    quiet();
    chain();
    if ($pins{$sudo}) {
        for (entries($sudo)) {
            die if /\A\.claudeguard-mvp\./ && !("$sudo/$_" eq $tmp && $created{$tmp});
        }
    }
    absent($rule) or die unless $published{$rule};
    return unless $pins{$base};
    listing($base, qw(gui-meta gui-run session helper root.lock lock));
    if ($own_lock) {
        listing($inner, grep { $created{"$inner/$_"} } @files, 'account');
    } else { absent($inner) or die }
    for my $item (['gui-meta',0755], ['gui-run',0700], ['session',0711]) {
        my $path = "$base/$item->[0]";
        next if absent($path) && !$pins{$path};
        directory($path, $item->[1]);
        listing($path, $item->[0] eq 'gui-meta' ? qw(mihomo mihomo.log) : ());
        if ($item->[0] eq 'gui-meta') {
            for my $name (qw(mihomo mihomo.log)) {
                my $p = "$path/$name";
                next if absent($p) && !$pins{$p};
                inspect($p, $pins{$p} //= regular($p, O_RDONLY), $name eq 'mihomo' ? 0755 : 0600, 1);
            }
        }
    }
    if ($pins{$helper}) { inventory() } else { absent($helper) or die }
    chain();
}
sub locks {
    die if $interrupted;
    my $new = absent($outer);
    die if $new && $pins{$outer};
    my $fh = $pins{$outer} //= regular($outer, O_RDWR | ($new ? O_CREAT | O_EXCL : 0));
    if ($new) { group($fh, 0) }
    inspect($outer, $fh, 0600, 1);
    flock($fh, LOCK_EX | LOCK_NB) or die;
    chain();
    make_dir($inner, 0700);
    $own_lock = 1;
}
# Each inode is created exclusively, fully written and checked before link(2)
# publishes it without replacement. The policy is always published last.
sub content {
    my ($path, $fh, $name, $write) = @_;
    my $srcfd = $sources{$name};
    my $literal = $name eq 'account' ? "$user\n" : $policy;
    seek($srcfd, 0, 0) or die if $srcfd;
    seek($fh, 0, 0) or die;
    while (1) {
        my $bytes;
        if ($srcfd) { defined(sysread($srcfd, $bytes, 65536)) or die }
        else { $bytes = $literal; $literal = '' }
        my $n = length $bytes;
        if ($write) {
            last unless $n;
            (syswrite($fh, $bytes) // -1) == $n or die;
        } else {
            my $got;
            (sysread($fh, $got, $n || 1) // -1) == $n && $got eq $bytes or die;
            last unless $n;
        }
    }
    identity($path, $fh);
}
sub stage {
    my ($path, $name, $mode) = @_;
    die if $interrupted;
    identity($inner, $pins{$inner});
    identity($sudo, $pins{$sudo});
    my $fh = regular($path, O_RDWR | O_CREAT | O_EXCL);
    $created{$path} = [$fh, $name, $mode];
    group($fh, 0);
    inspect($path, $fh, 0600, 1);
    content($path, $fh, $name, 1);
    chmod($mode, $fh) == 1 && $fh->sync or die;
    inspect($path, $fh, $mode, 1);
    content($path, $fh, $name, 0);
}
sub publish {
    my ($from, $to) = @_;
    my ($fh, $name, $mode) = @{$created{$from}};
    chain();
    inventory();
    absent($rule) or die;
    inspect($from, $fh, $mode, 1);
    die if $interrupted;
    link($from, $to) or die;
    $published{$to} = $created{$from};
    inspect($to, $fh, $mode, 1, 2);
    identity($from, $fh);
    unlink($from) or die;
    delete $created{$from};
    inspect($to, $fh, $mode, 1);
    content($to, $fh, $name, 0);
}
sub verify {
    check();
    for my $p (keys %published) {
        my ($fh, $name, $mode) = @{$published{$p}};
        inspect($p, $fh, $mode, 1);
        content($p, $fh, $name, 0);
    }
    chain();
    inventory();
    die if $interrupted;
}
sub install {
    $step = 41;
    ($user, $home) = console();
    $input = "$home/Library/Application Support/ClaudeGuardMVP";
    my $escaped = $helper;
    $escaped =~ s/ /\\ /g;
    $policy = qq{$user ALL=(root) NOPASSWD: NOSETENV: $escaped/start-helper "", $escaped/stop-helper ""\n};
    $step = 42;
    directory($_) for @parents;
    directory($sudo) unless absent($sudo);
    unless (absent($base)) {
        $initial{gid} = inspect($base, directory($base, 0755), 0755, 0);
        directory($helper, 0755) unless absent($helper);
        unless (absent($outer)) {
            $pins{$outer} = regular($outer, O_RDWR);
            inspect($outer, $pins{$outer}, 0600, 1);
        }
    }
    check();
    for my $name (@files) {
        my $path = $name =~ /^(mihomo|admin\.pub)$/ ? "$src/../$name" : "$src/$name";
        $sources{$name} = regular($path, O_RDONLY);
        -s $sources{$name} or die;
    }
    checked('/usr/sbin/visudo', '-cf', '/etc/sudoers');
    $step = 43;
    check();
    unless ($pins{$base}) {
        make_dir($base, 0755);
        $initial{gid} = 0;
    }
    locks();
    $step = 44;
    check();
    make_dir($sudo, 0755) unless $pins{$sudo};
    $step = 45;
    stage("$inner/$_", $_, 0755) for @files;
    stage("$inner/account", 'account', 0600);
    $step = 46;
    stage($tmp, 'rule', 0440);
    $step = 47;
    checked('/usr/sbin/visudo', '-cf', $tmp);
    check();
    $step = 48;
    make_dir($helper, 0755) unless $pins{$helper};
    publish("$inner/$_", "$helper/$_") for @files, 'account';
    $step = 49;
    verify();
    publish($tmp, $rule);
    $step = 50;
    verify();
    checked('/usr/sbin/visudo', '-cf', $rule);
    $step = 51;
    checked('/usr/bin/sudo', '-n', '-u', $user, '--', '/bin/bash', '-p', '-c',
        'for path do [[ -e "$path" && ! -w "$path" ]] || exit 1; done',
        'check', $base, $helper, (map { "$helper/$_" } @files, 'account'), $sudo, $rule);
    $step = 52;
    checked('/usr/sbin/visudo', '-cf', '/etc/sudoers');
    $step = 53;
    my $listing = checked('/usr/bin/sudo', '-n', '-l', '-U', $user);
    $listing =~ /start-helper/ && $listing =~ /stop-helper/ && $listing =~ /NOPASSWD:/ or die;
    verify();
    if ($initial{gid} == 80) {
        group($pins{$base}, 0);
        $fixed = 1;
        $initial{gid} = 0;
        verify();
    }
    die if $interrupted;
    $committed = 1;
}
sub rollback {
    chain();
    my %all = (%created, %published);
    my %count;
    ++$count{fileno($_->[0])} for values %all;
    for my $p ($rule, sort keys %all) {
        my $entry = delete $all{$p} or next;
        # Revoke our own rule first, even if helper was replaced.
        directory($helper, 0755) if $p ne $rule && $published{$p};
        my ($fh, $name, $mode) = @$entry;
        my $links = $count{fileno($fh)}--;
        if ($published{$p}) {
            inspect($p, $fh, $mode, 1, $links);
            content($p, $fh, $name, 0);
        }
        my @s = identity($p, $fh);
        $s[3] == $links or die;
        unlink($p) or die;
    }
    remove_made($helper);
    remove_made($sudo);
    if ($fixed) {
        group($pins{$base}, 80);
        inspect($base, $pins{$base}, 0755, 0) == 80 or die;
    }
}
# Defer catchable signals across a syscall and the bookkeeping that proves
# ownership. An uncatchable interruption leaves the mkdir lock for review.
$SIG{$_} = sub { $interrupted = 1 } for qw(INT HUP TERM);
eval { install() };
$SIG{$_} = 'IGNORE' for qw(INT HUP TERM);
$interrupted = 0;
my $result = $committed ? 0 : ($step || 40);
my $retain_inner = 0;
if ($own_lock && !$committed && $made{$sudo} && !$pins{$sudo}) {
    # No staging can start until sudoers.d has its normal pin. Even when
    # its ownership is unclear we can independently release our empty lock.
    eval { remove_made($sudo); 1 } or $result = 54;
} elsif ($own_lock && !$committed) {
    unless (eval { rollback(); 1 }) {
        $result = 54;
        $retain_inner = 1;
    }
}
# A failed mkdir never grants removal rights. An interrupted initialization
# can own an empty inner directory before the normal lock flag is set.
unless ($retain_inner) {
    eval { remove_made($inner); 1 } or $result = 54;
}
if (!$committed && $made{$base} && $made{$base}{created} && !$pins{$outer}) {
    # An outer lock that appeared concurrently also prevents empty rmdir.
    eval { remove_made($base); 1 } or $result = 54;
}
# root.lock is permanent. Its descriptor stays locked until process exit.
exit $result;
PERL
