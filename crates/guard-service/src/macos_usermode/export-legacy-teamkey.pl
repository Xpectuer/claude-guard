# This fixed program is passed to the system Perl in taint mode. The sudo
# command never executes an extracted, user-writable copy of user-connect.
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_NOFOLLOW O_NONBLOCK :mode);
use Digest::SHA qw(sha256);
use Time::HiRes qw(stat lstat);

my $max = 48 * 1024;
my @parents = ('/', '/Library', '/Library/Application Support',
               '/Library/Application Support/ClaudeGuard');
my $source = '/Library/Application Support/ClaudeGuard/teamkey.bin';
$ENV{PATH} = '/usr/bin:/bin:/usr/sbin:/sbin';
$ENV{LC_ALL} = 'C';

sub reject {
    die "fixed legacy credential validation failed\n";
}

sub check_acl {
    my ($path, $is_parent) = @_;
    open(my $ls, '-|', '/bin/ls', '-lde', $path) or reject();
    my @lines = <$ls>;
    close($ls) or reject();
    @lines or reject();
    shift @lines;
    for my $line (@lines) {
        $is_parent && $line =~ /^\s+\d+:\s+.*\bdeny\b\s+[a-z_,]+\n\z/ or reject();
    }
}

sub version {
    my (@stat) = @_;
    scalar(@stat) >= 11 or reject();
    return join(':', @stat[0 .. 5, 7, 9, 10]);
}

sub read_bytes {
    my ($handle) = @_;
    my $bytes = '';
    while (length($bytes) <= $max) {
        my $got = sysread($handle, my $chunk, $max + 1 - length($bytes));
        defined($got) or reject();
        last if $got == 0;
        $bytes .= $chunk;
    }
    length($bytes) > 0 && length($bytes) <= $max or reject();
    return $bytes;
}

$> == 0 && $< == 0 && @ARGV == 2 && -p STDOUT or reject();
my @pipe = stat(\*STDOUT);
# sudo can relay and record stdout when I/O logging is enabled. Check that
# the descriptor still addresses the anonymous pipe supplied by the caller
# before opening the source. Neither argument is a filesystem path.
@pipe && $pipe[3] == 0 && "$pipe[0]" eq $ARGV[0] && "$pipe[1]" eq $ARGV[1] or reject();
my @parent_versions;
for my $parent (@parents) {
    my @meta = lstat($parent);
    @meta && S_ISDIR($meta[2]) && $meta[4] == 0 && !($meta[2] & 0022) or reject();
    check_acl($parent, 1);
    push(@parent_versions, version(@meta));
}

sysopen(my $file, $source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or reject();
my @before = stat($file);
@before && S_ISREG($before[2]) && $before[3] == 1 && $before[4] == 0 &&
    ($before[2] & 07777) == 0600 && $before[7] <= $max or reject();
check_acl($source, 0);
my $version = version(@before);
version(lstat($source)) eq $version or reject();
my $bytes = read_bytes($file);
length($bytes) == $before[7] && version(stat($file)) eq $version or reject();

sysopen(my $again, $source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or reject();
version(stat($again)) eq $version or reject();
sha256(read_bytes($again)) eq sha256($bytes) or reject();
version(stat($again)) eq $version && version(lstat($source)) eq $version or reject();
check_acl($source, 0);
for my $i (0 .. $#parents) {
    version(lstat($parents[$i])) eq $parent_versions[$i] or reject();
    check_acl($parents[$i], 1);
}

binmode(STDOUT) or reject();
print STDOUT 'CGKEY001', pack('N', length($bytes)), sha256($bytes), $bytes or reject();
close(STDOUT) or reject();
