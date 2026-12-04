# 在 guest SSH 中限时执行单条命令；保留子进程的实际状态及超时/信号原因。
use strict;
use warnings;
use POSIX qw(:sys_wait_h);
use Time::HiRes qw(time sleep);
my ($seconds, $evidence, @cmd) = @ARGV;
die "arguments" unless @cmd && $seconds =~ /^\d+$/ && $seconds > 0;
my $reason = '';
for my $signal (qw(HUP INT TERM)) {
    $SIG{$signal} = sub { $reason ||= "interrupted-$signal" };
}
my $pid = fork();
die "fork: $!" unless defined $pid;
if (!$pid) {
    $SIG{$_} = 'DEFAULT' for qw(HUP INT TERM);
    open STDIN, '<', '/dev/null' or die $!;
    exec { $cmd[0] } @cmd or die "exec: $!";
}
my $deadline = time() + $seconds;
my $reaped = 0;
while (!($reaped = waitpid($pid, WNOHANG))) {
    $reason ||= 'timeout' if time() >= $deadline;
    last if $reason;
    sleep 0.1;
}
if (!$reaped) {
    kill 'TERM', $pid;
    sleep 1;
    if (!waitpid($pid, WNOHANG)) { kill 'KILL', $pid; waitpid($pid, 0); }
}
my $raw = $?;
my $signal = $raw & 127;
my $exit = $signal ? 128 + $signal : $raw >> 8;
open my $out, '>', "$evidence/completion.txt" or die $!;
print $out (($reason || ($signal ? "signal-$signal" : 'exited')) . "\n");
close $out or die $!;
open my $status, '>', "$evidence/child-status.txt" or die $!;
print $status ($signal ? "signal=$signal\n" : "exit=$exit\n");
close $status or die $!;
exit $exit;
