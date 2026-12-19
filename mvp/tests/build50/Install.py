"""Offline transaction tests. No installer invocation. Run python3 [-O] Install.py."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

SCRIPT = (Path(__file__).resolve().parents[2] / 'cli/install.sh').read_text()
PIN = '758b4986573e77059bddbedbb048fba95b2569fe007bd373e69d51f42d3d1081'
NAMES = 'start-helper stop-helper session.sh verify-runtime start-body stop-body mihomo admin.pub'.split()
BASE = 'Library/Application Support/ClaudeGuardMVP'
SUDO = 'private/etc/sudoers.d'
RUNTIME = 'home/Library/Application Support/ClaudeGuardMVP'

MOCK = r'''
my $case = $ENV{CASE};
my %gid;
my %owner;
my ($held, $acl_fault);
for ('home', 'home/Library', 'home/Library/Application Support',
     'home/Library/Application Support/ClaudeGuardMVP') {
    $owner{(lstat($_))[1]} = 501;
}
if (!absent($base)) {
    $gid{(lstat($base))[1]} = $ENV{GROUP};
    $owner{(lstat($base))[1]} = 501 if $case eq 'uid';
}
if ($case eq 'child80') {
    $gid{(lstat("$base/$ENV{CHILD}"))[1]} = 80;
}
if (!absent('home/Library/Application Support/ClaudeGuardMVP/cli.lock')) {
    $owner{(lstat('home/Library/Application Support/ClaudeGuardMVP/cli.lock'))[1]} = 501;
}
sub console { return ($case eq 'switch' && $own_lock ? 'bob' : 'alice', 'home') }
sub group {
    $gid{(stat($_[0]))[1]} = $_[1];
    print "group $_[1]\n" if $pins{$base} && $_[0] == $pins{$base};
}
sub capture {
    my ($cmd, @args) = @_;
    if ($cmd eq 'list') {
        if (defined $acl_fault && $args[1] eq $acl_fault) {
            undef $acl_fault unless $case =~ /:unknown$/;
            return (1, '');
        }
        my $acl = '';
        if ($args[1] eq $base || ($args[1] eq $helper && $case eq 'helperACL')) {
            $acl = "\n 0: group:everyone deny delete" if $case eq 'deny';
            $acl = "\n 0: group:everyone allow read" if $case =~ /^(allow|helperACL)$/;
            $acl = "\n 0: group:everyone allow writesecurity" if $case eq 'writeACL';
            $acl = "\n 0: group:everyone allow write" if $case eq 'lateACL' && $own_lock;
            return (1,'') if $case eq 'aclError';
        }
        return (0, "drwxr-xr-x  2 0 0 64 Dec 1 00:00 dir".$acl);
    }
    if ($cmd eq 'job') {
        my $name = substr($args[1], 7);
        return (0,'running') if $case eq $name || ($case eq 'lateJob' && $own_lock);
        return (113,'?') if $case eq 'ambiguous';
        return (113, qq{Could not find service "$name" in domain for system});
    }
    if ($cmd eq 'snapshot') {
        return (1,'') if $case eq 'psError';
        return (0,'claude-guard-service') if $case eq 'old';
        return (0,"$base/session/runtime.yaml") if $case eq 'process';
        return (0,'idle');
    }
    if ($cmd eq 'policyCheck') {
        return (1,'') if $case eq 'badRule' && $args[1] eq $rule;
        return (1,'') if $case eq 'badStage' && $args[1] eq $tmp;
        return (0,'');
    }
    if ($cmd eq 'access') {
        return (1,'') if $case eq 'accessError';
        return (0,'NOPASSWD: start-helper stop-helper');
    }
    die "unmocked";
}
'''


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


def fence(code):
    hit = re.search(
        r'(?<![a-z])/((usr/)?s?bin|dev|private|etc)/|(?<![a-z])[/]Library/Application Support/ClaudeGuardMVP'
        r'|\b(exec|system(?![}/])|fork|open|readpipe|qx|chown|getpwuid|getpwnam|require|do)\b|' + chr(96),
        code)
    if not code.strip() or hit:
        raise ValueError(str(hit))


def fragment(script):
    if hashlib.sha256(script.encode()).hexdigest() != PIN:
        raise ValueError('review all execution boundaries before updating pin')
    code = script.split("<<'PERL'\n")[1].split('\nPERL\n')[0]
    code = code[:code.index('# Command boundary')] + MOCK + code[code.index('sub checked'):]
    code = code[:code.index('sub console {', code.index('sub checked'))] + code[code.index('sub acl {'):]
    code = code[:code.index('sub group {', code.index('sub identity'))] + code[code.index('sub entries {'):]
    code = replace(code, "my @parents = ('/', '/Library', $support, '/private', '/private/etc');",
                   "my @parents = ('.', 'Library', $support, 'private', 'private/etc');")
    code = replace(code, "'/Library/Application Support'", "'Library/Application Support'")
    code = replace(code, "'/private/etc/sudoers.d'", "'private/etc/sudoers.d'")
    code = replace(code, 'return @s[0,1,2,3,4,5];',
                   'return (@s[0,1,2,3], $owner{$s[1]} // 0, $gid{$s[1]} // 0);')
    code = replace(code, 'opendir(my $dir, $path) or die;',
                   'die if $case eq "unreadable" && $path eq $helper;\n    opendir(my $dir, $path) or die;')
    code = replace(code, '    mkdir($path, 0700) or die;', r'''
    my $kind = $path eq $base ? "base" : $path eq $sudo ? "policy" :
               $path eq $inner ? "inner" : "helper";
    if ($case eq "$kind:lost") {
        mkdir($path, 0700) or die;
        print "foreign ", (lstat($path))[1], "\n";
    }
    die if $case eq "$kind:mkdir";
    mkdir($path, 0700) or die;
    $SIG{TERM}->() if $case eq "$kind:signal";
''')
    code = replace(code, '    $entry->{gid} = $s[5];', r'''
    $entry->{gid} = $s[5];
    $acl_fault = $path if $case eq "$kind:acl" || $case eq "$kind:unknown";
    if ($case eq "$kind:swap") {
        rename($path, 'saved') or die;
        mkdir($path, 0700) or die;
        print "foreign ", (lstat($path))[1], "\n";
        die;
    }
    if ($case eq "$kind:content") {
        regular("$path/.other", O_CREAT|O_EXCL|O_RDWR);
        print "foreign ", (lstat("$path/.other"))[1], "\n";
        die;
    }
    if ($case eq "$kind:busy") {
        $held = open_dir($path);
        flock($held, LOCK_EX|LOCK_NB) or die;
        print "foreign ", (lstat($path))[1], "\n";
        die;
    }
''')
    code = replace(code, '    group($fh, 0);\n    $entry->{gid} = 0;', r'''
    die if $case eq "$kind:ownerFail";
    group($fh, 0);
    $entry->{gid} = 0;
    die if $case eq "$kind:modeFail";
''')
    code = replace(code, '    $entry->{mode} = $mode;', r'''
    $entry->{mode} = $mode;
    $acl_fault = $path if $case eq "$kind:readback";
    $SIG{HUP}->() if $case eq "$kind:lateSignal";
''')
    code = replace(code, '    locks();', r'''
    die if $case eq 'beforeOuter';
    $SIG{INT}->() if $case eq 'signalBeforeOuter';
    if ($case eq 'contendedOuter') {
        $held = regular($outer, O_CREAT|O_EXCL|O_RDWR);
        flock($held, LOCK_EX|LOCK_NB) or die;
        print "permanent ", (stat($held))[1], "\n";
    }
    locks();
''')
    code = replace(code, '    if ($new) { group($fh, 0) }', r'''
    if ($new) { group($fh, 0) }
    if ($case eq 'afterOuter') {
        print "permanent ", (stat($fh))[1], "\n";
        die;
    }
''')
    code = replace(code, '    $own_lock = 1;', r'''
    $own_lock = 1;
    if ($case eq 'leader') {
        regular('ready', O_CREAT|O_EXCL|O_RDWR);
        for (1..500) { last unless absent('release'); select undef,undef,undef,0.01 }
        absent('release') and die;
    }
    if ($case eq 'swapOuter' || $case eq 'swapInner') {
        my $p = $case eq 'swapOuter' ? $outer : $inner;
        rename($p, 'saved') or die;
        if ($p eq $outer) { regular($p, O_CREAT|O_EXCL|O_RDWR) }
        else { mkdir($p, 0700) or die }
    }
    if ($case eq 'lateMode') { chmod(0775, $base) or die }
    if ($case eq 'swap') {
        rename($helper, "old") or die;
        mkdir($helper, 0700) or die;
        chmod(0755, $helper) or die;
    }
    if ($case eq 'lateHidden') { regular("$helper/.later", O_CREAT|O_EXCL|O_RDWR) }
    if ($case eq 'lateRule') { regular($rule, O_CREAT|O_EXCL|O_RDWR) }
    if ($case eq 'latePending') { regular("$input/gui-start.pending", O_CREAT|O_EXCL|O_RDWR) }
    if ($case eq 'replaceBase') {
        rename($base, "$base.old") or die;
        mkdir($base, 0700) or die;
        chmod(0755, $base) or die;
    }
''')
    code = replace(code, '    delete $created{$from};', r'''
    delete $created{$from};
    $SIG{TERM}->() if $case eq "interrupt:$name";
    if ($case eq 'lateExtra' && $name eq 'session.sh') {
        regular("$helper/.foreign", O_CREAT|O_EXCL|O_RDWR);
    }
    if ($case eq 'afterRule' && $name eq 'rule') {
        rename($helper, 'saved') or die;
        mkdir($helper, 0700) or die;
        chmod(0755, $helper) or die;
    }
    exit 99 if $case eq "crash:$name";
    if ($case eq "foreign:$name") {
        rename($to, "$to.saved") or die;
        regular($to, O_CREAT|O_EXCL|O_RDWR);
        die;
    }
''')
    code = replace(code, '        $fixed = 1;', '''
        $fixed = 1;
        $SIG{INT}->() if $case eq 'postGroup';
''')
    code = replace(code, 'eval { install() };', 'eval { install() }; warn $@ if $@;')
    code = replace(code, 'exit $result;', 'warn $@ if $@; exit $result;')
    code = replace(code, """'for path do [[ -e "$path" && ! -w "$path" ]] || exit 1; done'""",
                   "'mock access check'")
    for cmd, mock in {'/bin/ls': 'list', '/bin/launchctl': 'job', '/bin/ps': 'snapshot',
                      '/usr/sbin/visudo': 'policyCheck', '/usr/bin/sudo': 'access',
                      '/bin/bash': 'shell', '/etc/sudoers': 'policy'}.items():
        code = code.replace("'" + cmd + "'", "'" + mock + "'")
    code = '\n'.join(line for line in code.splitlines() if not line.lstrip().startswith('#'))
    fence(code)
    return code


CODE = fragment(SCRIPT)


def snapshot(root):
    def info(p):
        st = p.lstat()
        return st.st_ino, st.st_mode, st.st_nlink, (
            os.readlink(p) if p.is_symlink() else None if p.is_dir() else p.read_bytes())
    return {str(p.relative_to(root)): info(p) for p in root.rglob('*')}


class Install(unittest.TestCase):
    def fixture(self, base=True, helper=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / BASE
        self.helper = self.base / 'helper'
        self.sudo = self.root / SUDO
        self.rule = self.sudo / 'claudeguard-mvp'
        self.runtime = self.root / RUNTIME
        self.lock = self.base / 'root.lock'
        for path in (self.base.parent, self.sudo, self.runtime, self.root / 'src/cli'):
            path.mkdir(parents=True)
        if base:
            self.base.mkdir()
            self.base.chmod(0o755)
            if helper:
                self.helper.mkdir()
                self.helper.chmod(0o755)
        for name in NAMES:
            path = self.root / ('src' if name in NAMES[-2:] else 'src/cli') / name
            path.write_bytes(name.encode() + b'\0\n')

    def run_case(self, case='', group=80, child='helper'):
        fence(CODE)
        return subprocess.run(['/usr/bin/perl', '-f', '-', 'src/cli', '501'], cwd=self.root,
                              input=CODE, text=True, capture_output=True, timeout=10,
                              env=dict(PATH='/nonexistent', LC_ALL='C', CASE=case,
                                       GROUP=str(group), CHILD=child))

    def reject(self, *args):
        before = snapshot(self.root)
        r = self.run_case(*args)
        self.assertIn(r.returncode, range(40, 55), r)
        self.assertEqual(r.stdout, '', r)
        self.assertEqual(snapshot(self.root), before, r)

    def test_fence_and_entry(self):
        for extra in ('system "x"', 'exec @ARGV', '/bin/ps', '/etc/sudoers', 'fork', 'chown'):
            with self.assertRaises(ValueError):
                fence(CODE + '\n' + extra)
        with self.assertRaises(ValueError):
            fragment(SCRIPT + '\n')
        self.assertIn('$# == 3 && $1 == install-helper', SCRIPT)
        self.assertIn('$3 == --fresh-only', SCRIPT)
        self.assertNotIn('uninstall-helper', SCRIPT)

    def test_original_entry_and_uninstall(self):
        guard = SCRIPT[SCRIPT.index('[[ $EUID'):SCRIPT.index('exec /usr/bin/env')]
        guard = replace(guard, '$EUID', '0')
        guard = replace(guard, '$0 == /* && ! -L $0', '$0 == fixture')
        fence(guard)
        for fresh in (True, False):
            self.fixture()
            if not fresh:
                self.assertEqual(self.run_case().returncode, 0)
            for action, extra, expected in (
                    ('uninstall-helper', [], 40), ('uninstall-helper', ['--fresh-only'], 40),
                    ('install-helper', [], 40), ('install-helper', ['--fresh-only'], 0)):
                before = snapshot(self.root)
                r = subprocess.run(['/bin/bash', '-p', '-c', guard, 'fixture', action, '501', *extra],
                                   cwd=self.root, env=dict(PATH='/nonexistent'), capture_output=True)
                self.assertEqual(r.returncode, expected, r)
                self.assertEqual(before, snapshot(self.root))

    def test_success(self):
        for base, empty, gid in ((False, False, 0), (True, False, 80), (True, True, 80), (True, True, 0)):
            self.fixture(base, empty)
            original = self.helper.stat().st_ino if empty else None
            if not base:
                self.sudo.rmdir()
            r = self.run_case('deny', gid)
            self.assertEqual(r.returncode, 0, r)
            self.assertEqual(r.stdout, 'group 0\n' if gid else '')
            if empty:
                self.assertEqual(original, self.helper.stat().st_ino)
            self.assertEqual(set(p.name for p in self.base.iterdir()), {'root.lock', 'helper'})
            self.assertEqual(set(p.name for p in self.helper.iterdir()), set(NAMES + ['account']))
            for name in NAMES:
                p = self.helper / name
                self.assertEqual(p.read_bytes(), name.encode() + b'\0\n')
                self.assertEqual(p.stat().st_mode & 0o7777, 0o755)
                self.assertEqual(p.stat().st_nlink, 1)
            self.assertEqual((self.helper / 'account').read_bytes(), b'alice\n')
            for path, mode in ((self.base, 0o755), (self.helper, 0o755), (self.lock, 0o600),
                               (self.rule, 0o440), (self.helper / 'account', 0o600)):
                self.assertEqual(path.stat().st_mode & 0o7777, mode)
            prefix = BASE.replace(' ', '\\ ') + '/helper/'
            self.assertEqual(self.rule.read_text(),
                             f'alice ALL=(root) NOPASSWD: NOSETENV: {prefix}start-helper "", {prefix}stop-helper ""\n')
            self.reject('', 0)
            self.rule.unlink()
            self.reject('', 0)
            (self.helper / 'verify-runtime').write_bytes(b'wrong version')
            self.reject('', 0)

    def test_nonempty(self):
        for names in [['.hidden'], ['mihomo'], ['account'], NAMES[:6], NAMES + ['account'],
                      NAMES + ['account', 'unknown'], ['start-helper', 'stop-helper', 'admin.pub']]:
            self.fixture()
            for name in names:
                (self.helper / name).write_text('old')
            self.reject()

    def test_preflight(self):
        for case in ('uid', 'allow', 'writeACL', 'helperACL', 'aclError', 'unreadable',
                     'child80', 'com.claudeguard.mvp.core', 'com.claudeguard.service',
                     'psError', 'old', 'process', 'ambiguous'):
            self.fixture()
            self.reject(case)
        self.fixture()
        self.reject('', 81)
        for leaf, mode in (('', 0o775), ('', 0o4755), ('helper', 0o775), ('..', 0o777)):
            self.fixture()
            (self.base / leaf).chmod(mode)
            self.reject()
        for path in ('gui-meta', 'gui-run', 'session'):
            self.fixture()
            (self.base / path).mkdir()
            (self.base / path).chmod({'gui-meta': 0o755, 'gui-run': 0o700, 'session': 0o711}[path])
            self.reject('child80', 80, path)
        for leaf in ('lock', '.stage.old', 'gui-run/engine', 'gui-meta/config.present',
                     'gui-meta/job.plist', 'session/runtime.tmp', 'session/stop.ticket'):
            self.fixture()
            (self.base / leaf).mkdir(parents=True)
            self.reject()
        for name in ('gui-start.pending', 'tun.name', 'mihomo.pid', 'routes-owned', 'dns-session'):
            self.fixture()
            (self.runtime / name).touch()
            self.reject()
        for target in ('rule', 'helper', 'base', 'lock', 'sudo'):
            self.fixture()
            p = getattr(self, target)
            if p.exists():
                p.rename(str(p) + '.keep')
            p.symlink_to('missing')
            self.reject()
        self.fixture()
        self.rule.write_text('existing')
        self.reject()
        self.fixture()
        (self.sudo / '.claudeguard-mvp.123').touch()
        self.reject()

    def test_busy(self):
        self.fixture()
        with self.lock.open('wb') as fd:
            self.lock.chmod(0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.reject()
        self.fixture()
        lock = self.runtime / 'cli.lock'
        with lock.open('wb') as fd:
            lock.chmod(0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.reject()
        self.assertEqual(self.run_case().returncode, 0)
        self.fixture()
        self.lock.touch(mode=0o600)
        os.link(self.lock, self.root / 'alias')
        self.reject()
        self.fixture()
        self.lock.write_bytes(b'unknown')
        self.lock.chmod(0o600)
        self.reject()

    def test_concurrent(self):
        self.fixture()
        fence(CODE)
        with subprocess.Popen(['/usr/bin/perl', '-f', '-', 'src/cli', '501'],
                              cwd=self.root, stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True,
                              env=dict(PATH='/nonexistent', LC_ALL='C', CASE='leader', GROUP='80')) as leader:
            leader.stdin.write(CODE)
            leader.stdin.close()
            try:
                for _ in range(300):
                    if (self.root / 'ready').exists() or leader.poll() is not None:
                        break
                    time.sleep(0.01)
                self.assertTrue((self.root / 'ready').exists())
                self.reject()
                with self.lock.open('rb') as fd:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                (self.root / 'release').touch()
            self.assertEqual(leader.wait(timeout=10), 0, leader.stderr.read())
            self.assertEqual(leader.stdout.read(), 'group 0\n')
        self.assertTrue(self.rule.is_file())
        self.assertFalse((self.base / 'lock').exists())

    def test_under_lock(self):
        for case in ('latePending', 'lateHidden', 'lateJob', 'lateRule', 'switch', 'swap', 'replaceBase'):
            self.fixture()
            old = self.helper.stat().st_ino
            r = self.run_case(case)
            self.assertIn(r.returncode, (44, 54), r)
            self.assertEqual(r.stdout, '')
            self.assertEqual(self.rule.exists(), case == 'lateRule')
            if case == 'replaceBase':
                self.assertEqual(list(self.base.iterdir()), [])
            elif case == 'swap':
                self.assertEqual((self.root / 'old').stat().st_ino, old)
            else:
                self.assertEqual(self.helper.stat().st_ino, old)
                self.assertEqual([p.name for p in self.helper.iterdir()], ['.later'] if case == 'lateHidden' else [])

    def test_rollback(self):
        for case in ['badRule', 'badStage', 'accessError'] + [
                'interrupt:' + name for name in NAMES + ['account', 'rule']]:
            self.fixture()
            self.lock.touch(mode=0o600)
            self.reject(case)
            r = self.run_case()
            self.assertEqual(r.returncode, 0, r)
        self.fixture(helper=False)
        r = self.run_case('badRule')
        self.assertEqual(r.returncode, 50, r)
        self.assertFalse(self.helper.exists())
        self.assertFalse(self.rule.exists())

    def directory_case(self, kind):
        self.fixture(base=kind != 'base', helper=kind != 'helper')
        if kind != 'base':
            self.lock.touch(mode=0o600)
        if kind == 'policy':
            self.sudo.rmdir()
        return {'base': self.base, 'inner': self.base / 'lock',
                'policy': self.sudo, 'helper': self.helper}[kind]

    def test_mkdir_rollback(self):
        for kind, stage in [('base', 43), ('inner', 43), ('policy', 44), ('helper', 48)]:
            for fault in ('mkdir', 'signal', 'acl', 'ownerFail', 'modeFail', 'readback', 'lateSignal'):
                with self.subTest(kind=kind, fault=fault):
                    target = self.directory_case(kind)
                    before = snapshot(self.root)
                    r = self.run_case(kind + ':' + fault)
                    self.assertEqual(r.returncode, stage, r)
                    self.assertFalse(target.exists())
                    self.assertEqual(r.stdout, '')
                    self.assertEqual(before, snapshot(self.root))

    def test_before_outer(self):
        for cold in (False, True):
            for case in ('beforeOuter', 'signalBeforeOuter'):
                self.fixture(base=not cold)
                before = snapshot(self.root)
                r = self.run_case(case)
                self.assertEqual(r.returncode, 43, r)
                self.assertEqual(before, snapshot(self.root))
        for case in ('afterOuter', 'contendedOuter', 'inner:modeFail'):
            self.fixture(base=False)
            r = self.run_case(case)
            self.assertEqual(r.returncode, 43, r)
            inode = self.lock.stat().st_ino
            if case != 'inner:modeFail':
                self.assertEqual(r.stdout, f'permanent {inode}\n')
            before = snapshot(self.root)
            self.assertEqual(list(self.base.iterdir()), [self.lock])
            self.assertEqual(self.run_case('inner:mkdir', 0).returncode, 43)
            self.assertEqual(snapshot(self.root), before)
            self.assertEqual(self.run_case(group=0).returncode, 0)
            self.assertEqual(self.lock.stat().st_ino, inode)

    def test_mkdir_conflict(self):
        for kind in ('base', 'inner', 'policy'):
            for fault in ('lost', 'swap', 'content', 'busy', 'unknown'):
                with self.subTest(kind=kind, fault=fault):
                    target = self.directory_case(kind)
                    before = snapshot(self.root)
                    r = self.run_case(kind + ':' + fault)
                    if fault == 'lost':
                        self.assertEqual(r.returncode, 44 if kind == 'policy' else 43, r)
                    else:
                        self.assertEqual(r.returncode, 54, r)
                    self.assertTrue(target.is_dir())
                    self.assertEqual(target.stat().st_mode & 0o7777, 0o700)
                    self.assertEqual(list(target.iterdir()), [target / '.other'] if fault == 'content' else [])
                    if fault != 'unknown':
                        foreign = target / '.other' if fault == 'content' else target
                        self.assertEqual(r.stdout, f'foreign {foreign.stat().st_ino}\n')
                    after = snapshot(self.root)
                    for path, value in before.items():
                        # The injected foreign directory adds one child to its parent.
                        if self.root / path == target.parent:
                            inode, mode, links, data = value
                            value = (inode, mode, links + 1, data)
                        self.assertEqual(after[path], value, path)
                    allowed = {str(target.relative_to(self.root))}
                    if fault == 'swap':
                        allowed.add('saved')
                    if fault == 'content':
                        allowed.add(str((target / '.other').relative_to(self.root)))
                    self.assertEqual(after.keys() - before.keys(), allowed)

    def test_mid_publish(self):
        for case in ('swapOuter', 'swapInner', 'lateMode', 'lateACL', 'lateExtra', 'afterRule'):
            self.fixture()
            r = self.run_case(case)
            self.assertIn(r.returncode, (44, 48, 54), r)
            self.assertFalse(self.rule.exists())
            self.assertEqual(r.stdout, '')
            self.assertEqual([p.name for p in self.helper.iterdir()], ['.foreign'] if case == 'lateExtra' else [])
            if case == 'swapInner':
                self.assertTrue((self.base / 'lock').is_dir())
            if case == 'swapOuter':
                self.assertTrue(self.lock.is_file())
        self.fixture()
        self.lock.touch(mode=0o600)
        before = snapshot(self.root)
        r = self.run_case('postGroup')
        self.assertEqual(r.returncode, 53, r)
        self.assertEqual(r.stdout, 'group 0\ngroup 80\n')
        self.assertEqual(before, snapshot(self.root))

    def test_incomplete_source_and_multiple_blocks(self):
        self.fixture()
        src = self.root / 'src/mihomo'
        src.unlink()
        self.reject()
        src.write_bytes(bytes(range(256)) * 2049)
        r = self.run_case()
        self.assertEqual(r.returncode, 0, r)
        self.assertEqual(src.read_bytes(), (self.helper / 'mihomo').read_bytes())

    def test_preserve_unknown(self):
        for case in ('foreign:rule', 'foreign:session.sh', 'crash:session.sh', 'crash:rule'):
            self.fixture()
            r = self.run_case(case)
            self.assertEqual(r.returncode, 99 if case.startswith('crash') else 54, r)
            self.assertTrue((self.base / 'lock').exists())
            self.reject()


if __name__ == '__main__':
    unittest.main(verbosity=2)
