"""Offline only. Execute fenced transaction fragments, never product scripts."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

MVP = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(MVP / 'tests/build48'))
from Fence import check, selftest

GUI = (MVP / 'app/Resources/stop-mihomo.sh').read_text()
CLI = (MVP / 'cli/session.sh').read_text()
START = (MVP / 'app/Resources/start-mihomo.sh').read_text()
BUILD = (MVP / 'build.sh').read_text()
FILES = 'start-body stop-body start-helper stop-helper session.sh verify-runtime mihomo admin.pub'.split()


def extract(src, left, right):
    return src.split(left, 1)[1].split(right, 1)[0]


def require(ok):
    if not ok:
        raise ValueError('unsafe extraction')


def gate(src):
    return extract(src, 'gate50() {', '# End gate50')


def fenced():
    selftest()
    require(gate(GUI) == gate(CLI))
    code = extract(gate(GUI), " -e '", "' \"$@\"")
    # Use real temp inodes, flags, modes and flock. Inject numeric owner/group
    # into both lstat and fstat. No host identity, ACL or ownership commands.
    code = code.replace('("/","/Library","/Library/Application Support")', '($ENV{PARENT})')
    code = code.replace('chown(0,0,$d)==1', '1').replace('chown(0,0,$f)==1', '1')
    code = code.replace('stat($_[0]);\n      die unless @s;', 'fake(stat($_[0]));\n      die unless @s;')
    code = code.replace('=lstat($p);', '=fake(lstat($p));')
    code = code.replace('    sub identity', r'''
    sub fake {
      return () unless @_;
      $_[4]=0; $_[5]=0;
      if ($_[1] == $ENV{TARGET}) {
        $_[4]=$ENV{OWNER}; $_[5]=$ENV{GROUP};
      }
      return @_;
    }
    sub identity''')
    code = code.replace('open(my $ls,"-|","/bin/ls","-lden",$p) or die;', r'''
      my $text="drwxr-xr-x synthetic\n";
      $text.=$ENV{ACL} if $s[1]==$ENV{TARGET};
      open(my $ls,"<",\$text) or die;''')
    code = code.replace('my $name=readdir($d);',
                        'die if $ENV{UNREADABLE}; my $name=readdir($d);')
    code = code.replace('newdir($inner,0700);', r'''
      newdir($inner,0700);
      if ($ENV{REPLACE}) {
        rename($helper,"$base/old") or die;
        mkdir($helper,0755) or die;
      }
      if ($ENV{LATE}) {
        open(my $h,">","$helper/.hidden") or die; close $h;
      }''')
    # Substitute synthetic fixtures only for release-pinned bytes.
    for name in FILES[:4] + ['mihomo']:
        digest = re.search('"' + name + '"=>"([a-f0-9]{64})"', code)[1]
        require(digest in BUILD)
        code = code.replace(digest, hashlib.sha256(name.encode()).hexdigest())
    require('/Library' not in code and '/bin/' not in code and 'chown' not in code
            and 'system(' not in code and '`' not in code and '"-|"' not in code)
    code = code.replace("if (!$ok) {", "if (!$ok) { warn $@;")
    check(code)
    # fd 9 is opened read-only by the shell, just as at both call sites.
    script = """if [ "$1" != prepare ]; then exec 9<"$2/root.lock" || exit 99; fi
exec /usr/bin/perl -MFcntl=:DEFAULT,:mode,:flock -MDigest::SHA=sha256_hex -e '
""" + code + """' "$@"
"""
    check(script)
    require(script.count("'") == 2)
    return script


SCRIPT = fenced()


class Runtime(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / 'base'
        self.base.mkdir()
        self.base.chmod(0o755)
        self.helper = self.base / 'helper'
        self.bundle = self.root / 'bundle'
        (self.bundle / 'cli').mkdir(parents=True)
        self.target = self.base
        self.env = dict(PATH='', PARENT=str(self.root), OWNER='0', GROUP='0', ACL='')
        self.gui = True

    def run_gate(self, phase='prepare', token='', ok=True, **kw):
        env = dict(self.env, TARGET=str(self.target.lstat().st_ino if self.target.exists() else 0))
        env.update(kw)
        p = subprocess.run(['/bin/sh', '-c', SCRIPT, 'test', phase, str(self.base),
                            str(self.bundle) if self.gui else '', 'tester', token],
                           cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode == 0, ok, (phase, p.returncode, p.stderr))
        return p.stdout

    def full(self):
        self.helper.mkdir(exist_ok=True)
        self.helper.chmod(0o755)
        for name in FILES:
            ref = self.bundle if name in ('mihomo', 'admin.pub') else self.bundle / 'cli'
            (ref / name).write_text(name)
            (self.helper / name).write_text(name)
            (self.helper / name).chmod(0o755)
        (self.helper / 'account').write_text('tester\n')
        (self.helper / 'account').chmod(0o600)

    def cycle(self):
        state = self.run_gate()
        token = self.run_gate('acquire', state)
        self.assertTrue((self.base / 'lock').is_dir())
        self.run_gate('resume', token)
        self.run_gate('release', token)
        self.assertFalse((self.base / 'lock').exists())

    def test_modes(self):
        self.base.rmdir()
        self.cycle()
        for group in ['0', '80']:
            self.env.update(GROUP=group, ACL=' 0: group:everyone deny delete\n')
            self.cycle()
        for mode in (0o775, 0o1755, 0o700):
            self.base.chmod(mode)
            self.run_gate(ok=False)
        self.base.chmod(0o755)
        self.run_gate(ok=False, GROUP='81')
        self.run_gate(ok=False, OWNER='501')
        self.run_gate(ok=False, ACL=' 1: user:tester deny read\n')
        self.run_gate(ok=False, ACL=' 0: user:tester deny read')
        for acl in ('allow write', 'allow read', 'allow writesecurity', 'ambiguous'):
            self.run_gate(ok=False, ACL=' 0: user:tester ' + acl + '\n')
        self.target = self.root
        self.root.chmod(0o777)
        self.run_gate(ok=False)

    def test_helper(self):
        self.gui = False
        self.run_gate(ok=False)
        self.helper.mkdir()
        self.helper.chmod(0o755)
        self.run_gate(ok=False)
        self.gui = True
        self.target = self.helper
        self.cycle()
        self.run_gate(ok=False, GROUP='80')
        self.run_gate(ok=False, UNREADABLE='1')
        self.run_gate(ok=False, ACL=' 0: user:tester allow read\n')
        (self.helper / '.hidden').touch()
        self.run_gate(ok=False)
        (self.helper / '.hidden').unlink()
        self.helper.rmdir()
        self.helper.symlink_to(self.bundle)
        self.run_gate(ok=False)

    def test_payloads(self):
        self.full()
        for self.gui in [True, False]:
            self.cycle()
            for name in FILES + ['account']:
                path = self.helper / name
                path.rename(self.root / name)
                self.run_gate(ok=False)
                (self.root / name).rename(path)
            (self.helper / '.unexpected').touch()
            self.run_gate(ok=False)
            (self.helper / '.unexpected').unlink()
            for name in ['start-body', 'account'] + (FILES if self.gui else []):
                path = self.helper / name
                original = path.read_bytes()
                path.write_bytes(original + b'\n')
                self.run_gate(ok=False)
                path.write_bytes(original)
            state = self.run_gate()
            (self.helper / 'verify-runtime').write_text('changed')
            self.run_gate('acquire', state, False)
            (self.helper / 'verify-runtime').write_text('verify-runtime')

    def test_subdirs(self):
        for name, mode in [('session', 0o711), ('gui-meta', 0o755), ('gui-run', 0o700),
                           ('gui-run/engine', 0o700)]:
            self.target = self.base / name
            self.target.mkdir()
            self.target.chmod(mode)
            self.run_gate(ok=False, GROUP='80')
            self.target.chmod(0o775)
            self.run_gate(ok=False)
            self.target.chmod(mode)
        self.cycle()

    def test_swap(self):
        self.helper.mkdir()
        self.helper.chmod(0o755)
        state = self.run_gate()
        self.run_gate('acquire', state, False, REPLACE='1')
        self.assertTrue((self.base / 'old').is_dir())
        self.assertFalse((self.base / 'lock').exists())
        self.run_gate('acquire', state, False)
        state = self.run_gate()
        self.run_gate('acquire', state, False, LATE='1')
        self.assertTrue((self.helper / '.hidden').exists())
        self.base.rename(self.root / 'saved')
        self.base.mkdir()
        self.base.chmod(0o755)
        os.link(self.root / 'saved/root.lock', self.base / 'root.lock')
        (self.root / 'saved/root.lock').unlink()
        self.run_gate('acquire', state, False)

    def test_busy(self):
        state = self.run_gate()
        with (self.base / 'root.lock').open('rb') as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.run_gate('acquire', state, False)
        lock = self.base / 'lock'
        lock.mkdir()
        inode = lock.stat().st_ino
        self.run_gate(ok=False)
        self.run_gate('acquire', state, False)
        self.assertEqual(lock.stat().st_ino, inode)
        lock.rmdir()
        token = self.run_gate('acquire', state)
        lock.rename(self.root / 'owned')
        lock.mkdir(mode=0o700)
        self.run_gate('release', token, False)
        self.assertTrue(lock.exists())


    def test_base_replacement_only(self):
        state = self.run_gate()
        self.base.rename(self.root / 'old')
        self.base.mkdir()
        self.base.chmod(0o755)
        (self.root / 'old/root.lock').rename(self.base / 'root.lock')
        self.run_gate('acquire', state, False)
        self.assertFalse((self.base / 'lock').exists())
        self.base.rename(self.root / 'new')
        self.base.symlink_to(self.root / 'new')
        self.run_gate(ok=False)

    def test_links_in_full_install(self):
        self.full()
        account = self.helper / 'account'
        account.chmod(0o644)
        self.run_gate(ok=False)
        account.chmod(0o600)
        self.target = account
        self.run_gate(ok=False, GROUP='80')
        self.run_gate(ok=False, ACL=' 0: user:tester allow read\n')
        os.link(account, self.root / 'copy')
        self.run_gate(ok=False)
        account.unlink()
        account.symlink_to(self.root / 'copy')
        self.run_gate(ok=False)

    def test_shell_inheritance(self):
        # Only the parent keeps fd 9 after command substitution. An independent
        # open of the temporary file must still contend until the parent closes.
        state = self.run_gate()
        proc = subprocess.Popen(['/bin/sh', '-c', HOLDER, 'test', 'acquire',
                                 str(self.base), str(self.bundle), 'tester', state],
                                env=dict(self.env, TARGET='0'), cwd=self.root,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            token = proc.stdout.readline().strip()
            self.assertTrue(token)
            with (self.base / 'root.lock').open('rb') as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            proc.communicate('\n', timeout=5)
        self.assertEqual(proc.returncode, 0)
        self.run_gate('release', token)


HOLDER = '''exec 9<"$2/root.lock"
token=$(''' + SCRIPT.split('\n', 1)[1] + ''') || exit 98
printf '%s\\n' "$token"
read answer
'''
check(HOLDER)

FINAL = extract(GUI, 'finalize48() {', '\n}')
CLEAN = r'''
PIDF=pid TUN_NAME_FILE=tun ROUTES_OWNED=routes DNS_SESSION=dns
RUN48=run CFG=config plist48=plist MARK48=marker ENGINE=engine
LABEL48=job info48='' removed=''
matches48() { [ "$1" = current ]; }
query48() { [ "$BUSY" = 0 ]; }
quiet48() { return 0; }
file48() { return 0; }
dir48() { [ "$1:$2" = engine:700 ] && [ "$SAFE" = 1 ]; }
absent48() {
  case "$1" in
    engine) [ "$removed" != "" ];;
    marker) [ "$removed" = marker ];;
    pid) [ "$RESIDUE" = 0 ];;
    *) return 0;;
  esac
}
mock_remove() { printf '%s\n' "$*"; removed="$*"; }
finalize48() {
''' + FINAL.replace('rm ', 'mock_remove ') + '''
}
finalize48 "$1"
'''
check(CLEAN)
require('rm ' not in CLEAN)

SERVICES = r'''
mock_job() {
  if [[ "$2" == "system/com.claudeguard.service" && $JOB != 113 ]]; then return "$JOB"; fi
  printf 'Could not find service "%s" in domain for system\n' "${2#system/}"
  return 113
}
mock_scan() { return "$SCAN"; }
base=synthetic input=caller
absent() { for p do [[ $p != "$STALE" ]] || return 1; done; }
gui_clear() {
''' + extract(CLI, 'gui_clear() {', '# The legacy GUI').replace(
    '/bin/launchctl', 'mock_job').replace('/usr/bin/pgrep', 'mock_scan')
check(SERVICES)
require('/bin/' not in SERVICES)


class Regression(unittest.TestCase):
    def test_cleanup(self):
        self.assertEqual(hashlib.sha256(FINAL.encode()).hexdigest(),
                         '2008838a67208b0145c95cb199376949c156f8a74299afffb8b59a2afc89f106')
        for ticket, env in [('current', {}), ('other', {}), ('current', {'SAFE': '0'}),
                            ('current', {'BUSY': '1'}), ('current', {'RESIDUE': '1'}),
                            ('current', {'ROUTE_PROBLEM': '1'})]:
            args = dict(PATH='', SAFE='1', BUSY='0', RESIDUE='0')
            args.update(env)
            result = subprocess.run(['/bin/sh', '-c', CLEAN, 'test', ticket],
                                    env=args, capture_output=True, text=True)
            if ticket == 'current' and not env:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ['-rf engine', '-f config plist run/identity', 'marker'])
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')

    def test_services(self):
        for override in [{}, {'JOB': '0'}, {'JOB': '1'}, {'SCAN': '2'}, {'SCAN': '0'},
                         {'STALE': 'synthetic/gui-run/identity'}, {'STALE': 'caller/gui-start.pending'},
                         {'STALE': 'synthetic/gui-run/routes-owned'}]:
            env = dict(PATH='', JOB='113', SCAN='1', STALE='')
            env.update(override)
            result = subprocess.run(['/bin/bash', '-eu', '-c', SERVICES, 'test', 'start'],
                                    env=env, capture_output=True)
            self.assertEqual(result.returncode, 18 if override else 0, result.stderr)

    def test_derived(self):
        # Reproduce build.sh line filtering as data, with no shell execution.
        helper = (MVP / 'cli/helper.sh').read_text()
        for action, src in [('start', START), ('stop', GUI)]:
            stripped = re.sub(r'^# GUI_ONLY_BEGIN\n.*?^# GUI_ONLY_END\n', '', src, flags=re.M | re.S)
            self.assertNotIn('GUI_ONLY_', stripped)
            self.assertIn(hashlib.sha256(stripped.encode()).hexdigest(), BUILD)
            body = stripped.split('\nRUNTIME_DIR=', 1)[1].split('\n', 1)[1]
            body = re.sub(r'^(?:RES=|\s*chown |.*tail -n 20).*\n', '', body, flags=re.M)
            body = re.sub(r'^for p in [^\n]*ps -axo.*?^done[^\n]*\n', '', body, flags=re.M | re.S)
            body = body.replace('if [ "$CFG_OWNER" != "$CONSOLE_USER" ]', 'if [ "$CFG_OWNER" != root ]')
            for kind, data in [('body', body), ('helper', helper.replace('ACTION', action))]:
                digest = hashlib.sha256(data.encode()).hexdigest()
                self.assertIn('check_b46 "$CLI/' + action + '-' + kind + '" ' + digest, BUILD)
                self.assertIn(digest, gate(CLI))
                print(action + '-' + kind, digest)


if __name__ == '__main__':
    unittest.main()
