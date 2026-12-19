"""Replay the actual entry predicates with synthetic descriptor, ACL and directory APIs."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent / 'build48'))
import Fence

src = (here.parents[1] / 'app/main.swift').read_text()
entry = src[src.index('    enum EntryFailure:'):src.index('    static func missingJob(')]
gate = src[src.index('    static func sessionEmpty()'):src.index('    final class Reservation {')]
gate = gate.replace('let ps = Shell.run("/bin/ps", ["-axww", "-o", "pid=,command="])',
                    'let sample = Fake.sample').replace('ps.output', 'sample.output').replace('core(ps,', 'core(sample,')
# Type check the unmodified POSIX bindings without linking or executing them.
native = 'import Foundation\nenum Env { static var resources: URL { fatalError() } }\nenum Handoff48 {\n' + entry + '}'
ticket = src[src.index('    static func validTicket('):src.index('    static func sessionEmpty()')]
ticket = ticket.replace('Shell.run("/bin/ls", ["-lde", marker])', 'Fake.ticketACL')
regular = src[src.index('    static func regular('):src.index('    static func acquire()')]
calls = 'lstat fstatat fstat openat open close read acl_get_fd_np acl_free acl_get_entry acl_get_tag_type fdopendir closedir readdir'.split()
pattern = r'\b(' + '|'.join(calls) + r')\s*\('
mock = re.sub(pattern, r'Fake.\1(', entry + regular + ticket)
code = (here / 'Front.swift').read_text().replace('// ENTRY', mock + gate)
# Real DAC control. Only relative names below a new private temporary cwd.
# Non-root owner permissions 000/100 model the other-user bits of 600/700/711.
dac = r'''
import Darwin
precondition(getuid() != 0 && getuid() == geteuid())
let parent = open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
precondition(parent >= 0)
for name in ["account", "gui-run", "session"] {
    let directory = name != "account"
    let mode: mode_t = name == "session" ? 0o100 : 0
    if directory {
        precondition(mkdirat(parent, name, mode) == 0)
    } else {
        let leaf = openat(parent, name, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, mode)
        precondition(leaf >= 0 && close(leaf) == 0)
    }
    var initial = stat(), after = stat()
    precondition(fstatat(parent, name, &initial, AT_SYMLINK_NOFOLLOW) == 0)
    precondition(initial.st_uid == getuid() && initial.st_mode & 0o7777 == mode)
    for access in [O_RDONLY, O_EVTONLY] {
        let flags = access | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (directory ? O_DIRECTORY : 0)
        let fd = openat(parent, name, flags)
        let error = errno
        precondition(fd == -1 && error == EACCES, "unexpected DAC result: \(name) \(access) \(fd) \(error)")
    }
    precondition(fstatat(parent, name, &after, AT_SYMLINK_NOFOLLOW) == 0)
    precondition(initial.st_dev == after.st_dev && initial.st_ino == after.st_ino)
    precondition(unlinkat(parent, name, directory ? AT_REMOVEDIR : 0) == 0)
}
precondition(close(parent) == 0)
print("Non-root DAC passed: 3 local objects, 6 EACCES, fstatat before/after")
'''
Fence.selftest()
for fragment in [native, code, dac]:
    Fence.check(fragment)
for token in ('Process(', 'URLSession', 'FileManager', 'Shell.run(', 'system(', 'popen(', 'FileHandle',
              'Data(contentsOf:', 'Darwin.', 'NSWorkspace', 'getuid(', 'execv(', 'O_EVTONLY'):
    if token in code:
        raise ValueError(token)
if re.search(r'(?<!Fake\.)(?<!func )' + pattern, code):
    raise ValueError('unmocked descriptor access')
for token in ['hint', 'message', 'p.announcementText']:
    assert 'EntryFailure.message(' + token + ', reason: model.lastDiagnosticFailure?.reason)' in src
pos = src.index('    private func connectObserved()')
for token in ('try snapshot.inspect(cli: false)', 'lock = Handoff48.acquire()', 'try Handoff48.requireFree(snapshot)',
              'Handoff48.Reservation(snapshot)', 'try Handoff48.requireFree(snapshot, reservation: token)',
              'Handoff48.removePrivate(', 'Handoff48.create(', 'try? token.publish(source)', 'Shell.runAsAdmin('):
    pos = src.index(token, pos) + len(token)
print('Fence passed. Synthetic descriptor calls redirected, DAC fixture isolated. GUI write and dispatch order verified.', flush=True)
with tempfile.TemporaryDirectory(prefix='front50-') as tmp:
    root = Path(tmp)
    env = dict(HOME=tmp, TMPDIR=tmp, PATH='', CLANG_MODULE_CACHE_PATH=tmp + '/cache')
    (root / 'DAC.swift').write_text(dac)
    (root / 'Native.swift').write_text(native)
    (root / 'main.swift').write_text(code)
    compiler = dict(os.environ, HOME=tmp, TMPDIR=tmp, CLANG_MODULE_CACHE_PATH=tmp + '/cache')
    subprocess.run(['swiftc', '-typecheck', 'Native.swift'], cwd=tmp, env=compiler, check=True)
    for mode in ['-Onone', '-O']:
        print(mode, flush=True)
        subprocess.run(['swiftc', mode, 'DAC.swift', '-o', 'dac'], cwd=tmp, env=compiler, check=True)
        subprocess.run([root / 'dac'], cwd=tmp, env=env, check=True)
        subprocess.run(['swiftc', mode, 'main.swift', '-o', 'fixture'], cwd=tmp, env=compiler, check=True)
        subprocess.run([root / 'fixture'], cwd=tmp, env=env, check=True)
