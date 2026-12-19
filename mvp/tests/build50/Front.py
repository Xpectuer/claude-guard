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
calls = 'fstatat fstat openat open close read acl_get_fd_np acl_free acl_get_entry acl_get_tag_type fdopendir closedir readdir'.split()
pattern = r'\b(' + '|'.join(calls) + r')\s*\('
mock = re.sub(pattern, r'Fake.\1(', entry)
code = (here / 'Front.swift').read_text().replace('// ENTRY', mock + gate)
Fence.selftest()
for fragment in [native, code]:
    Fence.check(fragment)
for token in ('Process(', 'URLSession', 'FileManager', 'Shell.run(', 'system(', 'popen(', 'FileHandle',
              'Data(contentsOf:', 'Darwin.', 'NSWorkspace', 'getuid(', 'lstat(', 'execv('):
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
print('Fence passed. All descriptor calls redirected. GUI write and dispatch order verified.', flush=True)
with tempfile.TemporaryDirectory(prefix='front50-') as tmp:
    root = Path(tmp)
    env = dict(HOME=tmp, TMPDIR=tmp, PATH='', CLANG_MODULE_CACHE_PATH=tmp + '/cache')
    (root / 'Native.swift').write_text(native)
    (root / 'main.swift').write_text(code)
    compiler = dict(os.environ, HOME=tmp, TMPDIR=tmp, CLANG_MODULE_CACHE_PATH=tmp + '/cache')
    subprocess.run(['swiftc', '-typecheck', 'Native.swift'], cwd=tmp, env=compiler, check=True)
    for mode in ['-Onone', '-O']:
        subprocess.run(['swiftc', mode, 'main.swift', '-o', 'fixture'], cwd=tmp, env=compiler, check=True)
        subprocess.run([root / 'fixture'], cwd=tmp, env=env, check=True)
