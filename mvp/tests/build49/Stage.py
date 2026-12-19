"""Compile only fenced value code and synthetic branches. No product target or shell backend."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'build48'))
import Fence

app = here.parents[1] / 'app'
src = (app / 'main.swift').read_text()
core = (app / 'Menu036Core.swift').read_text()

def section(start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]

def method(start):
    return section('    static func ' + start, '\n    }') + '\n    }'

gate = method('check(cli:')
# Only the synthetic process result can reach the extracted predicate.
gate = gate.replace('let ps = Shell.run("/bin/ps", ["-axww", "-o", "pid=,command="])',
                    'let sample = Fake.sample()').replace('ps.output', 'sample.output').replace('core(ps,', 'core(sample,')
body = section('    private func connectObserved()', '\n    }') + '\n    }'
body = body.replace('private func connectObserved', 'func connectObserved')
body = body.replace("Shell.", "FakeShell.").replace("FakeShell.run(", "FakeShell.validate(")
body = body.replace('FileManager.default.createDirectory', 'Fake.createDirectory').replace('close(', 'Fake.close(')
body = body.replace('Date()', 'Fake.clock()').replace('try? await Task.sleep(nanoseconds: 2_000_000_000)', 'Fake.tick += 61')
# Exclude instrumentation and post-success identity collection, preserving all decisions.
body = body[:body.index('                    let snapshot = Self.collectEnvironment()')] + body[body.index('                    return\n                }\n                leakReason'):]
body = '\n'.join(line for line in body.splitlines() if not any(word in line for word in
    ('observation', 'Diagnostics40Trace', 'outcome =', 'coverage =', 'connection44.emit')))
body = body.replace('        // Save evidence before rollback.', '        _ = failedCheck')
installed = method('installed(required:').replace('FileManager.default.contentsEqual', 'Fake.contentsEqual')
code = (here / 'Stage.swift').read_text().replace('// GATE', installed + '\n' + gate).replace('// CONNECT', body)
code = code.replace('// EVENTS', method('stopEvents(')).replace('// CANCEL', method('isAuthorizationCancelled('))
code = code.replace('// VERIFIER', section('enum ConnectVerifier {', '\nenum Prober'))
code = code.replace('// RESULT', section('struct CommandResult {', '\nenum Shell'))
assert 'Text(message)' in src and 'if let message = model.presentation.recentFailure' in src
assert '.onChange(of: p.announcementText)' in src and 'liveProxy: liveProxy, failure: attemptFailure' in src
assert 'monitor ? .protection : .exitMismatch' in src
assert 'if rollbackReason != nil && lastResidual44 == [.noResidual]' in src
Fence.selftest()
fixtures = [core, code, (here.parent / 'Menu036CoreUT.swift').read_text()]
for fragment in fixtures:
    Fence.check(fragment)
    for token in ('Process(', 'URLSession', 'FileManager', 'Shell.run(', 'system(', 'popen(', 'FileHandle', 'Data(contentsOf:', 'Darwin.', 'NSWorkspace'):
        if token in fragment:
            raise ValueError('unmocked dependency ' + token)
print('Fence passed for all three fragments', flush=True)
with tempfile.TemporaryDirectory(prefix='stage49-') as tmp:
    root = Path(tmp)
    env = dict(os.environ, HOME=tmp, TMPDIR=tmp, CLANG_MODULE_CACHE_PATH=tmp + '/cache')
    for name, fragment in zip(('Core', 'Stage', 'Existing'), fixtures):
        (root / (name + '.swift')).write_text(fragment)
    mode = '-O' if '--optimized' in sys.argv else '-Onone'
    for test in ('Stage', 'Existing'):
        subprocess.run(['swiftc', mode, '-parse-as-library', '-D', 'MENU036_CORE_TEST', 'Core.swift',
                        test + '.swift', '-o', test], cwd=tmp, env=env, check=True)
        subprocess.run([root / test], cwd=tmp, env={'PATH': '', 'HOME': tmp, 'TMPDIR': tmp}, check=True)
