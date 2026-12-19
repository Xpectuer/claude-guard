"""Offline codec-only matrix. No recorder, publisher, shell fragment or live observations."""
from pathlib import Path
import subprocess
import tempfile

mvp = Path(__file__).resolve().parents[2]
readers = {
    40: 'a7b939ed873e07e15efd1605c299e78c7d9f6837',
    43: '918815fcfb087f09e90babda33ee5ffe1fc77379',
    44: '86a8abd38a278b21866629475d5a574d03f57d47',
    45: '84f4208532715ff9ee5044bcacc1860b015225e4',
    46: '2a9f4229ef5480f14ad6d14539d8f54b06c8eab6',
    47: '47fcd20e01eb8604c126b2a80e634537d509b3cf',
    48: '57d4e3fb7a535e0fcc7009d292deb8cb4ce6b3df',
    49: '5fc79116ec053bcc9f64b0a866c176fee16ad197',
}


def source(build, name):
    if build == 50:
        return (mvp / 'app' / name).read_text()
    return subprocess.check_output(['/usr/bin/git', 'cat-file', 'blob', f'{readers[build]}:mvp/app/{name}'],
                                   cwd=mvp, text=True, env=dict(GIT_ALLOW_PROTOCOL='', GIT_NO_LAZY_FETCH='1', PATH=''))


with tempfile.TemporaryDirectory(prefix='748-codec.', dir='/tmp') as directory:
    root = Path(directory)
    test = root / 'Versions.swift'
    test.write_text(Path(__file__).with_suffix('.swift').read_text())
    files = [test]
    for version in [50, *readers]:
        swift = source(version, 'Diagnostics40.swift')
        if version != 50:
            # Only Release, Header and Event. Excludes 47's report extension.
            swift, marker, _ = swift.partition('\nextension Diagnostics40 {')
            if not marker:
                raise ValueError('missing codec boundary')
        # Explicit Swift property access disambiguates the route field for Fence.
        swift = swift.replace('|| route != nil', '|| self.route != nil').replace(
            'quote(route?.rawValue)', 'quote(self.route?.rawValue)')
        for forbidden in ('Process(', 'ProcessInfo', 'URLSession', 'system(', 'popen(', 'posix_spawn'):
            if forbidden in swift or forbidden in test.read_text():
                raise ValueError(forbidden)
        file = root / f'Codec{version}.swift'
        file.write_text(swift)
        files.append(file)
        (root / f'{version}.plist').write_text(source(version, 'Info.plist'))
    env = dict(PATH=directory, HOME=directory, TMPDIR=directory, CFFIXED_USER_HOME=directory,
               CLANG_MODULE_CACHE_PATH=str(root / 'modules'))
    subprocess.run(['/usr/bin/python3', '-B', mvp / 'tests/build48/Fence.py', *files],
                   check=True, cwd=root, env=env)
    for mode in ('-Onone', '-O'):
        for version, embedded in [(50, 49), (50, 50), *((v, v) for v in readers)]:
            flags = ['-D', 'DIAGNOSTICS40_MODEL_UT' if version == 43 else 'DIAGNOSTICS44_CODEC_TEST']
            if version == 50:
                flags = ['-D', 'AGENT_CLI']  # Exercise the shipping embedded version gate.
            if version != 50:
                flags += ['-D', 'OLD_READER']
            subprocess.run(['/usr/bin/swiftc', mode, *flags, '-Xlinker', '-sectcreate', '-Xlinker', '__TEXT',
                            '-Xlinker', '__cg_info', '-Xlinker', f'{embedded}.plist',
                            f'Codec{version}.swift', test, '-o', 'ut'], check=True, cwd=root, env=env)
            subprocess.run([root / 'ut', str(embedded)], check=True, cwd=root,
                           env=dict(env, PATH=str(root / 'no-tools')))
        print(mode, 'passed', flush=True)
