"""Offline codec-only matrix. No recorder, publisher, shell fragment or live observations."""
import os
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
    47: 'd23f0c45fb4df5b227245634151251c4e00b99ef',
    48: '57d4e3fb7a535e0fcc7009d292deb8cb4ce6b3df',
}


def source(build, name):
    if build == 49:
        return (mvp / 'app' / name).read_text()
    return subprocess.check_output(['git', 'show', f'{readers[build]}:mvp/app/{name}'],
                                   cwd=mvp, text=True)


with tempfile.TemporaryDirectory(prefix='747-codec.', dir='/tmp') as directory:
    root = Path(directory)
    test = root / 'Versions.swift'
    test.write_text(Path(__file__).with_suffix('.swift').read_text())
    files = [test]
    for version in [49, *readers]:
        swift = source(version, 'Diagnostics40.swift')
        if version != 49:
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
    subprocess.run(['python3', '-B', mvp / 'tests/build48/Fence.py', *files], check=True)
    env = dict(os.environ, HOME=directory, TMPDIR=directory, CFFIXED_USER_HOME=directory,
               CLANG_MODULE_CACHE_PATH=str(root / 'modules'))
    for mode in ('-Onone', '-O'):
        for version in [49, *readers]:
            flags = ['-D', 'DIAGNOSTICS40_MODEL_UT' if version == 43 else 'DIAGNOSTICS44_CODEC_TEST']
            if version != 49:
                flags += ['-D', 'OLD_READER']
            subprocess.run(['swiftc', mode, *flags, '-Xlinker', '-sectcreate', '-Xlinker', '__TEXT',
                            '-Xlinker', '__cg_info', '-Xlinker', f'{version}.plist',
                            f'Codec{version}.swift', test, '-o', 'ut'], check=True, cwd=root, env=env)
            subprocess.run([root / 'ut', str(version)], check=True, cwd=root,
                           env=dict(env, PATH=str(root / 'no-tools')))
        print(mode, 'passed', flush=True)
