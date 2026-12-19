"""Join the two fenced transaction harnesses on a single temporary filesystem."""
import fcntl
import re
import subprocess
import unittest

import Install
import Runtime50


class Integration(unittest.TestCase):
    def setUp(self):
        self.installer = Install.Install()
        self.addCleanup(self.installer.doCleanups)
        self.installer.fixture(base=False, helper=False)
        self.root = self.installer.root
        self.base = self.installer.base
        self.bundle = self.root / 'src'
        for name in Install.NAMES:
            ref = self.bundle if name in ('mihomo', 'admin.pub') else self.bundle / 'cli'
            (ref / name).write_bytes(name.encode())

    def gate(self, phase='prepare', token='', gui=True, ok=True):
        script = Runtime50.SCRIPT
        Runtime50.check(script)
        result = subprocess.run(['/bin/sh', '-c', script, 'fixture', phase, str(self.base),
                                 str(self.bundle) if gui else '', 'alice', token],
                                cwd=self.root, capture_output=True, text=True, timeout=10,
                                env=dict(PATH='', PARENT=str(self.base.parent), TARGET='0'))
        self.assertEqual(result.returncode == 0, ok, result)
        return result.stdout

    def test_new_install(self):
        source = (Runtime50.MVP / 'app/main.swift').read_text()
        payload = Runtime50.extract(source, 'static let payload = [', ']')
        self.assertCountEqual(re.findall(r'"([^"]+)"', payload), Install.NAMES)
        self.assertCountEqual(Runtime50.FILES, Install.NAMES)
        result = self.installer.run_case()
        self.assertEqual(result.returncode, 0, result)
        before = Install.snapshot(self.root)
        for gui in (True, False):
            state = self.gate(gui=gui)
            token = self.gate('acquire', state, gui)
            self.gate('resume', token, gui)
            self.gate('release', token, gui)
            self.assertEqual(before, Install.snapshot(self.root))
        self.installer.reject('', 0)

    def test_cold_gui_then_install(self):
        self.gate(gui=False, ok=False)
        self.assertFalse(self.base.exists())
        state = self.gate()
        lock = self.installer.lock
        inode = lock.stat().st_ino
        with lock.open('rb') as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.gate('acquire', state, ok=False)
            self.installer.reject('', 0)
        self.assertFalse((self.base / 'lock').exists())
        token = self.gate('acquire', state)
        self.installer.reject('', 0)
        self.gate('release', token)
        self.assertEqual(self.installer.run_case(group=0).returncode, 0)
        self.assertEqual(lock.stat().st_ino, inode)
        self.gate(gui=False)


if __name__ == '__main__':
    unittest.main()
