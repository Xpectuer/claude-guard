"""临时合成证据回归；无设备、网络或管理员依赖。"""
import plistlib
import runpy
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

review = runpy.run_path(str(Path(__file__).with_name("pac-p0-review.py")))["review"]


class PermissionEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.e = Path(tmp.name)
        sid = str(uuid4())
        self.marker = "http://127.0.0.1:18786/proxy.pac?tx=" + str(uuid4())
        self.base = {"other": True, "ProxyAutoConfigEnable": 0}
        for name in ("start", "end", "ssh", "identity", "local-account", "point", "macos",
                     "none", "original-effective", "after-effective"):
            self.put(name + ".txt", "fixture")
        for name, value in {"fixture.sha256": "fixture", "service.txt": sid,
                            "services.txt": sid + " Guard-QA", "pre-services.txt": sid + " Guard-QA",
                            "volume.txt": str(uuid4()), "role.txt": "standard", "uid.txt": "503",
                            "admin-group.txt": "user is not a member of the group",
                            "marker.txt": self.marker, "stdout": "", "stderr": "", "read-error.txt": "",
                            "completion.txt": "exited", "exit.txt": "0", "child-status.txt": "exit=0",
                            "command.txt": "/usr/sbin/networksetup -setautoproxyurl Guard-QA " + self.marker
                            }.items():
            self.put(name, value)
        (self.e / "reset-test").mkdir()
        self.put("reset-test/effective.txt", "fixture")
        for name in ("pre.plist", "original.plist", "reset-test/restored.plist"):
            self.plist(name, self.base)
        self.plist("after.plist", dict(self.base, ProxyAutoConfigURLString=self.marker))

    def put(self, name, value):
        (self.e / name).write_text(value)

    def plist(self, name, value):
        (self.e / name).write_bytes(plistlib.dumps(value))

    def test_success_without_observer(self):
        self.assertEqual(review(self.e, True), "可写")
        self.assertEqual(review(self.e), "standard-write-verified")
        self.put("ui.txt", "unknown")
        self.assertEqual(review(self.e), "standard-write-verified")

    def test_diagnostics(self):
        self.plist("after.plist", self.base)
        self.put("exit.txt", "1")
        self.put("child-status.txt", "exit=1")
        for raw, verdict in [("Administrator authorization is required.", "需管理员授权"),
                             ("Proxy settings are locked by policy.", "不可写"),
                             ("Permission denied", "未验"), ("unknown error", "未验")]:
            with self.subTest(raw=raw):
                self.put("stderr", raw)
                self.assertIn(verdict, review(self.e, True))
                with self.assertRaises(ValueError):
                    review(self.e)

    def test_no_change(self):
        self.plist("after.plist", self.base)
        with self.assertRaises(ValueError):
            review(self.e)

    def test_no_grant(self):
        for file, value in [("role.txt", "admin"), ("uid.txt", "0"), ("completion.txt", "timeout"),
                            ("completion.txt", "interrupted-HUP"), ("stderr", "unexpected")]:
            with self.subTest(file=file, value=value):
                old = (self.e / file).read_text()
                self.put(file, value)
                with self.assertRaises(ValueError):
                    review(self.e)
                self.put(file, old)


if __name__ == "__main__":
    unittest.main()
