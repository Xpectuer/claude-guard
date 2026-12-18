"""Offline only. Run with /usr/bin/python3 on macOS. Never build or run a product."""
import fcntl
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

MVP = Path(__file__).resolve().parents[2]
BUILD = (MVP / "build.sh").read_text()
BASE = "2a9f4229ef5480f14ad6d14539d8f54b06c8eab6"


def original(name):
    return subprocess.check_output(["git", "show", BASE + ":mvp/" + name], cwd=MVP).decode()


def fragment(script):
    return script[script.index("# Share the GUI route"):script.index('chmod 755 "$CLI"/*')]


class Derivation(unittest.TestCase):
    def test_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resources = root / "app/Resources"
            resources.mkdir(parents=True)
            (root / "cli").mkdir()
            (root / "cli/helper.sh").write_text(original("cli/helper.sh"))
            new = root / "pkg/Contents/Resources"
            new.mkdir(parents=True)
            for action in ("start", "stop"):
                name = action + "-mihomo.sh"
                src = original("app/Resources/" + name)
                (resources / name).write_text(src)
                anchor = BUILD.split('MIHOMO_SHA256_EXPECTED="')[1].split('"')[0]
                block = '# GUI_ONLY_BEGIN\nCORE_SHA48="' + anchor + '"\n# GUI_ONLY_END\n'
                (new / name).write_bytes((MVP / "app/Resources" / name).read_bytes())
            for target in ("old", "new"):
                (root / target).mkdir()

            def derive(target, code):
                return subprocess.run(["/bin/bash", "-euo", "pipefail", "-c", code],
                                      env=dict(HERE=tmp, CLI=str(root / target), BUILD=tmp,
                                               APP=str(root / "pkg"), PATH="/usr/bin:/bin"),
                                      capture_output=True)

            derive("old", fragment(original("build.sh"))).check_returncode()
            code = BUILD[BUILD.index("\nMIHOMO_SHA256_EXPECTED="):BUILD.index('\ncheck_core_anchor "$HERE')] + "\n" + fragment(BUILD)
            result = derive("new", code)
            self.assertEqual(result.returncode, 0, result.stderr)
            for action in ("start", "stop"):
                self.assertEqual((root / (action + "-b46.sh")).read_bytes(),
                                 (resources / (action + "-mihomo.sh")).read_bytes())
                for kind in ("body", "helper"):
                    name = action + "-" + kind
                    data = (root / "new" / name).read_bytes()
                    subprocess.run(["/usr/bin/cmp", root / "old" / name, root / "new" / name], check=True)
                    self.assertIn(hashlib.sha256(data).hexdigest(), BUILD)
            start = new / "start-mihomo.sh"
            good = start.read_text()
            for bad in (good.replace(anchor, "0"), good + block, good + "# GUI_ONLY_BEGIN\n",
                        good + "# GUI_ONLY_END\n", good + "# leak\n"):
                start.write_text(bad)
                self.assertNotEqual(derive("new", code).returncode, 0)


# Run just the transaction preflight in a synthetic tree. No body, cleanup,
# authorization or network commands are present. Real lockf acts on a temp fd.
STUBS = r'''
stat() {
  case "$2" in
    %Su) echo tester ;;
    %u) if [[ "$3" == /dev/console ]]; then echo "${UID_TEST:-501}"; else echo 0; fi ;;
    %g) echo 0 ;;
    %d:%i) /usr/bin/stat -f %d:%i "$3" ;;
    %Lp) echo "${MODE_TEST:-755}" ;;
    %g:%Lp:%l) if [[ "$3" == session.sh ]]; then echo 0:755:1; else echo "${LOCK_TEST:-0:600:1}"; fi ;;
    *) exit 99 ;;
  esac
}
ls() { echo "${ACL_TEST:-ok}"; }
id() { echo 501; }
dscl() { echo "NFSHomeDirectory: $FAKE_HOME"; }
kill() { echo "kill $*" >> "$TRACE"; exit 99; }
launchctl() {
  echo "launchctl $*" >> "$TRACE"
  [[ -d "$base/lock" ]] || exit 99
  echo "${REPLY_TEST:-Could not find service \"com.claudeguard.mvp.core\" in domain for system}" >&2
  return "${JOB_TEST:-113}"
}
ps() {
  echo "ps $*" >> "$TRACE"
  if [[ -n "${LATE:-}" ]]; then : > "$input/gui-start.pending"; fi
  echo "${PS_TEST:-synthetic}"
  return "${PS_STATUS:-0}"
}
mkdir() {
  if [[ -n "${SWAP:-}" ]]; then
    /bin/mv "$RES/session.sh" "$RES/old"
    /bin/cp "$RES/old" "$RES/session.sh"
  fi
  /bin/mkdir "$@"
}
'''


class Session(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "base"
        self.home = self.root / "test home"
        self.user = self.home / "Library/Application Support/ClaudeGuardMVP"
        self.user.mkdir(parents=True)
        self.helper = self.base / "helper"
        self.helper.mkdir(parents=True)
        (self.helper / "account").write_text("tester\n")
        self.script = self.helper / "session.sh"
        self.trace = self.root / "calls"
        src = (MVP / "cli/session.sh").read_text().split('RUNTIME_DIR="$base/session"')[0]
        src = src.replace("base='/Library/Application Support/ClaudeGuardMVP'", STUBS + '\nbase="$FAKE_BASE"')
        src = src.replace("for path in / /Library '/Library/Application Support'", "for path in")
        src = src.replace("/bin/launchctl", "launchctl")
        self.assertNotIn("/Library/Application Support/ClaudeGuardMVP'", src)
        self.assertNotIn("sudo ", src)
        self.assertNotIn("/bin/launchctl", src)
        self.assertNotIn("finish()", src)
        self.assertNotIn("for path in / /Library", src)
        self.script.write_text(src + 'echo reached >> "$TRACE"\n')

    def check(self, rc, calls="", **options):
        for action in ("start", "stop"):
            self.trace.write_text("")
            result = subprocess.run(["/bin/bash", "-p", self.script, action, "501"],
                                    env=dict(PATH="/usr/bin:/bin", FAKE_HOME=str(self.home),
                                             FAKE_BASE=str(self.base), TRACE=str(self.trace), **options),
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, rc, (options, result.stderr))
            self.assertEqual(self.trace.read_text(), calls)
            self.assertFalse((self.base / "session").exists())
            if "LATE" in options:
                (self.user / "gui-start.pending").unlink()

    def test_probes(self):
        job = "launchctl print system/com.claudeguard.mvp.core\n"
        scan = job + "ps -axww -o command=\n"
        self.check(0, scan + "reached\n")
        inode = (self.base / "root.lock").stat().st_ino
        self.check(18, job, JOB_TEST="0")
        self.check(18, job, REPLY_TEST="Permission denied")
        self.check(18, scan, PS_STATUS="1")
        self.check(18, scan, PS_TEST="mihomo -f " + str(self.user / "runtime.yaml"))
        self.check(18, scan, PS_TEST="mihomo -d " + str(self.base / "gui-run/engine"))
        self.check(18, scan, LATE="1")
        self.assertEqual(inode, (self.base / "root.lock").stat().st_ino)
        self.assertFalse((self.base / "lock").exists())

    def test_interlock(self):
        self.check(15, SWAP="1")
        self.check(15, UID_TEST="502")
        self.check(15, MODE_TEST="775")
        self.check(15, ACL_TEST="0: everyone allow write")
        self.check(15, LOCK_TEST="0:600:2")
        with (self.base / "root.lock").open() as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.check(18)
        stale = self.base / "lock"
        stale.mkdir()
        inode = stale.stat().st_ino
        self.check(18)
        self.assertEqual(stale.stat().st_ino, inode)

    def test_interrupted_holder(self):
        # A worker outlives its lock-owning parent. Even after the permanent
        # lock is released, the next writer must leave the inner lock alone.
        self.check(18, JOB_TEST="0", calls="launchctl print system/com.claudeguard.mvp.core\n")
        outer = self.base / "root.lock"
        inode = outer.stat().st_ino
        with outer.open() as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            inner = self.base / "lock"
            inner.mkdir()
            held = inner.stat().st_ino
        with subprocess.Popen(["/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                self.check(18)
                self.assertIsNone(child.poll())
                self.assertEqual(inner.stat().st_ino, held)
                self.assertEqual(outer.stat().st_ino, inode)
            finally:
                child.stdin.close()
        self.check(18)  # no implicit stale-lock recovery

    def test_responsibility(self):
        for file in (self.user / "gui-start.pending", self.user / "mihomo.pid",
                     self.base / "gui-meta/config.present", self.base / "gui-run/runtime.yaml",
                     self.base / "gui-meta/com.claudeguard.mvp.core.plist"):
            file.parent.mkdir(exist_ok=True)
            file.touch()
            self.check(18)
            file.unlink()
            file.symlink_to("missing")
            self.check(18)
            self.assertTrue(file.is_symlink())
            file.unlink()


if __name__ == "__main__":
    unittest.main()
