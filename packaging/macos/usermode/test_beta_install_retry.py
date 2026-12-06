"""macOS installer-script tests with a signed fixture and an isolated receipt database."""

import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

import release


HERE = Path(__file__).resolve().parent
BUNDLE = "com.team.claude-guard"
RECEIPT = "com.claudeguard.pkg.usermode"


@unittest.skipUnless(sys.platform == "darwin", "uses Darwin codesign, stat and plutil")
class BetaInstallRetry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = self.root / "Claude Guard.app"
        self.pin = self.root / "pin"
        contents = self.app / "Contents"
        commands = contents / "MacOS"
        resources = contents / "Resources"
        commands.mkdir(parents=True)
        resources.mkdir()
        tiny = self.root / "fixture-executable"
        subprocess.run(["cc", "-x", "c", "-", "-o", tiny], input=b"int main(void) {return 0;}",
                       check=True, capture_output=True)
        for name in release.PROGRAMS:
            shutil.copy(tiny, commands / name)
            subprocess.run(["codesign", "--force", "--sign", "-", commands / name], check=True,
                           capture_output=True)
        for name in release.RESOURCES:
            (resources / name).write_text("fixture")
        metadata = {
            "CFBundleIdentifier": BUNDLE, "CFBundleExecutable": "claude-guard-ui",
            "CFBundleVersion": "1", "ClaudeGuardEdition": "user-mode", "ClaudeGuardEditionSchema": 1,
            "ClaudeGuardReceipt": RECEIPT, "ClaudeGuardDeveloperTeam": "INTERNAL",
            "CFBundlePackageType": "APPL",
        }
        info = contents / "Info.plist"
        info.write_bytes(plistlib.dumps(metadata))
        self.sign(BUNDLE)
        self.legacy_hash = release.cdhash(self.app)
        self.legacy_app = self.root / "old.app"
        shutil.copytree(self.app, self.legacy_app)
        self.pin.write_text(self.legacy_hash + "\n")
        self.pin.chmod(0o644)
        metadata["CFBundleVersion"] = "2"
        info.write_bytes(plistlib.dumps(metadata))
        self.sign(BUNDLE)
        self.incoming = release.cdhash(self.app)
        self.details = self.root / "receipt.plist"
        self.receipt("1")
        self.inventory = self.root / "inventory"
        self.inventory.write_text("".join(f"Applications/Claude Guard.app/{p.relative_to(self.app)}\n"
                                          for p in self.app.rglob("*") if p.is_file()))
        # Map system paths, the receipt reader and privileged file ownership to this fixture.
        # All signature, resource, plist, inventory, version and mode checks still execute.
        shared = (HERE / "install-guard.sh").read_text().replace("@BUILD_NUMBER@", "2").replace(
            "@DEVELOPER_TEAM_ID@", "INTERNAL").replace("/usr/sbin/pkgutil", "fixture_pkgutil")
        beta = (HERE / "beta-install-guard.sh").read_text().replace("@CDHASH@", self.incoming).replace(
            "0:644:1:41", f"{os.getuid()}:644:1:41").replace("/usr/sbin/pkgutil", "fixture_pkgutil")
        beta = beta.replace("8d1434fc29eb7aba3a10eff0fa09eef42da7f660", self.legacy_hash).replace(
            'chown root:wheel "$tmp"', ':')
        self.guard = shared + "\n" + beta + f"""
APP={shlex.quote(str(self.app))}
beta_pin={shlex.quote(str(self.pin))}
fixture_pkgutil() {{
    case "$3" in
        --pkgs) echo "$RECEIPT" ;;
        --pkg-info-plist) cat {shlex.quote(str(self.details))} ;;
        --only-files) cat {shlex.quote(str(self.inventory))} ;;
        *) return 1 ;;
    esac
}}
check_legacy() {{ :; }}
check_duplicate_bundle() {{ :; }}
"""

    def sign(self, identity):
        subprocess.run(["codesign", "--force", "--sign", "-", "--identifier", identity, self.app],
                       check=True, capture_output=True)

    def receipt(self, version):
        self.details.write_bytes(plistlib.dumps({"pkgid": RECEIPT, "volume": "/",
                                                "install-location": "/", "pkg-version": version}))

    def run_guard(self, expected, command="beta_preinstall pkg dst /"):
        result = subprocess.run(["/bin/bash", "-c", self.guard + "\n" + command], capture_output=True)
        self.assertEqual(result.returncode, expected, result.stderr.decode())

    def postinstall(self, fail_sync=None):
        post = (HERE / "beta-postinstall.sh").read_text().replace("@CDHASH@", self.incoming)
        post = post.replace("/private/var/db/com.claudeguard.usermode-beta.cdhash", str(self.pin))
        post = post.replace("/Applications/Claude Guard.app", str(self.app))
        post = post.replace('"$(id -u)" = 0', f'"$(id -u)" = {os.getuid()}').replace(
            'chown root:wheel "$tmp"', ':')
        trace = self.root / "publication-order"
        trace.write_text("")
        observe = r"""
fixture_sync() {
    local phase=file
    [[ -d "${!#}" ]] && phase=directory
    printf '%s:%s\n' "$phase" "$(cat "$pin")" >> "$trace"
    [[ "$phase" != "$fault" ]] || return 17
    /usr/bin/perl "$@"
}
"""
        post = post.replace("/usr/bin/perl ", "fixture_sync ")
        post = post.replace("tmp=$(mktemp", observe + "\ntmp=$(mktemp")
        initial = self.pin.read_text().strip()
        result = subprocess.run(["/bin/bash", "-c", post, "postinstall", "pkg", "dst", "/"],
                                env={**os.environ, "trace": str(trace), "fault": fail_sync or ""},
                                capture_output=True)
        expected = [f"file:{initial}"]
        if fail_sync != "file":
            expected.append(f"directory:{self.incoming}")
        self.assertEqual(trace.read_text().splitlines(), expected)
        self.assertEqual(result.returncode, 17 if fail_sync else 0, result.stderr.decode())
        self.assertEqual(self.pin.read_text().strip(), initial if fail_sync == "file" else self.incoming)

    def test_postinstall_sync_errors_require_same_package_reentry(self):
        self.postinstall(fail_sync="file")
        self.run_guard(0)
        self.postinstall(fail_sync="directory")
        self.run_guard(0)
        self.postinstall()
        self.receipt("2")
        self.run_guard(0, "verify_installed")

    def test_staged_uninstall_payload_requires_matching_beta_pin(self):
        stage = self.root / ".claude-guard-removal.abcd1234"
        stage.mkdir(mode=0o700)
        moved = stage / self.app.name
        self.app.rename(moved)
        command = "verify_payload " + shlex.quote(str(moved))
        self.run_guard(1, command)
        self.pin.write_text(self.incoming + "\n")
        self.run_guard(0, command)

    def test_retry_and_pin_publication(self):
        self.run_guard(1, "verify_installed")  # Uninstaller remains strict.
        self.run_guard(0)
        self.postinstall()
        self.run_guard(0)  # Pin published while receipt still old.
        self.receipt("2")
        self.run_guard(0, "verify_installed")

    def test_unpinned_predecessor_migrates_before_payload_replacement(self):
        self.pin.unlink()
        incoming = self.app.rename(self.root / "incoming.app")
        self.legacy_app.rename(self.app)
        self.run_guard(74, 'check_duplicate_bundle() { stop 74 duplicate; }; beta_preinstall pkg dst /')
        self.assertFalse(self.pin.exists())
        self.receipt("9")
        self.run_guard(74)
        self.assertFalse(self.pin.exists())
        self.receipt("1")
        self.run_guard(0)
        self.assertEqual(self.pin.read_text(), self.legacy_hash + "\n")
        self.assertEqual(self.pin.stat().st_mode & 0o777, 0o644)
        self.app.rename(self.legacy_app)
        incoming.rename(self.app)  # Interrupted before postinstall or receipt update.
        self.run_guard(0)
        self.postinstall()
        self.receipt("2")
        self.run_guard(0, "verify_installed")

    def test_wrong_hash_and_damaged_resource(self):
        (self.app / "Contents/Resources/asset-sources.json").write_text("changed")
        self.run_guard(74)
        self.sign(BUNDLE)
        self.assertNotEqual(release.cdhash(self.app), self.incoming)
        self.run_guard(74)

    def test_wrong_identity_even_with_matching_hash(self):
        self.sign("invalid.fixture")
        self.guard = self.guard.replace(self.incoming, release.cdhash(self.app))
        self.run_guard(74)

    def test_missing_or_untrusted_pin(self):
        self.pin.chmod(0o666)
        self.run_guard(74)
        self.pin.chmod(0o644)
        self.pin.write_text("a" * 40 + "\nextra")
        self.run_guard(74)
        target = self.pin.rename(self.root / "other-pin")
        self.pin.symlink_to(target)
        self.run_guard(74)
        self.pin.unlink()
        self.run_guard(74)

    def test_missing_or_inconsistent_receipt(self):
        self.receipt("3")
        self.run_guard(74)
        self.receipt("1")
        self.run_guard(74, 'read_receipts() { RECEIPTS=""; }; preflight pkg dst /')
        details = plistlib.loads(self.details.read_bytes())
        details["pkgid"] = "invalid.fixture"
        self.details.write_bytes(plistlib.dumps(details))
        self.run_guard(74)
        self.receipt("1")
        self.inventory.write_text("Applications/unrelated\n")
        self.run_guard(74)


if __name__ == "__main__":
    unittest.main()
