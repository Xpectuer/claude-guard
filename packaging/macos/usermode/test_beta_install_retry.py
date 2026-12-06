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
        self.pin.write_text(release.cdhash(self.app) + "\n")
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

    def run_guard(self, expected, command="preflight pkg dst /"):
        result = subprocess.run(["/bin/bash", "-c", self.guard + "\n" + command], capture_output=True)
        self.assertEqual(result.returncode, expected, result.stderr.decode())

    def test_retry_and_pin_publication(self):
        self.run_guard(1, "verify_installed")  # Uninstaller remains strict.
        self.run_guard(0)
        post = (HERE / "beta-postinstall.sh").read_text().replace("@CDHASH@", self.incoming)
        post = post.replace("/private/var/db/com.claudeguard.usermode-beta.cdhash", str(self.pin))
        post = post.replace("/Applications/Claude Guard.app", str(self.app))
        post = post.replace('"$(id -u)" = 0', f'"$(id -u)" = {os.getuid()}').replace(
            'chown root:wheel "$tmp"', ':')
        subprocess.run(["/bin/bash", "-c", post, "postinstall", "pkg", "dst", "/"], check=True,
                       capture_output=True)
        self.assertEqual(self.pin.read_text(), self.incoming + "\n")
        self.run_guard(0)  # Pin published while receipt still old.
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
