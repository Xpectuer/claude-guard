"""Offline unit tests for prewrite refusal. No installer or launchd access."""

from pathlib import Path
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import release

HERE = Path(__file__).resolve().parent
GUARD = (HERE / "install-guard.sh").read_text(encoding="utf-8")
PACKAGING = HERE.parents[1]
UNINSTALL = (HERE / "uninstall-body.sh").read_text(encoding="utf-8")
EXAMPLE_TEAM = "ABCDE12345"
EXAMPLE_REQUIREMENT = (
    '=anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and '
    'certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
)


class PreflightTests(unittest.TestCase):
    def check_guard(self, script, status, marker):
        result = subprocess.run(
            ["/bin/bash", "-c", GUARD + "\n" + script],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertIn(marker, result.stderr)
        self.assertNotIn("would start write", result.stdout)

    def test_codesign_argument_is_inline_in_builder_and_installer(self):
        app = Path("/fixture/Claude Guard.app")
        for bundle in (False, True):
            with self.subTest(bundle=bundle):
                options = ["--deep"] if bundle else []
                requirement = EXAMPLE_REQUIREMENT
                if bundle:
                    requirement += ' and identifier "com.team.claude-guard"'
                with patch.object(release, "run") as run:
                    release.verify_signature(app, EXAMPLE_TEAM, bundle=bundle)
                command = run.call_args.args
                self.assertEqual(command[:1], ("/usr/bin/codesign",))
                self.assertEqual(set(command[1:command.index("-R")]), {"--verify", "--strict", *options})
                self.assertEqual(command[-3:], ("-R", requirement, app))

                guard = GUARD.replace("/usr/bin/codesign", "record_codesign")
                check = "check_app_signature" if bundle else "check_member_signature"
                result = subprocess.run(
                    ["/bin/bash", "-c",
                     guard + '\nrecord_codesign() { printf "%s\\0" "$@"; }\nTEAM_ID=$1\n' + check + ' "$2"',
                     "bash", EXAMPLE_TEAM, str(app)],
                    check=True, capture_output=True, text=True,
                )
                arguments = result.stdout.split("\0")[:-1]
                self.assertEqual(set(arguments[:arguments.index("-R")]), {"--verify", "--strict", *options})
                self.assertEqual(arguments[-3:], ["-R", requirement, str(app)])

    @unittest.skipUnless(os.environ.get("CG_TEST_SIGNED_APP"), "requires a Developer ID signed app fixture")
    def test_developer_id_signature_real_fixture(self):
        app = Path(os.environ["CG_TEST_SIGNED_APP"])
        team = os.environ["CG_TEST_SIGNED_TEAM"]
        bundle = os.environ["CG_TEST_SIGNED_BUNDLE_ID"]
        with (app / "Contents/Info.plist").open("rb") as info:
            executable = app / "Contents/MacOS" / plistlib.load(info)["CFBundleExecutable"]
        for member in (False, True):
            check = "check_member_signature" if member else "check_app_signature"
            target = executable if member else app
            cases = [("matching", team, bundle, True), ("wrong team", "0000000000", bundle, False)]
            if not member:
                cases.append(("wrong bundle", team, "com.claudeguard.invalid-fixture", False))
            for label, expected_team, expected_bundle, succeeds in cases:
                with self.subTest(check=check, identity=label):
                    installed = subprocess.run(
                        ["/bin/bash", "-c", GUARD + '\nTEAM_ID=$1\nBUNDLE_ID=$2\n' + check + ' "$3"',
                         "bash", expected_team, expected_bundle, str(target)],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(installed.returncode == 0, succeeds, installed.stderr)
                    with patch.object(release, "BUNDLE_ID", expected_bundle):
                        if succeeds:
                            release.verify_signature(target, expected_team, bundle=not member)
                        else:
                            with self.assertRaises(subprocess.CalledProcessError) as err:
                                release.verify_signature(target, expected_team, bundle=not member)
                            self.assertEqual(err.exception.returncode, installed.returncode)
                    if not succeeds:
                        self.assertIn("failed to satisfy specified code requirement", installed.stderr)
                    print(f"{check} / release ({label}): rc={installed.returncode}")

    def test_non_boot_volume_refused_before_receipt_access(self):
        self.check_guard(
            '''
            read_receipts() { echo 'would start write'; exit 9; }
            preflight arg1 arg2 /Volumes/Other
            ''',
            74, "CG_USERMODE_LEGACY_UNKNOWN",
        )

    def test_known_legacy_wins_even_with_new_receipt(self):
        self.check_guard(
            '''
            RECEIPTS=$'com.claudeguard.pkg.usermode\ncom.claudeguard.pkg.core'
            presence() { echo 'would start write'; exit 9; }
            check_legacy
            ''',
            78, "CG_USERMODE_LEGACY_PRESENT",
        )

    def test_ambiguous_path_ancestor_refused(self):
        self.check_guard(
            '''
            RECEIPTS=''
            presence() { echo 'Symbolic Link'; }
            check_legacy
            ''',
            74, "ambiguous legacy ancestor",
        )

    def test_static_legacy_remnant_refused(self):
        self.check_guard(
            '''
            RECEIPTS=''
            presence() {
                case "$1" in
                    /Library/LaunchDaemons/com.claudeguard.service.plist) echo 'Regular File' ;;
                    *) echo Directory ;;
                esac
            }
            check_legacy
            ''',
            78, "legacy path: /Library/LaunchDaemons/com.claudeguard.service.plist",
        )

    def test_uninstall_requires_idle_before_and_after_moving_the_same_app(self):
        body = UNINSTALL.removesuffix('uninstall "$@"\n')
        self.assertNotEqual(body, UNINSTALL)
        body = body.replace("'/Applications/.claude-guard-removal.XXXXXXXX'",
                            '"$FIXTURE/.claude-guard-removal.XXXXXXXX"')
        body = body.replace('/usr/sbin/pkgutil --volume / --forget "$RECEIPT"', "forget_fixture")
        harness = '''
        FIXTURE=$1
        SCENARIO=$2
        APP="$FIXTURE/Claude Guard.app"
        read_receipts() { RECEIPTS=$(cat "$FIXTURE/receipt"); }
        receipt_identity() { cat "$FIXTURE/receipt"; }
        check_legacy() { return 0; }
        verify_installed() { [[ -f "$APP/Contents/MacOS/user-connect" ]]; }
        verify_payload() { [[ -f "$1/Contents/MacOS/user-connect" ]]; }
        check_idle_at() {
            printf '%s\t%s\n' "$1" "$2" >> "$FIXTURE/checks"
            [[ "$(app_identity "$1")" = "$2" ]] || return 1
            case "$SCENARIO:$1" in
                busy:"$APP"|staged_error:"$FIXTURE"/.claude-guard-removal.*) return 1 ;;
            esac
        }
        forget_fixture() { : > "$FIXTURE/receipt"; }
        remove_verified_app "$(app_identity "$APP")"
        '''
        for scenario in ("idle", "busy", "staged_error"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                fixture = Path(tmp)
                app = fixture / "Claude Guard.app"
                runner = app / "Contents/MacOS/user-connect"
                runner.parent.mkdir(parents=True)
                runner.write_text("fixture")
                original_inode = runner.stat().st_ino
                receipt = fixture / "receipt"
                receipt.write_text("com.claudeguard.pkg.usermode\n")
                result = subprocess.run(
                    ["/bin/bash", "-c", GUARD + "\n" + body + harness, "bash", tmp, scenario],
                    capture_output=True, text=True,
                )
                checks = [line.split("\t") for line in (fixture / "checks").read_text().splitlines()]
                self.assertEqual(checks[0][0], str(app))
                self.assertEqual(result.returncode, 0 if scenario == "idle" else 74, result.stderr)
                if scenario == "idle":
                    self.assertFalse(app.exists())
                    self.assertEqual(receipt.read_text(), "")
                else:
                    self.assertEqual(runner.stat().st_ino, original_inode)
                    self.assertEqual(receipt.read_text(), "com.claudeguard.pkg.usermode\n")
                if scenario != "busy":
                    self.assertEqual(len(checks), 2)
                    self.assertNotEqual(checks[0][0], checks[1][0])
                    self.assertEqual(checks[0][1], checks[1][1])
                else:
                    self.assertEqual(len(checks), 1)

    def test_distribution_has_only_one_receipt(self):
        root = ET.parse(HERE / "Distribution.xml").getroot()
        self.assertEqual({ref.attrib["id"] for ref in root.iter("pkg-ref")},
                         {"com.claudeguard.pkg.usermode"})
        self.assertEqual(root.find("options").attrib["allow-external-scripts"], "false")
        self.assertIn('my.result.type = "Fatal"', root.find("script").text)

    def test_signed_payload_and_installed_inventory_agree(self):
        entries = GUARD.split("APP_FILES=(\n", 1)[1].split("\n)", 1)[0]
        shell_files = set(re.findall(r"'([^']+)'", entries))
        self.assertEqual(shell_files, {
            "Contents/Info.plist", "Contents/_CodeSignature/CodeResources",
            *(f"Contents/MacOS/{name}" for name in release.PROGRAMS),
            *(f"Contents/Resources/{name}" for name in release.RESOURCES),
        })
        for _, asset_target in release.ARCHES.values():
            sources = release.asset_sources(asset_target)
            self.assertEqual(set(sources), {"mihomo"})
            self.assertIn(release.MIHOMO_LICENSE, release.RESOURCES)

    def test_formal_pin_resolution_does_not_require_or_emit_geo_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            manifest = json.loads((PACKAGING / "assets-manifest.json").read_text())
            target = manifest["mihomo"]["targets"]["darwin-arm64"]
            for kind, name in (("archive", target["archive_name"]),
                               ("binary", target["stage_binary_names"][0])):
                payload = kind.encode()
                (stage / name).write_bytes(payload)
                target[f"{kind}_size"] = len(payload)
                target[f"{kind}_sha256"] = hashlib.sha256(payload).hexdigest()
            pins = stage / "pins.json"
            pins.write_text(json.dumps(manifest))
            command = [sys.executable, str(PACKAGING / "scripts/verify-assets-manifest.py"),
                       "--stage-dir", str(stage), "--target", "darwin-arm64",
                       "--manifest", str(pins), "--print-pins"]
            formal = subprocess.run([*command, "--mihomo-only"], capture_output=True, text=True)
            self.assertEqual(formal.returncode, 0, formal.stderr)
            result = json.loads(formal.stdout)
            self.assertEqual(result["mihomo_sha256"], target["binary_sha256"])
            self.assertFalse(any(name.startswith("geo") for name in result))
            legacy = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(legacy.returncode, 1)
            self.assertIn("missing geoip.metadb", legacy.stderr)
            self.assertIn("missing geosite.dat", legacy.stderr)


if __name__ == "__main__":
    unittest.main()
