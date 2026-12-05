"""Offline unit tests for prewrite refusal. No installer or launchd access."""

from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

import release

HERE = Path(__file__).resolve().parent
GUARD = (HERE / "install-guard.sh").read_text(encoding="utf-8")
PACKAGING = HERE.parents[1]


class PreflightTests(unittest.TestCase):
    def check_guard(self, script, status, marker):
        result = subprocess.run(
            ["/bin/bash", "-c", GUARD + "\n" + script],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertIn(marker, result.stderr)
        self.assertNotIn("would start write", result.stdout)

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
