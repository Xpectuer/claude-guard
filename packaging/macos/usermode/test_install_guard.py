"""Offline unit tests for prewrite refusal. No installer or launchd access."""

from pathlib import Path
import subprocess
import unittest
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
GUARD = (HERE / "install-guard.sh").read_text(encoding="utf-8")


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


if __name__ == "__main__":
    unittest.main()
