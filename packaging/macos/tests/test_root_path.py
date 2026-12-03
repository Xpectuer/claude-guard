"""Check the executable prologue without starting any installer or replacement command."""
import re
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


class RootEntrypoints(unittest.TestCase):
    def test_path_export_precedes_external_commands(self):
        for name in ("preinstall", "postinstall", "uninstall.sh"):
            with self.subTest(script=name):
                lines = (SCRIPTS / name).read_text(encoding="utf-8").splitlines()
                assigned = False
                for number, line in enumerate(lines, 1):
                    line = line.strip()
                    if not line or line.startswith("#") or line == "set -euo pipefail":
                        continue
                    assignment = re.fullmatch(r"""(export\s+)?PATH=(["']?)([^"'\s]+)\2""", line)
                    if assignment:
                        self.assertEqual(assignment[3], SYSTEM_PATH, f"{name}:{number}")
                        assigned = True
                        if assignment[1]:
                            break
                    elif line == "export PATH" and assigned:
                        break
                    else:
                        self.fail(f"{name}:{number} executes before exporting a trusted PATH")
                else:
                    self.fail(f"{name} never exports a trusted PATH")


if __name__ == "__main__":
    unittest.main(verbosity=2)
