import json
import runpy
import unittest
from pathlib import Path

read_evidence = runpy.run_path(str(Path(__file__).with_name("check-launch-evidence.py")))["read_evidence"]


def encode(records):
    return b"".join((json.dumps(row) + "\n").encode() for row in records)


class LaunchEvidenceTest(unittest.TestCase):
    def setUp(self):
        records = [
            {"event": "start", "qa_baseline": False},
            {"event": "generation", "generation": "g"},
            {"event": "guard_round", "round": 1, "outcome": "matched"},
            {"event": "spawn_attempt"},
            {"event": "spawn_result", "spawn": "started", "child_pid": 10},
            {"event": "chrome", "instance_pid": 10, "kind": "observation_started"},
            {"event": "chrome", "instance_pid": 10, "kind": "observation_ended"},
            {"event": "end", "generation": "g", "round": 1, "outcome": "matched",
             "spawn_attempts": 1, "spawn": "started", "exit_code": 0},
        ]
        self.records = [
            dict(row, run_id="run", entry="chrome", seq=i, utc_ms=1765000000000 + i)
            for i, row in enumerate(records, 1)
        ]

    def test_full_stream(self):
        self.assertEqual(read_evidence(encode(self.records))["chrome_window"], "observed")

    def test_truncation_gap_reorder_and_missing_terminal_are_invalid(self):
        records = self.records
        for blob in (
            encode(records)[:-1],
            encode(records[:-1]),
            encode(records[:3] + records[4:]),
            encode(records[:3] + [records[4], records[3]] + records[5:]),
        ):
            with self.assertRaises(ValueError):
                read_evidence(blob)

    def test_bad_and_truncated_lines_report_file_position_and_last_valid_time(self):
        prefix = encode(self.records[:5])
        suffix = encode(self.records[6:])
        for damage, tail in [(b"{bad json}\n", suffix), (b'{"utc_ms": 1', b"")]:
            with self.subTest(damage=damage):
                with self.assertRaises(ValueError) as failure:
                    read_evidence(prefix + damage + tail)
                message = str(failure.exception)
                self.assertIn(f"file line 6, byte offset {len(prefix)}", message)
                self.assertIn("last valid point line 5 UTC 2025-12-06T05:46:40.005+00:00", message)
                self.assertIn("through the remainder is unknown", message)

    def test_early_corruption_has_no_invented_timestamp(self):
        with self.assertRaisesRegex(ValueError, "file line 1.*no valid earlier timestamp"):
            read_evidence(b"{broken}\n")

    def test_new_page_fields_preserve_legacy_summary_and_require_page_identity(self):
        fields = {"event": "chrome", "instance_pid": 10, "page": 1}
        new_page = [
            dict(fields, kind="page_target_created"),
            dict(fields, kind="page_observation_started"),
            dict(fields, kind="navigation_committed"),
            dict(fields, kind="page_observation_ended"),
        ]
        rows = [dict(row, seq=i, run_id="run", entry="chrome")
                for i, row in enumerate(self.records[:6] + new_page + self.records[6:], 1)]
        self.assertEqual(read_evidence(encode(rows)), read_evidence(encode(self.records)))
        rows[8]["page"] = 2
        with self.assertRaisesRegex(ValueError, "unknown or ended Chrome page"):
            read_evidence(encode(rows))

    def test_different_chrome_instance_is_invalid(self):
        self.records[5]["instance_pid"] = 20
        with self.assertRaises(ValueError):
            read_evidence(encode(self.records))

    def test_pipe_loss_cannot_prove_continuous_window(self):
        self.records[5]["kind"] = "observation_lost"
        self.assertEqual(read_evidence(encode(self.records))["chrome_window"], "lost")


if __name__ == "__main__":
    unittest.main()
