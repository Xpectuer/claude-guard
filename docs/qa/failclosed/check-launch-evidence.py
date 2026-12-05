#!/usr/bin/env python3
"""Check a user-connect audit file. A valid stream alone cannot sign a Chrome zero."""

import argparse
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def location_error(line, offset, reason, last):
    if last is None:
        interval = "no valid earlier timestamp; affected time is unknown"
    else:
        previous_line, milliseconds = last
        instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=milliseconds)
        interval = (
            f"last valid point line {previous_line} UTC {instant.isoformat(timespec='milliseconds')}; "
            "affected time after that point through the remainder is unknown"
        )
    return ValueError(f"file line {line}, byte offset {offset}: {reason}; {interval}")


BROWSER_MARKERS = {"observation_started", "observation_lost", "observation_ended"}
PAGE_MARKERS = {"page_target_discovered", "page_observation_started", "page_observation_ended",
                "page_observation_unavailable"}
CHROME_KINDS = BROWSER_MARKERS | PAGE_MARKERS | {
    "page_target_created", "navigation_requested", "navigation_started", "navigation_committed",
    "same_document_committed", "document_request", "document_request_canceled", "window_open_requested",
}
OUTCOMES = {"matched", "no_result", "wrong_exit", "unavailable", "unknown"}
SPAWN_RESULTS = {"setup_failed", "started", "failed"}


def integer(value, minimum=0, maximum=None):
    return type(value) is int and value >= minimum and (maximum is None or value <= maximum)


def text(value):
    return isinstance(value, str) and bool(value)


def timestamp(value):
    return integer(value, -62135596800000, 253402300799999)


COMMON_FIELDS = {
    "run_id": text, "entry": lambda value: value in ("chrome", "cli"),
    "seq": lambda value: integer(value, 1),
}
EVENT_FIELDS = {
    "start": {"guard_pid": lambda value: integer(value, 1), "qa_baseline": lambda value: type(value) is bool},
    "generation": {"generation": text},
    "guard_round": {"round": lambda value: integer(value, 1), "outcome": OUTCOMES.__contains__,
                    "observed_at_ms": lambda value: value is None or timestamp(value)},
    "spawn_attempt": {},
    "spawn_result": {"spawn": SPAWN_RESULTS.__contains__,
                     "child_pid": lambda value: value is None or integer(value, 1)},
    "chrome": {"instance_pid": lambda value: integer(value, 1), "kind": CHROME_KINDS.__contains__},
    "end": {
        "generation": lambda value: value is None or text(value),
        "round": lambda value: value is None or integer(value, 1),
        "outcome": lambda value: value is None or value in OUTCOMES,
        "spawn_attempts": integer, "spawn": lambda value: value == "not_reached" or value in SPAWN_RESULTS,
        "exit_code": lambda value: integer(value, 0, 255),
    },
}


def validate_fields(row, fields):
    for name, validate in fields.items():
        require(name in row, f"missing required field {name}")
        try:
            valid = validate(row[name])
        except TypeError:
            valid = False
        require(valid, f"invalid field {name}")


class Evidence:
    def __init__(self):
        self.start = self.end = self.generation = self.launch_round = None
        self.attempts = 0
        self.in_spawn = False
        self.spawn = "not_reached"
        self.child_pid = self.chrome_pid = None
        self.window = "not_observed"
        self.window_ended = False
        self.pages = {}

    def apply(self, row, line):
        validate_fields(row, COMMON_FIELDS)
        if "utc_ms" in row:
            require(timestamp(row["utc_ms"]), "invalid field utc_ms")
        kind = row.get("event")
        require(kind is not None, "missing required field event")
        require(isinstance(kind, str) and kind in EVENT_FIELDS, "unknown event")
        validate_fields(row, EVENT_FIELDS[kind])
        require(self.end is None, "record after terminal record")
        require(row["seq"] == line, "sequence gap")
        if self.start is None:
            require(kind == "start", "missing start record")
            require(not row["qa_baseline"], "legacy QA baseline is outside gate acceptance")
            self.start = row
            return
        require(row["run_id"] == self.start["run_id"] and row["entry"] == self.start["entry"], "mixed runs")
        if kind == "generation":
            require(self.generation is None and self.attempts == 0, "unexpected generation record")
            self.generation = row["generation"]
        elif kind == "guard_round":
            require(self.generation is not None and self.launch_round is None and self.attempts == 0,
                    "unexpected launch round")
            self.launch_round = row
        elif kind == "spawn_attempt":
            require(not self.in_spawn, "previous attempt has no result")
            self.attempts += 1
            self.in_spawn = True
        elif kind == "spawn_result":
            spawn = row["spawn"]
            require(self.in_spawn == (spawn != "setup_failed"), "unpaired spawn result")
            require((row["child_pid"] is not None) == (spawn == "started"), "inconsistent spawn PID")
            self.in_spawn = False
            self.spawn = spawn
            self.child_pid = row["child_pid"]
        elif kind == "chrome":
            self.chrome(row)
        elif kind == "end":
            self.finish(row)
        else:
            raise ValueError("duplicate start record")

    def chrome(self, row):
        require(self.start["entry"] == "chrome" and not self.window_ended, "unexpected Chrome observation")
        require(self.child_pid == row["instance_pid"] and self.chrome_pid in (None, row["instance_pid"]),
                "Chrome instance changed")
        self.chrome_pid = row["instance_pid"]
        kind = row["kind"]
        if "page" in row:
            verify_page(row, self.pages)
        if kind == "observation_started":
            require(self.window == "not_observed", "unexpected Chrome observation start")
            self.window = "observed"
        elif kind == "observation_lost":
            require(self.window != "lost", "duplicate Chrome observation loss")
            self.window = "lost"
        elif kind == "observation_ended":
            self.window_ended = True
        else:
            require(self.window != "lost", "Chrome events after observation loss")

    def finish(self, row):
        require(not self.in_spawn and row["spawn_attempts"] == self.attempts and row["spawn"] == self.spawn,
                "terminal spawn summary mismatch")
        require(row["generation"] == self.generation, "terminal generation mismatch")
        for key in ("round", "outcome"):
            require(row[key] == (None if self.launch_round is None else self.launch_round[key]),
                    "terminal launch round mismatch")
        require(self.chrome_pid is None or self.window_ended, "missing Chrome observation end")
        self.end = row

    def summary(self):
        return {"entry": self.start["entry"], "spawn_attempts": self.attempts, "spawn": self.spawn,
                "exit_code": self.end["exit_code"], "chrome_window": self.window}


def read_evidence(blob):
    require(len(blob) <= MAX_BYTES, "evidence exceeds byte limit")
    evidence = Evidence()
    line = offset = 0
    last = None
    for line, raw in enumerate(io.BytesIO(blob), 1):
        if not raw.endswith(b"\n"):
            raise location_error(line, offset, "truncated JSONL line", last)
        try:
            row = json.loads(raw.decode("utf-8"))
            require(isinstance(row, dict), "expected a JSON object")
            evidence.apply(row, line)
        except ValueError as error:
            reason = error.msg if isinstance(error, json.JSONDecodeError) else str(error)
            if isinstance(error, UnicodeError):
                reason = "invalid UTF-8"
            raise location_error(line, offset, reason, last) from None
        if "utc_ms" in row:
            last = (line, row["utc_ms"])
        offset += len(raw)
    if evidence.end is None:
        raise location_error(line + 1, offset, "missing terminal record at EOF", last)
    return evidence.summary()


def verify_page(row, pages):
    page, kind = row["page"], row["kind"]
    require(integer(page), "invalid Chrome page ordinal")
    require(kind not in BROWSER_MARKERS, "browser-wide observation marker has a page ordinal")
    if page == 0:
        require(kind not in PAGE_MARKERS and kind != "page_target_created", "unexpected primary page marker")
    elif kind in ("page_target_created", "page_target_discovered"):
        require(page not in pages, "duplicate Chrome page ordinal")
        pages[page] = "pending"
    else:
        state = pages.get(page)
        require(state in ("pending", "observed"), "event for unknown or ended Chrome page")
        if kind == "page_observation_started":
            require(state == "pending", "duplicate Chrome page subscription")
            pages[page] = "observed"
        elif kind in ("page_observation_ended", "page_observation_unavailable"):
            require(kind != "page_observation_ended" or state == "observed", "page ended before subscription")
            pages[page] = "ended"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--chrome-window", action="store_true",
                        help="require subscription readiness and no detected pipe loss")
    args = parser.parse_args()
    try:
        with args.file.open("rb") as f:
            result = read_evidence(f.read(MAX_BYTES + 1))
        if args.chrome_window:
            require(result["chrome_window"] == "observed", "Chrome stream unobserved or lost")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"INVALID evidence: {exc}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
