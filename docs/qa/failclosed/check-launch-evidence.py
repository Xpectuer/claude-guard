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


def decode_records(blob):
    require(len(blob) <= MAX_BYTES, "evidence exceeds byte limit")
    records = []
    offset = 0
    last = None
    for line, raw in enumerate(io.BytesIO(blob), 1):
        if not raw.endswith(b"\n"):
            raise location_error(line, offset, "truncated JSONL line", last)
        try:
            row = json.loads(raw.decode("utf-8"))
            require(isinstance(row, dict), "expected a JSON object")
            if records:
                require(
                    row.get("seq") == line and row.get("run_id") == records[0].get("run_id")
                    and row.get("entry") == records[0].get("entry"),
                    "sequence gap or mixed runs",
                )
            else:
                require(row.get("event") == "start" and row.get("seq") == 1, "missing start record")
        except ValueError as error:
            reason = error.msg if isinstance(error, json.JSONDecodeError) else str(error)
            if isinstance(error, UnicodeError):
                reason = "invalid UTF-8"
            raise location_error(line, offset, reason, last) from None
        records.append(row)
        milliseconds = row.get("utc_ms")
        if type(milliseconds) is int and -62135596800000 <= milliseconds <= 253402300799999:
            last = (line, milliseconds)
        offset += len(raw)
    if not records or records[-1].get("event") != "end":
        raise location_error(len(records) + 1, offset, "missing terminal record at EOF", last)
    return records


def read_evidence(blob):
    records = decode_records(blob)
    start, end = records[0], records[-1]
    require(start["event"] == "start" and end["event"] == "end", "missing start or terminal record")
    entry = start["entry"]
    require(entry in ("chrome", "cli"), "invalid launcher")
    require(start["qa_baseline"] is False, "legacy QA baseline is outside gate acceptance")
    generation = None
    launch_round = None
    attempts = 0
    in_spawn = False
    spawn = "not_reached"
    child_pid = None
    chrome_pid = None
    window = "not_observed"
    window_ended = False
    pages = {}
    for row in records[1:-1]:
        kind = row["event"]
        if kind == "generation":
            require(generation is None and attempts == 0, "unexpected generation record")
            generation = row["generation"]
        elif kind == "guard_round":
            require(
                generation is not None and launch_round is None and attempts == 0,
                "unexpected launch round",
            )
            launch_round = row
        elif kind == "spawn_attempt":
            require(not in_spawn, "previous attempt has no result")
            attempts += 1
            in_spawn = True
        elif kind == "spawn_result":
            spawn = row["spawn"]
            if spawn == "setup_failed":
                require(not in_spawn, "setup failure recorded after spawn entry")
            else:
                require(in_spawn and spawn in ("started", "failed"), "unpaired spawn result")
            in_spawn = False
            child_pid = row["child_pid"]
        elif kind == "chrome":
            require(entry == "chrome" and not window_ended, "unexpected Chrome observation")
            chrome_pid = row["instance_pid"] if chrome_pid is None else chrome_pid
            require(chrome_pid == row["instance_pid"] == child_pid, "Chrome instance changed")
            if "page" in row:
                verify_page(row, pages)
            if row["kind"] == "observation_started":
                require(window == "not_observed", "unexpected Chrome observation start")
                window = "observed"
            elif row["kind"] == "observation_lost":
                require(window != "lost", "duplicate Chrome observation loss")
                window = "lost"
            elif row["kind"] == "observation_ended":
                window_ended = True
            else:
                require(window != "lost", "Chrome events after observation loss")
        else:
            raise ValueError("unexpected record")

    require(not in_spawn and end["spawn_attempts"] == attempts and end["spawn"] == spawn,
            "terminal spawn summary mismatch")
    require(end["generation"] == generation, "terminal generation mismatch")
    for key in ("round", "outcome"):
        require(end[key] == (None if launch_round is None else launch_round[key]),
                "terminal launch round mismatch")
    require(chrome_pid is None or window_ended, "missing Chrome observation end")
    return {"entry": entry, "spawn_attempts": attempts, "spawn": spawn,
            "exit_code": end["exit_code"], "chrome_window": window}


def verify_page(row, pages):
    page, kind = row["page"], row["kind"]
    require(type(page) is int and page >= 0, "invalid Chrome page ordinal")
    require(kind not in ("observation_started", "observation_lost", "observation_ended"),
            "browser-wide observation marker has a page ordinal")
    if page == 0:
        require(kind not in ("page_target_created", "page_observation_started",
                             "page_observation_ended", "page_observation_unavailable"),
                "unexpected primary page marker")
    elif kind == "page_target_created":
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
