#!/usr/bin/env python3
"""Check a user-connect audit file. A valid stream alone cannot sign a Chrome zero."""

import argparse
import json
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def read_evidence(blob):
    require(0 < len(blob) <= MAX_BYTES and blob.endswith(b"\n"), "missing or truncated evidence")
    records = [json.loads(line) for line in blob.splitlines()]
    start, end = records[0], records[-1]
    require(start["event"] == "start" and end["event"] == "end", "missing start or terminal record")
    entry = start["entry"]
    require(entry in ("chrome", "cli"), "invalid launcher")
    require(start["qa_baseline"] is False, "legacy QA baseline is outside gate acceptance")
    for sequence, row in enumerate(records, 1):
        require(
            row["seq"] == sequence and row["run_id"] == start["run_id"] and row["entry"] == entry,
            "sequence gap or mixed runs",
        )

    generation = None
    launch_round = None
    attempts = 0
    in_spawn = False
    spawn = "not_reached"
    child_pid = None
    chrome_pid = None
    window = "not_observed"
    window_ended = False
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
