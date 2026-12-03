"""Select packaging jobs from both sides of the full event diff."""

import json
import os
from pathlib import Path
import re
import subprocess


def platforms(path):
    # These tests and the standalone teamkey CLI are not linked by either
    # installer. Keep build scripts, manifests and unknown inputs conservative.
    if (path.endswith(b".rs") and path.startswith((
        b"crates/teamkey-gen/src/", b"crates/teamkey-gen/tests/",
        b"crates/guard-service/tests/",
    ))) or path == b"apps/desktop/test/frontend.test.mjs":
        return set()
    if path.startswith(b"packaging/macos/"):
        return {"macos"}
    # macOS lifecycle builds guard-service, but does not consume the desktop
    # frontend or Tauri binary. Windows embeds both in its installer.
    if path.startswith((b"packaging/windows/", b"apps/desktop/frontend/",
                        b"apps/desktop/src-tauri/src/", b"apps/desktop/src-tauri/icons/")):
        return {"windows"}
    return {"macos", "windows"}


def changed_paths(event_name, event, head):
    if event_name == "pull_request":
        base = event["pull_request"]["base"]["sha"]
        if event["pull_request"]["head"]["sha"] != head:
            raise ValueError("unexpected PR checkout")
    elif event_name == "push":
        base = event["before"]
        if event["after"] != head:
            raise ValueError("unexpected push checkout")
    else:
        raise ValueError("event has no comparison base")
    if not re.fullmatch("[0-9a-f]{40}", base) or base == "0" * 40:
        raise ValueError("invalid comparison base")
    if event_name == "pull_request":
        bases = subprocess.check_output(["git", "merge-base", "--all", base, head]).splitlines()
        if len(bases) != 1:
            raise ValueError("ambiguous merge base")
        base = bases[0].decode("ascii")
    # Treat renames as deletion plus addition. NUL separation preserves
    # newlines and undecodable bytes in tracked filenames.
    diff = subprocess.check_output(["git", "diff", "--name-only", "--no-renames",
                                    "-z", base, head, "--"])
    return diff.split(b"\0")[:-1]


def main():
    try:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        paths = changed_paths(os.environ["GITHUB_EVENT_NAME"],
                              json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()), head)
        selected = set().union(*(platforms(path) for path in paths))
        print(f"Compared {len(paths)} changed paths at {head}")
    except (KeyError, ValueError, TypeError, OSError, subprocess.CalledProcessError) as error:
        print(f"Running both packaging checks: {error}")
        selected = {"macos", "windows"}
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for platform in ("macos", "windows"):
            line = f"{platform}={str(platform in selected).lower()}"
            print(line)
            print(line, file=output)


if __name__ == "__main__":
    main()
