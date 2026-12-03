"""Audit the rendered startup through its UID guard in an ordinary macOS process."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
PROFILE = """(version 1)(allow default)
(deny file-write*)(allow file-write* (literal "/dev/null"))
(deny network*)(deny signal)(deny process-exec)
(allow process-exec (literal "/bin/bash") (literal "/usr/bin/id"))"""
# A dedicated descriptor survives stderr redirection. functrace also observes
# commands inside functions and command substitutions, including failed lookups.
OBSERVER = """exec 3>&1
set -T
trap 'printf "%s\\0%s\\0" "$PATH" "$BASH_COMMAND" >&3' DEBUG
"""
GUARD = 'if [ "$(/usr/bin/id -u)" -ne 0 ]; then'
DIAGNOSTICS = {
    "preinstall": "ERROR: preinstall must run as root",
    "postinstall": "ERROR: postinstall must run as root",
    "uninstall.sh": "ERROR: uninstall.sh must be run with root privileges (e.g., sudo /bin/bash uninstall.sh)",
}


def observe(name, script, scratch):
    result = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", PROFILE, "/bin/bash", "--noprofile", "--norc",
         "-c", OBSERVER + script, name],
        cwd=scratch, env={"PATH": str(scratch), "LC_ALL": "C"},
        capture_output=True, timeout=15, check=False,
    )
    # Only these shell operations, the rendered-key function and /usr/bin/id
    # occur before denial. An indirect or unrecognized command fails the audit.
    records = result.stdout.decode().split("\0")
    if records.pop() or len(records) % 2:
        raise AssertionError(f"{name}: incomplete command trace")
    unexpected = []
    uid_reads = 0
    for path, command in zip(records[::2], records[1::2]):
        words = shlex.split(command)
        while words and re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", words[0]):
            words.pop(0)
        if not words or words[0] in {
            "set", "export", "local", "printf", "echo", "[", ":", "exit", "return",
            "resolve_trusted_admin_pubkey_b64",
        }:
            continue
        if words == ["/usr/bin/id", "-u"] and path == SYSTEM_PATH:
            uid_reads += 1
        else:
            unexpected.append(words[0])
    if result.returncode != 1 or result.stderr.decode() != DIAGNOSTICS[name] + "\n":
        raise AssertionError(f"{name}: unexpected denial (exit={result.returncode})")
    if uid_reads != 1:
        raise AssertionError(f"{name}: observed {uid_reads} trusted UID reads")
    return unexpected


def main(rendered):
    if os.geteuid() == 0:
        raise SystemExit("UID guard audit requires an ordinary user")
    with tempfile.TemporaryDirectory() as scratch:
        # Observe a harmless lookup for an absent name. No replacement executable
        # is created. Both the command's failure and its stderr are discarded.
        missing = "cg_missing_observer_control"
        control = (f'PATH="{SYSTEM_PATH}"\nexport PATH\n'
                   f'{missing} 2>/dev/null || :\n{GUARD}\n'
                   f'echo "{DIAGNOSTICS["preinstall"]}" >&2\nexit 1\nfi\n')
        if observe("preinstall", control, scratch) != [missing]:
            raise AssertionError("observer failed to detect the swallowed lookup")
        print("PASS uid_guard_observer_control unexpected_lookups=1")
        for name in DIAGNOSTICS:
            lines = (rendered / name).read_text(encoding="utf-8").splitlines()
            start = lines.index(GUARD)
            end = lines.index("fi", start + 1)
            startup = "\n".join(lines[:end + 1]) + "\n"
            if observe(name, startup, scratch):
                raise AssertionError(f"{name}: unexpected command through UID guard")
            print(f"PASS uid_guard_{name} exit=1 diagnostic=matched trusted_id=1 unexpected_lookups=0")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
