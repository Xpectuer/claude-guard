#!/usr/bin/env python3
"""Prepare a field run and index its evidence. Never enables filtering or changes PAC."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from uuid import uuid4

LAB = Path(__file__).resolve().parents[1] / "desktop-pac-lab"
# Every scenario also requires evidence of a real stimulus and an independently
# calibrated observation window. A missing log cannot prove that traffic stopped.
COMMON = ("identity", "flow-verdict", "egress", "receiver", "stimulus", "calibration")
CASES = {
    "normal": ("pac-200", "managed-connect", "matched-exit"),
    "cold-503": ("cold-cache", "pac-503", "deny", "restored-connect"),
    "port-occupied": ("listener-owner-change", "replacement-counter", "deny"),
    "filter-exit": ("provider-exit", "independent-enforcement", "recovery"),
    "existing-tcp-quic": ("tcp-before-after", "quic-before-after", "revocation"),
    "network-change": ("interfaces-before-after", "handover-window", "recovery"),
    "wake": ("sleep-wake-times", "first-flow", "recovery"),
    "early-boot": ("observer-before-boot", "boot-to-first-flow", "policy-load-time"),
}


def emit(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def prepare(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    emit(root / "run.json", {
        "run": str(uuid4()), "macos_build": "", "desktop_version": "",
        "entry": "", "domain_list_version": "", "candidate_sha": "",
    })
    for case in CASES:
        (root / case).mkdir()
        emit(root / case / "records.json", {key: [] for key in COMMON + CASES[case]})


def inspect(root):
    meta = json.loads((root / "run.json").read_text())
    gaps = [k for k in ("run", "macos_build", "desktop_version", "entry",
                         "domain_list_version", "candidate_sha") if not meta.get(k)]
    results = {}
    for case, specific in CASES.items():
        folder = (root / case).resolve()
        refs = json.loads((folder / "records.json").read_text())
        files, missing = {}, []
        for kind in COMMON + specific:
            paths = refs.get(kind)
            if not isinstance(paths, list) or not paths:
                missing.append(kind)
                continue
            for rel in paths:
                if not isinstance(rel, str) or Path(rel).is_absolute():
                    missing.append(kind)
                    continue
                path = (folder / rel).resolve()
                if (not path.is_relative_to(folder) or not path.is_file()
                        or path.name == "records.json" or path.stat().st_size == 0):
                    missing.append(kind)
                    continue
                name = str(path.relative_to(folder))
                if name not in files:
                    digest = hashlib.sha256()
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    files[name] = digest.hexdigest()
        results[case] = {"status": "未验" if missing or gaps else "待 QA 判读",
                         "missing": missing, "sha256": files}
    print(json.dumps({"run": meta, "missing_metadata": gaps, "cases": results},
                     ensure_ascii=False, indent=2))
    return 2 if any(row["status"] == "未验" for row in results.values()) else 0


def fixture(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    results = {}
    for case, test in [("normal", "test_forward"), ("cold-503", "test_cold")]:
        with (root / (case + ".log")).open("xb") as output:
            result = subprocess.run([sys.executable, "-B", "-m", "unittest", "-v",
                                     "test_guest.Controls." + test],
                                    cwd=LAB, stdout=output, stderr=subprocess.STDOUT,
                                    timeout=45, check=False)
        results[case] = {"scope": "回环夹具", "exit": result.returncode}
    with socket.socket() as first, socket.socket() as other:
        first.bind(("127.0.0.1", 0))
        first.listen()
        try:
            other.bind(first.getsockname())
        except OSError as error:
            occupied = error.errno == errno.EADDRINUSE
        else:
            occupied = False
    results["port-occupied"] = {"scope": "仅验证端口占用", "exit": 0 if occupied else 1}
    emit(root / "fixture.json", {
        "controls": results,
        "field_acceptance": {case: "未验" for case in CASES},
    })
    print(root / "fixture.json")
    return int(any(row["exit"] for row in results.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "inspect", "fixture"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    sys.exit({"prepare": prepare, "inspect": inspect, "fixture": fixture}[args.action](args.directory))
