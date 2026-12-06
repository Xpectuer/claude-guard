#!/usr/bin/env python3
"""Build private BOM component and an external, release-pinned verifier."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent
PACKAGE = "com.claudeguard.pkg.recovery"
LABEL = "com.claudeguard.recovery"
ROOT = "/Library/Application Support/ClaudeGuardRecovery"
PLIST = f"/Library/LaunchDaemons/{LABEL}.plist"

def run(*cmd):
    subprocess.run(cmd, check=True)

def build(out, tmp, version, previous):
    location = f"{ROOT}/{version}"
    payload, scripts = tmp / "payload", tmp / "scripts"
    payload.mkdir()
    scripts.mkdir()
    binary = payload / "recovery"
    swift = ["xcrun", "swiftc", "-O", "-target", "arm64-apple-macos13"]
    run(*swift, SOURCE / "main.swift", "-o", binary)
    obj = tmp / "identity.o"
    run("xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=13", "-c", SOURCE / "identity.c", "-o", obj)
    run(*swift, "-D", "GUEST", SOURCE / "main.swift", SOURCE / "guest.swift", obj, "-o", out / "guest-driver")
    job = {"Label": LABEL, "ProgramArguments": [location + "/recovery", "resident"],
           "RunAtLoad": True, "KeepAlive": True, "ProcessType": "Background"}
    (payload / "job.plist").write_bytes(plistlib.dumps(job))
    details = subprocess.check_output(["/usr/bin/codesign", "-dvvv", binary], stderr=subprocess.STDOUT)
    identity = dict(package=PACKAGE, version=version, location=location,
                    executable=location + "/recovery", sha=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    plistSha=hashlib.sha256((payload / "job.plist").read_bytes()).hexdigest(),
                    cdhash=re.search(rb"^CDHash=([0-9a-f]{40})$", details, re.M)[1].decode())
    constants = tmp / "pins.swift"
    constants.write_text("\n".join(f"let {k} = {json.dumps(v)}" for k, v in identity.items()))
    run(*swift, SOURCE / "verifier/main.swift", SOURCE / "verifier/receipt.swift", constants, obj, "-o", payload / "verify")
    shutil.copy(payload / "verify", out / "verify-release")
    previous_version = "unsupported"
    if previous:
        previous_version = json.loads((previous / "pins.json").read_text())["version"]
        if not re.fullmatch(r"\d+\.\d+\.\d+", previous_version) or tuple(map(int, previous_version.split("."))) >= tuple(map(int, version.split("."))):
            raise ValueError("Upgrade must pin an older trusted release")
        shutil.copy(previous / "verify-release", scripts / "verify-prior")
    for name in ["preinstall", "postinstall"]:
        text = (SOURCE / name).read_text().replace("@VERSION@", version).replace("@OLD@", previous_version)
        script = scripts / name
        script.write_text(text)
        script.chmod(0o755)
    pkg = out / "ClaudeGuard-Recovery.pkg"
    run("/usr/bin/pkgbuild", "--root", payload, "--install-location", location,
        "--identifier", PACKAGE, "--version", version, "--ownership", "recommended",
        "--scripts", scripts, pkg)
    expand = tmp / "expand"
    run("/usr/sbin/pkgutil", "--expand", pkg, expand)
    listing = subprocess.check_output(["/usr/bin/lsbom", "-s", expand / "Bom"]).decode().splitlines()
    assert set(listing) == {".", "./recovery", "./verify", "./job.plist"}, listing
    (out / "pins.json").write_text(json.dumps(identity, indent=2) + "\n")
    shutil.copy(SOURCE / "复验.md", out)
    shutil.copy(SOURCE / "M0勘误.md", out)
    shutil.copy(SOURCE / "control.py", out)
    shutil.copy(SOURCE / "install-verified", out)
    shutil.copy(SOURCE / "capture", out)
    (out / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(out.iterdir())))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--previous", type=Path, help="trusted earlier build directory for upgrades")
    a = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", a.version):
        parser.error("expected numeric three-part version")
    dest = a.output.resolve()
    dest.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as d:
        build(dest, Path(d), a.version, a.previous)
