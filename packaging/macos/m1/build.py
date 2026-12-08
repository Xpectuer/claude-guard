#!/usr/bin/env python3
"""Build private BOM component and an external, release-pinned verifier."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import runpy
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
    trust = tmp / "trust.o"
    run("xcrun","clang","-arch","arm64","-mmacosx-version-min=13","-c",SOURCE / "trust.c","-o",trust)
    run(*swift, "-import-objc-header", SOURCE / "trust.h", SOURCE / "main.swift", SOURCE / "observation.swift", trust,"-o", binary)
    obj = tmp / "identity.o"
    run("xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=13", "-c", SOURCE / "identity.c", "-o", obj)
    runpy.run_path(str(SOURCE / "driver-image/build.py"))["build_driver"](out / "guest-driver")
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
    install_id = tmp / "install-id.o"
    run("xcrun","clang","-arch","arm64","-mmacosx-version-min=13","-c",SOURCE / "upgrade/identity.c","-o",install_id)
    release = runpy.run_path(str(SOURCE / "upgrade/build.py"))["release"](version,payload,identity)
    first_pins = tmp / "first-pins.swift"
    first_pins.write_text("let newRelease = " + release + "\nlet oldRelease = newRelease\nlet oldUsesImage = false\n")
    run(*swift,"-import-objc-header",SOURCE / "trust.h",SOURCE / "fresh/main.swift",SOURCE / "fresh/first.swift",SOURCE / "upgrade/model.swift",SOURCE / "verifier/receipt.swift",
        first_pins,trust,install_id,"-o",scripts / "first-install")
    for name in ["preinstall", "postinstall"]:
        text = (SOURCE / name).read_text()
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
    runpy.run_path(str(SOURCE / "wrapper.py"))["build"](out,pkg.name,version)
    shutil.copy(SOURCE / "capture", out)
    shutil.copytree(SOURCE / "login-writer",out / "login-writer")
    (out / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out)}\n" for p in sorted(out.rglob("*")) if p.is_file()))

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
        temp = Path(d)
        if a.previous is None:
            build(dest,temp,a.version,None)
        else:
            previous = a.previous.resolve()
            old = json.loads((previous / "pins.json").read_bytes())["version"]
            if not re.fullmatch(r"\d+\.\d+\.\d+",old) or tuple(map(int,old.split("."))) >= tuple(map(int,a.version.split("."))):
                raise ValueError("upgrade must follow an earlier explicit release")
            fresh = temp / "fresh"
            fresh.mkdir()
            inputs = temp / "inputs"
            inputs.mkdir()
            build(fresh,inputs,a.version,None)
            stage = temp / "transaction"
            stage.mkdir()
            outputs = temp / "upgrade-output"
            outputs.mkdir()
            sources = []
            for version, directory in [(old,previous),(a.version,fresh)]:
                pkg = directory / "ClaudeGuard-Recovery.pkg"
                sources.append((version,directory,pkg,hashlib.sha256(pkg.read_bytes()).hexdigest()))
            generator = runpy.run_path(str(SOURCE / "upgrade/build.py"))
            generator["build"](None,outputs,stage,sources=sources)
            normal = outputs / "normal"
            original_name = next(normal.glob("*.pkg")).name
            for path in normal.iterdir():
                if path.name != "SHA256SUMS":
                    shutil.copy(path,dest / ("ClaudeGuard-Recovery.pkg" if path.name == original_name else path.name))
            runpy.run_path(str(SOURCE / "wrapper.py"))["build"](dest,"ClaudeGuard-Recovery.pkg",a.version)
            for item in outputs.iterdir():
                if item.is_dir() and item != normal: shutil.copytree(item,dest / item.name)
                if item.is_file() and item.name != "SHA256SUMS": shutil.copy(item,dest)
            for name in ["M0勘误.md","复验.md"]: shutil.copy(SOURCE / name,dest)
            shutil.copytree(SOURCE / "login-writer",dest / "login-writer")
            generator["seal"](dest)
