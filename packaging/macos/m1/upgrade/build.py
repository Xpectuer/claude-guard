#!/usr/bin/env python3
"""Build the separately issued 1.1.1-R3 upgrade, QA refusal, and stable repair application."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import plistlib
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
SWIFT = ["xcrun", "swiftc", "-O", "-target", "arm64-apple-macos13", "-import-objc-header", BASE / "trust.h"]
APP = "Claude Guard 修复.app"
RELEASES = {
    "1.1.0": "6f4faa3b00a7a51e42e4882850dc7d93cc30832920f5961a592cd50537c90a1f",
    "1.1.1": "91a758ba237b18b82a8d42982e1752da02fc20f521d31be222cba6d428343bce",
}
PINNED = runpy.run_path(str(BASE / "verifier/pinned.py"))

def run(*args):
    subprocess.run(args, check=True)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def seal(directory):
    (directory / "SHA256SUMS").write_text("".join(
        f"{sha(p)}  {p.relative_to(directory)}\n" for p in sorted(directory.rglob("*")) if p.is_file()))

def script(path, text):
    path.write_text("#!/bin/sh\nset -eu\n" + text + "\n")
    path.chmod(0o755)

def release(version, tree, pins):
    files = {p.name: sha(p) for p in sorted(tree.iterdir())}
    assert set(files) == {"verify", "job.plist", "recovery"}
    return 'Release(version:%s,files:[%s],cdhash:%s)' % (
        json.dumps(version), ",".join(f'"{name}":"{value}"' for name, value in files.items()), json.dumps(pins["cdhash"]))

def build(bundle, out, tmp, *, sources=None):
    trees, pins, origins = {}, {}, {}
    if sources is None:
        sources = [(version, bundle / (version + "-R2"),
                    bundle / (version + "-R2") / f"ClaudeGuard-Recovery-{version}-R2.pkg", expected)
                   for version, expected in RELEASES.items()]
        for version, original, _, _ in sources:
            if sha(original / "pins.json") != PINNED["PINS"][version]:
                raise ValueError("frozen pins differ")
    old, new = [row[0] for row in sources]
    for version, original, pkg, expected in sources:
        if sha(pkg) != expected:
            raise ValueError("input package checksum differs: " + version)
        tree = tmp / version
        run("pkgutil", "--expand-full", pkg, tree)
        flat = tree / "Payload"
        if (flat / "image").is_dir():
            if set(p.name for p in flat.iterdir()) != {"image"}:
                raise ValueError("mixed payload layouts: " + version)
            trees[version] = flat / "image"
        else:
            trees[version] = flat
        pins[version] = json.loads((original / "pins.json").read_bytes())
        origins[version] = original
        if pins[version]["version"] != version or sha(trees[version] / "recovery") != pins[version]["sha"] or sha(trees[version] / "job.plist") != pins[version]["plistSha"]:
            raise ValueError("input payload differs from pins: " + version)
    nested = trees[old].name == "image"
    app_name = f"Claude Guard 修复 {new}.app" if nested else APP
    resource_path = f"/Library/PrivilegedHelperTools/com.claudeguard.repair-{new}"
    tool_id = "com.claudeguard.pkg.repairtools" + ("." + new if nested else "")
    prefix = "M1-R3" + ("-" + old + "-" + new if nested else "")
    app = tmp / app_name
    resources = app / "Contents/Resources"
    macos = app / "Contents/MacOS"
    resources.mkdir(parents=True)
    macos.mkdir()
    gui = tmp / "main.swift"
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.claudeguard.recovery.repair" + ("." + new if nested else ""), "CFBundleName": "Claude Guard 修复",
        "CFBundleExecutable": "Recovery", "CFBundlePackageType": "APPL", "CFBundleVersion": "3",
        "CFBundleShortVersionString": "1.0.3", "LSMinimumSystemVersion": "13.0"}))
    PINNED["compile_metadata"](pins[new], trees[new] / "verify", owned_runtime=True)
    obj = tmp / "identity.o"
    run("xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=13", "-c", HERE / "identity.c", "-o", obj)
    trust = tmp / "trust.o"
    run("xcrun","clang","-arch","arm64","-mmacosx-version-min=13","-c",BASE / "trust.c","-o",trust)
    for flavor in ["normal", "qa", "hold"]:
        stage = tmp / flavor
        stage.mkdir()
        image = stage / "payload/image"
        shutil.copytree(trees[new], image)
        if flavor != "normal":
            (image / "job.plist").write_bytes(b'<?xml version="1.0"?><plist><dict><key>Label</key>\n')
        build_id = prefix + {"normal":"", "qa":"-QA", "hold":"-HOLD"}[flavor]
        constants = stage / "constants.swift"
        data = ",\n".join(f'"{p.name}":Data(base64Encoded:"{base64.b64encode(p.read_bytes()).decode()}")!' for p in sorted(image.iterdir()))
        constants.write_text("import Foundation\nlet buildID = " + json.dumps(build_id) +
                             "\nlet oldUsesImage = " + ("true" if nested else "false") +
                             "\nlet oldRelease = " + release(old, trees[old], pins[old]) +
                             "\nlet newRelease = " + release(new, image, pins[new]) +
                             "\nlet embeddedNewFiles: [String:Data] = [" + data + "]\n")
        scripts = stage / "scripts"
        scripts.mkdir()
        common = [HERE / p for p in ["model.swift", "transaction.swift", "repair.swift", "main.swift"]]
        common += [BASE / "verifier/receipt.swift", constants, obj, trust]
        run(*SWIFT, *(["-D","QA_HOLD"] if flavor == "hold" else []), *common, "-o", scripts / "transaction")
        tool = "repair-" + flavor
        run(*SWIFT, "-D", "REPAIR_ONLY", *(["-D","QA_REPAIR_CUT"] if flavor == "hold" else []), *common, "-o", resources / tool)
        gate = ('[ "$3" = / ] || exit 77\n'
                f'check=$(/usr/bin/shasum -a 256 "{resource_path}/{tool}")\n'
                f'[ "${{check%% *}}" = "{sha(resources / tool)}" ] || {{ echo "请先安装本次独立修复工具" >&2; exit 77; }}\n')
        if flavor != "normal":
            gate += 'case "$(/usr/sbin/sysctl -n hw.model)" in VirtualMac*) ;; *) exit 77;; esac\n'
        script(scripts / "preinstall", gate + 'exec "$(dirname "$0")/transaction" prepare')
        script(scripts / "postinstall", '[ "$3" = / ] || exit 77\nexec "$(dirname "$0")/transaction" activate')
        name = f"ClaudeGuard-Recovery-{new}-R3.pkg" if flavor == "normal" else ("QA-ONLY-Reject-New-Bootstrap-R3.pkg" if flavor == "qa" else "QA-ONLY-Hold-For-Repair-R3.pkg")
        dest = out / flavor
        dest.mkdir()
        run("pkgbuild", "--root", image.parent, "--scripts", scripts, "--identifier", "com.claudeguard.pkg.recovery",
            "--version", new, "--install-location", pins[new]["location"], "--ownership", "recommended", dest / name)
        check = stage / "check"
        run("pkgutil", "--expand-full", dest / name, check)
        assert {p.name: sha(p) for p in (check / "Payload/image").iterdir()} == {p.name: sha(p) for p in image.iterdir()}
        assert set(subprocess.check_output(["lsbom","-s",check / "Bom"]).decode().splitlines()) == {
            ".", "./image", "./image/recovery", "./image/verify", "./image/job.plist"}
        assert sha(check / "Scripts/transaction") == sha(scripts / "transaction")
        shutil.copy(image / "verify", dest / "verify-release")
        shutil.copy(scripts / "transaction", dest / "installer-transaction")
        if flavor == "normal":
            for file in ["capture", "control.py", "guest-driver", "pins.json"]:
                shutil.copy(origins[new] / file, dest)
            runpy.run_path(str(BASE / "driver-image/build.py"))["build_driver"](dest / "guest-driver")
            runpy.run_path(str(BASE / "wrapper.py"))["build"](dest,name,new)
        seal(dest)
    entries = [(p.name,resource_path + "/" + p.name,sha(p)) for p in sorted(resources.glob("repair-*"))]
    header = tmp / "repair-pins.h"
    header.write_text("struct pin { const char *name,*path,*sha; };\nstatic const struct pin pins[] = {\n" +
                      ",\n".join("{" + ",".join(map(json.dumps,row)) + "}" for row in entries) + "};\n")
    entry = tmp / "repair-entry"
    run("xcrun","clang","-Wno-deprecated-declarations","-arch","arm64","-mmacosx-version-min=13","-I",tmp,
        HERE / "entry.c",trust,"-o",entry)
    gui.write_text((HERE / "gui.swift.template").read_text().replace("@ENTRY@",resource_path + "/repair-entry").replace("@ENTRY_SHA@",sha(entry)).replace("Claude Guard 修复.app",app_name).replace("M1-R3-QA",prefix + "-QA").replace("M1-R3-HOLD",prefix + "-HOLD"))
    run(*SWIFT, gui, trust, "-o", macos / "Recovery")
    run("codesign", "--force", "--sign", "-", app)
    run("codesign", "--verify", "--strict", "--deep", app)
    run("ditto", "-c", "-k", "--keepParent", app, out / "ClaudeGuard-Readonly-RepairApp-R3.zip")
    tools_scripts = tmp / "tools-scripts"
    tools_scripts.mkdir()
    script(tools_scripts / "preinstall", f'''[ "$3" = / ] || exit 77
[ ! -e "/Applications/{app_name}" ] && [ ! -L "/Applications/{app_name}" ] || {{ echo "修复工具同名入口已存在，先核身份" >&2; exit 77; }}''')
    # PackageKit installs these exact payload bytes into a root-protected tree.
    toolroot = tmp / "tools-payload"
    target = toolroot / resource_path.lstrip("/")
    target.mkdir(parents=True)
    for name,_,_ in entries:
        shutil.copy(resources / name,target)
    shutil.copy(entry,target)
    shutil.copytree(app,toolroot / "Applications" / app_name)
    with (tools_scripts / "preinstall").open("a") as gate:
        gate.write(f'[ ! -e "{resource_path}" ] && [ ! -L "{resource_path}" ] || exit 77\n')
    run("pkgbuild", "--root", toolroot, "--install-location", "/", "--scripts", tools_scripts,
        "--identifier", tool_id, "--version", "1.0.3", "--ownership", "recommended", out / "ClaudeGuard-RepairTools-R3.pkg")
    shutil.copy(HERE / "R3复验.md", out)
    seal(out)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("receipt_r2", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    args.destination.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as d:
        build(args.receipt_r2.resolve(), args.destination.resolve(), Path(d))
