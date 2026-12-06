#!/usr/bin/env python3
"""Repack frozen installers, replacing only the two release verification programs."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
compile_verifier = runpy.run_path(str(ROOT / "verifier/pinned.py"))["compile_verifier"]
qa = runpy.run_path(str(ROOT / "qa-rollback/build.py"))
LISTS = {
    "1.1.0": "82745959fce3f9e420a4f22415c440584a73a7c44b5551ff1a6802c50d8d5e09",
    "1.1.1": "4bc6590fc628356fb4d5e76e532d3979aba1e09a31f468500e432fe286e5bd17",
}

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def seal(directory):
    (directory / "SHA256SUMS").write_text("".join(
        f"{digest(p)}  {p.relative_to(directory)}\n" for p in sorted(directory.rglob("*")) if p.is_file()))

def repack(version, original, prior, current, out, tmp):
    if digest(original / "SHA256SUMS") != LISTS[version]:
        raise ValueError("Unrecognized release: " + version)
    subprocess.run(["/usr/bin/shasum", "-a", "256", "-c", "SHA256SUMS"], cwd=original, check=True)
    source = original / "ClaudeGuard-Recovery.pkg"
    tree, check = tmp / ("source-" + version), tmp / ("check-" + version)
    subprocess.run(["pkgutil", "--expand-full", source, tree], check=True)
    before = qa["manifest"](tree)
    shutil.copyfile(prior, tree / "Scripts/verify-prior")
    shutil.copyfile(current, tree / "Payload/verify")
    name = "ClaudeGuard-Recovery-" + version + "-R2.pkg"
    pkg = out / name
    meta = ET.parse(tree / "PackageInfo").getroot()
    subprocess.run(["pkgbuild", "--root", tree / "Payload", "--scripts", tree / "Scripts",
                    "--identifier", meta.attrib["identifier"], "--version", version, "--ownership", "recommended",
                    "--install-location", meta.attrib["install-location"], pkg], check=True)
    subprocess.run(["pkgutil", "--expand-full", pkg, check], check=True)
    after = qa["manifest"](check)
    names = {k for k in before if k.startswith(("Payload/", "Scripts/"))}
    assert names == {k for k in after if k.startswith(("Payload/", "Scripts/"))}
    assert {k for k in names if before[k] != after[k]} == {"Scripts/verify-prior", "Payload/verify"}
    assert digest(check / "Scripts/verify-prior") == digest(prior) and digest(check / "Payload/verify") == digest(current)
    checked_meta = ET.parse(check / "PackageInfo").getroot()
    for key in ["identifier", "version", "install-location"]:
        assert checked_meta.attrib[key] == meta.attrib[key]
    assert subprocess.check_output(["lsbom", "-s", tree / "Bom"]) == subprocess.check_output(["lsbom", "-s", check / "Bom"])
    for resource in ["pins.json", "capture", "control.py", "guest-driver", "复验.md", "M0勘误.md"]:
        shutil.copy(original / resource, out)
    shutil.copy(current, out / "verify-release")
    wrapper = out / "install-verified"
    wrapper.write_text((ROOT / "install-verified").read_text().replace("ClaudeGuard-Recovery.pkg", name))
    wrapper.chmod(0o755)
    (out / "revision.json").write_text(json.dumps({
        "build": "receipt-R2", "source": digest(source), "revised": digest(pkg),
        "pins": digest(out / "pins.json"), "before": before, "after": after}, indent=2) + "\n")
    seal(out)
    return pkg

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("frozen_releases", type=Path)
    parser.add_argument("previous_101_pins", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    dest = args.output.resolve()
    dest.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        prior = tmp / "verify-1.0.1"
        compile_verifier(args.previous_101_pins, "1.0.1", prior)
        for version in LISTS:
            original = args.frozen_releases.resolve() / version
            current = tmp / ("verify-" + version)
            compile_verifier(original / "pins.json", version, current)
            out = dest / (version + "-R2")
            out.mkdir()
            candidate = repack(version, original, prior, current, out, tmp)
            prior = current
        fault = dest / "QA-ONLY-R2"
        fault.mkdir()
        qa_tmp = tmp / "fault"
        qa_tmp.mkdir()
        qa["build"](candidate, fault, qa_tmp, digest(candidate), "QA-ONLY-Reject-New-Bootstrap-R2.pkg")
        assert digest(fault / "verify-1.1.0") == digest(dest / "1.1.0-R2/verify-release")
    shutil.copy(ROOT / "receipt-r2/复验起点.md", dest)
    seal(dest)

if __name__ == "__main__":
    main()
