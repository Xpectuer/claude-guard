#!/usr/bin/env python3
"""Derive an isolated negative-test package from the exact issued M1.1.1 package."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

PIN = "a46f04146174081ce93e45f3e53994ef13f600aba10c90fa936bdfd1aec7a4d3"
ROOT = Path(__file__).resolve().parent
CMD = '/bin/launchctl bootstrap system "$job"'
BROKEN = b'<?xml version="1.0"?>\n<plist version="1.0"><dict><key>Label</key>\n'
GUARD = '''case "$(/usr/sbin/sysctl -n hw.model)" in VirtualMac*) ;; *) exit 77;; esac
[ "$3" = / ] || exit 77
# QA upgrade only; reject a fresh or foreign install before extracting files.
"$(dirname "$0")/verify-prior"
'''
TRACE = '''trace_bootstrap() {
    phase=$1
    echo "M1_QA begin phase=$phase job=$job" >&2
    /usr/bin/stat -f 'M1_QA file=%N dev=%d ino=%i' "$job" >&2
    /usr/bin/shasum -a 256 "$job" >&2
    rc=0
    /bin/launchctl bootstrap system "$job" || rc=$?
    echo "M1_QA end phase=$phase actual_launchctl_rc=$rc" >&2
    return "$rc"
}
'''

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def manifest(tree):
    return {str(p.relative_to(tree)): sha(p) for p in sorted(tree.rglob("*")) if p.is_file()}

def contents(tree, names):
    return {name: (tree / name).read_text() for name in names}

def build(source, out, tmp, expected=PIN, filename="QA-ONLY-Reject-New-Bootstrap.pkg"):
    if sha(source) != expected:
        raise ValueError("Input differs from the frozen 1.1.1 release")
    tree, check = tmp / "original", tmp / "rebuilt"
    subprocess.run(["/usr/sbin/pkgutil", "--expand-full", source, tree], check=True)
    names = ["Payload/job.plist", "Scripts/preinstall", "Scripts/postinstall"]
    before = contents(tree, names)
    old_manifest = manifest(tree)
    (tree / names[0]).write_bytes(BROKEN)
    pre = before[names[1]]
    assert pre.count("set -eu\n") == 1
    (tree / names[1]).write_text(pre.replace("set -eu\n", "set -eu\n" + GUARD))
    post = before[names[2]]
    assert post.count(CMD) == 2 and post.count(CMD + "; fi") == 1
    post = post.replace(CMD + "; fi", "trace_bootstrap prior; fi")
    post = post.replace(CMD, "trace_bootstrap candidate")
    post = post.replace("set -eu\n", "set -eu\n" + TRACE)
    (tree / names[2]).write_text(post)
    after = contents(tree, names)
    diff = "".join(line for name in names for line in difflib.unified_diff(
        before[name].splitlines(True), after[name].splitlines(True), "frozen/" + name, "qa/" + name))
    pkg = out / filename
    subprocess.run(["/usr/bin/pkgbuild", "--root", tree / "Payload", "--scripts", tree / "Scripts",
                    "--install-location", "/Library/Application Support/ClaudeGuardRecovery/1.1.1",
                    "--identifier", "com.claudeguard.pkg.recovery", "--version", "1.1.1",
                    "--ownership", "recommended", pkg], check=True)
    subprocess.run(["/usr/sbin/pkgutil", "--expand-full", pkg, check], check=True)
    for d in ["Payload", "Scripts"]:
        assert manifest(tree / d) == manifest(check / d), d
        assert {p for p, h in manifest(check / d).items() if h != old_manifest[d + "/" + p]} == {
            Path(name).name for name in names if name.startswith(d + "/")}
    bom = subprocess.check_output(["/usr/bin/lsbom", "-s", check / "Bom"]).decode().splitlines()
    assert set(bom) == {".", "./job.plist", "./verify", "./recovery"}
    for name in ["preinstall", "postinstall"]:
        subprocess.run(["/bin/sh", "-n", check / "Scripts" / name], check=True)
    assert subprocess.run(["/usr/bin/plutil", "-lint", check / "Payload/job.plist"],
                          stdout=subprocess.DEVNULL).returncode != 0
    meta = ET.parse(check / "PackageInfo").getroot()
    original = ET.parse(tree / "PackageInfo").getroot()
    for k in ["identifier", "version", "install-location"]:
        assert meta.get(k) == original.get(k)
    shutil.copy(check / "Scripts/verify-prior", out / "verify-1.1.0")
    (out / "回退复验.md").write_text((ROOT / "回退复验.md").read_text().replace("QA-ONLY-Reject-New-Bootstrap.pkg", filename))
    (out / "qa.diff").write_text(diff)
    (out / "manifest.json").write_text(json.dumps({
        "source_package": expected, "qa_package": sha(pkg), "before": old_manifest,
        "after": manifest(check), "private_bom": bom}, indent=2) + "\n")
    (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(out.iterdir())))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("frozen_pkg", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as directory:
        build(args.frozen_pkg.resolve(), args.output.resolve(), Path(directory))
