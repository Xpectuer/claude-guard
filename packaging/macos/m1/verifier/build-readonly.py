#!/usr/bin/env python3
"""Build a standalone verifier against the already issued 1.1.0 pins."""
import hashlib
from pinned import compile_verifier
from pathlib import Path
import shutil
import sys

src = Path(__file__).resolve().parent
pins, out = map(Path, sys.argv[1:])
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

if digest(pins) != "c565747be429a55eb9e5a189ade834a4269b3927febfe98fb2fc80c937b914b8":
    raise SystemExit("requires frozen 1.1.0 pins")
out.mkdir(exist_ok=False)
compile_verifier(pins, "1.1.0", out / "verify-release")
shutil.copy(src / "原位复验.md", out)
shutil.copy(pins, out)
(out / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(out.iterdir())))
