"""Compile a verifier only from byte-pinned, previously delivered release metadata."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parent
PINS = {
    "1.0.1": "020dcc8ec5520e02687768c6cf8994cf96687763a684b8ceac81b669f2ecccc3",
    "1.1.0": "c565747be429a55eb9e5a189ade834a4269b3927febfe98fb2fc80c937b914b8",
    "1.1.1": "a494703331e4e1b0253e110bff5fa6dfcf62d344e444e755f3bae32ca28a786d",
}
def compile_verifier(pins, version, output, *, owned_runtime=False):
    if hashlib.sha256(pins.read_bytes()).hexdigest() != PINS[version]:
        raise ValueError("frozen pins differ for " + version)
    compile_metadata(json.loads(pins.read_bytes()),output,owned_runtime=owned_runtime)

def compile_metadata(metadata, output, *, owned_runtime=False):
    with tempfile.TemporaryDirectory() as tmp:
        temp = Path(tmp)
        constants = temp / "pins.swift"
        constants.write_text("\n".join(f"let {k} = {json.dumps(v)}" for k, v in metadata.items()))
        obj = temp / "identity.o"
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=13", "-c",
                        src.parent / "identity.c", "-o", obj], check=True)
        subprocess.run(["xcrun", "swiftc", *(["-D", "OWNED_RUNTIME"] if owned_runtime else []), "-O", "-target", "arm64-apple-macos13", src / "main.swift",
                        src / "receipt.swift", constants, obj, "-o", output], check=True)
