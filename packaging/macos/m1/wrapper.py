"""Build the privileged entry after its package and verifier are final."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent

def build(directory, package, version):
    def sha(name):
        return hashlib.sha256((directory / name).read_bytes()).hexdigest()
    fixed = "/Library/PrivilegedHelperTools/com.claudeguard.install-" + version
    constants = {"DIR":fixed, "PACKAGE":fixed + "/" + package, "PACKAGE_SHA":sha(package),
                 "VERIFY_SHA":sha("verify-release")}
    if (directory / "installer-transaction").exists():
        constants["FINALIZE_SHA"] = sha("installer-transaction")
    with tempfile.TemporaryDirectory() as tmp:
        header = Path(tmp) / "wrapper-pins.h"
        header.write_text("".join(f"#define {k} {json.dumps(v)}\n" for k,v in constants.items()))
        subprocess.run(["xcrun","clang","-Wno-deprecated-declarations","-arch","arm64","-mmacosx-version-min=13",
                        "-I",tmp,ROOT / "install-verified.c",ROOT / "trust.c","-o",directory / "install-verified"],check=True)
