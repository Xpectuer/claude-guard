"""Build an ad-hoc QA driver with a detached, build-signed identity ticket."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def build_driver(output):
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        def run(*cmd, **kwargs):
            return subprocess.run(cmd, check=True, **kwargs)
        sign = tmp / "signer"
        run("xcrun", "swiftc", ROOT / "driver-image/sign.swift", "-o", sign)
        key = tmp / "private"
        public = run(sign, "key", key, capture_output=True, text=True).stdout.strip()
        assert len(base64.b64decode(public,validate=True)) == 32
        const = tmp / "public.swift"
        const.write_text(f'let guestBuildKey = "{public}"\n')
        obj = tmp / "identity.o"
        run("xcrun", "clang", "-arch", "arm64", "-mmacosx-version-min=13", "-c", ROOT / "identity.c", "-o", obj)
        trust = tmp / "trust.o"
        run("xcrun","clang","-arch","arm64","-mmacosx-version-min=13","-c",ROOT / "trust.c","-o",trust)
        run("xcrun", "swiftc", "-O", "-target", "arm64-apple-macos13", "-import-objc-header", ROOT / "trust.h", "-D", "GUEST", ROOT / "main.swift",
            ROOT / "observation.swift", ROOT / "guest.swift", ROOT / "driver-image/probe.swift", const, obj, trust, "-o", output)
        details = subprocess.check_output(["codesign", "-dvvv", output], stderr=subprocess.STDOUT)
        cdhash = re.search(rb"^CDHash=([0-9a-f]{40})$",details,re.M)[1].decode()
        ticket = tmp / "payload"
        ticket.write_text(json.dumps({"role":"guest-driver","sha256":hashlib.sha256(output.read_bytes()).hexdigest(),
                                      "cdhash":cdhash},sort_keys=True))
        run(sign,"seal",key,ticket,output.with_suffix(".identity"))
        return json.loads(ticket.read_bytes())

if __name__ == "__main__":
    import sys
    print(json.dumps(build_driver(Path(sys.argv[1]).resolve())))
