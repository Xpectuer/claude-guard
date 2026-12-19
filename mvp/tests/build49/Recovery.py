"""Run the recorder fixture only, with no account or tool fallback."""
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
app = here.parents[1] / "app"
fence = here.parent / "build48/Fence.py"
codec = (app / "Diagnostics40.swift").read_text()
# Qualify Swift property references so Fence can distinguish them from shell commands.
codec = codec.replace("|| route !=", "|| self.route !=").replace("quote(route?", "quote(self.route?")
recorder = (app / "Diagnostics40Recorder.swift").read_text()
start = recorder.index("        static func account(")
end = recorder.index("        static func info(", start)
recorder = recorder[:recorder.index("\n", start)] + '\n            fatalError("fixture only")\n        }\n' + recorder[end:]
# Exercise 49 after the codec is merged, retaining the baseline test release until then.
if 'supportsStop46' in codec and '49' in codec[codec.index('static func supportsStop46'):codec.index('static func validVersion')]:
    codec = codec.replace('"CFBundleVersion": "43"', '"CFBundleVersion": "49"')
fixture = (here / "Recovery.swift").read_text()
with tempfile.TemporaryDirectory(prefix="recovery49.", dir="/private/tmp") as tmp:
    base = Path(tmp)
    env = dict(HOME=tmp, TMPDIR=tmp, PATH=tmp, CLANG_MODULE_CACHE_PATH=tmp + "/modules")
    files = []
    for name, fragment in [("Codec", codec), ("Recorder", recorder), ("Tests", fixture)]:
        if any(word in fragment for word in ("Process(", "system(", "popen(", "posix_spawn", "getpwuid")):
            raise ValueError("unmocked entry")
        path = base / (name + ".swift")
        path.write_text(fragment)
        files.append(path)
    subprocess.run(["/usr/bin/python3", "-B", fence, *files], check=True, env=env, cwd=tmp)
    subprocess.run(["/usr/bin/swiftc", "-D", "DIAGNOSTICS40_RECORDER_TEST", "-module-cache-path",
                    tmp + "/modules", *files, "-o", base / "unit"], check=True, env=env, cwd=tmp)
    subprocess.run([base / "unit"], check=True, env=env, cwd=tmp)
