"""Run the recorder fixture only, with no account or tool fallback."""
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
app = here.parents[1] / "app"
fence = here.parent / "build48/Fence.py"
baseline = "--baseline" in sys.argv
def source(name):
    if baseline:
        return subprocess.check_output(["git", "show", "57d4e3fb7a535e0fcc7009d292deb8cb4ce6b3df:mvp/app/" + name],
                                       cwd=app, text=True)
    return (app / name).read_text()
codec = source("Diagnostics40.swift")
# Qualify Swift property references so Fence can distinguish them from shell commands.
codec = codec.replace("|| route !=", "|| self.route !=").replace("quote(route?", "quote(self.route?")
recorder = source("Diagnostics40Recorder.swift")
start = recorder.index("        static func account(")
end = recorder.index("        static func info(", start)
recorder = recorder[:recorder.index("\n", start)] + '\n            fatalError("fixture only")\n        }\n' + recorder[end:]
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
    plist = base / "Info.plist"
    plist.write_text(source("Info.plist"))
    subprocess.run(["/usr/bin/swiftc", "-O" if "--optimized" in sys.argv else "-Onone",
                    *(["-D", "BASELINE48"] if baseline else []),
                    "-D", "DIAGNOSTICS40_RECORDER_TEST", "-D", "DIAGNOSTICS44_CODEC_TEST",
                    "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__cg_info",
                    "-Xlinker", plist, "-module-cache-path",
                    tmp + "/modules", *files, "-o", base / "unit"], check=True, env=env, cwd=tmp)
    subprocess.run([base / "unit", "48" if baseline else "49"], check=True, env=env, cwd=tmp)
