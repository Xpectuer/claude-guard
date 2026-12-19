"""Run the recorder fixture only, with no account or tool fallback."""
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
app = here.parents[1] / "app"
fence = here.parent / "build48/Fence.py"


def source(name):
    return (app / name).read_text()


codec = source("Diagnostics40.swift")
# Qualify Swift property references so Fence can distinguish them from shell commands.
codec = codec.replace("|| route !=", "|| self.route !=").replace("quote(route?", "quote(self.route?")
recorder = source("Diagnostics40Recorder.swift")
start = recorder.index("        static func account(")
end = recorder.index("        static func info(", start)
recorder = recorder[:recorder.index("\n", start)] + '\n            fatalError("fixture only")\n        }\n' + recorder[end:]
# Exercise the private append gate with a canonical historical row and a matching run.
recorder += """
extension Diagnostics40Recorder {
    func rejectHistoricalAppend(_ historical: Event) {
        queue.sync {
            let disk = store!
            var row = historical
            precondition(row.build == 49 && row.run == disk.run && row.encoded() != nil)
            do {
                try disk.append(&row) { true }
                fatalError("historical append succeeded")
            } catch {
                precondition((error as? Failure)?.gap == .invalid)
            }
        }
    }
}
"""
# Keep the recovery49 xattr, directory names and interruption checks unchanged.
fixture = (here.parent / "build49/Recovery.swift").read_text()
for old, new in [
    ("build == 49", "build == 50"),
    ('"build":49', '"build":50'),
    ('build\\":47,', 'build\\":49,'),
    ("49 accepted 47", "50 accepted 49"),
    ("let cut = recorder.reading(snapshotRun: run, maxSeq: 4)", """
            var historical = snapshot.events[0]
            historical.build = 49
            recorder.rejectHistoricalAppend(historical)
            check(read(h.slot(.guard, slots % 4)) == bytes)
            let cut = recorder.reading(snapshotRun: run, maxSeq: 4)"""),
    ("let mixed = head(.guard, 0, 9) + event(9) + bad",
     'let mixed = head(.guard, 0, 9) + Data(String(decoding: event(9), as: UTF8.self)'
     '.replacingOccurrences(of: #""build":50"#, with: #""build":49"#).utf8) + bad'),
]:
    if old not in fixture:
        raise ValueError("missing Recovery.swift fixture anchor: " + old)
    fixture = fixture.replace(old, new)
runtime = source("Diagnostics40Runtime.swift")
start = runtime.index("struct Diagnostics40Trace:")
trace = runtime[start:runtime.index("\n}", start) + 2]
# Exclude unrelated probe, network and identity methods from the fixture.
trace = trace[:trace.index("    func evidence(")] + trace[trace.index("    func finish("):]
main = source("main.swift")
start = main.index("        let observation = Diagnostics40Trace.current", main.index("private func connectObserved()"))
early = main[start:main.index("        attemptFailure = nil", start)]
start = main.index("        observation?.result(.validate, true)", start)
publish = main[start:main.index("        dispatched = true", start)]
fixture = fixture.replace("// TRACE", trace).replace("// EARLY", early).replace("// PUBLISH", publish)
with tempfile.TemporaryDirectory(prefix="recovery49.", dir="/private/tmp") as tmp:
    base = Path(tmp)
    env = dict(HOME=tmp, TMPDIR=tmp, PATH=tmp, CLANG_MODULE_CACHE_PATH=tmp + "/modules")
    files = []
    for name, fragment in [("Codec", codec), ("Recorder", recorder), ("Tests", fixture)]:
        if any(word in fragment for word in ("Process(", "system(", "popen(", "posix_spawn", "getpwuid", "ProcessInfo", "URLSession", "Shell.", "TunProbe.")):
            raise ValueError("unmocked entry")
        path = base / (name + ".swift")
        path.write_text(fragment)
        files.append(path)
    subprocess.run(["/usr/bin/python3", "-B", fence, *files], check=True, env=env, cwd=tmp)
    plist = base / "Info.plist"
    plist.write_text(source("Info.plist"))
    for mode in ("-Onone", "-O"):
        subprocess.run(["/usr/bin/swiftc", mode, "-D", "DIAGNOSTICS40_RECORDER_TEST",
                        "-D", "DIAGNOSTICS44_CODEC_TEST", "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT",
                        "-Xlinker", "__cg_info", "-Xlinker", plist, "-module-cache-path",
                        tmp + "/modules", *files, "-o", base / "unit"], check=True, env=env, cwd=tmp)
        subprocess.run([base / "unit", "50"], check=True, env=env, cwd=tmp)
        print(mode, "passed", flush=True)
