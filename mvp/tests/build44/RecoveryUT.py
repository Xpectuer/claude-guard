"""Compile the real monitor, disconnect, refresh switch and trace against memory doubles."""
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
app = here.parents[1] / "app"
src = (app / "main.swift").read_text()


def take(start, end="\n    }"):
    pos = src.index(start)
    return src[pos:src.index(end, pos) + len(end)]


parts = [take(s, "\n}") for s in ("struct CommandResult {", "enum Probe44 {", "struct Recovery44 {")]
parts[2] = parts[2].replace(take("static func read(_ url: URL)", "\n        }"),
                            "static func read(_ url: URL) -> Self { Memory.files[url] ?? .absent }")
tun = [take(s) for s in ("static func tunSample(", "private static func legacyOwner(", "static func quitAssessment(")]
methods = [take(s) for s in ("static func isAuthorizationCancelled(", "private func readback44(",
                             "func disconnect(rollbackReason:", "private func disconnectObserved(",
                             "func cleanupBeforeQuit()", "func verifyIPv6Session(",
                             "private func verifyObserved(")]
switch = take("lastResidual44 = snap.responsibility", "\n        }")
fixture = (here / "RecoveryUT.swift").read_text()
code = fixture.replace("// TYPES", "\n".join(parts)).replace("// TUN", "\n".join(tun))
code = code.replace("// CONFIRM", take("private func confirmBuild20Termination("))
code = code.replace("// CORE", take("static func coreSample("))
code = code.replace("// METHODS", "\n".join(methods)).replace("// REFRESH", switch)
code = code.replace("FileManager.default", "Memory.shared")
for word in ("Process(", "FileManager", "lstat(", "access(", "URLSession", "Task.sleep", "system(", "Darwin."):
    assert word not in code, word
with tempfile.TemporaryDirectory(prefix="672-recorder.", dir="/tmp") as scratch:
    main = Path(scratch) / "main.swift"
    main.write_text(code)
    for opt in ("-Onone", "-O"):
        home = Path(scratch) / ("home" + opt)
        home.mkdir(mode=0o700)
        binary = Path(scratch) / "replay"
        subprocess.run(["swiftc", opt, "-parse-as-library", "-D", "DIAGNOSTICS40_RECORDER_TEST",
                        "-D", "DIAGNOSTICS44_CODEC_TEST", "-Xlinker", "-sectcreate",
                        "-Xlinker", "__TEXT", "-Xlinker", "__cg_info", "-Xlinker", app / "Info.plist",
                        app / "Diagnostics40.swift", app / "Diagnostics40Recorder.swift",
                        app / "Diagnostics40Runtime.swift", main, "-o", binary], check=True)
        subprocess.run([binary, home], check=True)
