"""Offline Swift replay. Only temporary files and synthetic system responses."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
app = (root / "app/main.swift").read_text()
cli = (root / "cli/AgentCLI.swift").read_text()

def extract(name):
    start = app.index(name + " {")
    return app[start:app.index("\n}", start) + 2]

def ordered(source, *parts):
    pos = 0
    for part in parts:
        pos = source.index(part, pos) + len(part)

ordered(app, "lock = Handoff48.acquire()", "guard lock != nil, Handoff48.check(cli: false)",
        "try Handoff48.Reservation()", "Handoff48.check(cli: false, reservation: token)",
        "Handoff48.removePrivate(Env.runtimeYAML.path)", "source = try Handoff48.create(",
        "try? token.publish(source)", "Shell.runAsAdmin(script: Env.startScript)",
        "let issued = gen == sessionGeneration ? token.settle(", "if let fd = lock { close(fd) }", "guard let issued else", "connection44.issuedTicket = issued", "phase = .connecting(.verifying)")
assert "removeItem(at: Env.runtimeYAML)" not in app
ordered(cli, "static func stop(", "Handoff48.check(cli: true, stopping: true)",
        'helper("stop", control: expected)', "let coreClean = r.status == 0 && Handoff48.check(cli: true)",
        "let monitorRemoved = coreClean &&", "let configRemoved = coreClean && clearConfig()",
        "if let session, coreClean")
ordered(cli, "static func start(_ path:", "Handoff48.check(cli: true)", "guard clearConfig()",
        "Handoff48.create(raw", "SHA256.hash(data: Data(yaml.utf8))", 'helper("start", control: digest)')
assert "Handoff48.create(Data(yaml.utf8)" not in cli
assert app.count("Shell.stopAsAdmin(") == 3 and "runAsAdmin(script: Env.stopScript)" not in app
code = "\n".join(extract(name) for name in ("struct CommandResult", "enum Probe44", "enum Handoff48"))
# Redirect fixed paths and model uid 0 in a private tree, never chown or invoke commands.
code = code.replace('"/Library/Application Support/ClaudeGuardMVP', 'Env.root + "/base')
code = code.replace('trusted("/") && trusted("/Library") && trusted("/Library/Application Support")',
                    'trusted(Env.root)')
code = code.replace("var info = stat()\n        return getuid()", "return getuid()")
code = code.replace('lstat("/dev/console", &info) == 0 &&\n            info.st_uid == getuid()', 'Shell.console')
code = code.replace('info.st_uid == 0,', 'info.st_uid == getuid(),').replace('info.st_gid == 0', 'info.st_gid == getgid()')
code = code.replace('owner: 0,', 'owner: getuid(),').replace("NSUserName()", '"fixture"')
assert all(s not in code for s in ('"/Library', '"/dev/', 'Process()', 'URLSession', 'runAsAdmin'))
code = Path(__file__).with_name("SwiftHandoff.swift").read_text().replace("// EXTRACT", code)
stop = cli[cli.index("        let coreClean = r.status"):cli.index("        if fromMonitor { finishCommand", cli.index("        let coreClean = r.status"))]
clear = cli[cli.index("    static func clearConfig()"):cli.index("    static func startHelperFailure")]
code = code.replace("// STOP", stop).replace("// CLEAR", clear)
with tempfile.TemporaryDirectory(prefix="744-swift-") as tmp:
    main = Path(tmp) / "main.swift"
    main.write_text(code)
    for mode in ("-Onone", "-O"):
        target = Path(tmp) / mode
        target.mkdir(mode=0o700)
        exe = Path(tmp) / "fixture"
        subprocess.run(["swiftc", mode, main, "-o", exe], check=True)
        subprocess.run([exe, target], check=True)
