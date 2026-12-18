import Foundation
import Darwin

enum Env {
    static let root = CommandLine.arguments[1]
    static let runtimeDir = URL(fileURLWithPath: root + "/user")
    static let runtimeYAML = runtimeDir.appendingPathComponent("runtime.yaml")
    static let resources = URL(fileURLWithPath: root + "/resources")
    static let logFile = URL(fileURLWithPath: root + "/base/gui-meta/mihomo.log")
}

enum Shell {
    static var console = true
    static var job: CommandResult?
    static var acl = "drwxr-xr-x\n"
    static var logACL = "-rw-------\n 0: user:fixture allow read,readattr\n"
    static var ps = " 1 launchd\n"
    static func run(_ path: String, _ args: [String]) -> CommandResult {
        switch path {
        case "/bin/ls":
            return .init(status: 0, output: args.last == Env.logFile.path ? logACL : acl)
        case "/bin/ps": return .init(status: 0, output: ps)
        case "/bin/launchctl":
            precondition(args.first == "print")
            return job ?? .init(status: 113, output: "Bad request.\nCould not find service \"\(args[1].dropFirst(7))\" in domain for system\n")
        default: fatalError("unmocked command")
        }
    }
}
// EXTRACT
typealias H = Handoff48
let runtime = Env.runtimeYAML.path
func directory(_ path: String) { precondition(mkdir(path, 0o700) == 0) }
func erase(_ path: String) { precondition(unlink(path) == 0) }
func make(_ path: String, mode: mode_t = 0o600) {
    _ = try! H.create(Data("fixture".utf8), at: path)
    precondition(chmod(path, mode) == 0)
}
directory(Env.runtimeDir.path)
let lock = H.acquire()!
precondition(H.acquire() == nil)
close(lock)
precondition(chmod(H.lockPath, 0o644) == 0 && H.acquire() == nil)
erase(H.lockPath)
make(runtime)
precondition(link(runtime, H.lockPath) == 0 && H.acquire() == nil && !H.removePrivate(runtime))
erase(H.lockPath)
precondition(symlink(runtime, H.lockPath) == 0 && H.acquire() == nil)
erase(H.lockPath)
erase(runtime)
let held = H.acquire()!
precondition(H.check(cli: false) && !H.check(cli: true))
directory(H.base)
directory(H.base + "/session")
make(H.base + "/session/mihomo.log")
precondition(H.check(cli: false))
for name in H.residues {
    let item = H.base + "/session/" + name
    make(item)
    precondition(!H.check(cli: false))
    erase(item)
}
directory(H.base + "/gui-meta")
precondition(symlink("missing", H.marker) == 0 && !H.check(cli: false))
erase(H.marker)
Shell.acl += " 0: everyone allow write\n"
precondition(!H.check(cli: false))
Shell.acl = "drwxr-xr-x\n"
for status: Int32 in [0, 1, 113, -1] {
    Shell.job = .init(status: status, output: "Permission denied")
    precondition(!H.check(cli: false))
}
Shell.job = nil
for config in [H.gui, runtime, Probe44.cliPath] {
    Shell.ps = " 21 /fixture/mihomo -d /test -f " + config + "\n"
    let result = Probe44.guiCore(.init(status: 0, output: Shell.ps), legacy: runtime)
    precondition(result.1 == (config == Probe44.cliPath ? [] : [21]))
    precondition(!H.check(cli: false))
}
Shell.ps = " 1 launchd\n"
directory(H.base + "/helper")
directory(Env.resources.path)
directory(Env.resources.path + "/cli")
for name in ["start-helper", "stop-helper", "start-body", "stop-body", "verify-runtime", "session.sh"] {
    make(H.base + "/helper/" + name, mode: 0o755)
    make(Env.resources.path + "/cli/" + name, mode: 0o755)
}
precondition(H.check(cli: true))
make(H.base + "/session/runtime.tmp")
precondition(!H.check(cli: true) && !H.check(cli: true, stopping: true) && !H.check(cli: false))
erase(H.base + "/session/runtime.tmp")
try! Data("old".utf8).write(to: Env.resources.appendingPathComponent("cli/session.sh"))
precondition(!H.check(cli: true) && !H.check(cli: false))
try! Data("fixture".utf8).write(to: Env.resources.appendingPathComponent("cli/session.sh"))
enum CLI {
    static let input = Env.runtimeDir.appendingPathComponent("cli-input.teamkey")
    static let monitorFile = Env.runtimeDir.appendingPathComponent("cli-monitor.json")
    static var retired = false
    static func removeFile(_ url: URL) -> Bool { unlink(url.path) == 0 }
    static func retire(_ session: String) { retired = true }
    // CLEAR
    static func afterStop(_ status: Int32) -> Bool {
        let session: String? = "test"
        let r = CommandResult(status: status, output: "")
        // STOP
        return coreClean && monitorRemoved && configRemoved
    }
}
let files = [runtime, CLI.input.path, CLI.monitorFile.path]
for file in files { make(file) }
for status: Int32 in [-1, 1, 15, 18, 20, 99] {
    precondition(!CLI.afterStop(status) && !CLI.retired && files.allSatisfy { !H.absent($0) })
}
make(H.base + "/session/dns-session")
precondition(!CLI.afterStop(0) && !CLI.retired && files.allSatisfy { !H.absent($0) })
erase(H.base + "/session/dns-session")
precondition(CLI.afterStop(0) && CLI.retired && files.allSatisfy(H.absent))
let old = try! H.Reservation()
precondition(!H.check(cli: true, stopping: true) && !H.check(cli: false))
precondition((try! Data(contentsOf: URL(fileURLWithPath: H.pending))).isEmpty)
directory(H.base + "/lock")
precondition(!H.check(cli: false, reservation: old))
precondition(rmdir(H.base + "/lock") == 0)
make(H.base + "/session/runtime.yaml")
precondition(!H.check(cli: false, reservation: old))
erase(H.base + "/session/runtime.yaml")
precondition(H.check(cli: false, reservation: old))
let source = try! H.create(Data("test".utf8), at: runtime)
Shell.console = false
precondition((try? old.publish(source)) == nil)
Shell.console = true
try! old.publish(source)
precondition((try! String(contentsOfFile: H.pending, encoding: .utf8)) == "\(source.st_ino)\n")
close(held)
let again = H.acquire()!
for code: Int32 in [-1, 1, 9, 0] {
    old.settle(.init(status: code, output: "timeout"), source: source)
    precondition(old.current && !H.check(cli: false) && !H.check(cli: true))
}
erase(H.pending)
let next = try! H.Reservation()
try! next.publish(source)
next.settle(.init(status: 1, output: "ambiguous (-128)"), source: source)
precondition(next.current && H.matches(runtime, source))
let cancel = CommandResult(status: 1, output: "0:42: execution error: User canceled. (-128)\n")
old.settle(cancel, source: source)
precondition(next.current && H.matches(runtime, source))
next.settle(cancel, source: source)
precondition(H.absent(H.pending) && H.absent(runtime))
let success = try! H.Reservation()
let active = try! H.create(Data("test".utf8), at: runtime)
try! success.publish(active)
let ok = CommandResult(status: 0, output: "started pid 123")
precondition(success.settle(ok, source: active) == nil && success.current)
erase(runtime)
precondition(success.settle(ok, source: active) == nil && success.current)
make(H.marker, mode: 0o644)
precondition(success.settle(ok, source: active) == nil && success.current)
precondition(H.stopTicket() == nil)
erase(H.marker)
let nonce = UUID().uuidString
let stamp = try! H.create(Data((nonce + "\n").utf8), at: H.marker)
precondition(chmod(H.marker, 0o644) == 0)
Shell.acl += " 0: everyone allow write\n"
precondition(success.settle(ok, source: active) == nil && success.current)
Shell.acl = "drwxr-xr-x\n"
let ticket = H.stopTicket()
precondition(success.settle(ok, source: active) == ticket && H.absent(H.pending) && !H.check(cli: false))
precondition(ticket == "\(nonce).\(stamp.st_ino)")
for bad in ["", nonce, nonce + ".0", nonce + ".3\n", nonce + ".2;echo", nonce + ".02", "x.2"] {
    precondition(!H.validTicket(bad))
}
precondition(rename(H.marker,H.marker + ".first") == 0)
_ = try! H.create(Data((nonce + "\n").utf8), at: H.marker)
precondition(chmod(H.marker, 0o644) == 0 && H.stopTicket() != ticket)
erase(H.marker)
precondition(symlink(H.marker + ".first", H.marker) == 0 && H.stopTicket() == nil)
erase(H.marker)
make(Env.logFile.path)
precondition(H.logReader(Env.logFile) != nil)
Shell.logACL += " 1: user:other allow read\n"
precondition(H.logReader(Env.logFile) == nil)
close(again)
print("Swift 48 offline handoff PASS")
