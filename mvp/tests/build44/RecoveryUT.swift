#if !DIAGNOSTICS44_CODEC_TEST || !DIAGNOSTICS40_RECORDER_TEST
#error("Use RecoveryUT.py")
#endif
import Foundation
// TYPES
typealias D = Diagnostics40
typealias E = D.Evidence44
typealias R = Recovery44
typealias Recorder = Diagnostics40Recorder
enum Env {
    static let dnsSession = URL(fileURLWithPath: "/mock/dns")
    static let routesOwned = URL(fileURLWithPath: "/mock/routes")
    static let runtimeYAML = URL(fileURLWithPath: "/mock/runtime")
    static let pidFile = URL(fileURLWithPath: "/mock/pid")
    static let stopScript = "stop"
}
struct Memory {
    static let shared = Memory()
    static var removals = 0
    static var files = [URL: R.Marker]()
    func fileExists(atPath path: String) -> Bool { Self.files[URL(fileURLWithPath: path)] == .pending }
    func removeItem(at url: URL) throws { precondition(url == Env.runtimeYAML); Self.removals += 1; Self.files[url] = nil }
}
enum Shell {
    static var ps: CommandResult?
    static var psCalls = 0
    static var output = CommandResult(status: 1, output: "0:42: execution error: User canceled. (-128)")
    static var count = 0, samples = 0
    static var pause: (() -> Void)?
    static var input = CommandResult(status: 0, output: "lo0: flags=8049<UP> mtu 16384\n inet 127.0.0.1 netmask 0xff000000\n")
    static func run(_ path: String, _ args: [String]) -> CommandResult {
        if path == "/bin/ps" {
            precondition(args == ["-axo", "pid=,command="])
            psCalls += 1
            return ps!
        }
        precondition(path == "/sbin/ifconfig" && args == ["-a"])
        samples += 1
        pause?()
        return input
    }
    static func runAsAdmin(script: String) -> CommandResult {
        precondition(script == "stop")
        count += 1
        if count == 3 { Memory.files = [:] }
        return output
    }
}
enum RealProbe {
    static func pidFromFile() -> Int32? { nil }
    static func pidAlive(_ pid: Int32) -> Bool { fatalError() }
    static func commandLine(_ pid: Int32) -> String? { fatalError() }
    // CORE
}
enum TunProbe {
    // TUN
    static var core: R.Core = (.missing, [], .missing)
    static var residual = R.Residual(name: nil, known: true, cli: false)
    static func coreSample() -> R.Core { Shell.ps == nil ? core : RealProbe.coreSample() }
    static func residualSample() -> R.Residual { residual }
    static func ourProcessRunning() -> Bool { !core.pids.isEmpty }
    static func residualTun() -> String? { residual.name }
    static func ipv6Failure(tun: String?) -> String? { tun == nil ? "missing" : nil }
    static func diagnosticReport() -> String { "" }
    static func failureSnapshot() -> String { "" }
}
enum Redactor { static func sanitizeDiagnostic(_ s: String) -> String { "" } }
enum ScriptFailure { static func detail(from: String) -> String { "" } }
struct DiagnosticFailureSummary { let stage: String; let reason: String }
enum Phase: Equatable {
    enum Failure { case exitMismatch }
    case connected, connecting, checkingStatus, idle, needsDisconnect, disconnectFailed, disconnecting, rollingBack
    case connectFailed(Failure)
    var isConnected: Bool { self == .connected }
    var isBusy: Bool { self == .rollingBack || self == .disconnecting }
}
enum Proxy { case on, off, unknown }
struct Snap { let responsibility: [E]; let cliSessionActive: Bool }
@MainActor final class Model {
    var recorder: Recorder?
    var connection44 = R(generation: 7, interface: "utun7", pid: 77)
    var sessionGeneration: UInt64 = 7
    var phase = Phase.connected
    var proxyState = Proxy.off
    var cliSessionActive = false
    var lastResidual44: [E] = [.cleanupUnknown]
    var lastDiagnosticFailure: DiagnosticFailureSummary?
    var transientNotice: String?, probeResult: String?
    var logTail = ""
    var saves = 0
    func saveDiagnostics(_ text: String) { saves += 1 }
    func refreshEnvironment(loadKey: Bool) {
        let events = R.assessment(TunProbe.core, TunProbe.residual, dns: .read(Env.dnsSession), routes: .read(Env.routesOwned))
        let snap = Snap(responsibility: events, cliSessionActive: TunProbe.residual.cli)
        // REFRESH
    }
    // METHODS
}
// The test target imports Foundation only. Neither the alert nor its callbacks use AppKit.
struct NSApplication { enum TerminateReply { case terminateCancel, terminateNow } }
@MainActor final class NSAlert {
    enum Button { case alertFirstButtonReturn, alertSecondButtonReturn }
    static var onDisplay: (() -> Void)?
    static var shown = 0
    var messageText = "", informativeText = ""
    func addButton(withTitle: String) {}
    func runModal() -> Button {
        Self.shown += 1
        Self.onDisplay?()
        return .alertFirstButtonReturn
    }
}
@MainActor struct QuitFixture {
    let model: Model
    // CONFIRM
    func run() -> NSApplication.TerminateReply { confirmBuild20Termination(NSApplication()) }
}
@main enum Replay {
    static func matrix() {
        let id = R(generation: 7, pid: 77)
        precondition(id.coreEvent((.match, [77], .missing)) == .coreMatch)
        precondition(id.coreEvent((.match, [78], .missing)) == .coreChanged)
        precondition(R(generation: 8).coreEvent((.match, [77], .missing)) == .coreUnbound)
        precondition(id.coreEvent((.missing, [], .missing)) == .coreMissing)
        precondition(id.coreEvent((.exec, [], .missing)) == .coreExec)
        precondition(id.coreEvent((.parse, [], .missing)) == .coreParse)
        let clean = TunProbe.residual
        for core: R.Core in [(.match, [77], .missing), (.missing, [], .missing), (.exec, [], .missing), (.parse, [], .missing)] {
            for tun in [clean, .init(name: "utun7", known: true, cli: false),
                        .init(name: nil, known: false, cli: false), .init(name: nil, known: true, cli: true)] {
                for dns: R.Marker in [.absent, .pending, .unknown] {
                    for routes: R.Marker in [.absent, .pending, .unknown] {
                        let events = R.assessment(core, tun, dns: dns, routes: routes)
                        let ok = core.state == .missing && tun.known && !tun.cli && tun.name == nil &&
                                 dns == .absent && routes == .absent
                        precondition(events.contains(.noResidual) == ok)
                        precondition(events.contains(.pendingDNS) == (dns == .pending))
                        precondition(events.contains(.pendingRoutes) == (routes == .pending))
                    }
                }
            }
        }
        for (code, event): (String,E) in [("-128",.authCancelled),("-60006",.authCancelled),
                                           ("-60005",.authDenied),("-1712",.authTimeout),("1",.authUnknown)] {
            precondition(R.stopEvents(.init(status: 1, output: "0:42: execution error: failure (\(code))\n")) == [.stopFailed,event])
        }
        for text in ["", "canceled", "(-128)", "output\n0:42: error (-128)", "error -1280"] {
            precondition(R.stopEvents(.init(status: 1, output: text)) == [.stopFailed,.authUnknown])
        }
    }
    @MainActor static func main() async throws {
        matrix()
        let home = CommandLine.arguments[1]
        let model = Model()
        let recorder = Recorder.fixture(.init(client: .gui, os: "26.2.0", arch: .arm64,
             clock: .init(nanoseconds: { 1 }, utc: { "2026-12-18T10:00:54.409Z" })), home: home)
        model.recorder = recorder
        Memory.files[Env.routesOwned] = .pending
        let watched = await model.verifyIPv6Session()
        precondition(!watched && model.saves == 1 && Shell.samples == 1 && Shell.count == 1)
        precondition(model.phase == .needsDisconnect && model.sessionGeneration == 8)
        Shell.output = .init(status: 0, output: "")
        await model.disconnect()
        precondition(model.phase == .disconnectFailed && Shell.count == 2)
        await model.disconnect()
        precondition(model.phase == .idle && Shell.count == 3)
        recorder.tick()
        let path = home + "/Library/Application Support/ClaudeGuard/Diagnostics40/guard/segment-0.jsonl"
        let bytes = try Data(contentsOf: URL(fileURLWithPath: path))
        let rows = D.Snapshot([.init(source: .guard, slot: 0, bytes: bytes)]).events
        let events = rows.filter { $0.evidence44 != nil }
        precondition(events.allSatisfy { $0.generation == 7 })
        precondition(events.filter { $0.op == 2 }.compactMap(\.evidence44) ==
                     [.tunMissing,.coreMissing,.stopMonitor,.stopFailed,.authCancelled,.pendingRoutes])
        precondition(rows.first(where: { $0.phase == .decision })?.reason == .monitorUnconfirmed)
        precondition(rows.contains { $0.op == 3 && $0.kind == .disconnect && $0.result == .fail })
        precondition(events.last?.op == 4 && events.last?.evidence44 == .noResidual)
        precondition(D.Evidence(events: rows).cause == "monitorUnconfirmed")
        model.recorder = nil
        Memory.files[Env.dnsSession] = .unknown
        await model.disconnect()
        precondition(model.phase == .disconnectFailed && Shell.count == 3)
        TunProbe.residual.cli = true
        Memory.files[Env.routesOwned] = .pending
        await model.disconnect()
        precondition(Shell.count == 3 && !model.cleanupBeforeQuit())
        // A suspended observation completes after a new connection has taken over.
        let next = Model()
        let gate = DispatchSemaphore(value: 0)
        Shell.pause = {
            Task { @MainActor in
                next.sessionGeneration = 9
                next.connection44 = R(generation: 9)
                gate.signal()
            }
            precondition(gate.wait(timeout: .now() + 10) == .success)
        }
        let stale = await next.verifyIPv6Session()
        Shell.pause = nil
        precondition(!stale && next.phase == .connected && next.saves == 0 && Shell.count == 3)
        precondition(next.connection44.generation == 9 && next.connection44.pid == nil)

        // No recorder, failed execution with plausible stdout, malformed row,
        // address stripped from the old interface and complete absence.
        let header = "utun7: flags=8051<UP> mtu 1500\n"
        let addr = " inet 198.18.0.1 --> 198.18.0.1 netmask 0xffffffff\n"
        let v6 = " inet6 fe80::1 prefixlen 64\n"
        let complete = Shell.input
        for raw in [CommandResult(status: 1, output: header + addr), .init(status: 0, output: header),
                    .init(status: 0, output: header + v6), complete] {
            Shell.input = raw
            let first = Model()
            let samples = Shell.samples
            let ok = await first.verifyIPv6Session()
            precondition(!ok && Shell.samples == samples + 1 && first.saves == 1 && !first.phase.isConnected)
            precondition(Shell.count == 3) // CLI belongs to a different session
        }
        Shell.input = .init(status: 0, output: header.replacingOccurrences(of: "utun7", with: "utun8") + addr)
        let healthy = Model()
        let ok = await healthy.verifyIPv6Session()
        precondition(ok && healthy.connection44.interface == "utun8" && healthy.saves == 0)
        await blockers()
        print("Recovery44 PASS 144 combinations + 709/authorization/retry/CLI/late callback/lost recorder")
    }

    @MainActor static func blockers() async {
        let clean = R.Residual(name: nil, known: true, cli: false)
        let unknown = R.Residual(name: nil, known: false, cli: false)
        let ps = "  1 /sbin/launchd\n"
        let gui = " 77 core -f /mock/runtime\n"
        let cli = " 78 core -f " + Probe44.cliPath + "\n"
        let removed = Memory.removals
        let stops = Shell.count
        let m = Model()
        Memory.files = [Env.routesOwned: .pending]
        TunProbe.residual = unknown
        Shell.ps = .init(status: 1, output: "")
        await m.disconnect()
        precondition(m.phase == .disconnectFailed && Shell.count == stops)
        // Termination prompt and final dispatch gate see distinct existing samples.
        TunProbe.residual = clean
        Shell.ps = .init(status: 0, output: ps + gui)
        let before = TunProbe.quitAssessment()
        precondition(before.eligible && before.events == [.pendingCore, .pendingRoutes])
        for row in [ps + gui + cli, ps + cli, ps + gui + cli + cli, ps + gui + String(cli.dropLast(4)) + "\n"] {
            Shell.ps = .init(status: 0, output: row)
            let calls = Shell.psCalls
            m.cliSessionActive = false
            precondition(!m.cleanupBeforeQuit() && Shell.psCalls == calls + 1)
            await m.disconnect()
            precondition(Shell.count == stops && Memory.removals == removed)
        }
        let dialog = QuitFixture(model: m)
        Shell.ps = .init(status: 0, output: ps + gui + cli)
        precondition(dialog.run() == .terminateCancel && NSAlert.shown == 1)
        Shell.ps = .init(status: 0, output: ps + gui)
        NSAlert.onDisplay = { Shell.ps = .init(status: 0, output: ps + gui + cli) }
        precondition(dialog.run() == .terminateCancel && NSAlert.shown == 3)
        NSAlert.onDisplay = nil
        precondition(Shell.count == stops && Memory.removals == removed)
        Memory.files = [Env.runtimeYAML: .pending]
        for bad in [CommandResult(status: 1, output: ps), .init(status: 0, output: "malformed\n"),
                    .init(status: 0, output: ps)] {
            Shell.ps = bad
            TunProbe.residual = bad.output == ps && bad.status == 0 ? unknown : clean
            precondition(!m.cleanupBeforeQuit() && Memory.files[Env.runtimeYAML] == .pending)
            await m.disconnect()
            precondition(Memory.removals == removed && Shell.count == stops)
        }
        TunProbe.residual = clean
        precondition(m.cleanupBeforeQuit() && Memory.removals == removed + 1 && Shell.count == stops)
        // A failed stop and a successful stop with residual routes must retain runtime.
        for status: Int32 in [1,0] {
            Memory.files = [Env.runtimeYAML: .pending, Env.routesOwned: .pending]
            Shell.output = .init(status: status, output: "")
            precondition(!m.cleanupBeforeQuit() && Memory.files[Env.runtimeYAML] == .pending)
        }
        precondition(Shell.count == stops + 2 && Memory.removals == removed + 1)
        Memory.files = [:]
        let prefix = "utun7: flags=8051<UP> mtu 1500\n inet 198.18.0.1 netmask 0xffff0000\n"
        for bad in ["inet6 : prefixlen 64", "flags=???", "inet6 fe80::1 prefixlen 64 inet6???"] {
            Shell.input = .init(status: 0, output: prefix + " " + bad + "\n")
            let first = Model()
            let watched = await first.verifyIPv6Session()
            precondition(!watched && first.saves == 1 && !first.phase.isConnected)
        }
        print("QA710 PASS same ps, stale cache, CLI active/unknown, routes, no early deletion, three bad TUN details")
    }
}
