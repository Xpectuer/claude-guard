import Foundation

// RESULT
// VERIFIER
enum Fake {
    static var scenario = ""
    static var didStop: (() -> Void)?
    static var decisions = [Decision]()
    static func record(_ kind: Diagnostics40.Kind, _ reason: Diagnostics40.Reason) {
        decisions.append(Decision(kind: kind, reason: reason))
    }
    enum FileState { case absent, present, unknown }
    static var file = ""
    static var state = FileState.absent
    static var nextState: FileState?
    static var readback = [String]()
    static func fileExists(atPath path: String) -> Bool { path == file && state == .present }
    static var tick = 0
    static var calls = ""
    static func clock() -> Date { Date(timeIntervalSince1970: Double(tick)) }
    static func sample() -> CommandResult { .init(status: 0, output: "") }
    static func createDirectory(at: URL, withIntermediateDirectories: Bool) throws {}
    static func close(_ fd: Int32) {}
    static func contentsEqual(atPath path: String, andPath bundled: String) -> Bool {
        scenario != "oldHelper" || !path.hasSuffix("/start-body")
    }
    enum Failure: Error { case unsafe }
}
enum Env {
    static let runtimeDir = URL(string: "fixture:local")!
    static let resources = runtimeDir, pidFile = URL(string: "fixture:/mihomo.pid")!
    static let runtimeYAML = URL(string: "fixture:/runtime.yaml")!, mihomoPath = runtimeDir, validateDir = runtimeDir, startScript = runtimeDir
}
enum Probe44 {
    static let cliPath = "cli", guiMarker = "guiMarker"
    enum State { case missing }
    struct Sample { let state = State.missing }
    static func core(_ sample: CommandResult, path: String) -> Sample { Sample() }
}
enum Handoff48 {
    typealias Failure = Fake.Failure
    static let base = "fixture", gui = "gui", pending = "pending", marker = "marker", label = "label"
    static let localResidues = [String]()
    static func trusted(_ path: String, directory: Bool = true) -> Bool { true }
    static func absent(_ path: String) -> Bool {
        if [Probe44.guiMarker, Env.runtimeYAML.path, Env.pidFile.path].contains(path) {
            Fake.readback.append(path)
            guard path == Fake.file else { return true }
            let missing = Fake.state == .absent
            if let next = Fake.nextState { Fake.state = next; Fake.nextState = nil }
            return missing
        }
        if path == base + "/helper" { return ["noInstall", "plistOnly"].contains(Fake.scenario) }
        if path.hasSuffix(".plist") { return Fake.scenario != "plistOnly" }
        return true
    }
    static func console() -> Bool { true }
    static func sessionEmpty() -> Bool { true }
    static func parents() -> Bool { true }
    static func missingJob(_ name: String) -> Bool {
        !(name == "com.claudeguard.service" && Fake.scenario == "oldService")
    }
    // GATE
    static func stopTicket() -> String? { nil }
    static func acquire() -> Int32? { Fake.scenario == "lock" ? nil : 1 }
    static func removePrivate(_ path: String, expected: stat? = nil) -> Bool { true }
    static func create(_ data: Data, at: String) throws -> stat {
        Fake.calls += "W"
        if Fake.scenario == "write" { throw Failure.unsafe }
        return stat()
    }
    struct Reservation {
        var current: Bool { Fake.scenario != "secondCheck" }
        init() throws {}
        func withdraw() {}
        func publish(_ source: stat) throws {
            if Fake.scenario == "publish" { throw Failure.unsafe }
        }
        func settle(_ started: CommandResult, source: stat) -> String? { Fake.scenario == "ticket" ? nil : "ticket" }
    }
}
enum FakeShell {
    static func validate(_ path: String, _ args: [String]) -> CommandResult {
        precondition(args.first == "-t")
        Fake.calls += "V"
        return .init(status: Fake.scenario == "validation" ? 1 : 0, output: "")
    }
    static func runAsAdmin(script: URL) -> CommandResult {
        Fake.calls += "A"
        let messages = ["cancel": "0:42: cancelled (-128)", "unknown": "canceled sentinel",
                        "start": "script failed", "denied": "0:42: denied (-60005)"]
        if let message = messages[Fake.scenario] { return .init(status: 1, output: message) }
        return Fake.sample()
    }
    static func stopAsAdmin(_ ticket: String?) -> CommandResult {
        Fake.calls += "S"
        Fake.didStop?()
        if Fake.scenario.hasPrefix("cancel") || Fake.scenario.hasPrefix("manualCancel") {
            return .init(status: 1, output: "0:42: cancelled (-128)")
        }
        if Fake.scenario.hasPrefix("ambiguous") { return .init(status: 1, output: "canceled sentinel") }
        if Fake.scenario.hasPrefix("deny") { return .init(status: 1, output: "0:42: denied (-60005)") }
        if Fake.scenario == "otherCancel" { return .init(status: 1, output: "0:42: error (-60006)") }
        return .init(status: Fake.scenario == "stop" ? 1 : 0, output: "")
    }
}
enum TunProbe {
    static func cliSessionRunning() -> Bool { false }
    static func foreignHalfRoutes() -> [String] { [] }
    static func foreignPrefixMessage(_ value: String) -> String { value }
    static func conflictingTun() -> String? { nil }
    static func defaultInterface() -> String { "fixture" }
    static func residualSample() -> Bool { Fake.calls += "L"; return true }
    static func coreSample() -> Recovery44.Core { Fake.calls += "C"; return .init() }
    static func ourProcessRunning() -> Bool { ["manualCancelLive", "cancelDirty"].contains(Fake.scenario) }
    static func residualTun() -> String? { nil }
    static func failureSnapshot(report: String = "") -> String { "" }
    static func diagnosticReport() -> String { "" }
    static func physicalRouteFailure(_ phys: String) -> String? { Fake.scenario == "physical" ? "unknown" : nil }
    static func tunInterface() -> String? { "fixture" }
    static func routeInterface(_ ip: String) -> String? { Fake.scenario == "route" ? nil : "fixture" }
    struct Owner { let legacy: String? = "fixture" }
    static func tunSample() -> Owner { Owner() }
    static func routeMatches(_ ip: String, _ tun: String) -> Bool { true }
}
enum Prober {
    static func firstIP(_ probes: [String]) async -> String? { Fake.calls += "P"; return "fixture" }
}
enum ClaudeTrace {
    enum Verdict { case ok, unavailable(String), leaked(String) }
    struct Snapshot { let loc = "" }
    struct Result { let snapshot: Snapshot? = nil; let verdict: Verdict }
    static func live(expectedIP: String) async -> Result {
        Fake.calls += "T"
        switch Fake.scenario {
        case "timeout": return Result(verdict: .unavailable("unknown"))
        case "route", "mismatch", "stop", "dirty", "refresh": return Result(verdict: .leaked("sentinel"))
        default: return Result(verdict: .ok)
        }
    }
}
struct Key {
    var constraints: Key { self }
    let expectedExitIP = "fixture", probeURLs = [String]()
}
enum ConfigBuilder {
    static func validInterface(_ value: String) -> String? { value }
    static func tunConfig(_ key: Key, physInterface: String) throws -> String {
        if Fake.scenario == "config" { throw Fake.Failure.unsafe }
        return ""
    }
}
enum Diagnostics40 {
    enum Kind { case preflight, config, validate, attempt, rollback, disconnect, residual }
    enum Outcome { case ok, fail, cancelled, unknown }
    enum Reason { case preflight, config, validate, start, authorization, stop, residual, routeUnconfirmed, tunUnconfirmed, probeUnconfirmed }
}
struct Decision: Equatable {
    let kind: Diagnostics40.Kind
    let reason: Diagnostics40.Reason
}
struct Diagnostics40Trace {
    static let current: Diagnostics40Trace? = .init()
    enum Stop { case monitor, manual, rollback }
    func begin(_ kind: Diagnostics40.Kind) {}
    func result(_ kind: Diagnostics40.Kind, outcome: Diagnostics40.Outcome) {}
    func result(_ kind: Diagnostics40.Kind, _ success: Bool) {}
    func finish(_ result: Diagnostics40.Outcome) {}
    func decision(_ kind: Diagnostics40.Kind, _ reason: Diagnostics40.Reason, cancelled: Bool = false) {
        Fake.record(kind, reason)
    }
    func stopping(_ kind: Stop, generation: Int, baseline: Int?, pid: Int?, name: String?) -> Int { 1 }
    func stopped(_ call: Int?, status: Int32, events: [Recovery44.Event]) {}
}
struct Recovery44 {
    enum Marker {
        case absent, pending
        static func read(_ url: URL) -> Self { Fake.fileExists(atPath: Probe44.guiMarker) ? .pending : .absent }
    }
    struct Core { let pids = [Int]() }
    struct Check {
        let core: Core
        let residual: Bool
        var eligible: Bool { Fake.scenario != "ineligible" }
        let cliActive = false
        let observedInterface: String? = nil
        var events: [Event] {
            (!Fake.file.isEmpty || ["empty", "emptyUnknown"].contains(Fake.scenario)) ? [.noResidual] : [.pendingCore]
        }
    }
    let baseline46: Int? = nil
    func emit(_ events: [Event]) {}
    func coreEvent(_ core: Core) -> Event { .coreMissing }
    enum Event { case stopMonitor, stopManual, stopOther, coreMissing, cleanupUnknown, pendingCore, stopOK, stopFailed, authUnknown, authCancelled, authDenied, authTimeout, noResidual }
    let generation: Int
    var issuedTicket: String?
    // EVENTS
}
struct DiagnosticFailureSummary { let stage, reason: String }
enum Redactor {
    static func sanitizeDiagnostic(_ value: String) -> String { value }
    static func maskIP(_ value: String) -> String { "" }
}
enum ScriptFailure { static func detail(from value: String) -> String { value } }

@main
final class Fixture {
    typealias ConnectFailureKind = MenuInputs.ConnectFailureKind
    var attemptFailure: MenuInputs.AttemptFailure?
    var lastDiagnosticFailure: DiagnosticFailureSummary?
    var transientNotice, probeResult, tunConflict: String?
    var teamKey: Key? = Key()
    var teamKeyStatus = TeamKeyStatus.validUnknownExpiry
    var cliSessionActive = false, proxyRevision = 0, sessionGeneration = 0
    var proxyState = MenuProxyState.off, phase = MenuInputs.Phase.idle
    var connection44 = Recovery44(generation: 0)
    var logTail = "", preflightWarnings = [String]()
    var lastResidual44: [Recovery44.Event] = [.noResidual]
    func loadTeamKey() { fatalError() }
    func refreshEnvironment(loadKey: Bool) {
        if Fake.calls.hasPrefix("L") { Fake.calls += "F" }
        switch Fake.scenario {
        case "refresh", "emptyUnknown", "ambiguousUnknown", "cancelUnknown": lastResidual44 = [.cleanupUnknown]
        case "dirty", "cancelDirty", "manualCancelLive": lastResidual44 = [.pendingCore]
        default: lastResidual44 = [.noResidual]
        }
        let snap = (responsibility: lastResidual44, cliSessionActive: cliSessionActive)
        // REFRESH
    }
    func readback44() -> Bool { Fake.calls += "R"; return Fake.scenario != "dirty" }
    func saveDiagnostics(_ message: String) {}
    static func inspectProxy() -> MenuProxyState { Fake.scenario == "proxy" ? .unknown : .off }
    static func regionDisplayName(from: String?) -> String? { nil }
    // CANCEL
    // CONNECT
    // DISCONNECT

    static func main() async {
        let model = Fixture()
        for (scenario, stage, calls) in [
            ("lock","启动前检查",""), ("secondCheck","启动前检查",""), ("write","配置生成","W"),
            ("oldService","启动前检查",""), ("oldHelper","启动前检查",""), ("proxy","启动前检查",""),
            ("config","配置生成",""), ("validation","配置校验","WV"), ("publish","交接失败","WV"),
            ("cancel","已取消授权","WVA"), ("unknown","授权结果未确认","WVA"),
            ("start","隧道启动失败","WVAR"), ("denied","授权结果未确认","WVAR"), ("ticket","交接失败","WVA"),
            ("timeout","核验超时","WVAPTSR"), ("mismatch","出口与预期不符","WVAPTSR"),
            ("route","保护检查","WVAPTSR"), ("physical","保护检查","WVASR"),
            ("stop","出口与预期不符","WVAPTS"), ("dirty","出口与预期不符","WVAPTSR"),
            ("refresh","出口与预期不符","WVAPTSR"),
            ("plistOnly","","WVAPT"), ("noInstall","","WVAPT"), ("clean","","WVAPT")
        ] {
            Fake.scenario = scenario
            Fake.calls = ""
            Fake.decisions = []
            model.phase = .idle
            model.lastResidual44 = [.noResidual]
            await model.connectObserved()
            precondition(Fake.calls == calls, scenario)
            func expect(_ kind: Diagnostics40.Kind, _ reason: Diagnostics40.Reason, _ summary: String) {
                precondition(Fake.decisions == [.init(kind: kind, reason: reason)], scenario)
                precondition(model.lastDiagnosticFailure?.stage == summary, scenario)
            }
            switch scenario {
            case "lock", "secondCheck", "oldService", "oldHelper", "proxy": expect(.preflight, .preflight, "连接前预检")
            case "config", "write": expect(.config, .config, "生成配置")
            case "validation": expect(.validate, .validate, "配置校验")
            case "publish": expect(.attempt, .start, "隧道交接")
            default: precondition(Fake.decisions.isEmpty)
            }
            let p = MainWindowPresentation.resolve(phase: model.phase, teamKeyStatus: model.teamKeyStatus,
                proxyState: model.proxyState, cliSessionActive: false, hasForeignHalfRoute: false,
                hasConflictingTun: false, hasLegacyServiceWarning: scenario == "plistOnly",
                hasTailscaleDNSWarning: false, transientNotice: model.transientNotice, failure: model.attemptFailure)
            if stage.isEmpty {
                precondition(model.phase.isConnected && p.recentFailure == nil && model.attemptFailure == nil)
                continue
            }
            let hint = p.hint!
            precondition(hint.contains(stage) && !hint.contains("sentinel"), scenario)
            precondition(p.recentFailure == hint && p.announcementText.contains(hint))
            precondition(hint.contains("尚未核验出口") == !calls.contains("S"))
            precondition(hint.contains("已断开") == ["timeout","mismatch","route","physical"].contains(scenario))
            if model.phase.isRecovery { precondition(p.ctaAction == .disconnect && !hint.hasPrefix(stage)) }
            if scenario == "unknown" { precondition(!hint.contains("已取消")) }
            if ["stop", "dirty", "refresh"].contains(scenario) {
                Fake.scenario = "cleared"
                for _ in 0..<2 {
                    model.checkRefresh(.idle, .exitMismatch, scenario == "stop" ? .none : .confirmed)
                }
            }
        }
        print("Stage49 passed 24 connection cases including typed decision and summary checks")
        await startupRollbackCases()
        await disconnectCases()
        await fileCases()
        recoveryRefreshCases()
        refreshWithoutRollback()
    }
}

extension Fixture {
    func checkRefresh(_ expected: MenuInputs.Phase, _ kind: ConnectFailureKind,
                      _ cleanup: MenuInputs.AttemptFailure.Cleanup, duringDisconnect: Bool = false) {
        refreshEnvironment(loadKey: false)
        checkPresentation(expected, kind, cleanup, duringDisconnect: duringDisconnect)
    }

    func checkPresentation(_ expected: MenuInputs.Phase, _ kind: ConnectFailureKind,
                           _ cleanup: MenuInputs.AttemptFailure.Cleanup, duringDisconnect: Bool = false) {
        precondition(phase == expected)
        precondition(lastResidual44 == (expected.isRecovery ? [.cleanupUnknown] : [.noResidual]))
        precondition(attemptFailure == .init(kind, cleanup: cleanup, duringDisconnect: duringDisconnect))
        let needsCleanup = phase.isRecovery || attemptFailure?.cleanup == .unconfirmed
        precondition(needsCleanup == expected.isRecovery)
        let p = MainWindowPresentation.resolve(phase: phase, teamKeyStatus: teamKeyStatus,
            proxyState: .off, cliSessionActive: false, hasForeignHalfRoute: false, hasConflictingTun: false,
            hasLegacyServiceWarning: false, hasTailscaleDNSWarning: false,
            transientNotice: transientNotice, failure: attemptFailure)
        let hint = p.hint!
        precondition(p.recentFailure == hint && p.announcementText.contains(hint))
        precondition(p.ctaAction == (needsCleanup ? .disconnect : .connect))
        for text in [hint, p.announcementText, p.recentFailure!] {
            precondition(text.contains("上次连接可能仍在运行") == needsCleanup)
            precondition(!text.contains("清理结果未确认"))
            precondition(text.contains("已断开") == (cleanup == .confirmed))
            precondition(text.contains("已取消授权") == (kind == .cancelled))
            precondition(text.contains("授权结果未确认") == (kind == .authorization))
            precondition(text.contains("尚未核验出口") == (kind == .handoff))
            precondition(text.contains("出口核验超时") == (kind == .timeout))
            precondition(text.contains("出口与预期不符") == (kind == .exitMismatch))
        }
    }

    static func startupRollbackCases() async {
        let paths = [Probe44.guiMarker, Env.runtimeYAML.path, Env.pidFile.path]
        defer { Fake.file = ""; Fake.state = .absent; Fake.didStop = nil }
        for kind in [ConnectFailureKind.timeout, .exitMismatch] {
            func run(_ path: String, _ state: Fake.FileState, then next: Fake.FileState? = nil) async -> Fixture {
                let model = Fixture()
                Fake.scenario = kind == .timeout ? "timeout" : "mismatch"
                Fake.calls = ""
                Fake.file = ""
                Fake.didStop = {
                    Fake.file = path
                    Fake.state = state
                    Fake.nextState = next
                    Fake.readback = []
                }
                await model.connectObserved()
                Fake.didStop = nil
                precondition(Fake.calls == "WVAPTSR")
                let clean = state == .absent && next == nil
                model.checkPresentation(clean ? .connectFailed(kind) : .disconnectFailed,
                                        kind, clean ? .confirmed : .unconfirmed)
                if clean { precondition(Fake.readback == paths + paths) }
                else { precondition(Fake.readback.contains(path)) }
                return model
            }
            let clean = await run("", .absent)
            clean.checkRefresh(.connectFailed(kind), kind, .confirmed)
            for path in paths {
                for state in [Fake.FileState.present, .unknown] {
                    let model = await run(path, state)
                    for _ in 0..<2 { model.checkRefresh(.disconnectFailed, kind, .unconfirmed) }
                    Fake.state = .absent
                    for _ in 0..<2 { model.checkRefresh(.idle, kind, .confirmed) }
                    // Repeat on a previously confirmed idle and a previously confirmed connectFailed.
                    let failed = await run("", .absent)
                    for candidate in [model, failed] {
                        Fake.file = path
                        Fake.state = state
                        for _ in 0..<2 { candidate.checkRefresh(.needsDisconnect, kind, .unconfirmed) }
                        Fake.state = .absent
                        for _ in 0..<2 { candidate.checkRefresh(.idle, kind, .confirmed) }
                    }
                }
            }
            // The post-stop read and environment refresh must agree before confirming.
            for (first, second) in [(Fake.FileState.unknown, Fake.FileState.absent), (.absent, .present)] {
                let model = await run(Env.pidFile.path, first, then: second)
                Fake.state = .absent
                model.checkRefresh(.idle, kind, .confirmed)
            }
        }
        print("Stage49 passed 14 startup rollback cases, 24 file reappearances and 4 read races")
    }

    static func refreshWithoutRollback() {
        Fake.scenario = "fresh"
        for path in [Probe44.guiMarker, Env.runtimeYAML.path, Env.pidFile.path] {
            for state in [Fake.FileState.present, .unknown] {
                Fake.file = path
                Fake.state = state
                let boot = Fixture()
                boot.phase = .checkingStatus
                boot.refreshEnvironment(loadKey: false)
                precondition(boot.phase == .needsDisconnect && boot.lastResidual44 == [.cleanupUnknown])
                let failed = Fixture()
                failed.phase = .connectFailed(.handoff)
                failed.attemptFailure = .init(.handoff)
                failed.checkRefresh(.needsDisconnect, .handoff, .unconfirmed)
                Fake.state = .absent
                for _ in 0..<2 {
                    boot.refreshEnvironment(loadKey: false)
                    precondition(boot.phase == .idle && boot.attemptFailure == nil && boot.lastResidual44 == [.noResidual])
                    failed.checkRefresh(.idle, .handoff, .none)
                }
            }
        }
        print("Stage49 passed 12 boot and non-rollback refresh cases")
    }

    static func recoveryRefreshCases() {
        Fake.scenario = "fresh"
        let paths = [Probe44.guiMarker, Env.runtimeYAML.path, Env.pidFile.path]
        for phase in [MenuInputs.Phase.needsDisconnect, .disconnectFailed] {
            for path in paths {
                for state in [Fake.FileState.present, .unknown] {
                    // No previous file observation. A later file must still prevent idle.
                    let model = Fixture()
                    model.phase = phase
                    model.attemptFailure = .init(.handoff, cleanup: .unconfirmed)
                    Fake.file = path
                    Fake.state = state
                    for _ in 0..<2 {
                        Fake.readback = []
                        model.checkRefresh(phase, .handoff, .unconfirmed)
                        precondition(Fake.readback.contains(path))
                    }
                    Fake.state = .absent
                    Fake.readback = []
                    model.checkRefresh(.idle, .handoff, .none)
                    precondition(Fake.readback == paths)
                    model.checkRefresh(.idle, .handoff, .none)
                }
            }
        }
        print("Stage49 passed 12 fresh recovery cases with repeated refresh and resolve")
    }

    static func fileCases() async {
        let paths = [Probe44.guiMarker, Env.runtimeYAML.path, Env.pidFile.path]
        precondition(Set(paths).count == 3)
        let cases: [(String, Fake.FileState, String, ConnectFailureKind)] = [
            ("cancelFiles", .present, "LCSF", .cancelled),
            ("ambiguousFiles", .present, "LCSF", .authorization),
            ("denyFiles", .present, "LCSRF", .authorization),
            ("cancelFilesGone", .absent, "LCSF", .cancelled),
            ("stopFiles", .present, "LCSRF", .protection),
            ("stopUnknown", .unknown, "LCSRF", .protection),
            ("stopGone", .absent, "LCSRF", .protection),
            ("emptyUnreadable", .unknown, "LCF", .protection)
        ]
        for path in paths {
            for (name, after, calls, kind) in cases {
                let model = Fixture()
                model.phase = .connected(ip: "fixture", region: nil)
                Fake.scenario = name
                Fake.calls = ""
                Fake.file = path
                Fake.state = name == "emptyUnreadable" ? .unknown : .present
                Fake.readback = []
                Fake.didStop = { Fake.state = after }
                await model.disconnectObserved(rollbackReason: "sentinel", monitor: true)
                Fake.didStop = nil
                let clean = name == "stopGone"
                precondition(Fake.calls == calls, name + path)
                precondition(model.phase == (clean ? .connectFailed(.protection) : .disconnectFailed), name + path)
                precondition(model.attemptFailure?.kind == kind)
                precondition(model.attemptFailure?.cleanup == (clean ? .confirmed : .unconfirmed))
                if kind == .protection { precondition(Fake.readback.contains(path)) }
                if clean { precondition(Fake.readback == paths + paths) }
                let p = MainWindowPresentation.resolve(phase: model.phase, teamKeyStatus: model.teamKeyStatus,
                    proxyState: .off, cliSessionActive: false, hasForeignHalfRoute: false, hasConflictingTun: false,
                    hasLegacyServiceWarning: false, hasTailscaleDNSWarning: false,
                    transientNotice: model.transientNotice, failure: model.attemptFailure)
                let hint = p.hint!
                precondition(p.recentFailure == hint && p.announcementText.contains(hint))
                precondition(hint.contains("已断开") == clean && p.ctaAction == (clean ? .connect : .disconnect))
                precondition(hint.contains("已取消授权") == (kind == .cancelled))
                precondition(hint.contains("授权结果未确认") == (kind == .authorization))
                let auth = kind == .cancelled || kind == .authorization
                if after != .absent {
                    for _ in 0..<2 {
                        model.checkRefresh(.disconnectFailed, kind, .unconfirmed, duringDisconnect: auth)
                    }
                }
                if !clean {
                    Fake.state = .absent
                    let stopped = name == "stopFiles" || name == "stopUnknown"
                    for _ in 0..<2 {
                        model.checkRefresh(.idle, kind, stopped ? .confirmed : .none, duringDisconnect: auth)
                    }
                }
            }
        }
        print("Stage49 passed \(paths.count * cases.count) marker/yaml/pid-only disconnect cases without core or TUN")
    }

    static func disconnectCases() async {
        typealias Failure = MenuInputs.AttemptFailure
        let live = MenuInputs.Phase.connected(ip: "fixture", region: nil)
        let cases: [(String, String, MenuInputs.Phase, ConnectFailureKind?, Failure.Cleanup)] = [
            ("ineligible", "LC", .disconnectFailed, .protection, .unconfirmed),
            ("empty", "LCF", .idle, .protection, .confirmed),
            ("emptyUnknown", "LCF", .needsDisconnect, .protection, .unconfirmed),
            ("normal", "LCSRF", .connectFailed(.exitMismatch), .exitMismatch, .confirmed),
            ("dirty", "LCSRF", .disconnectFailed, .protection, .unconfirmed),
            ("refresh", "LCSRF", .needsDisconnect, .protection, .unconfirmed),
            ("stop", "LCSRF", .disconnectFailed, .protection, .unconfirmed),
            ("cancelClean", "LCSF", .idle, .cancelled, .none),
            ("cancelDirty", "LCSF", .disconnectFailed, .cancelled, .unconfirmed),
            ("cancelUnknown", "LCSF", .needsDisconnect, .cancelled, .unconfirmed),
            ("ambiguousClean", "LCSF", .idle, .authorization, .none),
            ("ambiguousUnknown", "LCSF", .needsDisconnect, .authorization, .unconfirmed),
            ("denyStop", "LCSRF", .disconnectFailed, .authorization, .unconfirmed),
            ("otherCancel", "LCSRF", .disconnectFailed, .cancelled, .unconfirmed),
            ("manualCancelIdle", "LCSF", .idle, .cancelled, .none),
            ("manualCancelLive", "LCSF", live, .cancelled, .unconfirmed),
            ("manual", "LCSRF", .idle, nil, .none)
        ]
        for (name, calls, phase, kind, cleanup) in cases {
            Fake.scenario = name
            Fake.calls = ""
            Fake.decisions = []
            let model = Fixture()
            model.phase = live
            model.lastResidual44 = [.cleanupUnknown]
            let manual = name.hasPrefix("manual")
            await model.disconnectObserved(rollbackReason: manual ? nil : "sentinel", monitor: !manual && name != "normal")
            precondition(Fake.calls == calls && model.phase == phase, name)
            let p = MainWindowPresentation.resolve(phase: model.phase, teamKeyStatus: model.teamKeyStatus,
                proxyState: model.proxyState, cliSessionActive: false, hasForeignHalfRoute: false,
                hasConflictingTun: false, hasLegacyServiceWarning: false, hasTailscaleDNSWarning: false,
                transientNotice: model.transientNotice, liveProxy: .off, failure: model.attemptFailure)
            guard let kind else {
                precondition(model.attemptFailure == nil && p.recentFailure == nil && p.hint == nil)
                continue
            }
            let auth = kind == .cancelled || kind == .authorization
            precondition(model.attemptFailure == Failure(kind, cleanup: cleanup, duringDisconnect: auth), name)
            let hint = p.hint!
            precondition(p.recentFailure == hint && p.announcementText.contains(hint), name)
            precondition(!hint.contains("尚未核验出口") && !hint.contains("sentinel"), name)
            precondition(hint.contains("已断开") == (cleanup == .confirmed), name)
            precondition(hint.contains("已取消授权") == (kind == .cancelled), name)
            precondition(hint.contains("授权结果未确认") == (kind == .authorization), name)
            precondition(hint.contains("保护检查") == (kind == .protection), name)
            precondition(hint.contains("出口与预期不符") == (kind == .exitMismatch), name)
            if phase.isRecovery { precondition(p.ctaAction == .disconnect && hint.hasPrefix("上次连接"), name) }
            if cleanup == .none { precondition(!hint.contains("清理"), name) }
            if phase.isRecovery {
                Fake.scenario = "cleared"
                let stopped = name == "dirty" || name == "refresh"
                for _ in 0..<2 {
                    model.checkRefresh(.idle, kind, stopped ? .confirmed : .none, duringDisconnect: auth)
                }
            }
        }
        // A superseding session must win over the late stop completion.
        let newer = Fixture()
        Fake.scenario = "cancelStale"
        Fake.calls = ""
        Fake.didStop = {
            newer.sessionGeneration += 1
            newer.phase = live
            newer.attemptFailure = nil
        }
        await newer.disconnectObserved(rollbackReason: "sentinel")
        Fake.didStop = nil
        precondition(Fake.calls == "LCS" && newer.phase == live && newer.attemptFailure == nil)
        print("Stage49 passed \(cases.count + 1) disconnectObserved cases")
    }
}
