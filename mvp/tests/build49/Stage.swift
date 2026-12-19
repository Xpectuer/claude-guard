import Foundation

// RESULT
// VERIFIER
enum Fake {
    static var scenario = ""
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
    static let resources = runtimeDir
    static let runtimeYAML = runtimeDir, mihomoPath = runtimeDir, validateDir = runtimeDir, startScript = runtimeDir
}
enum Probe44 {
    static let cliPath = "cli"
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
    static func acquire() -> Int32? { 1 }
    static func removePrivate(_ path: String, expected: stat? = nil) -> Bool { true }
    static func create(_ data: Data, at: String) throws -> stat { Fake.calls += "W"; return stat() }
    struct Reservation {
        let current = true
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
        return .init(status: Fake.scenario == "stop" ? 1 : 0, output: "")
    }
}
enum TunProbe {
    static func cliSessionRunning() -> Bool { false }
    static func foreignHalfRoutes() -> [String] { [] }
    static func foreignPrefixMessage(_ value: String) -> String { value }
    static func conflictingTun() -> String? { nil }
    static func defaultInterface() -> String { "fixture" }
    static func ourProcessRunning() -> Bool { false }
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
    enum Kind { case preflight, config, validate }
    enum Reason { case preflight, config, validate, routeUnconfirmed, tunUnconfirmed, probeUnconfirmed }
}
struct Recovery44 {
    enum Event { case stopOK, stopFailed, authUnknown, authCancelled, authDenied, authTimeout, noResidual }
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
        if Fake.scenario == "refresh" { lastResidual44 = [.authUnknown]; phase = .needsDisconnect }
    }
    func readback44() -> Bool { Fake.calls += "R"; return Fake.scenario != "dirty" }
    func saveDiagnostics(_ message: String) {}
    static func inspectProxy() -> MenuProxyState { Fake.scenario == "proxy" ? .unknown : .off }
    static func regionDisplayName(from: String?) -> String? { nil }
    // CANCEL
    // CONNECT

    static func main() async {
        let model = Fixture()
        for (scenario, stage, calls) in [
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
            model.phase = .idle
            model.lastResidual44 = [.noResidual]
            await model.connectObserved()
            precondition(Fake.calls == calls, scenario)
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
        }
        print("Stage49 passed 21 synthetic cases")
    }
}
