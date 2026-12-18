import Foundation

typealias Object = [String: Any]
typealias State = SystemProxyControl.State
enum SystemProxyControl {
    enum State: String { case on, off, unknown }
    static func inspect() -> State {
        let s = CLI.states.count > 1 ? CLI.states.removeFirst() : CLI.states[0]
        CLI.events.append(s.rawValue)
        return s
    }
}
struct Memory {
    static let shared = Memory()
    func contentsEqual(atPath: String, andPath: String) -> Bool { CLI.fault != "version" }
    func removeItem(at url: URL) throws { CLI.files.remove(url.lastPathComponent) }
}
enum Env {
    static let resources = URL(fileURLWithPath: "/synthetic", isDirectory: true)
    static let runtimeYAML = resources.appendingPathComponent("runtime.yaml")
    static let logFile = resources.appendingPathComponent("log")
}
enum Shell {
    static func run(_ command: String, _ args: [String]) -> (output: String, status: Int) {
        precondition(command == "/usr/bin/tail")
        return ("WARN private-marker", 0)
    }
}
struct Route { let net, iface: String }
enum DNSProbe {
    static func legacyServiceWarning() -> String? { nil }
    static func tailscaleOverridesDefault() -> Bool { false }
    static func defaultResolvers() -> [String] { [] }
}
enum TunProbe {
    static func ourProcessRunning() -> Bool { CLI.fault == "GUI" }
    static func runningPIDs() -> [Int32] { [] }
    static func explicitHalfRoutes() -> [Route] { CLI.fault == "foreign" ? [Route(net:"", iface:"")] : [] }
    static func defaultInterface() -> String? { CLI.fault == "physical" ? nil : "en0" }
    static func routeInterface(_ ip: String) -> String? { "tun" }
    static func routeGateway(_ ip: String) -> String? { nil }
    static func tunInterface() -> String? { "tun" }
    static let ipv6Targets = ["a","b","c"]
    static func ipv6Rejected(_ ip: String, on: String, index: Int) -> Bool { CLI.fault != "reject" }
    static func ipv6Failure() -> String? { CLI.fault == "v6" ? "v6" : nil }
    static func physicalRouteFailure(_ phys: String, recordURL: URL) -> String? { CLI.fault == "route" ? "route" : nil }
    static func routeMatches(_ ip: String, _ tun: String) -> Bool { CLI.fault != "drift" }
}
enum ConfigBuilder {
    static func validInterface(_ name: String?) -> String? { name }
    static func tunConfig(_ tk: TeamKeyReader, physInterface: String) throws -> String { "yaml" }
}
struct TeamKeyReader {
    static func decode(_ data: Data) throws -> Self { Self() }
    let constraints = (probeURLs: [String](), expectedExitIP: "test")
}
enum Prober { static func firstIP(_ urls: [String]) async -> String? { "test" } }
struct ClaudeTrace {
    let verdict = true
    static func live(expectedIP: String, logURL: URL) async -> Self { Self() }
}
enum ConnectVerifier {
    case connected, leaked(String), waiting
    static func evaluate(tun: String?, lower: String?, mid: String?, upper: String?,
                         exitIP: String?, expectedIP: String, trace: Bool) -> Self {
        switch CLI.fault {
        case "timeout": return .waiting
        case "leak": return .leaked("leak")
        default: return .connected
        }
    }
}
enum Fault: Error { case write }
enum CLI {
    static let base = Env.resources, state = base, auth = "auth"
    static let input = base.appendingPathComponent("input")
    static let monitorFile = base.appendingPathComponent("monitor")
    static let failureFile = base.appendingPathComponent("failure")
    static let diagnosticsFile = base.appendingPathComponent("diag")
    static var states = [State.off], events = [String](), files = Set<String>()
    static var fault = "", startCode: Int32 = 0, stopCode: Int32 = 0
    static var running: Int32?, sessionID: String?, output = Object()
    static var missing = false
    static var fixtureKey: Data? { fault == "key" ? nil : Data() }
    static var pulse: (pid: Int, checks: Int)? { monitored ? (1, 2) : nil }
    static var monitored: Bool { files.contains("monitor") }
    static func exists(_ url: URL) -> Bool {
        precondition(!url.lastPathComponent.contains("proxy"))
        return files.contains(url.lastPathComponent)
    }
    static func read(_ name: String) -> String? { running == nil ? nil : "tun" }
    static func conflictingTun() -> String? { fault == "conflict" ? "conflict" : nil }
    static func foreignRoutes() -> [Route] { TunProbe.explicitHalfRoutes() }
    static func routeProbeTargets() -> [String] { [] }
    static func saveFailureDiagnostics(_ reason: String) { events.append("diag") }
    static func launchMonitor() -> Bool {
        events.append("launch")
        if fault == "launch" { return false }
        files.insert("monitor")
        return true
    }
    static func retire(_ session: String) { events.append("retire") }
    static func helper(_ action: String) -> (status: Int32, output: String) {
        events.append(action)
        if action == "start" {
            if startCode == 0 { running = 42; sessionID = "session" }
            return (startCode, "")
        }
        precondition(action == "stop")
        if stopCode == 0 && fault != "alive" { running = nil; sessionID = nil }
        if fault == "changed" { sessionID = "other" }
        return (stopCode, "")
    }
    static func writePrivate(_ data: Data, to url: URL) throws {
        let name = url.lastPathComponent
        events.append("+" + name)
        files.insert(name)
        if fault == "+" + name { throw Fault.write }
    }
    static func memoryUnlink(_ url: URL) -> Int {
        let name = url.lastPathComponent
        events.append("-" + name)
        missing = false
        if fault == "-" + name { return -1 }
        missing = files.remove(name) == nil
        return missing ? -1 : 0
    }
    static func done(_ ok: Bool, _ result: Object = [:]) {
        output = result
        output["ok"] = ok
        events.append(ok ? "ok" : "fail")
    }
    static func fail(_ message: String) { done(false, ["error": message]) }
