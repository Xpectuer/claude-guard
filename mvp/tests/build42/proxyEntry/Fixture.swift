import Foundation

enum SystemProxyControl {
    enum State: String { case off, on, unknown }
    static func inspect() -> State {
        print("inspect")
        return State(rawValue: ProcessInfo.processInfo.environment["STATE"]!)!
    }
    static func disable() -> String? {
        print("disable")
        return ProcessInfo.processInfo.environment["STATE"] == "unknown" ? "unverified" : nil
    }
}

enum AgentCLI {
    static func run(_ args: [String]) -> Never {
        print("agent", args)
        exit(0)
    }
}

enum Env { static let defaultTeamKey = URL(fileURLWithPath: "/fixture") }
func selftest(teamkeyPath: String) { print("selftest", teamkeyPath) }
