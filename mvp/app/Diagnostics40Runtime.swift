import Darwin
import Foundation

/// Production metadata and clocks. Never construct a recorder for export-only CLI.
enum Diagnostics40Runtime {
    private static let os: String? = {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let version = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        return Diagnostics40.validVersion(version) ? version : nil
    }()

    #if arch(arm64)
    private static let arch = Diagnostics40.Arch.arm64
    #elseif arch(x86_64)
    private static let arch = Diagnostics40.Arch.x86_64
    #else
    private static let arch = Diagnostics40.Arch.unknown
    #endif

    static func utc(_ date: Date = Date()) -> String {
        date.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true))
    }

    static func context() -> Diagnostics40.Context {
        .init(generatedUTC: utc(), os: os, arch: arch)
    }

    static func start(_ client: Diagnostics40.Client) -> Diagnostics40Recorder {
        .start(.init(client: client, os: os, arch: arch,
                     clock: .init(nanoseconds: { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) },
                                  utc: { utc() })))
    }
}

/// Bound once per original action. Detached work must capture this value
/// explicitly. No arguments carry process output, addresses or paths.
struct Diagnostics40Trace: Sendable {
    typealias R = Diagnostics40Recorder
    typealias D = Diagnostics40
    @TaskLocal static var current: Diagnostics40Trace?
    let recorder: R
    let action: R.Action

    init?(_ recorder: R?) {
        guard let recorder, let action = recorder.begin() else { return nil }
        self.recorder = recorder
        self.action = action
    }

    func begin(_ kind: D.Kind) {
        recorder.observe(action, .init(kind: kind, phase: .begin, result: .ok))
    }

    func result(_ kind: D.Kind, _ ok: Bool) {
        recorder.observe(action, .init(kind: kind, phase: .result, result: ok ? .ok : .fail))
    }

    func decision(_ kind: D.Kind, _ reason: D.Reason, cancelled: Bool = false) {
        recorder.observe(action, .init(kind: kind, phase: .decision,
                                       result: cancelled ? .cancelled : .fail, reason: reason))
    }

    func dispatch(_ kind: R.DispatchKind) -> R.Call? { recorder.dispatch(action, kind) }

    func returned(_ call: R.Call?, status: Int32, cancelled: Bool = false) {
        guard let call else { return }
        let code = UInt8(exactly: status)
        recorder.returned(call, result: cancelled ? .cancelled : (status == 0 ? .ok : .fail),
                          code: code, gap: code == nil ? .unknown : .none)
    }

    func evidence(_ event: D.Evidence44, generation: UInt64) {
        recorder.observe44(action, event, generation: generation)
    }

    func result(_ kind: D.Kind, outcome: D.Outcome) {
        recorder.observe(action, .init(kind: kind, phase: .result, result: outcome))
    }

    func core(_ call: R.Call?, seen: Bool, certain: Bool = true) {
        guard let call else { return }
        recorder.returned(call, result: certain ? (seen ? .ok : .fail) : .unknown)
    }

    func tun(_ seen: Bool, certain: Bool = true) {
        recorder.observe(action, .init(kind: .tun, phase: .result, result: certain ? (seen ? .ok : .fail) : .unknown,
                                       tun: certain ? (seen ? .seen : .notSeen) : .unknown))
    }

    func route(_ matched: Bool?, target: UInt8? = nil, status: Int32? = nil) {
        let code = status.flatMap(UInt8.init(exactly:))
        let route: D.Route = (status ?? 0) != 0 ? .nonzero :
            matched.map { $0 ? .matched : .unmatched } ?? .unknown
        recorder.observe(action, .init(kind: .route, phase: .result,
                                       result: route == .matched ? .ok : route == .unknown ? .unknown : .fail,
                                       code: code, family: target == nil ? .v4 : .v6, target: target,
                                       route: route, gap: status != nil && code == nil ? .unknown : .none))
    }

    func probe(_ value: D.Probe, family: D.Family? = nil) {
        recorder.observe(action, .init(kind: .probe, phase: .result,
                                       result: value == .matched ? .ok : value == .unknown ? .unknown : .fail,
                                       family: family, probe: value, role: .exit))
    }

    func finish(_ outcome: D.Outcome, coverage: R.Coverage = .unknown) {
        recorder.finish(action, result: outcome, coverage: coverage)
    }
}
