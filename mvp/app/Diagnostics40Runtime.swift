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

// Each box belongs to exactly one connection baseline or one stop interval.
// Readers never wait for the worker. No raw kernel attribute enters the recorder.
final class Identity46: @unchecked Sendable {
    typealias Match = Diagnostics40.Match46
    struct Features: Equatable, Sendable {
        let pid: Int32
        let seconds, micros: Int
        let name: String?
        let index: UInt32?
    }
    private let lock = NSLock()
    private var value: Features?
    private final class Slots: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func take() -> Bool {
            guard lock.try() else { return false }
            defer { lock.unlock() }
            guard count < 2 else { return false }
            count += 1
            return true
        }
        func release() {
            lock.lock()
            count -= 1
            lock.unlock()
        }
    }
    private static let capacity = Slots()

    static func sample(pid: Int32?, name: String?) -> Identity46? {
        #if DIAGNOSTICS40_RECORDER_TEST || MENU036_TEST
        return nil
        #else
        guard let pid, pid > 0, capacity.take() else { return nil }
        let box = Identity46()
        DispatchQueue.global(qos: .utility).async {
            defer { capacity.release() }
            box.capture { read(pid, name) }
        }
        return box
        #endif
    }

    private static func read(_ pid: Int32, _ name: String?) -> Features? {
        var info = kinfo_proc()
        var bytes = MemoryLayout<kinfo_proc>.size
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &bytes, nil, 0) == 0,
              bytes == MemoryLayout<kinfo_proc>.size, info.kp_proc.p_pid == pid else { return nil }
        let time = info.kp_proc.p_un.__p_starttime
        let index = name.map { if_nametoindex($0) }
        guard time.tv_sec > 0, (0..<1_000_000).contains(time.tv_usec), index != 0 else { return nil }
        return Features(pid: pid, seconds: time.tv_sec, micros: Int(time.tv_usec), name: name, index: index)
    }

    func capture(_ read: () -> Features?) {
        guard let first = read(), first == read() else { return }
        lock.lock()
        value = first
        lock.unlock()
    }

    func snapshot() -> Features? {
        guard lock.try() else { return nil }
        defer { lock.unlock() }
        return value
    }

    static func compare(_ base: Features?, _ current: Features?) -> (Match, Match) {
        guard let base, let current else { return (.unknown, .unknown) }
        guard base.pid != current.pid || (base.seconds == current.seconds && base.micros == current.micros),
              base.index == nil || current.index == nil || (base.name == current.name) == (base.index == current.index) else { return (.unknown, .unknown) }
        return (base.pid == current.pid ? .sameFeatures : .changed,
                base.index == nil || current.index == nil ? .unknown : (base.index == current.index ? .sameFeatures : .changed))
    }
}

extension Diagnostics40Trace {
    struct Stop46 {
        let call: R.Call
        let baseline: Identity46.Features?
        let interval: Identity46?
    }

    func stopping(_ site: D.Site46, generation: UInt64, baseline: Identity46? = nil,
                  pid: Int32? = nil, name: String? = nil) -> Stop46? {
        let base = generation == 0 ? nil : baseline?.snapshot()
        guard let call = recorder.dispatch(action, .stop, site: site, generation: generation,
            process: base == nil ? .unknown : .baseline, interface: base?.index == nil ? .unknown : .baseline)
        else { return nil }
        return Stop46(call: call, baseline: base,
                      interval: base == nil ? nil : Identity46.sample(pid: pid, name: name))
    }

    func stopped(_ stop: Stop46?, status: Int32, events: [D.Evidence44]) {
        guard let stop else { return }
        let (process, interface) = Identity46.compare(stop.baseline, stop.interval?.snapshot())
        let classification: D.Return46
        if status == 0 { classification = .success }
        else if events.contains(.authCancelled) { classification = .cancelled }
        else if events.contains(.authDenied) { classification = .denied }
        else if events.contains(.authTimeout) { classification = .timeout }
        else { classification = .failed }
        let code = UInt8(exactly: status)
        recorder.returned(stop.call, result: status == 0 ? .ok : (classification == .cancelled ? .cancelled : .fail),
                          code: code, gap: code == nil ? .unknown : .none, classification: classification,
                          process: process, interface: interface)
    }
}
