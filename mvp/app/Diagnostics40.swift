import Foundation
import MachO

/// Schema 1. Only canonical Data crosses the persistence boundary.
enum Diagnostics40 {
    enum Source: String, Codable, CaseIterable, Sendable { case `guard`, helper, mihomo }
    enum Client: String, Codable, Sendable { case gui, cli }
    enum Arch: String, Codable, Sendable { case arm64, x86_64, unknown }
    enum Kind: String, Codable, Sendable {
        case runOpen, runEnd, attempt, preflight, config, validate, start, tun, route, probe
        case verify, watch, disconnect, rollback, stop, residual, restore, quit, coreState, drop, evidence44
    }
    enum Evidence44: String, Codable, Sendable {
        case tunExec, tunParse, tunMissing, tunNoAddress, tunMatch, tunChanged
        case coreExec, coreParse, coreMissing, coreMatch, coreChanged, coreUnbound
        case stopMonitor, stopManual, stopQuit, stopOther
        case authCancelled, authDenied, authTimeout, authUnknown, stopOK, stopFailed
        case pendingDNS, pendingRoutes, pendingCore, pendingTun, cleanupUnknown, noResidual

        enum Column: String, CaseIterable { case tun, core, request, authorization, stop, residual }
        var column: Column {
            switch self {
            case .tunExec, .tunParse, .tunMissing, .tunNoAddress, .tunMatch, .tunChanged: return .tun
            case .coreExec, .coreParse, .coreMissing, .coreMatch, .coreChanged, .coreUnbound: return .core
            case .stopMonitor, .stopManual, .stopQuit, .stopOther: return .request
            case .authCancelled, .authDenied, .authTimeout, .authUnknown: return .authorization
            case .stopOK, .stopFailed: return .stop
            case .pendingDNS, .pendingRoutes, .pendingCore, .pendingTun, .cleanupUnknown, .noResidual: return .residual
            }
        }

        var outcome: Outcome {
            switch self {
            case .tunExec, .tunParse, .coreExec, .coreParse, .coreUnbound, .stopOther,
                 .authUnknown, .cleanupUnknown: return .unknown
            case .tunMatch, .coreMatch, .stopMonitor, .stopManual, .stopQuit, .stopOK, .noResidual: return .ok
            case .authCancelled: return .cancelled
            default: return .fail
            }
        }
    }
    enum Site46: String, Codable, Sendable {
        case startupRollback, monitor, manual, rollback, quit
        var request: Evidence44 {
            switch self {
            case .monitor: return .stopMonitor
            case .manual: return .stopManual
            case .quit: return .stopQuit
            case .startupRollback, .rollback: return .stopOther
            }
        }
    }
    enum Match46: String, Codable, Sendable { case baseline, sameFeatures, changed, unknown }
    enum Return46: String, Codable, Sendable { case success, cancelled, denied, timeout, failed }
    enum Phase: String, Codable, Sendable { case begin, result, decision }
    enum Outcome: String, Codable, Sendable { case ok, fail, cancelled, unknown, notRun }
    enum Reason: String, Codable, Sendable {
        case none, preflight, config, validate, authorization, start, tunUnconfirmed
        case routeUnconfirmed, probeUnconfirmed, verifyWindow, monitorUnconfirmed
        case stop, residual, restore, unknown
    }
    enum Family: String, Codable, Sendable { case v4, v6, unknown }
    enum Tun: String, Codable, Sendable { case seen, notSeen, unknown }
    enum Route: String, Codable, Sendable { case matched, unmatched, nonzero, unknown }
    enum Probe: String, Codable, Sendable { case matched, unmatched, unavailable, unknown }
    enum Parse: String, Codable, Sendable { case accepted, rejected, unknown }
    enum Role: String, Codable, Sendable { case exit, tunnel, core, other, unknown }
    enum Use: String, Codable, Sendable { case used, unused, unknown }
    // The snapshot bridge carries a set of gaps. A pending ticket travels
    // only in memory, never through the event codec or a completeness watermark.
    struct Gap: Hashable, Decodable, CaseIterable, Sendable {
        private enum Code: String, CaseIterable, Codable, Sendable {
            case none, unknown, sourceMissing, noAccess, busy, dropped, writeFailed
            case incomplete, rotated, clock, timeout, invalid, trimmed, pending46
        }
        private struct Ticket: Hashable, Sendable {
            let run, op, request, cut: UInt64
        }
        private let code: Code
        private let ticket: Ticket?
        private init(_ code: Code, _ ticket: Ticket? = nil) {
            self.code = code
            self.ticket = ticket
        }
        init(from decoder: Decoder) throws {
            self.init(try Code(from: decoder))
        }
        var rawValue: String { code.rawValue }
        var transient: Bool { code == .pending46 }
        static let allCases = Code.allCases.map { Gap($0) }
        static func pending(run: UInt64, op: UInt64, request: UInt64, cut: UInt64) -> Gap {
            Gap(.pending46, Ticket(run: run, op: op, request: request, cut: cut))
        }
        static let none = Gap(.none)
        static let unknown = Gap(.unknown)
        static let sourceMissing = Gap(.sourceMissing)
        static let noAccess = Gap(.noAccess)
        static let busy = Gap(.busy)
        static let dropped = Gap(.dropped)
        static let writeFailed = Gap(.writeFailed)
        static let incomplete = Gap(.incomplete)
        static let rotated = Gap(.rotated)
        static let clock = Gap(.clock)
        static let timeout = Gap(.timeout)
        static let invalid = Gap(.invalid)
        static let trimmed = Gap(.trimmed)
        static let pending46 = Gap(.pending46)
    }

    struct Release: Equatable, Sendable {
        let app: String
        let build: Int

        init?(_ info: [String: Any]) {
            guard info["CFBundleIdentifier"] as? String == "com.claudeguard.mvp",
                  info["CFBundleExecutable"] as? String == "ClaudeGuardMVP",
                  let app = info["CFBundleShortVersionString"] as? String, validVersion(app),
                  let value = info["CFBundleVersion"] as? String,
                  let build = Int(value), build > 0, String(build) == value else { return nil }
            self.app = app
            self.build = build
        }

        // The linker copies the packaging plist into both executables. A private
        // section avoids changing the CLI's Bundle.main or resource lookup.
        private static func embedded() -> Release? {
            guard let header = _dyld_get_image_header(0) else { return nil }
            let image = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
            var size: UInt = 0
            guard let bytes = getsectiondata(image, "__TEXT", "__cg_info", &size),
                  (1...65536).contains(size),
                  let info = try? PropertyListSerialization.propertyList(
                    from: Data(bytes: bytes, count: Int(size)), format: nil) as? [String: Any]
            else { return nil }
            return Release(info)
        }

        static let current: Release? = {
            #if DIAGNOSTICS44_CODEC_TEST
            return embedded()
            #elseif DIAGNOSTICS40_PUBLISHER_UT || DIAGNOSTICS40_RECORDER_TEST || DIAGNOSTICS40_GUI_UT || DIAGNOSTICS40_MODEL_UT
            return Release(["CFBundleIdentifier": "com.claudeguard.mvp", "CFBundleExecutable": "ClaudeGuardMVP",
                            "CFBundleShortVersionString": "0.3.6", "CFBundleVersion": "43"])
            #else
            guard let release = embedded(), release.app == "0.3.6", release.build == 50 else { return nil }
            #if AGENT_CLI
            // A standalone CLI has only the embedded copy. In the distribution
            // also check the enclosing app, independently of the working directory.
            guard let executable = Bundle.main.executableURL?.resolvingSymlinksInPath() else { return nil }
            let cli = executable.deletingLastPathComponent()
            let root = cli.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            guard root.pathExtension == "app",
                  cli.pathComponents.suffix(3).elementsEqual(["Contents", "Resources", "cli"])
            else { return release }
            let info = Bundle(url: root)?.infoDictionary
            #else
            let info = Bundle.main.infoDictionary
            #endif
            guard let info, Release(info) == release else { return nil }
            return release
            #endif
        }()

        static func supportsStop46(_ build: Int?) -> Bool {
            build == 46 || build == 47 || build == 48 || build == 49 || build == 50
        }

        static func supportsEvidence44(_ build: Int) -> Bool {
            build == 44 || build == 45 || supportsStop46(build)
        }

        // A historical 40 label can also come from build 42. Preserve the
        // recorded pair without inferring which executable produced it.
        static func accepts(app: String, build: Int) -> Bool {
            guard app == "0.3.6" else { return false }
            if build == 40 || build == 43 { return true }
            // Build 47 used the 46 wire format. No probe-specific keys are
            // added to the canonical encoder, including for historical reads.
            return current?.build == 50 && supportsEvidence44(build)
        }
    }

    static func validVersion(_ value: String) -> Bool {
        let fields = value.split(separator: ".", omittingEmptySubsequences: false)
        return fields.count == 3 && fields.allSatisfy {
            guard let number = UInt16($0) else { return false }
            return String(number) == $0
        }
    }

    static func validUTC(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        let pattern = Array("0000-00-00T00:00:00.000Z".utf8)
        guard bytes.count == pattern.count,
              zip(bytes, pattern).allSatisfy({ $1 == 48 ? (48...57).contains($0) : $0 == $1 }) else { return false }
        func number(_ range: Range<Int>) -> Int {
            bytes[range].reduce(0) { $0 * 10 + Int($1) - 48 }
        }
        let year = number(0..<4), month = number(5..<7)
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        let days = [0,31,leap ? 29 : 28,31,30,31,30,31,31,30,31,30,31]
        return year > 0 && (1...12).contains(month) && (1...days[month]).contains(number(8..<10))
            && number(11..<13) < 24 && number(14..<16) < 60 && number(17..<19) < 60
    }

    struct Header: Decodable, Sendable {
        var v = 1
        let src: Source
        let segment, run, firstSeq: UInt64
        var slot: Int? { segment == 0 ? nil : Int((segment - 1) % 4) }

        func encoded() -> Data? {
            guard v == 1, segment > 0, run > 0, firstSeq > 0 else { return nil }
            let line = #"{"v":1,"src":"\#(src.rawValue)","segment":\#(segment),"run":\#(run),"firstSeq":\#(firstSeq)}"#
            return Data((line + "\n").utf8)
        }

        static func decode(_ data: Data) -> Self? {
            guard data.count <= 256, let header = try? JSONDecoder().decode(Self.self, from: data),
                  header.encoded() == data else { return nil }
            return header
        }
    }

    /// Capture (run, op) at entry and carry it into callbacks. The recorder assigns
    /// seq before queue admission, then binds segment on the serial writer.
    /// Guard owns attempt and policy decisions. Only the outer start/stop caller
    /// emits helper pairs. A known, attributed response is required for its version.
    /// Only dedicated validation/process observations emit mihomo results.
    /// Combined CLI watch results stay on guard. Never pass command output here.
    struct Event: Decodable, Sendable {
        var v = 1
        var build = Release.current?.build ?? 0
        var app = Release.current?.app ?? ""
        var os: String?, helperVersion: String?
        var arch: Arch
        var src: Source
        var observer = "caller"
        var client: Client
        var segment, run, op, seq: UInt64
        var utc: String
        var monoMs: UInt64
        var elapsedMs: UInt32?
        var code: UInt8?
        var kind: Kind
        var phase: Phase
        var result: Outcome
        var reason: Reason = .none
        var family: Family?
        var target: UInt8?
        var tun: Tun?
        var route: Route?
        var probe: Probe?
        var parse: Parse?
        var role: Role?
        var gap: Gap = .none
        var count: UInt32 = 0
        var helperUse: Use = .unknown, coreUse: Use = .unknown

        var evidence44: Evidence44?
        var generation: UInt64?
        var request46: UInt64?
        var site46: Site46?
        var process46: Match46?
        var interface46: Match46?
        var returned46: Return46?

        var critical: Bool {
            kind == .drop || [.rollback, .stop, .disconnect, .residual, .restore, .quit, .runEnd].contains(kind)
                || (phase == .decision && (result == .fail || result == .cancelled))
        }

        // Only these caller observations carry a process termination status.
        // A core presence check is a Boolean observation, not a process exit.
        private var acceptsCode: Bool {
            guard phase == .result && result != .notRun else { return false }
            switch (src, kind) {
            case (.helper, .start), (.helper, .stop), (.mihomo, .validate), (.guard, .route): return true
            default: return false
            }
        }

        private var valid: Bool {
            guard !gap.transient, code == nil || acceptsCode,
                  elapsedMs == nil || (phase == .result && result != .notRun &&
                      ![.runOpen, .runEnd, .drop].contains(kind)),
                  v == 1, Release.accepts(app: app, build: build), observer == "caller",
                  segment > 0, run > 0, op > 0, seq > 0, validUTC(utc),
                  os.map(validVersion) ?? true,
                  helperVersion.map({ src == .helper && phase == .result && validVersion($0) }) ?? true,
                  reason == .none || (phase == .decision && (result == .fail || result == .cancelled)),
                  family == nil || kind == .route || kind == .probe,
                  role == nil || kind == .route || kind == .probe,
                  parse == nil || [.route, .probe, .tun, .validate, .config, .coreState].contains(kind),
                  target.map({ family == .v6 && (1...3).contains($0) }) ?? true,
                  tun == nil || kind == .tun, route == nil || kind == .route, probe == nil || kind == .probe,
                  (helperUse == .unknown && coreUse == .unknown)
                    || (src == .guard && (kind == .attempt || kind == .runEnd) && phase == .result)
            else { return false }
            if Release.supportsStop46(build) && client == .gui && kind == .stop {
                guard src == .helper, op >= 2, let generation, let request46, request46 > 0,
                      site46 != nil, evidence44 == nil, count == 0 else { return false }
                if phase == .begin {
                    return request46 == seq && result == .ok && returned46 == nil &&
                        (process46 == .unknown || (generation > 0 && process46 == .baseline)) &&
                        (interface46 == .unknown || (process46 == .baseline && interface46 == .baseline))
                }
                guard phase == .result, request46 < seq, let process46, let interface46, let returned46,
                      process46 != .baseline, interface46 != .baseline,
                      generation != 0 || (process46 == .unknown && interface46 == .unknown)
                else { return false }
                switch returned46 {
                case .success: return result == .ok && code == 0
                case .cancelled: return result == .cancelled && code == 1
                case .denied, .timeout: return result == .fail && code == 1
                case .failed: return result == .fail && code != 0
                }
            }
            guard request46 == nil, site46 == nil, process46 == nil, interface46 == nil,
                  returned46 == nil else { return false }
            if kind == .evidence44 {
                guard app == "0.3.6", Release.supportsEvidence44(build), client == .gui, src == .guard, op >= 2,
                      phase == .result, let evidence44, generation != nil,
                      result == evidence44.outcome, elapsedMs == nil, gap == .none, count == 0
                else { return false }
                return true
            }
            guard evidence44 == nil, generation == nil else { return false }
            if result == .notRun && (target != nil || tun != nil || route != nil || probe != nil ||
                family != nil || role != nil || parse != nil || helperVersion != nil || code != nil) { return false }
            if kind == .drop { return op == 1 && count > 0 && gap == .dropped && helperVersion == nil }
            guard count == 0 else { return false }
            switch src {
            case .helper: return op >= 2 && (kind == .start || kind == .stop) && phase != .decision
            case .mihomo: return op >= 2 && (kind == .validate || kind == .coreState) && phase != .decision
            case .guard:
                switch kind {
                case .runOpen: return op == 1 && seq == 1 && phase == .begin && result == .ok
                case .runEnd: return op == 1 && phase == .result
                case .start, .stop, .coreState: return false
                default: return op >= 2
                }
            }
        }

        func encoded() -> Data? {
            guard valid else { return nil }
            func quote(_ value: String?) -> String { value.map { "\"\($0)\"" } ?? "null" }
            func number<T: FixedWidthInteger>(_ value: T?) -> String { value.map(String.init) ?? "null" }
            let extra: String
            if let evidence44, let generation {
                extra = #","evidence44":"\#(evidence44.rawValue)","generation":\#(generation)"#
            } else if let request46, let generation, let site46 {
                extra = #","request46":\#(request46),"generation":\#(generation),"site46":"\#(site46.rawValue)","process46":\#(quote(process46?.rawValue)),"interface46":\#(quote(interface46?.rawValue)),"returned46":\#(quote(returned46?.rawValue))"#
            } else { extra = "" }
            let line = #"{"v":1,"build":\#(build),"app":"\#(app)","os":\#(quote(os)),"helperVersion":\#(quote(helperVersion)),"#
                + #""arch":"\#(arch.rawValue)","src":"\#(src.rawValue)","observer":"caller","client":"\#(client.rawValue)","#
                + #""segment":\#(segment),"run":\#(run),"op":\#(op),"seq":\#(seq),"#
                + #""utc":"\#(utc)","monoMs":\#(monoMs),"#
                + #""elapsedMs":\#(number(elapsedMs)),"code":\#(number(code)),"#
                + #""kind":"\#(kind.rawValue)","phase":"\#(phase.rawValue)","result":"\#(result.rawValue)","#
                + #""reason":"\#(reason.rawValue)","family":\#(quote(family?.rawValue)),"target":\#(number(target)),"#
                + #""tun":\#(quote(tun?.rawValue)),"route":\#(quote(route?.rawValue)),"#
                + #""probe":\#(quote(probe?.rawValue)),"parse":\#(quote(parse?.rawValue)),"#
                + #""role":\#(quote(role?.rawValue)),"gap":"\#(gap.rawValue)","#
                + #""count":\#(count),"#
                + #""helperUse":"\#(helperUse.rawValue)","coreUse":"\#(coreUse.rawValue)"\#(extra)}"#
            let data = Data((line + "\n").utf8)
            return data.count <= 1024 ? data : nil
        }

        static func decode(_ data: Data) -> Self? {
            guard data.count <= 1024, let event = try? JSONDecoder().decode(Self.self, from: data),
                  event.encoded() == data else { return nil }
            return event
        }
    }
}

extension Diagnostics40 {
    /// Immutable copies accepted by the snapshot owner before its read deadline.
    struct Segment: Sendable {
        let source: Source
        let slot: Int
        let bytes: Data
    }

    struct Watermark: Sendable {
        // Supply only for this process's leased run, with no outstanding actions.
        let run, allocatedSeq: UInt64
    }

    /// The reader supplies gaps for inaccessible slots, lease contention and
    /// timeout. Headers are observations, never authorization to replace a slot.
    /// Identity, locks and recovery eligibility remain the storage owner's job.
    struct Snapshot: Sendable {
        private(set) var events: [Event] = []
        private(set) var gaps: Set<Gap>
        private(set) var headers: [Header] = []
        let watermark: Watermark?

        init(_ segments: [Segment], gaps: Set<Gap> = [], watermark: Watermark? = nil) {
            self.gaps = gaps.subtracting([.none])
            self.watermark = watermark
            for source in Source.allCases {
                let slots = Dictionary(grouping: segments.filter { $0.source == source }, by: \.slot)
                var accepted: [(Header, [Event])] = []
                for (slot, copies) in slots {
                    guard copies.count == 1, copies[0].bytes.count <= 262144 else {
                        self.gaps.insert(.invalid)
                        continue
                    }
                    let bytes = copies[0].bytes
                    guard let end = bytes.firstIndex(of: 10),
                          let header = Header.decode(bytes[...end]), header.slot == slot, header.src == source else {
                        self.gaps.insert(.invalid)
                        continue
                    }
                    var rows: [Event] = []
                    var rest = bytes.dropFirst(bytes.distance(from: bytes.startIndex, to: end) + 1)
                    var first = true
                    while let lf = rest.firstIndex(of: 10) {
                        let line = rest[...lf]
                        rest = rest[rest.index(after: lf)...]
                        defer { first = false }
                        guard let event = Event.decode(line), event.run == header.run,
                              event.segment == header.segment, event.src == source,
                              !first || event.seq == header.firstSeq else {
                            self.gaps.insert(.invalid)
                            continue
                        }
                        rows.append(event)
                    }
                    if !rest.isEmpty || rows.isEmpty { self.gaps.insert(.incomplete) }
                    accepted.append((header, rows))
                }
                accepted.sort { $0.0.segment < $1.0.segment }
                guard let last = accepted.last?.0.segment else { continue }
                let lower = last > 4 ? last - 3 : 1
                if accepted.map({ $0.0.segment }) != Array(lower...last) { self.gaps.insert(.sourceMissing) }
                var previous: Header?
                var prior: Event?
                for (header, rows) in accepted where header.segment >= lower {
                    if let p = previous, p.run > header.run { self.gaps.insert(.invalid) }
                    previous = header
                    headers.append(header)
                    for row in rows {
                        if let p = prior, (p.run, p.seq) >= (row.run, row.seq) { self.gaps.insert(.invalid) }
                        prior = row
                        events.append(row)
                    }
                }
            }
        }
    }

    struct Context: Sendable {
        let generatedUTC: String
        let os: String?
        let arch: Arch
    }

    struct Evidence: Sendable {
        private(set) var rows: [Event]
        private(set) var gaps: Set<Gap>
        private(set) var cause = "noIncident"
        private(set) var helperVersion = "未知"
        private(set) var selected: Action?
        private(set) var latestStop44: Action?
        private(set) var excluded46 = Set<Action>()
        private(set) var stops46 = [Action: String]()

        // GUI currently issues at most one stop per operation. Never join on
        // kind or adjacency. Raw rows survive even if the projection is unsafe.
        private static func stopState(_ rows: [Event], atCut: Bool) -> String? {
            guard let start = rows.first, start.client == .gui, Release.supportsStop46(start.build) else { return nil }
            let calls = rows.filter { $0.kind == .stop }
            let intents = rows.filter { $0.evidence44?.column == .request }
            let outcomes = rows.filter { $0.evidence44?.column == .stop }
            let auth = rows.filter { $0.evidence44?.column == .authorization }
            guard !(calls.isEmpty && intents.isEmpty && outcomes.isEmpty && auth.isEmpty) else { return nil }
            guard rows.allSatisfy({ $0.build == start.build && $0.client == .gui }),
                  Set(rows.compactMap(\.generation)).count == 1,
                  calls.count <= 2, let begin = calls.first, begin.phase == .begin,
                  let gen = begin.generation, gen > 0, let site = begin.site46,
                  begin.request46 == begin.seq, intents.count == 1, let intent = intents.first,
                  intent.evidence44 == site.request, intent.seq < begin.seq else { return "unpaired" }
            guard calls.count == 2 else {
                if atCut && outcomes.isEmpty && auth.isEmpty &&
                    !rows.contains(where: { $0.kind == .attempt && $0.phase == .result }) {
                    return "noReturnAtCut"
                }
                return "missingReturn"
            }
            let end = calls[1]
            guard end.phase == .result, end.request46 == begin.seq, end.site46 == site,
                  let returned = end.returned46, end.seq > begin.seq,
                  begin.process46 == .baseline || end.process46 == .unknown,
                  begin.interface46 == .baseline || end.interface46 == .unknown,
                  outcomes.count == 1, let outcome = outcomes.first, outcome.seq > end.seq,
                  outcome.evidence44 == (returned == .success ? .stopOK : .stopFailed),
                  auth.count <= 1, auth.allSatisfy({ $0.seq > end.seq }) else { return "unpaired" }
            let required: Evidence44?
            switch returned {
            case .success: required = nil
            case .cancelled: required = .authCancelled
            case .denied: required = .authDenied
            case .timeout: required = .authTimeout
            case .failed: required = .authUnknown
            }
            guard required == auth.first?.evidence44 else { return "unpaired" }
            return "paired"
        }
        struct Action: Hashable, Sendable {
            let run, op: UInt64
            init(_ event: Event) { run = event.run; op = event.op }
        }

        init(_ snapshot: Snapshot) {
            self.init(events: snapshot.events, gaps: snapshot.gaps, watermark: snapshot.watermark)
        }

        // Also used by byte fixtures independently of physical segment coverage.
        init(events: [Event], gaps: Set<Gap> = [], watermark: Watermark? = nil) {
            self.gaps = gaps.subtracting([.none]).filter { !$0.transient }
            // Snapshot supplies physical order within each source, including
            // across rotation. Mark both sides of every inversion before sorting.
            // Prefix maxima and suffix minima also catch nonadjacent crossings.
            // A duplicated old row invalidates its own operation. It must
            // not turn every intervening operation into an inversion.
            struct Position: Hashable { let run, seq: UInt64 }
            var seenPositions = Set<Position>()
            var repeated = Set<Position>()
            for row in events {
                let pos = Position(run: row.run, seq: row.seq)
                if !seenPositions.insert(pos).inserted { repeated.insert(pos) }
            }
            var high = [Source: (UInt64, UInt64)]()
            for row in events {
                if repeated.contains(Position(run: row.run, seq: row.seq)) {
                    excluded46.insert(Action(row))
                    self.gaps.insert(.invalid)
                    continue
                }
                let key = (row.run, row.seq)
                if let seen = high[row.src], seen >= key {
                    excluded46.insert(Action(row))
                    self.gaps.insert(.invalid)
                } else { high[row.src] = key }
            }
            var low = [Source: (UInt64, UInt64)]()
            for row in events.reversed() {
                if repeated.contains(Position(run: row.run, seq: row.seq)) { continue }
                let key = (row.run, row.seq)
                if let seen = low[row.src], seen <= key {
                    excluded46.insert(Action(row))
                } else { low[row.src] = key }
            }
            // A physical inversion has already been localized. Other read
            // failures cannot safely be attributed to a particular operation.
            let opaqueGap = !gaps.isDisjoint(with: [.sourceMissing, .noAccess, .busy, .dropped,
                .writeFailed, .incomplete, .rotated, .timeout, .trimmed]) ||
                (gaps.contains(.invalid) && excluded46.isEmpty)
            rows = events.sorted { ($0.run, $0.seq) < ($1.run, $1.seq) }
            var versions = Set<String>()
            var helperUnknown = false, helperUsed = false
            let runs = Dictionary(grouping: rows, by: \.run)
            var monitor44: (action: Action, cause: String)?
            var priorRun: UInt64?
            var priorUTC: String?
            for run in runs.keys.sorted() {
                guard let group = runs[run], let first = group.first, let last = group.last else { continue }
                if let priorRun, run == 0 || run - 1 != priorRun { self.gaps.insert(.incomplete) }
                if let priorUTC, first.utc < priorUTC { self.gaps.insert(.clock) }
                priorUTC = last.utc
                priorRun = run
                let opened = first.kind == .runOpen
                if !opened { self.gaps.insert(.incomplete) }
                // An available run envelope must agree with the operation.
                // Do not let a different operation poison a valid sibling.
                let envelope = group.filter { $0.kind == .runOpen || $0.kind == .runEnd }
                let uniformEnvelope = envelope.count <= 2 &&
                    envelope.filter { $0.kind == .runOpen }.count <= 1 &&
                    envelope.filter { $0.kind == .runEnd }.count <= 1
                var previous: Event?
                var duplicates = Set<UInt64>()
                // Global sequence numbers interleave operations and sources.
                // Only a hole inside an operation breaks its chain of evidence.
                var firstSeq = [UInt64: UInt64]()
                var boundary: UInt64 = 0
                for row in group {
                    if let p = previous {
                        if row.seq == p.seq { duplicates.insert(row.seq) }
                        if row.seq == 0 || row.seq - 1 != p.seq {
                            self.gaps.insert(.incomplete)
                            if row.seq != p.seq { boundary = row.seq }
                        }
                        // monoMs is shared across sources within a run. A wall
                        // clock adjustment alone does not reverse dispatch order.
                        if row.monoMs < p.monoMs {
                            excluded46.insert(Action(p))
                            excluded46.insert(Action(row))
                        }
                        if row.monoMs < p.monoMs || row.utc < p.utc { self.gaps.insert(.clock) }
                    }
                    previous = row
                    if row.build != first.build || row.app != first.app ||
                        row.client != first.client || row.os != first.os || row.arch != first.arch {
                        self.gaps.insert(.invalid)
                    }
                    if row.os == nil || row.arch == .unknown || row.result == .unknown ||
                        row.reason == .unknown || row.family == .unknown || row.parse == .unknown ||
                        row.tun == .unknown || row.route == .unknown || row.probe == .unknown ||
                        row.role == .unknown || (row.family == .v6 && row.target == nil) {
                        self.gaps.insert(.unknown)
                    }
                    if row.gap != .none {
                        self.gaps.insert(row.gap)
                        boundary = row.seq
                        excluded46.insert(Action(row))
                    }
                    if row.op >= 2 {
                        if firstSeq[row.op] == nil { firstSeq[row.op] = row.seq }
                        if let seq = firstSeq[row.op], seq < boundary { excluded46.insert(Action(row)) }
                    }
                    if row.kind == .runEnd && (row.seq != last.seq || row.result != .ok) {
                        self.gaps.insert(.incomplete)
                    }
                }
                let actions = Dictionary(grouping: group.filter { $0.op >= 2 }, by: \.op)
                // Reserve the incident slot even if its envelope is malformed.
                // A later manual cleanup must not become the original monitor loss.
                for head in group where head.op >= 2 && actions[head.op]?.first?.seq == head.seq {
                    guard let records = actions[head.op], records.contains(where: { Release.supportsStop46($0.build) }) else { continue }
                    if head.kind != .attempt || head.phase != .begin ||
                        records.contains(where: { duplicates.contains($0.seq) }) ||
                        records.filter({ $0.kind == .attempt && $0.phase == .begin }).count != 1 {
                        excluded46.insert(Action(head))
                        if records.contains(where: { $0.reason == .monitorUnconfirmed }) {
                            monitor44 = (Action(head), "unknown")
                        }
                    }
                }
                let starts = group.filter { $0.kind == .attempt && $0.phase == .begin }
                var hasLocal = false, settled = true
                var usedHelper = false, usedCore = false
                var seen = Set<UInt64>()
                var priorOp: UInt64 = 1
                for start in starts {
                    if start.op <= priorOp || (priorOp == 1 && start.op != 2) {
                        self.gaps.insert(.invalid)
                        excluded46.insert(Action(start))
                    }
                    priorOp = start.op
                    guard seen.insert(start.op).inserted, let action = actions[start.op],
                          action.first?.seq == start.seq,
                          action.filter({ $0.kind == .attempt && $0.phase == .begin }).count == 1,
                          !action.contains(where: { duplicates.contains($0.seq) }) else {
                        self.gaps.insert(.incomplete)
                        settled = false
                        cause = "unknown"
                        helperUnknown = true
                        selected = nil
                        continue
                    }
                    let ends = action.filter { $0.kind == .attempt && $0.phase == .result }
                    let end = ends.count == 1 && ends.first?.seq == action.last?.seq ? ends.first : nil
                    let key = Action(start)
                    // Foreign actions can interleave between the two clock
                    // readings. Check the operation's own timeline as well.
                    if zip(action, action.dropFirst()).contains(where: { $0.monoMs > $1.monoMs }) {
                        excluded46.insert(key)
                        self.gaps.insert(.clock)
                    }
                    let generations = Set(action.compactMap(\.generation))
                    if !uniformEnvelope ||
                        !envelope.allSatisfy({ $0.build == start.build && $0.client == start.client }) ||
                        !action.allSatisfy({ $0.build == start.build && $0.client == start.client }) ||
                        generations.count > 1 {
                        self.gaps.insert(.invalid)
                        excluded46.insert(key)
                    }
                    if generations.contains(0) {
                        self.gaps.insert(.unknown)
                        excluded46.insert(key)
                    }
                    if opaqueGap && end != nil && !generations.isEmpty {
                        excluded46.insert(key)
                    }
                    let atCut = start.build == Release.current?.build && rows.last?.run == run && action.contains { row in
                        row.request46 == row.seq && row.phase == .begin &&
                            gaps.contains(.pending(run: run, op: row.op, request: row.seq, cut: last.seq))
                    }
                    if !excluded46.contains(key), let state = Self.stopState(action, atCut: atCut) {
                        if state == "noReturnAtCut" { self.gaps.insert(.pending46) }
                        stops46[key] = state == "paired" && end == nil ? "incompleteOperation" : state
                        if stops46[key] != "paired" { self.gaps.insert(.incomplete) }
                    }
                    let decision = action.first { $0.phase == .decision && ($0.result == .fail || $0.result == .cancelled) }
                    let failed = end?.result == .fail || end?.result == .cancelled
                    let disconnected = action.contains {
                        $0.kind == .disconnect || $0.kind == .rollback || $0.evidence44?.column == .request
                    }
                    if end == nil || failed || decision != nil || disconnected {
                        selected = Action(start)
                        if let decision, end != nil, decision.reason != .none {
                            cause = decision.reason.rawValue
                        } else { cause = "unknown" }
                    }
                    // An explicit monitor decision survives later cleanup attempts.
                    // Never infer that decision from a cancelled prompt or a missing process.
                    if excluded46.contains(key) {
                        if action.contains(where: { $0.reason == .monitorUnconfirmed }) {
                            monitor44 = (key, "unknown")
                        }
                        cause = "unknown"
                    } else if Release.supportsEvidence44(start.build), start.client == .gui {
                        let request = action.first { $0.evidence44?.column == .request }
                        if request != nil || action.contains(where: { $0.kind == .disconnect }) {
                            latestStop44 = Action(start)
                        }
                        // An unrelated later failure must not inherit an older incident.
                        if !disconnected && (failed || decision != nil) { monitor44 = nil }
                        if let loss = action.first(where: {
                            $0.kind == .watch && $0.phase == .decision && $0.reason == .monitorUnconfirmed
                        }) {
                            monitor44 = (Action(start), loss.reason.rawValue)
                        } else if request?.evidence44 == .stopMonitor {
                            monitor44 = (Action(start), "unknown")
                            self.gaps.insert(.incomplete)
                        }
                    }
                    if end == nil { settled = false; self.gaps.insert(.incomplete) }
                    if (failed && decision == nil) || decision?.reason == Reason.none {
                        self.gaps.insert(.unknown)
                    }
                    let helper = action.filter { $0.src == .helper }
                    let core = action.filter { $0.src == .mihomo }
                    let h = end?.helperUse ?? .unknown, c = end?.coreUse ?? .unknown
                    if h == .unknown || c == .unknown { self.gaps.insert(.unknown) }
                    if h == .unknown { helperUnknown = true }
                    if (h == .used) != !helper.isEmpty || (c == .used) != !core.isEmpty {
                        self.gaps.insert(.sourceMissing)
                    }
                    usedHelper = usedHelper || h == .used || !helper.isEmpty
                    usedCore = usedCore || c == .used || !core.isEmpty
                    hasLocal = hasLocal || (h == .unused && c == .unused && helper.isEmpty && core.isEmpty)
                    // A helper version is itself a dispatch/return inference.
                    // Never recover it by kind alone from a rejected operation.
                    let rejectHelper = opaqueGap || excluded46.contains(key) || end == nil ||
                        (stops46[key] != nil && stops46[key] != "paired")
                    if !helper.isEmpty && rejectHelper { helperUnknown = true }
                    var pending = Set<Kind>()
                    for call in helper where !rejectHelper {
                        if call.phase == .begin {
                            if !pending.insert(call.kind).inserted { self.gaps.insert(.incomplete); helperUnknown = true }
                        } else if pending.remove(call.kind) != nil, let version = call.helperVersion,
                                  call.gap == .none, call.result == .ok || call.result == .fail {
                            versions.insert(version)
                        } else {
                            self.gaps.insert(.sourceMissing)
                            helperUnknown = true
                        }
                    }
                    if !pending.isEmpty { self.gaps.insert(.incomplete); helperUnknown = true }
                    if h == .used && helper.isEmpty { helperUnknown = true }
                    // A dedicated check may emit just its result. Every observed begin
                    // still needs a corresponding terminal observation.
                    var outstanding = [Source: [Kind: Int]]()
                    for item in action where item.src != .helper && item.kind != .attempt {
                        if item.phase == .begin {
                            outstanding[item.src, default: [:]][item.kind, default: 0] += 1
                        } else if item.result != .notRun, (outstanding[item.src]?[item.kind] ?? 0) > 0 {
                            outstanding[item.src]?[item.kind]? -= 1
                        }
                    }
                    if outstanding.values.contains(where: { $0.values.contains(where: { $0 > 0 }) }) {
                        self.gaps.insert(.incomplete)
                    }
                    if core.contains(where: { $0.result == .notRun }) { self.gaps.insert(.sourceMissing) }
                    for observation in action where observation.phase == .result && observation.result != .notRun {
                        if (observation.kind == .tun && observation.tun == nil)
                            || (observation.kind == .route && (observation.route == nil || observation.family == nil))
                            || (observation.kind == .probe && (observation.probe == nil || observation.family == nil)) {
                            self.gaps.insert(.unknown)
                        }
                    }
                }
                if seen.count != actions.count || !duplicates.isEmpty {
                    self.gaps.insert(.incomplete)
                    helperUnknown = true
                    settled = false
                }
                if last.kind == .runEnd {
                    if last.helperUse == .unknown || last.coreUse == .unknown { self.gaps.insert(.unknown) }
                    if last.helperUse == .unknown || (last.helperUse == .used) != usedHelper { helperUnknown = true }
                    if (last.helperUse == .used) != usedHelper || (last.coreUse == .used) != usedCore {
                        self.gaps.insert(.sourceMissing)
                    }
                } else if !(watermark?.run == run && watermark?.allocatedSeq == last.seq
                              && run == rows.last?.run && settled && hasLocal && opened) {
                    self.gaps.insert(.incomplete)
                    helperUnknown = true
                }
                helperUsed = helperUsed || usedHelper
            }
            if let monitor44 {
                selected = monitor44.action
                cause = monitor44.cause
            }
            if let watermark, rows.last?.run != watermark.run || rows.last?.seq != watermark.allocatedSeq {
                self.gaps.insert(.incomplete)
            }
            // Historical rows, even a clean runEnd, cannot attest to a live
            // recorder. Only the leased run's matching cut can do that.
            if Release.current?.build == 50, watermark == nil || rows.last?.build != 50 {
                self.gaps.insert(.incomplete)
            }
            if versions.count > 1 { self.gaps.insert(.unknown) }
            if !helperUnknown {
                if !helperUsed && self.gaps.isEmpty { helperVersion = "未涉及" }
                else if versions.count == 1, let version = versions.first { helperVersion = version }
            }
        }
    }
}

extension Diagnostics40 {
    enum Status: Int, Sendable { case complete = 0, unavailable = 1, partial = 2 }

    struct Report: Sendable {
        let bytes: Data
        let exporter: Release
        let gaps: Set<Gap>
        let helperVersion: String

        /// The publisher must also verify directory/file identity and the commit deadline.
        static func status(_ report: Report?, verifiedFile: Data?) -> Status {
            guard let report, report.bytes == verifiedFile else { return .unavailable }
            return report.gaps.isEmpty ? .complete : .partial
        }

        private struct Stage: Hashable {
            let source: Source
            let kind: Kind
            let phase: Phase
            let family: Family?
            let target: UInt8?
            let evidence44: Evidence44?
            init(_ event: Event) {
                source = event.src
                kind = event.kind
                phase = event.phase
                family = event.family
                target = event.target
                evidence44 = event.evidence44
            }
        }

        private static func range(_ src: Source, rows: [Event]) -> String {
            let source = rows.filter { $0.src == src }
            guard let a = source.first, let b = source.last else {
                return "range=\(src.rawValue)|null|null|null|null|0|null"
            }
            let loss = source.reduce(UInt64(0)) { $0 + UInt64($1.count) }
            let count = loss >= UInt32.max ? "null" : String(loss)
            return "range=\(src.rawValue)|\(a.utc)|\(b.utc)|\(a.run)/\(a.seq)|\(b.run)/\(b.seq)|\(source.count)|\(count)"
        }

        init?(_ evidence: Evidence, context: Context) {
            let rows = evidence.rows
            guard let exporter = Release.current, validUTC(context.generatedUTC), context.os.map(validVersion) ?? true,
                  rows.contains(where: { $0.kind != .drop }), let last = rows.last else { return nil }
            var gaps = evidence.gaps
            if context.os == nil || context.arch == .unknown { gaps.insert(.unknown) }
            var lines = [Data]()
            var keys = [Int]()
            var tails = [Source: [Int]]()
            var required = Set<Int>()
            // Protect stage boundaries for the selected action independently of
            // any older critical cleanup of the same kind.
            var selectedStages = [Stage: [Int]]()
            var keptMonitor = false
            var stopStages = [Stage: [Int]]()
            var stages = [Stage: [Int]]()
            for (index, row) in rows.enumerated() {
                guard let data = row.encoded() else { return nil }
                lines.append(data)
                let latestStop = evidence.latestStop44 == Evidence.Action(row)
                    && (row.evidence44 != nil || row.kind == .attempt || row.request46 != nil)
                if row.critical || row.evidence44 != nil || latestStop || evidence.selected == Evidence.Action(row) {
                    if latestStop { stopStages[Stage(row), default: []].append(index) }
                    keys.append(index)
                    stages[Stage(row), default: []].append(index)
                    if evidence.selected == Evidence.Action(row) {
                        if row.reason == .monitorUnconfirmed && Release.supportsEvidence44(row.build) && !keptMonitor {
                            required.insert(index)
                            keptMonitor = true
                        }
                        selectedStages[Stage(row), default: []].append(index)
                    }
                } else {
                    tails[row.src, default: []].append(index)
                }
            }
            for indices in Array(stages.values) + Array(selectedStages.values) + Array(stopStages.values) {
                if let first = indices.first, let last = indices.last {
                    required.insert(first)
                    required.insert(last)
                }
            }
            if let decision = keys.first(where: {
                Evidence.Action(rows[$0]) == evidence.selected && rows[$0].phase == .decision &&
                    (rows[$0].result == .fail || rows[$0].result == .cancelled)
            }) { required.insert(decision) }

            var trimmed = [Source: Int]()
            var body = Data()
            var keySize = keys.reduce(0) { $0 + 4 + lines[$1].count }
            if keySize > 294912 {
                keys.removeAll { index in
                    guard keySize > 294912, !required.contains(index) else { return false }
                    keySize -= 4 + lines[index].count
                    trimmed[rows[index].src, default: 0] += 1
                    gaps.insert(.trimmed)
                    return true
                }
            }
            guard keySize <= 294912 else { return nil }
            for i in keys {
                body.append(contentsOf: "key=".utf8)
                body.append(lines[i])
            }
            for source in Source.allCases {
                let indices = tails[source] ?? []
                var size = 0, kept = 0
                for index in indices.reversed().prefix(80) {
                    guard size + 5 + lines[index].count <= 65536 else { break }
                    size += 5 + lines[index].count
                    kept += 1
                }
                trimmed[source, default: 0] += indices.count - kept
                for i in indices.suffix(kept) {
                    body.append(contentsOf: "tail=".utf8)
                    body.append(lines[i])
                }
            }
            let uncertain = exporter.build == 50 && !gaps.isEmpty
            let cause = uncertain && evidence.cause == "noIncident" ? "unknown" : evidence.cause
            let note = uncertain ? "本次记录不完整，无法判断是否发生故障" :
                evidence.cause == "noIncident" ? "可读取时段内未见断线或失败记录" : "仅列可证记录"
            let codes = Gap.allCases.filter(gaps.contains).map(\.rawValue).joined(separator: ",")
            let counts = Source.allCases.map { String(trimmed[$0] ?? 0) }.joined(separator: ",")
            var header = [
                "ClaudeGuard Diagnostics 1", "status=" + (gaps.isEmpty ? "complete" : "partial"),
                "generatedUTC=" + context.generatedUTC, "app=" + exporter.app, "build=" + String(exporter.build),
                "os=" + (context.os ?? "null"), "arch=" + context.arch.rawValue,
                "helperVersion=" + evidence.helperVersion, "cause=" + cause,
                "coverageNote=" + note, "lastStage=" + last.kind.rawValue
            ]
            if Release.supportsStop46(exporter.build) {
                header += ["shutdownBranch=unknown", "signal=unknown", "cleanupStart=unknown",
                           "cleanupEnd=unknown", "exitOrExec=unknown",
                           "stopNote=请求键为版本/客户端/run/op/非零代次/request46。仅列本方派发与返回。baseline 仅在本 run/代次内标记连接基准。返回行携带派发记录后至返回记录前的异步观测，可能早于停止脚本启动。仅比较特征，不能证明停后状态、同一实例或排除同 PID exec、索引复用。截点未返回仅指该截点记录器仍待回执，不证明脚本还在运行。缺行不推定未派发或超时。"]
            }
            if Release.supportsEvidence44(exporter.build) {
                header += ["coreExitReason=unknown", "externalSender=unknown",
                           "evidenceNote=仅列本方观测和请求。优先列出最近一次监护失证操作，各项首条按值@记录序号/代次列示。代次 0 未绑定。匹配仅指采样特征相同，不能确认进程身份。stopOK 仅指停止调用返回成功，authTimeout 仅指调用超时。待核标记或其消失均不能证明网络恢复。"]
                // Project only retained key rows. Each observation carries its own
                // sequence and generation, including unbound and concurrent samples.
                for (label, stages) in [("incident", selectedStages), ("latestStop", stopStages)] {
                    if label == "latestStop" && evidence.latestStop44 == evidence.selected { continue }
                    let samples = stages.values.compactMap { $0.first }.sorted().map { rows[$0] }
                    guard let first = samples.first, Release.supportsEvidence44(first.build),
                          let key = label == "incident" ? evidence.selected : evidence.latestStop44 else { continue }
                    // Check the full operation before projecting retained, possibly trimmed rows.
                    guard !evidence.excluded46.contains(key) else { continue }
                    let operation = rows.filter { Evidence.Action($0) == key }
                    if let state = evidence.stops46[key] {
                        let kept = samples.filter { $0.request46 != nil }
                        let clipped = kept.count != operation.filter { $0.request46 != nil }.count && state == "paired"
                        let status = clipped ? "trimmed" : state
                        header.append("stop46.\(key.run).\(key.op)=\(status)")
                        guard status == "paired", let begin = kept.first, let end = kept.last,
                              let site = begin.site46, let gen = begin.generation,
                              let result = end.returned46 else { continue }
                        header.append("\(label).call46=\(site.rawValue)@\(begin.seq)/\(gen)->\(result.rawValue)@\(end.seq)")
                    }
                    guard operation.last?.kind == .attempt, operation.last?.phase == .result,
                          operation.allSatisfy({ $0.build == first.build && $0.client == .gui }),
                          !operation.contains(where: { $0.generation == 0 }),
                          Set(operation.compactMap(\.generation)).count <= 1,
                          samples.contains(where: { $0.evidence44 != nil }) else { continue }
                    header.append("\(label)=\(first.run)/\(first.op)")
                    for column in Evidence44.Column.allCases {
                        let values = samples.compactMap { row -> String? in
                            guard let item = row.evidence44, item.column == column,
                                  let generation = row.generation else { return nil }
                            return "\(item.rawValue)@\(row.seq)/\(generation)"
                        }
                        header.append("\(label).\(column.rawValue)=" + (values.isEmpty ? "unknown" : values.joined(separator: ",")))
                    }
                }
            }
            header += Source.allCases.map { Self.range($0, rows: rows) }
            header += ["rawLinesRead=0", "rawLinesSkipped=null", "gaps=" + (codes.isEmpty ? "none" : codes),
                       "trimmed=" + counts]
            let prefix = Data((header.joined(separator: "\n") + "\n").utf8)
            guard prefix.count <= 32768, prefix.count + body.count <= 524288 else { return nil }
            let output = prefix + body
            guard Self.validate(output, header: header, expectedBody: body) else { return nil }
            self.exporter = exporter
            self.bytes = output
            self.gaps = gaps
            self.helperVersion = evidence.helperVersion
        }

        // Compare fixed fields to the typed projection. Reparse every payload through
        // the closed schema so no untyped input, escapes or extra lines can survive.
        private static func validate(_ output: Data, header: [String], expectedBody: Data) -> Bool {
            var rest = output[...]
            for field in header {
                guard let lf = rest.firstIndex(of: 10), rest[..<lf].elementsEqual(field.utf8) else { return false }
                rest = rest[rest.index(after: lf)...]
            }
            var replay = Data()
            while let lf = rest.firstIndex(of: 10) {
                let line = rest[...lf]
                let prefix = line.starts(with: "key=".utf8) ? "key=" : "tail="
                guard line.starts(with: prefix.utf8),
                      let payload = Event.decode(line.dropFirst(prefix.utf8.count))?.encoded() else { return false }
                replay.append(contentsOf: prefix.utf8)
                replay.append(payload)
                rest = rest[rest.index(after: lf)...]
            }
            return rest.isEmpty && replay == expectedBody
        }
    }
}
