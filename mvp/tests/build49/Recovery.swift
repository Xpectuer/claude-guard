#if !DIAGNOSTICS40_RECORDER_TEST
#error("fixture only")
#endif
import Darwin
import Foundation

// TRACE

@main enum Recovery {
    typealias D = Diagnostics40
    typealias R = Diagnostics40Recorder
    static let date = "2026-12-19T00:00:00.000Z"
    static let context = R.Context(client: .gui, os: "15.0.0", arch: .arm64,
                                   clock: .init(nanoseconds: { 1 }, utc: { date }))

    static func check(_ ok: Bool, _ message: String = "", line: Int = #line) {
        if !ok { print("failure at \(line) \(message)"); exit(1) }
    }
    static func mode(_ path: String) -> mode_t {
        var s = stat()
        return lstat(path, &s) == 0 ? s.st_mode & 0o7777 : 0
    }
    static func read(_ path: String) -> Data { try! Data(contentsOf: URL(fileURLWithPath: path)) }
    static func put(_ path: String, _ data: Data) {
        let fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        check(fd >= 0 && data.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) } == data.count)
        close(fd)
    }
    static func head(_ src: D.Source, _ n: Int, _ run: UInt64) -> Data {
        D.Header(src: src, segment: UInt64(n + 1), run: run, firstSeq: 1).encoded()!
    }
    static func event(_ run: UInt64) -> Data {
        D.Event(os: "15.0.0", arch: .arm64, src: .guard, client: .gui, segment: 1,
                run: run, op: 1, seq: 1, utc: date, monoMs: 0, kind: .runOpen,
                phase: .begin, result: .ok).encoded()!
    }
    static let bad = Data("PRIVATE_SENTINEL\n".utf8)

    struct Home: Sendable {
        let path: String
        var root: String { path + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        func dir(_ src: D.Source = .guard, saved: Bool = false) -> String {
            root + "/" + (saved ? "Preserved49-" : "") + src.rawValue
        }
        func slot(_ src: D.Source = .guard, _ n: Int = 0, saved: Bool = false) -> String {
            dir(src, saved: saved) + "/segment-\(n).jsonl"
        }
        init() {
            let tmp = String(cString: getenv("TMPDIR")!)
            check(tmp.hasPrefix("/private/tmp/recovery49.") && !tmp.dropFirst(13).contains("/"))
            path = tmp + "/ut49." + UUID().uuidString
            check(mkdir(path, 0o700) == 0, "fixture root errno \(errno)")
            for p in ["Library", "Library/Application Support", "Library/Application Support/ClaudeGuard",
                      "Library/Application Support/ClaudeGuard/Diagnostics40"] {
                check(mkdir(path + "/" + p, 0o700) == 0, "fixture child errno \(errno)")
            }
            for src in D.Source.allCases { check(mkdir(dir(src), 0o700) == 0) }
        }
        func clean() {
            for src in D.Source.allCases where mode(dir(src, saved: true)) == 0o500 {
                check(chmod(dir(src, saved: true), 0o700) == 0)
            }
            try! FileManager.default.removeItem(atPath: path)
        }
        func start(_ run: UInt64, slot n: Int = 0, gap: Bool = true) {
            let recorder = R.fixture(context, home: path)
            let reading = recorder.reading(snapshotRun: run, maxSeq: 1)
            check(reading.gaps == (gap ? [.rotated] : []), recorder.fixtureState())
            let rows = D.Snapshot([.init(source: .guard, slot: n, bytes: read(slot(.guard, n)))]).events
            check(rows.first?.run == run && rows.first?.kind == .runOpen && rows.first?.build == D.Release.current?.build)
            check(recorder.begin() != nil)
            recorder.tick()
            check(!read(slot(.guard, n)).contains(bad))
        }
        func refuse(_ reason: D.Gap) {
            let recorder = R.fixture(context, home: path)
            check(recorder.begin() == nil && recorder.reading(snapshotRun: nil, maxSeq: nil).gaps.contains(reason),
                  recorder.fixtureState())
        }
    }

    static func rotation() {
        let h = Home()
        defer { h.clean() }
        var first = event(1)
        if D.Release.current?.build == 49 {
            first = Data(String(decoding: first, as: UTF8.self)
                .replacingOccurrences(of: #""build":49"#, with: #""build":47"#).utf8)
            check(D.Event.decode(first)?.build == 47)
        }
        let original = head(.guard, 0, 1) + first
        put(h.slot(), original)
        for n in 1...3 { h.start(UInt64(n + 1), slot: n, gap: false) }
        check(read(h.slot()) == original)
        h.start(5, gap: false)
        check(mode(h.dir(saved: true)) == 0 && read(h.slot()) != original)
    }

    static func recovery() {
        let h = Home()
        defer { h.clean() }
        let mixed = head(.guard, 0, 9) + event(9) + bad
        let good = head(.helper, 0, 4) + D.Event(os: "15.0.0", arch: .arm64, src: .helper,
            client: .gui, segment: 1, run: 4, op: 2, seq: 1, utc: date, monoMs: 0,
            kind: .start, phase: .begin, result: .ok).encoded()!
        put(h.slot(), mixed)
        put(h.slot(.helper), good)
        h.start(10)
        check(read(h.slot(saved: true)) == mixed && read(h.slot(.helper)) == good)
        h.start(11, slot: 1)
        let again = head(.guard, 2, 12) + bad
        put(h.slot(.guard, 2), again)
        h.refuse(.invalid)
        check(read(h.slot(saved: true)) == mixed && read(h.slot(.guard, 2)) == again)
    }

    #if !BASELINE48
    // Only the handoff and UI are substitutes. The trace, recorder, codec and report are real.
    final class PublishFailure {
        enum Failure: Error {
            case preflight, handoff
            init(_ value: Failure) { self = value }
        }
        enum Phase { case connectFailed(Failure) }
        struct DiagnosticFailureSummary { let stage, reason: String }
        struct Reservation {
            func publish(_ source: Int) throws { throw Failure.handoff }
        }
        let reservation: Reservation? = Reservation()
        let source = 0
        var attemptFailure: Failure?
        var lastDiagnosticFailure: DiagnosticFailureSummary?
        var phase: Phase?
        func refreshEnvironment(loadKey: Bool) {}
        func run() {
            // EARLY
            observation?.result(.config, true)
            let call = observation?.dispatch(.validate)
            observation?.returned(call, status: 0)
            // PUBLISH
            fatalError("unexpected helper dispatch")
        }
    }

    static func handoff() {
        let h = Home()
        defer { h.clean() }
        let recorder = R.fixture(context, home: h.path)
        let branch = PublishFailure()
        Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) { branch.run() }
        check(branch.attemptFailure == .handoff)
        recorder.tick()
        let segments: [D.Segment] = D.Source.allCases.flatMap { src in
            (0..<4).compactMap { n -> D.Segment? in
                let path = h.slot(src, n)
                return mode(path) == 0 ? nil : .init(source: src, slot: n, bytes: read(path))
            }
        }
        let snapshot = D.Snapshot(segments)
        let rows = snapshot.events.sorted { $0.seq < $1.seq }
        check(snapshot.gaps.isEmpty && rows.allSatisfy { D.Event.decode($0.encoded()!)?.seq == $0.seq })
        check(!rows.contains { $0.kind == .drop || ($0.src == .helper && $0.kind == .start) })
        let attempts = rows.filter { $0.kind == .attempt }
        check(attempts.map { $0.phase } == [.begin, .decision, .result])
        check(attempts.allSatisfy { $0.src == .guard && $0.op == attempts[0].op })
        check(attempts[1].reason == .start && attempts[1].result == .fail && attempts[2].result == .fail)
        check(rows.contains { $0.kind == .validate && $0.src == .mihomo && $0.phase == .result && $0.result == .ok })
        let cut = recorder.reading(snapshotRun: rows.last?.run, maxSeq: rows.last?.seq)
        check(cut.gaps.isEmpty)
        let evidence = D.Evidence(events: rows, gaps: cut.gaps, watermark: cut.watermark)
        check(evidence.gaps.isDisjoint(with: [.invalid, .dropped]))
        let report = D.Report(evidence, context: .init(generatedUTC: date, os: "15.0.0", arch: .arm64))!
        check(String(decoding: report.bytes, as: UTF8.self).contains("cause=start\n"))
        check(report.bytes.range(of: attempts[1].encoded()!) != nil)
        print("publish failure -> Trace.decision -> guard attempt/start -> Report passed, no helper.start or loss")
    }

    static func reservedEvents() {
        let h = Home()
        defer { h.clean() }
        let recorder = R.fixture(context, home: h.path)
        let action = recorder.begin()!
        for (kind, phase): (D.Kind, D.Phase) in [(.attempt, .begin), (.attempt, .result),
                                                  (.runOpen, .decision), (.runEnd, .decision), (.drop, .decision)] {
            recorder.observe(action, .init(kind: kind, phase: phase, result: .ok))
        }
        recorder.finish(action, result: .fail)
        recorder.tick()
        let rows = D.Snapshot([.init(source: .guard, slot: 0, bytes: read(h.slot()))]).events
        check(rows.filter { $0.kind == .attempt }.map { $0.phase } == [.begin, .result])
        check(rows.filter { $0.kind == .drop }.map { $0.count } == [5])
        check(!rows.contains { $0.phase == .decision })
        check(!recorder.reading(snapshotRun: rows.last?.run, maxSeq: rows.last?.seq).gaps.contains(.invalid))
        print("reserved attempt begin/result, runOpen/runEnd/drop rejected")
    }

    static func interrupted(_ phase: Int) {
        let h = Home()
        defer { h.clean() }
        let bytes = bad + event(40)
        put(h.slot(), bytes)
        put(h.slot(.guard, 1), head(.guard, 1, 41) + bad)
        let result = R.recoveryFixture(home: h.path) {
            switch phase {
            case 0: return getxattr(h.dir(), "com.claudeguard.recovery49", nil, 0, 0, 0) < 0
            case 1: return mode(h.dir(saved: true)) == 0
            case 2: return mode(h.slot(saved: true)) != 0o400
            default: return mode(h.dir(saved: true)) != 0o500
            }
        }
        check(result == .timeout, "\(phase) \(String(describing: result))")
        h.start(42)
        check(read(h.slot(saved: true)) == bytes && mode(h.dir(saved: true)) == 0o500)
        h.start(43, slot: 1)
    }

    #endif
    static func full() {
        let h = Home()
        defer { h.clean() }
        func fill(_ src: D.Source, _ n: Int) -> Data {
            let data = head(src, n, UInt64(100 + n))
            return data + Data(repeating: 65, count: 262143 - data.count) + Data([10])
        }
        for src in D.Source.allCases {
            for n in 0..<4 { put(h.slot(src, n), fill(src, n)) }
        }
        h.start(104)
        for src in D.Source.allCases {
            check(mode(h.dir(src, saved: true)) == 0o500)
            for n in 0..<4 {
                let file = h.slot(src, n, saved: true)
                check(mode(file) == 0o400 && read(file) == fill(src, n))
            }
        }
        h.start(105, slot: 1)
        check(chmod(h.slot(.helper, saved: true), 0o600) == 0)
        h.refuse(.noAccess)
    }

    static func refuse(_ n: Int) {
        let h = Home()
        defer { h.clean() }
        let original = head(.guard, 0, 9) + bad
        put(h.slot(), original)
        let other = h.slot(.helper)
        var fd: Int32 = -1
        defer { if fd >= 0 { close(fd) } }
        var reason = D.Gap.noAccess
        switch n {
        case 0, 1:
            fd = open(n == 0 ? h.root : h.slot(), O_RDONLY)
            check(fd >= 0 && flock(fd, LOCK_SH | LOCK_NB) == 0)
            reason = .busy
        case 2: check(chmod(h.slot(), 0o644) == 0)
        case 3: check(link(h.slot(), other) == 0)
        case 4: check(symlink(h.slot(), other) == 0)
        case 5: put(other, Data(repeating: 1, count: 262145))
        case 6: check(symlink(h.dir(), h.dir(saved: true)) == 0)
        case 7: put(other, bad); reason = .invalid
        case 8: put(other, head(.helper, 0, .max)); reason = .invalid
        case 9: put(h.slot(.guard, 4), bad); reason = .invalid
        default: check(chmod(h.dir(), 0o755) == 0)
        }
        h.refuse(reason)
        check(read(h.slot()) == original && (n == 6 || mode(h.dir(saved: true)) == 0))
    }

    static func upgrade(_ slots: Int) {
        let h = Home()
        defer { h.clean() }
        for i in 0..<slots {
            let run = UInt64(i + 1)
            var row = D.Event.decode(event(run))!
            row.segment = run
            let old = String(decoding: row.encoded()!, as: UTF8.self)
                .replacingOccurrences(of: "\"build\":\(row.build),", with: "\"build\":47,")
            put(h.slot(.guard, i), head(.guard, i, run) + Data(old.utf8))
        }
        let original = read(h.slot())
        if D.Release.current?.build == 48 {
            h.refuse(.invalid)
            check(read(h.slot()) == original)
            return
        }
        let run = UInt64(slots + 1)
        do {
            let recorder = R.fixture(context, home: h.path)
            guard let action = recorder.begin() else { fatalError("missing new action") }
            recorder.observe(action, .init(kind: .config, phase: .decision, result: .fail, reason: .config))
            recorder.finish(action, result: .fail, coverage: .allBranchesObserved)
            recorder.tick()
            let bytes = read(h.slot(.guard, slots % 4))
            let snapshot = D.Snapshot([.init(source: .guard, slot: slots % 4, bytes: bytes)])
            check(snapshot.events.first?.run == run && snapshot.events.first?.kind == .runOpen)
            check(snapshot.events.count == 4 && snapshot.events.allSatisfy { $0.build == 49 })
            let cut = recorder.reading(snapshotRun: run, maxSeq: 4)
            let evidence = D.Evidence(events: snapshot.events, gaps: cut.gaps, watermark: cut.watermark)
            let report = D.Report(evidence, context: .init(generatedUTC: date, os: "15.0.0", arch: .arm64))!
            check(String(decoding: report.bytes, as: UTF8.self).contains("cause=config"))
            check(mode(h.dir(saved: true)) == 0)
        }
        h.start(run + 1, slot: (slots + 1) % 4, gap: false)
    }

    static func main() {
        check(D.Release.current?.build == Int(CommandLine.arguments[1]))
        upgrade(1)
        upgrade(4)
        if D.Release.current?.build == 48 {
            print("48 reproduced invalid on one and four slots of 47")
            return
        }
        print("49 accepted 47, recorded first failure, reported and reopened")
        rotation()
        recovery()
        #if !BASELINE48
        handoff()
        reservedEvents()
        for phase in 0...3 { interrupted(phase) }
        #endif
        full()
        for n in 0...10 { refuse(n) }
        print("Recovery49 build \(D.Release.current!.build) passed rotation, mixed source, repeat, four interruptions, 3 MiB, 11 refusals")
    }
}
