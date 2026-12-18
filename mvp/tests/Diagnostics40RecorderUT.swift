#if !DIAGNOSTICS40_RECORDER_TEST
#error("Compile this isolated target with -D DIAGNOSTICS40_RECORDER_TEST")
#endif
import Foundation
import Darwin

@main
@MainActor
enum Diagnostics40RecorderUT {
    typealias R = Diagnostics40Recorder
    typealias D = Diagnostics40

    final class Time: @unchecked Sendable {
        var now: UInt64 = 0
        var context: R.Context {
            .init(client: .gui, os: "15.1.0", arch: .arm64, clock: .init(
                nanoseconds: { self.now }, utc: { "2026-12-18T08:30:15.000Z" }))
        }
    }

    static func home() -> String {
        let base = String(cString: getenv("TMPDIR")!)
        precondition(base.hasPrefix("/tmp/672-recorder.") && !base.contains(".."))
        var bytes = Array((base + "/case.XXXXXX").utf8CString)
        return bytes.withUnsafeMutableBufferPointer { String(cString: mkdtemp($0.baseAddress!)!) }
    }

    static func root(_ home: String) -> String { home + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
    static func path(_ home: String, _ src: D.Source = .guard, _ slot: Int = 0) -> String {
        root(home) + "/\(src.rawValue)/segment-\(slot).jsonl"
    }
    static func read(_ path: String) -> Data { try! Data(contentsOf: URL(fileURLWithPath: path)) }

    static func snapshot(_ home: String) -> D.Snapshot {
        var parts = [D.Segment]()
        for src in D.Source.allCases {
            for index in 0..<4 {
                let file = path(home, src, index)
                if FileManager.default.fileExists(atPath: file) {
                    parts.append(.init(source: src, slot: index, bytes: read(file)))
                }
            }
        }
        return D.Snapshot(parts)
    }

    static func create(_ file: String, _ data: Data) {
        let fd = Darwin.open(file, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        precondition(fd >= 0)
        defer { close(fd) }
        precondition(data.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) } == data.count)
    }

    static func queue() {
        func item(_ i: UInt64, _ critical: Bool) -> D.Event {
            D.Event(arch: .arm64, src: .guard, client: .gui, segment: 1, run: 1, op: 2,
                    seq: i, utc: "2026-12-18T08:30:15.000Z", monoMs: 0,
                    kind: critical ? .rollback : .watch, phase: .result, result: .ok)
        }
        for normal in [0, 1, 95, 96] {
            var q = R.Buffer()
            for i in 1...128 { precondition(q.push(item(UInt64(i), i > normal)) == nil) }
            precondition(q.push(item(129, false))?.seq == (normal == 0 ? 129 : 1))
            precondition(q.rows.count == 128)
            precondition(q.push(item(130, true))?.seq == (normal == 0 ? 1 : normal == 1 ? 129 : 2))
            precondition(q.rows.last?.seq == 130)
            precondition(q.rows.map(\.seq) == q.rows.map(\.seq).sorted())
        }
        var ordinary = R.Buffer()
        for i in UInt64(1)...96 { precondition(ordinary.push(item(i, false)) == nil) }
        precondition(ordinary.push(item(97, false))?.seq == 1 && ordinary.rows.count == 96)
        precondition(ordinary.push(item(98, true)) == nil && ordinary.rows.count == 97)
    }

    static func session(_ home: String, _ n: UInt64) {
        let r = R.fixture(Time().context, home: home)
        let first = snapshot(home)
        precondition(first.events.contains { $0.run == n && $0.kind == .runOpen },
                     "open \(n) \(r.reading(snapshotRun: n, maxSeq: 1).gaps)")
        let a = r.begin()!, b = r.begin()!
        let start = r.dispatch(a, .start)!
        let core = r.dispatch(b, .coreState)!
        r.returned(core, result: .ok)
        r.finish(b, result: .ok, coverage: .allBranchesObserved)
        r.returned(start, result: .ok, code: 0)
        r.finish(a, result: .ok, coverage: .allBranchesObserved)
        r.requestExit(coverage: .allBranchesObserved)
        r.tick()
        let snap = snapshot(home)
        precondition(snap.gaps.isEmpty)
        let events = snap.events.filter { $0.run == n }.sorted { $0.seq < $1.seq }
        precondition(events.map(\.seq) == Array(UInt64(1)...10))
        precondition(events[6].coreUse == .used && events[6].helperUse == .unused)
        precondition(events[8].helperUse == .used && events[8].coreUse == .unused)
        precondition(events[9].kind == .runEnd && events[9].coreUse == .used && events[9].helperUse == .used)
        precondition(D.Evidence(snap).gaps.contains(.sourceMissing))
        for src in D.Source.allCases {
            let headers = snap.headers.filter { $0.src == src }
            precondition(headers.map(\.segment) == Array((n > 4 ? n - 3 : 1)...n))
            precondition(headers.last!.slot == Int((n - 1) % 4))
        }
    }

    static func restart() {
        let h = home()
        for i in UInt64(1)...5 { session(h, i) }
        let old = path(h)
        let fd = Darwin.open(old, O_WRONLY | O_APPEND)
        precondition(fd >= 0 && write(fd, "{", 1) == 1)
        close(fd)
        let bytes = read(old)
        let r = R.fixture(Time().context, home: h)
        precondition(r.reading(snapshotRun: 6, maxSeq: 1).gaps.contains(.incomplete))
        precondition(snapshot(h).events.contains { $0.run == 6 && $0.segment == 6 })
        precondition(read(old) == bytes)
    }

    static func proof() {
        let h = home(), r = R.fixture(Time().context, home: h)
        precondition(r.reading(snapshotRun: 1, maxSeq: 1).watermark == nil)
        let a = r.begin()!
        r.observe(a, .init(kind: .preflight, phase: .decision, result: .fail, reason: .preflight))
        r.tick()
        precondition(r.reading(snapshotRun: 1, maxSeq: 3).watermark == nil)
        r.finish(a, result: .fail, coverage: .allBranchesObserved)
        precondition(r.reading(snapshotRun: 1, maxSeq: 4).watermark == nil)
        r.tick()
        precondition(r.reading(snapshotRun: 2, maxSeq: 4).watermark == nil)
        precondition(r.reading(snapshotRun: 1, maxSeq: 3).watermark == nil)
        let proof = r.reading(snapshotRun: 1, maxSeq: 4)
        precondition(proof.watermark?.allocatedSeq == 4 && proof.gaps.isEmpty)
        let evidence = D.Evidence(events: snapshot(h).events, watermark: proof.watermark)
        precondition(evidence.gaps.isEmpty && evidence.cause == "preflight")
        let b = r.begin()!
        r.finish(b, result: .ok)
        r.tick()
        precondition(snapshot(h).events.last?.coreUse == .unknown)
        precondition(r.reading(snapshotRun: 1, maxSeq: 6).watermark == nil)
        r.requestExit()
        r.tick()
        precondition(snapshot(h).events.last?.helperUse == .unknown)
    }

    static func contention() {
        let h = home()
        let r = R.fixture(Time().context, home: h)
        let contender = R.fixture(Time().context, home: h)
        precondition(contender.reading(snapshotRun: nil, maxSeq: nil).gaps.contains(.busy))
        precondition(contender.begin() == nil)
        let action = r.begin()!
        r.collide {
            precondition(r.dispatch(action, .start) == nil)
            precondition(r.reading(snapshotRun: 1, maxSeq: 2).gaps.contains(.busy))
        }
        r.finish(action, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        let events = snapshot(h).events
        precondition(events.contains { $0.src == .helper && $0.kind == .drop && $0.count == 1 })
        precondition(events.contains { $0.kind == .attempt && $0.phase == .result && $0.helperUse == .unknown })
        precondition(r.reading(snapshotRun: 1, maxSeq: 4).watermark == nil)

        let fd = Darwin.open(path(h), O_RDONLY)
        precondition(fd >= 0 && flock(fd, LOCK_SH | LOCK_NB) == 0)
        let before = read(path(h))
        let b = r.begin()!
        r.tick()
        precondition(read(path(h)) == before)
        precondition(r.reading(snapshotRun: 1, maxSeq: 5).gaps.contains(.busy))
        // A failed drop keeps its original count without adding another loss.
        r.tick()
        precondition(read(path(h)) == before)
        close(fd)
        r.finish(b, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        precondition(snapshot(h).events.contains { $0.src == .guard && $0.kind == .drop && $0.count == 1 })
        let count = snapshot(h).events.count
        r.tick()
        precondition(snapshot(h).events.count == count)
    }

    static func unsafeObjects() {
        let t = Time()
        let h = home(), other = home()
        precondition(symlink(other, h + "/Library") == 0)
        let r = R.fixture(t.context, home: h)
        precondition(r.begin() == nil && (try! FileManager.default.contentsOfDirectory(atPath: other)).isEmpty)
        let bad = home()
        precondition(mkdir(bad + "/Library", 0o700) == 0)
        precondition(chmod(bad + "/Library", 0o777) == 0)
        precondition(R.fixture(t.context, home: bad).begin() == nil)
        for test in 0...6 {
            let dir = home()
            session(dir, 1)
            let original = path(dir), bytes = read(original)
            let next = path(dir, .guard, 1)
            switch test {
            case 0: precondition(link(original, next) == 0)
            case 1: precondition(symlink(original, next) == 0)
            case 2: precondition(chmod(original, 0o644) == 0)
            case 3: create(next, Data("bad\n".utf8))
            case 4: create(root(dir) + "/guard/other", Data([1]))
            case 5: create(next, Data(repeating: 0, count: 262145))
            default:
                let head = D.Header(src: .guard, segment: 2, run: .max, firstSeq: 1)
                create(next, head.encoded()!)
            }
            let refused = R.fixture(t.context, home: dir)
            precondition(refused.begin() == nil && read(original) == bytes)
        }
        let replaced = home()
        let owner = R.fixture(t.context, home: replaced)
        let name = path(replaced), bytes = read(name)
        precondition(rename(name, replaced + "/saved") == 0)
        create(name, bytes)
        _ = owner.begin()
        owner.tick()
        precondition(read(name) == bytes && read(replaced + "/saved") == bytes)
        precondition(owner.reading(snapshotRun: 1, maxSeq: 2).gaps.contains(.invalid))
    }

    static func faults() {
        let h = home()
        let r = R.fixture(Time().context, home: h)
        let action = r.begin()!
        r.interruptWrite()
        r.tick()
        let damaged = read(path(h))
        precondition(damaged.last == 123 && snapshot(h).events.count == 1)
        r.finish(action, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        precondition(read(path(h)) == damaged)
        precondition(snapshot(h).headers.map(\.segment) == [1, 2])
        precondition(snapshot(h).events.contains { $0.kind == .drop && $0.count == 1 })
        let b = r.begin()!
        r.observe(b, .init(kind: .rollback, phase: .begin, result: .ok))
        r.failNextSync()
        r.tick()
        precondition(r.reading(snapshotRun: 1, maxSeq: 6).gaps.contains(.writeFailed))
        r.requestExit(coverage: .allBranchesObserved)
        r.tick()
        precondition(!snapshot(h).events.contains { $0.kind == .runEnd })
    }

    static func saturation() {
        let h = home(), t = Time()
        let r = R.fixture(t.context, home: h)
        let a = r.begin()!
        for _ in 0..<100 { r.observe(a, .init(kind: .watch, phase: .result, result: .ok)) }
        r.tick()
        let dropped = snapshot(h).events.filter { $0.kind == .drop }
        precondition(dropped.count == 1 && dropped[0].count == 5)
        for _ in 0..<7 {
            for _ in 0..<95 { r.observe(a, .init(kind: .watch, phase: .result, result: .ok)) }
            r.tick()
        }
        let snap = snapshot(h)
        precondition(snap.headers.count == 2 && snap.events.count == 763)
        let before = read(path(h))
        let second = snap.events.first { $0.segment == 2 }!
        precondition(before.count <= 262144 && before.count + second.encoded()!.count > 262144)
        precondition(read(path(h, .guard, 1)).count <= 262144)
    }

    static func deadline() {
        precondition(R.flushInterval == .seconds(1))
        for elapsed: UInt64 in [249_999_999, 250_000_000, 250_000_001] {
            let t = Time(), h = home()
            let r = R.fixture(t.context, home: h)
            let entered = DispatchSemaphore(value: 0), resume = DispatchSemaphore(value: 0)
            r.stall { entered.signal(); resume.wait() }
            entered.wait()
            // The writer cannot progress until after requestExit returns.
            r.collide { r.requestExit(coverage: .allBranchesObserved) }
            t.now = elapsed
            r.requestExit()
            resume.signal()
            r.tick()
            let tail = snapshot(h).events.last!
            if elapsed < 250_000_000 {
                precondition(tail.kind == .runEnd && tail.helperUse == .unused && tail.coreUse == .unused)
            } else {
                precondition(tail.kind == .runOpen && r.reading(snapshotRun: 1, maxSeq: 1).gaps.contains(.timeout))
            }
        }
    }

    static func attribution() {
        let h = home(), r = R.fixture(Time().context, home: h)
        let a = r.begin()!, b = r.begin()!
        let call = r.dispatch(a, .stop)!
        r.finish(a, result: .cancelled, coverage: .allBranchesObserved)
        r.returned(call, result: .ok, code: 0)
        r.discard(.mihomo)
        r.finish(b, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        let events = snapshot(h).events
        precondition(!events.contains { $0.src == .helper && $0.phase == .result && $0.kind == .stop })
        precondition(events.contains { $0.op == a.op && $0.phase == .result && $0.helperUse == .used })
        precondition(events.contains { $0.op == b.op && $0.phase == .result && $0.coreUse == .unknown })
        precondition(events.contains { $0.src == .mihomo && $0.kind == .drop })
        precondition(r.reading(snapshotRun: 1, maxSeq: events.map(\.seq).max()).watermark == nil)
    }

    static func simultaneous() {
        let h = home(), r = R.fixture(Time().context, home: h)
        let a = r.begin()!
        DispatchQueue.concurrentPerform(iterations: 320) { _ in
            r.observe(a, .init(kind: .watch, phase: .result, result: .ok))
        }
        r.tick()
        let events = snapshot(h).events
        let admitted = events.filter { $0.kind == .attempt || $0.kind == .watch }
        let lost = events.filter { $0.kind == .drop }.reduce(0) { $0 + Int($1.count) }
        precondition(admitted.count <= 96 && admitted.count + lost == 321)
        precondition(events.map(\.seq) == events.map(\.seq).sorted())
        r.finish(a, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        precondition(snapshot(h).events.last?.helperUse == .unknown)
    }

    static func coldStart() {
        let t = Time()
        let h = home()
        session(h, 1)
        let gate = DispatchSemaphore(value: 0)
        let r = R.fixture(t.context, home: h, beforeOpen: { gate.wait() })
        let a = r.begin()!
        let call = r.dispatch(a, .validate)!
        let b = r.begin()!
        r.finish(b, result: .ok, coverage: .allBranchesObserved)
        precondition(r.reading(snapshotRun: 1, maxSeq: 10).watermark == nil)
        gate.signal()
        r.tick()
        r.returned(call, result: .ok, code: 0)
        r.finish(a, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        let rows = snapshot(h).events.filter { $0.run == 2 }.sorted { $0.seq < $1.seq }
        precondition(rows.map(\.seq) == Array(UInt64(1)...7))
        precondition(rows.map(\.op) == [1,2,2,3,3,2,2])
        precondition(rows[0].kind == .runOpen && rows[5].src == .mihomo && rows[6].coreUse == .used)
        r.returned(call, result: .ok)
        precondition(r.reading(snapshotRun: 2, maxSeq: 7).watermark == nil)

        let before = read(path(h, .guard, 1))
        let contender = R.fixture(t.context, home: h, beforeOpen: { gate.wait() })
        let blocked = contender.begin()!
        contender.finish(blocked, result: .ok, coverage: .allBranchesObserved)
        gate.signal()
        withExtendedLifetime(r) { contender.tick() }
        let proof = contender.reading(snapshotRun: 2, maxSeq: 3)
        precondition(proof.watermark == nil && proof.gaps.isSuperset(of: [.busy, .dropped]))
        precondition(contender.begin() == nil && read(path(h, .guard, 1)) == before)

        let full = home()
        let q = R.fixture(t.context, home: full, beforeOpen: { gate.wait() })
        let op = q.begin()!
        for _ in 0..<150 { q.observe(op, .init(kind: .watch, phase: .result, result: .ok)) }
        q.collide { precondition(q.dispatch(op, .start) == nil) }
        q.finish(op, result: .ok, coverage: .allBranchesObserved)
        gate.signal()
        q.tick()
        let batch = snapshot(full).events
        precondition(batch.contains { $0.kind == .drop && $0.src == .helper && $0.count == 1 })
        precondition(batch.contains { $0.kind == .drop && $0.src == .guard && $0.count == 56 })
        precondition(batch.contains { $0.kind == .attempt && $0.phase == .result && $0.helperUse == .unknown })
        precondition(q.reading(snapshotRun: 1, maxSeq: 155).watermark == nil)

        for expired in [false, true] {
            let dir = home()
            let early = R.fixture(t.context, home: dir, beforeOpen: { gate.wait() })
            let unfinished = early.begin()!
            early.requestExit()
            if expired { t.now += 250_000_000 }
            gate.signal()
            early.tick()
            early.finish(unfinished, result: .ok, coverage: .allBranchesObserved)
            precondition(snapshot(dir).events.map(\.kind) == (expired ? [] : [.runOpen, .attempt]))
            precondition(early.reading(snapshotRun: 1, maxSeq: 2).watermark == nil)
        }
    }

    static func main() {
        coldStart()
        queue()
        restart()
        proof()
        contention()
        unsafeObjects()
        faults()
        saturation()
        attribution()
        simultaneous()
        deadline()
        print("Diagnostics40RecorderUT passed")
    }
}
