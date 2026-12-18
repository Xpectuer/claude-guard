#if !DIAGNOSTICS40_PUBLISHER_UT || !DIAGNOSTICS40_RECORDER_TEST
#error("Isolated diagnostics fixtures required")
#endif
import Foundation
import Darwin
import os

@main
enum Diagnostics40ExitUT {
    typealias D = Diagnostics40
    typealias R = Diagnostics40Recorder
    typealias P = Diagnostics40Publisher
    static let utc = "2026-12-18T08:30:15.000Z"

    final class Home: Sendable {
        let path: String
        var root: String { path + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        var segment: String { root + "/guard/segment-0.jsonl" }

        init() {
            let prefix = "/private/tmp/exit40."
            var template = Array((prefix + "XXXXXX").utf8CString)
            path = template.withUnsafeMutableBufferPointer { buffer in
                guard let p = mkdtemp(buffer.baseAddress!) else { fatalError("mkdtemp") }
                let value = String(cString: p)
                precondition(value.hasPrefix(prefix) && value.utf8.count == prefix.utf8.count + 6 &&
                             !value.dropFirst(prefix.count).contains("/"))
                return value
            }
        }

        @discardableResult
        func check(_ observer: P.Recorder, _ status: D.Status, failure: P.Point? = nil,
                   line: UInt = #line) -> String {
            let p = P(testHome: path, clock: { 0 }, hook: { point in
                if point == failure { throw P.Failure.validation }
            })
            let reply = OSAllocatedUnfairLock<P.Result?>(initialState: nil)
            let ready = DispatchSemaphore(value: 0)
            let ctx = D.Context(generatedUTC: utc, os: "15.1.0", arch: .arm64)
            p.publish(to: .noSilentBasis, context: ctx, recorder: observer) { answer in
                reply.withLock { precondition($0 == nil); $0 = answer }
                ready.signal()
            }
            precondition(ready.wait(timeout: .now() + 10) == .success)
            let result = reply.withLock { $0! }
            let cli = Diagnostics40CLI.Output(result)
            precondition(result.status == status && cli.code == status.rawValue,
                         "line \(line) got \(result.status) \(String(describing: result.failure))")
            if status == .unavailable {
                precondition(result.receipt == nil && result.stdout.isEmpty && cli.stdout.isEmpty)
                if failure == nil { precondition(result.failure == .empty) }
                if failure == .renamed { precondition(result.failure == .uncertain) }
                return ""
            }
            let receipt = result.receipt!
            precondition(receipt.directory == root + "/Exports" && cli.stdout == Data((receipt.path + "\n").utf8))
            precondition(receipt.gaps.isEmpty == (status == .complete))
            return try! String(contentsOfFile: receipt.path, encoding: .utf8)
        }

        func events() -> [D.Event] {
            let data = try! Data(contentsOf: URL(fileURLWithPath: segment))
            return D.Snapshot([.init(source: .guard, slot: 0, bytes: data)]).events
        }
    }

    enum Stage: CaseIterable { case beforeRoot, opened, bound }

    final class Gate: Sendable {
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let drained = DispatchSemaphore(value: 0)
        let time = OSAllocatedUnfairLock(initialState: UInt64(7))
        let points = OSAllocatedUnfairLock(initialState: [R.WriterPoint]())
        func hold() {
            entered.signal()
            precondition(release.wait(timeout: .now() + 30) == .success)
        }
        func start(_ home: Home, _ stage: Stage, lateOpen: Bool = false) -> R {
            let clock = R.Clock(nanoseconds: { self.time.withLock { $0 } }, utc: { utc })
            let r = R.fixture(.init(client: .cli, os: "15.1.0", arch: .arm64, clock: clock),
                home: home.path, beforeOpen: {
                    if stage == .beforeRoot { self.hold() }
                }, point: { point in
                    self.points.withLock { $0.append(point) }
                    if point == .opened && lateOpen { self.advance(250) }
                    if (point == .opened && stage == .opened) || (point == .bound && stage == .bound) {
                        self.hold()
                    }
                }, afterWake: { self.drained.signal() })
            precondition(entered.wait(timeout: .now() + 10) == .success)
            return r
        }
        func advance(_ ms: UInt64) { time.withLock { $0 = 7 + ms * 1_000_000 } }
        func resume() {
            release.signal()
            precondition(drained.wait(timeout: .now() + 10) == .success)
        }
        func count(_ point: R.WriterPoint) -> Int { points.withLock { $0.filter { $0 == point }.count } }
    }

    static func ordinary(_ stage: Stage) {
        let h = Home(), gate = Gate()
        let r = gate.start(h, stage)
        let a = r.begin()!
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            r.finish(a, result: .ok, coverage: .allBranchesObserved)
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 3) == .success)
        precondition(r.reading(snapshotRun: 1, maxSeq: 3).watermark == nil)
        gate.resume()
        let rows = h.events()
        precondition(rows.map(\.seq) == [1,2,3] && rows.map(\.op) == [1,2,2])
        precondition(rows.map(\.kind) == [.runOpen,.attempt,.attempt] && rows.map(\.phase) == [.begin,.begin,.result])
        precondition(gate.count(.write) == 4 && gate.count(.sync) == 1)
        precondition(r.reading(snapshotRun: 1, maxSeq: 3).watermark?.allocatedSeq == 3)
        h.check(.live(r), .complete)
        h.check(.exportOnly, .partial)
        h.check(.exportOnly, .unavailable, failure: .writing)
        h.check(.exportOnly, .unavailable, failure: .renamed)
    }

    static func exits(_ stage: Stage, _ ms: UInt64, lateOpen: Bool = false) {
        let h = Home(), gate = Gate()
        let r = gate.start(h, stage, lateOpen: lateOpen)
        let a = r.begin()!
        r.observe(a, .init(kind: .preflight, phase: .decision, result: .fail, reason: .preflight))
        r.finish(a, result: .fail, coverage: .allBranchesObserved)
        r.requestExit()
        gate.advance(ms)
        r.requestExit(coverage: .allBranchesObserved)
        for observer in [P.Recorder.live(r), .exportOnly] {
            h.check(observer, stage == .bound ? .partial : .unavailable)
        }
        precondition(r.reading(snapshotRun: 1, maxSeq: 4).watermark == nil)
        gate.resume()
        let canOpen = stage != .beforeRoot || ms < 250
        let canDrain = ms < 250 && !lateOpen
        precondition(gate.count(.opening) == (canOpen ? 1 : 0) && gate.count(.opened) == (canOpen ? 1 : 0))
        precondition(gate.count(.bound) == (canDrain || stage == .bound ? 1 : 0))
        precondition(gate.count(.write) == (canDrain ? 6 : stage == .bound ? 2 : 0))
        precondition(gate.count(.sync) == (canDrain ? 3 : stage == .bound ? 1 : 0))
        if canDrain {
            let rows = h.events()
            precondition(rows.map(\.kind) == [.runOpen,.attempt,.preflight,.attempt,.runEnd])
            precondition(rows.map(\.op) == [1,2,2,2,1] && rows.map(\.seq) == [1,2,3,4,5])
            precondition(rows[2].phase == .decision && rows[2].reason == .preflight && rows[3].result == .fail)
            precondition(rows.last?.helperUse == .unknown)
        } else if stage == .bound { precondition(h.events().map(\.kind) == [.runOpen]) }
        for observer in [P.Recorder.live(r), .exportOnly] {
            h.check(observer, canDrain || stage == .bound ? .partial : .unavailable)
        }
        print(stage, ms, "lateOpen", lateOpen, "opens/writes/syncs", gate.count(.opening), gate.count(.write), gate.count(.sync))
    }

    static func previous(_ h: Home) {
        let gate = Gate()
        let r = gate.start(h, .beforeRoot)
        r.requestExit(coverage: .allBranchesObserved)
        gate.resume()
        precondition(h.events().map(\.kind) == [.runOpen,.runEnd])
        r.releaseFinishedFixture()
    }

    static func oldOnly() {
        for stage in Stage.allCases {
            let h = Home(), gate = Gate()
            previous(h)
            let r = gate.start(h, stage)
            let a = r.begin()!
            r.finish(a, result: .ok, coverage: .allBranchesObserved)
            r.requestExit()
            gate.advance(250)
            do {
                let txt = h.check(.exportOnly, stage == .bound ? .partial : .complete)
                precondition(txt.contains(#""run":2"#) == (stage == .bound))
                h.check(.live(r), .partial)
                if gate.drained.wait(timeout: .now()) == .success { fatalError("unexpected drain") }
            }
            gate.resume()
            h.check(.exportOnly, stage == .bound ? .partial : .complete)
            h.check(.live(r), .partial)
        }
    }

    static func fragments() {
        for old in [false, true] {
            for kind in 0...2 {
                let h = Home()
                if old { previous(h) }
                else {
                    for name in ["Library","Library/Application Support","Library/Application Support/ClaudeGuard",
                                 "Library/Application Support/ClaudeGuard/Diagnostics40"] {
                        precondition(mkdir(h.path + "/" + name, 0o700) == 0)
                    }
                    for src in D.Source.allCases { precondition(mkdir(h.root + "/" + src.rawValue, 0o700) == 0) }
                }
                let n: UInt64 = old ? 2 : 1
                var bytes = D.Header(src: .guard, segment: n, run: n, firstSeq: 1).encoded()!
                if kind == 1 {
                    let drop = D.Event(os: "15.1.0", arch: .arm64, src: .guard, client: .cli,
                        segment: n, run: n, op: 1, seq: 1, utc: utc, monoMs: 0, kind: .drop,
                        phase: .result, result: .unknown, gap: .dropped, count: 1)
                    bytes += drop.encoded()!
                } else if kind == 2 { bytes += Data("invalid\n".utf8) }
                let file = h.root + "/guard/segment-\(n-1).jsonl"
                let fd = open(file, O_EXCL | O_CREAT | O_WRONLY, 0o600)
                precondition(fd >= 0 && bytes.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) } == bytes.count)
                close(fd)
                let gate = Gate()
                let r = gate.start(h, .beforeRoot)
                precondition(r.begin() != nil)
                r.requestExit()
                gate.advance(250)
                h.check(.exportOnly, old ? .partial : .unavailable)
                h.check(.live(r), old ? .partial : .unavailable)
                gate.resume()
                precondition(gate.count(.opening) == 0)
            }
        }
    }

    static func main() {
        for stage in Stage.allCases {
            ordinary(stage)
            for ms: UInt64 in [249,250,251] { exits(stage, ms) }
        }
        exits(.beforeRoot, 249, lateOpen: true)
        oldOnly()
        fragments()
        print("Diagnostics40ExitUT passed")
    }
}
