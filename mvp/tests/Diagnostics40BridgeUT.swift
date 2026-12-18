#if !DIAGNOSTICS40_PUBLISHER_UT || !DIAGNOSTICS40_RECORDER_TEST
#error("This target requires both isolated diagnostics fixtures")
#endif
import Foundation
import Darwin

@main
enum Diagnostics40BridgeUT {
    typealias D = Diagnostics40
    typealias P = Diagnostics40Publisher
    typealias R = Diagnostics40Recorder

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var nanos: UInt64 = 0
        func now() -> UInt64 { lock.lock(); defer { lock.unlock() }; return nanos }
        func advance(to value: UInt64) { lock.lock(); nanos = value; lock.unlock() }
    }

    final class Reply: @unchecked Sendable {
        private let signal = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var result: P.Result?
        func complete(_ value: P.Result) {
            lock.lock()
            precondition(result == nil)
            result = value
            lock.unlock()
            signal.signal()
        }
        func wait() -> P.Result {
            precondition(signal.wait(timeout: .now() + 15) == .success)
            lock.lock()
            defer { lock.unlock() }
            return result!
        }
    }

    final class Home: Sendable {
        let path: String
        let clock = Clock()
        var root: String { path + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        var downloads: String { path + "/Downloads" }
        var exports: String { root + "/Exports" }

        init() {
            let prefix = "/private/tmp/bridgeD6."
            var template = Array((prefix + "XXXXXX").utf8CString)
            path = template.withUnsafeMutableBufferPointer { buffer in
                guard let made = mkdtemp(buffer.baseAddress!) else { fatalError("temporary root") }
                let value = String(cString: made)
                precondition(value.hasPrefix(prefix) && value.utf8.count == prefix.utf8.count + 6 &&
                             !value.dropFirst(prefix.count).contains("/"))
                return value
            }
            precondition(mkdir(downloads, 0o700) == 0)
        }

        func recorder() -> R {
            let clock = R.Clock(nanoseconds: { [clock] in clock.now() }, utc: { "2026-12-18T08:30:15.000Z" })
            return R.fixture(.init(client: .gui, os: "15.1.0", arch: .arm64, clock: clock), home: path)
        }

        func export(_ input: P.Recorder, to destination: P.Destination = .downloads,
                    hook: @escaping @Sendable (P.Point) -> Void = { _ in }) -> P.Result {
            let p = P(testHome: path, clock: { [clock] in clock.now() }, hook: hook)
            let reply = Reply()
            let context = D.Context(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)
            p.publish(to: destination, context: context, recorder: input) { reply.complete($0) }
            return reply.wait()
        }
    }

    @discardableResult
    static func check(_ reply: P.Result, _ expected: D.Status, line: UInt = #line) -> String {
        precondition(reply.status == expected, "line \(line) \(reply.status) \(String(describing: reply.failure))")
        if expected == .unavailable {
            precondition(reply.receipt == nil && reply.stdout.isEmpty && reply.failure != nil)
            return ""
        }
        let receipt = reply.receipt!
        precondition(reply.failure == nil && reply.stdout == Data((receipt.path + "\n").utf8))
        let text = try! String(contentsOfFile: receipt.path, encoding: .utf8)
        precondition(text.contains(expected == .complete ? "status=complete\n" : "status=partial\n"))
        return text
    }

    static func local(_ r: R, phase: String = #function, line: UInt = #line) {
        guard let action = r.begin() else {
            let failure = "begin rejected: \(phase) line=\(line) \(r.fixtureState())\n"
            FileHandle.standardError.write(Data(failure.utf8))
            fatalError(failure)
        }
        r.observe(action, .init(kind: .preflight, phase: .decision, result: .fail, reason: .preflight))
        r.finish(action, result: .fail, coverage: .allBranchesObserved)
        r.tick()
    }

    static func classifications() {
        let h = Home()
        let empty = h.export(.exportOnly)
        check(empty, .unavailable)
        precondition(empty.failure == .empty && !FileManager.default.fileExists(atPath: h.root))
        let r = h.recorder()
        let live = P.Recorder.live(r)
        check(h.export(live), .partial)
        local(r)
        // Reuse the input captured at runOpen. The latest watermark now differs.
        let text = check(h.export(live), .complete)
        precondition(text.contains("cause=preflight\n") && text.contains("helperVersion=未涉及\n"))
        check(h.export(.exportOnly), .partial)
        check(h.export(.afterSnapshot { _, _ in (nil, []) }), .partial)
        check(h.export(.afterSnapshot { run, seq in (.init(run: run, allocatedSeq: seq + 1), []) }), .partial)

        let op = r.begin()!
        let helper = r.dispatch(op, .start)!
        let core = r.dispatch(op, .coreState)!
        r.returned(core, result: .ok)
        r.returned(helper, result: .ok, code: 0)
        r.finish(op, result: .ok, coverage: .allBranchesObserved)
        r.tick()
        let partial = h.export(live)
        check(partial, .partial)
        precondition(partial.receipt?.gaps.contains(.sourceMissing) == true)
        precondition(partial.receipt?.helperVersion == "未知")
        // The final array element belongs to mihomo (seq 8), not guard (seq 10).
        let observed = h.export(.afterSnapshot { run, seq in
            precondition(run == 1 && seq == 10)
            return (nil, [.busy])
        })
        precondition(observed.receipt?.gaps.contains(.busy) == true)
    }

    static func mutations() {
        for mutation in 0..<4 {
            let h = Home(), r = h.recorder()
            local(r)
            let live = P.Recorder.live(r)
            check(h.export(live), .complete)
            // The accepted segment is immutable and still shared-locked here.
            let result = h.export(live) { point in
                guard point == .accepted else { return }
                switch mutation {
                case 0: _ = r.begin()
                case 1: r.discard(.helper)
                case 2: r.finish(r.begin()!, result: .ok, coverage: .allBranchesObserved)
                default:
                    _ = r.begin()
                    r.tick() // The writer must not take over the reader's lock.
                }
            }
            let text = check(result, .partial)
            precondition(!text.contains(#""seq":5,"#))
            let gaps = result.receipt!.gaps
            if mutation == 1 { precondition(gaps.contains(.dropped)) }
            if mutation == 3 { precondition(gaps.contains(.busy)) }
        }
    }

    static func closedSession(_ h: Home, run: Int) {
        let r = h.recorder()
        local(r, phase: "closedSession run=\(run)")
        r.requestExit(coverage: .allBranchesObserved)
        r.tick()
        check(h.export(.live(r)), .complete)
        r.releaseFinishedFixture()
    }

    static func restartAndLocks() {
        let h = Home()
        for run in 1...4 { closedSession(h, run: run) }
        let r = h.recorder()
        local(r)
        let live = P.Recorder.live(r)
        let text = check(h.export(live), .complete)
        precondition(text.contains("|2/1|5/4|") && text.contains(#""segment":5,"run":5"#))
        check(h.export(.exportOnly), .partial)
        let contender = h.recorder()
        precondition(h.export(.live(contender)).receipt!.gaps.contains(.busy))
        let fd = open(h.root + "/guard/segment-0.jsonl", O_RDONLY)
        precondition(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0)
        let missing = h.export(live)
        check(missing, .partial)
        precondition(missing.receipt!.gaps.contains(.busy))
        close(fd)
        let lock = open(h.root + "/ExportLease", O_RDONLY | O_DIRECTORY)
        precondition(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0)
        let busy = h.export(live)
        check(busy, .unavailable)
        precondition(busy.failure == .busy)
        close(lock)
        check(h.export(live), .complete)
    }

    static func deadlinesAndDestinations() {
        let two: UInt64 = 2_000_000_000, ten: UInt64 = 10_000_000_000
        for point in [P.Point.delivering, .accepted, .creating, .renaming] {
            let h = Home(), r = h.recorder()
            local(r, phase: "deadline \(point)")
            let answer = h.export(.live(r)) {
                if $0 == point { h.clock.advance(to: point == .renaming ? ten : two) }
            }
            switch point {
            case .delivering:
                check(answer, .unavailable)
                precondition(answer.failure == .readTimeout)
            case .accepted:
                check(answer, .partial)
                precondition(answer.receipt!.gaps.contains(.timeout))
            case .creating: check(answer, .complete)
            case .renaming:
                check(answer, .unavailable)
                precondition(answer.failure == .deadline)
            default: preconditionFailure()
            }
        }
        let h = Home(), r = h.recorder()
        local(r)
        let live = P.Recorder.live(r)
        let unknown = h.export(live, to: .unknown)
        check(unknown, .unavailable)
        precondition(unknown.failure == .unsafe)
        precondition(!FileManager.default.fileExists(atPath: h.exports))
        let fallback = h.export(live, to: .downloadsMetadataOnly)
        check(fallback, .complete)
        precondition(fallback.receipt!.fallback && fallback.receipt!.directory == h.exports)
        let explicit = h.export(live, to: .directory(h.downloads))
        check(explicit, .complete)
        precondition(!explicit.receipt!.fallback)
    }

    static func rejectionContexts() {
        let h = Home()
        let first = h.recorder()
        first.collide {
            precondition(first.begin() == nil && first.fixtureState() == "memory-lock-busy")
        }
        precondition(first.fixtureState().contains("losses=1"))
        first.requestExit()
        precondition(first.begin() == nil && first.fixtureState().hasPrefix("exiting"))
        first.tick()
        precondition(first.begin() == nil && first.fixtureState().hasPrefix("finished"))
        // A retained live reader can outlast notification of logical completion.
        let retained = P.Recorder.live(first)
        withExtendedLifetime(retained) {
            let contender = h.recorder()
            precondition(contender.begin() == nil && contender.fixtureState().hasPrefix("open-failed"))
            precondition(contender.reading(snapshotRun: nil, maxSeq: nil).gaps.contains(.busy))
            first.releaseFinishedFixture()
            let next = h.recorder()
            precondition(next.fixtureState().hasPrefix("active run=2 "))
            local(next)
        }
    }

    static func main() {
        rejectionContexts()
        classifications()
        mutations()
        restartAndLocks()
        deadlinesAndDestinations()
        print("Diagnostics40BridgeUT passed")
    }
}
