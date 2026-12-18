import Foundation
import Darwin

@main
enum Diagnostics40PublisherUT {
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    static let context = D.Context(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)
    static let pending = ".ClaudeGuard-Diagnostics.pending"
    static let base = "ClaudeGuard-Diagnostics-20261218T083016Z-build43"
    static let fm = FileManager.default

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var time: UInt64 = 0
        func get() -> UInt64 { lock.lock(); defer { lock.unlock() }; return time }
        func set(_ value: UInt64) { lock.lock(); time = value; lock.unlock() }
    }

    final class Reply: @unchecked Sendable {
        private let lock = NSLock()
        private let ready = DispatchSemaphore(value: 0)
        private var value: P.Result?
        func receive(_ answer: P.Result) {
            lock.lock()
            precondition(value == nil, "duplicate callback")
            value = answer
            lock.unlock()
            ready.signal()
        }
        func wait() -> P.Result {
            precondition(ready.wait(timeout: .now() + 15) == .success)
            lock.lock()
            defer { lock.unlock() }
            return value!
        }
    }

    final class Fixture: @unchecked Sendable {
        let home: String
        var root: String { home + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        var downloads: String { home + "/Downloads" }
        var exports: String { root + "/Exports" }
        let clock = Clock()
        init() {
            var template = Array("/private/tmp/publisher40.XXXXXX".utf8CString)
            // Consume the returned pointer while its backing buffer is borrowed.
            home = template.withUnsafeMutableBufferPointer { buffer in
                guard let created = mkdtemp(buffer.baseAddress!) else { fatalError("temporary root") }
                let path = String(cString: created)
                let prefix = "/private/tmp/publisher40."
                precondition(path.hasPrefix(prefix) && path.utf8.count == prefix.utf8.count + 6 &&
                             !path.dropFirst(prefix.count).contains("/"))
                return path
            }
            for path in [home + "/Library", home + "/Library/Application Support",
                         home + "/Library/Application Support/ClaudeGuard", root, downloads]
                + D.Source.allCases.map({ root + "/" + $0.rawValue }) {
                precondition(mkdir(path, 0o700) == 0)
            }
        }
        deinit { try! fm.removeItem(atPath: home) }
        func publisher(_ hook: @escaping @Sendable (P.Point) throws -> Void = { _ in }) -> P {
            P(testHome: home, clock: { [clock] in clock.get() }, hook: hook)
        }
        func path(_ src: D.Source = .guard, _ slot: Int = 0) -> String {
            root + "/" + src.rawValue + "/segment-\(slot).jsonl"
        }
        func put(_ path: String, _ bytes: Data = Data()) {
            let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
            precondition(fd >= 0)
            bytes.withUnsafeBytes { precondition(write(fd, $0.baseAddress, $0.count) == $0.count) }
            close(fd)
        }
        func segment(_ rows: [D.Event], extra: Data = Data()) {
            let a = rows[0]
            let h = D.Header(src: a.src, segment: a.segment, run: a.run, firstSeq: a.seq)
            put(path(a.src, h.slot!), rows.reduce(h.encoded()!) { $0 + $1.encoded()! } + extra)
        }
        func start(_ p: P, _ destination: P.Destination = .downloads,
                   _ recorder: P.Recorder = .exportOnly, ctx: D.Context = context) -> Reply {
            let reply = Reply()
            p.publish(to: destination, context: ctx, recorder: recorder) { reply.receive($0) }
            return reply
        }
        func run(_ destination: P.Destination = .downloads, _ recorder: P.Recorder = .exportOnly,
                 using p: P? = nil) -> P.Result {
            let publisher = p ?? publisher()
            let answer = start(publisher, destination, recorder).wait()
            #if DIAGNOSTICS40_ENDPOINT_UT
            let cli = Diagnostics40CLI.Output(answer)
            precondition(cli.code == answer.status.rawValue && cli.stdout == answer.stdout)
            let note = "本次已保存到应用导出文件夹。"
            let stderr = String(decoding: cli.stderr, as: UTF8.self)
            switch Diagnostics40GUI.outcome(answer, publisher: publisher) {
            case .failed(let error, _):
                precondition(answer.failure == error && cli.stdout.isEmpty && !stderr.contains(note))
            case .saved(let saved):
                precondition(cli.stdout == Data((saved.path + "\n").utf8))
                precondition(saved.partial == (cli.code == 2) && stderr.contains(note) == saved.fallback)
                for finder in [Diagnostics40GUI.Finder.shown, .failed] {
                    let message = Diagnostics40GUI.Message.success(saved, finder: finder)
                    precondition(message.path == saved.path && message.details.contains(note) == saved.fallback)
                    if saved.fallback { precondition(message.details.first == note) }
                }
            }
            #endif
            return answer
        }
        func retryWithPublisher(_ p: P? = nil) -> P.Result {
            for _ in 0..<2000 {
                let answer = run(using: p)
                if answer.failure != .busy { return answer }
                usleep(1000)
            }
            fatalError("physical slot not returned")
        }
    }

    static func row(_ seq: UInt64, _ kind: D.Kind, _ phase: D.Phase = .result, _ op: UInt64 = 1,
                    _ src: D.Source = .guard, _ use: D.Use = .unknown,
                    run: UInt64 = 3, segment: UInt64 = 1) -> D.Event {
        D.Event(os: "15.1.0", arch: .arm64, src: src, client: .gui, segment: segment,
                run: run, op: op, seq: seq, utc: "2026-12-18T08:30:15.000Z", monoMs: 0,
                kind: kind, phase: phase, result: .ok, helperUse: use, coreUse: use)
    }
    static let first = row(1, .runOpen, .begin)
    static let last = row(2, .runEnd, .result, 1, .guard, .unused)
    static let begin = row(2, .attempt, .begin, 2)
    static func read(_ path: String) -> Data { try! Data(contentsOf: URL(fileURLWithPath: path)) }
    static func fail(_ result: P.Result, _ error: P.Failure, line: UInt = #line) {
        precondition(result.status == .unavailable && result.failure == error &&
                     result.receipt == nil && result.stdout.isEmpty,
                     "line \(line) expected \(error), got \(String(describing: result.failure))")
    }
    static func success(_ answer: P.Result, _ status: D.Status, line: UInt = #line) -> P.Receipt {
        precondition(answer.status == status && answer.failure == nil,
                     "line \(line) got \(answer.status) \(String(describing: answer.failure))")
        let receipt = answer.receipt!
        precondition(answer.stdout == Data((receipt.path + "\n").utf8))
        var info = stat()
        precondition(lstat(receipt.path, &info) == 0 && info.st_mode & 0o7777 == 0o600 &&
                     info.st_uid == getuid() && info.st_nlink == 1 && info.st_size <= 524288)
        return receipt
    }

    static func exitCodes() {
        let header = D.Header(src: .guard, segment: 1, run: 3, firstSeq: 1).encoded()!
        let valid = first.encoded()!
        let invalid = Data(String(decoding: valid, as: UTF8.self)
            .replacingOccurrences(of: #""code":null"#, with: #""code":0"#).utf8)
        precondition(invalid != valid && D.Event.decode(invalid) == nil)
        for var event in [first, last, begin, row(3, .attempt, .result, 2),
                          row(3, .preflight, .decision, 2), row(3, .start, .begin, 2, .helper),
                          row(3, .coreState, .result, 2, .mihomo)] {
            precondition(event.encoded() != nil)
            event.code = 0
            precondition(event.encoded() == nil)
        }
        for var event in [row(3, .start, .result, 2, .helper), row(3, .stop, .result, 2, .helper),
                          row(3, .validate, .result, 2, .mihomo), row(3, .route, .result, 2)] {
            event.code = 0
            precondition(D.Event.decode(event.encoded()!)?.code == 0)
        }
        for closed in [false, true] {
            for bad in [false, true] {
                let f = Fixture()
                f.put(f.path(), header + (bad ? invalid : valid) + (closed ? last.encoded()! : Data()))
                let answer = f.run(.noSilentBasis)
                if bad && !closed {
                    fail(answer, .empty)
                    precondition(!fm.fileExists(atPath: f.exports))
                    continue
                }
                let receipt = success(answer, closed && !bad ? .complete : .partial)
                precondition(receipt.path.hasPrefix(f.exports + "/"))
                let txt = read(receipt.path)
                precondition((txt.range(of: valid) != nil) == !bad && txt.range(of: invalid) == nil)
                precondition((txt.range(of: last.encoded()!) != nil) == closed)
                precondition(receipt.gaps.contains(.invalid) == bad)
                if bad { precondition(String(decoding: txt, as: UTF8.self).contains("invalid")) }
            }
        }
    }

    static func evidence() {
        let history = Fixture()
        var old = [first, last]
        for i in old.indices { old[i].build = 40 }
        history.segment(old)
        let exported = success(history.run(), .complete)
        precondition(exported.path.hasSuffix("/" + base + ".txt"))
        let bytes = read(exported.path)
        precondition(String(decoding: bytes, as: UTF8.self).contains("\napp=0.3.6\nbuild=43\n"))
        for row in old { precondition(bytes.range(of: row.encoded()!) != nil) }

        let f = Fixture()
        fail(f.run(), .empty)
        precondition(!fm.fileExists(atPath: f.exports))
        var drop = row(1, .drop)
        drop.count = 1
        drop.gap = .dropped
        f.segment([drop])
        fail(f.run(), .empty)
        f.segment([first])
        let partial = success(f.run(), .partial)
        precondition(partial.gaps == [.incomplete])
        let expected = D.Report(D.Evidence(events: [first]), context: context)!
        precondition(read(partial.path) == expected.bytes)
        var five = first
        five.segment = 5
        f.segment([five])
        precondition(success(f.run(), .partial).gaps.contains(.sourceMissing))
        f.segment([first, last])
        let closed = success(f.run(), .complete)
        precondition(closed.helperVersion == "未涉及")
        precondition(success(f.run(.downloads, .unavailable(.busy)), .partial).gaps.contains(.busy))

        var decision = row(3, .preflight, .decision, 2)
        decision.result = .fail
        decision.reason = .preflight
        var end = row(4, .attempt, .result, 2, .guard, .unused)
        end.result = .fail
        f.segment([first, begin, decision, end])
        _ = success(f.run(), .partial)
        func local(_ run: UInt64 = 3, _ seq: UInt64 = 4, active: Bool = false, lost: Bool = false) -> P.Recorder {
            .leased(run: run, allocatedSeq: seq, inFlight: active, lost: lost, gaps: [])
        }
        let live = success(f.run(.downloads, local()), .complete)
        precondition(String(decoding: read(live.path), as: UTF8.self).contains("cause=preflight\n"))
        for input in [local(4), local(3, 5), local(3, 3), local(active: true), local(lost: true)] {
            _ = success(f.run(.downloads, input), .partial)
        }
        end.helperUse = .unknown
        f.segment([first, begin, decision, end])
        _ = success(f.run(.downloads, local()), .partial)
        let call = row(3, .start, .begin, 2, .helper)
        var response = row(4, .start, .result, 2, .helper)
        var done = row(5, .attempt, .result, 2, .guard, .unused)
        done.helperUse = .used
        var finish = row(6, .runEnd, .result, 1, .guard, .unused)
        finish.helperUse = .used
        f.segment([first, begin, done, finish])
        f.segment([call, response])
        precondition(success(f.run(), .partial).helperVersion == "未知")
        response.gap = .noAccess
        response.result = .fail
        f.segment([call, response])
        precondition(success(f.run(), .partial).gaps.contains(.noAccess))
        precondition(unlink(f.path(.helper)) == 0)
        let overlapping = row(3, .attempt, .begin, 3)
        let secondEnd = row(4, .attempt, .result, 3, .guard, .unused)
        let firstEnd = row(5, .attempt, .result, 2, .guard, .unused)
        let allDone = row(6, .runEnd, .result, 1, .guard, .unused)
        f.segment([first, begin, overlapping, secondEnd, firstEnd, allDone])
        _ = success(f.run(), .complete)
        f.segment([first, begin, overlapping, firstEnd, allDone])
        _ = success(f.run(), .partial)
        let invalid = D.Context(generatedUTC: "bad", os: nil, arch: .unknown)
        fail(f.start(f.publisher(), ctx: invalid).wait(), .validation)
    }

    static func files() {
        let f = Fixture()
        f.segment([first, last])
        let p = f.publisher()
        fail(f.run(.directory(f.exports)), .unavailable)
        precondition(!fm.fileExists(atPath: f.exports))
        let a = success(f.run(), .complete)
        let before = read(a.path)
        let b = success(f.run(.directory(f.downloads)), .complete)
        precondition(a.filename == base + ".txt" && b.filename == base + "-001.txt")
        precondition(read(a.path) == before && p.verifiedPath(a) == a.path)
        precondition(rename(a.path, a.path + ".moved") == 0)
        precondition(p.verifiedPath(a) == nil)
        f.put(a.path, before)
        precondition(p.verifiedPath(a) == nil)
        f.put(b.path, Data(repeating: 42, count: before.count))
        precondition(p.verifiedPath(b) == nil)
        for bad in ["relative", f.home + "/../Downloads", f.home + "/./Downloads",
                    f.home + "//Downloads", f.home + "/a\n", f.home + "/a\r", f.home + "/a\0"] {
            fail(f.run(.directory(bad)), .unsafe)
        }
        fail(f.run(.directory(f.home + "/absent")), .unavailable)
        fail(f.run(.unknown), .unsafe)
        fail(f.run(.directory(utf8: Data([47, 255]))), .unsafe)
        precondition(!P.trustedDirectory(owner: 2, expected: 1, mode: S_IFDIR | 0o700, managed: false))
        precondition(!P.trustedDirectory(owner: 1, expected: 1, mode: S_IFDIR | 0o755, managed: true))
        precondition(!P.permitsACLGrant(managed: false, writable: true))
        precondition(!P.permitsACLGrant(managed: true, writable: false))
        precondition(success(f.run(.downloadsMetadataOnly), .complete).fallback)
        let residue = f.downloads + "/" + pending
        f.put(residue, Data([42]))
        precondition(chmod(f.downloads, 0o500) == 0)
        fail(f.run(), .pending)
        fail(f.run(.downloadsMetadataOnly), .pending)
        precondition(read(residue) == Data([42]))
        precondition(chmod(f.downloads, 0o700) == 0 && unlink(residue) == 0)
        precondition(chmod(f.downloads, 0o500) == 0)
        fail(f.run(.directory(f.downloads)), .unwritable)
        let saved = success(f.run(), .complete)
        precondition(saved.directory == f.exports && saved.fallback)
        precondition(chmod(f.downloads, 0o702) == 0)
        fail(f.run(), .unsafe)
        precondition(chmod(f.downloads, 0o700) == 0)
        precondition(success(f.run(), .complete).directory == f.downloads)
        precondition(rename(f.downloads, f.home + "/old") == 0)
        precondition(symlink(f.home + "/old", f.downloads) == 0)
        fail(f.run(), .unsafe)
        fail(f.run(.downloadsMetadataOnly), .unsafe)
        precondition(unlink(f.downloads) == 0)
        precondition(success(f.run(), .complete).fallback)
        f.put(f.exports + "/" + pending)
        fail(f.run(), .pending)
    }

    static func locksAndPrivacy() {
        let f = Fixture()
        f.segment([first, last])
        let root = Darwin.open(f.root, O_RDONLY)
        precondition(flock(root, LOCK_EX | LOCK_NB) == 0)
        _ = success(f.run(), .complete)
        close(root)
        let lock = Darwin.open(f.root + "/ExportLease", O_RDONLY)
        precondition(flock(lock, LOCK_EX | LOCK_NB) == 0)
        fail(f.run(), .busy)
        close(lock)
        let shared = Darwin.open(f.path(), O_RDONLY)
        precondition(flock(shared, LOCK_SH | LOCK_NB) == 0)
        _ = success(f.run(), .complete)
        close(shared)
        let segment = Darwin.open(f.path(), O_RDONLY)
        precondition(flock(segment, LOCK_EX | LOCK_NB) == 0)
        fail(f.run(), .empty)
        close(segment)
        precondition(link(f.path(), f.home + "/linked") == 0)
        fail(f.run(), .unsafe)
        precondition(unlink(f.home + "/linked") == 0)
        precondition(chmod(f.path(), 0o644) == 0)
        fail(f.run(), .unsafe)
        precondition(chmod(f.path(), 0o600) == 0)
        let header = D.Header(src: .guard, segment: 1, run: 3, firstSeq: 1).encoded()!
        f.put(f.path(), header)
        fail(f.run(), .empty)
        f.put(f.path(), header + Data("invalid\n".utf8))
        fail(f.run(), .empty)
        let valid = header + first.encoded()! + last.encoded()!
        for size in [262143, 262144, 262145] {
            f.put(f.path(), valid + Data(repeating: 65, count: size - valid.count))
            if size > 262144 { fail(f.run(), .empty) }
            else { _ = success(f.run(), .partial) }
        }
        let secrets = ["TeamKey", "Authorization: test", "Cookie", "https://example.invalid/?token=bogus",
                       "00000000-0000-0000-0000-000000000000", "192.0.2.1", "/fake/private", "host.invalid"]
        let raw = secrets.map { "{\"extra\":\"\($0)\"}\n" }.joined() + "broken"
        f.segment([first, last], extra: Data(raw.utf8))
        let report = success(f.run(), .partial)
        let content = String(decoding: read(report.path), as: UTF8.self)
        precondition(report.gaps.contains(.invalid) && secrets.allSatisfy { !content.contains($0) })
        precondition(f.publisher().verifiedPath(report) == report.path)
        precondition(unlink(report.path) == 0 && f.publisher().verifiedPath(report) == nil)
        precondition(report.gaps.contains(.incomplete))
    }

    static func deadlines() {
        for ms: UInt64 in [1999, 2000, 2001, 9999, 10000, 10001] {
            let f = Fixture()
            f.segment([first, last])
            let clock = Clock()
            clock.set(42)
            let budget = P.Budget(now: { clock.get() })
            clock.set(42 + (ms < 9000 ? ms : 1) * 1_000_000)
            let p = f.publisher { point in
                if point == .verified && ms >= 9000 { clock.set(42 + ms * 1_000_000) }
            }
            let reply = Reply()
            p.publish(to: .noSilentBasis, context: context, recorder: .exportOnly, budget: budget) {
                reply.receive($0)
            }
            let answer = reply.wait()
            if ms == 1999 || ms == 9999 { _ = success(answer, .complete) }
            else { fail(answer, ms < 9000 ? .readTimeout : .uncertain) }
            if ms >= 9999 {
                precondition(budget.recoveryDirectory == f.exports && answer.directory == f.exports)
            }
        }
        let two: UInt64 = 2_000_000_000, ten: UInt64 = 10_000_000_000
        for n in [two - 1, two, two + 1] {
            let f = Fixture()
            f.segment([first, last])
            let p = f.publisher { if $0 == .delivering { f.clock.set(n) } }
            let answer = f.retryWithPublisher(p)
            if n < two { _ = success(answer, .complete) }
            else { fail(answer, .readTimeout) }
        }
        for n in [ten - 1, ten, ten + 1] {
            let f = Fixture()
            f.segment([first, last])
            let p = f.publisher { if $0 == .verified { f.clock.set(n) } }
            let result = f.retryWithPublisher(p)
            if n < ten { _ = success(result, .complete) }
            else {
                fail(result, .uncertain)
                precondition(fm.fileExists(atPath: f.downloads + "/" + base + ".txt"))
            }
        }
        for point in [P.Point.copying, .accepted, .renamed] {
            let f = Fixture()
            f.segment([first, last])
            let entered = DispatchSemaphore(value: 0), unblock = DispatchSemaphore(value: 0)
            let p = f.publisher {
                if $0 == point {
                    entered.signal()
                    precondition(unblock.wait(timeout: .now() + 10) == .success)
                }
            }
            let reply = f.start(p)
            precondition(entered.wait(timeout: .now() + 3) == .success)
            fail(f.run(), .busy)
            f.clock.set(point == .renamed ? ten : two)
            let result = reply.wait()
            if point == .copying { fail(result, .readTimeout) }
            if point == .accepted {
                let partial = success(result, .partial)
                precondition(partial.gaps.contains(.timeout))
            }
            if point == .renamed { fail(result, .uncertain) }
            fail(f.run(), .busy)
            unblock.signal()
            _ = success(f.retryWithPublisher(), .complete)
        }
        let f = Fixture()
        f.segment([first, last])
        let p = f.publisher {
            if $0 == .accepted { f.clock.set(two) }
            if $0 == .renaming { f.clock.set(ten) }
        }
        fail(f.run(using: p), .deadline)
        precondition(!fm.fileExists(atPath: f.downloads + "/" + base + ".txt"))
        precondition(fm.fileExists(atPath: f.downloads + "/" + pending))
    }

    static func failures() {
        for manual in [false, true] {
            let changed = Fixture()
            changed.segment([first, last])
            let path = manual ? changed.downloads : changed.exports
            let p = changed.publisher { point in
                if point == .verified {
                    precondition(rename(path, path + "-old") == 0 && mkdir(path, 0o700) == 0)
                }
            }
            let answer = changed.run(manual ? .directory(path) : .noSilentBasis, using: p)
            fail(answer, .uncertain)
            precondition(answer.directory == nil && (try! fm.contentsOfDirectory(atPath: path)).isEmpty)
        }
        let f = Fixture()
        f.segment([first, last])
        for point in [P.Point.creating, .writing, .renaming] {
            let p = f.publisher { if $0 == point { throw P.Failure.full } }
            fail(f.run(using: p), .full)
            precondition(!fm.fileExists(atPath: f.downloads + "/" + pending))
            precondition(!fm.fileExists(atPath: f.exports))
        }
        let denied = f.publisher { if $0 == .writing { throw P.Failure.unwritable } }
        fail(f.run(using: denied), .unwritable)
        let replace = f.publisher {
            if $0 == .renamed { f.put(f.downloads + "/" + base + ".txt", Data([1])) }
        }
        let answer = f.run(using: replace)
        fail(answer, .uncertain)
        precondition(answer.directory == f.downloads && read(f.downloads + "/" + base + ".txt") == Data([1]))
        let swapped = f.publisher {
            if $0 == .writing {
                let path = f.downloads + "/" + pending
                precondition(rename(path, path + ".moved") == 0)
                f.put(path, Data([2]))
            }
        }
        fail(f.run(using: swapped), .cleanup)
        precondition(read(f.downloads + "/" + pending) == Data([2]))
    }

    static func rotation() {
        let f = Fixture()
        for s: UInt64 in 1...5 {
            let open = row(1, .runOpen, .begin, run: s, segment: s)
            let start = row(2, .attempt, .begin, 2, run: s, segment: s)
            let call = row(3, .start, .begin, 2, .helper, run: s, segment: s)
            var response = row(4, .start, .result, 2, .helper, run: s, segment: s)
            response.helperVersion = "1.2.3"
            let core = row(5, .validate, .result, 2, .mihomo, run: s, segment: s)
            let end = row(6, .attempt, .result, 2, .guard, .used, run: s, segment: s)
            let close = row(7, .runEnd, .result, 1, .guard, .used, run: s, segment: s)
            f.segment([open, start, end, close])
            f.segment([call, response])
            f.segment([core])
            _ = success(f.run(), .complete)
        }
        precondition(unlink(f.path(.mihomo, 2)) == 0)
        precondition(success(f.run(), .partial).gaps.contains(.sourceMissing))
        let p = f.publisher {
            if $0 == .copying && fm.fileExists(atPath: f.path(.guard, 0)) {
                precondition(unlink(f.path(.guard, 0)) == 0)
            }
        }
        precondition(success(f.run(using: p), .partial).gaps.contains(.invalid))
    }

    static func exhaustion() {
        let f = Fixture()
        f.segment([first, last])
        for n in 0...999 {
            let suffix = n == 0 ? "" : String(format: "-%03d", n)
            f.put(f.downloads + "/" + base + suffix + ".txt", Data([55]))
        }
        fail(f.run(), .exhausted)
        precondition((try! fm.contentsOfDirectory(atPath: f.downloads)).count == 1000)
        precondition(read(f.downloads + "/" + base + "-999.txt") == Data([55]))
    }

    final class Audit: @unchecked Sendable {
        private let lock = NSLock()
        private var counts = [String: Int]()
        func note(_ key: String) { lock.lock(); counts[key, default: 0] += 1; lock.unlock() }
        subscript(_ key: String) -> Int {
            lock.lock()
            defer { lock.unlock() }
            return counts[key] ?? 0
        }
        func publisher(_ f: Fixture) -> P {
            P(testHome: f.home, clock: { 0 }, audit: { [self] event in
                switch event {
                case .source: note("read")
                case .lease: note("lock")
                case .downloadPath: note("downloads")
                case .privatePath: note("private")
                case .explicitPath: note("explicit")
                case .directory(let path): note(path)
                case .create: note("create")
                }
            })
        }
    }

    static func isolation() {
        for complete in [false, true] {
            let f = Fixture()
            f.segment(complete ? [first, last] : [first])
            let status: D.Status = complete ? .complete : .partial
            let lease = f.root + "/ExportLease"
            let original = read(f.path())
            var before = stat()
            precondition(lstat(f.path(), &before) == 0)
            let outside = f.root + "-other"
            precondition(mkdir(outside, 0o700) == 0 && mkdir(f.root + "/unknown", 0o700) == 0)
            for suffix in ["", "/guard", "/helper", "/mihomo", "/ExportLease", "/unknown", "/Exports/sub"] {
                let path = f.root + suffix
                for value in [path, path + "/sub", path + "/", path + "/.", path + "//child",
                              path.uppercased(), path.replacingOccurrences(of: "Diagnostics40", with: "Ｄiagnostics40")] {
                    let audit = Audit()
                    fail(f.run(.directory(value), using: audit.publisher(f)), .unsafe)
                    precondition(audit["lock"] == 0 && audit["create"] == 0 && audit["private"] == 0)
                }
            }
            precondition(!fm.fileExists(atPath: lease))
            fail(f.run(.directory(f.exports)), .unavailable)
            precondition(!fm.fileExists(atPath: lease))
            for choice in [P.Destination.unknown, .knownPending] {
                let audit = Audit()
                let result = f.run(choice, using: audit.publisher(f))
                precondition(result.status == .unavailable && audit["lock"] == 0 && audit["create"] == 0)
                precondition(audit["downloads"] + audit["private"] == 0)
            }
            let external = Audit()
            let e = success(f.run(.directory(outside), using: external.publisher(f)), status)
            precondition(!e.fallback && external["read"] == 1 && external["lock"] == 1 && external["explicit"] == 1)
            precondition(external[f.exports] == 0 && external[f.downloads] == 0 && external["create"] == 1)
            let silent = Audit()
            let d = success(f.run(.silentBasis, using: silent.publisher(f)), status)
            precondition(!d.fallback && silent["downloads"] == 1 && silent[f.exports] == 0 && silent["private"] == 0)
            f.put(f.downloads + "/" + pending, Data([55]))
            let denied = Audit()
            fail(f.run(.silentBasis, using: denied.publisher(f)), .pending)
            precondition(denied[f.exports] == 0 && denied["private"] == 0 && denied["create"] == 0)
            let direct = Audit()
            let saved = success(f.run(.noSilentBasis, using: direct.publisher(f)), status)
            precondition(saved.fallback && saved.directory == f.exports && direct["private"] == 1)
            precondition(direct["downloads"] == 0 && direct[f.downloads] == 0 && direct["create"] == 1)
            precondition(read(f.downloads + "/" + pending) == Data([55]))
            let manual = Audit()
            let chosen = success(f.run(.directory(f.exports), using: manual.publisher(f)), status)
            precondition(!chosen.fallback && chosen.directory == f.exports && manual["explicit"] == 1)
            precondition(manual[f.downloads] == 0 && manual["downloads"] == 0)
            var after = stat()
            precondition(lstat(f.path(), &after) == 0 && before.st_ino == after.st_ino && before.st_mode == after.st_mode &&
                         before.st_uid == after.st_uid && before.st_nlink == after.st_nlink && read(f.path()) == original)
            precondition((try! fm.contentsOfDirectory(atPath: lease)).isEmpty)
        }
    }

    static func leaseFailures() {
        for kind in 0...6 {
            let f = Fixture()
            f.segment([first, last])
            let lease = f.root + "/ExportLease"
            let output = f.home + "/manual"
            precondition(mkdir(output, 0o700) == 0)
            switch kind {
            case 0: f.put(lease, Data([55]))
            case 1: precondition(symlink(output, lease) == 0)
            case 2: precondition(mkdir(lease, 0o700) == 0 && chmod(lease, 0o755) == 0)
            case 3:
                precondition(mkdir(lease, 0o700) == 0)
                f.put(lease + "/unrelated", Data([55]))
            case 4: precondition(chmod(f.root, 0o755) == 0)
            default: break
            }
            let p = f.publisher { point in
                if (kind == 5 && point == .creating) || (kind == 6 && point == .renamed) {
                    precondition(rename(lease, lease + "-old") == 0 && mkdir(lease, 0o700) == 0)
                }
            }
            let result = f.run(.directory(output), using: p)
            precondition(result.status == .unavailable && result.receipt == nil)
            if kind == 6 { precondition(result.failure == .uncertain) }
            else { precondition((try! fm.contentsOfDirectory(atPath: output)).isEmpty) }
            precondition(!fm.fileExists(atPath: f.exports))
            if kind == 3 { precondition(read(lease + "/unrelated") == Data([55])) }
        }
    }

    static func main() {
        exitCodes()
        isolation()
        leaseFailures()
        evidence()
        files()
        locksAndPrivacy()
        rotation()
        exhaustion()
        failures()
        deadlines()
        print("Diagnostics40PublisherUT passed")
    }
}
