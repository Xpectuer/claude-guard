import Darwin
import Foundation

@main
enum Diagnostics40CLIUT {
    typealias CLI = Diagnostics40CLI
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    static let context = D.Context(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)
    static let export = "--export-logs"
    static let output = "--output"

    static func bytes(_ args: [String]) -> [Data] { args.map { Data($0.utf8) } }
    static func message(_ output: CLI.Output) -> String { String(decoding: output.stderr, as: UTF8.self) }

    final class Replies: @unchecked Sendable {
        private let lock = NSLock()
        private let ready = DispatchSemaphore(value: 0)
        private var results = [CLI.Output]()
        func receive(_ result: CLI.Output) {
            lock.lock()
            results.append(result)
            lock.unlock()
            ready.signal()
        }
        func only() -> CLI.Output {
            precondition(ready.wait(timeout: .now() + 4) == .success)
            lock.lock()
            defer { lock.unlock() }
            precondition(results.count == 1)
            return results[0]
        }
    }

    static func arguments() {
        for args in [[], ["--help"], ["--json", "status"], ["logs", "--tail", "4"],
                     ["__monitor", "test"], ["start", "--teamkey", "--output"]] {
            precondition(!CLI.requested(args))
        }
        for args in [[export], [export, output, "/ab c/目录"], ["--json", export], ["--output"]] {
            precondition(CLI.requested(args))
        }
        precondition(CLI.help.contains("--export-logs [--output <目录>]"))
        precondition(CLI.help.contains("缺失项会标明，不含 TeamKey、账号密码、token 等凭据与链接参数，请发给支持人员排查。"))
        var invalid = [[output], [output, "/tmp"], [export, "--json"], ["--json", export],
                       [export, export], [export, output], [export, "--help"], ["status", export],
                       [export, "--output=/foo"], ["--export-logs=1"], [export, output, "/foo", output, "/bar"],
                       [export, output, "/foo", "--json"], [export, "--teamkey", "fake"]]
        for path in ["", "relative", "/a\r", "/a\n", "/a\0", "/a\u{7f}", "/a\u{85}", "/a/../b",
                     "/a/./b", "/a//b", String(repeating: "/a", count: 1024)] {
            invalid.append([export, output, path])
        }
        for args in invalid { precondition(CLI.requested(args)) }
        for data in invalid.map(bytes) + [bytes([export, output]) + [Data([47, 0xff])]] {
            let calls = Replies()
            CLI.start(data, downloads: .downloads, context: { fatalError("metadata") }, now: { fatalError("clock") },
                      publish: { _, _, _, _, _ in fatalError("publish") }, watchdog: { _ in fatalError("timer") },
                      finish: { calls.receive($0) })
            let result = calls.only()
            precondition(result.code == 1 && result.stdout.isEmpty && result.stderr == CLI.Output.usage.stderr)
        }
        guard case .downloads? = CLI.destination(bytes([export]), downloads: .downloads),
              case .downloadsMetadataOnly? = CLI.destination(bytes([export]), downloads: .downloadsMetadataOnly),
              case .unknown? = CLI.destination(bytes([export]), downloads: .unknown),
              case .directory(let path)? = CLI.destination(bytes([export, output, "/目录/a b"]), downloads: .unknown)
        else { fatalError("destination") }
        precondition(path == "/目录/a b")
    }

    final class Fixture: @unchecked Sendable {
        let home: String
        var root: String { home + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        var downloads: String { home + "/Downloads" }
        var explicit: String { home + "/目录 'a b' $x" }
        var segment: String { root + "/guard/segment-0.jsonl" }

        init(createTree: Bool = true) {
            var name = Array("/private/tmp/cli40-root.XXXXXX".utf8CString)
            // Consume the returned pointer while its backing buffer is borrowed.
            home = name.withUnsafeMutableBufferPointer { buffer in
                guard let created = mkdtemp(buffer.baseAddress!) else { fatalError("temporary root") }
                let path = String(cString: created)
                let prefix = "/private/tmp/cli40-root."
                precondition(path.hasPrefix(prefix) && path.utf8.count == prefix.utf8.count + 6 &&
                             !path.dropFirst(prefix.count).contains("/"))
                return path
            }
            guard createTree else { return }
            for dir in [home + "/Library", home + "/Library/Application Support",
                        home + "/Library/Application Support/ClaudeGuard", root, downloads, explicit]
                + D.Source.allCases.map({ root + "/" + $0.rawValue }) {
                precondition(mkdir(dir, 0o700) == 0)
            }
        }
        deinit { try! FileManager.default.removeItem(atPath: home) }

        func store(closed: Bool, number: UInt64 = 1) {
            let header = D.Header(src: .guard, segment: number, run: 3, firstSeq: 1)
            let first = D.Event(os: "15.1.0", arch: .arm64, src: .guard, client: .gui, segment: number,
                                run: 3, op: 1, seq: 1, utc: "2026-12-18T08:30:15.000Z", monoMs: 0,
                                kind: .runOpen, phase: .begin, result: .ok)
            var end = first
            end.kind = .runEnd
            end.phase = .result
            end.seq = 2
            end.helperUse = .unused
            end.coreUse = .unused
            let data = header.encoded()! + first.encoded()! + (closed ? end.encoded()! : Data())
            let fd = Darwin.open(segment, O_CREAT | O_WRONLY | O_TRUNC, 0o600)
            precondition(fd >= 0)
            data.withUnsafeBytes { precondition(write(fd, $0.baseAddress, $0.count) == $0.count) }
            close(fd)
        }

        func execute(_ args: [String], downloads choice: P.Destination = .downloads,
                     hook: @escaping @Sendable (P.Point) throws -> Void = { _ in }) -> CLI.Output {
            let replies = Replies()
            let publisher = P(testHome: home, clock: { 0 }, hook: hook)
            var requests = 0
            CLI.start(bytes(args), downloads: choice, context: { context }, now: { 0 },
                      publish: { destination, metadata, recorder, budget, done in
                requests += 1
                guard case .exportOnly = recorder else { fatalError("not pure export") }
                precondition(metadata.generatedUTC == context.generatedUTC)
                publisher.publish(to: destination, context: metadata, recorder: recorder, budget: budget, completion: done)
            }, watchdog: { _ in }, finish: { replies.receive($0) })
            precondition(requests == 1)
            return replies.only()
        }
    }

    static func publishing() {
        let fresh = Fixture(createTree: false)
        let absent = fresh.execute([export], downloads: .noSilentBasis)
        precondition(absent.code == 1 && absent.stdout.isEmpty && absent.stderr == CLI.Output(error: .empty).stderr)
        precondition((try? FileManager.default.contentsOfDirectory(atPath: fresh.home)) == [])
        precondition(symlink("absent", fresh.home + "/Library") == 0)
        let unsafe = fresh.execute([export], downloads: .noSilentBasis)
        precondition(unsafe.code == 1 && unsafe.stdout.isEmpty && unsafe.stderr == CLI.Output(error: .unsafe).stderr)

        let fixture = Fixture()
        let empty = fixture.execute([export])
        precondition(empty.code == 1 && empty.stdout.isEmpty && message(empty).contains("暂无可导出的运行记录"))
        precondition(!FileManager.default.fileExists(atPath: fixture.segment))
        fixture.store(closed: false)
        let file = "/ClaudeGuard-Diagnostics-20261218T083016Z-build40.txt"
        let partial = fixture.execute([export])
        precondition(partial.code == 2 && partial.stdout == Data((fixture.downloads + file + "\n").utf8))
        precondition(message(partial).contains("仍可将此文件发给支持人员排查。"))
        let report = try! String(contentsOfFile: fixture.downloads + file, encoding: .utf8)
        precondition(report.contains("tail={") && report.contains("\"segment\":1,") && !report.contains(fixture.home))
        fixture.store(closed: true)
        let explicit = fixture.execute([export, output, fixture.explicit], downloads: .unknown)
        precondition(explicit.code == 0 && explicit.stdout == Data((fixture.explicit + file + "\n").utf8))
        precondition(message(explicit).contains("后台组件版本未涉及") && !message(explicit).contains(fixture.home))
        let missing = fixture.execute([export, output, fixture.home + "/missing"])
        precondition(missing.code == 1 && missing.stdout.isEmpty && message(missing).contains("无法写入目标文件夹"))
        let unavailable = fixture.execute([export], downloads: .unknown)
        precondition(unavailable.code == 1 && unavailable.stdout.isEmpty)
        let fallback = fixture.execute([export], downloads: .downloadsMetadataOnly)
        precondition(fallback.code == 0 && fallback.stdout == Data((fixture.root + "/Exports" + file + "\n").utf8))
        precondition(message(fallback).contains("本次已保存到应用导出文件夹。"))
        for closed in [false, true] {
            fixture.store(closed: closed)
            let direct = fixture.execute([export], downloads: .noSilentBasis)
            precondition(direct.code == (closed ? 0 : 2))
            let location = String(decoding: direct.stdout, as: UTF8.self)
            precondition(location.hasPrefix(fixture.root + "/Exports/") && location.hasSuffix(".txt\n"))
            precondition(message(direct).hasPrefix("诊断日志已导出\n本次已保存到应用导出文件夹。\n"))
            let explicitPrivate = fixture.execute([export, output, fixture.root + "/Exports"], downloads: .noSilentBasis)
            precondition(explicitPrivate.code == direct.code && !message(explicitPrivate).contains("应用导出文件夹"))
            for suffix in ["", "/ExportLease", "/Exports/sub", "/guard", "/helper", "/mihomo"] {
                let denied = fixture.execute([export, output, fixture.root + suffix], downloads: .noSilentBasis)
                precondition(denied.code == 1 && denied.stdout.isEmpty && !message(denied).contains("应用导出文件夹"))
            }
        }
        fixture.store(closed: true, number: 5)
        precondition(fixture.execute([export]).code == 2)
        let uncertain = fixture.execute([export]) { if $0 == .renamed { throw P.Failure.validation } }
        precondition(uncertain.code == 1 && uncertain.stdout.isEmpty)
        precondition(message(uncertain) == "未能确认导出结果，请检查目标文件夹\n")
        precondition((try! FileManager.default.contentsOfDirectory(atPath: fixture.downloads)).count == 3)
    }

    static func failures() {
        for failure in [P.Failure.empty, .busy, .readTimeout, .deadline, .unavailable, .unsafe, .unwritable,
                        .full, .pending, .exhausted, .validation, .uncertain, .cleanup] {
            let answer = CLI.Output(error: failure)
            precondition(answer.code == 1 && answer.stdout.isEmpty && message(answer).hasSuffix("\n"))
            precondition(!message(answer).contains("/") && !message(answer).contains("http"))
        }
        let replies = Replies()
        let clock = Clock()
        CLI.start(bytes([export]), downloads: .downloads, context: { context }, now: { clock.get() },
                  publish: { _, _, _, _, _ in }, watchdog: { expire in
            clock.set(10_000_000_000)
            expire()
            expire()
        }, finish: { replies.receive($0) })
        precondition(message(replies.only()) == "未能确认导出结果，请检查目标文件夹\n")
    }

    final class Clock: @unchecked Sendable {
        private let lock = NSLock()
        private var time: UInt64 = 0
        func set(_ value: UInt64) { lock.lock(); time = value; lock.unlock() }
        func get() -> UInt64 { lock.lock(); defer { lock.unlock() }; return time }
    }

    final class Alarms: @unchecked Sendable {
        private let ready = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var wake: (@Sendable () -> Void)?
        func arm(_ callback: @escaping @Sendable () -> Void) {
            lock.lock()
            precondition(wake == nil)
            wake = callback
            lock.unlock()
            ready.signal()
        }
        func take() -> @Sendable () -> Void {
            precondition(ready.wait(timeout: .now() + 3) == .success)
            lock.lock()
            defer { lock.unlock() }
            let value = wake!
            wake = nil
            return value
        }
    }

    static func earlyWakes(_ verified: P.Result) {
        for ms: UInt64 in [9999, 10000, 10001] {
            let clock = Clock(), replies = Replies(), alarms = Alarms()
            clock.set(73)
            var late: (@Sendable (P.Result) -> Void)?
            CLI.start(bytes([export]), downloads: .downloads, context: { context }, now: { clock.get() },
                      publish: { _, _, _, _, done in late = done },
                      watchdog: { alarms.arm($0) }, finish: { replies.receive($0) })
            var wake = alarms.take()
            for early: UInt64 in [1, 3000, 9998] {
                clock.set(73 + early * 1_000_000)
                wake()
                let next = alarms.take()
                wake() // stale replay cannot consume the next arm
                wake = next
            }
            clock.set(73 + ms * 1_000_000)
            if ms == 9999 { late?(verified) }
            wake()
            late?(verified)
            let answer = replies.only()
            precondition(answer.code == (ms == 9999 ? 0 : 1))
            precondition(answer.stdout == (ms == 9999 ? verified.stdout : Data()))
        }
    }

    static func timing() {
        for ms: UInt64 in [1999, 2000, 2001, 9999, 10000, 10001] {
            let f = Fixture()
            f.store(closed: true)
            let clock = Clock()
            clock.set(42)
            let replies = Replies()
            var submitted = false
            CLI.start(bytes([export]), downloads: .noSilentBasis, context: {
                clock.set(42 + ms * 1_000_000)
                return context
            }, now: { clock.get() }, publish: { target, ctx, recorder, budget, done in
                submitted = true
                precondition(budget.elapsed == ms * 1_000_000)
                let p = P(testHome: f.home, clock: { 0 })
                p.publish(to: target, context: ctx, recorder: recorder, budget: budget, completion: done)
            }, watchdog: { _ in }, finish: { replies.receive($0) })
            let reply = replies.only()
            precondition(submitted == (ms < 2000))
            precondition(reply.code == (ms < 2000 ? 0 : 1) && reply.stdout.isEmpty == (ms >= 2000))
            if ms >= 2000 { precondition(!FileManager.default.fileExists(atPath: f.root + "/Exports")) }
        }
        let fixture = Fixture()
        fixture.store(closed: true)
        // Obtain a real verified receipt without executing the CLI entry point.
        let publisher = P(testHome: fixture.home, clock: { 0 })
        let done = DispatchSemaphore(value: 0)
        publisher.publish(to: .downloads, context: context, recorder: .exportOnly) { verified in
            precondition(verified.status == .complete)
            earlyWakes(verified)
            let deadline: UInt64 = 10_000_000_000
            for elapsed in [2_000_000_000, deadline - 1, deadline, deadline + 1] {
                let clock = Clock()
                let replies = Replies()
                CLI.start(bytes([export]), downloads: .downloads, context: { context }, now: { clock.get() },
                          publish: { _, _, _, _, callback in
                    clock.set(elapsed)
                    callback(verified)
                    callback(verified)
                }, watchdog: { _ in }, finish: { replies.receive($0) })
                let output = replies.only()
                if elapsed < deadline {
                    precondition(output.stdout == verified.stdout && output.code == 0)
                } else {
                    precondition(output.stdout.isEmpty && output.code == 1)
                    precondition(message(output) == "未能确认导出结果，请检查目标文件夹\n")
                }
            }

            let race = Replies()
            let clock = Clock()
            let alarms = Alarms()
            CLI.start(bytes([export]), downloads: .noSilentBasis, context: { context }, now: { clock.get() },
                      publish: { _, _, _, _, callback in
                clock.set(10_000_000_000)
                let expire = alarms.take()
                DispatchQueue.concurrentPerform(iterations: 16) { i in
                    if i.isMultiple(of: 2) { expire() } else { callback(verified) }
                }
            }, watchdog: { alarms.arm($0) }, finish: { race.receive($0) })
            let expired = race.only()
            precondition(expired.code == 1 && expired.stdout.isEmpty)
            let replies = Replies()
            var late: (@Sendable (P.Result) -> Void)?
            let lateClock = Clock()
            CLI.start(bytes([export]), downloads: .downloads, context: { context }, now: { lateClock.get() },
                      publish: { _, _, _, _, callback in late = callback },
                      watchdog: { expire in lateClock.set(deadline); expire() }, finish: { replies.receive($0) })
            late?(verified)
            let result = replies.only()
            precondition(result.code == 1 && result.stdout.isEmpty)
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 4) == .success)
    }

    static func main() {
        arguments()
        publishing()
        failures()
        timing()
        print("Diagnostics40CLIUT passed")
    }
}
