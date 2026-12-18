#if !MENU036_TEST || !DIAGNOSTICS40_PUBLISHER_UT || !DIAGNOSTICS40_RECORDER_TEST
#error("Only build with isolated recorder, publisher and model fixtures")
#endif
import Foundation
import Darwin

// GUI model test builds omit the CLI-only default. Any actual lookup must fail.
extension Env { static var defaultTeamKey: URL { fatalError("unexpected key lookup") } }

@main
@MainActor
enum Diagnostics40ReviewUT {
    typealias D = Diagnostics40
    typealias R = Diagnostics40Recorder
    typealias P = Diagnostics40Publisher
    static let utc = "2026-12-18T08:30:15.000Z"

    final class Reply: @unchecked Sendable {
        let signal = DispatchSemaphore(value: 0)
        var result: P.Result?
        func receive(_ value: P.Result) { result = value; signal.signal() }
    }

    final class Cold {
        let home: String
        let gate = DispatchSemaphore(value: 0)
        let r: R
        var root: String { home + "/Library/Application Support/ClaudeGuard/Diagnostics40" }

        init(_ client: D.Client) {
            var template = Array("/private/tmp/review40.XXXXXX".utf8CString)
            // Consume the returned pointer while its backing buffer is borrowed.
            home = template.withUnsafeMutableBufferPointer { buffer in
                guard let created = mkdtemp(buffer.baseAddress!) else { fatalError("temporary root") }
                let path = String(cString: created)
                let prefix = "/private/tmp/review40."
                precondition(path.hasPrefix(prefix) && path.utf8.count == prefix.utf8.count + 6 &&
                             !path.dropFirst(prefix.count).contains("/"))
                return path
            }
            let clock = R.Clock(nanoseconds: { 0 }, utc: { "2026-12-18T08:30:15.000Z" })
            r = R.fixture(.init(client: client, os: "15.1.0", arch: .arm64, clock: clock),
                          home: home, beforeOpen: { [gate] in gate.wait() })
        }

        func release() {
            precondition(!FileManager.default.fileExists(atPath: root))
            precondition(r.reading(snapshotRun: 1, maxSeq: 4).watermark == nil)
            gate.signal()
            r.tick()
        }

        func events() -> [D.Event] {
            let segments = D.Source.allCases.compactMap { src -> D.Segment? in
                let path = root + "/" + src.rawValue + "/segment-0.jsonl"
                guard let bytes = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return nil }
                return .init(source: src, slot: 0, bytes: bytes)
            }
            return D.Snapshot(segments).events.sorted { $0.seq < $1.seq }
        }

        func export(_ input: P.Recorder, _ expected: D.Status) -> String {
            let p = P(testHome: home, clock: { 0 })
            let reply = Reply()
            let ctx = D.Context(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)
            p.publish(to: .noSilentBasis, context: ctx, recorder: input) { reply.receive($0) }
            precondition(reply.signal.wait(timeout: .now() + 10) == .success)
            let result = reply.result!
            precondition(result.status == expected && result.receipt!.path.hasPrefix(root + "/Exports/"))
            return try! String(contentsOfFile: result.receipt!.path, encoding: .utf8)
        }
    }

    static func quickCheck() async {
        let f = Cold(.gui)
        let model = AppModel(simulatedKeyPath: "", recorder: f.r)
        model.phase = .idle
        await model.quickCheck()
        precondition(model.quickCheckResult == "自检失败：团队密钥不可用")
        f.release()
        let rows = f.events()
        precondition(rows.map(\.seq) == [1,2,3,4] && rows.map(\.op) == [1,2,2,2])
        precondition(rows.map(\.kind) == [.runOpen,.attempt,.preflight,.attempt])
        precondition(rows.map(\.phase) == [.begin,.begin,.decision,.result])
        precondition(rows[2].reason == .preflight && rows[3].result == .fail)
        precondition(rows[3].helperUse == .unused && rows[3].coreUse == .unused)
        let proof = f.r.reading(snapshotRun: rows.last!.run, maxSeq: rows.last!.seq)
        precondition(proof.gaps.isEmpty && proof.watermark?.run == 1 && proof.watermark?.allocatedSeq == 4)
        let txt = f.export(.live(f.r), .complete)
        precondition(txt.contains("cause=preflight\n") && txt.contains("gaps=none\n"))
        print("quickCheck live run=1 allocatedSeq=4 gaps=[] code=0")
        for row in rows { print(String(decoding: row.encoded()!, as: UTF8.self), terminator: "") }
        print(txt)
        _ = f.export(.exportOnly, .partial)
        f.r.requestExit()
        _ = f.export(.live(f.r), .partial)
        precondition(f.events().count == 4)
        print("same snapshot without watermark=2 exit requested without tail=2")
    }

    static func gates() async {
        enum Rejected: Error { case runtime }
        for cmd in ["start", "stop"] {
            for failure in 0...5 {
                let f = Cold(.cli)
                var visits = [Int]()
                func check(_ index: Int) -> Bool {
                    precondition(Diagnostics40Trace.current?.action.op == 2)
                    visits.append(index)
                    return failure != index
                }
                let child: Task<Void, Never>? = AgentCLI.withCommand(f.r) {
                    let error = AgentCLI.rejection(uid: { check(0) }, console: { check(1) },
                        helper: { check(2) }, runtime: { if !check(3) { throw Rejected.runtime } },
                        lock: { check(4) })
                    if failure < 5 {
                        precondition(error == [AgentCLI.auth, AgentCLI.auth, AgentCLI.auth,
                                                "无法创建运行目录", "正在执行其他操作"][failure])
                        return nil
                    }
                    precondition(error == nil)
                    return Task {
                        let trace = Diagnostics40Trace.current!
                        let call = trace.dispatch(cmd == "start" ? .start : .stop)!
                        trace.returned(call, status: 0)
                        trace.finish(.ok)
                    }
                }
                await child?.value
                precondition(visits == Array(0...min(4, failure)))
                f.r.requestExit()
                f.release()
                let rows = f.events()
                precondition(rows.first?.kind == .runOpen && rows.last?.kind == .runEnd)
                let body = Array(rows.dropFirst().dropLast())
                precondition(body.allSatisfy { $0.op == 2 && $0.client == .cli })
                if failure < 5 {
                    precondition(body.map(\.kind) == [.attempt,.preflight,.attempt])
                    precondition(body.map(\.phase) == [.begin,.decision,.result])
                    precondition(body[2].result == .fail && body[2].helperUse == .unused && body[2].coreUse == .unused)
                } else {
                    precondition(body[2].src == .helper && body[2].helperVersion == nil)
                    precondition(body.last?.helperUse == .used && body.last?.coreUse == .unknown)
                }
                _ = f.export(.exportOnly, .partial)
            }
        }
    }

    static func watch() async {
        let f = Cold(.cli)
        var traces = [Diagnostics40Trace]()
        for failure in 0...3 {
            let child = AgentCLI.watchRound(f.r, running: {
                let trace = Diagnostics40Trace.current!
                traces.append(trace)
                trace.core(trace.dispatch(.coreState), seen: failure != 0)
                return failure != 0
            }, tunMatches: {
                Diagnostics40Trace.current!.tun(failure != 1)
                return failure != 1
            }, ipv6: {
                Diagnostics40Trace.current!.route(failure != 2, target: 1, status: 0)
                return failure != 2
            }) { healthy in
                precondition(healthy == (failure == 3))
                return Task {
                    let trace = Diagnostics40Trace.current!
                    precondition(trace.action.op == UInt64(2 + failure))
                    if !healthy {
                        trace.decision(.watch, .monitorUnconfirmed)
                        trace.returned(trace.dispatch(.stop), status: 0)
                    }
                    trace.finish(healthy ? .ok : .fail)
                }
            }
            await child.value
        }
        f.release()
        let rows = f.events()
        for (index, trace) in traces.enumerated() {
            let body = rows.filter { $0.op == trace.action.op }
            precondition(body.filter { $0.kind == .coreState }.count == 2)
            precondition(body.contains { $0.kind == .tun } == (index >= 1))
            precondition(body.contains { $0.kind == .route } == (index >= 2))
            precondition(body.filter { $0.kind == .stop }.count == (index == 3 ? 0 : 2))
            precondition(body.last?.coreUse == .used && body.last?.helperUse == (index == 3 ? .unknown : .used))
            precondition(body.filter { $0.phase == .decision }.allSatisfy { $0.reason == .monitorUnconfirmed })
        }
        let next = Diagnostics40Trace(f.r)!
        await Task.detached { [old = traces[0]] in old.tun(true) }.value
        next.finish(.ok)
        f.r.tick()
        precondition(!f.events().contains { $0.op == next.action.op && $0.kind == .tun })
        _ = f.export(.live(f.r), .partial)
    }

    static func main() async {
        await watch()
        await quickCheck()
        await gates()
        let f = Cold(.gui)
        let trace = Diagnostics40Trace(f.r)!
        let call = trace.dispatch(.coreState)!
        f.release()
        await Task.detached { trace.core(call, seen: true); trace.finish(.ok) }.value
        f.r.tick()
        let rows = f.events()
        precondition(rows.map(\.seq) == [1,2,3,4,5] && rows.dropFirst().allSatisfy { $0.op == 2 })
        precondition(rows[3].src == .mihomo && rows[4].coreUse == .used && rows[4].helperUse == .unknown)
        _ = f.export(.live(f.r), .partial)
        print("Diagnostics40ReviewUT passed")
    }
}
