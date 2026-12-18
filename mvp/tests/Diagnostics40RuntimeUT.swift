#if !DIAGNOSTICS40_RECORDER_TEST
#error("The runtime test requires the isolated storage fixture")
#endif
import Darwin
import Foundation

@main
enum Diagnostics40RuntimeUT {
    typealias D = Diagnostics40
    typealias Trace = Diagnostics40Trace

    static func main() async {
        let utc = Diagnostics40Runtime.utc(Date(timeIntervalSince1970: 0.125))
        precondition(utc == "1970-01-01T00:00:00.125Z")
        var path = Array("/private/tmp/trace40.XXXXXX".utf8CString)
        let home = path.withUnsafeMutableBufferPointer { String(cString: mkdtemp($0.baseAddress!)!) }
        let recorder = Diagnostics40Recorder.fixture(.init(client: .gui, os: "15.1.0", arch: .arm64,
            clock: .init(nanoseconds: { 0 }, utc: { utc })), home: home)
        let local = Trace(recorder)!
        local.decision(.preflight, .preflight)
        local.finish(.fail, coverage: .allBranchesObserved)
        recorder.tick()
        let mark = recorder.reading(snapshotRun: 1, maxSeq: 4)
        precondition(mark.gaps.isEmpty && mark.watermark?.allocatedSeq == 4)
        let a = Trace(recorder)!, b = Trace(recorder)!
        let start = a.dispatch(.start)
        await Trace.$current.withValue(b) {
            let captured = Trace.current
            await Task.detached {
                precondition(Trace.current == nil)
                Trace.$current.withValue(captured) {
                    let core = Trace.current?.dispatch(.coreState)
                    Trace.current?.core(core, seen: false)
                    Trace.current?.tun(false)
                    Trace.current?.route(true, target: 1, status: 0)
                    Trace.current?.route(false, target: 2, status: 1)
                    Trace.current?.decision(.watch, .monitorUnconfirmed)
                }
            }.value
            b.finish(.fail, coverage: .allBranchesObserved)
            a.returned(start, status: 1, cancelled: true)
            a.decision(.attempt, .authorization, cancelled: true)
            a.finish(.cancelled)
        }
        precondition(Trace.current == nil)
        let c = Trace(recorder)!
        let validation = c.dispatch(.validate)
        c.returned(validation, status: -1)
        c.probe(.unavailable)
        c.finish(.unknown)
        recorder.requestExit()
        recorder.tick()
        let parts: [D.Segment] = D.Source.allCases.map { src in
            let file = home + "/Library/Application Support/ClaudeGuard/Diagnostics40/" + src.rawValue + "/segment-0.jsonl"
            return .init(source: src, slot: 0, bytes: try! Data(contentsOf: URL(fileURLWithPath: file)))
        }
        let snap = D.Snapshot(parts)
        precondition(snap.gaps.isEmpty)
        let events = snap.events.sorted { $0.seq < $1.seq }
        precondition(events.map(\.seq) == Array(UInt64(1)...UInt64(events.count)))
        let helper = events.filter { $0.src == .helper }
        precondition(helper.count == 2 && helper.allSatisfy { $0.op == a.action.op && $0.helperVersion == nil })
        precondition(helper.last?.result == .cancelled && helper.last?.code == 1)
        let routes = events.filter { $0.kind == .route }
        precondition(routes.map(\.target) == [1, 2] && routes.last?.route == .nonzero)
        precondition(events.contains { $0.op == b.action.op && $0.coreUse == .used && $0.helperUse == .unused })
        precondition(events.contains { $0.kind == .validate && $0.phase == .result && $0.code == nil && $0.gap == .unknown })
        let evidence = D.Evidence(snap)
        precondition(evidence.cause == "monitorUnconfirmed" && evidence.gaps.contains(.sourceMissing))
        let report = D.Report(evidence, context: .init(generatedUTC: utc, os: "15.1.0", arch: .arm64))!
        precondition(!String(decoding: report.bytes, as: UTF8.self).contains(home))
        print("Diagnostics40RuntimeUT passed")
    }
}
