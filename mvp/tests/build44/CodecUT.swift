#if !DIAGNOSTICS44_CODEC_TEST || !DIAGNOSTICS40_RECORDER_TEST
#error("Use CodecUT.sh with an isolated home and embedded plist")
#endif
import Foundation

@main
enum CodecUT {
    typealias D = Diagnostics40
    typealias R = Diagnostics40Recorder
    static let stamp = "2026-12-18T00:00:00.000Z"
    static let context = D.Context(generatedUTC: stamp, os: "15.1.0", arch: .arm64)

    static func report(_ evidence: D.Evidence) -> String {
        let report = D.Report(evidence, context: context)!
        precondition(report.bytes.count <= 524288)
        return String(decoding: report.bytes, as: UTF8.self)
    }

    static func segment(_ rows: [D.Event], suffix: Data = Data()) -> D.Segment {
        let first = rows[0]
        let header = D.Header(src: .guard, segment: first.segment, run: first.run, firstSeq: first.seq)
        var bytes = header.encoded()!
        for row in rows { bytes += row.encoded()! }
        return .init(source: .guard, slot: header.slot!, bytes: bytes + suffix)
    }

    static func replay(_ home: String) throws -> [D.Event] {
        let recorder = R.fixture(.init(client: .gui, os: context.os, arch: context.arch,
                                       clock: .init(nanoseconds: { 100 }, utc: { stamp })), home: home)
        let first = recorder.begin()!
        recorder.observe44(first, .tunNoAddress, generation: 7)
        recorder.observe44(first, .coreMatch, generation: 7)
        recorder.observe(first, .init(kind: .watch, phase: .decision, result: .fail, reason: .monitorUnconfirmed))
        for item: D.Evidence44 in [.stopMonitor, .authCancelled, .stopFailed, .pendingDNS, .pendingRoutes] {
            recorder.observe44(first, item, generation: 7)
        }
        recorder.finish(first, result: .fail, coverage: .allBranchesObserved)
        let second = recorder.begin()!
        for item: D.Evidence44 in [.stopManual, .stopOK, .noResidual] {
            recorder.observe44(second, item, generation: 0)
        }
        recorder.finish(second, result: .ok, coverage: .allBranchesObserved)
        recorder.tick()
        let path = home + "/Library/Application Support/ClaudeGuard/Diagnostics40/guard/segment-0.jsonl"
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let snap = D.Snapshot([.init(source: .guard, slot: 0, bytes: data)])
        let rows = snap.events
        precondition(rows.count == 16 && snap.gaps.isEmpty && rows.allSatisfy { $0.build == D.Release.current?.build })
        precondition(D.Evidence(snap).gaps.contains(.incomplete))
        let reading = recorder.reading(snapshotRun: 1, maxSeq: 16)
        let live = D.Evidence(events: rows, watermark: reading.watermark)
        precondition(live.gaps.isEmpty && live.selected?.op == 2)
        let text = report(live)
        for field in ["cause=monitorUnconfirmed", "incident=1/2", "incident.tun=tunNoAddress@3/7",
                      "incident.core=coreMatch@4/7", "incident.request=stopMonitor@6/7",
                      "incident.authorization=authCancelled@7/7", "incident.stop=stopFailed@8/7",
                      "incident.residual=pendingDNS@9/7,pendingRoutes@10/7", "latestStop=1/3",
                      "latestStop.request=stopManual@13/0", "latestStop.stop=stopOK@14/0",
                      "latestStop.residual=noResidual@15/0", "coreExitReason=unknown", "externalSender=unknown"] {
            precondition(text.contains("\n" + field + "\n"), field)
        }
        recorder.observe44(first, .stopOK, generation: 8)
        recorder.tick()
        precondition(recorder.reading(snapshotRun: 1, maxSeq: 16).gaps.contains(.dropped))
        return rows
    }

    static func codec(_ rows: [D.Event]) {
        let sample = String(decoding: rows[2].encoded()!, as: UTF8.self)
        for (key, value) in [("\"build\":\(rows[2].build)", "\"build\":40"), ("\"build\":\(rows[2].build)", "\"build\":43"),
                             ("gui", "cli"), ("guard", "helper"), ("evidence44\"", "watch\""),
                             ("fail", "ok"), ("null", "123"), (",\"generation\":7", ""),
                             ("\"generation\":7", "\"generation\":-1"), ("\"generation\":7", "\"generation\":7.0"),
                             ("\"generation\":7", "\"generation\":7,\"generation\":9"),
                             ("tunNoAddress", "ifconfig utun22 192.0.2.1 /Users/example token=secret PID=4321"),
                             ("{\"v\":1", "{\"v\":1,\"raw\":\"Bearer secret\"")] {
            let bad = Data(sample.replacingOccurrences(of: key, with: value).utf8)
            precondition(D.Event.decode(bad) == nil)
            let snap = D.Snapshot([segment([rows[0]], suffix: bad)])
            let text = report(D.Evidence(snap))
            precondition(snap.gaps.contains(.invalid) && !text.contains("secret") && !text.contains("utun22"))
        }
        for item: D.Evidence44 in [
            .tunExec, .tunParse, .tunMissing, .tunNoAddress, .tunMatch, .tunChanged,
            .coreExec, .coreParse, .coreMissing, .coreMatch, .coreChanged, .coreUnbound,
            .stopMonitor, .stopManual, .stopQuit, .stopOther, .authCancelled, .authDenied,
            .authTimeout, .authUnknown, .stopOK, .stopFailed, .pendingDNS, .pendingRoutes,
            .pendingCore, .pendingTun, .cleanupUnknown, .noResidual
        ] {
            var row = rows[2]
            row.evidence44 = item
            row.result = item.outcome
            precondition(D.Event.decode(row.encoded()!)?.evidence44 == item)
        }
        var ordinary = rows[0]
        ordinary.generation = 7
        precondition(ordinary.encoded() == nil)
        var wide = rows[2]
        wide.generation = .max
        precondition(D.Event.decode(wide.encoded()!)?.generation == .max)
        precondition(D.Snapshot([segment([rows[0]], suffix: rows[1].encoded()!.dropLast())]).gaps.contains(.incomplete))
        var segments = [D.Segment]()
        for (offset, build) in [40, 43, 44].enumerated() {
            var open = rows[0]
            open.build = build
            open.run = UInt64(offset + 1)
            open.segment = open.run
            var close = open
            close.kind = .runEnd
            close.seq = 2
            close.phase = .result
            close.helperUse = .unused
            close.coreUse = .unused
            segments.append(segment([open, close]))
        }
        let mixed = D.Evidence(D.Snapshot(segments))
        precondition(mixed.gaps.isEmpty && mixed.rows.map(\.build) == [40,40,43,43,44,44])
        let text = report(mixed)
        for row in mixed.rows { precondition(text.contains(String(decoding: row.encoded()!, as: UTF8.self))) }
        var conflict = rows
        conflict[2].generation = 10
        let inconsistent = D.Evidence(events: conflict)
        precondition(inconsistent.gaps.contains(.invalid) && inconsistent.cause == "unknown")
        conflict = rows
        conflict[0].build = 43
        precondition(D.Evidence(events: conflict).gaps.contains(.invalid))
    }

    static func limits(_ rows: [D.Event]) {
        var failed = rows
        failed[13].evidence44 = .stopFailed
        failed[13].result = .fail
        failed[14].evidence44 = .cleanupUnknown
        failed[14].result = .unknown
        let text = report(D.Evidence(events: failed))
        precondition(text.contains("cause=monitorUnconfirmed") && text.contains("latestStop.stop=stopFailed"))
        let lost = D.Evidence(events: rows.filter { $0.seq != 5 }, watermark: .init(run: 1, allocatedSeq: 16))
        precondition(lost.gaps.contains(.incomplete) && lost.cause == "unknown")
        var buffer = R.Buffer()
        var overflow = [D.Event]()
        for seq in UInt64(1)...800 {
            var row = rows[2]
            row.seq = seq
            row.run = 2
            row.evidence44 = .pendingCore
            overflow.append(row)
            _ = buffer.push(row)
        }
        precondition(buffer.rows.count == 96 && buffer.rows.first?.seq == 705)
        let evidence = D.Evidence(events: rows + overflow)
        precondition(D.Report(evidence, context: context)!.gaps.contains(.trimmed))
        let clipped = report(evidence)
        precondition(clipped.contains("trimmed") && clipped.contains("cause=monitorUnconfirmed"))
        let keys = clipped.split(separator: "\n").filter { $0.hasPrefix("key=") }
        precondition(keys.count < 800 && keys.reduce(0) { $0 + $1.utf8.count + 1 } <= 294912)
        for row in rows.dropFirst() {
            precondition(clipped.contains("key=" + String(decoding: row.encoded()!, as: UTF8.self)))
        }
    }

    static func main() throws {
        let home = CommandLine.arguments[1]
        precondition(home.hasPrefix("/tmp/672-recorder.") && !home.contains(".."))
        precondition([44,45].contains(D.Release.current!.build))
        let rows = try replay(home)
        codec(rows)
        limits(rows)
        print("CodecUT passed")
    }
}
