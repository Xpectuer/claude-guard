import Foundation

@main enum Versions {
    typealias D = Diagnostics40
    static let file = URL(fileURLWithPath: "synthetic.rows")

    static func main() throws {
        let build = Int(CommandLine.arguments[1])!
        #if OLD_READER
        let rows = try Data(contentsOf: file).split(separator: 10)
        precondition(rows.count == 9)
        for line in rows {
            let bytes = Data(line) + Data([10])
            precondition(D.Event.decode(bytes) == nil)
            // Positive control for each actual reader, including ordinary 47 stop records.
            let historical = relabel(bytes, build)
            if build >= 46 || (!String(decoding: line, as: UTF8.self).contains("evidence44") && !String(decoding: line, as: UTF8.self).contains("request46")) {
                precondition(D.Event.decode(historical)?.encoded() == historical)
            }
        }
        print("reader", build, "rejected 50")
        #else
        if build == 49 {
            precondition(D.Release.current == nil)
            print("50 rejected embedded 49")
            return
        }
        precondition(build == 50 && D.Release.current?.build == build)
        try matrix()
        projection()
        coverage()
        print("50 version matrix, projection and coverage passed")
        #endif
    }

    static func relabel(_ data: Data, _ build: Int) -> Data {
        Data(String(decoding: data, as: UTF8.self).replacingOccurrences(
            of: #""build":50,"#, with: "\"build\":\(build),").utf8)
    }

    #if !OLD_READER
    static let stamp = "2026-12-18T12:00:00.000Z"
    static func event(_ seq: UInt64, _ kind: D.Kind, _ phase: D.Phase = .result) -> D.Event {
        D.Event(os: "15.1.0", arch: .arm64, src: kind == .stop ? .helper : .guard, client: .gui,
                segment: 1, run: 1, op: kind == .runOpen || kind == .runEnd ? 1 : 2, seq: seq,
                utc: stamp, monoMs: seq, kind: kind, phase: phase, result: .ok)
    }

    static func trace() -> [D.Event] {
        var rows = [event(1,.runOpen,.begin), event(2,.attempt,.begin), event(3,.watch,.decision),
                    event(4,.evidence44), event(5,.stop,.begin), event(6,.stop),
                    event(7,.evidence44), event(8,.attempt), event(9,.runEnd)]
        rows[2].reason = .monitorUnconfirmed
        rows[2].result = .fail
        rows[3].evidence44 = .stopMonitor
        rows[6].evidence44 = .stopOK
        for i in 3...6 { rows[i].generation = 1 }
        for i in 4...5 {
            rows[i].request46 = 5
            rows[i].site46 = .monitor
            rows[i].process46 = .unknown
            rows[i].interface46 = .unknown
        }
        rows[5].code = 0
        rows[5].helperVersion = "1.2.3"
        rows[5].returned46 = .success
        for i in 7...8 { rows[i].helperUse = .used; rows[i].coreUse = .unused }
        return rows
    }

    static func report(_ rows: [D.Event], _ gaps: Set<D.Gap> = [], _ mark: D.Watermark? = nil) -> String {
        let evidence = D.Evidence(events: rows, gaps: gaps, watermark: mark)
        let bytes = D.Report(evidence, context: .init(generatedUTC: stamp, os: "15.1.0", arch: .arm64))!.bytes
        precondition(bytes.count <= 524288)
        return String(decoding: bytes, as: UTF8.self)
    }

    static func matrix() throws {
        let rows = trace()
        precondition(rows.allSatisfy { $0.build == 50 && $0.app == "0.3.6" })
        try rows.reduce(Data()) { $0 + $1.encoded()! }.write(to: file)
        for row in rows {
            for version in [0,39,40,41,42,43,44,45,46,47,48,49,50,51,999] {
                let bytes = relabel(row.encoded()!, version)
                let ok = [40,43,44,45,46,47,48,49,50].contains(version) &&
                    (row.evidence44 == nil || version >= 44) && (row.request46 == nil || version >= 46)
                precondition((D.Event.decode(bytes)?.encoded() == bytes) == ok)
                let text = String(decoding: bytes, as: UTF8.self)
                for key in ["probe47", "boundary47", "notice47", "build", "raw"] {
                    let bad = text.replacingOccurrences(of: "{", with: "{\"\(key)\":\"SENSITIVE\",")
                    precondition(D.Event.decode(Data(bad.utf8)) == nil)
                }
                precondition(D.Event.decode(Data(text.replacingOccurrences(of: "0.3.6", with: "0.3.7").utf8)) == nil)
            }
        }
        for version in [40,43,44,45] {
            var old = event(3,.stop,.begin)
            old.build = version
            precondition(D.Event.decode(old.encoded()!)?.build == version)
            old.build = 47
            precondition(old.encoded() == nil)
        }
    }

    static func projection() {
        for version in [46,47,48,49,50] {
            let rows = trace().map { D.Event.decode(relabel($0.encoded()!, version))! }
            let good = report(rows)
            precondition(good.contains("\nbuild=50\n"))
            precondition(good.contains("incident.call46=monitor@5/1->success@6"))
            precondition(good.contains("helperVersion=1.2.3") && good.contains("\"build\":\(version),"))
            func reject(_ bad: [D.Event], _ gaps: Set<D.Gap> = []) {
                let text = report(bad, gaps)
                for forbidden in ["incident=", "latestStop=", ".call46=", "=paired\n", "helperVersion=1.2.3"] {
                    precondition(!text.contains(forbidden), forbidden)
                }
            }
            for i in rows.indices {
                var bad = rows
                bad[i].build = version == 50 ? 49 : 50
                reject(bad)
            }
            for n in 0...10 {
                var bad = rows
                switch n {
                case 0: bad.swapAt(4,5)
                case 1: bad[1].client = .cli
                case 2: bad[5].request46 = 3
                case 3: bad[5].generation = 2
                case 4: for i in 3...6 { bad[i].generation = 0 }
                case 5: bad.remove(at: 2)
                case 6: bad[5].monoMs = 0
                case 7: bad[5].op = 3
                case 8: bad[5].run = 2
                case 9: bad.append(bad[5])
                default: bad[5].gap = .incomplete
                }
                reject(bad)
            }
            for gap: D.Gap in [.invalid,.incomplete,.dropped,.timeout,.sourceMissing] { reject(rows,[gap]) }
            let partial = Array(rows.prefix(5))
            let ticket = D.Gap.pending(run: 1, op: 2, request: 5, cut: 5)
            precondition(report(partial,[ticket]).contains("noReturnAtCut") == (version == 50))
        }
        // An independent manual cleanup survives damage to the monitor operation.
        var both = Array(trace().dropLast())
        for var row in trace().dropFirst() where row.kind != .watch {
            row.seq = UInt64(both.count + 1)
            row.monoMs = row.seq
            if row.op == 2 { row.op = 3 }
            if row.evidence44 == .stopMonitor { row.evidence44 = .stopManual }
            if row.request46 != nil { row.request46 = 11; row.site46 = .manual }
            both.append(row)
        }
        let retry = "latestStop.call46=manual@11/1->success@12"
        precondition(report(both).contains(retry))
        var crossed = both
        crossed.swapAt(4,5)
        let isolated = report(crossed, [.invalid])
        precondition(!isolated.contains("incident=") && isolated.contains(retry))
        for i in 8...13 {
            var mixed = both
            mixed[i].build = 47
            let text = report(mixed)
            precondition(text.contains("incident.call46=") && !text.contains("latestStop"))
        }
        for version in [44,45] {
            var old = trace().filter { $0.kind != .stop }
            for i in old.indices {
                old[i].build = version
                old[i].seq = UInt64(i+1)
                if old[i].helperUse == .used { old[i].helperUse = .unused }
            }
            precondition(report(old).contains("incident.stop=stopOK"))
            for i in old.indices where old[i].generation != nil { old[i].generation = 0 }
            precondition(!report(old).contains("incident="))
        }
    }

    static func coverage() {
        var local = [event(1,.runOpen,.begin),event(2,.attempt,.begin),event(3,.attempt),event(4,.runEnd)]
        for i in 2...3 { local[i].helperUse = .unused; local[i].coreUse = .unused }
        let note = "coverageNote=本次记录不完整，无法判断是否发生故障"
        let mark = D.Watermark(run: 1, allocatedSeq: 3)
        func incomplete(_ text: String) {
            precondition(text.contains(note) && text.contains("status=partial") && !text.contains("cause=noIncident"))
        }
        for version in [40,43,44,45,46,47,48,49,50] {
            let old = local.map { D.Event.decode(relabel($0.encoded()!,version))! }
            incomplete(report(old))
            let live = Array(old.prefix(3))
            if version != 50 { incomplete(report(live, [], mark)) }
            precondition(report(old).contains("\"build\":\(version),"))
        }
        local.removeLast()
        let good = report(local, [], mark)
        precondition(good.contains("status=complete") && good.contains("cause=noIncident"))
        incomplete(report(local, [.incomplete], mark))
        incomplete(report(Array(local.dropFirst()), [], mark))
        incomplete(report(local, [], .init(run: 2, allocatedSeq: 3)))
        incomplete(report([local[0]]))
        local[2].result = .fail
        var failure = event(3,.config,.decision)
        failure.result = .fail
        failure.reason = .config
        local[2].seq = 4
        local.insert(failure, at: 2)
        precondition(report(local, [.invalid]).contains("cause=config"))
        let first = report(local, [], .init(run: 1, allocatedSeq: 4))
        precondition(first.contains("cause=config") && first.contains("build=50"))
        var next = event(1,.runOpen,.begin)
        next.run = 2
        let restarted = report(local + [next])
        incomplete(restarted)
        precondition(restarted.contains("cause=config") && restarted.contains("\"run\":2"))
    }
    #endif
}
