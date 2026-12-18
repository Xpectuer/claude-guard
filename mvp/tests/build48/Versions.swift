import Foundation

enum Versions {
    typealias D = Diagnostics40

    static func check(_ rows: [D.Event]) throws {
        let build = Int(CommandLine.arguments[2])!
        let directory = URL(fileURLWithPath: CommandLine.arguments[3])
        precondition(D.Release.current?.build == build && rows.allSatisfy { $0.build == build })
        precondition(rows.contains { $0.request46 != nil } && rows.contains { $0.evidence44 != nil })
        for (index, row) in rows.enumerated() {
            let file = directory.appendingPathComponent("row-\(index)")
            let bytes = row.encoded()!
            let json = String(decoding: bytes, as: UTF8.self)
            func relabel(_ version: Int) -> Data {
                Data(json.replacingOccurrences(of: "\"build\":\(build),", with: "\"build\":\(version),").utf8)
            }
            if build == 46 {
                let newer = try Data(contentsOf: file)
                precondition(newer == relabel(48) && D.Event.decode(newer) == nil)
                continue
            }
            try bytes.write(to: file)
            for version in [41, 42, 47, 49, 1000] {
                var bad = row
                bad.build = version
                precondition(bad.encoded() == nil && D.Event.decode(relabel(version)) == nil)
            }
            let historical = relabel(46)
            precondition(D.Event.decode(historical)?.encoded() == historical)
        }
        guard build == 48 else {
            print("Baseline 46 verified wire parity and rejected 48 rows")
            return
        }
        let old = rows.map { row -> D.Event in
            var copy = row
            copy.build = 46
            return D.Event.decode(copy.encoded()!)!
        }
        StopUT.order(old)
        let report = StopUT.output(old)
        precondition(report.contains("\nbuild=48\n") && report.contains("\"build\":46"))
        precondition(report.contains("incident.call46=monitor@7/1->cancelled@8"))
        for (primary, foreign) in [(rows, old), (old, rows)] {
            for i in primary.indices where primary[i].op == 2 {
                var mixed = primary
                mixed[i] = foreign[i]
                let proof = D.Evidence(events: mixed)
                let key = D.Evidence.Action(mixed[i])
                precondition(proof.gaps.contains(.invalid) && proof.excluded46.contains(key))
                precondition(proof.stops46[key] != "paired")
                let output = StopUT.output(mixed)
                precondition(!output.contains("incident.call46=") && !output.contains("stop46.1.2="))
                precondition(output.contains("latestStop.call46=manual@"))
            }
        }
        print("48 historical replay, unsupported builds and mixed 46/48 operations passed")
    }
}
