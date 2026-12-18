import Foundation

// Compiled against the exact historical reader and current reader separately.
@main
enum Versions {
    typealias D = Diagnostics40
    static func main() throws {
        let root = CommandLine.arguments[1]
        let build = Int(CommandLine.arguments[2])!
        precondition(D.Release.current?.build == build)
        let rows = try CodecUT.replay(root)
        let bytes = URL(fileURLWithPath: CommandLine.arguments[3])
        if build == 44 {
            for item in ["ordinary","evidence"] {
                let data = try Data(contentsOf: bytes.appendingPathComponent(item))
                precondition(D.Event.decode(data) == nil)
            }
            print("44 rejected 45 ordinary and GUI evidence bytes")
            return
        }
        try rows[0].encoded()!.write(to:bytes.appendingPathComponent("ordinary"))
        try rows[2].encoded()!.write(to:bytes.appendingPathComponent("evidence"))
        let old = rows.map { row -> D.Event in
            var copy = row
            copy.build = 44
            return D.Event.decode(copy.encoded()!)!
        }
        let historical = CodecUT.report(D.Evidence(events:old))
        precondition(historical.contains("\nbuild=45\n") && historical.contains("\"build\":44"))
        precondition(historical.contains("incident.authorization=authCancelled@7/7"))
        precondition(historical.contains("latestStop.stop=stopOK@14/0"))
        CodecUT.limits(old)
        for index in [2, 5, 10, 12, 15] {
            var mixed = rows
            mixed[index].build = 44
            let evidence = D.Evidence(events:mixed)
            precondition(evidence.gaps.contains(.invalid))
            let output = CodecUT.report(evidence)
            precondition(!output.contains(index < 11 ? "\nincident=1/2" : "\nlatestStop=1/3"))
        }
        var stale = rows
        stale[13].generation = 9
        let mismatch = D.Evidence(events:stale)
        precondition(mismatch.gaps.contains(.invalid) && !CodecUT.report(mismatch).contains("\nlatestStop=1/3"))
        let newer = rows.map { row -> D.Event in
            var copy = row
            copy.run = 2
            copy.segment = 2
            return copy
        }
        let across = CodecUT.report(D.Evidence(events:old + newer))
        precondition(across.contains("\nincident=2/2") && across.contains("\nlatestStop=2/3"))
        precondition(!across.contains("\nincident=1/2"))
        for version in [40,43,44,45,46] {
            var event = rows[0]
            event.client = .cli
            event.build = version
            precondition((event.encoded() != nil) == (version != 46))
            var bad = rows[2]
            bad.build = version
            bad.client = .cli
            precondition(bad.encoded() == nil)
        }
        let json = String(decoding:rows[2].encoded()!,as:UTF8.self)
        for change in ["","\"build\":46,"] {
            precondition(D.Event.decode(Data(json.replacingOccurrences(of:"\"build\":45,",with:change).utf8)) == nil)
        }
        print("45 read 40/43/44/45, GUI only evidence, mixed builds/generations, cancellation/manual stop, clipping passed")
    }
}
