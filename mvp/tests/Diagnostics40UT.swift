import Foundation

@main
enum Diagnostics40UT {
    typealias D = Diagnostics40
    typealias E = D.Event
    static let header = #"{"v":1,"src":"guard","segment":5,"run":3,"firstSeq":1}"# + "\n"
    static let event = #"{"v":1,"build":40,"app":"0.3.6","os":"15.1.0","helperVersion":null,"arch":"arm64","src":"guard","observer":"caller","client":"gui","segment":5,"run":3,"op":1,"seq":1,"utc":"2026-12-18T08:30:15.000Z","monoMs":0,"elapsedMs":null,"code":null,"kind":"runOpen","phase":"begin","result":"ok","reason":"none","family":null,"target":null,"tun":null,"route":null,"probe":null,"parse":null,"role":null,"gap":"none","count":0,"helperUse":"unknown","coreUse":"unknown"}"# + "\n"
    static let fixture = """
ClaudeGuard Diagnostics 1
status=partial
generatedUTC=2026-12-18T08:30:16.000Z
app=0.3.6
build=43
os=15.1.0
arch=arm64
helperVersion=未知
cause=noIncident
coverageNote=可读取时段内未见断线或失败记录
lastStage=runOpen
range=guard|2026-12-18T08:30:15.000Z|2026-12-18T08:30:15.000Z|3/1|3/1|1|0
range=helper|null|null|null|null|0|null
range=mihomo|null|null|null|null|0|null
rawLinesRead=0
rawLinesSkipped=null
gaps=incomplete
trimmed=0,0,0
tail={"v":1,"build":40,"app":"0.3.6","os":"15.1.0","helperVersion":null,"arch":"arm64","src":"guard","observer":"caller","client":"gui","segment":5,"run":3,"op":1,"seq":1,"utc":"2026-12-18T08:30:15.000Z","monoMs":0,"elapsedMs":null,"code":null,"kind":"runOpen","phase":"begin","result":"ok","reason":"none","family":null,"target":null,"tun":null,"route":null,"probe":null,"parse":null,"role":null,"gap":"none","count":0,"helperUse":"unknown","coreUse":"unknown"}

"""
    static let context = D.Context(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)

    static func row(_ seq: UInt64, _ kind: D.Kind, _ phase: D.Phase = .result,
                    _ op: UInt64 = 1, _ src: D.Source = .guard, _ use: D.Use = .unknown) -> E {
        E(os: "15.1.0", arch: .arm64, src: src, client: .gui, segment: 1, run: 3,
          op: op, seq: seq, utc: "2026-12-18T08:30:15.000Z", monoMs: 0,
          kind: kind, phase: phase, result: .ok, helperUse: use, coreUse: use)
    }

    static let open = row(1, .runOpen, .begin)
    static let end = row(2, .runEnd, .result, 1, .guard, .unused)
    static let begin = row(2, .attempt, .begin, 2)
    static func segment(_ events: [E], suffix: String = "") -> D.Segment {
        let a = events[0]
        let h = D.Header(src: a.src, segment: a.segment, run: a.run, firstSeq: a.seq)
        var data = h.encoded()!
        for e in events { data.append(e.encoded()!) }
        return D.Segment(source: a.src, slot: h.slot!, bytes: data + Data(suffix.utf8))
    }

    static func report(_ events: [E], _ gaps: Set<D.Gap> = [], _ mark: D.Watermark? = nil) -> D.Report? {
        let parts = D.Source.allCases.compactMap { src -> D.Segment? in
            let list = events.filter { $0.src == src }
            return list.isEmpty ? nil : segment(list)
        }
        return D.Report(D.Evidence(D.Snapshot(parts, gaps: gaps, watermark: mark)), context: context)
    }

    static func status(_ report: D.Report?, _ expected: D.Status, line: UInt = #line) {
        precondition(D.Report.status(report, verifiedFile: report?.bytes) == expected, "status at \(line)")
    }

    static func string(_ report: D.Report?) -> String { String(decoding: report!.bytes, as: UTF8.self) }

    static func codec() {
        let data = Data(event.utf8)
        let five = E.decode(data)!
        precondition(five.encoded() == data)
        precondition(D.Header.decode(Data(header.utf8))?.encoded() == Data(header.utf8))
        precondition(D.Report(D.Evidence(events: [five]), context: context)?.bytes == Data(fixture.utf8))
        precondition(report([open])?.bytes == Data(fixture.replacingOccurrences(of: #""build":40"#, with: #""build":43"#)
            .replacingOccurrences(of: #""segment":5"#, with: #""segment":1"#).utf8))
        precondition(report([five])!.gaps.contains(.sourceMissing))
        for (old, replacement) in [
            (#""v":1"#, #""v":1,"v":1"#), (#""v":1"#, #""x":1,"v":1"#),
            (#""v":1"#, #""v":true"#), (#""v":1"#, #""v":1.0"#), (#""v":1"#, #""v":01"#),
            (#""v":1"#, #""v":1e0"#), (#""code":null,"#, ""), ("guard", "Guard"),
            ("guard", #"g\u0075ard"#), ("15.1.0", "015.1.0"), ("15.1.0", "65536.1.0"),
            ("12-18", "02-29"), ("08:30", "25:30"), (#""seq":1"#, #""seq":18446744073709551616"#),
            ("null", "false"), ("null", "256"), ("{", "{ "), ("\n", "\r\n"), ("\n", "")
        ] {
            precondition(E.decode(Data(event.replacingOccurrences(of: old, with: replacement).utf8)) == nil)
        }
        for bad in ["TeamKey", "token=sample", "Cookie: sample", "Authorization: Bearer test",
                    "https://test.invalid/?password=example", "/Users/example", "192.0.2.1",
                    "12345678-1234-1234-1234-123456789abc", #"a\nb"#, "a\nb", "%2F", #"{"nested":1}"#] {
            let invalid = event.replacingOccurrences(of: "15.1.0", with: bad)
            precondition(E.decode(Data(invalid.utf8)) == nil)
            let snapshot = D.Snapshot([segment([open, end], suffix: invalid)])
            let result = D.Report(D.Evidence(snapshot), context: context)
            status(result, .partial)
            precondition(!string(result).contains(bad))
        }
        for bad in ["\u{feff}" + header, header + "\n", header.replacingOccurrences(of: "5", with: "0"),
                    header.replacingOccurrences(of: "1", with: "1.0"), String(repeating: " ", count: 257)] {
            precondition(D.Header.decode(Data(bad.utf8)) == nil)
        }
        var max = row(.max, .route, .result, .max)
        max.run = .max
        max.segment = .max
        max.monoMs = .max
        max.elapsedMs = .max
        max.code = .max
        max.os = "65535.65535.65535"
        max.family = .v6
        max.target = 3
        max.route = .matched
        precondition(E.decode(max.encoded()!)?.seq == .max)
        max.target = 4
        precondition(max.encoded() == nil)
        max.target = nil
        max.os = "secret"
        precondition(max.encoded() == nil)
    }

    static func releases() {
        let info: [String: Any] = ["CFBundleIdentifier": "com.claudeguard.mvp",
                                   "CFBundleExecutable": "ClaudeGuardMVP",
                                   "CFBundleShortVersionString": "0.3.6", "CFBundleVersion": "43"]
        precondition(D.Release(info) == D.Release.current)
        for key in info.keys {
            var absent = info
            absent[key] = nil
            precondition(D.Release(absent) == nil)
            for bad: Any in ["", " ", "0", "-1", "043", "43\n", "1.2.03", "43.0", 43, true, NSNull()] {
                var malformed = info
                malformed[key] = bad
                precondition(D.Release(malformed) == nil)
            }
        }
        for (old, replacement) in [
            (#""v":1"#, #""v":2"#), (#""build":40,"#, ""), (#""app":"0.3.6","#, ""),
            (#""build":40"#, #""build":42"#), (#""build":40"#, #""build":44"#),
            (#""build":40"#, #""build":"43""#), (#""build":40"#, #""build":43.0"#),
            ("0.3.6", "0.3.7"), ("0.3.6", "0.03.6")
        ] {
            let bad = event.replacingOccurrences(of: old, with: replacement)
            precondition(E.decode(Data(bad.utf8)) == nil)
            let snapshot = D.Snapshot([segment([open, end], suffix: bad)])
            let partial = D.Report(D.Evidence(snapshot), context: context)
            status(partial, .partial)
            precondition(partial?.gaps.contains(.invalid) == true && !string(partial).contains(bad))
        }

        var old = [open, end]
        for i in old.indices { old[i].build = 40 }
        var next = [open, end]
        for i in next.indices {
            next[i].run = 4
            next[i].segment = 2
            next[i].client = .cli
        }
        let mixed = D.Report(D.Evidence(D.Snapshot([segment(old), segment(next)])), context: context)
        status(mixed, .complete)
        precondition(string(mixed).contains("\napp=0.3.6\nbuild=43\n"))
        for e in old + next { precondition(mixed!.bytes.range(of: e.encoded()!) != nil) }
        precondition(report([old[0], end])?.gaps.contains(.invalid) == true)

        let watch = row(3, .watch, .result, 2)
        let done = row(4, .attempt, .result, 2, .guard, .unused)
        let monitor = [open, begin, watch, done]
        let live = report(monitor, [], .init(run: 3, allocatedSeq: 4))
        status(live, .complete)
        precondition(live?.helperVersion == "未涉及")
        for partial in [report(monitor), report([open, begin, done], [], .init(run: 3, allocatedSeq: 4))] {
            status(partial, .partial)
            precondition(partial?.gaps.contains(.incomplete) == true && partial?.helperVersion == "未知")
            precondition(string(partial).contains("cause=noIncident\n"))
        }
    }

    static func classification() {
        status(report([]), .unavailable)
        status(report([], [.timeout]), .unavailable)
        status(report([open]), .partial)
        status(report([open, end]), .complete)
        for gap in [D.Gap.timeout, .busy, .noAccess, .sourceMissing, .writeFailed] {
            status(report([open, end], [gap]), .partial)
        }
        var drop = row(2, .drop)
        drop.count = .max
        drop.gap = .dropped
        status(report([drop]), .unavailable)
        status(report([open, drop]), .partial)
        precondition(string(report([open, drop])).contains("|2|null\n"))
        let good = report([open, end])!
        precondition(string(good).contains("helperVersion=未涉及\n"))
        precondition(D.Report.status(good, verifiedFile: nil) == .unavailable)
        precondition(D.Report.status(good, verifiedFile: good.bytes + Data([10])) == .unavailable)
        let onlyHeader = D.Segment(source: .guard, slot: 0, bytes: Data(header.utf8))
        status(D.Report(D.Evidence(D.Snapshot([onlyHeader])), context: context), .unavailable)
        let partial = D.Snapshot([segment([open, end], suffix: "{")])
        status(D.Report(D.Evidence(partial), context: context), .partial)
        var close = end
        close.monoMs = 0
        close.utc = "2026-12-18T08:30:14.000Z"
        precondition(report([open, close])!.gaps.contains(.clock))
        close = end
        close.seq = 3
        status(report([open, close]), .partial)
        status(report([open, end, end]), .partial)
        status(report([open, begin, close]), .partial)

        // Model the foreignHalfRoutes decision at main.swift:3018 before refresh.
        // Include the core check below when refresh is attributed to the action.
        var fail = row(3, .preflight, .decision, 2)
        fail.result = .fail
        fail.reason = .preflight
        var done = row(4, .attempt, .result, 2, .guard, .unused)
        done.result = .fail
        let local = [open, begin, fail, done]
        status(report(local), .partial)
        status(report(local, [], .init(run: 3, allocatedSeq: 4)), .complete)
        status(report(local, [], .init(run: 3, allocatedSeq: 5)), .partial)
        status(report([open], [], .init(run: 3, allocatedSeq: 1)), .partial)
        close.seq = 5
        status(report(local + [close]), .complete)
        precondition(string(report(local + [close])).contains("cause=preflight\n"))
        var refreshed = done
        refreshed.seq = 5
        var refreshedClose = close
        refreshedClose.seq = 6
        let coreCheck = row(4, .coreState, .result, 2, .mihomo)
        status(report([open, begin, fail, coreCheck, refreshed, refreshedClose]), .partial)
        refreshed.coreUse = .used
        refreshedClose.coreUse = .used
        status(report([open, begin, fail, coreCheck, refreshed, refreshedClose]), .complete)
        done.coreUse = .unknown
        status(report([open, begin, fail, done, close]), .partial)
        var late = begin
        late.seq = 3
        late.op = 3
        fail.seq = 4
        done.seq = 5
        done.coreUse = .unused
        let overlap = report([open, begin, late, fail, done])
        status(overlap, .partial)
        precondition(string(overlap).contains("cause=unknown\n"))
    }

    static func sources() {
        let call = row(3, .start, .begin, 2, .helper)
        var check = row(4, .coreState, .result, 2, .mihomo)
        var reply = row(5, .start, .result, 2, .helper)
        reply.code = 0
        var done = row(6, .attempt, .result, 2, .guard, .used)
        let close = row(7, .runEnd, .result, 1, .guard, .used)
        func run() -> D.Report? { report([open, begin, call, check, reply, done, close]) }
        status(run(), .partial)
        reply.helperVersion = "1.2.3"
        status(run(), .complete)
        precondition(string(run()).contains("helperVersion=1.2.3\n"))
        check.gap = .noAccess
        status(run(), .partial)
        check.gap = .none
        done.coreUse = .unused
        status(run(), .partial)
        done.coreUse = .used
        status(report([open, begin, call, reply, done, close]), .partial)
        reply.seq = 4
        status(run(), .partial)
        reply.seq = 5
        var parallel = call
        parallel.seq = 4
        status(report([open, begin, call, parallel, reply, done, close]), .partial)
        var again = call
        again.seq = 6
        var second = reply
        second.seq = 7
        done.seq = 8
        var finish = close
        finish.seq = 9
        func repeatCalls() -> D.Report? {
            report([open, begin, call, check, reply, again, second, done, finish])
        }
        status(repeatCalls(), .complete)
        second.helperVersion = "1.2.4"
        status(repeatCalls(), .partial)
        precondition(string(repeatCalls()).contains("helperVersion=未知\n"))
        second.helperVersion = nil
        status(repeatCalls(), .partial)
        second.helperVersion = "1.2.3"
        second.gap = .noAccess
        status(repeatCalls(), .partial)
        precondition(string(repeatCalls()).contains("helperVersion=未知\n"))
        for source in D.Source.allCases {
            var parts = [D.Segment]()
            for s in UInt64(1)...5 {
                var value = source == .guard ? open : (source == .helper ? call : check)
                value.segment = s
                value.run = s
                parts.append(segment([value]))
            }
            precondition(D.Snapshot(Array(parts.dropFirst())).gaps.isEmpty)
            precondition(D.Snapshot([parts[1], parts[3], parts[4]]).gaps.contains(.sourceMissing))
            precondition(D.Snapshot(parts).gaps.contains(.invalid))
            let wrong = D.Segment(source: source, slot: 2, bytes: parts[0].bytes)
            precondition(D.Snapshot([wrong]).events.isEmpty)
        }
    }

    static func restart() {
        var sessions = [D.Segment]()
        for n in UInt64(2)...5 {
            var a = open, b = end
            a.run = n
            b.run = n
            a.segment = n
            b.segment = n
            sessions.append(segment([a, b]))
        }
        let retained = D.Snapshot(sessions.reversed())
        status(D.Report(D.Evidence(retained), context: context), .complete)
        var restarted = open
        restarted.run = 5
        restarted.segment = 2
        let skipped = D.Snapshot([segment([open, end]), segment([restarted])])
        status(D.Report(D.Evidence(skipped), context: context), .partial)
        let fragment = segment([open, end])
        let damaged = D.Segment(source: .guard, slot: 0, bytes: fragment.bytes + Data(repeating: 10, count: 262144))
        precondition(D.Snapshot([damaged]).events.isEmpty)
        let mismatched = D.Segment(source: .guard, slot: 0, bytes: Data(
            String(decoding: fragment.bytes, as: UTF8.self)
                .replacingOccurrences(of: #""firstSeq":1"#, with: #""firstSeq":2"#).utf8))
        precondition(D.Snapshot([mismatched]).gaps.contains(.invalid))
    }

    static func limits() {
        var events = [open, begin]
        for seq in UInt64(3)...750 { events.append(row(seq, .watch, .result, 2)) }
        events.append(row(751, .attempt, .result, 2, .guard, .unused))
        events.append(row(752, .runEnd, .result, 1, .guard, .unused))
        let ordinary = D.Report(D.Evidence(events: events), context: context)!
        status(ordinary, .complete)
        precondition(string(ordinary).components(separatedBy: "tail=").count == 81)
        precondition(string(ordinary).contains("trimmed=671,0,0\n"))
        for i in 2..<750 { events[i].kind = .rollback }
        let critical = D.Report(D.Evidence(events: events), context: context)!
        status(critical, .partial)
        precondition(critical.gaps.contains(.trimmed) && critical.bytes.count <= 524288)
        let lines = string(critical).split(separator: "\n").filter { $0.hasPrefix("key=") }
        precondition(lines.reduce(0) { $0 + $1.utf8.count + 1 } <= 294912)
        precondition(lines.contains { $0.contains(#""seq":3,"#) })
        precondition(lines.contains { $0.contains(#""seq":750,"#) })
    }

    static func main() {
        if CommandLine.arguments.contains("--expect-unavailable") {
            precondition(D.Release.current == nil && open.encoded() == nil)
            let historical = E.decode(Data(event.utf8))!
            precondition(D.Report(D.Evidence(events: [historical]), context: context) == nil)
            return
        }
        releases()
        codec()
        classification()
        sources()
        restart()
        limits()
        print("Diagnostics40UT passed")
    }
}
