import Foundation

@main enum StopUT {
    typealias D = Diagnostics40
    typealias R = Diagnostics40Recorder
    typealias I = Identity46
    static let stamp = "2026-12-18T11:30:42.302Z"
    static func output(_ rows: [D.Event], gaps: Set<D.Gap> = []) -> String {
        let report = D.Report(D.Evidence(events: rows, gaps: gaps),
                              context: .init(generatedUTC: stamp, os: "26.2.0", arch: .arm64))!
        precondition(report.bytes.count <= 524288)
        return String(decoding: report.bytes, as: UTF8.self)
    }
    static func order(_ full: [D.Event]) {
        let helper = full.filter { $0.src == .helper }
        let local = full.filter { $0.src == .guard }
        func segment(_ events: [D.Event], _ n: UInt64 = 1) -> D.Segment {
            let head = D.Header(src: events[0].src, segment: n, run: 1, firstSeq: events[0].seq)
            var data = head.encoded()!
            for var event in events {
                event.segment = n
                data.append(event.encoded()!)
            }
            return .init(source: head.src, slot: head.slot!, bytes: data)
        }
        func check(_ parts: [D.Segment], _ rejected: UInt64?, _ reason: D.Gap = .invalid) {
            let snap = D.Snapshot(parts)
            // Publisher passes these two fields separately.
            let proof = D.Evidence(events: snap.events, gaps: snap.gaps)
            let text = output(snap.events, gaps: snap.gaps)
            if let op = rejected {
                let key = D.Evidence.Action(full.first { $0.op == op }!)
                precondition(proof.gaps.contains(reason) && proof.stops46[key] == nil)
                precondition(!text.contains("stop46.1.\(op)=paired"))
                precondition(!text.contains("\nincident=1/\(op)\n") && !text.contains("\nlatestStop=1/\(op)\n"))
            }
            precondition(text.contains("incident.call46=monitor@") == (rejected != 2))
            precondition(text.contains("latestStop.call46=manual@") == (rejected != 3))
        }
        // Reverse input slot order and group by source; only intra-source order matters.
        check([segment([helper[3]],2),segment(local),segment(Array(helper.prefix(3)))],nil)
        var swapped = helper
        swapped.swapAt(2,3)
        check([segment(local),segment(swapped)],3)
        check([segment(local),segment(Array(swapped.prefix(3))),segment([swapped[3]],2)],3)
        var guardRows = local
        guardRows.swapAt(6,7)
        check([segment(guardRows),segment(helper)],2)
        var backward = helper
        backward[0].monoMs = 10
        check([segment(local),segment(backward)],2,.clock)
        check([segment(local),segment(helper + [helper[1]])],2)
        var crossed = helper
        crossed.swapAt(1,2)
        let snap = D.Snapshot([segment(local),segment(crossed)])
        precondition(!output(snap.events,gaps:snap.gaps).contains(".call46="))
        print("same/split segments, guard and helper inversions, monotonic clock, cross-source and unrelated controls passed")
    }

    static func identity() {
        let base = I.Features(pid: 773311, seconds: 9219342, micros: 101, name: "utun155", index: 71)
        let reused = I.Features(pid: base.pid, seconds: base.seconds, micros: 102, name: base.name, index: 71)
        let changed = I.Features(pid: 99, seconds: 123, micros: 101, name: "utun156", index: 72)
        let rebound = I.Features(pid: 99, seconds: 123, micros: 101, name: "utun156", index: 71)
        precondition(I.compare(base, base) == (.sameFeatures,.sameFeatures))
        precondition(I.compare(base, changed) == (.changed,.changed))
        for sample in [reused,rebound,nil] { precondition(I.compare(base,sample) == (.unknown,.unknown)) }
        let box = I()
        var reads = 0
        box.capture { reads += 1; return reads == 1 ? base : reused }
        precondition(reads == 2 && box.snapshot() == nil)
        box.capture { nil }
        precondition(box.snapshot() == nil)
        let gate = DispatchSemaphore(value: 0), started = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            box.capture { started.signal(); gate.wait(); return nil }
        }
        started.wait()
        precondition(box.snapshot() == nil)
        gate.signal()
    }
    static func main() throws {
        identity()
        let home = CommandLine.arguments[1]
        precondition(home.hasPrefix("/tmp/672-recorder.") && !home.contains(".."))
        let recorder = R.fixture(.init(client: .gui, os: "26.2.0", arch: .arm64,
            clock: .init(nanoseconds: { 1 }, utc: { stamp })), home: home)
        func rows() throws -> [D.Event] {
            recorder.tick()
            let base = URL(fileURLWithPath: home + "/Library/Application Support/ClaudeGuard/Diagnostics40")
            let parts = try [D.Source.guard,.helper].map {
                D.Segment(source: $0, slot: 0, bytes: try Data(contentsOf: base.appendingPathComponent($0.rawValue+"/segment-0.jsonl")))
            }
            let snap = D.Snapshot(parts)
            precondition(snap.gaps.isEmpty)
            return D.Evidence(snap).rows
        }
        let trace = Diagnostics40Trace(recorder)!
        trace.evidence(.tunMissing, generation: 1)
        trace.decision(.watch,.monitorUnconfirmed)
        trace.evidence(.coreMissing,generation: 1)
        trace.evidence(.stopMonitor,generation: 1)
        let first = trace.stopping(.monitor,generation: 1)!
        let cut = try rows()
        let id = cut.last!.seq
        let mark = recorder.reading(snapshotRun: 1, maxSeq: id)
        precondition(mark.watermark == nil && mark.gaps.contains(.pending46))
        precondition(output(cut,gaps: mark.gaps).contains("stop46.1.2=noReturnAtCut"))
        precondition(output(cut,gaps: [.dropped]).contains("stop46.1.2=missingReturn"))
        trace.stopped(first,status: 1,events: [.stopFailed,.authCancelled])
        for e: D.Evidence44 in [.stopFailed,.authCancelled,.pendingDNS,.pendingRoutes] { trace.evidence(e,generation: 1) }
        trace.finish(.fail)
        let retry = Diagnostics40Trace(recorder)!
        retry.evidence(.stopManual,generation: 1)
        let sample = I()
        sample.capture { .init(pid: 773311, seconds: 9219342, micros: 101, name: "utun155", index: 71) }
        let second = retry.stopping(.manual,generation: 1,baseline: sample)!
        retry.stopped(.init(call: second.call, baseline: second.baseline, interval: sample),status: 0,events: [.stopOK])
        retry.evidence(.stopOK,generation: 1)
        retry.evidence(.noResidual,generation: 1)
        retry.finish(.ok)
        let full = try rows()
        order(full)
        let text = output(full)
        precondition(text.contains("可能早于停止脚本启动"))
        precondition(text.contains("incident.call46=monitor@7/1->cancelled@8"))
        precondition(text.contains("latestStop.call46=manual@") && text.contains("cause=monitorUnconfirmed"))
        precondition(text.contains("sameFeatures") && !text.contains("773311") && !text.contains("utun155") && !text.contains("9219342"))
        let end = full.firstIndex { $0.returned46 == .cancelled }!
        let begin = end - 1
        for i in [begin,end] {
            let bytes = full[i].encoded()!
            precondition(D.Event.decode(bytes)?.request46 == id)
            var bad = full[i]
            bad.client = .cli
            precondition(bad.encoded() == nil)
            bad = full[i]; bad.build = 45
            precondition(bad.encoded() == nil)
            let json = String(decoding: bytes,as: UTF8.self)
            precondition(D.Event.decode(Data(json.replacingOccurrences(of:"request46",with:"secret").utf8)) == nil)
        }
        for index in 0..<9 {
            var bad = full
            switch index {
            case 0: bad.remove(at: begin)
            case 1: bad.remove(at: end)
            case 2: bad[end].request46 = 3
            case 3: bad[end].generation = 2
            case 4: bad[end].site46 = .quit
            case 5: bad[2].build = 45
            case 6: bad.append(bad[end])
            case 7: bad[end].run = 2
            default: bad[end].op = 3
            }
            precondition(!output(bad).contains("incident.call46="), "mutant "+String(index))
        }
        var zero = full
        for i in zero.indices where zero[i].op == 2 && zero[i].generation != nil { zero[i].generation = 0 }
        precondition(!output(zero).contains("incident.call46="))
        for v in [40,43,44,45,46] {
            var row = full[0]; row.build = v; row.client = .cli
            let bytes = row.encoded()!
            precondition(D.Event.decode(bytes)?.encoded() == bytes)
        }
        var pressure = [D.Event]()
        for n in 1...800 {
            var row = full[2]
            row.run = 2; row.seq = UInt64(n); row.op = 77
            pressure.append(row)
        }
        let clipped = output(full + pressure)
        precondition(clipped.contains("trimmed") && clipped.contains("incident.call46=monitor@7/1"))
        precondition(clipped.contains("latestStop.call46=manual@"))
        for (site, auth, expected): (D.Site46,D.Evidence44,D.Return46) in
            [(.startupRollback,.authDenied,.denied),(.quit,.authTimeout,.timeout),(.rollback,.authUnknown,.failed)] {
            let t = Diagnostics40Trace(recorder)!
            t.evidence(site.request,generation: 1)
            let ticket = t.stopping(site,generation: 1)
            t.stopped(ticket,status: 1,events: [.stopFailed,auth])
            t.evidence(.stopFailed,generation: 1)
            t.evidence(auth,generation: 1)
            t.finish(.fail)
            let records = try rows()
            precondition(records.last(where: { $0.kind == .stop })?.returned46 == expected)
            precondition(output(records).contains("latestStop.call46="+site.rawValue+"@"))
        }
        var cli = full[begin]
        cli.client = .cli; cli.site46 = nil; cli.request46 = nil; cli.generation = nil
        cli.process46 = nil; cli.interface46 = nil
        precondition(D.Event.decode(cli.encoded()!)?.client == .cli)
        var malformed = full
        malformed[end].seq = id-1
        precondition(malformed[end].encoded() == nil)
        var legacy = full[2]
        for version in [44,45] {
            legacy.build = version
            let bytes = legacy.encoded()!
            precondition(D.Event.decode(bytes)?.encoded() == bytes)
        }
        let live = Diagnostics40Trace(recorder)!
        live.evidence(.stopManual,generation: 3)
        let ticket = live.stopping(.manual,generation: 3)!
        let pending = try rows()
        let old = recorder.reading(snapshotRun: 1, maxSeq: pending.last!.seq)
        live.evidence(.pendingRoutes,generation: 3)
        let other = Diagnostics40Trace(recorder)!
        other.finish(.ok)
        let moved = try rows()
        let fresh = recorder.reading(snapshotRun: 1,maxSeq: moved.last!.seq)
        precondition(!output(moved,gaps: old.gaps).contains("=noReturnAtCut\n"))
        precondition(output(moved,gaps: fresh.gaps).contains("=noReturnAtCut\n"))
        precondition(!output(moved,gaps: [.pending46]).contains("=noReturnAtCut\n"))
        precondition(!output(moved,gaps: [.pending(run: 1,op: 2,request: pending.last!.seq,cut: moved.last!.seq)]).contains("=noReturnAtCut\n"))
        precondition(!output(moved,gaps: recorder.reading(snapshotRun: 1,maxSeq: id).gaps).contains("=noReturnAtCut\n"))
        recorder.discard(.helper)
        let dropped = try rows()
        let afterDrop = recorder.reading(snapshotRun: 1,maxSeq: dropped.last!.seq)
        precondition(dropped.last?.kind == .drop && afterDrop.gaps.contains(.dropped))
        precondition(output(dropped,gaps: afterDrop.gaps).contains("=noReturnAtCut\n"))
        var injected = dropped[0]
        injected.gap = .pending(run: 1,op: 2,request: 7,cut: 7)
        precondition(injected.encoded() == nil)
        live.stopped(ticket,status: 0,events: [.stopOK])
        live.evidence(.stopOK,generation: 3)
        live.finish(.ok)
        let closed = try rows()
        precondition(!output(closed,gaps: fresh.gaps).contains("=noReturnAtCut\n"))
        print("in-flight stop after unrelated append, stale cut, wrong operation, completed stop passed")
        try full[end].encoded()!.write(to: URL(fileURLWithPath:home+"/new"))
        try full[0].encoded()!.write(to: URL(fileURLWithPath:home+"/ordinary"))
        print("46 stop pairing, live cut, lost rows, invalid joins, feature reuse, stalled reader, historical labels passed")
    }
}
