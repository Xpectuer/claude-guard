#if !DIAGNOSTICS40_GUI_UT || !DIAGNOSTICS40_PUBLISHER_UT
#error("Requires both isolated GUI and publisher fixtures")
#endif
import Darwin
import Foundation
import os

@main
@MainActor
enum Diagnostics40RecoveryUT {
    typealias P = Diagnostics40Publisher
    typealias G = Diagnostics40GUI
    typealias D = Diagnostics40
    static let denial = "无法确认原目标文件夹，未打开或复制路径。"

    final class Clock: Sendable {
        private let time = OSAllocatedUnfairLock(initialState: UInt64(71))
        func now() -> UInt64 { time.withLock { $0 } }
        func set(_ ms: UInt64) { time.withLock { $0 = 71 + ms * 1_000_000 } }
    }

    final class Gate: Sendable {
        let entered = OSAllocatedUnfairLock(initialState: false)
        let resume = DispatchSemaphore(value: 0)
        func hold() {
            entered.withLock { $0 = true }
            precondition(resume.wait(timeout: .now() + 15) == .success)
        }
        func wait() async {
            while !entered.withLock({ $0 }) { await Task.yield() }
        }
    }

    final class Home: Sendable {
        let path: String
        let manual: Bool
        var root: String { path + "/Library/Application Support/ClaudeGuard/Diagnostics40" }
        var parent: String { manual ? path + "/manual" : root }
        var target: String { parent + (manual ? "/chosen" : "/Exports") }
        var segment: String { root + "/guard/segment-0.jsonl" }
        let original: Data
        let accesses = OSAllocatedUnfairLock(initialState: [String]())
        let creates = OSAllocatedUnfairLock(initialState: 0)
        let committed = OSAllocatedUnfairLock<Data?>(initialState: nil)
        init(_ manual: Bool) {
            self.manual = manual
            let prefix = "/private/tmp/d7-recovery."
            var bytes = Array((prefix + "XXXXXX").utf8CString)
            path = bytes.withUnsafeMutableBufferPointer { buffer in
                guard let p = mkdtemp(buffer.baseAddress!) else { fatalError("temporary root") }
                let result = String(cString: p)
                precondition(result.hasPrefix(prefix) && result.utf8.count == prefix.utf8.count + 6 &&
                             !result.dropFirst(prefix.count).contains("/"))
                return result
            }
            let header = D.Header(src: .guard, segment: 1, run: 1, firstSeq: 1)
            let event = D.Event(os: "15.1.0", arch: .arm64, src: .guard, client: .gui,
                                segment: 1, run: 1, op: 1, seq: 1, utc: "2026-12-18T08:30:15.000Z",
                                monoMs: 0, kind: .runOpen, phase: .begin, result: .ok)
            original = header.encoded()! + event.encoded()!
            for name in ["Library","Library/Application Support","Library/Application Support/ClaudeGuard",
                         "Library/Application Support/ClaudeGuard/Diagnostics40","manual"] {
                precondition(mkdir(path + "/" + name, 0o700) == 0)
            }
            for src in D.Source.allCases { precondition(mkdir(root + "/" + src.rawValue, 0o700) == 0) }
            precondition(mkdir(target, 0o700) == 0)
            let fd = open(segment, O_WRONLY | O_CREAT | O_EXCL, 0o600)
            precondition(fd >= 0 && original.withUnsafeBytes { write(fd, $0.baseAddress!, $0.count) } == original.count)
            close(fd)
        }
        func replace() {
            precondition(rename(target, target + "-held") == 0 && mkdir(target, 0o700) == 0)
        }
        func restore() {
            precondition(rmdir(target) == 0 && rename(target + "-held", target) == 0)
        }
        func contents(_ location: String) -> Data {
            let files = try! FileManager.default.contentsOfDirectory(atPath: location)
            precondition(files.count == 1 && files[0].hasSuffix(".txt") && creates.withLock { $0 == 1 })
            return try! Data(contentsOf: URL(fileURLWithPath: location + "/" + files[0]))
        }
        func checkOriginal(_ location: String) {
            precondition(try! Data(contentsOf: URL(fileURLWithPath: segment)) == original)
            let current = contents(location)
            precondition(committed.withLock { $0 == current })
        }
        func publisher(_ clock: Clock, _ hook: @escaping @Sendable (P.Point) throws -> Void) -> P {
            P(testHome: path, clock: { clock.now() }, audit: { access in
                switch access {
                case .downloadPath: fatalError("unselected candidate")
                case .directory(let name):
                    precondition(name.hasPrefix(self.path + "/"))
                    self.accesses.withLock { $0.append(name) }
                case .create(let name):
                    precondition(name == self.target)
                    self.creates.withLock { $0 += 1 }
                default: break
                }
            }, hook: { point in
                if point == .verified {
                    let original = self.contents(self.target)
                    self.committed.withLock { $0 = original }
                }
                try hook(point)
            })
        }
    }

    @MainActor final class Harness {
        let clock = Clock()
        let submissions = OSAllocatedUnfairLock(initialState: 0)
        let budget = OSAllocatedUnfairLock<P.Budget?>(initialState: nil)
        var receipts = [G.Message]()
        var presentedTitles = [String]()
        var action: (@MainActor (G.Action) -> Void)?
        var calls = [String]()
        var hides = 0
        var c: G.Controller!
        func setup(_ target: P.Destination = .noSilentBasis,
                   sleep: @escaping G.Controller.Sleep = { try await Task.sleep(for: .nanoseconds($0)) },
                   submit: @escaping G.Publish) {
            let inputs = G.Inputs(context: {
                .init(generatedUTC: "2026-12-18T08:30:16.000Z", os: "15.1.0", arch: .arm64)
            }, recorder: { .unavailable(.incomplete) }, downloads: { target })
            let effects = G.Effects(present: { [weak self] value, click in
                // Capture the first frame before asynchronous verification can change the model.
                self?.presentedTitles.append(value.title)
                self?.receipts.append(value)
                self?.action = click
            }, hide: { [weak self] in self?.hides += 1 }, copy: { [weak self] value in
                MainActor.preconditionIsolated()
                precondition(self?.hides == 1)
                self?.calls.append("copy " + value)
            }, choose: { _ in fatalError("unexpected picker") },
               reveal: { _ in fatalError("unexpected file reveal") }, open: { [weak self] value in
                MainActor.assumeIsolated {
                    precondition(self?.hides == 1)
                    self?.calls.append("open " + value)
                }
            })
            c = G.Controller(inputs: inputs, submit: { [submissions, budget] target, ctx, recorder, ticket in
                submissions.withLock { $0 += 1 }
                budget.withLock { $0 = ticket }
                return await submit(target, ctx, recorder, ticket)
            }, effects: effects, now: { [clock] in clock.now() }, sleep: sleep)
        }
        func real(_ home: Home, hook: @escaping @Sendable (P.Point) throws -> Void) {
            let p = home.publisher(clock, hook)
            setup(home.manual ? .directory(home.target) : .noSilentBasis) { target, ctx, recorder, ticket in
                await withCheckedContinuation { continuation in
                    p.publish(to: target, context: ctx, recorder: recorder, budget: ticket) { result in
                        precondition(result.status == .unavailable && result.receipt == nil && result.stdout.isEmpty)
                        continuation.resume(returning: G.outcome(result, publisher: p))
                    }
                }
            }
        }
        func injected(_ verify: @escaping P.Folder.Verify,
                      sleep: @escaping G.Controller.Sleep = { try await Task.sleep(for: .nanoseconds($0)) }) {
            setup(sleep: sleep) { _, _, _, ticket in
                ticket.bindFixture("/synthetic", verify: verify)
                return .failed(.uncertain, nil)
            }
        }
        func start() { c.start(.footer) }
        @discardableResult func shown(_ n: Int = 1, immediatelyDenied: Bool = false) async -> G.Message {
            while receipts.count < n { await Task.yield() }
            let msg = receipts[n-1]
            let initial = immediatelyDenied ? "未能确认导出结果" : "未能确认导出结果，请检查目标文件夹"
            precondition(presentedTitles[n-1] == initial && msg.path == nil)
            precondition(!c.busy && c.pendingReveal == nil && receipts.count == n)
            return msg
        }
        func idle() async { while c.checking { await Task.yield() } }
        func returned() async { while c.inFlight || P.busy { await Task.yield() } }
        func unchanged(_ n: Int = 1) {
            precondition(calls.isEmpty && receipts.count == n && submissions.withLock { $0 == n })
            precondition(receipts.allSatisfy { $0.path == nil && ($0.details.isEmpty || $0.details == [denial]) })
        }
        func denied(_ msg: G.Message) {
            precondition(msg.title == "未能确认导出结果")
            precondition(msg.actions.map(\.rawValue) == ["知道了"])
            precondition(msg.actions == [.dismiss] && msg.details == [denial] && msg.path == nil)
        }
    }

    static func realChecks() async {
        for manual in [false,true] {
            for action in [G.Action.open,.folder] {
                let home = Home(manual), h = Harness()
                h.real(home) { point in if point == .verified { throw P.Failure.validation } }
                h.start()
                let msg = await h.shown()
                await h.idle()
                precondition(msg.actions == [.open,.folder,.dismiss] && msg.details.isEmpty)
                precondition(msg.title == "未能确认导出结果，请检查目标文件夹")
                let before = home.accesses.withLock { $0.count }
                let old = h.action!
                old(action)
                old(action)
                await h.idle()
                old(action)
                let paths = home.accesses.withLock { Array($0.dropFirst(before)) }
                precondition(paths == [home.target, home.target])
                precondition(h.hides == 2 && h.calls == [(action == .open ? "open " : "copy ") + home.target])
                precondition(h.receipts.count == 1 && h.submissions.withLock { $0 == 1 })
                home.checkOriginal(home.target)
            }
        }
    }

    static func replacementOrders() async {
        for action in [G.Action.open,.folder] {
            for order in 0...3 {
                let h = Harness(), home = Home(order.isMultiple(of: 2)), gate = Gate()
                h.real(home) { point in
                    if point == .verified {
                        if order == 0 { home.replace() }
                        else { gate.hold() }
                    }
                }
                h.start()
                if order != 0 {
                    await gate.wait()
                    if order == 1 { home.replace() }
                    h.clock.set(10000)
                    h.c.testExpiry!()
                }
                let msg = await h.shown()
                let old = h.action!
                await h.idle()
                if order >= 2 {
                    precondition(msg.actions.count == 3)
                    home.replace()
                }
                if order == 3 { gate.resume.signal(); await h.returned() }
                old(action)
                await h.idle()
                if order == 1 || order == 2 { gate.resume.signal() }
                await h.returned()
                if order == 0 { precondition(msg.actions == [.dismiss]) }
                else { h.denied(msg) }
                precondition((try! FileManager.default.contentsOfDirectory(atPath: home.target)).isEmpty)
                home.checkOriginal(home.target + "-held")
                home.restore()
                old(action)
                h.unchanged()
            }
        }
    }

    static func bindingEdges() async {
        for bound in [false,true] {
            let home = Home(bound), h = Harness(), gate = Gate()
            h.real(home) { point in
                if point == (bound ? .creating : .accepted) { gate.hold() }
            }
            h.start()
            await gate.wait()
            precondition(h.budget.withLock { $0!.recoveryDirectory } == (bound ? home.target : nil))
            precondition(home.creates.withLock { $0 == 0 })
            h.clock.set(10000)
            h.c.testExpiry!()
            let msg = await h.shown()
            await h.idle()
            gate.resume.signal()
            await h.returned()
            precondition(msg.actions.count == (bound ? 3 : 1))
            precondition(msg.title == "未能确认导出结果，请检查目标文件夹" && msg.details.isEmpty)
            precondition(home.creates.withLock { $0 == 0 })
            h.unchanged()
        }

        // Explicit injection separates definitive revocation from a worker
        // that simply notices deadline expiry on its next disk operation.
        for action in [G.Action.open,.folder] {
            for lateBind in [false,true] {
                let h = Harness(), gate = Gate()
                h.setup { _, _, _, ticket in
                    if !lateBind { ticket.bindFixture("/synthetic") { _ in true } }
                    gate.hold()
                    ticket.bindFixture("/synthetic") { _ in fatalError("late binding") }
                    return .failed(lateBind ? .uncertain : .unsafe, "/synthetic")
                }
                h.start()
                await gate.wait()
                h.clock.set(10001)
                h.c.testExpiry!()
                let msg = await h.shown(), old = h.action!
                await h.idle()
                precondition(msg.actions.count == (lateBind ? 1 : 3))
                gate.resume.signal()
                await h.returned()
                if !lateBind {
                    while !msg.controls.rejected { await Task.yield() }
                    h.denied(msg)
                }
                precondition(h.budget.withLock { $0!.recoveryDirectory == nil })
                old(action)
                h.unchanged()
            }
        }
    }

    static func changedChain() async {
        for mode in 0...5 {
            for before in [false,true] {
                let home = Home(true), h = Harness()
                let parent = home.parent, target = home.target
                let held = parent + "-held", moved = held + "/chosen"
                let change: @Sendable () -> Void = {
                    switch mode {
                    case 0:
                        precondition(rename(parent, held) == 0 && mkdir(parent, 0o700) == 0)
                        precondition(rename(moved, target) == 0)
                    case 1:
                        precondition(rename(parent, held) == 0 && symlink(held, parent) == 0)
                    case 2:
                        precondition(rename(target, target + "-held") == 0 && symlink(target + "-held", target) == 0)
                    default:
                        precondition(chmod(target, mode == 3 ? 0o777 : (mode == 4 ? 0 : 0o500)) == 0)
                    }
                }
                h.real(home) { point in
                    if point == .verified {
                        if before { change() }
                        throw P.Failure.validation
                    }
                }
                h.start()
                let msg = await h.shown()
                await h.idle()
                let old = h.action!
                if !before {
                    precondition(msg.actions.count == 3)
                    change()
                    old(.folder)
                    await h.idle()
                }
                h.denied(msg)
                switch mode {
                case 0:
                    precondition(rename(target, moved) == 0 && rmdir(parent) == 0 && rename(held, parent) == 0)
                case 1: precondition(unlink(parent) == 0 && rename(held, parent) == 0)
                case 2: precondition(unlink(target) == 0 && rename(target + "-held", target) == 0)
                default: precondition(chmod(target, 0o700) == 0)
                }
                old(.open)
                h.unchanged()
                home.checkOriginal(target)
            }
        }
    }

    static func boundaries() async {
        for ms: UInt64 in [1999,2000,2001] {
            for click in [false,true] {
                let h = Harness(), gate = Gate(), count = OSAllocatedUnfairLock(initialState: 0)
                h.injected { _ in
                    let n = count.withLock { $0 += 1; return $0 }
                    if n == (click ? 2 : 1) { gate.hold() }
                    return true
                }
                h.start()
                let msg = await h.shown()
                if click { await h.idle(); h.action!(.open) }
                await gate.wait()
                h.clock.set(ms)
                gate.resume.signal()
                await h.idle()
                if ms == 1999 {
                    if click { precondition(h.calls == ["open /synthetic"] && h.hides == 2) }
                    else { precondition(msg.actions.count == 3) }
                } else { h.denied(msg); h.unchanged() }
            }
            let h = Harness(), display = Gate(), click = Gate()
            let count = OSAllocatedUnfairLock(initialState: 0)
            h.injected { _ in
                let n = count.withLock { $0 += 1; return $0 }
                (n == 1 ? display : click).hold()
                return true
            }
            h.start()
            let msg = await h.shown()
            await display.wait()
            h.clock.set(500)
            h.action!(.folder)
            h.action!(.open)
            precondition(msg.controls.waiting && msg.actions.contains(.dismiss))
            h.clock.set(1900)
            display.resume.signal()
            await click.wait()
            h.action!(.folder)
            h.clock.set(500 + ms)
            click.resume.signal()
            await h.idle()
            precondition(count.withLock { $0 == 2 })
            if ms == 1999 { precondition(h.calls == ["copy /synthetic"] && h.hides == 2) }
            else { h.denied(msg); h.unchanged() }
        }
    }

    static func physicalSlot() async {
        for mode in 0...2 {
            for clicking in [false,true] {
                let h = Harness(), gate = Gate(), count = OSAllocatedUnfairLock(initialState: 0)
                h.injected { _ in
                    let n = count.withLock { $0 += 1; return $0 }
                    if n == (clicking ? 2 : 1) { gate.hold() }
                    return true
                }
                h.start()
                let msg = await h.shown(), old = h.action!
                if clicking { await h.idle() }
                old(.open)
                await gate.wait()
                switch mode {
                case 0: old(.dismiss)
                case 1:
                    h.clock.set(2000)
                    h.c.checkExpiry()
                    h.denied(msg)
                default: break
                }
                precondition(G.Controller.recoveryOccupied)
                h.start()
                let other = await h.shown(2, immediatelyDenied: true)
                h.denied(other)
                gate.resume.signal()
                while G.Controller.recoveryOccupied { await Task.yield() }
                old(.open)
                h.action!(.folder)
                h.denied(other)
                h.unchanged(2)
                precondition(count.withLock { $0 == (clicking ? 2 : 1) })
            }
        }
    }

    static func earlyWake() async {
        let h = Harness(), gate = Gate()
        let waits = OSAllocatedUnfairLock(initialState: [UInt64]())
        h.injected({ _ in gate.hold(); return true }, sleep: { [clock = h.clock] ns in
            if ns > 2_000_000_000 { try await Task.sleep(for: .nanoseconds(ns)); return }
            let n = waits.withLock { $0.append(ns); return $0.count }
            precondition(n <= 2)
            clock.set(n == 1 ? 1999 : 2000)
        })
        h.start()
        let msg = await h.shown()
        await h.idle()
        precondition(waits.withLock { $0 == [2_000_000_000,1_000_000] })
        h.denied(msg)
        gate.resume.signal()
        while G.Controller.recoveryOccupied { await Task.yield() }
        h.unchanged()
    }

    static func lateDelivery() async {
        // A valid background verdict can age out on the hop to MainActor.
        for clicking in [false,true] {
            let h = Harness(), count = OSAllocatedUnfairLock(initialState: 0)
            let ready = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
            h.injected { allowed in
                let n = count.withLock { $0 += 1; return $0 }
                if n == (clicking ? 2 : 1) {
                    precondition(release.wait(timeout: .now() + 10) == .success)
                    let valid = allowed()
                    ready.signal()
                    return valid
                }
                return true
            }
            h.start()
            let msg = await h.shown()
            if clicking { await h.idle(); h.action!(.open) }
            h.clock.set(1999)
            // Test-only rendezvous with the in-memory verifier, never disk.
            release.signal()
            precondition(ready.wait(timeout: .now() + 10) == .success)
            h.clock.set(2000)
            await h.idle()
            h.denied(msg)
            h.unchanged()
        }
    }

    static func main() async {
        await realChecks()
        await replacementOrders()
        await bindingEdges()
        await changedChain()
        await boundaries()
        await physicalSlot()
        await earlyWake()
        await lateDelivery()
        print("RecoveryUT passed")
    }
}
