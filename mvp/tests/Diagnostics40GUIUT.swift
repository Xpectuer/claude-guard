#if DIAGNOSTICS40_GUI_UT && !AGENT_CLI && !VERIFY_ONLY && !MENU036_TEST
import Foundation
import os

@main
private enum Diagnostics40GUIUT {
    typealias G = Diagnostics40GUI
    typealias P = Diagnostics40Publisher
    static let folder = "/合成 目录/回退"
    static let path = folder + "/ClaudeGuard-Diagnostics-20261218T083015Z-build40-003.txt"

    struct Trace: Sendable {
        var samples = 0
        var defaults = 0
        var destinations = [String]()
        var outcomes = [G.Outcome]()
        var verifications = 0
        var reveals = [String]()
        var opened = [String]()
        var found = false
        var same = true
    }

    // This stream is driven only by injected callbacks. No real windows, files or wall clock.
    @MainActor final class Harness {
        let trace = OSAllocatedUnfairLock(initialState: Trace())
        var messages = [G.Message]()
        var perform: (@MainActor (G.Action) -> Void)?
        var chosen: (@MainActor (String?) -> Void)?
        var copied = [String]()
        var hidden = 0

        func controller(clock: @escaping @Sendable () -> UInt64 = { 0 },
                        sleep: @escaping G.Controller.Sleep = { try await Task.sleep(for: .nanoseconds($0)) },
                        onContext: @escaping @Sendable () -> Void = {},
                        onSubmit: @escaping @Sendable (P.Budget) -> Void = { _ in }) -> G.Controller {
            let trace = self.trace
            let inputs = G.Inputs(context: {
                onContext()
                dispatchPrecondition(condition: .notOnQueue(.main))
                return trace.withLock {
                    $0.samples += 1
                    return .init(generatedUTC: "2026-12-18T08:30:15.000Z", os: "15.1.\($0.samples)", arch: .arm64)
                }
            }, recorder: {
                dispatchPrecondition(condition: .notOnQueue(.main))
                return trace.withLock {
                    if $0.samples == 2 { return .exportOnly } // integration mistake must fail closed
                    return .leased(run: 8, allocatedSeq: UInt64($0.samples), inFlight: true, lost: true, gaps: [.busy])
                }
            }, downloads: {
                trace.withLock { $0.defaults += 1 }
                return .noSilentBasis
            })
            let effects = G.Effects(present: { [weak self] value, action in
                MainActor.preconditionIsolated()
                self?.messages.append(value)
                self?.perform = action
            }, hide: { [weak self] in self?.hidden += 1 },
               copy: { [weak self] in self?.copied.append($0) },
               choose: { [weak self] in self?.chosen = $0 },
               reveal: { value in
                   dispatchPrecondition(condition: .notOnQueue(.main))
                   return trace.withLock { $0.reveals.append(value); return $0.found }
               }, open: { value in
                   MainActor.preconditionIsolated()
                   trace.withLock { $0.opened.append(value) }
               })
            return G.Controller(inputs: inputs, submit: { target, context, recorder, budget in
                defer { onSubmit(budget) }
                dispatchPrecondition(condition: .notOnQueue(.main))
                return trace.withLock { state in
                    precondition(context.os == "15.1.\(state.samples)")
                    switch recorder {
                    case .leased(8, let seq, true, true, let gaps):
                        precondition(seq == state.samples && gaps == [.busy] && seq != 2)
                    case .unavailable(.unknown): precondition(state.samples == 2)
                    default: preconditionFailure()
                    }
                    switch target {
                    case .directory(let path): state.destinations.append(path)
                    case .noSilentBasis: state.destinations.append("default")
                    default: preconditionFailure()
                    }
                    return state.outcomes.removeFirst()
                }
            }, effects: effects, now: clock, sleep: sleep)
        }

        func waitFor(_ count: Int) async -> G.Message {
            while messages.count < count { await Task.yield() }
            return messages[count - 1]
        }

        func saved() -> G.Outcome {
            .saved(.init(partial: true, path: path, fallback: true, gaps: [.sourceMissing, .incomplete],
                         helperVersion: "未知", verify: { [trace] in
                dispatchPrecondition(condition: .notOnQueue(.main))
                return trace.withLock { $0.verifications += 1; return $0.same ? path : nil }
            }, directory: folder))
        }
    }

    static func wording() {
        precondition(G.title == "导出诊断日志" && G.englishTitle == "Export Diagnostic Log")
        precondition(G.waiting == "正在整理近期运行记录，请稍候…")
        precondition(G.scope.contains("不含 TeamKey、账号密码、token 等凭据与链接参数，请发给支持人员排查。"))
        let cases: [(P.Failure, String, [G.Action])] = [
            (.empty, "暂无可导出的运行记录", [.dismiss]),
            (.busy, "已有另一项诊断日志导出正在进行，请稍候再试", [.dismiss]),
            (.uncertain, "未能确认导出结果，请检查目标文件夹", [.dismiss]),
            (.full, "磁盘空间不足，未能导出诊断日志", [.retry, .dismiss]),
            (.pending, "目标文件夹存在未完成的导出临时文件，未自动覆盖，未生成新日志文件", [.choose, .dismiss]),
            (.unwritable, "无法写入目标文件夹（" + folder + "），未生成日志文件。", [.retry, .choose]),
            (.unavailable, "无法导出诊断日志", [.retry, .choose]),
            (.readTimeout, "读取运行记录超时，未生成日志文件。", [.retry, .dismiss]),
            (.deadline, "导出超时", [.retry, .error]),
            (.validation, "写入或校验失败", [.retry, .error]),
            (.unsafe, "无法核实", [.retry, .choose, .error]),
            (.exhausted, "同名文件", [.retry, .choose, .error]),
            (.cleanup, "临时文件未能移除", [.choose, .dismiss])
        ]
        for (failure, phrase, actions) in cases {
            let value = G.Message.failure(failure, directory: folder)
            if failure == .uncertain {
                precondition(value.title == "未能确认导出结果，请检查目标文件夹")
                precondition(value.details.isEmpty && value.path == nil)
            }
            let text = ([value.title] + value.details).joined()
            precondition(text.contains(phrase) && value.actions == actions)
            precondition(!text.contains(".txt"))
            for term in ["安全", "加密", "隐私", "防护", "绝对"] { precondition(!text.contains(term)) }
        }
        let local = G.Saved(partial: false, path: path, fallback: false, gaps: [], helperVersion: "未涉及", verify: { nil })
        let success = G.Message.success(local, finder: .shown)
        precondition(success.title == "诊断日志已导出" && success.path == path)
        precondition(success.details == ["后台组件版本未涉及", "本次记录的操作未调用后台组件。"])
        precondition(success.actions == [.show, .copy])
        for gap in Diagnostics40.Gap.allCases where gap != .none {
            let item = G.Saved(partial: true, path: path, fallback: false, gaps: [gap],
                               helperVersion: "1.2.3", verify: { nil })
            let details = G.Message.success(item, finder: .shown).details
            precondition(details.first == "后台组件版本 1.2.3" && details.count == 3)
            precondition(details.last == "仍可将此文件发给支持人员排查。")
        }
    }

    @MainActor static func timing() async {
        for ms: UInt64 in [1999, 2000, 2001, 9999, 10000, 10001] {
            let h = Harness()
            let clock = OSAllocatedUnfairLock(initialState: UInt64(42))
            let value = h.saved()
            h.trace.withLock { $0.outcomes = [value] }
            let c = h.controller(clock: { clock.withLock { $0 } }, onContext: {
                clock.withLock { $0 += (ms < 9000 ? ms : 1) * 1_000_000 }
            }, onSubmit: { budget in
                precondition(budget.elapsed == (ms < 9000 ? ms : 1) * 1_000_000)
                budget.bindFixture(folder) { $0() }
                // A verified result waits for delivery on the main actor.
                if ms >= 9000 { clock.withLock { $0 = 42 + ms * 1_000_000 } }
            })
            c.start(.footer)
            let message = await h.waitFor(1)
            precondition(!c.busy)
            if ms == 1999 || ms == 9999 {
                precondition(message.path == path)
                _ = await h.waitFor(2)
            } else {
                precondition(c.pendingReveal == nil)
                precondition(h.trace.withLock { $0.verifications == 0 && $0.reveals.isEmpty })
                if ms < 9000 {
                    precondition(message.path == nil)
                    precondition(h.trace.withLock { $0.destinations.isEmpty })
                    precondition(message.details.first?.contains("读取运行记录超时") == true)
                } else {
                    precondition(message.title == "未能确认导出结果，请检查目标文件夹" && message.path == nil)
                    precondition(message.actions == [.open, .folder, .dismiss])
                    while c.checking { await Task.yield() }
                }
            }
        }
    }

    actor Sleeper {
        var delays = [UInt64]()
        var suspended: CheckedContinuation<Void, Never>?
        func pause(_ ns: UInt64) async {
            delays.append(ns)
            await withCheckedContinuation { suspended = $0 }
        }
        func wake() {
            let current = suspended!
            suspended = nil
            current.resume()
        }
        func waitFor(_ count: Int) async {
            while delays.count < count { await Task.yield() }
            precondition(delays.count == count && suspended != nil)
        }
    }

    @MainActor static func repeatedWakes() async {
        for ms: UInt64 in [9999,10000,10001] {
            let h = Harness(), sleeper = Sleeper()
            let clock = OSAllocatedUnfairLock(initialState: UInt64(73))
            let gate = DispatchSemaphore(value: 0)
            let saved = h.saved()
            h.trace.withLock { $0.outcomes = [saved] }
            let c = h.controller(clock: { clock.withLock { $0 } },
                                 sleep: { await sleeper.pause($0) },
                                 onSubmit: { _ in precondition(gate.wait(timeout: .now() + 10) == .success) })
            c.start(.footer)
            await sleeper.waitFor(1)
            while h.trace.withLock({ $0.destinations.isEmpty }) { await Task.yield() }
            for (i, early) in [UInt64(1),3000,9998].enumerated() {
                clock.withLock { $0 = 73 + early * 1_000_000 }
                await sleeper.wake()
                await sleeper.waitFor(i + 2)
                precondition(c.busy && h.messages.isEmpty)
            }
            let delays = await sleeper.delays
            precondition(delays == [10_000,9999,7000,2].map { UInt64($0) * 1_000_000 })
            clock.withLock { $0 = 73 + ms * 1_000_000 }
            if ms == 9999 {
                gate.signal()
                let saved = await h.waitFor(2)
                precondition(saved.path == path)
                await sleeper.wake() // cancellation must not schedule a fifth delay
            } else {
                await sleeper.wake()
                let expired = await h.waitFor(1)
                precondition(!c.busy && expired.actions == [.dismiss] && expired.path == nil)
                gate.signal()
                while c.inFlight { await Task.yield() }
                precondition(h.messages.count == 1 && c.pendingReveal == nil)
            }
        }
    }

    @MainActor static func main() async {
        await recovery()
        await repeatedWakes()
        await timing()
        await timeoutRace()
        wording()
        let h = Harness()
        let controller = h.controller()
        let partial = h.saved()
        h.trace.withLock {
            $0.outcomes = [partial, .failed(.busy, nil), .failed(.unwritable, folder),
                           .failed(.validation, folder), .failed(.uncertain, folder), .failed(.empty, nil)]
        }
        controller.start(.tray)
        for entry in G.Entry.allCases {
            controller.start(entry)
            precondition(controller.busy && controller.label == "正在导出诊断日志…")
        }
        let initial = await h.waitFor(1)
        precondition(!controller.busy && initial.path == path && initial.actions == [.copy])
        let failed = await h.waitFor(2)
        precondition(failed.title == "诊断日志已导出（未能自动打开 Finder）" && failed.path == path)
        precondition(failed.actions == [.copy, .locate])
        precondition(failed.details == [
            "本次已保存到应用导出文件夹。",
            "部分后台信息当前未能读取，已在日志中如实标注。",
            "部分近期记录因轮转、中断或记录占用未能完整保留，已在日志中如实标注。",
            "仍可将此文件发给支持人员排查。"
        ])
        let old = h.perform!
        old(.copy)
        precondition(h.copied == [path])
        h.trace.withLock { $0.found = true }
        old(.locate)
        let located = await h.waitFor(4)
        precondition(located.actions == [.show, .copy] && located.details == failed.details)
        h.trace.withLock { $0.same = false }
        h.perform?(.show)
        let moved = await h.waitFor(6)
        precondition(moved.path == nil && moved.details.last == "原日志文件已不在该位置，请重新导出")
        h.trace.withLock { precondition($0.samples == 1 && $0.verifications == 3 && $0.reveals == [path, path]) }
        controller.start(.help)
        let busy = await h.waitFor(7)
        precondition(!controller.busy && busy.actions == [.dismiss])
        old(.copy)
        old(.locate)
        precondition(h.copied == [path])
        h.perform?(.dismiss)
        controller.start(.footer)
        _ = await h.waitFor(8)
        h.perform?(.choose)
        h.chosen?(nil)
        precondition(!controller.busy)
        h.perform?(.choose)
        h.chosen?(folder)
        _ = await h.waitFor(9)
        h.perform?(.error)
        precondition(h.copied.last == "诊断日志导出失败\n写入或校验失败，未生成日志文件。")
        h.perform?(.retry)
        let uncertain = await h.waitFor(10)
        precondition(uncertain.path == nil && uncertain.actions == [.dismiss])
        h.perform?(.retry)
        h.perform?(.folder)
        h.perform?(.open)
        precondition(!controller.busy && h.copied.last != folder)
        controller.start(.recovery)
        h.chosen?("/过期选择")
        _ = await h.waitFor(11)
        h.trace.withLock {
            precondition($0.opened.isEmpty && $0.defaults == 4)
            precondition($0.destinations == ["default", "default", "default", folder, folder, "default"])
        }
        precondition(controller.label == G.title && h.hidden == 7)
        await lateReveal()
        print("Diagnostics40GUIUT passed")
    }

    @MainActor static func recovery() async {
        for ms: UInt64 in [9999, 10000, 10001] {
            for directory in [folder, nil, "/bad/../target"] {
                let h = Harness()
                let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
                h.trace.withLock { $0.outcomes = [.failed(.uncertain, directory)] }
                let c = h.controller(clock: { clock.withLock { $0 } }, onSubmit: { budget in
                    if let directory { budget.bindFixture(directory) { $0() } }
                    clock.withLock { $0 = ms * 1_000_000 }
                })
                c.start(.help)
                let value = await h.waitFor(1)
                let known = directory == folder
                precondition(value.path == nil)
                while c.checking { await Task.yield() }
                precondition(value.actions == (known ? [.open,.folder,.dismiss] : [.dismiss]))
                precondition(!c.busy && c.pendingReveal == nil && value.details.isEmpty)
                precondition(value.title == "未能确认导出结果，请检查目标文件夹")
            }
        }
        for explicit in [true, false] {
            let h = Harness()
            let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
            let gate = DispatchSemaphore(value: 0)
            let armed = OSAllocatedUnfairLock(initialState: false)
            let saved = h.saved()
            h.trace.withLock {
                $0.outcomes = (explicit ? [.failed(.unwritable, nil)] : []) + [saved, .failed(.uncertain, nil)]
            }
            let index = explicit ? 2 : 1
            let c = h.controller(clock: { clock.withLock { $0 } }, onSubmit: { [trace = h.trace] budget in
                guard trace.withLock({ $0.samples == index }) else { return }
                budget.bindFixture(folder) { $0() }
                armed.withLock { $0 = true }
                precondition(gate.wait(timeout: .now() + 10) == .success)
            })
            c.start(.footer)
            if explicit {
                _ = await h.waitFor(1)
                h.perform?(.choose)
                h.chosen?(folder)
            }
            while !armed.withLock({ $0 }) { await Task.yield() }
            let expire = c.testExpiry!
            clock.withLock { $0 = 10_000_000_000 }
            expire()
            let value = await h.waitFor(index)
            precondition(value.path == nil && value.actions == [.open,.folder,.dismiss])
            let old = h.perform!
            old(.folder)
            old(.open)
            while c.checking { await Task.yield() }
            gate.signal()
            while c.inFlight { await Task.yield() }
            precondition(h.messages.count == index && h.copied == [folder])
            precondition(h.trace.withLock { $0.opened.isEmpty && $0.reveals.isEmpty && $0.verifications == 0 })
            c.start(.tray)
            old(.folder)
            expire()
            let unknown = await h.waitFor(index + 1)
            precondition(unknown.path == nil && unknown.actions == [.dismiss] && h.copied == [folder])
        }
    }

    @MainActor static func timeoutRace() async {
        let h = Harness()
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let gate = DispatchSemaphore(value: 0)
        let saved = h.saved()
        h.trace.withLock { $0.outcomes = [saved, saved] }
        let controller = h.controller(clock: { clock.withLock { $0 } }, onSubmit: { _ in gate.wait() })
        controller.start(.footer)
        while h.trace.withLock({ $0.destinations.isEmpty }) { await Task.yield() }
        let expire = controller.testExpiry!
        clock.withLock { $0 = 10_000_000_000 }
        expire()
        precondition(!controller.busy && h.messages.count == 1 && h.messages[0].path == nil)
        controller.start(.help)
        precondition(h.messages.last!.title.contains("正在进行") && h.trace.withLock { $0.samples == 1 })
        gate.signal()
        while controller.inFlight { await Task.yield() }
        precondition(h.messages.count == 2 && h.trace.withLock { $0.verifications == 0 })
        controller.start(.tray)
        expire()
        precondition(controller.busy)
        gate.signal()
        _ = await h.waitFor(4)
        precondition(h.trace.withLock { $0.verifications == 1 })
    }

    @MainActor static func lateReveal() async {
        let h = Harness()
        let gate = DispatchSemaphore(value: 0)
        let controller = h.controller()
        let delayed = G.Saved(partial: false, path: path, fallback: false, gaps: [],
                              helperVersion: "未涉及", verify: { [trace = h.trace] in
            trace.withLock { $0.verifications += 1 }
            gate.wait()
            return path
        })
        h.trace.withLock { $0.outcomes = [.saved(delayed), .failed(.busy, nil)] }
        controller.start(.footer)
        _ = await h.waitFor(1)
        while h.trace.withLock({ $0.verifications == 0 }) { await Task.yield() }
        let old = controller.pendingReveal!
        controller.start(.tray)
        let next = await h.waitFor(2)
        precondition(next.actions == [.dismiss] && next.path == nil && !controller.busy)
        gate.signal()
        await old.value
        precondition(h.messages.count == 2 && h.trace.withLock { $0.reveals.isEmpty })
    }
}
#endif
