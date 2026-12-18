#if !AGENT_CLI && !VERIFY_ONLY && !MENU036_TEST
import AppKit
import SwiftUI

enum Diagnostics40GUI {
    typealias P = Diagnostics40Publisher
    typealias D = Diagnostics40
    static let title = "导出诊断日志"
    static let englishTitle = "Export Diagnostic Log"
    static let busyTitle = "正在导出诊断日志…"
    static let waiting = "正在整理近期运行记录，请稍候…"
    static let scope = "日志仅包含软件与系统版本、可读取时段内的断线或失败记录及关键运行事件，缺失项会标明，不含 TeamKey、账号密码、token 等凭据与链接参数，请发给支持人员排查。"
    static let support = "点一下『导出诊断日志』，把在 Finder 里打开的那个日志文件发我。"

    enum Entry: CaseIterable { case footer, recovery, tray, help }
    enum Action: String {
        case show = "在 Finder 中显示", copy = "复制文件路径", locate = "重试打开 Finder"
        case retry = "重试导出", choose = "选择其他位置", dismiss = "知道了"
        case error = "复制错误信息", open = "打开目标文件夹", folder = "复制文件夹路径"
    }

    struct Saved: Sendable {
        let partial: Bool
        let path: String
        let fallback: Bool
        let gaps: Set<D.Gap>
        let helperVersion: String
        // Captures the original publisher receipt, including both identities and digest.
        let verify: @Sendable () -> String?
        var directory: String? = nil
    }

    enum Outcome: Sendable {
        case saved(Saved)
        case failed(P.Failure, String?)
    }

    enum Finder { case locating, shown, failed, moved }

    // Update the existing receipt in place. Recovery never presents another
    // export result, and no cached directory goes into the view model.
    final class Controls: ObservableObject {
        @Published var waiting = false
        @Published var rejected = false
    }

    struct Message {
        private let initialTitle: String
        var title: String { controls.rejected ? "未能确认导出结果" : initialTitle }
        let controls = Controls()
        private let lines: [String]
        private let buttons: [Action]
        let path: String?
        var details: [String] {
            controls.rejected ? ["无法确认原目标文件夹，未打开或复制路径。"] : lines
        }
        var actions: [Action] { controls.rejected ? [.dismiss] : buttons }
        static func uncertain(bound: Bool) -> Self {
            Self("未能确认导出结果，请检查目标文件夹", [], bound ? [.open, .folder, .dismiss] : [.dismiss])
        }

        init(_ title: String, _ details: [String], _ actions: [Action], path: String? = nil) {
            self.initialTitle = title
            self.lines = details
            self.buttons = actions
            self.path = path
        }

        static func success(_ saved: Saved, finder: Finder) -> Self {
            var lines = [String]()
            if saved.fallback { lines.append("本次已保存到应用导出文件夹。") }
            if !saved.partial && saved.helperVersion == "未涉及" {
                lines += ["后台组件版本未涉及", "本次记录的操作未调用后台组件。"]
            } else if D.validVersion(saved.helperVersion) {
                lines.append("后台组件版本 " + saved.helperVersion)
            }
            if saved.partial {
                let source: Set<D.Gap> = [.sourceMissing, .noAccess, .unknown]
                let missing = saved.helperVersion == "未知" || !saved.gaps.isDisjoint(with: source)
                if missing { lines.append("部分后台信息当前未能读取，已在日志中如实标注。") }
                if !missing || !saved.gaps.subtracting(source).isEmpty {
                    lines.append("部分近期记录因轮转、中断或记录占用未能完整保留，已在日志中如实标注。")
                }
                lines.append("仍可将此文件发给支持人员排查。")
            }
            let title = "诊断日志已导出"
            switch finder {
            case .locating: return Self(title, lines, [.copy], path: saved.path)
            case .shown: return Self(title, lines, [.show, .copy], path: saved.path)
            case .failed:
                return Self("诊断日志已导出（未能自动打开 Finder）", lines, [.copy, .locate], path: saved.path)
            case .moved:
                return Self(title, lines + ["原日志文件已不在该位置，请重新导出"], [.dismiss])
            }
        }

        static func failure(_ failure: P.Failure, directory: String?) -> Self {
            let title = "诊断日志导出失败"
            switch failure {
            case .empty:
                return Self("暂无可导出的运行记录", ["当前未找到可读的近期运行记录，未生成日志文件。请先进行一次操作后再试，或将当前界面提示截图发给支持人员排查。"], [.dismiss])
            case .busy:
                return Self("已有另一项诊断日志导出正在进行，请稍候再试", [], [.dismiss])
            case .uncertain:
                return .uncertain(bound: false)
            case .pending:
                return Self("目标文件夹存在未完成的导出临时文件，未自动覆盖，未生成新日志文件", [],
                            [.choose, .dismiss], path: directory)
            case .cleanup:
                return Self(title, ["临时文件未能移除，未生成新日志文件。"], [.choose, .dismiss], path: directory)
            case .full:
                return Self("磁盘空间不足，未能导出诊断日志", ["未生成日志文件。请释放磁盘空间后再试。"], [.retry, .dismiss])
            case .unwritable, .unavailable:
                let location = directory.map { "（" + $0 + "）" } ?? ""
                return Self("无法导出诊断日志", ["无法写入目标文件夹" + location + "，未生成日志文件。"], [.retry, .choose])
            case .unsafe:
                return Self(title, ["无法核实目录或文件，未生成日志文件。"], [.retry, .choose, .error])
            case .exhausted:
                return Self(title, ["同名文件过多，未生成日志文件。"], [.retry, .choose, .error])
            case .readTimeout:
                return Self(title, ["读取运行记录超时，未生成日志文件。"], [.retry, .dismiss])
            case .deadline:
                return Self(title, ["导出超时，未生成日志文件。"], [.retry, .error])
            case .validation:
                return Self(title, ["写入或校验失败，未生成日志文件。"], [.retry, .error])
            }
        }
    }

    typealias Publish = @Sendable (P.Destination, D.Context, P.Recorder, P.Budget) async -> Outcome
    static let publish: Publish = { destination, context, recorder, budget in
        await withCheckedContinuation { continuation in
            let publisher = P()
            publisher.publish(to: destination, context: context, recorder: recorder, budget: budget) { result in
                continuation.resume(returning: outcome(result, publisher: publisher))
            }
        }
    }

    static func outcome(_ result: P.Result, publisher: P) -> Outcome {
        guard let receipt = result.receipt else {
            return .failed(result.failure ?? .validation, result.directory)
        }
        return .saved(Saved(partial: result.status == .partial, path: receipt.path,
                            fallback: receipt.fallback, gaps: receipt.gaps,
                            helperVersion: receipt.helperVersion,
                            verify: { publisher.verifiedPath(receipt) }, directory: receipt.directory))
    }

    struct Inputs: Sendable {
        // Nonblocking snapshots only. Never read a file or wait for the writer here.
        let context: @Sendable () -> D.Context
        let recorder: @Sendable () -> P.Recorder
        let downloads: @Sendable () -> P.Destination
    }

    @MainActor struct Effects {
        var present: (Message, @escaping @MainActor (Action) -> Void) -> Void
        var hide: () -> Void
        var copy: (String) -> Void
        var choose: (@escaping @MainActor (String?) -> Void) -> Void
        var reveal: @Sendable (String) -> Bool
        var open: @Sendable (String) -> Void

        static func desktop() -> Self {
            let panel = ResultPanel()
            return Self(present: panel.present, hide: panel.hide, copy: { value in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(value, forType: .string)
            }, choose: { done in
                let picker = NSOpenPanel()
                picker.canChooseFiles = false
                picker.canChooseDirectories = true
                picker.canCreateDirectories = false
                picker.allowsMultipleSelection = false
                picker.resolvesAliases = false
                picker.beginSheetModal(for: panel.window) { response in
                    done(response == .OK ? picker.url?.path : nil)
                }
            }, reveal: { NSWorkspace.shared.selectFile($0, inFileViewerRootedAtPath: "") },
               open: { _ = NSWorkspace.shared.open(URL(fileURLWithPath: $0, isDirectory: true)) })
        }
    }

    @MainActor final class Controller: NSObject, ObservableObject, NSMenuItemValidation {
        @Published private(set) var busy = false
        var label: String { busy ? busyTitle : title }
        private let inputs: Inputs
        private let submit: Publish
        private let effects: Effects
        private weak var tray: NSMenuItem?
        private weak var help: NSMenuItem?
        private var destination: P.Destination?
        private var saved: Saved?
        private var message: Message?
        private var locating: Task<Void, Never>?
        #if DIAGNOSTICS40_GUI_UT
        var pendingReveal: Task<Void, Never>? { locating }
        var inFlight: Bool { outstanding != nil }
        private(set) var testExpiry: (() -> Void)?
        #endif
        private let now: @Sendable () -> UInt64
        typealias Sleep = @Sendable (UInt64) async throws -> Void
        private let sleep: Sleep
        private var watchdog: Task<Void, Never>?
        private var recovery: Recovery?
        #if DIAGNOSTICS40_GUI_UT
        var checking: Bool { recovery?.current != nil }
        static var recoveryOccupied: Bool { Recovery.occupied }
        func checkExpiry() { recovery?.checkExpiry() }
        #endif
        private var outstanding: Ticket?
        private final class Ticket: Sendable {}
        private var ticket = Ticket()

        init(inputs: Inputs, submit: @escaping Publish = Diagnostics40GUI.publish, effects: Effects,
             now: @escaping @Sendable () -> UInt64 = { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) },
             sleep: @escaping Sleep = { try await Task.sleep(for: .nanoseconds($0)) }) {
            self.now = now
            self.sleep = sleep
            self.inputs = inputs
            self.submit = submit
            self.effects = effects
        }

        func insertMenuItem(_ entry: Entry, in menu: NSMenu, at index: Int) {
            precondition(entry == .tray || entry == .help)
            let item = NSMenuItem(title: label, action: #selector(clicked(_:)), keyEquivalent: "")
            item.target = self
            item.isEnabled = !busy
            if entry == .tray { tray = item } else { help = item }
            menu.insertItem(item, at: index)
        }

        func validateMenuItem(_ item: NSMenuItem) -> Bool { !busy && (item === tray || item === help) }

        @objc private func clicked(_ item: NSMenuItem) {
            guard validateMenuItem(item) else { return }
            start(item === tray ? .tray : .help)
        }

        private func setBusy(_ value: Bool) {
            busy = value
            for item in [tray, help] {
                item?.title = label
                item?.isEnabled = !value
            }
        }

        func start(_ entry: Entry) { begin(nil) }

        private func begin(_ explicit: P.Destination?) {
            guard !busy else { return }
            recovery?.close()
            recovery = nil
            ticket = Ticket()
            guard outstanding == nil, !P.busy else {
                display(.failure(.busy, directory: nil))
                return
            }
            let budget = P.Budget(now: now)
            locating?.cancel()
            outstanding = ticket
            saved = nil
            message = nil
            destination = explicit
            setBusy(true)
            effects.hide()
            #if DIAGNOSTICS40_GUI_UT
            testExpiry = { [weak self, ticket] in self?.expire(ticket, budget) }
            #endif
            watchdog = Task { [weak self, ticket, sleep, inputs, submit] in
                // Arm the first interval before dispatching the worker so a
                // completed worker cannot race initial timer setup.
                var left = budget.remaining
                guard left > 0 else {
                    self?.finish(.failed(.deadline, nil), ticket, budget)
                    return
                }
                Task.detached { [weak self, inputs, submit, ticket] in
                    let target = explicit ?? inputs.downloads()
                    let context = inputs.context()
                    let snapshot = inputs.recorder()
                    let recorder: P.Recorder
                    switch snapshot {
                    case .exportOnly: recorder = .unavailable(.unknown)
                    default: recorder = snapshot
                    }
                    let outcome: Outcome = budget.readExpired ? .failed(.readTimeout, nil)
                        : await submit(target, context, recorder, budget)
                    if case .failed(.unsafe, _) = outcome { budget.revoke() }
                    await self?.finish(outcome, ticket, budget)
                }
                while !Task.isCancelled, self?.ticket === ticket, self?.busy == true {
                    do { try await sleep(left) }
                    catch { return }
                    guard !Task.isCancelled else { return }
                    left = budget.remaining
                    if left == 0 {
                        self?.expire(ticket, budget)
                        return
                    }
                }
            }
        }

        private func expire(_ request: Ticket, _ budget: P.Budget) {
            guard request === ticket, busy, budget.expired else { return }
            setBusy(false)
            presentUncertain(budget)
        }

        private func finish(_ outcome: Outcome, _ request: Ticket, _ budget: P.Budget) {
            if outstanding === request { outstanding = nil }
            guard request === ticket, busy else { return }
            watchdog?.cancel()
            if budget.expired { expire(request, budget); return }
            setBusy(false)
            switch outcome {
            case .failed(.uncertain, _):
                presentUncertain(budget)
            case .failed(let failure, let folder):
                display(.failure(failure, directory: folder))
            case .saved(let result):
                saved = result
                locate(result)
            }
        }

        private func presentUncertain(_ budget: P.Budget) {
            let request = Recovery(budget: budget, now: now, sleep: sleep) { [weak self, ticket] action, path in
                guard let self, self.ticket === ticket, !budget.revoked else { return }
                if action == .open { self.effects.open(path) }
                else { self.effects.copy(path) }
                if self.ticket === ticket { self.dismiss() }
            }
            recovery = request
            let receipt = request.prepare()
            display(receipt)
            request.start()
        }

        private func dismiss() {
            ticket = Ticket()
            recovery?.close()
            recovery = nil
            message = nil
            saved = nil
            effects.hide()
        }

        private func locate(_ result: Saved) {
            display(.success(result, finder: .locating))
            locating = Task.detached { [weak self, ticket, reveal = effects.reveal] in
                let path = result.verify()
                guard !Task.isCancelled else { return }
                let state: Finder
                if let path, path.utf8.elementsEqual(result.path.utf8) {
                    state = reveal(path) ? .shown : .failed
                } else { state = .moved }
                await self?.located(result, state, ticket)
            }
        }

        private func located(_ result: Saved, _ state: Finder, _ request: Ticket) {
            guard request === ticket else { return }
            display(.success(result, finder: state))
        }

        private func display(_ value: Message) {
            message = value
            effects.present(value) { [weak self, ticket] action in
                guard let self, self.ticket === ticket, self.message?.actions.contains(action) == true else { return }
                self.perform(action, value)
            }
        }

        private func perform(_ action: Action, _ value: Message) {
            switch action {
            case .dismiss:
                dismiss()
            case .retry: begin(destination)
            case .choose:
                effects.choose { [weak self, ticket] path in
                    guard let self, self.ticket === ticket, let path else { return }
                    self.begin(.directory(path))
                }
            case .copy:
                if let path = value.path { effects.copy(path) }
            case .error: effects.copy(([value.title] + value.details).joined(separator: "\n"))
            case .open, .folder:
                recovery?.click(action)
            case .show, .locate:
                if let saved { locate(saved) }
            }
        }
    }

    @MainActor private final class Recovery {
        final class Check: Sendable {
            let action: Action?
            let start: UInt64
            init(_ action: Action?, _ start: UInt64) {
                self.action = action
                self.start = start
            }
            func remaining(_ now: UInt64) -> UInt64 {
                let limit: UInt64 = 2_000_000_000
                return limit - min(limit, now &- start)
            }
        }

        // Only the returning worker can free the physical slot. Closing the
        // receipt or firing a deadline invalidates logical work immediately.
        private static var physical: Check?
        static var occupied: Bool { physical != nil }
        private(set) var current: Check?
        private var pending: Check?
        private var timer: Task<Void, Never>?
        private let budget: P.Budget
        private let now: @Sendable () -> UInt64
        private let sleep: Controller.Sleep
        private let perform: (Action, String) -> Void
        private var controls: Controls?
        private var folder: P.Folder?
        private var closed = false
        private var submitting = false

        init(budget: P.Budget, now: @escaping @Sendable () -> UInt64,
             sleep: @escaping Controller.Sleep, perform: @escaping (Action, String) -> Void) {
            self.budget = budget
            self.now = now
            self.sleep = sleep
            self.perform = perform
        }

        func prepare() -> Message {
            let initial = Check(nil, now())
            folder = budget.sealRecovery { [weak self] in
                Task { @MainActor [weak self] in self?.reject() }
            }
            let value = Message.uncertain(bound: folder != nil)
            controls = value.controls
            if folder != nil {
                if Self.occupied { reject() }
                else { current = initial }
            }
            return value
        }

        func start() {
            if let current { launch(current) }
        }

        func click(_ action: Action) {
            guard !closed, !submitting, folder != nil, pending == nil, current?.action == nil else { return }
            let check = Check(action, now())
            guard !budget.revoked else { reject(); return }
            controls?.waiting = true
            if current != nil { pending = check }
            else { launch(check) }
        }

        private func launch(_ check: Check) {
            guard !closed, let folder, !budget.revoked, !Self.occupied,
                  check.remaining(now()) > 0 else { reject(); return }
            current = check
            Self.physical = check
            timer = Task { [weak self, now, sleep] in
                while !Task.isCancelled, self?.current === check {
                    let left = check.remaining(now())
                    if left == 0 { self?.reject(); return }
                    do { try await sleep(left) }
                    catch { if !Task.isCancelled { self?.reject() }; return }
                }
            }
            Task.detached { [weak self, budget, now] in
                let allowed: @Sendable () -> Bool = { !budget.revoked && check.remaining(now()) > 0 }
                let valid = allowed() && folder.verify(allowed)
                await Self.returned(check, valid, self)
            }
        }

        private static func returned(_ check: Check, _ valid: Bool, _ owner: Recovery?) {
            guard physical === check else { return }
            physical = nil
            guard let owner, owner.current === check, !owner.closed else { return }
            owner.timer?.cancel()
            owner.current = nil
            guard valid, let folder = owner.folder, check.remaining(owner.now()) > 0,
                  !owner.budget.revoked else { owner.reject(); return }
            if let action = check.action {
                owner.submitting = true
                owner.perform(action, folder.path)
            } else if let next = owner.pending {
                owner.pending = nil
                owner.launch(next)
            }
        }

        #if DIAGNOSTICS40_GUI_UT
        func checkExpiry() {
            if let current, current.remaining(now()) == 0 { reject() }
        }
        #endif

        private func reject() {
            guard !closed else { return }
            controls?.rejected = true
            close()
        }

        func close() {
            closed = true
            timer?.cancel()
            pending = nil
            current = nil
            folder = nil
            budget.revoke()
        }
    }

    @MainActor struct ExportButton: View {
        @ObservedObject var controller: Controller
        let entry: Entry

        var body: some View {
            Button(controller.label) { controller.start(entry) }
                .disabled(controller.busy)
                .help(support)
        }
    }

    @MainActor struct Footer: View {
        @ObservedObject var controller: Controller
        let entry: Entry

        var body: some View {
            VStack(spacing: 6) {
                ExportButton(controller: controller, entry: entry)
                if controller.busy { Text(waiting).font(.callout) }
                Text(scope).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 12)
        }
    }

    @MainActor private struct ResultView: View {
        let message: Message
        @ObservedObject var controls: Controls
        let act: @MainActor (Action) -> Void
        var body: some View {
            VStack(alignment: .leading, spacing: 12) {
                Text(verbatim: message.title).font(.headline).accessibilityAddTraits(.isHeader)
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        if let path = message.path { Text(verbatim: path).font(.body.monospaced()) }
                        ForEach(message.details, id: \.self) { Text(verbatim: $0) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                }
                HStack {
                    ForEach(message.actions, id: \.self) { action in
                        Button(action.rawValue) { act(action) }
                            .disabled(controls.waiting && action != .dismiss)
                    }
                }
            }
            .padding(18)
        }
    }

    // A lightweight nonmodal receipt even when no main window or notifications are available.
    @MainActor private final class ResultPanel: NSObject, NSWindowDelegate {
        private var onClose: (() -> Void)?
        func windowWillClose(_ notification: Notification) { onClose?() }
        let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 500, height: 256),
                                    styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: true)
        override init() {
            super.init()
            window.delegate = self
            window.title = title
            window.isReleasedWhenClosed = false
            window.hidesOnDeactivate = false
            window.contentMinSize = NSSize(width: 460, height: 220)
            window.center()
        }

        func hide() {
            onClose = nil
            if let picker = window.attachedSheet { window.endSheet(picker, returnCode: .cancel) }
            window.orderOut(nil)
        }

        func present(_ message: Message, act: @escaping @MainActor (Action) -> Void) {
            onClose = { act(.dismiss) }
            window.contentView = NSHostingView(rootView: ResultView(message: message, controls: message.controls, act: act))
            // Updating the buttons after Finder accepted a request should not
            // steal focus back from Finder or reopen a dismissed receipt.
            guard !message.actions.contains(.show) else { return }
            if message.actions != [.copy] { NSApp.activate(ignoringOtherApps: true) }
            window.makeKeyAndOrderFront(nil)
            window.orderFrontRegardless()
        }
    }
}
#endif
