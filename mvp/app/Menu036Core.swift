// Shared value semantics for the main window, menu and headless tests.
// Intentionally standard-library only. No framework imports or action closures.

enum TeamKeyStatus: Equatable {
    case loading
    case missing
    case invalid
    case validUnknownExpiry
    case validUntil(String) // YYYY-MM-DD in original timezone
    case expired

    var isUsable: Bool {
        switch self {
        case .validUnknownExpiry, .validUntil: return true
        default: return false
        }
    }
}

// All-service preflight is independent of the connected-session dynamic watcher.
enum MenuProxyState: String {
    case off, on, unknown

    var blocker: String? {
        switch self {
        case .off: return nil
        case .on: return "系统代理已开启。关闭后不会自动恢复。如需开启，请前往系统设置或对应软件。"
        case .unknown: return "系统代理状态未知，请核对系统设置后重新检查。"
        }
    }
}

enum LiveProxy: Equatable {
    case off, enabled, unknown, otherService

    var notice: String? {
        switch self {
        case .off: return nil
        case .enabled: return "系统代理已开启，应用路径待确认。"
        case .unknown: return "系统代理状态未知，暂时无法确认应用的连接路径。"
        case .otherService: return "其他网络服务配置了代理，切换网络后请复核。"
        }
    }
}

struct MainWindowPresentation: Equatable {
    enum HeroIcon: Equatable {
        case idle
        case busy
        case connected
        case warning
    }

    enum CTAStyle: Equatable {
        case prominent
        case secondary
        case disabled
    }

    enum CTAAction: Equatable {
        case none
        case connect
        case disconnect
        case importTeamKey
        case disableSystemProxy
        case refreshProxy
    }

    let icon: HeroIcon
    let title: String
    private(set) var hint: String?
    private(set) var recentFailure: String? = nil
    let exitText: String
    let keyPrimaryText: String
    let keySecondaryText: String?
    let keyIsAlert: Bool
    let showInlineReplaceKey: Bool
    let ctaTitle: String
    let ctaStyle: CTAStyle
    let ctaAction: CTAAction
    let ctaDisabled: Bool

    static func verifiedExit(region: String?) -> String {
        region.map { "\($0) · 连接时已验证" } ?? "连接时已验证"
    }

    var announcementText: String {
        if let hint, !hint.isEmpty {
            return "\(title)。\(hint)"
        }
        return "\(title)，出口\(exitText)"
    }

    static func keyDisplay(for status: TeamKeyStatus) -> (primary: String, secondary: String?, isAlert: Bool) {
        switch status {
        case .loading:
            return ("正在确认", nil, false)
        case .missing:
            return ("未导入", nil, false)
        case .invalid:
            return ("无法验证", nil, true)
        case .validUnknownExpiry:
            return ("可用", "· 有效期未知", false)
        case .validUntil(let dateLabel):
            return ("可用", "· 至 \(dateLabel)", false)
        case .expired:
            return ("已过期", nil, true)
        }
    }

    static func resolve(
        phase: MenuInputs.Phase,
        teamKeyStatus: TeamKeyStatus,
        proxyState: MenuProxyState,
        cliSessionActive: Bool,
        hasForeignHalfRoute: Bool,
        hasConflictingTun: Bool,
        hasLegacyServiceWarning: Bool,
        hasTailscaleDNSWarning: Bool,
        transientNotice: String?,
        liveProxy: LiveProxy? = nil,
        failure: MenuInputs.AttemptFailure? = nil
    ) -> MainWindowPresentation {
        var view = base(phase: phase, teamKeyStatus: teamKeyStatus, proxyState: proxyState,
                        cliSessionActive: cliSessionActive, hasForeignHalfRoute: hasForeignHalfRoute,
                        hasConflictingTun: hasConflictingTun, hasLegacyServiceWarning: hasLegacyServiceWarning,
                        hasTailscaleDNSWarning: hasTailscaleDNSWarning, transientNotice: transientNotice,
                        liveProxy: liveProxy)
        guard !phase.isBusy else { return view }
        if phase.isConnected {
            // A cancelled manual stop can leave the verified session active.
            if let failure, failure.duringDisconnect {
                let notice = failure.message(disconnected: false)
                view.hint = (liveProxy ?? .unknown).notice.map { $0 + notice } ?? notice
                view.recentFailure = view.hint
            }
            return view
        }
        let current: MenuInputs.AttemptFailure
        if let failure { current = failure }
        else if case .connectFailed(let kind) = phase { current = .init(kind) }
        else { return view }

        // Keep the original recovery and blocker actions, including their instructions.
        let needsCleanup = phase.isRecovery || current.cleanup == .unconfirmed
        let message = current.message(disconnected: !needsCleanup && current.cleanup == .confirmed)
        let prior = view.hint ?? ""
        if phase.isRecovery {
            view.hint = prior + message
        } else {
            let warning = needsCleanup ? "清理结果未确认。" : ""
            let blocked = cliSessionActive || !teamKeyStatus.isUsable || proxyState != .off
            view.hint = warning + message + (blocked || hasForeignHalfRoute || hasConflictingTun ? prior : "")
        }
        view.recentFailure = view.hint
        return view
    }

    private static func base(
        phase: MenuInputs.Phase, teamKeyStatus: TeamKeyStatus, proxyState: MenuProxyState,
        cliSessionActive: Bool, hasForeignHalfRoute: Bool, hasConflictingTun: Bool,
        hasLegacyServiceWarning: Bool, hasTailscaleDNSWarning: Bool,
        transientNotice: String?, liveProxy: LiveProxy?
    ) -> MainWindowPresentation {
        let keyDisp = keyDisplay(for: teamKeyStatus)

        // Priority 1: Current cleanup / disconnect failure & residual state.
        // Never allow key expiry/invalidity to obscure disconnect/cleanup.
        switch phase {
        case .disconnectFailed:
            return MainWindowPresentation(
                icon: .warning,
                title: "断开失败",
                hint: "上次连接可能仍在运行。请再次断开。" + (proxyState == .unknown ? "系统代理状态未知。" : ""),
                exitText: "无法确认",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "重试断开",
                ctaStyle: .prominent,
                ctaAction: .disconnect,
                ctaDisabled: false
            )
        case .needsDisconnect:
            return MainWindowPresentation(
                icon: .warning,
                title: "需要断开",
                hint: "上次连接可能仍在运行。请先断开。" + (proxyState == .unknown ? "系统代理状态未知。" : ""),
                exitText: "无法确认",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "断开连接",
                ctaStyle: .prominent,
                ctaAction: .disconnect,
                ctaDisabled: false
            )

        // Priority 2: In-progress operations.
        case .checkingStatus:
            return MainWindowPresentation(
                icon: .busy,
                title: "正在确认…",
                hint: nil,
                exitText: "正在确认",
                keyPrimaryText: "正在确认",
                keySecondaryText: nil,
                keyIsAlert: false,
                showInlineReplaceKey: false,
                ctaTitle: "正在确认…",
                ctaStyle: .disabled,
                ctaAction: .none,
                ctaDisabled: true
            )
        case .connecting(let stage):
            return MainWindowPresentation(
                icon: .busy,
                title: "连接中…",
                hint: nil,
                exitText: stage == .waitingAuthorization ? "等待授权" : "正在验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "连接中…",
                ctaStyle: .disabled,
                ctaAction: .none,
                ctaDisabled: true
            )
        case .rollingBack:
            return MainWindowPresentation(
                icon: .busy,
                title: "正在断开…",
                hint: "无法确认出口，正在断开。",
                exitText: "无法确认",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "断开中…",
                ctaStyle: .disabled,
                ctaAction: .none,
                ctaDisabled: true
            )
        case .disconnecting:
            return MainWindowPresentation(
                icon: .busy,
                title: "断开中…",
                hint: nil,
                exitText: "正在断开",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "断开中…",
                ctaStyle: .disabled,
                ctaAction: .none,
                ctaDisabled: true
            )

        // Priority 3: Verified connected session.
        // Key status changes during an active session must NOT steal Disconnect.
        case .connected(_, let region):
            let observed = liveProxy ?? .unknown
            let exitLabel = Self.verifiedExit(region: region)
            return MainWindowPresentation(
                icon: observed != .off ? .warning : .connected,
                title: "已连接",
                hint: observed.notice ?? transientNotice,
                exitText: exitLabel,
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: true,
                ctaTitle: "断开连接",
                ctaStyle: .secondary,
                ctaAction: .disconnect,
                ctaDisabled: false
            )

        case .idle, .connectFailed:
            break
        }

        // Priority 4: Blocking reasons (when idle or after rolled-back connect failure).
        if cliSessionActive {
            return MainWindowPresentation(
                icon: .idle,
                title: "未连接",
                hint: "连接由终端启动，请在终端断开。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "连接",
                ctaStyle: .disabled,
                ctaAction: .none,
                ctaDisabled: true
            )
        }

        switch teamKeyStatus {
        case .missing:
            return MainWindowPresentation(
                icon: .idle,
                title: "未连接",
                hint: "请选择团队发给你的密钥文件。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "导入 .teamkey…",
                ctaStyle: .prominent,
                ctaAction: .importTeamKey,
                ctaDisabled: false
            )
        case .invalid:
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: "无法验证这个文件，请重新选择团队提供的密钥。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "导入 .teamkey…",
                ctaStyle: .prominent,
                ctaAction: .importTeamKey,
                ctaDisabled: false
            )
        case .expired:
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: "团队密钥已过期，请向管理员获取新文件。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "更换密钥…",
                ctaStyle: .prominent,
                ctaAction: .importTeamKey,
                ctaDisabled: false
            )
        case .loading, .validUnknownExpiry, .validUntil:
            break
        }

        if let blocker = proxyState.blocker {
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: blocker,
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: proxyState == .on ? "关闭系统代理" : "重新检查代理",
                ctaStyle: .prominent,
                ctaAction: proxyState == .on ? .disableSystemProxy : .refreshProxy,
                ctaDisabled: false
            )
        }

        if case .connectFailed = phase {
            return MainWindowPresentation(
                icon: .warning,
                title: "连接失败",
                hint: nil,
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "重试连接",
                ctaStyle: .prominent,
                ctaAction: .connect,
                ctaDisabled: false
            )
        }

        if hasConflictingTun || hasForeignHalfRoute {
            let conflictHint = hasConflictingTun
                ? "请先断开其他 VPN，再连接。"
                : "检测到冲突路由，请先断开其他 VPN 或清理后再连接。"
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: conflictHint,
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "连接",
                ctaStyle: .prominent,
                ctaAction: .connect,
                ctaDisabled: false
            )
        }

        // Priority 5: General advisories or clean ready state.
        let advisory: String?
        if let notice = transientNotice, !notice.isEmpty {
            advisory = notice
        } else if hasLegacyServiceWarning {
            advisory = "旧版服务可能影响连接，请先退出旧版。"
        } else if hasTailscaleDNSWarning {
            advisory = "系统 DNS 可能绕过连接，请先检查网络设置。"
        } else {
            advisory = nil
        }

        return MainWindowPresentation(
            icon: .idle,
            title: "未连接",
            hint: advisory,
            exitText: "尚未验证",
            keyPrimaryText: keyDisp.primary,
            keySecondaryText: keyDisp.secondary,
            keyIsAlert: keyDisp.isAlert,
            showInlineReplaceKey: teamKeyStatus.isUsable,
            ctaTitle: "连接",
            ctaStyle: .prominent,
            ctaAction: .connect,
            ctaDisabled: false
        )
    }
}

struct StatusBarPresentation: Equatable {
    enum Icon: String, CaseIterable {
        case checking = "CheckingTemplate"
        case connecting = "ConnectingTemplate"
        case disconnecting = "DisconnectingTemplate"
        case paused = "PausedTemplate"
        case unconfirmed = "UnconfirmedTemplate"
        case connected = "ConnectedTemplate"
        case warning = "WarningTemplate"
        case idle = "IdleTemplate"
    }
    enum Action { case connect, disconnect }

    let icon: Icon
    let title: String
    let reason: String?
    let primaryTitle: String
    let action: Action?
    let canOpenWindow: Bool
    let canStartAction: Bool
    var canQuit: Bool { canOpenWindow }
    let epoch: UInt64

    var accessibilityLabel: String { "Claude Guard MVP，" + title }
    var toolTip: String { accessibilityLabel + (reason.map { "。" + $0 } ?? "") }
}

struct MenuInputs: Equatable {
    enum ConnectStage: Equatable {
        case waitingAuthorization
        case verifying
    }

    enum ConnectFailureKind: Equatable {
        case timeout
        case exitMismatch
        case startFailed, preflight, configuration, validation, cancelled, authorization, handoff, protection
    }

    struct AttemptFailure: Equatable {
        enum Cleanup { case none, unconfirmed, confirmed }
        let kind: ConnectFailureKind
        let cleanup: Cleanup
        let duringDisconnect: Bool

        init(_ kind: ConnectFailureKind, cleanup: Cleanup = .none, duringDisconnect: Bool = false) {
            self.kind = kind
            self.cleanup = cleanup
            self.duringDisconnect = duringDisconnect
        }

        func message(disconnected: Bool) -> String {
            let stage: String
            switch kind {
            case .preflight: return "启动前检查未通过，尚未核验出口。"
            case .configuration: return "配置生成失败，尚未核验出口。"
            case .validation: return "配置校验失败，尚未核验出口。"
            case .cancelled: return duringDisconnect ? "已取消授权。" : "已取消授权，尚未核验出口。"
            case .authorization: return duringDisconnect ? "授权结果未确认。" : "授权结果未确认，尚未核验出口。"
            case .startFailed: return "隧道启动失败，授权结果未确认，尚未核验出口。"
            case .handoff: return "隧道交接失败，尚未核验出口。"
            case .timeout: stage = "出口核验超时"
            case .exitMismatch: stage = "出口与预期不符"
            case .protection: stage = "保护检查未通过"
            }
            return stage + (disconnected ? "，已断开。请重试。" : "。")
        }
    }

    enum Phase: Equatable {
        case checkingStatus
        case idle
        case connecting(ConnectStage)
        case connected(ip: String, region: String?)
        case rollingBack
        case disconnecting
        case connectFailed(ConnectFailureKind)
        case needsDisconnect
        case disconnectFailed

        var text: String {
            switch self {
            case .checkingStatus: return "正在确认…"
            case .idle: return "未连接"
            case .connecting: return "连接中…"
            case .connected: return "已连接"
            case .rollingBack: return "正在断开…"
            case .disconnecting: return "断开中…"
            case .connectFailed: return "连接失败"
            case .needsDisconnect: return "需要断开"
            case .disconnectFailed: return "断开失败"
            }
        }

        var isConnected: Bool { if case .connected = self { return true }; return false }
        var isBusy: Bool {
            switch self {
            case .checkingStatus, .connecting, .rollingBack, .disconnecting: return true
            default: return false
            }
        }
        var isRecovery: Bool {
            switch self {
            case .needsDisconnect, .disconnectFailed: return true
            default: return false
            }
        }
    }

    var phase: Phase
    var teamKeyStatus: TeamKeyStatus
    var proxyState: MenuProxyState
    var cliSessionActive: Bool
    var hasForeignHalfRoute: Bool
    var tunConflict: String?
    var hasLegacyServiceWarning: Bool
    var hasTailscaleDNSWarning: Bool
    var transientNotice: String?
    var exitCheckBusy: Bool
    var quickCheckBusy: Bool
    var quitDialog: Bool
    var isTerminating: Bool
    var refreshing = false
    var liveProxy: LiveProxy? = nil
    var failure: AttemptFailure? = nil

    var main: MainWindowPresentation {
        MainWindowPresentation.resolve(
            phase: phase,
            teamKeyStatus: teamKeyStatus,
            proxyState: proxyState,
            cliSessionActive: cliSessionActive,
            hasForeignHalfRoute: hasForeignHalfRoute,
            hasConflictingTun: tunConflict != nil,
            hasLegacyServiceWarning: hasLegacyServiceWarning,
            hasTailscaleDNSWarning: hasTailscaleDNSWarning,
            transientNotice: transientNotice,
            liveProxy: liveProxy, failure: failure
        )
    }

    func allowsPrimary(_ binding: StatusBarPresentation) -> Bool {
        guard binding.canStartAction, !main.ctaDisabled else { return false }
        switch main.ctaAction {
        case .connect: return binding.action == .connect
        case .disconnect: return binding.action == .disconnect
        case .importTeamKey, .disableSystemProxy, .refreshProxy: return true
        case .none: return false
        }
    }

    fileprivate func project(epoch: UInt64, locked: Bool) -> StatusBarPresentation {
        let main = self.main
        let canOpenWindow = !quitDialog && !isTerminating
        let blocked = phase.isBusy || exitCheckBusy || quickCheckBusy || !canOpenWindow
            || refreshing || locked
        let icon: StatusBarPresentation.Icon
        var title = main.title
        var reason: String?
        var action: StatusBarPresentation.Action?
        let disconnect = main.ctaAction == .disconnect && !main.ctaDisabled
        // Never echo free-form hints, key labels, IPs or region strings.
        switch phase {
        case .checkingStatus: icon = .checking
        case .connecting: icon = .connecting
        case .rollingBack, .disconnecting: icon = .disconnecting
        case .connected, .needsDisconnect, .disconnectFailed, .idle, .connectFailed:
            if cliSessionActive {
                icon = .paused
                title = "连接由终端管理"
                reason = phase.isRecovery || phase.isConnected ? "请在终端断开。图形界面清理仍未确认。" : "请在终端断开。"
            } else if phase.isRecovery {
                icon = .unconfirmed
                reason = "上次连接可能仍在运行。" + (proxyState == .unknown ? "系统代理状态未知。" : "")
                if disconnect { action = .disconnect }
            } else if case .connected(_, let region) = phase {
                // Only the known display name from regionDisplayName may appear in the menu.
                title = region == "新加坡" ? "已连接 · 新加坡出口在连接时已验证" : "已连接 · 出口在连接时已验证"
                let observed = liveProxy ?? .unknown
                if let notice = observed.notice {
                    icon = observed == .enabled ? .warning : .unconfirmed
                    reason = notice
                } else {
                    icon = .connected
                }
                if disconnect { action = .disconnect }
            } else if !teamKeyStatus.isUsable {
                icon = .warning
                reason = "请在主窗口确认团队密钥。"
            } else if proxyState != .off {
                icon = .warning
                reason = proxyState == .unknown ? proxyState.blocker : "请在主窗口核查代理状态。"
            } else if tunConflict != nil || hasForeignHalfRoute {
                icon = .warning
                reason = "请在主窗口检查网络冲突。"
            } else {
                // Advisories must not remove an otherwise valid connect/retry CTA.
                let advisory = hasLegacyServiceWarning ? "旧版服务可能影响连接，请先退出旧版。"
                    : (hasTailscaleDNSWarning ? "系统 DNS 可能绕过连接，请先检查网络设置。" : nil)
                icon = main.icon == .idle && advisory == nil ? .idle : .warning
                reason = main.icon != .idle || transientNotice?.isEmpty == false
                    ? "请在主窗口查看详情。" : advisory
            }
            if teamKeyStatus.isUsable && !cliSessionActive && proxyState == .off &&
                main.ctaAction == .connect && !main.ctaDisabled {
                // Preserve build 20's advisory CTA. The original preflight still runs.
                action = .connect
            }
        }
        if cliSessionActive, phase.isConnected, let notice = (liveProxy ?? .unknown).notice {
            reason = notice + (reason ?? "")
        }
        let showPrimary = main.ctaAction == .connect || main.ctaAction == .disconnect
            || phase.isBusy || phase.isRecovery || (cliSessionActive && phase.isConnected)
        let primaryTitle = cliSessionActive && (phase.isConnected || phase.isRecovery) ? "由终端管理" : (showPrimary ? main.ctaTitle : "连接")
        return StatusBarPresentation(icon: icon, title: title, reason: reason,
                                     primaryTitle: primaryTitle, action: blocked ? nil : action,
                                     canOpenWindow: canOpenWindow, canStartAction: !blocked, epoch: epoch)
    }
}

// Per-model ownership. The ticket stays live until the async caller finishes,
// even when an intervening write invalidates its authority to start.
struct MenuState {
    struct Ticket: Equatable {
        fileprivate let epoch: UInt64
        fileprivate let action: StatusBarPresentation.Action
    }

    private(set) var epoch: UInt64 = 0
    private var active: Ticket?
    private var claimed = false
    var dispatching: Bool { active != nil }

    @discardableResult
    mutating func observe<T: Equatable>(_ old: T, _ new: T) -> Bool {
        guard old != new else { return false }
        epoch += 1
        return true
    }

    // Material may change without a different path or expiry. Never retain it here.
    mutating func keyReplaced() { epoch += 1 }

    func project(_ inputs: MenuInputs) -> StatusBarPresentation {
        inputs.project(epoch: epoch, locked: dispatching)
    }

    mutating func reserve(_ binding: StatusBarPresentation?, inputs: MenuInputs) -> Ticket? {
        guard !dispatching, let binding, binding == project(inputs),
              let action = binding.action else { return nil }
        epoch += 1
        let ticket = Ticket(epoch: epoch, action: action)
        active = ticket
        claimed = false
        return ticket
    }

    mutating func claim(_ ticket: Ticket, inputs: MenuInputs) -> StatusBarPresentation.Action? {
        guard active == ticket, !claimed, epoch == ticket.epoch,
              inputs.project(epoch: epoch, locked: false).action == ticket.action else { return nil }
        claimed = true
        return ticket.action
    }

    // Also used for cancellation before claim. A retired ticket cannot unlock a later dispatch.
    @discardableResult
    mutating func finish(_ ticket: Ticket) -> Bool {
        guard active == ticket else { return false }
        active = nil
        claimed = false
        epoch += 1
        return true
    }
}

// Per-view state. Dequeue before rendering so an invalidation during rendering
// can schedule a follow-up without synchronous recursion.
struct MenuRendering {
    enum Row { case primary, open, quit }
    private(set) var rendered: StatusBarPresentation?
    private var pending = false

    mutating func schedule() -> Bool {
        guard !pending else { return false }
        pending = true
        return true
    }

    mutating func dequeue() { pending = false }

    mutating func apply(_ next: StatusBarPresentation) -> Bool {
        guard rendered != next else { return false }
        rendered = next
        return true
    }

    func allows(_ row: Row, enabled: Bool, live: StatusBarPresentation) -> Bool {
        guard enabled, rendered == live else { return false }
        switch row {
        case .primary: return live.action != nil
        case .open: return live.canOpenWindow
        case .quit: return live.canQuit
        }
    }
}
