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
        case restoreSystemProxy
    }

    let icon: HeroIcon
    let title: String
    let hint: String?
    let exitText: String
    let keyPrimaryText: String
    let keySecondaryText: String?
    let keyIsAlert: Bool
    let showInlineReplaceKey: Bool
    let ctaTitle: String
    let ctaStyle: CTAStyle
    let ctaAction: CTAAction
    let ctaDisabled: Bool
    let showSecondaryRestoreProxy: Bool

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
        proxyAnyServiceEnabled: Bool,
        hasProxyBackup: Bool,
        proxyRestoreFailed: Bool,
        cliSessionActive: Bool,
        hasForeignHalfRoute: Bool,
        hasConflictingTun: Bool,
        hasLegacyServiceWarning: Bool,
        hasTailscaleDNSWarning: Bool,
        transientNotice: String?
    ) -> MainWindowPresentation {
        let keyDisp = keyDisplay(for: teamKeyStatus)

        if cliSessionActive && (phase.isRecovery || phase.isConnected) {
            return MainWindowPresentation(
                icon: .warning, title: "连接由终端管理",
                hint: "请在终端断开。上次图形界面连接的清理仍未确认。",
                exitText: "无法确认", keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary, keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false, ctaTitle: "由终端管理",
                ctaStyle: .disabled, ctaAction: .none, ctaDisabled: true,
                showSecondaryRestoreProxy: false
            )
        }

        // Priority 1: Current cleanup / disconnect failure & residual state.
        // Never allow key expiry/invalidity to obscure disconnect/cleanup.
        switch phase {
        case .disconnectFailed:
            return MainWindowPresentation(
                icon: .warning,
                title: "断开失败",
                hint: "上次连接可能仍在运行。请再次断开。",
                exitText: "无法确认",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "重试断开",
                ctaStyle: .prominent,
                ctaAction: .disconnect,
                ctaDisabled: false,
                showSecondaryRestoreProxy: false
            )
        case .needsDisconnect:
            return MainWindowPresentation(
                icon: .warning,
                title: "需要断开",
                hint: "上次连接可能仍在运行。请先断开。",
                exitText: "无法确认",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: false,
                ctaTitle: "断开连接",
                ctaStyle: .prominent,
                ctaAction: .disconnect,
                ctaDisabled: false,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: true,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: true,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: true,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: true,
                showSecondaryRestoreProxy: false
            )

        // Priority 3: Verified connected session.
        // Key status changes during an active session must NOT steal Disconnect.
        case .connected(_, let region):
            let unconfirmed = proxyAnyServiceEnabled || proxyRestoreFailed
            let exitLabel = region.map { "\($0) · 已验证" } ?? "已验证"
            return MainWindowPresentation(
                icon: unconfirmed ? .warning : .connected,
                title: unconfirmed ? "连接状态待确认" : "已连接",
                hint: unconfirmed ? "请核查系统代理状态。" : transientNotice,
                exitText: unconfirmed ? "无法确认" : exitLabel,
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: true,
                ctaTitle: "断开连接",
                ctaStyle: .secondary,
                ctaAction: .disconnect,
                ctaDisabled: false,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: true,
                showSecondaryRestoreProxy: false
            )
        }

        if proxyRestoreFailed && hasProxyBackup {
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: "连接已断开，系统代理未恢复。请重试恢复。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "恢复系统代理",
                ctaStyle: .prominent,
                ctaAction: .restoreSystemProxy,
                ctaDisabled: false,
                showSecondaryRestoreProxy: false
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
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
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
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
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
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
            )
        case .loading, .validUnknownExpiry, .validUntil:
            break
        }

        if proxyAnyServiceEnabled {
            return MainWindowPresentation(
                icon: .warning,
                title: "未连接",
                hint: "系统代理已开启。请先关闭，断开时会尝试恢复。",
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "关闭系统代理",
                ctaStyle: .prominent,
                ctaAction: .disableSystemProxy,
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
            )
        }

        if case .connectFailed(let kind) = phase {
            let hintText: String
            switch kind {
            case .timeout:
                hintText = "未能确认出口，已断开。请检查网络后重试。"
            case .exitMismatch:
                hintText = "出口与预期不符，已断开。请重试。"
            case .startFailed:
                hintText = "未能确认出口，已断开。请检查网络后重试。"
            }
            return MainWindowPresentation(
                icon: .warning,
                title: "连接失败",
                hint: hintText,
                exitText: "尚未验证",
                keyPrimaryText: keyDisp.primary,
                keySecondaryText: keyDisp.secondary,
                keyIsAlert: keyDisp.isAlert,
                showInlineReplaceKey: teamKeyStatus.isUsable,
                ctaTitle: "重试连接",
                ctaStyle: .prominent,
                ctaAction: .connect,
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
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
                ctaDisabled: false,
                showSecondaryRestoreProxy: hasProxyBackup
            )
        }

        // Priority 5: General advisories or clean ready state.
        let advisory: String?
        if proxyRestoreFailed {
            advisory = "请在系统设置中检查网络代理。"
        } else if let notice = transientNotice, !notice.isEmpty {
            advisory = notice
        } else if hasLegacyServiceWarning {
            advisory = "旧版服务可能影响连接，请先退出旧版。"
        } else if hasTailscaleDNSWarning {
            advisory = "系统 DNS 可能绕过连接，请先检查网络设置。"
        } else {
            advisory = nil
        }

        return MainWindowPresentation(
            icon: proxyRestoreFailed ? .warning : .idle,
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
            ctaDisabled: false,
            showSecondaryRestoreProxy: hasProxyBackup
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
    var canQuit: Bool { canStartAction }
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
        case startFailed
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
    var proxyAnyServiceEnabled = false
    var hasProxyBackup = false
    var proxyRestoreFailed = false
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

    var main: MainWindowPresentation {
        MainWindowPresentation.resolve(
            phase: phase,
            teamKeyStatus: teamKeyStatus,
            proxyAnyServiceEnabled: proxyAnyServiceEnabled,
            hasProxyBackup: hasProxyBackup,
            proxyRestoreFailed: proxyRestoreFailed,
            cliSessionActive: cliSessionActive,
            hasForeignHalfRoute: hasForeignHalfRoute,
            hasConflictingTun: tunConflict != nil,
            hasLegacyServiceWarning: hasLegacyServiceWarning,
            hasTailscaleDNSWarning: hasTailscaleDNSWarning,
            transientNotice: transientNotice
        )
    }

    func allowsPrimary(_ binding: StatusBarPresentation) -> Bool {
        guard binding.canStartAction, !main.ctaDisabled else { return false }
        switch main.ctaAction {
        case .connect: return binding.action == .connect
        case .disconnect: return binding.action == .disconnect
        case .importTeamKey, .disableSystemProxy, .restoreSystemProxy: return true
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
                reason = "上次连接可能仍在运行。"
                if disconnect { action = .disconnect }
            } else if phase.isConnected {
                if proxyAnyServiceEnabled || proxyRestoreFailed || main.icon != .connected {
                    icon = .unconfirmed
                    title = "连接状态待确认"
                    reason = "请在主窗口核查代理状态。"
                } else {
                    icon = .connected
                }
                if disconnect { action = .disconnect }
            } else if !teamKeyStatus.isUsable {
                icon = .warning
                reason = "请在主窗口确认团队密钥。"
            } else if proxyAnyServiceEnabled || proxyRestoreFailed {
                icon = .warning
                reason = "请在主窗口核查代理状态。"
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
            if teamKeyStatus.isUsable && !cliSessionActive && !proxyAnyServiceEnabled &&
                main.ctaAction == .connect && !main.ctaDisabled {
                // Preserve build 20's advisory CTA. The original preflight still runs.
                action = .connect
            }
        }
        let showPrimary = main.ctaAction == .connect || main.ctaAction == .disconnect
            || phase.isBusy || phase.isRecovery || (cliSessionActive && phase.isConnected)
        let primaryTitle = showPrimary ? main.ctaTitle : "连接"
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

// The original GUI cleanup is never dispatched for a terminal-owned session.
enum MenuQuitRoute: Equatable {
    case exit, confirmCleanup, warnUnconfirmed

    static func resolve(cli: Bool, evidence: Bool, guiWarning: Bool) -> Self {
        if cli { return evidence || guiWarning ? .warnUnconfirmed : .exit }
        return evidence ? .confirmCleanup : (guiWarning ? .warnUnconfirmed : .exit)
    }

    func acceptsConfirmation(accepted: Bool, shownEpoch: UInt64, currentEpoch: UInt64,
                             current: @autoclosure () -> Self) -> Bool {
        accepted && shownEpoch == currentEpoch && self == current()
    }
}
