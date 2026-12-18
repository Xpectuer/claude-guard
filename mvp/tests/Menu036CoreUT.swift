// Only Menu036Core.swift and this file belong to the standalone target.
#if !MENU036_CORE_TEST || MENU036_TEST || AGENT_CLI || VERIFY_ONLY
#error("Menu036CoreUT requires only MENU036_CORE_TEST, without product or native test flags")
#else
@main
enum Menu036CoreUT {
    typealias Phase = MenuInputs.Phase
    typealias Icon = StatusBarPresentation.Icon
    typealias Action = StatusBarPresentation.Action

    static let enabledNotice = "系统代理已开启，应用路径待确认。"
    static let verifiedTitle = "已连接 · 出口在连接时已验证"
    static let connected = Phase.connected(ip: "#192.0.2.1", region: "#region")
    static let ready = MenuInputs(phase: .idle, teamKeyStatus: .validUntil("#expiry"), proxyState: .off,
        cliSessionActive: false, hasForeignHalfRoute: false,
        tunConflict: nil, hasLegacyServiceWarning: false, hasTailscaleDNSWarning: false,
        transientNotice: nil, exitCheckBusy: false, quickCheckBusy: false,
        quitDialog: false, isTerminating: false, liveProxy: .off)

    // All sensitive fixtures contain '#'. Expected text never comes from the resolver.
    static func expect(_ input: MenuInputs, _ icon: Icon, _ title: String, _ primary: String,
                       _ action: Action?, reason: String? = nil, quit: Bool = true, open: Bool = true) {
        var state = MenuState()
        let p = state.project(input)
        precondition(p.icon == icon && p.title == title && p.primaryTitle == primary)
        precondition(p.action == action && p.reason == reason && p.epoch == 0)
        precondition(p.canQuit == quit && p.canOpenWindow == open)
        let label = "Claude Guard MVP，" + title
        precondition(p.accessibilityLabel == label)
        precondition(p.toolTip == label + (reason.map { "。" + $0 } ?? ""))
        for value in [p.title, p.primaryTitle, p.reason ?? "", p.accessibilityLabel, p.toolTip] {
            precondition(!value.utf8.contains(35))
        }
        var rows = MenuRendering()
        precondition(!rows.allows(.open, enabled: true, live: p))
        precondition(rows.apply(p))
        for (row, allowed) in [(MenuRendering.Row.primary, action != nil), (.open, open), (.quit, quit)] {
            precondition(rows.allows(row, enabled: true, live: p) == allowed)
            precondition(!rows.allows(row, enabled: false, live: p))
        }
        let ticket = state.reserve(p, inputs: input)
        if let action {
            guard let ticket else { fatalError("missing reservation") }
            precondition(state.claim(ticket, inputs: input) == action)
            precondition(state.finish(ticket))
        } else {
            precondition(ticket == nil && !state.dispatching)
        }
    }

    static func priority() {
        precondition(Set(Icon.allCases.map(\.rawValue)) == Set([
            "CheckingTemplate", "ConnectingTemplate", "DisconnectingTemplate", "PausedTemplate",
            "UnconfirmedTemplate", "ConnectedTemplate", "WarningTemplate", "IdleTemplate"
        ]))
        expect(ready, .idle, "未连接", "连接", .connect)
        var x = ready
        x.cliSessionActive = true
        x.proxyState = .on
        x.liveProxy = .enabled
        x.transientNotice = "#notice"
        x.teamKeyStatus = .expired
        let busy: [(Phase, Icon, String, String)] = [
            (.checkingStatus, .checking, "正在确认…", "正在确认…"),
            (.connecting(.waitingAuthorization), .connecting, "连接中…", "连接中…"),
            (.connecting(.verifying), .connecting, "连接中…", "连接中…"),
            (.rollingBack, .disconnecting, "正在断开…", "断开中…"),
            (.disconnecting, .disconnecting, "断开中…", "断开中…")
        ]
        for (phase, icon, title, primary) in busy {
            x.phase = phase
            expect(x, icon, title, primary, nil)
        }
        let paused: [(Phase, String)] = [
            (.idle, "连接"), (.connectFailed(.startFailed), "连接"), (connected, "由终端管理"),
            (.needsDisconnect, "由终端管理"), (.disconnectFailed, "由终端管理")
        ]
        for (phase, primary) in paused {
            x.phase = phase
            let reason = phase.isRecovery || phase.isConnected
                ? "请在终端断开。图形界面清理仍未确认。" : "请在终端断开。"
            expect(x, .paused, "连接由终端管理", primary, nil,
                   reason: phase.isConnected ? enabledNotice + reason : reason)
        }
        x.cliSessionActive = false
        expect(x, .unconfirmed, "断开失败", "重试断开", .disconnect, reason: "上次连接可能仍在运行。")
        x.phase = .needsDisconnect
        expect(x, .unconfirmed, "需要断开", "断开连接", .disconnect, reason: "上次连接可能仍在运行。")
        x.phase = connected
        expect(x, .warning, verifiedTitle, "断开连接", .disconnect, reason: enabledNotice)
        precondition(x.main.icon == .warning)
        x.proxyState = .off
        x.liveProxy = .off
        expect(x, .connected, verifiedTitle, "断开连接", .disconnect)
        x.phase = .idle
        for key in [TeamKeyStatus.loading, .missing, .invalid, .expired] {
            x.teamKeyStatus = key
            expect(x, .warning, "未连接", "连接", nil, reason: "请在主窗口确认团队密钥。")
        }
        x.teamKeyStatus = .validUnknownExpiry
        expect(x, .idle, "未连接", "连接", .connect, reason: "请在主窗口查看详情。")
        x.phase = .connectFailed(.startFailed)
        expect(x, .warning, "连接失败", "重试连接", .connect, reason: "请在主窗口查看详情。")
    }

    static func gates() {
        for (legacy, dns) in [(false, false), (true, false), (false, true), (true, true)] {
            var x = ready
            x.hasLegacyServiceWarning = legacy
            x.hasTailscaleDNSWarning = dns
            if legacy {
                expect(x, .warning, "未连接", "连接", .connect, reason: "旧版服务可能影响连接，请先退出旧版。")
            } else if dns {
                expect(x, .warning, "未连接", "连接", .connect, reason: "系统 DNS 可能绕过连接，请先检查网络设置。")
            }
            x.phase = .connectFailed(.timeout)
            expect(x, .warning, "连接失败", "重试连接", .connect, reason: "请在主窗口查看详情。")
            x.tunConflict = "#tun"
            expect(x, .warning, "连接失败", "重试连接", .connect, reason: "请在主窗口检查网络冲突。")
            x.phase = .idle
            x.hasForeignHalfRoute = true
            x.tunConflict = nil
            expect(x, .warning, "未连接", "连接", .connect, reason: "请在主窗口检查网络冲突。")
            x.proxyState = .on
            precondition(x.main.ctaAction == .disableSystemProxy)
            expect(x, .warning, "未连接", "连接", nil, reason: "请在主窗口核查代理状态。")
            x.phase = connected
            x.liveProxy = .enabled
            expect(x, .warning, verifiedTitle, "断开连接", .disconnect, reason: enabledNotice)
            x.proxyState = .off
            x.liveProxy = .off
            expect(x, .connected, verifiedTitle, "断开连接", .disconnect)
        }
        for flag in [\MenuInputs.exitCheckBusy, \MenuInputs.quickCheckBusy,
                     \MenuInputs.quitDialog, \MenuInputs.isTerminating] {
            var x = ready
            x[keyPath: flag] = true
            let open = flag == \MenuInputs.exitCheckBusy || flag == \MenuInputs.quickCheckBusy
            expect(x, .idle, "未连接", "连接", nil, quit: open, open: open)
            x.phase = connected
            expect(x, .connected, verifiedTitle, "断开连接", nil, quit: open, open: open)
            x[keyPath: flag] = false
            expect(x, .connected, verifiedTitle, "断开连接", .disconnect)
        }
    }

    static func rejectReplay(_ change: (inout MenuState) -> Void) {
        var state = MenuState()
        var view = MenuRendering()
        let original = state.project(ready)
        precondition(view.apply(original))
        change(&state)
        let live = state.project(ready)
        precondition(live.epoch > original.epoch && live.action == original.action)
        for row in [MenuRendering.Row.primary, .open, .quit] {
            precondition(!view.allows(row, enabled: true, live: live))
        }
        precondition(state.reserve(original, inputs: ready) == nil)
        guard let ticket = state.reserve(live, inputs: ready) else { fatalError() }
        change(&state)
        precondition(state.claim(ticket, inputs: ready) == nil)
        precondition(state.finish(ticket) && !state.dispatching)
    }

    static func flip<T: Equatable>(_ path: WritableKeyPath<MenuInputs, T>, _ other: T) {
        let old = ready[keyPath: path]
        var changed = ready
        changed[keyPath: path] = other
        rejectReplay { state in
            let epoch = state.epoch
            precondition(!state.observe(old, old))
            precondition(state.observe(old, changed[keyPath: path]))
            precondition(state.observe(changed[keyPath: path], old))
            precondition(state.epoch == epoch + 2)
        }
    }

    static func invalidation() {
        flip(\.phase, connected)
        flip(\.teamKeyStatus, .validUntil("#other"))
        flip(\.proxyState, .on)
        flip(\.proxyState, .unknown)
        flip(\.cliSessionActive, true)
        flip(\.hasForeignHalfRoute, true)
        flip(\.tunConflict, "#tun")
        flip(\.hasLegacyServiceWarning, true)
        flip(\.hasTailscaleDNSWarning, true)
        flip(\.transientNotice, "#notice")
        flip(\.exitCheckBusy, true)
        flip(\.quickCheckBusy, true)
        flip(\.refreshing, true)
        flip(\.refreshing, true)
        flip(\.quitDialog, true)
        flip(\.isTerminating, true)
        rejectReplay { state in
            state.observe("#path", "#other")
            state.observe("#other", "#path")
        }
        rejectReplay { $0.keyReplaced() }
        rejectReplay { $0.observe(UInt64(1), UInt64(2)) }

        for keyChange in [true, false] {
            var state = MenuState()
            var view = MenuRendering()
            precondition(view.apply(state.project(ready)))
            for i in 0..<2 {
                if keyChange { state.keyReplaced() }
                else { precondition(state.observe(UInt64(i), UInt64(i+1))) }
                precondition(view.schedule() == (i == 0))
            }
            precondition(view.rendered?.epoch == 0 && state.epoch == 2)
            view.dequeue()
            precondition(view.apply(state.project(ready)))
            precondition(!view.apply(state.project(ready)))
            precondition(view.schedule())
            view.dequeue()
            precondition(!view.apply(state.project(ready)))
        }
    }

    static func dispatch() {
        var other = ready
        other.phase = connected
        var state = MenuState()
        let idle = state.project(ready)
        precondition(state.reserve(nil, inputs: ready) == nil)
        precondition(state.reserve(idle, inputs: other) == nil)
        guard let cancelled = state.reserve(idle, inputs: ready) else { fatalError() }
        precondition(state.finish(cancelled))
        precondition(state.claim(cancelled, inputs: ready) == nil)
        precondition(state.reserve(idle, inputs: ready) == nil)
        let fresh = state.project(ready)
        guard let reversed = state.reserve(fresh, inputs: ready) else { fatalError() }
        precondition(state.claim(reversed, inputs: other) == nil)
        precondition(state.finish(reversed))
        // Re-check the current gate even independently of an epoch notification.
        for flag in [\MenuInputs.exitCheckBusy, \MenuInputs.quickCheckBusy,
                     \MenuInputs.quitDialog, \MenuInputs.isTerminating, \MenuInputs.cliSessionActive] {
            var blocked = ready
            blocked[keyPath: flag] = true
            let binding = state.project(ready)
            guard let ticket = state.reserve(binding, inputs: ready) else { fatalError() }
            precondition(state.claim(ticket, inputs: blocked) == nil)
            precondition(state.finish(ticket))
        }
        var calls: [Action] = []
        for input in [ready, other] {
            let binding = state.project(input)
            guard let ticket = state.reserve(binding, inputs: input) else { fatalError() }
            let locked = state.project(input)
            precondition(locked.epoch == binding.epoch + 1 && locked.action == nil && locked.canQuit)
            precondition(locked.canOpenWindow && !state.finish(cancelled))
            precondition(state.reserve(binding, inputs: input) == nil)
            precondition(state.reserve(locked, inputs: input) == nil)
            for _ in 0..<2 {
                if let action = state.claim(ticket, inputs: input) { calls.append(action) }
            }
            precondition(state.dispatching && state.finish(ticket))
            precondition(!state.finish(ticket) && state.epoch == binding.epoch + 2)
            precondition(state.claim(ticket, inputs: input) == nil)
        }
        precondition(calls == [.connect, .disconnect])
    }

    static func connectedMatrix() {
        let unknown = "系统代理状态未知，暂时无法确认应用的连接路径。"
        let cases: [(LiveProxy?, Icon, String?)] = [
            (nil, .unconfirmed, unknown), (.unknown, .unconfirmed, unknown),
            (.off, .connected, nil), (.enabled, .warning, enabledNotice),
            (.otherService, .unconfirmed, "其他网络服务配置了代理，切换网络后请复核。")
        ]
        for cached in [MenuProxyState.off, .on, .unknown] {
            for (live, icon, notice) in cases {
                var x = ready
                x.proxyState = cached
                x.liveProxy = live
                for region in [nil, "新加坡"] {
                    x.phase = .connected(ip: "#ip", region: region)
                    let exit = region == nil ? "连接时已验证" : "新加坡 · 连接时已验证"
                    let main = x.main
                    precondition(main.title == "已连接" && main.exitText == exit && main.hint == notice)
                    precondition(main.icon == (live == .off ? .connected : .warning))
                    precondition(main.ctaAction == .disconnect && !main.ctaDisabled)
                    precondition(x.allowsPrimary(MenuState().project(x)))
                    expect(x, icon, region == nil ? verifiedTitle : "已连接 · 新加坡出口在连接时已验证", "断开连接", .disconnect, reason: notice)
                }
                for phase in [Phase.idle, .checkingStatus, .connecting(.verifying), .rollingBack,
                              .disconnecting, .needsDisconnect, .disconnectFailed, .connectFailed(.timeout)] {
                    x.phase = phase
                    precondition(!x.main.exitText.contains("连接时已验证"))
                    precondition(!MenuState().project(x).toolTip.contains("连接时已验证"))
                }
            }
        }
    }

    static func primaryGates() {
        var x = ready
        x.proxyState = .unknown
        precondition(x.main.ctaAction == .refreshProxy && x.allowsPrimary(MenuState().project(x)))
        expect(x, .warning, "未连接", "连接", nil, reason: "系统代理状态未知，请核对系统设置后重新检查。")
        x = ready
        x.proxyState = .on
        precondition(x.main.ctaAction == .disableSystemProxy && x.allowsPrimary(MenuState().project(x)))
        precondition(MenuState().project(x).action == nil)
        x = ready
        x.refreshing = true
        expect(x, .idle, "未连接", "连接", nil)
        for phase in [Phase.idle, connected, .needsDisconnect, .disconnectFailed] {
            x = ready
            x.phase = phase
            var state = MenuState()
            let binding = state.project(x)
            precondition(x.allowsPrimary(binding))
            let ticket = state.reserve(binding, inputs: x)!
            precondition(!x.allowsPrimary(state.project(x)) && state.project(x).canQuit)
            precondition(state.claim(ticket, inputs: x) != nil)
            precondition(state.project(x).canQuit && state.finish(ticket))
            x.quitDialog = true
            precondition(!x.allowsPrimary(state.project(x)) && !state.project(x).canQuit)
            precondition(state.reserve(binding, inputs: x) == nil)
        }
    }

    static func cliDuringRecovery() {
        for phase in [Phase.needsDisconnect, .disconnectFailed] {
            var x = ready
            x.phase = phase
            x.transientNotice = "#旧提示，请重试断开。"
            x.teamKeyStatus = .expired
            var state = MenuState()
            let original = x.main
            let old = state.project(x)
            precondition(old.action == .disconnect && x.allowsPrimary(old))
            let ticket = state.reserve(old, inputs: x)!

            x.cliSessionActive = true
            state.observe(false, true)
            let paused = x.main
            precondition(paused == original && paused.ctaAction == .disconnect)
            precondition(!x.allowsPrimary(state.project(x)))
            expect(x, .paused, "连接由终端管理", "由终端管理", nil, reason: "请在终端断开。图形界面清理仍未确认。")

            x.phase = phase == .needsDisconnect ? .disconnectFailed : .needsDisconnect
            state.observe(phase, x.phase)
            precondition(x.main != paused && state.project(x).action == nil)
            state.observe(x.phase, phase)
            x.phase = phase
            x.cliSessionActive = false
            state.observe(true, false)
            precondition(state.claim(ticket, inputs: x) == nil && state.finish(ticket))
            precondition(x.main == original && state.reserve(old, inputs: x) == nil)
            let restored = state.project(x)
            precondition(restored.action == .disconnect && x.allowsPrimary(restored))
            precondition(restored.primaryTitle == old.primaryTitle && restored.icon == .unconfirmed)
        }
    }

    static func main() {
        connectedMatrix()
        primaryGates()
        cliDuringRecovery()
        priority()
        gates()
        invalidation()
        dispatch()
        print("Menu036CoreUT passed")
    }
}
#endif
