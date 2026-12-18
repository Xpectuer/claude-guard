// Native AppKit target only, with -parse-as-library -D MENU036_TEST.
// Inputs: app/main.swift, app/Menu036Core.swift, tests/Menu036UT.swift.
#if !MENU036_TEST || MENU036_CORE_TEST || VERIFY_ONLY || AGENT_CLI
#error("Menu036UT requires MENU036_TEST alone, without core test or product entry points")
#else
import AppKit

@main
@MainActor
enum Menu036UT {
    typealias Action = StatusBarPresentation.Action
    typealias Icon = StatusBarPresentation.Icon

    @MainActor
    final class FakeClock {
        var jobs: [StatusBarMenuBinder.Job] = []
        func drain() async {
            var remaining = 16
            while !jobs.isEmpty {
                precondition(remaining > 0, "recursive menu scheduling")
                remaining -= 1
                let job = jobs.removeFirst()
                await job()
            }
        }
    }

    // No window, preferences, real proxy store, network, TUN or admin tools.
    static func proxyWatchTests() async {
        let primary = "State:/Network/Global/IPv4"
        let other = "Setup:/Network/Service/other/Proxies"
        let current = "State:/Network/Service/current/Proxies"
        let on = ["HTTPSEnable": 1]
        let off = ["HTTPSEnable": 0]
        let routes = [primary: ["PrimaryService": "current"]]
        let services = ["current": true, "other": true, "disabled": false]
        let v6 = "State:/Network/Global/IPv6"
        func classify(_ current: [String: Any]?, _ records: [String: Any]?) -> LiveProxy {
            ProxyObservation.classify(current, records, services: services)
        }
        for flag in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable",
                     "ProxyAutoDiscoveryEnable", "FTPEnable", "RTSPEnable"] {
            precondition(ProxyObservation.classify([flag: 1], nil, services: nil) == .enabled)
            for source in ["Setup:", "State:"] {
                let prefix = source + "/Network/Service/"
                func sample(_ id: String) -> LiveProxy {
                    classify(off, [primary: routes[primary]!, prefix + id + "/Proxies": [flag: 1]])
                }
                precondition(sample("disabled") == .off)
                precondition(sample("current") == .unknown)
                precondition(sample("other") == .otherService)
                precondition(sample("absent") == .unknown)
            }
        }
        precondition(classify(nil, routes) == .unknown)
        precondition(classify(off, nil) == .unknown)
        precondition(ProxyObservation.classify(off, routes, services: nil) == .unknown)
        precondition(classify(["HTTPEnable": "bad"], routes) == .unknown)
        precondition(classify(off, routes) == .off)
        precondition(classify(off, [other: on]) == .unknown)
        precondition(classify(off, [v6: ["PrimaryService": "current"], other: on]) == .otherService)
        precondition(classify(off, [primary: routes[primary]!, v6: ["PrimaryService": "other"]]) == .off)
        precondition(classify(off, [primary: routes[primary]!, v6: ["PrimaryService": "other"], other: on]) == .unknown)
        precondition(classify(off, [primary: routes[primary]!, v6: [:], other: on]) == .unknown)
        precondition(classify(off, [primary: ["PrimaryService": "disabled"]]) == .unknown)
        precondition(classify(off, [primary: routes[primary]!, "State:/Network/Global/Proxies": on]) == .unknown)
        precondition(classify(off, [primary: routes[primary]!, current: on, other: on]) == .unknown)

        let model = AppModel(simulatedKeyPath: "")
        model.proxyState = .off
        let connected = AppModel.Phase.connected(ip: "fixture", region: nil)
        var reads = [ProxyWatch.Completion]()
        var alerts = 0
        let watch = ProxyWatch(model: model, interval: .seconds(60), limit: .milliseconds(100),
                               read: { reads.append($0) }, attention: { alerts += 1 })
        model.proxyWatch = watch
        func finish(_ result: LiveProxy) {
            precondition(reads.count == 1)
            reads.removeFirst()(result)
        }
        func sample(_ result: LiveProxy) {
            watch.request()
            finish(result)
            precondition(model.presentation.hint == result.notice)
            precondition(model.statusBarPresentation().reason == result.notice)
            precondition(model.presentation.ctaAction == .disconnect && !model.presentation.ctaDisabled)
            precondition(model.statusBarPresentation().action == .disconnect)
        }
        watch.request()
        precondition(reads.isEmpty)
        model.phase = connected
        finish(.off)
        watch.request()
        let stale = reads[0]
        for _ in 0..<8 { watch.networkChanged() }
        precondition(model.presentation.hint == LiveProxy.unknown.notice)
        finish(.enabled)
        precondition(alerts == 0 && reads.count == 1 && model.presentation.hint == LiveProxy.unknown.notice)
        finish(.otherService)
        stale(.off)
        precondition(model.presentation.hint == LiveProxy.otherService.notice && reads.isEmpty)
        sample(.enabled)
        precondition(model.presentation.icon == .warning && model.statusBarPresentation().icon == .warning)
        precondition(model.presentation.exitText == "连接时已验证")
        let epoch = model.actionEpoch
        for _ in 0..<20 { watch.request() }
        finish(.enabled)
        finish(.enabled)
        precondition(reads.isEmpty && alerts == 1 && model.actionEpoch == epoch)
        sample(.unknown)
        sample(.enabled)
        precondition(alerts == 1)
        sample(.otherService)
        precondition(model.presentation.icon == .warning && alerts == 1)
        sample(.enabled)
        sample(.off)
        precondition(model.presentation.hint == nil && model.statusBarPresentation().icon == .connected)
        precondition(alerts == 2)
        // Force callbacks after sleep, without relying on scheduler timing.
        watch.request()
        let oldExpiry = watch.queuedTimeout!
        let oldCompletion = reads[0]
        watch.request()
        finish(.off) // starts pending read in the same epoch and generation
        let newExpiry = watch.queuedTimeout!
        oldExpiry()
        oldCompletion(.enabled)
        precondition(model.presentation.hint == nil && alerts == 2 && reads.count == 1)
        newExpiry() // old callbacks must not have disarmed this deadline
        precondition(model.presentation.hint == LiveProxy.unknown.notice)
        watch.request()
        finish(.enabled) // expired, releases only its own slot
        precondition(model.presentation.hint == LiveProxy.unknown.notice && alerts == 2)
        finish(.off)
        newExpiry()
        precondition(model.presentation.hint == nil)
        watch.request()
        let obsolete = watch.queuedTimeout!
        model.advanceGenerationForMenuTest()
        obsolete()
        precondition(model.presentation.hint == nil)
        finish(.enabled)
        precondition(alerts == 2 && model.presentation.hint == nil)
        watch.request()
        model.phase = .disconnecting
        model.phase = connected
        finish(.enabled) // from the previous connected phase
        precondition(alerts == 2 && model.presentation.hint == LiveProxy.unknown.notice)
        finish(.off)
        watch.request()
        try? await Task.sleep(for: .milliseconds(200))
        precondition(model.presentation.hint == LiveProxy.unknown.notice)
        finish(.enabled)
        precondition(alerts == 2 && model.presentation.hint == LiveProxy.unknown.notice)
        model.phase = .idle
        watch.request()
        precondition(reads.isEmpty && model.proxyState == .off)

        // The production poll loop does not depend on a visible window.
        var polls = 0
        model.proxyWatch = ProxyWatch(model: model, interval: .milliseconds(30),
            read: { done in polls += 1; done(polls == 1 ? .off : .enabled) },
            attention: { alerts += 1 })
        model.phase = connected
        precondition(polls == 1)
        for _ in 0..<100 where polls < 2 { try? await Task.sleep(for: .milliseconds(5)) }
        precondition(polls >= 2 && alerts == 3 && model.presentation.hint == LiveProxy.enabled.notice)
        model.phase = .idle
        let stopped = polls
        try? await Task.sleep(for: .milliseconds(70))
        precondition(polls == stopped && alerts == 3)
        print("ProxyWatch fixtures passed (flags, mixed services, deadline, coalescing, epochs, windowless poll)")
    }

    static func proxyRulesTests() throws {
        let legacy = [
            "claude.ai", "api.anthropic.com", "console.anthropic.com", "auth.anthropic.com",
            "anthropic.com", "claude.com", "claudeusercontent.com", "statsig.anthropic.com",
            "servd-anthropic-website.b-cdn.net", "challenges.cloudflare.com", "turnstile.com"
        ]
        let fedstart = "claude.fedstart.com"
        let relay = Relay(server: "example.invalid", port: 443, uuid: "00000000-0000-0000-0000-000000000000",
                          flow: nil, sni: "example.invalid", fingerprint: nil,
                          publicKey: String(repeating: "A", count: 43), shortId: nil)
        for (input, suffixes) in [
            (legacy, legacy + ["ipinfo.io", "iplocation.net", fedstart]),
            ([], ["claude.ai", "ipinfo.io", "iplocation.net", fedstart]),
            ([fedstart, "claude.ai", fedstart, "ipinfo.io"], [fedstart, "claude.ai", "ipinfo.io", "iplocation.net"])
        ] {
            let key = TeamKey(schemaVersion: nil, memberName: nil, dnsProfile: nil, expiresAt: nil,
                              relay: relay, constraints: Constraints(expectedExitIP: "192.0.2.1",
                                                                    probeURLs: [], claudeDomains: input))
            let expected = ["  - IP-CIDR6,::/0,REJECT,no-resolve"]
                + suffixes.map { "  - DOMAIN-SUFFIX,\($0),PROXY" }
                + [#"  - DOMAIN-REGEX,(?i)^(?:(?![a-z0-9-]{64})[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+claudemcpcontent\.com\.?$,PROXY"#,
                   "  - IP-CIDR,160.79.104.0/23,PROXY,no-resolve",
                   "  - AND,((IP-CIDR,117.131.35.214/32,no-resolve),(DST-PORT,80/443),(NOT,((DOMAIN-REGEX,.+)))),PROXY",
                   "  - MATCH,DIRECT"]
            for yaml in [try ConfigBuilder.tunConfig(key, physInterface: "en0"),
                         try ConfigBuilder.mixedConfig(key, port: 7890)] {
                let parts = yaml.components(separatedBy: "\nrules:\n")
                precondition(parts.count == 2 && parts[1].components(separatedBy: "\n") == expected)
                let result = rulesSelftest(yaml, domains: input)
                precondition(result.ok && result.message.hasPrefix("rules: PASS"))
                print(result.message)

                func expectFailure(_ rows: [String]) {
                    let changed = parts[0] + "\nrules:\n" + rows.joined(separator: "\n")
                    let failure = rulesSelftest(changed, domains: input)
                    precondition(!failure.ok && failure.message.hasPrefix("rules: FAIL"))
                }
                for i in expected.indices {
                    var missing = expected
                    missing.remove(at: i)
                    expectFailure(missing)
                    var duplicate = expected
                    duplicate.insert(expected[i], at: i)
                    expectFailure(duplicate)
                    for j in expected.indices where j > i {
                        var swapped = expected
                        swapped.swapAt(i, j)
                        expectFailure(swapped)
                    }
                }
                expectFailure(expected + ["rules:"] + expected)
            }
        }
        print("Proxy rules passed (TUN and mixed, all pair swaps, omissions, duplicates and repeated sections rejected)")
    }

    static func main() async throws {
        try proxyRulesTests()
        await proxyWatchTests()
        precondition(UIStateMachineTest.run() == 0)
        let selected = "/private/fake.teamkey"
        precondition(GUIKeySelection.path(in: ["teamKeyPath": selected]).isEmpty)
        precondition(GUIKeySelection.path(in: nil).isEmpty)
        for bad in ["", ".", "/", "relative.teamkey", "/tmp/other.yaml", "/tmp/x\0.teamkey"] {
            precondition(GUIKeySelection.path(in: [GUIKeySelection.preference: bad]).isEmpty)
        }
        precondition(GUIKeySelection.path(in: [GUIKeySelection.preference: selected]) == selected)
        let empty = AppModel(simulatedKeyPath: "")
        empty.loadTeamKey()
        precondition(empty.teamKeyStatus == .missing && empty.teamKeyError == nil)
        // Only synthetic model fields. Neither the production init nor a real action runs.
        let model = AppModel(simulatedKeyPath: "/private/fake.teamkey")
        var live = LiveProxy.off
        model.proxyWatch = ProxyWatch(model: model, read: { $0(live) }, attention: {})
        let clock = FakeClock()
        var calls: [Action] = []
        var renders = 0
        var opens = 0
        var quits = 0
        let binder = StatusBarMenuBinder(model: model, showWindow: { opens += 1 },
            requestQuit: { _ in quits += 1 },
            onRender: { _ in renders += 1 }, schedule: { clock.jobs.append($0) },
            run: { calls.append($0) })
        let connected = AppModel.Phase.connected(ip: "192.0.2.1", region: "sensitive")
        precondition(!binder.menu.autoenablesItems)
        precondition(Set(Icon.allCases.map(\.rawValue)).count == 8)

        func disabled(_ row: NSMenuItem) {
            precondition(!row.isEnabled && row.target == nil && row.action == nil)
            precondition(!binder.validateMenuItem(row))
        }

        func check(_ icon: Icon, _ action: Action?, quit: Bool = true, open: Bool = true) {
            binder.menuWillOpen(binder.menu)
            let p = model.statusBarPresentation()
            precondition(p.icon == icon && p.action == action && p.canQuit == quit)
            precondition(binder.validateMenuItem(binder.quit) == quit)
            precondition(p.canOpenWindow == open && binder.validateMenuItem(binder.openWindow) == open)
            if !open { disabled(binder.openWindow) }
            if !quit { disabled(binder.quit) }
            if action == nil {
                disabled(binder.primary)
                binder.primaryClicked(binder.primary)
                disabled(binder.primary)
            } else {
                precondition(binder.primary.target === binder && binder.primary.action != nil)
                precondition(binder.validateMenuItem(binder.primary))
            }
            let text = ([p.toolTip, p.accessibilityLabel] + binder.menu.items.map(\.title)).joined()
            for secret in ["192.0.2.1", "sensitive", "fake.teamkey"] {
                precondition(!text.contains(secret))
            }
        }

        check(.checking, nil)
        model.cliSessionActive = true
        model.phase = .connecting(.waitingAuthorization)
        check(.connecting, nil)
        model.phase = .connecting(.verifying)
        check(.connecting, nil)
        model.phase = .rollingBack
        check(.disconnecting, nil)
        model.phase = .disconnecting
        check(.disconnecting, nil)
        for phase in [connected, .needsDisconnect, .disconnectFailed, .idle, .connectFailed(.timeout)] {
            model.phase = phase
            check(.paused, nil)
        }
        model.cliSessionActive = false
        model.phase = .idle
        model.proxyState = .off
        for key in [TeamKeyStatus.loading, .missing, .expired, .invalid] {
            model.teamKeyStatus = key
            check(.warning, nil)
        }
        model.teamKeyStatus = .validUnknownExpiry
        model.transientNotice = "sensitive"
        model.proxyState = .on
        precondition(model.presentation.ctaAction == .disableSystemProxy)
        check(.warning, nil)
        live = .enabled
        model.phase = connected
        model.teamKeyStatus = .expired
        precondition(model.presentation.ctaAction == .disconnect && model.presentation.icon == .warning)
        check(.warning, .disconnect)
        model.proxyState = .off
        live = .off
        model.proxyWatch?.request()
        check(.connected, .disconnect)
        for phase in [AppModel.Phase.needsDisconnect, .disconnectFailed] {
            model.phase = phase
            check(.unconfirmed, .disconnect)
        }
        model.phase = .idle
        model.teamKeyStatus = .validUntil("2099-01-01")
        model.transientNotice = nil
        model.tunConflict = "sensitive"
        precondition(model.presentation.ctaAction == .connect && !model.presentation.ctaDisabled)
        check(.warning, .connect)
        model.tunConflict = nil
        model.hasForeignHalfRoute = true
        check(.warning, .connect)
        model.hasForeignHalfRoute = false
        for (legacy, dns) in [(true, false), (false, true), (true, true)] {
            model.hasLegacyServiceWarning = legacy
            model.hasTailscaleDNSWarning = dns
            precondition(model.presentation.icon == .idle && model.presentation.ctaAction == .connect)
            check(.warning, .connect)
            precondition(model.statusBarPresentation().reason == model.presentation.hint)
            model.phase = .connectFailed(.timeout)
            check(.warning, .connect)
            model.phase = .idle
            model.tunConflict = "sensitive"
            check(.warning, .connect)
            model.tunConflict = nil
            model.hasForeignHalfRoute = true
            check(.warning, .connect)
            model.hasForeignHalfRoute = false
            model.proxyState = .on
            check(.warning, nil)
            live = .enabled
            model.phase = connected
            check(.warning, .disconnect)
            model.proxyState = .off
            live = .off
            model.proxyWatch?.request()
            check(.connected, .disconnect)
            model.phase = .idle
        }
        model.hasLegacyServiceWarning = false
        model.hasTailscaleDNSWarning = false
        check(.idle, .connect)
        await clock.drain()
        precondition(calls.isEmpty)

        binder.openClicked(binder.openWindow)
        binder.quitClicked(binder.quit)
        precondition(opens == 1 && quits == 1)
        let quitFlags: [@MainActor (Bool) -> Void] = [
            { model.quitDialog = $0 }, { model.isTerminating = $0 }
        ]
        for setFlag in quitFlags {
            let oldOpen = binder.openWindow
            let oldQuit = binder.quit
            setFlag(true)
            precondition(!binder.validateMenuItem(oldOpen) && !binder.validateMenuItem(oldQuit))
            binder.openClicked(oldOpen)
            binder.quitClicked(oldQuit)
            disabled(oldOpen)
            disabled(oldQuit)
            check(.idle, nil, quit: false, open: false)
            binder.openClicked(binder.openWindow)
            binder.quitClicked(binder.quit)
            setFlag(false)
            await clock.drain()
            check(.idle, .connect)
            binder.openClicked(oldOpen)
            binder.quitClicked(oldQuit)
            precondition(opens == 1 && quits == 1)
        }
        let diagnosticFlags: [@MainActor (Bool) -> Void] = [
            { model.exitCheckBusy = $0 }, { model.quickCheckBusy = $0 }
        ]
        for setFlag in diagnosticFlags {
            for phase in [AppModel.Phase.idle, connected] {
                model.phase = phase
                binder.refresh()
                let oldQuit = binder.quit
                setFlag(true)
                binder.quitClicked(oldQuit)
                disabled(oldQuit)
                check(phase.isConnected ? .connected : .idle, nil)
                precondition(binder.validateMenuItem(binder.quit))
                setFlag(false)
                await clock.drain()
                check(phase.isConnected ? .connected : .idle, phase.isConnected ? .disconnect : .connect)
                precondition(quits == 1 && calls.isEmpty)
            }
        }
        model.phase = .idle
        await clock.drain()
        binder.openClicked(binder.openWindow)
        binder.quitClicked(binder.quit)
        precondition(opens == 2 && quits == 2)

        let key = TeamKey(schemaVersion: nil, memberName: nil, dnsProfile: nil, expiresAt: nil,
                          relay: Relay(server: "example.invalid", port: 0, uuid: "", flow: nil,
                                       sni: "", fingerprint: nil, publicKey: "", shortId: nil),
                          constraints: Constraints(expectedExitIP: "192.0.2.1", probeURLs: [], claudeDomains: []))
        let privateWrites: [@MainActor () -> Void] = [
            { model.replaceKeyForMenuTest(key) },
            { model.advanceGenerationForMenuTest() }
        ]
        // No @Published writes, explicit refresh or menuWillOpen before checking the render.
        for change in privateWrites {
            let prior = renders
            let old = binder.primary
            let start = model.actionEpoch
            change()
            precondition(clock.jobs.count == 1 && !binder.validateMenuItem(old))
            change()
            precondition(model.actionEpoch == start + 2 && clock.jobs.count == 1 && renders == prior)
            await clock.drain()
            precondition(renders == prior + 1 && clock.jobs.isEmpty)
            disabled(old)
            binder.primaryClicked(old)
            precondition(binder.validateMenuItem(binder.primary) && calls.isEmpty && clock.jobs.isEmpty)
        }

        let before = renders
        model.phase = .connecting(.verifying)
        model.cliSessionActive = true
        precondition(renders == before && clock.jobs.count == 1)
        await clock.drain()
        precondition(renders == before + 1)
        disabled(binder.primary)
        precondition(binder.validateMenuItem(binder.quit))
        model.phase = .idle
        model.cliSessionActive = false
        await clock.drain()

        // Same title/action at both ends. Reject before enqueue and inside the task.
        let flips: [@MainActor () -> Void] = [
            { model.phase = connected; model.phase = .idle },
            { model.teamKeyStatus = .expired; model.teamKeyStatus = .validUntil("2099-01-01") },
            { model.teamKeyPath = "other"; model.teamKeyPath = "/private/fake.teamkey" },
            { model.proxyState = .on; model.proxyState = .off },
            { model.proxyState = .unknown; model.proxyState = .off },
            { model.cliSessionActive = true; model.cliSessionActive = false },
            { model.tunConflict = "tun"; model.tunConflict = nil },
            { model.hasForeignHalfRoute = true; model.hasForeignHalfRoute = false },
            { model.hasLegacyServiceWarning = true; model.hasLegacyServiceWarning = false },
            { model.hasTailscaleDNSWarning = true; model.hasTailscaleDNSWarning = false },
            { model.transientNotice = "sensitive"; model.transientNotice = nil },
            { model.quitDialog = true; model.quitDialog = false },
            { model.isTerminating = true; model.isTerminating = false },
            { model.exitCheckBusy = true; model.exitCheckBusy = false },
            { model.quickCheckBusy = true; model.quickCheckBusy = false }
        ]
        for flip in flips + privateWrites {
            let old = binder.primary
            flip()
            precondition(!binder.validateMenuItem(old))
            binder.primaryClicked(old)
            disabled(old)
            await clock.drain()
            check(.idle, .connect)
            let epoch = model.actionEpoch
            binder.primaryClicked(binder.primary)
            precondition(model.actionEpoch == epoch + 1)
            check(.idle, nil)
            flip()
            await clock.drain()
            precondition(calls.isEmpty)
            check(.idle, .connect)
        }

        let stale = binder.primary
        model.phase = connected
        binder.primaryClicked(stale)
        await clock.drain()
        precondition(calls.isEmpty)
        check(.connected, .disconnect)
        binder.primaryClicked(binder.primary)
        model.phase = .idle
        await clock.drain()
        precondition(calls.isEmpty)

        for phase in [AppModel.Phase.idle, connected, .needsDisconnect, .disconnectFailed] {
            model.phase = phase
            if phase.isConnected {
                model.teamKeyStatus = .missing
                model.proxyState = .on
            }
            binder.refresh()
            let row = binder.primary
            let count = calls.count
            binder.primaryClicked(row)
            binder.primaryClicked(row)
            binder.primaryClicked(binder.primary)
            disabled(row)
            precondition(binder.validateMenuItem(binder.quit))
            await clock.drain()
            let expected: Action = phase == .idle ? .connect : .disconnect
            precondition(calls.count == count + 1 && calls.last == expected)
        }
        precondition(opens == 2 && quits == 2)
        print("Menu036UT passed")
    }
}
#endif
