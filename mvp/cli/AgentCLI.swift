import Foundation
import Darwin

enum AgentCLI {
    typealias Object = [String: Any]
    static let base = URL(fileURLWithPath: "/Library/Application Support/ClaudeGuardMVP")
    static let state = base.appendingPathComponent("session")
    static let input = Env.runtimeDir.appendingPathComponent("cli-input.teamkey")
    static let backup = Env.runtimeDir.appendingPathComponent("cli-proxy.json")
    static let auth = "需要先 install-helper 或授权"
    static let help = """
    claude-guard-mvp 0.3.2  <command> [--json]
      install-helper | uninstall-helper   管理员授权
      start [--teamkey PATH] | stop | status
      check [--teamkey PATH] | selftest [--teamkey PATH]
      env | preflight | logs [--tail N]
      import-teamkey PATH                 验签并保存路径
    """
    static var json: Bool { CommandLine.arguments.contains("--json") }
    static func done(_ ok: Bool, _ fields: Object = [:], code: Int32 = 1) -> Never {
        var data = fields
        data["ok"] = ok
        let options: JSONSerialization.WritingOptions = json ? [.sortedKeys] : [.sortedKeys, .prettyPrinted]
        let output = try! JSONSerialization.data(withJSONObject: data, options: options)
        print(String(decoding: output, as: UTF8.self))
        exit(ok ? 0 : code)
    }
    static func fail(_ why: String) -> Never { done(false, ["error": why]) }
    static func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }
    static func read(_ name: String) -> String? {
        (try? String(contentsOf: state.appendingPathComponent(name), encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    static var running: Int32? {
        guard let pid = Int32(read("mihomo.pid") ?? ""), pid > 1, TunProbe.pidAlive(pid),
              TunProbe.commandLine(pid)?.contains(state.appendingPathComponent("runtime.yaml").path) == true
        else { return nil }
        return pid
    }
    static func helper(_ action: String) -> CommandResult {
        Shell.run("/usr/bin/sudo", ["-n", "--", base.appendingPathComponent("helper/\(action)-helper").path])
    }
    static func warnings() -> [String] {
        var result = [DNSProbe.legacyServiceWarning(), TunProbe.conflictingTun()].compactMap { $0 }
        if DNSProbe.tailscaleOverridesDefault() { result.append("Tailscale 覆盖默认 DNS") }
        result += TunProbe.foreignHalfRoutes().map { "外来路由 \($0.net) → \($0.iface)" }
        return result
    }
    static func status() -> Object {
        var routes = [String: [String: String]]()
        for ip in ["default", "1.1.1.1", "64.1.1.1", "128.1.1.1", "223.5.5.5", "119.29.29.29", "140.235.96.213"] {
            routes[ip] = ["interface": TunProbe.routeInterface(ip) ?? "", "gateway": TunProbe.routeGateway(ip) ?? ""]
        }
        let pid = running
        return ["pid": pid as Any, "mihomo": pid != nil, "guiPids": TunProbe.runningPIDs(),
                "tun": TunProbe.tunInterface() as Any, "routes": routes,
                "systemProxy": SystemProxyState.current().isEnabled, "dns": DNSProbe.defaultResolvers(),
                "legacyService": DNSProbe.legacyServiceWarning() as Any, "warnings": warnings(),
                "helperInstalled": exists(base.appendingPathComponent("helper/start-helper"))]
    }
    // Do not emit raw log lines, YAML, backup contents, URLs or arbitrary probe responses.
    static func logs(_ count: Int) -> Object {
        let log = state.appendingPathComponent("mihomo.log")
        let file = exists(log) ? log : Env.logFile
        var events = [String]()
        if exists(file) {
            let tail = Shell.run("/usr/bin/tail", ["-n", String(count), file.path])
            let markers = ["ERROR", "WARN", "level=error", "level=warning", "level=info",
                           "DNS", "TUN", "gateway", "route", "[TCP]", "[UDP]", "claude.ai",
                           "DomainSuffix", "PROXY", "DIRECT"]
            events = tail.output.split(separator: "\n").map { line in
                let found = markers.filter { line.contains($0) }
                return found.isEmpty ? "[redacted]" : found.joined(separator: " ")
            }
        }
        return ["mihomo.log": events, "runtime": exists(Env.runtimeYAML),
                "tun.name": read("tun.name") as Any, "proxyBackup": exists(backup),
                "guiProxyBackup": SystemProxyControl.validity().reason]
    }
    static func run(_ args: [String]) -> Never {
        var argv = args.filter { $0 != "--json" }
        let cmd = argv.isEmpty ? "--help" : argv.removeFirst()
        var key = UserDefaults.standard.string(forKey: "teamKeyPath") ?? Env.defaultTeamKey.path
        var n = 30
        if ["start","selftest","import-teamkey","check"].contains(cmd), argv.count == 2, argv[0] == "--teamkey" {
            key = argv[1]
            argv.removeAll()
        } else if cmd == "import-teamkey", argv.count == 1 {
            key = argv.removeFirst()
        } else if cmd == "import-teamkey" {
            fail("需要指定文件路径")
        } else if cmd == "logs", argv.count == 2, argv[0] == "--tail", let value = Int(argv[1]), (0...1000).contains(value) {
            n = value
            argv.removeAll()
        }
        guard argv.isEmpty else { done(false, ["error": help], code: 2) }
        let path = URL(fileURLWithPath: key).standardizedFileURL
        switch cmd {
        case "--help", "-h", "help":
            if json { done(true, ["help": help]) }
            print(help)
            exit(0)
        case "install-helper", "uninstall-helper":
            let r = Shell.run("/usr/bin/sudo", ["-k", "--", "/bin/bash", "-p", Env.resources.appendingPathComponent("cli/install.sh").path, cmd])
            if r.status == 18 { fail("请先 stop 再安装或卸载") }
            guard r.status == 0 else { fail("需要控制台管理员授权，请检查 sudo、目录权限和 visudo 校验") }
            done(true, ["installed": cmd == "install-helper"])
        case "env", "status", "preflight": done(true, status())
        case "logs": done(true, logs(n))
        case "selftest":
            let r = Shell.run(Bundle.main.executableURL!.path, ["--selftest", path.path])
            done(r.status == 0, ["selftest": r.status == 0 ? "PASS" : "FAIL"])
        case "check":
            let result = CorePathCheck.run(teamkeyPath: path.path) { _ in }
            let ip = result.exitIP.flatMap { inet_addr($0) == INADDR_NONE ? nil : $0 }
            done(result.passed, ["exitIP": ip as Any, "claudeTraceSG": result.passed])
        case "import-teamkey":
            guard (try? TeamKeyReader.load(path: path)) != nil else { fail("文件不可读或验签解密失败") }
            UserDefaults.standard.set(path.path, forKey: "teamKeyPath")
            done(UserDefaults.standard.synchronize(), ["verified": true])
        case "start", "stop":
            guard getuid() != 0, Shell.run("/usr/bin/stat", ["-f","%u","/dev/console"]).output.trimmingCharacters(in: .whitespacesAndNewlines) == String(getuid()),
                  exists(base.appendingPathComponent("helper/\(cmd)-helper")) else { fail(auth) }
            do { try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true) }
            catch { fail("无法创建运行目录") }
            let lock = open(Env.runtimeDir.appendingPathComponent("cli.lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else { fail("正在执行其他操作") }
            if cmd == "stop" { stop() }
            Task { await start(path) }
            dispatchMain()
        default: done(false, ["error": help], code: 2)
        }
    }

    static func restore() -> Bool {
        try? FileManager.default.removeItem(at: input)
        guard exists(backup) else { return true }
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        guard let data = try? Data(contentsOf: backup),
              let saved = try? JSONDecoder().decode(ProxySwitches.self, from: data),
              saved.apply(enabled: true) else { return false }
        do { try FileManager.default.removeItem(at: backup); return true }
        catch { return false }
    }
    static func stop(_ failure: String? = nil) -> Never {
        let r = helper("stop")
        if r.status == 1 { fail(auth) }
        if r.status == 18 { fail("helper 正忙") }
        if r.status == 15 { fail(auth) }
        let restored = restore()
        var result = status()
        result["proxyRestored"] = restored
        let clean = r.status == 0 && restored && running == nil && !exists(state.appendingPathComponent("dns-session"))
        if let failure { result["error"] = failure }
        else if !clean { result["error"] = "请检查进程、路由、DNS 和代理备份" }
        done(clean && failure == nil, result)
    }
    static func start(_ path: URL) async -> Never {
        guard running == nil, !TunProbe.ourProcessRunning(), !exists(backup) else { fail("已有会话，请先断开") }
        guard TunProbe.foreignHalfRoutes().isEmpty, TunProbe.conflictingTun() == nil,
              let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) else {
            done(false, ["error": "物理路由或 TUN 冲突", "warnings": warnings()])
        }
        guard let raw = try? Data(contentsOf: path), let tk = try? TeamKeyReader.decode(raw),
              let yaml = try? ConfigBuilder.tunConfig(tk, physInterface: phys) else { fail("文件不可读或验签、配置生成失败") }
        guard let switches = ProxySwitches.snapshot() else { fail("无法读取系统代理") }
        do {
            try JSONEncoder().encode(switches).write(to: backup, options: .atomic)
            try raw.write(to: input, options: .atomic)
            try Data(yaml.utf8).write(to: Env.runtimeYAML, options: .atomic)
        } catch {
            _ = restore()
            fail("无法写入运行配置")
        }
        if !switches.apply(enabled: false) || SystemProxyState.current().isEnabled {
            _ = restore()
            fail("无法关闭系统代理")
        }
        let r = helper("start")
        try? FileManager.default.removeItem(at: input)
        guard r.status == 0 else {
            let restored = restore()
            done(false, ["error": r.status == 1 ? auth : "helper 启动失败，请检查授权、配置和路由",
                         "code": r.status, "proxyRestored": restored, "warnings": warnings()])
        }
        let until = Date().addingTimeInterval(60)
        repeat {
            let ip = await Prober.firstIP(tk.constraints.probeURLs)
            let trace = await ClaudeTrace.live(expectedIP: tk.constraints.expectedExitIP,
                                               logURL: state.appendingPathComponent("mihomo.log"))
            guard running != nil, TunProbe.physicalRouteFailure(phys, recordURL: state.appendingPathComponent("routes-owned")) == nil
            else { stop("进程或物理路由校验失败") }
            switch ConnectVerifier.evaluate(tun: TunProbe.tunInterface(), lower: TunProbe.routeInterface("1.1.1.1"),
                mid: TunProbe.routeInterface("64.1.1.1"), upper: TunProbe.routeInterface("128.1.1.1"),
                exitIP: ip, expectedIP: tk.constraints.expectedExitIP, trace: trace.verdict) {
            case .connected:
                var result = status()
                result["exitIP"] = ip
                result["claudeTraceSG"] = true
                done(true, result)
            case .leaked: stop("检测到路由或 Claude 出口泄漏")
            case .waiting: try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        } while Date() < until
        stop("出口或 Claude trace 验证超时")
    }
}

// Persist only switches we turn off. PAC and discovery are independent.
// Never rewrite credentials, server addresses or PAC URLs.
private struct ProxySwitches: Codable {
    let created: Date
    let active: [String: [String]]
    static let controls = ["webproxy": "webproxystate", "securewebproxy": "securewebproxystate",
                           "socksfirewallproxy": "socksfirewallproxystate", "autoproxyurl": "autoproxystate",
                           "proxyautodiscovery": "proxyautodiscovery"]
    static func isOn(_ name: String, _ key: String) -> Bool? {
        let r = Shell.run(SystemProxyControl.networksetup, ["-get" + key, name])
        guard r.status == 0 else { return nil }
        let lines = r.output.components(separatedBy: .newlines)
        if lines.contains("Enabled: Yes") || lines.contains("Auto Proxy Discovery: On") { return true }
        if lines.contains("Enabled: No") || lines.contains("Auto Proxy Discovery: Off") { return false }
        return nil
    }
    static func snapshot() -> ProxySwitches? {
        let services = SystemProxyControl.services()
        guard !services.isEmpty else { return nil }
        var active = [String: [String]]()
        for name in services {
            for key in controls.keys {
                guard let enabled = isOn(name, key) else { return nil }
                if enabled { active[name, default: []].append(key) }
            }
        }
        return ProxySwitches(created: Date(), active: active)
    }
    func apply(enabled: Bool) -> Bool {
        guard (-300...ProxyBackup.maxAge).contains(-created.timeIntervalSinceNow) else { return false }
        var ok = true
        for (name, keys) in active {
            for key in keys {
                guard let flag = Self.controls[key] else { return false }
                if Self.isOn(name, key) == enabled { continue }
                let r = Shell.run(SystemProxyControl.networksetup, ["-set" + flag, name, enabled ? "on" : "off"])
                if r.status != 0 || Self.isOn(name, key) != enabled { ok = false }
            }
        }
        return ok
    }
}
