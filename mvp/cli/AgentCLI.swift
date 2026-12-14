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
    claude-guard-mvp 0.3.3  <command> [--json]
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
    static let monitorFile = Env.runtimeDir.appendingPathComponent("cli-monitor.pid")
    static let failureFile = Env.runtimeDir.appendingPathComponent("cli-monitor-error.txt")
    static var sessionID: String? {
        read("routes-owned")?.components(separatedBy: .newlines).first {
            $0.hasPrefix("session: ")
        }.map { String($0.dropFirst(9)) }
    }
    static func acquireLock() -> Bool {
        let fd = open(Env.runtimeDir.appendingPathComponent("cli.lock").path,
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 { return true } // Held until exit.
        close(fd)
        return false
    }
    static var monitored: Bool {
        guard let session = sessionID,
              let raw = try? String(contentsOf: monitorFile, encoding: .utf8),
              let pid = Int32(raw), pid > 1, TunProbe.pidAlive(pid) else { return false }
        return TunProbe.commandLine(pid)?.contains("--mvp-cli __monitor " + session) == true
    }
    // start returns to the caller. Only this unprivileged child outlives it.
    static func launchMonitor() -> Bool {
        guard let session = sessionID, !session.isEmpty else { return false }
        let child = Process()
        child.executableURL = Bundle.main.executableURL
        child.arguments = ["--mvp-cli", "__monitor", session]
        child.standardInput = FileHandle.nullDevice
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        child.currentDirectoryURL = URL(fileURLWithPath: "/")
        do {
            try child.run()
            try Data(String(child.processIdentifier).utf8).write(to: monitorFile, options: .atomic)
            return child.isRunning && monitored
        } catch { return false }
    }
    static func monitor(_ session: String) -> Never {
        signal(SIGHUP, SIG_IGN)
        while sessionID == session {
            sleep(5)
            guard sessionID == session else { break }
            guard running == nil || read("tun.name") != TunProbe.tunInterface() ||
                    TunProbe.ipv6Failure() != nil else { continue }
            // A concurrent stop/start may have replaced the tunnel while
            // lookups were running. Never stop the replacement session.
            guard acquireLock() else { continue }
            guard sessionID == session else { break }
            let why = "CLI 会话进程或 IPv6 拒绝路由失效，已请求断开，请检查代理和 DNS"
            try? Data(why.utf8).write(to: failureFile, options: .atomic)
            stop(why)
        }
        exit(0)
    }
    static func warnings() -> [String] {
        var result = [DNSProbe.legacyServiceWarning(), TunProbe.conflictingTun()].compactMap { $0 }
        if DNSProbe.tailscaleOverridesDefault() { result.append("Tailscale 覆盖默认 DNS") }
        result += TunProbe.foreignHalfRoutes().map { "外来路由 \($0.net) → \($0.iface)" }
        if running != nil && !monitored { result.append("CLI IPv6 复核进程未运行，请断开") }
        if exists(failureFile) { result.append("CLI 复核失败，已请求断开，请检查代理和 DNS") }
        return result
    }
    static func status() -> Object {
        var routes = [String: [String: String]]()
        for ip in ["default", "1.1.1.1", "64.1.1.1", "128.1.1.1", "223.5.5.5", "119.29.29.29", "140.235.96.213"] {
            routes[ip] = ["interface": TunProbe.routeInterface(ip) ?? "", "gateway": TunProbe.routeGateway(ip) ?? ""]
        }
        let pid = running
        let tun = read("tun.name")
        var rejected = [String: Bool]()
        for ip in TunProbe.ipv6Targets {
            rejected[ip] = tun.map { TunProbe.rejectsIPv6(TunProbe.ipv6Lookup(ip), on: $0) } ?? false
        }
        return ["ipv6Reject": rejected, "ipv6Monitor": monitored, "pid": pid as Any, "mihomo": pid != nil, "guiPids": TunProbe.runningPIDs(),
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
        if cmd == "__monitor", argv.count == 1, getuid() != 0 { monitor(argv[0]) }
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
            guard acquireLock() else { fail("正在执行其他操作") }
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
        if r.status == 0 { try? FileManager.default.removeItem(at: monitorFile) }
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
        for file in ["start-body", "stop-body", "verify-runtime"] {
            let installed = base.appendingPathComponent("helper/" + file)
            let bundled = Env.resources.appendingPathComponent("cli/" + file)
            guard FileManager.default.contentsEqual(atPath: installed.path, andPath: bundled.path) else {
                fail("helper 版本不匹配，请先用当前版本 install-helper")
            }
        }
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
            done(false, ["error": "无法写入运行配置", "proxyRestored": restore()])
        }
        if !switches.apply(enabled: false) || SystemProxyState.current().isEnabled {
            done(false, ["error": "无法关闭系统代理", "proxyRestored": restore()])
        }
        let r = helper("start")
        try? FileManager.default.removeItem(at: input)
        guard r.status == 0 else {
            let restored = restore()
            done(false, ["error": r.status == 1 ? auth : "helper 启动失败，请检查授权、配置和路由",
                         "code": r.status, "proxyRestored": restored, "warnings": warnings()])
        }
        try? FileManager.default.removeItem(at: failureFile)
        let until = Date().addingTimeInterval(60)
        repeat {
            if let why = TunProbe.ipv6Failure() { stop(why) }
            let ip = await Prober.firstIP(tk.constraints.probeURLs)
            let trace = await ClaudeTrace.live(expectedIP: tk.constraints.expectedExitIP,
                                               logURL: state.appendingPathComponent("mihomo.log"))
            guard running != nil, TunProbe.physicalRouteFailure(phys, recordURL: state.appendingPathComponent("routes-owned")) == nil
            else { stop("进程、IPv6 或物理路由校验失败") }
            switch ConnectVerifier.evaluate(tun: TunProbe.tunInterface(), lower: TunProbe.routeInterface("1.1.1.1"),
                mid: TunProbe.routeInterface("64.1.1.1"), upper: TunProbe.routeInterface("128.1.1.1"),
                exitIP: ip, expectedIP: tk.constraints.expectedExitIP, trace: trace.verdict) {
            case .connected:
                guard read("tun.name") == TunProbe.tunInterface(), launchMonitor() else {
                    stop("无法启动本轮 IPv6 定时复核")
                }
                var result = status()
                guard result["ipv6Monitor"] as? Bool == true,
                      let rejected = result["ipv6Reject"] as? [String: Bool],
                      rejected.values.allSatisfy({ $0 }) else { stop("IPv6 复核失败") }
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

// Only toggle enabled switches. Verify their original endpoints. PAC and discovery are independent.
// Never rewrite credentials, server addresses or PAC URLs.
private struct ProxySwitches: Codable {
    let created: Date
    let active: [String: [String]]
    // Optional for reading switch-only backups from earlier releases.
    let endpoints: [String: [String: ProxyBackup.Entry]]?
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
    static func endpoint(_ name: String, _ key: String) -> ProxyBackup.Entry? {
        let r = Shell.run(SystemProxyControl.networksetup, ["-get" + key, name])
        guard r.status == 0 else { return nil }
        let entry = SystemProxyControl.parse(r.output)
        return entry.enabled && !entry.server.isEmpty && entry.port > 0 ? entry : nil
    }
    static func snapshot() -> ProxySwitches? {
        let services = SystemProxyControl.services()
        guard !services.isEmpty else { return nil }
        var active = [String: [String]]()
        var endpoints = [String: [String: ProxyBackup.Entry]]()
        for name in services {
            for key in controls.keys {
                guard let enabled = isOn(name, key) else { return nil }
                if enabled {
                    active[name, default: []].append(key)
                    if ["webproxy", "securewebproxy", "socksfirewallproxy"].contains(key) {
                        guard let entry = endpoint(name, key) else { return nil }
                        endpoints[name, default: [:]][key] = entry
                    }
                }
            }
        }
        return ProxySwitches(created: Date(), active: active, endpoints: endpoints)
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
        if enabled, let endpoints {
            for (name, table) in endpoints {
                for (key, expected) in table {
                    guard let actual = Self.endpoint(name, key), actual.server == expected.server,
                          actual.port == expected.port else { return false }
                }
            }
        }
        return ok
    }
}
