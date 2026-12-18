import Foundation
import Darwin

enum AgentCLI {
    typealias Object = [String: Any]
    static let executable = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL
    static let preferences = UserDefaults(suiteName: "com.claudeguard.mvp")!
    static let base = URL(fileURLWithPath: "/Library/Application Support/ClaudeGuardMVP")
    static let state = base.appendingPathComponent("session")
    static let input = Env.runtimeDir.appendingPathComponent("cli-input.teamkey")
    static let backup = Env.runtimeDir.appendingPathComponent("cli-proxy.json")
    static let staleBackup = Env.runtimeDir.appendingPathComponent("cli-proxy.json.stale")
    static let diagnosticsFile = Env.runtimeDir.appendingPathComponent("cli-last-diagnostics.txt")
    static let auth = "需要先 install-helper 或授权"
    static let help = """
    claude-guard-mvp 0.3.6  <command> [--json]
      install-helper | uninstall-helper   管理员授权
      start [--teamkey PATH] | stop | status
      check [--teamkey PATH] | selftest [--teamkey PATH]
      dns-check | claude-trace [EXPECTED_IP]
      sniffer-ip-test [TRAP_IP] [--teamkey PATH]
      env | preflight | logs [--tail N]
      import-teamkey PATH                 验签并保存路径
    \(Diagnostics40CLI.help)
    """
    // Lazy so the export-only path never starts a writer or competes for its lease.
    private static let recorder = Diagnostics40Runtime.start(.cli)
    private static func finishCommand(_ ok: Bool) {
        Diagnostics40Trace.current?.finish(ok ? .ok : .fail)
        recorder.requestExit()
    }

    static var json: Bool { CommandLine.arguments.contains("--json") }
    static func done(_ ok: Bool, _ fields: Object = [:], code: Int32 = 1) -> Never {
        var data = fields
        data["ok"] = ok
        let options: JSONSerialization.WritingOptions = json ? [.sortedKeys] : [.sortedKeys, .prettyPrinted]
        let output = try! JSONSerialization.data(withJSONObject: data, options: options)
        print(String(decoding: output, as: UTF8.self))
        finishCommand(ok)
        exit(ok ? 0 : code)
    }
    static func fail(_ why: String) -> Never { done(false, ["error": why]) }
    static func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }
    static func read(_ name: String) -> String? {
        (try? String(contentsOf: state.appendingPathComponent(name), encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    static var running: Int32? {
        let call = Diagnostics40Trace.current?.dispatch(.coreState)
        guard let pid = Int32(read("mihomo.pid") ?? ""), pid > 1, TunProbe.pidAlive(pid),
              TunProbe.commandLine(pid)?.contains(state.appendingPathComponent("runtime.yaml").path) == true
        else {
            Diagnostics40Trace.current?.core(call, seen: false)
            return nil
        }
        Diagnostics40Trace.current?.core(call, seen: true)
        return pid
    }
    static func helper(_ action: String) -> CommandResult {
        Shell.run("/usr/bin/sudo", ["-n", "--", base.appendingPathComponent("helper/\(action)-helper").path])
    }
    static let monitorFile = Env.runtimeDir.appendingPathComponent("cli-monitor.json")
    static let failureFile = Env.runtimeDir.appendingPathComponent("cli-monitor-error.txt")
    static var sessionID: String? {
        read("routes-owned")?.components(separatedBy: .newlines).first {
            $0.hasPrefix("session: ")
        }.map { String($0.dropFirst(9)) }.flatMap {
            $0.range(of: "^[0-9]+-[0-9]+$", options: .regularExpression) == nil ? nil : $0
        }
    }
    static func acquireLock() -> Bool {
        let fd = open(Env.runtimeDir.appendingPathComponent("cli.lock").path,
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 { return true } // Held until exit.
        close(fd)
        return false
    }
    struct Pulse: Codable {
        let session: String
        let pid: Int32
        let checks: Int
        let uptime: TimeInterval
    }
    static var pulse: Pulse? {
        guard let session = sessionID,
              let data = try? Data(contentsOf: monitorFile),
              let pulse = try? JSONDecoder().decode(Pulse.self, from: data),
              pulse.session == session, pulse.pid > 1, pulse.checks > 0,
              (0...12).contains(ProcessInfo.processInfo.systemUptime - pulse.uptime),
              TunProbe.pidAlive(pulse.pid) else { return nil }
        let args = Shell.run("/bin/ps", ["-ww", "-p", String(pulse.pid), "-o", "command="])
        guard args.status == 0, args.output.trimmingCharacters(in: .whitespacesAndNewlines)
            .hasSuffix(" --mvp-cli __monitor " + session) else { return nil }
        return pulse
    }
    static var monitored: Bool { pulse != nil }
    static var domain: String { "gui/\(getuid())" }
    static func label(_ session: String) -> String { "com.claudeguard.mvp.ipv6." + session }
    static func retire(_ session: String) {
        _ = Shell.run("/bin/launchctl", ["bootout", domain + "/" + label(session)])
    }

    // A session-scoped user job, independent of the calling shell/process group.
    // No login item, no persistent plist, no GUI executable and no root job.
    static func launchMonitor() -> Bool {
        guard let session = sessionID else { return false }
        let plist = FileManager.default.temporaryDirectory.appendingPathComponent(label(session) + ".plist")
        let job: Object = ["Label": label(session), "RunAtLoad": true, "KeepAlive": false,
                           "ProgramArguments": [executable.path, "--mvp-cli", "__monitor", session]]
        defer { try? FileManager.default.removeItem(at: plist) }
        do {
            try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0)
                .write(to: plist, options: .atomic)
        } catch { return false }
        try? FileManager.default.removeItem(at: monitorFile)
        guard Shell.run("/bin/launchctl", ["bootstrap", domain, plist.path]).status == 0 else { return false }
        let deadline = ProcessInfo.processInfo.systemUptime + 12
        while ProcessInfo.processInfo.systemUptime < deadline && sessionID == session {
            if let current = pulse, current.session == session, current.checks >= 2 { return true }
            if exists(failureFile) { break }
            usleep(250_000)
        }
        return false
    }

    // Keep the short-circuit checks, failure snapshot and original stop
    // inside one task-local scope, including any inherited child tasks.
    static func watchRound<T>(_ writer: Diagnostics40Recorder, running: () -> Bool,
                              tunMatches: () -> Bool, ipv6: () -> Bool,
                              then: (Bool) -> T) -> T {
        withCommand(writer) {
            let observation = Diagnostics40Trace.current
            observation?.begin(.watch)
            let healthy = running() && tunMatches() && ipv6()
            observation?.result(.watch, healthy)
            return then(healthy)
        }
    }

    static func monitor(_ session: String) -> Never {
        guard sessionID == session else { recorder.requestExit(); exit(1) }
        umask(0o077)
        var checks = 0
        while sessionID == session {
            let again: Bool = watchRound(recorder, running: { running != nil },
                tunMatches: { read("tun.name") == TunProbe.tunInterface() },
                ipv6: { TunProbe.ipv6Failure() == nil }) { healthy in
                let observation = Diagnostics40Trace.current
                if healthy {
                    checks += 1
                    let beat = Pulse(session: session, pid: getpid(), checks: checks,
                                     uptime: ProcessInfo.processInfo.systemUptime)
                    if let data = try? JSONEncoder().encode(beat),
                       (try? data.write(to: monitorFile, options: .atomic)) != nil {
                        observation?.finish(.ok)
                        sleep(5)
                        return true
                    }
                }
                guard sessionID == session else { observation?.finish(.unknown); return false }
                let why = "CLI 会话进程、IPv6 拒绝路由或复核记录失效，已请求断开，请检查代理和 DNS"
                saveFailureDiagnostics(why)
                try? Data(why.utf8).write(to: failureFile, options: .atomic)
                // During startup the parent holds the lock and acts on the error.
                guard acquireLock() else { observation?.finish(.fail); sleep(1); return true }
                guard sessionID == session else { observation?.finish(.unknown); return false }
                observation?.decision(.watch, .monitorUnconfirmed)
                stop(why, fromMonitor: true)
            }
            if !again { break }
        }
        recorder.requestExit()
        exit(0)
    }

    static func writePrivate(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Save a redacted failure snapshot (mode 0600, proxies omitted, UUIDs redacted)
    /// before stop/restore deletes live session files. Never emits raw content to stdout.
    static func saveFailureDiagnostics(_ reason: String) {
        let logURL = state.appendingPathComponent("mihomo.log")
        let dnsURL = state.appendingPathComponent("dns-session")
        let report = TunProbe.diagnosticReport(logURL: logURL, dnsSessionURL: dnsURL,
                                               runtimeURL: Env.runtimeYAML, foreign: foreignRoutes())
        var sections = ["# \(SessionClock.stamp())\nreason: \(TunProbe.redact(reason))"]
        if let owned = read("routes-owned"), !owned.isEmpty {
            sections.append("session/routes-owned\n" + TunProbe.redact(owned))
        }
        sections.append(TunProbe.failureSnapshot(report: report, logURL: logURL,
                                                 runtimeURL: Env.runtimeYAML,
                                                 dnsSessionURL: dnsURL, foreign: foreignRoutes()))
        let text = TunProbe.redact(sections.joined(separator: "\n\n")) + "\n"
        try? writePrivate(Data(text.utf8), to: diagnosticsFile)
    }

    static func conflictingTun() -> String? {
        guard let iface = TunProbe.defaultInterface(), iface.hasPrefix("utun") else { return nil }
        if running != nil || TunProbe.ourProcessRunning() { return nil }
        if iface == TunProbe.tunInterface() {
            return "默认路由被残留的 MVP TUN \(iface) 接管，请执行 stop 清理"
        }
        return "默认路由已被 \(iface) 接管（其他 TUN/VPN 正在运行）"
    }

    static func foreignRoutes() -> [TunProbe.HalfRoute] {
        let routes = TunProbe.explicitHalfRoutes()
        guard running != nil, sessionID != nil, let tun = read("tun.name"),
              tun.hasPrefix("utun"), tun == TunProbe.tunInterface(),
              let record = read("routes-owned") else { return routes }
        let entries = Set(record.components(separatedBy: .newlines))
        guard entries.contains("tun: " + tun) else { return routes }
        return routes.filter { $0.iface != tun || !entries.contains("half: " + $0.net) }
    }
    static func warnings() -> [String] {
        var result = [DNSProbe.legacyServiceWarning(), conflictingTun()].compactMap { $0 }
        if DNSProbe.tailscaleOverridesDefault() { result.append("Tailscale 覆盖默认 DNS") }
        result += foreignRoutes().map { "外来路由 \($0.net) → \($0.iface)" }
        if running == nil && exists(state.appendingPathComponent("dns-session")) {
            result.append("检测到未恢复的 CLI DNS 会话（dns-session），请执行 stop")
        }
        if running == nil && (exists(state.appendingPathComponent("routes-owned")) || exists(state.appendingPathComponent("tun.name"))) {
            result.append("检测到残留 CLI 路由/TUN 会话记录，请执行 stop")
        }
        if running == nil && exists(backup) {
            result.append("检测到未清理的 CLI 系统代理备份，请执行 stop")
        }
        if running != nil && !monitored { result.append("CLI IPv6 复核进程未运行，请断开") }
        if exists(failureFile) { result.append("CLI 复核失败，已请求断开，请检查代理和 DNS") }
        return result
    }
    static func routeProbeTargets() -> [String] {
        var targets = ["default", "1.1.1.1", "64.1.1.1", "128.1.1.1", "223.5.5.5", "119.29.29.29", "192.0.2.217"]
        if let record = read("routes-owned") {
            for line in record.components(separatedBy: .newlines)
                where line.hasPrefix("target: ") || line.hasPrefix("via: ") {
                let ip = String(line.split(separator: " ").last ?? "")
                if !ip.isEmpty, inet_addr(ip) != INADDR_NONE, !targets.contains(ip) {
                    targets.append(ip)
                }
            }
        }
        return targets
    }
    static func status() -> Object {
        var routes = [String: [String: String]]()
        for ip in routeProbeTargets() {
            routes[ip] = ["interface": TunProbe.routeInterface(ip) ?? "", "gateway": TunProbe.routeGateway(ip) ?? ""]
        }
        let pid = running
        let tun = read("tun.name")
        var rejected = [String: Bool]()
        for (index, ip) in TunProbe.ipv6Targets.enumerated() {
            rejected[ip] = tun.map { TunProbe.ipv6Rejected(ip, on: $0, index: index) } ?? false
        }
        let current = pulse
        return ["ipv6Reject": rejected, "ipv6Monitor": current != nil,
                "monitorPid": current?.pid as Any, "monitorChecks": current?.checks ?? 0, "pid": pid as Any, "mihomo": pid != nil, "guiPids": TunProbe.runningPIDs(),
                "tun": TunProbe.tunInterface() as Any, "routes": routes,
                "systemProxy": SystemProxyState.current().isEnabled || SystemProxyControl.anyEnabled(),
                "dns": DNSProbe.defaultResolvers(),
                "dnsSession": exists(state.appendingPathComponent("dns-session")),
                "routesOwned": exists(state.appendingPathComponent("routes-owned")),
                "tailscaleDnsOverride": DNSProbe.tailscaleOverridesDefault(),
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
                "diagnosticsSaved": exists(diagnosticsFile),
                "guiProxyBackup": SystemProxyControl.validity().reason]
    }
    // osascript runs in the caller's desktop session. Pass paths as arguments,
    // never as AppleScript source. Only a numeric failure crosses this boundary.
    static let authorizationScript = """
    on run argv
        set installerPath to item 1 of argv
        set actionName to item 2 of argv
        set callerUID to item 3 of argv
        set shellCommand to "/bin/bash -p " & quoted form of installerPath & " " & quoted form of actionName & " " & quoted form of callerUID
        try
            with timeout of 3600 seconds
                do shell script shellCommand with administrator privileges
            end timeout
            return "CGMVP OK"
        on error errorText number errorNumber
            return "CGMVP " & (errorNumber as text)
        end try
    end run
    """

    static func administer(_ action: String) -> Never {
        let script = Env.resources.appendingPathComponent("cli/install.sh")
        let result = Shell.run("/usr/bin/osascript", ["-e", authorizationScript, script.path, action, String(getuid())])
        let reply = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        if result.status == 0 && reply == "CGMVP OK" {
            done(true, ["installed": action == "install-helper", "verified": true])
        }
        guard result.status == 0, reply.hasPrefix("CGMVP "), let number = Int(reply.dropFirst(6)) else {
            done(false, ["stage": "osascript", "code": result.status,
                         "error": "无法运行管理员授权脚本，请从当前登录桌面启动 CLI 并检查 /usr/bin/osascript"])
        }
        let reason: (String, String)
        switch number {
        case -128, -60006: reason = ("cancelled", "已取消管理员授权，未执行安装或卸载")
        case -1712: reason = ("timeout", "管理员授权或执行超时，请先检查 helper 状态")
        case -60005, -60007: reason = ("authorization", "系统拒绝授权或无法交互，请在已解锁的控制台桌面重试")
        case 40: reason = ("installer", "安装脚本未获得 root 权限或参数错误")
        case 41: reason = ("console", "调用用户与当前控制台用户不一致，请在登录桌面重试")
        case 42: reason = ("directories", "请检查 ClaudeGuardMVP 和 /etc/sudoers.d 的属主、权限、ACL 及符号链接")
        case 43: reason = ("lock", "helper 正忙或无法建立锁，请检查 ClaudeGuardMVP/lock")
        case 44: reason = ("session", "仍有运行会话或恢复记录，请先执行 stop")
        case 45: reason = ("copy", "无法复制 helper，请检查 app 资源是否完整及目标磁盘权限")
        case 46: reason = ("rule-write", "无法写入 sudoers 临时规则或设置权限")
        case 47: reason = ("rule-syntax", "visudo 拒绝了候选规则，未替换现有规则")
        case 48: reason = ("publish", "无法替换或移除 helper 和 sudoers 规则")
        case 49: reason = ("helper-mode", "helper 目录或文件的 root:wheel 属主、权限校验失败")
        case 50: reason = ("rule-mode", "sudoers 规则的 root:wheel 0440 或 visudo 校验失败")
        case 51: reason = ("access", "控制台用户不可写校验失败，请检查 ACL、目录权限及 sudo 执行权限")
        case 52: reason = ("sudoers", "系统 sudoers 校验失败，请管理员运行 visudo -cf /etc/sudoers")
        case 53: reason = ("policy", "未找到两个 helper 的免密授权，请检查 sudo -l 和 sudoers.d 包含设置")
        case 54: reason = ("cleanup", "回滚或清理未完成，请管理员检查安装目录、锁和 sudoers 规则")
        default: reason = ("authorization", "授权或脚本启动失败，请检查控制台会话和 app 的读取权限")
        }
        done(false, ["stage": reason.0, "code": number, "error": reason.1])
    }

    static func dnsCheckCommand() -> Never {
        let iface = TunProbe.defaultInterface()
        let service = iface.flatMap { DNSProbe.service(for: $0) }
        let serviceDNS = service.map { DNSProbe.serviceDNS($0) } ?? []
        let defaults = DNSProbe.defaultResolvers()
        let override = DNSProbe.tailscaleOverridesDefault()
        let present = DNSProbe.tailscalePresent()
        let legacy = DNSProbe.legacyServiceWarning()
        let ips = DNSProbe.resolve("ipinfo.io")
        let ok = !ips.isEmpty && !override && !defaults.isEmpty
        var out: Object = [
            "interface": iface as Any,
            "service": service as Any,
            "serviceDNS": serviceDNS,
            "defaultResolvers": defaults,
            "tailscaleDnsOverride": override,
            "tailscalePresent": present,
            "legacyService": legacy as Any,
            "ipinfoResolved": !ips.isEmpty,
            "resolvedCount": ips.count,
        ]
        if ips.isEmpty {
            out["error"] = "系统 resolver 无法解析 ipinfo.io"
        } else if override {
            out["error"] = "Tailscale DNS（100.100.100.100）仍为默认 resolver，会绕过 TUN"
        } else if defaults.isEmpty {
            out["error"] = "无法读取 scutil --dns 默认 resolver"
        }
        done(ok, out, code: 4)
    }

    static func safeIP(_ value: String?) -> String? {
        guard let value, !value.isEmpty, value.count <= 64 else { return nil }
        if inet_addr(value) != INADDR_NONE { return value }
        if value.contains(":"), value.range(of: "^[0-9A-Fa-f:]+$", options: .regularExpression) != nil {
            return value
        }
        return nil
    }

    static func safeLoc(_ value: String?) -> String? {
        guard let value, value.range(of: "^[A-Za-z]{2,8}$", options: .regularExpression) != nil else { return nil }
        return value.uppercased()
    }

    static func claudeTraceCommand(expected: String?) -> Never {
        final class Box { var snap: ClaudeTrace.Snapshot?; var verdict: ClaudeTrace.Verdict? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        Task {
            let r = await ClaudeTrace.live(expectedIP: expected, logURL: state.appendingPathComponent("mihomo.log"))
            box.snap = r.snapshot
            box.verdict = r.verdict
            sem.signal()
        }
        sem.wait()
        let verdict = box.verdict ?? .unavailable("no result")
        let kind: String
        switch verdict {
        case .ok: kind = "ok"
        case .leaked: kind = "leaked"
        case .unavailable: kind = "unavailable"
        }
        var out: Object = [
            "ip": safeIP(box.snap?.ip) as Any,
            "loc": safeLoc(box.snap?.loc) as Any,
            "verdict": kind,
            "leaked": verdict.isLeaked,
        ]
        if !verdict.isOk { out["error"] = verdict.reason }
        done(verdict.isOk, out)
    }

    static func run(_ args: [String]) -> Never {
        if Diagnostics40CLI.requested(args) { Diagnostics40CLI.run(downloads: .noSilentBasis) }
        umask(0o077)
        _ = recorder
        var argv = args.filter { $0 != "--json" }
        let cmd = argv.isEmpty ? "--help" : argv.removeFirst()
        if cmd == "__monitor", argv.count == 1, getuid() != 0 { monitor(argv[0]) }
        var key = preferences.string(forKey: "teamKeyPath") ?? Env.defaultTeamKey.path
        var n = 30
        var trapIP = SnifferRouteTest.defaultTrapIP
        var expectedTraceIP: String? = nil
        if ["start","selftest","import-teamkey","check"].contains(cmd), argv.count == 2, argv[0] == "--teamkey" {
            key = argv[1]
            argv.removeAll()
        } else if cmd == "sniffer-ip-test" {
            if let idx = argv.firstIndex(of: "--teamkey") {
                guard idx + 1 < argv.count else { done(false, ["error": help], code: 2) }
                key = argv[idx + 1]
                argv.removeSubrange(idx...(idx + 1))
            }
            if argv.count == 1 {
                trapIP = argv.removeFirst()
            }
        } else if cmd == "claude-trace" {
            if argv.count == 2, argv[0] == "--expected" {
                expectedTraceIP = argv[1]
                argv.removeAll()
            } else if argv.count == 1 {
                expectedTraceIP = argv.removeFirst()
            }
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
        withCommand(recorder) {
            execute(cmd, path: path, n: n, expectedTraceIP: expectedTraceIP, trapIP: trapIP)
        }
    }

    static func withCommand<T>(_ writer: Diagnostics40Recorder, _ body: () -> T) -> T {
        Diagnostics40Trace.$current.withValue(Diagnostics40Trace(writer), operation: body)
    }

    // Evaluate the existing checks lazily and in order. No helper or core
    // dispatch can precede a rejection here.
    static func rejection(uid: () -> Bool, console: () -> Bool, helper: () -> Bool,
                          runtime: () throws -> Void, lock: () -> Bool) -> String? {
        func reject(_ message: String) -> String {
            Diagnostics40Trace.current?.decision(.preflight, .preflight)
            Diagnostics40Trace.current?.finish(.fail, coverage: .allBranchesObserved)
            return message
        }
        guard uid(), console(), helper() else { return reject(auth) }
        do { try runtime() } catch { return reject("无法创建运行目录") }
        guard lock() else { return reject("正在执行其他操作") }
        return nil
    }

    private static func execute(_ cmd: String, path: URL, n: Int,
                                expectedTraceIP: String?, trapIP: String) -> Never {
        switch cmd {
        case "--help", "-h", "help":
            if json { done(true, ["help": help]) }
            print(help)
            finishCommand(true)
            exit(0)
        case "install-helper", "uninstall-helper":
            administer(cmd)
        case "env", "status", "preflight": done(true, status())
        case "dns-check":
            dnsCheckCommand()
        case "claude-trace":
            if let expectedTraceIP, inet_addr(expectedTraceIP) == INADDR_NONE {
                done(false, ["error": "期望出口 IP 格式不合法"], code: 2)
            }
            claudeTraceCommand(expected: expectedTraceIP)
        case "sniffer-ip-test":
            guard inet_addr(trapIP) != INADDR_NONE else {
                done(false, ["error": "trap IP 不是合法 IPv4"], code: 2)
            }
            let rc = SnifferRouteTest.run(teamkeyPath: path.path, trapIP: trapIP, quiet: json)
            if json {
                done(rc == 0, ["trapIP": trapIP, "snifferPassed": rc == 0], code: rc == 0 ? 0 : 1)
            }
            finishCommand(rc == 0)
            exit(rc)
        case "logs": done(true, logs(n))
        case "selftest":
            let r = Shell.run(executable.path, ["--selftest", path.path])
            done(r.status == 0, ["selftest": r.status == 0 ? "PASS" : "FAIL"])
        case "check":
            let result = CorePathCheck.run(teamkeyPath: path.path) { _ in }
            let ip = result.exitIP.flatMap { inet_addr($0) == INADDR_NONE ? nil : $0 }
            done(result.passed, ["exitIP": ip as Any, "claudeTraceSG": result.passed])
        case "import-teamkey":
            guard (try? TeamKeyReader.load(path: path)) != nil else { fail("文件不可读或验签解密失败") }
            preferences.set(path.path, forKey: "teamKeyPath")
            done(preferences.synchronize(), ["verified": true])
        case "start", "stop":
            if let message = rejection(
                uid: { getuid() != 0 },
                console: { Shell.run("/usr/bin/stat", ["-f","%u","/dev/console"]).output
                    .trimmingCharacters(in: .whitespacesAndNewlines) == String(getuid()) },
                helper: { exists(base.appendingPathComponent("helper/\(cmd)-helper")) },
                runtime: { try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true) },
                lock: acquireLock
            ) {
                // Already settled at the gate. Keep the original output and exit path.
                return Diagnostics40Trace.$current.withValue(nil) { () -> Never in fail(message) }
            }
            if cmd == "stop" { stop() }
            // Task inherits the command's immutable task-local action.
            Task { await start(path) }
            dispatchMain()
        default: done(false, ["error": help], code: 2)
        }
    }

    enum RestoreOutcome {
        case restored
        case quarantinedStale
        case failedKeepBackup
    }

    static func restoreDetailed() -> RestoreOutcome {
        try? FileManager.default.removeItem(at: input)
        guard exists(backup) else { return .restored }
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        let data = try? Data(contentsOf: backup)
        let saved = data.flatMap { try? JSONDecoder().decode(ProxySwitches.self, from: $0) }
        guard let saved, saved.isFresh() else {
            // 0.2.4: never apply an expired/corrupt proxy backup; quarantine it to .stale
            // so stop/start are not permanently wedged. Valid fresh backups are never touched here.
            try? FileManager.default.removeItem(at: staleBackup)
            do {
                try FileManager.default.moveItem(at: backup, to: staleBackup)
                return .quarantinedStale
            } catch {
                return .failedKeepBackup
            }
        }
        guard saved.apply(enabled: true) else { return .failedKeepBackup }
        do { try FileManager.default.removeItem(at: backup); return .restored }
        catch { return .failedKeepBackup }
    }

    static func restore() -> Bool { restoreDetailed() == .restored }

    static func startHelperFailure(_ code: Int32) -> (String, String) {
        switch code {
        case 1: return ("authorization", auth)
        case 10: return ("console", "无法识别当前控制台用户")
        case 11: return ("binary", "helper 缺少 mihomo 核心，请重新 install-helper")
        case 12: return ("config", "缺少运行时配置 runtime.yaml")
        case 13: return ("engine", "无法创建 mihomo 运行目录")
        case 14: return ("config-validate", "mihomo 配置校验失败（mihomo -t）")
        case 15: return ("verify", "控制台用户、teamkey 验签或配置比对失败")
        case 16: return ("routing", "路由、网关、DNS 或 IPv6 接管校验失败并已回滚")
        case 17: return ("foreign-route", "存在外来 /1 或 /2 路由占用，已 fail-closed 拒绝启动")
        case 18: return ("session-busy", "helper 正忙或存在未清理的会话记录，请先执行 stop")
        case 20: return ("startup", "mihomo 启动后异常退出")
        default: return ("helper", "helper 启动失败，请检查授权、配置和路由")
        }
    }

    static func stop(_ failure: String? = nil, fromMonitor: Bool = false) -> Never {
        let observation = Diagnostics40Trace.current
        let stage: Diagnostics40.Kind = failure == nil ? .disconnect : .rollback
        observation?.begin(stage)
        let session = sessionID
        let call = observation?.dispatch(.stop)
        let r = helper("stop")
        observation?.returned(call, status: r.status)
        if r.status != 0 { observation?.decision(stage, .stop) }
        if r.status == 1 { fail(auth) }
        if r.status == 18 { fail("helper 正忙") }
        if r.status == 15 { fail(auth) }
        if r.status == 0 { try? FileManager.default.removeItem(at: monitorFile) }
        let restoreOutcome = restoreDetailed()
        let restored = restoreOutcome == .restored
        observation?.result(.restore, restored)
        let quarantined = restoreOutcome == .quarantinedStale
        if let session, r.status == 0 || sessionID != session {
            // A monitor removing its own job can be terminated by launchd.
            // Complete restoration first and do not rely on a reply from it.
            retire(session)
        }
        if fromMonitor { finishCommand(false); exit(1) }
        var result = status()
        result["proxyRestored"] = restored
        if quarantined {
            result["proxyBackupQuarantined"] = true
            var list = (result["warnings"] as? [String]) ?? []
            list.append("已隔离过期或损坏的 CLI 代理备份（未套用），请核对系统代理设置")
            result["warnings"] = list
        }
        let backupCleared = restored || quarantined
        let clean = r.status == 0 && backupCleared && running == nil && !exists(state.appendingPathComponent("dns-session"))
        observation?.result(stage, clean)
        if !clean && r.status == 0 { observation?.decision(stage, .unknown) }
        if let failure { result["error"] = failure }
        else if !clean { result["error"] = "请检查进程、路由、DNS 和代理备份" }
        done(clean && failure == nil, result)
    }
    static func start(_ path: URL) async -> Never {
        let observation = Diagnostics40Trace.current
        guard running == nil, !TunProbe.ourProcessRunning(), !exists(backup) else {
            observation?.decision(.preflight, .preflight)
            fail("已有会话，请先断开")
        }
        for file in ["start-body", "stop-body", "verify-runtime"] {
            let installed = base.appendingPathComponent("helper/" + file)
            let bundled = Env.resources.appendingPathComponent("cli/" + file)
            guard FileManager.default.contentsEqual(atPath: installed.path, andPath: bundled.path) else {
                observation?.decision(.preflight, .preflight)
                fail("helper 版本不匹配，请先用当前版本 install-helper")
            }
        }
        guard TunProbe.explicitHalfRoutes().isEmpty, conflictingTun() == nil,
              let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) else {
            observation?.decision(.preflight, .preflight)
            done(false, ["error": "物理路由或 TUN 冲突", "warnings": warnings()])
        }
        guard let raw = try? Data(contentsOf: path), let tk = try? TeamKeyReader.decode(raw),
              let yaml = try? ConfigBuilder.tunConfig(tk, physInterface: phys) else {
            observation?.decision(.config, .unknown)
            fail("文件不可读或验签、配置生成失败")
        }
        guard let switches = ProxySwitches.snapshot() else { fail("无法读取系统代理") }
        do {
            try writePrivate(try JSONEncoder().encode(switches), to: backup)
            try writePrivate(raw, to: input)
            try writePrivate(Data(yaml.utf8), to: Env.runtimeYAML)
        } catch {
            observation?.decision(.config, .config)
            done(false, ["error": "无法写入运行配置", "proxyRestored": restore()])
        }
        if !switches.apply(enabled: false) || SystemProxyState.current().isEnabled || SystemProxyControl.anyEnabled() {
            observation?.decision(.preflight, .preflight)
            done(false, ["error": "无法关闭系统代理", "proxyRestored": restore()])
        }
        observation?.result(.config, true)
        let startCall = observation?.dispatch(.start)
        let r = helper("start")
        observation?.returned(startCall, status: r.status)
        try? FileManager.default.removeItem(at: input)
        guard r.status == 0 else {
            observation?.decision(.attempt, .start)
            let mapped = startHelperFailure(r.status)
            saveFailureDiagnostics("helper start exit \(r.status) (\(mapped.0))")
            let restored = restore()
            done(false, ["stage": mapped.0, "error": mapped.1,
                         "code": r.status, "proxyRestored": restored,
                         "diagnosticsSaved": exists(diagnosticsFile), "warnings": warnings()])
        }
        try? FileManager.default.removeItem(at: failureFile)
        let until = Date().addingTimeInterval(60)
        repeat {
            if let why = TunProbe.ipv6Failure() {
                observation?.decision(.verify, .routeUnconfirmed)
                saveFailureDiagnostics(why)
                stop(why)
            }
            let ip = await Prober.firstIP(tk.constraints.probeURLs)
            observation?.probe(ip.map { $0 == tk.constraints.expectedExitIP ? .matched : .unmatched } ?? .unavailable)
            let trace = await ClaudeTrace.live(expectedIP: tk.constraints.expectedExitIP,
                                               logURL: state.appendingPathComponent("mihomo.log"))
            guard running != nil, TunProbe.physicalRouteFailure(phys, recordURL: state.appendingPathComponent("routes-owned")) == nil
            else {
                observation?.decision(.verify, .unknown)
                saveFailureDiagnostics("进程、IPv6 或物理路由校验失败")
                stop("进程、IPv6 或物理路由校验失败")
            }
            let tun = TunProbe.tunInterface()
            let lower = TunProbe.routeInterface("1.1.1.1")
            let mid = TunProbe.routeInterface("64.1.1.1")
            let upper = TunProbe.routeInterface("128.1.1.1")
            for value in [lower, mid, upper] { observation?.route(tun.map { value == $0 }) }
            switch ConnectVerifier.evaluate(tun: tun, lower: lower, mid: mid, upper: upper,
                exitIP: ip, expectedIP: tk.constraints.expectedExitIP, trace: trace.verdict) {
            case .connected:
                guard read("tun.name") == TunProbe.tunInterface(), launchMonitor() else {
                    observation?.decision(.verify, .monitorUnconfirmed)
                    saveFailureDiagnostics("IPv6 复核未就绪")
                    stop("IPv6 复核未就绪，请检查当前用户的 launchd 登录会话和 guard-cli 执行权限")
                }
                // Reuse the monitor startup window for a final pre-green check (no extra sleep).
                guard running != nil,
                      let activeTun = read("tun.name"), activeTun == TunProbe.tunInterface(),
                      TunProbe.physicalRouteFailure(phys, recordURL: state.appendingPathComponent("routes-owned")) == nil,
                      foreignRoutes().isEmpty,
                      TunProbe.routeMatches("1.1.1.1", activeTun),
                      TunProbe.routeMatches("64.1.1.1", activeTun),
                      TunProbe.routeMatches("128.1.1.1", activeTun) else {
                    observation?.decision(.verify, .unknown)
                    saveFailureDiagnostics("监控就绪复查期间路由、物理出口或 IPv6 漂移")
                    stop("检测到监控就绪期间路由、物理出口或 IPv6 漂移")
                }
                var result = status()
                guard result["ipv6Monitor"] as? Bool == true,
                      let rejected = result["ipv6Reject"] as? [String: Bool],
                      rejected.values.allSatisfy({ $0 }) else {
                    observation?.decision(.verify, .monitorUnconfirmed)
                    saveFailureDiagnostics("IPv6 复核失败")
                    stop("IPv6 复核失败")
                }
                observation?.result(.verify, true)
                result["exitIP"] = ip
                result["claudeTraceSG"] = true
                done(true, result)
            case .leaked(let why):
                let cause: Diagnostics40.Reason
                if tun == nil || tun?.isEmpty == true { cause = .tunUnconfirmed }
                else if let tun, lower == tun, mid == tun, upper == tun { cause = .probeUnconfirmed }
                else { cause = .routeUnconfirmed }
                observation?.decision(.verify, cause)
                saveFailureDiagnostics(why)
                stop("检测到路由或 Claude 出口泄漏")
            case .waiting: try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        } while Date() < until
        observation?.decision(.verify, .verifyWindow)
        saveFailureDiagnostics("出口或 Claude trace 验证超时")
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
    func isFresh(now: Date = Date()) -> Bool {
        (-300...ProxyBackup.maxAge).contains(now.timeIntervalSince(created))
    }
    func apply(enabled: Bool) -> Bool {
        guard isFresh() else { return false }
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
