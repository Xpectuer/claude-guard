// Claude Guard MVP — minimal macOS TUN forwarder for the DMIT HK -> Singapore line.
//
// Design constraints (see ../README.md and ../EXPERIENCE.md):
//  - no system proxy, no proxy env vars, TUN only
//  - one fixed VLESS+Reality proxy from the .teamkey, no groups, no load balancing
//  - secrets live in memory only (never logged, never printed, never committed)
//
// This file intentionally stays self-contained: no Xcode project, no package manager.

import AppKit
import CoreGraphics
import ImageIO
import CryptoKit
import Foundation
import SwiftUI

// MARK: - Paths

enum Env {
    static let runtimeDir: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/ClaudeGuardMVP", isDirectory: true)
    static var runtimeYAML: URL { runtimeDir.appendingPathComponent("runtime.yaml") }
    static var pidFile: URL { runtimeDir.appendingPathComponent("mihomo.pid") }
    static var logFile: URL { runtimeDir.appendingPathComponent("mihomo.log") }
    static var proxyBackup: URL { runtimeDir.appendingPathComponent("system-proxy-backup.json") }
    static var validateDir: URL { runtimeDir.appendingPathComponent("validate", isDirectory: true) }

    /// Default teamkey location for this MVP build (owner's admin staging dir).
    static let defaultTeamKey: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".claude-guard-admin/dist/ClaudeGuard-jiaye.teamkey")

    static var resources: URL {
        Bundle.main.resourceURL ?? Bundle.main.bundleURL
    }
    static var mihomoPath: URL { resources.appendingPathComponent("mihomo") }
    static var startScript: URL { resources.appendingPathComponent("start-mihomo.sh") }
    static var stopScript: URL { resources.appendingPathComponent("stop-mihomo.sh") }
    static var adminPubKey: URL { resources.appendingPathComponent("admin.pub") }
}

// MARK: - teamkey decoding (format identical to the old product, code is new)

struct Relay: Decodable {
    let server: String
    let port: Int
    let uuid: String
    let flow: String?
    let sni: String
    let fingerprint: String?
    let publicKey: String
    let shortId: String?

    enum CodingKeys: String, CodingKey {
        case server, port, uuid, flow, sni, fingerprint
        case publicKey = "public_key"
        case shortId = "short_id"
    }
}

struct Constraints: Decodable {
    let expectedExitIP: String
    let probeURLs: [String]
    let claudeDomains: [String]

    enum CodingKeys: String, CodingKey {
        case expectedExitIP = "expected_exit_ip"
        case probeURLs = "probe_urls"
        case claudeDomains = "claude_domains"
    }
}

struct TeamKey: Decodable {
    let schemaVersion: Int?
    let memberName: String?
    let dnsProfile: String?
    let relay: Relay
    let constraints: Constraints

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case memberName = "member_name"
        case dnsProfile = "dns_profile"
        case relay, constraints
    }
}

enum TeamKeyError: LocalizedError {
    case fileMissing(String)
    case malformed(String)
    case badSignature
    case decryptFailed
    case missingAdminKey

    var errorDescription: String? {
        switch self {
        case .fileMissing(let p): return "找不到 .teamkey 文件：\(p)"
        case .malformed(let why): return "teamkey 格式错误：\(why)"
        case .badSignature: return "teamkey 验签失败（文件被篡改或公钥不匹配）"
        case .decryptFailed: return "teamkey 解密失败"
        case .missingAdminKey: return "缺少 admin.pub，无法验签"
        }
    }
}

enum TeamKeyReader {
    private static let magic = Data("claude-guard.teamkey.v1\0".utf8)

    private static func u32be(_ n: Int) -> Data {
        var v = UInt32(n).bigEndian
        return withUnsafeBytes(of: &v) { Data($0) }
    }

    static func adminPublicKeyData() throws -> Data {
        let candidates = [Env.adminPubKey,
                          Env.runtimeDir.appendingPathComponent("admin.pub")]
        for url in candidates {
            guard let raw = try? String(contentsOf: url, encoding: .utf8) else { continue }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if let data = Data(base64Encoded: trimmed), data.count == 32 { return data }
        }
        throw TeamKeyError.missingAdminKey
    }

    static func load(path: URL) throws -> TeamKey {
        guard FileManager.default.fileExists(atPath: path.path) else {
            throw TeamKeyError.fileMissing(path.path)
        }
        let envelope: [String: Any]
        do {
            let raw = try Data(contentsOf: path)
            guard let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
                throw TeamKeyError.malformed("顶层不是 JSON 对象")
            }
            envelope = obj
        } catch let err as TeamKeyError {
            throw err
        } catch {
            throw TeamKeyError.malformed("无法解析 JSON")
        }

        guard let v = envelope["v"] as? Int else { throw TeamKeyError.malformed("缺少 v") }
        guard let nonceB64 = envelope["nonce"] as? String,
              let ctB64 = envelope["ciphertext"] as? String,
              let sigB64 = envelope["signature"] as? String else {
            throw TeamKeyError.malformed("缺少 nonce/ciphertext/signature")
        }
        guard let nonce = Data(base64Encoded: nonceB64), nonce.count == 12,
              let ciphertext = Data(base64Encoded: ctB64), ciphertext.count > 16,
              let signature = Data(base64Encoded: sigB64), signature.count == 64 else {
            throw TeamKeyError.malformed("Base64 字段长度不合法")
        }

        let pubRaw = try adminPublicKeyData()
        let pubKey: Curve25519.Signing.PublicKey
        do { pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubRaw) }
        catch { throw TeamKeyError.malformed("admin.pub 不是合法 Ed25519 公钥") }

        let signed = magic + u32be(v) + u32be(nonce.count) + nonce + u32be(ciphertext.count) + ciphertext
        guard pubKey.isValidSignature(signature, for: signed) else {
            throw TeamKeyError.badSignature
        }

        let ikm = Data("claude-guard:singapore-fixed-exit:release:v1".utf8) + pubRaw
        let salt = Data("claude-guard:teamkey:aes256gcm:salt:v1".utf8)
        let info = Data("claude-guard-teamkey-cipher-v1".utf8)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
                                         salt: salt, info: info, outputByteCount: 32)
        let aad = magic + u32be(v)
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: ciphertext.dropLast(16),
                                            tag: ciphertext.suffix(16))
            plaintext = try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw TeamKeyError.decryptFailed
        }

        do { return try JSONDecoder().decode(TeamKey.self, from: plaintext) }
        catch { throw TeamKeyError.malformed("解密后字段不完整") }
    }
}

// MARK: - Config generation

enum ConfigError: LocalizedError {
    case invalidField(String)

    var errorDescription: String? { "teamkey 字段不合法，拒绝生成配置" }
}

enum Inbound {
    case tun
    case mixed(port: Int)
}

enum ConfigBuilder {
    private static func check(_ value: String, _ pattern: String, _ name: String) throws -> String {
        let ok = value.range(of: "^" + pattern + "$", options: .regularExpression) != nil
        guard ok else { throw ConfigError.invalidField(name) }
        return value
    }

    private static func quote(_ value: String) -> String { "\"\(value)\"" }

    static func proxyBlock(_ tk: TeamKey) throws -> String {
        let server = try check(tk.relay.server, "[0-9A-Za-z.:-]{3,64}", "relay.server")
        let uuid = try check(tk.relay.uuid, "[0-9a-fA-F-]{36}", "relay.uuid")
        let sni = try check(tk.relay.sni, "[0-9A-Za-z.-]{1,253}", "relay.sni")
        let pk = try check(tk.relay.publicKey, "[0-9A-Za-z+/=_-]{20,80}", "relay.public_key")
        let sid = try check(tk.relay.shortId ?? "", "[0-9a-fA-F]{0,16}", "relay.short_id")
        let port = tk.relay.port
        guard port > 0, port <= 65535 else { throw ConfigError.invalidField("relay.port") }
        let flow = tk.relay.flow ?? "xtls-rprx-vision"
        let fp = tk.relay.fingerprint ?? "chrome"

        return """
          - name: PROXY
            type: vless
            server: \(quote(server))
            port: \(port)
            uuid: \(quote(uuid))
            network: tcp
            udp: false
            tls: true
            flow: \(quote(flow))
            servername: \(quote(sni))
            client-fingerprint: \(quote(fp))
            reality-opts:
              public-key: \(quote(pk))
              short-id: \(quote(sid))
        """
    }

    static func rulesBlock(_ tk: TeamKey) throws -> String {
        var lines: [String] = []
        var seen = Set<String>()
        for domain in tk.constraints.claudeDomains {
            let d = try check(domain, "[0-9A-Za-z.-]{3,253}", "claude_domains")
            if seen.insert(d).inserted {
                lines.append("  - DOMAIN-SUFFIX,\(d),PROXY")
            }
        }
        for extra in ["ipinfo.io", "iplocation.net"] where seen.insert(extra).inserted {
            lines.append("  - DOMAIN-SUFFIX,\(extra),PROXY")
        }
        lines.append("  - MATCH,DIRECT")
        return lines.joined(separator: "\n")
    }

    private static let dnsBlock = """
    dns:
      enable: true
      ipv6: false
      enhanced-mode: fake-ip
      fake-ip-range: 198.18.0.1/16
      default-nameserver:
        - 223.5.5.5
        - 119.29.29.29
      nameserver:
        - 223.5.5.5
        - 119.29.29.29
      proxy-server-nameserver:
        - 223.5.5.5
    """

    /// runtime.yaml for the real TUN run.
    static func tunConfig(_ tk: TeamKey) throws -> String {
        let proxy = try proxyBlock(tk)
        let rules = try rulesBlock(tk)
        return """
        # Claude Guard MVP — generated runtime config. Do not edit by hand.
        # Single fixed exit, no groups, no load balancing, no inbound proxy port.
        mode: rule
        log-level: info
        ipv6: false
        allow-lan: false
        unified-delay: true

        \(dnsBlock)

        proxies:
        \(proxy)

        tun:
          enable: true
          stack: gvisor
          auto-route: true
          auto-detect-interface: true
          mtu: 1500
          dns-hijack:
            - "any:53"
          strict-route: false

        rules:
        \(rules)
        """
    }

    /// Local mixed-port config used only for the no-root core-path proof.
    static func mixedConfig(_ tk: TeamKey, port: Int) throws -> String {
        let proxy = try proxyBlock(tk)
        let rules = try rulesBlock(tk)
        return """
        # Claude Guard MVP — user-mode core path verification config (no TUN, no root).
        mode: rule
        log-level: info
        ipv6: false
        allow-lan: false
        mixed-port: \(port)
        bind-address: 127.0.0.1

        \(dnsBlock)

        proxies:
        \(proxy)

        rules:
        \(rules)
        """
    }
}

// MARK: - Process helpers

struct CommandResult {
    let status: Int32
    let output: String
}

enum Shell {
    static func run(_ path: String, _ args: [String]) -> CommandResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch {
            return CommandResult(status: -1, output: "无法执行 \(path)")
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return CommandResult(status: p.terminationStatus,
                             output: String(decoding: data, as: UTF8.self))
    }

    /// Run a fixed helper script inside the app bundle with one admin prompt.
    static func runAsAdmin(script: URL) -> CommandResult {
        let escaped = script.path.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(escaped)\" with administrator privileges"
        return run("/usr/bin/osascript", ["-e", source])
    }

    static func pgrep(_ pattern: String) -> [Int32] {
        let r = run("/usr/bin/pgrep", ["-f", pattern])
        guard r.status == 0 else { return [] }
        return r.output.split(separator: "\n").compactMap { Int32($0.trimmingCharacters(in: .whitespaces)) }
    }
}

// MARK: - Environment probes (system proxy, TUN, outbound IP)

struct SystemProxyState {
    var http: String?
    var https: String?
    var socks: String?
    var pac: String?

    var isEnabled: Bool { http != nil || https != nil || socks != nil || pac != nil }

    var summary: String {
        var parts: [String] = []
        if let h = http { parts.append("HTTP \(h)") }
        if let s = https { parts.append("HTTPS \(s)") }
        if let k = socks { parts.append("SOCKS \(k)") }
        if pac != nil { parts.append("PAC") }
        return parts.joined(separator: " · ")
    }

    static func current() -> SystemProxyState {
        let out = Shell.run("/usr/sbin/scutil", ["--proxy"]).output
        func flag(_ key: String) -> Bool {
            out.range(of: "\(key) : 1") != nil
        }
        func value(_ key: String) -> String? {
            for line in out.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("\(key) : ") { return String(t.dropFirst(key.count + 3)) }
            }
            return nil
        }
        var st = SystemProxyState()
        if flag("HTTPEnable"), let host = value("HTTPProxy"), let port = value("HTTPPort") {
            st.http = "\(host):\(port)"
        }
        if flag("HTTPSEnable"), let host = value("HTTPSProxy"), let port = value("HTTPSPort") {
            st.https = "\(host):\(port)"
        }
        if flag("SOCKSEnable"), let host = value("SOCKSProxy"), let port = value("SOCKSPort") {
            st.socks = "\(host):\(port)"
        }
        if flag("ProxyAutoConfigEnable"), let url = value("ProxyAutoConfigURLString") {
            st.pac = url
        }
        return st
    }
}

/// Per-service proxy snapshot, enough to restore what we switched off.
struct ProxyBackup: Codable {
    struct Entry: Codable {
        var enabled: Bool
        var server: String
        var port: Int
    }
    struct Service: Codable {
        var http: Entry
        var https: Entry
        var socks: Entry
        var pacURL: String?
        var autoDiscoveryOn: Bool
    }
    var services: [String: Service]
}

enum SystemProxyControl {
    static func services() -> [String] {
        let out = Shell.run("/usr/sbin/networksetup", ["-listallnetworkservices"]).output
        return out.split(separator: "\n").dropFirst().compactMap { line in
            let name = line.trimmingCharacters(in: .whitespaces)
            if name.isEmpty || name.hasPrefix("*") { return nil }
            return name
        }
    }

    private static func parse(_ output: String) -> ProxyBackup.Entry {
        var enabled = false
        var server = ""
        var port = 0
        for line in output.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("Enabled: ") { enabled = t.hasSuffix("Yes") }
            if t.hasPrefix("Server: ") { server = String(t.dropFirst(8)) }
            if t.hasPrefix("Port: ") { port = Int(t.dropFirst(6)) ?? 0 }
        }
        return ProxyBackup.Entry(enabled: enabled, server: server, port: port)
    }

    static func snapshot() -> ProxyBackup {
        var services: [String: ProxyBackup.Service] = [:]
        for name in services_list() {
            let http = parse(Shell.run("/usr/sbin/networksetup", ["-getwebproxy", name]).output)
            let https = parse(Shell.run("/usr/sbin/networksetup", ["-getsecurewebproxy", name]).output)
            let socks = parse(Shell.run("/usr/sbin/networksetup", ["-getsocksfirewallproxy", name]).output)
            let pacOut = Shell.run("/usr/sbin/networksetup", ["-getautoproxyurl", name]).output
            var pacURL: String?
            var autoDiscovery = false
            for line in pacOut.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("URL: ") {
                    let u = String(t.dropFirst(5))
                    if !u.isEmpty, u != "(null)" { pacURL = u }
                }
                if t.hasPrefix("Enabled: "), t.hasSuffix("Yes") { autoDiscovery = true }
            }
            services[name] = ProxyBackup.Service(http: http, https: https, socks: socks,
                                                 pacURL: pacURL, autoDiscoveryOn: autoDiscovery)
        }
        return ProxyBackup(services: services)
    }

    private static func services_list() -> [String] { services() }

    private static func writeBackup(_ backup: ProxyBackup) throws {
        let data = try JSONEncoder().encode(backup)
        try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
        try data.write(to: Env.proxyBackup, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Env.proxyBackup.path)
    }

    static func backupExists() -> Bool {
        FileManager.default.fileExists(atPath: Env.proxyBackup.path)
    }

    /// Save current per-service state, then switch HTTP/HTTPS/SOCKS/PAC/autodiscovery off.
    static func disable() -> String? {
        let state = SystemProxyControl.snapshot()
        do { try writeBackup(state) } catch { return "无法保存系统代理备份：\(error.localizedDescription)" }

        for name in state.services.keys.sorted() {
            _ = Shell.run("/usr/sbin/networksetup", ["-setwebproxystate", name, "off"])
            _ = Shell.run("/usr/sbin/networksetup", ["-setsecurewebproxystate", name, "off"])
            _ = Shell.run("/usr/sbin/networksetup", ["-setsocksfirewallproxystate", name, "off"])
            _ = Shell.run("/usr/sbin/networksetup", ["-setproxyautodiscovery", name, "off"])
            if state.services[name]?.pacURL != nil {
                _ = Shell.run("/usr/sbin/networksetup", ["-setproxyautoconfigurl", name, ""])
            }
        }
        let now = SystemProxyState.current()
        return now.isEnabled ? "系统代理仍处于开启状态，请手动关闭" : nil
    }

    /// Restore the snapshot saved by disable().
    static func restore() -> String? {
        guard let data = try? Data(contentsOf: Env.proxyBackup),
              let backup = try? JSONDecoder().decode(ProxyBackup.self, from: data) else {
            return "没有可恢复的系统代理备份"
        }
        for (name, svc) in backup.services {
            func apply(_ setProxy: String, _ setState: String, _ entry: ProxyBackup.Entry) {
                if entry.enabled, !entry.server.isEmpty, entry.port > 0 {
                    _ = Shell.run("/usr/sbin/networksetup", [setProxy, name, entry.server, "\(entry.port)"])
                    _ = Shell.run("/usr/sbin/networksetup", [setState, name, "on"])
                } else {
                    _ = Shell.run("/usr/sbin/networksetup", [setState, name, "off"])
                }
            }
            apply("-setwebproxy", "-setwebproxystate", svc.http)
            apply("-setsecurewebproxy", "-setsecurewebproxystate", svc.https)
            apply("-setsocksfirewallproxy", "-setsocksfirewallproxystate", svc.socks)
            if let url = svc.pacURL {
                _ = Shell.run("/usr/sbin/networksetup", ["-setproxyautoconfigurl", name, url])
            }
            _ = Shell.run("/usr/sbin/networksetup", ["-setproxyautodiscovery", name,
                                                     svc.autoDiscoveryOn ? "on" : "off"])
        }
        return nil
    }
}

enum TunProbe {
    /// Name of the interface that currently carries the IPv4 default route.
    static func defaultInterface() -> String? {
        let out = Shell.run("/sbin/route", ["-n", "get", "default"]).output
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface: ") { return String(t.dropFirst(11)) }
        }
        return nil
    }

    /// A TUN other than ours that hijacks the default route (FlClash, ClashX, sing-box, ...).
    static func conflictingTun() -> String? {
        guard let iface = defaultInterface(), iface.hasPrefix("utun") else { return nil }
        if ourProcessRunning() { return nil }
        return "默认路由已被 \(iface) 接管（其他 TUN/VPN 正在运行）"
    }

    /// True when our own mihomo is alive: pid file points at a live process whose
    /// command line still contains our runtime.yaml path.
    static func ourProcessRunning() -> Bool {
        guard let pid = pidFromFile(), pid > 1, kill(pid, 0) == 0 else { return false }
        let r = Shell.run("/bin/ps", ["-p", "\(pid)", "-o", "command="])
        return r.status == 0 && r.output.contains("runtime.yaml")
    }

    static func pidFromFile() -> Int32? {
        guard let raw = try? String(contentsOf: Env.pidFile, encoding: .utf8) else { return nil }
        return Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func logTail(_ lines: Int = 8) -> String {
        guard let raw = try? String(contentsOf: Env.logFile, encoding: .utf8) else { return "" }
        return raw.split(separator: "\n").suffix(lines).joined(separator: "\n")
    }
}

enum Prober {
    /// HTTPS GET without any proxy (no env vars, no system proxy).
    static func fetch(_ urlString: String, timeout: TimeInterval = 8) async -> String? {
        guard let url = URL(string: urlString) else { return nil }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        cfg.httpShouldSetCookies = false
        let session = URLSession(configuration: cfg)
        var req = URLRequest(url: url)
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.timeoutInterval = timeout
        req.setValue("claude-guard-mvp/0.1", forHTTPHeaderField: "User-Agent")
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else { return nil }
            return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        } catch {
            return nil
        }
    }

    static func firstIP(_ urls: [String]) async -> String? {
        for u in urls {
            if let body = await fetch(u) {
                let ip = body.split(separator: "\n").first.map(String.init) ?? body
                let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, trimmed.count <= 64 { return trimmed }
            }
        }
        return nil
    }
}

// MARK: - App model

@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable {
        case idle
        case connecting
        case connected(ip: String)
        case failed(String)

        var text: String {
            switch self {
            case .idle: return "未连接"
            case .connecting: return "连接中…"
            case .connected(let ip): return "已连接（出口 \(ip)）"
            case .failed(let msg): return "错误：\(msg)"
            }
        }

        var isConnected: Bool { if case .connected = self { return true }; return false }
        var isBusy: Bool { if case .connecting = self { return true }; return false }
    }

    @Published var phase: Phase = .idle
    @Published var teamKeyPath: String = Env.defaultTeamKey.path
    @Published var teamKeySummary: String?
    @Published var teamKeyError: String?
    @Published var systemProxy: SystemProxyState = SystemProxyState()
    @Published var tunConflict: String?
    @Published var hasProxyBackup = false
    @Published var probeResult: String?
    @Published var logTail: String = ""

    private var teamKey: TeamKey?
    private var proxyRestored = false

    init() {
        if let saved = UserDefaults.standard.string(forKey: "teamKeyPath"), !saved.isEmpty {
            teamKeyPath = saved
        }
    }

    func refreshEnvironment(loadKey: Bool = true) {
        systemProxy = SystemProxyState.current()
        hasProxyBackup = SystemProxyControl.backupExists()
        tunConflict = TunProbe.conflictingTun()
        if TunProbe.ourProcessRunning(), !phase.isConnected, !phase.isBusy {
            phase = .failed("检测到 mihomo 仍在运行，请点「断开」清理")
        }
        if loadKey { loadTeamKey() }
    }

    func loadTeamKey() {
        let url = URL(fileURLWithPath: teamKeyPath)
        do {
            let tk = try TeamKeyReader.load(path: url)
            teamKey = tk
            teamKeyError = nil
            let name = tk.memberName ?? "member"
            let count = tk.constraints.claudeDomains.count
            teamKeySummary = "\(name) · 出口 \(tk.constraints.expectedExitIP) · \(count) 个 Claude 域"
            UserDefaults.standard.set(teamKeyPath, forKey: "teamKeyPath")
        } catch {
            teamKey = nil
            teamKeySummary = nil
            teamKeyError = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }

    // MARK: connect / disconnect

    func connect() async {
        guard !phase.isBusy else { return }
        probeResult = nil
        if teamKey == nil { loadTeamKey() }
        guard let tk = teamKey else {
            phase = .failed("teamkey 不可用")
            return
        }
        if systemProxy.isEnabled {
            phase = .failed("请先关闭系统代理")
            return
        }
        if let conflict = tunConflict {
            phase = .failed(conflict)
            return
        }
        phase = .connecting
        logTail = ""

        do {
            try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
            let yaml = try ConfigBuilder.tunConfig(tk)
            try writeRuntime(yaml)
        } catch {
            phase = .failed("生成配置失败：\((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            return
        }

        let validation = Shell.run(Env.mihomoPath.path,
                                   ["-t", "-d", Env.validateDir.path, "-f", Env.runtimeYAML.path])
        if validation.status != 0 {
            phase = .failed("配置校验失败（mihomo -t）")
            logTail = validation.output
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            return
        }

        let started = Shell.runAsAdmin(script: Env.startScript)
        if started.status != 0 {
            let out = started.output
            if out.contains("-128") || out.localizedCaseInsensitiveContains("canceled") {
                phase = .failed("已取消管理员授权")
            } else {
                phase = .failed("启动 mihomo 失败")
                logTail = out
            }
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            return
        }

        // Wait up to ~25s for the exit IP to match the teamkey expectation.
        let probes = tk.constraints.probeURLs
        let expected = tk.constraints.expectedExitIP
        for _ in 0..<12 {
            if let ip = await Prober.firstIP(probes) {
                if ip == expected {
                    phase = .connected(ip: ip)
                    probeResult = "出口 \(ip)（符合预期）"
                    refreshEnvironment(loadKey: false)
                    return
                }
                probeResult = "出口 \(ip)（与预期 \(expected) 不符）"
            }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }

        phase = .failed("25 秒内未确认出口 IP（mihomo 仍在运行，可点「断开」清理）")
        logTail = TunProbe.logTail()
        refreshEnvironment(loadKey: false)
    }

    private func writeRuntime(_ yaml: String) throws {
        try yaml.data(using: .utf8)?.write(to: Env.runtimeYAML, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600],
                                              ofItemAtPath: Env.runtimeYAML.path)
    }

    func disconnect() async {
        let result = Shell.runAsAdmin(script: Env.stopScript)
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        if result.status != 0 {
            phase = .failed("断开失败，请查看日志")
            logTail = result.output + "\n" + TunProbe.logTail()
            return
        }
        if TunProbe.ourProcessRunning() {
            phase = .failed("进程仍在运行，请重试断开")
            return
        }
        phase = .idle
        probeResult = nil
        refreshEnvironment(loadKey: false)
    }

    /// Best-effort synchronous cleanup used when the app terminates.
    func cleanupBeforeQuit() -> Bool {
        guard TunProbe.ourProcessRunning() else {
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            return true
        }
        let result = Shell.runAsAdmin(script: Env.stopScript)
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        return result.status == 0 && !TunProbe.ourProcessRunning()
    }

    // MARK: actions

    func checkExit() async {
        var urls = teamKey?.constraints.probeURLs ?? []
        if urls.isEmpty { urls = ["https://ipinfo.io/ip"] }
        let expected = teamKey?.constraints.expectedExitIP
        guard let ip = await Prober.firstIP(urls) else {
            probeResult = "探测失败（无网络或隧道未就绪）"
            return
        }
        if let expected {
            probeResult = ip == expected ? "出口 \(ip)（符合预期）" : "出口 \(ip)（预期 \(expected)）"
        } else {
            probeResult = "出口 \(ip)"
        }
    }

    func openIPLocation() {
        guard let url = URL(string: "https://iplocation.net") else { return }
        NSWorkspace.shared.open(url)
    }

    func importTeamKey() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "选择 .teamkey 文件（仅在本机内存中解密）"
        panel.directoryURL = Env.defaultTeamKey.deletingLastPathComponent()
        if panel.runModal() == .OK, let url = panel.url {
            teamKeyPath = url.path
            loadTeamKey()
        }
    }

    func disableSystemProxy() {
        if let err = SystemProxyControl.disable() {
            phase = .failed(err)
        }
        refreshEnvironment(loadKey: false)
    }

    func restoreSystemProxy() {
        if let err = SystemProxyControl.restore() {
            phase = .failed(err)
            return
        }
        try? FileManager.default.removeItem(at: Env.proxyBackup)
        refreshEnvironment(loadKey: false)
    }
}

// MARK: - UI

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    private var dotColor: Color {
        switch model.phase {
        case .idle: return .secondary
        case .connecting: return .orange
        case .connected: return .green
        case .failed: return .red
        }
    }

    private var proxyWarning: String? {
        model.systemProxy.isEnabled ? "检测到系统代理已开启（\(model.systemProxy.summary)），会绕过 TUN" : nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Circle().fill(dotColor).frame(width: 9, height: 9)
                Text(model.phase.text)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }

            Divider()

            HStack(spacing: 6) {
                Button(model.phase.isConnected ? "已连接" : "连接") {
                    Task { await model.connect() }
                }
                .disabled(model.phase.isConnected || model.phase.isBusy)

                Button("断开") {
                    Task { await model.disconnect() }
                }
                .disabled(model.phase.isBusy || (!model.phase.isConnected && !TunProbe.ourProcessRunning()))

                Button("检查出口") {
                    Task { await model.checkExit() }
                }
                .disabled(model.phase.isBusy)
            }

            HStack(spacing: 6) {
                Button("打开 iplocation.net") { model.openIPLocation() }
                if let probe = model.probeResult {
                    Text(probe)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Divider()

            HStack(spacing: 4) {
                Text("teamkey:")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                Text(model.teamKeyPath)
                    .font(.system(size: 10, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 0)
                Button("导入 .teamkey…") { model.importTeamKey() }
                    .controlSize(.small)
            }

            if let summary = model.teamKeySummary, model.teamKeyError == nil {
                Text("✓ \(summary)")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            VStack(alignment: .leading, spacing: 3) {
                if let err = model.teamKeyError {
                    warningRow("⚠️ \(err)")
                }
                if let proxyWarning {
                    warningRow("⚠️ \(proxyWarning)")
                    HStack(spacing: 6) {
                        Button("关闭系统代理") { model.disableSystemProxy() }
                            .controlSize(.small)
                        if model.hasProxyBackup {
                            Button("恢复系统代理") { model.restoreSystemProxy() }
                                .controlSize(.small)
                        }
                    }
                } else if model.hasProxyBackup {
                    HStack(spacing: 6) {
                        Text("已保存系统代理备份")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                        Button("恢复系统代理") { model.restoreSystemProxy() }
                            .controlSize(.small)
                    }
                }
                if let conflict = model.tunConflict {
                    warningRow("⚠️ \(conflict)")
                }
                if !model.logTail.isEmpty {
                    Text(model.logTail)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(4)
                }
            }

            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(width: 380, height: 280, alignment: .topLeading)
        .onAppear { model.refreshEnvironment() }
    }

    private func warningRow(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10))
            .foregroundStyle(.red)
            .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - CLI modes (used for real-machine verification without launching the UI)

enum CLI {
    static func runIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard args.count > 1 else { return false }
        switch args[1] {
        case "--selftest":
            selftest(teamkeyPath: args.count > 2 ? args[2] : Env.defaultTeamKey.path)
        case "--gen-test-config":
            guard args.count > 3, let port = Int(args[3]) else {
                print("usage: --gen-test-config <out.yaml> <port> [teamkey]")
                exit(2)
            }
            genTestConfig(out: args[2], port: port,
                          teamkeyPath: args.count > 4 ? args[4] : Env.defaultTeamKey.path)
        case "--probe":
            probe(urls: Array(args.dropFirst(2)))
        case "--proxy-off":
            if let err = SystemProxyControl.disable() {
                print("FAIL: \(err)")
                exit(1)
            }
            print("system proxy disabled (previous state saved to \(Env.proxyBackup.path))")
            print("now: \(SystemProxyState.current().isEnabled ? SystemProxyState.current().summary : "off")")
            exit(0)
        case "--proxy-restore":
            if let err = SystemProxyControl.restore() {
                print("FAIL: \(err)")
                exit(1)
            }
            print("system proxy restored from backup")
            try? FileManager.default.removeItem(at: Env.proxyBackup)
            print("now: \(SystemProxyState.current().isEnabled ? SystemProxyState.current().summary : "off")")
            exit(0)
        case "--proxy-status":
            let st = SystemProxyState.current()
            print(st.isEnabled ? "on: \(st.summary)" : "off")
            print("backup present: \(SystemProxyControl.backupExists())")
            exit(0)
        case "--env":
            let st = SystemProxyState.current()
            print("system proxy: \(st.isEnabled ? st.summary : "off")")
            print("default route interface: \(TunProbe.defaultInterface() ?? "?")")
            print("tun conflict: \(TunProbe.conflictingTun() ?? "none")")
            print("mihomo running: \(TunProbe.ourProcessRunning())")
            exit(0)
        case "--render-ui":
            guard args.count > 2 else {
                print("usage: --render-ui <out.png>")
                exit(2)
            }
            Task { @MainActor in renderUI(out: args[2]) }
            RunLoop.main.run()
        case "--snapshot-ui":
            guard args.count > 2 else {
                print("usage: --snapshot-ui <out.png>")
                exit(2)
            }
            Task { @MainActor in snapshotUI(out: args[2]) }
            RunLoop.main.run()
        default:
            return false
        }
        return true
    }

    /// Snapshot the real NSWindow content view (including native controls) from
    /// inside the process. Works without Screen Recording permission because the
    /// app draws its own view hierarchy.
    @MainActor
    private static func snapshotUI(out: String) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let model = AppModel()
        model.refreshEnvironment()
        let host = NSHostingView(rootView: ContentView().environmentObject(model))
        host.frame = NSRect(x: 0, y: 0, width: 380, height: 280)
        let win = NSWindow(contentRect: host.frame,
                           styleMask: [.titled], backing: .buffered, defer: false)
        win.title = "Claude Guard MVP"
        win.contentView = host
        win.orderFrontRegardless()
        RunLoop.main.run(until: Date().addingTimeInterval(1.5))
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
            print("snapshot failed: no bitmap rep")
            exit(4)
        }
        host.cacheDisplay(in: host.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else {
            print("snapshot failed: no png data")
            exit(4)
        }
        do { try png.write(to: URL(fileURLWithPath: out)) } catch {
            print("snapshot failed: \(error.localizedDescription)")
            exit(4)
        }
        print("wrote \(out)")
        print("phase: \(model.phase.text)")
        print("teamkey: \(model.teamKeySummary ?? model.teamKeyError ?? "-")")
        print("system proxy: \(model.systemProxy.isEnabled ? model.systemProxy.summary : "off")")
        print("tun conflict: \(model.tunConflict ?? "none")")
        exit(0)
    }

    /// Offscreen render of the real SwiftUI window content, used for UI evidence
    /// on machines without an attached display or Screen Recording permission.
    @MainActor
    private static func renderUI(out: String) {
        let model = AppModel()
        model.refreshEnvironment()
        let view = ContentView().environmentObject(model).frame(width: 380, height: 280)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        guard let cg = renderer.cgImage else {
            print("render failed")
            exit(4)
        }
        let url = URL(fileURLWithPath: out)
        guard let dest = CGImageDestinationCreateWithURL(url as CFURL, "public.png" as CFString, 1, nil) else {
            print("cannot write \(out)")
            exit(4)
        }
        CGImageDestinationAddImage(dest, cg, nil)
        guard CGImageDestinationFinalize(dest) else {
            print("cannot finalize \(out)")
            exit(4)
        }
        print("wrote \(out)")
        print("phase: \(model.phase.text)")
        print("teamkey: \(model.teamKeySummary ?? model.teamKeyError ?? "-")")
        print("system proxy: \(model.systemProxy.isEnabled ? model.systemProxy.summary : "off")")
        print("tun conflict: \(model.tunConflict ?? "none")")
        print("proxy backup present: \(model.hasProxyBackup)")
        exit(0)
    }

    private static func mask(_ s: String) -> String {
        if s.count <= 4 { return "***" }
        return String(s.prefix(3)) + "***" + String(s.suffix(1))
    }

    private static func selftest(teamkeyPath: String) {
        do {
            let tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamkeyPath))
            print("teamkey: OK (signature + AES-GCM verified, decrypted in memory)")
            print("member: \(tk.memberName ?? "?")  dns_profile: \(tk.dnsProfile ?? "?")")
            print("relay: \(mask(tk.relay.server)):\(tk.relay.port)  sni=\(tk.relay.sni)  flow=\(tk.relay.flow ?? "-")")
            print("expected_exit_ip: \(tk.constraints.expectedExitIP)")
            print("probe_urls: \(tk.constraints.probeURLs.count)  claude_domains: \(tk.constraints.claudeDomains.count)")
            let yaml = try ConfigBuilder.tunConfig(tk)
            print("tun config: generated \(yaml.count) bytes, \(yaml.split(separator: "\n").count) lines")
            let tmp = Env.runtimeDir.appendingPathComponent("selftest-runtime.yaml")
            try FileManager.default.createDirectory(at: Env.validateDir, withIntermediateDirectories: true)
            try? FileManager.default.removeItem(at: tmp)
            try yaml.data(using: .utf8)?.write(to: tmp)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
            let r = Shell.run(Env.mihomoPath.path, ["-t", "-d", Env.validateDir.path, "-f", tmp.path])
            print("mihomo -t: \(r.status == 0 ? "PASS" : "FAIL")")
            if r.status != 0 { print(r.output) }
            try? FileManager.default.removeItem(at: tmp)
        } catch {
            print("teamkey: FAIL — \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            exit(1)
        }
    }

    private static func genTestConfig(out: String, port: Int, teamkeyPath: String) {
        do {
            let tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamkeyPath))
            let yaml = try ConfigBuilder.mixedConfig(tk, port: port)
            try yaml.data(using: .utf8)?.write(to: URL(fileURLWithPath: out))
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: out)
            print("wrote mixed-port config (mode 600) for 127.0.0.1:\(port)")
        } catch {
            print("FAIL: \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            exit(1)
        }
    }

    private static func probe(urls: [String]) {
        let sem = DispatchSemaphore(value: 0)
        Task {
            if let ip = await Prober.firstIP(urls) {
                print(ip)
            } else {
                print("NO_RESPONSE")
                exit(3)
            }
            sem.signal()
        }
        sem.wait()
    }
}

// MARK: - App lifecycle

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    let model = AppModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        let view = ContentView().environmentObject(model)
        let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 380, height: 280),
                           styleMask: [.titled, .closable, .miniaturizable],
                           backing: .buffered, defer: false)
        win.title = "Claude Guard MVP"
        win.isReleasedWhenClosed = false
        win.contentView = NSHostingView(rootView: view)
        win.center()
        win.makeKeyAndOrderFront(nil)
        window = win
        NSApp.activate(ignoringOtherApps: true)
        model.refreshEnvironment()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if TunProbe.ourProcessRunning() {
            let alert = NSAlert()
            alert.messageText = "TUN 可能仍在运行"
            alert.informativeText = "退出前会尝试断开专线（需要管理员授权）。若失败，请重新打开应用点击「断开」。"
            alert.addButton(withTitle: "断开并退出")
            alert.addButton(withTitle: "取消")
            guard alert.runModal() == .alertFirstButtonReturn else { return .terminateCancel }
            if !model.cleanupBeforeQuit() {
                let warn = NSAlert()
                warn.messageText = "专线可能仍在运行"
                warn.informativeText = "自动断开失败。退出后请重新打开应用再次断开，或手动结束 mihomo 进程。"
                warn.addButton(withTitle: "仍然退出")
                warn.addButton(withTitle: "取消")
                return warn.runModal() == .alertFirstButtonReturn ? .terminateNow : .terminateCancel
            }
        }
        return .terminateNow
    }

    private func buildMenu() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 Claude Guard MVP",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        NSApp.mainMenu = mainMenu
    }
}

// MARK: - entry point (compiled with -parse-as-library)

@main
@MainActor
enum ClaudeGuardMVPApp {
    static func main() {
        guard !CLI.runIfRequested() else { return }
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        app.run()
    }
}
