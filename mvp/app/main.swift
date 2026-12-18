// Claude Guard MVP — minimal macOS TUN forwarder for the DMIT HK -> Singapore line.
//
// Design constraints (see ../README.md and ../EXPERIENCE.md):
//  - no system proxy, no proxy env vars, TUN only
//  - one fixed VLESS+Reality proxy from the .teamkey, no groups, no load balancing
//  - secrets live in memory only (never logged, never printed, never committed)
//
// build.sh lists the Swift sources explicitly. No Xcode project or package manager.

import AppKit
import Combine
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
    static var tunNameFile: URL { runtimeDir.appendingPathComponent("tun.name") }
    /// 0.2.5: the saved pre-session system DNS. Written by start-mihomo.sh,
    /// restored and deleted by stop-mihomo.sh.
    static var dnsSession: URL { runtimeDir.appendingPathComponent("dns-session") }
    /// 0.2.7: the 0/1 + 128/1 and /32 host routes start installed. stop removes
    /// only what this file records (or provable MVP routes without it).
    static var routesOwned: URL { runtimeDir.appendingPathComponent("routes-owned") }
    static var logFile: URL { runtimeDir.appendingPathComponent("mihomo.log") }
    /// Snapshot of routing/DNS/log state taken when a connect attempt fails.
    static var diagnosticFile: URL { runtimeDir.appendingPathComponent("last-connect-diagnostics.txt") }
    static var proxyBackup: URL { runtimeDir.appendingPathComponent("system-proxy-backup.json") }
    static var validateDir: URL { runtimeDir.appendingPathComponent("validate", isDirectory: true) }

#if AGENT_CLI
    /// Default teamkey location for this MVP build (owner's admin staging dir).
    static let defaultTeamKey: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".claude-guard-admin/dist/ClaudeGuard-jiaye.teamkey")
#endif

    static var resources: URL {
        #if AGENT_CLI
        AgentCLI.executable.deletingLastPathComponent().deletingLastPathComponent()
        #else
        Bundle.main.resourceURL ?? Bundle.main.bundleURL
        #endif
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
    let expiresAt: String?
    let relay: Relay
    let constraints: Constraints

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case memberName = "member_name"
        case dnsProfile = "dns_profile"
        case expiresAt = "expires_at"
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
        #if VERIFY_ONLY
        let candidates = [URL(fileURLWithPath: "/Library/Application Support/ClaudeGuardMVP/helper/admin.pub")]
        #else
        let candidates = [Env.adminPubKey,
                          Env.runtimeDir.appendingPathComponent("admin.pub")]
        #endif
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
        return try decode(Data(contentsOf: path))
    }

    static func decode(_ raw: Data) throws -> TeamKey {
        let envelope: [String: Any]
        do {
            guard let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
                throw TeamKeyError.malformed("顶层不是 JSON 对象")
            }
            envelope = obj
        } catch let err as TeamKeyError {
            throw err
        } catch {
            throw TeamKeyError.malformed("无法解析 JSON")
        }

        guard let v = envelope["v"] as? Int, UInt32(exactly: v) != nil else { throw TeamKeyError.malformed("缺少 v") }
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

    /// A macOS network interface name (`en0`, `en1`, `anpi0`, `bridge0`).
    /// `utun` is rejected: the default route on a tunnel means another VPN owns
    /// the machine, and binding our DNS/proxy to it would loop back into it.
    static func validInterface(_ name: String?) -> String? {
        guard let name, name.range(of: "^[a-z][a-z0-9]{1,15}$", options: .regularExpression) != nil,
              !name.hasPrefix("utun") else { return nil }
        return name
    }

    /// `interface` is the physical default interface detected *before* the TUN
    /// starts. Binding the VLESS outbound to it is the second half of the 0.2.4
    /// DNS fix: mihomo otherwise auto-detects the TUN for 223.5.5.5 and refuses
    /// to dial ("get same name with tun" -> "return '<invalid>' to avoid
    /// lookback"), so no domain rule can ever match.
    static func proxyBlock(_ tk: TeamKey, interface: String?) throws -> String {
        let server = try check(tk.relay.server, "[0-9A-Za-z.:-]{3,64}", "relay.server")
        let uuid = try check(tk.relay.uuid, "[0-9a-fA-F-]{36}", "relay.uuid")
        let sni = try check(tk.relay.sni, "[0-9A-Za-z.-]{1,253}", "relay.sni")
        let pk = try check(tk.relay.publicKey, "[0-9A-Za-z+/=_-]{20,80}", "relay.public_key")
        let sid = try check(tk.relay.shortId ?? "", "[0-9a-fA-F]{0,16}", "relay.short_id")
        let port = tk.relay.port
        guard port > 0, port <= 65535 else { throw ConfigError.invalidField("relay.port") }
        let flow = tk.relay.flow ?? "xtls-rprx-vision"
        let fp = tk.relay.fingerprint ?? "chrome"
        let bind = interface.map { "\n    interface-name: \(quote($0))" } ?? ""

        return """
          - name: PROXY
            type: vless
            server: \(quote(server))
            port: \(port)
            uuid: \(quote(uuid))
            network: tcp
            udp: true
            tls: true
            flow: \(quote(flow))
            servername: \(quote(sni))
            client-fingerprint: \(quote(fp))\(bind)
            reality-opts:
              public-key: \(quote(pk))
              short-id: \(quote(sid))
        """
    }

    static let extraProxyDomains = ["claude.ai", "ipinfo.io", "iplocation.net", "claude.fedstart.com"]

    static func rulesBlock(_ tk: TeamKey) throws -> String {
        // Secondary guard for literal IPv6 destinations reaching the core.
        var lines = ["  - IP-CIDR6,::/0,REJECT,no-resolve"]
        var seen = Set<String>()
        for domain in tk.constraints.claudeDomains {
            let d = try check(domain, "[0-9A-Za-z.-]{3,253}", "claude_domains")
            if seen.insert(d).inserted {
                lines.append("  - DOMAIN-SUFFIX,\(d),PROXY")
            }
        }
        for extra in extraProxyDomains where seen.insert(extra).inserted {
            lines.append("  - DOMAIN-SUFFIX,\(extra),PROXY")
        }
        // Air's trace IP is an egress observation, not a dedicated server.
        // Restrict that fallback to unnamed web traffic. Never resolve an
        // unrelated hostname to match a destination IP rule.
        lines.append("  - IP-CIDR,160.79.104.0/23,PROXY,no-resolve")
        lines.append("  - AND,((IP-CIDR,117.131.35.214/32,no-resolve),(DST-PORT,80/443),(NOT,((DOMAIN-REGEX,.+)))),PROXY")
        lines.append("  - MATCH,DIRECT")
        return lines.joined(separator: "\n")
    }

    /// `interface` pins the resolver sockets to the physical NIC
    /// (`interface-name`) and disables mihomo's TUN auto-detection for DNS
    /// (`auto-detect-interface: false`), both supported by mihomo 1.19.34.
    private static func dnsBlock(interface: String?) -> String {
        var lines = [
            "dns:",
            "  enable: true",
            "  ipv6: false",
            "  enhanced-mode: fake-ip",
            "  fake-ip-range: 198.18.0.1/16",
        ]
        if let interface {
            lines.append("  interface-name: \"\(interface)\"")
            lines.append("  auto-detect-interface: false")
        }
        lines += [
            "  default-nameserver:",
            "    - 223.5.5.5",
            "    - 119.29.29.29",
            "  nameserver:",
            "    - 223.5.5.5",
            "    - 119.29.29.29",
            "  proxy-server-nameserver:",
            "    - 223.5.5.5",
        ]
        return lines.joined(separator: "\n")
    }

    /// Sniffer (0.2.3, hardened in 0.2.9). With Tailscale's resolvers in force
    /// the system resolves real addresses instead of fake-ip answers, so a
    /// connection arrives at the TUN as a bare IP and no `DOMAIN-SUFFIX` rule
    /// can match (Air, 2026-12-14: every connection logged
    /// `match Match using DIRECT`). Reading the TLS SNI / HTTP Host restores the
    /// domain, and `override-destination` makes the PROXY outbound dial that
    /// recovered domain name — the relay whitelists by domain, not by IP.
    ///
    /// 0.2.9 adds QUIC: Chrome/Safari prefer HTTP/3, and a UDP/443 flow with no
    /// SNI parser would fall through to `MATCH,DIRECT` exactly like the 0.2.7
    /// Air failure. It also ships in `mixedConfig`, so the no-root check can
    /// prove the real TUN shape: connect to the poisoned IP, send SNI/Host =
    /// claude.ai, and require PROXY.
    static let snifferBlock = """
    sniffer:
      enable: true
      force-dns-mapping: true
      parse-pure-ip: true
      override-destination: true
      sniff:
        TLS:
          ports: [443]
        HTTP:
          ports: [80]
        QUIC:
          ports: [443]
    """

    /// runtime.yaml for the real TUN run.
    static func tunConfig(_ tk: TeamKey, physInterface: String) throws -> String {
        let iface = validInterface(physInterface)
        guard let iface else { throw ConfigError.invalidField("physical interface") }
        let proxy = try proxyBlock(tk, interface: iface)
        let rules = try rulesBlock(tk)
        return """
        # Claude Guard MVP — generated runtime config. Do not edit by hand.
        # Single fixed exit, no groups, no load balancing, no inbound proxy port.
        mode: rule
        log-level: debug
        ipv6: false
        allow-lan: false
        unified-delay: true
        interface-name: "\(iface)"

        \(dnsBlock(interface: iface))

        \(snifferBlock)

        proxies:
        \(proxy)

        tun:
          enable: true
          stack: gvisor
          # 0.2.6: mihomo owns 0/1 + 128/1 again. 0.2.5 made the script install
          # them and on the Air neither half appeared, silently. start-mihomo.sh
          # now waits for the actual lookup to point at the TUN and only then
          # adds the -ifscope /32 routes (installing them first lets auto-route
          # move them into the tunnel, the 0.2.4 failure).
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
        // No TUN is created in this mode, so no interface pinning is needed (and
        // the quick check must work without guessing an interface name).
        let proxy = try proxyBlock(tk, interface: nil)
        let rules = try rulesBlock(tk)
        return """
        # Claude Guard MVP — user-mode core path verification config (no TUN, no root).
        mode: rule
        log-level: info
        ipv6: false
        allow-lan: false
        mixed-port: \(port)
        bind-address: 127.0.0.1

        \(dnsBlock(interface: nil))

        \(snifferBlock)

        proxies:
        \(proxy)

        rules:
        \(rules)
        """
    }
}

#if VERIFY_ONLY
// Installed separately. No GUI, general CLI, user key fallback or output path.
@main
enum VerifyRuntime {
    static func main() {
        guard CommandLine.arguments.count == 2,
              let key = try? TeamKeyReader.decode(FileHandle.standardInput.readDataToEndOfFile()),
              let yaml = try? ConfigBuilder.tunConfig(key, physInterface: CommandLine.arguments[1])
        else { exit(15) }
        FileHandle.standardOutput.write(Data(yaml.utf8))
    }
}
#else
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
///
/// 0.2.4: a backup only ever describes **one connect session**. `session` and
/// `createdAt` were added after the Air applied the 12-13 file (which had no
/// session) on stop and silently turned HTTP/HTTPS/SOCKS 127.0.0.1:7890 back
/// on. A file without a session, with an unparseable/old timestamp, or from a
/// different session is never applied.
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
    var session: String?
    var createdAt: String?
    var services: [String: Service]

    /// Older than this and it is a leftover, not something to re-apply.
    static let maxAge: TimeInterval = 12 * 60 * 60

    enum Validity: Equatable {
        case missing
        case stale(String)
        case usable

        var isUsable: Bool { if case .usable = self { return true }; return false }
        var reason: String {
            switch self {
            case .missing: return "没有系统代理备份"
            case .usable: return "ok"
            case .stale(let why): return why
            }
        }
    }

    /// Pure decision (no I/O, no networksetup). `expectedSession` is the session
    /// the caller is ending; a file written by another session is refused even
    /// when it is fresh.
    func validity(now: Date = Date(), expectedSession: String? = nil) -> Validity {
        guard let session, !session.isEmpty else {
            return .stale("备份没有 session（0.2.3 或更早）")
        }
        guard let createdAt, let created = SessionClock.parse(createdAt) else {
            return .stale("备份没有可解析的时间戳")
        }
        let age = now.timeIntervalSince(created)
        if age > ProxyBackup.maxAge { return .stale("备份已过期（约 \(Int(age / 3600)) 小时前）") }
        if age < -300 { return .stale("备份时间戳在未来") }
        if let expectedSession, expectedSession != session { return .stale("session 不匹配") }
        return .usable
    }
}

enum SessionClock {
    static func stamp(_ date: Date = Date()) -> String {
        ISO8601DateFormatter().string(from: date)
    }

    static func parse(_ text: String) -> Date? {
        let f = ISO8601DateFormatter()
        if let d = f.date(from: text) { return d }
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.date(from: text)
    }
}

enum SystemProxyControl {
    /// Test hook: `--proxy-backup-test` points this at a stub in a temp dir.
    static var networksetup = "/usr/sbin/networksetup"

    static func newSession() -> String { UUID().uuidString.lowercased() }

    static func services() -> [String] {
        let out = Shell.run(networksetup, ["-listallnetworkservices"]).output
        return out.split(separator: "\n").dropFirst().compactMap { line in
            let name = line.trimmingCharacters(in: .whitespaces)
            if name.isEmpty || name.hasPrefix("*") { return nil }
            return name
        }
    }

    static func parse(_ output: String) -> ProxyBackup.Entry {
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
        var table: [String: ProxyBackup.Service] = [:]
        for name in services() {
            let http = parse(Shell.run(networksetup, ["-getwebproxy", name]).output)
            let https = parse(Shell.run(networksetup, ["-getsecurewebproxy", name]).output)
            let socks = parse(Shell.run(networksetup, ["-getsocksfirewallproxy", name]).output)
            let pacOut = Shell.run(networksetup, ["-getautoproxyurl", name]).output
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
            table[name] = ProxyBackup.Service(http: http, https: https, socks: socks,
                                              pacURL: pacURL, autoDiscoveryOn: autoDiscovery)
        }
        return ProxyBackup(session: nil, createdAt: nil, services: table)
    }

    static func write(_ backup: ProxyBackup, to url: URL) throws {
        let data = try JSONEncoder().encode(backup)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    static func load(at url: URL = Env.proxyBackup) -> ProxyBackup? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(ProxyBackup.self, from: data)
    }

    static func validity(at url: URL = Env.proxyBackup, expectedSession: String? = nil,
                         now: Date = Date()) -> ProxyBackup.Validity {
        guard let backup = load(at: url) else {
            return FileManager.default.fileExists(atPath: url.path)
                ? .stale("无法解析系统代理备份") : .missing
        }
        return backup.validity(now: now, expectedSession: expectedSession)
    }

    static func session(at url: URL = Env.proxyBackup) -> String? {
        guard validity(at: url).isUsable else { return nil }
        return load(at: url)?.session
    }

    static func hasUsableBackup() -> Bool { validity().isUsable }

    /// Whether a snapshot has any service with a proxy enabled. `scutil
    /// --proxy` only describes the primary service; a snapshot covers all of
    /// them, which is what the Air's second network service needed.
    static func isEnabled(_ backup: ProxyBackup) -> Bool {
        backup.services.values.contains {
            $0.http.enabled || $0.https.enabled || $0.socks.enabled || $0.autoDiscoveryOn
        }
    }

    static func enabledSummary(_ backup: ProxyBackup) -> String {
        var parts: [String] = []
        for name in backup.services.keys.sorted() {
            guard let svc = backup.services[name] else { continue }
            var items: [String] = []
            if svc.http.enabled { items.append("HTTP \(svc.http.server):\(svc.http.port)") }
            if svc.https.enabled { items.append("HTTPS \(svc.https.server):\(svc.https.port)") }
            if svc.socks.enabled { items.append("SOCKS \(svc.socks.server):\(svc.socks.port)") }
            if svc.autoDiscoveryOn { items.append("自动代理发现") }
            if !items.isEmpty { parts.append("\(name) \(items.joined(separator: "/"))") }
        }
        return parts.joined(separator: " · ")
    }

    /// Read every service's live proxy state. The app checks this before it
    /// changes anything, and again after applying `off`, so a second network
    /// service cannot stay proxied while the primary one looks clean.
    static func anyEnabled() -> Bool {
        for name in services() {
            if parse(Shell.run(networksetup, ["-getwebproxy", name]).output).enabled { return true }
            if parse(Shell.run(networksetup, ["-getsecurewebproxy", name]).output).enabled { return true }
            if parse(Shell.run(networksetup, ["-getsocksfirewallproxy", name]).output).enabled { return true }
            for raw in Shell.run(networksetup, ["-getautoproxyurl", name]).output.split(separator: "\n") {
                let t = raw.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("Enabled: "), t.hasSuffix("Yes") { return true }
            }
        }
        return false
    }

    struct SessionStart {
        var session: String
        var backup: ProxyBackup
        var error: String?
    }

    /// 0.2.7: take a fresh snapshot of the live state and write it with a new
    /// session **before** any proxy change. Never reuses a file from another
    /// run — that reuse turned the Air's all-off pre-connect state into a
    /// stale `127.0.0.1:7890 enabled=true` backup.
    static func beginSession(to url: URL = Env.proxyBackup) -> SessionStart {
        let fresh = newSession()
        var backup = snapshot()
        backup.session = fresh
        backup.createdAt = SessionClock.stamp()
        do {
            try write(backup, to: url)
        } catch {
            return SessionStart(session: fresh, backup: backup,
                                error: "无法保存系统代理备份：\(error.localizedDescription)")
        }
        return SessionStart(session: fresh, backup: backup, error: nil)
    }

    /// Apply the all-off state using the snapshot file written a moment ago,
    /// so the file always describes the state before the change.
    static func applySessionOff(session: String, to url: URL = Env.proxyBackup) -> String? {
        guard validity(at: url, expectedSession: session).isUsable, let kept = load(at: url) else {
            return "系统代理备份不可用，拒绝在本轮会话外关闭代理"
        }
        applyOff(kept)
        return anyEnabled() ? "系统代理仍处于开启状态，请手动关闭" : nil
    }

    private static func applyOff(_ backup: ProxyBackup) {
        for name in backup.services.keys.sorted() {
            _ = Shell.run(networksetup, ["-setwebproxystate", name, "off"])
            _ = Shell.run(networksetup, ["-setsecurewebproxystate", name, "off"])
            _ = Shell.run(networksetup, ["-setsocksfirewallproxystate", name, "off"])
            _ = Shell.run(networksetup, ["-setproxyautodiscovery", name, "off"])
            if backup.services[name]?.pacURL != nil {
                _ = Shell.run(networksetup, ["-setproxyautoconfigurl", name, ""])
            }
        }
    }

    /// Snapshot then switch HTTP/HTTPS/SOCKS/PAC/autodiscovery off.
    ///
    /// `reusing` keeps an already usable session snapshot: the app closes the
    /// system proxy from a button *before* connecting, and connect-time must not
    /// overwrite that pre-off state with an "everything off" snapshot. When
    /// there is no usable snapshot, the current state is written even if every
    /// service is already off — so the restore path never falls back to a file
    /// from another day.
    static func disable(reusing session: String? = nil,
                        to url: URL = Env.proxyBackup) -> (session: String?, error: String?) {
        if let session, validity(at: url, expectedSession: session).isUsable,
           let kept = load(at: url) {
            applyOff(kept)
            return (session, anyEnabled() ? "系统代理仍处于开启状态，请手动关闭" : nil)
        }

        let fresh = session ?? newSession()
        var backup = snapshot()
        backup.session = fresh
        backup.createdAt = SessionClock.stamp()
        do {
            try write(backup, to: url)
        } catch {
            return (nil, "无法保存系统代理备份：\(error.localizedDescription)")
        }
        applyOff(backup)
        return (fresh, anyEnabled() ? "系统代理仍处于开启状态，请手动关闭" : nil)
    }

    private static func apply(_ backup: ProxyBackup) {
        for (name, svc) in backup.services {
            func apply(_ setProxy: String, _ setState: String, _ entry: ProxyBackup.Entry) {
                if entry.enabled, !entry.server.isEmpty, entry.port > 0 {
                    _ = Shell.run(networksetup, [setProxy, name, entry.server, "\(entry.port)"])
                    _ = Shell.run(networksetup, [setState, name, "on"])
                } else {
                    _ = Shell.run(networksetup, [setState, name, "off"])
                }
            }
            apply("-setwebproxy", "-setwebproxystate", svc.http)
            apply("-setsecurewebproxy", "-setsecurewebproxystate", svc.https)
            apply("-setsocksfirewallproxy", "-setsocksfirewallproxystate", svc.socks)
            if let url = svc.pacURL {
                _ = Shell.run(networksetup, ["-setproxyautoconfigurl", name, url])
            }
            _ = Shell.run(networksetup, ["-setproxyautodiscovery", name,
                                         svc.autoDiscoveryOn ? "on" : "off"])
        }
    }

    /// Restore a snapshot only when it belongs to `expectedSession` (or to a
    /// still-usable session when the CLI asks without one). Deletes the file
    /// after applying it.
    static func restore(expectedSession: String? = nil,
                        at url: URL = Env.proxyBackup) -> String? {
        switch validity(at: url, expectedSession: expectedSession) {
        case .missing: return "没有可恢复的系统代理备份"
        case .stale(let why): return "不恢复系统代理：\(why)"
        case .usable: break
        }
        guard let backup = load(at: url) else { return "系统代理备份无法读取" }
        apply(backup)
        let live = snapshot()
        func restored(_ expected: ProxyBackup.Entry, _ actual: ProxyBackup.Entry) -> Bool {
            expected.enabled == actual.enabled && (!expected.enabled ||
                (expected.server == actual.server && expected.port == actual.port))
        }
        for (name, before) in backup.services {
            guard let now = live.services[name],
                  restored(before.http, now.http), restored(before.https, now.https),
                  restored(before.socks, now.socks), before.autoDiscoveryOn == now.autoDiscoveryOn else {
                return "系统代理恢复校验失败（\(name)），已保留备份"
            }
        }
        do { try FileManager.default.removeItem(at: url) }
        catch { return "已恢复系统代理，但无法删除备份" }
        return nil
    }

    /// Rename a legacy/expired snapshot out of the way. Never applies it.
    static func quarantineStale(at url: URL = Env.proxyBackup) -> (usable: Bool, note: String?) {
        switch validity(at: url) {
        case .missing:
            return (false, nil)
        case .usable:
            return (true, nil)
        case .stale(let why):
            let stale = url.appendingPathExtension("stale")
            try? FileManager.default.removeItem(at: stale)
            do {
                try FileManager.default.moveItem(at: url, to: stale)
                return (false, "已隔离旧系统代理备份（\(why)），不会恢复它")
            } catch {
                return (false, "忽略不可用的系统代理备份（\(why)）")
            }
        }
    }
}

/// Reads the DNS/proxy targets out of the generated runtime.yaml. Used only for
/// diagnostics: after the TUN takes over, those targets must still resolve via
/// the physical interface, otherwise mihomo's own DNS dies (0.2.3 Air).
enum RuntimeConfigProbe {
    static func hostRouteTargets(at url: URL = Env.runtimeYAML) -> [String] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        var targets: [String] = []
        var inDNS = false
        var inProxies = false
        var inList = false
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(raw)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("#") { continue }
            if !line.hasPrefix(" ") && !line.isEmpty {
                inDNS = trimmed == "dns:"
                inProxies = trimmed == "proxies:"
                inList = false
                continue
            }
            if inDNS {
                if trimmed.range(of: "^(default-nameserver|nameserver|proxy-server-nameserver|fallback):$",
                                 options: .regularExpression) != nil {
                    inList = true
                    continue
                }
                if inList, trimmed.hasPrefix("- ") {
                    let v = String(trimmed.dropFirst(2))
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
                    if !v.isEmpty, !targets.contains(v) { targets.append(v) }
                    continue
                }
                inList = false
            }
            if inProxies, trimmed.hasPrefix("server:") {
                let v = String(trimmed.dropFirst("server:".count))
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if !v.isEmpty, !targets.contains(v) { targets.append(v) }
            }
        }
        return targets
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
        if iface == tunInterface() {
            return "默认路由被残留的 MVP TUN \(iface) 接管，请点「断开」清理"
        }
        return "默认路由已被 \(iface) 接管（其他 TUN/VPN 正在运行）"
    }

    /// `kill(pid, 0)` only answers 0 when the caller may signal the target. Our
    /// mihomo runs as root, so a normal user gets EPERM for a perfectly alive
    /// process — that is the 0.2.2 bug that greyed out 「断开」 in the error
    /// state. EPERM means alive, never gone.
    static func pidAlive(_ pid: Int32) -> Bool {
        if kill(pid, 0) == 0 { return true }
        return errno == EPERM
    }

    static func commandLine(_ pid: Int32) -> String? {
        let r = Shell.run("/bin/ps", ["-p", "\(pid)", "-o", "command="])
        return r.status == 0 ? r.output : nil
    }

    /// PIDs of our own mihomo: the pid file first, then a scan of every process
    /// command line for our exact runtime.yaml path. The scan keeps detection
    /// honest when the pid file was left behind or could not be written.
    static func runningPIDs() -> [Int32] {
        let call = Diagnostics40Trace.current?.dispatch(.coreState)
        var pids: [Int32] = []
        defer { Diagnostics40Trace.current?.core(call, seen: !pids.isEmpty) }
        if let pid = pidFromFile(), pid > 1, pidAlive(pid),
           let cmd = commandLine(pid), cmd.contains("runtime.yaml") {
            pids.append(pid)
        }
        let out = Shell.run("/bin/ps", ["-axo", "pid=,command="]).output
        for line in out.split(separator: "\n") {
            let text = String(line).trimmingCharacters(in: .whitespaces)
            guard let space = text.firstIndex(of: " "),
                  let pid = Int32(text[text.startIndex..<space]), pid > 1,
                  String(text[space...]).contains(Env.runtimeYAML.path) else { continue }
            if !pids.contains(pid) { pids.append(pid) }
        }
        return pids
    }

    /// True when our own mihomo is alive — even though it is root-owned.
    static func ourProcessRunning() -> Bool { !runningPIDs().isEmpty }

    /// Read-only check for an isolated CLI session (`/Library/Application Support/ClaudeGuardMVP/session`).
    /// The GUI must never label a CLI session as GUI-connected or run GUI stop on it.
    static func cliSessionRunning() -> Bool {
        let cliRuntime = "/Library/Application Support/ClaudeGuardMVP/session/runtime.yaml"
        let out = Shell.run("/bin/ps", ["-axo", "pid=,command="]).output
        for line in out.split(separator: "\n") {
            let text = String(line).trimmingCharacters(in: .whitespaces)
            guard let space = text.firstIndex(of: " "),
                  let pid = Int32(text[text.startIndex..<space]), pid > 1 else { continue }
            if String(text[space...]).contains(cliRuntime) { return true }
        }
        return false
    }

    static func pidFromFile() -> Int32? {
        guard let raw = try? String(contentsOf: Env.pidFile, encoding: .utf8) else { return nil }
        return Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Interface that owns the MVP TUN address (fake-ip range 198.18.0.1/16).
    static func tunInterface() -> String? {
        let out = Shell.run("/sbin/ifconfig", ["-a"]).output
        var current: String?
        for line in out.split(separator: "\n") {
            if !line.hasPrefix("\t"), !line.hasPrefix(" ") {
                let name = line.split(separator: ":").first.map(String.init) ?? ""
                current = name.isEmpty ? nil : name
                continue
            }
            let fields = line.trimmingCharacters(in: .whitespaces).split(separator: " ")
            guard fields.count >= 2, fields[0] == "inet" else { continue }
            if fields[1] == "198.18.0.1" || fields[1].hasPrefix("198.18.0.1:") {
                Diagnostics40Trace.current?.tun(current != nil)
                return current
            }
        }
        Diagnostics40Trace.current?.tun(false)
        return nil
    }

    /// A leftover MVP TUN that still matters: either it is up, or the routing
    /// table still selects it. A down interface whose routes are gone is only
    /// reclaimable at reboot (Air: `ifconfig utunN destroy` -> SIOCIFDESTROY
    /// EINVAL) and must not keep the app in a warn/retry loop forever.
    static func residualTun() -> String? {
        if cliSessionRunning() && !ourProcessRunning() { return nil }
        guard let tun = tunInterface() else { return nil }
        if tunIsUp(tun) { return tun }
        if routeInterface("1.1.1.1") == tun || routeInterface("128.1.1.1") == tun { return tun }
        return nil
    }

    static func tunIsUp(_ name: String) -> Bool {
        let out = Shell.run("/sbin/ifconfig", [name]).output
        guard let flagsLine = out.split(separator: "\n").first(where: { $0.contains("flags=") }),
              let open = flagsLine.firstIndex(of: "<"),
              let close = flagsLine.firstIndex(of: ">"), open < close else { return false }
        return flagsLine[flagsLine.index(after: open)..<close]
            .split(separator: ",").contains("UP")
    }

    /// The interface the routing table actually picks for this destination. It
    /// is the only authoritative check: 0.2.2 had a 128.0.0.0/1 entry visible in
    /// `netstat -rn` that no lookup ever selected.
    static func routeInterface(_ ip: String) -> String? {
        let out = Shell.run("/sbin/route", ["-n", "get", ip]).output
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("interface: ") { return String(t.dropFirst(11)) }
        }
        return nil
    }

    // Retain the original one-lookup, short-circuit comparison at each caller.
    static func routeMatches(_ ip: String, _ expected: String) -> Bool {
        let matched = routeInterface(ip) == expected
        Diagnostics40Trace.current?.route(matched)
        return matched
    }

    static func routeGateway(_ ip: String) -> String? {
        let out = Shell.run("/sbin/route", ["-n", "get", ip]).output
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway: ") { return String(t.dropFirst(9)) }
        }
        return nil
    }

    /// An explicit 0/1 or 128/1 entry, read from `netstat`.
    ///
    /// 0.2.7: `route -n get 128.1.1.1` answers en0 both for a normal default
    /// route and for the stale `128.0.0.0/1 -> en0` killswitch route that
    /// leaked the Air's upper half. Only the presence of an explicit /1 entry
    /// distinguishes them. `netstat` prints these as `0/1` and `128.0/1`.
    struct HalfRoute: Equatable {
        var net: String
        var iface: String
        var gateway: String?

        var displayInterface: String { iface.isEmpty ? "未知接口" : iface }
    }

    /// 0.2.9: a netstat destination that is more specific than the default
    /// route but no longer than a /2 — exactly the short prefixes a killswitch,
    /// FlClash, or the old `route change -host` bug installs: 0/1, 64/2,
    /// 128/1, 192/2 (and the remaining /2s). `netstat` prints them short
    /// (`0/1`, `64.0/2`, `128.0/1`), so normalize to four octets for display
    /// and comparison. Anything longer (/3..) is not our leak surface.
    static func normalShortPrefix(_ dest: String) -> String? {
        let parts = dest.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let plen = Int(parts[1]), plen == 1 || plen == 2 else { return nil }
        var octets = parts[0].split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard !octets.isEmpty, octets.count <= 4 else { return nil }
        for o in octets {
            guard !o.isEmpty, let v = Int(o), v >= 0, v <= 255 else { return nil }
        }
        while octets.count < 4 { octets.append("0") }
        return octets.joined(separator: ".") + "/\(plen)"
    }

    static func explicitHalfRoutes() -> [HalfRoute] {
        let out = Shell.run("/usr/sbin/netstat", ["-rn", "-f", "inet"]).output
        var result: [HalfRoute] = []
        for raw in out.split(separator: "\n") {
            let fields = raw.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard fields.count >= 4, let net = normalShortPrefix(fields[0]) else { continue }
            result.append(HalfRoute(net: net, iface: fields[3], gateway: fields[1]))
        }
        return result
    }

    /// Human-readable IPv4 range for the short prefixes that can be hijacked.
    static func shortPrefixRange(_ net: String) -> String? {
        switch net {
        case "0.0.0.0/1": return "0–127"
        case "0.0.0.0/2": return "0–63"
        case "64.0.0.0/2": return "64–127"
        case "128.0.0.0/1": return "128–255"
        case "128.0.0.0/2": return "128–191"
        case "192.0.0.0/2": return "192–255"
        default: return nil
        }
    }

    /// One message for every foreign /1 or /2: the app never deletes another
    /// daemon's route, it refuses to connect and names what to clean up.
    static func foreignPrefixMessage(_ half: HalfRoute) -> String {
        let range = shortPrefixRange(half.net).map { "（\($0) 段会绕过 TUN）" } ?? ""
        return "\(half.net) 已被 \(half.displayInterface) 路由占用\(range)（比 default 更具体、不是 MVP TUN）；请先清理该路由或重启后再试。"
    }

    // Other clients can also use 198.18.0.1. Require the session record.
    static func interfaceOwnsMVP(_ iface: String) -> Bool {
        let recorded = try? String(contentsOf: Env.tunNameFile, encoding: .utf8)
        return recorded?.trimmingCharacters(in: .whitespacesAndNewlines) == iface && iface == tunInterface()
    }

    /// Explicit half routes that are not on the MVP TUN. Any of these makes
    /// the start script fail closed (0.2.7); the app blocks before the admin
    /// prompt and repeats the message after stop.
    static func foreignHalfRoutes() -> [HalfRoute] {
        explicitHalfRoutes().filter { !interfaceOwnsMVP($0.iface) }
    }

    static let ipv6Targets = ["2606:4700::1111", "2607:6bc0::10", "8000::1"]

    static func ipv6Lookup(_ ip: String, status: (Int32) -> Void = { _ in }) -> String {
        let result = Shell.run("/sbin/route", ["-n", "get", "-inet6", ip])
        status(result.status)
        return result.status == 0 ? result.output : ""
    }

    static func ipv6Rejected(_ ip: String, on tun: String, index: Int) -> Bool {
        var status: Int32?
        let lookup = ipv6Lookup(ip) { status = $0 }
        let accepted = rejectsIPv6(lookup, on: tun)
        Diagnostics40Trace.current?.route(accepted, target: UInt8(exactly: index + 1), status: status)
        return accepted
    }

    static func rejectsIPv6(_ lookup: String, on tun: String) -> Bool {
        let rows = lookup.components(separatedBy: .newlines).map { $0.split(whereSeparator: \.isWhitespace) }
        return rows.contains { $0 == ["interface:", Substring(tun)] }
            && rows.contains { $0.count == 2 && $0[0] == "flags:" &&
                $0[1].split(whereSeparator: { "<,>".contains($0) }).contains("REJECT") }
    }

    static func ipv6Failure() -> String? {
        guard let tun = tunInterface() else { return "IPv6 防护缺少 MVP TUN" }
        for (index, ip) in ipv6Targets.enumerated() where !ipv6Rejected(ip, on: tun, index: index) {
            return "IPv6 防护失效，\(ip) 未在 \(tun) 上拒绝"
        }
        return nil
    }

    // Include reused routes and pre-TUN resolutions of hostname proxies.
    static func physicalRouteFailure(_ phys: String, recordURL: URL = Env.routesOwned) -> String? {
        if let failure = ipv6Failure() { return failure }
        guard let record = try? String(contentsOf: recordURL, encoding: .utf8) else {
            return "无法读取本次路由记录"
        }
        let lines = record.components(separatedBy: .newlines)
        let targets = lines.filter { $0.hasPrefix("target: ") || $0.hasPrefix("via: ") }
        guard lines.contains("iface: " + phys), targets.count >= 4 else {
            return "物理接口变更或 DNS、代理、网关路由记录不全"
        }
        for line in targets {
            let ip = String(line.split(separator: " ").last ?? "")
            guard inet_addr(ip) != INADDR_NONE else { return "无效的物理路由目标" }
            let actual = routeInterface(ip)
            Diagnostics40Trace.current?.route(actual == phys)
            if actual != phys { return "\(ip) 经 \(actual ?? "未知接口")，期望 \(phys)" }
        }
        return nil
    }

    /// First few resolvers in force, in `scutil --dns` order. Read-only.
    static func dnsSummary() -> String {
        let out = Shell.run("/usr/sbin/scutil", ["--dns"]).output
        var servers: [String] = []
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix("nameserver[") else { continue }
            let value = t.split(separator: ":", maxSplits: 1).last?
                .trimmingCharacters(in: .whitespaces) ?? ""
            if !value.isEmpty, !servers.contains(value), servers.count < 4 {
                servers.append(value)
            }
        }
        return servers.isEmpty ? "unknown" : servers.joined(separator: ", ")
    }

    /// What to record when a connect attempt times out: the interface each probe
    /// IP really uses, the DNS/proxy host-route targets (a TUN answer there is
    /// the 0.2.3 DNS loop), the resolvers in force, and the log tail.
    static func diagnosticReport(logURL: URL = Env.logFile,
                                 dnsSessionURL: URL = Env.dnsSession,
                                 runtimeURL: URL = Env.runtimeYAML,
                                 foreign: [HalfRoute]? = nil) -> String {
        var lines: [String] = []
        lines.append("MVP TUN: \(tunInterface() ?? "未找到 inet 198.18.0.1 接口")")
        lines.append("default route: \(defaultInterface() ?? "?")")
        for ip in ["1.1.1.1", "64.1.1.1", "128.1.1.1"] {
            let iface = routeInterface(ip) ?? "none"
            let gateway = routeGateway(ip) ?? "-"
            lines.append("route -n get \(ip): \(iface) (gateway \(gateway))")
        }
        for ip in ipv6Targets {
            lines.append("route -n get -inet6 \(ip)\n\(ipv6Lookup(ip))")
        }
        let halves = explicitHalfRoutes()
        if halves.isEmpty {
            lines.append("explicit half routes: none (both halves follow the default route)")
        } else {
            for half in halves {
                lines.append("explicit half route \(half.net): \(half.iface) (gateway \(half.gateway ?? "-"))")
            }
        }
        let foreignRoutes = foreign ?? foreignHalfRoutes()
        if !foreignRoutes.isEmpty {
            lines.append("foreign half routes: \(foreignRoutes.map { "\($0.net) -> \($0.iface)" }.joined(separator: ", "))")
        }
        let targets = RuntimeConfigProbe.hostRouteTargets(at: runtimeURL)
        if !targets.isEmpty {
            lines.append("host-route targets (runtime.yaml): \(targets.joined(separator: ", "))")
            for ip in targets {
                let iface = routeInterface(ip) ?? "none"
                let gateway = routeGateway(ip) ?? "-"
                lines.append("route -n get \(ip): \(iface) (gateway \(gateway))")
            }
        }
        lines.append("dns: \(dnsSummary())")
        let defaults = DNSProbe.defaultResolvers()
        lines.append("dns default resolvers (scutil --dns): \(defaults.isEmpty ? "none" : defaults.joined(separator: ", "))")
        lines.append("tailscale DNS override: \(DNSProbe.tailscaleOverridesDefault() ? "YES (100.100.100.100 bypasses the TUN)" : "no")")
        if let service = DNSProbe.currentService() {
            let dns = DNSProbe.serviceDNS(service.service)
            lines.append("network service for \(service.iface): \(service.service), DNS \(dns.isEmpty ? "Empty" : dns.joined(separator: ", "))")
        } else {
            lines.append("network service: unknown (cannot map the default interface)")
        }
        if let legacy = DNSProbe.legacyServiceWarning() {
            lines.append("legacy service: \(legacy)")
        }
        lines.append("dns session: \(FileManager.default.fileExists(atPath: dnsSessionURL.path) ? "present (stop restores it)" : "none")")
        let tail = logTail(12, logURL: logURL)
        if !tail.isEmpty { lines.append("mihomo.log tail:\n\(tail)") }
        return lines.joined(separator: "\n")
    }

    static func redact(_ text: String) -> String {
        text.replacingOccurrences(of: #"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"#,
                                  with: "[redacted]", options: .regularExpression)
    }

    static func failureSnapshot(report: String? = nil,
                                logURL: URL = Env.logFile,
                                runtimeURL: URL = Env.runtimeYAML,
                                dnsSessionURL: URL = Env.dnsSession,
                                foreign: [HalfRoute]? = nil) -> String {
        let baseReport = report ?? diagnosticReport(logURL: logURL, dnsSessionURL: dnsSessionURL,
                                                    runtimeURL: runtimeURL, foreign: foreign)
        var sections = [baseReport]
        for flag in ["--dns", "--proxy"] {
            sections.append("scutil \(flag)\n" + Shell.run("/usr/sbin/scutil", [flag]).output)
        }
        if let yaml = try? String(contentsOf: runtimeURL, encoding: .utf8),
           let start = yaml.range(of: "\nproxies:\n"),
           let end = yaml.range(of: "\ntun:\n"), start.upperBound < end.lowerBound {
            sections.append("runtime.yaml (proxy credentials omitted)\n"
                + yaml[..<start.lowerBound] + "\n# proxies omitted" + yaml[end.lowerBound...])
        }
        sections.append("mihomo.log (last 2000 lines)\n" + logTail(2000, logURL: logURL))
        return redact(sections.joined(separator: "\n\n"))
    }

    static func logTail(_ lines: Int = 8, logURL: URL = Env.logFile) -> String {
        guard let file = try? FileHandle(forReadingFrom: logURL) else { return "" }
        defer { try? file.close() }
        guard let size = try? file.seekToEnd() else { return "" }
        let limit: UInt64 = lines > 100 ? 1048576 : 65536
        try? file.seek(toOffset: size - min(size, limit))
        guard let data = try? file.read(upToCount: Int(limit)) else { return "" }
        return redact(String(decoding: data, as: UTF8.self).split(separator: "\n").suffix(lines).joined(separator: "\n"))
    }
}

/// Read-only DNS / network-service probes for the 0.2.5 Air failures.
///
/// `networksetup` DNS is per *network service* (Wi-Fi), not per interface, so the
/// script has to map the interface that owns the default route to its service.
/// `scutil --dns` is the only place that shows whether Tailscale's
/// 100.100.100.100 is the *default* resolver (it bypasses the TUN) or merely a
/// supplemental one for ts.net (harmless).
enum DNSProbe {
    static let networksetup = "/usr/sbin/networksetup"

    /// `(6) Wi-Fi` + `(Hardware Port: Wi-Fi, Device: en0)` blocks. The first
    /// service listed for a device is the highest-priority one in the order.
    static func service(for iface: String) -> String? {
        let out = Shell.run(networksetup, ["-listnetworkserviceorder"]).output
        var current: String?
        for raw in out.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.range(of: "^\\((\\d+|\\*)\\) ", options: .regularExpression) != nil {
                current = line.replacingOccurrences(of: "^\\((\\d+|\\*)\\) ", with: "",
                                                    options: .regularExpression)
                continue
            }
            guard line.hasPrefix("(Hardware Port:"), let r = line.range(of: "Device: ") else { continue }
            var device = String(line[r.upperBound...])
            device = device.trimmingCharacters(in: CharacterSet(charactersIn: ") "))
            if device == iface, let name = current, !name.isEmpty { return name }
        }
        return nil
    }

    static func currentService() -> (iface: String, service: String)? {
        guard let iface = TunProbe.defaultInterface(), let service = service(for: iface) else { return nil }
        return (iface, service)
    }

    static func serviceDNS(_ service: String) -> [String] {
        guard !service.isEmpty else { return [] }
        let out = Shell.run(networksetup, ["-getdnsservers", service]).output
        return out.split(separator: "\n").compactMap { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.contains("There aren't any DNS Servers") else { return nil }
            let isV4 = line.range(of: "^\\d{1,3}(\\.\\d{1,3}){3}$", options: .regularExpression) != nil
            let isV6 = line.range(of: "^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$", options: .regularExpression) != nil
            return isV4 || isV6 ? line : nil
        }
    }

    /// Split `scutil --dns` into resolver blocks.
    private static func resolverBlocks() -> [(nameservers: [String], flags: String, hasDomain: Bool)] {
        parseResolvers(Shell.run("/usr/sbin/scutil", ["--dns"]).output)
    }

    /// Pure parser (also covered by `--preflight-test` with Air-shaped output).
    static func parseResolvers(_ out: String) -> [(nameservers: [String], flags: String, hasDomain: Bool)] {
        var blocks: [(nameservers: [String], flags: String, hasDomain: Bool)] = []
        var servers: [String] = []
        var flags = ""
        var hasDomain = false
        var open = false
        func flush() {
            guard open else { return }
            blocks.append((servers, flags, hasDomain))
            servers = []
            flags = ""
            hasDomain = false
        }
        for raw in out.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("resolver #") {
                flush()
                open = true
                continue
            }
            if line.isEmpty {
                flush()
                open = false
                continue
            }
            if line.hasPrefix("nameserver[") {
                let value = line.split(separator: ":", maxSplits: 1).last?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                if !value.isEmpty { servers.append(value) }
            } else if line.hasPrefix("flags") {
                flags = line
            } else if line.hasPrefix("domain") {
                hasDomain = true
            }
        }
        flush()
        return blocks
    }

    /// Default (non-supplemental, non-scoped, no search domain) resolvers.
    static func defaultResolvers() -> [String] {
        defaults(from: parseResolvers(Shell.run("/usr/sbin/scutil", ["--dns"]).output))
    }

    static func defaults(from blocks: [(nameservers: [String], flags: String, hasDomain: Bool)]) -> [String] {
        var result: [String] = []
        for block in blocks {
            if block.flags.contains("Supplemental") || block.flags.contains("Scoped") || block.hasDomain { continue }
            for server in block.nameservers where !result.contains(server) { result.append(server) }
        }
        return result
    }

    static func allResolvers() -> [String] {
        var result: [String] = []
        for block in resolverBlocks() {
            for server in block.nameservers where !result.contains(server) { result.append(server) }
        }
        return result
    }

    /// Tailscale "override local DNS" puts 100.100.100.100 in the default resolver
    /// list, where the TUN's dns-hijack cannot see it (Air 0.2.4: SERVFAIL).
    static func tailscaleOverridesDefault() -> Bool {
        tailscaleOverrides(parseResolvers(Shell.run("/usr/sbin/scutil", ["--dns"]).output))
    }

    static func tailscaleOverrides(_ blocks: [(nameservers: [String], flags: String, hasDomain: Bool)]) -> Bool {
        defaults(from: blocks).contains("100.100.100.100")
    }

    static func tailscalePresent() -> Bool {
        allResolvers().contains(where: { $0.hasPrefix("100.100.100.100") || $0.hasPrefix("fd7a:115c:a1e0:") })
    }

    /// The resolver the app's URLSession will actually use (getaddrinfo, same as
    /// curl). Used by --dns-check before the owner starts a connect attempt.
    static func resolve(_ host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &info) == 0, let first = info else { return [] }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let cur = cursor {
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(cur.pointee.ai_addr, cur.pointee.ai_addrlen,
                           &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                let value = String(cString: buffer)
                if !out.contains(value) { out.append(value) }
            }
            cursor = cur.pointee.ai_next
        }
        return out
    }

    /// The old product's root daemon may still own routes/DNS. Detect it for a
    /// warning; never kill it (that needs its own admin approval, and the owner
    /// may still be using it on that machine).
    ///
    /// 0.2.6: never infer from
    /// `/Library/LaunchDaemons/com.claudeguard.service.plist`. After
    /// `launchctl bootout` the plist stays on disk while nothing is loaded —
    /// exactly the Air retest setup — so the file alone must not warn. Ask
    /// launchd's system domain and the process table instead.
    ///
    /// Pure so `--preflight-test` can prove the booted-out shape (pids empty,
    /// launchd not loaded, plist still present) stays quiet.
    static func legacyServiceWarning(pids: [Int32], launchdLoaded: Bool, plistExists: Bool) -> String? {
        // `plistExists` is deliberately not used as evidence; it is a parameter
        // only so the test can state the booted-out case explicitly.
        if !pids.isEmpty {
            let list = pids.map(String.init).joined(separator: ",")
            return "旧 ClaudeGuard 服务在跑（pid \(list)），可能与 TUN/路由/DNS 冲突；请先停旧服务或在干净环境测试"
        }
        if launchdLoaded {
            return "launchd system domain 里仍加载了 com.claudeguard.service，可能与 TUN/路由/DNS 冲突；请先停旧服务"
        }
        return nil
    }

    static func legacyServiceWarning() -> String? {
        let loaded = Shell.run("/bin/launchctl", ["print", "system/com.claudeguard.service"]).status == 0
        return legacyServiceWarning(
            pids: Shell.pgrep("claude-guard-service"),
            launchdLoaded: loaded,
            plistExists: FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.claudeguard.service.plist"))
    }
}

/// The start helper's failure text, recovered from osascript's wrapper line:
///
///   0:137: execution error: ERROR: DNS/proxy host route for 223.5.5.5 uses
///   utun13 after TUN takeover, expected en0 (16)
///
/// A generic 「启动 mihomo 失败」 hides the one line the owner needs (0.2.4 Air).
enum ScriptFailure {
    static func detail(from output: String) -> String {
        var lines: [String] = []
        for raw in output.split(separator: "\n", omittingEmptySubsequences: false) {
            var line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            line = line.replacingOccurrences(of: " \\(-?\\d+\\)$", with: "", options: .regularExpression)
            if let r = line.range(of: "ERROR:") {
                line = String(line[r.lowerBound...])
            } else if let r = line.range(of: "execution error:") {
                line = String(line[r.upperBound...]).trimmingCharacters(in: .whitespaces)
            }
            if !line.isEmpty { lines.append(line) }
        }
        if let error = lines.first(where: { $0.hasPrefix("ERROR:") }) { return error }
        return lines.first ?? "脚本没有输出原因"
    }
}

/// Claude's own Cloudflare trace is the upper-half criterion (0.2.7).
///
/// The Air 0.2.6 app only probed `https://ipinfo.io/ip`, whose address is in the
/// lower half. The start log said both 0/1 and 128/1 went to the TUN, but a
/// stale `128.0.0.0/1 -> en0` route replaced the upper half afterwards, so
/// `claude.ai` (160.79.104.x) left direct and reported loc=CN while ipinfo
/// still returned the team exit. This trace is the only probe that crosses the
/// upper half *and* names the exit country.
///
/// `Prober.fetch` is deliberately used with `URLSessionConfiguration.ephemeral`
/// and `connectionProxyDictionary = [:]`: an enabled system proxy would send
/// this check through FlClash and make a leaked machine look green.
enum ClaudeTrace {
    static let urlString = "https://claude.ai/cdn-cgi/trace"

    struct Snapshot: Equatable {
        var ip: String?
        var loc: String?
    }

    enum Verdict: Equatable {
        case ok
        /// Direct evidence that traffic left outside the team exit.
        case leaked(String)
        /// No usable answer yet (transient DNS/relay failure); keep polling.
        case unavailable(String)

        var isOk: Bool { if case .ok = self { return true }; return false }
        var isLeaked: Bool { if case .leaked = self { return true }; return false }

        var reason: String {
            switch self {
            case .ok: return "ok"
            case .leaked(let why): return why
            case .unavailable(let why): return why
            }
        }
    }

    /// Cloudflare trace: one `key=value` per line. Tolerate CRLF, spaces and
    /// unknown keys; only `ip` and `loc` matter.
    static func parse(_ body: String) -> Snapshot {
        var snap = Snapshot()
        // Swift treats "\r\n" as one grapheme, so split a normalized copy.
        let normalized = body
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        for raw in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(raw).trimmingCharacters(in: .whitespaces)
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if key == "ip", !value.isEmpty { snap.ip = value }
            if key == "loc", !value.isEmpty { snap.loc = value }
        }
        return snap
    }

    /// `expectedIP` is the teamkey's fixed Singapore exit. A CN location is a
    /// leak even when the IP looks plausible; a different IP is not the team
    /// exit either. Missing fields stay "unavailable", never "ok".
    static func evaluate(_ body: String?, expectedIP: String?) -> Verdict {
        guard let body, !body.isEmpty else {
            return .unavailable("Claude trace 无响应（域名解析或链路失败）")
        }
        let snap = parse(body)
        if snap.loc?.uppercased() == "CN", snap.ip == nil {
            return .leaked("upper-half/Claude 泄漏：Claude trace loc=CN（未返回 IP）")
        }
        guard let ip = snap.ip else {
            return .unavailable("Claude trace 没有 ip= 字段")
        }
        guard let loc = snap.loc else {
            return .unavailable("Claude trace 没有 loc= 字段")
        }
        if loc.uppercased() == "CN" {
            return .leaked("upper-half/Claude 泄漏：Claude trace loc=CN（ip=\(ip)，走了直连/本地出口）")
        }
        // 0.2.9: the team exit is fixed in Singapore. A Hong Kong answer is the
        // other nearby local exit and must never be accepted as green, even if
        // the IP field were missing from the teamkey.
        if loc.uppercased() == "HK" {
            return .leaked("upper-half/Claude 泄漏：Claude trace loc=HK（ip=\(ip)，走了香港本地出口）")
        }
        guard loc.uppercased() == "SG" else {
            return .leaked("Claude trace loc=\(loc)，期望 SG")
        }
        #if AGENT_CLI
        let expectedIP = expectedIP ?? "198.51.100.218"
        #else
        guard let expectedIP else { return .unavailable("未导入团队密钥，无法核对预期出口") }
        #endif
        if ip != expectedIP {
            return .leaked("upper-half/Claude 出口 \(ip) ≠ 期望 \(expectedIP)（trace loc=\(loc)）")
        }
        return .ok
    }

    static func live(expectedIP: String?, logURL: URL = Env.logFile,
                     timeout: TimeInterval = 8) async -> (snapshot: Snapshot?, verdict: Verdict) {
        // Only attribute matches observed during this request window.
        let reader = try? FileHandle(forReadingFrom: logURL)
        defer { try? reader?.close() }
        _ = try? reader?.seekToEnd()
        let body = await Prober.fetch(urlString, timeout: timeout)
        if let data = try? reader?.read(upToCount: 524288) {
            for line in String(decoding: data, as: UTF8.self).split(separator: "\n")
                where line.contains(" match ") && (line.contains("claude.ai:443") ||
                    line.contains("160.79.104.0/23") || line.contains("117.131.35.214:443")) {
                NSLog("Claude trace window: %@", TunProbe.redact(String(line)))
            }
        }
        let verdict = evaluate(body, expectedIP: expectedIP)
        switch verdict {
        case .ok: Diagnostics40Trace.current?.probe(.matched)
        case .leaked: Diagnostics40Trace.current?.probe(.unmatched)
        case .unavailable: Diagnostics40Trace.current?.probe(.unavailable)
        }
        return (body.map(parse), verdict)
    }
}

/// Pure decision used by the 60 s connect window (0.2.7).
///
/// The Air leak was not a failed lookup at start: both halves were fine when the
/// script returned, then 128/1 was replaced. Polling the routing lookup and the
/// Claude trace together turns that state into a hard leak instead of a green
/// light driven by the lower-half ipinfo probe alone.
enum ConnectVerifier {
    enum Outcome: Equatable {
        case connected
        case waiting(String)
        case leaked(String)
    }

    static func evaluate(tun: String?, lower: String?, mid: String?, upper: String?,
                         exitIP: String?, expectedIP: String?,
                         trace: ClaudeTrace.Verdict?) -> Outcome {
        guard let tun, !tun.isEmpty else {
            return .leaked("MVP TUN 消失，路由已无法证明在隧道里")
        }
        let detail = "route -n get 1.1.1.1 -> \(lower ?? "none"), 64.1.1.1 -> \(mid ?? "none"), 128.1.1.1 -> \(upper ?? "none")，expected \(tun)"
        if upper != tun {
            return .leaked("128/1 已不在 MVP TUN（upper-half/Claude 会泄漏）：\(detail)")
        }
        if mid != tun {
            return .leaked("64/2 已不在 MVP TUN（64–127 段会泄漏）：\(detail)")
        }
        if lower != tun {
            return .leaked("0/1 已不在 MVP TUN：\(detail)")
        }
        guard let trace else { return .waiting("等待 Claude trace") }
        if case .leaked(let why) = trace { return .leaked(why) }
        if case .unavailable(let why) = trace { return .waiting(why) }
        guard let exitIP else { return .waiting("等待 ipinfo 出口") }
        if let expectedIP, exitIP != expectedIP {
            return .waiting("ipinfo 出口 \(exitIP) ≠ 期望 \(expectedIP)")
        }
        return .connected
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

    /// HTTPS GET through an explicit local HTTP proxy (mihomo mixed port).
    /// Used by the no-admin quick check; no env vars, no system proxy involved.
    static func fetchVia(_ urlString: String, host: String, port: Int,
                         timeout: TimeInterval = 10) async -> String? {
        guard let url = URL(string: urlString) else { return nil }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [
            "HTTPEnable": 1, "HTTPProxy": host, "HTTPPort": port,
            "HTTPSEnable": 1, "HTTPSProxy": host, "HTTPSPort": port,
        ]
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
}

// MARK: - No-admin quick check

/// Starts the bundled mihomo in user mode on a loopback mixed port (no TUN, no
/// root, no system proxy), probes the first `constraints.probe_urls` entry
/// through it, compares the exit IP with `expected_exit_ip`, then always stops
/// mihomo and removes its temp config (success, failure and SIGINT).
enum CorePathCheck {
    struct Result {
        let passed: Bool
        let exitIP: String?
        /// One-line label for the UI; the CLI prints the step log separately.
        let summary: String
    }

    final class Cleanup {
        let dir: URL
        private let lock = NSLock()
        private var process: Process?
        private var done = false

        init(dir: URL) { self.dir = dir }

        func adopt(_ p: Process) {
            lock.lock(); process = p; lock.unlock()
        }

        /// Kill the exact mihomo PID and delete the temp dir. Idempotent; safe
        /// to call from a dispatch signal handler.
        func perform() {
            lock.lock()
            if done { lock.unlock(); return }
            done = true
            let p = process
            process = nil
            lock.unlock()

            if let p {
                let pid = p.processIdentifier
                if p.isRunning { p.terminate() }
                var waited = 0
                while p.isRunning, waited < 30 {  // up to 3s
                    usleep(100_000)
                    waited += 1
                }
                if p.isRunning { kill(pid, SIGKILL) }
                p.waitUntilExit()
            }
            try? FileManager.default.removeItem(at: dir)
        }
    }

    // MARK: socket helpers

    static func canBind(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    /// Prefer a stable port in 17890-17910 so the log is reproducible; fall
    /// back to an ephemeral port picked by the kernel.
    static func freePort() -> Int? {
        for candidate in 17890...17910 where canBind(UInt16(candidate)) {
            return candidate
        }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bound else { return nil }
        var out = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &out) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len) == 0
            }
        }
        return named ? Int(UInt16(bigEndian: out.sin_port)) : nil
    }

    static func portAccepts(_ port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    static func logTailText(_ url: URL, lines: Int = 6) -> String {
        guard let raw = try? String(contentsOf: url, encoding: .utf8) else { return "" }
        return raw.split(separator: "\n").suffix(lines).joined(separator: "\n")
    }

    private final class Box {
        var value: String?
    }

    /// Set by the signal trap, polled by the blocking wait loops, so cleanup
    /// always happens on the thread that owns the temp dir and the child PID.
    private final class SignalState {
        private let lock = NSLock()
        private var sig: Int32 = 0

        var value: Int32 {
            get { lock.lock(); defer { lock.unlock() }; return sig }
            set { lock.lock(); sig = newValue; lock.unlock() }
        }
    }

    private static let signals = SignalState()
    private static var signalSources: [DispatchSourceSignal] = []

    static var interrupted: Bool { signals.value != 0 }

    private static func signalName(_ s: Int32) -> String? {
        switch s {
        case 0: return nil
        case SIGINT: return "SIGINT"
        case SIGTERM: return "SIGTERM"
        default: return "signal \(s)"
        }
    }

    private static func interruptResult(_ log: (String) -> Void) -> Result {
        let name = signalName(signals.value) ?? "signal"
        log("收到 \(name)，已停止 mihomo 并删除临时配置")
        log("FAIL: 自检被中断（\(name)）")
        return Result(passed: false, exitIP: nil, summary: "自检中断（\(name)）")
    }

    /// Synchronous wrapper: poll so a SIGINT/SIGTERM aborts the probe quickly.
    /// `firstLineOnly` keeps the ipinfo shape; a trace needs the whole body.
    private static func fetchThrough(_ urlString: String, port: Int,
                                     firstLineOnly: Bool = true) -> String? {
        let sem = DispatchSemaphore(value: 0)
        let box = Box()
        Task {
            if let body = await Prober.fetchVia(urlString, host: "127.0.0.1", port: port) {
                if firstLineOnly {
                    let first = body.split(separator: "\n").first.map(String.init) ?? body
                    let trimmed = first.trimmingCharacters(in: .whitespacesAndNewlines)
                    box.value = trimmed.isEmpty || trimmed.count > 64 ? nil : trimmed
                } else {
                    let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
                    box.value = trimmed.isEmpty ? nil : trimmed
                }
            }
            sem.signal()
        }
        while sem.wait(timeout: .now() + 0.1) == .timedOut {
            if signals.value != 0 { return nil }
        }
        return box.value
    }

    private static func installSignalTrap() {
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            src.setEventHandler { signals.value = sig }
            src.resume()
            signalSources.append(src)  // keep the source alive
        }
    }

    // MARK: main entry

    /// Synchronous by design (CLI + background queue in the UI). `log` receives
    /// one line per step and must not contain any credential material.
    static func run(teamkeyPath: String, log: (String) -> Void) -> Result {
        let tk: TeamKey
        do {
            tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamkeyPath))
            log("teamkey: OK（验签 + 解密通过，仅内存）")
            log("expected_exit_ip: \(tk.constraints.expectedExitIP)")
        } catch {
            let why = (error as? LocalizedError)?.errorDescription ?? "\(error)"
            log("teamkey: FAIL — \(why)")
            return Result(passed: false, exitIP: nil, summary: "自检失败：teamkey 不可用")
        }

        guard let probeURL = tk.constraints.probeURLs.first,
              let host = URL(string: probeURL)?.host else {
            log("probe: FAIL — teamkey 里没有可用的 probe_urls")
            return Result(passed: false, exitIP: nil, summary: "自检失败：teamkey 没有 probe_urls")
        }

        guard let port = freePort() else {
            log("port: FAIL — 找不到空闲本地端口")
            return Result(passed: false, exitIP: nil, summary: "自检失败：找不到空闲本地端口")
        }

        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("claude-guard-quickcheck-\(getpid())", isDirectory: true)
        let cfgURL = dir.appendingPathComponent("quickcheck.yaml")
        let logURL = dir.appendingPathComponent("mihomo.log")
        let cleanup = Cleanup(dir: dir)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch {
            log("temp dir: FAIL — \(error.localizedDescription)")
            return Result(passed: false, exitIP: nil, summary: "自检失败：无法创建临时目录")
        }
        installSignalTrap()
        if interrupted {
            cleanup.perform()
            return interruptResult(log)
        }

        do {
            let yaml = try ConfigBuilder.mixedConfig(tk, port: port)
            try yaml.data(using: .utf8)?.write(to: cfgURL)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cfgURL.path)
            log("mixed config: mode 600, 127.0.0.1:\(port)（无 TUN、无 root、不改系统代理）")
            let validation = Diagnostics40Trace.current?.dispatch(.validate)
            let check = Shell.run(Env.mihomoPath.path, ["-t", "-d", dir.path, "-f", cfgURL.path])
            Diagnostics40Trace.current?.returned(validation, status: check.status)
            log("mihomo -t: \(check.status == 0 ? "PASS" : "FAIL")")
            guard check.status == 0 else {
                if !check.output.isEmpty { log(check.output.trimmingCharacters(in: .whitespacesAndNewlines)) }
                cleanup.perform()
                return Result(passed: false, exitIP: nil, summary: "自检失败：配置校验未通过")
            }
        } catch {
            let why = (error as? LocalizedError)?.errorDescription ?? "\(error)"
            log("mixed config: FAIL — \(why)")
            cleanup.perform()
            return Result(passed: false, exitIP: nil, summary: "自检失败：无法生成临时配置")
        }

        let proc = Process()
        proc.executableURL = Env.mihomoPath
        proc.arguments = ["-d", dir.path, "-f", cfgURL.path]
        FileManager.default.createFile(atPath: logURL.path, contents: nil,
                                       attributes: [.posixPermissions: 0o600])
        if let handle = try? FileHandle(forWritingTo: logURL) {
            proc.standardOutput = handle
            proc.standardError = handle
        }
        do {
            try proc.run()
        } catch {
            log("mihomo: FAIL — 无法启动（\(error.localizedDescription)）")
            cleanup.perform()
            return Result(passed: false, exitIP: nil, summary: "自检失败：无法启动 mihomo")
        }
        cleanup.adopt(proc)
        log("mihomo: started pid \(proc.processIdentifier)（user 模式）")

        var listening = false
        for _ in 0..<80 {  // up to 8s
            if signals.value != 0 { break }
            if !proc.isRunning { break }
            if portAccepts(port) { listening = true; break }
            usleep(100_000)
        }
        guard listening else {
            let wasInterrupted = interrupted
            if !wasInterrupted { log("mihomo listening: FAIL — 127.0.0.1:\(port) 未就绪") }
            let tailText = logTailText(logURL)
            cleanup.perform()
            if wasInterrupted { return interruptResult(log) }
            if !tailText.isEmpty { log("mihomo log tail:\n\(tailText)") }
            return Result(passed: false, exitIP: nil, summary: "自检失败：mihomo 未监听 \(port)")
        }
        log("mihomo listening: 127.0.0.1:\(port)（mixed）")
        log("probe: \(host)")

        let exitIP = fetchThrough(probeURL, port: port)
        // 0.2.7: the lower-half IP alone let the Air pass while Claude's
        // upper half leaked. Fetch the Claude trace through the same mixed
        // port, with the same no-system-proxy URLSession.
        var traceBody: String?
        if exitIP != nil {
            log("claude trace: \(ClaudeTrace.urlString)")
            traceBody = fetchThrough(ClaudeTrace.urlString, port: port, firstLineOnly: false)
        }
        cleanup.perform()
        log("mihomo: stopped, 临时配置已删除")

        guard let exitIP else {
            if interrupted { return interruptResult(log) }
            let tailText = logTailText(logURL)
            if !tailText.isEmpty { log("mihomo log tail:\n\(tailText)") }
            log("exit ip: 无响应（服务端关闭连接 / 链路不通）")
            log("FAIL: 服务端未放行该身份或链路不通")
            return Result(passed: false, exitIP: nil, summary: "自检失败：服务端未放行 / 链路不通")
        }

        log("exit ip: \(exitIP)")
        if exitIP != tk.constraints.expectedExitIP {
            log("FAIL: 出口 \(exitIP) 与期望 \(tk.constraints.expectedExitIP) 不一致")
            return Result(passed: false, exitIP: exitIP,
                          summary: "自检失败：出口 \(exitIP)（期望 \(tk.constraints.expectedExitIP)）")
        }
        log("PASS: 出口等于 expected_exit_ip（\(exitIP)）")
        let traceSnapshot = traceBody.map(ClaudeTrace.parse)
        let trace = ClaudeTrace.evaluate(traceBody, expectedIP: tk.constraints.expectedExitIP)
        log("claude trace: \(trace.reason) (ip=\(traceSnapshot?.ip ?? "?") loc=\(traceSnapshot?.loc ?? "?"))")
        guard trace.isOk else {
            return Result(passed: false, exitIP: exitIP, summary: "自检失败：\(trace.reason)")
        }
        return Result(passed: true, exitIP: exitIP,
                      summary: "自检通过：出口 \(exitIP)，Claude trace \(traceSnapshot?.loc ?? "ok")")
    }
}

// MARK: - No-root sniffer proof (0.2.9)

/// Use the Air's observed egress IP as a synthetic bare destination. The
/// trace alone does not tell us which address DNS returned. The mixed port carries
/// the same sniffer + rules block as the TUN config, the client is forced to
/// send ATYP=IPv4 for the literal IP (`curl --socks5`, never
/// `--socks5-hostname`), while TLS SNI / HTTP Host stay `claude.ai`. Only a
/// working sniffer turns that into `DomainSuffix(claude.ai) using PROXY`, and
/// the trace must then answer from the team exit instead of the local network.
enum SnifferRouteTest {
    static let defaultTrapIP = "117.131.35.214"

    private static func isIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for p in parts {
            guard !p.isEmpty, p.count <= 3, let v = Int(p), v >= 0, v <= 255 else { return false }
        }
        return true
    }

    /// `/usr/bin/curl` with every proxy environment variable removed, so the
    /// only proxy in play is the explicit `--socks5` argument.
    private static func curl(_ args: [String], dir: URL) -> (status: Int32, output: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        p.arguments = args
        var env = ProcessInfo.processInfo.environment
        for key in ["http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY",
                    "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "no_proxy"] {
            env.removeValue(forKey: key)
        }
        p.environment = env
        p.currentDirectoryURL = dir
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return (-1, "无法执行 /usr/bin/curl") }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private static func tail(_ text: String, lines: Int = 6) -> String {
        text.split(separator: "\n").suffix(lines).joined(separator: "\n")
    }

    static func run(teamkeyPath: String, trapIP: String, quiet: Bool = false) -> Int32 {
        func emit(_ line: String) {
            if !quiet { print(line) }
        }
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
            if ok {
                passed += 1
                emit("  PASS  \(name)")
            } else {
                failed += 1
                let d = detail()
                emit("  FAIL  \(name)\(d.isEmpty ? "" : " — \(d)")")
            }
        }

        guard isIPv4(trapIP) else {
            emit("FAIL: trap IP 不是 IPv4：\(trapIP)")
            return 1
        }
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/curl") else {
            emit("FAIL: /usr/bin/curl 不存在，无法做 IP+SNI 测试")
            return 1
        }
        let tk: TeamKey
        do {
            tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamkeyPath))
        } catch {
            emit("FAIL: teamkey — \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            return 1
        }
        let domains = tk.constraints.claudeDomains
        guard let domain = domains.first(where: { $0 == "claude.ai" }) ?? domains.first else {
            emit("FAIL: teamkey 里没有 Claude 域名")
            return 1
        }
        guard let port = CorePathCheck.freePort() else {
            emit("FAIL: 找不到空闲本地端口")
            return 1
        }
        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("claude-guard-sniffer-\(getpid())", isDirectory: true)
        try? FileManager.default.removeItem(at: dir)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch {
            emit("FAIL: 无法创建临时目录：\(error.localizedDescription)")
            return 1
        }
        let cfgURL = dir.appendingPathComponent("sniffer.yaml")
        let logURL = dir.appendingPathComponent("mihomo.log")
        let cleanup = CorePathCheck.Cleanup(dir: dir)
        defer { cleanup.perform() }

        do {
            let yaml = try ConfigBuilder.mixedConfig(tk, port: port)
            try yaml.data(using: .utf8)?.write(to: cfgURL)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cfgURL.path)
        } catch {
            emit("FAIL: 无法生成 mixed 配置 — \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            return 1
        }
        let validation = Diagnostics40Trace.current?.dispatch(.validate)
        let cfg = Shell.run(Env.mihomoPath.path, ["-t", "-d", dir.path, "-f", cfgURL.path])
        Diagnostics40Trace.current?.returned(validation, status: cfg.status)
        check("mixed 配置 mihomo -t", cfg.status == 0,
              cfg.output.trimmingCharacters(in: .whitespacesAndNewlines))
        guard cfg.status == 0 else { return 1 }

        let proc = Process()
        proc.executableURL = Env.mihomoPath
        proc.arguments = ["-d", dir.path, "-f", cfgURL.path]
        FileManager.default.createFile(atPath: logURL.path, contents: nil,
                                       attributes: [.posixPermissions: 0o600])
        if let handle = try? FileHandle(forWritingTo: logURL) {
            proc.standardOutput = handle
            proc.standardError = handle
        }
        do {
            try proc.run()
        } catch {
            emit("FAIL: 无法启动 mihomo — \(error.localizedDescription)")
            return 1
        }
        cleanup.adopt(proc)
        var listening = false
        for _ in 0..<80 {
            if !proc.isRunning { break }
            if CorePathCheck.portAccepts(port) { listening = true; break }
            usleep(100_000)
        }
        check("mihomo mixed 端口就绪", listening, "127.0.0.1:\(port)")
        guard listening else {
            if let text = try? String(contentsOf: logURL, encoding: .utf8) {
                emit(tail(text, lines: 10))
            }
            return 1
        }
        emit("  trap IP: \(trapIP)  SNI/Host: \(domain)  mixed: 127.0.0.1:\(port)")

        // 1) TLS: the client targets the literal IP, SNI stays the domain.
        let tlsTraceURL = dir.appendingPathComponent("curl-tls.trace")
        let tls = curl(["-sS", "--max-time", "30", "--noproxy", "", "--socks5", "127.0.0.1:\(port)",
                        "--trace-ascii", tlsTraceURL.path,
                        "--resolve", "\(domain):443:\(trapIP)",
                        "https://\(domain)/cdn-cgi/trace"], dir: dir)
        let tlsTrace = (try? String(contentsOf: tlsTraceURL, encoding: .utf8)) ?? ""
        check("TLS 客户端发的是 IP 目标（SOCKS5 locally resolved）",
              tlsTrace.contains("SOCKS5 connect to \(trapIP):443 (locally resolved)"),
              tlsTrace.isEmpty ? "no curl trace" : tail(tlsTrace, lines: 4))
        let tlsBody = tls.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let tlsSnap = ClaudeTrace.parse(tlsBody)
        let tlsVerdict = ClaudeTrace.evaluate(tlsBody, expectedIP: tk.constraints.expectedExitIP)
        check("TLS IP+SNI trace 走团队出口（ip=\(tlsSnap.ip ?? "?") loc=\(tlsSnap.loc ?? "?")）",
              tlsVerdict.isOk, tlsVerdict.reason)
        check("TLS trace 由 \(domain) 应答（h=\(domain)）",
              tlsBody.contains("h=\(domain)"), tail(tlsBody, lines: 4))

        // 2) HTTP: Host header stays the domain while the destination is the IP.
        let httpTraceURL = dir.appendingPathComponent("curl-http.trace")
        let http = curl(["-sS", "--max-time", "20", "--noproxy", "", "--socks5", "127.0.0.1:\(port)",
                         "--trace-ascii", httpTraceURL.path,
                         "-H", "Host: \(domain)",
                         "http://\(trapIP)/cdn-cgi/trace"], dir: dir)
        let httpTrace = (try? String(contentsOf: httpTraceURL, encoding: .utf8)) ?? ""
        check("HTTP 客户端发的是 IP 目标（SOCKS5 locally resolved）",
              httpTrace.contains("SOCKS5 connect to \(trapIP):80 (locally resolved)"),
              httpTrace.isEmpty ? "no curl trace" : tail(httpTrace, lines: 4))
        let httpBody = http.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let httpSnap = ClaudeTrace.parse(httpBody)
        let httpVerdict = ClaudeTrace.evaluate(httpBody, expectedIP: tk.constraints.expectedExitIP)
        check("HTTP IP+Host trace 走团队出口（ip=\(httpSnap.ip ?? "?") loc=\(httpSnap.loc ?? "?")）",
              httpVerdict.isOk, httpVerdict.reason)
        check("HTTP trace 由 \(domain) 应答（h=\(domain)）",
              httpBody.contains("h=\(domain)"), tail(httpBody, lines: 4))

        // 3) The rule log must name the recovered domain, never a bare-IP MATCH.
        let log = (try? String(contentsOf: logURL, encoding: .utf8)) ?? ""
        let tlsLine = "--> \(domain):443 match DomainSuffix(\(domain)) using PROXY"
        let httpLine = "--> \(domain):80 match DomainSuffix(\(domain)) using PROXY"
        let directTLS = "--> \(trapIP):443 match Match using DIRECT"
        let directHTTP = "--> \(trapIP):80 match Match using DIRECT"
        check("mihomo 日志：TLS SNI → DomainSuffix(\(domain)) using PROXY",
              log.contains(tlsLine), tail(log, lines: 8))
        check("mihomo 日志：HTTP Host → DomainSuffix(\(domain)) using PROXY",
              log.contains(httpLine), tail(log, lines: 8))
        check("mihomo 日志没有落到裸 IP 的 MATCH,DIRECT",
              !log.contains(directTLS) && !log.contains(directHTTP), "")
        for line in log.split(separator: "\n") where line.contains("match DomainSuffix") {
            emit("  log: \(line)")
        }

        emit("sniffer ip test: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

// MARK: - TeamKey expiry, redaction, and UI presentation model (3.x UX)

enum TeamKeyExpiry {
    /// Only an ISO-8601 timestamp with an explicit timezone (`Z` or `±HH:MM`)
    /// from the Ed25519-signed & AES-256-GCM-authenticated payload is trusted.
    /// Never infer expiry from file mtime, proxy backup 12h TTL, or network errors.
    static func evaluate(_ raw: String?, now: Date = Date()) -> TeamKeyStatus {
        guard let raw else { return .validUnknownExpiry }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .validUnknownExpiry }
        let pattern = #"^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})$"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
              let dateRange = Range(match.range(at: 1), in: trimmed),
              let instant = parseISO8601(trimmed) else {
            return .validUnknownExpiry
        }
        if instant <= now {
            return .expired
        }
        return .validUntil(String(trimmed[dateRange]))
    }

    private static func parseISO8601(_ text: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: text) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: text)
    }
}

enum Redactor {
    static func maskMember(_ name: String?) -> String {
        guard let name = name?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else {
            return "未命名"
        }
        let chars = Array(name)
        if chars.count <= 2 { return "***" }
        return "\(chars.first!)***\(chars.last!)"
    }

    static func maskIP(_ ip: String?) -> String {
        guard let ip = ip?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty else {
            return "未知"
        }
        let v4 = ip.split(separator: ".", omittingEmptySubsequences: false)
        if v4.count == 4 {
            return "\(v4[0]).***.***.\(v4[3])"
        }
        if ip.contains(":") {
            let v6 = ip.split(separator: ":", omittingEmptySubsequences: true)
            if v6.count >= 2 { return "\(v6.first!):***:\(v6.last!)" }
            return "***"
        }
        return "***"
    }

    static func sanitizeDiagnostic(_ text: String) -> String {
        var out = TunProbe.redact(text)
        let pathPatterns = [
            #"(?:/[A-Za-z0-9._~-]+){2,}"#,
            #"~/[^\s，。；（）()]+"#
        ]
        for pattern in pathPatterns {
            out = out.replacingOccurrences(of: pattern, with: "[已脱敏]", options: .regularExpression)
        }
        if let regex = try? NSRegularExpression(pattern: #"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b"#) {
            let ns = out as NSString
            let matches = regex.matches(in: out, range: NSRange(location: 0, length: ns.length))
            for m in matches.reversed() {
                let first = ns.substring(with: m.range(at: 1))
                let last = ns.substring(with: m.range(at: 4))
                out = (out as NSString).replacingCharacters(in: m.range, with: "\(first).***.***.\(last)")
            }
        }
        return out.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

struct DiagnosticFailureSummary: Equatable {
    let stage: String
    let reason: String
}

// MARK: - In-memory status menu (installation belongs to the window owner)

@MainActor
final class StatusBarMenuBinder: NSObject, NSMenuDelegate, NSMenuItemValidation {
    typealias Runner = @MainActor (StatusBarPresentation.Action) async -> Void
    typealias Job = @MainActor () async -> Void
    typealias Schedule = (@escaping Job) -> Void

    let menu = NSMenu()
    private let status = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let reason = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private(set) var primary = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private(set) var quit = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private(set) var openWindow = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let model: AppModel
    private let showWindow: @MainActor () -> Void
    private let requestQuit: @MainActor (NSMenuItem) -> Void
    private let run: Runner
    private let schedule: Schedule
    private let onRender: (StatusBarPresentation) -> Void
    private var observation: AnyCancellable?
    private var rendering = MenuRendering()

    #if !MENU036_TEST
    convenience init(model: AppModel, showWindow: @escaping @MainActor () -> Void,
                     onRender: @escaping (StatusBarPresentation) -> Void = { _ in }) {
        self.init(model: model, showWindow: showWindow, requestQuit: { NSApp.terminate($0) },
                  onRender: onRender, schedule: { job in Task { @MainActor in await job() } },
                  run: { await model.runPrimary($0) })
    }
    #endif

    init(model: AppModel, showWindow: @escaping @MainActor () -> Void,
         requestQuit: @escaping @MainActor (NSMenuItem) -> Void,
         onRender: @escaping (StatusBarPresentation) -> Void,
         schedule: @escaping Schedule, run: @escaping Runner) {
        self.model = model
        self.showWindow = showWindow
        self.requestQuit = requestQuit
        self.onRender = onRender
        self.schedule = schedule
        self.run = run
        super.init()
        menu.autoenablesItems = false
        menu.delegate = self
        for item in [status, reason, .separator(), primary, openWindow, .separator(), quit] {
            menu.addItem(item)
        }
        observation = model.objectWillChange.merge(with: model.menuInvalidated)
            .sink { [weak self] _ in self?.scheduleRefresh() }
        refresh()
    }

    private func scheduleRefresh() {
        guard rendering.schedule() else { return }
        schedule { [weak self] in
            self?.rendering.dequeue()
            self?.refresh()
        }
    }

    func menuWillOpen(_ menu: NSMenu) { refresh() }

    private func replace(_ old: NSMenuItem, title: String, selector: Selector?) -> NSMenuItem {
        // Retire even same-title rows so queued senders never inherit a newer binding.
        let index = menu.index(of: old)
        old.action = nil
        old.target = nil
        old.isEnabled = false
        menu.removeItem(at: index)
        let item = NSMenuItem(title: title, action: selector, keyEquivalent: "")
        if selector != nil { item.target = self }
        item.isEnabled = selector != nil
        menu.insertItem(item, at: index)
        return item
    }

    func refresh() {
        let p = model.statusBarPresentation()
        guard rendering.apply(p) else { return }
        status.title = p.title
        status.isEnabled = false
        reason.title = p.reason ?? ""
        reason.isHidden = p.reason == nil
        reason.isEnabled = false
        primary = replace(primary, title: p.primaryTitle,
                          selector: p.action == nil ? nil : #selector(primaryClicked(_:)))
        openWindow = replace(openWindow, title: "打开主窗口",
                             selector: p.canOpenWindow ? #selector(openClicked(_:)) : nil)
        quit = replace(quit, title: "退出 Claude Guard MVP",
                       selector: p.canQuit ? #selector(quitClicked(_:)) : nil)
        onRender(p)
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        let row: MenuRendering.Row
        if item === primary { row = .primary }
        else if item === openWindow { row = .open }
        else if item === quit { row = .quit }
        else { return false }
        return rendering.allows(row, enabled: item.isEnabled, live: model.statusBarPresentation())
    }

    @objc func openClicked(_ sender: NSMenuItem) {
        guard sender === openWindow, validateMenuItem(sender) else { refresh(); return }
        showWindow()
    }

    @objc func quitClicked(_ sender: NSMenuItem) {
        guard sender === quit, validateMenuItem(sender) else { refresh(); return }
        requestQuit(sender)
    }

    @objc func primaryClicked(_ sender: NSMenuItem) {
        guard sender === primary, sender.isEnabled else { refresh(); return }
        model.dispatch(rendering.rendered, schedule: schedule) { [weak self] action in
            await self?.run(action)
        }
        refresh()
    }
}

// MARK: - App model

enum GUIKeySelection {
    static let preference = "guiExplicitTeamKeyPathV1"

    static func valid(_ path: String) -> Bool {
        path.hasPrefix("/") && path.lowercased().hasSuffix(".teamkey")
            && !path.utf8.contains(0)
    }

    static func path(in domain: [String: Any]?) -> String {
        guard let path = domain?[preference] as? String, valid(path) else { return "" }
        return path
    }
}

#if !AGENT_CLI
import SystemConfiguration

// Read only the effective proxy flags and service metadata. Never collect
// the environment, adopt/quarantine a backup or retain endpoints/PAC URLs.
enum ProxyObservation {
    static let patterns = ["State:/Network/Global/(Proxies|IPv4|IPv6)",
                           "(State|Setup):/Network/Service/[^/]+/Proxies"]
    static func read() -> LiveProxy {
        guard let current = SCDynamicStoreCopyProxies(nil) as? [String: Any] else { return .unknown }
        if enabled(current) == true { return .enabled }
        let records = SCDynamicStoreCopyMultiple(nil, nil, patterns as CFArray) as? [String: Any]
        return classify(current, records)
    }

    private static func enabled(_ dictionary: [String: Any]) -> Bool? {
        var valid = true
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable",
                    "ProxyAutoDiscoveryEnable", "FTPEnable", "RTSPEnable"] {
            guard let value = dictionary[key] else { continue }
            guard let flag = value as? NSNumber else { valid = false; continue }
            if flag == 1 { return true }
            if flag != 0 { valid = false }
        }
        return valid ? false : nil
    }

    static func classify(_ current: [String: Any]?, _ records: [String: Any]?) -> LiveProxy {
        guard let current, let active = enabled(current) else { return .unknown }
        if active { return .enabled }
        guard let records else { return .unknown }
        let primary = ["IPv4", "IPv6"].compactMap {
            (records["State:/Network/Global/" + $0] as? [String: Any])?["PrimaryService"] as? String
        }
        var other = false
        for (key, value) in records where key.hasSuffix("/Proxies") {
            guard let flags = value as? [String: Any], let on = enabled(flags) else { return .unknown }
            if on {
                let parts = key.split(separator: "/")
                guard parts.count == 5, !primary.isEmpty, !primary.contains(String(parts[3])) else {
                    return .unknown // conflicting effective and primary snapshots
                }
                other = true
            }
        }
        return other ? .otherService : .off
    }
}

// One outstanding synchronous SystemConfiguration read, even on timeout.
// The deadline is for accepting a result, not for killing a system thread.
@MainActor
final class ProxyWatch {
    typealias Completion = @MainActor (LiveProxy) -> Void
    typealias Reader = (@escaping Completion) -> Void
    private let read: Reader
    private let attention: @MainActor () -> Void
    private weak var model: AppModel?
    private var store: SCDynamicStore?
    private var poll: Task<Void, Never>?
    private var deadline: Task<Void, Never>?
    private var epoch = 0
    // The physical read holds its slot until completion, even after timeout.
    // Cancellation alone cannot retract a deadline already queued on MainActor.
    private final class Attempt {}
    private var activeRead: Attempt?
    #if MENU036_TEST
    private(set) var queuedTimeout: (@MainActor () -> Void)?
    #endif
    private var pending = false
    private var warned = false
    private let interval: Duration
    private let limit: Duration

    init(model: AppModel, interval: Duration = .seconds(8), limit: Duration = .seconds(2),
         read: @escaping Reader = { finish in
             DispatchQueue.global(qos: .utility).async {
                 let result = ProxyObservation.read()
                 DispatchQueue.main.async { finish(result) }
             }
         }, attention: @escaping @MainActor () -> Void = { _ = NSApp.requestUserAttention(.informationalRequest) }) {
        self.model = model
        self.interval = interval
        self.limit = limit
        self.read = read
        self.attention = attention
    }

    func subscribe() {
        guard let store = SCDynamicStoreCreate(nil, "Claude Guard proxy observation" as CFString,
            { _, _, _ in
                Task { @MainActor in (NSApp.delegate as? AppDelegate)?.proxyChanged() }
            }, nil),
              SCDynamicStoreSetNotificationKeys(store, nil, ProxyObservation.patterns as CFArray),
              SCDynamicStoreSetDispatchQueue(store, .main) else { return } // polling remains available
        self.store = store
    }

    func transition() {
        epoch += 1
        poll?.cancel()
        deadline?.cancel()
        deadline = nil
        pending = false
        warned = false
        guard let model else { return }
        model.liveProxy = nil
        guard model.phase.isConnected else { return }
        let token = epoch
        poll = Task { [weak self, interval] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: interval) } catch { return }
                guard let self, self.epoch == token else { return }
                self.request()
            }
        }
        request()
    }

    func request() {
        guard let model, model.phase.isConnected else { return }
        if activeRead != nil {
            pending = true
            if deadline == nil { publish(.unknown) }
            return
        }
        let attempt = Attempt()
        activeRead = attempt
        let token = epoch
        let generation = model.sessionGeneration
        let expires = ContinuousClock.now + limit
        let expire: @MainActor () -> Void = { [weak self] in
            guard let self, self.activeRead === attempt, self.deadline != nil,
                  token == self.epoch, generation == self.model?.sessionGeneration else { return }
            self.deadline = nil
            self.publish(.unknown)
        }
        #if MENU036_TEST
        queuedTimeout = expire
        #endif
        deadline = Task {
            do { try await Task.sleep(until: expires, clock: .continuous) } catch { return }
            expire()
        }
        read { [weak self] result in
            guard let self, self.activeRead === attempt else { return }
            let inTime = self.deadline != nil && ContinuousClock.now < expires
            self.activeRead = nil
            self.deadline?.cancel()
            self.deadline = nil
            if self.epoch == token, generation == self.model?.sessionGeneration {
                self.publish(inTime ? result : .unknown)
            }
            if self.pending {
                self.pending = false
                self.request()
            }
        }
    }

    private func publish(_ value: LiveProxy) {
        guard let model, model.phase.isConnected, model.liveProxy != value else { return }
        model.liveProxy = value
        if value == .enabled && !warned { warned = true; attention() }
        if value == .off || value == .otherService { warned = false }
    }
}
#endif

@MainActor
final class AppModel: ObservableObject {
    fileprivate var recorder: Diagnostics40Recorder?
    typealias ConnectStage = MenuInputs.ConnectStage
    typealias ConnectFailureKind = MenuInputs.ConnectFailureKind
    typealias Phase = MenuInputs.Phase

    // A menu item can outlive several model mutations in one run-loop turn.
    // Advance on write, independently of coalesced objectWillChange rendering.
    private var menuState = MenuState()
    var actionEpoch: UInt64 { menuState.epoch }
    var dispatchingAction: Bool { menuState.dispatching }
    @Published var quitDialog = false {
        didSet { menuState.observe(oldValue, quitDialog) }
    }
    @Published var isTerminating = false {
        didSet { menuState.observe(oldValue, isTerminating) }
    }
    #if !AGENT_CLI
    var proxyWatch: ProxyWatch?
    #endif
    @Published fileprivate var liveProxy: LiveProxy? {
        didSet { menuState.observe(oldValue, liveProxy) }
    }
    @Published var phase: Phase = .checkingStatus {
        didSet {
            menuState.observe(oldValue, phase)
            #if !AGENT_CLI
            if oldValue.isConnected != phase.isConnected { proxyWatch?.transition() }
            #endif
        }
    }
    @Published var teamKeyPath: String = "" {
        didSet { menuState.observe(oldValue, teamKeyPath) }
    }
    @Published var teamKeyStatus: TeamKeyStatus = .loading {
        didSet { menuState.observe(oldValue, teamKeyStatus) }
    }
    @Published var teamKeySummary: String?
    @Published var teamKeyError: String?
    @Published var systemProxy: SystemProxyState = SystemProxyState()
    /// 0.2.7: any network service (not only the primary one) has a proxy on.
    @Published var proxyAnyServiceEnabled = false {
        didSet { menuState.observe(oldValue, proxyAnyServiceEnabled) }
    }
    @Published var tunConflict: String? {
        didSet { menuState.observe(oldValue, tunConflict) }
    }
    @Published var preflightWarnings: [String] = []
    @Published var hasProxyBackup = false {
        didSet { menuState.observe(oldValue, hasProxyBackup) }
    }
    @Published var proxyRestoreFailed = false {
        didSet { menuState.observe(oldValue, proxyRestoreFailed) }
    }
    @Published var cliSessionActive = false {
        didSet { menuState.observe(oldValue, cliSessionActive) }
    }
    @Published var hasForeignHalfRoute = false {
        didSet { menuState.observe(oldValue, hasForeignHalfRoute) }
    }
    @Published var hasLegacyServiceWarning = false {
        didSet { menuState.observe(oldValue, hasLegacyServiceWarning) }
    }
    @Published var hasTailscaleDNSWarning = false {
        didSet { menuState.observe(oldValue, hasTailscaleDNSWarning) }
    }
    @Published var transientNotice: String? {
        didSet { menuState.observe(oldValue, transientNotice) }
    }

    // Diagnostics panel state (redacted / masked; never shown on main window).
    @Published var lastDiagnosticFailure: DiagnosticFailureSummary?
    @Published var diagnosticPreflightSummary: String?
    @Published var maskedMemberName: String?
    @Published var claudeDomainCount: Int = 0
    @Published var maskedExpectedExitIP: String?
    @Published var probeResult: String?
    @Published var exitCheckBusy = false {
        didSet { menuState.observe(oldValue, exitCheckBusy) }
    }
    @Published var quickCheckBusy = false {
        didSet { menuState.observe(oldValue, quickCheckBusy) }
    }
    @Published var quickCheckResult: String?
    @Published var logTail: String = ""

    /// Disabled only for deterministic simulated UI snapshot rendering.
    var autoRefreshOnAppear = true

    // Private writes invalidate existing menu bindings without publishing key material.
    fileprivate let menuInvalidated = PassthroughSubject<Void, Never>()
    private var teamKey: TeamKey? {
        // Replacing a key may leave both path and expiry status unchanged.
        didSet {
            menuState.keyReplaced()
            menuInvalidated.send(())
        }
    }
    /// Session id of the system-proxy snapshot tied to this connect attempt.
    private var proxySession: String?
    /// 0.2.7: true only when `proxySession` was written by this app run, before
    /// any proxy change. A file adopted from disk at launch must never become
    /// the connect-time backup (the Air reused an old 7890 file).
    private var proxySnapshotFromThisRun = false
    /// Monotonic token so stale async callbacks can never flip the window back to `.connected`.
    fileprivate private(set) var sessionGeneration: UInt64 = 0 {
        didSet {
            if menuState.observe(oldValue, sessionGeneration) { menuInvalidated.send(()) }
        }
    }
    @Published private var auxiliaryAction = false {
        didSet { menuState.observe(oldValue, auxiliaryAction) }
    }
    @Published private var isRefreshing = false {
        didSet { menuState.observe(oldValue, isRefreshing) }
    }

    #if MENU036_TEST
    init(simulatedKeyPath: String, recorder: Diagnostics40Recorder? = nil) {
        self.recorder = recorder
        _teamKeyPath = Published(initialValue: simulatedKeyPath)
        autoRefreshOnAppear = false
    }
    func replaceKeyForMenuTest(_ key: TeamKey) { teamKey = key }
    func advanceGenerationForMenuTest() { sessionGeneration += 1 }
    #endif

    init() {
        // Do not trust command-line defaults, legacy CLI paths or registration defaults.
        if let id = Bundle.main.bundleIdentifier {
            teamKeyPath = GUIKeySelection.path(in: UserDefaults.standard.persistentDomain(forName: id))
        }
    }

    fileprivate var menuInputs: MenuInputs {
        MenuInputs(phase: phase, teamKeyStatus: teamKeyStatus, proxyAnyServiceEnabled: proxyAnyServiceEnabled,
                   hasProxyBackup: hasProxyBackup, proxyRestoreFailed: proxyRestoreFailed,
                   cliSessionActive: cliSessionActive, hasForeignHalfRoute: hasForeignHalfRoute,
                   tunConflict: tunConflict, hasLegacyServiceWarning: hasLegacyServiceWarning,
                   hasTailscaleDNSWarning: hasTailscaleDNSWarning, transientNotice: transientNotice,
                   exitCheckBusy: exitCheckBusy, quickCheckBusy: quickCheckBusy,
                   quitDialog: quitDialog, isTerminating: isTerminating, refreshing: isRefreshing || auxiliaryAction,
                   liveProxy: liveProxy)
    }

    var presentation: MainWindowPresentation { menuInputs.main }
    func statusBarPresentation() -> StatusBarPresentation { menuState.project(menuInputs) }

    static func regionDisplayName(from loc: String?) -> String? {
        guard let code = loc?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              !code.isEmpty else { return nil }
        switch code {
        case "SG": return "新加坡"
        default: return nil
        }
    }

    static func isAuthorizationCancelled(_ output: String) -> Bool {
        output.contains("-128") || output.localizedCaseInsensitiveContains("canceled")
    }

    private struct EnvSnapshot {
        let systemProxy: SystemProxyState
        let proxyAnyServiceEnabled: Bool
        let quarantineUsable: Bool
        let quarantineNote: String?
        let diskSession: String?
        let cliSessionActive: Bool
        let tunConflict: String?
        let legacyWarning: String?
        let foreignHalves: [TunProbe.HalfRoute]
        let tailscaleOverride: Bool
        let ourRunning: Bool
        let residualTun: String?
        let pendingDnsSession: Bool
    }

    private nonisolated static func collectEnvironment() -> EnvSnapshot {
        let sysProxy = SystemProxyState.current()
        let anyEnabled = SystemProxyControl.anyEnabled()
        let quarantine = SystemProxyControl.quarantineStale(at: Env.proxyBackup)
        let diskSession = quarantine.usable ? SystemProxyControl.session(at: Env.proxyBackup) : nil
        let cliActive = TunProbe.cliSessionRunning()
        let ourRunning = TunProbe.ourProcessRunning()
        let conflict = cliActive ? nil : TunProbe.conflictingTun()
        let legacy = DNSProbe.legacyServiceWarning()
        let foreign = cliActive ? [] : TunProbe.foreignHalfRoutes()
        let tsOverride = DNSProbe.tailscaleOverridesDefault()
        let residual = cliActive ? nil : TunProbe.residualTun()
        let pendingDns = !ourRunning && FileManager.default.fileExists(atPath: Env.dnsSession.path)
        return EnvSnapshot(
            systemProxy: sysProxy,
            proxyAnyServiceEnabled: anyEnabled,
            quarantineUsable: quarantine.usable,
            quarantineNote: quarantine.note,
            diskSession: diskSession,
            cliSessionActive: cliActive,
            tunConflict: conflict,
            legacyWarning: legacy,
            foreignHalves: foreign,
            tailscaleOverride: tsOverride,
            ourRunning: ourRunning,
            residualTun: residual,
            pendingDnsSession: pendingDns
        )
    }

    private func applyEnvironment(_ snap: EnvSnapshot, loadKey: Bool) {
        systemProxy = snap.systemProxy
        proxyAnyServiceEnabled = snap.proxyAnyServiceEnabled
        if snap.quarantineUsable, let diskSession = snap.diskSession {
            hasProxyBackup = true
            if !(proxySnapshotFromThisRun && proxySession == diskSession) {
                proxySession = diskSession
                proxySnapshotFromThisRun = false
            }
        } else {
            hasProxyBackup = false
            if !proxySnapshotFromThisRun { proxySession = nil }
        }
        if let note = snap.quarantineNote {
            logTail = logTail.isEmpty ? note : "\(note)\n\(logTail)"
        }
        cliSessionActive = snap.cliSessionActive
        tunConflict = snap.tunConflict
        hasLegacyServiceWarning = snap.legacyWarning != nil
        hasForeignHalfRoute = !snap.foreignHalves.isEmpty
        hasTailscaleDNSWarning = snap.tailscaleOverride

        var warnings: [String] = []
        var diagReasons: [String] = []
        if let legacy = snap.legacyWarning {
            warnings.append(legacy)
            diagReasons.append("检测到旧版 ClaudeGuard 服务仍在运行")
        }
        for half in snap.foreignHalves {
            warnings.append("残留/外来 \(half.net) 路由 -> \(half.displayInterface)：会绕过 TUN 泄漏，连接会被拒绝；请先清理（sudo route delete -net \(half.net)）或重启")
        }
        if !snap.foreignHalves.isEmpty {
            diagReasons.append("检测到冲突的公网路由前缀")
        }
        if snap.tailscaleOverride {
            warnings.append("检测到 Tailscale DNS（100.100.100.100 是默认 resolver）会绕过 TUN；请临时关闭 Tailscale DNS 或把 Wi-Fi DNS 设为 223.5.5.5，可用 --dns-check 自检")
            diagReasons.append("检测到默认 DNS 可能绕过隧道")
        }
        if snap.pendingDnsSession {
            warnings.append("检测到未恢复的系统 DNS 会话（dns-session）；请点「断开」恢复原有 DNS")
            diagReasons.append("存在未恢复的本轮 DNS 记录")
        }
        if snap.tunConflict != nil {
            diagReasons.append("默认路由当前由其他 VPN 隧道占用")
        }
        preflightWarnings = warnings
        diagnosticPreflightSummary = diagReasons.isEmpty ? nil : diagReasons.joined(separator: "；")

        let hasResidual = !snap.cliSessionActive && (snap.ourRunning || snap.residualTun != nil || snap.pendingDnsSession)
        switch phase {
        case .checkingStatus:
            phase = hasResidual ? .needsDisconnect : .idle
        case .idle:
            if hasResidual { phase = .needsDisconnect }
        case .needsDisconnect, .disconnectFailed:
            if !hasResidual { phase = .idle }
        case .connected, .connecting, .rollingBack, .disconnecting, .connectFailed:
            break
        }
        if loadKey { loadTeamKey() }
    }

    func refreshEnvironment(loadKey: Bool = true) {
        let snap = Self.collectEnvironment()
        applyEnvironment(snap, loadKey: loadKey)
    }

    func refreshEnvironmentAsync(loadKey: Bool = true) async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        let recorder = recorder
        let snap = await Task.detached(priority: .userInitiated) {
            let observation = Diagnostics40Trace(recorder)
            return Diagnostics40Trace.$current.withValue(observation) {
                let snapshot = Self.collectEnvironment()
                observation?.finish(.ok, coverage: .allBranchesObserved)
                return snapshot
            }
        }.value
        applyEnvironment(snap, loadKey: loadKey)
    }

    func loadTeamKey(now: Date = Date()) {
        guard GUIKeySelection.valid(teamKeyPath),
              FileManager.default.fileExists(atPath: teamKeyPath) else {
            teamKey = nil
            teamKeySummary = nil
            teamKeyError = teamKeyPath.isEmpty ? nil : TeamKeyError.fileMissing(teamKeyPath).errorDescription
            teamKeyStatus = .missing
            maskedMemberName = nil
            claudeDomainCount = 0
            maskedExpectedExitIP = nil
            return
        }
        do {
            let tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamKeyPath))
            let expiryStatus = TeamKeyExpiry.evaluate(tk.expiresAt, now: now)
            teamKeyStatus = expiryStatus
            maskedMemberName = Redactor.maskMember(tk.memberName)
            claudeDomainCount = tk.constraints.claudeDomains.count
            maskedExpectedExitIP = Redactor.maskIP(tk.constraints.expectedExitIP)
            if expiryStatus == .expired {
                teamKey = nil
                teamKeySummary = nil
                teamKeyError = "团队密钥已过期"
                return
            }
            teamKey = tk
            teamKeyError = nil
            let name = tk.memberName ?? "member"
            let count = tk.constraints.claudeDomains.count
            teamKeySummary = "\(name) · 出口 \(tk.constraints.expectedExitIP) · \(count) 个 Claude 域"
        } catch {
            teamKey = nil
            teamKeySummary = nil
            teamKeyError = (error as? LocalizedError)?.errorDescription ?? "\(error)"
            teamKeyStatus = .invalid
            maskedMemberName = nil
            claudeDomainCount = 0
            maskedExpectedExitIP = nil
        }
    }

    // MARK: connect / disconnect

    // Reserve synchronously for both surfaces, then revalidate after the actor hop.
    fileprivate func dispatch(_ binding: StatusBarPresentation?,
                              schedule: StatusBarMenuBinder.Schedule,
                              run: @escaping StatusBarMenuBinder.Runner) {
        let inputs = menuInputs
        guard let ticket = menuState.reserve(binding, inputs: inputs) else { return }
        objectWillChange.send()
        schedule { [self] in
            defer {
                if menuState.finish(ticket) { objectWillChange.send() }
            }
            let current = menuInputs
            guard let action = menuState.claim(ticket, inputs: current) else { return }
            await run(action)
        }
    }

    fileprivate func runPrimary(_ action: StatusBarPresentation.Action) async {
        switch action {
        case .connect: await connect()
        case .disconnect:
            await disconnect()
        }
    }

    func performPrimaryAction() {
        switch presentation.ctaAction {
        case .none:
            break
        case .connect:
            Task { await connect() }
        case .disconnect:
            Task { await disconnect() }
        case .importTeamKey:
            importTeamKey()
        case .disableSystemProxy:
            disableSystemProxy()
        case .restoreSystemProxy:
            restoreSystemProxy()
        }
    }

    func connect() async {
        guard !phase.isBusy, !phase.isConnected, !cliSessionActive else { return }
        await Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            await connectObserved()
        }
    }

    private func connectObserved() async {
        let observation = Diagnostics40Trace.current
        var outcome = Diagnostics40.Outcome.unknown
        var coverage = Diagnostics40Recorder.Coverage.unknown
        defer { observation?.finish(outcome, coverage: coverage) }

        // Before authorization the only dedicated core calls are instrumented
        // validation and runningPIDs (including conflictingTun and refresh).
        func earlyFailure(_ kind: Diagnostics40.Kind, _ reason: Diagnostics40.Reason) {
            observation?.decision(kind, reason)
            outcome = .fail
            coverage = .allBranchesObserved
        }
        transientNotice = nil
        proxyRestoreFailed = false
        probeResult = nil
        if teamKey == nil { loadTeamKey() }
        guard let tk = teamKey, teamKeyStatus.isUsable else {
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }
        if TunProbe.cliSessionRunning() {
            cliSessionActive = true
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }
        if let foreign = TunProbe.foreignHalfRoutes().first {
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "连接前预检",
                reason: Redactor.sanitizeDiagnostic(TunProbe.foreignPrefixMessage(foreign))
            )
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }
        if let conflict = TunProbe.conflictingTun() {
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "连接前预检",
                reason: Redactor.sanitizeDiagnostic(conflict)
            )
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }
        guard let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) else {
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "连接前预检",
                reason: "找不到可用物理默认接口，默认路由可能由其他 VPN 占用"
            )
            tunConflict = "默认路由可能由其他 VPN 占用"
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }

        // Check system proxy BEFORE any modification or admin prompt.
        // Never silently disable an enabled system proxy.
        var session: String?
        var createdFreshAllOffSnapshot = false
        if let existing = proxySession, proxySnapshotFromThisRun,
           SystemProxyControl.validity(expectedSession: existing).isUsable {
            session = existing
        } else {
            let begun = SystemProxyControl.beginSession()
            if let err = begun.error {
                lastDiagnosticFailure = DiagnosticFailureSummary(
                    stage: "保存代理快照",
                    reason: Redactor.sanitizeDiagnostic(err)
                )
                earlyFailure(.preflight, .preflight)
                refreshEnvironment(loadKey: false)
                return
            }
            session = begun.session
            proxySession = session
            proxySnapshotFromThisRun = true
            hasProxyBackup = true
            createdFreshAllOffSnapshot = !SystemProxyControl.isEnabled(begun.backup)
        }
        guard let session else {
            lastDiagnosticFailure = DiagnosticFailureSummary(stage: "保存代理快照", reason: "无法保存系统代理备份")
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }

        if SystemProxyControl.anyEnabled() {
            systemProxy = SystemProxyState.current()
            proxyAnyServiceEnabled = true
            lastDiagnosticFailure = DiagnosticFailureSummary(stage: "连接前预检", reason: "系统代理已开启，需先关闭后再连接")
            earlyFailure(.preflight, .preflight)
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.result(.preflight, true)
        sessionGeneration &+= 1
        let gen = sessionGeneration
        phase = .connecting(.waitingAuthorization)
        logTail = preflightWarnings.isEmpty
            ? ""
            : preflightWarnings.map { "⚠️ \($0)" }.joined(separator: "\n")

        do {
            try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
            let yaml = try ConfigBuilder.tunConfig(tk, physInterface: phys)
            try writeRuntime(yaml)
            observation?.result(.config, true)
        } catch {
            earlyFailure(.config, .config)
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "生成配置",
                reason: Redactor.sanitizeDiagnostic((error as? LocalizedError)?.errorDescription ?? "\(error)")
            )
            cleanupUnusedAllOffSnapshotOrRestore(createdFreshAllOffSnapshot: createdFreshAllOffSnapshot)
            phase = .connectFailed(.startFailed)
            refreshEnvironment(loadKey: false)
            return
        }

        let validationCall = observation?.dispatch(.validate)
        let validation = await Task.detached(priority: .userInitiated) {
            Shell.run(Env.mihomoPath.path, ["-t", "-d", Env.validateDir.path, "-f", Env.runtimeYAML.path])
        }.value
        observation?.returned(validationCall, status: validation.status)
        guard gen == sessionGeneration else { return }
        if validation.status != 0 {
            earlyFailure(.validate, .validate)
            lastDiagnosticFailure = DiagnosticFailureSummary(stage: "配置校验", reason: "mihomo 配置校验未通过")
            logTail = validation.output
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            cleanupUnusedAllOffSnapshotOrRestore(createdFreshAllOffSnapshot: createdFreshAllOffSnapshot)
            phase = .connectFailed(.startFailed)
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.result(.validate, true)
        let startCall = observation?.dispatch(.start)
        let started = await Task.detached(priority: .userInitiated) {
            Shell.runAsAdmin(script: Env.startScript)
        }.value
        guard gen == sessionGeneration else {
            observation?.returned(startCall, status: started.status)
            return
        }
        if started.status != 0 {
            let out = started.output
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            if Self.isAuthorizationCancelled(out) {
                observation?.returned(startCall, status: started.status, cancelled: true)
                observation?.decision(.attempt, .authorization, cancelled: true)
                outcome = .cancelled
                // Unauthorized: do NOT alter system proxy settings.
                if createdFreshAllOffSnapshot {
                    discardUnusedAllOffSnapshot(session: session)
                }
                let residual = TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil
                phase = residual ? .disconnectFailed : .idle
                if !residual { transientNotice = "已取消授权。" }
                refreshEnvironment(loadKey: false)
                return
            }
            observation?.returned(startCall, status: started.status)
            observation?.decision(.attempt, .start)
            outcome = .fail
            let detail = ScriptFailure.detail(from: out)
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "启动隧道",
                reason: Redactor.sanitizeDiagnostic(detail)
            )
            logTail = out
            saveDiagnostics(TunProbe.failureSnapshot())
            let clean = !TunProbe.ourProcessRunning() && TunProbe.residualTun() == nil
            if clean {
                let proxyErr = endProxySession()
                if proxyErr != nil {
                    proxyRestoreFailed = true
                    phase = .idle
                } else {
                    phase = .connectFailed(.startFailed)
                }
            } else {
                phase = .disconnectFailed
            }
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.returned(startCall, status: started.status)
        // Admin authorization succeeded and helper returned; now verify exit & routes.
        phase = .connecting(.verifying)

        let probes = tk.constraints.probeURLs
        let expected = tk.constraints.expectedExitIP
        let deadline = Date().addingTimeInterval(60)
        var leakReason: String?
        var failedCheck: Diagnostics40.Reason = .routeUnconfirmed
        var lastNote = "等待出口探测"
        while Date() < deadline {
            guard gen == sessionGeneration else { return }
            if let why = TunProbe.physicalRouteFailure(phys) { leakReason = why; break }
            let tun = TunProbe.tunInterface()
            let lower = TunProbe.routeInterface("1.1.1.1")
            let mid = TunProbe.routeInterface("64.1.1.1")
            let upper = TunProbe.routeInterface("128.1.1.1")
            for value in [lower, mid, upper] { observation?.route(tun.map { value == $0 }) }
            let exitIP = await Prober.firstIP(probes)
            observation?.probe(exitIP.map { $0 == expected ? .matched : .unmatched } ?? .unavailable)
            guard gen == sessionGeneration else { return }
            let trace = await ClaudeTrace.live(expectedIP: expected)
            guard gen == sessionGeneration else { return }
            let verification = ConnectVerifier.evaluate(tun: tun, lower: lower, mid: mid, upper: upper,
                                                        exitIP: exitIP, expectedIP: expected,
                                                        trace: trace.verdict)
            switch verification {
            case .connected:
                if let why = TunProbe.physicalRouteFailure(phys) { leakReason = why; break }
                let nowTun = TunProbe.tunInterface()
                guard gen == sessionGeneration else { return }
                if let nowTun,
                   TunProbe.routeMatches("1.1.1.1", nowTun),
                   TunProbe.routeMatches("64.1.1.1", nowTun),
                   TunProbe.routeMatches("128.1.1.1", nowTun) {
                    let verifiedIP = exitIP ?? expected
                    let region = Self.regionDisplayName(from: trace.snapshot?.loc)
                    observation?.result(.verify, true)
                    outcome = .ok
                    phase = .connected(ip: verifiedIP, region: region)
                    lastDiagnosticFailure = nil
                    probeResult = "实测与预期一致（\(Redactor.maskIP(verifiedIP))）· 出口核验通过"
                    refreshEnvironment(loadKey: false)
                    return
                }
                leakReason = "探针期间公网路由离开隧道"
            case .leaked(let why):
                if tun == nil || tun?.isEmpty == true { failedCheck = .tunUnconfirmed }
                else if let tun, lower == tun, mid == tun, upper == tun { failedCheck = .probeUnconfirmed }
                leakReason = why
            case .waiting(let why):
                lastNote = why
            }
            if leakReason != nil { break }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }

        guard gen == sessionGeneration else { return }

        observation?.decision(.verify, leakReason == nil ? .verifyWindow : failedCheck)
        outcome = .fail
        // Save evidence before rollback.
        let diagnostics = TunProbe.diagnosticReport()
        saveDiagnostics((leakReason ?? lastNote) + "\n" + TunProbe.failureSnapshot(report: diagnostics))

        // Immediately withdraw any connected/verifying state and enter rollingBack.
        phase = .rollingBack
        observation?.begin(.rollback)
        let stopCall = observation?.dispatch(.stop)
        let stopped = await Task.detached(priority: .userInitiated) {
            Shell.runAsAdmin(script: Env.stopScript)
        }.value
        observation?.returned(stopCall, status: stopped.status)
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        guard gen == sessionGeneration else { return }

        let stopOut = stopped.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let clean = stopped.status == 0 && !TunProbe.ourProcessRunning() && TunProbe.residualTun() == nil
        observation?.result(.rollback, clean)
        logTail = stopOut.isEmpty ? diagnostics : diagnostics + "\n" + stopOut
        lastDiagnosticFailure = DiagnosticFailureSummary(
            stage: leakReason != nil ? "出口核验" : "连接超时",
            reason: Redactor.sanitizeDiagnostic(leakReason ?? lastNote)
        )

        if clean {
            let proxyErr = endProxySession()
            if proxyErr != nil {
                proxyRestoreFailed = true
                lastDiagnosticFailure = DiagnosticFailureSummary(
                    stage: "恢复系统代理",
                    reason: Redactor.sanitizeDiagnostic(proxyErr!)
                )
                phase = .idle
            } else {
                phase = .connectFailed(leakReason != nil ? .exitMismatch : .timeout)
            }
        } else {
            // Never claim 「已断开」 unless cleanup is confirmed complete.
            phase = .disconnectFailed
        }
        refreshEnvironment(loadKey: false)
    }

    private func discardUnusedAllOffSnapshot(session: String) {
        if proxySession == session, SystemProxyControl.validity(expectedSession: session).isUsable {
            try? FileManager.default.removeItem(at: Env.proxyBackup)
            proxySession = nil
            proxySnapshotFromThisRun = false
            hasProxyBackup = SystemProxyControl.hasUsableBackup()
        }
    }

    private func cleanupUnusedAllOffSnapshotOrRestore(createdFreshAllOffSnapshot: Bool) {
        if createdFreshAllOffSnapshot, let s = proxySession {
            discardUnusedAllOffSnapshot(session: s)
        } else {
            _ = endProxySession()
        }
    }

    /// Restore only this session's snapshot. Returns error string if restore failed.
    @discardableResult
    private func endProxySession() -> String? {
        guard let session = proxySession else {
            hasProxyBackup = SystemProxyControl.hasUsableBackup()
            return nil
        }
        Diagnostics40Trace.current?.begin(.restore)
        if let err = SystemProxyControl.restore(expectedSession: session) {
            Diagnostics40Trace.current?.result(.restore, false)
            logTail = logTail.isEmpty ? err : "\(logTail)\n\(err)"
            hasProxyBackup = SystemProxyControl.hasUsableBackup()
            return err
        }
        Diagnostics40Trace.current?.result(.restore, true)
        proxySession = nil
        proxySnapshotFromThisRun = false
        hasProxyBackup = false
        proxyRestoreFailed = false
        return nil
    }

    private func saveDiagnostics(_ text: String) {
        try? FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
        let stamp = ISO8601DateFormatter().string(from: Date())
        guard let data = "# \(stamp)\n\(text)\n".data(using: .utf8) else { return }
        try? data.write(to: Env.diagnosticFile, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: Env.diagnosticFile.path)
    }

    private func writeRuntime(_ yaml: String) throws {
        try yaml.data(using: .utf8)?.write(to: Env.runtimeYAML, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600],
                                              ofItemAtPath: Env.runtimeYAML.path)
    }

    func disconnect(rollbackReason: String? = nil) async {
        guard !phase.isBusy else { return }
        if rollbackReason != nil {
            await disconnectObserved(rollbackReason: rollbackReason)
        } else {
            await Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
                await disconnectObserved(rollbackReason: nil)
            }
        }
    }

    private func disconnectObserved(rollbackReason: String?) async {
        let observation = Diagnostics40Trace.current
        let kind: Diagnostics40.Kind = rollbackReason == nil ? .disconnect : .rollback
        var resultCode = Diagnostics40.Outcome.ok
        observation?.begin(kind)
        defer {
            observation?.result(kind, resultCode == .ok)
            if rollbackReason == nil { observation?.finish(resultCode) }
        }
        let previousPhase = phase
        sessionGeneration &+= 1
        transientNotice = nil

        let leftoverTun = TunProbe.residualTun()
        let leftoverFiles = FileManager.default.fileExists(atPath: Env.runtimeYAML.path)
            || FileManager.default.fileExists(atPath: Env.pidFile.path)
            || FileManager.default.fileExists(atPath: Env.dnsSession.path)
            || FileManager.default.fileExists(atPath: Env.routesOwned.path)
        guard TunProbe.ourProcessRunning() || leftoverTun != nil || leftoverFiles else {
            phase = .idle
            probeResult = nil
            logTail = ""
            if let err = endProxySession() {
                resultCode = .fail
                observation?.decision(.restore, .restore)
                proxyRestoreFailed = true
                lastDiagnosticFailure = DiagnosticFailureSummary(
                    stage: "恢复系统代理",
                    reason: Redactor.sanitizeDiagnostic(err)
                )
            }
            refreshEnvironment(loadKey: false)
            return
        }

        phase = rollbackReason != nil ? .rollingBack : .disconnecting
        let stopCall = observation?.dispatch(.stop)
        let result = await Task.detached(priority: .userInitiated) {
            Shell.runAsAdmin(script: Env.stopScript)
        }.value
        try? FileManager.default.removeItem(at: Env.runtimeYAML)

        if result.status != 0 && Self.isAuthorizationCancelled(result.output) {
            observation?.returned(stopCall, status: result.status, cancelled: true)
            observation?.decision(kind, .authorization, cancelled: true)
            resultCode = .cancelled
            if rollbackReason == nil && previousPhase.isConnected && TunProbe.ourProcessRunning() {
                phase = previousPhase
                transientNotice = "已取消授权。"
            } else if TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil {
                phase = .disconnectFailed
            } else {
                phase = .idle
                transientNotice = "已取消授权。"
            }
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.returned(stopCall, status: result.status)
        let stillRunning = TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil
        observation?.result(.residual, !stillRunning)
        if result.status != 0 || stillRunning {
            resultCode = .fail
            observation?.decision(kind, result.status != 0 ? .stop : .residual)
            phase = .disconnectFailed
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "断开连接",
                reason: stillRunning ? "断开后仍检测到运行中的进程或残留网络接口" : Redactor.sanitizeDiagnostic(ScriptFailure.detail(from: result.output))
            )
            logTail = result.output + "\n" + TunProbe.diagnosticReport()
            refreshEnvironment(loadKey: false)
            return
        }

        // Cleanup confirmed complete! Clear last verified exit result.
        probeResult = nil
        logTail = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        if let err = endProxySession() {
            resultCode = .fail
            observation?.decision(.restore, .restore)
            proxyRestoreFailed = true
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "恢复系统代理",
                reason: Redactor.sanitizeDiagnostic(err)
            )
            phase = .idle
        } else if let why = rollbackReason {
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "会话保护",
                reason: Redactor.sanitizeDiagnostic(why)
            )
            phase = .connectFailed(.exitMismatch)
        } else {
            phase = .idle
        }
        refreshEnvironment(loadKey: false)
    }

    func restoreProxyBeforeQuit() -> Bool {
        guard proxySnapshotFromThisRun else { return true }
        let err = endProxySession()
        if err != nil { proxyRestoreFailed = true }
        return proxySession == nil
    }

    /// Best-effort synchronous cleanup used when the app terminates.
    func cleanupBeforeQuit() -> Bool {
        let pendingDns = FileManager.default.fileExists(atPath: Env.dnsSession.path)
        let pendingRoutes = FileManager.default.fileExists(atPath: Env.routesOwned.path)
        guard TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil || pendingDns || pendingRoutes else {
            try? FileManager.default.removeItem(at: Env.runtimeYAML)
            return restoreProxyBeforeQuit()
        }
        let call = Diagnostics40Trace.current?.dispatch(.stop)
        let result = Shell.runAsAdmin(script: Env.stopScript)
        Diagnostics40Trace.current?.returned(call, status: result.status)
        try? FileManager.default.removeItem(at: Env.runtimeYAML)
        let ok = result.status == 0 && !TunProbe.ourProcessRunning() && TunProbe.residualTun() == nil
        Diagnostics40Trace.current?.result(.disconnect, ok)
        if ok {
            _ = endProxySession()
            if proxySession != nil { proxyRestoreFailed = true }
        } else {
            phase = .disconnectFailed
        }
        return ok && proxySession == nil
    }

    // MARK: actions & diagnostics

    func verifyIPv6Session(underExistingAction: Bool = false) async -> Bool {
        guard phase.isConnected else { return true }
        if underExistingAction { return await verifyObserved(ownsAction: false) }
        return await Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            await verifyObserved()
        }
    }

    private func verifyObserved(ownsAction: Bool = true) async -> Bool {
        let observation = Diagnostics40Trace.current
        let gen = sessionGeneration
        let failure = await Task.detached {
            Diagnostics40Trace.$current.withValue(observation) { TunProbe.ipv6Failure() }
        }.value
        guard !Task.isCancelled, gen == sessionGeneration, phase.isConnected else {
            if ownsAction { observation?.finish(.unknown) }
            return false
        }
        if let why = failure {
            observation?.decision(.watch, .monitorUnconfirmed)
            saveDiagnostics(why + "\n" + TunProbe.failureSnapshot())
            await disconnect(rollbackReason: why)
            if ownsAction { observation?.finish(.fail) }
            return false
        }
        observation?.result(.watch, true)
        if ownsAction { observation?.finish(.ok, coverage: .allBranchesObserved) }
        return true
    }

    /// Manual exit check invoked ONLY from Diagnostics panel.
    /// Never turns the main window into `.connected`.
    func checkExit() async {
        guard !phase.isBusy, !exitCheckBusy else { return }
        await Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            await checkExitObserved()
        }
    }

    private func checkExitObserved() async {
        let observation = Diagnostics40Trace.current
        var result = Diagnostics40.Outcome.unknown
        exitCheckBusy = true
        defer { exitCheckBusy = false; observation?.finish(result) }
        let gen = sessionGeneration
        if phase.isConnected {
            guard await verifyIPv6Session(underExistingAction: true) else { return }
        }
        var urls = teamKey?.constraints.probeURLs ?? []
        if urls.isEmpty { urls = ["https://ipinfo.io/ip"] }
        let expected = teamKey?.constraints.expectedExitIP
        guard let ip = await Prober.firstIP(urls) else {
            guard gen == sessionGeneration else { return }
            observation?.probe(.unavailable)
            observation?.decision(.verify, .probeUnconfirmed)
            result = .fail
            probeResult = "探测失败（无网络或隧道未就绪）"
            return
        }
        guard gen == sessionGeneration else { return }
        let maskedActual = Redactor.maskIP(ip)
        var parts: [String] = []
        if let expected {
            observation?.probe(ip == expected ? .matched : .unmatched)
            if ip == expected {
                parts.append("实测与预期一致（\(maskedActual)）")
            } else {
                parts.append("实测与预期不符（实测 \(maskedActual)，预期 \(Redactor.maskIP(expected))）")
            }
        } else {
            parts.append("实测出口 \(maskedActual)")
        }
        let trace = await ClaudeTrace.live(expectedIP: expected)
        guard gen == sessionGeneration else { return }
        switch trace.verdict {
        case .ok:
            if let expected, ip == expected { result = .ok }
            parts.append("Claude 复核通过")
        case .leaked(let why) where TunProbe.ourProcessRunning():
            observation?.decision(.verify, .probeUnconfirmed)
            result = .fail
            saveDiagnostics(why + "\n" + TunProbe.failureSnapshot())
            await disconnect(rollbackReason: why)
            return
        case .leaked(let why), .unavailable(let why):
            parts.append(Redactor.sanitizeDiagnostic(why))
        }
        probeResult = parts.joined(separator: " · ")
    }

    /// No-admin core-path check invoked ONLY from Diagnostics panel.
    /// Never turns the main window into `.connected`.
    func quickCheck() async {
        guard !quickCheckBusy, !phase.isBusy, !phase.isConnected else { return }
        let observation = Diagnostics40Trace(recorder)
        if teamKey == nil { loadTeamKey() }
        guard teamKey != nil, teamKeyStatus.isUsable else {
            observation?.decision(.preflight, .preflight)
            observation?.finish(.fail, coverage: .allBranchesObserved)
            quickCheckResult = "自检失败：团队密钥不可用"
            return
        }
        let path = teamKeyPath
        quickCheckBusy = true
        quickCheckResult = "自检中…"
        let result = await Task.detached(priority: .userInitiated) { () -> CorePathCheck.Result in
            Diagnostics40Trace.$current.withValue(observation) {
                CorePathCheck.run(teamkeyPath: path) { _ in }
            }
        }.value
        observation?.result(.verify, result.passed)
        observation?.finish(result.passed ? .ok : .fail)
        quickCheckBusy = false
        quickCheckResult = Redactor.sanitizeDiagnostic(result.summary)
    }

    func openIPLocation() {
        guard let url = URL(string: "https://iplocation.net") else { return }
        NSWorkspace.shared.open(url)
    }

    func importTeamKey() {
        auxiliaryAction = true
        defer { auxiliaryAction = false }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "选择 .teamkey 文件（仅在本机内存中解密）"
        guard panel.runModal() == .OK, let url = panel.url, url.isFileURL,
              GUIKeySelection.valid(url.path) else { return }
        teamKeyPath = url.path
        transientNotice = nil
        loadTeamKey()
        if teamKey != nil && teamKeyStatus.isUsable {
            UserDefaults.standard.set(teamKeyPath, forKey: GUIKeySelection.preference)
        }
    }

    func disableSystemProxy() {
        Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            disableObserved()
        }
    }

    private func disableObserved() {
        auxiliaryAction = true
        defer { auxiliaryAction = false }
        transientNotice = nil
        proxyRestoreFailed = false
        let r = SystemProxyControl.disable(reusing: proxySnapshotFromThisRun ? proxySession : nil)
        proxySession = r.session
        if r.session != nil { proxySnapshotFromThisRun = true }
        defer { Diagnostics40Trace.current?.finish(r.error == nil ? .ok : .fail, coverage: .allBranchesObserved) }
        if let err = r.error {
            Diagnostics40Trace.current?.decision(.preflight, .preflight)
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "关闭系统代理",
                reason: Redactor.sanitizeDiagnostic(err)
            )
        }
        refreshEnvironment(loadKey: false)
    }

    func restoreSystemProxy() {
        Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            restoreObserved()
        }
    }

    private func restoreObserved() {
        let observation = Diagnostics40Trace.current
        observation?.begin(.restore)
        var restored = false
        defer {
            if !restored { observation?.decision(.restore, .restore) }
            observation?.result(.restore, restored)
            observation?.finish(restored ? .ok : .fail, coverage: .allBranchesObserved)
        }
        auxiliaryAction = true
        defer { auxiliaryAction = false }
        guard hasProxyBackup else {
            proxyRestoreFailed = true
            refreshEnvironment(loadKey: false)
            return
        }
        transientNotice = nil
        if let err = SystemProxyControl.restore(expectedSession: proxySession) {
            proxyRestoreFailed = true
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "恢复系统代理",
                reason: Redactor.sanitizeDiagnostic(err)
            )
            refreshEnvironment(loadKey: false)
            return
        }
        restored = true
        proxySession = nil
        proxySnapshotFromThisRun = false
        hasProxyBackup = false
        proxyRestoreFailed = false
        refreshEnvironment(loadKey: false)
    }
}

// MARK: - Native Theme & UI (380×360 pt single window, Light & Dark)

enum WindowTheme {
    private static func dynamicColor(light: (CGFloat, CGFloat, CGFloat, CGFloat),
                                     dark: (CGFloat, CGFloat, CGFloat, CGFloat)) -> NSColor {
        NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let c = isDark ? dark : light
            return NSColor(srgbRed: c.0 / 255, green: c.1 / 255, blue: c.2 / 255, alpha: c.3)
        }
    }

    // Spec palette: Window #FAFAFA / #232427, Group #FFFFFF / #303135,
    // Primary #202227 / #F5F6F8, Secondary #5B616B / #B5BAC3
    static let windowBgNSColor = dynamicColor(light: (250, 250, 250, 1), dark: (35, 36, 39, 1))
    static let windowBg = Color(nsColor: windowBgNSColor)
    static let panelBg = Color(nsColor: dynamicColor(light: (255, 255, 255, 1), dark: (48, 49, 53, 1)))
    static let primaryText = Color(nsColor: dynamicColor(light: (32, 34, 39, 1), dark: (245, 246, 248, 1)))
    static let secondaryText = Color(nsColor: dynamicColor(light: (91, 97, 107, 1), dark: (181, 186, 195, 1)))
    static let secondaryTextHighContrast = Color(nsColor: dynamicColor(light: (54, 58, 66, 1), dark: (218, 222, 229, 1)))

    // Semantic accents: Idle #67727F/#BBC2CE, Blue #075FC8/#80B9FF,
    // Green #087659/#58DBB0, Warn #A94416/#FFAB79, Prominent #0865D5
    static let idleTint = Color(nsColor: dynamicColor(light: (103, 114, 127, 1), dark: (187, 194, 206, 1)))
    static let blue = Color(nsColor: dynamicColor(light: (7, 95, 200, 1), dark: (128, 185, 255, 1)))
    static let green = Color(nsColor: dynamicColor(light: (8, 118, 89, 1), dark: (88, 219, 176, 1)))
    static let warn = Color(nsColor: dynamicColor(light: (169, 68, 22, 1), dark: (255, 171, 121, 1)))
    static let prominentFill = Color(nsColor: dynamicColor(light: (8, 101, 213, 1), dark: (8, 101, 213, 1)))
    static let prominentFillPressed = Color(nsColor: dynamicColor(light: (6, 84, 180, 1), dark: (18, 118, 232, 1)))
    static let disabledFill = Color(nsColor: dynamicColor(light: (0, 0, 0, 0.09), dark: (255, 255, 255, 0.12)))

    static func subText(highContrast: Bool) -> Color {
        highContrast ? secondaryTextHighContrast : secondaryText
    }

    static func border(highContrast: Bool) -> Color {
        if highContrast {
            return Color(nsColor: dynamicColor(light: (0, 0, 0, 0.36), dark: (255, 255, 255, 0.42)))
        }
        return Color(nsColor: .separatorColor)
    }

    static func tintColor(for icon: MainWindowPresentation.HeroIcon) -> Color {
        switch icon {
        case .idle: return idleTint
        case .busy: return blue
        case .connected: return green
        case .warning: return warn
        }
    }
}

private struct SpinningArcView: View {
    let color: Color
    let reduceMotion: Bool
    @State private var angle: Double = 0

    var body: some View {
        Circle()
            .trim(from: 0.0, to: 0.72)
            .stroke(color, style: StrokeStyle(lineWidth: 2.35, lineCap: .round))
            .frame(width: 28, height: 28)
            .rotationEffect(.degrees(reduceMotion ? -90 : angle))
            .onAppear {
                guard !reduceMotion else { return }
                withAnimation(.linear(duration: 1.0).repeatForever(autoreverses: false)) {
                    angle = 360
                }
            }
    }
}

private struct HeroStatusIconView: View {
    let icon: MainWindowPresentation.HeroIcon
    let highContrast: Bool
    let reduceMotion: Bool

    var body: some View {
        let tint = WindowTheme.tintColor(for: icon)
        ZStack {
            Circle()
                .fill(tint.opacity(highContrast ? 0.14 : 0.08))
            Circle()
                .strokeBorder(tint.opacity(highContrast ? 0.30 : 0.09), lineWidth: 1)
            glyph(tint: tint)
        }
        .frame(width: 64, height: 64)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private func glyph(tint: Color) -> some View {
        switch icon {
        case .idle:
            ZStack {
                Image(systemName: "shield")
                    .font(.system(size: 30, weight: .regular))
                Image(systemName: "minus")
                    .font(.system(size: 11, weight: .bold))
            }
            .foregroundStyle(tint)
        case .busy:
            SpinningArcView(color: tint, reduceMotion: reduceMotion)
        case .connected:
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 30, weight: .regular))
                .foregroundStyle(tint)
        case .warning:
            Image(systemName: "exclamationmark.shield")
                .font(.system(size: 30, weight: .regular))
                .foregroundStyle(tint)
        }
    }
}

private struct PrimaryCTAButtonStyle: ButtonStyle {
    let variant: MainWindowPresentation.CTAStyle
    let highContrast: Bool
    let reduceMotion: Bool

    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed && variant != .disabled
        configuration.label
            .font(.system(size: 14, weight: .medium))
            .frame(maxWidth: .infinity)
            .frame(height: 36)
            .foregroundStyle(foregroundColor)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(backgroundColor(pressed: pressed))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: highContrast ? 1.25 : 1)
            )
            .shadow(color: variant == .disabled ? .clear : Color.black.opacity(0.06), radius: 1, x: 0, y: 1)
            .opacity(pressed ? 0.92 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.08), value: pressed)
    }

    private var foregroundColor: Color {
        switch variant {
        case .prominent: return .white
        case .secondary: return WindowTheme.primaryText
        case .disabled: return WindowTheme.subText(highContrast: highContrast)
        }
    }

    private func backgroundColor(pressed: Bool) -> Color {
        switch variant {
        case .prominent:
            return pressed ? WindowTheme.prominentFillPressed : WindowTheme.prominentFill
        case .secondary:
            return pressed ? WindowTheme.panelBg.opacity(0.85) : WindowTheme.panelBg
        case .disabled:
            return WindowTheme.disabledFill
        }
    }

    private var borderColor: Color {
        switch variant {
        case .prominent:
            return highContrast ? Color.white.opacity(0.45) : Color.black.opacity(0.08)
        case .secondary:
            return WindowTheme.border(highContrast: highContrast)
        case .disabled:
            return highContrast ? WindowTheme.border(highContrast: true) : .clear
        }
    }
}

private struct InlineLinkButtonStyle: ButtonStyle {
    let reduceMotion: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .regular))
            .foregroundStyle(WindowTheme.blue)
            .opacity(configuration.isPressed ? 0.65 : 1.0)
            .frame(minHeight: 24)
            .contentShape(Rectangle())
            .animation(reduceMotion ? nil : .easeOut(duration: 0.08), value: configuration.isPressed)
    }
}

struct ContentView: View {
    #if !AGENT_CLI && !MENU036_TEST
    @EnvironmentObject var exportController: Diagnostics40GUI.Controller

    private var showRecoveryExport: Bool {
        if model.proxyRestoreFailed { return true }
        switch model.phase {
        case .connectFailed, .disconnectFailed, .needsDisconnect: return true
        case .idle: return model.lastDiagnosticFailure != nil
        default: return false
        }
    }
    #endif
    @EnvironmentObject var model: AppModel
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.accessibilityReduceMotion) private var envReduceMotion
    @Environment(\.displayScale) private var displayScale

    var overrideHighContrast: Bool = false
    var overrideReduceMotion: Bool = false
    var onIntrinsicHeightChange: ((CGFloat) -> Void)? = nil

    @State private var lastAnnounced: String = ""

    private var highContrast: Bool {
        overrideHighContrast || colorSchemeContrast == .increased
    }

    private var reduceMotion: Bool {
        overrideReduceMotion || envReduceMotion
    }

    var body: some View {
        let p = model.presentation
        VStack(spacing: 0) {
            // Hero section: 23 pt below ~44 pt titlebar, 64 pt icon, 12 pt gap, 28 pt title, optional hint, 24 pt bottom.
            VStack(spacing: 12) {
                HeroStatusIconView(icon: p.icon, highContrast: highContrast, reduceMotion: reduceMotion)

                Text(p.title)
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(WindowTheme.primaryText)
                    .frame(minHeight: 28)
                    .multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)

                if let hint = p.hint {
                    Text(hint)
                        .font(.system(size: 13, weight: .regular))
                        .lineSpacing(3)
                        .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 285)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.bottom, 24)
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: p.icon)
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: p.title)
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: p.hint)

            // Grouped info card: 2 rows (出口 / 团队密钥), 10 pt radius, 14 pt horizontal padding.
            VStack(spacing: 0) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("出口")
                        .font(.system(size: 13, weight: .regular))
                        .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                    Spacer(minLength: 8)
                    Text(p.exitText)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(WindowTheme.primaryText)
                        .multilineTextAlignment(.trailing)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 7)
                .frame(minHeight: 42)
                .accessibilityElement(children: .combine)

                Rectangle()
                    .fill(WindowTheme.border(highContrast: highContrast))
                    .frame(height: 1 / max(displayScale, 1))

                HStack(alignment: .center, spacing: 8) {
                    Text("团队密钥")
                        .font(.system(size: 13, weight: .regular))
                        .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                    Spacer(minLength: 8)
                    keyValueText(p)
                        .multilineTextAlignment(.trailing)
                        .fixedSize(horizontal: false, vertical: true)
                    if p.showInlineReplaceKey {
                        Button("更换…") {
                            model.importTeamKey()
                        }
                        .buttonStyle(InlineLinkButtonStyle(reduceMotion: reduceMotion))
                        .accessibilityLabel("更换团队密钥")
                    }
                }
                .padding(.vertical, 7)
                .frame(minHeight: 43)
            }
            .padding(.horizontal, 14)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(WindowTheme.panelBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(WindowTheme.border(highContrast: highContrast), lineWidth: highContrast ? 1.25 : 1)
            )

            HStack(spacing: 8) {
                Button(p.ctaTitle) { model.performPrimaryAction() }
                    .buttonStyle(PrimaryCTAButtonStyle(variant: p.ctaStyle, highContrast: highContrast,
                                                       reduceMotion: reduceMotion))
                    .disabled(p.ctaDisabled)
                #if !AGENT_CLI && !MENU036_TEST
                if showRecoveryExport {
                    Diagnostics40GUI.ExportButton(controller: exportController, entry: .recovery)
                }
                #endif
            }
            .padding(.top, 20)

            // Conditional secondary recovery link only when a valid session proxy backup exists.
            if p.showSecondaryRestoreProxy {
                Button("恢复系统代理") {
                    model.restoreSystemProxy()
                }
                .buttonStyle(InlineLinkButtonStyle(reduceMotion: reduceMotion))
                .padding(.top, 6)
            }
            #if !AGENT_CLI && !MENU036_TEST
            Diagnostics40GUI.Footer(controller: exportController)
            #endif
        }
        .padding(.top, 39)
        .padding(.horizontal, 24)
        .padding(.bottom, 24)
        .frame(width: 380, alignment: .top)
        .frame(minHeight: 332, alignment: .top)
        .fixedSize(horizontal: false, vertical: true)
        .background(WindowTheme.windowBg)
        .background(
            GeometryReader { geo in
                Color.clear
                    .onAppear { onIntrinsicHeightChange?(geo.size.height) }
                    .onChange(of: geo.size.height) { newHeight in
                        onIntrinsicHeightChange?(newHeight)
                    }
            }
        )
        .onAppear {
            if model.autoRefreshOnAppear {
                Task { await model.refreshEnvironmentAsync() }
            }
        }
        .onChange(of: p.announcementText) { text in
            guard text != lastAnnounced else { return }
            lastAnnounced = text
            if let window = NSApp.keyWindow {
                NSAccessibility.post(
                    element: window,
                    notification: .announcementRequested,
                    userInfo: [
                        .announcement: text,
                        .priority: NSAccessibilityPriorityLevel.medium.rawValue
                    ]
                )
            }
        }
    }

    private func keyValueText(_ p: MainWindowPresentation) -> Text {
        let base = Text(p.keyPrimaryText)
            .font(.system(size: 13, weight: .medium))
            .foregroundColor(p.keyIsAlert ? WindowTheme.warn : WindowTheme.primaryText)
        if let suffix = p.keySecondaryText {
            return base + Text(" \(suffix)")
                .font(.system(size: 12, weight: .regular))
                .foregroundColor(WindowTheme.subText(highContrast: highContrast))
        }
        return base
    }
}

// MARK: - Help -> Diagnostics Panel (closed by default, strictly 4 items, Esc to close)

struct DiagnosticsPanelView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.displayScale) private var displayScale

    private var highContrast: Bool { colorSchemeContrast == .increased }

    private var hasRecentDiagnosticResult: Bool {
        model.lastDiagnosticFailure != nil
            || model.diagnosticPreflightSummary != nil
            || model.probeResult != nil
            || model.quickCheckResult != nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Group 1 (Item 1): 最近结果
            VStack(alignment: .leading, spacing: 8) {
                Text("最近结果")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(WindowTheme.subText(highContrast: highContrast))

                VStack(alignment: .leading, spacing: 8) {
                    if !hasRecentDiagnosticResult {
                        Text("暂无诊断结果")
                            .font(.system(size: 13, weight: .regular))
                            .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                    } else {
                        if let failure = model.lastDiagnosticFailure {
                            Text("最近阶段：\(failure.stage)")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(WindowTheme.warn)
                            Text(failure.reason)
                                .font(.system(size: 12, weight: .regular))
                                .foregroundStyle(WindowTheme.primaryText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if let preflight = model.diagnosticPreflightSummary {
                            Text("预检摘要：\(preflight)")
                                .font(.system(size: 12, weight: .regular))
                                .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if let probe = model.probeResult {
                            Text("出口复核：\(probe)")
                                .font(.system(size: 12, weight: .regular))
                                .foregroundStyle(WindowTheme.primaryText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if let qc = model.quickCheckResult {
                            Text("快速自检：\(qc)")
                                .font(.system(size: 12, weight: .regular))
                                .foregroundStyle(WindowTheme.primaryText)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    if let member = model.maskedMemberName, let expected = model.maskedExpectedExitIP {
                        Rectangle()
                            .fill(WindowTheme.border(highContrast: highContrast))
                            .frame(height: 1 / max(displayScale, 1))
                        Text("配置核对：\(member) · \(model.claudeDomainCount) 个域 · 预期 \(expected)")
                            .font(.system(size: 11, weight: .regular))
                            .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(WindowTheme.panelBg)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(WindowTheme.border(highContrast: highContrast), lineWidth: highContrast ? 1.25 : 1)
                )
            }

            // Group 2 (Items 2, 3, 4): 手动检查
            VStack(alignment: .leading, spacing: 8) {
                Text("手动检查")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(WindowTheme.subText(highContrast: highContrast))

                VStack(spacing: 0) {
                    // Item 2: 检查出口
                    HStack(spacing: 8) {
                        Button("检查出口") {
                            Task { await model.checkExit() }
                        }
                        .disabled(model.phase.isBusy || model.exitCheckBusy)
                        Spacer(minLength: 8)
                        if model.exitCheckBusy {
                            ProgressView()
                                .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 10)
                    .padding(.horizontal, 12)

                    Rectangle()
                        .fill(WindowTheme.border(highContrast: highContrast))
                        .frame(height: 1 / max(displayScale, 1))

                    // Item 3: 快速自检（免管理员）
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Button("快速自检（免管理员）") {
                                Task { await model.quickCheck() }
                            }
                            .disabled(model.quickCheckBusy || model.phase.isBusy || model.phase.isConnected)
                            Spacer(minLength: 8)
                            if model.quickCheckBusy {
                                ProgressView()
                                    .controlSize(.small)
                            }
                        }
                        Text("自检通过不代表已连接")
                            .font(.system(size: 11, weight: .regular))
                            .foregroundStyle(WindowTheme.subText(highContrast: highContrast))
                    }
                    .padding(.vertical, 10)
                    .padding(.horizontal, 12)

                    Rectangle()
                        .fill(WindowTheme.border(highContrast: highContrast))
                        .frame(height: 1 / max(displayScale, 1))

                    // Item 4: 打开 iplocation.net ↗
                    HStack(spacing: 8) {
                        Button("打开 iplocation.net ↗") {
                            model.openIPLocation()
                        }
                        .buttonStyle(InlineLinkButtonStyle(reduceMotion: reduceMotion))
                        Spacer(minLength: 0)
                    }
                    .padding(.vertical, 8)
                    .padding(.horizontal, 12)
                }
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(WindowTheme.panelBg)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(WindowTheme.border(highContrast: highContrast), lineWidth: highContrast ? 1.25 : 1)
                )
            }
        }
        .padding(20)
        .frame(width: 360, alignment: .topLeading)
        .fixedSize(horizontal: false, vertical: true)
        .background(WindowTheme.windowBg)
    }
}

final class EscapeClosingPanel: NSPanel {
    override func cancelOperation(_ sender: Any?) {
        close()
    }

    override func keyDown(with event: NSEvent) {
        if event.keyCode == 53 { // Escape
            close()
            return
        }
        super.keyDown(with: event)
    }
}

#if AGENT_CLI
// MARK: - CLI modes (used for real-machine verification without launching the UI)

enum CLI {
    static func runIfRequested() -> Bool {
        let args = CommandLine.arguments
        guard args.count > 1 else { return false }
        switch args[1] {
        case "--mvp-cli":
            #if AGENT_CLI
            AgentCLI.run(Array(args.dropFirst(2)))
            #else
            exit(2) // Never fall back to GUI activation for a CLI request.
            #endif
        case "--selftest":
            selftest(teamkeyPath: args.count > 2 ? args[2] : Env.defaultTeamKey.path)
        case "--gen-tun-config":
            guard args.count > 2 else {
                print("usage: --gen-tun-config <out.yaml> [teamkey]")
                exit(2)
            }
            genTunConfig(out: args[2],
                         teamkeyPath: args.count > 3 ? args[3] : Env.defaultTeamKey.path)
        case "--gen-test-config":
            guard args.count > 3, let port = Int(args[3]) else {
                print("usage: --gen-test-config <out.yaml> <port> [teamkey]")
                exit(2)
            }
            genTestConfig(out: args[2], port: port,
                          teamkeyPath: args.count > 4 ? args[4] : Env.defaultTeamKey.path)
        case "--probe":
            probe(urls: Array(args.dropFirst(2)))
        case "--core-path-check":
            corePathCheck(teamkeyPath: args.count > 2 ? args[2] : Env.defaultTeamKey.path)
        case "--sniffer-ip-test":
            // usage: --sniffer-ip-test [trap-ip] [teamkey]
            exit(SnifferRouteTest.run(teamkeyPath: args.count > 3 ? args[3] : Env.defaultTeamKey.path,
                                      trapIP: args.count > 2 ? args[2] : SnifferRouteTest.defaultTrapIP))
        case "--proxy-off":
            let off = SystemProxyControl.disable()
            guard let session = off.session else {
                print("FAIL: \(off.error ?? "unknown error")")
                exit(1)
            }
            print("system proxy disabled (session \(session.prefix(8))…, backup \(Env.proxyBackup.path))")
            print("now: \(SystemProxyState.current().isEnabled ? SystemProxyState.current().summary : "off")")
            if let err = off.error {
                print("FAIL: \(err)")
                exit(1)
            }
            exit(0)
        case "--proxy-restore":
            if let err = SystemProxyControl.restore() {
                print("FAIL: \(err)")
                exit(1)
            }
            print("system proxy restored from a session backup (file deleted)")
            print("now: \(SystemProxyState.current().isEnabled ? SystemProxyState.current().summary : "off")")
            exit(0)
        case "--proxy-status":
            let st = SystemProxyState.current()
            print(st.isEnabled ? "on: \(st.summary)" : "off")
            let validity = SystemProxyControl.validity()
            if validity.isUsable, let session = SystemProxyControl.session() {
                print("backup: usable (session \(session.prefix(8))…)")
            } else {
                print("backup: \(validity.reason)")
            }
            exit(0)
        case "--proxy-backup-test":
            exit(ProxyBackupSessionTest.run())
        case "--proxy-session-flow-test":
            exit(ProxySessionFlowTest.run())
        case "--claude-trace-test":
            exit(ClaudeTraceTest.run())
        case "--connect-guard-test":
            exit(ConnectGuardTest.run())
        case "--claude-trace":
            claudeTrace(expected: args.count > 2 ? args[2] : nil)
        case "--failure-message-test":
            exit(ScriptFailureTest.run())
        case "--preflight-test":
            exit(PreflightTest.run())
        case "--ui-state-test":
            exit(UIStateMachineTest.run())
        case "--dns-check":
            exit(dnsCheck())
        case "--env":
            let st = SystemProxyState.current()
            print("system proxy: \(st.isEnabled ? st.summary : "off")")
            print("default route interface: \(TunProbe.defaultInterface() ?? "?")")
            if let svc = DNSProbe.currentService() {
                let dns = DNSProbe.serviceDNS(svc.service)
                print("network service for \(svc.iface): \(svc.service) (DNS: \(dns.isEmpty ? "Empty" : dns.joined(separator: ", ")))")
            } else {
                print("network service: unknown")
            }
            print("MVP TUN: \(TunProbe.tunInterface() ?? "none")")
            for ip in ["1.1.1.1", "64.1.1.1", "128.1.1.1"] {
                print("route \(ip): \(TunProbe.routeInterface(ip) ?? "?") (gateway \(TunProbe.routeGateway(ip) ?? "-"))")
            }
            let targets = RuntimeConfigProbe.hostRouteTargets()
            print("host-route targets: \(targets.isEmpty ? "none (no runtime.yaml)" : targets.joined(separator: ", "))")
            for ip in targets {
                print("route \(ip): \(TunProbe.routeInterface(ip) ?? "?") (gateway \(TunProbe.routeGateway(ip) ?? "-"))")
            }
            print("dns: \(TunProbe.dnsSummary())")
            print("dns default resolvers: \(DNSProbe.defaultResolvers().joined(separator: ", "))")
            print("tailscale dns override: \(DNSProbe.tailscaleOverridesDefault() ? "YES" : "no")")
            print("legacy service: \(DNSProbe.legacyServiceWarning() ?? "none")")
            print("dns session: \(FileManager.default.fileExists(atPath: Env.dnsSession.path) ? "present (stop restores it)" : "none")")
            let halves = TunProbe.explicitHalfRoutes()
            print("explicit half routes: \(halves.isEmpty ? "none (both follow the default route)" : halves.map { "\($0.net) -> \($0.iface)" }.joined(separator: ", "))")
            let foreign = TunProbe.foreignHalfRoutes()
            print("foreign half routes: \(foreign.isEmpty ? "none" : foreign.map { "\($0.net) -> \($0.iface)" }.joined(separator: ", "))")
            print("routes-owned: \(FileManager.default.fileExists(atPath: Env.routesOwned.path) ? "present (stop removes only these)" : "none")")
            print("tun conflict: \(TunProbe.conflictingTun() ?? "none")")
            print("mihomo running: \(TunProbe.ourProcessRunning()) pids \(TunProbe.runningPIDs().map { String($0) }.joined(separator: ","))")
            exit(0)
        case "--diagnostics":
            print(TunProbe.diagnosticReport())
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
                print("usage: --snapshot-ui <out.png> [--with-quick-check] [--appearance light|dark] [--state <name>] [--high-contrast] [--reduce-motion]")
                exit(2)
            }
            let withCheck = args.contains("--with-quick-check")
            let appearanceName = flagValue("--appearance", in: args) ?? "light"
            let stateName = flagValue("--state", in: args)
            let highContrast = args.contains("--high-contrast")
            let reduceMotion = args.contains("--reduce-motion")
            Task { @MainActor in
                await snapshotUI(
                    out: args[2],
                    quickCheck: withCheck,
                    dark: appearanceName == "dark",
                    simulatedState: stateName,
                    highContrast: highContrast,
                    reduceMotion: reduceMotion
                )
            }
            RunLoop.main.run()
        default:
            return false
        }
        return true
    }

    private static func flagValue(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    /// Snapshot the real NSWindow (including native titlebar & SwiftUI controls)
    /// from inside the process. Works without Screen Recording permission.
    ///
    /// When `simulatedState` is nil, captures the real local machine environment.
    /// When `simulatedState` is provided, configures the real `AppModel` + real
    /// `ContentView`/`DiagnosticsPanelView` into that explicit state without
    /// modifying any real network, proxy, route, or teamkey state.
    @MainActor
    private static func snapshotUI(
        out: String,
        quickCheck: Bool = false,
        dark: Bool = false,
        simulatedState: String? = nil,
        highContrast: Bool = false,
        reduceMotion: Bool = false
    ) async {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        let model = AppModel()
        let isSimulated = simulatedState != nil
        if let state = simulatedState {
            model.autoRefreshOnAppear = false
            applySimulatedState(state, to: model)
        } else {
            model.autoRefreshOnAppear = false
            model.refreshEnvironment()
            if quickCheck {
                await model.quickCheck()
                print("quick check: \(model.quickCheckResult ?? "-")")
            }
        }

        let nsAppearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let isDiagnosticsPanel = simulatedState == "diagnostics"

        let win: NSWindow
        let host: NSView
        if isDiagnosticsPanel {
            let diagHost = NSHostingView(
                rootView: DiagnosticsPanelView()
                    .environmentObject(model)
                    .environment(\.colorScheme, dark ? .dark : .light)
            )
            diagHost.appearance = nsAppearance
            let fitting = diagHost.fittingSize
            let size = NSSize(width: 360, height: max(220, ceil(fitting.height)))
            diagHost.frame = NSRect(origin: .zero, size: size)
            let panel = EscapeClosingPanel(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: [.titled, .closable, .utilityWindow],
                backing: .buffered,
                defer: false
            )
            panel.title = "诊断"
            panel.titlebarAppearsTransparent = true
            panel.appearance = nsAppearance
            panel.backgroundColor = WindowTheme.windowBgNSColor
            panel.contentView = diagHost
            win = panel
            host = diagHost
        } else {
            let rootView = ContentView(
                overrideHighContrast: highContrast,
                overrideReduceMotion: reduceMotion
            )
            .environmentObject(model)
            .environment(\.colorScheme, dark ? .dark : .light)

            let mainHost = NSHostingView(rootView: rootView)
            mainHost.appearance = nsAppearance
            let fitting = mainHost.fittingSize
            let size = NSSize(width: 380, height: max(332, ceil(fitting.height)))
            mainHost.frame = NSRect(origin: .zero, size: size)
            let mainWin = NSWindow(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: [.titled, .closable, .miniaturizable],
                backing: .buffered,
                defer: false
            )
            mainWin.title = "Claude Guard MVP"
            mainWin.titlebarAppearsTransparent = true
            mainWin.titleVisibility = .visible
            mainWin.appearance = nsAppearance
            mainWin.backgroundColor = WindowTheme.windowBgNSColor
            mainWin.contentView = mainHost
            win = mainWin
            host = mainHost
        }

        win.center()
        win.makeKeyAndOrderFront(nil)
        app.activate(ignoringOtherApps: true)
        try? await Task.sleep(nanoseconds: 800_000_000)
        host.layoutSubtreeIfNeeded()

        // Prefer capturing the window's theme frame so the native macOS titlebar
        // and window chrome appear faithfully in the PNG.
        let captureView = win.contentView?.superview ?? host
        captureView.layoutSubtreeIfNeeded()
        let scale: CGFloat = 2
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil,
                                         pixelsWide: Int(ceil(captureView.bounds.width * scale)),
                                         pixelsHigh: Int(ceil(captureView.bounds.height * scale)),
                                         bitsPerSample: 8, samplesPerPixel: 4,
                                         hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0) else {
            print("snapshot failed: no bitmap rep")
            exit(4)
        }
        rep.size = captureView.bounds.size
        captureView.cacheDisplay(in: captureView.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else {
            print("snapshot failed: no png data")
            exit(4)
        }
        do { try png.write(to: URL(fileURLWithPath: out)) } catch {
            print("snapshot failed: \(error.localizedDescription)")
            exit(4)
        }
        let p = model.presentation
        print("wrote \(out)")
        print("mode: \(isSimulated ? "SIMULATED (\(simulatedState!))" : "LIVE MACHINE ENV")")
        print("appearance: \(dark ? "dark" : "light")  highContrast: \(highContrast)  reduceMotion: \(reduceMotion)")
        print("window size: \(Int(captureView.bounds.width))x\(Int(captureView.bounds.height)) pt")
        print("title: \(p.title)  cta: \(p.ctaTitle)  exit: \(p.exitText)")
        print("teamkey: \(p.keyPrimaryText)\(p.keySecondaryText.map { " \($0)" } ?? "")")
        if let hint = p.hint { print("hint: \(hint)") }
        if let qc = model.quickCheckResult { print("quick check: \(qc)") }
        exit(0)
    }

    @MainActor
    private static func applySimulatedState(_ state: String, to model: AppModel) {
        model.phase = .idle
        model.teamKeyStatus = .validUnknownExpiry
        model.proxyAnyServiceEnabled = false
        model.hasProxyBackup = false
        model.proxyRestoreFailed = false
        model.cliSessionActive = false
        model.hasForeignHalfRoute = false
        model.tunConflict = nil
        model.hasLegacyServiceWarning = false
        model.hasTailscaleDNSWarning = false
        model.transientNotice = nil
        model.maskedMemberName = "m***r"
        model.claudeDomainCount = 11
        model.maskedExpectedExitIP = "163.***.***.95"

        switch state {
        case "idle":
            model.phase = .idle
        case "connected":
            model.phase = .connected(ip: "198.51.100.218", region: "新加坡")
        case "connecting":
            model.phase = .connecting(.verifying)
        case "connecting-auth":
            model.phase = .connecting(.waitingAuthorization)
        case "disconnect-failed":
            model.phase = .disconnectFailed
        case "needs-disconnect":
            model.phase = .needsDisconnect
        case "rolling-back":
            model.phase = .rollingBack
        case "connect-failed-timeout":
            model.phase = .connectFailed(.timeout)
        case "missing-key":
            model.teamKeyStatus = .missing
        case "invalid-key":
            model.teamKeyStatus = .invalid
        case "expired-key":
            model.teamKeyStatus = .expired
        case "proxy-blocked":
            model.proxyAnyServiceEnabled = true
            model.hasProxyBackup = true
        case "proxy-restore-failed":
            model.proxyRestoreFailed = true
            model.hasProxyBackup = true
        case "long-warning":
            model.phase = .connected(ip: "198.51.100.218", region: "新加坡")
            model.transientNotice = "已取消授权。若需断开当前连接，请再次点击下方按钮并在系统弹窗中确认管理员密码。"
        case "diagnostics":
            model.phase = .idle
            model.lastDiagnosticFailure = nil
            model.diagnosticPreflightSummary = nil
            model.probeResult = nil
            model.quickCheckResult = nil
        default:
            print("unknown --state: \(state)")
            exit(2)
        }
    }

    /// Offscreen render of the real SwiftUI window content, used for UI evidence
    /// on machines without an attached display or Screen Recording permission.
    @MainActor
    private static func renderUI(out: String) {
        let model = AppModel()
        model.autoRefreshOnAppear = false
        model.refreshEnvironment()
        let view = ContentView().environmentObject(model)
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
        let p = model.presentation
        print("wrote \(out)")
        print("title: \(p.title)  cta: \(p.ctaTitle)  exit: \(p.exitText)")
        print("teamkey: \(p.keyPrimaryText)\(p.keySecondaryText.map { " \($0)" } ?? "")")
        print("system proxy: \(model.systemProxy.isEnabled ? model.systemProxy.summary : "off")")
        print("tun conflict: \(model.tunConflict ?? "none")")
        print("proxy backup present: \(model.hasProxyBackup)")
        exit(0)
    }

    /// Live upper-half check for the Air: prints only ip/loc and the verdict
    /// (no teamkey material). Exit 0 only when the trace passes.
    private static func claudeTrace(expected: String?) {
        final class ResultBox { var snapshot: ClaudeTrace.Snapshot?; var verdict: ClaudeTrace.Verdict? }
        let box = ResultBox()
        let sem = DispatchSemaphore(value: 0)
        Task {
            let r = await ClaudeTrace.live(expectedIP: expected)
            box.snapshot = r.snapshot
            box.verdict = r.verdict
            sem.signal()
        }
        sem.wait()
        print("url: \(ClaudeTrace.urlString)")
        print("ip=\(box.snapshot?.ip ?? "?") loc=\(box.snapshot?.loc ?? "?") expected=\(expected ?? "-")")
        let verdict = box.verdict ?? .unavailable("no result")
        print("verdict: \(verdict.reason)")
        exit(verdict.isOk ? 0 : 1)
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
            let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) ?? "en0"
            let yaml = try ConfigBuilder.tunConfig(tk, physInterface: phys)
            print("tun config: generated \(yaml.count) bytes, \(yaml.split(separator: "\n").count) lines (physical interface \(phys))")
            let tmp = Env.runtimeDir.appendingPathComponent("selftest-runtime.yaml")
            try FileManager.default.createDirectory(at: Env.validateDir, withIntermediateDirectories: true)
            try? FileManager.default.removeItem(at: tmp)
            try yaml.data(using: .utf8)?.write(to: tmp)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
            let r = Shell.run(Env.mihomoPath.path, ["-t", "-d", Env.validateDir.path, "-f", tmp.path])
            print("mihomo -t: \(r.status == 0 ? "PASS" : "FAIL")")
            if r.status != 0 { print(r.output) }
            let snifferFields = ["udp: true", "sniffer:", "force-dns-mapping: true", "parse-pure-ip: true",
                                 "override-destination: true", "TLS:", "HTTP:", "QUIC:",
                                 "ports: [443]", "ports: [80]"]
            let missingSniffer = snifferFields.filter { !yaml.contains($0) }
            let sniffer = missingSniffer.isEmpty
            let snifferDetail = sniffer
                ? "PASS (TLS 443 / HTTP 80 / QUIC 443, force-dns-mapping, parse-pure-ip, override-destination)"
                : "FAIL (missing " + missingSniffer.joined(separator: ", ") + ")"
            print("sniffer: " + snifferDetail)
            let rules = rulesSelftest(yaml, domains: tk.constraints.claudeDomains)
            print(rules.message)
            try? FileManager.default.removeItem(at: tmp)
            let bound = yaml.contains("interface-name: \"\(phys)\"")
                && yaml.contains("auto-detect-interface: false")
            print("dns/proxy interface binding: \(bound ? "PASS (\(phys))" : "FAIL (missing interface-name/auto-detect-interface)")")
            // 0.2.6: mihomo's auto-route owns 0/1 + 128/1; start-mihomo.sh
            // waits for the lookup, then adds the /32 host routes with -ifscope.
            let autoRouteOn = yaml.range(of: "auto-route: true") != nil
            print("tun auto-route: \(autoRouteOn ? "PASS (mihomo owns 0/1 + 128/1; script checks the gateway, then verifies ordinary and interface-bound DNS/proxy routes)" : "FAIL (auto-route must be true)")")
            if r.status != 0 || !sniffer || !rules.ok || !bound || !autoRouteOn { exit(1) }
        } catch {
            print("teamkey: FAIL — \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
            exit(1)
        }
    }

    /// Write the exact TUN config the app would use (600), for inspection and
    /// for feeding the shell script's host-route parser on a real machine.
    private static func genTunConfig(out: String, teamkeyPath: String) {
        do {
            let tk = try TeamKeyReader.load(path: URL(fileURLWithPath: teamkeyPath))
            let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) ?? "en0"
            let yaml = try ConfigBuilder.tunConfig(tk, physInterface: phys)
            try yaml.data(using: .utf8)?.write(to: URL(fileURLWithPath: out))
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: out)
            print("wrote tun config (mode 600) for physical interface \(phys)")
        } catch {
            print("FAIL: \((error as? LocalizedError)?.errorDescription ?? "\(error)")")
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

    /// No-admin quick check. Exit 0 only when the probe through the local mixed
    /// proxy returns exactly `expected_exit_ip`.
    private static func corePathCheck(teamkeyPath: String) {
        let result = CorePathCheck.run(teamkeyPath: teamkeyPath) { print($0); fflush(stdout) }
        exit(result.passed ? 0 : (CorePathCheck.interrupted ? 130 : 1))
    }

    /// 0.2.5/0.2.6 preflight the owner can run before clicking 「连接」: is the
    /// system resolver actually answering, is Tailscale DNS bypassing the TUN,
    /// and is the old ClaudeGuard service still loaded? Read-only.
    /// Exit 0 = resolvable and no Tailscale default-resolver override.
    static func dnsCheck() -> Int32 {
        let iface = TunProbe.defaultInterface()
        print("physical default interface: \(iface ?? "none")")
        var service: String?
        if let iface, let mapped = DNSProbe.service(for: iface) { service = mapped }
        print("network service: \(service ?? "unknown (cannot map the default interface)")")
        if let service {
            let dns = DNSProbe.serviceDNS(service)
            print("service DNS: \(dns.isEmpty ? "Empty (DHCP/Tailscale)" : dns.joined(separator: ", "))")
        }
        let defaults = DNSProbe.defaultResolvers()
        print("default resolvers: \(defaults.isEmpty ? "none (cannot read scutil --dns)" : defaults.joined(separator: ", "))")
        let all = DNSProbe.allResolvers()
        print("all resolvers seen: \(all.isEmpty ? "none" : all.joined(separator: ", "))")
        let override = DNSProbe.tailscaleOverridesDefault()
        if override {
            print("tailscale DNS override: YES — 100.100.100.100 是默认 resolver，会绕过 TUN")
            print("  fix: 临时关闭 Tailscale DNS（tailscale set --accept-dns=false），或把 \(service ?? "Wi-Fi") 的 DNS 设为 223.5.5.5/119.29.29.29")
            print("  0.2.6 不会修改 Tailscale 配置，只提示")
        } else if DNSProbe.tailscalePresent() {
            print("tailscale DNS override: NO（Tailscale 只提供 ts.net supplemental resolver，未接管默认解析）")
        } else {
            print("tailscale DNS override: NO（未检测到 100.100.100.100）")
        }
        if let legacy = DNSProbe.legacyServiceWarning() {
            print("legacy service: \(legacy)")
        } else {
            print("legacy service: none")
        }
        let host = "ipinfo.io"
        let ips = DNSProbe.resolve(host)
        print("resolve \(host): \(ips.isEmpty ? "FAIL" : ips.joined(separator: ", "))")
        if ips.isEmpty {
            print("FAIL: 系统 resolver 解析不了 \(host)；先 flush DNS / 关 Tailscale DNS / 设 Wi-Fi DNS，再点连接")
            return 4
        }
        if override {
            print("WARN: 能解析，但 Tailscale 的 100.100.100.100 仍是默认 resolver；其上游不可达时会 SERVFAIL（Air 0.2.4）")
            return 4
        }
        if defaults.isEmpty {
            print("FAIL: 读不到 scutil --dns 的默认 resolver；无法确认系统解析是否健康")
            return 4
        }
        print("OK: 系统 resolver 正常应答，Tailscale DNS 未接管默认解析")
        return 0
    }
}
#endif

#if AGENT_CLI || MENU036_TEST
// Check the generated YAML independently of rulesBlock. The rules list is the final section.
func rulesSelftest(_ yaml: String, domains: [String]) -> (ok: Bool, message: String) {
    let lines = yaml.split(separator: "\n")
    let headers = lines.indices.filter { lines[$0] == "rules:" }
    guard headers.count == 1, let header = headers.first else {
        return (false, "rules: FAIL (expected one rules section)")
    }
    let actual = lines[(header + 1)...]
    var seen = Set<String>()
    let suffixes = (domains + ConfigBuilder.extraProxyDomains).filter { seen.insert($0).inserted }
    let expected = ["  - IP-CIDR6,::/0,REJECT,no-resolve"]
        + suffixes.map { "  - DOMAIN-SUFFIX,\($0),PROXY" }
        + ["  - IP-CIDR,160.79.104.0/23,PROXY,no-resolve",
           "  - AND,((IP-CIDR,117.131.35.214/32,no-resolve),(DST-PORT,80/443),(NOT,((DOMAIN-REGEX,.+)))),PROXY",
           "  - MATCH,DIRECT"]
    guard actual.count == expected.count else {
        return (false, "rules: FAIL (expected \(expected.count) rules, got \(actual.count))")
    }
    for (index, pair) in zip(actual, expected).enumerated() where pair.0 != pair.1 {
        return (false, "rules: FAIL (unexpected rule at position \(index + 1))")
    }
    return (true, "rules: PASS (\(suffixes.count) unique suffixes before IPv4 fallbacks and MATCH,DIRECT)")
}

/// Built-in test for the 0.2.4 session-scoped system-proxy backup. No real
/// network service is touched: every networksetup call goes to a shell stub that
/// only records its arguments.
enum ProxyBackupSessionTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("claude-guard-proxy-test-\(getpid())", isDirectory: true)
        try? FileManager.default.removeItem(at: dir)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            print("FAIL: cannot create \(dir.path)")
            return 1
        }
        defer { try? FileManager.default.removeItem(at: dir) }

        let callLog = dir.appendingPathComponent("networksetup.calls")
        let stub = dir.appendingPathComponent("networksetup")
        let script = """
        #!/bin/sh
        printf '%s\n' "$*" >> "\(callLog.path)"
        case "$1" in
          -listallnetworkservices) printf 'An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n' ;;
          -getwebproxy|-getsecurewebproxy)
            if [ -f "\(dir.path)/restored" ]; then
              printf 'Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n'
            else
              printf 'Enabled: No\nServer: \nPort: 0\n'
            fi ;;
          -getsocksfirewallproxy) printf 'Enabled: No\nServer: \nPort: 0\n' ;;
          -getautoproxyurl) printf 'URL: (null)\nEnabled: No\n' ;;
        esac
        exit 0
        """
        do {
            try script.data(using: .utf8)?.write(to: stub)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stub.path)
        } catch {
            print("FAIL: cannot create networksetup stub")
            return 1
        }
        SystemProxyControl.networksetup = stub.path

        func calls() -> String {
            (try? String(contentsOf: callLog, encoding: .utf8)) ?? ""
        }
        func resetCalls() { try? FileManager.default.removeItem(at: callLog) }

        let entryOff = ProxyBackup.Entry(enabled: false, server: "", port: 0)
        let entryOn = ProxyBackup.Entry(enabled: true, server: "127.0.0.1", port: 7890)
        func service(https: ProxyBackup.Entry) -> ProxyBackup.Service {
            ProxyBackup.Service(http: https, https: https, socks: entryOff,
                                pacURL: nil, autoDiscoveryOn: false)
        }
        func writeBackup(_ url: URL, session: String?, createdAt: String?) {
            let b = ProxyBackup(session: session, createdAt: createdAt,
                                services: ["Wi-Fi": service(https: entryOn)])
            try? SystemProxyControl.write(b, to: url)
        }
        let fresh = SessionClock.stamp()

        // 1) 0.2.3 file (no session): never applied, even by the CLI.
        let legacy = dir.appendingPathComponent("legacy.json")
        writeBackup(legacy, session: nil, createdAt: nil)
        resetCalls()
        let legacyErr = SystemProxyControl.restore(expectedSession: nil, at: legacy)
        check("legacy backup without session is refused", legacyErr != nil, legacyErr ?? "applied!")
        check("legacy backup made no networksetup call", calls().isEmpty)
        check("legacy backup file is left for inspection",
              FileManager.default.fileExists(atPath: legacy.path))

        // 2) Old timestamp (the 12-13 file).
        let old = dir.appendingPathComponent("old.json")
        writeBackup(old, session: "s-old", createdAt: "2026-12-13T00:00:00Z")
        resetCalls()
        let oldErr = SystemProxyControl.restore(expectedSession: nil, at: old)
        check("expired session backup is refused", oldErr != nil, oldErr ?? "applied!")
        check("expired backup made no networksetup call", calls().isEmpty)

        // 3) Fresh but another session: refused.
        let cur = dir.appendingPathComponent("cur.json")
        writeBackup(cur, session: "s-current", createdAt: fresh)
        resetCalls()
        let mismatch = SystemProxyControl.restore(expectedSession: "s-other", at: cur)
        check("other session's backup is refused", mismatch != nil, mismatch ?? "applied!")
        check("session mismatch made no networksetup call", calls().isEmpty)

        // 4) Current session: applied, then the file is deleted.
        resetCalls()
        let incomplete = SystemProxyControl.restore(expectedSession: "s-current", at: cur)
        check("silent restore failure keeps backup", incomplete != nil && SystemProxyControl.load(at: cur) != nil)
        _ = FileManager.default.createFile(atPath: dir.appendingPathComponent("restored").path, contents: nil)
        resetCalls()
        let okErr = SystemProxyControl.restore(expectedSession: "s-current", at: cur)
        let applied = calls()
        check("current session restores", okErr == nil, okErr ?? "")
        check("restore applies HTTPS proxy on 127.0.0.1:7890",
              applied.contains("-setsecurewebproxy Wi-Fi 127.0.0.1 7890")
              && applied.contains("-setsecurewebproxystate Wi-Fi on"), applied)
        check("restore deletes the backup file",
              !FileManager.default.fileExists(atPath: cur.path))

        try? FileManager.default.removeItem(at: dir.appendingPathComponent("restored"))
        // 5) An all-off snapshot is still written, with a session.
        let allOff = dir.appendingPathComponent("alloff.json")
        let off = SystemProxyControl.disable(to: allOff)
        let decoded = SystemProxyControl.load(at: allOff)
        check("disable() writes a snapshot even when the proxy is off", off.session != nil,
              off.error ?? "")
        check("snapshot carries a session and timestamp",
              decoded?.session != nil && decoded?.createdAt != nil)
        check("all-off snapshot is usable", SystemProxyControl.validity(at: allOff).isUsable)

        // 6) Quarantine renames a legacy file; it is never applied.
        let staleFile = dir.appendingPathComponent("stale.json")
        writeBackup(staleFile, session: nil, createdAt: nil)
        resetCalls()
        let q = SystemProxyControl.quarantineStale(at: staleFile)
        check("stale backup is quarantined", !q.usable && q.note != nil)
        check("quarantined file renamed to .stale",
              !FileManager.default.fileExists(atPath: staleFile.path)
              && FileManager.default.fileExists(atPath: staleFile.path + ".stale"))
        check("quarantine made no networksetup call", calls().isEmpty)

        print("proxy backup session: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

// MARK: - App lifecycle

/// 0.2.7: parser/decision tests for Claude's upper-half trace. The Air shape is
/// the one that got past 0.2.6: ipinfo returned the team exit while the trace
/// said ip=117.131.35.214 loc=CN.
enum ClaudeTraceTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        let ipv6 = ClaudeTrace.evaluate("ip=2408:820c::1\nloc=CN\n", expectedIP: "198.51.100.218")
        if case .leaked = ipv6 { check("IPv6 CN fails", true) }
        else { check("IPv6 CN fails", false) }
        let lookup = "  interface: utun13\n  flags: <UP,REJECT,STATIC>"
        check("IPv6 reject", TunProbe.rejectsIPv6(lookup, on: "utun13"))
        check("IPv6 foreign", !TunProbe.rejectsIPv6(lookup, on: "utun12"))
        check("IPv6 no reject", !TunProbe.rejectsIPv6("interface: utun13", on: "utun13"))
        let okBody = """
        fl=abc123
        h=claude.ai
        ip=198.51.100.218
        ts=1765700000.000
        visit_scheme=https
        uag=claude-guard-mvp
        colo=SIN
        sliver=none
        http=http/2
        loc=SG
        tls=TLSv1.3
        sni=plaintext
        warp=off
        gateway=off
        rbi=off
        kex=X25519
        """
        let airBody = """
        fl=air
        h=claude.ai
        ip=117.131.35.214
        ts=1765690000.000
        visit_scheme=https
        loc=CN
        colo=HKG
        """
        check("parse ip and loc", ClaudeTrace.parse(okBody) == ClaudeTrace.Snapshot(ip: "198.51.100.218", loc: "SG"))
        check("CRLF and spaces are accepted",
              ClaudeTrace.parse("ip = 198.51.100.218\r\nloc =sg \r\n")
              == ClaudeTrace.Snapshot(ip: "198.51.100.218", loc: "sg"))
        check("missing loc stays nil", ClaudeTrace.parse("ip=1.2.3.4") == ClaudeTrace.Snapshot(ip: "1.2.3.4", loc: nil))
        check("unknown keys are ignored", ClaudeTrace.parse("gateway=off\nwarp=off\n").ip == nil)

        if case .ok = ClaudeTrace.evaluate(okBody, expectedIP: "198.51.100.218") {
            check("team exit + non-CN passes", true)
        } else {
            check("team exit + non-CN passes", false, "got \(ClaudeTrace.evaluate(okBody, expectedIP: "198.51.100.218"))")
        }
        check("CN without IP is a leak", ClaudeTrace.evaluate("loc=CN", expectedIP: nil).isLeaked)
        let airVerdict = ClaudeTrace.evaluate(airBody, expectedIP: "198.51.100.218")
        if case .leaked(let why) = airVerdict {
            check("Air CN trace is a leak", why.contains("loc=CN") && why.contains("upper-half/Claude 泄漏"), why)
        } else {
            check("Air CN trace is a leak", false, "got \(airVerdict)")
        }
        let otherExit = ClaudeTrace.evaluate("ip=103.135.100.189\nloc=SG\n", expectedIP: "198.51.100.218")
        if case .leaked(let why) = otherExit {
            check("system-proxy IP (103.135.100.189) is a leak", why.contains("≠ 期望"), why)
        } else {
            check("system-proxy IP (103.135.100.189) is a leak", false, "got \(otherExit)")
        }
        if case .unavailable = ClaudeTrace.evaluate(nil, expectedIP: "198.51.100.218") {
            check("no response is unavailable", true)
        } else {
            check("no response is unavailable", false)
        }
        if case .unavailable = ClaudeTrace.evaluate("fl=x\n", expectedIP: "198.51.100.218") {
            check("missing ip is unavailable", true)
        } else {
            check("missing ip is unavailable", false)
        }
        if case .unavailable = ClaudeTrace.evaluate("ip=198.51.100.218\n", expectedIP: "198.51.100.218") {
            check("missing loc is unavailable", true)
        } else {
            check("missing loc is unavailable", false)
        }
        if case .leaked = ClaudeTrace.evaluate("ip=1.2.3.4\nloc=SG\n", expectedIP: nil) {
            check("no expected exit: enforce team IP", true)
        } else {
            check("no expected exit: enforce team IP", false)
        }
        check("non-SG with correct IP fails", !ClaudeTrace.evaluate("ip=198.51.100.218\nloc=US\n", expectedIP: nil).isOk)
        // A trace with no expected IP still refuses CN and HK.
        if case .leaked = ClaudeTrace.evaluate(airBody, expectedIP: nil) {
            check("CN is refused without an expected exit", true)
        } else {
            check("CN is refused without an expected exit", false)
        }
        let hkBody = "ip=103.135.100.189\nloc=HK\n"
        if case .leaked(let why) = ClaudeTrace.evaluate(hkBody, expectedIP: nil) {
            check("HK is refused without an expected exit", why.contains("loc=HK"), why)
        } else {
            check("HK is refused without an expected exit", false)
        }
        if case .leaked(let why) = ClaudeTrace.evaluate(hkBody, expectedIP: "198.51.100.218") {
            check("HK exit is a leak with the team exit configured", why.contains("loc=HK"), why)
        } else {
            check("HK exit is a leak with the team exit configured", false)
        }

        print("claude trace: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

/// 0.2.7: the pure decision behind the 60 s connect window. The cases are the
/// Air observations: routes that were correct at start, a 128/1 that moved to
/// en0, and a Claude trace that reported CN while ipinfo still passed.
enum ConnectGuardTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        let expected = "198.51.100.218"
        let connected = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "utun13",
                                                 exitIP: expected, expectedIP: expected, trace: .ok)
        check("both halves TUN + expected ip + trace → connected", connected == .connected, "\(connected)")

        let upperMoved = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "en0",
                                                  exitIP: expected, expectedIP: expected, trace: .ok)
        if case .leaked(let why) = upperMoved {
            check("128/1 moved to en0 is a leak", why.contains("128/1") && why.contains("upper-half/Claude"), why)
        } else {
            check("128/1 moved to en0 is a leak", false, "\(upperMoved)")
        }

        let lowerMoved = ConnectVerifier.evaluate(tun: "utun13", lower: "en0", mid: "utun13", upper: "utun13",
                                                  exitIP: expected, expectedIP: expected, trace: .ok)
        if case .leaked(let why) = lowerMoved {
            check("0/1 moved to en0 is a leak", why.contains("0/1"), why)
        } else {
            check("0/1 moved to en0 is a leak", false, "\(lowerMoved)")
        }

        let midMoved = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "en0", upper: "utun13",
                                                exitIP: expected, expectedIP: expected, trace: .ok)
        if case .leaked(let why) = midMoved {
            check("64/2 moved to en0 is a leak", why.contains("64/2") && why.contains("64–127"), why)
        } else {
            check("64/2 moved to en0 is a leak", false, "\(midMoved)")
        }

        let noTun = ConnectVerifier.evaluate(tun: nil, lower: "en0", mid: "en0", upper: "en0",
                                             exitIP: nil, expectedIP: expected, trace: nil)
        if case .leaked = noTun {
            check("a vanished TUN is a leak", true)
        } else {
            check("a vanished TUN is a leak", false, "\(noTun)")
        }

        let cnTrace = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "utun13",
                                               exitIP: expected, expectedIP: expected,
                                               trace: .leaked("upper-half/Claude 泄漏：Claude trace loc=CN"))
        if case .leaked(let why) = cnTrace {
            check("CN trace is a leak even with the right ipinfo", why.contains("loc=CN"), why)
        } else {
            check("CN trace is a leak even with the right ipinfo", false, "\(cnTrace)")
        }

        let waitingTrace = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "utun13",
                                                    exitIP: expected, expectedIP: expected,
                                                    trace: .unavailable("无响应"))
        if case .waiting = waitingTrace {
            check("an unavailable trace keeps polling", true)
        } else {
            check("an unavailable trace keeps polling", false, "\(waitingTrace)")
        }

        let waitingIP = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "utun13",
                                                 exitIP: "1.2.3.4", expectedIP: expected, trace: .ok)
        if case .waiting(let why) = waitingIP {
            check("a wrong ipinfo exit keeps polling", why.contains("1.2.3.4"), why)
        } else {
            check("a wrong ipinfo exit keeps polling", false, "\(waitingIP)")
        }

        let waitingExit = ConnectVerifier.evaluate(tun: "utun13", lower: "utun13", mid: "utun13", upper: "utun13",
                                                   exitIP: nil, expectedIP: expected, trace: .ok)
        if case .waiting = waitingExit {
            check("no ipinfo answer yet keeps polling", true)
        } else {
            check("no ipinfo answer yet keeps polling", false, "\(waitingExit)")
        }

        print("connect guard: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

/// 0.2.7: the real proxy flow against a stateful networksetup stub:
/// all-off before connect → still all-off after restore; 7890 on before
/// connect → 7890 back after restore; a fresh `beginSession` overwrites an
/// older file, so an adopted file can never become the connect backup.
enum ProxySessionFlowTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("claude-guard-proxy-flow-\(getpid())", isDirectory: true)
        try? FileManager.default.removeItem(at: dir)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            print("FAIL: cannot create \(dir.path)")
            return 1
        }
        defer { try? FileManager.default.removeItem(at: dir) }

        let stateURL = dir.appendingPathComponent("state.json")
        let stub = dir.appendingPathComponent("networksetup")
        let stubBody = #"""
        #!/usr/bin/env python3
        import json, os, sys
        state_path = "\#(stateURL.path)"
        try:
            with open(state_path) as f: state = json.load(f)
        except Exception:
            state = {"services": {"Wi-Fi": {
                "http": {"enabled": False, "server": "", "port": 0},
                "https": {"enabled": False, "server": "", "port": 0},
                "socks": {"enabled": False, "server": "", "port": 0},
                "pac": "", "auto": False}}}
        services = state["services"]
        args = sys.argv[1:]
        if not args: sys.exit(2)
        cmd = args[0]

        def save():
            with open(state_path, "w") as f: json.dump(state, f)

        def entry(name):
            return services[name]

        def print_entry(e):
            print("Enabled: " + ("Yes" if e["enabled"] else "No"))
            print("Server: " + e["server"])
            print("Port: %d" % e["port"])

        if cmd == "-listallnetworkservices":
            print("An asterisk (*) denotes that a network service is disabled.")
            for name in services: print(name)
            sys.exit(0)
        if cmd in ("-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"):
            key = {"-getwebproxy": "http", "-getsecurewebproxy": "https",
                   "-getsocksfirewallproxy": "socks"}[cmd]
            print_entry(entry(args[1])[key]); sys.exit(0)
        if cmd == "-getautoproxyurl":
            svc = entry(args[1])
            print("URL: " + (svc["pac"] if svc["pac"] else "(null)"))
            print("Enabled: " + ("Yes" if svc["auto"] else "No"))
            sys.exit(0)
        if cmd in ("-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy"):
            key = {"-setwebproxy": "http", "-setsecurewebproxy": "https",
                   "-setsocksfirewallproxy": "socks"}[cmd]
            e = entry(args[1])[key]
            e["server"] = args[2]; e["port"] = int(args[3]); e["enabled"] = True
            save(); sys.exit(0)
        if cmd in ("-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"):
            key = {"-setwebproxystate": "http", "-setsecurewebproxystate": "https",
                   "-setsocksfirewallproxystate": "socks"}[cmd]
            entry(args[1])[key]["enabled"] = (args[2] == "on")
            save(); sys.exit(0)
        if cmd == "-setproxyautodiscovery":
            entry(args[1])["auto"] = (args[2] == "on"); save(); sys.exit(0)
        if cmd == "-setproxyautoconfigurl":
            entry(args[1])["pac"] = args[2]; save(); sys.exit(0)
        sys.exit(2)
        """#
        do {
            try stubBody.data(using: .utf8)?.write(to: stub)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: stub.path)
        } catch {
            print("FAIL: cannot create networksetup stub")
            return 1
        }
        SystemProxyControl.networksetup = stub.path

        func writeState(httpsEnabled: Bool) {
            let state: [String: Any] = ["services": ["Wi-Fi": [
                "http": ["enabled": httpsEnabled, "server": "127.0.0.1", "port": 7890],
                "https": ["enabled": httpsEnabled,
                          "server": httpsEnabled ? "127.0.0.1" : "",
                          "port": httpsEnabled ? 7890 : 0],
                "socks": ["enabled": httpsEnabled, "server": "127.0.0.1", "port": 7890],
                "pac": "", "auto": false,
            ]]]
            let data = try! JSONSerialization.data(withJSONObject: state, options: [.sortedKeys])
            try! data.write(to: stateURL)
        }
        func service(httpsEnabled: Bool) -> ProxyBackup.Service {
            let on = ProxyBackup.Entry(enabled: true, server: "127.0.0.1", port: 7890)
            let off = ProxyBackup.Entry(enabled: false, server: "", port: 0)
            return ProxyBackup.Service(http: off, https: httpsEnabled ? on : off, socks: off,
                                       pacURL: nil, autoDiscoveryOn: false)
        }
        func writeOld(_ url: URL, session: String, httpsEnabled: Bool) {
            let backup = ProxyBackup(session: session, createdAt: SessionClock.stamp(),
                                     services: ["Wi-Fi": service(httpsEnabled: httpsEnabled)])
            try? SystemProxyControl.write(backup, to: url)
        }

        // ---- A: pre-connect all off → connect → disconnect → still all off
        writeState(httpsEnabled: false)
        let fileA = dir.appendingPathComponent("a.json")
        let a = SystemProxyControl.beginSession(to: fileA)
        check("A: beginSession writes a snapshot", a.error == nil, a.error ?? "")
        check("A: pre-connect snapshot is all off", !SystemProxyControl.isEnabled(a.backup))
        check("A: file exists before any change", FileManager.default.fileExists(atPath: fileA.path))
        check("A: applying off works", SystemProxyControl.applySessionOff(session: a.session, to: fileA) == nil)
        check("A: every service is off during the session", !SystemProxyControl.anyEnabled())
        check("A: restore deletes the file",
              SystemProxyControl.restore(expectedSession: a.session, at: fileA) == nil
              && !FileManager.default.fileExists(atPath: fileA.path))
        check("A: disconnect leaves every service off", !SystemProxyControl.anyEnabled())

        // ---- B: pre-connect 7890 → connect → disconnect → 7890 restored
        writeState(httpsEnabled: true)
        let fileB = dir.appendingPathComponent("b.json")
        let b = SystemProxyControl.beginSession(to: fileB)
        check("B: snapshot records the live 7890 state",
              SystemProxyControl.isEnabled(b.backup)
              && SystemProxyControl.enabledSummary(b.backup).contains("127.0.0.1:7890"),
              SystemProxyControl.enabledSummary(b.backup))
        let storedB = SystemProxyControl.load(at: fileB)
        check("B: snapshot file is written before the change",
              storedB?.services["Wi-Fi"]?.https.enabled == true
              && storedB?.services["Wi-Fi"]?.https.port == 7890,
              "\(String(describing: storedB?.services["Wi-Fi"]?.https))")
        check("B: applying off works", SystemProxyControl.applySessionOff(session: b.session, to: fileB) == nil)
        check("B: all services off during the session", !SystemProxyControl.anyEnabled())
        let restoredB = SystemProxyControl.restore(expectedSession: b.session, at: fileB)
        check("B: restore succeeds", restoredB == nil, restoredB ?? "")
        let afterB = SystemProxyControl.snapshot()
        check("B: 7890 is back on Wi-Fi",
              afterB.services["Wi-Fi"]?.https.enabled == true
              && afterB.services["Wi-Fi"]?.https.server == "127.0.0.1"
              && afterB.services["Wi-Fi"]?.https.port == 7890,
              "\(String(describing: afterB.services["Wi-Fi"]?.https))")

        if let wifi = afterB.services["Wi-Fi"] {
            check("B: HTTP/HTTPS/SOCKS ON 7890 and PAC OFF",
                  [wifi.http, wifi.https, wifi.socks].allSatisfy {
                      $0.enabled && $0.server == "127.0.0.1" && $0.port == 7890
                  } && !wifi.autoDiscoveryOn && wifi.pacURL == nil)
        } else { check("B: Wi-Fi missing", false) }

        // ---- C: an old file is overwritten, never reused by beginSession
        writeState(httpsEnabled: false)
        let fileC = dir.appendingPathComponent("c.json")
        writeOld(fileC, session: "old-session", httpsEnabled: true)
        let c = SystemProxyControl.beginSession(to: fileC)
        let storedC = SystemProxyControl.load(at: fileC)
        check("C: beginSession creates a new session", c.session != "old-session")
        check("C: the old 7890 snapshot is replaced by the live all-off state",
              storedC?.session == c.session
              && storedC?.services["Wi-Fi"]?.https.enabled == false,
              "\(String(describing: storedC))")

        // ---- D: manual close reuses the pre-close snapshot (the 7890 state)
        writeState(httpsEnabled: true)
        let fileD = dir.appendingPathComponent("d.json")
        let d = SystemProxyControl.beginSession(to: fileD)
        let disabled = SystemProxyControl.disable(reusing: d.session, to: fileD)
        check("D: manual disable keeps the pre-close snapshot",
              disabled.error == nil
              && SystemProxyControl.load(at: fileD)?.services["Wi-Fi"]?.https.port == 7890,
              String(describing: SystemProxyControl.load(at: fileD)?.services["Wi-Fi"]?.https))
        let dBack = SystemProxyControl.restore(expectedSession: d.session, at: fileD)
        check("D: restore brings 7890 back", dBack == nil && SystemProxyControl.anyEnabled(), dBack ?? "")

        print("proxy session flow: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

/// Built-in test for the 0.2.5 start-failure message. osascript wraps the
/// helper's stderr in an "execution error: … (16)" line; the owner needs the
/// script's own ERROR text (the Air showed only 「启动 mihomo 失败」).
enum ScriptFailureTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ output: String, _ expected: String) {
            let got = ScriptFailure.detail(from: output)
            if got == expected {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name) — got \"\(got)\", expected \"\(expected)\"")
            }
        }

        check("osascript location prefix and exit suffix",
              "0:137: execution error: ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0 (16)\n",
              "ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0")
        check("plain execution error wrapper",
              "execution error: ERROR: mihomo config validation failed (14)\n",
              "ERROR: mihomo config validation failed")
        check("multi-line output prefers the ERROR line",
              "[start 13:11:02] physical default: en0 via 10.26.0.1\n"
              + "ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0\n"
              + "[mihomo.log tail]\n",
              "ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0")
        check("message without an ERROR: prefix",
              "execution error: route lookup for 1.1.1.1 uses en0, expected utun11 (16)",
              "route lookup for 1.1.1.1 uses en0, expected utun11")
        check("empty output",
              "  \n",
              "脚本没有输出原因")

        print("script failure message: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

// MARK: - App lifecycle

/// Built-in tests for the 0.2.5 preflight parsers, using the two `scutil --dns`
/// shapes seen in the field: Tailscale as the default resolver (Air, bypasses the
/// TUN) and Tailscale as a supplemental ts.net resolver (harmless).
enum PreflightTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        let air = """
        DNS configuration

        resolver #1
          nameserver[0] : 100.100.100.100
          nameserver[1] : fd7a:115c:a1e0::53
          flags    : Request A records, Request AAAA records
          reach    : 0x00000003 (Reachable,Transient Connection)
          order    : 101200

        resolver #2
          nameserver[0] : 223.5.5.5
          flags    : Request A records
          order    : 200000

        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 223.5.5.5
          if_index : 17 (en0)
          flags    : Scoped, Request A records
        """
        let airBlocks = DNSProbe.parseResolvers(air)
        check("Air shape parses three resolver blocks", airBlocks.count == 3, "got \(airBlocks.count)")
        check("Air shape: Tailscale overrides the default resolver",
              DNSProbe.tailscaleOverrides(airBlocks))
        check("Air shape: Tailscale is the first default resolver",
              DNSProbe.defaults(from: airBlocks).first == "100.100.100.100",
              DNSProbe.defaults(from: airBlocks).joined(separator: ","))

        let supplemental = """
        DNS configuration

        resolver #1
          search domain[0] : taild8267c.ts.net
          nameserver[0] : 100.100.100.100
          if_index : 32 (utun7)
          flags    : Supplemental, Request A records

        resolver #2
          nameserver[0] : 223.5.5.5
          nameserver[1] : 223.6.6.6
          flags    : Request A records

        DNS configuration (for scoped queries)

        resolver #1
          nameserver[0] : 100.100.100.100
          if_index : 32 (utun7)
          flags    : Scoped, Request A records
        """
        let supplementalBlocks = DNSProbe.parseResolvers(supplemental)
        check("supplemental/scoped Tailscale does not override",
              !DNSProbe.tailscaleOverrides(supplementalBlocks))
        check("supplemental shape: default resolver is the Wi-Fi DNS",
              DNSProbe.defaults(from: supplementalBlocks) == ["223.5.5.5", "223.6.6.6"],
              DNSProbe.defaults(from: supplementalBlocks).joined(separator: ","))

        let domainScoped = """
        resolver #1
          domain   : taild8267c.ts.net.
          nameserver[0] : 100.100.100.100
          flags    : Request A records

        resolver #2
          nameserver[0] : 223.5.5.5
          flags    : Request A records
        """
        check("domain-scoped Tailscale does not override",
              !DNSProbe.tailscaleOverrides(DNSProbe.parseResolvers(domainScoped)))
        check("empty scutil output never claims an override",
              !DNSProbe.tailscaleOverrides(DNSProbe.parseResolvers("")))

        // 0.2.6: a booted-out LaunchDaemon keeps its plist. Only launchd's own
        // system-domain state and a live process may produce a warning.
        check("plist present but booted out: no legacy warning",
              DNSProbe.legacyServiceWarning(pids: [], launchdLoaded: false, plistExists: true) == nil)
        check("launchd still lists the label: warns without a pid",
              DNSProbe.legacyServiceWarning(pids: [], launchdLoaded: true, plistExists: true) != nil)
        check("live process without launchd: warns",
              DNSProbe.legacyServiceWarning(pids: [549], launchdLoaded: false, plistExists: false) != nil)

        // 0.2.7/0.2.9: netstat prints short forms (0/1, 64.0/2, 128.0/1);
        // /1 and /2 must normalize, and anything longer must not look like one.
        check("0/1 normalizes", TunProbe.normalShortPrefix("0/1") == "0.0.0.0/1")
        check("64.0/2 normalizes", TunProbe.normalShortPrefix("64.0/2") == "64.0.0.0/2")
        check("64/2 normalizes", TunProbe.normalShortPrefix("64/2") == "64.0.0.0/2")
        check("128.0/1 normalizes", TunProbe.normalShortPrefix("128.0/1") == "128.0.0.0/1")
        check("long 128.0.0.0/1 normalizes", TunProbe.normalShortPrefix("128.0.0.0/1") == "128.0.0.0/1")
        check("192.0/2 normalizes", TunProbe.normalShortPrefix("192.0/2") == "192.0.0.0/2")
        check("a /24 is not a short prefix", TunProbe.normalShortPrefix("128.0.0.0/24") == nil)
        check("a /3 is not a short prefix", TunProbe.normalShortPrefix("16.0.0.0/3") == nil)
        check("64/2 range hint", TunProbe.shortPrefixRange("64.0.0.0/2") == "64–127")

        print("preflight parsers: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}

/// Built-in tests for the 3.x UX state machine, priority order, verbatim copy,
/// TeamKey expiration boundaries, and Diagnostics redaction.
enum UIStateMachineTest {
    static func run() -> Int32 {
        var passed = 0
        var failed = 0
        func check(_ name: String, _ ok: Bool, _ detail: String = "") {
            if ok {
                passed += 1
                print("  PASS  \(name)")
            } else {
                failed += 1
                print("  FAIL  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        func resolve(
            phase: AppModel.Phase = .idle,
            key: TeamKeyStatus = .validUnknownExpiry,
            proxyOn: Bool = false,
            backup: Bool = false,
            proxyRestoreFailed: Bool = false,
            cli: Bool = false,
            foreign: Bool = false,
            conflict: Bool = false,
            legacy: Bool = false,
            tsDNS: Bool = false,
            notice: String? = nil
        ) -> MainWindowPresentation {
            MainWindowPresentation.resolve(
                phase: phase,
                teamKeyStatus: key,
                proxyAnyServiceEnabled: proxyOn,
                hasProxyBackup: backup,
                proxyRestoreFailed: proxyRestoreFailed,
                cliSessionActive: cli,
                hasForeignHalfRoute: foreign,
                hasConflictingTun: conflict,
                hasLegacyServiceWarning: legacy,
                hasTailscaleDNSWarning: tsDNS,
                transientNotice: notice
            )
        }

        // 1) Startup loading: never flashes idle or green.
        let boot = resolve(phase: .checkingStatus, key: .loading)
        check("startup loading shows 正在确认… and disabled CTA",
              boot.icon == .busy && boot.title == "正在确认…" && boot.ctaDisabled && boot.exitText == "正在确认")

        // 2) Clean Idle & Connected match spec verbatim and keep 1 CTA + 2 rows.
        let idle = resolve(phase: .idle, key: .validUnknownExpiry)
        check("clean idle copy matches spec",
              idle.icon == .idle && idle.title == "未连接" && idle.hint == nil
              && idle.exitText == "尚未验证" && idle.keyPrimaryText == "可用"
              && idle.keySecondaryText == "· 有效期未知" && idle.showInlineReplaceKey
              && idle.ctaTitle == "连接" && idle.ctaStyle == .prominent && !idle.showSecondaryRestoreProxy)

        let connSG = resolve(phase: .connected(ip: "198.51.100.218", region: "新加坡"), key: .validUnknownExpiry)
        check("connected SG copy matches spec and omits raw IP",
              connSG.icon == .connected && connSG.title == "已连接" && connSG.hint == nil
              && connSG.exitText == "新加坡 · 已验证" && !connSG.exitText.contains("163.61")
              && connSG.showInlineReplaceKey && connSG.ctaTitle == "断开连接" && connSG.ctaStyle == .secondary)

        let connNoRegion = resolve(phase: .connected(ip: "198.51.100.218", region: nil), key: .validUnknownExpiry)
        check("connected without trusted region shows 已验证",
              connNoRegion.exitText == "已验证")

        // 3) TeamKey states: missing, invalid, unknown expiry, validUntil timezone boundary, expired.
        let missing = resolve(key: .missing)
        check("missing key elevates CTA to 导入 .teamkey… without duplicate inline link",
              missing.title == "未连接" && missing.hint == "请选择团队发给你的密钥文件。"
              && missing.keyPrimaryText == "未导入" && !missing.showInlineReplaceKey
              && missing.ctaTitle == "导入 .teamkey…" && missing.ctaAction == .importTeamKey)

        let invalid = resolve(key: .invalid)
        check("invalid key shows 无法验证 and 导入 .teamkey…",
              invalid.hint == "无法验证这个文件，请重新选择团队提供的密钥。"
              && invalid.keyPrimaryText == "无法验证" && !invalid.showInlineReplaceKey
              && invalid.ctaTitle == "导入 .teamkey…")

        let unknownText = "\(idle.keyPrimaryText) \(idle.keySecondaryText ?? "")"
        check("unknown expiry never claims 未过期",
              unknownText.contains("有效期未知") && !unknownText.contains("未过期"))

        let expired = resolve(key: .expired)
        check("expired key shows 已过期 and 更换密钥…",
              expired.hint == "团队密钥已过期，请向管理员获取新文件。"
              && expired.keyPrimaryText == "已过期" && !expired.showInlineReplaceKey
              && expired.ctaTitle == "更换密钥…")

        let f = ISO8601DateFormatter()
        let beforeBoundary = f.date(from: "2026-12-14T15:59:58Z")! // 23:59:58+08:00
        let atBoundary = f.date(from: "2026-12-14T16:00:00Z")!     // 00:00:00+08:00 next day
        check("timezone expiry 1s before deadline is valid with original TZ date",
              TeamKeyExpiry.evaluate("2026-12-14T23:59:59+08:00", now: beforeBoundary) == .validUntil("2026-12-14"))
        check("timezone expiry at/after deadline is expired",
              TeamKeyExpiry.evaluate("2026-12-14T23:59:59+08:00", now: atBoundary) == .expired)
        check("nil or untrusted expiry without timezone stays validUnknownExpiry",
              TeamKeyExpiry.evaluate(nil, now: beforeBoundary) == .validUnknownExpiry
              && TeamKeyExpiry.evaluate("2026-12-31", now: beforeBoundary) == .validUnknownExpiry)

        // 4) Expired/invalid key must NOT steal Disconnect in connected or recovery states.
        let connExpired = resolve(phase: .connected(ip: "198.51.100.218", region: "新加坡"), key: .expired)
        check("expired key during active session keeps 断开连接",
              connExpired.ctaTitle == "断开连接" && connExpired.ctaAction == .disconnect)
        let recExpired = resolve(phase: .disconnectFailed, key: .expired)
        check("expired key during disconnect failure keeps 重试断开",
              recExpired.ctaTitle == "重试断开" && recExpired.ctaAction == .disconnect)

        // 5) Priority: system proxy + legacy service -> proxy shown first, then recomputes to legacy.
        let proxyAndLegacy = resolve(proxyOn: true, backup: true, legacy: true)
        check("proxy + legacy shows solvable proxy blocker first and retains restore link",
              proxyAndLegacy.ctaTitle == "关闭系统代理"
              && proxyAndLegacy.hint == "系统代理已开启。请先关闭，断开时会尝试恢复。"
              && proxyAndLegacy.showSecondaryRestoreProxy)
        let afterProxyClosed = resolve(proxyOn: false, backup: true, legacy: true)
        check("after proxy closed, recomputes to legacy warning with 连接 CTA",
              afterProxyClosed.ctaTitle == "连接"
              && afterProxyClosed.hint == "旧版服务可能影响连接，请先退出旧版。")

        // 6) Proxy restore failed with vs without usable backup.
        let restoreFailBackup = resolve(backup: true, proxyRestoreFailed: true)
        check("proxy restore failed with backup elevates 恢复系统代理",
              restoreFailBackup.ctaTitle == "恢复系统代理"
              && restoreFailBackup.hint == "连接已断开，系统代理未恢复。请重试恢复。")
        let restoreFailNoBackup = resolve(backup: false, proxyRestoreFailed: true)
        check("proxy restore failed without backup prompts System Settings",
              restoreFailNoBackup.hint == "请在系统设置中检查网络代理。"
              && restoreFailNoBackup.ctaTitle == "连接")

        // 7) Auth stages, cancel auth, rollback, timeout, mismatch, disconnect failed, residual.
        let waitAuth = resolve(phase: .connecting(.waitingAuthorization))
        let verifying = resolve(phase: .connecting(.verifying))
        check("connecting stages distinguish 等待授权 and 正在验证",
              waitAuth.exitText == "等待授权" && verifying.exitText == "正在验证"
              && waitAuth.ctaTitle == "连接中…" && waitAuth.ctaDisabled && !verifying.showInlineReplaceKey)

        let cancelIdle = resolve(phase: .idle, notice: "已取消授权。")
        check("cancelled auth returns to idle with 已取消授权。",
              cancelIdle.title == "未连接" && cancelIdle.hint == "已取消授权。" && cancelIdle.ctaTitle == "连接")
        let cancelConnected = resolve(phase: .connected(ip: "198.51.100.218", region: "新加坡"), notice: "已取消授权。")
        check("cancelled disconnect while connected keeps 断开连接",
              cancelConnected.title == "已连接" && cancelConnected.ctaTitle == "断开连接" && cancelConnected.hint == "已取消授权。")

        let rollback = resolve(phase: .rollingBack)
        check("rolling back immediately withdraws green and shows 正在断开…",
              rollback.icon == .busy && rollback.title == "正在断开…"
              && rollback.hint == "无法确认出口，正在断开。" && rollback.exitText == "无法确认" && rollback.ctaDisabled)

        let timeout = resolve(phase: .connectFailed(.timeout))
        check("confirmed timeout rollback shows 连接失败 / 重试连接",
              timeout.title == "连接失败" && timeout.hint == "未能确认出口，已断开。请检查网络后重试。"
              && timeout.ctaTitle == "重试连接")

        let mismatch = resolve(phase: .connectFailed(.exitMismatch))
        check("confirmed exit mismatch rollback shows 出口与预期不符，已断开。请重试。",
              mismatch.title == "连接失败" && mismatch.hint == "出口与预期不符，已断开。请重试。"
              && mismatch.ctaTitle == "重试连接")

        let discFail = resolve(phase: .disconnectFailed)
        check("disconnect failure never says 已断开 and shows 重试断开",
              discFail.title == "断开失败" && discFail.hint == "上次连接可能仍在运行。请再次断开。"
              && !(discFail.hint ?? "").contains("已断开")
              && discFail.exitText == "无法确认" && discFail.ctaTitle == "重试断开" && !discFail.showInlineReplaceKey)

        let residual = resolve(phase: .needsDisconnect)
        check("first-discovered residual shows 需要断开 and 断开连接",
              residual.title == "需要断开" && residual.ctaTitle == "断开连接" && residual.exitText == "无法确认")

        // 8) CLI session detected: never GUI connected, never GUI cleanup.
        let cli = resolve(cli: true)
        check("CLI session shows terminal hint and disables GUI connect",
              cli.title == "未连接" && cli.hint == "连接由终端启动，请在终端断开。" && cli.ctaDisabled)

        // 9) Redaction & masking in Diagnostics.
        check("member masking hides full name", Redactor.maskMember("jiaye") == "j***e" && Redactor.maskMember("ab") == "***")
        check("IP masking hides middle octets", Redactor.maskIP("198.51.100.218") == "163.***.***.95")
        let sanitized = Redactor.sanitizeDiagnostic("error at ~/Library/test/a.yaml for 198.51.100.218 id 12345678-1234-1234-1234-1234567890ab")
        check("diagnostic sanitization redacts paths, raw IPs and UUIDs",
              !sanitized.contains("Library/test") && !sanitized.contains("198.51.100.218") && !sanitized.contains("12345678-1234"))

        print("ui state machine: \(passed) passed, \(failed) failed")
        return failed == 0 ? 0 : 1
    }
}
#endif

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    #if !AGENT_CLI && !MENU036_TEST
    private let recorder = Diagnostics40Runtime.start(.gui)
    private lazy var exportController = Diagnostics40GUI.Controller(
        inputs: .init(context: { Diagnostics40Runtime.context() },
                      recorder: { [recorder] in .live(recorder) }, downloads: { .noSilentBasis }),
        effects: .desktop())
    #endif
    private var window: NSWindow?
    private var diagnosticsPanel: EscapeClosingPanel?
    let model = AppModel()

    private var statusItem: NSStatusItem?
    private var statusMenu: StatusBarMenuBinder?
    private var phaseObservation: AnyCancellable?
    private var protection: Task<Void, Never>?

    private var icons: [StatusBarPresentation.Icon: NSImage] = [:]

    private func template(_ icon: StatusBarPresentation.Icon) -> NSImage? {
        if let cached = icons[icon] { return cached }
        let image = NSImage(size: NSSize(width: 18, height: 18))
        for suffix in ["", "@2x"] {
            guard let url = Bundle.main.url(forResource: icon.rawValue + suffix, withExtension: "png"),
                  let data = try? Data(contentsOf: url), let rep = NSBitmapImageRep(data: data) else { continue }
            rep.size = image.size
            image.addRepresentation(rep)
        }
        guard !image.representations.isEmpty else { return nil }
        image.isTemplate = true
        icons[icon] = image
        return image
    }

    private func renderStatus(_ p: StatusBarPresentation) {
        guard let button = statusItem?.button else { return }
        button.image = template(p.icon)
        button.title = button.image == nil ? "CG" : ""
        button.toolTip = p.toolTip
        button.setAccessibilityLabel(p.accessibilityLabel)
    }

    #if !AGENT_CLI
    fileprivate func proxyChanged() { model.proxyWatch?.request() }
    func applicationDidBecomeActive(_ notification: Notification) { proxyChanged() }
    #endif

    private func observeProtection() {
        // A window can disappear while the session still requires protection.
        phaseObservation = model.$phase.map(\.isConnected).removeDuplicates().sink { [weak self] connected in
            guard let self else { return }
            self.protection?.cancel()
            self.protection = nil
            guard connected else { return }
            self.protection = Task { [model = self.model] in
                while model.phase.isConnected {
                    do { try await Task.sleep(nanoseconds: 5_000_000_000) }
                    catch { return }
                    guard await model.verifyIPv6Session() else { return }
                }
            }
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard window == nil else { showMainWindow(); return }
        #if !AGENT_CLI && !MENU036_TEST
        model.recorder = recorder
        #endif
        buildMenu()
        #if !MENU036_TEST
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusMenu = StatusBarMenuBinder(model: model, showWindow: { [weak self] in self?.showMainWindow() },
                                         onRender: { [weak self] in self?.renderStatus($0) })
        #if !AGENT_CLI
        if let binder = statusMenu {
            exportController.insertMenuItem(.tray, in: binder.menu, at: binder.menu.index(of: binder.openWindow) + 1)
        }
        #endif
        statusItem?.menu = statusMenu?.menu
        #endif
        #if !AGENT_CLI && !MENU036_TEST
        model.proxyWatch = ProxyWatch(model: model)
        model.proxyWatch?.subscribe()
        #endif
        observeProtection()
        let contentView = ContentView(onIntrinsicHeightChange: { [weak self] height in
            self?.resizeMainWindow(toContentHeight: height)
        }).environmentObject(model)

        #if !AGENT_CLI && !MENU036_TEST
        let host = NSHostingView(rootView: contentView.environmentObject(exportController))
        #else
        let host = NSHostingView(rootView: contentView)
        #endif
        let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 380, height: 332),
                           styleMask: [.titled, .closable, .miniaturizable],
                           backing: .buffered, defer: false)
        win.title = "Claude Guard MVP"
        win.titlebarAppearsTransparent = true
        win.titleVisibility = .visible
        win.backgroundColor = WindowTheme.windowBgNSColor
        win.isReleasedWhenClosed = false
        win.contentView = host
        win.center()
        win.makeKeyAndOrderFront(nil)
        window = win
        NSApp.activate(ignoringOtherApps: true)
    }

    private func resizeMainWindow(toContentHeight rawHeight: CGFloat) {
        guard let win = window else { return }
        let targetContentHeight = max(332, ceil(rawHeight))
        let targetFrameSize = win.frameRect(forContentRect: NSRect(x: 0, y: 0, width: 380, height: targetContentHeight)).size
        let current = win.frame
        guard abs(current.height - targetFrameSize.height) >= 1 else { return }
        let newOriginY = current.maxY - targetFrameSize.height
        win.setFrame(NSRect(x: current.origin.x, y: newOriginY, width: targetFrameSize.width, height: targetFrameSize.height),
                     display: true, animate: false)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return false
    }

    private func showMainWindow() {
        guard model.statusBarPresentation().canOpenWindow, let window else { return }
        diagnosticsPanel?.close()
        if window.isMiniaturized { window.deminiaturize(nil) }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    @objc private func openDiagnosticsPanel(_ sender: Any?) {
        guard model.statusBarPresentation().canOpenWindow else { return }
        if let panel = diagnosticsPanel {
            panel.makeKeyAndOrderFront(nil)
            return
        }
        // Opening Diagnostics NEVER triggers any automatic check or network probe.
        let view = DiagnosticsPanelView().environmentObject(model)
        let host = NSHostingView(rootView: view)
        let fitting = host.fittingSize
        let size = NSSize(width: 360, height: max(220, ceil(fitting.height)))
        let panel = EscapeClosingPanel(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .utilityWindow],
            backing: .buffered,
            defer: false
        )
        panel.title = "诊断"
        panel.titlebarAppearsTransparent = true
        panel.backgroundColor = WindowTheme.windowBgNSColor
        panel.isFloatingPanel = false
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.contentView = host
        if let mainFrame = window?.frame {
            panel.setFrameOrigin(NSPoint(x: mainFrame.maxX + 16, y: mainFrame.maxY - panel.frame.height))
        } else {
            panel.center()
        }
        diagnosticsPanel = panel
        panel.makeKeyAndOrderFront(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !model.quitDialog, !model.isTerminating else { return .terminateCancel }
        model.quitDialog = true
        defer { model.quitDialog = false }
        statusMenu?.refresh()
        let observation = Diagnostics40Trace(model.recorder)
        observation?.begin(.quit)
        let reply = Diagnostics40Trace.$current.withValue(observation) {
            confirmBuild20Termination(sender)
        }
        observation?.result(.quit, reply == .terminateNow)
        observation?.finish(reply == .terminateNow ? .ok : .cancelled)
        if reply == .terminateNow {
            model.isTerminating = true
            protection?.cancel()
            #if !AGENT_CLI && !MENU036_TEST
            recorder.requestExit()
            #endif
        }
        return reply
    }

    private func confirmBuild20Termination(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let pendingDns = FileManager.default.fileExists(atPath: Env.dnsSession.path)
        let pendingRoutes = FileManager.default.fileExists(atPath: Env.routesOwned.path)
        if TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil || pendingDns || pendingRoutes {
            let alert = NSAlert()
            alert.messageText = "连接可能仍在运行。要断开并退出吗？"
            alert.informativeText = "退出前会尝试断开连接（需要管理员授权）。若断开失败，可重新打开应用再次断开。"
            alert.addButton(withTitle: "断开并退出")
            alert.addButton(withTitle: "取消")
            guard alert.runModal() == .alertFirstButtonReturn else { return .terminateCancel }
            if !model.cleanupBeforeQuit() {
                Diagnostics40Trace.current?.decision(.quit, .unknown)
                let warn = NSAlert()
                warn.messageText = "断开失败"
                warn.informativeText = "上次连接可能仍在运行。建议取消并重试断开，或退出后重新打开应用再次断开。"
                warn.addButton(withTitle: "取消")
                warn.addButton(withTitle: "仍然退出")
                return warn.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
            }
        } else if !model.restoreProxyBeforeQuit() {
            Diagnostics40Trace.current?.decision(.quit, .restore)
            let alert = NSAlert()
            alert.messageText = "连接已断开，系统代理未恢复。"
            alert.informativeText = model.hasProxyBackup
                ? "请返回重试恢复系统代理，或在系统设置中检查网络代理。"
                : "请在系统设置中检查网络代理。"
            alert.addButton(withTitle: "返回重试")
            alert.addButton(withTitle: "仍然退出")
            return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
        }
        return .terminateNow
    }

    private func buildMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 Claude Guard MVP",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Claude Guard MVP", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        // Help Menu -> 诊断… (closed by default)
        let helpItem = NSMenuItem()
        mainMenu.addItem(helpItem)
        let helpMenu = NSMenu(title: "帮助")
        #if !AGENT_CLI && !MENU036_TEST
        exportController.insertMenuItem(.help, in: helpMenu, at: 0)
        #endif
        let diagItem = NSMenuItem(title: "诊断…", action: #selector(openDiagnosticsPanel(_:)), keyEquivalent: "")
        diagItem.target = self
        helpMenu.addItem(diagItem)
        helpItem.submenu = helpMenu
        NSApp.helpMenu = helpMenu

        NSApp.mainMenu = mainMenu
    }
}

// MARK: - entry point (compiled with -parse-as-library)

#if !MENU036_TEST
@main
@MainActor
enum ClaudeGuardMVPApp {
    static func main() {
        #if AGENT_CLI
        guard ["--mvp-cli", "--selftest"].contains(CommandLine.arguments.dropFirst().first ?? "") else { exit(2) }
        _ = CLI.runIfRequested()
        #else
        if CommandLine.arguments.dropFirst().first?.hasPrefix("--") == true { exit(2) }
        let app = NSApplication.shared
        if let id = Bundle.main.bundleIdentifier,
           let existing = NSRunningApplication.runningApplications(withBundleIdentifier: id)
            .first(where: { $0.processIdentifier != getpid() && !$0.isTerminated }) {
            existing.activate(options: [.activateAllWindows])
            return
        }
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
        #endif
    }
}
#endif
#endif
