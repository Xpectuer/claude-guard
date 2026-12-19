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
    static var logFile: URL { URL(fileURLWithPath: "/Library/Application Support/ClaudeGuardMVP/gui-meta/mihomo.log") }
    /// Snapshot of routing/DNS/log state taken when a connect attempt fails.
    static var diagnosticFile: URL { runtimeDir.appendingPathComponent("last-connect-diagnostics.txt") }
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

    // Plain YAML scalar. Keep commas out of the regex (mihomo rule separator).
    // At least one complete DNS label; allow a final root dot, never the apex.
    static let mcpRule = #"  - DOMAIN-REGEX,(?i)^(?:(?![a-z0-9-]{64})[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+claudemcpcontent\.com\.?$,PROXY"#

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
        lines.append(mcpRule)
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
    static func run(_ path: String, _ args: [String], control: String? = nil) -> CommandResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        if let control {
            guard control.utf8.count <= 128, !control.contains("\n") else {
                return CommandResult(status: 18, output: "")
            }
            let input = Pipe()
            input.fileHandleForWriting.write(Data((control + "\n").utf8))
            input.fileHandleForWriting.closeFile()
            p.standardInput = input
        }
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

    // Only a canonical UUID and unsigned inode can cross the authorization boundary.
    static func stopAsAdmin(_ expected: String?) -> CommandResult {
        guard let expected, Handoff48.validTicket(expected) else {
            return CommandResult(status: 18, output: "GUI session unavailable")
        }
        let path = Env.stopScript.path.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script (quoted form of \"\(path)\" & \" \(expected)\") with administrator privileges"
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
    var autoDiscovery = false
    var isValid = true

    // Legacy boolean callers must never describe an unreadable state as off.
    var isEnabled: Bool { !isValid || http != nil || https != nil || socks != nil || pac != nil || autoDiscovery }

    var summary: String {
        guard isValid else { return "unknown" }
        var parts: [String] = []
        if http != nil { parts.append("HTTP") }
        if https != nil { parts.append("HTTPS") }
        if socks != nil { parts.append("SOCKS") }
        if pac != nil { parts.append("PAC") }
        if autoDiscovery { parts.append("自动代理发现") }
        return parts.joined(separator: " · ")
    }

    static func current() -> SystemProxyState {
        let result = Shell.run("/usr/sbin/scutil", ["--proxy"])
        guard result.status == 0, let state = parse(result.output) else {
            return SystemProxyState(isValid: false)
        }
        return state
    }

    // scutil omits unset keys. Only accept a complete dictionary with known
    // fields. Never interpret an array entry or a nested scope as a global flag.
    private static func parse(_ output: String) -> SystemProxyState? {
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard lines.first == "<dictionary> {", lines.last == "}",
              !output.contains("\u{fffd}"), !output.contains("\0") else { return nil }
        var fields: [String: String] = [:]
        var index: Int?
        for line in lines.dropFirst().dropLast() {
            if index != nil && line == "}" { index = nil; continue }
            guard let separator = line.range(of: " : ") else { return nil }
            let key = String(line[..<separator.lowerBound])
            let value = String(line[separator.upperBound...])
            guard !value.isEmpty else { return nil }
            if let i = index {
                // Only scalar exceptions may consume an index. A nested
                // container could otherwise hide a missing closing brace.
                guard key == String(i), !value.contains("{"), !value.contains("}") else { return nil }
                index = i + 1
                continue
            }
            if key != "ExceptionsList", value.contains("{") || value.contains("}") { return nil }
            guard fields.updateValue(value, forKey: key) == nil else { return nil }
            switch key {
            case "ExceptionsList":
                guard value == "<array> {" else { return nil }
                index = 0
            case "HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable",
                 "ProxyAutoDiscoveryEnable", "ExcludeSimpleHostnames", "FTPPassive":
                guard value == "0" || value == "1" else { return nil }
            case "FTPEnable", "RTSPEnable", "GopherEnable":
                guard value == "0" else { return nil }
            case "HTTPProxy", "HTTPSProxy", "SOCKSProxy", "HTTPPort", "HTTPSPort",
                 "SOCKSPort", "ProxyAutoConfigURLString": break
            default: return nil
            }
        }
        guard index == nil, !fields.isEmpty else { return nil }
        var state = SystemProxyState()
        for (name, path) in [("HTTP", \Self.http), ("HTTPS", \Self.https), ("SOCKS", \Self.socks)] {
            let host = fields[name + "Proxy"]
            let port = fields[name + "Port"]
            if host != nil || port != nil || fields[name + "Enable"] == "1" {
                guard let host, let port, fields[name + "Enable"] != nil,
                      SystemProxyControl.validEndpoint(host, port) else { return nil }
                if fields[name + "Enable"] == "1" { state[keyPath: path] = "\(host):\(port)" }
            }
        }
        let pac = fields["ProxyAutoConfigURLString"]
        if fields["ProxyAutoConfigEnable"] == "1" {
            guard let pac, SystemProxyControl.validPAC(pac) else { return nil }
            state.pac = pac
        } else if pac != nil && fields["ProxyAutoConfigEnable"] == nil { return nil }
        state.autoDiscovery = fields["ProxyAutoDiscoveryEnable"] == "1"
        return state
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
    enum State: String { case off, on, unknown }

    private static let networksetup = "/usr/sbin/networksetup"
    private enum Switch: String, CaseIterable {
        case webproxy, securewebproxy, socksfirewallproxy, autoproxyurl, proxyautodiscovery

        var setter: String {
            switch self {
            case .autoproxyurl: return "-setautoproxystate"
            case .proxyautodiscovery: return "-setproxyautodiscovery"
            default: return "-set" + rawValue + "state"
            }
        }
    }

    fileprivate static func validEndpoint(_ host: String, _ port: String) -> Bool {
        !host.isEmpty && host != "(null)" && !host.contains(where: \.isWhitespace)
            && port.utf8.allSatisfy { (48...57).contains($0) } && (1...65535).contains(Int(port) ?? 0)
    }

    fileprivate static func validPAC(_ text: String) -> Bool {
        guard !text.contains(where: \.isWhitespace), let url = URLComponents(string: text),
              let scheme = url.scheme?.lowercased() else { return false }
        if scheme == "file" { return url.path.hasPrefix("/") && url.path.count > 1 }
        return (scheme == "http" || scheme == "https") && url.host?.isEmpty == false
            && (1...65535).contains(url.port ?? 1)
    }

    private static func read(_ args: [String]) -> [String]? {
        let result = Shell.run(networksetup, args)
        guard result.status == 0, !result.output.contains("\u{fffd}"), !result.output.contains("\0") else { return nil }
        return result.output.split(whereSeparator: \.isNewline).map(String.init)
    }

    private static func services() -> [String]? {
        let header = "An asterisk (*) denotes that a network service is disabled."
        guard let lines = read(["-listallnetworkservices"]), lines.first == header,
              !lines.dropFirst().contains(header) else { return nil }
        let names = lines.dropFirst().filter { !$0.hasPrefix("*") }
        guard !names.isEmpty, Set(names).count == names.count,
              names.allSatisfy({ !$0.hasPrefix("-") && $0 == $0.trimmingCharacters(in: .whitespaces) }) else { return nil }
        return Array(names)
    }

    private static func enabled(_ item: Switch, service: String) -> Bool? {
        guard let lines = read(["-get" + item.rawValue, service]) else { return nil }
        if item == .proxyautodiscovery {
            if lines == ["Auto Proxy Discovery: On"] { return true }
            if lines == ["Auto Proxy Discovery: Off"] { return false }
            return nil
        }
        var fields: [String: String] = [:]
        for line in lines {
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let key = String(line[..<colon])
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard fields.updateValue(value, forKey: key) == nil else { return nil }
        }
        guard let flag = fields["Enabled"], flag == "Yes" || flag == "No" else { return nil }
        let on = flag == "Yes"
        if item == .autoproxyurl {
            guard fields.count == 2, let url = fields["URL"], !on || validPAC(url) else { return nil }
        } else {
            if let auth = fields.removeValue(forKey: "Authenticated Proxy Enabled"), auth != "0" && auth != "1" {
                return nil
            }
            guard fields.count == 3, let host = fields["Server"], let port = fields["Port"],
                  validEndpoint(host, port) || (!on && port == "0" && (host.isEmpty || host == "(null)")) else { return nil }
        }
        return on
    }

    private struct Reading {
        let services: Set<Data>
        let active: [(String, Switch)]
        var state: State { active.isEmpty ? .off : .on }
    }

    private static func inspectServices() -> Reading? {
        guard let names = services() else { return nil }
        var active: [(String, Switch)] = []
        var complete = true
        for name in names {
            for item in Switch.allCases {
                guard let on = enabled(item, service: name) else { complete = false; continue }
                if on { active.append((name, item)) }
            }
        }
        let dynamic = SystemProxyState.current()
        // Swift String equality can hide a change to the actual command argument.
        let identity = Set(names.map { Data($0.utf8) })
        guard let end = services(), Set(end.map { Data($0.utf8) }) == identity, complete, dynamic.isValid,
              !active.isEmpty || !dynamic.isEnabled else { return nil }
        return Reading(services: identity, active: active)
    }

    static func inspect() -> State { inspectServices()?.state ?? .unknown }

    static func disable() -> String? {
        guard let before = inspectServices() else { return "无法核实系统代理，请检查系统设置" }
        if before.state == .off { return nil }
        var succeeded = true
        for (name, item) in before.active {
            let result = Shell.run(networksetup, [item.setter, name, "off"])
            if result.status != 0 { succeeded = false }
        }
        // Even a failed setter can change the live state. Always read back.
        let after = inspectServices()
        guard succeeded, after?.services == before.services, after?.state == .off else {
            return "未能确认系统代理已关闭，请检查系统设置"
        }
        return nil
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

enum Probe44 {
    enum State: Equatable { case exec, parse, missing, noAddress, match }

    // Both commands emit newline-terminated records. Shell merges stderr into stdout.
    private static func records(_ output: String) -> [Substring]? {
        guard output.hasSuffix("\n"), !output.contains("\u{fffd}"),
              !output.unicodeScalars.contains(where: { $0.value < 32 && $0 != "\n" && $0 != "\t" })
        else { return nil }
        let lines = output.dropLast().split(separator: "\n", omittingEmptySubsequences: false)
        return lines.isEmpty || lines.contains(where: { $0.isEmpty }) ? nil : lines
    }

    private static func ipv4(_ field: Substring) -> Bool {
        let parts = field.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            guard let byte = UInt8(part) else { return false }
            return String(byte) == part
        }
    }

    // Darwin may list gif0 and stf0 with only a header.
    private static func headerOnly(_ name: String?) -> Bool {
        name == "gif0" || name == "stf0"
    }

    // Parse addresses locally. Never ask a resolver about an interface token.
    private static func ipv6Detail(_ fields: [Substring]) -> Bool {
        guard fields.count >= 4, fields[2] == "prefixlen",
              let prefix = UInt8(fields[3]), prefix <= 128, String(prefix) == fields[3] else { return false }
        let parts = fields[1].split(separator: "%", omittingEmptySubsequences: false)
        guard parts.count == 1 || (parts.count == 2 &&
            parts[1].range(of: #"^[a-zA-Z0-9_.-]+$"#, options: .regularExpression) != nil) else { return false }
        var address = in6_addr()
        guard inet_pton(AF_INET6, String(parts[0]), &address) == 1 else { return false }
        var seen = Set<Substring>()
        var i = 4
        while i < fields.count {
            let key = fields[i]
            guard seen.insert(key).inserted else { return false }
            i += 1
            switch key {
            case "autoconf", "secured", "temporary", "deprecated", "tentative", "duplicated",
                 "detached", "optimistic", "dynamic", "anycast", "nodad", "clat46":
                continue
            case "scopeid":
                guard i < fields.count, fields[i].range(of: #"^0x[0-9a-fA-F]{1,8}$"#,
                    options: .regularExpression) != nil else { return false }
            case "pltime", "vltime":
                guard i < fields.count, fields[i] == "infty" || UInt32(fields[i]) != nil else { return false }
            default: return false
            }
            i += 1
        }
        return true
    }

    private static func flagDetail(_ field: String) -> Bool {
        return field.range(of: #"^(options|flags|capabilities|hwassist|eflags|xflags)=(?:0x)?[0-9a-fA-F]{1,16}(?:<(?:[a-zA-Z0-9_-]+(?:,[a-zA-Z0-9_-]+)*)?>)?$"#,
                                options: .regularExpression) != nil
    }

    private static func otherDetail(_ detail: String, fields: [Substring]) -> Bool {
        guard let key = fields.first, !fields.contains("inet"),
              !fields.contains("198.18.0.1") else { return false }
        switch key {
        case "inet6":
            return ipv6Detail(fields)
        case "Configuration:": return fields.count == 1
        case "nd6":
            return fields.count == 2 && fields[1].hasPrefix("options=") && flagDetail(String(fields[1]))
        case "member:":
            return fields.count == 3 && fields[2].hasPrefix("flags=") && flagDetail(String(fields[2]))
        case "ether", "lladdr", "media:", "status:", "id", "root",
             "priority", "ifmaxaddr", "maxage", "ipfilter", "agent", "desc:", "description:",
             "vlan:", "tunnel", "groups:", "netif:", "flowswitch:", "generation", "link":
            return fields.count > 1
        default:
            return flagDetail(detail)
        }
    }

    static func tun(_ result: CommandResult, expected: String?) -> (state: State, name: String?) {
        guard result.status == 0 else { return (.exec, nil) }
        guard let lines = records(result.output) else { return (.parse, nil) }
        var names = Set<String>()
        var current: String?
        var owner: String?
        var hasDetail = false
        for line in lines {
            if !line.hasPrefix("\t") && !line.hasPrefix(" ") {
                guard current == nil || hasDetail || headerOnly(current),
                      line.range(of: #"^[a-zA-Z][a-zA-Z0-9_.-]*: flags=[0-9a-fA-F]{1,16}<(?:[a-zA-Z0-9_-]+(?:,[a-zA-Z0-9_-]+)*)?> (?:metric [0-9]+ )?mtu [0-9]+ *$"#,
                                 options: .regularExpression) != nil,
                      let name = line.split(separator: ":").first.map(String.init),
                      names.insert(name).inserted else { return (.parse, nil) }
                current = name
                hasDetail = false
                continue
            }
            let detail = line.trimmingCharacters(in: .whitespaces)
            guard let name = current, !detail.isEmpty else { return (.parse, nil) }
            hasDetail = true
            let fields = detail.split(separator: " ")
            // Keep the original literal-space boundary. A different address layout
            // cannot establish absence, even if another row looked like a match.
            guard fields.first == "inet" else {
                guard otherDetail(detail, fields: fields) else { return (.parse, nil) }
                continue
            }
            guard fields.count >= 4 else { return (.parse, nil) }
            let local = fields[1]
            let address = local.last == ":" ? local.dropLast() : local
            let mask = fields[2] == "-->" ? 4 : 2
            guard ipv4(address), fields.count >= mask + 2,
                  mask == 2 || ipv4(fields[3]), fields[mask] == "netmask",
                  fields[mask + 1].range(of: #"^0x(?:0|[0-9a-fA-F]{8})$"#, options: .regularExpression) != nil,
                  fields.count == mask + 2 ||
                    (fields.count == mask + 4 && fields[mask + 2] == "broadcast" && ipv4(fields[mask + 3]))
            else { return (.parse, nil) }
            if address == "198.18.0.1" {
                guard owner == nil else { return (.parse, nil) }
                owner = name
            }
        }
        guard hasDetail || headerOnly(current) else { return (.parse, nil) }
        if let owner { return (.match, owner) }
        if let expected, names.contains(expected) { return (.noAddress, expected) }
        return (.missing, nil)
    }

    static let guiPath = "/Library/Application Support/ClaudeGuardMVP/gui-run/runtime.yaml"
    static let guiMarker = "/Library/Application Support/ClaudeGuardMVP/gui-meta/config.present"

    static func guiCore(_ raw: CommandResult, legacy: String) -> (State, [Int32]) {
        let samples = [core(raw, path: legacy), core(raw, path: guiPath)]
        let pids = samples.flatMap { $0.pids }
        if samples.contains(where: { $0.state == .exec }) { return (.exec, []) }
        if samples.contains(where: { $0.state == .parse }) || pids.count > 1 { return (.parse, pids) }
        for (sample, path) in zip(samples, [legacy, guiPath]) where sample.state == .match {
            guard raw.output.contains(" -f " + path) else { return (.parse, []) }
        }
        return (pids.isEmpty ? .missing : .match, pids)
    }

    static let cliPath = "/Library/Application Support/ClaudeGuardMVP/session/runtime.yaml"

    static func core(_ result: CommandResult, path: String) -> (state: State, pids: [Int32]) {
        guard result.status == 0 else { return (.exec, []) }
        guard path.hasPrefix("/"), path.count > 1, let lines = records(result.output)
        else { return (.parse, []) }
        var seen = Set<Int32>()
        var matches = [Int32]()
        for line in lines {
            let text = line.trimmingCharacters(in: .whitespaces)
            guard let space = text.firstIndex(of: " "),
                  let pid = Int32(text[..<space]), pid >= 0, String(pid) == text[..<space],
                  seen.insert(pid).inserted else { return (.parse, []) }
            let command = text[space...]
            guard let range = command.range(of: path) else {
                // A line ending inside the expected filename is inconclusive.
                if let slash = path.lastIndex(of: "/"),
                   let directory = command.range(of: path[...slash], options: .backwards),
                   path[slash...].dropFirst().hasPrefix(command[directory.upperBound...]) {
                    return (.parse, [])
                }
                continue
            }
            guard pid > 1, matches.isEmpty,
                  command[range.upperBound...].first?.isWhitespace ?? true,
                  command[..<range.lowerBound].last?.isWhitespace == true
            else { return (.parse, []) }
            matches.append(pid)
        }
        return (matches.isEmpty ? .missing : .match, matches)
    }
}

// Shared GUI / CLI handoff. The advisory lock serializes local writers only.
// The on-disk reservation survives a frontend crash while authorization is in flight.
enum Handoff48 {
    static let base = "/Library/Application Support/ClaudeGuardMVP"
    static let gui = Probe44.guiPath
    static let marker = Probe44.guiMarker
    static let pending = Env.runtimeDir.path + "/gui-start.pending"
    static let lockPath = Env.runtimeDir.path + "/cli.lock"
    static let label = "com.claudeguard.mvp.core"
    static let localResidues = ["mihomo.pid", "routes-owned", "dns-session", "tun.name"]
    static let residues = localResidues + ["runtime.yaml", "runtime.tmp", "stop.ticket"]
    enum Failure: LocalizedError {
        case unsafe
        var errorDescription: String? { "无法确认会话已清理或 helper 版本匹配，请检查授权状态及安装版本" }
    }

    static func absent(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == -1 && errno == ENOENT
    }

    static func regular(_ path: String, owner: uid_t, mode: mode_t, fd: Int32? = nil) -> stat? {
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == owner, info.st_nlink == 1, info.st_mode & 0o7777 == mode,
              owner != 0 || info.st_gid == 0 else { return nil }
        if let fd {
            var opened = stat()
            guard fstat(fd, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino,
                  opened.st_uid == owner, opened.st_nlink == 1, opened.st_mode == info.st_mode else { return nil }
        }
        return info
    }

    static func acquire() -> Int32? {
        var dir = stat()
        guard getuid() != 0, getuid() == geteuid(), lstat(Env.runtimeDir.path, &dir) == 0,
              dir.st_mode & S_IFMT == S_IFDIR, dir.st_uid == getuid() else { return nil }
        let fd = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { return nil }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0,
              regular(lockPath, owner: getuid(), mode: 0o600, fd: fd) != nil else {
            close(fd)
            return nil
        }
        return fd
    }

    static func create(_ data: Data, at path: String) throws -> stat {
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Failure.unsafe }
        defer { close(fd) }
        guard data.withUnsafeBytes({ Darwin.write(fd, $0.baseAddress, $0.count) }) == data.count,
              fsync(fd) == 0, let info = regular(path, owner: getuid(), mode: 0o600, fd: fd)
        else { throw Failure.unsafe }
        return info
    }

    static func matches(_ path: String, _ expected: stat) -> Bool {
        guard let info = regular(path, owner: getuid(), mode: 0o600) else { return false }
        return info.st_dev == expected.st_dev && info.st_ino == expected.st_ino
    }

    static func removePrivate(_ path: String, expected: stat? = nil) -> Bool {
        if absent(path) { return expected == nil }
        guard let info = regular(path, owner: getuid(), mode: 0o600),
              matches(path, expected ?? info) else { return false }
        return unlink(path) == 0
    }

    static func console() -> Bool {
        var info = stat()
        return getuid() != 0 && getuid() == geteuid() && lstat("/dev/console", &info) == 0 &&
            info.st_uid == getuid()
    }

    enum EntryFailure: String, LocalizedError {
        case directory = "目录不可信或无法核实"
        case installation = "安装不完整或与当前版本不匹配"
        var errorDescription: String? { rawValue }

        static func message(_ text: String, reason: String?) -> String {
            guard let reason, let failure = Self(rawValue: reason) else { return text }
            return text.replacingOccurrences(of: "启动前检查未通过，尚未核验出口。",
                                             with: "启动前检查未通过：\(failure.rawValue)，尚未核验出口。")
        }
    }

    // The account and private runtime directories are metadata-only here.
    // Only the privileged gate checks their ACLs and restricted contents.
    final class EntrySnapshot {
        static let payload = ["start-helper", "stop-helper", "session.sh", "verify-runtime",
                              "start-body", "stop-body", "mihomo", "admin.pub"]
        static let expected = Set(payload + ["account"])
        private struct Binding {
            let parent: Int32
            let name: String
            let fd: Int32?
            let initial: stat?
            let failure: EntryFailure

            func current() -> Bool {
                var named = stat()
                let rc = fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW)
                guard let initial else { return rc == -1 && errno == ENOENT }
                guard rc == 0 else { return false }
                var samples = [named]
                if let fd {
                    var opened = stat()
                    guard fstat(fd, &opened) == 0, EntrySnapshot.safeACL(fd) else { return false }
                    samples.append(opened)
                }
                return samples.allSatisfy {
                    $0.st_dev == initial.st_dev && $0.st_ino == initial.st_ino &&
                    $0.st_uid == initial.st_uid && $0.st_gid == initial.st_gid &&
                    $0.st_mode == initial.st_mode &&
                    (initial.st_mode & S_IFMT != S_IFREG || ($0.st_nlink == 1 && $0.st_size == initial.st_size)) &&
                    ((initial.st_mode & S_IFMT == S_IFDIR && name != "helper") ||
                        ($0.st_ctimespec.tv_sec == initial.st_ctimespec.tv_sec &&
                         $0.st_ctimespec.tv_nsec == initial.st_ctimespec.tv_nsec))
                }
            }
        }
        private var bindings = [Binding]()
        private var inventory: (fd: Int32, names: Set<String>)?
        deinit { for fd in bindings.reversed().compactMap(\.fd) { close(fd) } }

        private static func safeACL(_ fd: Int32) -> Bool {
            guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else { return errno == ENOENT }
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            var entry: acl_entry_t?
            var selector = ACL_FIRST_ENTRY
            while true {
                errno = 0
                let rc = acl_get_entry(acl, selector.rawValue, &entry)
                if rc == -1 && (errno == EINVAL || errno == ENOENT || errno == 0) { return true }
                var tag = ACL_UNDEFINED_TAG
                guard rc == 0, let entry, acl_get_tag_type(entry, &tag) == 0,
                      tag == ACL_EXTENDED_DENY else { return false }
                selector = ACL_NEXT_ENTRY
            }
        }

        private func bind(_ parent: Int32, _ name: String, mode: mode_t? = nil,
                          optional: Bool = false, file: Bool = false) throws -> Int32? {
            let failure: EntryFailure = file ? .installation : .directory
            var info = stat()
            if fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                guard optional, errno == ENOENT else { throw failure }
                bindings.append(Binding(parent: parent, name: name, fd: nil, initial: nil, failure: failure))
                return nil
            }
            guard info.st_uid == 0, info.st_mode & S_IFMT == (file ? S_IFREG : S_IFDIR),
                  !file || (info.st_nlink == 1 && info.st_size > 0), info.st_mode & 0o022 == 0 else { throw failure }
            if let mode {
                guard info.st_mode & 0o7777 == mode,
                      info.st_gid == 0 || (name == "ClaudeGuardMVP" && info.st_gid == 80)
                else { throw failure }
            }
            // Keep the trusted parent open. A non-root caller cannot open these
            // children for reading, even when only their identity is needed.
            let fd: Int32?
            if name == "account" || name == "gui-run" || name == "session" {
                fd = nil
            } else {
                let flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (file ? 0 : O_DIRECTORY)
                let opened = openat(parent, name, flags)
                guard opened >= 0 else { throw failure }
                fd = opened
            }
            let item = Binding(parent: parent, name: name, fd: fd, initial: info, failure: failure)
            bindings.append(item)
            guard item.current() else { throw failure }
            return fd
        }

        private func parentChain() throws -> Int32? {
            var parent = AT_FDCWD
            for name in ["/", "Library", "Application Support"] {
                guard let next = try bind(parent, name) else { throw EntryFailure.directory }
                parent = next
            }
            return try bind(parent, "ClaudeGuardMVP", mode: 0o755, optional: true)
        }

        func verify() throws {
            if let inventory, try entries(inventory.fd) != inventory.names { throw EntryFailure.installation }
            for item in bindings.reversed() where !item.current() { throw item.failure }
        }

        func trustedDirectory(_ name: String) -> Bool {
            do {
                guard let base = try parentChain(), name == "session" || name == "gui-meta" else { return false }
                _ = try bind(base, name, mode: name == "session" ? 0o711 : 0o755)
                try verify()
                return true
            } catch { return false }
        }

        private func entries(_ fd: Int32) throws -> Set<String> {
            let copy = openat(fd, ".", O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
            guard copy >= 0 else { throw EntryFailure.directory }
            guard let stream = fdopendir(copy) else { close(copy); throw EntryFailure.directory }
            defer { closedir(stream) }
            var names = Set<String>()
            while true {
                errno = 0
                guard let item = readdir(stream) else {
                    guard errno == 0 else { throw EntryFailure.directory }
                    return names
                }
                let bytes = withUnsafeBytes(of: item.pointee.d_name) { Array($0.prefix(Int(item.pointee.d_namlen))) }
                guard let name = String(bytes: bytes, encoding: .ascii) else { throw EntryFailure.installation }
                if name == "." || name == ".." { continue }
                guard Self.expected.contains(name), names.insert(name).inserted else { throw EntryFailure.installation }
            }
        }

        private func matchesBundle(_ fd: Int32, _ name: String) -> Bool {
            let relative = name == "admin.pub" || name == "mihomo" ? name : "cli/" + name
            let path = Env.resources.appendingPathComponent(relative).path
            let source = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            guard source >= 0 else { return false }
            defer { close(source) }
            var info = stat()
            guard fstat(source, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size > 0 else { return false }
            var left = [UInt8](repeating: 0, count: 65536)
            var right = left
            var total: off_t = 0
            while true {
                let n = read(source, &left, 65536)
                guard n >= 0, read(fd, &right, 65536) == n else { return false }
                if n == 0 { return total == info.st_size }
                guard memcmp(left, right, n) == 0 else { return false }
                total += off_t(n)
            }
        }

        func inspect(cli: Bool) throws {
            guard let base = try parentChain() else {
                if cli { throw EntryFailure.installation }
                return try verify()
            }
            _ = try bind(base, "gui-meta", mode: 0o755, optional: true)
            _ = try bind(base, "gui-run", mode: 0o700, optional: true)
            _ = try bind(base, "session", mode: 0o711, optional: true)
            guard let helper = try bind(base, "helper", mode: 0o755, optional: true) else {
                if cli { throw EntryFailure.installation }
                return try verify()
            }
            let names = try entries(helper)
            inventory = (helper, names)
            if names.isEmpty && !cli { return try verify() }
            guard names == Self.expected else { throw EntryFailure.installation }
            _ = try bind(helper, "account", mode: 0o600, file: true)
            for name in Self.payload {
                guard let fd = try bind(helper, name, mode: 0o755, file: true),
                      matchesBundle(fd, name) else { throw EntryFailure.installation }
            }
            try verify()
        }
    }

    static func missingJob(_ name: String) -> Bool {
        let result = Shell.run("/bin/launchctl", ["print", "system/" + name])
        let message = "Could not find service \"\(name)\" in domain for system"
        let out = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        return result.status == 113 && (out == message || out == "Bad request.\n" + message)
    }

    static func validTicket(_ value: String) -> Bool {
        let fields = value.split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 2, let id = UUID(uuidString: String(fields[0])),
              id.uuidString == fields[0].uppercased(), let ino = UInt64(fields[1]), ino > 0 else { return false }
        return String(ino) == fields[1]
    }

    static func stopTicket(cli: Bool = false) -> String? {
        let dir = base + (cli ? "/session" : "/gui-meta")
        let marker = cli ? dir + "/stop.ticket" : self.marker
        let snapshot = EntrySnapshot()
        guard snapshot.trustedDirectory(cli ? "session" : "gui-meta") else { return nil }
        let fd = open(marker, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        guard let info = regular(marker, owner: 0, mode: 0o644, fd: fd), info.st_size == 37,
              console() else { return nil }
        let acl = Shell.run("/bin/ls", ["-lde", marker])
        guard acl.status == 0, acl.output.split(separator: "\n").count == 1 else { return nil }
        var bytes = [UInt8](repeating: 0, count: 38)
        guard read(fd, &bytes, 38) == 37, bytes[36] == 10,
              regular(marker, owner: 0, mode: 0o644, fd: fd) != nil,
              (try? snapshot.verify()) != nil,
              let nonce = String(bytes: bytes.prefix(36), encoding: .ascii) else { return nil }
        let ticket = "\(nonce).\(info.st_ino)"
        return validTicket(ticket) ? ticket : nil
    }

    static func sessionEmpty() -> Bool {
        let dir = base + "/session"
        return absent(dir) || residues.allSatisfy { absent(dir + "/" + $0) }
    }

    static func check(cli: Bool, stopping: Bool = false, reservation: Reservation? = nil) -> Bool {
        guard !cli || reservation == nil else { return false }
        let snapshot = reservation?.snapshot ?? EntrySnapshot()
        if reservation == nil {
            guard (try? snapshot.inspect(cli: cli)) != nil else { return false }
        }
        return (try? requireFree(snapshot, cli: cli, stopping: stopping, reservation: reservation)) != nil
    }

    static func requireFree(_ snapshot: EntrySnapshot, cli: Bool = false, stopping: Bool = false,
                            reservation: Reservation? = nil) throws {
        try snapshot.verify()
        func free() -> Bool {
            console() && (reservation?.current ?? absent(pending)) && absent(base + "/lock") && absent(marker)
        }
        guard free(),
              missingJob(label), missingJob("com.claudeguard.service"),
              localResidues.allSatisfy({ absent(Env.runtimeDir.path + "/" + $0) }),
              absent(base + "/session/runtime.tmp"), stopping || sessionEmpty() else { throw Failure.unsafe }
        let ps = Shell.run("/bin/ps", ["-axww", "-o", "pid=,command="])
        guard !ps.output.contains("claude-guard-service") &&
            [gui, Env.runtimeYAML.path].allSatisfy({ Probe44.core(ps, path: $0).state == .missing }) &&
            (stopping || Probe44.core(ps, path: Probe44.cliPath).state == .missing) && free() else { throw Failure.unsafe }
        try snapshot.verify()
    }

    final class Reservation {
        let snapshot: EntrySnapshot
        private let fd: Int32
        var current: Bool { regular(pending, owner: getuid(), mode: 0o600, fd: fd) != nil }

        init(_ snapshot: EntrySnapshot) throws {
            self.snapshot = snapshot
            fd = open(pending, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0, current, fsync(fd) == 0 else { throw Failure.unsafe }
        }
        deinit { if fd >= 0 { close(fd) } }

        func publish(_ source: stat) throws {
            guard check(cli: false, reservation: self), matches(Env.runtimeYAML.path, source)
            else { throw Failure.unsafe }
            let data = Data("\(source.st_ino)\n".utf8)
            guard data.withUnsafeBytes({ Darwin.write(fd, $0.baseAddress, $0.count) }) == data.count,
                  fsync(fd) == 0, current, console(), matches(Env.runtimeYAML.path, source)
            else { throw Failure.unsafe }
        }

        func withdraw() {
            guard current, console() else { return }
            _ = unlink(pending)
        }

        @discardableResult func settle(_ result: CommandResult, source: stat) -> String? {
            guard console(), current,
                  (try? Data(contentsOf: URL(fileURLWithPath: pending))) == Data("\(source.st_ino)\n".utf8)
            else { return nil }
            if result.status == 0 {
                guard absent(Env.runtimeYAML.path), let issued = stopTicket(),
                      current, console(), unlink(pending) == 0, absent(pending) else { return nil }
                return issued
            } else {
                // An explicit cancellation ends authorization. Timeouts, signals
                // and ambiguous script errors must leave the reservation intact.
                let line = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
                guard result.status == 1, !line.contains("\n"),
                      line.range(of: #"^[0-9]+:[0-9]+: .+ \(-128\)$"#, options: .regularExpression) != nil,
                      matches(Env.runtimeYAML.path, source), check(cli: false, reservation: self),
                      removePrivate(Env.runtimeYAML.path, expected: source) else { return nil }
            }
            withdraw()
            return nil
        }
    }

    static func logReader(_ url: URL) -> FileHandle? {
        if url != Env.logFile { return try? FileHandle(forReadingFrom: url) }
        guard EntrySnapshot().trustedDirectory("gui-meta") else { return nil }
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        let acl = Shell.run("/bin/ls", ["-lde", url.path])
        let rows = acl.output.split(separator: "\n")
        guard regular(url.path, owner: 0, mode: 0o600, fd: fd) != nil, acl.status == 0, rows.count == 2,
              rows[1].trimmingCharacters(in: .whitespaces) == "0: user:\(NSUserName()) allow read,readattr" else {
            close(fd)
            return nil
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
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

    /// A stale PID file alone cannot identify a GUI core. Scan both GUI paths.
    static func runningPIDs() -> [Int32] { coreSample().pids }

    static func coreSample() -> Recovery44.Core {
        let call = Diagnostics40Trace.current?.dispatch(.coreState)
        let raw = Shell.run("/bin/ps", ["-axo", "pid=,command="])
        let (state, pids) = Probe44.guiCore(raw, legacy: Env.runtimeYAML.path)
        Diagnostics40Trace.current?.core(call, seen: !pids.isEmpty, certain: state == .match || state == .missing)
        // A GUI PID does not rule out a concurrent CLI. Parse the same ps bytes.
        return (state, pids, Probe44.core(raw, path: Probe44.cliPath).state)
    }

    /// True when our own mihomo is alive — even though it is root-owned.
    static func ourProcessRunning() -> Bool { !runningPIDs().isEmpty }

    /// Read-only check for an isolated CLI session (`/Library/Application Support/ClaudeGuardMVP/session`).
    /// The GUI must never label a CLI session as GUI-connected or run GUI stop on it.
    static func cliSessionRunning() -> Bool { cliSample().active }

    static func cliSample() -> (active: Bool, known: Bool) {
        let raw = Shell.run("/bin/ps", ["-axo", "pid=,command="])
        let state = Probe44.core(raw, path: Probe44.cliPath).state
        return (state == .match, state == .match || state == .missing)
    }

    /// Interface that owns the MVP TUN address (fake-ip range 198.18.0.1/16).
    static func tunInterface() -> String? { tunSample().legacy }

    static func tunSample(expected: String? = nil) -> Recovery44.Tun {
        let raw = Shell.run("/sbin/ifconfig", ["-a"])
        let sample = Recovery44.tun(raw, legacy: legacyOwner(raw.output), expected: expected)
        Diagnostics40Trace.current?.tun(sample.legacy != nil, certain: sample.known)
        return sample
    }

    private static func legacyOwner(_ out: String) -> String? {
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
                return current
            }
        }
        return nil
    }

    /// A leftover MVP TUN that still matters: either it is up, or the routing
    /// table still selects it. A down interface whose routes are gone is only
    /// reclaimable at reboot (Air: `ifconfig utunN destroy` -> SIOCIFDESTROY
    /// EINVAL) and must not keep the app in a warn/retry loop forever.
    static func residualTun() -> String? {
        residualSample().name
    }

    static func residualSample() -> Recovery44.Residual {
        let cli = cliSample()
        if cli.active && !ourProcessRunning() { return .init(name: nil, known: false, cli: true) }
        let sample = tunSample()
        var result = Recovery44.Residual(name: sample.legacy, known: cli.known && sample.known, cli: cli.active)
        guard let tun = sample.legacy else { return result }
        let up = tunIsUp(tun)
        if up.value { return result }
        let lower = routeSample("1.1.1.1")
        if lower.name == tun { return result }
        let upper = routeSample("128.1.1.1")
        if upper.name == tun { return result }
        result.name = nil
        result.known = result.known && up.known && lower.known && upper.known
        return result
    }

    static func quitAssessment() -> Recovery44.Check {
        let core = coreSample()
        let residual = core.pids.isEmpty ? residualSample() : nil
        return Recovery44.Check(core: core, residual: residual)
    }

    static func tunIsUp(_ name: String) -> (value: Bool, known: Bool) {
        let raw = Shell.run("/sbin/ifconfig", [name])
        let out = raw.output
        guard let flagsLine = out.split(separator: "\n").first(where: { $0.contains("flags=") }),
              let open = flagsLine.firstIndex(of: "<"),
              let close = flagsLine.firstIndex(of: ">"), open < close else { return (false, false) }
        let flags = flagsLine[flagsLine.index(after: open)..<close]
        return (flags.split(separator: ",").contains("UP"),
                raw.status == 0 && flagsLine.hasPrefix(name + ": flags=") && !flags.isEmpty)
    }

    /// The interface the routing table actually picks for this destination. It
    /// is the only authoritative check: 0.2.2 had a 128.0.0.0/1 entry visible in
    /// `netstat -rn` that no lookup ever selected.
    static func routeInterface(_ ip: String) -> String? {
        routeSample(ip).name
    }

    private static func routeSample(_ ip: String) -> (name: String?, known: Bool) {
        let raw = Shell.run("/sbin/route", ["-n", "get", ip])
        let names = raw.output.split(separator: "\n").compactMap { line -> String? in
            let t = line.trimmingCharacters(in: .whitespaces)
            return t.hasPrefix("interface: ") ? String(t.dropFirst(11)) : nil
        }
        return (names.first, raw.status == 0 && names.count == 1 && names.first?.isEmpty == false)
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

    static func ipv6Failure(tun: String? = tunInterface()) -> String? {
        guard let tun else { return "IPv6 防护缺少 MVP TUN" }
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
        guard let file = Handoff48.logReader(logURL) else { return "" }
        defer { try? file.close() }
        guard let size = try? file.seekToEnd() else { return "" }
        let limit: UInt64 = lines > 100 ? 1048576 : 65536
        try? file.seek(toOffset: size - min(size, limit))
        guard let data = try? file.read(upToCount: Int(limit)) else { return "" }
        return Redactor.sanitizeDiagnostic(String(decoding: data, as: UTF8.self).split(separator: "\n").suffix(lines).joined(separator: "\n"))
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
        let reader = Handoff48.logReader(logURL)
        defer { try? reader?.close() }
        _ = try? reader?.seekToEnd()
        let body = await Prober.fetch(urlString, timeout: timeout)
        if let data = try? reader?.read(upToCount: 524288) {
            for line in String(decoding: data, as: UTF8.self).split(separator: "\n")
                where line.contains(" match ") && (line.contains("claude.ai:443") ||
                    line.contains("160.79.104.0/23") || line.contains("117.131.35.214:443")) {
                NSLog("Claude trace window: %@", Redactor.sanitizeDiagnostic(String(line)))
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

// Only classifications leave this process. A matching PID is a sample, not proof
// of process identity or of who sent a signal. Operation epochs can advance
// during a rollback; the connection token must survive a manual retry.
struct Recovery44 {
    typealias Event = Diagnostics40.Evidence44
    typealias Core = (state: Probe44.State, pids: [Int32], cli: Probe44.State)
    struct Tun {
        let legacy: String?
        let event: Event
        var known: Bool { event != .tunParse && event != .tunExec }
    }
    struct Residual {
        var name: String?
        var known: Bool
        var cli: Bool
    }
    enum Marker {
        case absent, pending, unknown
        static func read(_ url: URL) -> Self {
            var info = stat()
            guard lstat(url.path, &info) == 0 else { return errno == ENOENT ? .absent : .unknown }
            return (info.st_mode & S_IFMT) == S_IFREG && access(url.path, R_OK) == 0 ? .pending : .unknown
        }
    }
    let generation: UInt64
    var interface: String?
    var pid: Int32?
    var issuedTicket: String?
    var baseline46: Identity46?

    static func tun(_ raw: CommandResult, legacy: String?, expected: String?) -> Tun {
        let parsed = Probe44.tun(raw, expected: expected)
        let event: Event
        switch parsed.state {
        case .exec: event = .tunExec
        case .parse: event = .tunParse
        case .missing: event = legacy == nil ? .tunMissing : .tunParse
        case .noAddress: event = legacy == nil ? .tunNoAddress : .tunParse
        case .match:
            if parsed.name != legacy { event = .tunParse }
            else { event = expected != nil && expected != legacy ? .tunChanged : .tunMatch }
        }
        return Tun(legacy: legacy, event: event)
    }

    func coreEvent(_ sample: Core) -> Event {
        switch sample.state {
        case .exec: return .coreExec
        case .parse, .noAddress: return .coreParse
        case .missing: return .coreMissing
        case .match:
            guard generation != 0, let pid else { return .coreUnbound }
            return sample.pids == [pid] ? .coreMatch : .coreChanged
        }
    }

    static func assessment(_ core: Core, _ tun: Residual, dns: Marker, routes: Marker) -> [Event] {
        var pending = [Event]()
        let marker = Marker.read(URL(fileURLWithPath: Probe44.guiMarker))
        let trusted = marker == .pending && Handoff48.stopTicket() != nil
        // pendingCore denotes outstanding core cleanup, even after the PID exits.
        if !core.pids.isEmpty || trusted { pending.append(.pendingCore) }
        if marker != .absent && !trusted || marker == .absent && !Handoff48.absent(Handoff48.pending) {
            pending.append(.cleanupUnknown)
        }
        if tun.name != nil { pending.append(.pendingTun) }
        if dns == .pending { pending.append(.pendingDNS) }
        if routes == .pending { pending.append(.pendingRoutes) }
        if dns == .unknown || routes == .unknown || !tun.known || tun.cli || core.cli != .missing ||
            (core.state != .match && core.state != .missing) {
            pending.append(.cleanupUnknown)
        }
        return pending.isEmpty ? [.noResidual] : pending
    }

    struct Check {
        let core: Core
        let cliActive: Bool
        let observedInterface: String?
        let events: [Event]

        // nil means the original quit check short-circuited on a live GUI PID.
        // No extra TUN lookup. A pending core still precludes a clean result.
        init(core: Core, residual: Residual?) {
            self.core = core
            observedInterface = residual?.known == true ? residual?.name : nil
            cliActive = core.cli == .match || residual?.cli == true
            let tun = residual ?? Residual(name: nil, known: !core.pids.isEmpty, cli: false)
            events = Recovery44.assessment(core, tun, dns: .read(Env.dnsSession), routes: .read(Env.routesOwned))
        }

        var eligible: Bool { !cliActive && !events.contains(.cleanupUnknown) }
    }

    static func stopEvents(_ result: CommandResult) -> [Event] {
        guard result.status != 0 else { return [.stopOK] }
        // Only the structured osascript diagnostic can refine a generic failure.
        let line = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        guard result.status == 1, !line.contains("\n"),
              line.range(of: #"^[0-9]+:[0-9]+: .+ \(-[0-9]+\)$"#, options: .regularExpression) != nil
        else { return [.stopFailed, .authUnknown] }
        if line.hasSuffix("(-128)") || line.hasSuffix("(-60006)") { return [.stopFailed, .authCancelled] }
        if line.hasSuffix("(-60005)") { return [.stopFailed, .authDenied] }
        if line.hasSuffix("(-1712)") { return [.stopFailed, .authTimeout] }
        return [.stopFailed, .authUnknown]
    }

    func emit(_ events: [Event]) {
        for event in events { Diagnostics40Trace.current?.evidence(event, generation: generation) }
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
    static let patterns = ["^State:/Network/Global/(Proxies|IPv4|IPv6)$",
                           "^(State|Setup):/Network/Service/[^/]+/Proxies$"]
    static let notifications = patterns + ["^Setup:/$", "^Setup:/Network/Global/(IPv4|IPv6)$"]
    static func read() -> LiveProxy {
        guard let current = SCDynamicStoreCopyProxies(nil) as? [String: Any] else { return .unknown }
        if enabled(current) == true { return .enabled }
        let records = SCDynamicStoreCopyMultiple(nil, nil, patterns as CFArray) as? [String: Any]
        return classify(current, records, services: serviceStates())
    }

    // Match stable IDs in the current location only. Never infer service
    // enablement from a display name or from the presence of a proxy record.
    private static func serviceStates() -> [String: Bool]? {
        guard let prefs = SCPreferencesCreate(nil, "Claude Guard proxy observation" as CFString, nil),
              let location = SCNetworkSetCopyCurrent(prefs),
              let services = SCNetworkSetCopyServices(location) as? [SCNetworkService] else { return nil }
        var states = [String: Bool]()
        for service in services {
            guard let id = SCNetworkServiceGetServiceID(service) as String?,
                  !id.isEmpty, states[id] == nil else { return nil }
            states[id] = SCNetworkServiceGetEnabled(service)
        }
        return states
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

    static func classify(_ current: [String: Any]?, _ records: [String: Any]?,
                         services: [String: Bool]?) -> LiveProxy {
        guard let current, let active = enabled(current) else { return .unknown }
        if active { return .enabled }
        guard let records, let services else { return .unknown }
        var primary = Set<String>()
        for family in ["IPv4", "IPv6"] {
            guard let raw = records["State:/Network/Global/" + family] else { continue }
            guard let record = raw as? [String: Any], let id = record["PrimaryService"] as? String,
                  !id.isEmpty, services[id] == true else { return .unknown }
            primary.insert(id)
        }
        guard !primary.isEmpty else { return .unknown }
        var other = false
        for (key, value) in records where key.hasSuffix("/Proxies") {
            if key == "State:/Network/Global/Proxies" {
                guard let flags = value as? [String: Any], enabled(flags) == false else { return .unknown }
                continue
            }
            let parts = key.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 5, parts[0] == "State:" || parts[0] == "Setup:",
                  parts[1] == "Network", parts[2] == "Service", !parts[3].isEmpty else { return .unknown }
            let id = String(parts[3])
            guard let isEnabled = services[id] else { return .unknown }
            if !isEnabled { continue }
            guard let flags = value as? [String: Any], let on = enabled(flags) else { return .unknown }
            if on {
                guard !primary.contains(id) else { return .unknown }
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
    private final class Attempt { var superseded = false }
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
              SCDynamicStoreSetNotificationKeys(store, nil, ProxyObservation.notifications as CFArray),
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

    // A network change invalidates any in-flight sample. Keep its slot until
    // completion so notification bursts still produce only one follow-up read.
    func networkChanged() {
        guard model?.phase.isConnected == true else { return }
        activeRead?.superseded = true
        publish(.unknown)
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
            if !attempt.superseded, self.epoch == token, generation == self.model?.sessionGeneration {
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
    @Published var proxyState: MenuProxyState = .unknown {
        didSet { menuState.observe(oldValue, proxyState) }
    }
    private var proxyRevision: UInt64 = 0
    @Published var tunConflict: String? {
        didSet { menuState.observe(oldValue, tunConflict) }
    }
    @Published var preflightWarnings: [String] = []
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
    @Published private var attemptFailure: MenuInputs.AttemptFailure?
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
        MenuInputs(phase: phase, teamKeyStatus: teamKeyStatus, proxyState: proxyState,
                   cliSessionActive: cliSessionActive, hasForeignHalfRoute: hasForeignHalfRoute,
                   tunConflict: tunConflict, hasLegacyServiceWarning: hasLegacyServiceWarning,
                   hasTailscaleDNSWarning: hasTailscaleDNSWarning, transientNotice: transientNotice,
                   exitCheckBusy: exitCheckBusy, quickCheckBusy: quickCheckBusy,
                   quitDialog: quitDialog, isTerminating: isTerminating, refreshing: isRefreshing || auxiliaryAction,
                   liveProxy: liveProxy, failure: attemptFailure)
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

    private var connection44 = Recovery44(generation: 0)
    private var lastResidual44: [Recovery44.Event] = [.cleanupUnknown]
    // Presentation only. A later clean snapshot cannot prove that a failed stop ran.
    private var rollbackAwaitingReadback = false

    private func disconnectFilesAbsent() -> Bool {
        Handoff48.absent(Probe44.guiMarker) && Handoff48.absent(Env.runtimeYAML.path)
            && Handoff48.absent(Env.pidFile.path)
    }

    private struct EnvSnapshot {
        let proxyState: MenuProxyState
        let cliSessionActive: Bool
        let tunConflict: String?
        let legacyWarning: String?
        let foreignHalves: [TunProbe.HalfRoute]
        let tailscaleOverride: Bool
        let core: Recovery44.Core
        let responsibility: [Recovery44.Event]
        let pendingDnsSession: Bool
    }

    private nonisolated static func inspectProxy() -> MenuProxyState {
        switch SystemProxyControl.inspect() {
        case .off: return .off
        case .on: return .on
        case .unknown: return .unknown
        }
    }

    private nonisolated static func collectEnvironment() -> EnvSnapshot {
        let proxy = inspectProxy()
        let cli = TunProbe.cliSample()
        let core = TunProbe.coreSample()
        let cliActive = cli.active || core.cli == .match
        let conflict = cliActive ? nil : TunProbe.conflictingTun()
        let legacy = DNSProbe.legacyServiceWarning()
        let foreign = cliActive ? [] : TunProbe.foreignHalfRoutes()
        let tsOverride = DNSProbe.tailscaleOverridesDefault()
        var residual = cliActive ? Recovery44.Residual(name: nil, known: false, cli: true) : TunProbe.residualSample()
        residual.known = residual.known && cli.known
        let dns = Recovery44.Marker.read(Env.dnsSession)
        let responsibility = Recovery44.assessment(core, residual, dns: dns, routes: .read(Env.routesOwned))
        return EnvSnapshot(
            proxyState: proxy,
            cliSessionActive: cliActive,
            tunConflict: conflict,
            legacyWarning: legacy,
            foreignHalves: foreign,
            tailscaleOverride: tsOverride,
            core: core, responsibility: responsibility,
            pendingDnsSession: core.pids.isEmpty && dns == .pending
        )
    }

    private func applyEnvironment(_ snap: EnvSnapshot, loadKey: Bool) {
        proxyRevision &+= 1
        proxyState = snap.proxyState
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
        if snap.core.pids.isEmpty && !snap.cliSessionActive {
            if snap.responsibility.contains(.pendingRoutes) {
                diagReasons.append("存在待核对的路由记录")
            }
            if snap.responsibility.contains(.cleanupUnknown) {
                diagReasons.append("无法确认清理状态")
            }
        }
        if snap.tunConflict != nil {
            diagReasons.append("默认路由当前由其他 VPN 隧道占用")
        }
        preflightWarnings = warnings
        diagnosticPreflightSummary = diagReasons.isEmpty ? nil : diagReasons.joined(separator: "；")

        lastResidual44 = snap.responsibility
        switch phase {
        case .checkingStatus, .idle, .connectFailed, .needsDisconnect, .disconnectFailed:
            // A prior clean result is not proof for this refresh. Keep CLI ownership separate.
            let filesPending = !disconnectFilesAbsent()
            if filesPending {
                if lastResidual44 == [.noResidual] { lastResidual44 = [.cleanupUnknown] }
                else if !lastResidual44.contains(.cleanupUnknown) { lastResidual44.append(.cleanupUnknown) }
            }
            if lastResidual44 != [.noResidual] {
                if let failure = attemptFailure, failure.cleanup != .unconfirmed {
                    if failure.cleanup == .confirmed { rollbackAwaitingReadback = true }
                    attemptFailure = .init(failure.kind, cleanup: .unconfirmed,
                                           duringDisconnect: failure.duringDisconnect)
                }
                if !phase.isRecovery && (filesPending || !snap.cliSessionActive) {
                    phase = .needsDisconnect
                } else if phase == .checkingStatus {
                    phase = .idle
                }
                break
            }
            if let failure = attemptFailure, failure.cleanup == .unconfirmed {
                let confirmed: Bool
                switch failure.kind {
                case .timeout, .exitMismatch, .protection: confirmed = rollbackAwaitingReadback
                default: confirmed = false
                }
                attemptFailure = .init(failure.kind, cleanup: confirmed ? .confirmed : .none,
                                       duringDisconnect: failure.duringDisconnect)
            }
            rollbackAwaitingReadback = false
            if phase.isRecovery || phase == .checkingStatus { phase = .idle }
        case .connected, .connecting, .rollingBack, .disconnecting:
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
        let revision = proxyRevision
        let generation = sessionGeneration
        isRefreshing = true
        defer { isRefreshing = false }
        let recorder = recorder
        let snap = await Task.detached(priority: .userInitiated) {
            let observation = Diagnostics40Trace(recorder)
            return Diagnostics40Trace.$current.withValue(observation) {
                let snapshot = Self.collectEnvironment()
                observation?.finish(snapshot.proxyState == .unknown ? .unknown : .ok, coverage: .allBranchesObserved)
                return snapshot
            }
        }.value
        guard revision == proxyRevision, generation == sessionGeneration, !isTerminating else { return }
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

    func performPrimaryAction(_ displayed: MainWindowPresentation.CTAAction) {
        // A stale Connect or Refresh click must never become a proxy write.
        guard displayed == presentation.ctaAction else { return }
        switch displayed {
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
        case .refreshProxy:
            Task { await refreshEnvironmentAsync(loadKey: false) }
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
            if kind == .preflight { attemptFailure = .init(.preflight) }
            observation?.decision(kind, reason)
            outcome = .fail
            coverage = .allBranchesObserved
        }
        attemptFailure = nil
        rollbackAwaitingReadback = false
        lastDiagnosticFailure = nil
        transientNotice = nil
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

        // Require a fresh, complete all-off read before config writes or authorization.
        proxyRevision &+= 1
        proxyState = Self.inspectProxy()
        guard proxyState == .off else {
            lastDiagnosticFailure = DiagnosticFailureSummary(stage: "连接前预检",
                reason: proxyState == .on ? "系统代理已开启，需先关闭后再连接" : "系统代理状态未知，请核对系统设置")
            earlyFailure(.preflight, .preflight)
            return
        }

        observation?.result(.preflight, true)
        sessionGeneration &+= 1
        let gen = sessionGeneration
        connection44 = Recovery44(generation: gen)
        phase = .connecting(.waitingAuthorization)
        logTail = preflightWarnings.isEmpty
            ? ""
            : preflightWarnings.map { "⚠️ \($0)" }.joined(separator: "\n")

        var lock: Int32?
        var reservation: Handoff48.Reservation?
        var dispatched = false
        defer {
            if !dispatched { reservation?.withdraw() }
            if let lock { close(lock) }
        }
        let source: stat
        var preparation: ConnectFailureKind = .configuration
        do {
            try FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
            let yaml = try ConfigBuilder.tunConfig(tk, physInterface: phys)
            preparation = .preflight
            let snapshot = Handoff48.EntrySnapshot()
            try snapshot.inspect(cli: false)
            lock = Handoff48.acquire()
            guard lock != nil else { throw Handoff48.Failure.unsafe }
            try Handoff48.requireFree(snapshot)
            let token = try Handoff48.Reservation(snapshot)
            reservation = token
            // A direct helper may have passed its own gate just before O_EXCL.
            try Handoff48.requireFree(snapshot, reservation: token)
            guard Handoff48.removePrivate(Env.runtimeYAML.path) else { throw Handoff48.Failure.unsafe }
            preparation = .configuration
            source = try Handoff48.create(Data(yaml.utf8), at: Env.runtimeYAML.path)
            observation?.result(.config, true)
        } catch {
            let preflight = preparation == .preflight
            if preflight { earlyFailure(.preflight, .preflight) }
            else { earlyFailure(.config, .config) }
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: preflight ? "连接前预检" : "生成配置",
                reason: Redactor.sanitizeDiagnostic((error as? LocalizedError)?.errorDescription ?? "\(error)")
            )
            phase = .connectFailed(preparation)
            attemptFailure = .init(preparation)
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
            if let reservation, Handoff48.check(cli: false, reservation: reservation) {
                _ = Handoff48.removePrivate(Env.runtimeYAML.path, expected: source)
            }
            phase = .connectFailed(.validation)
            attemptFailure = .init(.validation)
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.result(.validate, true)
        guard let token = reservation, (try? token.publish(source)) != nil else {
            // Validation passed. This is a guard-side start decision, before helper dispatch.
            earlyFailure(.attempt, .start)
            lastDiagnosticFailure = DiagnosticFailureSummary(stage: "隧道交接", reason: "无法发布启动交接信息")
            phase = .connectFailed(.handoff)
            attemptFailure = .init(.handoff)
            refreshEnvironment(loadKey: false)
            return
        }
        dispatched = true
        let startCall = observation?.dispatch(.start)
        let started = await Task.detached(priority: .userInitiated) {
            Shell.runAsAdmin(script: Env.startScript)
        }.value
        let issued = gen == sessionGeneration ? token.settle(started, source: source) : nil
        if let fd = lock { close(fd) }
        lock = nil
        guard gen == sessionGeneration else {
            observation?.returned(startCall, status: started.status)
            return
        }
        if started.status != 0 {
            let out = started.output
            // Only structured authorization evidence may confirm a cancellation.
            let cancellationPath = Self.isAuthorizationCancelled(out)
            let evidence = Recovery44.stopEvents(started)
            let failure: ConnectFailureKind
            if evidence.contains(.authCancelled) { failure = .cancelled }
            else if evidence.contains(.authDenied) || evidence.contains(.authTimeout) || cancellationPath { failure = .authorization }
            else { failure = .startFailed }
            attemptFailure = .init(failure)
            if cancellationPath {
                observation?.returned(startCall, status: started.status, cancelled: true)
                observation?.decision(.attempt, .authorization, cancelled: true)
                outcome = .cancelled
                let residual = TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil
                phase = residual ? .disconnectFailed : .idle
                if residual { attemptFailure = .init(failure, cleanup: .unconfirmed) }
                if !residual { transientNotice = failure == .cancelled ? "已取消授权。" : "授权结果未确认。" }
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
            let clean = readback44()
            phase = clean ? .connectFailed(failure) : .disconnectFailed
            if !clean { attemptFailure = .init(failure, cleanup: .unconfirmed) }
            refreshEnvironment(loadKey: false)
            return
        }

        observation?.returned(startCall, status: started.status)
        guard let issued else {
            attemptFailure = .init(.handoff, cleanup: .unconfirmed)
            observation?.decision(.attempt, .start)
            outcome = .fail
            phase = .disconnectFailed
            refreshEnvironment(loadKey: false)
            return
        }
        connection44.issuedTicket = issued
        // Admin authorization succeeded and helper returned; now verify exit & routes.
        phase = .connecting(.verifying)

        let probes = tk.constraints.probeURLs
        let expected = tk.constraints.expectedExitIP
        let deadline = Date().addingTimeInterval(60)
        var leakReason: String?
        var verificationFailure: ConnectFailureKind = .protection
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
                let owner = TunProbe.tunSample()
                let nowTun = owner.legacy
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
                    let snapshot = Self.collectEnvironment()
                    connection44.interface = owner.known ? nowTun : nil
                    connection44.emit([owner.event])
                    if snapshot.core.state == .match { connection44.pid = snapshot.core.pids.first }
                    if observation != nil, snapshot.core.state == .match, snapshot.core.pids.count == 1 {
                        connection44.baseline46 = Identity46.sample(pid: snapshot.core.pids.first, name: connection44.interface)
                    }
                    connection44.emit([connection44.coreEvent(snapshot.core)])
                    applyEnvironment(snapshot, loadKey: false)
                    return
                }
                leakReason = "探针期间公网路由离开隧道"
            case .leaked(let why):
                if tun == nil || tun?.isEmpty == true { failedCheck = .tunUnconfirmed }
                else if let tun, lower == tun, mid == tun, upper == tun {
                    failedCheck = .probeUnconfirmed
                    if case .leaked = trace.verdict { verificationFailure = .exitMismatch }
                }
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
        connection44.emit([.stopOther])
        let expectedTicket = connection44.issuedTicket
        let stopCall = observation?.stopping(.startupRollback, generation: connection44.generation)
        let stopped = await Task.detached(priority: .userInitiated) {
            Shell.stopAsAdmin(expectedTicket)
        }.value
        observation?.stopped(stopCall, status: stopped.status, events: Recovery44.stopEvents(stopped))
        guard gen == sessionGeneration else { return }
        connection44.emit(Recovery44.stopEvents(stopped))

        let stopOut = stopped.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let stoppedClean = stopped.status == 0 && readback44()
        let filesAbsent = disconnectFilesAbsent()
        let clean = stoppedClean && filesAbsent
        logTail = stopOut.isEmpty ? diagnostics : diagnostics + "\n" + stopOut
        lastDiagnosticFailure = DiagnosticFailureSummary(
            stage: leakReason != nil ? "出口核验" : "连接超时",
            reason: Redactor.sanitizeDiagnostic(leakReason ?? lastNote)
        )

        let failure: ConnectFailureKind = leakReason == nil ? .timeout : verificationFailure
        if clean {
            phase = .connectFailed(failure)
        } else {
            // Never claim 「已断开」 unless cleanup is confirmed complete.
            phase = .disconnectFailed
        }
        refreshEnvironment(loadKey: false)
        // Keep a failed first file read even if the subsequent refresh raced with removal.
        if !filesAbsent && !lastResidual44.contains(.cleanupUnknown) {
            if lastResidual44 == [.noResidual] { lastResidual44 = [] }
            lastResidual44.append(.cleanupUnknown)
        }
        let confirmed = clean && lastResidual44 == [.noResidual]
        if !confirmed { phase = .disconnectFailed }
        attemptFailure = .init(failure, cleanup: confirmed ? .confirmed : .unconfirmed)
        observation?.result(.rollback, confirmed)
        if stopped.status != 0 || lastResidual44 != [.noResidual] { connection44.emit(lastResidual44) }
        rollbackAwaitingReadback = stopped.status == 0 && !confirmed
        if confirmed { connection44 = Recovery44(generation: 0) }
    }

    private func saveDiagnostics(_ text: String) {
        try? FileManager.default.createDirectory(at: Env.runtimeDir, withIntermediateDirectories: true)
        let stamp = ISO8601DateFormatter().string(from: Date())
        guard let data = "# \(stamp)\n\(text)\n".data(using: .utf8) else { return }
        try? data.write(to: Env.diagnosticFile, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: Env.diagnosticFile.path)
    }

    // Reuse the existing post-stop process and interface reads. A remaining
    // process already rules out success, so keep the original short circuit.
    private func readback44() -> Bool {
        let core = TunProbe.coreSample()
        let tun = core.pids.isEmpty ? TunProbe.residualSample() :
            Recovery44.Residual(name: nil, known: false, cli: false)
        let events = Recovery44.assessment(core, tun, dns: .read(Env.dnsSession), routes: .read(Env.routesOwned))
        connection44.emit([connection44.coreEvent(core)] + events)
        return events == [.noResidual]
    }

    func disconnect(rollbackReason: String? = nil, monitor: Bool = false) async {
        guard !phase.isBusy else { return }
        if rollbackReason != nil {
            await disconnectObserved(rollbackReason: rollbackReason, monitor: monitor)
        } else {
            await Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
                await disconnectObserved(rollbackReason: nil)
            }
        }
    }

    private func disconnectObserved(rollbackReason: String?, monitor: Bool = false) async {
        let observation = Diagnostics40Trace.current
        let kind: Diagnostics40.Kind = rollbackReason == nil ? .disconnect : .rollback
        var resultCode = Diagnostics40.Outcome.ok
        let token = connection44
        let expected = token.issuedTicket ?? Handoff48.stopTicket()
        observation?.begin(kind)
        defer {
            if resultCode == .ok && lastResidual44 != [.noResidual] { resultCode = .unknown }
            if resultCode == .ok {
                switch proxyState {
                case .off: break
                case .on: resultCode = .fail
                case .unknown: resultCode = .unknown
                }
            }
            observation?.result(kind, outcome: resultCode)
            if rollbackReason == nil { observation?.finish(resultCode) }
        }
        rollbackAwaitingReadback = false
        let rollbackStage: ConnectFailureKind = monitor ? .protection : .exitMismatch
        attemptFailure = rollbackReason == nil ? nil : .init(rollbackStage, cleanup: .unconfirmed)
        let previousPhase = phase
        sessionGeneration &+= 1
        transientNotice = nil

        let epoch = sessionGeneration
        let leftover = TunProbe.residualSample()
        let leftoverFiles = Recovery44.Marker.read(URL(fileURLWithPath: Probe44.guiMarker)) != .absent
            || FileManager.default.fileExists(atPath: Env.runtimeYAML.path)
            || FileManager.default.fileExists(atPath: Env.pidFile.path)
        // Keep the stop gate unchanged. A missing file is proven only by ENOENT,
        // never by fileExists returning false or by an empty process/TUN sample.
        func reconcileFiles(keepPrior: Bool = false) {
            let filesUnconfirmed = (keepPrior && leftoverFiles) || !disconnectFilesAbsent()
            if filesUnconfirmed && lastResidual44 == [.noResidual] {
                lastResidual44 = [.cleanupUnknown]
            }
            if lastResidual44 != [.noResidual] && !phase.isConnected && (filesUnconfirmed || !phase.isRecovery) {
                phase = .disconnectFailed
            }
        }
        let check = Recovery44.Check(core: TunProbe.coreSample(), residual: leftover)
        token.emit([token.coreEvent(check.core)])
        guard check.eligible else {
            resultCode = .unknown
            token.emit(check.events)
            phase = .disconnectFailed
            cliSessionActive = check.cliActive
            return
        }
        guard check.events != [.noResidual] || leftoverFiles else {
            phase = .idle
            probeResult = nil
            logTail = ""
            refreshEnvironment(loadKey: false)
            reconcileFiles()
            token.emit(lastResidual44)
            if lastResidual44 == [.noResidual] {
                if rollbackReason != nil { attemptFailure = .init(rollbackStage, cleanup: .confirmed) }
                connection44 = Recovery44(generation: 0)
            }
            return
        }

        phase = rollbackReason != nil ? .rollingBack : .disconnecting
        token.emit([monitor ? .stopMonitor : rollbackReason == nil ? .stopManual : .stopOther])
        let stopCall = observation?.stopping(monitor ? .monitor : rollbackReason == nil ? .manual : .rollback,
                                             generation: token.generation, baseline: token.baseline46,
                                             pid: check.core.pids.count == 1 ? check.core.pids.first : nil,
                                             name: check.observedInterface)
        let result = await Task.detached(priority: .userInitiated) {
            Shell.stopAsAdmin(expected)
        }.value
        let stop = Recovery44.stopEvents(result)
        let cancelled = stop.contains(.authCancelled)
        observation?.stopped(stopCall, status: result.status, events: stop)
        token.emit(stop)
        guard epoch == sessionGeneration else { resultCode = .unknown; return }

        // Keep the original branch predicate. Only structured evidence confirms cancellation.
        func showAuthorizationResult() {
            let clean = !leftoverFiles && lastResidual44 == [.noResidual] && !phase.isRecovery && !phase.isConnected
            attemptFailure = .init(cancelled ? .cancelled : .authorization,
                                   cleanup: clean ? .none : .unconfirmed, duringDisconnect: true)
        }
        if result.status != 0 && Self.isAuthorizationCancelled(result.output) {
            if cancelled { observation?.decision(kind, .authorization, cancelled: true) }
            resultCode = cancelled ? .cancelled : .unknown
            let notice = cancelled ? "已取消授权。" : "无法确认授权结果。"
            if rollbackReason == nil && previousPhase.isConnected && TunProbe.ourProcessRunning() {
                phase = previousPhase
                transientNotice = notice
            } else if TunProbe.ourProcessRunning() || TunProbe.residualTun() != nil {
                phase = .disconnectFailed
            } else {
                phase = .idle
                transientNotice = notice
            }
            refreshEnvironment(loadKey: false)
            reconcileFiles(keepPrior: true)
            token.emit(lastResidual44)
            showAuthorizationResult()
            return
        }

        let stillRunning = !readback44()
        if result.status != 0 || stillRunning {
            observation?.result(.residual, !stillRunning)
            resultCode = .fail
            observation?.decision(kind, result.status != 0 ? .stop : .residual)
            phase = .disconnectFailed
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "断开连接",
                reason: stillRunning ? "断开后仍有待清理项或无法确认清理结果" : Redactor.sanitizeDiagnostic(ScriptFailure.detail(from: result.output))
            )
            logTail = result.output + "\n" + TunProbe.diagnosticReport()
            refreshEnvironment(loadKey: false)
            reconcileFiles(keepPrior: true)
            if lastResidual44 != [.noResidual] { token.emit(lastResidual44) }
            if phase == .idle { phase = .disconnectFailed }
            if cancelled || stop.contains(.authDenied) || stop.contains(.authTimeout) {
                showAuthorizationResult()
            } else if rollbackReason != nil {
                rollbackAwaitingReadback = result.status == 0
                attemptFailure = .init(rollbackStage, cleanup: .unconfirmed)
            }
            return
        }

        // No observed responsibility in this sample. Refresh before reporting success.
        probeResult = nil
        logTail = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        if let why = rollbackReason {
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "会话保护",
                reason: Redactor.sanitizeDiagnostic(why)
            )
            phase = .connectFailed(rollbackStage)
        } else {
            phase = .idle
        }
        refreshEnvironment(loadKey: false)
        reconcileFiles()
        if rollbackReason != nil {
            rollbackAwaitingReadback = lastResidual44 != [.noResidual]
            attemptFailure = .init(rollbackStage, cleanup: rollbackAwaitingReadback ? .unconfirmed : .confirmed)
        }
        observation?.result(.residual, lastResidual44 == [.noResidual])
        if lastResidual44 != [.noResidual] { token.emit(lastResidual44) }
        else {
            connection44 = Recovery44(generation: 0)
        }
    }

    /// Best-effort synchronous cleanup used when the app terminates.
    func cleanupBeforeQuit(expected: String? = Handoff48.stopTicket()) -> Bool {
        guard expected == Handoff48.stopTicket(),
              connection44.issuedTicket == nil || connection44.issuedTicket == expected else { return false }
        let check = TunProbe.quitAssessment()
        guard check.eligible else {
            connection44.emit([connection44.coreEvent(check.core)] + check.events)
            return false
        }
        if check.events == [.noResidual] {
            connection44.emit(check.events)
            return true
        }
        connection44.emit([connection44.coreEvent(check.core), .stopQuit])
        let call = Diagnostics40Trace.current?.stopping(.quit, generation: connection44.generation,
            baseline: connection44.baseline46, pid: check.core.pids.count == 1 ? check.core.pids.first : nil,
            name: check.observedInterface)
        let result = Shell.stopAsAdmin(expected)
        Diagnostics40Trace.current?.stopped(call, status: result.status, events: Recovery44.stopEvents(result))
        connection44.emit(Recovery44.stopEvents(result))
        if result.status != 0 { connection44.emit([.cleanupUnknown]) }
        let ok = result.status == 0 && readback44()
        Diagnostics40Trace.current?.result(.disconnect, ok)
        if !ok { phase = .disconnectFailed }
        return ok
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
        let token = connection44
        let (failure, sample) = await Task.detached {
            Diagnostics40Trace.$current.withValue(observation) {
                let sample = TunProbe.tunSample(expected: token.interface)
                let failure = TunProbe.ipv6Failure(tun: sample.known ? sample.legacy : nil)
                return (sample.known ? failure : "IPv6 防护无法核实 MVP TUN", sample)
            }
        }.value
        guard !Task.isCancelled, gen == sessionGeneration, phase.isConnected else {
            if ownsAction { observation?.finish(.unknown) }
            return false
        }
        if let why = failure {
            token.emit([sample.event])
            observation?.decision(.watch, .monitorUnconfirmed)
            saveDiagnostics(why + "\n" + TunProbe.failureSnapshot())
            await disconnect(rollbackReason: why, monitor: true)
            if ownsAction { observation?.finish(.fail) }
            return false
        }
        if sample.event == .tunChanged || token.interface == nil {
            token.emit([sample.event])
            connection44.interface = sample.legacy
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

    private func disableSystemProxy() {
        Diagnostics40Trace.$current.withValue(Diagnostics40Trace(recorder)) {
            disableObserved()
        }
    }

    private func disableObserved() {
        auxiliaryAction = true
        defer { auxiliaryAction = false }
        transientNotice = nil
        let error = SystemProxyControl.disable()
        defer { Diagnostics40Trace.current?.finish(error == nil ? .ok : .fail, coverage: .allBranchesObserved) }
        if let err = error {
            transientNotice = "未能确认系统代理已关闭，请核对系统设置。"
            Diagnostics40Trace.current?.decision(.preflight, .preflight)
            lastDiagnosticFailure = DiagnosticFailureSummary(
                stage: "关闭系统代理",
                reason: Redactor.sanitizeDiagnostic(err)
            )
        }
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
    // Keep the one-second rotation local. A repeating layout transaction can
    // survive the switch from checking to a taller, multi-line status.
    var body: some View {
        TimelineView(.animation(paused: reduceMotion)) { tick in
            let turn = tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1)
            Circle()
                .trim(from: 0.0, to: 0.72)
                .stroke(color, style: StrokeStyle(lineWidth: 2.35, lineCap: .round))
                .frame(width: 28, height: 28)
                .rotationEffect(.degrees(reduceMotion ? -90 : turn * 360))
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
        switch model.phase {
        case .connectFailed, .disconnectFailed, .needsDisconnect: return true
        case .idle: return model.presentation.recentFailure != nil || model.lastDiagnosticFailure != nil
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
                    Text(Handoff48.EntryFailure.message(hint, reason: model.lastDiagnosticFailure?.reason))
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

            Button(p.ctaTitle) { model.performPrimaryAction(p.ctaAction) }
                .buttonStyle(PrimaryCTAButtonStyle(variant: p.ctaStyle, highContrast: highContrast,
                                                   reduceMotion: reduceMotion))
                .disabled(p.ctaDisabled)
                .padding(.top, 20)

            #if !AGENT_CLI && !MENU036_TEST
            Diagnostics40GUI.Footer(controller: exportController, entry: showRecoveryExport ? .recovery : .footer)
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
        .onChange(of: Handoff48.EntryFailure.message(p.announcementText, reason: model.lastDiagnosticFailure?.reason)) { text in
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
        model.presentation.recentFailure != nil || model.lastDiagnosticFailure != nil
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
                        if let message = model.presentation.recentFailure {
                            Text(Handoff48.EntryFailure.message(message, reason: model.lastDiagnosticFailure?.reason))
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(WindowTheme.warn)
                                .fixedSize(horizontal: false, vertical: true)
                        } else if let failure = model.lastDiagnosticFailure {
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

private func isProxyOption(_ argument: String) -> Bool {
    ["--proxy-status", "--proxy-off", "--proxy-restore"].contains(argument)
}

#if AGENT_CLI
// MARK: - CLI modes (used for real-machine verification without launching the UI)

enum CLI {
    static func run() {
        let args = CommandLine.arguments
        let options = args.dropFirst()
        let command: String
        if options.count == 1, let only = options.first, isProxyOption(only) {
            command = only
        } else if options.count == 2, options.first == "--mvp-cli",
                  let only = options.last, isProxyOption(only) {
            command = only
        } else {
            // Reject mixed proxy requests before AgentCLI starts its recorder.
            guard let first = options.first, ["--mvp-cli", "--selftest"].contains(first),
                  !options.contains(where: isProxyOption) else { exit(2) }
            command = first
        }
        switch command {
        case "--mvp-cli":
            AgentCLI.run(Array(args.dropFirst(2)))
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
            print("关闭后不会自动恢复。如需开启，请前往系统设置或对应软件")
            fflush(stdout)
            if let error = SystemProxyControl.disable() {
                print("FAIL: \(error)")
                exit(1)
            }
            print("off")
            exit(0)
        case "--proxy-restore":
            print("不支持恢复系统代理。如需开启，请前往系统设置或对应软件")
            exit(1)
        case "--proxy-status":
            let state = SystemProxyControl.inspect()
            print(state.rawValue)
            exit(state == .unknown ? 1 : 0)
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
            print("system proxy: \(SystemProxyControl.inspect().rawValue)")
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
            exit(2)
        }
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
        model.proxyState = .off
        model.cliSessionActive = false
        model.hasForeignHalfRoute = false
        model.tunConflict = nil
        model.hasLegacyServiceWarning = false
        model.hasTailscaleDNSWarning = false
        model.transientNotice = nil
        model.maskedMemberName = "m***r"
        model.claudeDomainCount = 11
        model.maskedExpectedExitIP = "198.***.***.218"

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
            model.proxyState = .on
        case "proxy-unknown":
            model.proxyState = .unknown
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
        print("system proxy: \(model.proxyState.rawValue)")
        print("tun conflict: \(model.tunConflict ?? "none")")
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
        + [ConfigBuilder.mcpRule]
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
            proxy: MenuProxyState = .off,
            cli: Bool = false,
            foreign: Bool = false,
            conflict: Bool = false,
            legacy: Bool = false,
            tsDNS: Bool = false,
            notice: String? = nil, failure: MenuInputs.AttemptFailure? = nil
        ) -> MainWindowPresentation {
            MainWindowPresentation.resolve(
                phase: phase,
                teamKeyStatus: key,
                proxyState: proxy,
                cliSessionActive: cli,
                hasForeignHalfRoute: foreign,
                hasConflictingTun: conflict,
                hasLegacyServiceWarning: legacy,
                hasTailscaleDNSWarning: tsDNS,
                transientNotice: notice, liveProxy: .off, failure: failure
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
              && idle.ctaTitle == "连接" && idle.ctaStyle == .prominent)

        let connSG = resolve(phase: .connected(ip: "198.51.100.218", region: "新加坡"), key: .validUnknownExpiry)
        check("connected SG copy matches spec and omits raw IP",
              connSG.icon == .connected && connSG.title == "已连接" && connSG.hint == nil
              && connSG.exitText == "新加坡 · 连接时已验证" && !connSG.exitText.contains("163.61")
              && connSG.showInlineReplaceKey && connSG.ctaTitle == "断开连接" && connSG.ctaStyle == .secondary)

        let connNoRegion = resolve(phase: .connected(ip: "198.51.100.218", region: nil), key: .validUnknownExpiry)
        check("connected without trusted region shows 已验证",
              connNoRegion.exitText == "连接时已验证")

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
        let proxyAndLegacy = resolve(proxy: .on, legacy: true)
        check("proxy + legacy shows explicit close first",
              proxyAndLegacy.ctaTitle == "关闭系统代理"
              && proxyAndLegacy.hint == "系统代理已开启。关闭后不会自动恢复。如需开启，请前往系统设置或对应软件。")
        let afterProxyClosed = resolve(legacy: true)
        check("after proxy closed, recomputes to legacy warning with 连接 CTA",
              afterProxyClosed.ctaTitle == "连接"
              && afterProxyClosed.hint == "旧版服务可能影响连接，请先退出旧版。")

        let unknown = resolve(proxy: .unknown)
        check("unknown only permits refresh", unknown.icon == .warning && unknown.ctaAction == .refreshProxy)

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

        let timeout = resolve(phase: .connectFailed(.timeout), failure: .init(.timeout, cleanup: .confirmed))
        check("confirmed timeout rollback shows 连接失败 / 重试连接",
              timeout.title == "连接失败" && timeout.hint == "出口核验超时，已断开。请重试。"
              && timeout.ctaTitle == "重试连接")

        let mismatch = resolve(phase: .connectFailed(.exitMismatch), failure: .init(.exitMismatch, cleanup: .confirmed))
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
        check("IP masking hides middle octets", Redactor.maskIP("198.51.100.218") == "198.***.***.218")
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
    fileprivate func proxyChanged() { model.proxyWatch?.networkChanged() }
    func applicationDidBecomeActive(_ notification: Notification) { model.proxyWatch?.request() }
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
        let expected = Handoff48.stopTicket()
        let check = TunProbe.quitAssessment()
        if check.events != [.noResidual] {
            if check.eligible {
                let alert = NSAlert()
                alert.messageText = "连接可能仍在运行。要断开并退出吗？"
                alert.informativeText = "退出前会尝试断开连接（需要管理员授权）。若断开失败，可重新打开应用再次断开。"
                alert.addButton(withTitle: "断开并退出")
                alert.addButton(withTitle: "取消")
                guard alert.runModal() == .alertFirstButtonReturn else { return .terminateCancel }
            }
            if !check.eligible || !model.cleanupBeforeQuit(expected: expected) {
                Diagnostics40Trace.current?.decision(.quit, .unknown)
                let warn = NSAlert()
                warn.messageText = check.cliActive ? "检测到终端会话" : "未确认断开"
                warn.informativeText = check.cliActive
                    ? "图形界面未停止终端会话。请在终端核对连接状态。"
                    : "上次连接可能仍在运行。请先核对连接和清理状态。"
                warn.addButton(withTitle: "取消")
                warn.addButton(withTitle: "仍然退出")
                return warn.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
            }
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
        CLI.run()
        #else
        let options = CommandLine.arguments.dropFirst()
        if options.first?.hasPrefix("--") == true || options.contains(where: isProxyOption) { exit(2) }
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
