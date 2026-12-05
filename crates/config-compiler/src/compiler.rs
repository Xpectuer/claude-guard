use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_yaml::{Mapping, Value};
use shared_types::{
    is_documentation_ipv4, is_public_ipv4, DnsProfile, TeamKey, ValidationPolicy,
    REQUIRED_CORE_CLAUDE_DOMAINS, TEAM_EXIT_PROXY_NAME,
};
use url::{Host, Url};
use zeroize::Zeroize;

use crate::error::CompileError;
use crate::yaml_guard::{parse_safe_yaml, YamlSafetyLimits};

/// Unified maximum serialized `runtime.yaml` size shared across compilation, validation, and
/// rollback snapshot reading (R3-07: eliminates silent truncation between producer and snapshot).
pub const MAX_RUNTIME_YAML_BYTES: usize = 10 * 1024 * 1024;

const BUILTIN_GLOBAL_GROUP: &str = "GLOBAL";
const BUILTIN_DEFAULT_RESERVED: &str = "DEFAULT";
const SAFE_BUILTIN_POLICIES: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS"];
const RESERVED_BUILTIN_NAMES: &[&str] = &[
    TEAM_EXIT_PROXY_NAME,
    BUILTIN_GLOBAL_GROUP,
    BUILTIN_DEFAULT_RESERVED,
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
];

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "rules",
    "proxy-providers",
    "rule-providers",
];

/// Strict field allowlist for personal `proxies[*]` entries.
/// Explicitly excludes YAML merge keys (`<<`), `interface-name`, `routing-mark`, and any unknown key.
/// `dialer-proxy`, `server`, and `peers` are handled with dedicated security validation.
const ALLOWED_PROXY_FIELDS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "udp",
    "tfo",
    "mptcp",
    "ip-version",
    "smux",
    // Shadowsocks / SSR / Snell / Trojan / VMess / VLESS / Hysteria / TUIC / WireGuard / SOCKS / HTTP / SSH / AnyTLS
    "cipher",
    "password",
    "plugin",
    "plugin-opts",
    "udp-over-tcp",
    "udp-over-tcp-version",
    "protocol",
    "protocol-param",
    "obfs",
    "obfs-param",
    "uuid",
    "alterId",
    "network",
    "tls",
    "servername",
    "sni",
    "alpn",
    "skip-cert-verify",
    "fingerprint",
    "client-fingerprint",
    "flow",
    "packet-encoding",
    "global-padding",
    "authenticated-length",
    "packet-addr",
    "xudp",
    "ws-opts",
    "h2-opts",
    "http-opts",
    "grpc-opts",
    "reality-opts",
    "ss-opts",
    "ech-opts",
    "ports",
    "up",
    "down",
    "auth-str",
    "auth",
    "obfs-password",
    "recv-window-conn",
    "recv-window",
    "disable-mtu-discovery",
    "fast-open",
    "hop-interval",
    "cwnd",
    "token",
    "ip",
    "ipv6",
    "private-key",
    "public-key",
    "pre-shared-key",
    "reserved",
    "mtu",
    "remote-dns-resolve",
    "dns",
    "peers",
    "username",
    "version",
    "psk",
    "congestion-controller",
    "udp-relay-mode",
    "reduce-rtt",
    "heartbeat-interval",
    "disable-sni",
    "request-timeout",
    "max-udp-relay-packet-size",
    "idle-session-check-interval",
    "idle-session-timeout",
    "min-idle-session",
    "multiplexing",
    "portrange",
    "encryption",
    "host",
    "path",
    "headers",
];

/// Strict allowlist for personal `proxy-groups[*].type` aligned with locked `mihomo v1.19.34`
/// (deprecated `relay` group type is intentionally excluded).
const ALLOWED_GROUP_TYPES: &[&str] = &["select", "url-test", "fallback", "load-balance"];

/// Strict scalar/optional field allowlist for personal `proxy-groups[*]`.
/// Explicitly excludes `include-all`, `include-all-proxies`, `include-all-providers`,
/// `empty-fallback`, `dialer-proxy`, `interface-name`, `routing-mark`, `use`, and `<<`.
const ALLOWED_GROUP_EXTRA_FIELDS: &[&str] = &[
    "interval",
    "timeout",
    "lazy",
    "tolerance",
    "strategy",
    "expected-status",
    "disable-udp",
    "hidden",
    "max-failed-times",
    "filter",
    "exclude-filter",
    "exclude-type",
];

/// Explicit forbidden fields on personal `proxy-groups[*]` that trigger a sanitized diagnostic warning.
const FORBIDDEN_GROUP_FIELDS: &[&str] = &[
    "include-all",
    "include-all-proxies",
    "include-all-providers",
    "empty-fallback",
    "dialer-proxy",
];

/// Standard 3-column `mihomo v1.19.34` rule types (`TYPE,PAYLOAD,TARGET[,MODIFIER...]`).
/// `RULE-SET` is handled separately and stripped because remote providers are not passed through to `mihomo`.
const STANDARD_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "GEOSITE",
    "GEOIP",
    "IP-CIDR",
    "IP-CIDR6",
    "SRC-IP-CIDR",
    "IP-SUFFIX",
    "SRC-IP-SUFFIX",
    "SRC-PORT",
    "DST-PORT",
    "IN-PORT",
    "IN-TYPE",
    "IN-USER",
    "IN-NAME",
    "PROCESS-PATH",
    "PROCESS-PATH-WILDCARD",
    "PROCESS-NAME",
    "PROCESS-NAME-WILDCARD",
    "UID",
    "NETWORK",
    "DSCP",
];

/// Mihomo rule types whose target proxy is ALWAYS the LAST comma-separated column
/// (`TYPE,PAYLOAD_MAY_CONTAIN_COMMAS,TARGET`), with no trailing modifiers.
const LAST_COLUMN_TARGET_RULE_TYPES: &[&str] = &[
    "DOMAIN-REGEX",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "AND",
    "OR",
    "NOT",
];

const FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "*.local",
    "localhost.ptlogin2.qq.com",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "time.*.com",
    "ntp.*.com",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
];

const CLAUDE_DNS_UPSTREAM: &str = "https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT";

/// Runtime compilation parameters supplied by `guard-service`.
///
/// `controller_secret` is always redacted in `Debug`.
#[derive(Clone)]
pub struct CompileOptions {
    /// Local loopback port for `mihomo` `external-controller` (`127.0.0.1:<port>`).
    pub controller_port: u16,
    /// Per-session random secret owned exclusively by `guard-service`.
    pub controller_secret: String,
    /// Optional `mihomo` log level (defaults to `"info"`).
    pub log_level: Option<String>,
    /// Physical interface selected by the privileged Darwin service.
    pub macos_uplink: Option<String>,
    /// Allow RFC 5737 documentation IPv4 addresses during validation (tests/fixtures only; `false` in production).
    pub allow_documentation_ips: bool,
}

impl CompileOptions {
    /// Create production compile options (`allow_documentation_ips: false`).
    pub fn new(controller_port: u16, controller_secret: impl Into<String>) -> Self {
        Self {
            controller_port,
            controller_secret: controller_secret.into(),
            log_level: None,
            macos_uplink: None,
            allow_documentation_ips: false,
        }
    }
}

impl fmt::Debug for CompileOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompileOptions")
            .field("controller_port", &self.controller_port)
            .field("controller_secret", &"<redacted>")
            .field("log_level", &self.log_level)
            .field("allow_documentation_ips", &self.allow_documentation_ips)
            .finish()
    }
}

impl Drop for CompileOptions {
    fn drop(&mut self) {
        self.controller_secret.zeroize();
    }
}

/// Output of `compile_runtime_config`.
///
/// `runtime_yaml` is redacted in `Debug` because it contains relay credentials, session controller secret,
/// and personal proxy passwords. All diagnostic fields use structured counts, trusted categories, and
/// 0-based indices—never echoing raw untrusted keys, node names, rules, or URLs.
#[derive(Clone)]
pub struct CompileReport {
    /// Compiled `runtime.yaml` ready for `mihomo -t` validation and atomic activation.
    pub runtime_yaml: String,
    /// Number of personal subscription rules stripped because they matched Claude, Anthropic, core domains, or probe hosts.
    pub stripped_claude_rules_count: usize,
    /// Number of personal proxies or proxy-groups renamed due to reserved-name or case-duplicate collisions.
    pub renamed_collision_count: usize,
    /// Number of unwhitelisted top-level keys dropped from the personal subscription.
    pub dropped_top_level_keys_count: usize,
    /// Number of personal `proxy-providers` stripped (remote HTTP providers are never passed through to `mihomo`).
    pub stripped_proxy_providers_count: usize,
    /// Number of personal `rule-providers` stripped (remote HTTP providers are never passed through to `mihomo`).
    pub stripped_rule_providers_count: usize,
    /// Number of personal static proxies rejected (e.g., private/loopback/internal `server` or malformed entry).
    pub rejected_proxies_count: usize,
    /// Sanitized diagnostic warnings containing only trusted categories, counts, and 0-based indices
    /// (strictly free of raw untrusted keys, names, rules, URLs, or credentials).
    pub warnings: Vec<String>,
}

impl fmt::Debug for CompileReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompileReport")
            .field(
                "runtime_yaml",
                &format!("<redacted {} bytes>", self.runtime_yaml.len()),
            )
            .field(
                "stripped_claude_rules_count",
                &self.stripped_claude_rules_count,
            )
            .field("renamed_collision_count", &self.renamed_collision_count)
            .field(
                "dropped_top_level_keys_count",
                &self.dropped_top_level_keys_count,
            )
            .field(
                "stripped_proxy_providers_count",
                &self.stripped_proxy_providers_count,
            )
            .field(
                "stripped_rule_providers_count",
                &self.stripped_rule_providers_count,
            )
            .field("rejected_proxies_count", &self.rejected_proxies_count)
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl Drop for CompileReport {
    fn drop(&mut self) {
        self.runtime_yaml.zeroize();
    }
}

#[derive(Default)]
struct SanitizedPersonal {
    proxies: Vec<Value>,
    proxy_groups: Vec<Value>,
    rules: Vec<String>,
    stripped_claude_rules_count: usize,
    renamed_collision_count: usize,
    dropped_top_level_keys_count: usize,
    stripped_proxy_providers_count: usize,
    stripped_rule_providers_count: usize,
    rejected_proxies_count: usize,
    warnings: Vec<String>,
}

#[derive(Default)]
struct NamePlan {
    /// Exact trimmed raw name -> final unique name (for renamed reserved names & order-independent case duplicates).
    exact_renames: HashMap<String, String>,
    /// Lowercased reserved name -> canonical renamed personal target (e.g. `team-claude-exit` -> `USER-TEAM-CLAUDE-EXIT`).
    reserved_renames_lower: HashMap<String, String>,
    /// Lowercased canonical name -> exact emitted name (for surviving personal targets).
    canonical_by_lower: HashMap<String, String>,
    renamed_count: usize,
}

impl NamePlan {
    fn resolve_defined_name(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        if let Some(renamed) = self.exact_renames.get(trimmed) {
            return renamed.clone();
        }
        trimmed.to_string()
    }

    fn resolve_reference(&self, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if let Some(renamed) = self.exact_renames.get(trimmed) {
            return Some(renamed.clone());
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(renamed) = self.reserved_renames_lower.get(&lower) {
            return Some(renamed.clone());
        }
        None
    }
}

struct PendingProxy {
    idx: usize,
    final_name: String,
    mapping: Mapping,
    raw_dialer_proxy: Option<String>,
}

/// Compile a verified `.teamkey` and optional untrusted personal subscription YAML
/// into a hardened `mihomo` `runtime.yaml` strictly following SPEC Section 5.
///
/// Security guarantee (P0): `config-compiler` NEVER emits `proxy-providers` or `rule-providers`
/// into `runtime.yaml`. Untrusted remote HTTP providers are stripped here and deferred to
/// `guard-service`'s constrained pre-fetcher in Step 3.
pub fn compile_runtime_config(
    teamkey: &TeamKey,
    personal_yaml: Option<&str>,
    options: &CompileOptions,
) -> Result<CompileReport, CompileError> {
    let policy = if options.allow_documentation_ips {
        ValidationPolicy::allow_documentation()
    } else {
        ValidationPolicy::strict()
    };
    teamkey.validate_with_policy(policy)?;
    validate_options(options)?;

    let claude_domains = deduplicate_lowercase(&teamkey.constraints.claude_domains);
    let probe_hosts = teamkey.probe_hosts()?;

    let sanitized = match personal_yaml {
        Some(raw) if !raw.trim().is_empty() => sanitize_personal_subscription(
            raw,
            &claude_domains,
            &probe_hosts,
            options.allow_documentation_ips,
        )?,
        _ => SanitizedPersonal::default(),
    };

    let has_personal = personal_yaml.is_some_and(|raw| !raw.trim().is_empty());

    let mut root = Mapping::new();

    // 1. Hardened top-level security template (SPEC Section 5.2, P0-3).
    // Top-level `ipv6: true` ensures mihomo assigns an IPv6 address & routes to TUN so IPv6
    // traffic enters TUN and hits our leading `IP-CIDR6,::/0,REJECT,no-resolve` rule instead of
    // escaping via physical NIC; `dns.ipv6` remains `false` so mihomo never synthesizes AAAA.
    // Explicitly omits `port`, `socks-port`, `mixed-port`, `redir-port`, `tproxy-port`,
    // `proxy-providers`, and `rule-providers`.
    insert_str(&mut root, "mode", "rule");
    insert_str(
        &mut root,
        "log-level",
        options.log_level.as_deref().unwrap_or("info"),
    );
    insert_bool(&mut root, "ipv6", true);
    insert_bool(&mut root, "allow-lan", false);
    insert_str(
        &mut root,
        "external-controller",
        &format!("127.0.0.1:{}", options.controller_port),
    );
    insert_str(&mut root, "secret", &options.controller_secret);
    insert_bool(&mut root, "geodata-mode", false);
    insert_bool(&mut root, "geo-auto-update", false);

    // 2. TUN block with IPv6 takeover (SPEC Section 5.2, P0-3).
    if let Some(uplink) = &options.macos_uplink {
        insert_str(&mut root, "interface-name", uplink);
    }
    root.insert(str_val("tun"), Value::Mapping(build_tun_block(options)));

    // 3. DNS block with dynamic dns_profile & nameserver-policy (SPEC Section 5.2).
    root.insert(
        str_val("dns"),
        Value::Mapping(build_dns_block(
            teamkey.dns_profile,
            &claude_domains,
            &probe_hosts,
        )),
    );

    // 3b. Sniffer block covering TLS/QUIC (443) + HTTP (80) & force-domain for all claude_domains + probe_hosts (P0-2, P0-A).
    root.insert(
        str_val("sniffer"),
        Value::Mapping(build_sniffer_block(&claude_domains, &probe_hosts)),
    );

    // 4. Proxies: fixed TEAM-CLAUDE-EXIT node at index 0, followed by sanitized personal proxies.
    let mut proxies = Vec::with_capacity(1 + sanitized.proxies.len());
    proxies.push(Value::Mapping(build_team_exit_proxy(teamkey)));
    proxies.extend(sanitized.proxies);
    root.insert(str_val("proxies"), Value::Sequence(proxies));

    // 5. Optional sanitized proxy-groups (proxy-providers & rule-providers are NEVER emitted).
    if !sanitized.proxy_groups.is_empty() {
        root.insert(
            str_val("proxy-groups"),
            Value::Sequence(sanitized.proxy_groups),
        );
    }

    // 6. Rules: strict prepend order (SPEC Section 5.3, P0-3) + sanitized personal rules or MATCH,DIRECT.
    let mut rules = build_prepend_rules(teamkey, &claude_domains, &probe_hosts);
    if has_personal && !sanitized.rules.is_empty() {
        let has_match = sanitized.rules.iter().any(|r| r.starts_with("MATCH,"));
        rules.extend(sanitized.rules.into_iter().map(Value::String));
        if !has_match {
            rules.push(str_val("MATCH,DIRECT"));
        }
    } else {
        rules.push(str_val("MATCH,DIRECT"));
    }
    root.insert(str_val("rules"), Value::Sequence(rules));

    let runtime_yaml = serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|_| CompileError::YamlSerialization)?;
    if runtime_yaml.len() > MAX_RUNTIME_YAML_BYTES {
        return Err(CompileError::InvalidPersonalYaml(format!(
            "compiled runtime.yaml exceeds maximum allowed size ({MAX_RUNTIME_YAML_BYTES} bytes)"
        )));
    }

    Ok(CompileReport {
        runtime_yaml,
        stripped_claude_rules_count: sanitized.stripped_claude_rules_count,
        renamed_collision_count: sanitized.renamed_collision_count,
        dropped_top_level_keys_count: sanitized.dropped_top_level_keys_count,
        stripped_proxy_providers_count: sanitized.stripped_proxy_providers_count,
        stripped_rule_providers_count: sanitized.stripped_rule_providers_count,
        rejected_proxies_count: sanitized.rejected_proxies_count,
        warnings: sanitized.warnings,
    })
}

/// Compile a minimal fail-closed Kill-Switch `runtime.yaml` (P0-1, P0-2, P0-3, P0-A, P0-E):
/// retains TUN (with IPv6 takeover), DNS (`ipv6: false`), `sniffer`, and local `external-controller`,
/// emits NO personal proxies/rules, unconditionally `REJECT`s IPv6 (via `SRC-IP-CIDR,::/0,REJECT` +
/// `IP-CIDR6,::/0,REJECT,no-resolve`), ALL `claude_domains` AND ALL `probe_urls` hosts (TCP + QUIC
/// UDP/443), and allows unrelated daily traffic via `MATCH,DIRECT`.
pub fn compile_killswitch_config(
    teamkey: &TeamKey,
    options: &CompileOptions,
) -> Result<CompileReport, CompileError> {
    let validation_policy = if options.allow_documentation_ips {
        ValidationPolicy::allow_documentation()
    } else {
        ValidationPolicy::strict()
    };
    teamkey.validate_with_policy(validation_policy)?;
    validate_options(options)?;

    let claude_domains = deduplicate_lowercase(&teamkey.constraints.claude_domains);
    let probe_hosts = teamkey.probe_hosts()?;

    let mut root = Mapping::new();
    insert_str(&mut root, "mode", "rule");
    insert_str(
        &mut root,
        "log-level",
        options.log_level.as_deref().unwrap_or("info"),
    );
    insert_bool(&mut root, "ipv6", true);
    insert_bool(&mut root, "allow-lan", false);
    insert_str(
        &mut root,
        "external-controller",
        &format!("127.0.0.1:{}", options.controller_port),
    );
    insert_str(&mut root, "secret", &options.controller_secret);
    insert_bool(&mut root, "geodata-mode", false);
    insert_bool(&mut root, "geo-auto-update", false);

    if let Some(uplink) = &options.macos_uplink {
        insert_str(&mut root, "interface-name", uplink);
    }
    root.insert(str_val("tun"), Value::Mapping(build_tun_block(options)));
    root.insert(
        str_val("dns"),
        Value::Mapping(build_killswitch_dns_block(teamkey.dns_profile)),
    );
    root.insert(
        str_val("sniffer"),
        Value::Mapping(build_sniffer_block(&claude_domains, &probe_hosts)),
    );
    root.insert(str_val("proxies"), Value::Sequence(Vec::new()));

    let mut rules = Vec::with_capacity(3 + claude_domains.len() * 2 + probe_hosts.len() * 2);
    // P0-E: Match `metadata.SrcIP` FIRST (immune to `sniffer.override-destination: true` clearing
    // `DstIP`), followed by `IP-CIDR6,::/0,REJECT,no-resolve` as defense-in-depth for unsniffed IPv6.
    rules.push(str_val("SRC-IP-CIDR,::/0,REJECT"));
    rules.push(str_val("IP-CIDR6,::/0,REJECT,no-resolve"));
    for domain in &claude_domains {
        rules.push(str_val(&format!(
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT"
        )));
    }
    for host in &probe_hosts {
        rules.push(str_val(&format!(
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,{host})),REJECT"
        )));
    }
    for domain in &claude_domains {
        rules.push(str_val(&format!("DOMAIN-SUFFIX,{domain},REJECT")));
    }
    // P0-A: Explicitly REJECT all `probe_urls` hosts BEFORE `MATCH,DIRECT` so standalone probe
    // endpoints never silently fall back to direct ISP traffic under Kill-Switch.
    for host in &probe_hosts {
        rules.push(str_val(&format!("DOMAIN,{host},REJECT")));
    }
    rules.push(str_val("MATCH,DIRECT"));
    root.insert(str_val("rules"), Value::Sequence(rules));

    let runtime_yaml = serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|_| CompileError::YamlSerialization)?;
    if runtime_yaml.len() > MAX_RUNTIME_YAML_BYTES {
        return Err(CompileError::InvalidPersonalYaml(format!(
            "compiled killswitch runtime.yaml exceeds maximum allowed size ({MAX_RUNTIME_YAML_BYTES} bytes)"
        )));
    }

    Ok(CompileReport {
        runtime_yaml,
        stripped_claude_rules_count: 0,
        renamed_collision_count: 0,
        dropped_top_level_keys_count: 0,
        stripped_proxy_providers_count: 0,
        stripped_rule_providers_count: 0,
        rejected_proxies_count: 0,
        warnings: vec![
            "已激活 Service 侧 Fail-Closed Kill-Switch：全量 Claude 域名与 IPv6 流量已强制 REJECT，普通日常站点保持 DIRECT".into(),
        ],
    })
}

fn validate_options(options: &CompileOptions) -> Result<(), CompileError> {
    if options.controller_port == 0 {
        return Err(CompileError::InvalidOptions(
            "controller_port must be in 1..=65535".into(),
        ));
    }
    if options.controller_secret.trim().is_empty()
        || options
            .controller_secret
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CompileError::InvalidOptions(
            "controller_secret must be non-empty without whitespace or control characters".into(),
        ));
    }
    if options
        .macos_uplink
        .as_deref()
        .is_some_and(|name| !is_macos_physical_interface_name(name))
    {
        return Err(CompileError::InvalidOptions(
            "invalid macOS physical uplink".into(),
        ));
    }
    if let Some(ref level) = options.log_level {
        match level.as_str() {
            "silent" | "error" | "warning" | "info" | "debug" => {}
            _ => {
                return Err(CompileError::InvalidOptions(
                    "unsupported log_level (expected silent|error|warning|info|debug)".into(),
                ))
            }
        }
    }
    Ok(())
}

/// Product-owned route exceptions. Personal YAML cannot supply TUN settings.
pub const TAILSCALE_ROUTE_EXCLUSIONS: [&str; 3] =
    ["100.64.0.0/10", "100.100.100.100/32", "fd7a:115c:a1e0::/48"];

/// Darwin Ethernet and Wi-Fi interface names. The service also checks link state.
pub fn is_macos_physical_interface_name(name: &str) -> bool {
    name.strip_prefix("en").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.len() <= 6 && suffix.bytes().all(|b| b.is_ascii_digit())
    })
}

fn build_tun_block(options: &CompileOptions) -> Mapping {
    let mut tun = Mapping::new();
    insert_bool(&mut tun, "enable", true);
    insert_str(&mut tun, "stack", "mixed");
    insert_bool(&mut tun, "auto-route", true);
    insert_bool(
        &mut tun,
        "auto-detect-interface",
        options.macos_uplink.is_none(),
    );
    tun.insert(
        str_val("inet4-route-address"),
        Value::Sequence(
            ["0.0.0.0/1", "128.0.0.0/1"]
                .into_iter()
                .map(str_val)
                .collect(),
        ),
    );
    tun.insert(
        str_val("route-exclude-address"),
        Value::Sequence(
            TAILSCALE_ROUTE_EXCLUSIONS
                .into_iter()
                .map(str_val)
                .collect(),
        ),
    );
    insert_bool(&mut tun, "strict-route", true);
    // P0-3: Explicitly assign TUN IPv6 address & takeover routes so IPv6 packets enter TUN and
    // hit our leading `IP-CIDR6,::/0,REJECT,no-resolve` rule instead of escaping via physical NIC.
    tun.insert(
        str_val("inet6-address"),
        Value::Sequence(vec![str_val("fdfe:dcba:9876::1/126")]),
    );
    tun.insert(
        str_val("inet6-route-address"),
        Value::Sequence(vec![str_val("::/1"), str_val("8000::/1")]),
    );
    tun.insert(
        str_val("dns-hijack"),
        Value::Sequence(vec![str_val("any:53"), str_val("tcp://any:53")]),
    );
    tun
}

/// Build `mihomo v1.19.34` sniffer block (P0-2, P0-A) covering TLS/QUIC (443) and HTTP (80) with
/// `force-domain` synced to all `claude_domains` (exact + `+.` wildcard) AND all `probe_hosts` so
/// DoH, cached DNS, or IP-literal connections to Claude or probe hosts cannot bypass domain rules.
fn build_sniffer_block(claude_domains: &[String], probe_hosts: &[String]) -> Mapping {
    let mut sniffer = Mapping::new();
    insert_bool(&mut sniffer, "enable", true);
    insert_bool(&mut sniffer, "force-dns-mapping", true);
    insert_bool(&mut sniffer, "parse-pure-ip", true);
    insert_bool(&mut sniffer, "override-destination", true);

    let mut tls_cfg = Mapping::new();
    tls_cfg.insert(
        str_val("ports"),
        Value::Sequence(vec![Value::Number(443u16.into())]),
    );
    let mut quic_cfg = Mapping::new();
    quic_cfg.insert(
        str_val("ports"),
        Value::Sequence(vec![Value::Number(443u16.into())]),
    );
    let mut http_cfg = Mapping::new();
    http_cfg.insert(
        str_val("ports"),
        Value::Sequence(vec![Value::Number(80u16.into())]),
    );

    let mut sniff = Mapping::new();
    sniff.insert(str_val("TLS"), Value::Mapping(tls_cfg));
    sniff.insert(str_val("QUIC"), Value::Mapping(quic_cfg));
    sniff.insert(str_val("HTTP"), Value::Mapping(http_cfg));
    sniffer.insert(str_val("sniff"), Value::Mapping(sniff));

    let mut seen = HashSet::new();
    let mut force_domains = Vec::with_capacity(claude_domains.len() * 2 + probe_hosts.len());
    for domain in claude_domains {
        if seen.insert(domain.clone()) {
            force_domains.push(str_val(domain));
        }
        let wildcard = format!("+.{domain}");
        if seen.insert(wildcard.clone()) {
            force_domains.push(str_val(&wildcard));
        }
    }
    for host in probe_hosts {
        let lower = host.trim().to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            force_domains.push(str_val(&lower));
        }
    }
    sniffer.insert(str_val("force-domain"), Value::Sequence(force_domains));

    sniffer
}

fn build_killswitch_dns_block(profile: DnsProfile) -> Mapping {
    let mut dns = Mapping::new();
    insert_bool(&mut dns, "enable", true);
    insert_bool(&mut dns, "ipv6", false);
    insert_str(&mut dns, "enhanced-mode", "fake-ip");
    insert_str(&mut dns, "fake-ip-range", "198.18.0.1/16");
    dns.insert(
        str_val("fake-ip-filter"),
        Value::Sequence(FAKE_IP_FILTER.iter().map(|s| str_val(s)).collect()),
    );

    let (bootstrap, doh) = match profile {
        DnsProfile::Cn => (
            vec!["223.5.5.5", "119.29.29.29"],
            vec![
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query",
            ],
        ),
        DnsProfile::Global => (
            vec!["1.1.1.1", "8.8.8.8"],
            vec![
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query",
            ],
        ),
    };

    dns.insert(
        str_val("default-nameserver"),
        Value::Sequence(bootstrap.iter().map(|s| str_val(s)).collect()),
    );
    dns.insert(
        str_val("nameserver"),
        Value::Sequence(doh.iter().map(|s| str_val(s)).collect()),
    );
    dns
}

fn build_dns_block(
    profile: DnsProfile,
    claude_domains: &[String],
    probe_hosts: &[String],
) -> Mapping {
    let mut dns = Mapping::new();
    insert_bool(&mut dns, "enable", true);
    insert_bool(&mut dns, "ipv6", false);
    insert_str(&mut dns, "enhanced-mode", "fake-ip");
    insert_str(&mut dns, "fake-ip-range", "198.18.0.1/16");
    dns.insert(
        str_val("fake-ip-filter"),
        Value::Sequence(FAKE_IP_FILTER.iter().map(|s| str_val(s)).collect()),
    );

    let (bootstrap, doh) = match profile {
        DnsProfile::Cn => (
            vec!["223.5.5.5", "119.29.29.29"],
            vec![
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query",
            ],
        ),
        DnsProfile::Global => (
            vec!["1.1.1.1", "8.8.8.8"],
            vec![
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query",
            ],
        ),
    };

    dns.insert(
        str_val("default-nameserver"),
        Value::Sequence(bootstrap.iter().map(|s| str_val(s)).collect()),
    );
    dns.insert(
        str_val("proxy-server-nameserver"),
        Value::Sequence(bootstrap.iter().map(|s| str_val(s)).collect()),
    );
    dns.insert(
        str_val("nameserver"),
        Value::Sequence(doh.iter().map(|s| str_val(s)).collect()),
    );

    // Dynamic nameserver-policy covering all claude_domains (+.<domain>) and all probe_urls hosts.
    let mut policy = Mapping::new();
    for domain in claude_domains {
        policy.insert(
            str_val(&format!("+.{domain}")),
            str_val(CLAUDE_DNS_UPSTREAM),
        );
    }
    for host in probe_hosts {
        policy.insert(str_val(host), str_val(CLAUDE_DNS_UPSTREAM));
    }
    dns.insert(str_val("nameserver-policy"), Value::Mapping(policy));

    dns
}

/// Private HTTP transport for one user-mode credential generation. No TUN, controller,
/// personal routes or direct fallback. The public CONNECT gate owns client admission.
pub fn compile_connect_transport(
    key: &TeamKey,
    port: u16,
    password: &str,
) -> Result<String, CompileError> {
    compile_private_connect(key, port, password, false)
}

/// Formal user-mode never schedules Geo updates. The pinned kernel has no
/// switch covering on-demand downloads, so this configuration also omits
/// the Geo rules, fallback and providers that could invoke those loaders.
pub fn compile_formal_connect_transport(
    key: &TeamKey,
    port: u16,
    password: &str,
) -> Result<String, CompileError> {
    compile_private_connect(key, port, password, true)
}

fn compile_private_connect(
    key: &TeamKey,
    port: u16,
    password: &str,
    explicit_geo_update_policy: bool,
) -> Result<String, CompileError> {
    key.validate_with_policy(ValidationPolicy::strict())?;
    if port == 0 || password.len() != 64 || !password.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(CompileError::InvalidOptions(
            "invalid private transport binding".into(),
        ));
    }
    let mut config = Mapping::new();
    config.insert(str_val("port"), Value::Number(port.into()));
    insert_bool(&mut config, "allow-lan", false);
    insert_str(&mut config, "bind-address", "127.0.0.1");
    insert_str(&mut config, "mode", "rule");
    insert_str(&mut config, "find-process-mode", "off");
    if explicit_geo_update_policy {
        insert_bool(&mut config, "geo-auto-update", false);
    }
    config.insert(
        str_val("authentication"),
        Value::Sequence(vec![str_val(&format!("guard:{password}"))]),
    );
    config.insert(
        str_val("proxies"),
        Value::Sequence(vec![Value::Mapping(build_team_exit_proxy(key))]),
    );
    let mut rules = Vec::new();
    for domain in &key.constraints.claude_domains {
        let domain = domain.to_ascii_lowercase();
        let kind = if shared_types::OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS.contains(&domain.as_str()) {
            "DOMAIN"
        } else {
            "DOMAIN-SUFFIX"
        };
        rules.push(str_val(&format!("{kind},{domain},{TEAM_EXIT_PROXY_NAME}")));
    }
    for host in key.probe_hosts()? {
        rules.push(str_val(&format!("DOMAIN,{host},{TEAM_EXIT_PROXY_NAME}")));
    }
    rules.push(str_val("MATCH,REJECT"));
    config.insert(str_val("rules"), Value::Sequence(rules));
    serde_yaml::to_string(&config).map_err(|_| CompileError::YamlSerialization)
}

fn build_team_exit_proxy(teamkey: &TeamKey) -> Mapping {
    let mut reality = Mapping::new();
    insert_str(&mut reality, "public-key", &teamkey.relay.public_key);
    insert_str(&mut reality, "short-id", &teamkey.relay.short_id);

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", TEAM_EXIT_PROXY_NAME);
    insert_str(&mut proxy, "type", "vless");
    insert_str(&mut proxy, "server", &teamkey.relay.server);
    proxy.insert(str_val("port"), Value::Number(teamkey.relay.port.into()));
    insert_str(&mut proxy, "uuid", &teamkey.relay.uuid);
    insert_str(&mut proxy, "network", "tcp");
    insert_bool(&mut proxy, "tls", true);
    insert_bool(&mut proxy, "udp", true);
    insert_str(&mut proxy, "flow", &teamkey.relay.flow);
    insert_str(&mut proxy, "servername", &teamkey.relay.sni);
    insert_str(&mut proxy, "client-fingerprint", &teamkey.relay.fingerprint);
    proxy.insert(str_val("reality-opts"), Value::Mapping(reality));
    proxy
}

fn build_prepend_rules(
    teamkey: &TeamKey,
    claude_domains: &[String],
    probe_hosts: &[String],
) -> Vec<Value> {
    let mut rules = Vec::with_capacity(3 + claude_domains.len() * 2 + probe_hosts.len());

    // 0a. P0-E: Deterministically reject ALL IPv6 traffic entering TUN via `SRC-IP-CIDR,::/0,REJECT`.
    // In mihomo v1.19.34, `sniffer.override-destination: true` clears `metadata.DstIP` when TLS/QUIC/HTTP
    // sniffing succeeds, which can cause destination-only `IP-CIDR6` rules to miss; `sniffer` NEVER
    // mutates `metadata.SrcIP`, so every IPv6 connection sourced from TUN's `inet6-address`
    // (`fdfe:dcba:9876::1/126`) hits `SRC-IP-CIDR,::/0,REJECT` 100% of the time without matching IPv4.
    rules.push(str_val("SRC-IP-CIDR,::/0,REJECT"));

    // 0b. P0-3 / P0-E defense-in-depth: also reject unsniffed IPv6 destinations directly.
    rules.push(str_val("IP-CIDR6,::/0,REJECT,no-resolve"));

    // 1. Prevent relay public IP loopback or accidental routing via personal airport.
    rules.push(str_val(&format!(
        "IP-CIDR,{}/32,DIRECT,no-resolve",
        teamkey.relay.server
    )));

    // 2. Block QUIC (UDP 443) for ALL claude_domains to force TCP/HTTPS over the Singapore fixed exit.
    for domain in claude_domains {
        rules.push(str_val(&format!(
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT"
        )));
    }

    // 3. Hard-locked domain rules directly targeting single node TEAM-CLAUDE-EXIT (no fallback).
    for domain in claude_domains {
        rules.push(str_val(&format!(
            "DOMAIN-SUFFIX,{domain},{TEAM_EXIT_PROXY_NAME}"
        )));
    }
    for host in probe_hosts {
        rules.push(str_val(&format!("DOMAIN,{host},{TEAM_EXIT_PROXY_NAME}")));
    }

    rules
}

fn sanitize_personal_subscription(
    raw_yaml: &str,
    claude_domains: &[String],
    probe_hosts: &[String],
    allow_documentation_ips: bool,
) -> Result<SanitizedPersonal, CompileError> {
    let parsed: Value = parse_safe_yaml(raw_yaml, YamlSafetyLimits::default())
        .map_err(|e| CompileError::InvalidPersonalYaml(e.to_string()))?;

    let top_map = match parsed {
        Value::Null => return Ok(SanitizedPersonal::default()),
        Value::Mapping(map) => map,
        _ => {
            return Err(CompileError::InvalidPersonalYaml(
                "personal subscription root must be a YAML mapping".into(),
            ))
        }
    };

    let mut out = SanitizedPersonal::default();

    // Stage 0: Count & drop all non-whitelisted top-level keys (including YAML merge key `<<`),
    // strictly without echoing untrusted key text into warnings or reports.
    let mut non_string_top_keys = 0usize;
    for (k, _) in &top_map {
        if let Some(key_str) = k.as_str() {
            if !ALLOWED_TOP_LEVEL_KEYS.contains(&key_str) {
                out.dropped_top_level_keys_count += 1;
            }
        } else {
            out.dropped_top_level_keys_count += 1;
            non_string_top_keys += 1;
        }
    }
    if out.dropped_top_level_keys_count > 0 {
        out.warnings.push(format!(
            "dropped {} disallowed top-level key(s) from personal subscription",
            out.dropped_top_level_keys_count
        ));
    }
    if non_string_top_keys > 0 {
        out.warnings.push(format!(
            "dropped {non_string_top_keys} non-string top-level key(s) from personal subscription"
        ));
    }

    // Stage 1 (P0): Strip ALL `proxy-providers` and `rule-providers`—never pass remote providers to mihomo.
    if let Some(val) = top_map.get(str_val("proxy-providers")) {
        out.stripped_proxy_providers_count =
            strip_provider_section("proxy-providers", val, &mut out.warnings)?;
    }
    if let Some(val) = top_map.get(str_val("rule-providers")) {
        out.stripped_rule_providers_count =
            strip_provider_section("rule-providers", val, &mut out.warnings)?;
    }

    // Validate top-level types for `proxies` and `proxy-groups`.
    let proxies_seq = match top_map.get(str_val("proxies")) {
        None | Some(Value::Null) => None,
        Some(Value::Sequence(seq)) => Some(seq),
        Some(_) => {
            return Err(CompileError::InvalidPersonalYaml(
                "`proxies` must be a YAML sequence".into(),
            ))
        }
    };

    let groups_seq = match top_map.get(str_val("proxy-groups")) {
        None | Some(Value::Null) => None,
        Some(Value::Sequence(seq)) => Some(seq),
        Some(_) => {
            return Err(CompileError::InvalidPersonalYaml(
                "`proxy-groups` must be a YAML sequence".into(),
            ))
        }
    };

    // Stage 2 (P2-2): Build deterministic, order-independent collision-free name plan across
    // personal `proxies` and `proxy-groups`, reserving TEAM-CLAUDE-EXIT, GLOBAL, default, and built-ins.
    let name_plan = build_order_independent_name_plan(proxies_seq, groups_seq, &mut out.warnings);
    out.renamed_collision_count = name_plan.renamed_count;

    // Stage 3: Rebuild & validate personal `proxies` (strict field allowlist + P1-1 public server check).
    let mut pending_proxies: Vec<PendingProxy> = Vec::new();
    let mut emitted_outbound_lower: HashSet<String> = HashSet::new();
    let mut surviving_proxy_names: HashSet<String> = HashSet::new();

    if let Some(seq) = proxies_seq {
        for (idx, item) in seq.iter().enumerate() {
            let Some(orig_map) = item.as_mapping() else {
                out.rejected_proxies_count += 1;
                out.warnings.push(format!(
                    "skipped non-mapping entry in personal `proxies` at index {idx}"
                ));
                continue;
            };
            match rebuild_personal_proxy(
                idx,
                orig_map,
                &name_plan,
                allow_documentation_ips,
                &mut emitted_outbound_lower,
                &mut out.warnings,
            ) {
                Some(pending) => {
                    surviving_proxy_names.insert(pending.final_name.clone());
                    pending_proxies.push(pending);
                }
                None => {
                    out.rejected_proxies_count += 1;
                }
            }
        }
    }

    // Stage 4a: Identify structurally valid personal proxy-groups (allowed type, unique name) so
    // group members and `dialer-proxy` can validate against surviving groups too.
    let mut valid_group_entries: Vec<(usize, &Mapping, String, String)> = Vec::new();
    let mut surviving_group_names: HashSet<String> = HashSet::new();

    if let Some(seq) = groups_seq {
        for (idx, item) in seq.iter().enumerate() {
            let Some(orig_map) = item.as_mapping() else {
                out.warnings.push(format!(
                    "skipped non-mapping entry in personal `proxy-groups` at index {idx}"
                ));
                continue;
            };
            let Some(orig_name) = orig_map.get(str_val("name")).and_then(Value::as_str) else {
                out.warnings.push(format!(
                    "skipped personal proxy-group at index {idx}: missing string `name`"
                ));
                continue;
            };
            if orig_name.trim().is_empty() {
                out.warnings.push(format!(
                    "skipped personal proxy-group at index {idx}: empty `name`"
                ));
                continue;
            }
            let Some(group_type) = orig_map.get(str_val("type")).and_then(Value::as_str) else {
                out.warnings.push(format!(
                    "skipped personal proxy-group at index {idx}: missing string `type`"
                ));
                continue;
            };
            let normalized_type = group_type.trim().to_ascii_lowercase();
            if !ALLOWED_GROUP_TYPES.contains(&normalized_type.as_str()) {
                out.warnings.push(format!(
                    "skipped personal proxy-group at index {idx}: disallowed group type"
                ));
                continue;
            }

            let final_name = name_plan.resolve_defined_name(orig_name);
            let final_lower = final_name.to_ascii_lowercase();
            if !emitted_outbound_lower.insert(final_lower) {
                out.warnings.push(format!(
                    "skipped duplicate personal proxy-group at index {idx}"
                ));
                continue;
            }

            surviving_group_names.insert(final_name.clone());
            valid_group_entries.push((idx, orig_map, final_name, normalized_type));
        }
    }

    // Build complete set of surviving personal outbound names (proxies + valid proxy-groups).
    let mut surviving_personal_outbounds: HashMap<String, String> = HashMap::new();
    for name in surviving_proxy_names
        .iter()
        .chain(surviving_group_names.iter())
    {
        surviving_personal_outbounds.insert(name.to_ascii_lowercase(), name.clone());
    }

    // Stage 3b: Finalize `dialer-proxy` on surviving personal proxies against surviving personal outbounds.
    for mut pending in pending_proxies {
        if let Some(raw_dp) = pending.raw_dialer_proxy.take() {
            if let Some(resolved) =
                resolve_personal_policy_ref(&raw_dp, &name_plan, &surviving_personal_outbounds)
            {
                if !resolved.eq_ignore_ascii_case(&pending.final_name) {
                    insert_str(&mut pending.mapping, "dialer-proxy", &resolved);
                } else {
                    out.warnings.push(format!(
                        "stripped self-referencing `dialer-proxy` from personal proxy at index {}",
                        pending.idx
                    ));
                }
            } else {
                out.warnings.push(format!(
                    "stripped disallowed `dialer-proxy` from personal proxy at index {}",
                    pending.idx
                ));
            }
        }
        out.proxies.push(Value::Mapping(pending.mapping));
    }

    // Stage 4b: Rebuild valid personal `proxy-groups` via strict allowlist (stripping `use`,
    // `include-all*`, `empty-fallback`, `dialer-proxy`, `<<`, `GLOBAL`, unauthorized `TEAM-CLAUDE-EXIT`,
    // dangling members, and invalid health-check URLs).
    for (idx, orig_map, final_name, normalized_type) in valid_group_entries {
        let rebuilt = rebuild_personal_proxy_group(
            idx,
            orig_map,
            &final_name,
            &normalized_type,
            &name_plan,
            &surviving_personal_outbounds,
            allow_documentation_ips,
            &mut out.warnings,
        );
        out.proxy_groups.push(Value::Mapping(rebuilt));
    }

    // Stage 5: Parse, validate, and normalize personal `rules` aligned with `mihomo v1.19.34` grammar.
    if let Some(val) = top_map.get(str_val("rules")) {
        match val {
            Value::Null => {}
            Value::Sequence(seq) => {
                for (rule_idx, item) in seq.iter().enumerate() {
                    let Some(rule_str) = item.as_str() else {
                        out.warnings.push(format!(
                            "skipped non-string entry in personal `rules` at index {rule_idx}"
                        ));
                        continue;
                    };
                    let trimmed = rule_str.trim();
                    if trimmed.is_empty() {
                        continue;
                    }

                    match sanitize_personal_rule(
                        rule_idx,
                        trimmed,
                        claude_domains,
                        probe_hosts,
                        &name_plan,
                        &surviving_personal_outbounds,
                        &mut out.warnings,
                    ) {
                        RuleSanitizeOutcome::Keep(normalized) => out.rules.push(normalized),
                        RuleSanitizeOutcome::StrippedProtected => {
                            out.stripped_claude_rules_count += 1;
                        }
                        RuleSanitizeOutcome::Dropped => {}
                    }
                }
            }
            _ => {
                return Err(CompileError::InvalidPersonalYaml(
                    "`rules` must be a YAML sequence".into(),
                ))
            }
        }
    }

    Ok(out)
}

fn strip_provider_section(
    section_name: &'static str,
    val: &Value,
    warnings: &mut Vec<String>,
) -> Result<usize, CompileError> {
    let map = match val {
        Value::Null => return Ok(0),
        Value::Mapping(m) => m,
        _ => {
            return Err(CompileError::InvalidPersonalYaml(format!(
                "`{section_name}` must be a YAML mapping"
            )))
        }
    };

    let count = map.keys().filter(|k| k.as_str() != Some("<<")).count();
    let has_merge = map.keys().any(|k| k.as_str() == Some("<<"));
    if has_merge {
        warnings.push(format!(
            "stripped YAML merge key `<<` from `{section_name}`"
        ));
    }
    if count > 0 {
        warnings.push(format!(
            "stripped {count} personal `{section_name}` entry(ies); remote provider passthrough to mihomo is disabled"
        ));
    }
    Ok(count)
}

/// Build an order-independent name plan for personal `proxies` and `proxy-groups`:
/// - Reserves `TEAM-CLAUDE-EXIT`, `GLOBAL`, `default`, and built-in policies (`DIRECT`, `REJECT`, etc.).
/// - Eliminates input-order dependence when two distinct entries differ only by ASCII case
///   (the lexicographically smallest casing keeps its name; others get deterministic suffixes).
fn build_order_independent_name_plan(
    proxies_seq: Option<&Vec<Value>>,
    groups_seq: Option<&Vec<Value>>,
    warnings: &mut Vec<String>,
) -> NamePlan {
    let mut plan = NamePlan::default();

    // Group all distinct trimmed raw names by ASCII lowercase key (BTreeMap/BTreeSet => deterministic order).
    let mut by_lower: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut record_from_seq = |seq: Option<&Vec<Value>>| {
        if let Some(items) = seq {
            for item in items {
                if let Some(name) = mapping_str(item, "name") {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        by_lower
                            .entry(trimmed.to_ascii_lowercase())
                            .or_default()
                            .insert(trimmed.to_string());
                    }
                }
            }
        }
    };
    record_from_seq(proxies_seq);
    record_from_seq(groups_seq);

    // Pre-populate `used_names_lower` with ALL reserved names + ALL non-reserved lowercased names
    // so newly allocated names can NEVER collide with any existing name regardless of order.
    let mut used_names_lower: HashSet<String> = RESERVED_BUILTIN_NAMES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for lower in by_lower.keys() {
        if !is_reserved_outbound_name(lower) {
            used_names_lower.insert(lower.clone());
        }
    }

    let mut reserved_renamed = 0usize;
    let mut case_dup_renamed = 0usize;

    for (lower, raw_casings) in by_lower {
        if is_reserved_outbound_name(&lower) {
            let base = reserved_rename_base(&lower);
            for raw in raw_casings {
                let unique = allocate_unique_name(&base, &mut used_names_lower);
                plan.reserved_renames_lower
                    .entry(lower.clone())
                    .or_insert_with(|| unique.clone());
                plan.exact_renames.insert(raw, unique.clone());
                plan.canonical_by_lower
                    .insert(unique.to_ascii_lowercase(), unique);
                plan.renamed_count += 1;
                reserved_renamed += 1;
            }
        } else {
            let mut iter = raw_casings.into_iter();
            if let Some(primary) = iter.next() {
                plan.canonical_by_lower
                    .insert(primary.to_ascii_lowercase(), primary);
            }
            for colliding in iter {
                let unique = allocate_unique_name(&colliding, &mut used_names_lower);
                plan.exact_renames.insert(colliding, unique.clone());
                plan.canonical_by_lower
                    .insert(unique.to_ascii_lowercase(), unique);
                plan.renamed_count += 1;
                case_dup_renamed += 1;
            }
        }
    }

    if reserved_renamed > 0 {
        warnings.push(format!(
            "renamed {reserved_renamed} personal proxy/group entry(ies) colliding with reserved mihomo/team names"
        ));
    }
    if case_dup_renamed > 0 {
        warnings.push(format!(
            "renamed {case_dup_renamed} personal proxy/group entry(ies) due to case-insensitive name collision"
        ));
    }

    plan
}

fn is_reserved_outbound_name(name: &str) -> bool {
    let trimmed = name.trim();
    RESERVED_BUILTIN_NAMES
        .iter()
        .any(|reserved| trimmed.eq_ignore_ascii_case(reserved))
}

fn reserved_rename_base(lower: &str) -> String {
    if lower == TEAM_EXIT_PROXY_NAME.to_ascii_lowercase() {
        "USER-TEAM-CLAUDE-EXIT".to_string()
    } else if lower == BUILTIN_GLOBAL_GROUP.to_ascii_lowercase() {
        "USER-GLOBAL".to_string()
    } else if lower == BUILTIN_DEFAULT_RESERVED.to_ascii_lowercase() {
        "USER-default".to_string()
    } else {
        format!("USER-{}", lower.to_ascii_uppercase())
    }
}

fn rebuild_personal_proxy(
    idx: usize,
    orig_map: &Mapping,
    name_plan: &NamePlan,
    allow_documentation_ips: bool,
    emitted_outbound_lower: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Option<PendingProxy> {
    let Some(orig_name) = orig_map.get(str_val("name")).and_then(Value::as_str) else {
        warnings.push(format!(
            "skipped personal proxy at index {idx}: missing string `name`"
        ));
        return None;
    };
    if orig_name.trim().is_empty() {
        warnings.push(format!(
            "skipped personal proxy at index {idx}: empty `name`"
        ));
        return None;
    }

    let Some(proxy_type) = orig_map.get(str_val("type")).and_then(Value::as_str) else {
        warnings.push(format!(
            "skipped personal proxy at index {idx}: missing string `type`"
        ));
        return None;
    };
    let trimmed_type = proxy_type.trim();
    if trimmed_type.is_empty() {
        warnings.push(format!(
            "skipped personal proxy at index {idx}: empty `type`"
        ));
        return None;
    }

    // P1-1: Validate static proxy `server` (and WireGuard `peers[*].server`) against private/loopback/internal hosts.
    if !validate_proxy_servers(orig_map, trimmed_type, allow_documentation_ips) {
        warnings.push(format!(
            "rejected personal proxy at index {idx}: disallowed, private, or missing `server` address"
        ));
        return None;
    }

    let final_name = name_plan.resolve_defined_name(orig_name);
    if !emitted_outbound_lower.insert(final_name.to_ascii_lowercase()) {
        warnings.push(format!("skipped duplicate personal proxy at index {idx}"));
        return None;
    }

    let mut clean = Mapping::new();
    insert_str(&mut clean, "name", &final_name);
    insert_str(&mut clean, "type", trimmed_type);

    let mut raw_dialer_proxy: Option<String> = None;
    let mut stripped_disallowed_fields = 0usize;
    let mut stripped_non_string_keys = 0usize;
    let mut stripped_unsafe_nested = 0usize;

    for (k, v) in orig_map {
        let Some(key_str) = k.as_str() else {
            stripped_non_string_keys += 1;
            continue;
        };
        if key_str == "name" || key_str == "type" {
            continue;
        }
        if key_str == "<<" {
            warnings.push(format!(
                "stripped YAML merge key `<<` from personal proxy at index {idx}"
            ));
            continue;
        }
        if key_str == "dialer-proxy" {
            if let Some(dp) = v.as_str() {
                raw_dialer_proxy = Some(dp.to_string());
            } else {
                warnings.push(format!(
                    "stripped non-string `dialer-proxy` from personal proxy at index {idx}"
                ));
            }
            continue;
        }
        if !ALLOWED_PROXY_FIELDS.contains(&key_str) {
            stripped_disallowed_fields += 1;
            continue;
        }

        match sanitize_nested_yaml_value(v, 0) {
            Some(safe_val) => {
                clean.insert(str_val(key_str), safe_val);
            }
            None => {
                stripped_unsafe_nested += 1;
            }
        }
    }

    if stripped_non_string_keys > 0 {
        warnings.push(format!(
            "stripped {stripped_non_string_keys} non-string key(s) from personal proxy at index {idx}"
        ));
    }
    if stripped_disallowed_fields > 0 {
        warnings.push(format!(
            "stripped {stripped_disallowed_fields} disallowed field(s) from personal proxy at index {idx}"
        ));
    }
    if stripped_unsafe_nested > 0 {
        warnings.push(format!(
            "stripped {stripped_unsafe_nested} unsafe nested YAML value(s) from personal proxy at index {idx}"
        ));
    }

    Some(PendingProxy {
        idx,
        final_name,
        mapping: clean,
        raw_dialer_proxy,
    })
}

fn validate_proxy_servers(
    orig_map: &Mapping,
    proxy_type: &str,
    allow_documentation_ips: bool,
) -> bool {
    let mut checked_any = false;

    if let Some(server_val) = orig_map.get(str_val("server")) {
        let Some(server_str) = server_val.as_str() else {
            return false;
        };
        if validate_public_host_str(server_str, allow_documentation_ips).is_err() {
            return false;
        }
        checked_any = true;
    }

    if let Some(peers_val) = orig_map.get(str_val("peers")) {
        let Some(peers_seq) = peers_val.as_sequence() else {
            return false;
        };
        for peer in peers_seq {
            let Some(peer_map) = peer.as_mapping() else {
                return false;
            };
            let Some(peer_server) = peer_map.get(str_val("server")).and_then(Value::as_str) else {
                return false;
            };
            if validate_public_host_str(peer_server, allow_documentation_ips).is_err() {
                return false;
            }
            checked_any = true;
        }
    }

    if proxy_type.eq_ignore_ascii_case("wireguard") {
        checked_any
    } else {
        orig_map.get(str_val("server")).is_some() && checked_any
    }
}

#[allow(clippy::too_many_arguments)]
fn rebuild_personal_proxy_group(
    idx: usize,
    orig_map: &Mapping,
    final_name: &str,
    normalized_type: &str,
    name_plan: &NamePlan,
    surviving_personal_outbounds: &HashMap<String, String>,
    allow_documentation_ips: bool,
    warnings: &mut Vec<String>,
) -> Mapping {
    let mut clean = Mapping::new();
    insert_str(&mut clean, "name", final_name);
    insert_str(&mut clean, "type", normalized_type);

    let mut cleaned_members: Vec<Value> = Vec::new();
    let mut seen_members_lower: HashSet<String> = HashSet::new();
    let mut stripped_disallowed_fields = 0usize;
    let mut stripped_non_string_keys = 0usize;

    for (k, v) in orig_map {
        let Some(key_str) = k.as_str() else {
            stripped_non_string_keys += 1;
            continue;
        };
        if key_str == "name" || key_str == "type" {
            continue;
        }
        if key_str == "<<" {
            warnings.push(format!(
                "stripped YAML merge key `<<` from personal proxy-group at index {idx}"
            ));
            continue;
        }
        if let Some(&forbidden_static) = FORBIDDEN_GROUP_FIELDS.iter().find(|&&f| f == key_str) {
            warnings.push(format!(
                "stripped forbidden field `{forbidden_static}` from personal proxy-group at index {idx}"
            ));
            continue;
        }

        match key_str {
            "proxies" => {
                if let Some(seq) = v.as_sequence() {
                    let mut removed_unauthorized = 0usize;
                    let mut removed_dangling = 0usize;
                    let mut removed_non_string = 0usize;
                    for m in seq {
                        if let Some(member_name) = m.as_str() {
                            let trimmed_member = member_name.trim();
                            if trimmed_member.is_empty() {
                                removed_dangling += 1;
                                continue;
                            }
                            if let Some(renamed) = name_plan.resolve_reference(trimmed_member) {
                                if surviving_personal_outbounds
                                    .contains_key(&renamed.to_ascii_lowercase())
                                    && !renamed.eq_ignore_ascii_case(final_name)
                                {
                                    if seen_members_lower.insert(renamed.to_ascii_lowercase()) {
                                        cleaned_members.push(str_val(&renamed));
                                    }
                                } else {
                                    removed_dangling += 1;
                                }
                            } else if is_forbidden_policy_target(trimmed_member) {
                                removed_unauthorized += 1;
                            } else if let Some(builtin) = canonical_safe_builtin(trimmed_member) {
                                if seen_members_lower.insert(builtin.to_ascii_lowercase()) {
                                    cleaned_members.push(str_val(builtin));
                                }
                            } else if let Some(valid_target) = surviving_personal_outbounds
                                .get(&trimmed_member.to_ascii_lowercase())
                            {
                                if !valid_target.eq_ignore_ascii_case(final_name)
                                    && seen_members_lower.insert(valid_target.to_ascii_lowercase())
                                {
                                    cleaned_members.push(str_val(valid_target));
                                }
                            } else {
                                removed_dangling += 1;
                            }
                        } else {
                            removed_non_string += 1;
                        }
                    }
                    if removed_unauthorized > 0 {
                        warnings.push(format!(
                            "removed {removed_unauthorized} unauthorized policy reference(s) from personal proxy-group at index {idx}"
                        ));
                    }
                    if removed_dangling > 0 {
                        warnings.push(format!(
                            "removed {removed_dangling} unavailable/dangling proxy reference(s) from personal proxy-group at index {idx}"
                        ));
                    }
                    if removed_non_string > 0 {
                        warnings.push(format!(
                            "removed {removed_non_string} non-string member(s) from personal proxy-group at index {idx}"
                        ));
                    }
                }
            }
            "use" => {
                // P0: Remote proxy-providers are stripped, so all `use` references are stripped cleanly.
                let use_count = v.as_sequence().map_or(1, Vec::len);
                if use_count > 0 {
                    warnings.push(format!(
                        "stripped {use_count} `use` provider reference(s) from personal proxy-group at index {idx}"
                    ));
                }
            }
            "url" => {
                // P1-1: Health-check URL must be strict public HTTPS without userinfo, query, or fragment.
                if let Some(url_str) = v.as_str() {
                    if validate_public_https_health_check_url(url_str, allow_documentation_ips)
                        .is_ok()
                    {
                        insert_str(&mut clean, "url", url_str);
                    } else {
                        warnings.push(format!(
                            "stripped disallowed health-check `url` from personal proxy-group at index {idx}"
                        ));
                    }
                } else {
                    warnings.push(format!(
                        "stripped non-string `url` from personal proxy-group at index {idx}"
                    ));
                }
            }
            other if ALLOWED_GROUP_EXTRA_FIELDS.contains(&other) => {
                if let Some(safe_val) = sanitize_scalar_or_simple_value(v) {
                    clean.insert(str_val(other), safe_val);
                } else {
                    warnings.push(format!(
                        "stripped invalid optional field value from personal proxy-group at index {idx}"
                    ));
                }
            }
            _ => {
                stripped_disallowed_fields += 1;
            }
        }
    }

    if stripped_non_string_keys > 0 {
        warnings.push(format!(
            "stripped {stripped_non_string_keys} non-string key(s) from personal proxy-group at index {idx}"
        ));
    }
    if stripped_disallowed_fields > 0 {
        warnings.push(format!(
            "stripped {stripped_disallowed_fields} disallowed field(s) from personal proxy-group at index {idx}"
        ));
    }

    if cleaned_members.is_empty() {
        // Ensure compiled YAML remains valid for `mihomo -t` while failing closed on personal group.
        cleaned_members.push(str_val("REJECT"));
        warnings.push(format!(
            "personal proxy-group at index {idx} had no valid personal members left; defaulted to REJECT"
        ));
    }

    clean.insert(str_val("proxies"), Value::Sequence(cleaned_members));
    clean
}

/// Validate a personal proxy-group health-check URL strictly (P1-1):
/// - Requires `https://` scheme only (no plain HTTP).
/// - Rejects control/whitespace chars, embedded userinfo, query strings (tokens), and fragments.
/// - Rejects loopback, RFC 1918 private, link-local, unspecified, CGNAT, ULA, internal domains (`.local`, `.internal`, `.lan`, etc.).
pub(crate) fn validate_public_https_health_check_url(
    raw: &str,
    allow_documentation_ips: bool,
) -> Result<(), &'static str> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URL contains whitespace or control characters");
    }

    let parsed = Url::parse(raw).map_err(|_| "invalid HTTPS URL syntax")?;
    if parsed.scheme() != "https" {
        return Err("health-check URL must use https:// scheme");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("health-check URL must not embed credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("health-check URL must not contain query parameters or fragments");
    }

    match parsed.host() {
        Some(Host::Ipv4(ip)) => validate_public_ipv4_addr(ip, allow_documentation_ips),
        Some(Host::Ipv6(ip)) => validate_public_ipv6_addr(ip, allow_documentation_ips),
        Some(Host::Domain(domain)) => validate_public_domain_str(domain, allow_documentation_ips),
        None => Err("URL must include a valid host"),
    }
}

/// Validate a static proxy `server` host string against loopback, private, link-local, unspecified,
/// and internal/local hostnames (P1-1).
pub(crate) fn validate_public_host_str(
    raw: &str,
    allow_documentation_ips: bool,
) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('%')
        || trimmed.contains('/')
        || trimmed.contains('@')
    {
        return Err("invalid server host characters");
    }

    // P0-3: Reject bracketed or bare IPv6-only personal proxy servers because all IPv6 traffic
    // is deterministically blocked (`IP-CIDR6,::/0,REJECT,no-resolve`) inside TUN mode.
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            return Err("malformed bracketed IPv6 literal");
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let _ip6 = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid bracketed IPv6 server address")?;
        return Err(
            "IPv6-only personal proxy nodes are rejected while TUN IPv6 blocking is active",
        );
    }

    if let Ok(ip4) = trimmed.parse::<Ipv4Addr>() {
        return validate_public_ipv4_addr(ip4, allow_documentation_ips);
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Err(
            "IPv6-only personal proxy nodes are rejected while TUN IPv6 blocking is active",
        );
    }

    validate_public_domain_str(trimmed, allow_documentation_ips)
}

fn validate_public_ipv4_addr(
    ip: Ipv4Addr,
    allow_documentation_ips: bool,
) -> Result<(), &'static str> {
    if is_public_ipv4(ip) || (allow_documentation_ips && is_documentation_ipv4(ip)) {
        Ok(())
    } else {
        Err("host must not be loopback, private, link-local, unspecified, or reserved IPv4")
    }
}

fn validate_public_ipv6_addr(
    ip: Ipv6Addr,
    allow_documentation_ips: bool,
) -> Result<(), &'static str> {
    if is_public_ipv6(ip, allow_documentation_ips) {
        Ok(())
    } else {
        Err("host must not be loopback, private, link-local, unspecified, or reserved IPv6")
    }
}

fn validate_public_domain_str(
    domain: &str,
    allow_documentation_ips: bool,
) -> Result<(), &'static str> {
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.starts_with('.')
        || !normalized.contains('.')
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".localdomain")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".lan")
        || normalized.ends_with(".home.arpa")
        || normalized == "metadata.goog"
        || normalized == "metadata.google.internal"
        || normalized == "instance-data"
    {
        return Err("host must be a public FQDN (loopback/local/internal/lan hosts rejected)");
    }

    // Extra defense: reject IPv4/IPv6 strings masquerading as domains or numeric/octal/hex TLD forms
    // such as `127.1`, `0177.0.0.1`, or `0x7f.0.0.1`.
    if let Ok(ip4) = normalized.parse::<Ipv4Addr>() {
        return validate_public_ipv4_addr(ip4, allow_documentation_ips);
    }
    if let Ok(ip6) = normalized.parse::<Ipv6Addr>() {
        return validate_public_ipv6_addr(ip6, allow_documentation_ips);
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid DNS label in host");
        }
    }

    // Valid public DNS TLDs are never purely numeric or `0x...` hex literals.
    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit())
            || (tld.starts_with("0x") && tld[2..].bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("numeric/obfuscated IP hostnames are rejected");
        }
    }

    Ok(())
}

fn is_public_ipv6(ip: Ipv6Addr, allow_documentation_ips: bool) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    // Check IPv4-mapped (::ffff:a.b.c.d).
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4) || (allow_documentation_ips && is_documentation_ipv4(v4));
    }
    let seg = ip.segments();
    // Unique local address fc00::/7
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast fe80::/10
    if (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Site-local deprecated fec0::/10
    if (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Documentation 2001:db8::/32
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // IPv4-compatible deprecated ::a.b.c.d (first 96 bits zero)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return false;
    }
    // Only allow global unicast 2000::/3
    (seg[0] & 0xe000) == 0x2000
}

enum RuleSanitizeOutcome {
    Keep(String),
    StrippedProtected,
    Dropped,
}

fn sanitize_personal_rule(
    rule_idx: usize,
    raw_rule: &str,
    claude_domains: &[String],
    probe_hosts: &[String],
    name_plan: &NamePlan,
    surviving_personal_outbounds: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> RuleSanitizeOutcome {
    // Mihomo's `rules/common/base.go` splits every rule line on plain commas and trims parts.
    let parts: Vec<&str> = raw_rule.split(',').map(str::trim).collect();
    if parts.len() < 2 || parts[0].is_empty() {
        warnings.push(format!(
            "skipped malformed personal rule at index {rule_idx}"
        ));
        return RuleSanitizeOutcome::Dropped;
    }

    let rule_type = parts[0].to_ascii_uppercase();

    // 1. MATCH,<TARGET>
    if rule_type == "MATCH" {
        if parts.len() > 2 {
            warnings.push(format!(
                "normalized extra columns on MATCH rule at index {rule_idx}"
            ));
        }
        let target_raw = parts[1];
        if target_raw.is_empty() {
            warnings.push(format!(
                "skipped malformed MATCH rule at index {rule_idx}: empty target"
            ));
            return RuleSanitizeOutcome::Dropped;
        }
        let Some(target) = sanitize_rule_target(
            rule_idx,
            target_raw,
            name_plan,
            surviving_personal_outbounds,
            warnings,
        ) else {
            return RuleSanitizeOutcome::Dropped;
        };
        return RuleSanitizeOutcome::Keep(format!("MATCH,{target}"));
    }

    // 2. SUB-RULE references top-level `sub-rules`, which is stripped by our top-level whitelist.
    if rule_type == "SUB-RULE" {
        warnings.push(format!("stripped unsupported SUB-RULE at index {rule_idx}"));
        return RuleSanitizeOutcome::Dropped;
    }

    // 3. P0: RULE-SET references `rule-providers`, which are never emitted to mihomo.
    if rule_type == "RULE-SET" {
        warnings.push(format!(
            "stripped RULE-SET rule at index {rule_idx}: remote rule-providers are disabled"
        ));
        return RuleSanitizeOutcome::Dropped;
    }

    // 3b. Review P1-#4/#9: Reject ASN rules (`IP-ASN`, `SRC-IP-ASN`, `GEOIP,ASN`) because no
    // offline ASN database is bundled (prevents mihomo on-demand internet downloads).
    if matches!(rule_type.as_str(), "IP-ASN" | "SRC-IP-ASN")
        || (rule_type == "GEOIP"
            && parts.get(1).is_some_and(|p| {
                p.eq_ignore_ascii_case("ASN") || p.to_ascii_uppercase().starts_with("ASN")
            }))
    {
        warnings.push(format!(
            "rejected unsupported ASN rule ({rule_type}) at index {rule_idx}: no offline ASN database is bundled"
        ));
        return RuleSanitizeOutcome::Dropped;
    }

    // 4. Last-column-target rules (`DOMAIN-REGEX`, `PROCESS-*-REGEX`, `AND`, `OR`, `NOT`).
    if LAST_COLUMN_TARGET_RULE_TYPES.contains(&rule_type.as_str()) {
        if parts.len() < 3 {
            warnings.push(format!(
                "skipped malformed {rule_type} rule at index {rule_idx}"
            ));
            return RuleSanitizeOutcome::Dropped;
        }
        let target_raw = parts[parts.len() - 1];
        let payload = parts[1..parts.len() - 1].join(",");
        if payload.trim().is_empty() || target_raw.is_empty() {
            warnings.push(format!(
                "skipped malformed {rule_type} rule at index {rule_idx}"
            ));
            return RuleSanitizeOutcome::Dropped;
        }

        // For compound logic rules (AND/OR/NOT), validate balanced parentheses and reject embedded RULE-SET / ASN.
        if matches!(rule_type.as_str(), "AND" | "OR" | "NOT") {
            if !has_valid_logic_parentheses(&payload) {
                warnings.push(format!(
                    "stripped malformed {rule_type} rule with unbalanced parentheses at index {rule_idx}"
                ));
                return RuleSanitizeOutcome::Dropped;
            }
            if logic_payload_contains_rule_set(&payload) {
                warnings.push(format!(
                    "stripped {rule_type} rule at index {rule_idx}: embedded RULE-SET is disabled"
                ));
                return RuleSanitizeOutcome::Dropped;
            }
            if logic_payload_contains_asn_rule(&payload) {
                warnings.push(format!(
                    "rejected {rule_type} rule at index {rule_idx}: embedded ASN rule is unsupported without bundled ASN database"
                ));
                return RuleSanitizeOutcome::Dropped;
            }
        }

        if matches_protected_target(&payload, claude_domains, probe_hosts) {
            return RuleSanitizeOutcome::StrippedProtected;
        }

        let Some(target) = sanitize_rule_target(
            rule_idx,
            target_raw,
            name_plan,
            surviving_personal_outbounds,
            warnings,
        ) else {
            return RuleSanitizeOutcome::Dropped;
        };

        return RuleSanitizeOutcome::Keep(format!("{rule_type},{payload},{target}"));
    }

    // 5. Standard 3-column allowlisted rules (`TYPE,PAYLOAD,TARGET[,no-resolve|src]`).
    if STANDARD_RULE_TYPES.contains(&rule_type.as_str()) {
        if parts.len() < 3 {
            warnings.push(format!(
                "skipped malformed {rule_type} rule at index {rule_idx}"
            ));
            return RuleSanitizeOutcome::Dropped;
        }

        let payload = parts[1];
        let target_raw = parts[2];
        if payload.is_empty() || target_raw.is_empty() {
            warnings.push(format!(
                "skipped malformed {rule_type} rule at index {rule_idx}"
            ));
            return RuleSanitizeOutcome::Dropped;
        }

        // Validate optional trailing modifiers (`no-resolve`, `src`). Reject ambiguous extra columns.
        let mut modifiers: Vec<&'static str> = Vec::new();
        for extra in &parts[3..] {
            if extra.eq_ignore_ascii_case("no-resolve") {
                if !modifiers.contains(&"no-resolve") {
                    modifiers.push("no-resolve");
                }
            } else if extra.eq_ignore_ascii_case("src") {
                if !modifiers.contains(&"src") {
                    modifiers.push("src");
                }
            } else {
                warnings.push(format!(
                    "stripped {rule_type} rule at index {rule_idx} due to unexpected trailing column"
                ));
                return RuleSanitizeOutcome::Dropped;
            }
        }

        if matches_protected_target(payload, claude_domains, probe_hosts) {
            return RuleSanitizeOutcome::StrippedProtected;
        }

        let Some(target) = sanitize_rule_target(
            rule_idx,
            target_raw,
            name_plan,
            surviving_personal_outbounds,
            warnings,
        ) else {
            return RuleSanitizeOutcome::Dropped;
        };

        let mut normalized = format!("{rule_type},{payload},{target}");
        for m in modifiers {
            normalized.push(',');
            normalized.push_str(m);
        }
        return RuleSanitizeOutcome::Keep(normalized);
    }

    // 6. Unknown/unwhitelisted rule type: fail-closed drop (never echo raw rule content).
    warnings.push(format!(
        "stripped unsupported personal rule type at index {rule_idx}"
    ));
    RuleSanitizeOutcome::Dropped
}

fn sanitize_rule_target(
    rule_idx: usize,
    target_raw: &str,
    name_plan: &NamePlan,
    surviving_personal_outbounds: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let trimmed = target_raw.trim();
    if let Some(renamed) = name_plan.resolve_reference(trimmed) {
        if surviving_personal_outbounds.contains_key(&renamed.to_ascii_lowercase()) {
            return Some(renamed);
        }
        warnings.push(format!(
            "stripped personal rule at index {rule_idx}: target outbound was rejected or unavailable"
        ));
        return None;
    }
    if is_forbidden_policy_target(trimmed) {
        warnings.push(format!(
            "stripped personal rule at index {rule_idx}: attempting to target forbidden policy"
        ));
        return None;
    }
    if let Some(builtin) = canonical_safe_builtin(trimmed) {
        return Some(builtin.to_string());
    }
    if let Some(valid) = surviving_personal_outbounds.get(&trimmed.to_ascii_lowercase()) {
        return Some(valid.clone());
    }

    warnings.push(format!(
        "stripped personal rule at index {rule_idx}: unknown or unavailable target outbound"
    ));
    None
}

/// Validate that a compound logic rule payload (`AND`/`OR`/`NOT`) has properly wrapped,
/// non-negative, balanced parentheses reaching depth 0 only at the closing `)`.
fn has_valid_logic_parentheses(payload: &str) -> bool {
    let trimmed = payload.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return false;
    }
    let mut depth: i32 = 0;
    let total_chars = trimmed.chars().count();
    for (idx, ch) in trimmed.chars().enumerate() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 && idx + 1 != total_chars {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// Detect any `(RULE-SET,...)` atom inside a compound logic rule payload (case-insensitive, UTF-8 safe).
fn logic_payload_contains_rule_set(payload: &str) -> bool {
    let mut rest = payload;
    while let Some(open_pos) = rest.find('(') {
        rest = &rest[open_pos + 1..];
        let trimmed_start = rest.trim_start();
        if trimmed_start
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("RULE-SET,"))
        {
            return true;
        }
    }
    false
}

/// Detect any `(IP-ASN,...)`, `(SRC-IP-ASN,...)`, or `(GEOIP,ASN...)` atom inside a compound logic rule payload.
fn logic_payload_contains_asn_rule(payload: &str) -> bool {
    let mut rest = payload;
    while let Some(open_pos) = rest.find('(') {
        rest = &rest[open_pos + 1..];
        let trimmed_start = rest.trim_start();
        if trimmed_start
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("IP-ASN,"))
            || trimmed_start
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case("SRC-IP-ASN,"))
            || trimmed_start
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case("GEOIP,ASN"))
        {
            return true;
        }
    }
    false
}

fn resolve_personal_policy_ref(
    policy_ref: &str,
    name_plan: &NamePlan,
    surviving_personal_outbounds: &HashMap<String, String>,
) -> Option<String> {
    let trimmed = policy_ref.trim();
    if let Some(renamed) = name_plan.resolve_reference(trimmed) {
        if surviving_personal_outbounds.contains_key(&renamed.to_ascii_lowercase()) {
            return Some(renamed);
        }
        return None;
    }
    if is_forbidden_policy_target(trimmed) {
        return None;
    }
    surviving_personal_outbounds
        .get(&trimmed.to_ascii_lowercase())
        .cloned()
}

fn is_forbidden_policy_target(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case(TEAM_EXIT_PROXY_NAME)
        || trimmed.eq_ignore_ascii_case(BUILTIN_GLOBAL_GROUP)
        || trimmed.eq_ignore_ascii_case(BUILTIN_DEFAULT_RESERVED)
}

fn canonical_safe_builtin(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    SAFE_BUILTIN_POLICIES
        .iter()
        .copied()
        .find(|&b| trimmed.eq_ignore_ascii_case(b))
}

/// Recursively sanitize nested YAML structures (e.g. `ws-opts`, `grpc-opts`, `reality-opts`),
/// rejecting YAML tags and stripping any `<<` merge keys or non-string mapping keys.
fn sanitize_nested_yaml_value(val: &Value, depth: usize) -> Option<Value> {
    if depth > 16 {
        return None;
    }
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Some(val.clone()),
        Value::Tagged(_) => None,
        Value::Sequence(seq) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                out.push(sanitize_nested_yaml_value(item, depth + 1)?);
            }
            Some(Value::Sequence(out))
        }
        Value::Mapping(map) => {
            let mut out = Mapping::new();
            for (k, v) in map {
                let key_str = k.as_str()?;
                if key_str == "<<" {
                    return None;
                }
                let clean_v = sanitize_nested_yaml_value(v, depth + 1)?;
                out.insert(str_val(key_str), clean_v);
            }
            Some(Value::Mapping(out))
        }
    }
}

fn sanitize_scalar_or_simple_value(val: &Value) -> Option<Value> {
    match val {
        Value::Bool(_) | Value::Number(_) | Value::String(_) => Some(val.clone()),
        _ => None,
    }
}

fn matches_protected_target(
    matcher_clause: &str,
    claude_domains: &[String],
    probe_hosts: &[String],
) -> bool {
    let lower = matcher_clause.to_ascii_lowercase();
    if lower.contains("claude") || lower.contains("anthropic") {
        return true;
    }
    if REQUIRED_CORE_CLAUDE_DOMAINS
        .iter()
        .any(|d| lower.contains(*d))
    {
        return true;
    }
    if claude_domains
        .iter()
        .any(|d| lower.contains(&d.to_ascii_lowercase()))
    {
        return true;
    }
    probe_hosts
        .iter()
        .any(|host| lower.contains(&host.to_ascii_lowercase()))
}

fn allocate_unique_name(base: &str, existing_lower: &mut HashSet<String>) -> String {
    if existing_lower.insert(base.to_ascii_lowercase()) {
        return base.to_string();
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}-{idx}");
        if existing_lower.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
        idx += 1;
    }
}

fn deduplicate_lowercase(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let lower = item.trim().to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

fn mapping_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.as_mapping()
        .and_then(|m| m.get(str_val(key)))
        .and_then(|v| v.as_str())
}

fn str_val(s: &str) -> Value {
    Value::String(s.to_string())
}

fn insert_str(map: &mut Mapping, k: &str, v: &str) {
    map.insert(str_val(k), str_val(v));
}

fn insert_bool(map: &mut Mapping, k: &str, v: bool) {
    map.insert(str_val(k), Value::Bool(v));
}
