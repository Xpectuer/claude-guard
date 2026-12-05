use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use uuid::Uuid;

use crate::error::TeamKeyError;

/// Current `.teamkey` plaintext schema version (SPEC Section 4.1).
pub const TEAMKEY_SCHEMA_VERSION: u32 = 1;

/// Current `.teamkey` encrypted container format version (SPEC Section 4.2).
pub const TEAMKEY_CONTAINER_VERSION: u32 = 1;

/// Reserved mihomo proxy name for the fixed Singapore exit relay.
pub const TEAM_EXIT_PROXY_NAME: &str = "TEAM-CLAUDE-EXIT";

/// Minimum mandatory core Claude domains that MUST ALWAYS be present in any valid `.teamkey` (P1-4).
/// Missing any of these fails closed in `TeamKey::validate*`.
pub const REQUIRED_CORE_CLAUDE_DOMAINS: &[&str] = &[
    "claude.ai",
    "api.anthropic.com",
    "console.anthropic.com",
    "auth.anthropic.com",
    "anthropic.com",
    "claude.com",
    "claudeusercontent.com",
    "statsig.anthropic.com",
    "servd-anthropic-website.b-cdn.net",
];

/// Default Claude & anti-bot domains from SPEC Section 4.1 (P1-4):
/// strictly narrowed to Claude's own domains plus exact Turnstile anti-bot hosts, excluding
/// broad shared third-party suffixes (`stripe.com`, `sentry.io`, `intercom.io`,
/// `intercomcdn.com`, `cloudflareinsights.com`) so normal websites never route through the team relay.
pub const DEFAULT_CLAUDE_DOMAINS: &[&str] = &[
    "claude.ai",
    "api.anthropic.com",
    "console.anthropic.com",
    "auth.anthropic.com",
    "anthropic.com",
    "claude.com",
    "claudeusercontent.com",
    "statsig.anthropic.com",
    "servd-anthropic-website.b-cdn.net",
    "challenges.cloudflare.com",
    "turnstile.com",
];

/// Optional exact third-party hosts an administrator may explicitly opt into via `.teamkey`
/// when needed for Claude billing/support widgets — NEVER broad apex suffixes like `stripe.com`,
/// `sentry.io`, `intercom.io`, `intercomcdn.com`, or `cloudflareinsights.com` (P1-4).
pub const OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS: &[&str] = &[
    "js.stripe.com",
    "api.stripe.com",
    "m.stripe.network",
    "widget.intercom.io",
    "api-iam.intercom.io",
];

/// Approved VLESS Reality `flow` values aligned with locked `mihomo` kernel.
pub const ALLOWED_REALITY_FLOWS: &[&str] = &["xtls-rprx-vision"];

/// Approved uTLS `client-fingerprint` values aligned with locked `mihomo` kernel.
pub const ALLOWED_REALITY_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "random",
    "randomized",
];

/// Validation policy controlling whether RFC 5737 documentation IPv4 ranges are permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidationPolicy {
    /// When `false` (default, production), `relay.server` and `constraints.expected_exit_ip`
    /// MUST be globally routable public IPv4 addresses (rejecting private, loopback, link-local,
    /// CGNAT, reserved, and RFC 5737 documentation ranges).
    /// When `true` (explicit offline test/fixture mode), RFC 5737 documentation IPv4 ranges
    /// (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are also accepted.
    pub allow_documentation_ips: bool,
}

impl ValidationPolicy {
    /// Strict production validation policy (rejects all non-public IPv4 addresses, including RFC 5737).
    pub const fn strict() -> Self {
        Self {
            allow_documentation_ips: false,
        }
    }

    /// Test/fixture validation policy allowing RFC 5737 documentation IPv4 ranges in addition to public IPv4.
    pub const fn allow_documentation() -> Self {
        Self {
            allow_documentation_ips: true,
        }
    }
}

/// Regional DNS profile configured in `.teamkey` (SPEC Section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProfile {
    /// Mainland China members: domestic DoH + bootstrap DNS.
    Cn,
    /// Overseas members (e.g., Japan): international DoH + bootstrap DNS.
    Global,
}

impl DnsProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsProfile::Cn => "cn",
            DnsProfile::Global => "global",
        }
    }
}

impl fmt::Display for DnsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DnsProfile {
    type Err = TeamKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cn" => Ok(DnsProfile::Cn),
            "global" => Ok(DnsProfile::Global),
            _ => Err(TeamKeyError::Validation {
                field: "dns_profile",
                reason: "expected `cn` or `global`".into(),
            }),
        }
    }
}

/// Relay connection parameters for the VLESS + Reality hop to the Singapore fixed exit.
///
/// Sensitive fields (`server`, `uuid`, `public_key`, `short_id`) are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub flow: String,
    pub sni: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("server", &"<redacted>")
            .field("port", &self.port)
            .field("uuid", &"<redacted>")
            .field("flow", &self.flow)
            .field("sni", &self.sni)
            .field("fingerprint", &self.fingerprint)
            .field("public_key", &"<redacted>")
            .field("short_id", &"<redacted>")
            .finish()
    }
}

/// Enforcement constraints carried in `.teamkey`.
///
/// `probe_urls` are redacted to hostnames-only in `Debug` to prevent leaking URL query tokens.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamConstraints {
    /// Expected public IPv4 of the Singapore fixed exit node.
    pub expected_exit_ip: String,
    /// Ordered primary/fallback HTTPS endpoints for exit-IP verification.
    pub probe_urls: Vec<String>,
    /// Full list of Claude and supporting domains locked to `TEAM-CLAUDE-EXIT`.
    pub claude_domains: Vec<String>,
}

impl fmt::Debug for TeamConstraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let probe_hosts: Vec<String> = self
            .probe_urls
            .iter()
            .map(|raw| redact_probe_url_host(raw))
            .collect();
        f.debug_struct("TeamConstraints")
            .field("expected_exit_ip", &self.expected_exit_ip)
            .field("probe_hosts", &probe_hosts)
            .field("claude_domains", &self.claude_domains)
            .finish()
    }
}

/// Decrypted `.teamkey` v1 payload (SPEC Section 4.1).
///
/// `Debug` is explicitly implemented to guarantee all nested relay secrets and probe URL
/// query parameters remain redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamKey {
    pub schema_version: u32,
    pub member_name: String,
    pub issued_at: String,
    pub dns_profile: DnsProfile,
    pub relay: RelayConfig,
    pub constraints: TeamConstraints,
}

impl fmt::Debug for TeamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeamKey")
            .field("schema_version", &self.schema_version)
            .field("member_name", &self.member_name)
            .field("issued_at", &self.issued_at)
            .field("dns_profile", &self.dns_profile)
            .field("relay", &self.relay)
            .field("constraints", &self.constraints)
            .finish()
    }
}

/// Safe, redacted metadata view of a verified `.teamkey` (no UUID, Reality keys, relay IP,
/// or raw probe URL query strings/userinfo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamKeySummary {
    pub schema_version: u32,
    pub member_name: String,
    pub issued_at: String,
    pub dns_profile: DnsProfile,
    pub relay_port: u16,
    pub relay_flow: String,
    pub relay_sni: String,
    pub relay_fingerprint: String,
    pub expected_exit_ip: String,
    /// Sanitized probe hostnames only (scheme, userinfo, path, and query parameters stripped).
    pub probe_hosts: Vec<String>,
    pub claude_domains: Vec<String>,
}

impl TeamKey {
    /// Validate all `.teamkey` fields strictly against SPEC Section 4.1 using production policy.
    pub fn validate(&self) -> Result<(), TeamKeyError> {
        self.validate_with_policy(ValidationPolicy::strict())
    }

    /// Validate all `.teamkey` fields strictly with an explicit `ValidationPolicy`.
    pub fn validate_with_policy(&self, policy: ValidationPolicy) -> Result<(), TeamKeyError> {
        if self.schema_version != TEAMKEY_SCHEMA_VERSION {
            return Err(TeamKeyError::UnsupportedSchemaVersion {
                expected: TEAMKEY_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        if self.member_name.trim().is_empty() || self.member_name.chars().any(|c| c.is_control()) {
            return Err(TeamKeyError::Validation {
                field: "member_name",
                reason: "must be non-empty and contain no control characters".into(),
            });
        }

        DateTime::parse_from_rfc3339(&self.issued_at).map_err(|_| TeamKeyError::Validation {
            field: "issued_at",
            reason: "must be a valid RFC3339 timestamp".into(),
        })?;

        self.validate_relay(policy)?;
        self.validate_constraints(policy)?;
        Ok(())
    }

    fn validate_relay(&self, policy: ValidationPolicy) -> Result<(), TeamKeyError> {
        validate_exit_or_relay_ipv4("relay.server", &self.relay.server, policy)?;

        if self.relay.port == 0 {
            return Err(TeamKeyError::Validation {
                field: "relay.port",
                reason: "must be in range 1..=65535".into(),
            });
        }

        Uuid::parse_str(&self.relay.uuid).map_err(|_| TeamKeyError::Validation {
            field: "relay.uuid",
            reason: "must be a valid UUID".into(),
        })?;

        if !ALLOWED_REALITY_FLOWS.contains(&self.relay.flow.as_str()) {
            return Err(TeamKeyError::Validation {
                field: "relay.flow",
                reason: format!(
                    "must be one of approved flows: {}",
                    ALLOWED_REALITY_FLOWS.join(", ")
                ),
            });
        }

        validate_domain("relay.sni", &self.relay.sni)?;

        if !ALLOWED_REALITY_FINGERPRINTS.contains(&self.relay.fingerprint.as_str()) {
            return Err(TeamKeyError::Validation {
                field: "relay.fingerprint",
                reason: format!(
                    "must be one of approved fingerprints: {}",
                    ALLOWED_REALITY_FINGERPRINTS.join(", ")
                ),
            });
        }

        validate_reality_public_key(&self.relay.public_key)?;
        validate_reality_short_id(&self.relay.short_id)?;

        Ok(())
    }

    fn validate_constraints(&self, policy: ValidationPolicy) -> Result<(), TeamKeyError> {
        validate_exit_or_relay_ipv4(
            "constraints.expected_exit_ip",
            &self.constraints.expected_exit_ip,
            policy,
        )?;

        if self.constraints.probe_urls.is_empty() {
            return Err(TeamKeyError::Validation {
                field: "constraints.probe_urls",
                reason: "must contain at least one https:// URL".into(),
            });
        }

        for raw in &self.constraints.probe_urls {
            parse_probe_host(raw)?;
        }

        if self.constraints.claude_domains.is_empty() {
            return Err(TeamKeyError::Validation {
                field: "constraints.claude_domains",
                reason: "must contain at least one domain".into(),
            });
        }

        let mut normalized_domains = HashSet::with_capacity(self.constraints.claude_domains.len());
        for domain in &self.constraints.claude_domains {
            validate_domain("constraints.claude_domains", domain)?;
            normalized_domains.insert(domain.to_ascii_lowercase());
        }

        for required in REQUIRED_CORE_CLAUDE_DOMAINS {
            if !normalized_domains.contains(*required) {
                return Err(TeamKeyError::Validation {
                    field: "constraints.claude_domains",
                    reason: format!("missing mandatory core protected domain `{required}`"),
                });
            }
        }

        Ok(())
    }

    /// Extract deduplicated lowercase hostnames from `constraints.probe_urls`, preserving order.
    pub fn probe_hosts(&self) -> Result<Vec<String>, TeamKeyError> {
        let mut seen = HashSet::new();
        let mut hosts = Vec::with_capacity(self.constraints.probe_urls.len());
        for raw in &self.constraints.probe_urls {
            let host = parse_probe_host(raw)?;
            if seen.insert(host.clone()) {
                hosts.push(host);
            }
        }
        Ok(hosts)
    }

    /// Return a redacted metadata summary safe for operator verification and diagnostic logs.
    pub fn redacted_summary(&self) -> TeamKeySummary {
        let mut seen = HashSet::new();
        let mut probe_hosts = Vec::with_capacity(self.constraints.probe_urls.len());
        for raw in &self.constraints.probe_urls {
            let host = redact_probe_url_host(raw);
            if seen.insert(host.clone()) {
                probe_hosts.push(host);
            }
        }

        TeamKeySummary {
            schema_version: self.schema_version,
            member_name: self.member_name.clone(),
            issued_at: self.issued_at.clone(),
            dns_profile: self.dns_profile,
            relay_port: self.relay.port,
            relay_flow: self.relay.flow.clone(),
            relay_sni: self.relay.sni.clone(),
            relay_fingerprint: self.relay.fingerprint.clone(),
            expected_exit_ip: self.constraints.expected_exit_ip.clone(),
            probe_hosts,
            claude_domains: self.constraints.claude_domains.clone(),
        }
    }
}

/// Returns `true` if `ip` is in an RFC 5737 documentation range (`192.0.2.0/24`, `198.51.100.0/24`,
/// or `203.0.113.0/24`).
pub fn is_documentation_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

/// Returns `true` if `ip` is a globally routable public unicast IPv4 address.
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || is_documentation_ipv4(ip)
    {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // IETF Protocol Assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Reserved for future use 240.0.0.0/4
    if o[0] >= 240 {
        return false;
    }
    true
}

fn validate_exit_or_relay_ipv4(
    field: &'static str,
    raw: &str,
    policy: ValidationPolicy,
) -> Result<Ipv4Addr, TeamKeyError> {
    let ip = raw
        .parse::<Ipv4Addr>()
        .map_err(|_| TeamKeyError::Validation {
            field,
            reason: "must be a valid IPv4 address".into(),
        })?;

    if is_public_ipv4(ip) {
        return Ok(ip);
    }

    if policy.allow_documentation_ips && is_documentation_ipv4(ip) {
        return Ok(ip);
    }

    Err(TeamKeyError::Validation {
        field,
        reason: "must be a globally routable public IPv4 address (loopback, private, link-local, and reserved ranges are rejected)".into(),
    })
}

/// Validate a Reality X25519 public key: exact 32-byte raw Base64URL (`URL_SAFE_NO_PAD`), non-zero.
pub fn validate_reality_public_key(raw: &str) -> Result<(), TeamKeyError> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '=')
    {
        return Err(TeamKeyError::Validation {
            field: "relay.public_key",
            reason: "must be an unpadded Base64URL-encoded 32-byte Reality public key".into(),
        });
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| TeamKeyError::Validation {
            field: "relay.public_key",
            reason: "must be valid Base64URL (URL_SAFE_NO_PAD) encoding".into(),
        })?;

    if decoded.len() != 32 {
        return Err(TeamKeyError::Validation {
            field: "relay.public_key",
            reason: format!(
                "must decode to exactly 32 bytes for Reality X25519 key (got {} bytes)",
                decoded.len()
            ),
        });
    }

    if decoded.iter().all(|&b| b == 0) {
        return Err(TeamKeyError::Validation {
            field: "relay.public_key",
            reason: "must not be an all-zero key".into(),
        });
    }

    Ok(())
}

/// Validate a Reality `short_id`: 0..=16 even-length ASCII hexadecimal characters (0..=8 bytes).
pub fn validate_reality_short_id(raw: &str) -> Result<(), TeamKeyError> {
    if raw.len() > 16 || !raw.len().is_multiple_of(2) || !raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(TeamKeyError::Validation {
            field: "relay.short_id",
            reason: "must be an even-length hexadecimal string of 0 to 16 characters".into(),
        });
    }
    Ok(())
}

/// Merge `extra` domains onto `base` domains, deduplicating case-insensitively while preserving order.
pub fn merge_claude_domains(base: &[String], extra: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut merged = Vec::with_capacity(base.len() + extra.len());
    for d in base.iter().chain(extra.iter()) {
        let trimmed = d.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower.clone()) {
            merged.push(lower);
        }
    }
    merged
}

/// Validate a normalized DNS domain name (no scheme, wildcards, ports, paths, or commas).
pub fn validate_domain(field: &'static str, domain: &str) -> Result<(), TeamKeyError> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(TeamKeyError::Validation {
            field,
            reason: "invalid domain length".into(),
        });
    }
    if domain.starts_with('.') || domain.ends_with('.') || !domain.contains('.') {
        return Err(TeamKeyError::Validation {
            field,
            reason: "must be a valid fully-qualified domain without leading/trailing dots".into(),
        });
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TeamKeyError::Validation {
                field,
                reason: "contains invalid DNS label characters or structure".into(),
            });
        }
    }
    Ok(())
}

fn is_disallowed_internal_domain(domain: &str) -> bool {
    domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".localdomain")
        || domain.ends_with(".internal")
        || domain.ends_with(".home.arpa")
}

/// Extract a redacted hostname for display/logging from a probe URL (never returns query/userinfo/path).
pub fn redact_probe_url_host(raw: &str) -> String {
    match parse_probe_host(raw) {
        Ok(host) => host,
        Err(_) => "<redacted-probe-url>".to_string(),
    }
}

/// Parse a probe URL and return its lowercase hostname, enforcing `https://` scheme and public domain host.
///
/// Error messages never echo the raw URL to prevent leaking embedded tokens or credentials.
pub fn parse_probe_host(raw: &str) -> Result<String, TeamKeyError> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TeamKeyError::Validation {
            field: "constraints.probe_urls",
            reason: "probe URL contains whitespace or control characters".into(),
        });
    }
    let parsed = Url::parse(raw).map_err(|_| TeamKeyError::Validation {
        field: "constraints.probe_urls",
        reason: "invalid probe URL syntax".into(),
    })?;

    if parsed.scheme() != "https" {
        return Err(TeamKeyError::Validation {
            field: "constraints.probe_urls",
            reason: "probe URL must use https:// scheme".into(),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TeamKeyError::Validation {
            field: "constraints.probe_urls",
            reason: "probe URL must not embed credentials".into(),
        });
    }

    match parsed.host() {
        Some(Host::Domain(host)) => {
            let normalized = host.to_ascii_lowercase();
            validate_domain("constraints.probe_urls", &normalized)?;
            if is_disallowed_internal_domain(&normalized) {
                return Err(TeamKeyError::Validation {
                    field: "constraints.probe_urls",
                    reason: "probe URL host must not be a loopback or local-only domain".into(),
                });
            }
            Ok(normalized)
        }
        _ => Err(TeamKeyError::Validation {
            field: "constraints.probe_urls",
            reason: "probe URL must use a valid domain hostname".into(),
        }),
    }
}
