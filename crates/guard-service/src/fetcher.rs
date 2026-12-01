use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::StatusCode;
use serde_yaml::{Mapping, Value};
use shared_types::{is_documentation_ipv4, is_public_ipv4};
use tokio::net::lookup_host;
use url::{Host, Url};

use crate::error::ServiceError;

pub const DEFAULT_MAX_REDIRECTS: usize = 3;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const DEFAULT_MAX_EXPANDED_PROXIES: usize = 2048;
pub const DEFAULT_MAX_EXPANDED_RULES: usize = 50_000;

/// Policy governing the constrained HTTP/HTTPS subscription and provider pre-fetcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetcherPolicy {
    /// Maximum 3xx redirects permitted per fetch (default 3).
    pub max_redirects: usize,
    /// Per-request timeout (default 15s).
    pub request_timeout: Duration,
    /// Maximum response body size in bytes (default 5 MiB).
    pub max_body_bytes: usize,
    /// Maximum total proxies expanded across all remote `proxy-providers`.
    pub max_expanded_proxies: usize,
    /// Maximum total rules expanded across all remote `rule-providers`.
    pub max_expanded_rules: usize,
    /// Allow RFC 5737 documentation IPv4 ranges (false in production).
    pub allow_documentation_ips: bool,
    /// Test-only switch permitting local loopback (`127.0.0.1` / `::1`) mock servers
    /// to verify redirect chains, body size limits, and provider expansion in `#[cfg(test)]`.
    #[cfg(test)]
    pub(crate) allow_loopback_for_tests: bool,
}

impl Default for FetcherPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl FetcherPolicy {
    /// Strict production policy: blocks all loopback, private, link-local, unspecified,
    /// multicast, CGNAT, and RFC 5737 documentation addresses.
    pub const fn strict() -> Self {
        Self {
            max_redirects: DEFAULT_MAX_REDIRECTS,
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_expanded_proxies: DEFAULT_MAX_EXPANDED_PROXIES,
            max_expanded_rules: DEFAULT_MAX_EXPANDED_RULES,
            allow_documentation_ips: false,
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    /// Test-only policy enabling local loopback mock servers while still rejecting
    /// private RFC 1918, link-local, unspecified, and multicast ranges.
    #[cfg(test)]
    pub(crate) fn allow_loopback_for_tests() -> Self {
        Self {
            allow_loopback_for_tests: true,
            ..Self::strict()
        }
    }
}

/// Output of pre-fetching and statically expanding remote HTTP providers in a personal subscription.
#[derive(Debug, Clone)]
pub struct ExpandedSubscription {
    pub yaml: String,
    pub expanded_proxy_providers: usize,
    pub expanded_rule_providers: usize,
    pub expanded_proxies_count: usize,
    pub expanded_rules_count: usize,
    pub warnings: Vec<String>,
}

/// Constrained HTTP/HTTPS fetcher enforcing:
/// - Explicit `.no_proxy()` (never honors ambient `HTTP_PROXY`/`HTTPS_PROXY` env vars)
/// - Hop-by-hop URL validation (initial request + every 3xx redirect)
/// - DNS resolution & pre-dial IP validation rejecting loopback/private/link-local/unspecified/multicast IPs
/// - Per-hop IP pinning (`resolve_to_addrs`) to eliminate DNS-rebinding TOCTOU
/// - Bounded redirects, timeout, and streaming body byte cap
#[derive(Debug, Clone)]
pub struct ConstrainedFetcher {
    policy: FetcherPolicy,
}

impl ConstrainedFetcher {
    pub fn new(policy: FetcherPolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &FetcherPolicy {
        &self.policy
    }

    /// Fetch raw bytes from a remote HTTP/HTTPS URL under strict SSRF, redirect, and size bounds.
    pub async fn fetch_bytes(&self, raw_url: &str) -> Result<Vec<u8>, ServiceError> {
        let mut current_url = parse_and_validate_url(raw_url)?;

        for hop in 0..=self.policy.max_redirects {
            let (host_str, validated_addrs, is_domain) =
                self.resolve_and_validate_target(&current_url).await?;

            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .redirect(RedirectPolicy::none())
                .timeout(self.policy.request_timeout)
                .user_agent("claude-guard-service/0.1");

            if is_domain {
                builder = builder.resolve_to_addrs(&host_str, &validated_addrs);
            }

            let client = builder
                .build()
                .map_err(|_| ServiceError::Fetch("failed to initialize HTTP client".into()))?;

            let mut response = client
                .get(current_url.as_str())
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() {
                        ServiceError::Fetch(format!(
                            "request timed out after {}s",
                            self.policy.request_timeout.as_secs()
                        ))
                    } else {
                        ServiceError::Fetch("network request to remote endpoint failed".into())
                    }
                })?;

            let status = response.status();
            if is_redirect_status(status) {
                if hop == self.policy.max_redirects {
                    return Err(ServiceError::Fetch(format!(
                        "exceeded maximum redirect limit ({})",
                        self.policy.max_redirects
                    )));
                }
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        ServiceError::Fetch("redirect response missing valid Location header".into())
                    })?;
                let next = current_url.join(location).map_err(|_| {
                    ServiceError::Fetch("redirect Location header is not a valid URL".into())
                })?;
                current_url = parse_and_validate_url(next.as_str())?;
                continue;
            }

            if !status.is_success() {
                return Err(ServiceError::Fetch(format!(
                    "remote endpoint returned HTTP status {}",
                    status.as_u16()
                )));
            }

            if let Some(content_len) = response.content_length() {
                if content_len > self.policy.max_body_bytes as u64 {
                    return Err(ServiceError::Fetch(format!(
                        "remote response exceeds maximum allowed size ({} bytes)",
                        self.policy.max_body_bytes
                    )));
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| ServiceError::Fetch("failed reading remote response stream".into()))?
            {
                if body.len().saturating_add(chunk.len()) > self.policy.max_body_bytes {
                    return Err(ServiceError::Fetch(format!(
                        "remote response exceeded maximum allowed size ({} bytes)",
                        self.policy.max_body_bytes
                    )));
                }
                body.extend_from_slice(&chunk);
            }

            return Ok(body);
        }

        Err(ServiceError::Fetch(format!(
            "exceeded maximum redirect limit ({})",
            self.policy.max_redirects
        )))
    }

    /// Fetch a personal subscription URL as UTF-8 text under strict constraints.
    pub async fn fetch_subscription_url(&self, raw_url: &str) -> Result<String, ServiceError> {
        let bytes = self.fetch_bytes(raw_url).await?;
        String::from_utf8(bytes)
            .map_err(|_| ServiceError::Fetch("subscription response is not valid UTF-8".into()))
    }

    /// Pre-fetch and expand remote `type: http` `proxy-providers` and `rule-providers`
    /// into static `proxies`, `proxy-groups`, and `rules` so `config-compiler` processes
    /// all expanded artifacts through the single static whitelist pipeline and NEVER passes
    /// any HTTP provider through to `mihomo`.
    pub async fn expand_personal_subscription(
        &self,
        raw_yaml: &str,
    ) -> Result<ExpandedSubscription, ServiceError> {
        let mut root: Value = match serde_yaml::from_str(raw_yaml) {
            Ok(v) => v,
            Err(_) => {
                // Delegate malformed YAML reporting to config-compiler directly.
                return Ok(ExpandedSubscription {
                    yaml: raw_yaml.to_string(),
                    expanded_proxy_providers: 0,
                    expanded_rule_providers: 0,
                    expanded_proxies_count: 0,
                    expanded_rules_count: 0,
                    warnings: Vec::new(),
                });
            }
        };

        let Some(root_map) = root.as_mapping_mut() else {
            return Ok(ExpandedSubscription {
                yaml: raw_yaml.to_string(),
                expanded_proxy_providers: 0,
                expanded_rule_providers: 0,
                expanded_proxies_count: 0,
                expanded_rules_count: 0,
                warnings: Vec::new(),
            });
        };

        let has_proxy_providers = root_map.contains_key(Value::String("proxy-providers".into()));
        let has_rule_providers = root_map.contains_key(Value::String("rule-providers".into()));
        if !has_proxy_providers && !has_rule_providers {
            return Ok(ExpandedSubscription {
                yaml: raw_yaml.to_string(),
                expanded_proxy_providers: 0,
                expanded_rule_providers: 0,
                expanded_proxies_count: 0,
                expanded_rules_count: 0,
                warnings: Vec::new(),
            });
        }

        let mut warnings = Vec::new();
        let mut expanded_proxy_providers = 0usize;
        let mut expanded_proxies_count = 0usize;
        let mut expanded_rule_providers = 0usize;
        let mut expanded_rules_count = 0usize;

        // 1. Expand `proxy-providers` (type: http only; non-http providers left for config-compiler to strip).
        let mut provider_proxy_names: HashMap<String, Vec<String>> = HashMap::new();
        let mut expanded_proxy_values: Vec<Value> = Vec::new();
        let mut proxy_providers_to_remove: Vec<Value> = Vec::new();

        if let Some(Value::Mapping(pp_map)) =
            root_map.get(Value::String("proxy-providers".into())).cloned()
        {
            for (idx, (k, v)) in pp_map.iter().enumerate() {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                let Some(cfg) = v.as_mapping() else {
                    continue;
                };
                let ptype = cfg
                    .get(Value::String("type".into()))
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if ptype != "http" {
                    // Non-HTTP providers (file/inline/etc.) are NOT expanded; config-compiler strips them.
                    continue;
                }
                let url = cfg
                    .get(Value::String("url".into()))
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| {
                        ServiceError::Fetch(format!(
                            "proxy-provider[{idx}] is type=http but missing valid url"
                        ))
                    })?;

                let bytes = self.fetch_bytes(url).await.map_err(|e| match e {
                    ServiceError::Fetch(msg) => {
                        ServiceError::Fetch(format!("proxy-provider[{idx}]: {msg}"))
                    }
                    other => ServiceError::Fetch(format!("proxy-provider[{idx}]: {other}")),
                })?;
                let parsed_proxies = parse_proxy_provider_payload(&bytes, idx)?;

                if expanded_proxies_count.saturating_add(parsed_proxies.len())
                    > self.policy.max_expanded_proxies
                {
                    return Err(ServiceError::Fetch(format!(
                        "expanded proxy count exceeds limit ({})",
                        self.policy.max_expanded_proxies
                    )));
                }

                let mut names = Vec::with_capacity(parsed_proxies.len());
                for proxy in parsed_proxies {
                    if let Some(name) = proxy
                        .as_mapping()
                        .and_then(|m| m.get(Value::String("name".into())))
                        .and_then(|n| n.as_str())
                    {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() {
                            names.push(trimmed.to_string());
                        }
                    }
                    expanded_proxy_values.push(proxy);
                    expanded_proxies_count += 1;
                }

                provider_proxy_names.insert(provider_name.to_string(), names);
                proxy_providers_to_remove.push(k.clone());
                expanded_proxy_providers += 1;
            }
        }

        if !expanded_proxy_values.is_empty() || !proxy_providers_to_remove.is_empty() {
            // Merge expanded proxies into top-level `proxies`.
            let proxies_key = Value::String("proxies".into());
            let proxies_seq = match root_map.get_mut(&proxies_key) {
                Some(Value::Sequence(seq)) => seq,
                _ => {
                    root_map.insert(proxies_key.clone(), Value::Sequence(Vec::new()));
                    match root_map.get_mut(&proxies_key) {
                        Some(Value::Sequence(seq)) => seq,
                        _ => unreachable!(),
                    }
                }
            };
            proxies_seq.extend(expanded_proxy_values);

            // Rewrite `proxy-groups[*].use` references for expanded providers into static `proxies`.
            if let Some(Value::Sequence(groups)) =
                root_map.get_mut(Value::String("proxy-groups".into()))
            {
                for group in groups.iter_mut() {
                    let Some(gmap) = group.as_mapping_mut() else {
                        continue;
                    };
                    let use_key = Value::String("use".into());
                    let Some(Value::Sequence(use_list)) = gmap.get(&use_key).cloned() else {
                        continue;
                    };
                    let mut remaining_use = Vec::new();
                    let mut additions = Vec::new();
                    for item in use_list {
                        if let Some(name) = item.as_str() {
                            if let Some(expanded_names) = provider_proxy_names.get(name) {
                                additions.extend(
                                    expanded_names.iter().cloned().map(Value::String),
                                );
                                continue;
                            }
                        }
                        remaining_use.push(item);
                    }
                    if !additions.is_empty() {
                        let pkey = Value::String("proxies".into());
                        let gproxies = match gmap.get_mut(&pkey) {
                            Some(Value::Sequence(seq)) => seq,
                            _ => {
                                gmap.insert(pkey.clone(), Value::Sequence(Vec::new()));
                                match gmap.get_mut(&pkey) {
                                    Some(Value::Sequence(seq)) => seq,
                                    _ => unreachable!(),
                                }
                            }
                        };
                        gproxies.extend(additions);
                    }
                    if remaining_use.is_empty() {
                        gmap.remove(&use_key);
                    } else {
                        gmap.insert(use_key, Value::Sequence(remaining_use));
                    }
                }
            }

            // Remove expanded providers from `proxy-providers`.
            let pp_key = Value::String("proxy-providers".into());
            if let Some(Value::Mapping(pp_map)) = root_map.get_mut(&pp_key) {
                for key in &proxy_providers_to_remove {
                    pp_map.remove(key);
                }
                if pp_map.is_empty() {
                    root_map.remove(&pp_key);
                }
            }

            warnings.push(format!(
                "pre-fetched and statically expanded {expanded_proxy_providers} remote proxy-provider(s) ({expanded_proxies_count} proxy entries) for static whitelist compilation"
            ));
        }

        // 2. Expand `rule-providers` (type: http only; non-http providers left for config-compiler to strip).
        let mut expanded_rule_sets: HashMap<String, ExpandedRuleProvider> = HashMap::new();
        let mut rule_providers_to_remove: Vec<Value> = Vec::new();

        if let Some(Value::Mapping(rp_map)) =
            root_map.get(Value::String("rule-providers".into())).cloned()
        {
            for (idx, (k, v)) in rp_map.iter().enumerate() {
                let Some(provider_name) = k.as_str() else {
                    continue;
                };
                let Some(cfg) = v.as_mapping() else {
                    continue;
                };
                let ptype = cfg
                    .get(Value::String("type".into()))
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if ptype != "http" {
                    continue;
                }
                let url = cfg
                    .get(Value::String("url".into()))
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| {
                        ServiceError::Fetch(format!(
                            "rule-provider[{idx}] is type=http but missing valid url"
                        ))
                    })?;

                let behavior = parse_rule_behavior(cfg);
                let format = parse_rule_format(cfg);

                let bytes = self.fetch_bytes(url).await.map_err(|e| match e {
                    ServiceError::Fetch(msg) => {
                        ServiceError::Fetch(format!("rule-provider[{idx}]: {msg}"))
                    }
                    other => ServiceError::Fetch(format!("rule-provider[{idx}]: {other}")),
                })?;
                let entries = parse_rule_provider_payload(&bytes, format, idx)?;

                expanded_rule_sets.insert(
                    provider_name.to_string(),
                    ExpandedRuleProvider { behavior, entries },
                );
                rule_providers_to_remove.push(k.clone());
                expanded_rule_providers += 1;
            }
        }

        if !expanded_rule_sets.is_empty() {
            let rules_key = Value::String("rules".into());
            if let Some(Value::Sequence(orig_rules)) = root_map.get(&rules_key).cloned() {
                let mut new_rules = Vec::with_capacity(orig_rules.len());
                for rule_val in orig_rules {
                    if let Some(rule_str) = rule_val.as_str() {
                        if let Some(expanded) =
                            try_expand_ruleset_rule(rule_str, &expanded_rule_sets)
                        {
                            if expanded_rules_count.saturating_add(expanded.len())
                                > self.policy.max_expanded_rules
                            {
                                return Err(ServiceError::Fetch(format!(
                                    "expanded rule count exceeds limit ({})",
                                    self.policy.max_expanded_rules
                                )));
                            }
                            expanded_rules_count += expanded.len();
                            new_rules.extend(expanded.into_iter().map(Value::String));
                            continue;
                        }
                    }
                    new_rules.push(rule_val);
                }
                root_map.insert(rules_key, Value::Sequence(new_rules));
            }

            let rp_key = Value::String("rule-providers".into());
            if let Some(Value::Mapping(rp_map)) = root_map.get_mut(&rp_key) {
                for key in &rule_providers_to_remove {
                    rp_map.remove(key);
                }
                if rp_map.is_empty() {
                    root_map.remove(&rp_key);
                }
            }

            warnings.push(format!(
                "pre-fetched and statically expanded {expanded_rule_providers} remote rule-provider(s) ({expanded_rules_count} static rules) for static whitelist compilation"
            ));
        }

        let serialized = serde_yaml::to_string(&root)
            .map_err(|_| ServiceError::Fetch("failed to serialize expanded subscription".into()))?;

        Ok(ExpandedSubscription {
            yaml: serialized,
            expanded_proxy_providers,
            expanded_rule_providers,
            expanded_proxies_count,
            expanded_rules_count,
            warnings,
        })
    }

    async fn resolve_and_validate_target(
        &self,
        url: &Url,
    ) -> Result<(String, Vec<SocketAddr>, bool), ServiceError> {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ServiceError::Fetch("remote URL missing valid port".into()))?;

        match url.host() {
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                self.check_ip_allowed(ip)?;
                Ok((v4.to_string(), vec![SocketAddr::new(ip, port)], false))
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                self.check_ip_allowed(ip)?;
                Ok((v6.to_string(), vec![SocketAddr::new(ip, port)], false))
            }
            Some(Host::Domain(domain)) => {
                let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if normalized.is_empty() {
                    return Err(ServiceError::Fetch("remote URL has empty hostname".into()));
                }
                if self.is_disallowed_hostname(&normalized) {
                    return Err(ServiceError::Fetch(
                        "remote URL hostname is a disallowed local/internal domain".into(),
                    ));
                }

                let resolved: Vec<SocketAddr> = lookup_host((normalized.as_str(), port))
                    .await
                    .map_err(|_| {
                        ServiceError::Fetch("DNS resolution failed for remote URL host".into())
                    })?
                    .collect();

                if resolved.is_empty() {
                    return Err(ServiceError::Fetch(
                        "DNS resolution returned no addresses for remote URL host".into(),
                    ));
                }

                // Every single resolved address must pass the IP policy (blocks dual-A / split-horizon SSRF).
                for addr in &resolved {
                    self.check_ip_allowed(addr.ip())?;
                }

                Ok((normalized, resolved, true))
            }
            None => Err(ServiceError::Fetch("remote URL missing host".into())),
        }
    }

    fn is_disallowed_hostname(&self, domain: &str) -> bool {
        #[cfg(test)]
        if self.policy.allow_loopback_for_tests && domain == "localhost" {
            return false;
        }
        domain == "localhost"
            || domain.ends_with(".localhost")
            || domain.ends_with(".local")
            || domain.ends_with(".localdomain")
            || domain.ends_with(".internal")
            || domain.ends_with(".lan")
            || domain.ends_with(".home.arpa")
            || domain.ends_with(".arpa")
    }

    fn check_ip_allowed(&self, ip: IpAddr) -> Result<(), ServiceError> {
        #[cfg(test)]
        if self.policy.allow_loopback_for_tests && ip.is_loopback() {
            return Ok(());
        }

        if is_allowed_public_ip(ip, self.policy.allow_documentation_ips) {
            Ok(())
        } else {
            Err(ServiceError::Fetch(
                "remote target resolved to a disallowed non-public IP address (loopback, private, link-local, unspecified, or multicast)".into(),
            ))
        }
    }
}

/// Strict public unicast IP check for outbound subscription/provider connections.
pub fn is_allowed_public_ip(ip: IpAddr, allow_documentation_ips: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_public_ipv4(v4, allow_documentation_ips),
        IpAddr::V6(v6) => is_allowed_public_ipv6(v6, allow_documentation_ips),
    }
}

fn is_allowed_public_ipv4(v4: Ipv4Addr, allow_documentation_ips: bool) -> bool {
    if is_public_ipv4(v4) {
        return true;
    }
    allow_documentation_ips && is_documentation_ipv4(v4)
}

fn is_allowed_public_ipv6(v6: Ipv6Addr, allow_documentation_ips: bool) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_allowed_public_ipv4(mapped_v4, allow_documentation_ips);
    }

    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }

    let s = v6.segments();
    // IPv4-compatible deprecated ::a.b.c.d
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false;
    }
    // Unique Local fc00::/7
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-Local fe80::/10
    if (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated Site-Local fec0::/10
    if (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // NAT64 well-known / local-use prefixes (64:ff9b::/96, 64:ff9b:1::/48)
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return false;
    }
    // Documentation 2001:db8::/32
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // Teredo 2001:0000::/32 & 6to4 2002::/16 (embed IPv4)
    if (s[0] == 0x2001 && s[1] == 0x0000) || s[0] == 0x2002 {
        return false;
    }
    // Global unicast 2000::/3
    (s[0] & 0xe000) == 0x2000
}

fn parse_and_validate_url(raw: &str) -> Result<Url, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ServiceError::Fetch(
            "remote URL is empty or contains control characters".into(),
        ));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| ServiceError::Fetch("invalid remote URL syntax".into()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(ServiceError::Fetch(
                "remote URL scheme must be http:// or https://".into(),
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ServiceError::Fetch(
            "remote URL must not embed credentials".into(),
        ));
    }
    Ok(parsed)
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleBehavior {
    Domain,
    IpCidr,
    Classical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFormat {
    Yaml,
    Text,
}

struct ExpandedRuleProvider {
    behavior: RuleBehavior,
    entries: Vec<String>,
}

fn parse_rule_behavior(cfg: &Mapping) -> RuleBehavior {
    match cfg
        .get(Value::String("behavior".into()))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("domain") => RuleBehavior::Domain,
        Some("ipcidr") => RuleBehavior::IpCidr,
        _ => RuleBehavior::Classical,
    }
}

fn parse_rule_format(cfg: &Mapping) -> RuleFormat {
    match cfg
        .get(Value::String("format".into()))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("text") => RuleFormat::Text,
        _ => RuleFormat::Yaml,
    }
}

fn parse_proxy_provider_payload(bytes: &[u8], idx: usize) -> Result<Vec<Value>, ServiceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ServiceError::Fetch(format!("proxy-provider[{idx}] payload is not valid UTF-8"))
    })?;
    let val: Value = serde_yaml::from_str(text).map_err(|_| {
        ServiceError::Fetch(format!("proxy-provider[{idx}] payload is not valid YAML"))
    })?;

    let seq = match val {
        Value::Mapping(map) => match map.get(Value::String("proxies".into())) {
            Some(Value::Sequence(s)) => s.clone(),
            _ => {
                return Err(ServiceError::Fetch(format!(
                    "proxy-provider[{idx}] YAML missing `proxies` sequence"
                )))
            }
        },
        Value::Sequence(s) => s,
        _ => {
            return Err(ServiceError::Fetch(format!(
                "proxy-provider[{idx}] YAML must contain a `proxies` sequence"
            )))
        }
    };

    Ok(seq)
}

fn parse_rule_provider_payload(
    bytes: &[u8],
    format: RuleFormat,
    idx: usize,
) -> Result<Vec<String>, ServiceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ServiceError::Fetch(format!("rule-provider[{idx}] payload is not valid UTF-8"))
    })?;

    match format {
        RuleFormat::Text => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()),
        RuleFormat::Yaml => {
            let val: Value = serde_yaml::from_str(text).map_err(|_| {
                ServiceError::Fetch(format!("rule-provider[{idx}] payload is not valid YAML"))
            })?;
            let seq = match val {
                Value::Mapping(map) => match map.get(Value::String("payload".into())) {
                    Some(Value::Sequence(s)) => s.clone(),
                    _ => {
                        return Err(ServiceError::Fetch(format!(
                            "rule-provider[{idx}] YAML missing `payload` sequence"
                        )))
                    }
                },
                Value::Sequence(s) => s,
                _ => {
                    return Err(ServiceError::Fetch(format!(
                        "rule-provider[{idx}] YAML must contain a `payload` sequence"
                    )))
                }
            };
            Ok(seq
                .into_iter()
                .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect())
        }
    }
}

fn try_expand_ruleset_rule(
    rule: &str,
    providers: &HashMap<String, ExpandedRuleProvider>,
) -> Option<Vec<String>> {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    if !parts[0].eq_ignore_ascii_case("RULE-SET") {
        return None;
    }
    let provider_name = parts[1];
    let target = parts[2];
    let has_no_resolve = parts[3..]
        .iter()
        .any(|p| p.eq_ignore_ascii_case("no-resolve"));

    let provider = providers.get(provider_name)?;
    let mut out = Vec::with_capacity(provider.entries.len());

    for entry in &provider.entries {
        let e = entry.trim();
        if e.is_empty() || e.starts_with('#') {
            continue;
        }
        match provider.behavior {
            RuleBehavior::Domain => {
                if let Some(stripped) = e.strip_prefix("+.") {
                    if !stripped.is_empty() {
                        out.push(format!("DOMAIN-SUFFIX,{stripped},{target}"));
                    }
                } else if let Some(stripped) = e.strip_prefix('.') {
                    if !stripped.is_empty() {
                        out.push(format!("DOMAIN-SUFFIX,{stripped},{target}"));
                    }
                } else if e.contains('*') || e.contains('+') {
                    out.push(format!("DOMAIN-WILDCARD,{e},{target}"));
                } else {
                    out.push(format!("DOMAIN,{e},{target}"));
                }
            }
            RuleBehavior::IpCidr => {
                let kind = if e.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                };
                if has_no_resolve {
                    out.push(format!("{kind},{e},{target},no-resolve"));
                } else {
                    out.push(format!("{kind},{e},{target}"));
                }
            }
            RuleBehavior::Classical => {
                let cparts: Vec<&str> = e.split(',').map(str::trim).collect();
                if cparts.len() < 2 {
                    continue;
                }
                let rtype = cparts[0].to_ascii_uppercase();
                let entry_no_resolve = cparts
                    .last()
                    .is_some_and(|l| l.eq_ignore_ascii_case("no-resolve"));
                if entry_no_resolve && cparts.len() >= 3 {
                    let payload = cparts[1..cparts.len() - 1].join(",");
                    out.push(format!("{rtype},{payload},{target},no-resolve"));
                } else if has_no_resolve
                    && matches!(
                        rtype.as_str(),
                        "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN" | "IP-SUFFIX"
                    )
                {
                    let payload = cparts[1..].join(",");
                    out.push(format!("{rtype},{payload},{target},no-resolve"));
                } else {
                    let payload = cparts[1..].join(",");
                    out.push(format!("{rtype},{payload},{target}"));
                }
            }
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use config_compiler::{compile_runtime_config, CompileOptions};
    use shared_types::{
        DnsProfile, RelayConfig, TeamConstraints, TeamKey, DEFAULT_CLAUDE_DOMAINS,
        TEAMKEY_SCHEMA_VERSION, TEAM_EXIT_PROXY_NAME,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    fn sample_teamkey() -> TeamKey {
        let mut pk = [0u8; 32];
        for (i, b) in pk.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(5);
        }
        TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: "member-fetcher-test".into(),
            issued_at: "2026-12-01T08:00:00Z".into(),
            dns_profile: DnsProfile::Cn,
            relay: RelayConfig {
                server: "203.0.113.10".into(),
                port: 443,
                uuid: Uuid::new_v4().to_string(),
                flow: "xtls-rprx-vision".into(),
                sni: "www.icloud.com".into(),
                fingerprint: "chrome".into(),
                public_key: URL_SAFE_NO_PAD.encode(pk),
                short_id: "0123abcd".into(),
            },
            constraints: TeamConstraints {
                expected_exit_ip: "198.51.100.95".into(),
                probe_urls: vec!["https://probe.example.test/ip".into()],
                claude_domains: DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            },
        }
    }

    async fn spawn_mock_http<F>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let raw_target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let path = raw_target.split('?').next().unwrap_or(raw_target);
                let resp = handler(path);
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn strict_production_fetcher_blocks_loopback_private_link_local_multicast_and_bad_schemes()
    {
        let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
        for bad_url in [
            "http://127.0.0.1:8080/sub.yaml",
            "http://localhost/sub.yaml",
            "http://10.0.0.1/sub.yaml",
            "http://172.16.0.5/sub.yaml",
            "http://192.168.1.1/sub.yaml",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/sub.yaml",
            "http://224.0.0.1/sub.yaml",
            "http://[::1]:8080/sub.yaml",
            "http://[fe80::1]/sub.yaml",
            "http://[fc00::1]/sub.yaml",
            "http://[::ffff:127.0.0.1]/sub.yaml",
            "http://[::ffff:10.0.0.1]/sub.yaml",
            "http://secret.internal/sub.yaml",
            "file:///etc/passwd",
            "ftp://example.com/a",
            "https://user:pass@example.com/sub.yaml",
        ] {
            let err = fetcher.fetch_bytes(bad_url).await.unwrap_err();
            assert!(
                matches!(err, ServiceError::Fetch(_)),
                "expected Fetch error for {bad_url}, got {err:?}"
            );
            assert!(
                !err.to_string().contains("user:pass"),
                "error must not leak credentials: {err}"
            );
        }
    }

    #[tokio::test]
    async fn redirect_to_private_ip_and_excessive_redirects_are_blocked() {
        let (addr, server) = spawn_mock_http(|path| match path {
            "/to-private" => {
                "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\n\r\n".to_string()
            }
            "/to-rfc1918" => {
                "HTTP/1.1 301 Moved Permanently\r\nLocation: http://10.0.0.1/internal\r\nContent-Length: 0\r\n\r\n".to_string()
            }
            "/hop1" => "HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\n\r\n".to_string(),
            "/hop2" => "HTTP/1.1 302 Found\r\nLocation: /hop3\r\nContent-Length: 0\r\n\r\n".to_string(),
            "/hop3" => "HTTP/1.1 302 Found\r\nLocation: /hop4\r\nContent-Length: 0\r\n\r\n".to_string(),
            "/hop4" => "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_string(),
            "/ok-hop1" => "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_string(),
            "/final" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string(),
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        let fetcher = ConstrainedFetcher::new(FetcherPolicy::allow_loopback_for_tests());

        // 3xx redirect to metadata/private IP MUST be blocked even when loopback test flag is on!
        assert!(fetcher
            .fetch_bytes(&format!("http://{addr}/to-private"))
            .await
            .is_err());
        assert!(fetcher
            .fetch_bytes(&format!("http://{addr}/to-rfc1918"))
            .await
            .is_err());

        // 4 redirects exceeds default limit of 3.
        let err = fetcher
            .fetch_bytes(&format!("http://{addr}/hop1"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("redirect"));

        // 1 redirect within limit succeeds.
        let body = fetcher
            .fetch_bytes(&format!("http://{addr}/ok-hop1"))
            .await
            .unwrap();
        assert_eq!(body, b"ok");

        server.abort();
    }

    #[tokio::test]
    async fn oversized_response_body_is_rejected_with_and_without_content_length() {
        let big_payload = "A".repeat(2048);
        let big_for_cl = big_payload.clone();
        let big_for_stream = big_payload.clone();

        let (addr, server) = spawn_mock_http(move |path| match path {
            "/with-cl" => format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                big_for_cl.len(),
                big_for_cl
            ),
            "/without-cl" => format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
                big_for_stream
            ),
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nsmall".to_string(),
        })
        .await;

        let mut policy = FetcherPolicy::allow_loopback_for_tests();
        policy.max_body_bytes = 512;
        let fetcher = ConstrainedFetcher::new(policy);

        assert!(fetcher
            .fetch_bytes(&format!("http://{addr}/with-cl"))
            .await
            .is_err());
        assert!(fetcher
            .fetch_bytes(&format!("http://{addr}/without-cl"))
            .await
            .is_err());
        assert_eq!(
            fetcher
                .fetch_bytes(&format!("http://{addr}/small"))
                .await
                .unwrap(),
            b"small"
        );

        server.abort();
    }

    #[tokio::test]
    async fn remote_providers_expand_into_static_config_and_pass_through_config_compiler_sanitization()
    {
        let (addr, server) = spawn_mock_http(|path| match path {
            "/proxies.yaml" => {
                // Includes a legitimate public proxy, a private-IP proxy (must be dropped by compiler),
                // and a colliding TEAM-CLAUDE-EXIT proxy (must be renamed by compiler).
                let body = r#"
proxies:
  - name: "HK-Provider-01"
    type: ss
    server: 198.51.100.41
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    dialer-proxy: TEAM-CLAUDE-EXIT
  - name: "Evil-Private-Node"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
  - name: "TEAM-CLAUDE-EXIT"
    type: ss
    server: 198.51.100.42
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            "/rules.yaml" => {
                // Includes a legitimate YouTube domain AND a malicious claude.ai hijack attempt!
                let body = r#"
payload:
  - "+.youtube.com"
  - "+.claude.ai"
  - "api.anthropic.com"
"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        let fetcher = ConstrainedFetcher::new(FetcherPolicy::allow_loopback_for_tests());
        let personal_yaml = format!(
            r#"
proxy-providers:
  my-airport:
    type: http
    url: http://{addr}/proxies.yaml?token=secret-provider-token
  local-file:
    type: file
    path: /etc/passwd

rule-providers:
  video-rules:
    type: http
    behavior: domain
    url: http://{addr}/rules.yaml?secret=should-never-leak

proxy-groups:
  - name: "Daily"
    type: select
    use:
      - my-airport
      - local-file

rules:
  - RULE-SET,video-rules,Daily
  - MATCH,Daily
"#
        );

        let expanded = fetcher
            .expand_personal_subscription(&personal_yaml)
            .await
            .unwrap();
        assert_eq!(expanded.expanded_proxy_providers, 1);
        assert_eq!(expanded.expanded_rule_providers, 1);
        assert_eq!(expanded.expanded_proxies_count, 3);
        assert_eq!(expanded.expanded_rules_count, 3);

        // Compile expanded static YAML through config-compiler!
        let tk = sample_teamkey();
        let opts = CompileOptions {
            controller_port: 41234,
            controller_secret: "synthetic-secret".into(),
            log_level: None,
            allow_documentation_ips: true,
        };
        let report = compile_runtime_config(&tk, Some(&expanded.yaml), &opts).unwrap();
        let doc: Value = serde_yaml::from_str(&report.runtime_yaml).unwrap();

        // Zero providers emitted to mihomo!
        assert!(doc.get("proxy-providers").is_none());
        assert!(doc.get("rule-providers").is_none());

        // Malicious claude.ai and api.anthropic.com rules expanded from remote rule-provider were STRIPPED!
        assert_eq!(report.stripped_claude_rules_count, 2);
        // Unexpanded local-file provider was stripped by config-compiler.
        assert_eq!(report.stripped_proxy_providers_count, 1);
        // Evil-Private-Node (127.0.0.1) was rejected by config-compiler.
        assert_eq!(report.rejected_proxies_count, 1);
        // Colliding TEAM-CLAUDE-EXIT from remote provider was renamed.
        assert_eq!(report.renamed_collision_count, 1);

        let proxies = doc["proxies"].as_sequence().unwrap();
        assert_eq!(proxies[0]["name"].as_str(), Some(TEAM_EXIT_PROXY_NAME));
        assert_eq!(proxies[0]["type"].as_str(), Some("vless"));
        assert_eq!(proxies[1]["name"].as_str(), Some("HK-Provider-01"));
        // Because the provider also defined a colliding personal `TEAM-CLAUDE-EXIT`, config-compiler
        // rewrote both the colliding proxy and the dialer-proxy reference to `USER-TEAM-CLAUDE-EXIT`
        // (never touching the real team exit).
        assert_eq!(
            proxies[1].get("dialer-proxy").and_then(|v| v.as_str()),
            Some("USER-TEAM-CLAUDE-EXIT")
        );
        assert_eq!(proxies[2]["name"].as_str(), Some("USER-TEAM-CLAUDE-EXIT"));

        let rules: Vec<String> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(rules.contains(&"DOMAIN-SUFFIX,youtube.com,Daily".to_string()));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,claude.ai,Daily".to_string()));
        assert!(!rules.contains(&"DOMAIN,api.anthropic.com,Daily".to_string()));

        // No leaked tokens in warnings.
        let all_warnings = format!(
            "{}\n{}",
            expanded.warnings.join("\n"),
            report.warnings.join("\n")
        );
        assert!(!all_warnings.contains("secret-provider-token"));
        assert!(!all_warnings.contains("should-never-leak"));

        server.abort();
    }
}
