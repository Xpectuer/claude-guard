use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use config_compiler::{parse_safe_yaml, YamlGuardError, YamlSafetyLimits};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::StatusCode;
use serde_yaml::{Mapping, Value};
use shared_types::{is_documentation_ipv4, is_public_ipv4, TEAM_EXIT_PROXY_NAME};
use tokio::net::lookup_host;
use tokio::time::Instant;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::ServiceError;

pub const DEFAULT_MAX_REDIRECTS: usize = 3;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_TOTAL_TIMEOUT_SECS: u64 = 45;
pub const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 20 * 1024 * 1024; // 20 MiB cumulative across providers
pub const DEFAULT_MAX_PROVIDERS: usize = 16;
pub const DEFAULT_MAX_EXPANDED_PROXIES: usize = 2048;
pub const DEFAULT_MAX_EXPANDED_RULES: usize = 50_000;
pub const DEFAULT_MAX_EXPANDED_GROUP_MEMBERS: usize = 50_000;
pub const DEFAULT_MAX_SCANNED_GROUP_CANDIDATES: usize = 100_000;
pub const DEFAULT_MAX_SERIALIZED_YAML_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
const MAX_FILTER_PATTERN_BYTES: usize = 256;
const MAX_FILTER_NFA_STATES: usize = 128;
const MAX_DOH_RESPONSE_BYTES: usize = 64 * 1024;

/// Policy governing the constrained HTTP/HTTPS subscription and provider pre-fetcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetcherPolicy {
    /// Maximum 3xx redirects permitted per fetch (default 3).
    pub max_redirects: usize,
    /// Per-request timeout (default 15s).
    pub request_timeout: Duration,
    /// Cumulative wall-clock timeout across all provider fetches in one expansion (default 45s, F-23).
    pub total_timeout: Duration,
    /// Maximum response body size in bytes per fetch (default 5 MiB).
    pub max_body_bytes: usize,
    /// Cumulative downloaded byte budget across all provider fetches in one expansion (default 20 MiB, F-23).
    pub max_total_bytes: usize,
    /// Maximum total HTTP providers (proxy + rule) fetched in one expansion (default 16, F-23).
    pub max_providers: usize,
    /// Maximum total proxies expanded across all remote `proxy-providers`.
    pub max_expanded_proxies: usize,
    /// Maximum total rules expanded across all remote `rule-providers`.
    pub max_expanded_rules: usize,
    /// Maximum cumulative materialized proxy-group member entries across all groups (P1-3).
    pub max_expanded_group_members: usize,
    /// Maximum cumulative candidate proxy evaluations across all groups BEFORE regex filtering (P1-D).
    pub max_scanned_group_candidates: usize,
    /// Maximum serialized expanded YAML byte size before handing to `config-compiler` (P1-3).
    pub max_serialized_yaml_bytes: usize,
    /// Allow RFC 5737 documentation IPv4 ranges (false in production).
    pub allow_documentation_ips: bool,
    /// Test-only switch permitting local loopback (`127.0.0.1` / `::1`) mock servers
    /// to verify redirect chains, body size limits, and provider expansion in `#[cfg(test)]`.
    #[cfg(test)]
    pub(crate) allow_loopback_for_tests: bool,
    /// Test-only direct DoH override URL (e.g. `http://127.0.0.1:<port>/dns-query`) for
    /// exercising the Fake-IP (`198.18.0.0/15`) recovery pipeline deterministically.
    #[cfg(test)]
    pub(crate) fake_ip_doh_override: Option<String>,
    /// Test-only switch simulating a system DNS response inside `198.18.0.0/15` (mihomo Fake-IP).
    #[cfg(test)]
    pub(crate) simulate_fake_ip_dns_for_tests: bool,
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
            total_timeout: Duration::from_secs(DEFAULT_TOTAL_TIMEOUT_SECS),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_providers: DEFAULT_MAX_PROVIDERS,
            max_expanded_proxies: DEFAULT_MAX_EXPANDED_PROXIES,
            max_expanded_rules: DEFAULT_MAX_EXPANDED_RULES,
            max_expanded_group_members: DEFAULT_MAX_EXPANDED_GROUP_MEMBERS,
            max_scanned_group_candidates: DEFAULT_MAX_SCANNED_GROUP_CANDIDATES,
            max_serialized_yaml_bytes: DEFAULT_MAX_SERIALIZED_YAML_BYTES,
            allow_documentation_ips: false,
            #[cfg(test)]
            allow_loopback_for_tests: false,
            #[cfg(test)]
            fake_ip_doh_override: None,
            #[cfg(test)]
            simulate_fake_ip_dns_for_tests: false,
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
    pub yaml: Zeroizing<String>,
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
        self.fetch_bytes_with_budget(
            raw_url,
            self.policy.max_body_bytes,
            self.policy.request_timeout,
        )
        .await
    }

    async fn fetch_bytes_with_budget(
        &self,
        raw_url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, ServiceError> {
        if timeout.is_zero() {
            return Err(ServiceError::Fetch(
                "cumulative fetch timeout budget exhausted".into(),
            ));
        }
        let mut current_url = parse_and_validate_url(raw_url)?;
        let deadline = Instant::now() + timeout;

        for hop in 0..=self.policy.max_redirects {
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                return Err(ServiceError::Fetch(format!(
                    "request timed out after {}s",
                    timeout.as_secs().max(1)
                )));
            }

            // R-13: Cover DNS `lookup_host` under the SAME absolute `deadline`, then recompute
            // remaining budget before dialing HTTP so DNS + HTTP never exceed total budget.
            let (host_str, validated_addrs, is_domain) = self
                .resolve_and_validate_target(&current_url, deadline)
                .await?;

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ServiceError::Fetch(format!(
                    "request timed out after {}s",
                    timeout.as_secs().max(1)
                )));
            }

            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .redirect(RedirectPolicy::none())
                .timeout(remaining)
                .user_agent("claude-guard-service/0.1");

            if is_domain {
                // F-1 defense-in-depth: reqwest's `resolve_to_addrs` matches `url.host_str()`
                // strictly by exact string equality. Guarantee the request URL's host matches
                // `host_str` identically so reqwest can NEVER fall back to unpinned system DNS.
                if current_url.host_str() != Some(host_str.as_str()) {
                    current_url.set_host(Some(&host_str)).map_err(|_| {
                        ServiceError::Fetch(
                            "failed normalizing remote URL host for DNS pinning".into(),
                        )
                    })?;
                    if current_url.host_str() != Some(host_str.as_str()) {
                        return Err(ServiceError::Fetch(
                            "remote URL host mismatch against pinned DNS target".into(),
                        ));
                    }
                }
                builder = builder.resolve_to_addrs(&host_str, &validated_addrs);
            }

            let client = builder
                .build()
                .map_err(|_| ServiceError::Fetch("failed to initialize HTTP client".into()))?;

            let mut response =
                tokio::time::timeout_at(deadline, client.get(current_url.as_str()).send())
                    .await
                    .map_err(|_| {
                        ServiceError::Fetch(format!(
                            "request timed out after {}s",
                            timeout.as_secs().max(1)
                        ))
                    })?
                    .map_err(|err| {
                        if err.is_timeout() {
                            ServiceError::Fetch(format!(
                                "request timed out after {}s",
                                timeout.as_secs().max(1)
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
                        ServiceError::Fetch(
                            "redirect response missing valid Location header".into(),
                        )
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
                if content_len > max_bytes as u64 {
                    return Err(ServiceError::Fetch(format!(
                        "remote response exceeds maximum allowed size ({max_bytes} bytes)"
                    )));
                }
            }

            let mut body = Vec::new();
            while let Some(chunk) = tokio::time::timeout_at(deadline, response.chunk())
                .await
                .map_err(|_| {
                    ServiceError::Fetch(format!(
                        "request timed out after {}s",
                        timeout.as_secs().max(1)
                    ))
                })?
                .map_err(|e| {
                    if e.is_timeout() {
                        ServiceError::Fetch(format!(
                            "request timed out after {}s",
                            timeout.as_secs().max(1)
                        ))
                    } else {
                        ServiceError::Fetch("failed reading remote response stream".into())
                    }
                })?
            {
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(ServiceError::Fetch(format!(
                        "remote response exceeded maximum allowed size ({max_bytes} bytes)"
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
        // R-14: Streaming event-level safety guard BEFORE materializing `serde_yaml::Value`.
        // Strictly distinguish `BudgetExceeded` (immediate rejection, NEVER delegated to a second
        // parse in config-compiler) from ordinary `SyntaxError`.
        let mut root: Value = match parse_safe_yaml(raw_yaml, YamlSafetyLimits::default()) {
            Ok(v) => v,
            Err(YamlGuardError::BudgetExceeded(reason)) => {
                return Err(ServiceError::Fetch(format!(
                    "unsafe personal subscription YAML rejected: {reason}"
                )));
            }
            Err(YamlGuardError::SyntaxError(_)) => {
                // Delegate ordinary syntax-malformed YAML reporting to config-compiler.
                return Ok(ExpandedSubscription {
                    yaml: Zeroizing::new(raw_yaml.to_string()),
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
                yaml: Zeroizing::new(raw_yaml.to_string()),
                expanded_proxy_providers: 0,
                expanded_rule_providers: 0,
                expanded_proxies_count: 0,
                expanded_rules_count: 0,
                warnings: Vec::new(),
            });
        };

        let has_proxy_providers = root_map.contains_key(Value::String("proxy-providers".into()));
        let has_rule_providers = root_map.contains_key(Value::String("rule-providers".into()));
        let has_dynamic_group_selectors = root_map
            .get(Value::String("proxy-groups".into()))
            .and_then(|v| v.as_sequence())
            .is_some_and(|groups| {
                groups.iter().any(|g| {
                    g.as_mapping().is_some_and(|m| {
                        m.contains_key(Value::String("include-all".into()))
                            || m.contains_key(Value::String("include-all-proxies".into()))
                            || m.contains_key(Value::String("include-all-providers".into()))
                            || m.contains_key(Value::String("filter".into()))
                            || m.contains_key(Value::String("exclude-filter".into()))
                    })
                })
            });
        if !has_proxy_providers && !has_rule_providers && !has_dynamic_group_selectors {
            return Ok(ExpandedSubscription {
                yaml: Zeroizing::new(raw_yaml.to_string()),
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

        // F-23 cumulative resource budgets across all provider fetches and expansion stages.
        let mut fetched_providers = 0usize;
        let mut total_downloaded_bytes = 0usize;
        let total_deadline = Instant::now() + self.policy.total_timeout;

        // Snapshot original top-level proxy names before merging remote `proxy-providers`
        // so `include-all-proxies` vs `include-all-providers` vs `include-all` remain exact.
        let original_top_level_proxy_names: Vec<String> = root_map
            .get(Value::String("proxies".into()))
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|p| {
                        p.as_mapping()
                            .and_then(|m| m.get(Value::String("name".into())))
                            .and_then(|n| n.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();

        // 1. Expand `proxy-providers` (type: http only; non-http providers left for config-compiler to strip).
        let mut provider_proxy_names: HashMap<String, Vec<String>> = HashMap::new();
        let mut all_provider_proxy_names: Vec<String> = Vec::new();
        let mut expanded_proxy_values: Vec<Value> = Vec::new();
        let mut proxy_providers_to_remove: Vec<Value> = Vec::new();

        if let Some(Value::Mapping(pp_map)) = root_map
            .get(Value::String("proxy-providers".into()))
            .cloned()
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
                if fetched_providers >= self.policy.max_providers {
                    return Err(ServiceError::Fetch(format!(
                        "remote HTTP provider count exceeds maximum budget ({})",
                        self.policy.max_providers
                    )));
                }
                let remaining_timeout = total_deadline.saturating_duration_since(Instant::now());
                if remaining_timeout.is_zero() {
                    return Err(ServiceError::Fetch(format!(
                        "cumulative provider fetch timeout exceeded ({}s)",
                        self.policy.total_timeout.as_secs().max(1)
                    )));
                }
                let remaining_bytes = self
                    .policy
                    .max_total_bytes
                    .saturating_sub(total_downloaded_bytes);
                if remaining_bytes == 0 {
                    return Err(ServiceError::Fetch(format!(
                        "cumulative provider download size exceeds budget ({} bytes)",
                        self.policy.max_total_bytes
                    )));
                }

                let url = cfg
                    .get(Value::String("url".into()))
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| {
                        ServiceError::Fetch(format!(
                            "proxy-provider[{idx}] is type=http but missing valid url"
                        ))
                    })?;

                let call_max_bytes = self.policy.max_body_bytes.min(remaining_bytes);
                let call_timeout = self.policy.request_timeout.min(remaining_timeout);
                let bytes = self
                    .fetch_bytes_with_budget(url, call_max_bytes, call_timeout)
                    .await
                    .map_err(|e| match e {
                        ServiceError::Fetch(msg) => {
                            ServiceError::Fetch(format!("proxy-provider[{idx}]: {msg}"))
                        }
                        other => ServiceError::Fetch(format!("proxy-provider[{idx}]: {other}")),
                    })?;
                fetched_providers += 1;
                total_downloaded_bytes = total_downloaded_bytes.saturating_add(bytes.len());
                let parsed_proxies =
                    parse_proxy_provider_payload(&bytes, idx, self.policy.max_body_bytes)?;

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
                            all_provider_proxy_names.push(trimmed.to_string());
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

        // 1b. P1-3: Deterministically materialize `proxy-groups[*]` dynamic selectors:
        // `use`, `include-all`, `include-all-proxies`, `include-all-providers` combined with
        // ReDoS-proof `filter` / `exclude-filter`, enforcing pre-expansion member budget and
        // the shared absolute deadline.
        if !provider_proxy_names.is_empty() || has_dynamic_group_selectors {
            let mut all_proxy_names = Vec::with_capacity(
                original_top_level_proxy_names.len() + all_provider_proxy_names.len(),
            );
            let mut seen_all = HashSet::new();
            for name in original_top_level_proxy_names
                .iter()
                .chain(all_provider_proxy_names.iter())
            {
                if seen_all.insert(name.as_str()) {
                    all_proxy_names.push(name.clone());
                }
            }

            let mut materialized_groups = 0usize;
            let mut total_group_members = 0usize;
            let mut total_scanned_candidates = 0usize;
            let mut total_scanned_bytes = 0usize;
            let mut estimated_extra_bytes = 0usize;
            let max_scanned_bytes = self.policy.max_serialized_yaml_bytes.saturating_mul(4);

            if let Some(Value::Sequence(groups)) =
                root_map.get_mut(Value::String("proxy-groups".into()))
            {
                for (gidx, group) in groups.iter_mut().enumerate() {
                    if total_deadline
                        .saturating_duration_since(Instant::now())
                        .is_zero()
                    {
                        return Err(ServiceError::Fetch(format!(
                            "cumulative subscription expansion timeout exceeded ({}s)",
                            self.policy.total_timeout.as_secs().max(1)
                        )));
                    }
                    let Some(gmap) = group.as_mapping_mut() else {
                        continue;
                    };

                    let use_key = Value::String("use".into());
                    let include_all_key = Value::String("include-all".into());
                    let include_all_proxies_key = Value::String("include-all-proxies".into());
                    let include_all_providers_key = Value::String("include-all-providers".into());
                    let filter_key = Value::String("filter".into());
                    let exclude_filter_key = Value::String("exclude-filter".into());

                    let include_all = gmap
                        .get(&include_all_key)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let include_all_proxies = gmap
                        .get(&include_all_proxies_key)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let include_all_providers = gmap
                        .get(&include_all_providers_key)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);

                    let has_use = matches!(gmap.get(&use_key), Some(Value::Sequence(_)));
                    let has_filter_keys = gmap.contains_key(&filter_key)
                        || gmap.contains_key(&exclude_filter_key)
                        || gmap.contains_key(&include_all_key)
                        || gmap.contains_key(&include_all_proxies_key)
                        || gmap.contains_key(&include_all_providers_key);

                    if !has_use && !has_filter_keys {
                        continue;
                    }

                    let include_matcher = match gmap.get(&filter_key).and_then(|v| v.as_str()) {
                        Some(pat) if !pat.trim().is_empty() => {
                            Some(ClashFilterMatcher::compile(pat).map_err(|reason| {
                                ServiceError::Fetch(format!(
                                    "proxy-group[{gidx}] invalid or unsafe filter pattern: {reason}"
                                ))
                            })?)
                        }
                        _ => None,
                    };
                    let exclude_matcher =
                        match gmap.get(&exclude_filter_key).and_then(|v| v.as_str()) {
                            Some(pat) if !pat.trim().is_empty() => {
                                Some(ClashFilterMatcher::compile(pat).map_err(|reason| {
                                    ServiceError::Fetch(format!(
                                        "proxy-group[{gidx}] invalid or unsafe exclude-filter pattern: {reason}"
                                    ))
                                })?)
                            }
                            _ => None,
                        };

                    // P1-D: Deduplicate `use` provider references BEFORE streaming candidates and
                    // enforce raw `use` entry + pre-filter candidate count, byte, and deadline budgets
                    // without cloning entire provider lists into an intermediate Vec!
                    let mut use_provider_slices: Vec<&[String]> = Vec::new();
                    let mut seen_use_providers: HashSet<String> = HashSet::new();
                    let mut remaining_use = Vec::new();

                    if let Some(Value::Sequence(use_list)) = gmap.get(&use_key).cloned() {
                        for item in use_list {
                            total_scanned_candidates = total_scanned_candidates.saturating_add(1);
                            if total_scanned_candidates > self.policy.max_scanned_group_candidates {
                                return Err(ServiceError::Fetch(format!(
                                    "proxy-group candidate scan count exceeds pre-filter budget ({})",
                                    self.policy.max_scanned_group_candidates
                                )));
                            }
                            if total_scanned_candidates.is_multiple_of(64)
                                && total_deadline
                                    .saturating_duration_since(Instant::now())
                                    .is_zero()
                            {
                                return Err(ServiceError::Fetch(format!(
                                    "cumulative subscription expansion timeout exceeded ({}s)",
                                    self.policy.total_timeout.as_secs().max(1)
                                )));
                            }
                            if let Some(name) = item.as_str() {
                                if let Some(expanded_names) = provider_proxy_names.get(name) {
                                    if seen_use_providers.insert(name.to_string()) {
                                        use_provider_slices.push(expanded_names.as_slice());
                                    }
                                    continue;
                                }
                            }
                            remaining_use.push(item);
                        }
                    }

                    let mut candidate_sources: Vec<(&[String], bool)> = Vec::new();
                    for slice in use_provider_slices {
                        candidate_sources.push((slice, false));
                    }
                    if include_all {
                        candidate_sources.push((all_proxy_names.as_slice(), true));
                    } else {
                        if include_all_proxies {
                            candidate_sources
                                .push((original_top_level_proxy_names.as_slice(), true));
                        }
                        if include_all_providers {
                            candidate_sources.push((all_provider_proxy_names.as_slice(), true));
                        }
                    }

                    let existing_members: HashSet<String> = gmap
                        .get(Value::String("proxies".into()))
                        .and_then(|v| v.as_sequence())
                        .map(|seq| {
                            seq.iter()
                                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                                .collect()
                        })
                        .unwrap_or_default();

                    let mut seen_additions: HashSet<String> = existing_members;
                    let mut additions: Vec<Value> = Vec::new();

                    for (slice, from_include_all) in candidate_sources {
                        for candidate in slice {
                            // P1-D: Account for EVERY candidate BEFORE running regex filtering so
                            // rejected/filtered-out candidates cannot bypass CPU/memory/time budgets.
                            total_scanned_candidates = total_scanned_candidates.saturating_add(1);
                            total_scanned_bytes =
                                total_scanned_bytes.saturating_add(candidate.len() + 8);
                            if total_scanned_candidates > self.policy.max_scanned_group_candidates {
                                return Err(ServiceError::Fetch(format!(
                                    "proxy-group candidate scan count exceeds pre-filter budget ({})",
                                    self.policy.max_scanned_group_candidates
                                )));
                            }
                            if total_scanned_bytes > max_scanned_bytes {
                                return Err(ServiceError::Fetch(format!(
                                    "proxy-group candidate scan byte budget exceeded ({max_scanned_bytes} bytes)"
                                )));
                            }
                            if total_scanned_candidates.is_multiple_of(64)
                                && total_deadline
                                    .saturating_duration_since(Instant::now())
                                    .is_zero()
                            {
                                return Err(ServiceError::Fetch(format!(
                                    "cumulative subscription expansion timeout exceeded ({}s)",
                                    self.policy.total_timeout.as_secs().max(1)
                                )));
                            }

                            if from_include_all
                                && candidate.eq_ignore_ascii_case(TEAM_EXIT_PROXY_NAME)
                            {
                                // Never auto-pull a reserved/colliding team exit name via `include-all*`.
                                continue;
                            }
                            if let Some(ref matcher) = include_matcher {
                                if !matcher.is_match(candidate) {
                                    continue;
                                }
                            }
                            if let Some(ref matcher) = exclude_matcher {
                                if matcher.is_match(candidate) {
                                    continue;
                                }
                            }
                            if seen_additions.insert(candidate.clone()) {
                                total_group_members = total_group_members.saturating_add(1);
                                estimated_extra_bytes =
                                    estimated_extra_bytes.saturating_add(candidate.len() + 8);
                                if total_group_members > self.policy.max_expanded_group_members {
                                    return Err(ServiceError::Fetch(format!(
                                        "expanded proxy-group member count exceeds pre-expansion budget ({})",
                                        self.policy.max_expanded_group_members
                                    )));
                                }
                                if raw_yaml.len().saturating_add(estimated_extra_bytes)
                                    > self.policy.max_serialized_yaml_bytes
                                {
                                    return Err(ServiceError::Fetch(format!(
                                        "expanded subscription estimated size exceeds limit ({} bytes)",
                                        self.policy.max_serialized_yaml_bytes
                                    )));
                                }
                                additions.push(Value::String(candidate.clone()));
                            }
                        }
                    }

                    // P1-D: Always enforce cumulative deadline at the end of each group's candidate
                    // scan even when the final batch had fewer than 64 candidates!
                    self.ensure_within_deadline(total_deadline)?;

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
                        materialized_groups += 1;
                    }

                    if has_use {
                        if remaining_use.is_empty() {
                            gmap.remove(&use_key);
                        } else {
                            gmap.insert(use_key, Value::Sequence(remaining_use));
                        }
                    }
                    gmap.remove(&include_all_key);
                    gmap.remove(&include_all_proxies_key);
                    gmap.remove(&include_all_providers_key);
                    gmap.remove(&filter_key);
                    gmap.remove(&exclude_filter_key);
                }
            }

            if materialized_groups > 0 {
                warnings.push(format!(
                    "materialized dynamic proxy-group selectors (`include-all`/`filter`) across {materialized_groups} group(s) ({total_group_members} member entries)"
                ));
            }
        }

        // 2. Expand `rule-providers`:
        // - `type: http` (yaml / text) fetched and expanded
        // - `type: inline` parsed directly from inline `payload:` without network I/O
        // - `type: file` explicitly REJECTED (local filesystem read forbidden)
        // - `format: mrs` or `.mrs` URL explicitly REJECTED (binary mrs unsupported)
        let mut expanded_rule_sets: HashMap<String, ExpandedRuleProvider> = HashMap::new();
        let mut rule_providers_to_remove: Vec<Value> = Vec::new();

        if let Some(Value::Mapping(rp_map)) = root_map
            .get(Value::String("rule-providers".into()))
            .cloned()
        {
            for (idx, (k, v)) in rp_map.iter().enumerate() {
                if total_deadline
                    .saturating_duration_since(Instant::now())
                    .is_zero()
                {
                    return Err(ServiceError::Fetch(format!(
                        "cumulative provider fetch timeout exceeded ({}s)",
                        self.policy.total_timeout.as_secs().max(1)
                    )));
                }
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

                if ptype == "file" {
                    return Err(ServiceError::Fetch(format!(
                        "rule-provider[{idx}]: type=file local file rule-providers are forbidden for security"
                    )));
                }

                let behavior = parse_rule_behavior(cfg);
                let format = parse_rule_format(cfg, idx)?;

                if ptype == "inline" {
                    let entries = parse_inline_rule_provider_payload(cfg, idx)?;
                    expanded_rule_sets.insert(
                        provider_name.to_string(),
                        ExpandedRuleProvider { behavior, entries },
                    );
                    rule_providers_to_remove.push(k.clone());
                    expanded_rule_providers += 1;
                    continue;
                }

                if ptype != "http" {
                    continue;
                }
                if fetched_providers >= self.policy.max_providers {
                    return Err(ServiceError::Fetch(format!(
                        "remote HTTP provider count exceeds maximum budget ({})",
                        self.policy.max_providers
                    )));
                }
                let remaining_timeout = total_deadline.saturating_duration_since(Instant::now());
                if remaining_timeout.is_zero() {
                    return Err(ServiceError::Fetch(format!(
                        "cumulative provider fetch timeout exceeded ({}s)",
                        self.policy.total_timeout.as_secs().max(1)
                    )));
                }
                let remaining_bytes = self
                    .policy
                    .max_total_bytes
                    .saturating_sub(total_downloaded_bytes);
                if remaining_bytes == 0 {
                    return Err(ServiceError::Fetch(format!(
                        "cumulative provider download size exceeds budget ({} bytes)",
                        self.policy.max_total_bytes
                    )));
                }

                let url = cfg
                    .get(Value::String("url".into()))
                    .and_then(|u| u.as_str())
                    .ok_or_else(|| {
                        ServiceError::Fetch(format!(
                            "rule-provider[{idx}] is type=http but missing valid url"
                        ))
                    })?;

                if url_path_looks_like_mrs(url) {
                    return Err(ServiceError::Fetch(format!(
                        "rule-provider[{idx}]: binary mrs format is unsupported; please use yaml or text rule-providers"
                    )));
                }

                let call_max_bytes = self.policy.max_body_bytes.min(remaining_bytes);
                let call_timeout = self.policy.request_timeout.min(remaining_timeout);
                let bytes = self
                    .fetch_bytes_with_budget(url, call_max_bytes, call_timeout)
                    .await
                    .map_err(|e| match e {
                        ServiceError::Fetch(msg) => {
                            ServiceError::Fetch(format!("rule-provider[{idx}]: {msg}"))
                        }
                        other => ServiceError::Fetch(format!("rule-provider[{idx}]: {other}")),
                    })?;
                fetched_providers += 1;
                total_downloaded_bytes = total_downloaded_bytes.saturating_add(bytes.len());
                let entries =
                    parse_rule_provider_payload(&bytes, format, idx, self.policy.max_body_bytes)?;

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
            let mut composite_ruleset_warnings = 0usize;
            if let Some(Value::Sequence(orig_rules)) = root_map.get(&rules_key).cloned() {
                let mut new_rules = Vec::with_capacity(orig_rules.len());
                for rule_val in orig_rules {
                    if total_deadline
                        .saturating_duration_since(Instant::now())
                        .is_zero()
                    {
                        return Err(ServiceError::Fetch(format!(
                            "cumulative subscription expansion timeout exceeded ({}s)",
                            self.policy.total_timeout.as_secs().max(1)
                        )));
                    }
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
                        if rule_str_is_composite_with_ruleset(rule_str) {
                            composite_ruleset_warnings += 1;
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

            if composite_ruleset_warnings > 0 {
                warnings.push(format!(
                    "detected {composite_ruleset_warnings} composite logic rule(s) referencing RULE-SET; composite RULE-SET cannot be statically expanded and will be rejected by config-compiler"
                ));
            }
            warnings.push(format!(
                "pre-fetched and statically expanded {expanded_rule_providers} rule-provider(s) ({expanded_rules_count} static rules) for static whitelist compilation"
            ));
        }

        // P1-D: Enforce cumulative deadline BEFORE final serialization and BEFORE returning Ok.
        self.ensure_within_deadline(total_deadline)?;

        let serialized = Zeroizing::new(serde_yaml::to_string(&root).map_err(|_| {
            ServiceError::Fetch("failed to serialize expanded subscription".into())
        })?);
        if serialized.len() > self.policy.max_serialized_yaml_bytes {
            return Err(ServiceError::Fetch(format!(
                "serialized expanded subscription exceeds maximum allowed size ({} bytes)",
                self.policy.max_serialized_yaml_bytes
            )));
        }

        self.ensure_within_deadline(total_deadline)?;

        Ok(ExpandedSubscription {
            yaml: serialized,
            expanded_proxy_providers,
            expanded_rule_providers,
            expanded_proxies_count,
            expanded_rules_count,
            warnings,
        })
    }

    fn ensure_within_deadline(&self, total_deadline: Instant) -> Result<(), ServiceError> {
        if total_deadline
            .saturating_duration_since(Instant::now())
            .is_zero()
        {
            return Err(ServiceError::Fetch(format!(
                "cumulative subscription expansion timeout exceeded ({}s)",
                self.policy.total_timeout.as_secs().max(1)
            )));
        }
        Ok(())
    }

    async fn resolve_and_validate_target(
        &self,
        url: &Url,
        deadline: Instant,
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
                // F-1: Reject trailing/leading/empty dot labels so `resolve_to_addrs` key ALWAYS
                // matches `url.host_str()` identically and never falls back to system DNS.
                if domain.ends_with('.') || domain.starts_with('.') || domain.contains("..") {
                    return Err(ServiceError::Fetch(
                        "remote URL hostname must not contain trailing, leading, or empty dot labels"
                            .into(),
                    ));
                }
                let normalized = domain.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    return Err(ServiceError::Fetch("remote URL has empty hostname".into()));
                }
                if self.is_disallowed_hostname(&normalized) {
                    return Err(ServiceError::Fetch(
                        "remote URL hostname is a disallowed local/internal domain".into(),
                    ));
                }

                // R-13: Enforce the shared absolute deadline on DNS resolution itself.
                #[cfg(test)]
                let resolved: Vec<SocketAddr> = if self.policy.simulate_fake_ip_dns_for_tests {
                    vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)),
                        port,
                    )]
                } else {
                    tokio::time::timeout_at(deadline, lookup_host((normalized.as_str(), port)))
                        .await
                        .map_err(|_| {
                            ServiceError::Fetch(
                                "DNS resolution timed out within fetch budget".into(),
                            )
                        })?
                        .map_err(|_| {
                            ServiceError::Fetch("DNS resolution failed for remote URL host".into())
                        })?
                        .collect()
                };
                #[cfg(not(test))]
                let resolved: Vec<SocketAddr> =
                    tokio::time::timeout_at(deadline, lookup_host((normalized.as_str(), port)))
                        .await
                        .map_err(|_| {
                            ServiceError::Fetch(
                                "DNS resolution timed out within fetch budget".into(),
                            )
                        })?
                        .map_err(|_| {
                            ServiceError::Fetch("DNS resolution failed for remote URL host".into())
                        })?
                        .collect();

                if resolved.is_empty() {
                    return Err(ServiceError::Fetch(
                        "DNS resolution returned no addresses for remote URL host".into(),
                    ));
                }

                // P1-3: When TUN is already active, mihomo Fake-IP maps domain lookups into
                // 198.18.0.0/15. Instead of either relaxing private-IP SSRF checks or failing
                // blindly, resolve the real public IPv4 via a direct DoH lookup (.no_proxy(),
                // pinned directly to a public DoH IP) and STILL validate every returned IP
                // through `check_ip_allowed`.
                let has_fake_ip = resolved.iter().any(|addr| match addr.ip() {
                    IpAddr::V4(v4) => is_fake_ip_ipv4(v4),
                    IpAddr::V6(_) => false,
                });
                let final_addrs = if has_fake_ip {
                    let real_addrs = self
                        .resolve_host_via_direct_doh(&normalized, port, deadline)
                        .await?;
                    if real_addrs.is_empty() {
                        return Err(ServiceError::Fetch(
                            "system DNS returned mihomo Fake-IP (198.18.0.0/15) during active TUN and direct DoH resolution returned no public A records".into(),
                        ));
                    }
                    real_addrs
                } else {
                    resolved
                };

                // Every single resolved address must pass the IP policy (blocks dual-A / split-horizon SSRF).
                for addr in &final_addrs {
                    if let IpAddr::V4(v4) = addr.ip() {
                        if is_fake_ip_ipv4(v4) {
                            return Err(ServiceError::Fetch(
                                "remote target resolved to Fake-IP (198.18.0.0/15); refusing unverified TUN fake-ip target".into(),
                            ));
                        }
                    }
                    self.check_ip_allowed(addr.ip())?;
                }

                Ok((normalized, final_addrs, true))
            }
            None => Err(ServiceError::Fetch("remote URL missing host".into())),
        }
    }

    async fn resolve_host_via_direct_doh(
        &self,
        domain: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<Vec<SocketAddr>, ServiceError> {
        #[cfg(test)]
        if let Some(ref override_url) = self.policy.fake_ip_doh_override {
            let query_url = format!("{override_url}?name={domain}&type=A");
            return self
                .query_doh_json_endpoint(&query_url, None, port, deadline)
                .await;
        }

        const DOH_ENDPOINTS: [(&str, &str, Ipv4Addr); 2] = [
            (
                "cloudflare-dns.com",
                "https://cloudflare-dns.com/dns-query",
                Ipv4Addr::new(1, 1, 1, 1),
            ),
            (
                "dns.alidns.com",
                "https://dns.alidns.com/resolve",
                Ipv4Addr::new(223, 5, 5, 5),
            ),
        ];

        let mut last_err = None;
        for (doh_host, base_url, pinned_ip) in DOH_ENDPOINTS {
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                return Err(ServiceError::Fetch(
                    "direct DoH resolution timed out after encountering Fake-IP (198.18.0.0/15)"
                        .into(),
                ));
            }
            let query_url = format!("{base_url}?name={domain}&type=A");
            match self
                .query_doh_json_endpoint(
                    &query_url,
                    Some((doh_host, SocketAddr::new(IpAddr::V4(pinned_ip), 443))),
                    port,
                    deadline,
                )
                .await
            {
                Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
                Ok(_) => {
                    last_err = Some(ServiceError::Fetch(
                        "direct DoH returned no A records after encountering Fake-IP (198.18.0.0/15)"
                            .into(),
                    ));
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ServiceError::Fetch(
                "failed direct DoH resolution after system DNS returned Fake-IP (198.18.0.0/15)"
                    .into(),
            )
        }))
    }

    async fn query_doh_json_endpoint(
        &self,
        query_url: &str,
        pinned_doh: Option<(&str, SocketAddr)>,
        target_port: u16,
        deadline: Instant,
    ) -> Result<Vec<SocketAddr>, ServiceError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ServiceError::Fetch(
                "direct DoH resolution timed out within fetch budget".into(),
            ));
        }

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(remaining)
            .user_agent("claude-guard-service/0.1");
        if let Some((host, addr)) = pinned_doh {
            builder = builder.resolve(host, addr);
        }
        let client = builder
            .build()
            .map_err(|_| ServiceError::Fetch("failed to initialize direct DoH client".into()))?;

        let mut resp = tokio::time::timeout_at(
            deadline,
            client
                .get(query_url)
                .header(reqwest::header::ACCEPT, "application/dns-json")
                .send(),
        )
        .await
        .map_err(|_| ServiceError::Fetch("direct DoH query timed out".into()))?
        .map_err(|_| ServiceError::Fetch("direct DoH query failed".into()))?;

        if !resp.status().is_success() {
            return Err(ServiceError::Fetch(format!(
                "direct DoH endpoint returned HTTP status {}",
                resp.status().as_u16()
            )));
        }

        let mut body = Vec::new();
        while let Some(chunk) = tokio::time::timeout_at(deadline, resp.chunk())
            .await
            .map_err(|_| ServiceError::Fetch("direct DoH response timed out".into()))?
            .map_err(|_| ServiceError::Fetch("direct DoH response stream failed".into()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
                return Err(ServiceError::Fetch(
                    "direct DoH response exceeded 64 KiB cap".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }

        let json: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| ServiceError::Fetch("direct DoH response was not valid JSON".into()))?;
        let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) else {
            return Ok(Vec::new());
        };

        let mut out = Vec::new();
        for ans in answers {
            // DNS record type 1 = A (IPv4)
            if ans.get("type").and_then(|v| v.as_u64()) != Some(1) {
                continue;
            }
            if let Some(ip_str) = ans.get("data").and_then(|v| v.as_str()) {
                if let Ok(v4) = ip_str.trim().parse::<Ipv4Addr>() {
                    out.push(SocketAddr::new(IpAddr::V4(v4), target_port));
                }
            }
        }
        Ok(out)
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

/// Returns true when an IPv4 address falls inside `198.18.0.0/15` (RFC 2544 benchmark range,
/// used by mihomo Fake-IP mode during active TUN).
pub fn is_fake_ip_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b & 0xfe) == 18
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
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            if domain.ends_with('.') || domain.starts_with('.') || domain.contains("..") {
                return Err(ServiceError::Fetch(
                    "remote URL hostname must not contain trailing, leading, or empty dot labels"
                        .into(),
                ));
            }
        }
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
        None => {
            return Err(ServiceError::Fetch("remote URL missing host".into()));
        }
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

fn parse_rule_format(cfg: &Mapping, idx: usize) -> Result<RuleFormat, ServiceError> {
    match cfg
        .get(Value::String("format".into()))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("text") => Ok(RuleFormat::Text),
        Some("mrs") => Err(ServiceError::Fetch(format!(
            "rule-provider[{idx}]: binary mrs format is unsupported; please use yaml or text rule-providers"
        ))),
        Some("yaml") | None => Ok(RuleFormat::Yaml),
        Some(other) => Err(ServiceError::Fetch(format!(
            "rule-provider[{idx}]: unsupported rule-provider format `{other}` (only yaml and text are supported)"
        ))),
    }
}

fn url_path_looks_like_mrs(raw_url: &str) -> bool {
    if let Ok(parsed) = Url::parse(raw_url.trim()) {
        return parsed.path().to_ascii_lowercase().ends_with(".mrs");
    }
    raw_url
        .split('?')
        .next()
        .unwrap_or(raw_url)
        .trim()
        .to_ascii_lowercase()
        .ends_with(".mrs")
}

fn parse_inline_rule_provider_payload(
    cfg: &Mapping,
    idx: usize,
) -> Result<Vec<String>, ServiceError> {
    let Some(Value::Sequence(seq)) = cfg.get(Value::String("payload".into())) else {
        return Err(ServiceError::Fetch(format!(
            "rule-provider[{idx}]: type=inline missing valid `payload` sequence"
        )));
    };
    Ok(seq
        .iter()
        .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect())
}

fn rule_str_is_composite_with_ruleset(rule: &str) -> bool {
    let upper = rule.trim().to_ascii_uppercase();
    (upper.starts_with("AND,") || upper.starts_with("OR,") || upper.starts_with("NOT,"))
        && upper.contains("RULE-SET,")
}

/// ReDoS-proof linear-time Thompson NFA matcher for Clash/mihomo `filter` and `exclude-filter`
/// expressions (zero external regex crate required).
///
/// Enforces strict pattern byte length (`<= 256`) and NFA state (`<= 128`) caps, and evaluates
/// input strings in guaranteed `O(states * chars)` time with zero exponential backtracking.
#[derive(Debug, Clone)]
pub(crate) struct ClashFilterMatcher {
    states: Vec<NfaState>,
    start: usize,
    accept: usize,
}

#[derive(Debug, Clone)]
enum NfaState {
    Match,
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Step { matcher: CharMatcher, next: usize },
}

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal {
        ch: char,
        case_insensitive: bool,
    },
    Class {
        negated: bool,
        case_insensitive: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    Word,
    Space,
}

impl CharMatcher {
    fn matches(&self, c: char) -> bool {
        match self {
            CharMatcher::Any => c != '\n',
            CharMatcher::Literal {
                ch,
                case_insensitive,
            } => chars_equal(c, *ch, *case_insensitive),
            CharMatcher::Class {
                negated,
                case_insensitive,
                items,
            } => {
                let hit = items.iter().any(|item| match item {
                    ClassItem::Single(target) => chars_equal(c, *target, *case_insensitive),
                    ClassItem::Range(lo, hi) => {
                        if *case_insensitive {
                            let lc = c.to_ascii_lowercase();
                            let llo = lo.to_ascii_lowercase();
                            let lhi = hi.to_ascii_lowercase();
                            lc >= llo && lc <= lhi
                        } else {
                            c >= *lo && c <= *hi
                        }
                    }
                    ClassItem::Digit => c.is_ascii_digit(),
                    ClassItem::Word => c.is_ascii_alphanumeric() || c == '_',
                    ClassItem::Space => c.is_whitespace(),
                });
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

fn chars_equal(a: char, b: char, case_insensitive: bool) -> bool {
    if a == b {
        return true;
    }
    if !case_insensitive {
        return false;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    a.to_lowercase().eq(b.to_lowercase())
}

struct NfaFrag {
    start: usize,
    out: Vec<usize>,
}

struct NfaParser {
    chars: Vec<char>,
    pos: usize,
    states: Vec<NfaState>,
    case_insensitive: bool,
}

impl NfaParser {
    fn new(pattern: &str) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            states: Vec::new(),
            case_insensitive: false,
        }
    }

    fn push_state(&mut self, state: NfaState) -> Result<usize, String> {
        if self.states.len() >= MAX_FILTER_NFA_STATES {
            return Err(format!(
                "pattern complexity exceeds maximum state budget ({MAX_FILTER_NFA_STATES})"
            ));
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn patch(&mut self, outs: &[usize], target: usize) {
        for &idx in outs {
            match &mut self.states[idx] {
                NfaState::Step { next, .. }
                | NfaState::AnchorStart(next)
                | NfaState::AnchorEnd(next) => {
                    *next = target;
                }
                NfaState::Split(a, b) => {
                    if *a == usize::MAX {
                        *a = target;
                    }
                    if *b == usize::MAX {
                        *b = target;
                    }
                }
                NfaState::Match => {}
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alternation(&mut self) -> Result<NfaFrag, String> {
        let mut left = self.parse_concat()?;
        while self.peek() == Some('|') {
            self.pos += 1;
            let right = self.parse_concat()?;
            let split = self.push_state(NfaState::Split(left.start, right.start))?;
            let mut out = left.out;
            out.extend(right.out);
            left = NfaFrag { start: split, out };
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<NfaFrag, String> {
        let mut parts: Vec<NfaFrag> = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            if let Some(frag) = self.parse_quantified()? {
                parts.push(frag);
            }
        }
        if parts.is_empty() {
            // Empty epsilon fragment represented as Split(MAX, MAX) patched on both sides?
            // Use a single pass-through Split where one branch is patched (deduplicated at runtime).
            let eps = self.push_state(NfaState::Split(usize::MAX, usize::MAX))?;
            return Ok(NfaFrag {
                start: eps,
                out: vec![eps],
            });
        }
        let mut iter = parts.into_iter();
        let mut acc = iter.next().unwrap();
        for next_frag in iter {
            self.patch(&acc.out, next_frag.start);
            acc.out = next_frag.out;
        }
        Ok(acc)
    }

    fn parse_quantified(&mut self) -> Result<Option<NfaFrag>, String> {
        let Some(atom) = self.parse_atom()? else {
            return Ok(None);
        };
        let mut frag = atom;
        if let Some(q @ ('*' | '+' | '?')) = self.peek() {
            self.pos += 1;
            // Consume optional non-greedy modifier (`*?`, `+?`, `??`).
            if self.peek() == Some('?') {
                self.pos += 1;
            }
            match q {
                '*' => {
                    let split = self.push_state(NfaState::Split(frag.start, usize::MAX))?;
                    self.patch(&frag.out, split);
                    frag = NfaFrag {
                        start: split,
                        out: vec![split],
                    };
                }
                '+' => {
                    let split = self.push_state(NfaState::Split(frag.start, usize::MAX))?;
                    self.patch(&frag.out, split);
                    frag = NfaFrag {
                        start: frag.start,
                        out: vec![split],
                    };
                }
                '?' => {
                    let split = self.push_state(NfaState::Split(frag.start, usize::MAX))?;
                    let mut out = frag.out;
                    out.push(split);
                    frag = NfaFrag { start: split, out };
                }
                _ => unreachable!(),
            }
        }
        Ok(Some(frag))
    }

    fn parse_atom(&mut self) -> Result<Option<NfaFrag>, String> {
        let Some(c) = self.next_char() else {
            return Ok(None);
        };
        match c {
            '^' => {
                let s = self.push_state(NfaState::AnchorStart(usize::MAX))?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
            '$' => {
                let s = self.push_state(NfaState::AnchorEnd(usize::MAX))?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
            '.' => {
                let s = self.push_state(NfaState::Step {
                    matcher: CharMatcher::Any,
                    next: usize::MAX,
                })?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
            '*' | '+' | '?' => Err(format!(
                "unexpected quantifier `{c}` without preceding atom"
            )),
            '(' => {
                let saved_ci = self.case_insensitive;
                if self.peek() == Some('?') {
                    self.pos += 1;
                    match self.peek() {
                        Some(':') => {
                            self.pos += 1;
                        }
                        Some('i') => {
                            self.pos += 1;
                            match self.peek() {
                                Some(')') => {
                                    self.pos += 1;
                                    self.case_insensitive = true;
                                    return Ok(None);
                                }
                                Some(':') => {
                                    self.pos += 1;
                                    self.case_insensitive = true;
                                }
                                _ => {
                                    return Err("unsupported inline regex flag syntax".into());
                                }
                            }
                        }
                        Some('-') => {
                            self.pos += 1;
                            if self.peek() == Some('i') {
                                self.pos += 1;
                                match self.peek() {
                                    Some(')') => {
                                        self.pos += 1;
                                        self.case_insensitive = false;
                                        return Ok(None);
                                    }
                                    Some(':') => {
                                        self.pos += 1;
                                        self.case_insensitive = false;
                                    }
                                    _ => {
                                        return Err("unsupported inline regex flag syntax".into());
                                    }
                                }
                            } else {
                                return Err("unsupported inline regex flag syntax".into());
                            }
                        }
                        _ => {
                            return Err(
                                "lookaround or unsupported `(?...)` regex syntax is forbidden"
                                    .into(),
                            );
                        }
                    }
                }
                let inner = self.parse_alternation()?;
                if self.next_char() != Some(')') {
                    return Err("unclosed `(` group in filter pattern".into());
                }
                self.case_insensitive = saved_ci;
                Ok(Some(inner))
            }
            '[' => {
                let matcher = self.parse_char_class()?;
                let s = self.push_state(NfaState::Step {
                    matcher,
                    next: usize::MAX,
                })?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
            '\\' => {
                let Some(esc) = self.next_char() else {
                    return Err("trailing backslash escape in filter pattern".into());
                };
                if esc.is_ascii_digit() {
                    return Err("backreferences are not allowed in filter patterns".into());
                }
                let matcher = match esc {
                    'd' => CharMatcher::Class {
                        negated: false,
                        case_insensitive: false,
                        items: vec![ClassItem::Digit],
                    },
                    'D' => CharMatcher::Class {
                        negated: true,
                        case_insensitive: false,
                        items: vec![ClassItem::Digit],
                    },
                    'w' => CharMatcher::Class {
                        negated: false,
                        case_insensitive: false,
                        items: vec![ClassItem::Word],
                    },
                    'W' => CharMatcher::Class {
                        negated: true,
                        case_insensitive: false,
                        items: vec![ClassItem::Word],
                    },
                    's' => CharMatcher::Class {
                        negated: false,
                        case_insensitive: false,
                        items: vec![ClassItem::Space],
                    },
                    'S' => CharMatcher::Class {
                        negated: true,
                        case_insensitive: false,
                        items: vec![ClassItem::Space],
                    },
                    other => CharMatcher::Literal {
                        ch: other,
                        case_insensitive: self.case_insensitive,
                    },
                };
                let s = self.push_state(NfaState::Step {
                    matcher,
                    next: usize::MAX,
                })?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
            lit => {
                let s = self.push_state(NfaState::Step {
                    matcher: CharMatcher::Literal {
                        ch: lit,
                        case_insensitive: self.case_insensitive,
                    },
                    next: usize::MAX,
                })?;
                Ok(Some(NfaFrag {
                    start: s,
                    out: vec![s],
                }))
            }
        }
    }

    fn parse_char_class(&mut self) -> Result<CharMatcher, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut closed = false;
        while let Some(c) = self.next_char() {
            if c == ']' && !items.is_empty() {
                closed = true;
                break;
            }
            let first = if c == '\\' {
                let Some(esc) = self.next_char() else {
                    return Err("unterminated escape in character class".into());
                };
                match esc {
                    'd' => {
                        items.push(ClassItem::Digit);
                        continue;
                    }
                    'w' => {
                        items.push(ClassItem::Word);
                        continue;
                    }
                    's' => {
                        items.push(ClassItem::Space);
                        continue;
                    }
                    other => other,
                }
            } else {
                c
            };

            if self.peek() == Some('-') && self.chars.get(self.pos + 1).copied() != Some(']') {
                self.pos += 1;
                let Some(end_raw) = self.next_char() else {
                    return Err("unterminated range in character class".into());
                };
                let end = if end_raw == '\\' {
                    self.next_char()
                        .ok_or_else(|| "unterminated escape in character class".to_string())?
                } else {
                    end_raw
                };
                if first > end {
                    return Err("invalid descending range in character class".into());
                }
                items.push(ClassItem::Range(first, end));
            } else {
                items.push(ClassItem::Single(first));
            }
        }
        if !closed {
            return Err("unclosed `[` character class in filter pattern".into());
        }
        Ok(CharMatcher::Class {
            negated,
            case_insensitive: self.case_insensitive,
            items,
        })
    }
}

impl ClashFilterMatcher {
    pub(crate) fn compile(pattern: &str) -> Result<Self, String> {
        if pattern.len() > MAX_FILTER_PATTERN_BYTES {
            return Err(format!(
                "filter pattern exceeds maximum length ({MAX_FILTER_PATTERN_BYTES} bytes)"
            ));
        }
        let mut parser = NfaParser::new(pattern);
        let frag = parser.parse_alternation()?;
        if parser.pos != parser.chars.len() {
            return Err("unexpected trailing `)` in filter pattern".into());
        }
        let accept = parser.push_state(NfaState::Match)?;
        parser.patch(&frag.out, accept);
        Ok(Self {
            states: parser.states,
            start: frag.start,
            accept,
        })
    }

    /// Unanchored substring match (Clash / Go RE2 `MatchString` semantics) in strict `O(states * chars)`.
    pub(crate) fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let n = chars.len();
        let mut active = vec![false; self.states.len()];
        let mut next_active = vec![false; self.states.len()];
        let mut stack = Vec::with_capacity(self.states.len());

        // Start a fresh unanchored attempt at every char offset `0..=n` in lockstep.
        for (pos, &c) in chars.iter().enumerate() {
            self.add_epsilon_closure(self.start, pos == 0, false, &mut active, &mut stack);
            if active[self.accept] {
                return true;
            }
            next_active.fill(false);
            let next_is_end = pos + 1 == n;
            for (sid, &is_on) in active.iter().enumerate() {
                if !is_on {
                    continue;
                }
                if let NfaState::Step { matcher, next } = &self.states[sid] {
                    if matcher.matches(c) {
                        self.add_epsilon_closure(
                            *next,
                            false,
                            next_is_end,
                            &mut next_active,
                            &mut stack,
                        );
                    }
                }
            }
            std::mem::swap(&mut active, &mut next_active);
            if active[self.accept] {
                return true;
            }
        }
        // Handle empty-match or `$`-anchored match at `pos == n`.
        self.add_epsilon_closure(self.start, n == 0, true, &mut active, &mut stack);
        active[self.accept]
    }

    fn add_epsilon_closure(
        &self,
        start_state: usize,
        at_start: bool,
        at_end: bool,
        set: &mut [bool],
        stack: &mut Vec<usize>,
    ) {
        stack.clear();
        stack.push(start_state);
        while let Some(s) = stack.pop() {
            if s >= self.states.len() || set[s] {
                continue;
            }
            set[s] = true;
            match self.states[s] {
                NfaState::Split(a, b) => {
                    stack.push(a);
                    if b != a {
                        stack.push(b);
                    }
                }
                NfaState::AnchorStart(next) => {
                    if at_start {
                        stack.push(next);
                    }
                }
                NfaState::AnchorEnd(next) => {
                    if at_end {
                        stack.push(next);
                    }
                }
                NfaState::Step { .. } | NfaState::Match => {}
            }
        }
    }
}

fn parse_proxy_provider_payload(
    bytes: &[u8],
    idx: usize,
    max_bytes: usize,
) -> Result<Vec<Value>, ServiceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ServiceError::Fetch(format!("proxy-provider[{idx}] payload is not valid UTF-8"))
    })?;
    let limits = YamlSafetyLimits {
        max_bytes,
        ..YamlSafetyLimits::default()
    };
    let val: Value = parse_safe_yaml(text, limits).map_err(|reason| {
        ServiceError::Fetch(format!(
            "proxy-provider[{idx}] payload rejected as invalid or unsafe YAML ({reason})"
        ))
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
    max_bytes: usize,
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
            let limits = YamlSafetyLimits {
                max_bytes,
                ..YamlSafetyLimits::default()
            };
            let val: Value = parse_safe_yaml(text, limits).map_err(|reason| {
                ServiceError::Fetch(format!(
                    "rule-provider[{idx}] payload rejected as invalid or unsafe YAML ({reason})"
                ))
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
    async fn strict_production_fetcher_blocks_loopback_private_link_local_multicast_and_bad_schemes(
    ) {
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
    async fn remote_providers_expand_into_static_config_and_pass_through_config_compiler_sanitization(
    ) {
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
            macos_uplink: None,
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

    #[tokio::test]
    async fn f1_trailing_dot_hostnames_and_redirects_are_rejected_and_pin_key_matches_url_host() {
        let strict_fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
        for bad_url in [
            "http://example.com./sub.yaml",
            "https://foo.attacker.example./provider.yaml",
            "http://localhost./sub.yaml",
            "https://.example.com/sub.yaml",
            "https://a..example.com/sub.yaml",
        ] {
            let err = strict_fetcher.fetch_bytes(bad_url).await.unwrap_err();
            assert!(
                matches!(err, ServiceError::Fetch(ref msg) if msg.contains("dot")),
                "expected trailing/empty dot rejection for {bad_url}, got {err:?}"
            );
        }

        // Redirect Location to trailing-dot domain must also be rejected on the redirect hop.
        let (addr, server) = spawn_mock_http(|path| match path {
            "/to-trailing-dot" => {
                "HTTP/1.1 302 Found\r\nLocation: http://attacker.example./steal\r\nContent-Length: 0\r\n\r\n"
                    .to_string()
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        let test_fetcher = ConstrainedFetcher::new(FetcherPolicy::allow_loopback_for_tests());
        let err = test_fetcher
            .fetch_bytes(&format!("http://{addr}/to-trailing-dot"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ServiceError::Fetch(ref msg) if msg.contains("dot")),
            "expected redirect to trailing-dot host to fail, got {err:?}"
        );

        // Verify exact DNS pinning contract: returned override key == url.host_str().
        let local_url = parse_and_validate_url("http://LOCALHOST:8080/sub.yaml").unwrap();
        let (pin_host, addrs, is_domain) = test_fetcher
            .resolve_and_validate_target(&local_url, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert!(is_domain);
        assert!(!addrs.is_empty());
        assert_eq!(local_url.host_str(), Some(pin_host.as_str()));

        server.abort();
    }

    #[tokio::test]
    async fn f23_cumulative_provider_count_total_bytes_and_timeout_budgets_enforced() {
        let (addr, server) = spawn_mock_http(|path| match path {
            "/p1.yaml" | "/p2.yaml" | "/p3.yaml" => {
                let body = "proxies:\n  - name: \"Node\"\n    type: ss\n    server: 198.51.100.41\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\n";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            "/big-p.yaml" => {
                let pad = "a".repeat(300);
                let body = format!(
                    "proxies:\n  - name: \"Node-{pad}\"\n    type: ss\n    server: 198.51.100.41\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\n"
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        // 1. Exceeding max_providers budget.
        let mut policy_count = FetcherPolicy::allow_loopback_for_tests();
        policy_count.max_providers = 2;
        let fetcher_count = ConstrainedFetcher::new(policy_count);
        let sub_three = format!(
            r#"
proxy-providers:
  p1:
    type: http
    url: http://{addr}/p1.yaml
  p2:
    type: http
    url: http://{addr}/p2.yaml
  p3:
    type: http
    url: http://{addr}/p3.yaml
"#
        );
        let err = fetcher_count
            .expand_personal_subscription(&sub_three)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("provider count"), "got {err}");

        // 2. Exceeding max_total_bytes cumulative budget across two valid individual responses.
        let mut policy_bytes = FetcherPolicy::allow_loopback_for_tests();
        policy_bytes.max_body_bytes = 1024;
        policy_bytes.max_total_bytes = 500;
        let fetcher_bytes = ConstrainedFetcher::new(policy_bytes);
        let sub_two_big = format!(
            r#"
proxy-providers:
  p1:
    type: http
    url: http://{addr}/big-p.yaml
  p2:
    type: http
    url: http://{addr}/big-p.yaml
"#
        );
        let err = fetcher_bytes
            .expand_personal_subscription(&sub_two_big)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("size") || err.to_string().contains("budget"),
            "got {err}"
        );

        // 3. Cumulative timeout budget exhausted by a slow server.
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = slow_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        });
        let mut policy_timeout = FetcherPolicy::allow_loopback_for_tests();
        policy_timeout.request_timeout = Duration::from_secs(5);
        policy_timeout.total_timeout = Duration::from_millis(120);
        let fetcher_timeout = ConstrainedFetcher::new(policy_timeout);
        let sub_slow = format!(
            r#"
proxy-providers:
  slow:
    type: http
    url: http://{slow_addr}/slow.yaml
"#
        );
        let err = fetcher_timeout
            .expand_personal_subscription(&sub_slow)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "got {err}");

        slow_srv.abort();
        server.abort();
    }

    #[tokio::test]
    async fn yaml_alias_bomb_in_subscription_and_remote_provider_is_rejected() {
        let bomb = r#"
a: &a ["x", "x", "x", "x"]
b: &b [*a, *a, *a, *a]
c: &c [*b, *b, *b, *b]
proxies: *c
"#;
        let fetcher = ConstrainedFetcher::new(FetcherPolicy::allow_loopback_for_tests());
        let err = fetcher
            .expand_personal_subscription(bomb)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("unsafe personal subscription YAML"));

        let bomb_body = bomb.to_string();
        let (addr, server) = spawn_mock_http(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                bomb_body.len(),
                bomb_body
            )
        })
        .await;

        let sub = format!(
            r#"
proxy-providers:
  evil:
    type: http
    url: http://{addr}/bomb.yaml
"#
        );
        let err = fetcher
            .expand_personal_subscription(&sub)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unsafe YAML"), "got {err}");

        server.abort();
    }

    #[tokio::test]
    async fn r13_unified_deadline_bounds_stalled_streaming_body_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                // Send headers + partial body immediately, then stall before finishing Content-Length.
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\nproxies:\n")
                    .await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let mut policy = FetcherPolicy::allow_loopback_for_tests();
        policy.request_timeout = Duration::from_millis(150);
        policy.total_timeout = Duration::from_secs(5);
        let fetcher = ConstrainedFetcher::new(policy);

        let started = tokio::time::Instant::now();
        let err = fetcher
            .fetch_bytes(&format!("http://{addr}/drip.yaml"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "stalled chunk stream must fail with unified deadline timeout, got {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "unified deadline should abort promptly, elapsed={:?}",
            started.elapsed()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn p1_3_redacted_airport_fixture_include_all_filters_inline_rules_and_chinese_nodes() {
        let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
        let airport_yaml = r#"
proxies:
  - name: "🇭🇰 香港 IPLC 01"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password-1
  - name: "🇸🇬 新加坡 IEPL 02"
    type: ss
    server: 198.51.100.12
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password-2
  - name: "🇯🇵 日本东京 03"
    type: ss
    server: 198.51.100.13
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password-3
  - name: "香港 过期时间: 2027-01-01"
    type: ss
    server: 198.51.100.14
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password-4
  - name: "官网通知 SG"
    type: ss
    server: 198.51.100.15
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password-5

rule-providers:
  inline-video:
    type: inline
    behavior: domain
    payload:
      - "+.youtube.com"
      - "+.claude.ai"

proxy-groups:
  - name: "港新节点"
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    include-all: true
    filter: "(?i)香港|新加坡|hk|sg"
    exclude-filter: "过期|官网"
  - name: "全局选择"
    type: select
    proxies:
      - "港新节点"
    include-all-proxies: true
    exclude-filter: "过期|官网"

rules:
  - RULE-SET,inline-video,港新节点
  - AND,((RULE-SET,inline-video),(DST-PORT,443)),港新节点
  - MATCH,全局选择
"#;

        let expanded = fetcher
            .expand_personal_subscription(airport_yaml)
            .await
            .unwrap();
        assert_eq!(expanded.expanded_rule_providers, 1);
        assert_eq!(expanded.expanded_rules_count, 2);
        assert!(
            expanded
                .warnings
                .iter()
                .any(|w| w.contains("composite logic rule(s) referencing RULE-SET")),
            "expected composite RULE-SET warning: {:?}",
            expanded.warnings
        );

        let tk = sample_teamkey();
        let opts = CompileOptions {
            controller_port: 41235,
            controller_secret: "synthetic-secret".into(),
            log_level: None,
            macos_uplink: None,
            allow_documentation_ips: true,
        };
        let report = compile_runtime_config(&tk, Some(&expanded.yaml), &opts).unwrap();
        let doc: Value = serde_yaml::from_str(&report.runtime_yaml).unwrap();

        let groups = doc["proxy-groups"].as_sequence().unwrap();
        let hk_sg = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("港新节点"))
            .unwrap();
        let hk_sg_members: Vec<&str> = hk_sg["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            hk_sg_members,
            vec!["🇭🇰 香港 IPLC 01", "🇸🇬 新加坡 IEPL 02"],
            "include-all + filter + exclude-filter must deterministically materialize only HK/SG real nodes"
        );
        assert!(hk_sg.get("include-all").is_none());
        assert!(hk_sg.get("filter").is_none());
        assert!(hk_sg.get("exclude-filter").is_none());

        let global_group = groups
            .iter()
            .find(|g| g["name"].as_str() == Some("全局选择"))
            .unwrap();
        let global_members: Vec<&str> = global_group["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            global_members,
            vec![
                "港新节点",
                "🇭🇰 香港 IPLC 01",
                "🇸🇬 新加坡 IEPL 02",
                "🇯🇵 日本东京 03"
            ]
        );

        let rules: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(rules.contains(&"DOMAIN-SUFFIX,youtube.com,港新节点"));
        // Inline claude.ai hijack MUST still be stripped by config-compiler!
        assert!(!rules.contains(&"DOMAIN-SUFFIX,claude.ai,港新节点"));
        assert_eq!(report.stripped_claude_rules_count, 1);
    }

    #[tokio::test]
    async fn p1_3_rejects_file_and_mrs_rule_providers_oversized_filters_and_redos_is_linear() {
        let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());

        // 1. type: file rule-provider explicitly rejected.
        let file_rp = r#"
rule-providers:
  local-secret:
    type: file
    behavior: domain
    path: /etc/passwd
rules:
  - RULE-SET,local-secret,DIRECT
"#;
        let err = fetcher
            .expand_personal_subscription(file_rp)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("type=file"), "got {err}");

        // 2. format: mrs explicitly rejected.
        let mrs_format = r#"
rule-providers:
  geo-mrs:
    type: http
    format: mrs
    behavior: domain
    url: https://example.com/rules.yaml
"#;
        let err = fetcher
            .expand_personal_subscription(mrs_format)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("mrs"), "got {err}");

        // 3. `.mrs` URL suffix explicitly rejected even without explicit `format: mrs`.
        let mrs_url = r#"
rule-providers:
  geo-mrs-url:
    type: http
    behavior: domain
    url: https://example.com/ruleset/cn.mrs
"#;
        let err = fetcher
            .expand_personal_subscription(mrs_url)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("mrs"), "got {err}");

        // 4. ReDoS pathological pattern runs in strictly linear time via Thompson NFA.
        let matcher = ClashFilterMatcher::compile("(a+)+b").unwrap();
        let started = std::time::Instant::now();
        let evil_input = format!("{}c", "a".repeat(200));
        assert!(!matcher.is_match(&evil_input));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "Thompson NFA must finish pathological pattern in linear time, took {:?}",
            started.elapsed()
        );

        // 5. Oversized filter pattern and lookahead syntax are rejected.
        assert!(ClashFilterMatcher::compile(&"a".repeat(MAX_FILTER_PATTERN_BYTES + 1)).is_err());
        assert!(ClashFilterMatcher::compile("(?=HK)HongKong").is_err());

        // 6. Pre-expansion group member budget enforced before emitting huge YAML.
        let mut tight_policy = FetcherPolicy::strict();
        tight_policy.max_expanded_group_members = 2;
        let tight_fetcher = ConstrainedFetcher::new(tight_policy);
        let many_nodes = r#"
proxies:
  - name: "Node-1"
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: p1
  - name: "Node-2"
    type: ss
    server: 198.51.100.2
    port: 8388
    cipher: aes-256-gcm
    password: p2
  - name: "Node-3"
    type: ss
    server: 198.51.100.3
    port: 8388
    cipher: aes-256-gcm
    password: p3
proxy-groups:
  - name: "All"
    type: select
    include-all: true
"#;
        let err = tight_fetcher
            .expand_personal_subscription(many_nodes)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("pre-expansion budget"),
            "got {err}"
        );
    }

    #[tokio::test]
    async fn p1_3_fake_ip_triggers_direct_doh_and_still_blocks_private_ips() {
        assert!(is_fake_ip_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_ipv4(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!is_fake_ip_ipv4(Ipv4Addr::new(198, 51, 100, 10)));

        // Mock DoH server returning a documentation public IP for `good.example.test`
        // and a private RFC1918 IP for `evil.example.test`.
        let (doh_addr, doh_srv) = spawn_mock_http(|path| {
            let body = if path == "/good" {
                r#"{"Status":0,"Answer":[{"name":"sub.example.test","type":1,"TTL":60,"data":"198.51.100.77"}]}"#
            } else {
                r#"{"Status":0,"Answer":[{"name":"evil.example.test","type":1,"TTL":60,"data":"10.0.0.5"}]}"#
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
        })
        .await;

        // 1. Valid real IPv4 from direct DoH succeeds when system DNS returned Fake-IP 198.18.0.42.
        let mut policy_good = FetcherPolicy::strict();
        policy_good.allow_documentation_ips = true;
        policy_good.simulate_fake_ip_dns_for_tests = true;
        policy_good.fake_ip_doh_override = Some(format!("http://{doh_addr}/good"));
        let fetcher_good = ConstrainedFetcher::new(policy_good);
        let url = parse_and_validate_url("https://sub.example.test/sub.yaml").unwrap();
        let (host, addrs, is_domain) = fetcher_good
            .resolve_and_validate_target(&url, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert!(is_domain);
        assert_eq!(host, "sub.example.test");
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                443
            )]
        );

        // 2. Private IPv4 returned by direct DoH MUST STILL BE REJECTED (SSRF protection never relaxed).
        let mut policy_evil = FetcherPolicy::strict();
        policy_evil.allow_documentation_ips = true;
        policy_evil.simulate_fake_ip_dns_for_tests = true;
        policy_evil.fake_ip_doh_override = Some(format!("http://{doh_addr}/evil"));
        let fetcher_evil = ConstrainedFetcher::new(policy_evil);
        let err = fetcher_evil
            .resolve_and_validate_target(&url, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("disallowed non-public IP"),
            "private IP returned by DoH must still be rejected, got {err}"
        );

        doh_srv.abort();
    }

    #[tokio::test]
    async fn p1_d_pre_dedups_use_providers_and_enforces_pre_filter_candidate_scan_budget() {
        let (addr, server) = spawn_mock_http(|path| match path {
            "/p.yaml" => {
                let mut body = String::from("proxies:\n");
                for i in 0..8 {
                    body.push_str(&format!(
                        "  - name: \"Node-{i}\"\n    type: ss\n    server: 198.51.100.{}\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\n",
                        10 + i
                    ));
                }
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        })
        .await;

        // 1. Duplicate `use` entries are deduplicated BEFORE streaming provider slices,
        //    AND excessive raw `use` entries hit `max_scanned_group_candidates`!
        let mut policy_dup = FetcherPolicy::allow_loopback_for_tests();
        policy_dup.max_scanned_group_candidates = 12;
        let fetcher_dup = ConstrainedFetcher::new(policy_dup);
        let sub_many_dup_use = format!(
            "proxy-providers:\n  p1:\n    type: http\n    url: http://{addr}/p.yaml\nproxy-groups:\n  - name: \"G\"\n    type: select\n    use:\n{}",
            "      - p1\n".repeat(20)
        );
        let err = fetcher_dup
            .expand_personal_subscription(&sub_many_dup_use)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("pre-filter budget"),
            "excessive duplicate `use` references must trip pre-filter budget, got {err}"
        );

        // 2. All-filtered-out candidates STILL count toward pre-filter scan budget!
        let mut policy_filtered = FetcherPolicy::allow_loopback_for_tests();
        policy_filtered.max_scanned_group_candidates = 5;
        let fetcher_filtered = ConstrainedFetcher::new(policy_filtered);
        let sub_all_excluded = format!(
            r#"
proxy-providers:
  p1:
    type: http
    url: http://{addr}/p.yaml
proxy-groups:
  - name: "EmptyAfterExclude"
    type: select
    use:
      - p1
    exclude-filter: ".*"
"#
        );
        let err = fetcher_filtered
            .expand_personal_subscription(&sub_all_excluded)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("pre-filter budget"),
            "all-filtered-out candidates must still trip pre-filter scan budget, got {err}"
        );

        // 3. Moderate duplicate `use: [p1, p1]` within budget deduplicates cleanly (only 8 members scanned, not 16).
        let mut policy_ok = FetcherPolicy::allow_loopback_for_tests();
        policy_ok.max_scanned_group_candidates = 12; // 2 use items + 8 unique provider nodes = 10 <= 12 (would be 18 without pre-dedup!)
        let fetcher_ok = ConstrainedFetcher::new(policy_ok);
        let sub_two_dup = format!(
            r#"
proxy-providers:
  p1:
    type: http
    url: http://{addr}/p.yaml
proxy-groups:
  - name: "DedupGroup"
    type: select
    use:
      - p1
      - p1
"#
        );
        let expanded = fetcher_ok
            .expand_personal_subscription(&sub_two_dup)
            .await
            .expect("pre-deduping duplicate use references must avoid double-scanning provider");
        assert_eq!(expanded.expanded_proxies_count, 8);

        // 4. P1-D: Final batch with < 64 filtered candidates (and zero rules afterward) MUST STILL
        //    trip `total_deadline` at end of group scan / before return instead of succeeding!
        let mut policy_tiny_deadline = FetcherPolicy::allow_loopback_for_tests();
        policy_tiny_deadline.total_timeout = Duration::from_nanos(1);
        let fetcher_tiny = ConstrainedFetcher::new(policy_tiny_deadline);
        let sub_tiny_last_batch = r#"
proxies:
  - name: "NodeA"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pass
  - name: "NodeB"
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: pass
proxy-groups:
  - name: "SmallFinalBatch"
    type: select
    include-all: true
    exclude-filter: ".*"
"#;
        let timeout_err = fetcher_tiny
            .expand_personal_subscription(sub_tiny_last_batch)
            .await
            .unwrap_err();
        assert!(
            timeout_err.to_string().contains("timeout exceeded"),
            "final <64 filtered batch past total_deadline must return timeout error, got {timeout_err}"
        );

        server.abort();
    }
}
