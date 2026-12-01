use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
use serde_json::json;
use shared_types::ipc::{ProxiesListResult, ProxyGroupInfo};
use shared_types::TEAM_EXIT_PROXY_NAME;
use zeroize::Zeroizing;

use crate::error::ServiceError;

/// Reserved team and built-in proxy names that MUST NEVER be listed or targeted via IPC.
pub const FORBIDDEN_PROXY_NAMES: &[&str] = &[
    TEAM_EXIT_PROXY_NAME,
    "GLOBAL",
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "DEFAULT",
];

/// Returns `true` if `name` matches `TEAM-CLAUDE-EXIT` or any built-in reserved proxy name (case-insensitive).
pub fn is_forbidden_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    FORBIDDEN_PROXY_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

fn is_selectable_group_type(group_type: &str) -> bool {
    matches!(
        group_type.trim().to_ascii_lowercase().as_str(),
        "selector" | "select"
    )
}

fn validate_proxy_identifier(value: &str, field: &str) -> Result<(), ServiceError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::ForbiddenProxyTarget(format!(
            "{field} must be non-empty"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#'))
    {
        return Err(ServiceError::ForbiddenProxyTarget(format!(
            "{field} contains forbidden path or control characters"
        )));
    }
    if is_forbidden_proxy_name(trimmed) {
        return Err(ServiceError::ForbiddenProxyTarget(format!(
            "{field} references a locked team or built-in proxy target"
        )));
    }
    Ok(())
}

/// Percent-encode a URL path segment strictly according to RFC 3986 unreserved characters.
fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct MihomoVersionResponse {
    version: String,
}

#[derive(Debug, Deserialize)]
struct MihomoProxiesResponse {
    proxies: HashMap<String, MihomoProxyEntry>,
}

#[derive(Debug, Deserialize)]
struct MihomoProxyEntry {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    group_type: String,
    #[serde(default)]
    now: Option<String>,
    #[serde(default)]
    all: Option<Vec<String>>,
}

/// Privileged local HTTP client for the managed `mihomo` `external-controller`.
///
/// Strictly enforces:
/// - Loopback-only target (`127.0.0.1:<port>`)
/// - `.no_proxy()` (never routed through system/env proxies)
/// - In-memory `Zeroizing<String>` secret (never logged or returned via IPC)
/// - Server-side hard filtering of `TEAM-CLAUDE-EXIT` and built-in proxy targets
#[derive(Clone)]
pub struct MihomoControllerClient {
    addr: SocketAddr,
    secret: Zeroizing<String>,
    http: reqwest::Client,
}

impl fmt::Debug for MihomoControllerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MihomoControllerClient")
            .field("addr", &"<redacted-loopback>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl MihomoControllerClient {
    pub fn new(port: u16, secret: Zeroizing<String>) -> Result<Self, ServiceError> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| {
                ServiceError::MihomoOperation("failed to construct controller HTTP client".into())
            })?;
        Ok(Self { addr, secret, http })
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    pub(crate) fn secret_clone(&self) -> Zeroizing<String> {
        self.secret.clone()
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn auth_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.secret.as_str()))
    }

    /// Check controller liveness (`GET /version`) and verify a valid mihomo JSON version payload (F-13).
    pub async fn health_check(&self) -> Result<(), ServiceError> {
        let url = format!("{}/version", self.base_url());
        let auth = self.auth_header_value();
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller health check request failed".into())
            })?;
        if !resp.status().is_success() {
            return Err(ServiceError::MihomoOperation(format!(
                "controller health check returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let parsed: MihomoVersionResponse = resp.json().await.map_err(|_| {
            ServiceError::MihomoOperation(
                "controller /version returned unexpected non-mihomo payload".into(),
            )
        })?;
        if parsed.version.trim().is_empty() {
            return Err(ServiceError::MihomoOperation(
                "controller /version returned empty version string".into(),
            ));
        }
        Ok(())
    }

    /// Hot-reload `mihomo` configuration from `runtime_yaml_path` (`PUT /configs?force=true`).
    pub async fn reload_config(&self, runtime_yaml_path: &Path) -> Result<(), ServiceError> {
        let url = format!("{}/configs?force=true", self.base_url());
        let auth = self.auth_header_value();
        let path_str = runtime_yaml_path.to_str().ok_or_else(|| {
            ServiceError::MihomoOperation("runtime.yaml path is not valid UTF-8".into())
        })?;

        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .json(&json!({ "path": path_str }))
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller config reload request failed".into())
            })?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "mihomo hot-reload rejected with HTTP {}",
                resp.status().as_u16()
            )))
        }
    }

    /// Query `GET /proxies` and hard-filter out `TEAM-CLAUDE-EXIT`, `GLOBAL`, `DIRECT`,
    /// `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `DEFAULT`, and non-selectable entries.
    pub async fn list_filtered_proxies(&self) -> Result<ProxiesListResult, ServiceError> {
        let url = format!("{}/proxies", self.base_url());
        let auth = self.auth_header_value();
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller proxies.list request failed".into())
            })?;

        if !resp.status().is_success() {
            return Err(ServiceError::MihomoOperation(format!(
                "controller proxies.list returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let parsed: MihomoProxiesResponse = resp.json().await.map_err(|_| {
            ServiceError::MihomoOperation("controller returned malformed proxies JSON".into())
        })?;

        let mut groups = Vec::new();
        for (key, entry) in parsed.proxies {
            let group_name = entry.name.unwrap_or(key);
            if is_forbidden_proxy_name(&group_name) {
                continue;
            }
            if !is_selectable_group_type(&entry.group_type) {
                continue;
            }
            let Some(raw_all) = entry.all else {
                continue;
            };
            let filtered_all: Vec<String> = raw_all
                .into_iter()
                .filter(|member| !member.trim().is_empty() && !is_forbidden_proxy_name(member))
                .collect();
            if filtered_all.is_empty() {
                continue;
            }

            let now = entry
                .now
                .filter(|current| {
                    !is_forbidden_proxy_name(current)
                        && filtered_all.iter().any(|m| m == current)
                })
                .unwrap_or_else(|| filtered_all[0].clone());

            groups.push(ProxyGroupInfo {
                name: group_name,
                group_type: entry.group_type,
                now,
                all: filtered_all,
            });
        }

        groups.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ProxiesListResult { groups })
    }

    /// Switch a member within a verified personal selectable proxy group.
    ///
    /// Rejects any attempt to touch `TEAM-CLAUDE-EXIT` (case-insensitive), built-in reserved names,
    /// or groups/proxies absent from the server-side filtered allowlist.
    pub async fn select_proxy(&self, group: &str, proxy: &str) -> Result<(), ServiceError> {
        validate_proxy_identifier(group, "group")?;
        validate_proxy_identifier(proxy, "proxy")?;

        let group_trimmed = group.trim();
        let proxy_trimmed = proxy.trim();

        // Enforce strict allowlist membership against live filtered groups before forwarding PUT.
        let allowed = self.list_filtered_proxies().await?;
        let target_group = allowed
            .groups
            .iter()
            .find(|g| g.name == group_trimmed)
            .ok_or_else(|| {
                ServiceError::ForbiddenProxyTarget(
                    "requested proxy group is not in the allowed personal selector list".into(),
                )
            })?;

        if !target_group.all.iter().any(|m| m == proxy_trimmed) {
            return Err(ServiceError::ForbiddenProxyTarget(
                "requested proxy member is not in the allowed members of this personal group"
                    .into(),
            ));
        }

        let encoded_group = encode_path_segment(group_trimmed);
        let url = format!("{}/proxies/{encoded_group}", self.base_url());
        let auth = self.auth_header_value();

        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .json(&json!({ "name": proxy_trimmed }))
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller proxies.select request failed".into())
            })?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "controller proxies.select returned HTTP {}",
                resp.status().as_u16()
            )))
        }
    }
}
