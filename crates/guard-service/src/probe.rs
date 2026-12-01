use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::time::Duration;

use reqwest::redirect::Policy as RedirectPolicy;
use url::Url;

const MAX_PROBE_BODY_BYTES: usize = 256;

/// Result of executing a single primary-to-backup exit IP verification round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeRoundOutcome {
    /// A probe endpoint returned an IPv4 matching `expected_exit_ip`.
    Matched {
        observed_ip: Ipv4Addr,
        host: String,
    },
    /// A probe endpoint responded with a valid IPv4 that DOES NOT match `expected_exit_ip`.
    IpMismatch {
        observed_ip: Ipv4Addr,
        expected_ip: Ipv4Addr,
        host: String,
    },
    /// All configured primary/backup probe URLs failed to return a valid IPv4 response.
    AllFailed {
        /// Redacted host-level failure reasons (never contains URL queries/tokens/paths).
        failures: Vec<String>,
    },
}

/// Decision produced by `ProbeTracker` after folding in a `ProbeRoundOutcome`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeDecision {
    /// Exit IP matched the expected Singapore fixed exit.
    Healthy,
    /// Single-round failure below the consecutive alert threshold (keeps tunnel up, logs warning).
    DegradedWarning(String),
    /// Alert condition reached (either IP mismatch or >= `alert_threshold` consecutive failed rounds).
    Alert(String),
}

/// Stateful tracker implementing the 2-consecutive-round hysteresis from SPEC Section 6.2 #4.
#[derive(Debug, Clone)]
pub struct ProbeTracker {
    alert_threshold: u32,
    consecutive_failures: u32,
    last_observed_ip: Option<Ipv4Addr>,
    last_probe_host: Option<String>,
    last_error: Option<String>,
}

impl ProbeTracker {
    pub fn new(alert_threshold: u32) -> Self {
        Self {
            alert_threshold: alert_threshold.max(1),
            consecutive_failures: 0,
            last_observed_ip: None,
            last_probe_host: None,
            last_error: None,
        }
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn last_observed_ip(&self) -> Option<Ipv4Addr> {
        self.last_observed_ip
    }

    pub fn last_probe_host(&self) -> Option<&str> {
        self.last_probe_host.as_deref()
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.last_observed_ip = None;
        self.last_probe_host = None;
        self.last_error = None;
    }

    pub fn record_outcome(&mut self, outcome: &ProbeRoundOutcome) -> ProbeDecision {
        match outcome {
            ProbeRoundOutcome::Matched { observed_ip, host } => {
                self.consecutive_failures = 0;
                self.last_observed_ip = Some(*observed_ip);
                self.last_probe_host = Some(host.clone());
                self.last_error = None;
                ProbeDecision::Healthy
            }
            ProbeRoundOutcome::IpMismatch {
                observed_ip,
                expected_ip,
                host,
            } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.last_observed_ip = Some(*observed_ip);
                self.last_probe_host = Some(host.clone());
                let msg = format!(
                    "新加坡固定出口 IP 校验不匹配（探针 {host}）：期望 {expected_ip}，实际 {observed_ip}"
                );
                self.last_error = Some(msg.clone());
                ProbeDecision::Alert(msg)
            }
            ProbeRoundOutcome::AllFailed { failures } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let detail = if failures.is_empty() {
                    "no probe endpoints configured".to_string()
                } else {
                    failures.join("; ")
                };
                let msg = format!(
                    "新加坡固定出口探针全量失败（连续第 {} 轮）：{detail}",
                    self.consecutive_failures
                );
                self.last_error = Some(msg.clone());
                if self.consecutive_failures >= self.alert_threshold {
                    ProbeDecision::Alert(msg)
                } else {
                    ProbeDecision::DegradedWarning(msg)
                }
            }
        }
    }
}

/// Abstract async runner for exit-IP probing (allows deterministic mocks in service lifecycle tests
/// while using real `HttpExitProbeRunner` in production).
pub trait ExitProbeRunner: Send + Sync {
    fn run_round<'a>(
        &'a self,
        probe_urls: &'a [String],
        expected_exit_ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>>;
}

/// Production HTTP exit-IP probe client (SPEC Section 6.2 #4):
/// - Reads URLs strictly from active `.teamkey` `constraints.probe_urls` (never hardcoded)
/// - Explicitly `.no_proxy()` so ambient proxy env vars can never intercept the probe
/// - Disables redirects and enforces per-request timeout (default 8s)
/// - Redacts all logs/errors to hostname only (never exposes query strings or tokens)
#[derive(Debug, Clone)]
pub struct HttpExitProbeRunner {
    timeout: Duration,
}

impl HttpExitProbeRunner {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Execute one primary-to-backup probe round against `probe_urls`.
    pub async fn execute_round(
        &self,
        probe_urls: &[String],
        expected_exit_ip: Ipv4Addr,
    ) -> ProbeRoundOutcome {
        if probe_urls.is_empty() {
            return ProbeRoundOutcome::AllFailed {
                failures: vec!["no probe_urls configured".into()],
            };
        }

        let client = match reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(self.timeout)
            .user_agent("claude-guard-probe/0.1")
            .build()
        {
            Ok(c) => c,
            Err(_) => {
                return ProbeRoundOutcome::AllFailed {
                    failures: vec!["failed to construct probe HTTP client".into()],
                };
            }
        };

        let mut failures = Vec::with_capacity(probe_urls.len());

        for raw_url in probe_urls {
            let host = redact_probe_host(raw_url);
            match fetch_probe_ip(&client, raw_url).await {
                Ok(observed_ip) => {
                    if observed_ip == expected_exit_ip {
                        return ProbeRoundOutcome::Matched { observed_ip, host };
                    }
                    return ProbeRoundOutcome::IpMismatch {
                        observed_ip,
                        expected_ip: expected_exit_ip,
                        host,
                    };
                }
                Err(reason) => {
                    failures.push(format!("{host}: {reason}"));
                }
            }
        }

        ProbeRoundOutcome::AllFailed { failures }
    }
}

impl ExitProbeRunner for HttpExitProbeRunner {
    fn run_round<'a>(
        &'a self,
        probe_urls: &'a [String],
        expected_exit_ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        Box::pin(self.execute_round(probe_urls, expected_exit_ip))
    }
}

/// Extract ONLY the hostname from a probe URL (never exposes userinfo, path, or query tokens).
pub fn redact_probe_host(raw_url: &str) -> String {
    match Url::parse(raw_url.trim()) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) if !host.is_empty() => host.to_ascii_lowercase(),
            _ => "<redacted-probe-host>".to_string(),
        },
        Err(_) => "<redacted-probe-host>".to_string(),
    }
}

async fn fetch_probe_ip(client: &reqwest::Client, raw_url: &str) -> Result<Ipv4Addr, String> {
    let mut resp = client
        .get(raw_url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
        .header(reqwest::header::PRAGMA, "no-cache")
        .send()
        .await
        .map_err(|err| {
            if err.is_timeout() {
                "timeout".to_string()
            } else {
                "request failed".to_string()
            }
        })?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "stream read error".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PROBE_BODY_BYTES {
            return Err("response too large for IPv4 payload".to_string());
        }
        body.extend_from_slice(&chunk);
    }

    let text = std::str::from_utf8(&body).map_err(|_| "non-UTF8 response".to_string())?;
    text.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| "invalid IPv4 payload".to_string())
}
