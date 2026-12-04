use std::error::Error as _;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use reqwest::redirect::Policy as RedirectPolicy;
use url::Url;

const MAX_PROBE_BODY_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    Timeout,
    Dns,
    Tls,
    Connect,
    HttpStatus(u16),
    RedirectBlocked(u16),
    BodyTooLarge,
    InvalidIpv4Body,
    StreamReadError,
    RequestError,
}

impl ProbeError {
    fn kind(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Connect => "connect",
            Self::HttpStatus(_) => "http_status",
            Self::RedirectBlocked(_) => "redirect_blocked",
            Self::BodyTooLarge => "body_too_large",
            Self::InvalidIpv4Body => "invalid_ipv4_body",
            Self::StreamReadError => "stream_read_error",
            Self::RequestError => "request_error",
        }
    }

    fn http_status(self) -> Option<u16> {
        match self {
            Self::HttpStatus(code) | Self::RedirectBlocked(code) => Some(code),
            _ => None,
        }
    }

    fn detail(self) -> String {
        match self.http_status() {
            Some(code) => format!("{}:{code}", self.kind()),
            None => self.kind().into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeAttempt {
    host: String,
    result: Result<Ipv4Addr, ProbeError>,
    elapsed: Duration,
}

impl ProbeAttempt {
    pub fn new(raw_url: &str, result: Result<Ipv4Addr, ProbeError>, elapsed: Duration) -> Self {
        Self {
            host: redact_probe_host(raw_url),
            result,
            elapsed,
        }
    }

    pub(crate) fn log_detail(&self, expected_ip: Ipv4Addr) -> serde_json::Value {
        let outcome = match self.result {
            Ok(ip) if ip == expected_ip => "matched",
            Ok(_) => "ip_mismatch",
            Err(_) => "failed",
        };
        serde_json::json!({
            "host": self.host,
            "outcome": outcome,
            "error_kind": self.result.err().map(ProbeError::kind),
            "http_status": self.result.err().and_then(ProbeError::http_status),
            "elapsed_ms": self.elapsed.as_millis(),
            "observed_ip": self.result.ok(),
        })
    }
}

/// Result of executing a single primary-to-backup exit IP verification round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeRoundOutcome {
    Matched {
        observed_ip: Ipv4Addr,
        host: String,
        attempts: Vec<ProbeAttempt>,
    },
    IpMismatch {
        observed_ip: Ipv4Addr,
        expected_ip: Ipv4Addr,
        host: String,
        attempts: Vec<ProbeAttempt>,
    },
    AllFailed {
        attempts: Vec<ProbeAttempt>,
    },
}

impl ProbeRoundOutcome {
    pub(crate) fn attempts(&self) -> &[ProbeAttempt] {
        match self {
            Self::Matched { attempts, .. }
            | Self::IpMismatch { attempts, .. }
            | Self::AllFailed { attempts } => attempts,
        }
    }

    fn failure_details(&self) -> String {
        self.attempts()
            .iter()
            .filter_map(|attempt| {
                attempt.result.err().map(|error| {
                    format!(
                        "{}: {} ({}ms)",
                        attempt.host,
                        error.detail(),
                        attempt.elapsed.as_millis()
                    )
                })
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(crate) fn observed_ip(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Matched { observed_ip, .. } | Self::IpMismatch { observed_ip, .. } => {
                Some(*observed_ip)
            }
            Self::AllFailed { .. } => None,
        }
    }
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
            ProbeRoundOutcome::Matched {
                observed_ip, host, ..
            } => {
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
                ..
            } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.last_observed_ip = Some(*observed_ip);
                self.last_probe_host = Some(host.clone());
                let mut msg = format!(
                    "新加坡固定出口 IP 校验不匹配（探针 {host}）：期望 {expected_ip}，实际 {observed_ip}"
                );
                let failures = outcome.failure_details();
                if !failures.is_empty() {
                    msg.push_str("；前序探针失败：");
                    msg.push_str(&failures);
                }
                self.last_error = Some(msg.clone());
                ProbeDecision::Alert(msg)
            }
            ProbeRoundOutcome::AllFailed { .. } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let detail = outcome.failure_details();
                let detail = if detail.is_empty() {
                    "无可用探针或 HTTP 客户端"
                } else {
                    &detail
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
        let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(self.timeout)
            .user_agent("claude-guard-probe/0.1")
            .build()
        else {
            return ProbeRoundOutcome::AllFailed {
                attempts: Vec::new(),
            };
        };

        let mut attempts = Vec::new();
        for raw_url in probe_urls {
            let started = Instant::now();
            let result = fetch_probe_ip(&client, raw_url).await;
            let attempt = ProbeAttempt::new(raw_url, result, started.elapsed());
            let host = attempt.host.clone();
            attempts.push(attempt);
            if let Ok(observed_ip) = result {
                return if observed_ip == expected_exit_ip {
                    ProbeRoundOutcome::Matched {
                        observed_ip,
                        host,
                        attempts,
                    }
                } else {
                    ProbeRoundOutcome::IpMismatch {
                        observed_ip,
                        expected_ip: expected_exit_ip,
                        host,
                        attempts,
                    }
                };
            }
        }

        ProbeRoundOutcome::AllFailed { attempts }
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
            Some(host) if !host.is_empty() && host.len() <= 253 => host.to_ascii_lowercase(),
            _ => "<redacted-probe-host>".to_string(),
        },
        Err(_) => "<redacted-probe-host>".to_string(),
    }
}

fn classify_request_error(err: &reqwest::Error) -> ProbeError {
    if err.is_timeout() {
        return ProbeError::Timeout;
    }
    let mut source = err.source();
    while let Some(cause) = source {
        // Inspect only sources, never quote their messages or the request URL.
        let message = cause.to_string().to_ascii_lowercase();
        if [
            "dns",
            "failed to lookup",
            "failed to resolve",
            "name resolution",
            "nodename nor servname",
            "getaddrinfo",
            "no such host",
        ]
        .iter()
        .any(|needle| message.contains(needle))
        {
            return ProbeError::Dns;
        }
        if [
            "tls",
            "ssl",
            "certificate",
            "handshake",
            "invalid peer",
            "invalidcontenttype",
        ]
        .iter()
        .any(|needle| message.contains(needle))
        {
            return ProbeError::Tls;
        }
        source = cause.source();
    }
    if err.is_connect() {
        ProbeError::Connect
    } else {
        ProbeError::RequestError
    }
}

async fn fetch_probe_ip(client: &reqwest::Client, raw_url: &str) -> Result<Ipv4Addr, ProbeError> {
    let mut resp = client
        .get(raw_url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
        .header(reqwest::header::PRAGMA, "no-cache")
        .send()
        .await
        .map_err(|err| classify_request_error(&err))?;

    let status = resp.status();
    if status.is_redirection() && resp.headers().contains_key(reqwest::header::LOCATION) {
        return Err(ProbeError::RedirectBlocked(status.as_u16()));
    }
    if !status.is_success() {
        return Err(ProbeError::HttpStatus(status.as_u16()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        if err.is_timeout() {
            ProbeError::Timeout
        } else {
            ProbeError::StreamReadError
        }
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_PROBE_BODY_BYTES {
            return Err(ProbeError::BodyTooLarge);
        }
        body.extend_from_slice(&chunk);
    }

    let text = std::str::from_utf8(&body).map_err(|_| ProbeError::InvalidIpv4Body)?;
    text.trim().parse().map_err(|_| ProbeError::InvalidIpv4Body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn reply(protocol: &str, bytes: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
            // Read through the peer close so an unread request cannot reset the response.
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while matches!(stream.read(&mut [0; 4096]).await, Ok(n) if n != 0) {}
            })
            .await;
        });
        format!("{protocol}://{addr}/private-path?token=secret-value")
    }

    #[tokio::test]
    async fn probe_errors_classify_http_body_dns_tls_connect_and_timeout_without_secrets() {
        struct FailingDns;

        impl reqwest::dns::Resolve for FailingDns {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async {
                    Err(std::io::Error::other("failed to lookup address, secret-value").into())
                })
            }
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .dns_resolver(Arc::new(FailingDns))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let response = |status: u16, body: &str| {
            format!(
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = format!(
            "http://{}/private-path?token=secret-value",
            unused.local_addr().unwrap()
        );
        drop(unused);
        let cases = [
            (reply("http", response(403, "secret-value")).await, ProbeError::HttpStatus(403)),
            (reply("http", response(200, "secret-value")).await, ProbeError::InvalidIpv4Body),
            (reply("http", response(200, &"a".repeat(MAX_PROBE_BODY_BYTES + 1))).await, ProbeError::BodyTooLarge),
            (reply("http", b"HTTP/1.1 302 Moved\r\nLocation: https://other.test/secret-value\r\nContent-Length: 0\r\n\r\n".to_vec()).await, ProbeError::RedirectBlocked(302)),
            // A TLS fatal handshake_failure alert gives rustls the same error on both platforms.
            (reply("https", vec![21, 3, 3, 0, 2, 2, 40]).await, ProbeError::Tls),
            (closed, ProbeError::Connect),
            ("http://dns.example.test/private-path?token=secret-value".into(), ProbeError::Dns),
        ];
        let expected = Ipv4Addr::new(192, 0, 2, 1);
        for (url, error) in cases {
            let result = fetch_probe_ip(&client, &url).await;
            assert_eq!(result, Err(error), "probe error class: {}", error.kind());
            let attempt = ProbeAttempt::new(&url, result, Duration::ZERO);
            assert_eq!(
                attempt.log_detail(expected)["http_status"],
                serde_json::json!(error.http_status())
            );
            let log = attempt.log_detail(expected).to_string();
            assert!(!log.contains("secret-value") && !log.contains("private-path"));
        }
        // Keep a loopback listener open without ever producing a response.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/private-path?token=secret-value",
            listener.local_addr().unwrap()
        );
        let outcome = HttpExitProbeRunner::new(Duration::from_millis(100))
            .execute_round(&[url], expected)
            .await;
        assert_eq!(outcome.attempts()[0].result, Err(ProbeError::Timeout));
        assert!(!outcome.failure_details().contains("secret-value"));
        assert_eq!(
            redact_probe_host(
                "https://user:secret-value@Probe.example.test/path?token=secret-value"
            ),
            "probe.example.test"
        );
    }
}
