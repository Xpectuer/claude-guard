use std::error::Error as _;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::redirect::Policy as RedirectPolicy;
use shared_types::ipc::InitialProbeDiagnostic;
use url::Url;

mod evidence;
use evidence::{AttemptEvidence, DiagnosticError, ObservedGaiResolver, DNS_OBSERVATION};

const MAX_PROBE_BODY_BYTES: usize = 256;
const MAX_INITIAL_DISPLAY_ATTEMPTS: usize = 8;
const MAX_INITIAL_DETAIL_BYTES: usize = 1024;
const INITIAL_DETAIL_SEPARATOR: &str = "；";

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
    evidence: AttemptEvidence,
}

impl ProbeAttempt {
    pub fn new(raw_url: &str, result: Result<Ipv4Addr, ProbeError>, elapsed: Duration) -> Self {
        Self {
            host: redact_probe_host(raw_url),
            result,
            elapsed,
            evidence: AttemptEvidence::default(),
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
            "diagnostic_error_kind": self.diagnostic_error().map(DiagnosticError::kind),
            "http_status": self.result.err().and_then(ProbeError::http_status),
            "elapsed_ms": self.elapsed.as_millis(),
            "observed_ip": self.result.ok(),
            "evidence": self.evidence.log_detail(self.result),
        })
    }

    fn diagnostic_error(&self) -> Option<DiagnosticError> {
        self.result
            .err()
            .map(|error| self.evidence.diagnostic_error(error))
    }

    fn initial_detail(&self) -> String {
        use DiagnosticError::*;
        let reason = match self
            .result
            .map_err(|error| self.evidence.diagnostic_error(error))
        {
            Ok(ip) => format!("取得 IPv4 {ip}"),
            Err(DnsPendingTimeout) => "DNS 解析尚未完成，请求超时".into(),
            Err(AfterDnsTimeout) => "DNS 解析已完成，后续请求超时".into(),
            Err(Request(error)) => match error {
                ProbeError::Dns => "DNS 解析失败".into(),
                ProbeError::Connect => "连接失败".into(),
                ProbeError::Tls => "TLS 握手失败".into(),
                ProbeError::Timeout => "请求超时".into(),
                ProbeError::HttpStatus(code) => format!("HTTP {code}"),
                ProbeError::RedirectBlocked(code) => format!("HTTP {code} 重定向已拒绝"),
                ProbeError::BodyTooLarge => "响应正文过大".into(),
                ProbeError::InvalidIpv4Body => "正文未提供有效 IPv4".into(),
                ProbeError::StreamReadError => "读取响应正文失败".into(),
                ProbeError::RequestError => "请求失败".into(),
            },
        };
        format!(
            "{}（{}，{} ms）",
            self.host,
            reason,
            self.elapsed.as_millis()
        )
    }

    fn legacy_detail(&self, error: &str) -> String {
        format!("{}: {error} ({}ms)", self.host, self.elapsed.as_millis())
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
    pub fn only_missing_replies(&self) -> bool {
        matches!(self, Self::AllFailed {attempts} if !attempts.is_empty() && attempts.iter().all(|a| matches!(a.result,Err(ProbeError::Timeout|ProbeError::Dns|ProbeError::HttpStatus(429)))))
    }

    pub(crate) fn attempts(&self) -> &[ProbeAttempt] {
        match self {
            Self::Matched { attempts, .. }
            | Self::IpMismatch { attempts, .. }
            | Self::AllFailed { attempts } => attempts,
        }
    }

    fn legacy_failure_entries(&self) -> impl Iterator<Item = String> + '_ {
        self.attempts().iter().filter_map(|attempt| {
            attempt
                .result
                .err()
                .map(|error| attempt.legacy_detail(&error.detail()))
        })
    }

    fn failure_details(&self) -> String {
        self.legacy_failure_entries().collect::<Vec<_>>().join(", ")
    }

    pub(crate) fn initial_legacy_failures(&self) -> String {
        if matches!(self, Self::Matched { .. }) {
            return String::new();
        }
        let total = self
            .attempts()
            .iter()
            .filter(|attempt| attempt.result.is_err())
            .count();
        let entries = self.attempts().iter().filter_map(|attempt| {
            attempt.diagnostic_error().map(|error| match error {
                DiagnosticError::Request(error) => attempt.legacy_detail(&error.detail()),
                error => attempt.legacy_detail(error.kind()),
            })
        });
        bounded_initial_details(entries, total, ", ", 0).0
    }

    pub(crate) fn observed_ip(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Matched { observed_ip, .. } | Self::IpMismatch { observed_ip, .. } => {
                Some(*observed_ip)
            }
            Self::AllFailed { .. } => None,
        }
    }

    pub(crate) fn initial_diagnostic(&self, retrying: bool) -> Option<InitialProbeDiagnostic> {
        let attempts = self.attempts();
        let summary = match self {
            Self::Matched { .. } => return None,
            Self::IpMismatch { .. } => "探针返回的出口 IP 与预期不符",
            Self::AllFailed { .. }
                if !attempts.is_empty()
                    && attempts.iter().all(|attempt| {
                        attempt.diagnostic_error()
                            == Some(DiagnosticError::Request(ProbeError::Dns))
                    }) =>
            {
                if retrying {
                    "探针域名解析失败，尚未验证出口，正在重试"
                } else {
                    "探针域名解析失败，未能验证出口"
                }
            }
            Self::AllFailed { .. } => "出口验证未完成",
        };
        // Reserve space for both IPs even if the decisive attempt is omitted.
        let mismatch = match self {
            Self::IpMismatch {
                expected_ip,
                observed_ip,
                ..
            } => Some((
                format!("预期出口 {expected_ip}"),
                format!("取得 IPv4 {observed_ip}"),
                *observed_ip,
            )),
            _ => None,
        };
        let mismatch_reserve = mismatch.as_ref().map_or(0, |(expected, observed, _)| {
            expected.len() + observed.len() + INITIAL_DETAIL_SEPARATOR.len() * 2
        });
        let (mut detail, omitted) = bounded_initial_details(
            attempts.iter().map(ProbeAttempt::initial_detail),
            attempts.len(),
            INITIAL_DETAIL_SEPARATOR,
            mismatch_reserve,
        );
        if let Some((expected, observed, ip)) = mismatch {
            push_initial_detail(&mut detail, INITIAL_DETAIL_SEPARATOR, &expected);
            if omitted > 0
                || attempts
                    .last()
                    .is_none_or(|attempt| attempt.result != Ok(ip))
            {
                push_initial_detail(&mut detail, INITIAL_DETAIL_SEPARATOR, &observed);
            }
        }
        if detail.is_empty() {
            detail = "无探针尝试记录".into();
        }
        Some(InitialProbeDiagnostic {
            retrying,
            summary: summary.into(),
            detail,
        })
    }
}

fn push_initial_detail(detail: &mut String, separator: &str, entry: &str) {
    if !detail.is_empty() {
        detail.push_str(separator);
    }
    detail.push_str(entry);
}

fn bounded_initial_details(
    entries: impl Iterator<Item = String>,
    total: usize,
    separator: &str,
    reserved: usize,
) -> (String, usize) {
    let mut displayed = 0;
    let mut detail = String::new();
    let omission_reserve = format!("{separator}另有 {total} 个端点已省略").len();
    let entries_budget = MAX_INITIAL_DETAIL_BYTES - reserved - omission_reserve;
    for entry in entries.take(MAX_INITIAL_DISPLAY_ATTEMPTS) {
        if detail.len() + separator.len() + entry.len() > entries_budget {
            break;
        }
        push_initial_detail(&mut detail, separator, &entry);
        displayed += 1;
    }
    let omitted = total - displayed;
    if omitted > 0 {
        push_initial_detail(
            &mut detail,
            separator,
            &format!("另有 {omitted} 个端点已省略"),
        );
    }
    (detail, omitted)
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
        self.record_outcome_with_failures(outcome, || outcome.failure_details())
    }

    pub(crate) fn record_outcome_with_failures(
        &mut self,
        outcome: &ProbeRoundOutcome,
        failures: impl FnOnce() -> String,
    ) -> ProbeDecision {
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
                let failures = failures();
                if !failures.is_empty() {
                    msg.push_str("；前序探针失败：");
                    msg.push_str(&failures);
                }
                self.last_error = Some(msg.clone());
                ProbeDecision::Alert(msg)
            }
            ProbeRoundOutcome::AllFailed { .. } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let detail = failures();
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
        let Ok(client) = self.client_builder().build() else {
            return ProbeRoundOutcome::AllFailed {
                attempts: Vec::new(),
            };
        };
        Self::execute_with_client(&client, probe_urls, expected_exit_ip).await
    }

    /// Probe the actual isolated relay, ignoring ambient proxies (including NO_PROXY).
    pub async fn execute_via_proxy(
        &self,
        proxy: reqwest::Proxy,
        urls: &[String],
        expected: Ipv4Addr,
    ) -> ProbeRoundOutcome {
        self.execute_via_proxy_observed(proxy, urls, expected, None, &|_, _, _| {})
            .await
    }

    pub async fn execute_via_proxy_observed(
        &self,
        proxy: reqwest::Proxy,
        urls: &[String],
        expected: Ipv4Addr,
        deadline: Option<tokio::time::Instant>,
        observe: &(dyn Fn(&str, &str, u64) + Sync),
    ) -> ProbeRoundOutcome {
        let Ok(client) = self.client_builder().proxy(proxy).build() else {
            return ProbeRoundOutcome::AllFailed {
                attempts: Vec::new(),
            };
        };
        Self::execute_observed(&client, urls, expected, deadline, observe).await
    }

    fn client_builder(&self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(self.timeout)
            .user_agent("claude-guard-probe/0.1")
            .dns_resolver(Arc::new(ObservedGaiResolver::new()))
    }

    async fn execute_with_client(
        client: &reqwest::Client,
        probe_urls: &[String],
        expected_exit_ip: Ipv4Addr,
    ) -> ProbeRoundOutcome {
        Self::execute_observed(client, probe_urls, expected_exit_ip, None, &|_, _, _| {}).await
    }
    async fn execute_observed(
        client: &reqwest::Client,
        probe_urls: &[String],
        expected_exit_ip: Ipv4Addr,
        deadline: Option<tokio::time::Instant>,
        observe: &(dyn Fn(&str, &str, u64) + Sync),
    ) -> ProbeRoundOutcome {
        let mut attempts = Vec::new();
        for raw_url in probe_urls {
            if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
                break;
            }
            let host = redact_probe_host(raw_url);
            observe(&host, "started", 0);
            let started = Instant::now();
            let mut evidence = AttemptEvidence::start();
            let dns = Arc::default();
            let fetch = DNS_OBSERVATION.scope(
                Arc::clone(&dns),
                fetch_probe_ip(client, raw_url, &mut evidence),
            );
            let result = match deadline {
                Some(end) => tokio::time::timeout_at(end, fetch)
                    .await
                    .unwrap_or(Err(ProbeError::Timeout)),
                None => fetch.await,
            };
            let event = match result {
                Ok(ip) if ip == expected_exit_ip => "matched".into(),
                Ok(_) => "wrong_exit".into(),
                Err(error) => error.detail(),
            };
            observe(&host, &event, started.elapsed().as_millis() as u64);
            let mut attempt = ProbeAttempt::new(raw_url, result, started.elapsed());
            evidence.finish_dns(dns, raw_url);
            attempt.evidence = evidence;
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

async fn fetch_probe_ip(
    client: &reqwest::Client,
    raw_url: &str,
    evidence: &mut AttemptEvidence,
) -> Result<Ipv4Addr, ProbeError> {
    let mut resp = client
        .get(raw_url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
        .header(reqwest::header::PRAGMA, "no-cache")
        .send()
        .await
        .map_err(|err| {
            evidence.observe_send_error(&err);
            classify_request_error(&err)
        })?;

    evidence.observe_response(&resp);
    let status = resp.status();
    if status.is_redirection() && resp.headers().contains_key(reqwest::header::LOCATION) {
        return Err(ProbeError::RedirectBlocked(status.as_u16()));
    }
    if !status.is_success() {
        return Err(ProbeError::HttpStatus(status.as_u16()));
    }

    evidence.start_body();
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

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
    async fn deadline_preserves_completed_http_status_and_partial_round_classification() {
        for (code, missing) in [(503, false), (429, true)] {
            let response = format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n");
            let first = reply("http", response.into_bytes()).await;
            let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let urls = [first, format!("http://{}", silent.local_addr().unwrap())];
            let events = std::sync::Mutex::new(Vec::new());
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let outcome = HttpExitProbeRunner::execute_observed(
                &client,
                &urls,
                Ipv4Addr::LOCALHOST,
                Some(tokio::time::Instant::now() + Duration::from_secs(1)),
                &|_, event, _| events.lock().unwrap().push(event.to_owned()),
            )
            .await;
            assert_eq!(outcome.only_missing_replies(), missing);
            assert_eq!(
                events.into_inner().unwrap(),
                [
                    "started",
                    &format!("http_status:{code}"),
                    "started",
                    "timeout"
                ]
            );
        }
    }

    #[tokio::test]
    async fn probe_errors_classify_http_body_dns_tls_connect_and_timeout_without_secrets() {
        struct FailingDns;

        impl reqwest::dns::Resolve for FailingDns {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                let observation = DNS_OBSERVATION.try_with(Arc::clone).ok();
                Box::pin(async move {
                    let tracked = evidence::start_lookup(observation.as_deref());
                    let failure = std::io::Error::new(std::io::ErrorKind::NotFound, "secret-value");
                    Ok(evidence::record_lookup(
                        observation.as_deref(),
                        tracked,
                        Err::<std::iter::Empty<_>, _>(failure),
                    )?)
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
            let outcome = HttpExitProbeRunner::execute_with_client(&client, &[url], expected).await;
            let attempt = &outcome.attempts()[0];
            assert_eq!(
                attempt.result,
                Err(error),
                "probe error class: {}",
                error.kind()
            );
            let detail = attempt.log_detail(expected);
            assert_eq!(
                detail["http_status"],
                serde_json::json!(error.http_status())
            );
            let observed = &detail["evidence"];
            if error == ProbeError::Dns {
                assert_eq!(observed["dns"]["state"], "failed");
                assert_eq!(observed["dns"]["source"], "system_getaddrinfo");
                assert_eq!(observed["dns"]["lookups"][0]["error_kind"], "not_found");
                assert_eq!(observed["connection"]["state"], "not_reached");
                assert!(observed["connection"]["peer"].is_null());
                assert_eq!(observed["tls"]["state"], "not_reached");
                assert_eq!(observed["body"], "not_reached");

                // Hyper can put its own DNS wording around the opaque I/O error.
                // Also exercise a caller whose transport only classified it as Connect.
                let mut legacy_connect = attempt.clone();
                legacy_connect.result = Err(ProbeError::Connect);
                let log = legacy_connect.log_detail(expected);
                assert_eq!(log["error_kind"], "connect");
                assert_eq!(log["diagnostic_error_kind"], "dns");
                assert_eq!(log["evidence"]["connection"]["state"], "not_reached");
                let diagnostic = ProbeRoundOutcome::AllFailed {
                    attempts: vec![legacy_connect],
                }
                .initial_diagnostic(false)
                .unwrap();
                assert_eq!(diagnostic.summary, "探针域名解析失败，未能验证出口");
                assert!(diagnostic
                    .detail
                    .contains("dns.example.test（DNS 解析失败，"));
            } else if error == ProbeError::Tls {
                assert_eq!(observed["tls"]["state"], "classified_failure");
                assert_eq!(observed["tls"]["source"], "rustls_error_chain");
                assert!(observed["connection"]["peer"].is_null());
                assert_eq!(observed["body"], "not_reached");
            }
            let log = detail.to_string();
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

    #[tokio::test]
    async fn probe_timeout_diagnostic_distinguishes_pending_dns_from_timeout_after_resolution() {
        struct TimedDns(Option<std::net::SocketAddr>);
        impl reqwest::dns::Resolve for TimedDns {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                let observation = DNS_OBSERVATION.try_with(Arc::clone).ok();
                let address = self.0;
                Box::pin(async move {
                    let tracked = evidence::start_lookup(observation.as_deref());
                    let Some(address) = address else {
                        return std::future::pending().await;
                    };
                    Ok(evidence::record_lookup(
                        observation.as_deref(),
                        tracked,
                        Ok(std::iter::once(address)),
                    )?)
                })
            }
        }

        // A listener with no TLS/HTTP response exercises the post-resolution timeout
        // without relying on the OS route or on a remote network for a blackhole.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("https://probe.example.test:{}", address.port());
        let expected = Ipv4Addr::new(192, 0, 2, 1);
        for (resolver_address, dns_state, diagnostic_kind, copy) in [
            (
                None,
                "pending",
                "dns_pending_timeout",
                "DNS 解析尚未完成，请求超时",
            ),
            (
                Some(address),
                "returned",
                "after_dns_timeout",
                "DNS 解析已完成，后续请求超时",
            ),
        ] {
            let client = HttpExitProbeRunner::new(Duration::from_millis(300))
                .client_builder()
                .dns_resolver(Arc::new(TimedDns(resolver_address)))
                .build()
                .unwrap();
            let outcome = HttpExitProbeRunner::execute_with_client(
                &client,
                std::slice::from_ref(&url),
                expected,
            )
            .await;
            let log = outcome.attempts()[0].log_detail(expected);
            let observed = &log["evidence"];
            assert_eq!(log["error_kind"], "timeout");
            assert_eq!(log["diagnostic_error_kind"], diagnostic_kind);
            assert_eq!(observed["dns"]["state"], dns_state);
            assert_eq!(observed["dns"]["source"], "system_getaddrinfo");
            assert_eq!(observed["connection"]["state"], "unknown");
            assert_eq!(observed["tls"]["state"], "unknown");
            assert_eq!(observed["body"], "unknown");
            let diagnostic = outcome.initial_diagnostic(false).unwrap();
            assert_eq!(diagnostic.summary, "出口验证未完成");
            assert!(diagnostic.detail.contains(copy));
        }
    }

    #[test]
    fn initial_detail_caps_count_and_bytes_but_classifies_the_unshown_last_attempt() {
        let label = "a".repeat(60);
        let long_host = format!("{label}.{label}.{label}.{label}.test");
        for host in ["probe.example.test", long_host.as_str()] {
            let url = format!("https://{host}/private-path?token=secret-value");
            let mut attempts =
                vec![
                    ProbeAttempt::new(&url, Err(ProbeError::Dns), Duration::from_millis(3));
                    MAX_INITIAL_DISPLAY_ATTEMPTS + 4
                ];
            attempts.push(ProbeAttempt::new(
                "https://last.example.test",
                Err(ProbeError::Tls),
                Duration::from_millis(5),
            ));
            let total = attempts.len();
            let outcome = ProbeRoundOutcome::AllFailed { attempts };
            let diagnostic = outcome.initial_diagnostic(false).unwrap();
            let displayed = diagnostic.detail.matches("DNS 解析失败").count();
            assert_eq!(diagnostic.summary, "出口验证未完成");
            assert_eq!(displayed == MAX_INITIAL_DISPLAY_ATTEMPTS, host != long_host);
            assert!(displayed > 0 && displayed <= MAX_INITIAL_DISPLAY_ATTEMPTS);
            assert!(diagnostic.detail.len() <= MAX_INITIAL_DETAIL_BYTES);
            assert!(diagnostic
                .detail
                .ends_with(&format!("另有 {} 个端点已省略", total - displayed)));
            assert!(!diagnostic.detail.contains("last.example.test"));
            assert!(!diagnostic.detail.contains("secret-value"));
            assert!(outcome.initial_legacy_failures().len() <= MAX_INITIAL_DETAIL_BYTES);
        }
    }

    fn localhost_tls() -> (tokio_rustls::TlsAcceptor, reqwest::Certificate) {
        // With no default_keyfile or -keyout, req writes both PEM objects to stdout.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("localhost.cnf"),
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n\
             [dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n\
             basicConstraints=critical,CA:FALSE\n",
        )
        .unwrap();
        let output = std::process::Command::new("openssl")
            .current_dir(dir.path())
            .args([
                "req",
                "-config",
                "localhost.cnf",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
            ])
            .output()
            .expect("openssl is required for loopback TLS tests");
        let pem = zeroize::Zeroizing::new(output.stdout);
        assert!(
            output.status.success(),
            "failed to generate localhost certificate"
        );
        let cert = CertificateDer::from_pem_slice(&pem).unwrap();
        let key = PrivateKeyDer::from_pem_slice(&pem).unwrap();
        let root = reqwest::Certificate::from_der(cert.as_ref()).unwrap();
        let server = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        (tokio_rustls::TlsAcceptor::from(Arc::new(server)), root)
    }

    #[tokio::test]
    async fn https_probe_records_system_addresses_and_the_selected_socket_for_mismatch_and_match() {
        let (acceptor, cert) = localhost_tls();
        let client = HttpExitProbeRunner::new(Duration::from_secs(5))
            .client_builder()
            .add_root_certificate(cert)
            .build()
            .unwrap();
        let expected = Ipv4Addr::new(192, 0, 2, 1);
        for (body, label) in [("192.0.2.2", "ip_mismatch"), ("192.0.2.1", "matched")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = acceptor.clone();
            let server = tokio::spawn(async move {
                let (stream, source) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(stream).await.unwrap();
                let mut received = vec![];
                while !received.ends_with(b"\r\n\r\n") {
                    received.push(tls.read_u8().await.unwrap());
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n  {body}\n",
                    body.len() + 3
                );
                tls.write_all(response.as_bytes()).await.unwrap();
                tls.shutdown().await.unwrap();
                source
            });
            let url = format!(
                "https://localhost:{}/private-path?token=secret-value",
                addr.port()
            );
            let outcome = HttpExitProbeRunner::execute_with_client(&client, &[url], expected).await;
            let detail = outcome.attempts()[0].log_detail(expected);
            let observed = &detail["evidence"];
            let source = server.await.unwrap();
            assert_eq!(detail["outcome"], label);
            assert_eq!(detail["observed_ip"], body);
            assert_eq!(observed["dns"]["source"], "system_getaddrinfo");
            assert!(observed["dns"]["lookups"][0]["addresses"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("127.0.0.1")));
            assert_eq!(observed["connection"]["peer"], addr.to_string());
            assert_eq!(observed["connection"]["local"], source.to_string());
            assert_eq!(observed["connection"]["egress_interface"], "unknown");
            assert_eq!(observed["tls"]["state"], "verified");
            assert_eq!(observed["body"], "ipv4_extracted");
            assert!(!detail.to_string().contains("secret-value"));
        }
    }

    #[tokio::test]
    async fn certificate_name_mismatch_does_not_report_all_dns_failed() {
        struct LocalhostDns;
        impl reqwest::dns::Resolve for LocalhostDns {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                ObservedGaiResolver::new().resolve("localhost".parse().unwrap())
            }
        }

        let (acceptor, cert) = localhost_tls();
        let expected = Ipv4Addr::new(192, 0, 2, 1);
        for (host, dns_state) in [
            ("probe.example.test", "unknown"),
            ("probe.example.test", "returned"),
            ("127.0.0.1", "not_required"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let acceptor = acceptor.clone();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                assert!(acceptor.accept(stream).await.is_err());
            });
            let builder = HttpExitProbeRunner::new(Duration::from_secs(3))
                .client_builder()
                .add_root_certificate(cert.clone());
            let client = match dns_state {
                "unknown" => builder.resolve(host, address),
                "returned" => builder.dns_resolver(Arc::new(LocalhostDns)),
                _ => builder,
            }
            .build()
            .unwrap();
            let url = format!(
                "https://{host}:{}/private-path?token=secret-value",
                address.port()
            );
            let outcome = HttpExitProbeRunner::execute_with_client(&client, &[url], expected).await;
            let log = outcome.attempts()[0].log_detail(expected);
            server.await.unwrap();
            assert_eq!(log["error_kind"], "dns", "legacy transport classification");
            assert_eq!(log["diagnostic_error_kind"], "tls", "{dns_state}");
            assert_eq!(log["evidence"]["dns"]["state"], dns_state);
            assert_eq!(log["evidence"]["connection"]["state"], "unknown");
            assert_eq!(log["evidence"]["tls"]["state"], "classified_failure");
            assert_eq!(log["evidence"]["tls"]["source"], "rustls_error_chain");
            assert_eq!(log["evidence"]["body"], "not_reached");
            let diagnostic = outcome.initial_diagnostic(false).unwrap();
            assert_eq!(diagnostic.summary, "出口验证未完成");
            assert!(diagnostic.detail.contains("TLS 握手失败"));
            assert!(!log.to_string().contains("secret-value"));
        }
    }
}
