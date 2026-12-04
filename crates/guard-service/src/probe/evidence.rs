use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::{error::Error, io};

use chrono::{DateTime, Utc};
use hyper_util::client::legacy::connect::{
    dns::{GaiResolver, Name},
    HttpInfo,
};
use reqwest::dns::{Addrs, Resolve, Resolving};
use serde::Serialize;
use serde_json::{json, Value};
use tower_service::Service;

use super::ProbeError;

const MAX_RECORDED_LOOKUPS: usize = 2;
const MAX_RECORDED_ADDRESSES: usize = 4;

tokio::task_local! {
    pub(super) static DNS_OBSERVATION: Arc<Mutex<DnsObservation>>;
}

#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub(super) struct DnsObservation {
    pending: usize,
    last_result: DnsState,
    lookups: Vec<Lookup>,
    lookups_truncated: bool,
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
enum DnsState {
    #[default]
    Unknown,
    Pending,
    Returned,
    Failed(&'static str),
}

impl DnsObservation {
    fn state(&self) -> DnsState {
        if self.pending == 0 {
            self.last_result
        } else {
            DnsState::Pending
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum Lookup {
    Returned {
        addresses: Vec<IpAddr>,
        addresses_truncated: bool,
    },
    Failed {
        error_kind: &'static str,
    },
}

/// Wrap the same system GAI resolver used by the probe's reqwest client. Keep its
/// returned addresses (including order) and errors intact for the real connector.
pub(super) struct ObservedGaiResolver(GaiResolver);

impl ObservedGaiResolver {
    pub(super) fn new() -> Self {
        Self(GaiResolver::new())
    }
}

impl Resolve for ObservedGaiResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> Resolving {
        // Capture the owner before polling. A connector that continues in the pool
        // after its request completes can never publish into a later attempt.
        let observation = DNS_OBSERVATION.try_with(Arc::clone).ok();
        let mut underlying = self.0.clone();
        Box::pin(async move {
            let name: Name = name.as_str().parse()?;
            let tracked = start_lookup(observation.as_deref());
            let result = underlying.call(name).await;
            Ok(record_lookup(observation.as_deref(), tracked, result)?)
        })
    }
}

pub(super) fn start_lookup(observation: Option<&Mutex<DnsObservation>>) -> bool {
    let Some(mut observed) = observation.and_then(|observation| observation.try_lock().ok()) else {
        return false;
    };
    observed.pending = observed.pending.saturating_add(1);
    true
}

pub(super) fn record_lookup(
    observation: Option<&Mutex<DnsObservation>>,
    tracked: bool,
    result: io::Result<impl Iterator<Item = SocketAddr> + Send + 'static>,
) -> io::Result<Addrs> {
    let Some(mut observed) = observation.and_then(|observation| observation.try_lock().ok()) else {
        return result.map(|addresses| Box::new(addresses) as Addrs);
    };
    let state = match &result {
        Ok(_) => DnsState::Returned,
        Err(err) => DnsState::Failed(match err.kind() {
            io::ErrorKind::NotFound => "not_found",
            io::ErrorKind::TimedOut => "timed_out",
            io::ErrorKind::Interrupted => "interrupted",
            io::ErrorKind::PermissionDenied => "permission_denied",
            _ => "lookup_failed",
        }),
    };
    // Track the most recent lookup independently of the bounded history.
    observed.pending = observed.pending.saturating_sub(usize::from(tracked));
    observed.last_result = state;
    if observed.lookups.len() == MAX_RECORDED_LOOKUPS {
        observed.lookups_truncated = true;
        return result.map(|addresses| Box::new(addresses) as Addrs);
    }
    match result {
        Ok(mut addresses) => {
            let prefix: Vec<_> = addresses
                .by_ref()
                .take(MAX_RECORDED_ADDRESSES + 1)
                .collect();
            observed.lookups.push(Lookup::Returned {
                addresses: prefix
                    .iter()
                    .take(MAX_RECORDED_ADDRESSES)
                    .map(SocketAddr::ip)
                    .collect(),
                addresses_truncated: prefix.len() > MAX_RECORDED_ADDRESSES,
            });
            Ok(Box::new(prefix.into_iter().chain(addresses)))
        }
        Err(err) => {
            if let DnsState::Failed(error_kind) = state {
                observed.lookups.push(Lookup::Failed { error_kind });
            }
            Err(err)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DiagnosticError {
    Request(ProbeError),
    DnsPendingTimeout,
    AfterDnsTimeout,
}

impl DiagnosticError {
    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::Request(error) => error.kind(),
            Self::DnsPendingTimeout => "dns_pending_timeout",
            Self::AfterDnsTimeout => "after_dns_timeout",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub(super) struct AttemptEvidence {
    started_at: Option<DateTime<Utc>>,
    dns: DnsObservation,
    ip_literal: bool,
    response_tls: Option<bool>,
    rustls_failure: bool,
    socket: Option<(SocketAddr, SocketAddr)>,
    body_started: bool,
}

impl AttemptEvidence {
    pub(super) fn start() -> Self {
        Self {
            started_at: Some(Utc::now()),
            ..Self::default()
        }
    }

    pub(super) fn finish_dns(&mut self, dns: Arc<Mutex<DnsObservation>>, raw_url: &str) {
        if let Ok(observed) = dns.try_lock() {
            self.dns = observed.clone();
        }
        self.ip_literal = url::Url::parse(raw_url)
            .is_ok_and(|url| matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))));
    }

    pub(super) fn observe_response(&mut self, response: &reqwest::Response) {
        self.response_tls = Some(response.url().scheme() == "https");
        self.socket = response
            .extensions()
            .get::<HttpInfo>()
            .map(|info| (info.remote_addr(), info.local_addr()));
    }

    pub(super) fn start_body(&mut self) {
        self.body_started = true;
    }

    pub(super) fn observe_send_error(&mut self, error: &reqwest::Error) {
        // Inspect the typed TLS cause. Certificate errors can contain "DnsName"
        // in their display text even when the request did no DNS lookup.
        let mut source = error.source();
        for _ in 0..16 {
            let Some(cause) = source else { return };
            if cause.is::<rustls::Error>() {
                self.rustls_failure = true;
                return;
            }
            // Hyper-rustls wraps tokio-rustls's I/O error in another I/O error.
            // Error::source can omit an I/O wrapper's own inner value.
            source = cause
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .map(|inner| inner as &(dyn Error + 'static))
                .or_else(|| cause.source());
        }
    }

    pub(super) fn diagnostic_error(&self, error: ProbeError) -> DiagnosticError {
        use DiagnosticError::*;
        if self.response_tls.is_some() {
            return Request(error);
        }
        if self.rustls_failure {
            return Request(ProbeError::Tls);
        }
        match (self.dns.state(), error) {
            (DnsState::Failed(_), _) => Request(ProbeError::Dns),
            (DnsState::Pending, ProbeError::Timeout) => DnsPendingTimeout,
            (DnsState::Returned, ProbeError::Timeout) => AfterDnsTimeout,
            (DnsState::Pending | DnsState::Returned, ProbeError::Dns) => {
                Request(ProbeError::RequestError)
            }
            (DnsState::Unknown, ProbeError::Dns) if self.ip_literal => {
                Request(ProbeError::RequestError)
            }
            (_, error) => Request(error),
        }
    }

    pub(super) fn log_detail(&self, result: Result<Ipv4Addr, ProbeError>) -> Value {
        let error = result.err().map(|error| self.diagnostic_error(error));
        let dns_failure = error == Some(DiagnosticError::Request(ProbeError::Dns));
        let tls_failure = error == Some(DiagnosticError::Request(ProbeError::Tls));
        let (dns, dns_source, dns_error) = match self.dns.state() {
            DnsState::Failed(kind) => ("failed", "system_getaddrinfo", Some(kind)),
            DnsState::Returned => ("returned", "system_getaddrinfo", None),
            DnsState::Pending => ("pending", "system_getaddrinfo", None),
            DnsState::Unknown if dns_failure => ("classified_failure", "request_error_chain", None),
            DnsState::Unknown if self.ip_literal => ("not_required", "ip_literal", None),
            DnsState::Unknown => ("unknown", "unknown", None),
        };
        let (connection, socket_source) = match self.socket {
            Some(_) => ("connected", "response_socket"),
            None if dns_failure => ("not_reached", dns_source),
            None if error == Some(DiagnosticError::Request(ProbeError::Connect)) => {
                ("classified_failure", "request_error_chain")
            }
            None => ("unknown", "unknown"),
        };
        let (tls, tls_source) = match self.response_tls {
            Some(true) => ("verified", "https_response"),
            Some(false) => ("not_applicable", "http_response"),
            None if dns_failure => ("not_reached", dns_source),
            None if self.rustls_failure => ("classified_failure", "rustls_error_chain"),
            None if tls_failure => ("classified_failure", "request_error_chain"),
            None => ("unknown", "unknown"),
        };
        let body =
            if dns_failure || tls_failure || (!self.body_started && self.response_tls.is_some()) {
                "not_reached"
            } else if result.is_ok() && self.body_started {
                "ipv4_extracted"
            } else if self.body_started {
                "failed"
            } else {
                "unknown"
            };
        json!({
            "started_at": self.started_at,
            "dns": {
                "state": dns, "source": dns_source, "error_kind": dns_error,
                "lookups": self.dns.lookups, "lookups_truncated": self.dns.lookups_truncated,
            },
            "connection": {
                "state": connection, "source": socket_source,
                "peer": self.socket.map(|(peer, _)| peer),
                "local": self.socket.map(|(_, local)| local),
                "egress_interface": "unknown",
            },
            "tls": { "state": tls, "source": tls_source },
            "body": body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_sampling_preserves_the_full_order_and_original_error() {
        let observation = Mutex::new(DnsObservation::default());
        let addresses: Vec<SocketAddr> =
            (1..=8).map(|last| ([192, 0, 2, last], 0).into()).collect();
        let forwarded = record_lookup(
            Some(&observation),
            start_lookup(Some(&observation)),
            Ok(addresses.clone().into_iter()),
        )
        .unwrap()
        .collect::<Vec<_>>();
        assert_eq!(forwarded, addresses);
        let err = record_lookup(
            Some(&observation),
            start_lookup(Some(&observation)),
            Err::<std::iter::Empty<SocketAddr>, _>(io::Error::new(
                io::ErrorKind::NotFound,
                "private-value",
            )),
        )
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "private-value");
        let third = start_lookup(Some(&observation));
        assert_eq!(observation.lock().unwrap().state(), DnsState::Pending);
        drop(record_lookup(Some(&observation), third, Ok(std::iter::empty())).unwrap());
        let observed = observation.into_inner().unwrap();
        assert_eq!(
            observed.lookups,
            [
                Lookup::Returned {
                    addresses: addresses[..4].iter().map(SocketAddr::ip).collect(),
                    addresses_truncated: true,
                },
                Lookup::Failed {
                    error_kind: "not_found"
                },
            ]
        );
        assert_eq!(observed.state(), DnsState::Returned);
        let evidence = AttemptEvidence {
            dns: observed.clone(),
            ..AttemptEvidence::default()
        };
        assert!(
            evidence.diagnostic_error(ProbeError::Connect)
                == DiagnosticError::Request(ProbeError::Connect)
        );
        assert!(observed.lookups_truncated);
        assert!(!serde_json::to_string(&observed.lookups)
            .unwrap()
            .contains("private-value"));
    }
}
