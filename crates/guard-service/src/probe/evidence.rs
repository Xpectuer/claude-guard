use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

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

#[derive(Debug, Default, Clone, Eq, PartialEq, Serialize)]
pub(super) struct DnsObservation {
    lookups: Vec<Lookup>,
    lookups_truncated: bool,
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
            let result = underlying.call(name).await;
            Ok(record_lookup(observation.as_deref(), result)?)
        })
    }
}

pub(super) fn record_lookup(
    observation: Option<&Mutex<DnsObservation>>,
    result: io::Result<impl Iterator<Item = SocketAddr> + Send + 'static>,
) -> io::Result<Addrs> {
    let Some(mut observed) = observation.and_then(|observation| observation.try_lock().ok()) else {
        return result.map(|addresses| Box::new(addresses) as Addrs);
    };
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
            let error_kind = match err.kind() {
                io::ErrorKind::NotFound => "not_found",
                io::ErrorKind::TimedOut => "timed_out",
                io::ErrorKind::Interrupted => "interrupted",
                io::ErrorKind::PermissionDenied => "permission_denied",
                _ => "lookup_failed",
            };
            observed.lookups.push(Lookup::Failed { error_kind });
            Err(err)
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub(super) struct AttemptEvidence {
    started_at: Option<DateTime<Utc>>,
    dns: DnsObservation,
    ip_literal: bool,
    response_tls: Option<bool>,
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
        if let Ok(mut observed) = dns.try_lock() {
            self.dns = std::mem::take(&mut *observed);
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

    pub(super) fn log_detail(&self, result: Result<Ipv4Addr, ProbeError>) -> Value {
        let dns_failure = result == Err(ProbeError::Dns);
        let dns_failure_source = if matches!(self.dns.lookups.last(), Some(Lookup::Failed { .. })) {
            "system_getaddrinfo"
        } else {
            "request_error_chain"
        };
        let (dns, dns_source) = if !self.dns.lookups.is_empty() {
            ("observed", "system_getaddrinfo")
        } else if dns_failure {
            ("classified_failure", "request_error_chain")
        } else if self.ip_literal {
            ("not_required", "ip_literal")
        } else {
            ("unknown", "unknown")
        };
        let (connection, socket_source) = match self.socket {
            Some(_) => ("connected", "response_socket"),
            None if dns_failure => ("not_reached", dns_failure_source),
            None if result == Err(ProbeError::Connect) => {
                ("classified_failure", "request_error_chain")
            }
            None => ("unknown", "unknown"),
        };
        let (tls, tls_source) = match self.response_tls {
            Some(true) => ("verified", "https_response"),
            Some(false) => ("not_applicable", "http_response"),
            None if dns_failure => ("not_reached", dns_failure_source),
            None if result == Err(ProbeError::Tls) => ("classified_failure", "request_error_chain"),
            None => ("unknown", "unknown"),
        };
        let body = if dns_failure
            || result == Err(ProbeError::Tls)
            || (!self.body_started && self.response_tls.is_some())
        {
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
                "state": dns, "source": dns_source,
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
        let forwarded = record_lookup(Some(&observation), Ok(addresses.clone().into_iter()))
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(forwarded, addresses);
        let err = record_lookup(
            Some(&observation),
            Err::<std::iter::Empty<SocketAddr>, _>(io::Error::new(
                io::ErrorKind::NotFound,
                "private-value",
            )),
        )
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "private-value");
        drop(record_lookup(Some(&observation), Ok(std::iter::empty())).unwrap());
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
        assert!(observed.lookups_truncated);
        assert!(!serde_json::to_string(&observed)
            .unwrap()
            .contains("private-value"));
    }
}
