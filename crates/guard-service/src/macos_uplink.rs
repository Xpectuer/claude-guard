use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use super::{
    macos_interfaces, macos_tun_evidence_with_uplink, select_macos_physical_uplink, TunEvidence,
    EXPECTED_MANAGED_TUN_IPV4, EXPECTED_MANAGED_TUN_IPV6,
};
use crate::error::ServiceError;
use crate::tun_routes::macos_routes;

/// Binding proven for the team relay. Only its interface name is serialized to mihomo.
#[derive(Clone)]
pub struct MacosUplink {
    interface: String,
    scoped: Option<ScopedMacosUplink>,
    binding_sampled_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Eq, PartialEq)]
struct ScopedMacosUplink {
    relay: Ipv4Addr,
    gateway: Ipv4Addr,
    addresses: BTreeSet<Ipv4Addr>,
}

impl PartialEq for MacosUplink {
    fn eq(&self, other: &Self) -> bool {
        // The time of observation is diagnostic metadata, not part of the binding.
        self.interface == other.interface && self.scoped == other.scoped
    }
}

impl Eq for MacosUplink {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacosUplinkError {
    NoScopedDefault,
    ConflictingDefaults,
    LinkInactive,
    NoIpv4,
    MissingGateway,
    RelayUnconfirmed,
    AmbiguousRoute,
    InterfaceMismatch,
    GatewayMismatch,
    UnsafeRoute,
    Changed,
    Timeout,
    CommandFailed,
}

impl MacosUplinkError {
    fn label(self) -> &'static str {
        match self {
            Self::NoScopedDefault => "无可用作用域默认路由",
            Self::ConflictingDefaults => "作用域默认路由候选冲突",
            Self::LinkInactive => "候选接口未在线",
            Self::NoIpv4 => "候选接口无可用单播 IPv4",
            Self::MissingGateway => "作用域路由无有效 IPv4 网关",
            Self::RelayUnconfirmed => "中继目标未确认",
            Self::AmbiguousRoute => "作用域路由结果缺失或歧义",
            Self::InterfaceMismatch => "作用域路由返回的接口不符",
            Self::GatewayMismatch => "作用域路由返回的网关不符",
            Self::UnsafeRoute => "作用域路由未启用或含不安全标志",
            Self::Changed => "验证期间上联现场变化",
            Self::Timeout => "上联检测超时",
            Self::CommandFailed => "上联检测命令失败",
        }
    }
}

impl From<MacosUplinkError> for ServiceError {
    fn from(err: MacosUplinkError) -> Self {
        Self::Internal(format!("macOS 物理上联：{}", err.label()))
    }
}

const MACOS_UPLINK_BUDGET: Duration = Duration::from_millis(3200);
const IFCONFIG: &str = "/sbin/ifconfig";
const NETSTAT: &str = "/usr/sbin/netstat";
const ROUTE: &str = "/sbin/route";

type MacosSampleCommand<'a> = dyn FnMut(&str, &[&str]) -> Result<String, MacosUplinkError> + 'a;

struct MacosRouteSample {
    interfaces: String,
    ipv4: String,
}

impl MacosRouteSample {
    fn read(read: &mut MacosSampleCommand<'_>) -> Result<Self, MacosUplinkError> {
        Ok(Self {
            interfaces: read(IFCONFIG, &[])?,
            ipv4: read(NETSTAT, &["-rn", "-f", "inet"])?,
        })
    }

    fn preferred(&self) -> Option<String> {
        select_macos_physical_uplink(&self.interfaces, &self.ipv4)
    }

    fn scoped(&self, relay: Ipv4Addr) -> Result<MacosUplink, MacosUplinkError> {
        use MacosUplinkError::*;
        let mut defaults = macos_routes(&self.ipv4).filter(|row| {
            matches!(row.destination, "default" | "0.0.0.0/0")
                && ['U', 'G', 'I']
                    .into_iter()
                    .all(|flag| row.flags.contains(flag))
                && !row.flags.contains(['H', 'R', 'B', 'L', 'W', 'X', 'Y'])
                && config_compiler::is_macos_physical_interface_name(row.interface)
        });
        let route = defaults.next().ok_or(NoScopedDefault)?;
        if defaults.next().is_some() {
            return Err(ConflictingDefaults);
        }
        let interfaces = macos_interfaces(&self.interfaces, "", "");
        let mut entries = interfaces
            .into_iter()
            .filter(|iface| iface.name == route.interface);
        let iface = entries.next().ok_or(LinkInactive)?;
        if entries.next().is_some() {
            return Err(ConflictingDefaults);
        }
        if !iface.up_running || !iface.link_active {
            return Err(LinkInactive);
        }
        if iface.unicast_ipv4.is_empty() {
            return Err(NoIpv4);
        }
        let gateway = usable_unicast_ipv4(route.gateway).ok_or(MissingGateway)?;
        if iface.unicast_ipv4.contains(&gateway) {
            return Err(MissingGateway);
        }
        Ok(MacosUplink {
            interface: route.interface.to_owned(),
            binding_sampled_at: None,
            scoped: Some(ScopedMacosUplink {
                relay,
                gateway,
                addresses: iface.unicast_ipv4,
            }),
        })
    }
}

impl MacosUplink {
    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub(crate) fn is_scoped(&self) -> bool {
        self.scoped.is_some()
    }

    pub(crate) fn next_hop(&self) -> Option<Ipv4Addr> {
        self.scoped.as_ref().map(|scoped| scoped.gateway)
    }

    pub(crate) fn binding_sampled_at(&self) -> Option<DateTime<Utc>> {
        self.binding_sampled_at
    }

    #[doc(hidden)]
    pub fn inspect(
        relay_server: &str,
        mut command: impl FnMut(&str, &[&str], Duration) -> Result<String, MacosUplinkError>,
    ) -> Result<Self, MacosUplinkError> {
        let mut read = with_macos_uplink_budget(&mut command);
        let sample = MacosRouteSample::read(&mut read)?;
        if let Some(interface) = sample.preferred() {
            return Ok(Self {
                interface,
                scoped: None,
                binding_sampled_at: Some(Utc::now()),
            });
        }
        // Production accepts only IPv4 literals in relay.server. If a hostname
        // reaches here, a DNS snapshot cannot constrain mihomo's independent dial.
        let relay = usable_unicast_ipv4(relay_server).ok_or(MacosUplinkError::RelayUnconfirmed)?;
        let mut uplink = sample.scoped(relay)?;
        uplink.refresh_scoped_sample(&mut read)?;
        uplink.binding_sampled_at = Some(Utc::now());
        Ok(uplink)
    }

    fn refresh_scoped_sample(
        &self,
        read: &mut MacosSampleCommand<'_>,
    ) -> Result<MacosRouteSample, MacosUplinkError> {
        let scoped = self.scoped.as_ref().ok_or(MacosUplinkError::Changed)?;
        let relay = scoped.relay.to_string();
        let verify_route = |read: &mut MacosSampleCommand<'_>| {
            let route = read(
                ROUTE,
                &["-n", "get", "-inet", "-ifscope", &self.interface, &relay],
            )?;
            verify_macos_scoped_route(&route, &relay, &self.interface, scoped.gateway)
        };
        verify_route(read)?;
        let sample = MacosRouteSample::read(read)?;
        if sample.preferred().is_some()
            || !sample
                .scoped(scoped.relay)
                .is_ok_and(|current| current == *self)
        {
            return Err(MacosUplinkError::Changed);
        }
        verify_route(read)?;
        Ok(sample)
    }

    #[doc(hidden)]
    pub fn tun_evidence(
        &self,
        baseline: &BTreeSet<String>,
        mut command: impl FnMut(&str, &[&str], Duration) -> Result<String, MacosUplinkError>,
    ) -> TunEvidence {
        let result = (|| {
            let ipv6 = command(
                NETSTAT,
                &["-rn", "-f", "inet6"],
                Duration::from_millis(1500),
            )?;
            let mut read = with_macos_uplink_budget(&mut command);
            let sample = if self.is_scoped() {
                self.refresh_scoped_sample(&mut read)?
            } else {
                let sample = MacosRouteSample::read(&mut read)?;
                if sample.preferred().as_deref() != Some(self.interface()) {
                    return Err(MacosUplinkError::Changed);
                }
                sample
            };
            Ok(macos_tun_evidence_with_uplink(
                (&sample.interfaces, &sample.ipv4, &ipv6),
                baseline,
                (EXPECTED_MANAGED_TUN_IPV4, EXPECTED_MANAGED_TUN_IPV6),
                Some(self.interface()),
            ))
        })();
        result.unwrap_or_else(|err: MacosUplinkError| {
            TunEvidence::error("macOS 物理上联", err.label())
        })
    }
}

fn with_macos_uplink_budget(
    command: &mut impl FnMut(&str, &[&str], Duration) -> Result<String, MacosUplinkError>,
) -> impl FnMut(&str, &[&str]) -> Result<String, MacosUplinkError> + '_ {
    let deadline = Instant::now() + MACOS_UPLINK_BUDGET;
    move |program, args| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(MacosUplinkError::Timeout);
        }
        let result = command(program, args, remaining.min(Duration::from_millis(1500)));
        if Instant::now() >= deadline {
            return Err(MacosUplinkError::Timeout);
        }
        result
    }
}

pub(super) fn usable_unicast_ipv4(text: &str) -> Option<Ipv4Addr> {
    let addr: Ipv4Addr = text.parse().ok()?;
    let first = addr.octets()[0];
    (first > 0 && first < 224 && !addr.is_loopback() && !addr.is_link_local()).then_some(addr)
}

fn verify_macos_scoped_route(
    text: &str,
    relay: &str,
    interface: &str,
    gateway: Ipv4Addr,
) -> Result<(), MacosUplinkError> {
    use MacosUplinkError::*;
    let field = |key: &str| {
        let mut matches = text.lines().filter_map(|line| {
            let (name, value) = line.trim().split_once(':')?;
            (name == key).then(|| value.trim())
        });
        let value = matches.next();
        if matches.next().is_some() {
            Err(AmbiguousRoute)
        } else {
            Ok(value)
        }
    };
    if field("route to")? != Some(relay) {
        return Err(AmbiguousRoute);
    }
    let flags = field("flags")?
        .and_then(|flags| flags.strip_prefix('<')?.strip_suffix('>'))
        .ok_or(AmbiguousRoute)?;
    let flags: BTreeSet<_> = flags.split(',').collect();
    if !flags.contains("UP")
        || flags.iter().any(|flag| {
            !matches!(
                *flag,
                "UP" | "GATEWAY"
                    | "HOST"
                    | "DONE"
                    | "STATIC"
                    | "CLONING"
                    | "PRCLONING"
                    | "IFSCOPE"
                    | "IFREF"
                    | "ROUTER"
                    | "GLOBAL"
                    | "DYNAMIC"
                    | "MODIFIED"
            )
        })
    {
        return Err(UnsafeRoute);
    }
    if field("interface")?.ok_or(AmbiguousRoute)? != interface {
        return Err(InterfaceMismatch);
    }
    let next_hop = field("gateway")?
        .and_then(usable_unicast_ipv4)
        .ok_or(MissingGateway)?;
    if !flags.contains("GATEWAY") {
        return Err(MissingGateway);
    }
    if next_hop != gateway {
        return Err(GatewayMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINKS: &str = include_str!("../tests/fixtures/air_scoped_ifconfig.txt");
    const ROUTES: &str = include_str!("../tests/fixtures/air_scoped_ipv4.txt");
    const RELAY: &str = "203.0.113.10";
    const SCOPED: &str = "route to: 203.0.113.10\ndestination: default\nmask: default\n\
        gateway: 192.168.74.1\ninterface: en0\nflags: <UP,GATEWAY,DONE,STATIC,PRCLONING,IFSCOPE>\n";

    fn inspect_with(
        links: &str,
        routes: &str,
        relay: &str,
        lookup: Result<&str, MacosUplinkError>,
    ) -> (Result<MacosUplink, MacosUplinkError>, usize) {
        let mut lookups = 0;
        let outcome = MacosUplink::inspect(relay, |command, args, budget| {
            assert!(budget > Duration::ZERO && budget <= Duration::from_millis(1500));
            match (command, args) {
                (IFCONFIG, []) => Ok(links.to_owned()),
                (NETSTAT, ["-rn", "-f", "inet"]) => Ok(routes.to_owned()),
                (ROUTE, ["-n", "get", "-inet", "-ifscope", "en0", RELAY]) => {
                    lookups += 1;
                    lookup.map(str::to_owned)
                }
                _ => panic!("unexpected uplink command"),
            }
        });
        (outcome, lookups)
    }

    #[test]
    fn scoped_uplink_preferred_skips_relay_and_scoped_lookup() {
        let links = LINKS.replace("\tinet 192.168.74.20", "\tinet6 fe80::20");
        let (outcome, lookups) = inspect_with(
            &links,
            &format!("{ROUTES}default 192.168.74.1 UGSc en0\n"),
            "unconfirmed.example.test",
            Err(MacosUplinkError::CommandFailed),
        );
        let binding = outcome.unwrap();
        assert_eq!(binding.interface(), "en0");
        assert!(!binding.is_scoped());
        assert_eq!(binding.next_hop(), None);
        assert!(binding.binding_sampled_at().is_some());
        assert_eq!(lookups, 0);
    }

    #[test]
    fn scoped_uplink_air_requires_both_scoped_lookups_to_match() {
        let (outcome, lookups) = inspect_with(LINKS, ROUTES, RELAY, Ok(SCOPED));
        let binding = outcome.unwrap();
        assert_eq!(binding.interface(), "en0");
        assert!(binding.is_scoped());
        assert_eq!(binding.next_hop(), Some(Ipv4Addr::new(192, 168, 74, 1)));
        assert!(binding.binding_sampled_at().is_some());
        assert_eq!(lookups, 2);
    }

    #[test]
    fn scoped_uplink_rejects_ineligible_links_and_conflicting_defaults() {
        use MacosUplinkError::*;
        for (links, expected) in [
            (
                LINKS.replace("status: active", "status: inactive"),
                LinkInactive,
            ),
            (LINKS.replacen("RUNNING,", "", 1), LinkInactive),
            (LINKS.replacen("UP,", "", 1), LinkInactive),
            (
                LINKS.replace("inet 192.168.74.20", "inet 169.254.7.20"),
                NoIpv4,
            ),
            (
                LINKS.replace("inet 192.168.74.20", "inet 192.168.74.255"),
                NoIpv4,
            ),
            (
                LINKS.replace("inet 192.168.74.20", "inet6 fe80::20"),
                NoIpv4,
            ),
        ] {
            let (outcome, lookups) = inspect_with(&links, ROUTES, RELAY, Ok(SCOPED));
            assert_eq!(outcome.err(), Some(expected));
            assert_eq!(lookups, 0);
        }
        for flag in ['H', 'R', 'B', 'L', 'W', 'X', 'Y'] {
            let routes = ROUTES.replace("UGScIg", &format!("UGScIg{flag}"));
            assert_eq!(
                inspect_with(LINKS, &routes, RELAY, Ok(SCOPED)).0.err(),
                Some(NoScopedDefault)
            );
        }
        let routes = format!("{ROUTES}default 192.168.74.2 UGScI en0\n");
        assert_eq!(
            inspect_with(LINKS, &routes, RELAY, Ok(SCOPED)).0.err(),
            Some(ConflictingDefaults)
        );
    }

    #[test]
    fn scoped_uplink_rejects_unconfirmed_relay_even_if_a_lookup_could_succeed() {
        for relay in [
            "missing.example.test",
            "multi-a-and-aaaa.example.test",
            "::ffff:203.0.113.10",
        ] {
            let (outcome, lookups) = inspect_with(LINKS, ROUTES, relay, Ok(SCOPED));
            assert_eq!(outcome.err(), Some(MacosUplinkError::RelayUnconfirmed));
            assert_eq!(lookups, 0);
        }
    }

    #[test]
    fn scoped_uplink_rejects_unproven_lookups_without_echoing_output() {
        use MacosUplinkError::*;
        for (output, expected) in [
            (
                SCOPED.replace("interface: en0", "interface: utun13"),
                InterfaceMismatch,
            ),
            (
                SCOPED.replace("gateway: 192.168.74.1", "gateway: 192.168.74.2"),
                GatewayMismatch,
            ),
            (
                SCOPED.replace("gateway: 192.168.74.1", "gateway: link#6"),
                MissingGateway,
            ),
            (
                SCOPED.replace("gateway: 192.168.74.1\n", ""),
                MissingGateway,
            ),
            (SCOPED.replace("STATIC", "REJECT"), UnsafeRoute),
            (SCOPED.replace("STATIC", "BLACKHOLE"), UnsafeRoute),
            (format!("{SCOPED}interface: en0\n"), AmbiguousRoute),
            (SCOPED.replace(RELAY, "203.0.113.11"), AmbiguousRoute),
        ] {
            let (outcome, lookups) = inspect_with(LINKS, ROUTES, RELAY, Ok(&output));
            assert_eq!(outcome.err(), Some(expected));
            assert_eq!(lookups, 1);
            let diagnostic = ServiceError::from(expected).to_string();
            assert!(!diagnostic.contains(RELAY) && !diagnostic.contains("192.168.74"));
        }
        assert_eq!(
            inspect_with(LINKS, ROUTES, RELAY, Err(Timeout)).0.err(),
            Some(Timeout)
        );
        assert_eq!(
            inspect_with(LINKS, ROUTES, RELAY, Err(CommandFailed))
                .0
                .err(),
            Some(CommandFailed)
        );
    }

    #[test]
    fn scoped_uplink_rejects_snapshot_changes_during_lookup() {
        let mut samples = 0;
        let outcome = MacosUplink::inspect(RELAY, |command, _, _| match command {
            IFCONFIG => {
                samples += 1;
                Ok(if samples == 1 {
                    LINKS.to_owned()
                } else {
                    LINKS.replace("status: active", "status: inactive")
                })
            }
            NETSTAT => Ok(ROUTES.to_owned()),
            ROUTE => Ok(SCOPED.to_owned()),
            _ => panic!("unexpected uplink command"),
        });
        assert_eq!(outcome.err(), Some(MacosUplinkError::Changed));
        assert_eq!(samples, 2);
    }
}
