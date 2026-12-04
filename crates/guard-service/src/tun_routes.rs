use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use config_compiler::TAILSCALE_ROUTE_EXCLUSIONS;

/// Structured, redacted evidence from one host observation.
#[derive(Debug, Default)]
pub struct TunEvidence {
    pub interfaces: Vec<TunCandidate>,
    pub command_error: Option<(&'static str, &'static str)>,
    /// Used by injectable environment hooks that predate the structured checks.
    pub legacy_confirmed: bool,
}

#[derive(Debug)]
pub struct TunCandidate {
    pub interface: String,
    pub in_baseline: bool,
    pub active: bool,
    pub flags: String,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub missing_ipv4: Vec<String>,
    pub missing_ipv6: Vec<String>,
    pub route_conflicts: Vec<RouteConflict>,
}

impl TunEvidence {
    pub fn confirmed(&self) -> bool {
        self.command_error.is_none()
            && (self.legacy_confirmed
                || self.interfaces.iter().any(|c| {
                    !c.in_baseline
                        && c.active
                        && c.has_ipv4
                        && c.has_ipv6
                        && c.missing_ipv4.is_empty()
                        && c.missing_ipv6.is_empty()
                }))
    }

    pub(crate) fn observed_interface(&self) -> Option<&str> {
        self.interfaces
            .iter()
            .find(|candidate| {
                !candidate.in_baseline
                    && candidate.active
                    && candidate.has_ipv4
                    && candidate.has_ipv6
            })
            .and_then(|candidate| log_interface_name(&candidate.interface))
    }

    pub(crate) fn confirmed_interface(&self) -> Option<&str> {
        self.interfaces
            .iter()
            .find(|candidate| {
                !candidate.in_baseline
                    && candidate.active
                    && candidate.has_ipv4
                    && candidate.has_ipv6
                    && candidate.missing_ipv4.is_empty()
                    && candidate.missing_ipv6.is_empty()
            })
            .and_then(|candidate| log_interface_name(&candidate.interface))
    }

    /// Limit the independently useful fields before serializing JSON. Report
    /// original counts so truncated lists cannot be mistaken for completeness.
    pub(crate) fn log_snapshot(&self) -> serde_json::Value {
        use serde_json::json;
        let candidates: Vec<_> = self.interfaces.iter().take(3).map(|candidate| {
            let flags: Vec<_> = candidate.flags.split(',').take(12)
                .filter(|flag| flag.len() <= 20 && flag.bytes().all(|b| b.is_ascii_alphabetic()))
                .collect();
            let conflicts: Vec<_> = candidate.route_conflicts.iter().take(8).filter_map(|conflict| {
                let prefix = log_cidr(&conflict.cidr)?;
                let outlets: Vec<_> = conflict.interfaces.iter().take(3)
                    .filter_map(|iface| log_interface_name(iface)).collect();
                Some(json!({"cidr": prefix, "interfaces": outlets}))
            }).collect();
            json!({
                "interface": log_interface_name(&candidate.interface),
                "flags": flags,
                "in_baseline": candidate.in_baseline,
                "active": candidate.active,
                "has_ipv4": candidate.has_ipv4,
                "has_ipv6": candidate.has_ipv6,
                "missing_ipv4": candidate.missing_ipv4.iter().take(16).filter_map(|p| log_cidr(p)).collect::<Vec<_>>(),
                "missing_ipv4_count": candidate.missing_ipv4.len(),
                "missing_ipv6": candidate.missing_ipv6.iter().take(16).filter_map(|p| log_cidr(p)).collect::<Vec<_>>(),
                "missing_ipv6_count": candidate.missing_ipv6.len(),
                "conflicts": conflicts,
                "conflict_count": candidate.route_conflicts.len(),
            })
        }).collect();
        json!({"candidate_count": self.interfaces.len(), "candidates": candidates, "command_error": self.command_error})
    }

    pub(crate) fn error(command: &'static str, kind: &'static str) -> Self {
        Self {
            command_error: Some((command, kind)),
            ..Self::default()
        }
    }

    pub(crate) fn diagnostic(&self) -> String {
        fn missing(family: &str, prefixes: &[String]) -> String {
            let list = prefixes
                .iter()
                .take(80)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{family} 缺失 CIDR=[{list}] (共 {})", prefixes.len())
        }

        let mut result = if self.interfaces.is_empty() {
            "未观测到受管 TUN 候选".to_owned()
        } else {
            format!("候选接口共 {}", self.interfaces.len())
        };
        if let Some((command, kind)) = self.command_error {
            result.push_str(&format!("；{command}={kind}"));
        }
        for c in self.interfaces.iter().take(12) {
            result.push_str(&format!(
                "；{} baseline={} active={} flags={} expected_ipv4={} expected_ipv6={} {} {}",
                c.interface,
                c.in_baseline,
                c.active,
                c.flags,
                c.has_ipv4,
                c.has_ipv6,
                missing("IPv4", &c.missing_ipv4),
                missing("IPv6", &c.missing_ipv6),
            ));
            for conflict in c.route_conflicts.iter().take(24) {
                result.push_str(&format!(
                    "；竞争路由 {} 经 {}",
                    conflict.cidr,
                    conflict
                        .interfaces
                        .iter()
                        .take(8)
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
        }
        result
    }
}

fn log_interface_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name.len() <= 24
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b':' | b'_' | b'-' | b'.')))
    .then_some(name)
}

fn log_cidr(prefix: &str) -> Option<&str> {
    (prefix.len() <= 43 && prefix_range(prefix, prefix.contains(':')).is_some()).then_some(prefix)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Range(u128, u128);

fn last_address(address: u128, host_bits: u32) -> u128 {
    if host_bits == 128 {
        u128::MAX
    } else {
        address | ((1_u128 << host_bits) - 1)
    }
}

fn prefix_range(prefix: &str, v6: bool) -> Option<Range> {
    let (address, length) = prefix.split_once('/')?;
    let ip: IpAddr = address.parse().ok()?;
    let (number, bits) = match ip {
        IpAddr::V4(a) if !v6 => (u32::from(a) as u128, 32),
        IpAddr::V6(a) if v6 => (u128::from(a), 128),
        _ => return None,
    };
    let host_bits = bits - length.parse::<u32>().ok().filter(|n| *n <= bits)?;
    let start = if host_bits == 128 {
        0
    } else {
        (number >> host_bits) << host_bits
    };
    Some(Range(start, last_address(start, host_bits)))
}

fn append_cidrs(mut start: u128, end: u128, bits: u32, missing: &mut Vec<String>) {
    loop {
        let remaining = (end - start).checked_add(1).map_or(128, u128::ilog2);
        let host_bits = remaining.min(start.trailing_zeros()).min(bits);
        let ip = if bits == 32 {
            IpAddr::V4(Ipv4Addr::from(start as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(start))
        };
        missing.push(format!("{ip}/{}", bits - host_bits));
        let last = last_address(start, host_bits);
        if last == end {
            break;
        }
        start = last + 1;
    }
}

#[derive(Debug)]
pub struct RouteConflict {
    pub cidr: String,
    pub interfaces: Vec<String>,
}

#[derive(Default)]
pub(crate) struct RouteCoverage {
    pub missing: Vec<String>,
    pub conflicts: Vec<RouteConflict>,
}

pub(crate) struct ForwardingRoute {
    range: Range,
    length: u32,
    pub interface: String,
    metric: Option<u64>,
    local_lan: bool,
}

impl ForwardingRoute {
    pub(crate) fn parse(
        prefix: &str,
        v6: bool,
        interface: String,
        metric: Option<u64>,
        physical_on_link: bool,
    ) -> Option<Self> {
        let range = prefix_range(prefix, v6)?;
        let length = prefix.split_once('/')?.1.parse().ok()?;
        let local_lan = physical_on_link
            && length > 1
            && ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
                .into_iter()
                .filter_map(|p| prefix_range(p, v6))
                .any(|subnet| subnet.0 <= range.0 && range.1 <= subnet.1);
        Some(Self {
            range,
            length,
            interface,
            metric,
            local_lan,
        })
    }
}

// Keep the Linux local-table allowlist and the coverage exceptions in sync.
const SYSTEM_LOCAL_ROUTES: [(&str, &[&str]); 7] = [
    ("127.0.0.0/8", &["local", "broadcast"]),
    ("169.254.0.0/16", &["local", "broadcast"]),
    ("224.0.0.0/4", &["multicast"]),
    ("255.255.255.255/32", &["broadcast"]),
    ("::1/128", &["local"]),
    ("fe80::/10", &["local"]),
    ("ff00::/8", &["multicast"]),
];

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_system_local_route(kind: &str, destination: &str, v6: bool) -> bool {
    let host;
    let prefix = if destination.contains('/') {
        destination
    } else {
        host = format!("{destination}/{}", if v6 { 128 } else { 32 });
        &host
    };
    let Some(range) = prefix_range(prefix, v6) else {
        return false;
    };
    SYSTEM_LOCAL_ROUTES.iter().any(|(allowed, kinds)| {
        kinds.contains(&kind)
            && prefix_range(allowed, v6)
                .is_some_and(|exception| exception.0 <= range.0 && range.1 <= exception.1)
    })
}

/// Sweep the boundaries of the whole table. Within each resulting atomic
/// interval membership, prefix length and route priority are constant.
pub(crate) fn forwarding_coverage(
    routes: &[ForwardingRoute],
    interface: &str,
    v6: bool,
    darwin: bool,
) -> RouteCoverage {
    use std::collections::{BTreeMap, BTreeSet};
    #[derive(Default)]
    struct Changes {
        add: Vec<usize>,
        remove: Vec<usize>,
        exceptions: i32,
    }

    let bits = if v6 { 128 } else { 32 };
    let maximum = last_address(0, bits);
    let mut boundaries = BTreeMap::<u128, Changes>::new();
    boundaries.entry(0).or_default();
    for (idx, route) in routes.iter().enumerate() {
        boundaries.entry(route.range.0).or_default().add.push(idx);
        if route.range.1 < maximum {
            boundaries
                .entry(route.range.1 + 1)
                .or_default()
                .remove
                .push(idx);
        }
    }
    for Range(first, last) in TAILSCALE_ROUTE_EXCLUSIONS
        .into_iter()
        .chain(SYSTEM_LOCAL_ROUTES.map(|(prefix, _)| prefix))
        .chain(darwin.then_some("0.0.0.0/8"))
        .filter_map(|prefix| prefix_range(prefix, v6))
    {
        boundaries.entry(first).or_default().exceptions += 1;
        if last < maximum {
            boundaries.entry(last + 1).or_default().exceptions -= 1;
        }
    }
    let mut active = BTreeMap::<u32, BTreeSet<usize>>::new();
    let mut exceptions = 0;
    let mut missing = Vec::new();
    let mut stolen = Vec::<(Range, Vec<String>)>::new();
    let mut events = boundaries.into_iter().peekable();
    while let Some((first, changes)) = events.next() {
        for idx in changes.remove {
            let length = routes[idx].length;
            if let Some(entries) = active.get_mut(&length) {
                entries.remove(&idx);
                if entries.is_empty() {
                    active.remove(&length);
                }
            }
        }
        for idx in changes.add {
            active.entry(routes[idx].length).or_default().insert(idx);
        }
        exceptions += changes.exceptions;
        if exceptions > 0 {
            continue;
        }
        let last = events.peek().map_or(maximum, |(next, _)| next - 1);
        let winners = active.last_key_value().map(|(_, indices)| indices);
        let best_metric = winners
            .filter(|indices| indices.iter().all(|i| routes[*i].metric.is_some()))
            .and_then(|indices| indices.iter().filter_map(|i| routes[*i].metric).min());
        let mut best = winners
            .into_iter()
            .flat_map(|idx| idx.iter())
            .map(|idx| &routes[*idx])
            .filter(|route| best_metric.is_none() || route.metric == best_metric);
        let mut foreign = Vec::new();
        let covered = match best.next() {
            Some(first_route) => {
                let mut single_owner = true;
                let mut all_lan = first_route.local_lan;
                if first_route.interface != interface {
                    foreign.push(first_route.interface.clone());
                }
                for route in best {
                    single_owner &= route.interface == first_route.interface;
                    all_lan &= route.local_lan;
                    if route.interface != interface {
                        foreign.push(route.interface.clone());
                    }
                }
                single_owner && (first_route.interface == interface || all_lan)
            }
            None => false,
        };
        if covered {
            continue;
        }
        let range = Range(first, last);
        if let Some(previous) = missing
            .last_mut()
            .filter(|prev: &&mut Range| prev.1.checked_add(1) == Some(first))
        {
            previous.1 = last;
        } else {
            missing.push(range);
        }
        if !foreign.is_empty() {
            foreign.sort_unstable();
            foreign.dedup();
            if let Some((previous, _)) = stolen.last_mut().filter(|(previous, names)| {
                previous.1.checked_add(1) == Some(first) && *names == foreign
            }) {
                previous.1 = last;
            } else {
                stolen.push((range, foreign));
            }
        }
    }
    let mut result = RouteCoverage::default();
    for Range(first, last) in missing {
        append_cidrs(first, last, bits, &mut result.missing);
    }
    for (Range(first, last), interfaces) in stolen {
        let mut blocks = Vec::new();
        append_cidrs(first, last, bits, &mut blocks);
        result
            .conflicts
            .extend(blocks.into_iter().map(|cidr| RouteConflict {
                cidr,
                interfaces: interfaces.clone(),
            }));
    }
    result
}

/// netstat -rn uses classful abbreviations when the mask equals the class mask.
pub(crate) fn macos_prefix(token: &str, v6: bool) -> Option<String> {
    if token == "default" {
        return Some(if v6 { "::/0" } else { "0.0.0.0/0" }.into());
    }
    if v6 {
        return prefix_range(token, true).map(|_| token.to_owned());
    }

    let (address, length) = token
        .split_once('/')
        .map_or((token, None), |(a, l)| (a, Some(l)));
    let mut octets = [0; 4];
    let mut count = 0;
    for (i, octet) in address.split('.').enumerate() {
        *octets.get_mut(i)? = octet.parse::<u8>().ok()?;
        count += 1;
    }
    let implicit = match (count, octets[0]) {
        (1, 0..=127) => "8",
        (2, 128..=191) => "16",
        (3, 192..=223) => "24",
        _ => {
            return length
                .map(|l| format!("{}/{l}", Ipv4Addr::from(octets)))
                .filter(|p| prefix_range(p, false).is_some())
        }
    };
    let prefix = format!("{}/{}", Ipv4Addr::from(octets), length.unwrap_or(implicit));
    prefix_range(&prefix, false).map(|_| prefix)
}

pub(crate) struct MacosRoute<'a> {
    pub destination: &'a str,
    pub flags: &'a str,
    pub gateway: &'a str,
    pub interface: &'a str,
}

impl MacosRoute<'_> {
    pub(crate) fn usable(&self) -> bool {
        self.flags.contains('U') && !self.flags.contains(['R', 'B', 'I', 'L', 'W', 'X', 'Y'])
    }

    fn terminal(&self) -> Option<&'static str> {
        if !self.flags.contains('U') || self.flags.contains('I') {
            return None;
        }
        if self.flags.contains('R') {
            Some("kernel:reject")
        } else if self.flags.contains('B') {
            Some("kernel:blackhole")
        } else {
            None
        }
    }
}

pub(crate) fn macos_routes(text: &str) -> impl Iterator<Item = MacosRoute<'_>> {
    text.lines().filter_map(|line| {
        let mut columns = line.split_ascii_whitespace();
        let destination = columns.next()?;
        let gateway = columns.next()?;
        let flags = columns.next()?;
        let interface = columns.next()?;
        Some(MacosRoute {
            destination,
            flags,
            gateway,
            interface,
        })
    })
}

pub(crate) fn macos_forwarding_table(
    text: &str,
    v6: bool,
    physical_uplink: Option<&str>,
) -> Vec<ForwardingRoute> {
    macos_routes(text)
        .filter_map(|row| {
            let terminal = row.terminal();
            if terminal.is_none() && !row.usable() {
                return None;
            }
            let prefix = if row.flags.contains('H') {
                let (address, length) = row
                    .destination
                    .split_once('/')
                    .map_or((row.destination, None), |(addr, len)| (addr, Some(len)));
                let ip: IpAddr = address.parse().ok()?;
                let host_length = if v6 { "128" } else { "32" };
                if ip.is_ipv6() != v6 || length.is_some_and(|length| length != host_length) {
                    return None;
                }
                format!("{ip}/{host_length}")
            } else {
                macos_prefix(row.destination, v6)?
            };
            let on_link = !row.flags.contains('G')
                && row
                    .gateway
                    .strip_prefix("link#")
                    .is_some_and(|n| n.parse::<u32>().is_ok());
            let iface = if row.interface.len() <= 20
                && row.interface.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                row.interface
            } else {
                "unknown-interface"
            };
            ForwardingRoute::parse(
                &prefix,
                v6,
                terminal.unwrap_or(iface).to_owned(),
                None,
                terminal.is_none() && on_link && physical_uplink == Some(iface),
            )
        })
        .collect()
}

pub(crate) fn macos_coverage(text: &str, interface: &str, v6: bool) -> Vec<String> {
    forwarding_coverage(&macos_forwarding_table(text, v6, None), interface, v6, true).missing
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TunCancellation {
    pub shutting_down: bool,
    pub revision: u64,
    pub force_stop: bool,
}

/// Darwin route messages wake the verifier; the actual snapshot remains the
/// source of authority. Failure to open the socket leaves timed polling intact.
pub(crate) struct RouteEvents {
    #[cfg(target_os = "macos")]
    socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
}

impl RouteEvents {
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            socket: None,
        }
    }

    pub(crate) fn open() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            socket: Self::open_darwin().ok(),
        }
    }

    #[cfg(target_os = "macos")]
    fn open_darwin() -> std::io::Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
        use std::os::fd::FromRawFd;
        // Darwin does not accept SOCK_NONBLOCK/SOCK_CLOEXEC in this call.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Transfer ownership before any fcntl can fail.
        let socket = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            || unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: AsyncFd owns this open, nonblocking descriptor until drop.
        unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(socket, tokio::io::Interest::READABLE)
        }
        .map_err(std::io::Error::from)
    }

    pub(crate) async fn changed(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(socket) = &self.socket {
            use std::os::fd::AsRawFd;
            loop {
                let Ok(mut ready) = socket.readable().await else {
                    break;
                };
                match ready.try_io(|fd| {
                    let mut msg = [0u8; 4096];
                    let size = unsafe {
                        libc::recv(
                            fd.get_ref().as_raw_fd(),
                            msg.as_mut_ptr().cast(),
                            msg.len(),
                            0,
                        )
                    };
                    if size < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok((size >= 4).then_some(msg[3] as i32))
                }) {
                    Ok(Ok(Some(
                        libc::RTM_ADD
                        | libc::RTM_DELETE
                        | libc::RTM_CHANGE
                        | libc::RTM_IFINFO
                        | libc::RTM_NEWADDR
                        | libc::RTM_DELADDR,
                    ))) => return,
                    Ok(Err(_)) | Ok(Ok(None)) => break,
                    _ => {}
                }
                tokio::task::yield_now().await;
            }
            self.socket = None;
        }
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_inspect::{
        macos_tun_evidence, select_macos_physical_uplink, EXPECTED_MANAGED_TUN_IPV4,
        EXPECTED_MANAGED_TUN_IPV6,
    };

    const TUN: &str = "utun11: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000\n\
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc\n\
\tinet6 fdfe:dcba:9876::1 prefixlen 126\n";
    const DARWIN_DEFAULT: &[&str] = &["1", "2/7", "4/6", "8/5", "16/4", "32/3", "64/2", "128.0/1"];
    const V6_HALVES: &[&str] = &["::/1", "8000::/1"];
    const AIR_ROUTES: &str = "0.0.0.0/2
64.0.0.0/3
96.0.0.0/6
100.0.0.0/10
100.128.0.0/9
101.0.0.0/8
102.0.0.0/7
104.0.0.0/5
112.0.0.0/4
128.0.0.0/1
::/1
8000::/2
c000::/3
e000::/4
f000::/5
f800::/6
fc00::/8
fd00::/10
fd40::/11
fd60::/12
fd70::/13
fd78::/15
fd7a::/20
fd7a:1000::/24
fd7a:1100::/26
fd7a:1140::/28
fd7a:1150::/29
fd7a:1158::/30
fd7a:115c::/33
fd7a:115c:8000::/35
fd7a:115c:a000::/40
fd7a:115c:a100::/41
fd7a:115c:a180::/42
fd7a:115c:a1c0::/43
fd7a:115c:a1e1::/48
fd7a:115c:a1e2::/47
fd7a:115c:a1e4::/46
fd7a:115c:a1e8::/45
fd7a:115c:a1f0::/44
fd7a:115c:a200::/39
fd7a:115c:a400::/38
fd7a:115c:a800::/37
fd7a:115c:b000::/36
fd7a:115c:c000::/34
fd7a:115d::/32
fd7a:115e::/31
fd7a:1160::/27
fd7a:1180::/25
fd7a:1200::/23
fd7a:1400::/22
fd7a:1800::/21
fd7a:2000::/19
fd7a:4000::/18
fd7a:8000::/17
fd7b::/16
fd7c::/14
fd80::/9
fe00::/7";

    fn rows(prefixes: impl IntoIterator<Item = impl AsRef<str>>) -> String {
        prefixes
            .into_iter()
            .map(|prefix| format!("{} link#24 UGSc utun11\n", prefix.as_ref()))
            .collect()
    }

    fn evidence(ifconfig: &str, v4: &str, v6: &str, baseline: &[&str]) -> TunEvidence {
        macos_tun_evidence(
            ifconfig,
            v4,
            v6,
            &baseline.iter().map(|i| (*i).into()).collect(),
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6,
        )
    }

    #[test]
    fn item80_darwin_eight_routes_cover_full_routable_ipv4_and_each_missing_prefix_fails() {
        let v6 = rows(V6_HALVES);
        assert!(evidence(TUN, &rows(DARWIN_DEFAULT), &v6, &["en0", "utun10"]).confirmed());
        for dropped in DARWIN_DEFAULT {
            let v4 = rows(DARWIN_DEFAULT.iter().filter(|p| p != &dropped));
            let status = evidence(TUN, &v4, &v6, &[]);
            assert!(!status.confirmed(), "missed {dropped}");
            let missing = &status.interfaces[0].missing_ipv4;
            match *dropped {
                "64/2" => {
                    assert_eq!(
                        missing,
                        &[
                            "64.0.0.0/3",
                            "96.0.0.0/6",
                            "100.0.0.0/10",
                            "100.128.0.0/9",
                            "101.0.0.0/8",
                            "102.0.0.0/7",
                            "104.0.0.0/5",
                            "112.0.0.0/5",
                            "120.0.0.0/6",
                            "124.0.0.0/7",
                            "126.0.0.0/8",
                        ]
                    );
                }
                "128.0/1" => {
                    assert_eq!(missing.first().unwrap(), "128.0.0.0/3");
                    assert_eq!(missing.last().unwrap(), "255.255.255.254/32");
                }
                _ => assert_eq!(*missing, vec![macos_prefix(dropped, false).unwrap()]),
            }
            assert!(status.interfaces[0].missing_ipv6.is_empty());
        }
        assert!(evidence(
            TUN,
            &rows(
                ["1/8"]
                    .into_iter()
                    .chain(DARWIN_DEFAULT[1..].iter().copied())
            ),
            &v6,
            &[]
        )
        .confirmed());
    }

    #[test]
    fn item80_tailscale_and_pinned_excluded_prefixes_coexist_without_vpn_uplink() {
        let (v6, v4): (Vec<_>, Vec<_>) = AIR_ROUTES.lines().partition(|p| p.contains(':'));
        assert_eq!((v4.len(), v6.len()), (10, 48));
        let v4 = format!("default link#23 UGScIg utun10\n100.64/10 link#23 UCS utun10\n100.100.100.100/32 link#23 UCS utun10\n{}", rows(v4));
        let v6 = format!("fd7a:115c:a1e0::/48 link#23 Uc utun10\n{}", rows(v6));
        let ifconfig = format!(
            "utun10: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST>\n\tinet 100.74.188.116\n\tinet6 fd7a:115c:a1e0::1 prefixlen 48\n{TUN}");
        assert!(evidence(&ifconfig, &v4, &v6, &["utun10"]).confirmed());

        let links = format!("{ifconfig}en0: flags=8863<UP,RUNNING>\n\tstatus: inactive\nen7: flags=8863<UP,RUNNING>\n\tstatus: active\n");
        let defaults = "default 192.0.2.1 UGSc utun10\ndefault 192.0.2.1 UGSc en0\ndefault 192.0.2.1 UGScI en6\ndefault 192.0.2.1 UGSc en7\n";
        assert_eq!(
            select_macos_physical_uplink(&links, defaults).as_deref(),
            Some("en7")
        );
        assert_eq!(
            select_macos_physical_uplink(&links, "default 192.0.2.1 UGSc utun10\n"),
            None
        );
    }

    #[test]
    fn item80_missing_small_public_prefix_and_ipv6_half_fail_closed() {
        let v4 = rows(DARWIN_DEFAULT.iter().skip(1).copied().chain([
            // 1/8 minus 1.1.1.0/24.
            "1.0.0.0/16",
            "1.1.0.0/24",
            "1.1.2.0/23",
            "1.1.4.0/22",
            "1.1.8.0/21",
            "1.1.16.0/20",
            "1.1.32.0/19",
            "1.1.64.0/18",
            "1.1.128.0/17",
            "1.2.0.0/15",
            "1.4.0.0/14",
            "1.8.0.0/13",
            "1.16.0.0/12",
            "1.32.0.0/11",
            "1.64.0.0/10",
            "1.128.0.0/9",
        ]));
        let state = evidence(TUN, &v4, &rows(V6_HALVES), &[]);
        assert!(!state.confirmed());
        assert_eq!(state.interfaces[0].missing_ipv4, ["1.1.1.0/24"]);
        assert!(state.diagnostic().contains("1.1.1.0/24"));
        let state = evidence(TUN, &rows(DARWIN_DEFAULT), &rows(["8000::/1"]), &[]);
        assert!(!state.confirmed());
        assert!(state.interfaces[0]
            .missing_ipv6
            .contains(&"2000::/3".into()));
        assert!(!state.interfaces[0].missing_ipv6.contains(&"::1/128".into()));
        for bad in [rows(["128.0/1"]), rows(["198.18/15"])] {
            assert!(!evidence(TUN, &bad, &rows(V6_HALVES), &[]).confirmed());
        }
        assert!(!evidence(TUN, &rows(DARWIN_DEFAULT), "", &[]).confirmed());
    }

    const UPLINK: &str = "en0: flags=8863<UP,RUNNING>\n\tstatus: active\n";
    const LOCAL4: &str = "Destination Gateway Flags Netif Expire\n\
        default 192.168.18.1 UGScg en0\n\
        default link#23 UGSc utun10\n\
        127 link#1 UCS lo0\n\
        127.0.0.1 127.0.0.1 UH lo0\n\
        169.254 link#4 UCS en0\n\
        192.168.18 link#4 UCS en0\n\
        192.168.18.101 link#4 UHS en0\n\
        192.168.18.102 00:11:22:33:44:55 UHLWI en0 99\n\
        100.64/10 link#23 UCS utun10\n\
        100.100.100.100 link#23 UH utun10\n\
        224.0.0/4 link#4 UmCS en0\n\
        255.255.255.255 link#4 UHS en0\n";
    const LOCAL6: &str = "default fe80::1%utun10 UGcIg utun10\n\
        ::1 link#1 UHL lo0\n\
        fe80::%en0/64 link#4 UcI en0\n\
        fd12:3456:789a::/64 link#4 UCS en0\n\
        fd7a:115c:a1e0::/48 link#23 Uc utun10\n\
        ff00::/8 link#4 UmCI en0\n";

    #[test]
    fn item80_r2_darwin_lpm_same_length_and_verified_local_lan() {
        let links = format!("{TUN}{UPLINK}");
        let (v6, v4): (Vec<_>, Vec<_>) = AIR_ROUTES.lines().partition(|p| p.contains(':'));
        let v4 = format!("{LOCAL4}{}", rows(v4));
        let v6 = format!("{LOCAL6}{}", rows(v6));
        assert!(evidence(&links, &v4, &v6, &["en0", "utun10"]).confirmed());
        // Scoped routes and link-cache entries cannot compete in the global table.
        let incidental =
            format!("{v4}1.1.1/24 link#23 UCSI utun10\n1.1.1.1 00:11:22:33:44:55 UHLW en0\n");
        assert!(evidence(&links, &incidental, &v6, &["en0", "utun10"]).confirmed());
        for (extra4, extra6, stolen, owner) in [
            (
                "1.1.1/24 100.74.188.1 UGS utun10\n",
                "",
                "1.1.1.0/24",
                "utun10",
            ),
            ("128.0/1 192.168.18.1 UGS en0\n", "", "128.0.0.0/3", "en0"),
            (
                "192.168.42/24 link#32 UCS feth4283\n",
                "",
                "192.168.42.0/24",
                "feth4283",
            ),
            (
                "192.168.43/24 192.168.18.1 UGS en0\n",
                "",
                "192.168.43.0/24",
                "en0",
            ),
            (
                "192.168.44/24 link#23 UCS utun10\n",
                "",
                "192.168.44.0/24",
                "utun10",
            ),
            (
                "",
                "2606:4700::/32 fe80::1 UGS en0\n",
                "2606:4700::/32",
                "en0",
            ),
        ] {
            let state = evidence(
                &links,
                &format!("{v4}{extra4}"),
                &format!("{v6}{extra6}"),
                &["en0", "utun10"],
            );
            assert!(!state.confirmed());
            assert!(
                state.interfaces[0].route_conflicts.iter().any(|c| {
                    c.cidr == stolen && c.interfaces.iter().any(|iface| iface == owner)
                }),
                "{}",
                state.diagnostic()
            );
        }
        let down = links.replace("status: active", "status: inactive");
        let state = evidence(&down, &v4, &v6, &["en0", "utun10"]);
        assert!(!state.confirmed());
        assert!(state.diagnostic().contains("192.168.18.0/24 经 en0"));
    }

    #[test]
    fn item80_r3_stdout_snapshot_limits_lists_and_filters_free_form_fields() {
        let candidate = || TunCandidate {
            interface: "proxy://raw-token".into(),
            in_baseline: false,
            active: true,
            flags: "UP,https://example.test/secret,RUNNING".into(),
            has_ipv4: true,
            has_ipv6: true,
            missing_ipv4: vec!["1.1.1.0/24".into(); 50],
            missing_ipv6: ["https://token.example.test".into()]
                .into_iter()
                .chain(std::iter::repeat_n("2606:4700::/32".into(), 49))
                .collect(),
            route_conflicts: (0..20)
                .map(|_| RouteConflict {
                    cidr: "1.1.1.0/24".into(),
                    interfaces: vec!["utun10".into(), "proxy://raw-token".into()],
                })
                .collect(),
        };
        let value = TunEvidence {
            interfaces: (0..12).map(|_| candidate()).collect(),
            ..TunEvidence::default()
        }
        .log_snapshot();
        assert_eq!(value["candidate_count"], 12);
        let candidates = value["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 3);
        assert!(candidates[0]["interface"].is_null());
        assert_eq!(candidates[0]["flags"], serde_json::json!(["UP", "RUNNING"]));
        assert_eq!(candidates[0]["missing_ipv4"].as_array().unwrap().len(), 16);
        assert_eq!(candidates[0]["missing_ipv6_count"], 50);
        assert_eq!(candidates[0]["conflicts"].as_array().unwrap().len(), 8);
        let line = value.to_string();
        assert!(line.len() < 16 * 1024);
        assert!(!line.contains("token") && !line.contains("example.test"));
    }

    #[test]
    fn item80_r3_darwin_global_terminal_routes_win_lpm() {
        let v4 = rows(["0/1", "128.0/1"]);
        let v6 = rows(V6_HALVES);
        for (flag, terminal) in [("R", "kernel:reject"), ("B", "kernel:blackhole")] {
            // Even a terminal route attached to the managed interface cannot
            // attest coverage. A scoped or down terminal row is not global.
            for (base4, base6, missing4, missing6) in [
                (
                    format!("{v4}1.1.1/24 link#4 US{flag} utun11\n"),
                    v6.clone(),
                    &["1.1.1.0/24"][..],
                    &[][..],
                ),
                (
                    v4.clone(),
                    format!("{v6}2606:4700::/32 link#4 US{flag} en0\n"),
                    &[][..],
                    &["2606:4700::/32"][..],
                ),
            ] {
                let state = evidence(TUN, &base4, &base6, &[]);
                assert!(!state.confirmed());
                let route = &state.interfaces[0];
                assert_eq!(route.missing_ipv4, missing4);
                assert_eq!(route.missing_ipv6, missing6);
                assert_eq!(route.route_conflicts[0].interfaces, [terminal]);
            }
            let scoped =
                format!("{v4}1.1.1/24 link#4 UIS{flag} en0\n1.1.1/24 link#4 S{flag} en0\n");
            assert!(evidence(TUN, &scoped, &v6, &[]).confirmed());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "manual read-only replay of the current host forwarding tables"]
    fn item80_r2_live_darwin_route_table_replay() {
        use std::process::Command;
        fn read(command: &str, args: &[&str]) -> String {
            let result = Command::new(command).args(args).output().unwrap();
            assert!(result.status.success());
            String::from_utf8(result.stdout).unwrap()
        }
        let real_links = read("ifconfig", &[]);
        let real_v4 = read("netstat", &["-rn", "-f", "inet"]);
        let real_v6 = read("netstat", &["-rn", "-f", "inet6"]);
        let baseline = read("ifconfig", &["-l"]);
        let baseline: Vec<_> = baseline.split_whitespace().collect();
        assert!(
            !baseline.contains(&"utun11"),
            "fixture expects a free utun11"
        );
        let (v6, v4): (Vec<_>, Vec<_>) = AIR_ROUTES.lines().partition(|p| p.contains(':'));
        let links = format!("{real_links}\n{TUN}");
        let routes4 = format!("{real_v4}\n{}", rows(v4));
        let routes6 = format!("{real_v6}\n{}", rows(v6));
        let state = evidence(&links, &routes4, &routes6, &baseline);
        if !state.confirmed() {
            let candidate = &state.interfaces[0];
            assert!(!candidate.route_conflicts.is_empty());
            assert!(
                candidate
                    .route_conflicts
                    .iter()
                    .all(|c| c.interfaces.iter().all(|iface| iface.starts_with("feth"))),
                "unexpected foreign interface"
            );
            // Keep the captured table intact. Overlay more specific synthetic
            // TUN routes only for the observed competitors to test recovery.
            let mut repaired = routes4;
            for conflict in &candidate.route_conflicts {
                let (address, length) = conflict.cidr.split_once('/').unwrap();
                let address = u32::from(address.parse::<Ipv4Addr>().unwrap());
                let length: u32 = length.parse().unwrap();
                assert!(length < 32);
                repaired.push_str(&rows([
                    format!("{}/{}", Ipv4Addr::from(address), length + 1),
                    format!(
                        "{}/{}",
                        Ipv4Addr::from(address | (1 << (31 - length))),
                        length + 1
                    ),
                ]));
            }
            assert!(evidence(&links, &repaired, &routes6, &baseline).confirmed());
            println!("Original replay rejected the active virtual feth; overlay coverage restored confirmation.");
        } else {
            println!("Original replay confirmed both families with the current physical LAN.");
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn item80_darwin_route_event_wakes_the_observer() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::Duration;
        let (sender, reader) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let fd = OwnedFd::from(reader);
        // SAFETY: AsyncFd owns the still-open descriptor for its lifetime.
        let socket = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE)
        }
        .unwrap();
        let mut events = RouteEvents {
            socket: Some(socket),
        };
        sender.send(&[0, 0, 0, libc::RTM_ADD as u8]).unwrap();
        tokio::time::timeout(Duration::from_secs(1), events.changed())
            .await
            .unwrap();
    }

    #[test]
    fn item80_baseline_bad_flags_and_gateway_cannot_attest_routes() {
        let full4 = rows(["0/1", "128/1"]);
        let full6 = rows(V6_HALVES);
        assert!(evidence(TUN, &full4, &full6, &[]).confirmed());
        let same = evidence(TUN, &full4, &full6, &["utun11"]);
        assert!(same.interfaces[0].in_baseline);
        assert!(!same.confirmed());
        for flags in ["NOTUP,RUNNING", "UP", "RUNNING"] {
            let ifconfig = TUN.replace("UP,POINTOPOINT,RUNNING,MULTICAST", flags);
            let state = evidence(&ifconfig, &full4, &full6, &[]);
            assert!(!state.confirmed());
            assert!(!state.interfaces[0].active);
        }
        // A valid static singleton completes coverage; a 0/1 string with
        // the host flag cannot be used as a half-default.
        let host = u128::from(u32::from(Ipv4Addr::new(1, 1, 1, 1)));
        let mut complement = Vec::new();
        append_cidrs(0, host - 1, 32, &mut complement);
        append_cidrs(host + 1, u128::from(u32::MAX), 32, &mut complement);
        let before = rows(complement);
        assert_eq!(macos_coverage(&before, "utun11", false), ["1.1.1.1/32"]);
        let with_host = format!("{before}1.1.1.1 link#24 UHS utun11\n");
        assert!(evidence(TUN, &with_host, &full6, &[]).confirmed());
        for bad in [
            "default utun11 UGSc en0",
            "default 192.0.2.1 UGScI utun11",
            "default 192.0.2.1 UBR utun11",
            "default 192.0.2.1 G utun11",
            "default 192.0.2.1 UGHS utun11",
        ] {
            assert!(!evidence(TUN, bad, &full6, &[]).confirmed(), "{bad}");
        }
        assert!(!evidence(
            &TUN.replace("fdfe:dcba:9876::1", "fe80::1"),
            &full4,
            &full6,
            &[]
        )
        .confirmed());
    }
}
