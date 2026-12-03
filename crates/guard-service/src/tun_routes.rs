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
        }
        result
    }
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

/// Report the smallest exact CIDR partition of destinations not covered by this
/// interface or explicitly excepted by the product.
pub(crate) fn missing_routes<'a>(
    prefixes: impl IntoIterator<Item = &'a str>,
    v6: bool,
    darwin: bool,
) -> Vec<String> {
    let mut covered: Vec<_> = prefixes
        .into_iter()
        .chain(TAILSCALE_ROUTE_EXCLUSIONS)
        .filter_map(|p| prefix_range(p, v6))
        .collect();
    // RFC 1122's "this network" range is absent from the pinned Darwin default.
    if darwin && !v6 {
        covered.push(Range(0, 0x00ff_ffff));
    }
    covered.sort_unstable();
    let maximum = if v6 { u128::MAX } else { u32::MAX as u128 };
    let bits = if v6 { 128 } else { 32 };
    let mut missing = Vec::new();
    let mut next = 0;
    for Range(start, end) in covered {
        if end < next {
            continue;
        }
        if start > next {
            append_cidrs(next, start - 1, bits, &mut missing);
        }
        if end == maximum {
            return missing;
        }
        next = end + 1;
    }
    append_cidrs(next, maximum, bits, &mut missing);
    missing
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
    pub interface: &'a str,
}

impl MacosRoute<'_> {
    pub(crate) fn usable(&self) -> bool {
        self.flags.contains('U') && !self.flags.contains(['R', 'B', 'I', 'L', 'W', 'X', 'Y'])
    }
}

pub(crate) fn macos_routes(text: &str) -> impl Iterator<Item = MacosRoute<'_>> {
    text.lines().filter_map(|line| {
        let mut columns = line.split_ascii_whitespace();
        let destination = columns.next()?;
        let _gateway = columns.next()?;
        let flags = columns.next()?;
        let interface = columns.next()?;
        Some(MacosRoute {
            destination,
            flags,
            interface,
        })
    })
}

pub(crate) fn macos_coverage(text: &str, interface: &str, v6: bool) -> Vec<String> {
    let prefixes: Vec<_> = macos_routes(text)
        .filter(|row| row.interface == interface && row.usable())
        .filter_map(|row| {
            if row.flags.contains('H') {
                // Darwin omits the mask for host routes. Admit a single address
                // only, never a malformed host route claiming default coverage.
                let (address, length) = row
                    .destination
                    .split_once('/')
                    .map_or((row.destination, None), |(address, length)| {
                        (address, Some(length))
                    });
                let ip: IpAddr = address.parse().ok()?;
                let host_length = if v6 { "128" } else { "32" };
                if ip.is_ipv6() != v6 || length.is_some_and(|length| length != host_length) {
                    return None;
                }
                Some(format!("{ip}/{host_length}"))
            } else {
                macos_prefix(row.destination, v6)
            }
        })
        .collect();
    missing_routes(prefixes.iter().map(String::as_str), v6, true)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TunCancellation {
    pub shutting_down: bool,
    pub revision: u64,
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
            if *dropped != "64/2" {
                assert_eq!(*missing, vec![macos_prefix(dropped, false).unwrap()]);
            } else {
                assert_eq!(missing.first().unwrap(), "64.0.0.0/3");
                assert_eq!(missing.last().unwrap(), "112.0.0.0/4");
                assert!(!missing.iter().any(|p| p == "100.64.0.0/10"));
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
        assert_eq!(state.interfaces[0].missing_ipv6, ["::/1"]);
        for bad in [rows(["128.0/1"]), rows(["198.18/15"])] {
            assert!(!evidence(TUN, &bad, &rows(V6_HALVES), &[]).confirmed());
        }
        assert!(!evidence(TUN, &rows(DARWIN_DEFAULT), "", &[]).confirmed());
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
        let before = rows(missing_routes(["1.1.1.1/32"], false, true));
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
