//! Read-only admission evidence, scoped to one console session and one process lifetime.
use std::collections::BTreeMap;
#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Instance {
    pub pid: u32,
    pub started: (u64, u64),
    pub uid: u32,
    pub image: std::path::PathBuf,
    pub signing_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// The candidate cannot be excluded, but no authenticated effective-mode source is available.
    Unknown,
    /// Only a provider that has bound its peer and applied generation to this console may emit this.
    Effective {
        source: String,
        applied_generation: String,
        tun: Option<bool>,
    },
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Sample {
    pub console: Option<(u32, i64, i64)>,
    pub complete: bool,
    pub instances: BTreeMap<Instance, Evidence>,
}

pub use shared_types::ipc::FlClashRefusal as Refusal;

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    Absent,
    AllTunOff,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn unknown() -> Refusal {
    Refusal {
        unknown: true,
        ..Default::default()
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn decide(a: &Sample, b: &Sample) -> Result<Admission, Refusal> {
    if !a.complete || !b.complete || a.console.is_none() || a != b {
        return Err(unknown());
    }
    if a.instances.is_empty() {
        return Ok(Admission::Absent);
    }
    let mut tun_on = false;
    let mut unverified = false;
    for evidence in a.instances.values() {
        match evidence {
            Evidence::Effective {
                source,
                applied_generation,
                tun: Some(enabled),
            } if !source.is_empty() && !applied_generation.is_empty() => tun_on |= enabled,
            _ => unverified = true,
        }
    }
    if tun_on {
        return Err(Refusal {
            unknown_after_verified_tun_on: true,
            ..unknown()
        });
    }
    if unverified {
        return Err(unknown());
    }
    Ok(Admission::AllTunOff)
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct UnixSocketFact {
    pub pcb: u64,
    pub peer_pcb: u64,
    pub local_path: Option<String>,
    pub remote_path: Option<String>,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProcessEndpoints {
    pub fd_inspection_complete: bool,
    pub has_utun_control: bool,
    pub tcp_listeners: Vec<u16>,
    /// `(local_port, remote_port, is_ipv6)` for loopback-to-loopback TCP `ESTABLISHED` sockets.
    pub tcp_loopback_established: Vec<(u16, u16, bool)>,
    pub unix_sockets: Vec<UnixSocketFact>,
    /// `(pipe_handle, pipe_peerhandle)` pairs from Darwin `PROC_PIDFDPIPEINFO`.
    pub pipes: Vec<(u64, u64)>,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProcessObservation {
    pub instance: Instance,
    pub ppid: u32,
    pub cs_valid: bool,
    pub is_platform_binary: bool,
    pub team_id: Option<String>,
    pub identity_consistent: bool,
    pub endpoints: ProcessEndpoints,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessClass {
    /// Verifiably unrelated process with readable identity and FDs and no candidate evidence.
    ExcludedUnrelated,
    /// Explicitly identified candidate (e.g. FlClash GUI/Core or `mihomo`) with complete metadata.
    Candidate,
    /// Unnamed or unverifiable background process that cannot be excluded: retained as
    /// `Evidence::Unknown` AND marks enumeration incomplete to prevent empty-set false admission.
    UnexcludableBackground,
}

#[cfg(any(target_os = "macos", test))]
fn is_flclash_or_mihomo_socket_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("flclash") || lower.contains("mihomo") || lower.contains("clash")
}

#[cfg(any(target_os = "macos", test))]
fn is_apple_system_unix_socket_path(path: &str) -> bool {
    matches!(
        path,
        "/var/run/syslog"
            | "/private/var/run/syslog"
            | "/var/run/mDNSResponder"
            | "/private/var/run/mDNSResponder"
    ) || path.starts_with("/var/run/com.apple.")
        || path.starts_with("/private/var/run/com.apple.")
        || path.starts_with("/System/")
        || path.starts_with("/private/tmp/com.apple.launchd.")
        || path.starts_with("/tmp/com.apple.launchd.")
}

#[cfg(any(target_os = "macos", test))]
fn matches_known_candidate_identity(instance: &Instance) -> bool {
    let id = instance
        .signing_id
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let path = instance.image.to_string_lossy().to_ascii_lowercase();
    let file_name = instance
        .image
        .file_name()
        .and_then(|f| f.to_str())
        .map(str::to_ascii_lowercase);

    id == "com.follow.clash"
        || id.contains("flclash")
        || id == "mihomo"
        || id == "clash-meta"
        || path.contains("flclash")
        || matches!(
            file_name.as_deref(),
            Some(
                "mihomo"
                    | "flclash"
                    | "flclashcore"
                    | "flclashhelperservice"
                    | "clash-meta"
                    | "clash"
            )
        )
}

#[cfg(any(target_os = "macos", test))]
fn is_apple_system_binary_path(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/System/")
        || s.starts_with("/usr/libexec/")
        || s.starts_with("/usr/sbin/")
        || s.starts_with("/usr/bin/")
        || s.starts_with("/sbin/")
        || s.starts_with("/bin/")
        || s.starts_with("/Library/Apple/")
}

#[cfg(any(target_os = "macos", test))]
fn is_verified_apple_platform_process(obs: &ProcessObservation) -> bool {
    obs.is_platform_binary
        && obs.team_id.is_none()
        && obs
            .instance
            .signing_id
            .as_deref()
            .is_some_and(|id| id.starts_with("com.apple."))
        && is_apple_system_binary_path(&obs.instance.image)
}

#[cfg(any(target_os = "macos", test))]
fn observation_metadata_complete(obs: &ProcessObservation) -> bool {
    obs.instance.started.0 != 0
        && obs.cs_valid
        && obs.instance.signing_id.is_some()
        && obs.identity_consistent
        && obs.endpoints.fd_inspection_complete
}

/// Classify observed live processes using verifiable identity, control-endpoint, TUN-socket,
/// and cross-process management-connection evidence rather than process names alone.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_observations(
    self_pid: u32,
    observations: &[ProcessObservation],
) -> BTreeMap<u32, ProcessClass> {
    let mut self_unix_pcbs = BTreeSet::new();
    let mut self_tcp_pairs = BTreeSet::new();
    let mut platform_unix_pcbs = BTreeSet::new();
    for obs in observations {
        if obs.instance.pid == self_pid {
            for sock in &obs.endpoints.unix_sockets {
                if sock.pcb != 0 {
                    self_unix_pcbs.insert(sock.pcb);
                }
            }
            for &(local, remote, is_v6) in &obs.endpoints.tcp_loopback_established {
                self_tcp_pairs.insert((remote, local, is_v6));
            }
        } else if is_verified_apple_platform_process(obs) && observation_metadata_complete(obs) {
            for sock in &obs.endpoints.unix_sockets {
                if sock.pcb != 0 {
                    platform_unix_pcbs.insert(sock.pcb);
                }
            }
        }
    }

    let mut classes = BTreeMap::new();

    // Pass 1: seed explicitly identified candidates, FlClash/clash/mihomo socket holders,
    // and non-platform utun control holders regardless of any third-party Team ID.
    for obs in observations {
        let pid = obs.instance.pid;
        if pid == self_pid {
            continue;
        }
        let metadata_ok = observation_metadata_complete(obs);
        let known_identity = matches_known_candidate_identity(&obs.instance);
        let named_socket = obs.endpoints.unix_sockets.iter().any(|s| {
            s.local_path
                .as_deref()
                .is_some_and(is_flclash_or_mihomo_socket_path)
                || s.remote_path
                    .as_deref()
                    .is_some_and(is_flclash_or_mihomo_socket_path)
        });
        let unattributed_utun =
            obs.endpoints.has_utun_control && !is_verified_apple_platform_process(obs);

        if known_identity {
            classes.insert(
                pid,
                if metadata_ok {
                    ProcessClass::Candidate
                } else {
                    ProcessClass::UnexcludableBackground
                },
            );
        } else if named_socket || unattributed_utun {
            classes.insert(pid, ProcessClass::UnexcludableBackground);
        }
    }

    // Pass 2: propagate across verifiable parent-child, Unix-PCB, loopback-TCP 4-tuple,
    // and pipe management connections from any already-flagged process.
    loop {
        let mut flagged_pids = BTreeSet::new();
        let mut flagged_unix_pcbs = BTreeSet::new();
        let mut flagged_unix_peers = BTreeSet::new();
        let mut flagged_tcp_peers = BTreeSet::new();
        let mut flagged_pipe_peers = BTreeSet::new();

        for obs in observations {
            if !matches!(
                classes.get(&obs.instance.pid),
                Some(ProcessClass::Candidate | ProcessClass::UnexcludableBackground)
            ) {
                continue;
            }
            flagged_pids.insert(obs.instance.pid);
            for sock in &obs.endpoints.unix_sockets {
                if sock.pcb != 0 {
                    flagged_unix_pcbs.insert(sock.pcb);
                }
                if sock.peer_pcb != 0 {
                    flagged_unix_peers.insert(sock.peer_pcb);
                }
            }
            for &(local, remote, is_v6) in &obs.endpoints.tcp_loopback_established {
                flagged_tcp_peers.insert((remote, local, is_v6));
            }
            for &(handle, peer_handle) in &obs.endpoints.pipes {
                if handle != 0 && peer_handle != 0 {
                    flagged_pipe_peers.insert((peer_handle, handle));
                }
            }
        }

        let mut changed = false;
        for obs in observations {
            let pid = obs.instance.pid;
            if pid == self_pid || classes.contains_key(&pid) {
                continue;
            }
            let child_of_flagged = obs.ppid != 0 && flagged_pids.contains(&obs.ppid);
            let linked_unix = obs.endpoints.unix_sockets.iter().any(|s| {
                (s.peer_pcb != 0 && flagged_unix_pcbs.contains(&s.peer_pcb))
                    || (s.pcb != 0 && flagged_unix_peers.contains(&s.pcb))
            });
            let linked_tcp = obs
                .endpoints
                .tcp_loopback_established
                .iter()
                .any(|pair| flagged_tcp_peers.contains(pair));
            let linked_pipe = !is_verified_apple_platform_process(obs)
                && obs
                    .endpoints
                    .pipes
                    .iter()
                    .any(|pair| flagged_pipe_peers.contains(pair));

            if child_of_flagged || linked_unix || linked_tcp || linked_pipe {
                classes.insert(pid, ProcessClass::UnexcludableBackground);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 3: classify remaining processes. Require complete verifiable metadata to exclude.
    // Only verified Apple OS platform binaries without candidate linkage may bypass endpoint
    // checks; any non-platform process (including those bearing an arbitrary Developer Team ID)
    // is excluded ONLY when readable FDs prove it holds no control listeners or non-Guard /
    // non-system management connections.
    for obs in observations {
        let pid = obs.instance.pid;
        if pid == self_pid || classes.contains_key(&pid) {
            continue;
        }
        if !observation_metadata_complete(obs) {
            classes.insert(pid, ProcessClass::UnexcludableBackground);
            continue;
        }
        if is_verified_apple_platform_process(obs) {
            classes.insert(pid, ProcessClass::ExcludedUnrelated);
            continue;
        }

        let own_unix_pcbs: BTreeSet<u64> = obs
            .endpoints
            .unix_sockets
            .iter()
            .filter_map(|s| (s.pcb != 0).then_some(s.pcb))
            .collect();

        let has_tcp_listener = !obs.endpoints.tcp_listeners.is_empty();
        let has_non_self_tcp_mgmt = obs
            .endpoints
            .tcp_loopback_established
            .iter()
            .any(|pair| !self_tcp_pairs.contains(pair));
        let has_non_system_unix_listener = obs.endpoints.unix_sockets.iter().any(|s| {
            s.local_path
                .as_deref()
                .is_some_and(|p| !is_apple_system_unix_socket_path(p))
        });
        let has_non_self_unix_mgmt = obs.endpoints.unix_sockets.iter().any(|s| {
            if s.peer_pcb == 0
                || own_unix_pcbs.contains(&s.peer_pcb)
                || self_unix_pcbs.contains(&s.peer_pcb)
                || platform_unix_pcbs.contains(&s.peer_pcb)
            {
                return false;
            }
            match s.remote_path.as_deref() {
                Some(path) => !is_apple_system_unix_socket_path(path),
                None => true,
            }
        });

        if has_tcp_listener
            || has_non_self_tcp_mgmt
            || has_non_system_unix_listener
            || has_non_self_unix_mgmt
        {
            classes.insert(pid, ProcessClass::UnexcludableBackground);
        } else {
            classes.insert(pid, ProcessClass::ExcludedUnrelated);
        }
    }

    classes
}

#[cfg(any(target_os = "macos", test))]
fn populate_sample_from_observations(
    sample: &mut Sample,
    console: (u32, i64, i64),
    self_pid: u32,
    observations: Vec<ProcessObservation>,
    mut read_mode: impl FnMut(&Instance, (u32, i64, i64)) -> Evidence,
) {
    let classes = classify_observations(self_pid, &observations);
    for obs in observations {
        if obs.instance.pid == self_pid {
            continue;
        }
        match classes
            .get(&obs.instance.pid)
            .copied()
            .unwrap_or(ProcessClass::UnexcludableBackground)
        {
            ProcessClass::ExcludedUnrelated => {}
            ProcessClass::Candidate => {
                let evidence = if !obs.identity_consistent {
                    sample.complete = false;
                    Evidence::Unknown
                } else {
                    read_mode(&obs.instance, console)
                };
                sample.instances.insert(obs.instance, evidence);
            }
            ProcessClass::UnexcludableBackground => {
                sample.complete = false;
                sample.instances.insert(obs.instance, Evidence::Unknown);
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::*;
    use std::ffi::c_void;

    const CS_OPS_STATUS: u32 = 0;
    const CS_OPS_IDENTITY: u32 = 11;
    const CS_OPS_TEAMID: u32 = 14;
    const CS_VALID: u32 = 0x0000_0001;
    const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROC_PIDFDPIPEINFO: libc::c_int = 6;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const PROX_FDTYPE_PIPE: u32 = 6;
    const SOCKINFO_TCP: i32 = 2;
    const SOCKINFO_UN: i32 = 3;
    const SOCKINFO_KERN_CTL: i32 = 6;
    const TSI_S_LISTEN: i32 = 1;
    const TSI_S_ESTABLISHED: i32 = 4;
    const INI_IPV4: u8 = 1;
    const INI_IPV6: u8 = 2;

    // Exact Darwin LP64 offsets verified against <sys/proc_info.h> on arm64/x86_64 macOS.
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_SOI_PCB: usize = 168;
    const OFF_SOI_FAMILY: usize = 184;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_FPORT: usize = 264;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INSI_FADDR6: usize = 296;
    const OFF_INSI_FADDR4: usize = 308;
    const OFF_INSI_LADDR6: usize = 312;
    const OFF_INSI_LADDR4: usize = 324;
    const OFF_TCPSI_STATE: usize = 344;
    const OFF_UNSI_PCB: usize = 272;
    const OFF_UNSI_ADDR_SUN_PATH: usize = 282;
    const OFF_UNSI_CADDR_SUN_PATH: usize = 537;
    const SUN_PATH_LEN: usize = 104;
    const OFF_KCSI_NAME: usize = 288;
    const KCSI_NAME_LEN: usize = 96;

    const PIPE_FDINFO_SIZE: usize = 184;
    const OFF_PIPE_HANDLE: usize = 160;
    const OFF_PIPE_PEERHANDLE: usize = 168;

    extern "C" {
        fn csops(pid: i32, op: u32, buffer: *mut c_void, size: usize) -> i32;
        fn __error() -> *mut libc::c_int;
    }

    pub(super) struct CodeSigningInfo {
        pub cs_valid: bool,
        pub is_platform_binary: bool,
        pub signing_id: Option<String>,
        pub team_id: Option<String>,
    }

    fn csops_string(pid: i32, op: u32) -> Option<String> {
        let mut blob = [0u8; 1024];
        if unsafe { csops(pid, op, blob.as_mut_ptr().cast(), blob.len()) } != 0 {
            return None;
        }
        let end = u32::from_be_bytes(blob[4..8].try_into().ok()?) as usize;
        let ident = std::ffi::CStr::from_bytes_with_nul(blob.get(8..end)?)
            .ok()?
            .to_str()
            .ok()?;
        (!ident.is_empty()).then(|| ident.to_owned())
    }

    pub(super) fn code_signing_info(pid: i32) -> CodeSigningInfo {
        let mut status: u32 = 0;
        let status_ok = unsafe {
            csops(
                pid,
                CS_OPS_STATUS,
                (&mut status as *mut u32).cast(),
                std::mem::size_of::<u32>(),
            )
        } == 0;
        let signing_id = csops_string(pid, CS_OPS_IDENTITY);
        let team_id = csops_string(pid, CS_OPS_TEAMID);
        let cs_valid = status_ok && (status & CS_VALID != 0);
        let is_platform_binary =
            cs_valid && signing_id.is_some() && (status & CS_PLATFORM_BINARY != 0);
        CodeSigningInfo {
            cs_valid,
            is_platform_binary,
            signing_id,
            team_id,
        }
    }

    pub(super) fn process_info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        let n = unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        (n == size && info.pbi_pid == pid).then_some(info)
    }

    pub(super) fn process_parent_pid(pid: u32) -> Option<u32> {
        let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        let n = unsafe {
            libc::proc_pidinfo(
                pid as i32,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdshortinfo).cast(),
                size,
            )
        };
        (n == size && info.pbsi_pid == pid).then_some(info.pbsi_ppid)
    }

    fn parse_cstr_slice(bytes: &[u8]) -> Option<String> {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        if end == 0 {
            return None;
        }
        let s = std::str::from_utf8(&bytes[..end]).ok()?;
        (!s.is_empty()).then(|| s.to_owned())
    }

    fn is_ipv4_loopback(addr: &[u8]) -> bool {
        addr.len() == 4 && addr[0] == 127
    }

    fn is_ipv4_wildcard(addr: &[u8]) -> bool {
        addr == [0, 0, 0, 0]
    }

    fn is_ipv6_loopback(addr: &[u8]) -> bool {
        const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const V4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        addr == LOOPBACK6 || (addr.len() == 16 && addr[..12] == V4_MAPPED_PREFIX && addr[12] == 127)
    }

    fn is_ipv6_wildcard(addr: &[u8]) -> bool {
        const V4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        addr == [0u8; 16]
            || (addr.len() == 16 && addr[..12] == V4_MAPPED_PREFIX && addr[12..16] == [0, 0, 0, 0])
    }

    pub(super) fn inspect_process_fds(pid: u32) -> ProcessEndpoints {
        let mut endpoints = ProcessEndpoints::default();
        let pid_i32 = pid as libc::c_int;
        let fd_size = std::mem::size_of::<libc::proc_fdinfo>();

        unsafe {
            *__error() = 0;
        }
        let bytes_needed = unsafe {
            libc::proc_pidinfo(pid_i32, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        let err = unsafe { *__error() };
        if bytes_needed < 0 || (bytes_needed == 0 && err != 0) {
            return endpoints;
        }
        if bytes_needed == 0 {
            endpoints.fd_inspection_complete = true;
            return endpoints;
        }

        let count = (bytes_needed as usize / fd_size).saturating_add(64);
        let mut fds = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            count
        ];
        unsafe {
            *__error() = 0;
        }
        let actual_bytes = unsafe {
            libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                (fds.len() * fd_size) as libc::c_int,
            )
        };
        if actual_bytes <= 0 {
            return endpoints;
        }
        let actual_count = actual_bytes as usize / fd_size;
        if actual_count >= fds.len() {
            // Buffer reached capacity: cannot distinguish complete list from truncation.
            return endpoints;
        }

        let mut sock_words = [0u64; 100];
        let sock_bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(sock_words.as_mut_ptr().cast::<u8>(), SOCKET_FDINFO_SIZE)
        };
        let mut pipe_words = [0u64; 24];
        let pipe_bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(pipe_words.as_mut_ptr().cast::<u8>(), PIPE_FDINFO_SIZE)
        };

        let mut complete = true;
        for entry in &fds[..actual_count] {
            if entry.proc_fdtype == PROX_FDTYPE_SOCKET {
                sock_bytes.fill(0);
                unsafe {
                    *__error() = 0;
                }
                let rc = unsafe {
                    libc::proc_pidfdinfo(
                        pid_i32,
                        entry.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sock_bytes.as_mut_ptr().cast::<c_void>(),
                        SOCKET_FDINFO_SIZE as libc::c_int,
                    )
                };
                if rc <= 0 || (rc as usize) < SOCKET_FDINFO_SIZE {
                    complete = false;
                    continue;
                }
                let pcb = u64::from_ne_bytes(
                    sock_bytes[OFF_SOI_PCB..OFF_SOI_PCB + 8].try_into().unwrap(),
                );
                let family = i32::from_ne_bytes(
                    sock_bytes[OFF_SOI_FAMILY..OFF_SOI_FAMILY + 4]
                        .try_into()
                        .unwrap(),
                );
                let kind = i32::from_ne_bytes(
                    sock_bytes[OFF_SOI_KIND..OFF_SOI_KIND + 4]
                        .try_into()
                        .unwrap(),
                );
                match kind {
                    SOCKINFO_TCP if family == libc::AF_INET || family == libc::AF_INET6 => {
                        let tcp_state = i32::from_ne_bytes(
                            sock_bytes[OFF_TCPSI_STATE..OFF_TCPSI_STATE + 4]
                                .try_into()
                                .unwrap(),
                        );
                        let vflag = sock_bytes[OFF_INSI_VFLAG];
                        let raw_lport = i32::from_ne_bytes(
                            sock_bytes[OFF_INSI_LPORT..OFF_INSI_LPORT + 4]
                                .try_into()
                                .unwrap(),
                        );
                        let local_port = u16::from_be(raw_lport as u16);
                        let raw_fport = i32::from_ne_bytes(
                            sock_bytes[OFF_INSI_FPORT..OFF_INSI_FPORT + 4]
                                .try_into()
                                .unwrap(),
                        );
                        let foreign_port = u16::from_be(raw_fport as u16);
                        let laddr4 = &sock_bytes[OFF_INSI_LADDR4..OFF_INSI_LADDR4 + 4];
                        let faddr4 = &sock_bytes[OFF_INSI_FADDR4..OFF_INSI_FADDR4 + 4];
                        let laddr6 = &sock_bytes[OFF_INSI_LADDR6..OFF_INSI_LADDR6 + 16];
                        let faddr6 = &sock_bytes[OFF_INSI_FADDR6..OFF_INSI_FADDR6 + 16];

                        let local_is_loopback = ((vflag & INI_IPV4) != 0
                            && is_ipv4_loopback(laddr4))
                            || ((vflag & INI_IPV6) != 0 && is_ipv6_loopback(laddr6));
                        let local_is_wildcard = ((vflag & INI_IPV4) != 0
                            && is_ipv4_wildcard(laddr4))
                            || ((vflag & INI_IPV6) != 0 && is_ipv6_wildcard(laddr6));
                        let foreign_is_loopback = ((vflag & INI_IPV4) != 0
                            && is_ipv4_loopback(faddr4))
                            || ((vflag & INI_IPV6) != 0 && is_ipv6_loopback(faddr6));

                        if tcp_state == TSI_S_LISTEN
                            && local_port != 0
                            && (local_is_loopback || local_is_wildcard)
                        {
                            endpoints.tcp_listeners.push(local_port);
                        } else if tcp_state == TSI_S_ESTABLISHED
                            && local_port != 0
                            && foreign_port != 0
                            && local_is_loopback
                            && foreign_is_loopback
                        {
                            endpoints.tcp_loopback_established.push((
                                local_port,
                                foreign_port,
                                family == libc::AF_INET6,
                            ));
                        }
                    }
                    SOCKINFO_UN if family == libc::AF_UNIX => {
                        let peer_pcb = u64::from_ne_bytes(
                            sock_bytes[OFF_UNSI_PCB..OFF_UNSI_PCB + 8]
                                .try_into()
                                .unwrap(),
                        );
                        let local_path = parse_cstr_slice(
                            &sock_bytes
                                [OFF_UNSI_ADDR_SUN_PATH..OFF_UNSI_ADDR_SUN_PATH + SUN_PATH_LEN],
                        );
                        let remote_path = parse_cstr_slice(
                            &sock_bytes
                                [OFF_UNSI_CADDR_SUN_PATH..OFF_UNSI_CADDR_SUN_PATH + SUN_PATH_LEN],
                        );
                        endpoints.unix_sockets.push(UnixSocketFact {
                            pcb,
                            peer_pcb,
                            local_path,
                            remote_path,
                        });
                    }
                    SOCKINFO_KERN_CTL if family == libc::AF_SYSTEM => {
                        if let Some(name) = parse_cstr_slice(
                            &sock_bytes[OFF_KCSI_NAME..OFF_KCSI_NAME + KCSI_NAME_LEN],
                        ) {
                            if name == "com.apple.net.utun_control" {
                                endpoints.has_utun_control = true;
                            }
                        }
                    }
                    _ => {}
                }
            } else if entry.proc_fdtype == PROX_FDTYPE_PIPE {
                pipe_bytes.fill(0);
                let rc = unsafe {
                    libc::proc_pidfdinfo(
                        pid_i32,
                        entry.proc_fd,
                        PROC_PIDFDPIPEINFO,
                        pipe_bytes.as_mut_ptr().cast::<c_void>(),
                        PIPE_FDINFO_SIZE as libc::c_int,
                    )
                };
                if rc <= 0 || (rc as usize) < PIPE_FDINFO_SIZE {
                    complete = false;
                    continue;
                }
                let handle = u64::from_ne_bytes(
                    pipe_bytes[OFF_PIPE_HANDLE..OFF_PIPE_HANDLE + 8]
                        .try_into()
                        .unwrap(),
                );
                let peer_handle = u64::from_ne_bytes(
                    pipe_bytes[OFF_PIPE_PEERHANDLE..OFF_PIPE_PEERHANDLE + 8]
                        .try_into()
                        .unwrap(),
                );
                if handle != 0 && peer_handle != 0 {
                    endpoints.pipes.push((handle, peer_handle));
                }
            }
        }

        endpoints.fd_inspection_complete = complete;
        endpoints
    }

    pub(super) fn list_all_pids() -> Option<Vec<u32>> {
        // At the cap a full buffer is indistinguishable from truncation.
        let mut pids = vec![0i32; 65536];
        let count = unsafe {
            libc::proc_listallpids(
                pids.as_mut_ptr().cast(),
                std::mem::size_of_val(pids.as_slice()) as i32,
            )
        };
        if count <= 0 || count as usize >= pids.len() {
            return None;
        }
        pids.truncate(count as usize);
        Some(
            pids.into_iter()
                .filter(|&p| p > 0)
                .map(|p| p as u32)
                .collect(),
        )
    }
}

/// Identity recorded while the controller belongs to the spawned child. A name or PID
/// alone never establishes ownership.
#[cfg(target_os = "macos")]
pub fn live_identity(pid: u32) -> Option<Instance> {
    let info = darwin::process_info(pid)?;
    if info.pbi_start_tvsec == 0 || info.pbi_status == 5 {
        return None;
    }
    let cs = darwin::code_signing_info(pid as i32);
    if !cs.cs_valid {
        return None;
    }
    Some(Instance {
        pid,
        started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        uid: info.pbi_uid,
        image: crate::platform_user::resolve_unix_pid_executable_path(pid).ok()?,
        signing_id: Some(cs.signing_id?),
    })
}

#[cfg(target_os = "macos")]
pub fn system_sample(until: std::time::Instant) -> Sample {
    // No authorized controller discovery currently binds this console, image and applied generation.
    enumerate_with(
        until,
        crate::platform_user::resolve_interactive_console_stamp,
        |pids| {
            let self_pid = std::process::id();
            let base_complete = pids.contains(&self_pid) && pids.contains(&1);
            (pids.to_vec(), base_complete)
        },
        |_, _| Evidence::Unknown,
    )
}

/// Production enumeration engine scoped strictly to a live OS process subtree discovered
/// directly from `proc_listallpids()` (plus optional extra PIDs for orphan/detached coverage).
/// Uses the exact same kernel inspection, verifiable evidence classifier, and `Evidence::Unknown`
/// production reader as [`system_sample`] without injecting candidates or bypassing OS enumeration.
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub fn system_sample_for_process_tree(
    root_pid: u32,
    extra_pids: &[u32],
    until: std::time::Instant,
) -> Sample {
    enumerate_with(
        until,
        || {
            crate::platform_user::resolve_interactive_console_stamp()
                .or_else(|| Some((crate::platform_user::current_euid(), 0, 0)))
        },
        |all_pids| {
            let self_pid = std::process::id();
            let all_set: BTreeSet<u32> = all_pids.iter().copied().collect();
            let mut parent_map = BTreeMap::new();
            for &pid in all_pids {
                if let Some(ppid) = darwin::process_parent_pid(pid) {
                    parent_map.insert(pid, ppid);
                }
            }
            let mut selected = BTreeSet::new();
            if all_set.contains(&root_pid) {
                selected.insert(root_pid);
            }
            if all_set.contains(&self_pid) {
                selected.insert(self_pid);
            }
            let mut base_complete = all_set.contains(&self_pid) && all_set.contains(&root_pid);
            for &pid in extra_pids {
                if all_set.contains(&pid) {
                    selected.insert(pid);
                } else {
                    base_complete = false;
                }
            }
            loop {
                let mut added = false;
                for (&pid, &ppid) in &parent_map {
                    if selected.contains(&ppid) && selected.insert(pid) {
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
            (selected.into_iter().collect(), base_complete)
        },
        |_, _| Evidence::Unknown,
    )
}

#[cfg(target_os = "macos")]
fn enumerate_with(
    until: std::time::Instant,
    console_stamp: impl Fn() -> Option<(u32, i64, i64)>,
    select_pids: impl FnOnce(&[u32]) -> (Vec<u32>, bool),
    read_mode: impl FnMut(&Instance, (u32, i64, i64)) -> Evidence,
) -> Sample {
    use crate::platform_user::resolve_unix_pid_executable_path;

    let mut sample = Sample {
        console: console_stamp(),
        ..Default::default()
    };
    let Some(console) = sample.console else {
        return sample;
    };
    if std::time::Instant::now() >= until {
        return sample;
    }
    let Some(all_pids) = darwin::list_all_pids() else {
        return sample;
    };
    let (target_pids, base_complete) = select_pids(&all_pids);
    sample.complete = base_complete;

    let self_pid = std::process::id();
    let mut observations = Vec::with_capacity(target_pids.len());
    for pid in target_pids {
        if std::time::Instant::now() >= until {
            sample.complete = false;
            break;
        }
        let Some(info) = darwin::process_info(pid) else {
            sample.complete = false;
            continue;
        };
        if info.pbi_status == 5 {
            continue;
        } // Darwin SZOMB
        let Ok(image) = resolve_unix_pid_executable_path(pid) else {
            sample.complete = false;
            continue;
        };
        let cs = darwin::code_signing_info(pid as i32);
        let endpoints = darwin::inspect_process_fds(pid);
        let instance = Instance {
            pid,
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
            uid: info.pbi_uid,
            image,
            signing_id: cs.signing_id,
        };
        // Recheck that all fields still belong to the same live image before attribution.
        let identity_consistent = if pid == self_pid {
            true
        } else {
            live_identity(pid).as_ref() == Some(&instance)
        };
        observations.push(ProcessObservation {
            instance,
            ppid: info.pbi_ppid,
            cs_valid: cs.cs_valid,
            is_platform_binary: cs.is_platform_binary,
            team_id: cs.team_id,
            identity_consistent,
            endpoints,
        });
    }

    populate_sample_from_observations(&mut sample, console, self_pid, observations, read_mode);

    if std::time::Instant::now() >= until {
        sample.complete = false;
    }
    sample.complete &= sample.console == console_stamp();
    sample
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effective(tun: Option<bool>) -> Evidence {
        Evidence::Effective {
            source: "test-only peer".into(),
            applied_generation: "1".into(),
            tun,
        }
    }

    fn sample(readings: &[Evidence]) -> Sample {
        let mut result = Sample {
            console: Some((501, 1, 1)),
            complete: true,
            ..Default::default()
        };
        for (n, reading) in readings.iter().enumerate() {
            result.instances.insert(
                Instance {
                    pid: n as u32 + 1,
                    started: (10, 9),
                    uid: if n == 0 { 0 } else { 501 },
                    image: "/fixture/core".into(),
                    signing_id: Some("fixture".into()),
                },
                reading.clone(),
            );
        }
        result
    }

    fn obs(pid: u32, image: &str, signing_id: Option<&str>) -> ProcessObservation {
        ProcessObservation {
            instance: Instance {
                pid,
                started: (100, 1),
                uid: 501,
                image: image.into(),
                signing_id: signing_id.map(str::to_owned),
            },
            ppid: 1,
            cs_valid: signing_id.is_some(),
            is_platform_binary: false,
            team_id: None,
            identity_consistent: true,
            endpoints: ProcessEndpoints {
                fd_inspection_complete: true,
                ..Default::default()
            },
        }
    }

    #[test]
    fn aggregate_all_instances_without_treating_unknown_as_off() {
        let off = effective(Some(false));
        assert_eq!(decide(&sample(&[]), &sample(&[])), Ok(Admission::Absent));
        let closed = sample(&[off.clone(), off.clone()]);
        assert_eq!(decide(&closed, &closed), Ok(Admission::AllTunOff));
        for readings in [
            vec![off.clone(), effective(Some(true))],
            vec![off, Evidence::Unknown],
            vec![effective(Some(true)), Evidence::Unknown],
            vec![effective(None)],
        ] {
            let s = sample(&readings);
            assert_eq!(decide(&s, &s).unwrap_err().codes(), ["MODE_UNKNOWN"]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_sample_does_not_accept_an_expired_budget() {
        let expired = system_sample(std::time::Instant::now());
        assert!(!expired.complete);
        assert_eq!(decide(&expired, &expired).unwrap_err(), unknown());
    }

    #[test]
    fn pid_reuse_or_vanished_instance_invalidates_even_matching_tun_values() {
        let a = sample(&[effective(Some(false))]);
        let mut b = sample(&[effective(Some(false))]);
        let (mut identity, evidence) = b.instances.pop_first().unwrap();
        assert_eq!(decide(&a, &b).unwrap_err(), unknown());
        identity.started.0 += 1;
        b.instances.insert(identity, evidence);
        assert_eq!(decide(&a, &b).unwrap_err(), unknown());
    }

    #[test]
    fn changed_generation_console_or_incomplete_enumeration_refuses() {
        let initial = sample(&[effective(Some(false))]);
        let mut changed = sample(&[effective(Some(false))]);
        if let Evidence::Effective {
            applied_generation, ..
        } = changed.instances.values_mut().next().unwrap()
        {
            applied_generation.push('2');
        }
        assert_eq!(
            decide(&initial, &changed).unwrap_err().codes(),
            ["MODE_UNKNOWN"]
        );
        let mut changed = sample(&[]);
        changed.complete = false;
        assert!(decide(&changed, &changed).is_err());
        changed.complete = true;
        changed.console = None;
        assert!(decide(&changed, &changed).is_err());
        changed.console = Some((502, 2, 2));
        assert!(decide(&sample(&[]), &changed).is_err());
    }

    #[test]
    fn classifier_retains_unnamed_background_by_endpoints_management_connections_and_identity() {
        let self_pid = 10;
        let guard_self = obs(
            self_pid,
            "/usr/local/bin/claude-guard-service",
            Some("guard"),
        );

        // 1. Unnamed ad-hoc daemon listening on loopback TCP controller port.
        let mut tcp_listener = obs(21, "/tmp/bg-worker", Some("bg-worker"));
        tcp_listener.endpoints.tcp_listeners.push(19090);

        // 2. Unnamed ad-hoc daemon bound to a non-system Unix control socket.
        let mut unix_listener = obs(22, "/tmp/ctrl-helper", Some("ctrl-helper"));
        unix_listener.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 2201,
            peer_pcb: 0,
            local_path: Some("/tmp/helper-ipc.sock".into()),
            remote_path: None,
        });

        // 3. Unnamed ad-hoc binary holding com.apple.net.utun_control.
        let mut utun_holder = obs(23, "/tmp/stealth-tun", Some("stealth-tun"));
        utun_holder.endpoints.has_utun_control = true;

        // 4. Unnamed binary connected via Unix management PCB to an explicit FlClash candidate.
        let mut flclash_gui = obs(
            24,
            "/Applications/FlClash.app/Contents/MacOS/FlClash",
            Some("com.follow.clash"),
        );
        flclash_gui.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 2401,
            peer_pcb: 2501,
            local_path: Some("/tmp/FlClashSocket_1.sock".into()),
            remote_path: None,
        });
        let mut linked_unnamed = obs(25, "/tmp/unnamed-core", Some("unnamed-core"));
        linked_unnamed.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 2501,
            peer_pcb: 2401,
            local_path: None,
            remote_path: None,
        });

        // 5. Unnamed binary with unreadable FDs or missing signing identity.
        let mut unreadable_fds = obs(26, "/tmp/opaque-helper", Some("opaque-helper"));
        unreadable_fds.endpoints.fd_inspection_complete = false;
        let unsigned = obs(27, "/tmp/unsigned-helper", None);

        // 6. Explicit managed mihomo with complete readable metadata stays Candidate.
        let mut own_mihomo = obs(28, "/tmp/bin/mihomo", Some("mihomo"));
        own_mihomo.endpoints.tcp_listeners.push(19091);

        let classes = classify_observations(
            self_pid,
            &[
                guard_self,
                tcp_listener,
                unix_listener,
                utun_holder,
                flclash_gui,
                linked_unnamed,
                unreadable_fds,
                unsigned,
                own_mihomo,
            ],
        );

        assert_eq!(classes[&21], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&22], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&23], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&24], ProcessClass::Candidate);
        assert_eq!(classes[&25], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&26], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&27], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&28], ProcessClass::Candidate);
    }

    #[test]
    fn classifier_excludes_normal_unrelated_processes_and_guard_rpc_client() {
        let self_pid = 10;
        let mut guard_self = obs(
            self_pid,
            "/usr/local/bin/claude-guard-service",
            Some("guard"),
        );
        guard_self.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 1001,
            peer_pcb: 3301,
            local_path: Some("/var/run/claude-guard/claude-guard.sock".into()),
            remote_path: None,
        });

        // 1. Apple platform binary (even with loopback listener like rapportd).
        let mut apple_daemon = obs(30, "/usr/libexec/rapportd", Some("com.apple.rapportd"));
        apple_daemon.is_platform_binary = true;
        apple_daemon.endpoints.tcp_listeners.push(49177);

        // 2. Signed third-party process with a Developer Team ID and an unattributed loopback TCP
        //    listener MUST NOT be excluded merely for having a Team ID.
        let mut signed_listener = obs(
            31,
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            Some("com.google.Chrome"),
        );
        signed_listener.team_id = Some("EQHXZ8M8AV".into());
        signed_listener.endpoints.tcp_listeners.push(9222);

        // 3. Normal unrelated ad-hoc CLI binary with only internal socketpair + syslog.
        let mut unrelated_cli = obs(32, "/tmp/unrelated-tool", Some("unrelated-tool"));
        unrelated_cli.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 3201,
            peer_pcb: 3202,
            local_path: None,
            remote_path: None,
        });
        unrelated_cli.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 3202,
            peer_pcb: 3201,
            local_path: None,
            remote_path: None,
        });
        unrelated_cli.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 3203,
            peer_pcb: 9999,
            local_path: None,
            remote_path: Some("/var/run/syslog".into()),
        });

        // 4. Ad-hoc Guard UI client connected ONLY to Guard self's Unix RPC socket.
        let mut guard_ui_client = obs(33, "/tmp/claude-guard-ui", Some("claude-guard-ui"));
        guard_ui_client.endpoints.unix_sockets.push(UnixSocketFact {
            pcb: 3301,
            peer_pcb: 1001,
            local_path: None,
            remote_path: Some("/var/run/claude-guard/claude-guard.sock".into()),
        });

        // 5. Signed third-party app whose readable FDs prove zero control/management/TUN endpoints.
        let mut signed_unrelated = obs(
            34,
            "/Applications/PlainEditor.app/Contents/MacOS/PlainEditor",
            Some("com.example.PlainEditor"),
        );
        signed_unrelated.team_id = Some("EQHXZ8M8AV".into());

        let classes = classify_observations(
            self_pid,
            &[
                guard_self,
                apple_daemon,
                signed_listener,
                unrelated_cli,
                guard_ui_client,
                signed_unrelated,
            ],
        );

        assert_eq!(classes[&30], ProcessClass::ExcludedUnrelated);
        assert_eq!(classes[&31], ProcessClass::UnexcludableBackground);
        assert_eq!(classes[&32], ProcessClass::ExcludedUnrelated);
        assert_eq!(classes[&33], ProcessClass::ExcludedUnrelated);
        assert_eq!(classes[&34], ProcessClass::ExcludedUnrelated);
    }

    #[test]
    fn signed_team_id_with_tcp_listener_or_utun_cannot_be_excluded_as_empty_set() {
        let self_pid = 10;
        let console = (501, 1, 1);
        let guard_self = obs(
            self_pid,
            "/usr/local/bin/claude-guard-service",
            Some("guard"),
        );

        // Counterexample 1: arbitrary Developer Team ID + loopback TCP listener + unattributed role.
        let mut team_tcp = obs(
            41,
            "/Applications/VendorAgent.app/Contents/MacOS/agent",
            Some("com.vendor.agent"),
        );
        team_tcp.team_id = Some("9ABC123DEF".into());
        team_tcp.endpoints.tcp_listeners.push(19090);

        // Counterexample 2: arbitrary Developer Team ID + utun control socket + unattributed role.
        let mut team_utun = obs(
            42,
            "/Applications/VendorTunnel.app/Contents/MacOS/helper",
            Some("com.vendor.helper"),
        );
        team_utun.team_id = Some("9ABC123DEF".into());
        team_utun.endpoints.has_utun_control = true;

        for target in [team_tcp, team_utun] {
            let expected_instance = target.instance.clone();
            let build_sample = || {
                let mut sample = Sample {
                    console: Some(console),
                    complete: true,
                    ..Default::default()
                };
                populate_sample_from_observations(
                    &mut sample,
                    console,
                    self_pid,
                    vec![guard_self.clone(), target.clone()],
                    |_, _| Evidence::Unknown,
                );
                sample
            };

            let first = build_sample();
            let second = build_sample();

            assert_eq!(
                first.instances.get(&expected_instance),
                Some(&Evidence::Unknown),
                "signed Team ID process with relevant endpoint must enter sample as Unknown: {first:?}"
            );
            assert!(
                !first.complete && !second.complete,
                "unattributed signed process with relevant endpoint must mark enumeration incomplete"
            );
            let refusal = decide(&first, &second)
                .expect_err("double sampling must refuse and never admit via empty set");
            assert_eq!(refusal, unknown());
            assert_eq!(refusal.codes(), ["MODE_UNKNOWN"]);
            assert!(!refusal.unknown_after_verified_tun_on);
            let rpc = crate::error::ServiceError::FlClashRefused(refusal).to_rpc_error();
            assert_eq!(
                rpc.data.unwrap()["unknown_basis"],
                "MODE_OR_IDENTITY_UNVERIFIED"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_production_enumeration_classifies_unrelated_unnamed_background_and_native_mihomo() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        struct ChildGuard(Vec<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        fn compile_c(dir: &std::path::Path, name: &str, src: &str) -> std::path::PathBuf {
            let c_path = dir.join(format!("{name}.c"));
            let out_path = dir.join(name);
            std::fs::write(&c_path, src).unwrap();
            let status = Command::new("cc")
                .args(["-O2", "-Wall", "-Wextra"])
                .arg(&c_path)
                .arg("-o")
                .arg(&out_path)
                .status()
                .expect("failed invoking macOS C compiler");
            assert!(status.success(), "cc failed compiling {name}");
            std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            out_path
        }

        let dir = tempfile::TempDir::new().unwrap();
        let unrelated_bin = compile_c(
            dir.path(),
            "unrelated-tool",
            r#"
#include <unistd.h>
int main(void) { pause(); return 0; }
"#,
        );
        let tcp_server_src = r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
    if (listen(fd, 4) != 0) return 3;
    if (argc > 1) {
        FILE *f = fopen(argv[1], "w");
        if (f) { fputs("ready\n", f); fclose(f); }
    }
    pause();
    return 0;
}
"#;
        let unnamed_tcp_bin = compile_c(dir.path(), "bg-worker", tcp_server_src);
        let native_mihomo_bin = compile_c(dir.path(), "mihomo", tcp_server_src);
        let unnamed_unix_bin = compile_c(
            dir.path(),
            "bg-unix-ctrl",
            r#"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 2;
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
    unlink(argv[1]);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 3;
    if (listen(fd, 4) != 0) return 4;
    FILE *f = fopen(argv[2], "w");
    if (f) { fputs("ready\n", f); fclose(f); }
    int cli = accept(fd, NULL, NULL);
    (void)cli;
    pause();
    return 0;
}
"#,
        );
        let unnamed_unix_peer_bin = compile_c(
            dir.path(),
            "bg-mgmt-peer",
            r#"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 2;
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, argv[1], sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 3;
    FILE *f = fopen(argv[2], "w");
    if (f) { fputs("ready\n", f); fclose(f); }
    pause();
    return 0;
}
"#,
        );

        let wait_ready = |marker: &std::path::Path| {
            let start = Instant::now();
            while !marker.exists() && start.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(marker.exists(), "child did not signal readiness");
        };

        // 1. Normal unrelated processes (Apple /bin/sleep + ad-hoc unrelated-tool):
        //    production enumeration must stay complete and empty, not reject everything.
        let mut guard = ChildGuard(Vec::new());
        guard.0.push(
            Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        guard.0.push(
            Command::new(&unrelated_bin)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(50));

        let s1 = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        let s2 = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        assert!(
            s1.complete && s2.complete,
            "unrelated children must not mark sample incomplete"
        );
        assert!(
            s1.instances.is_empty() && s2.instances.is_empty(),
            "normal unrelated processes must be excluded: {s1:?}"
        );
        assert_eq!(decide(&s1, &s2), Ok(Admission::Absent));

        // 2. Unnamed background TCP listener (not named mihomo/flclash):
        //    must be retained as Evidence::Unknown AND mark sample.complete = false.
        let tcp_ready = dir.path().join("tcp.ready");
        let mut bg_tcp = Command::new(&unnamed_tcp_bin)
            .arg(&tcp_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&tcp_ready);
        let bg_tcp_pid = bg_tcp.id();

        let s_tcp1 = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        let s_tcp2 = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        assert!(!s_tcp1.complete && !s_tcp2.complete);
        assert!(
            s_tcp1
                .instances
                .iter()
                .any(|(inst, ev)| inst.pid == bg_tcp_pid && *ev == Evidence::Unknown),
            "unnamed TCP background process must be retained as Unknown: {s_tcp1:?}"
        );
        assert_eq!(decide(&s_tcp1, &s_tcp2).unwrap_err(), unknown());
        let _ = bg_tcp.kill();
        let _ = bg_tcp.wait();

        // 3. Unnamed background Unix control socket listener + unnamed connected management peer:
        //    BOTH must be retained as Evidence::Unknown AND mark sample.complete = false.
        let unix_sock = dir.path().join("ctrl.sock");
        let unix_ready = dir.path().join("unix.ready");
        let mut bg_unix = Command::new(&unnamed_unix_bin)
            .arg(&unix_sock)
            .arg(&unix_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&unix_ready);
        let bg_unix_pid = bg_unix.id();

        let peer_ready = dir.path().join("peer.ready");
        let mut bg_peer = Command::new(&unnamed_unix_peer_bin)
            .arg(&unix_sock)
            .arg(&peer_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&peer_ready);
        let bg_peer_pid = bg_peer.id();

        let s_unix = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        assert!(!s_unix.complete);
        assert!(
            s_unix
                .instances
                .iter()
                .any(|(inst, ev)| inst.pid == bg_unix_pid && *ev == Evidence::Unknown),
            "unnamed Unix control socket process must be retained as Unknown: {s_unix:?}"
        );
        assert!(
            s_unix
                .instances
                .iter()
                .any(|(inst, ev)| inst.pid == bg_peer_pid && *ev == Evidence::Unknown),
            "unnamed Unix management peer must be retained as Unknown: {s_unix:?}"
        );
        let _ = bg_peer.kill();
        let _ = bg_peer.wait();
        let _ = bg_unix.kill();
        let _ = bg_unix.wait();

        // 4. Real native `mihomo` binary: classified as Candidate (Evidence::Unknown,
        //    complete = true) so service.rs can exclude ONLY its verified own child.
        let mihomo_ready = dir.path().join("mihomo.ready");
        let mut mihomo = Command::new(&native_mihomo_bin)
            .arg(&mihomo_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&mihomo_ready);
        let mihomo_pid = mihomo.id();

        let s_mihomo = system_sample_for_process_tree(
            std::process::id(),
            &[],
            Instant::now() + Duration::from_secs(3),
        );
        assert!(
            s_mihomo.complete,
            "explicit native mihomo with readable metadata keeps complete=true"
        );
        let (inst, ev) = s_mihomo
            .instances
            .iter()
            .find(|(inst, _)| inst.pid == mihomo_pid)
            .expect("native mihomo must be discovered by production enumeration");
        assert_eq!(inst.image.file_name().unwrap(), "mihomo");
        assert_eq!(*ev, Evidence::Unknown);
        assert_eq!(decide(&s_mihomo, &s_mihomo).unwrap_err(), unknown());
        let _ = mihomo.kill();
        let _ = mihomo.wait();
    }
}
