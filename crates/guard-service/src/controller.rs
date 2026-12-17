use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1 as hyper_http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use shared_types::ipc::{ProxiesListResult, ProxyGroupInfo};
use shared_types::TEAM_EXIT_PROXY_NAME;
use tokio::net::TcpStream;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::error::ServiceError;

const CONTROLLER_IO_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROLLER_ACCEPT_VERIFY_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_CONTROLLER_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONTROLLER_BODY_BYTES: usize = 4 * 1024 * 1024;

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
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Verify via OS kernel socket tables that `expected_pid` actively holds a TCP `LISTEN` socket
/// bound to `127.0.0.1:<port>` (R-07).
pub fn verify_loopback_listener_owned_by_pid(
    port: u16,
    expected_pid: u32,
) -> Result<(), ServiceError> {
    if port == 0 || expected_pid == 0 {
        return Err(ServiceError::MihomoOperation(
            "invalid controller port or expected PID".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        macos_socket_owner::verify_pid_loopback_socket(expected_pid, port, None)
    }

    #[cfg(target_os = "linux")]
    {
        linux_socket_owner::verify_pid_loopback_socket(expected_pid, port, None)
    }

    #[cfg(windows)]
    {
        windows_socket_owner::verify_pid_loopback_socket(expected_pid, port, None)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "loopback controller PID ownership verification is not supported on this OS".into(),
        ))
    }
}

/// Verify via OS kernel socket tables that `expected_pid` owns the EXACT server-side `ESTABLISHED`
/// TCP 4-tuple `(local=127.0.0.1:<controller_port>, remote=127.0.0.1:<client_port>)` on an
/// already-connected TCP stream BEFORE transmitting a single byte of `Authorization: Bearer` (N-09).
///
/// Closes the snapshot-to-connect TOCTOU window completely: authentication is bound to the exact
/// live TCP connection carrying the HTTP request.
pub fn verify_established_loopback_connection_owned_by_pid(
    controller_port: u16,
    client_port: u16,
    expected_pid: u32,
) -> Result<(), ServiceError> {
    if controller_port == 0 || client_port == 0 || expected_pid == 0 {
        return Err(ServiceError::MihomoOperation(
            "invalid controller 4-tuple or expected PID".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        macos_socket_owner::verify_pid_loopback_socket(
            expected_pid,
            controller_port,
            Some(client_port),
        )
    }

    #[cfg(target_os = "linux")]
    {
        linux_socket_owner::verify_pid_loopback_socket(
            expected_pid,
            controller_port,
            Some(client_port),
        )
    }

    #[cfg(windows)]
    {
        windows_socket_owner::verify_pid_loopback_socket(
            expected_pid,
            controller_port,
            Some(client_port),
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "loopback controller TCP 4-tuple verification is not supported on this OS".into(),
        ))
    }
}

#[cfg(target_os = "macos")]
mod macos_socket_owner {
    use std::ffi::c_void;

    use crate::error::ServiceError;

    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_TCP: i32 = 2;
    const TSI_S_LISTEN: i32 = 1;
    const TSI_S_ESTABLISHED: i32 = 4;
    const INI_IPV4: u8 = 1;
    // Exact byte offsets in Darwin `struct socket_fdinfo` (792 bytes on arm64/x86_64 macOS):
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_SOI_FAMILY: usize = 184;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_FPORT: usize = 264;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INSI_FADDR4: usize = 308;
    const OFF_INSI_LADDR4: usize = 324;
    const OFF_TCPSI_STATE: usize = 344;

    pub(super) fn verify_pid_loopback_socket(
        expected_pid: u32,
        controller_port: u16,
        expected_client_port: Option<u16>,
    ) -> Result<(), ServiceError> {
        let pid = expected_pid as libc::c_int;
        let fd_size = std::mem::size_of::<libc::proc_fdinfo>();

        let bytes_needed =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if bytes_needed <= 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "controller PID {expected_pid} is not accessible for socket ownership check"
            )));
        }

        let count = (bytes_needed as usize / fd_size).saturating_add(32);
        let mut fds: Vec<libc::proc_fdinfo> = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            count
        ];
        let actual_bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                (fds.len() * fd_size) as libc::c_int,
            )
        };
        if actual_bytes <= 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "failed listing file descriptors for managed mihomo PID {expected_pid}"
            )));
        }
        let actual_count = ((actual_bytes as usize) / fd_size).min(fds.len());

        let mut raw_words = [0u64; 100];
        let raw_bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(raw_words.as_mut_ptr().cast::<u8>(), SOCKET_FDINFO_SIZE)
        };

        let expected_state = if expected_client_port.is_some() {
            TSI_S_ESTABLISHED
        } else {
            TSI_S_LISTEN
        };

        for entry in &fds[..actual_count] {
            if entry.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            raw_bytes.fill(0);
            let rc = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    entry.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    raw_bytes.as_mut_ptr().cast::<c_void>(),
                    SOCKET_FDINFO_SIZE as libc::c_int,
                )
            };
            // Check signed return strictly > 0 BEFORE casting to usize (N-09 / R-07).
            if rc <= 0 || (rc as usize) < SOCKET_FDINFO_SIZE {
                continue;
            }

            let family = i32::from_ne_bytes(
                raw_bytes[OFF_SOI_FAMILY..OFF_SOI_FAMILY + 4]
                    .try_into()
                    .unwrap(),
            );
            let kind = i32::from_ne_bytes(
                raw_bytes[OFF_SOI_KIND..OFF_SOI_KIND + 4]
                    .try_into()
                    .unwrap(),
            );
            let tcp_state = i32::from_ne_bytes(
                raw_bytes[OFF_TCPSI_STATE..OFF_TCPSI_STATE + 4]
                    .try_into()
                    .unwrap(),
            );
            let vflag = raw_bytes[OFF_INSI_VFLAG];
            let raw_lport = i32::from_ne_bytes(
                raw_bytes[OFF_INSI_LPORT..OFF_INSI_LPORT + 4]
                    .try_into()
                    .unwrap(),
            );
            let local_port = u16::from_be(raw_lport as u16);
            let laddr4 = &raw_bytes[OFF_INSI_LADDR4..OFF_INSI_LADDR4 + 4];

            if family != libc::AF_INET
                || kind != SOCKINFO_TCP
                || tcp_state != expected_state
                || (vflag & INI_IPV4) == 0
                || local_port != controller_port
                || laddr4 != [127, 0, 0, 1]
            {
                continue;
            }

            if let Some(client_port) = expected_client_port {
                let raw_fport = i32::from_ne_bytes(
                    raw_bytes[OFF_INSI_FPORT..OFF_INSI_FPORT + 4]
                        .try_into()
                        .unwrap(),
                );
                let foreign_port = u16::from_be(raw_fport as u16);
                let faddr4 = &raw_bytes[OFF_INSI_FADDR4..OFF_INSI_FADDR4 + 4];
                if foreign_port == client_port && faddr4 == [127, 0, 0, 1] {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback connection on port {controller_port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
        )))
    }
}

#[cfg(target_os = "linux")]
mod linux_socket_owner {
    use std::collections::HashSet;
    use std::fs;

    use crate::error::ServiceError;

    pub(super) fn verify_pid_loopback_socket(
        expected_pid: u32,
        controller_port: u16,
        expected_client_port: Option<u16>,
    ) -> Result<(), ServiceError> {
        let fd_dir = format!("/proc/{expected_pid}/fd");
        let entries = fs::read_dir(&fd_dir).map_err(|_| {
            ServiceError::MihomoOperation(format!(
                "failed reading {fd_dir} for controller PID ownership verification"
            ))
        })?;

        let mut socket_inodes = HashSet::new();
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path()) {
                let s = target.to_string_lossy();
                if let Some(inode) = s
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    socket_inodes.insert(inode.to_string());
                }
            }
        }

        if socket_inodes.is_empty() {
            return Err(ServiceError::MihomoOperation(format!(
                "managed mihomo PID {expected_pid} has no open sockets"
            )));
        }

        let target_local = format!("0100007F:{controller_port:04X}");
        let target_remote = expected_client_port.map(|cp| format!("0100007F:{cp:04X}"));
        let expected_state = if expected_client_port.is_some() {
            "01" // TCP_ESTABLISHED
        } else {
            "0A" // TCP_LISTEN
        };

        let tcp_table = fs::read_to_string("/proc/net/tcp").map_err(|_| {
            ServiceError::MihomoOperation(
                "failed reading /proc/net/tcp for controller ownership verification".into(),
            )
        })?;

        for line in tcp_table.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10
                && cols[1].eq_ignore_ascii_case(&target_local)
                && cols[3] == expected_state
                && socket_inodes.contains(cols[9])
            {
                if let Some(ref rem) = target_remote {
                    if cols[2].eq_ignore_ascii_case(rem) {
                        return Ok(());
                    }
                } else {
                    return Ok(());
                }
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback connection on port {controller_port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
        )))
    }
}

#[cfg(windows)]
mod windows_socket_owner {
    use std::ffi::c_void;

    use crate::error::ServiceError;

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    pub(super) fn verify_pid_loopback_socket(
        expected_pid: u32,
        controller_port: u16,
        expected_client_port: Option<u16>,
    ) -> Result<(), ServiceError> {
        let table_class = if expected_client_port.is_some() {
            TCP_TABLE_OWNER_PID_CONNECTIONS
        } else {
            TCP_TABLE_OWNER_PID_LISTENER
        };
        let expected_state = if expected_client_port.is_some() {
            MIB_TCP_STATE_ESTAB
        } else {
            MIB_TCP_STATE_LISTEN
        };

        let mut size: u32 = 0;
        let rc = unsafe {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET, table_class, 0)
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return Err(ServiceError::MihomoOperation(format!(
                "GetExtendedTcpTable size query failed (error {rc})"
            )));
        }

        let words = (size as usize).div_ceil(std::mem::size_of::<u32>()) + 32;
        let mut buf = vec![0u32; words];
        let alloc_bytes = buf.len() * std::mem::size_of::<u32>();
        let mut buf_bytes = alloc_bytes as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut buf_bytes,
                0,
                AF_INET,
                table_class,
                0,
            )
        };
        if rc != NO_ERROR || (buf_bytes as usize) < 4 {
            return Err(ServiceError::MihomoOperation(format!(
                "GetExtendedTcpTable failed (error {rc})"
            )));
        }

        let num_entries = buf[0] as usize;
        let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
        // Bound row count strictly by BOTH returned bytes AND allocated buffer capacity (N-09).
        let max_rows_returned = (buf_bytes as usize).saturating_sub(4) / row_size;
        let max_rows_alloc = alloc_bytes.saturating_sub(4) / row_size;
        let rows_count = num_entries.min(max_rows_returned).min(max_rows_alloc);
        let rows_ptr = unsafe { buf.as_ptr().add(1).cast::<MibTcpRowOwnerPid>() };

        let loopback_net_order = u32::from_ne_bytes([127, 0, 0, 1]);
        let expected_local_port_be = u32::from(controller_port.to_be());
        let expected_remote_port_be = expected_client_port.map(|cp| u32::from(cp.to_be()));

        for idx in 0..rows_count {
            let row = unsafe { &*rows_ptr.add(idx) };
            if row.dw_owning_pid != expected_pid
                || row.dw_state != expected_state
                || row.dw_local_addr != loopback_net_order
                || (row.dw_local_port & 0xFFFF) != expected_local_port_be
            {
                continue;
            }
            if let Some(rem_port_be) = expected_remote_port_be {
                if row.dw_remote_addr == loopback_net_order
                    && (row.dw_remote_port & 0xFFFF) == rem_port_be
                {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback connection on port {controller_port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
        )))
    }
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

pub(crate) enum ReloadCompletion {
    Applied,
    Rejected(u16),
    NotSent(ServiceError),
    Uncertain(ServiceError),
}

impl ReloadCompletion {
    pub(crate) fn proves_order(&self) -> bool {
        !matches!(self, Self::Uncertain(_))
    }

    pub(crate) fn into_result(self) -> Result<(), ServiceError> {
        match self {
            Self::Applied => Ok(()),
            Self::Rejected(status) => Err(ServiceError::MihomoOperation(format!(
                "mihomo hot-reload rejected with HTTP {status}"
            ))),
            Self::NotSent(err) | Self::Uncertain(err) => Err(err),
        }
    }
}

struct ControllerHttpResponse {
    status: u16,
    body: Vec<u8>,
}

/// Privileged local HTTP/1.1 client for the managed `mihomo` `external-controller`.
///
/// Strictly enforces (R-07, N-09):
/// - Loopback-only target (`127.0.0.1:<port>`) with zero proxy routing
/// - Single-connection TCP 4-tuple kernel ownership binding: establishes `TcpStream` FIRST (0 bytes
///   sent), verifies the exact `ESTABLISHED` 4-tuple `(127.0.0.1:controller_port, 127.0.0.1:client_port)`
///   belongs to `expected_pid`, and ONLY THEN writes `Authorization: Bearer <secret>` onto THAT SAME stream
/// - `Connection: close` (no pooled connection reuse), bounded headers/body/timeout, zeroized request buffer
/// - Server-side hard filtering of `TEAM-CLAUDE-EXIT` and built-in proxy targets
#[derive(Clone)]
pub struct MihomoControllerClient {
    addr: SocketAddr,
    secret: Zeroizing<String>,
    expected_pid: Option<u32>,
}

impl fmt::Debug for MihomoControllerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MihomoControllerClient")
            .field("addr", &"<redacted-loopback>")
            .field("secret", &"<redacted>")
            .field("expected_pid", &self.expected_pid)
            .finish()
    }
}

impl MihomoControllerClient {
    pub fn new(port: u16, secret: Zeroizing<String>) -> Result<Self, ServiceError> {
        Self::new_for_pid(port, secret, None)
    }

    /// Construct a controller client bound to `expected_pid` so every outbound request verifies
    /// the exact connected TCP 4-tuple belongs to `expected_pid` BEFORE sending `Authorization: Bearer` (N-09).
    pub fn new_for_pid(
        port: u16,
        secret: Zeroizing<String>,
        expected_pid: Option<u32>,
    ) -> Result<Self, ServiceError> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        Ok(Self {
            addr,
            secret,
            expected_pid,
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    pub(crate) fn secret_clone(&self) -> Zeroizing<String> {
        self.secret.clone()
    }

    /// Connect to `127.0.0.1:<port>` (writing ZERO bytes), verify the exact live TCP 4-tuple is
    /// owned by `expected_pid`, and only then transmit the HTTP/1.1 request over THAT SAME stream (N-09).
    async fn send_bound_request(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&[u8]>,
        op_label: &str,
    ) -> Result<ControllerHttpResponse, ServiceError> {
        let mut send_attempted = false;
        self.send_bound_request_tracked(
            method,
            path_and_query,
            json_body,
            op_label,
            &mut send_attempted,
            || Ok(()),
        )
        .await
    }

    async fn send_bound_request_tracked(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&[u8]>,
        op_label: &str,
        send_attempted: &mut bool,
        before_send: impl FnOnce() -> Result<(), ServiceError>,
    ) -> Result<ControllerHttpResponse, ServiceError> {
        let deadline = Instant::now() + CONTROLLER_IO_TIMEOUT;

        let stream = tokio::time::timeout_at(deadline, TcpStream::connect(self.addr))
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation(format!("controller {op_label} connect timed out"))
            })?
            .map_err(|_| {
                ServiceError::MihomoOperation(format!("controller {op_label} request failed"))
            })?;

        let client_port = stream
            .local_addr()
            .map_err(|_| {
                ServiceError::MihomoOperation(format!(
                    "failed inspecting local TCP endpoint for controller {op_label}"
                ))
            })?
            .port();

        // N-09: Verify the EXACT connected TCP 4-tuple belongs to `expected_pid` BEFORE writing a
        // single byte (0 bytes sent if ownership verification fails!).
        if let Some(pid) = self.expected_pid {
            let verify_deadline = (Instant::now() + CONTROLLER_ACCEPT_VERIFY_TIMEOUT).min(deadline);
            let last_err = loop {
                match verify_established_loopback_connection_owned_by_pid(
                    self.addr.port(),
                    client_port,
                    pid,
                ) {
                    Ok(()) => break None,
                    Err(e) => {
                        if Instant::now() >= verify_deadline {
                            break Some(e);
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            };
            if let Some(err) = last_err {
                drop(stream);
                return Err(err);
            }
        }

        // R3-12 / R4-09: Drive the EXACT already-verified TCP stream through `hyper` HTTP/1.1 client
        // parser (full RFC 9112 compliance: rejects duplicate Content-Length, handles arbitrary
        // chunk fragmentation and literal `0\r\n\r\n` inside chunk payloads, strict header/body caps).
        let (mut sender, conn) = tokio::time::timeout_at(
            deadline,
            hyper_http1::Builder::new()
                .max_buf_size(MAX_CONTROLLER_HEADER_BYTES)
                .max_header_size(MAX_CONTROLLER_HEADER_BYTES)
                .handshake::<_, Full<Bytes>>(TokioIo::new(stream)),
        )
        .await
        .map_err(|_| {
            ServiceError::MihomoOperation(format!("controller {op_label} handshake timed out"))
        })?
        .map_err(|_| {
            ServiceError::MihomoOperation(format!("controller {op_label} HTTP handshake failed"))
        })?;

        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let http_method = Method::from_bytes(method.as_bytes())
            .map_err(|_| ServiceError::MihomoOperation("invalid controller HTTP method".into()))?;
        let auth_raw = Zeroizing::new(format!("Bearer {}", self.secret.as_str()));
        let mut auth_val = HeaderValue::from_str(auth_raw.as_str()).map_err(|_| {
            ServiceError::MihomoOperation("invalid controller authorization header".into())
        })?;
        auth_val.set_sensitive(true);
        let host_val = HeaderValue::from_str(&format!("127.0.0.1:{}", self.addr.port()))
            .map_err(|_| ServiceError::MihomoOperation("invalid controller host header".into()))?;

        let mut req_builder = Request::builder()
            .method(http_method)
            .uri(path_and_query)
            .header(HOST, host_val)
            .header(AUTHORIZATION, auth_val)
            .header(CONNECTION, HeaderValue::from_static("close"));

        let body_bytes = match json_body {
            Some(b) => {
                req_builder =
                    req_builder.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Bytes::copy_from_slice(b)
            }
            None => Bytes::new(),
        };

        let request = req_builder.body(Full::new(body_bytes)).map_err(|_| {
            ServiceError::MihomoOperation(format!("failed building controller {op_label} request"))
        })?;

        if let Err(err) = before_send() {
            conn_task.abort();
            return Err(err);
        }
        // Once the request enters Hyper, a transport error no longer proves
        // the server-side handler never received or applied it.
        *send_attempted = true;
        let resp_res = tokio::time::timeout_at(deadline, sender.send_request(request)).await;
        let resp = match resp_res {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                conn_task.abort();
                return Err(ServiceError::MihomoOperation(format!(
                    "controller {op_label} request failed"
                )));
            }
            Err(_) => {
                conn_task.abort();
                return Err(ServiceError::MihomoOperation(format!(
                    "controller {op_label} request timed out"
                )));
            }
        };

        let status = resp.status().as_u16();
        let limited = Limited::new(resp.into_body(), MAX_CONTROLLER_BODY_BYTES);
        let collected = tokio::time::timeout_at(deadline, limited.collect()).await;
        conn_task.abort();

        let body = match collected {
            Ok(Ok(c)) => c.to_bytes().to_vec(),
            Ok(Err(_)) => {
                return Err(ServiceError::MihomoOperation(format!(
                    "controller {op_label} response body invalid or exceeded {MAX_CONTROLLER_BODY_BYTES} bytes"
                )));
            }
            Err(_) => {
                return Err(ServiceError::MihomoOperation(format!(
                    "controller {op_label} response body read timed out"
                )));
            }
        };

        Ok(ControllerHttpResponse { status, body })
    }

    /// Check controller liveness (`GET /version`), verifying exact connected TCP 4-tuple PID
    /// ownership BEFORE sending Bearer and validating a non-empty JSON `version` field (R-07, N-09).
    pub async fn health_check(&self) -> Result<(), ServiceError> {
        let resp = self
            .send_bound_request("GET", "/version", None, "health check")
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(ServiceError::MihomoOperation(format!(
                "controller health check returned HTTP {}",
                resp.status
            )));
        }
        let parsed: MihomoVersionResponse = serde_json::from_slice(&resp.body).map_err(|_| {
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

    /// Read the controller's TUN field only over a PID-bound connection.
    /// The caller must separately establish image, console and configuration-generation identity.
    pub async fn read_reported_tun(&self) -> Result<bool, ServiceError> {
        if self.expected_pid.is_none() {
            return Err(ServiceError::MihomoOperation(
                "TUN read requires a bound peer".into(),
            ));
        }
        #[derive(serde::Deserialize)]
        struct Config {
            tun: Tun,
        }
        #[derive(serde::Deserialize)]
        struct Tun {
            enable: bool,
        }
        let response = self
            .send_bound_request("GET", "/configs", None, "TUN read")
            .await?;
        if response.status != 200 {
            return Err(ServiceError::MihomoOperation(format!(
                "TUN read returned HTTP {}",
                response.status
            )));
        }
        serde_json::from_slice::<Config>(&response.body)
            .map(|config| config.tun.enable)
            .map_err(|_| {
                ServiceError::MihomoOperation("missing or invalid controller TUN field".into())
            })
    }

    /// Hot-reload `mihomo` configuration from `runtime_yaml_path` (`PUT /configs?force=true`).
    pub async fn reload_config(&self, runtime_yaml_path: &Path) -> Result<(), ServiceError> {
        self.reload_config_tracked(runtime_yaml_path, || Ok(()))
            .await
            .into_result()
    }

    pub(crate) async fn reload_config_tracked(
        &self,
        runtime_yaml_path: &Path,
        before_send: impl FnOnce() -> Result<(), ServiceError>,
    ) -> ReloadCompletion {
        let Some(path_str) = runtime_yaml_path.to_str() else {
            return ReloadCompletion::NotSent(ServiceError::MihomoOperation(
                "runtime.yaml path is not valid UTF-8".into(),
            ));
        };
        let body = match serde_json::to_vec(&json!({ "path": path_str })) {
            Ok(body) => body,
            Err(_) => {
                return ReloadCompletion::NotSent(ServiceError::MihomoOperation(
                    "failed serializing reload payload".into(),
                ))
            }
        };
        let mut attempted = false;
        match self
            .send_bound_request_tracked(
                "PUT",
                "/configs?force=true",
                Some(&body),
                "config reload",
                &mut attempted,
                before_send,
            )
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => ReloadCompletion::Applied,
            Ok(resp) => ReloadCompletion::Rejected(resp.status),
            Err(err) if attempted => ReloadCompletion::Uncertain(err),
            Err(err) => ReloadCompletion::NotSent(err),
        }
    }

    /// Force-close ALL active proxied/direct connections inside `mihomo` (`DELETE /connections`)
    /// after Kill-Switch config reload (P0-C: `mihomo v1.19.34` `PUT /configs` does not sever
    /// already-established TCP/QUIC forwarding sessions).
    pub async fn close_all_connections(&self) -> Result<(), ServiceError> {
        let resp = self
            .send_bound_request("DELETE", "/connections", None, "connections close")
            .await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "mihomo DELETE /connections rejected with HTTP {}",
                resp.status
            )))
        }
    }

    /// Query `GET /proxies` and hard-filter out `TEAM-CLAUDE-EXIT`, `GLOBAL`, `DIRECT`,
    /// `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `DEFAULT`, and non-selectable entries.
    pub async fn list_filtered_proxies(&self) -> Result<ProxiesListResult, ServiceError> {
        let resp = self
            .send_bound_request("GET", "/proxies", None, "proxies.list")
            .await?;

        if !(200..300).contains(&resp.status) {
            return Err(ServiceError::MihomoOperation(format!(
                "controller proxies.list returned HTTP {}",
                resp.status
            )));
        }

        let parsed: MihomoProxiesResponse = serde_json::from_slice(&resp.body).map_err(|_| {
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
                    !is_forbidden_proxy_name(current) && filtered_all.iter().any(|m| m == current)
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
    pub async fn select_proxy(&self, group: &str, proxy: &str) -> Result<(), ServiceError> {
        validate_proxy_identifier(group, "group")?;
        validate_proxy_identifier(proxy, "proxy")?;

        let group_trimmed = group.trim();
        let proxy_trimmed = proxy.trim();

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
        let body = serde_json::to_vec(&json!({ "name": proxy_trimmed })).map_err(|_| {
            ServiceError::MihomoOperation("failed serializing select payload".into())
        })?;
        let resp = self
            .send_bound_request(
                "PUT",
                &format!("/proxies/{encoded_group}"),
                Some(&body),
                "proxies.select",
            )
            .await?;

        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "controller proxies.select returned HTTP {}",
                resp.status
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn answer_configs(server: &TcpListener, status: u16, body: &str) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let port = server.local_addr().unwrap().port();
        let (stream, peer) = server.accept().await.unwrap();
        let mut input = BufReader::new(stream);
        let mut line = String::new();
        input.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /configs HTTP/1.1\r\n");
        println!(
            "fixture=controller peer={peer} port={port} pid={} line={} http={status}",
            std::process::id(),
            line.trim_end()
        );
        loop {
            line.clear();
            assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        let reply = format!(
            "HTTP/1.1 {status} response\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        input.get_mut().write_all(reply.as_bytes()).await.unwrap();
    }

    #[tokio::test]
    async fn identical_tun_reads_do_not_prove_an_unchanged_generation() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = MihomoControllerClient::new_for_pid(
            server.local_addr().unwrap().port(),
            Zeroizing::new("fixture".into()),
            Some(std::process::id()),
        )
        .unwrap();
        let mut generation = 0;
        let mut endpoint_reads = Vec::new();
        for enabled in [false, true, false] {
            generation += 1;
            let payload = serde_json::json!({"tun": {"enable": enabled}}).to_string();
            let (read, ()) = tokio::join!(
                client.read_reported_tun(),
                answer_configs(&server, 200, &payload)
            );
            let actual = read.unwrap();
            assert_eq!(actual, enabled);
            endpoint_reads.push(actual);
            println!("fixture=generation-control generation={generation} enabled={actual}");
        }
        assert_eq!(endpoint_reads[0], endpoint_reads[2]);
        assert_ne!(endpoint_reads[0], endpoint_reads[1]);
    }

    #[tokio::test]
    async fn pid_bound_tun_read_requires_success_and_boolean() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let client = MihomoControllerClient::new_for_pid(
            port,
            Zeroizing::new("fixture".into()),
            Some(std::process::id()),
        )
        .unwrap();
        assert!(
            MihomoControllerClient::new(port, Zeroizing::new(String::new()))
                .unwrap()
                .read_reported_tun()
                .await
                .is_err()
        );
        for (status, body, expected) in [
            (200, r#"{"tun":{"enable":true}}"#, Some(true)),
            (200, r#"{"tun":{"enable":false}}"#, Some(false)),
            (200, r#"{"tun":{"enable":"false"}}"#, None),
            (200, "{}", None),
            (401, r#"{"tun":{"enable":true}}"#, None),
        ] {
            let observe = answer_configs(&server, status, body);
            let (result, ()) = tokio::join!(client.read_reported_tun(), observe);
            assert_eq!(result.ok(), expected);
        }
    }

    #[tokio::test]
    async fn n09_controller_binds_exact_tcp_four_tuple_and_transmits_zero_bytes_to_squatter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted_count);
        let received_clone = Arc::clone(&received_bytes);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                accepted_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                if let Ok(n) = s.read(&mut buf).await {
                    received_clone.fetch_add(n, Ordering::SeqCst);
                    if n > 0 {
                        let body = r#"{"version":"v1.18.0-test"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });

        // 1. Positive: current process owns the accepted TCP 4-tuple -> health_check succeeds!
        let ok_client = MihomoControllerClient::new_for_pid(
            port,
            Zeroizing::new("synthetic-valid-secret".into()),
            Some(std::process::id()),
        )
        .unwrap();
        ok_client.health_check().await.unwrap();
        assert!(received_bytes.load(Ordering::SeqCst) > 0);

        // Reset counters for negative test!
        accepted_count.store(0, Ordering::SeqCst);
        received_bytes.store(0, Ordering::SeqCst);

        // 2. Negative (N-09): squatter listener ACCEPTS the TCP connection, but expected_pid is a
        //    different PID. Exact 4-tuple check MUST fail and write ZERO bytes (0 Bearer leaked)!
        let wrong_pid = if std::process::id() == 1 { 2 } else { 1 };
        let bad_client = MihomoControllerClient::new_for_pid(
            port,
            Zeroizing::new("secret-must-never-be-transmitted".into()),
            Some(wrong_pid),
        )
        .unwrap();

        let err = bad_client.health_check().await.unwrap_err();
        assert!(
            err.to_string().contains("NOT owned by managed mihomo PID")
                || err.to_string().contains("not accessible"),
            "unexpected error: {err}"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepted_count.load(Ordering::SeqCst),
            1,
            "TCP connection was established before 4-tuple verification"
        );
        assert_eq!(
            received_bytes.load(Ordering::SeqCst),
            0,
            "ZERO bytes (and zero Bearer secret) may ever be transmitted to an unverified TCP peer!"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn r3_12_hyper_client_decodes_fragmented_chunked_body_with_literal_zero_marker_and_rejects_bad_headers(
    ) {
        // 1. Chunked body containing literal bytes `0\r\n\r\n` inside a JSON string (which broke
        //    naive substring termination checks!), streamed 1 byte per write across TCP.
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let srv1 = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener1.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let payload = b"{\"version\":\"v1.18\x200\r\n\r\n-after\"}";
                // Wait: raw CR/LF inside JSON string is invalid JSON, so wrap with JSON-valid
                // whitespace containing `0\r\n\r\n` in a trailing comment-free JSON field or use
                // exact JSON with escaped/unquoted whitespace: `{"version":"v1.18","pad":0\r\n\r\n}`.
                let _ = payload;
                let json_body = b"{\"version\":\"v1.18\",\"marker\":0\r\n\r\n}";
                let mut wire = Vec::new();
                wire.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                wire.extend_from_slice(format!("{:x}\r\n", json_body.len()).as_bytes());
                wire.extend_from_slice(json_body);
                wire.extend_from_slice(b"\r\n0\r\n\r\n");
                // Stream 1 byte at a time to test arbitrary TCP fragmentation!
                for byte in &wire {
                    let _ = s.write_all(&[*byte]).await;
                    let _ = s.flush().await;
                }
            }
        });

        let client1 = MihomoControllerClient::new_for_pid(
            port1,
            Zeroizing::new("synthetic-secret".into()),
            Some(std::process::id()),
        )
        .unwrap();
        client1.health_check().await.expect(
            "hyper must decode 1-byte fragmented chunked JSON containing literal 0\\r\\n\\r\\n",
        );
        let _ = srv1.await;

        // 2. Conflicting duplicate Content-Length headers MUST be rejected by hyper RFC 9112 parser!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let srv2 = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener2.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let body = r#"{"version":"v1.18"}"#;
                let bad_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(bad_resp.as_bytes()).await;
            }
        });

        let client2 = MihomoControllerClient::new_for_pid(
            port2,
            Zeroizing::new("synthetic-secret".into()),
            Some(std::process::id()),
        )
        .unwrap();
        assert!(
            client2.health_check().await.is_err(),
            "duplicate conflicting Content-Length headers must be rejected"
        );
        let _ = srv2.await;
    }

    #[tokio::test]
    async fn r4_09_hyper_client_rejects_oversized_response_headers_over_32kib() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                // Send > 32 KiB of response headers in one write — hyper `max_header_size(32 KiB)`
                // must reject it immediately before parsing/accepting the response.
                let pad = "x".repeat(4096);
                let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                for i in 0..10 {
                    resp.push_str(&format!("X-Pad-{i}: {pad}\r\n"));
                }
                let body = r#"{"version":"v1.19.34"}"#;
                resp.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                ));
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let client = MihomoControllerClient::new_for_pid(
            port,
            Zeroizing::new("synthetic-secret".into()),
            Some(std::process::id()),
        )
        .unwrap();
        let err = client.health_check().await.unwrap_err();
        assert!(
            err.to_string().contains("failed") || err.to_string().contains("timed out"),
            "oversized >32 KiB headers must be rejected by hyper max_header_size, got {err}"
        );
        let _ = srv.await;
    }
}
