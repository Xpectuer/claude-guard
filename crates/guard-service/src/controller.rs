use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
use serde_json::json;
use shared_types::ipc::{ProxiesListResult, ProxyGroupInfo};
use shared_types::TEAM_EXIT_PROXY_NAME;
use zeroize::Zeroizing;

use crate::error::ServiceError;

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
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Verify via OS kernel socket tables that `expected_pid` actively holds a TCP `LISTEN` socket
/// bound to `127.0.0.1:<port>` BEFORE transmitting `Authorization: Bearer <secret>` (R-07).
///
/// Prevents a local port-squatter process that grabbed the ephemeral port from receiving the
/// controller session secret or spoofing `/version`.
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
        macos_socket_owner::verify_pid_listens_on_loopback_port(expected_pid, port)
    }

    #[cfg(target_os = "linux")]
    {
        linux_socket_owner::verify_pid_listens_on_loopback_port(expected_pid, port)
    }

    #[cfg(windows)]
    {
        windows_socket_owner::verify_pid_listens_on_loopback_port(expected_pid, port)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "loopback controller PID ownership verification is not supported on this OS".into(),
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
    const INI_IPV4: u8 = 1;
    // Exact byte offsets in Darwin `struct socket_fdinfo` (792 bytes on arm64/x86_64 macOS):
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_SOI_FAMILY: usize = 184;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INA46_ADDR4: usize = 324;
    const OFF_TCPSI_STATE: usize = 344;

    pub(super) fn verify_pid_listens_on_loopback_port(
        expected_pid: u32,
        port: u16,
    ) -> Result<(), ServiceError> {
        let pid = expected_pid as libc::c_int;
        let fd_size = std::mem::size_of::<libc::proc_fdinfo>();

        // First call with NULL buffer queries required buffer size in bytes.
        let bytes_needed = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        if bytes_needed <= 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "controller PID {expected_pid} is not accessible for socket ownership check"
            )));
        }

        // Allocate with slack in case FDs opened between size query and fetch.
        let count = (bytes_needed as usize / fd_size).saturating_add(16);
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
        let actual_count = (actual_bytes as usize) / fd_size;

        // 8-byte aligned scratch buffer holding `struct socket_fdinfo` (792 bytes).
        let mut raw_words = [0u64; 100];
        let raw_bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(
                raw_words.as_mut_ptr().cast::<u8>(),
                SOCKET_FDINFO_SIZE,
            )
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
            if (rc as usize) < SOCKET_FDINFO_SIZE {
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
            let addr4 = &raw_bytes[OFF_INA46_ADDR4..OFF_INA46_ADDR4 + 4];

            if family == libc::AF_INET
                && kind == SOCKINFO_TCP
                && tcp_state == TSI_S_LISTEN
                && (vflag & INI_IPV4) != 0
                && local_port == port
                && addr4 == [127, 0, 0, 1]
            {
                return Ok(());
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback port {port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
        )))
    }
}

#[cfg(target_os = "linux")]
mod linux_socket_owner {
    use std::collections::HashSet;
    use std::fs;

    use crate::error::ServiceError;

    pub(super) fn verify_pid_listens_on_loopback_port(
        expected_pid: u32,
        port: u16,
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

        let target_local = format!("0100007F:{port:04X}");
        let tcp_table = fs::read_to_string("/proc/net/tcp").map_err(|_| {
            ServiceError::MihomoOperation(
                "failed reading /proc/net/tcp for controller ownership verification".into(),
            )
        })?;

        for line in tcp_table.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Columns: sl local_address rem_address st ... inode
            if cols.len() >= 10
                && cols[1].eq_ignore_ascii_case(&target_local)
                && cols[3] == "0A"
                && socket_inodes.contains(cols[9])
            {
                return Ok(());
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback port {port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
        )))
    }
}

#[cfg(windows)]
mod windows_socket_owner {
    use std::ffi::c_void;

    use crate::error::ServiceError;

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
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

    pub(super) fn verify_pid_listens_on_loopback_port(
        expected_pid: u32,
        port: u16,
    ) -> Result<(), ServiceError> {
        let mut size: u32 = 0;
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return Err(ServiceError::MihomoOperation(format!(
                "GetExtendedTcpTable size query failed (error {rc})"
            )));
        }

        // Aligned `Vec<u32>` guarantees alignment for `dwNumEntries` and `MibTcpRowOwnerPid`.
        let words = (size as usize).div_ceil(std::mem::size_of::<u32>()) + 16;
        let mut buf = vec![0u32; words];
        let mut buf_bytes = (buf.len() * std::mem::size_of::<u32>()) as u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut buf_bytes,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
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
        let max_rows = (buf_bytes as usize).saturating_sub(4) / row_size;
        let rows_count = num_entries.min(max_rows);
        let rows_ptr = unsafe { buf.as_ptr().add(1).cast::<MibTcpRowOwnerPid>() };

        let loopback_net_order = u32::from_ne_bytes([127, 0, 0, 1]);
        let expected_port_be = u32::from(port.to_be());

        for idx in 0..rows_count {
            let row = unsafe { &*rows_ptr.add(idx) };
            if row.dw_owning_pid == expected_pid
                && row.dw_local_addr == loopback_net_order
                && (row.dw_local_port & 0xFFFF) == expected_port_be
            {
                return Ok(());
            }
        }

        Err(ServiceError::MihomoOperation(format!(
            "controller loopback port {port} is NOT owned by managed mihomo PID {expected_pid} (refusing to transmit controller secret)"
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

/// Privileged local HTTP client for the managed `mihomo` `external-controller`.
///
/// Strictly enforces:
/// - Loopback-only target (`127.0.0.1:<port>`)
/// - Kernel-verified listener PID ownership BEFORE transmitting `Authorization: Bearer` (R-07)
/// - `.no_proxy()` (never routed through system/env proxies)
/// - In-memory `Zeroizing<String>` secret (never logged or returned via IPC)
/// - Server-side hard filtering of `TEAM-CLAUDE-EXIT` and built-in proxy targets
#[derive(Clone)]
pub struct MihomoControllerClient {
    addr: SocketAddr,
    secret: Zeroizing<String>,
    expected_pid: Option<u32>,
    http: reqwest::Client,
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
    /// OS socket ownership before sending the session Bearer secret (R-07).
    pub fn new_for_pid(
        port: u16,
        secret: Zeroizing<String>,
        expected_pid: Option<u32>,
    ) -> Result<Self, ServiceError> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| {
                ServiceError::MihomoOperation("failed to construct controller HTTP client".into())
            })?;
        Ok(Self {
            addr,
            secret,
            expected_pid,
            http,
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    pub(crate) fn secret_clone(&self) -> Zeroizing<String> {
        self.secret.clone()
    }

    fn verify_controller_owner(&self) -> Result<(), ServiceError> {
        if let Some(pid) = self.expected_pid {
            verify_loopback_listener_owned_by_pid(self.addr.port(), pid)?;
        }
        Ok(())
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn auth_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.secret.as_str()))
    }

    /// Check controller liveness (`GET /version`), verifying PID socket ownership BEFORE sending
    /// the Bearer token and validating a non-empty JSON `version` field (R-07).
    pub async fn health_check(&self) -> Result<(), ServiceError> {
        self.verify_controller_owner()?;
        let url = format!("{}/version", self.base_url());
        let auth = self.auth_header_value();
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller health check request failed".into())
            })?;
        if !resp.status().is_success() {
            return Err(ServiceError::MihomoOperation(format!(
                "controller health check returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let parsed: MihomoVersionResponse = resp.json().await.map_err(|_| {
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

    /// Hot-reload `mihomo` configuration from `runtime_yaml_path` (`PUT /configs?force=true`).
    pub async fn reload_config(&self, runtime_yaml_path: &Path) -> Result<(), ServiceError> {
        self.verify_controller_owner()?;
        let url = format!("{}/configs?force=true", self.base_url());
        let auth = self.auth_header_value();
        let path_str = runtime_yaml_path.to_str().ok_or_else(|| {
            ServiceError::MihomoOperation("runtime.yaml path is not valid UTF-8".into())
        })?;

        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .json(&json!({ "path": path_str }))
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller config reload request failed".into())
            })?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "mihomo hot-reload rejected with HTTP {}",
                resp.status().as_u16()
            )))
        }
    }

    /// Query `GET /proxies` and hard-filter out `TEAM-CLAUDE-EXIT`, `GLOBAL`, `DIRECT`,
    /// `REJECT`, `REJECT-DROP`, `PASS`, `COMPATIBLE`, `DEFAULT`, and non-selectable entries.
    pub async fn list_filtered_proxies(&self) -> Result<ProxiesListResult, ServiceError> {
        self.verify_controller_owner()?;
        let url = format!("{}/proxies", self.base_url());
        let auth = self.auth_header_value();
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller proxies.list request failed".into())
            })?;

        if !resp.status().is_success() {
            return Err(ServiceError::MihomoOperation(format!(
                "controller proxies.list returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let parsed: MihomoProxiesResponse = resp.json().await.map_err(|_| {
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
                    !is_forbidden_proxy_name(current)
                        && filtered_all.iter().any(|m| m == current)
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
    ///
    /// Rejects any attempt to touch `TEAM-CLAUDE-EXIT` (case-insensitive), built-in reserved names,
    /// or groups/proxies absent from the server-side filtered allowlist.
    pub async fn select_proxy(&self, group: &str, proxy: &str) -> Result<(), ServiceError> {
        validate_proxy_identifier(group, "group")?;
        validate_proxy_identifier(proxy, "proxy")?;

        let group_trimmed = group.trim();
        let proxy_trimmed = proxy.trim();

        // Enforce strict allowlist membership against live filtered groups before forwarding PUT.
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

        self.verify_controller_owner()?;
        let encoded_group = encode_path_segment(group_trimmed);
        let url = format!("{}/proxies/{encoded_group}", self.base_url());
        let auth = self.auth_header_value();

        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, auth.as_str())
            .json(&json!({ "name": proxy_trimmed }))
            .send()
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation("controller proxies.select request failed".into())
            })?;

        if resp.status().is_success() {
            Ok(())
        } else {
            Err(ServiceError::MihomoOperation(format!(
                "controller proxies.select returned HTTP {}",
                resp.status().as_u16()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn r07_controller_refuses_to_send_bearer_secret_to_non_owned_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let received_clone = Arc::clone(&received_bytes);

        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    received_clone.fetch_add(n, Ordering::SeqCst);
                }
            }
        });

        // Positive check: current process owns `listener`.
        assert!(verify_loopback_listener_owned_by_pid(port, std::process::id()).is_ok());

        // Negative check: pretend our managed mihomo is a DIFFERENT PID (e.g. PID 1 or nonexistent).
        let wrong_pid = if std::process::id() == 1 { 2 } else { 1 };
        let client = MihomoControllerClient::new_for_pid(
            port,
            Zeroizing::new("secret-must-never-be-transmitted".into()),
            Some(wrong_pid),
        )
        .unwrap();

        let err = client.health_check().await.unwrap_err();
        assert!(
            err.to_string().contains("NOT owned by managed mihomo PID")
                || err.to_string().contains("not accessible"),
            "unexpected error: {err}"
        );

        // Give acceptor brief moment; ZERO bytes must ever reach the squatter listener!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            received_bytes.load(Ordering::SeqCst),
            0,
            "controller transmitted bytes to an unverified loopback squatter!"
        );

        srv.abort();
    }
}
