use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use shared_types::ipc::{ConflictProcess, DetectionState, EnvInspectResult, LegacyRolloutFinding};

use crate::error::ServiceError;
use crate::platform_user;

const MAX_SHELL_PROFILE_BYTES: usize = 512 * 1024;
const DEFAULT_ENV_CMD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ENV_CMD_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Expected IPv4 address configured on Claude Guard's managed `mihomo` TUN interface (P1-A).
pub const EXPECTED_MANAGED_TUN_IPV4: &str = "198.18.0.1";
/// Expected IPv6 address configured on Claude Guard's managed `mihomo` TUN interface (P1-A).
pub const EXPECTED_MANAGED_TUN_IPV6: &str = "fdfe:dcba:9876::1";

/// Spawn an external OS inspection/remediation command with a unified deadline, bounded
/// stdout/stderr capture, and Unix process-group isolation so hung OS utilities (`scutil`,
/// `networksetup`, `ps`, `lsof`, `ifconfig`, `powershell`, `netsh`, `tasklist`) can NEVER
/// stall the service or daemon shutdown (R3-11).
pub(crate) fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<Output, ServiceError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        ServiceError::Internal(format!(
            "failed executing command `{program}`: {}",
            e.kind()
        ))
    })?;
    let child_pid = child.id();

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<Vec<u8>>(1);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Vec<u8>>(1);

    if let Some(mut stdout) = child.stdout.take() {
        let cap = max_output_bytes;
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.by_ref().take(cap as u64).read_to_end(&mut buf);
            let _ = stdout_tx.send(buf);
        });
    } else {
        let _ = stdout_tx.send(Vec::new());
    }

    if let Some(mut stderr) = child.stderr.take() {
        let cap = max_output_bytes;
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.by_ref().take(cap as u64).read_to_end(&mut buf);
            let _ = stderr_tx.send(buf);
        });
    } else {
        let _ = stderr_tx.send(Vec::new());
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_child_tree(&mut child, child_pid);
                    return Err(ServiceError::Internal(format!(
                        "command `{program}` timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                kill_child_tree(&mut child, child_pid);
                return Err(ServiceError::Internal(format!(
                    "failed polling command `{program}`: {}",
                    e.kind()
                )));
            }
        }
    };

    let mut stdout_bytes = match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(b) => b,
        Err(_) => {
            kill_child_tree(&mut child, child_pid);
            stdout_rx
                .recv_timeout(Duration::from_millis(200))
                .unwrap_or_default()
        }
    };
    let stderr_bytes = match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(b) => b,
        Err(_) => {
            kill_child_tree(&mut child, child_pid);
            stderr_rx
                .recv_timeout(Duration::from_millis(200))
                .unwrap_or_default()
        }
    };
    if stdout_bytes.len() > max_output_bytes {
        stdout_bytes.truncate(max_output_bytes);
    }

    Ok(Output {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    })
}

fn kill_child_tree(child: &mut std::process::Child, pid: u32) {
    #[cfg(unix)]
    if pid > 0 {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
    let _ = child.kill();
    let _ = child.wait();
}

/// Known proxy / TUN software names that conflict with Claude Guard's single-kernel TUN.
const CONFLICT_PROCESS_PATTERNS: &[(&str, &str)] = &[
    ("clash-verge-service", "Clash Verge Service"),
    ("clash-verge", "Clash Verge"),
    ("mihomo-party", "Mihomo Party"),
    ("flclash", "FlClash"),
    ("sing-box", "sing-box (旧版或第三方内核)"),
    ("clashx", "ClashX"),
    ("clash-meta", "Clash Meta"),
    ("mihomo", "外部 mihomo 内核"),
    ("v2rayn", "v2rayN"),
    ("v2rayu", "V2rayU"),
    ("nekobox", "NekoBox"),
    ("nekoray", "NekoRay"),
];

/// Abstract host environment operations (real OS implementation in production, injectable in tests).
pub trait EnvOperations: Send + Sync {
    fn inspect(
        &self,
        managed_mihomo_pid: Option<u32>,
        legacy_port: u16,
        shell_profiles: &[PathBuf],
    ) -> EnvInspectResult;

    /// Strictly fallible conflict-process scan used by `tunnel.start` precheck (F-14: fail-closed).
    fn detect_conflicts(
        &self,
        managed_mihomo_pid: Option<u32>,
    ) -> Result<Vec<ConflictProcess>, ServiceError>;

    fn disable_system_proxy(&self) -> Result<(), ServiceError>;

    fn stop_legacy_singbox(&self, legacy_port: u16) -> Result<Vec<u32>, ServiceError>;

    /// Flush OS DNS resolver cache (P0-2: prevents stale direct-IP / fake-IP DNS entries across
    /// `tunnel.start` and `tunnel.stop` transitions).
    fn flush_dns_cache(&self) -> Result<(), ServiceError> {
        Ok(())
    }

    /// Inspect and clean up stale Wintun/TUN default routes left behind after an unclean shutdown (P1-2).
    fn cleanup_stale_tun_routes(&self) -> Result<Vec<String>, ServiceError> {
        Ok(Vec::new())
    }

    /// Snapshot ALL pre-existing host network interfaces (including Down and non-`tun` adapters)
    /// BEFORE spawning `mihomo` using stable platform identifiers (P1-A).
    ///
    /// Fails closed (`Err`) if the OS enumeration command fails; callers MUST NEVER downgrade
    /// snapshot errors to an empty baseline!
    fn snapshot_pre_spawn_interfaces(&self) -> Result<BTreeSet<String>, ServiceError> {
        Ok(BTreeSet::new())
    }

    /// Verify OS-level active TUN interface AND route takeover evidence after `mihomo` starts (DEF-NP-01).
    ///
    /// Returns `true` ONLY when both an active TUN interface and routing evidence exist so a
    /// bare `/version` HTTP 200 without working TUN routing can NEVER promote the tunnel to `READY`.
    fn verify_tun_and_route_evidence(
        &self,
        managed_mihomo_pid: Option<u32>,
        legacy_port: u16,
    ) -> bool {
        !self
            .inspect(managed_mihomo_pid, legacy_port, &[])
            .tun_interfaces
            .is_empty()
    }

    /// Verify OS-level active managed TUN interface AND dual-stack IPv4+IPv6 route takeover evidence
    /// while rejecting any interface whose stable ID was present in `pre_existing_interfaces` (P1-A).
    fn verify_tun_and_route_evidence_with_baseline(
        &self,
        managed_mihomo_pid: Option<u32>,
        legacy_port: u16,
        _pre_existing_interfaces: &BTreeSet<String>,
    ) -> bool {
        self.verify_tun_and_route_evidence(managed_mihomo_pid, legacy_port)
    }
}

/// Kill-switch fallback terminator for managed Claude Desktop and isolated Chrome processes (P0-1).
///
/// Only invoked when fail-closed kill-switch reload fails or `mihomo` crashes unexpectedly.
pub trait ManagedProcessTerminator: Send + Sync {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError>;
}

/// Safe no-op terminator for non-killswitch tests (prevents tests from ever signaling host apps).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProcessTerminator;

impl ManagedProcessTerminator for NoopProcessTerminator {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        Ok(Vec::new())
    }
}

/// Real OS-backed managed Claude app terminator (scoped strictly to the target interactive user's
/// Claude Desktop app and Claude Guard's isolated `chrome-profile` browser instances).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProcessTerminator;

impl ManagedProcessTerminator for SystemProcessTerminator {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        terminate_managed_claude_apps_os()
    }
}

/// Real OS-backed environment inspector and remediator.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnvOperations;

impl EnvOperations for SystemEnvOperations {
    fn inspect(
        &self,
        managed_mihomo_pid: Option<u32>,
        legacy_port: u16,
        shell_profiles: &[PathBuf],
    ) -> EnvInspectResult {
        let system_proxy_state = detect_system_proxy_state();
        let system_proxy_enabled = system_proxy_state == DetectionState::Enabled;
        let (conflict_detection_state, conflict_processes) =
            match detect_conflict_processes_os(managed_mihomo_pid) {
                Ok(list) => {
                    let state = if list.is_empty() {
                        DetectionState::Disabled
                    } else {
                        DetectionState::Enabled
                    };
                    (state, list)
                }
                Err(err) => (
                    DetectionState::Unknown,
                    vec![ConflictProcess {
                        pid: 0,
                        name: "process-enumeration-failed".into(),
                        detail: Some(format!(
                            "冲突进程枚举失败（fail-closed，无法确认安全状态）：{err}"
                        )),
                    }],
                ),
            };
        let tun_interfaces = detect_active_tun_interfaces();
        let mut legacy_rollout_findings = Vec::new();

        for proc_info in &conflict_processes {
            if is_singbox_process_name(&proc_info.name) {
                legacy_rollout_findings.push(LegacyRolloutFinding {
                    kind: "legacy_singbox_process".into(),
                    location: format!("pid:{}", proc_info.pid),
                    description:
                        "检测到旧版 team-rollout 或后台 sing-box 进程正在运行，建议先一键停止"
                            .into(),
                });
            }
        }

        if check_legacy_port_listening(legacy_port) {
            legacy_rollout_findings.push(LegacyRolloutFinding {
                kind: "legacy_proxy_port".into(),
                location: format!("127.0.0.1:{legacy_port}"),
                description: format!(
                    "检测到本机 127.0.0.1:{legacy_port} 正在监听（旧版 team-rollout 本地代理端口），可能干扰专线流量"
                ),
            });
        }

        for profile_path in shell_profiles {
            if let Some(finding) =
                inspect_shell_profile_for_legacy_rollout(profile_path, legacy_port)
            {
                legacy_rollout_findings.push(finding);
            }
        }

        EnvInspectResult {
            system_proxy_enabled,
            system_proxy_state,
            conflict_detection_state,
            conflict_processes,
            tun_interfaces,
            legacy_rollout_findings,
        }
    }

    fn detect_conflicts(
        &self,
        managed_mihomo_pid: Option<u32>,
    ) -> Result<Vec<ConflictProcess>, ServiceError> {
        detect_conflict_processes_os(managed_mihomo_pid)
    }

    fn disable_system_proxy(&self) -> Result<(), ServiceError> {
        disable_system_proxy_os()
    }

    fn stop_legacy_singbox(&self, legacy_port: u16) -> Result<Vec<u32>, ServiceError> {
        stop_legacy_singbox_os(legacy_port)
    }

    fn flush_dns_cache(&self) -> Result<(), ServiceError> {
        flush_dns_cache_os()
    }

    fn cleanup_stale_tun_routes(&self) -> Result<Vec<String>, ServiceError> {
        cleanup_stale_tun_routes_os()
    }

    fn snapshot_pre_spawn_interfaces(&self) -> Result<BTreeSet<String>, ServiceError> {
        snapshot_pre_spawn_interfaces_os()
    }

    fn verify_tun_and_route_evidence(
        &self,
        _managed_mihomo_pid: Option<u32>,
        _legacy_port: u16,
    ) -> bool {
        verify_managed_tun_and_dual_stack_routes_os(&BTreeSet::new())
    }

    fn verify_tun_and_route_evidence_with_baseline(
        &self,
        _managed_mihomo_pid: Option<u32>,
        _legacy_port: u16,
        pre_existing_interfaces: &BTreeSet<String>,
    ) -> bool {
        verify_managed_tun_and_dual_stack_routes_os(pre_existing_interfaces)
    }
}

/// Parse `scutil --proxy` output on macOS and return `true` if any HTTP/HTTPS/SOCKS/AutoProxy is active.
pub fn parse_scutil_proxy_output(output: &str) -> bool {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if matches!(
            key,
            "HTTPEnable"
                | "HTTPSEnable"
                | "SOCKSEnable"
                | "ProxyAutoConfigEnable"
                | "ProxyAutoDiscoveryEnable"
        ) && value == "1"
        {
            return true;
        }
    }
    false
}

/// Parse `networksetup -listallnetworkservices` output into enabled service names (F-21).
///
/// Preserves full service names containing spaces (e.g. `"Thunderbolt Bridge"`,
/// `"USB 10/100/1000 LAN"`) and skips the header note using the locale-agnostic `(*)` marker
/// rather than relying solely on the English `"An asterisk"` prefix.
pub fn parse_networksetup_services(output: &str) -> Vec<String> {
    let mut services = Vec::new();
    for (idx, raw_line) in output.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('*') {
            continue;
        }
        // The first informational line explains the `(*)` disabled marker across locales.
        if idx == 0 && (line.contains("(*)") || line.starts_with("An asterisk")) {
            continue;
        }
        services.push(line.to_string());
    }
    services
}

/// Parse Unix `ps -axo pid=,comm=` output to identify conflicting proxy/TUN processes.
///
/// Using `pid=,comm=` (without `args=`) preserves spaces inside macOS `.app` bundle paths
/// such as `/Applications/Mihomo Party.app/Contents/MacOS/mihomo-party`.
pub fn parse_ps_conflicts(
    output: &str,
    self_pid: u32,
    managed_mihomo_pid: Option<u32>,
) -> Vec<ConflictProcess> {
    let mut conflicts = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid || managed_mihomo_pid == Some(pid) {
            continue;
        }
        let comm = rest.trim();
        if comm.is_empty() {
            continue;
        }
        let basename = Path::new(comm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(comm)
            .to_ascii_lowercase();

        if let Some((pattern, label)) = match_conflict_name(&basename) {
            conflicts.push(ConflictProcess {
                pid,
                name: pattern.to_string(),
                detail: Some(format!("检测到冲突代理进程：{label}")),
            });
        }
    }
    conflicts
}

/// Parse Windows `tasklist /FO CSV /NH` output to identify conflicting proxy/TUN processes.
pub fn parse_windows_tasklist_conflicts(
    output: &str,
    self_pid: u32,
    managed_mihomo_pid: Option<u32>,
) -> Vec<ConflictProcess> {
    let mut conflicts = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split("\",\"")
            .map(|c| c.trim_matches('"'))
            .collect();
        if cols.len() < 2 {
            continue;
        }
        let image = cols[0].to_ascii_lowercase();
        let image_stem = image.strip_suffix(".exe").unwrap_or(&image);
        let Ok(pid) = cols[1].trim().parse::<u32>() else {
            continue;
        };
        if pid == self_pid || managed_mihomo_pid == Some(pid) {
            continue;
        }
        if let Some((pattern, label)) = match_conflict_name(image_stem) {
            conflicts.push(ConflictProcess {
                pid,
                name: pattern.to_string(),
                detail: Some(format!("检测到冲突代理进程：{label}")),
            });
        }
    }
    conflicts
}

fn match_conflict_name(lower_basename: &str) -> Option<(&'static str, &'static str)> {
    let normalized = lower_basename.strip_suffix(".exe").unwrap_or(lower_basename);
    for &(pattern, label) in CONFLICT_PROCESS_PATTERNS {
        if normalized == pattern || normalized.starts_with(&format!("{pattern}-")) {
            return Some((pattern, label));
        }
    }
    None
}

fn is_singbox_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem == "sing-box"
}

/// Narrow legacy `team-rollout` `sing-box` matcher (F-16):
///
/// Parses `ps -axo pid=,uid=,args=` output and returns ONLY PIDs that satisfy ALL of:
/// 1. Executable basename is `sing-box`
/// 2. Process UID matches `allowed_uid` (fail-closed if `None`)
/// 3. Process is either listening on `legacy_port` (`port_listener_pids`) OR its command line /
///    path carries explicit legacy `team-rollout` / `claude-*` / `legacy_port` markers.
pub fn parse_unix_legacy_singbox_candidates(
    ps_pid_uid_args_output: &str,
    allowed_uid: Option<u32>,
    legacy_port: u16,
    port_listener_pids: &[u32],
    self_pid: u32,
) -> Vec<u32> {
    let Some(expected_uid) = allowed_uid else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for line in ps_pid_uid_args_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, after_pid)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let after_pid = after_pid.trim_start();
        let Some((uid_str, args_raw)) = after_pid.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if uid != expected_uid {
            continue;
        }
        let args = args_raw.trim();
        if !cmdline_is_singbox_executable(args) {
            continue;
        }
        if port_listener_pids.contains(&pid) || cmdline_matches_legacy_rollout(args, legacy_port) {
            matched.push(pid);
        }
    }
    matched
}

fn cmdline_is_singbox_executable(args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Check quoted argv[0] or first whitespace-delimited token, plus paths with spaces ending in `/sing-box`.
    let first = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    if is_singbox_process_name(base) {
        return true;
    }
    // Handle macOS paths containing spaces before `/sing-box` (e.g. `/Users/a/Library/Application Support/team-rollout/sing-box run ...`).
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find("/sing-box") {
        let after = &lower[pos + "/sing-box".len()..];
        if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
            return true;
        }
    }
    false
}

/// Return `true` if a `sing-box` command line carries explicit legacy `team-rollout` markers (F-16).
pub fn cmdline_matches_legacy_rollout(args: &str, legacy_port: u16) -> bool {
    let lower = args.to_ascii_lowercase();
    let port_colon = format!(":{legacy_port}");
    lower.contains("team-rollout")
        || lower.contains("claude-team")
        || lower.contains("claude-relay")
        || lower.contains("claude-guard")
        || lower.contains("sing-box-claude")
        || lower.contains(&port_colon)
}

/// Parse `ifconfig` output (macOS/BSD) to list active (`UP` + `RUNNING`) TUN interfaces with an IP address.
pub fn parse_ifconfig_tun_interfaces(output: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current_iface: Option<String> = None;
    let mut is_up_running = false;
    let mut has_ip = false;

    let flush = |iface: &mut Option<String>, up_running: bool, ip: bool, out: &mut Vec<String>| {
        if let Some(name) = iface.take() {
            let lower = name.to_ascii_lowercase();
            let is_tun = lower.starts_with("utun")
                || lower.starts_with("tun")
                || lower.starts_with("wintun");
            if is_tun && up_running && ip {
                out.push(name);
            }
        }
    };

    for line in output.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            flush(&mut current_iface, is_up_running, has_ip, &mut result);
            if let Some((name, rest)) = line.split_once(':') {
                current_iface = Some(name.trim().to_string());
                is_up_running = rest.contains("UP") && rest.contains("RUNNING");
                has_ip = false;
            }
        } else if current_iface.is_some() {
            let trimmed = line.trim();
            if trimmed.starts_with("inet ") || trimmed.starts_with("inet6 ") {
                has_ip = true;
            }
        }
    }
    flush(&mut current_iface, is_up_running, has_ip, &mut result);
    result
}

/// Parse Windows `netsh interface show interface` output into active TUN/Wintun interface names (F-21).
///
/// Preserves full interface names containing spaces (e.g. `"Claude Guard Wintun"`,
/// `"Mihomo TUN Adapter"`) and handles both English and localized Windows state labels.
pub fn parse_windows_netsh_tun_interfaces(output: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut past_separator = false;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().all(|c| c == '-' || c.is_whitespace()) && trimmed.contains("---") {
            past_separator = true;
            continue;
        }
        if !past_separator {
            continue;
        }

        let cols = split_columns_by_multi_space(trimmed);
        if cols.len() < 4 {
            continue;
        }

        let state = cols[1].trim().to_ascii_lowercase();
        let iface_name = cols[3..].join("  ");
        let name_lower = iface_name.to_ascii_lowercase();

        let is_connected = is_localized_connected_state(&state);
        let is_tun = name_lower.contains("wintun")
            || name_lower.contains("tun")
            || name_lower.contains("utun");

        if is_connected && is_tun {
            result.push(iface_name);
        }
    }
    result
}

fn split_columns_by_multi_space(line: &str) -> Vec<&str> {
    let mut cols = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b' ' || bytes[i] == b'\t' {
            let ws_start = i;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i - ws_start >= 2 || bytes[ws_start] == b'\t' {
                let segment = line[start..ws_start].trim();
                if !segment.is_empty() {
                    cols.push(segment);
                }
                start = i;
            }
        } else {
            i += 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        cols.push(tail);
    }
    cols
}

fn is_localized_connected_state(state_lower: &str) -> bool {
    // Reject known disconnected words explicitly first.
    if state_lower.contains("disconnected")
        || state_lower.contains("已断开")
        || state_lower.contains("已中斷")
        || state_lower.contains("getrennt")
        || state_lower.contains("déconnecté")
        || state_lower.contains("desconectado")
        || state_lower.contains("切断")
        || state_lower.contains("отключ")
    {
        return false;
    }
    state_lower == "connected"
        || state_lower == "已连接"
        || state_lower == "已連線"
        || state_lower == "verbunden"
        || state_lower == "connecté"
        || state_lower == "conectado"
        || state_lower == "接続済み"
        || state_lower == "подключено"
}

fn de_lossy_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s,
        Some(other) => other.to_string(),
    })
}

fn de_null_u32<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<u32>::deserialize(deserializer)?.unwrap_or(0))
}

#[derive(Debug, Deserialize)]
struct WindowsNetAdapterRecord {
    #[serde(rename = "InterfaceGuid", default, deserialize_with = "de_lossy_string")]
    interface_guid: String,
    #[serde(
        rename = "ifIndex",
        alias = "InterfaceIndex",
        default,
        deserialize_with = "de_null_u32"
    )]
    if_index: u32,
    #[serde(rename = "Name", default, deserialize_with = "de_lossy_string")]
    name: String,
    #[serde(
        rename = "InterfaceDescription",
        default,
        deserialize_with = "de_lossy_string"
    )]
    interface_description: String,
    #[serde(rename = "Status", default, deserialize_with = "de_lossy_string")]
    status: String,
}

/// Locale-independent parser for Windows PowerShell `Get-NetAdapter` JSON output (R-12).
///
/// Accepts either a single JSON object or a JSON array, filters to `Status == "Up"` (invariant
/// CIM enum value regardless of Windows UI language), and preserves exact interface names
/// containing arbitrary whitespace or Unicode characters.
pub fn parse_windows_netadapter_json(json_str: &str) -> Vec<String> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let records: Vec<WindowsNetAdapterRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WindowsNetAdapterRecord>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    records
        .into_iter()
        .filter(|r| {
            // `Status` is optional when already pre-filtered by `Where-Object { $_.Status -eq 'Up' }`.
            let status_ok = r.status.trim().is_empty() || r.status.eq_ignore_ascii_case("up");
            let combined = format!(
                "{} {}",
                r.name.to_ascii_lowercase(),
                r.interface_description.to_ascii_lowercase()
            );
            let is_tun = combined.contains("wintun")
                || combined.contains("tun")
                || combined.contains("utun");
            status_ok && is_tun && !r.name.trim().is_empty()
        })
        .map(|r| r.name)
        .collect()
}

/// Inspect a user shell profile (e.g. `~/.zshrc`, PowerShell `$PROFILE`) for legacy `team-rollout`
/// proxy wrappers (`127.0.0.1:17890` / `HTTP_PROXY` wrapper around `claude`).
///
/// Security (R-09, R3-14):
/// - On Unix, opens directly with `O_NOFOLLOW | O_NONBLOCK` and validates `fstat` (`is_file()` and
///   owner) on that SAME file descriptor before reading up to `MAX_SHELL_PROFILE_BYTES`, closing
///   stat-then-open symlink TOCTOU and blocking-FIFO DoS.
/// - On Windows, runs synchronously under `ImpersonateLoggedOnUser(console_user_token)` ->
///   reparse-free open + handle-anchored owner SID verification (strictly target interactive user
///   SID only, NEVER `SYSTEM` or `Administrators`) -> bounded read -> `RevertToSelf()`.
/// - Never echoes raw file contents into findings to prevent leaking unrelated shell secrets.
pub fn inspect_shell_profile_for_legacy_rollout(
    path: &Path,
    legacy_port: u16,
) -> Option<LegacyRolloutFinding> {
    let buf = read_shell_profile_safely(path)?;
    let text = String::from_utf8_lossy(&buf);

    let port_str = legacy_port.to_string();
    let host_port_ipv4 = format!("127.0.0.1:{port_str}");
    let host_port_local = format!("localhost:{port_str}");

    let mut found_port_ref = false;
    let mut found_claude_proxy_wrapper = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(&host_port_ipv4) || lower.contains(&host_port_local) {
            found_port_ref = true;
        }
        if (lower.contains("http_proxy")
            || lower.contains("https_proxy")
            || lower.contains("all_proxy"))
            && (lower.contains(&port_str) || lower.contains("claude"))
        {
            found_claude_proxy_wrapper = true;
        }
    }

    if found_port_ref || found_claude_proxy_wrapper {
        return Some(LegacyRolloutFinding {
            kind: "legacy_shell_wrapper".into(),
            location: path.display().to_string(),
            description: format!(
                "检测到 shell 配置文件残留旧版 team-rollout 代理包装（如 127.0.0.1:{legacy_port} 或 HTTP_PROXY/HTTPS_PROXY），请手动清理旧 claude() 函数与代理环境变量"
            ),
        });
    }

    None
}

/// Strict policy check verifying a Windows PowerShell profile file owner SID matches ONLY the
/// target interactive user SID (R3-14: NEVER allows `SYSTEM` `S-1-5-18` or `Administrators`
/// `S-1-5-32-544`, blocking cross-privilege hardlink/reparse reads of system files).
pub fn is_allowed_windows_profile_owner_sid(
    owner_sid: &str,
    target_user_sid: Option<&str>,
) -> bool {
    let trimmed = owner_sid.trim();
    if trimmed.is_empty() {
        return false;
    }
    target_user_sid.is_some_and(|target| {
        let t = target.trim();
        !t.is_empty() && trimmed.eq_ignore_ascii_case(t)
    })
}

/// Safely open and read up to `MAX_SHELL_PROFILE_BYTES` of a shell profile file without following
/// symlinks/reparse points or blocking on FIFOs (R-09, N-13, R3-14).
fn read_shell_profile_safely(path: &Path) -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let fd_meta = file.metadata().ok()?;
        if !fd_meta.is_file() {
            return None;
        }
        let euid = platform_user::current_euid();
        let owner = fd_meta.uid();
        let allowed_owner = if euid == 0 {
            platform_user::resolve_interactive_console_uid().is_some_and(|u| owner == u)
        } else {
            owner == euid || owner == 0
        };
        if !allowed_owner {
            return None;
        }
        let mut buf = Vec::new();
        file.by_ref()
            .take(MAX_SHELL_PROFILE_BYTES as u64)
            .read_to_end(&mut buf)
            .ok()?;
        Some(buf)
    }

    #[cfg(windows)]
    {
        read_windows_shell_profile_safely(path)
    }
}

#[cfg(windows)]
fn read_windows_shell_profile_safely(path: &Path) -> Option<Vec<u8>> {
    use std::ffi::c_void;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::Component;
    use std::ptr;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const ERROR_SUCCESS: u32 = 0;

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ImpersonateLoggedOnUser(h_token: *mut c_void) -> i32;
        fn RevertToSelf() -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    /// Synchronous RAII guard that reverts thread impersonation on exit (aborting the process
    /// if `RevertToSelf` ever fails so an impersonated token can NEVER leak onto a worker thread).
    struct ThreadImpersonationGuard {
        active: bool,
        token: *mut c_void,
    }

    impl Drop for ThreadImpersonationGuard {
        fn drop(&mut self) {
            if self.active && unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
            if !self.token.is_null() {
                unsafe {
                    CloseHandle(self.token);
                }
            }
        }
    }

    if !path.is_absolute() {
        return None;
    }

    let current_sid = platform_user::resolve_current_process_user_sid();
    let running_as_system = current_sid
        .as_deref()
        .is_none_or(platform_user::is_local_system_sid);
    let target_sid = if running_as_system {
        platform_user::resolve_interactive_console_user_sid()?
    } else {
        current_sid?
    };

    // R3-14: When running as LocalSystem, synchronously impersonate the active interactive user's
    // primary token BEFORE touching any user-writable path or opening the profile file!
    let _impersonation = if running_as_system {
        let token = platform_user::open_active_console_user_token_raw()?;
        if unsafe { ImpersonateLoggedOnUser(token) } == 0 {
            unsafe {
                CloseHandle(token);
            }
            return None;
        }
        Some(ThreadImpersonationGuard {
            active: true,
            token,
        })
    } else {
        None
    };

    // 1. Reject any reparse point / junction anywhere along the parent directory chain (N-13).
    let parent = path.parent()?;
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
                continue;
            }
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::Normal(part) => cur.push(part),
            Component::ParentDir => return None,
        }
        let meta = fs::symlink_metadata(&cur).ok()?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_dir() {
            return None;
        }
    }

    // 2. Open target with FILE_FLAG_OPEN_REPARSE_POINT under the interactive user's security context.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;

    // 3. Validate regular file & non-reparse attribute on THAT SAME open handle.
    let handle = file.as_raw_handle();
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return None;
    }
    if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return None;
    }

    // 4. Strictly require file owner SID == target interactive user SID (R3-14: NO SYSTEM/Admin!).
    let mut owner_sid: *mut c_void = ptr::null_mut();
    let mut sd: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS || sd.is_null() || owner_sid.is_null() {
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        return None;
    }

    let mut wide_sid: *mut u16 = ptr::null_mut();
    let conv_ok = unsafe { ConvertSidToStringSidW(owner_sid, &mut wide_sid) };
    unsafe {
        LocalFree(sd);
    }
    if conv_ok == 0 || wide_sid.is_null() {
        return None;
    }
    let owner_str = unsafe {
        let mut len = 0usize;
        while *wide_sid.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, len));
        LocalFree(wide_sid.cast::<c_void>());
        s
    };

    let owner_ok = is_allowed_windows_profile_owner_sid(&owner_str, Some(&target_sid))
        || (!running_as_system
            && platform_user::resolve_current_process_token_owner_sid()
                .as_deref()
                .is_some_and(|tok_owner| {
                    is_allowed_windows_profile_owner_sid(&owner_str, Some(tok_owner))
                }));
    if !owner_ok {
        return None;
    }

    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_SHELL_PROFILE_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// Check whether a local TCP service is currently listening on `127.0.0.1:<port>`.
pub fn check_legacy_port_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

/// Sign-extended Win32/Win64 predefined `HKEY_CURRENT_USER` (`(HKEY)(ULONG_PTR)(LONG)0x80000001`).
/// On Win64 this sign-extends to `0xFFFF_FFFF_8000_0001` (matching Windows SDK / `windows-sys`, P0-D).
pub const WINDOWS_HKEY_CURRENT_USER_RAW: usize = (-2_147_483_647_i32) as isize as usize;

/// Sign-extended Win32/Win64 predefined `HKEY_USERS` (`(HKEY)(ULONG_PTR)(LONG)0x80000003`).
/// On Win64 this sign-extends to `0xFFFF_FFFF_8000_0003` (matching Windows SDK / `windows-sys`, P0-D).
pub const WINDOWS_HKEY_USERS_RAW: usize = (-2_147_483_645_i32) as isize as usize;

/// Pure cross-platform evaluator for Windows `Internet Settings` registry values (P0-D).
///
/// Returns `DetectionState::Enabled` if either `ProxyEnable != 0` or `AutoConfigURL` is non-empty,
/// and `DetectionState::Disabled` otherwise.
pub fn evaluate_windows_proxy_registry_values(
    proxy_enable: Option<u32>,
    auto_config_url: Option<&str>,
) -> DetectionState {
    if proxy_enable.is_some_and(|v| v != 0)
        || auto_config_url.is_some_and(|s| !s.trim().is_empty())
    {
        DetectionState::Enabled
    } else {
        DetectionState::Disabled
    }
}

#[cfg(windows)]
pub fn detect_windows_system_proxy_state_os() -> DetectionState {
    use std::ffi::c_void;
    use std::ptr;

    const HKEY_CURRENT_USER: *mut c_void = WINDOWS_HKEY_CURRENT_USER_RAW as *mut c_void;
    const HKEY_USERS: *mut c_void = WINDOWS_HKEY_USERS_RAW as *mut c_void;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_MORE_DATA: i32 = 234;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: *mut c_void) -> i32;
    }

    struct RegKeyGuard(*mut c_void);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    let current_sid = platform_user::resolve_current_process_user_sid();
    let running_as_system = current_sid
        .as_deref()
        .is_none_or(platform_user::is_local_system_sid);

    let (root_hkey, subkey_str) = if running_as_system {
        let Some(console_sid) = platform_user::resolve_interactive_console_user_sid() else {
            return DetectionState::Unknown;
        };
        (
            HKEY_USERS,
            format!(r"{console_sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
        )
    } else {
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings".to_string(),
        )
    };

    let wide_subkey: Vec<u16> = subkey_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_hkey: *mut c_void = ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            root_hkey,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut raw_hkey,
        )
    };
    if open_rc != ERROR_SUCCESS || raw_hkey.is_null() {
        return DetectionState::Unknown;
    }
    let key = RegKeyGuard(raw_hkey);

    // 1. Read-only query of `ProxyEnable` (REG_DWORD).
    let wide_proxy_enable: Vec<u16> = "ProxyEnable"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut reg_type: u32 = 0;
    let mut dword_buf = [0u8; 4];
    let mut cb_data: u32 = 4;
    let rc_enable = unsafe {
        RegQueryValueExW(
            key.0,
            wide_proxy_enable.as_ptr(),
            ptr::null_mut(),
            &mut reg_type,
            dword_buf.as_mut_ptr(),
            &mut cb_data,
        )
    };
    let proxy_enable = if rc_enable == ERROR_SUCCESS && reg_type == REG_DWORD && cb_data == 4 {
        Some(u32::from_le_bytes(dword_buf))
    } else if rc_enable == ERROR_FILE_NOT_FOUND {
        None
    } else {
        return DetectionState::Unknown;
    };

    // 2. Read-only query of `AutoConfigURL` (REG_SZ / REG_EXPAND_SZ).
    let wide_pac: Vec<u16> = "AutoConfigURL"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut pac_type: u32 = 0;
    let mut pac_buf = vec![0u8; 2048];
    let mut pac_len: u32 = pac_buf.len() as u32;
    let mut rc_pac = unsafe {
        RegQueryValueExW(
            key.0,
            wide_pac.as_ptr(),
            ptr::null_mut(),
            &mut pac_type,
            pac_buf.as_mut_ptr(),
            &mut pac_len,
        )
    };
    if rc_pac == ERROR_MORE_DATA && pac_len > 0 && pac_len <= 64 * 1024 {
        pac_buf.resize(pac_len as usize, 0);
        rc_pac = unsafe {
            RegQueryValueExW(
                key.0,
                wide_pac.as_ptr(),
                ptr::null_mut(),
                &mut pac_type,
                pac_buf.as_mut_ptr(),
                &mut pac_len,
            )
        };
    }
    let auto_config_url =
        if rc_pac == ERROR_SUCCESS && (pac_type == REG_SZ || pac_type == REG_EXPAND_SZ) {
            let valid_bytes = (pac_len as usize).min(pac_buf.len());
            let utf16: Vec<u16> = pac_buf[..valid_bytes]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            Some(String::from_utf16_lossy(&utf16))
        } else if rc_pac == ERROR_FILE_NOT_FOUND {
            None
        } else {
            return DetectionState::Unknown;
        };

    evaluate_windows_proxy_registry_values(proxy_enable, auto_config_url.as_deref())
}

fn detect_system_proxy_state() -> DetectionState {
    #[cfg(target_os = "macos")]
    {
        match run_command_with_timeout(
            "scutil",
            &["--proxy"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if parse_scutil_proxy_output(&text) {
                    DetectionState::Enabled
                } else {
                    DetectionState::Disabled
                }
            }
            _ => DetectionState::Unknown,
        }
    }
    #[cfg(windows)]
    {
        // P0-D: Read-only registry inspection of the active interactive console user's
        // `Internet Settings` (`HKEY_USERS\<console_sid>\...` when LocalSystem, else `HKCU`).
        // Writes remain strictly on the desktop UI side (SPEC Section 6.2 #2).
        detect_windows_system_proxy_state_os()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        DetectionState::Unknown
    }
}

/// Flush host OS DNS cache with bounded timeouts (P0-2).
fn flush_dns_cache_os() -> Result<(), ServiceError> {
    #[cfg(target_os = "macos")]
    {
        let mut errors = Vec::new();
        match run_command_with_timeout(
            "dscacheutil",
            &["-flushcache"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {}
            Ok(out) => errors.push(format!(
                "dscacheutil -flushcache exited with {:?}",
                out.status.code()
            )),
            Err(e) => errors.push(format!("dscacheutil failed: {e}")),
        }
        match run_command_with_timeout(
            "killall",
            &["-HUP", "mDNSResponder"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {}
            Ok(out) => errors.push(format!(
                "killall -HUP mDNSResponder exited with {:?}",
                out.status.code()
            )),
            Err(e) => errors.push(format!("killall mDNSResponder failed: {e}")),
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ServiceError::Internal(format!(
                "macOS DNS cache flush reported warnings: {}",
                errors.join("; ")
            )))
        }
    }

    #[cfg(windows)]
    {
        let out = run_command_with_timeout(
            "ipconfig",
            &["/flushdns"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if out.status.success() {
            Ok(())
        } else {
            Err(ServiceError::Internal(format!(
                "ipconfig /flushdns exited with status {:?}",
                out.status.code()
            )))
        }
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        // Best-effort Linux DNS flush when systemd-resolved is present.
        if let Ok(out) = run_command_with_timeout(
            "resolvectl",
            &["flush-caches"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            if !out.status.success() {
                return Err(ServiceError::Internal(format!(
                    "resolvectl flush-caches exited with status {:?}",
                    out.status.code()
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct WindowsNetRouteRecord {
    #[serde(rename = "InterfaceIndex", alias = "ifIndex", default)]
    interface_index: u32,
    #[serde(rename = "InterfaceAlias", default)]
    interface_alias: String,
    #[serde(rename = "DestinationPrefix", default)]
    destination_prefix: String,
}

/// Cross-platform parser identifying stale Windows Wintun/Mihomo/Claude Guard default routes
/// (`0.0.0.0/0`, `::/0`, `::/1`, `8000::/1`, `198.18.0.0/15`) from PowerShell `Get-NetRoute` JSON (P1-2).
pub fn parse_stale_windows_wintun_routes(json_str: &str) -> Vec<(String, String)> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let records: Vec<WindowsNetRouteRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WindowsNetRouteRecord>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    records
        .into_iter()
        .filter(|r| {
            let alias = r.interface_alias.to_ascii_lowercase();
            let prefix = r.destination_prefix.trim();
            let is_managed_tun = alias.contains("claude guard")
                || alias.contains("mihomo")
                || alias.contains("wintun")
                || alias.contains("meta");
            let is_hijack_route = matches!(
                prefix,
                "0.0.0.0/0" | "0.0.0.0/1" | "128.0.0.0/1" | "::/0" | "::/1" | "8000::/1" | "198.18.0.0/15"
            );
            is_managed_tun && is_hijack_route && !r.interface_alias.trim().is_empty()
        })
        .map(|r| (r.interface_alias, r.destination_prefix))
        .collect()
}

fn ip_token_matches(token: &str, expected: &str) -> bool {
    let clean = token
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .split('%')
        .next()
        .unwrap_or("");
    match (
        clean.parse::<std::net::IpAddr>(),
        expected.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => clean.eq_ignore_ascii_case(expected.trim()),
    }
}

/// Parse `ifconfig` output (macOS/BSD) and return ONLY `UP` + `RUNNING` TUN interfaces carrying
/// BOTH Claude Guard's managed IPv4 (`198.18.0.1`) AND IPv6 (`fdfe:dcba:9876::1`) addresses (P1-A).
///
/// Unrelated active VPN interfaces (Tailscale, WireGuard, corporate VPN) do not match.
pub fn parse_ifconfig_managed_tun_interfaces(
    output: &str,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> Vec<String> {
    let mut result = Vec::new();
    let mut current_iface: Option<String> = None;
    let mut is_up_running = false;
    let mut has_expected_v4 = false;
    let mut has_expected_v6 = false;

    let flush = |iface: &mut Option<String>,
                 up_running: bool,
                 v4: bool,
                 v6: bool,
                 out: &mut Vec<String>| {
        if let Some(name) = iface.take() {
            let lower = name.to_ascii_lowercase();
            let is_tun = lower.starts_with("utun")
                || lower.starts_with("tun")
                || lower.starts_with("wintun");
            if is_tun && up_running && v4 && v6 {
                out.push(name);
            }
        }
    };

    for line in output.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            flush(
                &mut current_iface,
                is_up_running,
                has_expected_v4,
                has_expected_v6,
                &mut result,
            );
            if let Some((name, rest)) = line.split_once(':') {
                current_iface = Some(name.trim().to_string());
                is_up_running = rest.contains("UP") && rest.contains("RUNNING");
                has_expected_v4 = false;
                has_expected_v6 = false;
            }
        } else if current_iface.is_some() {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("inet"), Some(addr)) => {
                    if ip_token_matches(addr, expected_ipv4) {
                        has_expected_v4 = true;
                    }
                }
                (Some("inet6"), Some(addr)) => {
                    if ip_token_matches(addr, expected_ipv6) {
                        has_expected_v6 = true;
                    }
                }
                _ => {}
            }
        }
    }
    flush(
        &mut current_iface,
        is_up_running,
        has_expected_v4,
        has_expected_v6,
        &mut result,
    );
    result
}

/// Cross-platform parser checking macOS `netstat -rn -f inet` output for active TUN route takeover
/// (`default`, `0/1`, `128.0/1`, or `198.18`) bound to one of `active_tun_ifaces` (DEF-NP-01).
pub fn parse_macos_netstat_tun_routes(output: &str, active_tun_ifaces: &[String]) -> bool {
    if active_tun_ifaces.is_empty() {
        return false;
    }
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[0];
        let is_tun_dest = dest == "default"
            || dest == "0/1"
            || dest == "0.0.0.0/1"
            || dest == "128.0/1"
            || dest == "128/1"
            || dest == "128.0.0.0/1"
            || dest.starts_with("198.18");
        if !is_tun_dest {
            continue;
        }
        if cols
            .iter()
            .skip(1)
            .any(|col| active_tun_ifaces.iter().any(|iface| iface == col))
        {
            return true;
        }
    }
    false
}

/// Cross-platform parser checking macOS `netstat -rn -f inet` output for FULL IPv4 TUN route
/// takeover (`default` / `0.0.0.0/0` OR BOTH `0/1` AND `128.0/1`) bound to `iface` (P1-A).
///
/// Strictly rejects partial Fake-IP-only (`198.18.*`) or one-sided half-default (`0/1` alone) routes!
pub fn parse_macos_netstat_ipv4_full_tun_routes_for_iface(output: &str, iface: &str) -> bool {
    let mut has_default = false;
    let mut has_lower_half = false;
    let mut has_upper_half = false;

    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        if !cols.iter().skip(1).any(|col| *col == iface) {
            continue;
        }
        match cols[0] {
            "default" | "0.0.0.0/0" => has_default = true,
            "0/1" | "0.0.0.0/1" => has_lower_half = true,
            "128.0/1" | "128/1" | "128.0.0.0/1" => has_upper_half = true,
            _ => {}
        }
    }

    has_default || (has_lower_half && has_upper_half)
}

/// Cross-platform parser checking macOS `netstat -rn -f inet6` output for IPv6 TUN route takeover
/// (`default` / `::/0` OR BOTH `::/1` AND `8000::/1`) bound to `iface` (P1-A).
pub fn parse_macos_netstat_ipv6_tun_routes_for_iface(output: &str, iface: &str) -> bool {
    let mut has_default = false;
    let mut has_lower_half = false;
    let mut has_upper_half = false;

    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        if !cols.iter().skip(1).any(|col| *col == iface) {
            continue;
        }
        match cols[0] {
            "default" | "::/0" => has_default = true,
            "::/1" => has_lower_half = true,
            "8000::/1" => has_upper_half = true,
            _ => {}
        }
    }

    has_default || (has_lower_half && has_upper_half)
}

/// Parse macOS `ifconfig -l` output into the complete set of pre-existing host interface names
/// (including Down and address-less interfaces, P1-A). Returns `Err` if output is empty.
pub fn parse_macos_ifconfig_list(output: &str) -> Result<BTreeSet<String>, ServiceError> {
    let set: BTreeSet<String> = output
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if set.is_empty() {
        return Err(ServiceError::Internal(
            "ifconfig -l returned empty interface list (fail-closed pre-spawn baseline)".into(),
        ));
    }
    Ok(set)
}

/// Parse Linux `ip -o link show` output into the complete set of pre-existing host interface names
/// (including Down interfaces, P1-A). Returns `Err` if output is empty.
pub fn parse_linux_ip_link_names(output: &str) -> Result<BTreeSet<String>, ServiceError> {
    let mut set = BTreeSet::new();
    for line in output.lines() {
        let Some(raw_name) = line.split(':').nth(1) else {
            continue;
        };
        let name = raw_name.trim().split('@').next().unwrap_or("").trim();
        if !name.is_empty() {
            set.insert(name.to_string());
        }
    }
    if set.is_empty() {
        return Err(ServiceError::Internal(
            "ip -o link show returned empty interface list (fail-closed pre-spawn baseline)".into(),
        ));
    }
    Ok(set)
}

fn push_windows_adapter_stable_keys(
    interface_guid: &str,
    if_index: u32,
    name: &str,
    out: &mut BTreeSet<String>,
) {
    let guid = interface_guid
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase();
    let mut added_stable = false;
    if !guid.is_empty() {
        out.insert(format!("guid:{guid}"));
        added_stable = true;
    }
    if if_index > 0 {
        out.insert(format!("ifindex:{if_index}"));
        added_stable = true;
    }
    if !added_stable {
        let lower_name = name.trim().to_ascii_lowercase();
        if !lower_name.is_empty() {
            out.insert(format!("name:{lower_name}"));
        }
    }
}

fn windows_adapter_matches_baseline(
    interface_guid: &str,
    if_index: u32,
    name: &str,
    baseline: &BTreeSet<String>,
) -> bool {
    let guid = interface_guid
        .trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase();
    if !guid.is_empty() && baseline.contains(&format!("guid:{guid}")) {
        return true;
    }
    if if_index > 0 && baseline.contains(&format!("ifindex:{if_index}")) {
        return true;
    }
    let lower_name = name.trim().to_ascii_lowercase();
    if !lower_name.is_empty()
        && (baseline.contains(&format!("name:{lower_name}"))
            || baseline.iter().any(|k| k.eq_ignore_ascii_case(name.trim())))
    {
        return true;
    }
    false
}

/// P1-A: Windows pre-spawn interface baseline PowerShell command.
///
/// Explicitly passes `-IncludeHidden` so hidden/disconnected adapters are captured alongside
/// visible ones before `mihomo` spawns, and `-ErrorAction Stop` so enumeration failures fail
/// closed (`Err`) rather than producing a partial or empty baseline.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD: &str =
    "Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object InterfaceGuid,ifIndex,Name,Status | ConvertTo-Json -Compress";

/// Parse Windows PowerShell `Get-NetAdapter -IncludeHidden | Select-Object InterfaceGuid,ifIndex,Name,Status`
/// JSON output into the COMPLETE set of pre-existing adapter stable identifiers (P1-A).
///
/// Captures ALL adapters regardless of `Status` (including Down / Disconnected / Disabled) and
/// regardless of adapter name (including non-`"tun"` virtual adapters). Fails closed (`Err`) on
/// invalid or empty output!
pub fn parse_windows_all_adapter_ids_json(json_str: &str) -> Result<BTreeSet<String>, ServiceError> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::Internal(
            "Get-NetAdapter returned empty JSON (fail-closed pre-spawn baseline)".into(),
        ));
    }
    let records: Vec<WindowsNetAdapterRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|_| {
            ServiceError::Internal(
                "failed parsing Get-NetAdapter JSON array for pre-spawn baseline".into(),
            )
        })?
    } else if trimmed.starts_with('{') {
        vec![serde_json::from_str::<WindowsNetAdapterRecord>(trimmed).map_err(|_| {
            ServiceError::Internal(
                "failed parsing Get-NetAdapter JSON object for pre-spawn baseline".into(),
            )
        })?]
    } else {
        return Err(ServiceError::Internal(
            "unexpected Get-NetAdapter output format for pre-spawn baseline".into(),
        ));
    };

    let mut keys = BTreeSet::new();
    for rec in records {
        push_windows_adapter_stable_keys(&rec.interface_guid, rec.if_index, &rec.name, &mut keys);
    }
    if keys.is_empty() {
        return Err(ServiceError::Internal(
            "Get-NetAdapter returned zero identifiable adapters (fail-closed pre-spawn baseline)"
                .into(),
        ));
    }
    Ok(keys)
}

fn snapshot_pre_spawn_interfaces_os() -> Result<BTreeSet<String>, ServiceError> {
    #[cfg(target_os = "macos")]
    {
        let out = run_command_with_timeout(
            "ifconfig",
            &["-l"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "ifconfig -l exited with status {:?} during pre-spawn baseline snapshot",
                out.status.code()
            )));
        }
        parse_macos_ifconfig_list(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(target_os = "linux")]
    {
        let out = run_command_with_timeout(
            "ip",
            &["-o", "link", "show"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "ip -o link show exited with status {:?} during pre-spawn baseline snapshot",
                out.status.code()
            )));
        }
        parse_linux_ip_link_names(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(windows)]
    {
        let adapter_ps = format!(
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); {WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD}"
        );
        let out = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &adapter_ps],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "Get-NetAdapter -IncludeHidden exited with status {:?} during pre-spawn baseline snapshot",
                out.status.code()
            )));
        }
        parse_windows_all_adapter_ids_json(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "pre-spawn interface baseline snapshot unsupported on this platform".into(),
        ))
    }
}

/// Verify macOS managed TUN dual-stack evidence with full pre-spawn interface baseline exclusion (P1-A):
/// requires a single newly created `UP`+`RUNNING` `utun*`/`tun*` interface (NOT in `pre_existing_interfaces`)
/// carrying BOTH `expected_ipv4` and `expected_ipv6` AND bound to BOTH FULL IPv4 takeover routes
/// (`default` / `0.0.0.0/0` or BOTH `0/1` and `128.0/1`) AND FULL IPv6 takeover routes
/// (`default` / `::/0` or BOTH `::/1` and `8000::/1`).
pub fn verify_macos_managed_tun_dual_stack_evidence_with_baseline(
    ifconfig_out: &str,
    netstat_v4_out: &str,
    netstat_v6_out: &str,
    pre_existing_interfaces: &BTreeSet<String>,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    let managed = parse_ifconfig_managed_tun_interfaces(ifconfig_out, expected_ipv4, expected_ipv6);
    managed.iter().any(|iface| {
        if pre_existing_interfaces.contains(iface) {
            return false;
        }
        parse_macos_netstat_ipv4_full_tun_routes_for_iface(netstat_v4_out, iface)
            && parse_macos_netstat_ipv6_tun_routes_for_iface(netstat_v6_out, iface)
    })
}

/// Verify macOS managed TUN dual-stack evidence (P1-A, empty baseline convenience wrapper).
pub fn verify_macos_managed_tun_dual_stack_evidence(
    ifconfig_out: &str,
    netstat_v4_out: &str,
    netstat_v6_out: &str,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    verify_macos_managed_tun_dual_stack_evidence_with_baseline(
        ifconfig_out,
        netstat_v4_out,
        netstat_v6_out,
        &BTreeSet::new(),
        expected_ipv4,
        expected_ipv6,
    )
}

/// Verify Linux managed TUN dual-stack evidence with pre-existing baseline exclusion (P1-A).
/// Strictly requires FULL IPv4 takeover (`default`/`0.0.0.0/0` OR BOTH `0.0.0.0/1` & `128.0.0.0/1`)
/// AND FULL IPv6 takeover (`default`/`::/0` OR BOTH `::/1` & `8000::/1`) on a single newly created
/// interface carrying BOTH managed IPv4 & IPv6 addresses.
pub fn parse_linux_managed_tun_and_dual_stack_routes_with_baseline(
    ip_addr_out: &str,
    routes_v4_out: &str,
    routes_v6_out: &str,
    pre_existing_interfaces: &BTreeSet<String>,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    let mut v4_ifaces: Vec<String> = Vec::new();
    let mut v6_ifaces: Vec<String> = Vec::new();

    for line in ip_addr_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Format: `<idx>: <iface> inet <ip>/<prefix> ...`
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[1].trim_end_matches(':');
        let lower = iface.to_ascii_lowercase();
        let is_tun = lower.starts_with("tun") || lower.starts_with("utun") || lower.contains("meta");
        if !is_tun || pre_existing_interfaces.contains(iface) {
            continue;
        }
        if cols[2] == "inet" && ip_token_matches(cols[3], expected_ipv4) {
            v4_ifaces.push(iface.to_string());
        } else if cols[2] == "inet6" && ip_token_matches(cols[3], expected_ipv6) {
            v6_ifaces.push(iface.to_string());
        }
    }

    let managed: Vec<String> = v4_ifaces
        .into_iter()
        .filter(|i| v6_ifaces.iter().any(|j| j == i))
        .collect();

    managed.iter().any(|iface| {
        let dev_marker = format!("dev {iface}");
        let mut v4_default = false;
        let mut v4_lo = false;
        let mut v4_hi = false;
        for line in routes_v4_out.lines() {
            if !line.contains(&dev_marker) {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("default ") || trimmed.starts_with("0.0.0.0/0 ") {
                v4_default = true;
            } else if trimmed.starts_with("0.0.0.0/1 ") {
                v4_lo = true;
            } else if trimmed.starts_with("128.0.0.0/1 ") {
                v4_hi = true;
            }
        }
        let mut v6_default = false;
        let mut v6_lo = false;
        let mut v6_hi = false;
        for line in routes_v6_out.lines() {
            if !line.contains(&dev_marker) {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("default ") || trimmed.starts_with("::/0 ") {
                v6_default = true;
            } else if trimmed.starts_with("::/1 ") {
                v6_lo = true;
            } else if trimmed.starts_with("8000::/1 ") {
                v6_hi = true;
            }
        }
        (v4_default || (v4_lo && v4_hi)) && (v6_default || (v6_lo && v6_hi))
    })
}

/// Verify Linux managed TUN dual-stack evidence (empty baseline convenience wrapper, P1-A).
pub fn parse_linux_managed_tun_and_dual_stack_routes(
    ip_addr_out: &str,
    routes_v4_out: &str,
    routes_v6_out: &str,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    parse_linux_managed_tun_and_dual_stack_routes_with_baseline(
        ip_addr_out,
        routes_v4_out,
        routes_v6_out,
        &BTreeSet::new(),
        expected_ipv4,
        expected_ipv6,
    )
}

#[derive(Debug, Deserialize)]
struct WindowsNetIpAddressRecord {
    #[serde(rename = "InterfaceIndex", alias = "ifIndex", default)]
    interface_index: u32,
    #[serde(rename = "InterfaceAlias", default)]
    interface_alias: String,
    #[serde(rename = "IPAddress", default)]
    ip_address: String,
    #[serde(rename = "AddressState", default)]
    address_state: serde_json::Value,
}

fn is_windows_address_state_preferred(val: &serde_json::Value, require_explicit: bool) -> bool {
    match val {
        serde_json::Value::Null => !require_explicit,
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                !require_explicit
            } else {
                t.eq_ignore_ascii_case("preferred") || t == "4"
            }
        }
        // Windows CIM `MSFT_NetIPAddress.AddressState`: `4 == Preferred`.
        serde_json::Value::Number(n) => n.as_u64() == Some(4),
        _ => false,
    }
}

/// Cross-platform parser identifying Windows interfaces carrying BOTH Claude Guard's managed IPv4
/// and IPv6 addresses from `Get-NetIPAddress` JSON output (P1-A).
pub fn parse_windows_managed_tun_interfaces(
    ip_json: &str,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> Vec<String> {
    let trimmed = ip_json.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let records: Vec<WindowsNetIpAddressRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WindowsNetIpAddressRecord>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut per_iface: Vec<(String, bool, bool)> = Vec::new();
    for rec in records {
        let alias = rec.interface_alias.trim();
        if alias.is_empty() || !is_windows_address_state_preferred(&rec.address_state, false) {
            continue;
        }
        let is_v4 = ip_token_matches(&rec.ip_address, expected_ipv4);
        let is_v6 = ip_token_matches(&rec.ip_address, expected_ipv6);
        if !is_v4 && !is_v6 {
            continue;
        }
        if let Some(entry) = per_iface
            .iter_mut()
            .find(|(name, _, _)| name.eq_ignore_ascii_case(alias))
        {
            entry.1 |= is_v4;
            entry.2 |= is_v6;
        } else {
            per_iface.push((alias.to_string(), is_v4, is_v6));
        }
    }

    per_iface
        .into_iter()
        .filter_map(|(name, has_v4, has_v6)| (has_v4 && has_v6).then_some(name))
        .collect()
}

/// Cross-platform parser checking Windows PowerShell `Get-NetRoute` JSON output for active TUN
/// takeover routes bound to one of `active_tun_ifaces` (DEF-NP-01).
pub fn parse_windows_tun_route_evidence(json_str: &str, active_tun_ifaces: &[String]) -> bool {
    if active_tun_ifaces.is_empty() {
        return false;
    }
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    let records: Vec<WindowsNetRouteRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WindowsNetRouteRecord>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    records.iter().any(|r| {
        let is_tun_dest = matches!(
            r.destination_prefix.trim(),
            "0.0.0.0/0" | "0.0.0.0/1" | "128.0.0.0/1" | "198.18.0.0/15" | "::/0" | "::/1" | "8000::/1"
        );
        is_tun_dest
            && active_tun_ifaces
                .iter()
                .any(|iface| iface.eq_ignore_ascii_case(r.interface_alias.trim()))
    })
}

/// Strict Windows managed TUN dual-stack verifier (`Get-NetAdapter` + `Get-NetIPAddress` +
/// `Get-NetRoute` JSON + full pre-spawn stable-ID baseline exclusion, P1-A).
///
/// Requires a single newly appeared adapter (`Status == "Up"`, whose stable `InterfaceGuid` and
/// `ifIndex` were NOT in `pre_existing_interfaces` — rejecting previously Down or non-`"tun"`-named
/// adapters!), carrying BOTH `expected_ipv4` and `expected_ipv6` with `AddressState == "Preferred"`,
/// AND bound to BOTH FULL IPv4 takeover (`0.0.0.0/0` OR BOTH `0.0.0.0/1` and `128.0.0.0/1`) AND
/// FULL IPv6 takeover (`::/0` OR BOTH `::/1` and `8000::/1`). Rejects Fake-IP-only (`198.18.0.0/15`)
/// and single-sided half-default routes!
pub fn parse_windows_managed_tun_and_dual_stack_routes_strict(
    adapters_json: &str,
    ip_json: &str,
    routes_json: &str,
    pre_existing_interfaces: &BTreeSet<String>,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    fn non_empty_trimmed(raw: &str) -> Option<&str> {
        let t = raw.trim();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    }
    let (Some(a_raw), Some(ip_raw), Some(r_raw)) = (
        non_empty_trimmed(adapters_json),
        non_empty_trimmed(ip_json),
        non_empty_trimmed(routes_json),
    ) else {
        return false;
    };

    let adapters: Vec<WindowsNetAdapterRecord> = if a_raw.starts_with('[') {
        serde_json::from_str(a_raw).unwrap_or_default()
    } else if a_raw.starts_with('{') {
        serde_json::from_str::<WindowsNetAdapterRecord>(a_raw)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let ip_records: Vec<WindowsNetIpAddressRecord> = if ip_raw.starts_with('[') {
        serde_json::from_str(ip_raw).unwrap_or_default()
    } else if ip_raw.starts_with('{') {
        serde_json::from_str::<WindowsNetIpAddressRecord>(ip_raw)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let route_records: Vec<WindowsNetRouteRecord> = if r_raw.starts_with('[') {
        serde_json::from_str(r_raw).unwrap_or_default()
    } else if r_raw.starts_with('{') {
        serde_json::from_str::<WindowsNetRouteRecord>(r_raw)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // Only consider newly appeared adapters with `Status == "Up"` whose stable IDs were NOT present
    // in the pre-spawn snapshot (including previously Down or non-"tun" named adapters).
    let candidate_adapters: Vec<&WindowsNetAdapterRecord> = adapters
        .iter()
        .filter(|a| {
            a.status.trim().eq_ignore_ascii_case("up")
                && (!a.name.trim().is_empty() || a.if_index > 0)
                && !windows_adapter_matches_baseline(
                    &a.interface_guid,
                    a.if_index,
                    &a.name,
                    pre_existing_interfaces,
                )
        })
        .collect();

    candidate_adapters.iter().any(|adapter| {
        let matches_ip_owner = |rec_idx: u32, rec_alias: &str| -> bool {
            if adapter.if_index > 0 && rec_idx > 0 {
                rec_idx == adapter.if_index
            } else {
                !adapter.name.trim().is_empty()
                    && adapter.name.trim().eq_ignore_ascii_case(rec_alias.trim())
            }
        };

        let mut has_v4_addr = false;
        let mut has_v6_addr = false;
        for ip in &ip_records {
            if !matches_ip_owner(ip.interface_index, &ip.interface_alias) {
                continue;
            }
            if !is_windows_address_state_preferred(&ip.address_state, true) {
                continue;
            }
            if ip_token_matches(&ip.ip_address, expected_ipv4) {
                has_v4_addr = true;
            }
            if ip_token_matches(&ip.ip_address, expected_ipv6) {
                has_v6_addr = true;
            }
        }
        if !(has_v4_addr && has_v6_addr) {
            return false;
        }

        let mut has_v4_default = false;
        let mut has_v4_lo = false;
        let mut has_v4_hi = false;
        let mut has_v6_default = false;
        let mut has_v6_lo = false;
        let mut has_v6_hi = false;
        for r in &route_records {
            if !matches_ip_owner(r.interface_index, &r.interface_alias) {
                continue;
            }
            match r.destination_prefix.trim() {
                "0.0.0.0/0" => has_v4_default = true,
                "0.0.0.0/1" => has_v4_lo = true,
                "128.0.0.0/1" => has_v4_hi = true,
                "::/0" => has_v6_default = true,
                "::/1" => has_v6_lo = true,
                "8000::/1" => has_v6_hi = true,
                _ => {}
            }
        }
        (has_v4_default || (has_v4_lo && has_v4_hi)) && (has_v6_default || (has_v6_lo && has_v6_hi))
    })
}

/// Verify Windows managed TUN dual-stack routes (`Get-NetIPAddress` JSON + `Get-NetRoute` JSON) (P1-A).
///
/// Strictly requires FULL IPv4 takeover (`0.0.0.0/0` OR BOTH `0.0.0.0/1` and `128.0.0.0/1`) AND
/// FULL IPv6 takeover (`::/0` OR BOTH `::/1` and `8000::/1`); rejects Fake-IP-only (`198.18.0.0/15`)
/// and one-sided half-default routes!
pub fn parse_windows_managed_tun_and_dual_stack_routes(
    ip_json: &str,
    routes_json: &str,
    expected_ipv4: &str,
    expected_ipv6: &str,
) -> bool {
    let managed = parse_windows_managed_tun_interfaces(ip_json, expected_ipv4, expected_ipv6);
    check_windows_full_dual_stack_routes_for_ifaces(&managed, routes_json)
}

fn check_windows_full_dual_stack_routes_for_ifaces(
    managed: &[String],
    routes_json: &str,
) -> bool {
    if managed.is_empty() {
        return false;
    }
    let trimmed = routes_json.trim();
    if trimmed.is_empty() {
        return false;
    }
    let records: Vec<WindowsNetRouteRecord> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WindowsNetRouteRecord>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    managed.iter().any(|iface| {
        let mut has_v4_default = false;
        let mut has_v4_lo = false;
        let mut has_v4_hi = false;
        let mut has_v6_default = false;
        let mut has_v6_lo = false;
        let mut has_v6_hi = false;

        for r in &records {
            if !iface.eq_ignore_ascii_case(r.interface_alias.trim()) {
                continue;
            }
            match r.destination_prefix.trim() {
                "0.0.0.0/0" => has_v4_default = true,
                "0.0.0.0/1" => has_v4_lo = true,
                "128.0.0.0/1" => has_v4_hi = true,
                "::/0" => has_v6_default = true,
                "::/1" => has_v6_lo = true,
                "8000::/1" => has_v6_hi = true,
                _ => {}
            }
        }
        let v4_ok = has_v4_default || (has_v4_lo && has_v4_hi);
        let v6_ok = has_v6_default || (has_v6_lo && has_v6_hi);
        v4_ok && v6_ok
    })
}

fn verify_managed_tun_and_dual_stack_routes_os(
    pre_existing_interfaces: &BTreeSet<String>,
) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Ok(if_out) = run_command_with_timeout(
            "ifconfig",
            &[],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        if !if_out.status.success() {
            return false;
        }
        let Ok(v4_out) = run_command_with_timeout(
            "netstat",
            &["-rn", "-f", "inet"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        if !v4_out.status.success() {
            return false;
        }
        let Ok(v6_out) = run_command_with_timeout(
            "netstat",
            &["-rn", "-f", "inet6"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        if !v6_out.status.success() {
            return false;
        }
        verify_macos_managed_tun_dual_stack_evidence_with_baseline(
            &String::from_utf8_lossy(&if_out.stdout),
            &String::from_utf8_lossy(&v4_out.stdout),
            &String::from_utf8_lossy(&v6_out.stdout),
            pre_existing_interfaces,
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6,
        )
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(addr_out) = run_command_with_timeout(
            "ip",
            &["-o", "addr", "show"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        let Ok(v4_out) = run_command_with_timeout(
            "ip",
            &["-4", "route", "show"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        let Ok(v6_out) = run_command_with_timeout(
            "ip",
            &["-6", "route", "show"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        if !addr_out.status.success() || !v4_out.status.success() || !v6_out.status.success() {
            return false;
        }
        parse_linux_managed_tun_and_dual_stack_routes_with_baseline(
            &String::from_utf8_lossy(&addr_out.stdout),
            &String::from_utf8_lossy(&v4_out.stdout),
            &String::from_utf8_lossy(&v6_out.stdout),
            pre_existing_interfaces,
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6,
        )
    }

    #[cfg(windows)]
    {
        let adapter_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
            Get-NetAdapter -ErrorAction SilentlyContinue | \
            ForEach-Object { [PSCustomObject]@{ InterfaceGuid = [string]$_.InterfaceGuid; ifIndex = [int]$_.ifIndex; Name = [string]$_.Name; InterfaceDescription = [string]$_.InterfaceDescription; Status = [string]$_.Status } } | \
            ConvertTo-Json -Compress";
        let ip_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
            Get-NetIPAddress -ErrorAction SilentlyContinue | \
            ForEach-Object { [PSCustomObject]@{ InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias; IPAddress = [string]$_.IPAddress; AddressState = [string]$_.AddressState } } | \
            ConvertTo-Json -Compress";
        let route_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
            Get-NetRoute -ErrorAction SilentlyContinue | \
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1') } | \
            Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix | \
            ConvertTo-Json -Compress";
        let Ok(adapter_out) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", adapter_ps],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        let Ok(ip_out) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ip_ps],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        let Ok(route_out) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", route_ps],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) else {
            return false;
        };
        if !adapter_out.status.success() || !ip_out.status.success() || !route_out.status.success()
        {
            return false;
        }
        parse_windows_managed_tun_and_dual_stack_routes_strict(
            &String::from_utf8_lossy(&adapter_out.stdout),
            &String::from_utf8_lossy(&ip_out.stdout),
            &String::from_utf8_lossy(&route_out.stdout),
            pre_existing_interfaces,
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6,
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pre_existing_interfaces;
        false
    }
}

fn cleanup_stale_tun_routes_os() -> Result<Vec<String>, ServiceError> {
    #[cfg(windows)]
    {
        // Only clean up routes bound to disconnected/stale Wintun/Mihomo adapters when no
        // managed mihomo is running, then flush DNS.
        let ps_script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
            $routes = Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { \
                ($_.InterfaceAlias -match '(?i)claude guard|mihomo|wintun|meta') -and \
                ($_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1','198.18.0.0/15')) \
            }; \
            $removed = @(); \
            foreach ($r in $routes) { \
                try { Remove-NetRoute -InterfaceIndex $r.InterfaceIndex -DestinationPrefix $r.DestinationPrefix -Confirm:$false -ErrorAction Stop; $removed += \"$($r.InterfaceAlias):$($r.DestinationPrefix)\" } catch {} \
            }; \
            $removed";
        let out = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_script],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        let removed: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        if !removed.is_empty() {
            let _ = flush_dns_cache_os();
        }
        Ok(removed)
    }

    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Narrow matcher selecting ONLY managed Claude Desktop apps and Claude Guard's isolated
/// `chrome-profile` browser processes owned by `allowed_uid` (P0-1 kill-switch fallback).
///
/// Strictly avoids terminating unrelated user Chrome windows, editors, terminals, or other users.
pub fn parse_managed_claude_app_candidates(
    ps_pid_uid_args_output: &str,
    allowed_uid: Option<u32>,
    self_pid: u32,
) -> Vec<u32> {
    let Some(expected_uid) = allowed_uid else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for line in ps_pid_uid_args_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((pid_str, after_pid)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid || pid == 0 {
            continue;
        }
        let after_pid = after_pid.trim_start();
        let Some((uid_str, args_raw)) = after_pid.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if uid != expected_uid {
            continue;
        }
        let lower = args_raw.trim().to_ascii_lowercase();
        let is_claude_desktop = lower.contains("/applications/claude.app/contents/macos/claude")
            || lower.contains("\\anthropicclaude\\claude.exe")
            || lower.contains("\\claude\\claude.exe");
        let is_isolated_chrome = (lower.contains("chrome") || lower.contains("chromium"))
            && (lower.contains("claudeguard/chrome-profile")
                || lower.contains("claudeguard\\chrome-profile"));
        if is_claude_desktop || is_isolated_chrome {
            matched.push(pid);
        }
    }
    matched
}

#[cfg(unix)]
fn unix_pid_confirmed_gone(pid: libc::pid_t) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// P0-C: Terminate each target Unix PID and affirmatively confirm process exit (`ESRCH`) without
/// silently swallowing `SIGTERM`/`SIGKILL` errors or still-alive processes.
#[cfg(unix)]
fn terminate_unix_pids_confirmed(pids: &[u32]) -> Result<Vec<u32>, ServiceError> {
    let mut terminated = Vec::new();
    let mut failures = Vec::new();

    for &pid in pids {
        let pid_t = pid as libc::pid_t;
        if pid_t <= 0 {
            failures.push(format!("pid={pid} invalid pid"));
            continue;
        }
        let term_rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
        if term_rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::ESRCH) {
                terminated.push(pid);
                continue;
            }
            failures.push(format!("pid={pid} SIGTERM failed (errno={errno:?})"));
            continue;
        }

        let mut exited = false;
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(50));
            if unix_pid_confirmed_gone(pid_t) {
                exited = true;
                break;
            }
        }

        if !exited {
            let kill_rc = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            if kill_rc != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::ESRCH) {
                    exited = true;
                } else {
                    failures.push(format!("pid={pid} SIGKILL failed (errno={errno:?})"));
                    continue;
                }
            }
            if !exited {
                for _ in 0..20 {
                    std::thread::sleep(Duration::from_millis(25));
                    if unix_pid_confirmed_gone(pid_t) {
                        exited = true;
                        break;
                    }
                }
            }
        }

        if exited {
            terminated.push(pid);
        } else {
            failures.push(format!("pid={pid} still alive after SIGKILL"));
        }
    }

    if !failures.is_empty() {
        return Err(ServiceError::Internal(format!(
            "failed confirming termination of managed Claude apps: {}",
            failures.join("; ")
        )));
    }
    Ok(terminated)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn build_windows_terminate_managed_apps_ps_script(owner_sid: &str) -> String {
    format!(
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
         $targetSid = '{owner_sid}'; \
         $failed = New-Object System.Collections.Generic.List[string]; \
         Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {{ \
           $exe = [string]$_.ExecutablePath; \
           $cl = [string]$_.CommandLine; \
           $isClaude = ($exe -match '(?i)\\\\(AnthropicClaude|Claude)\\\\claude\\.exe$'); \
           $isIsoChrome = ($exe -match '(?i)\\\\(chrome|msedge|chromium)\\.exe$') -and ($cl -match '(?i)ClaudeGuard(\\\\|/)chrome-profile'); \
           if ($isClaude -or $isIsoChrome) {{ \
             $targetPid = [int]$_.ProcessId; \
             $procSid = $null; \
             try {{ \
               $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction Stop; \
               if (-not $owner -or $owner.ReturnValue -ne 0 -or [string]::IsNullOrWhiteSpace([string]$owner.Sid)) {{ \
                 if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) {{ \
                   $rv = if ($owner) {{ $owner.ReturnValue }} else {{ 'null' }}; \
                   $failed.Add(\"pid=$targetPid GetOwnerSid failed (ReturnValue=$rv)\"); \
                 }} \
               }} else {{ \
                 $procSid = [string]$owner.Sid; \
               }} \
             }} catch {{ \
               if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) {{ \
                 $failed.Add(\"pid=$targetPid GetOwnerSid exception: $($_.Exception.Message)\"); \
               }} \
             }}; \
             if ($procSid -and ($procSid -ieq $targetSid)) {{ \
               try {{ \
                 Stop-Process -Id $targetPid -Force -ErrorAction Stop; \
                 $gone = $false; \
                 for ($i = 0; $i -lt 20; $i++) {{ \
                   if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {{ $gone = $true; break }} \
                   Start-Sleep -Milliseconds 25; \
                 }}; \
                 if ($gone) {{ Write-Output $targetPid }} else {{ $failed.Add(\"pid=$targetPid still alive after Stop-Process\") }} \
               }} catch {{ \
                 if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {{ \
                   Write-Output $targetPid \
                 }} else {{ \
                   $failed.Add(\"pid=$targetPid stop error: $($_.Exception.Message)\") \
                 }} \
               }} \
             }} \
           }} \
         }}; \
         if ($failed.Count -gt 0) {{ \
           [Console]::Error.WriteLine(($failed -join '; ')); \
           exit 1 \
         }}"
    )
}

fn terminate_managed_claude_apps_os() -> Result<Vec<u32>, ServiceError> {
    #[cfg(unix)]
    {
        let euid = platform_user::current_euid();
        let allowed_uid = if euid == 0 {
            platform_user::resolve_interactive_console_uid()
        } else {
            Some(euid)
        };
        let out = run_command_with_timeout(
            "ps",
            &["-axo", "pid=,uid=,args="],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "ps exited with status {:?} during kill-switch app scan",
                out.status.code()
            )));
        }
        let pids = parse_managed_claude_app_candidates(
            &String::from_utf8_lossy(&out.stdout),
            allowed_uid,
            std::process::id(),
        );
        terminate_unix_pids_confirmed(&pids)
    }

    #[cfg(windows)]
    {
        let current_sid = platform_user::resolve_current_process_user_sid();
        let target_sid = if current_sid
            .as_deref()
            .is_none_or(platform_user::is_local_system_sid)
        {
            platform_user::resolve_interactive_console_user_sid()
        } else {
            current_sid
        };
        let Some(owner_sid) = target_sid else {
            return Ok(Vec::new());
        };
        if !owner_sid.starts_with("S-1-")
            || !owner_sid
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
        {
            return Ok(Vec::new());
        }
        let ps_script = build_windows_terminate_managed_apps_ps_script(&owner_sid);
        let out = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &ps_script],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            let stderr_summary = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ServiceError::Internal(format!(
                "Windows kill-switch app termination exited with status {:?}{}",
                out.status.code(),
                if stderr_summary.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr_summary}")
                }
            )));
        }
        let terminated: Vec<u32> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&pid| pid != std::process::id())
            .collect();
        Ok(terminated)
    }
}

/// Run an OS process-enumeration command fail-closed with a bounded timeout (F-14, R3-11):
/// command spawn errors, timeouts, or non-zero exit statuses return `Err(ServiceError::Internal(_))`
/// rather than an empty conflict list.
pub fn detect_conflict_processes_with_command(
    program: &str,
    args: &[&str],
    self_pid: u32,
    managed_mihomo_pid: Option<u32>,
    is_windows_csv: bool,
) -> Result<Vec<ConflictProcess>, ServiceError> {
    let out = run_command_with_timeout(
        program,
        args,
        DEFAULT_ENV_CMD_TIMEOUT,
        MAX_ENV_CMD_OUTPUT_BYTES,
    )?;
    if !out.status.success() {
        return Err(ServiceError::Internal(format!(
            "process enumeration command `{program}` exited with status {:?}",
            out.status.code()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if is_windows_csv {
        Ok(parse_windows_tasklist_conflicts(
            &text,
            self_pid,
            managed_mihomo_pid,
        ))
    } else {
        Ok(parse_ps_conflicts(&text, self_pid, managed_mihomo_pid))
    }
}

fn detect_conflict_processes_os(
    managed_mihomo_pid: Option<u32>,
) -> Result<Vec<ConflictProcess>, ServiceError> {
    let self_pid = std::process::id();

    #[cfg(unix)]
    {
        detect_conflict_processes_with_command(
            "ps",
            &["-axo", "pid=,comm="],
            self_pid,
            managed_mihomo_pid,
            false,
        )
    }

    #[cfg(windows)]
    {
        detect_conflict_processes_with_command(
            "tasklist",
            &["/FO", "CSV", "/NH"],
            self_pid,
            managed_mihomo_pid,
            true,
        )
    }
}

fn detect_active_tun_interfaces() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        match run_command_with_timeout(
            "ifconfig",
            &[],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_ifconfig_tun_interfaces(&text)
            }
            _ => Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        match run_command_with_timeout(
            "ip",
            &["-o", "link", "show"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                text.lines()
                    .filter_map(|line| {
                        let name = line.split(':').nth(1)?.trim();
                        if (name.starts_with("tun") || name.starts_with("utun"))
                            && line.contains("UP")
                        {
                            Some(name.to_string())
                        } else {
                            None
                        }
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    #[cfg(windows)]
    {
        // R-12 + R3-11: Prefer locale-independent `Get-NetAdapter` JSON (UTF-8 encoded) under
        // strict timeout over localized `netsh` text.
        let ps_script = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                         Get-NetAdapter -ErrorAction SilentlyContinue | \
                         Where-Object { $_.Status -eq 'Up' } | \
                         Select-Object Name, InterfaceDescription, Status | \
                         ConvertTo-Json -Compress";
        if let Ok(out) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_script],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                return parse_windows_netadapter_json(&text);
            }
        }

        match run_command_with_timeout(
            "netsh",
            &["interface", "show", "interface"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        ) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_windows_netsh_tun_interfaces(&text)
            }
            _ => Vec::new(),
        }
    }
}

fn disable_system_proxy_os() -> Result<(), ServiceError> {
    #[cfg(target_os = "macos")]
    {
        let list_out = run_command_with_timeout(
            "networksetup",
            &["-listallnetworkservices"],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !list_out.status.success() {
            return Err(ServiceError::Internal(
                "networksetup -listallnetworkservices failed".into(),
            ));
        }

        let services = parse_networksetup_services(&String::from_utf8_lossy(&list_out.stdout));
        for svc in services {
            for flag in [
                "-setwebproxystate",
                "-setsecurewebproxystate",
                "-setsocksfirewallproxystate",
                "-setautoproxystate",
                "-setproxyautodiscovery",
            ] {
                let out = run_command_with_timeout(
                    "networksetup",
                    &[flag, &svc, "off"],
                    DEFAULT_ENV_CMD_TIMEOUT,
                    MAX_ENV_CMD_OUTPUT_BYTES,
                )?;
                if !out.status.success() {
                    return Err(ServiceError::Internal(format!(
                        "networksetup {flag} returned non-zero status for service `{svc}`"
                    )));
                }
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "Windows 侧系统代理配置位于当前交互用户的 HKCU 注册表；guard-service 以 LocalSystem 运行，禁止跨账户改写注册表，请由桌面 UI 进程直接关闭 HKCU 系统代理并广播 InternetSetOption".into(),
        ))
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Err(ServiceError::UnsupportedOnPlatform(
            "env.disable_system_proxy is only executed by guard-service on macOS".into(),
        ))
    }
}

#[cfg(unix)]
fn find_unix_port_listener_pids(port: u16) -> Vec<u32> {
    let spec = format!("-iTCP:{port}");
    let Ok(out) = run_command_with_timeout(
        "lsof",
        &["-nP", &spec, "-sTCP:LISTEN", "-Fp"],
        DEFAULT_ENV_CMD_TIMEOUT,
        MAX_ENV_CMD_OUTPUT_BYTES,
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|line| line.strip_prefix('p')?.trim().parse::<u32>().ok())
        .collect()
}

#[cfg(unix)]
fn verify_unix_pid_still_legacy_singbox(
    pid: u32,
    allowed_uid: Option<u32>,
    legacy_port: u16,
) -> bool {
    // R-10: Verify true OS executable path (`proc_pidpath` / `/proc/<pid>/exe`) rather than
    // trusting mutable argv substrings, AND refresh live port-listener evidence right before signal!
    let Ok(exe_path) = platform_user::resolve_unix_pid_executable_path(pid) else {
        return false;
    };
    let exe_base = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !is_singbox_process_name(exe_base) {
        return false;
    }

    let pid_str = pid.to_string();
    let Ok(out) = run_command_with_timeout(
        "ps",
        &["-p", &pid_str, "-o", "pid=,uid=,args="],
        DEFAULT_ENV_CMD_TIMEOUT,
        MAX_ENV_CMD_OUTPUT_BYTES,
    ) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let fresh_port_listeners = find_unix_port_listener_pids(legacy_port);
    let text = String::from_utf8_lossy(&out.stdout);
    let matches = parse_unix_legacy_singbox_candidates(
        &text,
        allowed_uid,
        legacy_port,
        &fresh_port_listeners,
        std::process::id(),
    );
    matches.contains(&pid)
}

fn stop_legacy_singbox_os(legacy_port: u16) -> Result<Vec<u32>, ServiceError> {
    #[cfg(unix)]
    {
        let euid = platform_user::current_euid();
        let allowed_uid = if euid == 0 {
            platform_user::resolve_interactive_console_uid()
        } else {
            Some(euid)
        };

        let out = run_command_with_timeout(
            "ps",
            &["-axo", "pid=,uid=,args="],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "ps exited with status {:?} during legacy sing-box scan",
                out.status.code()
            )));
        }

        let port_listener_pids = find_unix_port_listener_pids(legacy_port);
        let text = String::from_utf8_lossy(&out.stdout);
        let singbox_pids = parse_unix_legacy_singbox_candidates(
            &text,
            allowed_uid,
            legacy_port,
            &port_listener_pids,
            std::process::id(),
        );

        if singbox_pids.is_empty() {
            return Ok(Vec::new());
        }

        let mut stopped = Vec::new();
        for pid in singbox_pids {
            // F-16 + R-10: Re-verify true OS executable path, UID, and fresh port-listener evidence
            // immediately before signaling.
            if !verify_unix_pid_still_legacy_singbox(pid, allowed_uid, legacy_port) {
                continue;
            }
            let pid_t = pid as libc::pid_t;
            let rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
            if rc != 0 {
                continue;
            }
            let mut exited = false;
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(100));
                let alive = unsafe { libc::kill(pid_t, 0) } == 0;
                if !alive {
                    exited = true;
                    break;
                }
            }
            if !exited && verify_unix_pid_still_legacy_singbox(pid, allowed_uid, legacy_port) {
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            }
            stopped.push(pid);
        }
        Ok(stopped)
    }

    #[cfg(windows)]
    {
        // F-16 + R-10: Restrict Windows termination strictly to the active interactive console user
        // SID (or current non-SYSTEM user SID), matching verified `sing-box.exe` ExecutablePath AND
        // legacy markers or active listening port (fail-closed if no target SID).
        let current_sid = platform_user::resolve_current_process_user_sid();
        let target_sid = if current_sid
            .as_deref()
            .is_none_or(platform_user::is_local_system_sid)
        {
            platform_user::resolve_interactive_console_user_sid()
        } else {
            current_sid
        };
        let Some(owner_sid) = target_sid else {
            return Ok(Vec::new());
        };
        if !owner_sid.starts_with("S-1-")
            || !owner_sid
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
        {
            return Ok(Vec::new());
        }

        let ps_script = format!(
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
             $p = {legacy_port}; \
             $targetSid = '{owner_sid}'; \
             $listeners = @(Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess); \
             Get-CimInstance Win32_Process -Filter \"Name = 'sing-box.exe'\" | ForEach-Object {{ \
               $exe = [string]$_.ExecutablePath; \
               $cl = [string]$_.CommandLine; \
               $sidRes = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid -ErrorAction SilentlyContinue; \
               $procSid = if ($sidRes -and $sidRes.Sid) {{ [string]$sidRes.Sid }} else {{ '' }}; \
               if (($procSid -ieq $targetSid) -and ($exe -match '(?i)\\\\sing-box\\.exe$') -and (($listeners -contains $_.ProcessId) -or ($cl -match 'team-rollout|claude-team|claude-relay|claude-guard|sing-box-claude|:{legacy_port}'))) {{ \
                 try {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; $_.ProcessId }} catch {{ }} \
               }} \
             }}"
        );
        let out = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &ps_script],
            DEFAULT_ENV_CMD_TIMEOUT,
            MAX_ENV_CMD_OUTPUT_BYTES,
        )?;
        if !out.status.success() {
            return Err(ServiceError::Internal(format!(
                "legacy sing-box remediation exited with status {:?}",
                out.status.code()
            )));
        }
        let stopped: Vec<u32> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&pid| pid != std::process::id())
            .collect();
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f14_conflict_process_enumeration_failure_returns_error_fail_closed() {
        let missing = detect_conflict_processes_with_command(
            "/nonexistent/claude-guard-no-such-ps",
            &[],
            1,
            None,
            false,
        );
        assert!(missing.is_err(), "missing process scanner must fail closed");

        #[cfg(unix)]
        {
            let nonzero = detect_conflict_processes_with_command(
                "/usr/bin/false",
                &[],
                1,
                None,
                false,
            );
            assert!(nonzero.is_err(), "non-zero exit from ps must fail closed");
        }
    }

    #[test]
    fn f16_legacy_singbox_narrow_matcher_ignores_unrelated_and_other_user_processes() {
        let ps_out = "\
  101   501 /opt/homebrew/bin/sing-box run -c /Users/alice/my-personal-vpn/config.json
  102   502 /Users/bob/team-rollout/sing-box run -c /Users/bob/team-rollout/config.json
  103   501 /Users/alice/team-rollout/sing-box run -c /Users/alice/team-rollout/config.json
  104   501 /usr/local/bin/sing-box run -c /tmp/custom.json
  105   501 /Users/alice/Library/Application Support/team-rollout/sing-box run -c config.json
  106   501 /usr/local/bin/clash-verge --team-rollout
";
        // PID 104 is listening on legacy port 17890; PID 101 is unrelated personal sing-box;
        // PID 102 belongs to uid 502 (must not be touched for uid 501); PID 106 is not sing-box.
        let matched =
            parse_unix_legacy_singbox_candidates(ps_out, Some(501), 17890, &[104], 9999);
        assert_eq!(matched, vec![103, 104, 105]);

        // Fail-closed if allowed_uid is None (e.g. root with no active console user).
        let matched_none =
            parse_unix_legacy_singbox_candidates(ps_out, None, 17890, &[104], 9999);
        assert!(matched_none.is_empty());
    }

    #[test]
    fn f21_windows_netsh_and_networksetup_preserve_spaces_and_handle_locales() {
        let netsh_en = "\
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Ethernet 2
Enabled        Connected      Dedicated        Claude Guard Wintun
Enabled        Disconnected   Dedicated        Old Wintun Adapter
Enabled        Connected      Dedicated        Mihomo TUN Adapter
";
        assert_eq!(
            parse_windows_netsh_tun_interfaces(netsh_en),
            vec!["Claude Guard Wintun", "Mihomo TUN Adapter"]
        );

        let netsh_zh = "\
管理员状态     状态           类型             接口名称
-------------------------------------------------------------------------
已启用         已连接         专用             WLAN
已启用         已连接         专用             Claude Guard Wintun
已启用         已断开         专用             Legacy TUN Interface
";
        assert_eq!(
            parse_windows_netsh_tun_interfaces(netsh_zh),
            vec!["Claude Guard Wintun"]
        );

        let networksetup_zh = "\
星号 (*) 表示网络服务已停用。
Wi-Fi
*Bluetooth PAN
USB 10/100/1000 LAN
Thunderbolt Bridge
";
        assert_eq!(
            parse_networksetup_services(networksetup_zh),
            vec!["Wi-Fi", "USB 10/100/1000 LAN", "Thunderbolt Bridge"]
        );
    }

    #[test]
    fn r12_windows_netadapter_json_parser_is_locale_independent_and_preserves_exact_names() {
        let single_json = r#"{"Name":"Claude Guard  Wintun","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Up"}"#;
        assert_eq!(
            parse_windows_netadapter_json(single_json),
            vec!["Claude Guard  Wintun"]
        );

        let array_json = r#"[
            {"Name":"以太网 2","InterfaceDescription":"Intel Ethernet","Status":"Up"},
            {"Name":"Mihomo TUN Adapter","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Up"},
            {"Name":"Old TUN","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Disconnected"}
        ]"#;
        assert_eq!(
            parse_windows_netadapter_json(array_json),
            vec!["Mihomo TUN Adapter"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn r09_shell_profile_inspector_rejects_symlinks_and_nonblocking_fifos() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.zshrc");
        fs::write(&real, "export HTTP_PROXY=http://127.0.0.1:17890\n").unwrap();

        // Symlinked profile MUST be rejected (O_NOFOLLOW).
        let link = dir.path().join("link.zshrc");
        symlink(&real, &link).unwrap();
        assert!(
            inspect_shell_profile_for_legacy_rollout(&link, 17890).is_none(),
            "symlinked shell profile must not be followed"
        );

        // Named pipe (FIFO) MUST NOT block and MUST be ignored (`O_NONBLOCK` + `fstat` is_file).
        let fifo = dir.path().join("trap.zshrc");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        assert!(
            inspect_shell_profile_for_legacy_rollout(&fifo, 17890).is_none(),
            "FIFO trap must return None immediately without blocking"
        );
    }

    #[test]
    fn r3_14_windows_profile_owner_sid_strictly_requires_target_user_only() {
        let alice = "S-1-5-21-1000-2000-3000-1001";
        let bob = "S-1-5-21-1000-2000-3000-1002";
        assert!(is_allowed_windows_profile_owner_sid(alice, Some(alice)));
        // R3-14: SYSTEM and Administrators MUST be rejected to block cross-privilege reads!
        assert!(!is_allowed_windows_profile_owner_sid("S-1-5-18", Some(alice)));
        assert!(!is_allowed_windows_profile_owner_sid(
            "S-1-5-32-544",
            Some(alice)
        ));
        assert!(!is_allowed_windows_profile_owner_sid(bob, Some(alice)));
        assert!(!is_allowed_windows_profile_owner_sid(alice, None));
        assert!(!is_allowed_windows_profile_owner_sid("", Some(alice)));
    }

    #[cfg(unix)]
    #[test]
    fn r3_11_command_with_timeout_kills_slow_command_promptly() {
        let started = Instant::now();
        let err = run_command_with_timeout(
            "/bin/sh",
            &["-c", "sleep 30"],
            Duration::from_millis(150),
            64 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err, ServiceError::Internal(ref m) if m.contains("timed out")),
            "expected timeout error, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout kill took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn p1_2_and_p0_1_stale_wintun_routes_and_managed_claude_app_matchers_are_narrow() {
        let routes_json = r#"[
            {"InterfaceAlias":"Ethernet","DestinationPrefix":"0.0.0.0/0"},
            {"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"0.0.0.0/0"},
            {"InterfaceAlias":"Mihomo TUN","DestinationPrefix":"::/1"},
            {"InterfaceAlias":"Mihomo TUN","DestinationPrefix":"198.18.0.0/15"},
            {"InterfaceAlias":"Mihomo TUN","DestinationPrefix":"192.168.1.0/24"}
        ]"#;
        let stale = parse_stale_windows_wintun_routes(routes_json);
        assert_eq!(
            stale,
            vec![
                ("Claude Guard Wintun".to_string(), "0.0.0.0/0".to_string()),
                ("Mihomo TUN".to_string(), "::/1".to_string()),
                ("Mihomo TUN".to_string(), "198.18.0.0/15".to_string()),
            ]
        );

        let ps_out = "\
  201   501 /Applications/Claude.app/Contents/MacOS/Claude
  202   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile --disable-quic
  203   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/Google/Chrome
  204   502 /Applications/Claude.app/Contents/MacOS/Claude
  205   501 /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
";
        let targets = parse_managed_claude_app_candidates(ps_out, Some(501), 9999);
        assert_eq!(
            targets,
            vec![201, 202],
            "must only target uid 501 Claude Desktop and isolated ClaudeGuard chrome-profile"
        );
        assert!(parse_managed_claude_app_candidates(ps_out, None, 9999).is_empty());

        // DEF-NP-01 route evidence parsers (macOS netstat & Windows Get-NetRoute JSON).
        let mac_netstat = "\
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
0/1                utun9              USc                 utun9
198.18/15          utun9              USc                 utun9
";
        assert!(parse_macos_netstat_tun_routes(
            mac_netstat,
            &["utun9".to_string()]
        ));
        assert!(!parse_macos_netstat_tun_routes(
            mac_netstat,
            &["utun4".to_string()]
        ));
        assert!(!parse_macos_netstat_tun_routes(mac_netstat, &[]));

        let win_routes = r#"[
            {"InterfaceAlias":"Ethernet","DestinationPrefix":"0.0.0.0/0"},
            {"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"198.18.0.0/15"}
        ]"#;
        assert!(parse_windows_tun_route_evidence(
            win_routes,
            &["Claude Guard Wintun".to_string()]
        ));
        assert!(!parse_windows_tun_route_evidence(
            win_routes,
            &["Other TUN".to_string()]
        ));
    }

    #[test]
    fn p0_d_and_p1_a_windows_proxy_evaluator_and_managed_dual_stack_tun_route_verification() {
        // P0-D: Verify Win64 sign-extended predefined registry root handles match Windows SDK / windows-sys.
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(WINDOWS_HKEY_CURRENT_USER_RAW, 0xFFFF_FFFF_8000_0001usize);
            assert_eq!(WINDOWS_HKEY_USERS_RAW, 0xFFFF_FFFF_8000_0003usize);
        }
        #[cfg(windows)]
        {
            let live_state = detect_windows_system_proxy_state_os();
            assert!(
                matches!(live_state, DetectionState::Enabled | DetectionState::Disabled),
                "native Windows registry proxy detection must return Enabled or Disabled, got {live_state:?}"
            );
        }

        // P0-D: Windows registry proxy value evaluator.
        assert_eq!(
            evaluate_windows_proxy_registry_values(Some(1), None),
            DetectionState::Enabled
        );
        assert_eq!(
            evaluate_windows_proxy_registry_values(Some(0), Some("http://127.0.0.1:17890/pac")),
            DetectionState::Enabled
        );
        assert_eq!(
            evaluate_windows_proxy_registry_values(Some(0), Some("   ")),
            DetectionState::Disabled
        );
        assert_eq!(
            evaluate_windows_proxy_registry_values(None, None),
            DetectionState::Disabled
        );

        // P1-A: Unrelated Tailscale/WireGuard VPN (`utun4`) MUST NOT pass; only a newly created
        // `UP`+`RUNNING` `utun9` carrying BOTH `198.18.0.1` and `fdfe:dcba:9876::1` with FULL IPv4
        // (`default` OR BOTH `0/1` and `128.0/1`) AND FULL IPv6 (`default` OR BOTH `::/1` and `8000::/1`)
        // may pass!
        let ifconfig_out = "\
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.64.0.2 --> 100.64.0.2 netmask 0xffffffff
\tinet6 fd7a:115c:a1e0::2 prefixlen 128
utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
\tinet6 fdfe:dcba:9876::1 prefixlen 126
";
        assert_eq!(
            parse_ifconfig_managed_tun_interfaces(
                ifconfig_out,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            vec!["utun9"]
        );

        let v4_only_utun4 = "\
default            100.64.0.1         UGScg                 utun4
0/1                utun4              USc                   utun4
128.0/1            utun4              USc                   utun4
";
        let v4_fakeip_only_utun9 = "\
default            192.168.1.1        UGScg                 en0
198.18/15          utun9              USc                   utun9
";
        let v4_one_sided_half_utun9 = "\
default            192.168.1.1        UGScg                 en0
0/1                utun9              USc                   utun9
198.18/15          utun9              USc                   utun9
";
        let v4_full_utun9 = "\
default            192.168.1.1        UGScg                 en0
0/1                utun9              USc                   utun9
128.0/1            utun9              USc                   utun9
198.18/15          utun9              USc                   utun9
";
        let v6_missing_upper = "\
::/1               link#19            UCS                   utun9
";
        let v6_full_utun9 = "\
::/1               link#19            UCS                   utun9
8000::/1           link#19            UCS                   utun9
";
        assert!(
            !verify_macos_managed_tun_dual_stack_evidence(
                ifconfig_out,
                v4_only_utun4,
                v6_full_utun9,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "unrelated VPN route on utun4 must NOT satisfy managed utun9 IPv4 check"
        );
        assert!(
            !verify_macos_managed_tun_dual_stack_evidence(
                ifconfig_out,
                v4_fakeip_only_utun9,
                v6_full_utun9,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "Fake-IP-only (198.18/15) route without full IPv4 takeover MUST be rejected"
        );
        assert!(
            !verify_macos_managed_tun_dual_stack_evidence(
                ifconfig_out,
                v4_one_sided_half_utun9,
                v6_full_utun9,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "one-sided IPv4 half-default (0/1 without 128.0/1) MUST be rejected"
        );
        assert!(
            !verify_macos_managed_tun_dual_stack_evidence(
                ifconfig_out,
                v4_full_utun9,
                v6_missing_upper,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "incomplete IPv6 route table (missing 8000::/1) MUST be rejected"
        );
        assert!(
            !verify_macos_managed_tun_dual_stack_evidence_with_baseline(
                ifconfig_out,
                v4_full_utun9,
                v6_full_utun9,
                &parse_macos_ifconfig_list("lo0 en0 utun4 utun9").unwrap(),
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "pre-existing TUN interface present before mihomo spawn (from ifconfig -l) MUST be rejected"
        );
        assert!(verify_macos_managed_tun_dual_stack_evidence_with_baseline(
            ifconfig_out,
            v4_full_utun9,
            v6_full_utun9,
            &parse_macos_ifconfig_list("lo0 en0 utun4").unwrap(),
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6
        ));
        // Empty pre-spawn baseline output MUST fail closed with Err!
        assert!(parse_macos_ifconfig_list("   \n").is_err());
        assert!(parse_linux_ip_link_names("").is_err());
        assert!(parse_windows_all_adapter_ids_json("").is_err());

        // Windows strict dual-stack managed TUN verification with stable InterfaceGuid / ifIndex
        // pre-spawn baseline covering Down and non-"tun"-named adapters!
        let pre_spawn_win_adapters = r#"[
            {"InterfaceGuid":"{11111111-1111-1111-1111-111111111111}","ifIndex":12,"Name":"Ethernet 2","InterfaceDescription":"Intel Ethernet","Status":"Up"},
            {"InterfaceGuid":"{22222222-2222-2222-2222-222222222222}","ifIndex":24,"Name":"Corporate Virtual Adapter","InterfaceDescription":"Corp Virtual NIC","Status":"Up"},
            {"InterfaceGuid":"{33333333-3333-3333-3333-333333333333}","ifIndex":25,"Name":"Stale Old Adapter","InterfaceDescription":"Old Driver","Status":"Disconnected"}
        ]"#;
        let win_baseline = parse_windows_all_adapter_ids_json(pre_spawn_win_adapters).unwrap();

        // Pre-existing non-"tun" adapter (ifIndex=24) OR pre-existing Down adapter (ifIndex=25)
        // that later turns Up (even if renamed!) MUST be rejected via stable InterfaceGuid/ifIndex!
        let post_adapters_reused_down_and_nontun = r#"[
            {"InterfaceGuid":"{22222222-2222-2222-2222-222222222222}","ifIndex":24,"Name":"Corporate Virtual Adapter","InterfaceDescription":"Corp Virtual NIC","Status":"Up"},
            {"InterfaceGuid":"{33333333-3333-3333-3333-333333333333}","ifIndex":25,"Name":"Renamed Wintun","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Up"}
        ]"#;
        let post_ips_reused = r#"[
            {"InterfaceIndex":24,"InterfaceAlias":"Corporate Virtual Adapter","IPAddress":"198.18.0.1","AddressState":"Preferred"},
            {"InterfaceIndex":24,"InterfaceAlias":"Corporate Virtual Adapter","IPAddress":"fdfe:dcba:9876::1","AddressState":"Preferred"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","IPAddress":"198.18.0.1","AddressState":"Preferred"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","IPAddress":"fdfe:dcba:9876::1","AddressState":"Preferred"}
        ]"#;
        let post_routes_reused = r#"[
            {"InterfaceIndex":24,"InterfaceAlias":"Corporate Virtual Adapter","DestinationPrefix":"0.0.0.0/0"},
            {"InterfaceIndex":24,"InterfaceAlias":"Corporate Virtual Adapter","DestinationPrefix":"::/0"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","DestinationPrefix":"0.0.0.0/1"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","DestinationPrefix":"128.0.0.0/1"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","DestinationPrefix":"::/1"},
            {"InterfaceIndex":25,"InterfaceAlias":"Renamed Wintun","DestinationPrefix":"8000::/1"}
        ]"#;
        assert!(
            !parse_windows_managed_tun_and_dual_stack_routes_strict(
                post_adapters_reused_down_and_nontun,
                post_ips_reused,
                post_routes_reused,
                &win_baseline,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "pre-existing Down or non-'tun'-named adapters MUST be rejected by stable GUID/ifIndex even after turning Up"
        );

        let win_adapters_up = r#"[
            {"InterfaceGuid":"{22222222-2222-2222-2222-222222222222}","ifIndex":24,"Name":"Corporate Virtual Adapter","InterfaceDescription":"Corp Virtual NIC","Status":"Up"},
            {"InterfaceGuid":"{99999999-9999-9999-9999-999999999999}","ifIndex":42,"Name":"Claude Guard Wintun","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Up"}
        ]"#;
        let win_adapters_down = r#"[
            {"InterfaceGuid":"{99999999-9999-9999-9999-999999999999}","ifIndex":42,"Name":"Claude Guard Wintun","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Disconnected"}
        ]"#;
        let win_ips_preferred = r#"[
            {"InterfaceIndex":24,"InterfaceAlias":"Corporate Virtual Adapter","IPAddress":"100.64.0.9","AddressState":"Preferred"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","IPAddress":"198.18.0.1","AddressState":"Preferred"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","IPAddress":"fdfe:dcba:9876::1","AddressState":"Preferred"}
        ]"#;
        let win_ips_tentative = r#"[
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","IPAddress":"198.18.0.1","AddressState":"Preferred"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","IPAddress":"fdfe:dcba:9876::1","AddressState":"Tentative"}
        ]"#;
        let win_routes_fakeip_only = r#"[
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"198.18.0.0/15"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"::/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"8000::/1"}
        ]"#;
        let win_routes_one_sided_v4 = r#"[
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"0.0.0.0/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"::/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"8000::/1"}
        ]"#;
        let win_routes_full_dual = r#"[
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"0.0.0.0/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"128.0.0.0/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"::/1"},
            {"InterfaceIndex":42,"InterfaceAlias":"Claude Guard Wintun","DestinationPrefix":"8000::/1"}
        ]"#;

        assert!(
            !parse_windows_managed_tun_and_dual_stack_routes_strict(
                win_adapters_up,
                win_ips_preferred,
                win_routes_fakeip_only,
                &win_baseline,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "Windows Fake-IP-only route MUST be rejected"
        );
        assert!(
            !parse_windows_managed_tun_and_dual_stack_routes_strict(
                win_adapters_up,
                win_ips_preferred,
                win_routes_one_sided_v4,
                &win_baseline,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "Windows one-sided 0.0.0.0/1 route without 128.0.0.0/1 MUST be rejected"
        );
        assert!(
            !parse_windows_managed_tun_and_dual_stack_routes_strict(
                win_adapters_down,
                win_ips_preferred,
                win_routes_full_dual,
                &win_baseline,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "Windows adapter not in Status == Up MUST be rejected"
        );
        assert!(
            !parse_windows_managed_tun_and_dual_stack_routes_strict(
                win_adapters_up,
                win_ips_tentative,
                win_routes_full_dual,
                &win_baseline,
                EXPECTED_MANAGED_TUN_IPV4,
                EXPECTED_MANAGED_TUN_IPV6
            ),
            "Windows Tentative IPv6 address (non-Preferred) MUST be rejected"
        );
        assert!(parse_windows_managed_tun_and_dual_stack_routes_strict(
            win_adapters_up,
            win_ips_preferred,
            win_routes_full_dual,
            &win_baseline,
            EXPECTED_MANAGED_TUN_IPV4,
            EXPECTED_MANAGED_TUN_IPV6
        ));
    }

    #[test]
    fn r4_p1_a_windows_pre_spawn_cmd_includes_hidden_and_error_action_stop() {
        assert!(
            WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD.contains("-IncludeHidden"),
            "Windows pre-spawn baseline command MUST include -IncludeHidden: {WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD}"
        );
        assert!(
            WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD.contains("-ErrorAction Stop"),
            "Windows pre-spawn baseline command MUST fail closed with -ErrorAction Stop: {WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD}"
        );
        assert!(WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD.contains("InterfaceGuid"));
        assert!(WINDOWS_PRE_SPAWN_ADAPTERS_PS_CMD.contains("ifIndex"));

        // Hidden adapters with null Status/Name or Disconnected status MUST still parse cleanly
        // into stable GUID/ifIndex baseline keys.
        let hidden_json = r#"[
            {"InterfaceGuid":"{AAAA1111-2222-3333-4444-555566667777}","ifIndex":19,"Name":"HiddenAdapter","Status":"Not Present"},
            {"InterfaceGuid":null,"ifIndex":20,"Name":"WAN Miniport (IP)","Status":null}
        ]"#;
        let baseline = parse_windows_all_adapter_ids_json(hidden_json).unwrap();
        assert!(baseline.contains("guid:aaaa1111-2222-3333-4444-555566667777"));
        assert!(baseline.contains("ifindex:19"));
        assert!(baseline.contains("ifindex:20"));
    }

    #[test]
    fn r4_p0_c_process_terminator_never_silently_swallows_errors() {
        let win_ps = build_windows_terminate_managed_apps_ps_script("S-1-5-21-100-200-300-1001");
        assert!(win_ps.contains("Get-CimInstance Win32_Process -ErrorAction Stop"));
        assert!(win_ps.contains("GetOwnerSid -ErrorAction Stop"));
        assert!(
            !win_ps.contains("GetOwnerSid -ErrorAction SilentlyContinue"),
            "Windows terminator MUST NOT silently skip candidate processes on GetOwnerSid failure"
        );
        assert!(win_ps.contains("$owner.ReturnValue -ne 0"));
        assert!(win_ps.contains("IsNullOrWhiteSpace([string]$owner.Sid)"));
        assert!(win_ps.contains("Stop-Process -Id $targetPid -Force -ErrorAction Stop"));
        assert!(win_ps.contains("$failed.Add("));
        assert!(win_ps.contains("exit 1"));
        assert!(
            !win_ps.contains("catch { }"),
            "Windows terminator must NEVER swallow Stop-Process exceptions"
        );

        #[cfg(unix)]
        {
            // Invalid PID 0 must return Err rather than silently succeeding.
            assert!(terminate_unix_pids_confirmed(&[0]).is_err());

            // Non-existent PID (ESRCH) is already gone -> Ok.
            // Spawn a short-lived child and reap it first to guarantee a dead PID, or check PID 0 error.
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exit 0")
                .spawn()
                .unwrap();
            let dead_pid = child.id();
            let _ = child.wait();
            assert!(terminate_unix_pids_confirmed(&[dead_pid]).is_ok());
        }
    }
}
