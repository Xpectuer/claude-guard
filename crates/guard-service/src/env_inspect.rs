use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use shared_types::ipc::{ConflictProcess, EnvInspectResult, LegacyRolloutFinding};

use crate::error::ServiceError;

const MAX_SHELL_PROFILE_BYTES: usize = 512 * 1024;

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

    fn disable_system_proxy(&self) -> Result<(), ServiceError>;

    fn stop_legacy_singbox(&self) -> Result<Vec<u32>, ServiceError>;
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
        let system_proxy_enabled = detect_system_proxy_enabled();
        let conflict_processes = detect_conflict_processes(managed_mihomo_pid);
        let tun_interfaces = detect_active_tun_interfaces();
        let mut legacy_rollout_findings = Vec::new();

        for proc_info in &conflict_processes {
            if is_singbox_process_name(&proc_info.name) {
                legacy_rollout_findings.push(LegacyRolloutFinding {
                    kind: "legacy_singbox_process".into(),
                    location: format!("pid:{}", proc_info.pid),
                    description: "检测到旧版 team-rollout 或后台 sing-box 进程正在运行，建议先一键停止".into(),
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
            if let Some(finding) = inspect_shell_profile_for_legacy_rollout(profile_path, legacy_port) {
                legacy_rollout_findings.push(finding);
            }
        }

        EnvInspectResult {
            system_proxy_enabled,
            conflict_processes,
            tun_interfaces,
            legacy_rollout_findings,
        }
    }

    fn disable_system_proxy(&self) -> Result<(), ServiceError> {
        disable_system_proxy_os()
    }

    fn stop_legacy_singbox(&self) -> Result<Vec<u32>, ServiceError> {
        stop_legacy_singbox_os()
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

/// Parse `networksetup -listallnetworkservices` output into enabled service names.
pub fn parse_networksetup_services(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('*')
                && !line.starts_with("An asterisk")
        })
        .map(str::to_string)
        .collect()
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

/// Inspect a user shell profile (e.g. `~/.zshrc`, PowerShell `$PROFILE`) for legacy `team-rollout`
/// proxy wrappers (`127.0.0.1:17890` / `HTTP_PROXY` wrapper around `claude`).
///
/// Never echoes raw file contents into findings to prevent leaking unrelated shell secrets.
pub fn inspect_shell_profile_for_legacy_rollout(
    path: &Path,
    legacy_port: u16,
) -> Option<LegacyRolloutFinding> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }

    let mut file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let mut limited = file.by_ref().take(MAX_SHELL_PROFILE_BYTES as u64);
    limited.read_to_end(&mut buf).ok()?;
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

/// Check whether a local TCP service is currently listening on `127.0.0.1:<port>`.
pub fn check_legacy_port_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

fn detect_system_proxy_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        match Command::new("scutil").arg("--proxy").output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_scutil_proxy_output(&text)
            }
            _ => false,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        // On Windows, guard-service runs as LocalSystem and MUST NOT inspect HKCU on behalf
        // of interactive users; the desktop UI reads HKCU directly (SPEC Section 6.2 #2).
        false
    }
}

fn detect_conflict_processes(managed_mihomo_pid: Option<u32>) -> Vec<ConflictProcess> {
    let self_pid = std::process::id();

    #[cfg(unix)]
    {
        match Command::new("ps").args(["-axo", "pid=,comm="]).output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_ps_conflicts(&text, self_pid, managed_mihomo_pid)
            }
            _ => Vec::new(),
        }
    }

    #[cfg(windows)]
    {
        match Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_windows_tasklist_conflicts(&text, self_pid, managed_mihomo_pid)
            }
            _ => Vec::new(),
        }
    }
}

fn detect_active_tun_interfaces() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        match Command::new("ifconfig").output() {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                parse_ifconfig_tun_interfaces(&text)
            }
            _ => Vec::new(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        match Command::new("ip").args(["-o", "link", "show"]).output() {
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
        match Command::new("netsh")
            .args(["interface", "show", "interface"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                text.lines()
                    .filter_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        if lower.contains("connected")
                            && (lower.contains("wintun") || lower.contains("tun"))
                        {
                            line.split_whitespace().last().map(str::to_string)
                        } else {
                            None
                        }
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }
}

fn disable_system_proxy_os() -> Result<(), ServiceError> {
    #[cfg(target_os = "macos")]
    {
        let list_out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(|e| {
                ServiceError::Internal(format!(
                    "failed to invoke networksetup -listallnetworkservices: {}",
                    e.kind()
                ))
            })?;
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
                let status = Command::new("networksetup")
                    .args([flag, &svc, "off"])
                    .status()
                    .map_err(|e| {
                        ServiceError::Internal(format!("networksetup {flag} failed: {}", e.kind()))
                    })?;
                if !status.success() {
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

fn stop_legacy_singbox_os() -> Result<Vec<u32>, ServiceError> {
    let conflicts = detect_conflict_processes(None);
    let singbox_pids: Vec<u32> = conflicts
        .into_iter()
        .filter(|p| is_singbox_process_name(&p.name))
        .map(|p| p.pid)
        .collect();

    if singbox_pids.is_empty() {
        return Ok(Vec::new());
    }

    let mut stopped = Vec::new();

    #[cfg(unix)]
    {
        for pid in singbox_pids {
            let pid_t = pid as libc::pid_t;
            // Send SIGTERM first for clean shutdown.
            let rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
            if rc != 0 {
                continue;
            }
            // Wait up to 2s for process exit before escalating to SIGKILL.
            let mut exited = false;
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(100));
                let alive = unsafe { libc::kill(pid_t, 0) } == 0;
                if !alive {
                    exited = true;
                    break;
                }
            }
            if !exited {
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            }
            stopped.push(pid);
        }
    }

    #[cfg(windows)]
    {
        for pid in singbox_pids {
            let status = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .status();
            if matches!(status, Ok(st) if st.success()) {
                stopped.push(pid);
            }
        }
    }

    Ok(stopped)
}
