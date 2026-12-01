use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClaudeLaunchError {
    #[error("未在本机找到 Claude Desktop 安装路径（请确认已安装 Claude.app 或 Windows 版 Claude）")]
    NotInstalled,

    #[error("启动或重启 Claude Desktop 失败：{0}")]
    Process(String),
}

/// Discovered Claude Desktop installation target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClaudeInstall {
    /// macOS `.app` bundle path (e.g. `/Applications/Claude.app`).
    MacApp { bundle_path: PathBuf },
    /// Windows native executable path (e.g. `%LOCALAPPDATA%\AnthropicClaude\Claude.exe`).
    WindowsExe { exe_path: PathBuf },
    /// Windows MSIX `shell:AppsFolder\<PFN>!<AppId>` target.
    WindowsMsix { apps_folder_id: String },
    /// Linux fallback binary.
    LinuxBin { exe_path: PathBuf },
}

impl ClaudeInstall {
    pub fn display_location(&self) -> String {
        match self {
            Self::MacApp { bundle_path } => bundle_path.display().to_string(),
            Self::WindowsExe { exe_path } => exe_path.display().to_string(),
            Self::WindowsMsix { apps_folder_id } => format!("shell:AppsFolder\\{apps_folder_id}"),
            Self::LinuxBin { exe_path } => exe_path.display().to_string(),
        }
    }
}

/// Public summary of Claude Desktop early-launch detection for the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClaudeEarlyLaunchStatus {
    /// `true` once the tunnel reaches `Ready` while a pre-Ready Claude Desktop PID is still running.
    pub needs_restart: bool,
    /// `true` whenever a pre-Ready Claude Desktop process has been observed and has not exited/restarted yet.
    pub running_before_ready: bool,
    pub pre_ready_pids: Vec<u32>,
    pub message: Option<String>,
}

/// State tracker detecting Claude Desktop instances started before the tunnel became `Ready`
/// so the UI can prompt/assist restarting them to discard pre-tunnel direct connections (SPEC §6.2 #1).
#[derive(Debug, Default)]
pub struct EarlyLaunchTracker {
    pre_ready_pids: BTreeSet<u32>,
    ready_active: bool,
}

impl EarlyLaunchTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &mut self,
        service_ready: bool,
        running_claude_pids: &[u32],
    ) -> ClaudeEarlyLaunchStatus {
        let live: BTreeSet<u32> = running_claude_pids.iter().copied().filter(|&p| p != 0).collect();

        // Drop any pre-ready PID that has exited.
        self.pre_ready_pids.retain(|pid| live.contains(pid));

        if !service_ready {
            self.ready_active = false;
            for &pid in &live {
                self.pre_ready_pids.insert(pid);
            }
        } else {
            self.ready_active = true;
        }

        let pre_ready_pids: Vec<u32> = self.pre_ready_pids.iter().copied().collect();
        let running_before_ready = !pre_ready_pids.is_empty();
        let needs_restart = self.ready_active && running_before_ready;
        let message = if needs_restart {
            Some(
                "检测到 Claude 桌面端在新加坡固定出口就绪前已启动，可能仍保留直连长连接，建议立即重启 Claude 桌面端"
                    .to_string(),
            )
        } else if running_before_ready {
            Some(
                "检测到 Claude 桌面端已在专线未就绪时运行，专线就绪后请重启 Claude 桌面端"
                    .to_string(),
            )
        } else {
            None
        };

        ClaudeEarlyLaunchStatus {
            needs_restart,
            running_before_ready,
            pre_ready_pids,
            message,
        }
    }

    pub fn mark_restarted(&mut self) {
        self.pre_ready_pids.clear();
    }
}

/// Candidate macOS `.app` bundle locations.
pub fn macos_claude_candidates(home_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/Applications/Claude.app")];
    if let Some(home) = home_dir {
        out.push(home.join("Applications").join("Claude.app"));
    }
    out
}

/// Discover macOS `Claude.app` from a candidate list.
pub fn discover_claude_macos_in(candidates: &[PathBuf]) -> Option<ClaudeInstall> {
    for bundle in candidates {
        let bin = bundle.join("Contents").join("MacOS").join("Claude");
        if bundle.is_dir() && (bin.is_file() || bundle.join("Contents").join("Info.plist").is_file())
        {
            return Some(ClaudeInstall::MacApp {
                bundle_path: bundle.clone(),
            });
        }
    }
    None
}

/// Parse MSIX `Get-StartApps` / `Get-AppxPackage` output into `<PFN>!<AppId>` for `shell:AppsFolder`.
pub fn parse_msix_launch_target(start_app_id_out: &str, appx_pfn_out: &str) -> Option<String> {
    for line in start_app_id_out.lines() {
        let trimmed = line.trim();
        if trimmed.contains('!')
            && trimmed.to_ascii_lowercase().contains("claude")
            && !trimmed.chars().any(char::is_whitespace)
        {
            return Some(trimmed.to_string());
        }
    }
    for line in appx_pfn_out.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.chars().any(char::is_whitespace)
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Some(format!("{trimmed}!App"));
        }
    }
    None
}

/// Discover Windows Claude Desktop across fixed paths (`AnthropicClaude\Claude.exe`,
/// `AnthropicClaude\app-*\Claude.exe`, `Programs\claude-desktop\Claude.exe`, etc.) and MSIX fallback.
pub fn discover_claude_windows_with<F>(
    local_app_data: Option<&Path>,
    program_files: Option<&Path>,
    resolve_msix: F,
) -> Option<ClaudeInstall>
where
    F: FnOnce() -> Option<String>,
{
    if let Some(local) = local_app_data {
        let direct = local.join("AnthropicClaude").join("Claude.exe");
        if direct.is_file() {
            return Some(ClaudeInstall::WindowsExe { exe_path: direct });
        }

        // Squirrel / Electron versioned subdirectories: `%LOCALAPPDATA%\AnthropicClaude\app-*\Claude.exe`
        let squirrel_root = local.join("AnthropicClaude");
        if let Ok(entries) = fs::read_dir(&squirrel_root) {
            let mut app_dirs: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.starts_with("app-"))
                })
                .collect();
            app_dirs.sort();
            app_dirs.reverse();
            for dir in app_dirs {
                let candidate = dir.join("Claude.exe");
                if candidate.is_file() {
                    return Some(ClaudeInstall::WindowsExe {
                        exe_path: candidate,
                    });
                }
            }
        }

        for rel in [
            ["Programs", "claude-desktop", "Claude.exe"],
            ["Programs", "Claude", "Claude.exe"],
        ] {
            let candidate = local.join(rel[0]).join(rel[1]).join(rel[2]);
            if candidate.is_file() {
                return Some(ClaudeInstall::WindowsExe {
                    exe_path: candidate,
                });
            }
        }

        let winapps_alias = local.join("Microsoft").join("WindowsApps").join("Claude.exe");
        if winapps_alias.is_file() {
            return Some(ClaudeInstall::WindowsExe {
                exe_path: winapps_alias,
            });
        }
    }

    if let Some(pf) = program_files {
        for candidate in [
            pf.join("Anthropic").join("Claude").join("Claude.exe"),
            pf.join("Claude").join("Claude.exe"),
        ] {
            if candidate.is_file() {
                return Some(ClaudeInstall::WindowsExe {
                    exe_path: candidate,
                });
            }
        }
    }

    resolve_msix().map(|apps_folder_id| ClaudeInstall::WindowsMsix { apps_folder_id })
}

#[cfg(windows)]
fn query_windows_msix_claude() -> Option<String> {
    let start_apps_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                         Get-StartApps | Where-Object { $_.AppID -match 'Claude' } | Select-Object -First 1 -ExpandProperty AppID";
    let start_out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", start_apps_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let appx_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                   (Get-AppxPackage *Claude* | Select-Object -First 1).PackageFamilyName";
    let appx_out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", appx_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    parse_msix_launch_target(&start_out, &appx_out)
}

/// Discover Claude Desktop on the host OS.
pub fn discover_claude_desktop() -> Option<ClaudeInstall> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        discover_claude_macos_in(&macos_claude_candidates(home.as_deref()))
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        discover_claude_windows_with(local.as_deref(), pf.as_deref(), query_windows_msix_claude)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in ["/usr/bin/claude-desktop", "/usr/local/bin/claude-desktop"] {
            let p = PathBuf::from(bin);
            if p.is_file() {
                return Some(ClaudeInstall::LinuxBin { exe_path: p });
            }
        }
        None
    }
}

fn strip_proxy_env(cmd: &mut Command) {
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        cmd.env_remove(var);
    }
}

/// Launch Claude Desktop with strictly zero proxy env vars and zero `--proxy-server` flags.
pub fn launch_claude_desktop() -> Result<ClaudeInstall, ClaudeLaunchError> {
    let install = discover_claude_desktop().ok_or(ClaudeLaunchError::NotInstalled)?;
    launch_claude_install(&install)?;
    Ok(install)
}

pub fn launch_claude_install(install: &ClaudeInstall) -> Result<(), ClaudeLaunchError> {
    match install {
        ClaudeInstall::MacApp { bundle_path } => {
            let bin = bundle_path.join("Contents").join("MacOS").join("Claude");
            let mut cmd = if bin.is_file() {
                Command::new(bin)
            } else {
                let mut c = Command::new("open");
                c.args(["-a", &bundle_path.display().to_string()]);
                c
            };
            strip_proxy_env(&mut cmd);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| ClaudeLaunchError::Process(format!("macOS launch failed: {}", e.kind())))?;
            Ok(())
        }
        ClaudeInstall::WindowsExe { exe_path } => {
            let mut cmd = Command::new(exe_path);
            strip_proxy_env(&mut cmd);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| ClaudeLaunchError::Process(format!("Windows launch failed: {}", e.kind())))?;
            Ok(())
        }
        ClaudeInstall::WindowsMsix { apps_folder_id } => {
            let target = format!("shell:AppsFolder\\{apps_folder_id}");
            let mut cmd = Command::new("explorer.exe");
            strip_proxy_env(&mut cmd);
            cmd.arg(target)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| ClaudeLaunchError::Process(format!("MSIX launch failed: {}", e.kind())))?;
            Ok(())
        }
        ClaudeInstall::LinuxBin { exe_path } => {
            let mut cmd = Command::new(exe_path);
            strip_proxy_env(&mut cmd);
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.spawn()
                .map_err(|e| ClaudeLaunchError::Process(format!("Linux launch failed: {}", e.kind())))?;
            Ok(())
        }
    }
}

/// Pure Unix `ps -axo pid=,uid=,args=` parser matching Claude Desktop main/helper processes.
pub fn parse_unix_claude_desktop_pids(
    ps_pid_uid_args: &str,
    allowed_uid: u32,
    self_pid: u32,
) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in ps_pid_uid_args.lines() {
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
        if pid == 0 || pid == self_pid {
            continue;
        }
        let after_pid = after_pid.trim_start();
        let Some((uid_str, args_raw)) = after_pid.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if uid != allowed_uid {
            continue;
        }
        let lower = args_raw.trim().to_ascii_lowercase();
        if lower.contains("claude-guard") {
            continue;
        }
        if lower.contains("/claude.app/contents/macos/claude")
            || lower.contains("/claude.app/contents/frameworks/")
        {
            pids.push(pid);
        }
    }
    pids
}

/// Pure Unix `ps -axo pid=,uid=,args=` parser detecting terminal `claude` CLI processes
/// (used strictly for non-destructive exit reminder, never misclassifying `Claude.app` or `claude-guard`).
pub fn parse_unix_claude_cli_pids(
    ps_pid_uid_args: &str,
    allowed_uid: u32,
    self_pid: u32,
) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in ps_pid_uid_args.lines() {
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
        if pid == 0 || pid == self_pid {
            continue;
        }
        let after_pid = after_pid.trim_start();
        let Some((uid_str, args_raw)) = after_pid.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if uid != allowed_uid {
            continue;
        }
        let args = args_raw.trim();
        let lower = args.to_ascii_lowercase();
        if lower.contains("claude-guard") || lower.contains("claude.app") {
            continue;
        }
        let first_tok = args.split_whitespace().next().unwrap_or("");
        let first_base = Path::new(first_tok)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_cli = first_base == "claude"
            || lower.contains("/@anthropic-ai/claude-code/")
            || lower.ends_with("/claude");
        if is_cli {
            pids.push(pid);
        }
    }
    pids
}

/// Detect running Claude Desktop PIDs on the host OS.
pub fn detect_running_claude_desktop_pids() -> Vec<u32> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let Ok(out) = Command::new("ps")
            .args(["-axo", "pid=,uid=,args="])
            .stdin(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        parse_unix_claude_desktop_pids(
            &String::from_utf8_lossy(&out.stdout),
            uid,
            std::process::id(),
        )
    }
    #[cfg(windows)]
    {
        let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | \
                  Where-Object { ($_.Name -ieq 'Claude.exe') -and ($_.ExecutablePath -notmatch '(?i)ClaudeGuard') } | \
                  Select-Object -ExpandProperty ProcessId";
        let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&pid| pid != 0 && pid != std::process::id())
            .collect()
    }
}

/// Detect running terminal `claude` CLI PIDs for user reminder at exit.
pub fn detect_running_claude_cli_pids() -> Vec<u32> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let Ok(out) = Command::new("ps")
            .args(["-axo", "pid=,uid=,args="])
            .stdin(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        parse_unix_claude_cli_pids(
            &String::from_utf8_lossy(&out.stdout),
            uid,
            std::process::id(),
        )
    }
    #[cfg(windows)]
    {
        let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | \
                  Where-Object { ($_.Name -ieq 'claude.exe' -or $_.CommandLine -match '@anthropic-ai(/|\\\\)claude-code') -and ($_.ExecutablePath -notmatch '(?i)(AnthropicClaude|ClaudeDesktop|ClaudeGuard)') } | \
                  Select-Object -ExpandProperty ProcessId";
        let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&pid| pid != 0 && pid != std::process::id())
            .collect()
    }
}

/// Gracefully terminate running Claude Desktop processes (used on restart / confirmed exit).
pub fn terminate_claude_desktop_instances() -> Result<Vec<u32>, ClaudeLaunchError> {
    let pids = detect_running_claude_desktop_pids();
    if pids.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    {
        let mut terminated = Vec::new();
        for pid in pids {
            let pid_t = pid as libc::pid_t;
            let rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
            if rc != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::ESRCH) {
                    terminated.push(pid);
                    continue;
                }
                return Err(ClaudeLaunchError::Process(format!(
                    "SIGTERM Claude Desktop pid {pid} failed (errno={errno:?})"
                )));
            }
            let mut gone = false;
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                let alive = unsafe { libc::kill(pid_t, 0) } == 0;
                if !alive && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    gone = true;
                    break;
                }
            }
            if !gone {
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
                for _ in 0..10 {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    let alive = unsafe { libc::kill(pid_t, 0) } == 0;
                    if !alive && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                    {
                        gone = true;
                        break;
                    }
                }
            }
            if !gone {
                return Err(ClaudeLaunchError::Process(format!(
                    "Claude Desktop pid {pid} did not exit"
                )));
            }
            terminated.push(pid);
        }
        Ok(terminated)
    }

    #[cfg(windows)]
    {
        let pid_list: Vec<String> = pids.iter().map(u32::to_string).collect();
        let ps = format!(
            "$ids = @({}); foreach ($id in $ids) {{ try {{ Stop-Process -Id $id -Force -ErrorAction Stop }} catch {{}} }}",
            pid_list.join(",")
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| ClaudeLaunchError::Process(format!("powershell stop failed: {e}")))?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Process(
                "failed terminating Claude Desktop processes on Windows".into(),
            ));
        }
        Ok(pids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn windows_discovery_supports_fixed_paths_squirrel_and_msix() {
        let dir = TempDir::new().unwrap();
        let local = dir.path().join("LocalAppData");
        let pf = dir.path().join("ProgramFiles");

        // 1. Fixed `%LOCALAPPDATA%\AnthropicClaude\Claude.exe`
        let direct = local.join("AnthropicClaude").join("Claude.exe");
        fs::create_dir_all(direct.parent().unwrap()).unwrap();
        fs::write(&direct, b"exe").unwrap();
        assert_eq!(
            discover_claude_windows_with(Some(&local), Some(&pf), || None),
            Some(ClaudeInstall::WindowsExe {
                exe_path: direct.clone()
            })
        );
        fs::remove_file(&direct).unwrap();

        // 2. Squirrel `app-*\Claude.exe`
        let squirrel = local
            .join("AnthropicClaude")
            .join("app-0.9.1")
            .join("Claude.exe");
        fs::create_dir_all(squirrel.parent().unwrap()).unwrap();
        fs::write(&squirrel, b"exe").unwrap();
        assert_eq!(
            discover_claude_windows_with(Some(&local), Some(&pf), || None),
            Some(ClaudeInstall::WindowsExe {
                exe_path: squirrel.clone()
            })
        );
        fs::remove_file(&squirrel).unwrap();

        // 3. `%LOCALAPPDATA%\Programs\claude-desktop\Claude.exe`
        let programs = local
            .join("Programs")
            .join("claude-desktop")
            .join("Claude.exe");
        fs::create_dir_all(programs.parent().unwrap()).unwrap();
        fs::write(&programs, b"exe").unwrap();
        assert_eq!(
            discover_claude_windows_with(Some(&local), Some(&pf), || None),
            Some(ClaudeInstall::WindowsExe {
                exe_path: programs.clone()
            })
        );
        fs::remove_file(&programs).unwrap();

        // 4. MSIX fallback via Get-AppxPackage / Get-StartApps
        let msix = parse_msix_launch_target("", "Claude_pzs8sxrjxfjjc\n").unwrap();
        assert_eq!(msix, "Claude_pzs8sxrjxfjjc!App");
        let found_msix = discover_claude_windows_with(Some(&local), Some(&pf), || {
            parse_msix_launch_target("Claude_pzs8sxrjxfjjc!Claude\n", "")
        });
        assert_eq!(
            found_msix,
            Some(ClaudeInstall::WindowsMsix {
                apps_folder_id: "Claude_pzs8sxrjxfjjc!Claude".into()
            })
        );
    }

    #[test]
    fn macos_discovery_prefers_system_applications_then_user_applications() {
        let dir = TempDir::new().unwrap();
        let sys_app = dir.path().join("SysApps").join("Claude.app");
        let usr_app = dir.path().join("UserApps").join("Claude.app");
        fs::create_dir_all(usr_app.join("Contents").join("MacOS")).unwrap();
        fs::write(usr_app.join("Contents").join("MacOS").join("Claude"), b"bin").unwrap();

        assert_eq!(
            discover_claude_macos_in(&[sys_app.clone(), usr_app.clone()]),
            Some(ClaudeInstall::MacApp {
                bundle_path: usr_app.clone()
            })
        );

        fs::create_dir_all(sys_app.join("Contents").join("MacOS")).unwrap();
        fs::write(sys_app.join("Contents").join("MacOS").join("Claude"), b"bin").unwrap();
        assert_eq!(
            discover_claude_macos_in(&[sys_app.clone(), usr_app]),
            Some(ClaudeInstall::MacApp {
                bundle_path: sys_app
            })
        );
    }

    #[test]
    fn early_launch_tracker_detects_pre_ready_claude_and_clears_after_restart_or_exit() {
        let mut tracker = EarlyLaunchTracker::new();

        // Started while tunnel is Stopped -> recorded as pre-ready.
        let s1 = tracker.observe(false, &[4201]);
        assert!(!s1.needs_restart);
        assert!(s1.running_before_ready);
        assert_eq!(s1.pre_ready_pids, vec![4201]);

        // Tunnel transitions to Ready while 4201 is still alive -> prompt restart!
        let s2 = tracker.observe(true, &[4201]);
        assert!(s2.needs_restart);
        assert_eq!(s2.pre_ready_pids, vec![4201]);
        assert!(s2.message.is_some());

        // User launches a fresh Claude Desktop AFTER Ready (PID 5002) while 4201 was restarted/gone:
        tracker.mark_restarted();
        let s3 = tracker.observe(true, &[5002]);
        assert!(!s3.needs_restart);
        assert!(!s3.running_before_ready);
        assert!(s3.pre_ready_pids.is_empty());

        // If 5002 closes, still clean.
        let s4 = tracker.observe(true, &[]);
        assert!(!s4.needs_restart);
    }

    #[test]
    fn unix_claude_desktop_and_cli_process_matchers_are_accurate() {
        let ps = "\
  101   501 /Applications/Claude.app/Contents/MacOS/Claude
  102   501 /Applications/Claude Guard.app/Contents/MacOS/claude-guard-ui
  103   501 /usr/local/bin/claude --continue
  104   502 /Applications/Claude.app/Contents/MacOS/Claude
";
        assert_eq!(parse_unix_claude_desktop_pids(ps, 501, 9999), vec![101]);
        assert_eq!(parse_unix_claude_cli_pids(ps, 501, 9999), vec![103]);
    }
}
