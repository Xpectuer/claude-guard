use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::os_proc;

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

/// Verified Windows MSIX Appx package metadata used to validate Claude Desktop identity (P2-8).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppxPackageInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub package_family_name: String,
    #[serde(default)]
    pub install_location: String,
}

/// Windows `Get-StartApps` record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StartAppInfo {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "AppID", default)]
    pub app_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMsixClaudeTarget {
    pub apps_folder_id: String,
    pub install_location: Option<PathBuf>,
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

fn is_valid_package_family_name(pfn: &str) -> bool {
    let trimmed = pfn.trim();
    !trimmed.is_empty()
        && trimmed.contains('_')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Verify an MSIX package belongs to Anthropic's Claude Desktop (P2-8), rejecting lookalike `*Claude*` publishers.
pub fn is_verified_anthropic_msix_package(pkg: &AppxPackageInfo) -> bool {
    let name_lower = pkg.name.trim().to_ascii_lowercase();
    let pub_lower = pkg.publisher.trim().to_ascii_lowercase();
    let name_ok = (name_lower == "claude" || name_lower == "anthropic.claude" || name_lower.ends_with(".claude"))
        && !name_lower.contains("guard");
    let publisher_ok = pub_lower.contains("anthropic");
    name_ok && publisher_ok && is_valid_package_family_name(&pkg.package_family_name)
}

/// Extract `<Application Id="...">` from `AppxManifest.xml` without regex assumptions.
pub fn parse_msix_manifest_app_id(manifest_xml: &str) -> Option<String> {
    let lower = manifest_xml.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("<application") {
        let tag_start = cursor + rel;
        let rest_orig = &manifest_xml[tag_start..];
        let Some(tag_end) = rest_orig.find('>') else {
            break;
        };
        let tag = &rest_orig[..tag_end];
        let tag_lower = &lower[tag_start..tag_start + tag_end];
        for key in ["id=\"", "id='"] {
            if let Some(pos) = tag_lower.find(key) {
                let quote = &key[key.len() - 1..];
                let after = &tag[pos + key.len()..];
                if let Some(end_q) = after.find(quote) {
                    let candidate = after[..end_q].trim();
                    if !candidate.is_empty() && !candidate.chars().any(char::is_whitespace) {
                        return Some(candidate.to_string());
                    }
                }
            }
        }
        cursor = tag_start + tag_end + 1;
    }
    None
}

/// Select a verified Anthropic Claude Desktop MSIX target from Appx metadata, StartApps, and manifest AppId.
pub fn select_verified_msix_claude_target(
    packages: &[AppxPackageInfo],
    start_apps: &[StartAppInfo],
    manifest_app_id: Option<&str>,
) -> Option<VerifiedMsixClaudeTarget> {
    let pkg = packages
        .iter()
        .find(|p| is_verified_anthropic_msix_package(p))?;
    let pfn = pkg.package_family_name.trim();
    let expected_prefix = format!("{pfn}!");

    let apps_folder_id = start_apps
        .iter()
        .map(|s| s.app_id.trim())
        .find(|id| {
            id.starts_with(&expected_prefix)
                && id.len() > expected_prefix.len()
                && !id.chars().any(char::is_whitespace)
        })
        .map(|s| s.to_string())
        .or_else(|| {
            manifest_app_id
                .map(str::trim)
                .filter(|id| !id.is_empty() && !id.chars().any(char::is_whitespace))
                .map(|id| format!("{pfn}!{id}"))
        })
        .unwrap_or_else(|| format!("{pfn}!App"));

    let install_location = if pkg.install_location.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(pkg.install_location.trim()))
    };
    Some(VerifiedMsixClaudeTarget {
        apps_folder_id,
        install_location,
    })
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
fn query_verified_windows_msix_target() -> Option<VerifiedMsixClaudeTarget> {
    let appx_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                   @(Get-AppxPackage | Where-Object { $_.Name -match 'Claude' } | Select-Object Name, Publisher, PackageFamilyName, InstallLocation) | ConvertTo-Json -Compress";
    let appx_out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", appx_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let packages = parse_json_list::<AppxPackageInfo>(&String::from_utf8_lossy(&appx_out.stdout))
        .unwrap_or_default();

    let start_ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                    @(Get-StartApps | Select-Object Name, AppID) | ConvertTo-Json -Compress";
    let start_apps = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", start_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_json_list::<StartAppInfo>(&String::from_utf8_lossy(&o.stdout)).ok())
        .unwrap_or_default();

    let mut manifest_app_id = None;
    for pkg in &packages {
        if is_verified_anthropic_msix_package(pkg) && !pkg.install_location.trim().is_empty() {
            let manifest_path = Path::new(pkg.install_location.trim()).join("AppxManifest.xml");
            if let Ok(xml) = fs::read_to_string(manifest_path) {
                manifest_app_id = parse_msix_manifest_app_id(&xml);
                if manifest_app_id.is_some() {
                    break;
                }
            }
        }
    }

    select_verified_msix_claude_target(&packages, &start_apps, manifest_app_id.as_deref())
}

#[cfg(windows)]
fn query_windows_msix_claude() -> Option<String> {
    query_verified_windows_msix_target().map(|t| t.apps_folder_id)
}

#[cfg(windows)]
fn parse_json_list<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<Vec<T>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<T>>(trimmed).map_err(|e| e.to_string())
    } else {
        serde_json::from_str::<T>(trimmed)
            .map(|item| vec![item])
            .map_err(|e| e.to_string())
    }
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
            // Note (P2-8 boundary): we strip proxy env vars on the `explorer.exe` invocation,
            // while Windows Shell (`explorer.exe` / RuntimeBroker) activates MSIX packaged apps
            // inside the user's Explorer Shell environment rather than directly inheriting child
            // env vars; Windows HKCU system proxy must also remain disabled on Windows.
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

fn is_trusted_macos_claude_exe(exe_path: &str) -> bool {
    let lower = exe_path.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains("claude-guard") {
        return false;
    }
    // Reject command strings where a separate executable opens a Claude.app file path (e.g. `vim /Applications/Claude.app/...`).
    let Some(app_idx) = lower.find("/claude.app/contents/") else {
        return false;
    };
    let before_app = &lower[..app_idx];
    if before_app.contains(" /") || !lower.starts_with('/') {
        return false;
    }
    let after_contents = &lower[app_idx + "/claude.app/contents/".len()..];
    after_contents == "macos/claude" || after_contents.starts_with("frameworks/")
}

/// Normalize Windows-style path into lowercase slash-separated components (rejecting `..`).
fn win_path_segments(raw: &str) -> Option<Vec<String>> {
    let p = Path::new(raw.trim().trim_matches('"'));
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let segs: Vec<String> = raw
        .trim()
        .trim_matches('"')
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if segs.is_empty() {
        None
    } else {
        Some(segs)
    }
}

/// Verify Windows `Claude.exe` lives under a trusted Anthropic install root or verified MSIX dir (P2-8).
pub fn is_trusted_windows_claude_exe_path(exe_path: &str, trusted_roots: &[PathBuf]) -> bool {
    let Some(exe_segs) = win_path_segments(exe_path) else {
        return false;
    };
    let lower_full = exe_segs.join("/");
    if lower_full.contains("claudeguard") || lower_full.contains("claude-guard") {
        return false;
    }
    let Some(file_name) = exe_segs.last() else {
        return false;
    };
    if file_name != "claude.exe" {
        return false;
    }
    trusted_roots.iter().any(|root| {
        let Some(root_segs) = win_path_segments(&root.to_string_lossy()) else {
            return false;
        };
        exe_segs.len() > root_segs.len() && exe_segs[..root_segs.len()] == root_segs[..]
    })
}

/// Collect standard Claude Desktop install directories on Windows (plus verified MSIX InstallLocation).
pub fn trusted_windows_claude_roots(
    local_app_data: Option<&Path>,
    program_files: Option<&Path>,
    verified_msix_location: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(local) = local_app_data {
        roots.push(local.join("AnthropicClaude"));
        roots.push(local.join("Programs").join("claude-desktop"));
        roots.push(local.join("Programs").join("Claude"));
        roots.push(local.join("Microsoft").join("WindowsApps"));
    }
    if let Some(pf) = program_files {
        roots.push(pf.join("Anthropic").join("Claude"));
        roots.push(pf.join("Claude"));
    }
    if let Some(msix_dir) = verified_msix_location {
        roots.push(msix_dir.to_path_buf());
    }
    roots
}

/// Pure Unix `ps -axo pid=,uid=,args=` parser matching Claude Desktop main/helper processes
/// by executable path rather than arbitrary substring occurrences in arguments.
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
        let args = args_raw.trim();
        let exe_part = args
            .find(" -")
            .map(|idx| args[..idx].trim())
            .unwrap_or(args);
        if is_trusted_macos_claude_exe(exe_part) {
            pids.push(pid);
        }
    }
    pids
}

/// Pure Unix `ps -axo pid=,uid=,args=` parser detecting terminal `claude` CLI processes
/// (used strictly for non-destructive exit blocking/reminder, never misclassifying `Claude.app` or `claude-guard`).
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

/// Detect running Claude Desktop PIDs on the host OS. Fails closed (`Err`) if OS process scan fails!
pub fn detect_running_claude_desktop_pids() -> Result<Vec<u32>, ClaudeLaunchError> {
    #[cfg(target_os = "macos")]
    {
        let my_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();
        let all_pids = os_proc::list_macos_all_pids().map_err(ClaudeLaunchError::Process)?;
        let mut matched = Vec::new();
        for pid in all_pids {
            if pid == 0 || pid == self_pid {
                continue;
            }
            let Some(info) = os_proc::query_macos_proc_bsd(pid) else {
                continue;
            };
            if info.uid != my_uid {
                continue;
            }
            let Some(exe_path) = os_proc::query_macos_proc_path(pid) else {
                continue;
            };
            if is_trusted_macos_claude_exe(&exe_path) {
                matched.push(pid);
            }
        }
        Ok(matched)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let uid = unsafe { libc::geteuid() };
        let out = Command::new("ps")
            .args(["-axo", "pid=,uid=,args="])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("failed spawning ps for Claude Desktop scan: {e}"))
            })?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Process(format!(
                "ps scan for Claude Desktop failed with status {}",
                out.status
            )));
        }
        Ok(parse_unix_claude_desktop_pids(
            &String::from_utf8_lossy(&out.stdout),
            uid,
            std::process::id(),
        ))
    }

    #[cfg(windows)]
    {
        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ClaudeLaunchError::Process)?;
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let msix_loc = query_verified_windows_msix_target().and_then(|t| t.install_location);
        let roots = trusted_windows_claude_roots(
            local.as_deref(),
            pf.as_deref(),
            msix_loc.as_deref(),
        );

        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct WinClaudeRow {
            process_id: u32,
        }

        let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  @(Get-CimInstance Win32_Process -Filter \"Name='Claude.exe'\" | Select-Object ProcessId) | ConvertTo-Json -Compress";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("failed running Windows Claude Desktop scan: {e}"))
            })?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Process(format!(
                "Windows Claude Desktop scan failed with status {}",
                out.status
            )));
        }
        let rows = parse_json_list::<WinClaudeRow>(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("malformed Windows Claude Desktop scan JSON: {e}"))
            })?;
        let mut matched = Vec::new();
        for row in rows {
            let pid = row.process_id;
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            let Some(live_image) =
                os_proc::inspect_windows_process_if_same_session(pid, &my_sid, my_session)
            else {
                continue;
            };
            if is_trusted_windows_claude_exe_path(&live_image, &roots) {
                matched.push(pid);
            }
        }
        Ok(matched)
    }
}

/// Detect running terminal `claude` CLI PIDs for exit safety gating & reminder. Fails closed on error!
pub fn detect_running_claude_cli_pids() -> Result<Vec<u32>, ClaudeLaunchError> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let out = Command::new("ps")
            .args(["-axo", "pid=,uid=,args="])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("failed spawning ps for Claude CLI scan: {e}"))
            })?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Process(format!(
                "ps scan for Claude CLI failed with status {}",
                out.status
            )));
        }
        Ok(parse_unix_claude_cli_pids(
            &String::from_utf8_lossy(&out.stdout),
            uid,
            std::process::id(),
        ))
    }
    #[cfg(windows)]
    {
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct WinCliRow {
            process_id: u32,
            #[serde(default)]
            command_line: Option<String>,
        }

        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ClaudeLaunchError::Process)?;
        let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  @(Get-CimInstance Win32_Process | Where-Object { ($_.Name -ieq 'claude.exe' -or $_.CommandLine -match '@anthropic-ai(/|\\\\)claude-code') } | Select-Object ProcessId, CommandLine) | ConvertTo-Json -Compress";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("failed running Windows Claude CLI scan: {e}"))
            })?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Process(format!(
                "Windows Claude CLI scan failed with status {}",
                out.status
            )));
        }
        let rows = parse_json_list::<WinCliRow>(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| {
                ClaudeLaunchError::Process(format!("malformed Windows Claude CLI scan JSON: {e}"))
            })?;

        let mut matched = Vec::new();
        for row in rows {
            let pid = row.process_id;
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            let Some(live_image) =
                os_proc::inspect_windows_process_if_same_session(pid, &my_sid, my_session)
            else {
                continue;
            };
            let lower_img = live_image.to_ascii_lowercase();
            let cmd = row.command_line.as_deref().unwrap_or("").to_ascii_lowercase();
            if lower_img.contains("claudeguard")
                || lower_img.contains("anthropicclaude")
                || lower_img.contains("claudedesktop")
                || cmd.contains("claudeguard")
            {
                continue;
            }
            if lower_img.ends_with("\\claude.exe") || cmd.contains("@anthropic-ai") {
                matched.push(pid);
            }
        }
        Ok(matched)
    }
}

/// Gracefully terminate running Claude Desktop processes and verify actual process exit.
pub fn terminate_claude_desktop_instances() -> Result<Vec<u32>, ClaudeLaunchError> {
    let pids = detect_running_claude_desktop_pids()?;
    if pids.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    {
        let mut terminated = Vec::new();
        for pid in pids {
            os_proc::terminate_verified_unix_pid(pid, |p| {
                #[cfg(target_os = "macos")]
                {
                    let Some(exe) = os_proc::query_macos_proc_path(p) else {
                        return Ok(true);
                    };
                    Ok(is_trusted_macos_claude_exe(&exe))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = p;
                    Ok(true)
                }
            })
            .map_err(ClaudeLaunchError::Process)?;
            terminated.push(pid);
        }
        Ok(terminated)
    }

    #[cfg(windows)]
    {
        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ClaudeLaunchError::Process)?;
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let msix_loc = query_verified_windows_msix_target().and_then(|t| t.install_location);
        let roots = trusted_windows_claude_roots(
            local.as_deref(),
            pf.as_deref(),
            msix_loc.as_deref(),
        );

        let mut terminated = Vec::new();
        for pid in pids {
            os_proc::terminate_verified_windows_process(pid, &my_sid, my_session, |live_image| {
                if !is_trusted_windows_claude_exe_path(live_image, &roots) {
                    return Err(format!(
                        "refusing to terminate pid {pid}: `{live_image}` is not a verified Claude Desktop install"
                    ));
                }
                Ok(())
            })
            .map_err(ClaudeLaunchError::Process)?;
            terminated.push(pid);
        }
        Ok(terminated)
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
  105   501 /usr/bin/vim /Applications/Claude.app/Contents/MacOS/Claude
";
        assert_eq!(parse_unix_claude_desktop_pids(ps, 501, 9999), vec![101]);
        assert_eq!(parse_unix_claude_cli_pids(ps, 501, 9999), vec![103]);
    }

    #[test]
    fn windows_msix_and_exe_identity_verification_rejects_untrusted_lookalikes() {
        let fake_pkg = AppxPackageInfo {
            name: "ClaudeEvilClone".into(),
            publisher: "CN=UntrustedPublisher".into(),
            package_family_name: "ClaudeEvil_12345".into(),
            install_location: r"C:\Program Files\WindowsApps\ClaudeEvil".into(),
        };
        assert!(!is_verified_anthropic_msix_package(&fake_pkg));

        let real_pkg = AppxPackageInfo {
            name: "Claude".into(),
            publisher: "CN=Anthropic, O=Anthropic PBC, C=US".into(),
            package_family_name: "Claude_pzs8sxrjxfjjc".into(),
            install_location: r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc".into(),
        };
        assert!(is_verified_anthropic_msix_package(&real_pkg));

        let manifest = r#"<Package><Applications><Application Id="ClaudeApp" Executable="app\Claude.exe" /></Applications></Package>"#;
        let app_id = parse_msix_manifest_app_id(manifest).unwrap();
        assert_eq!(app_id, "ClaudeApp");

        let selected = select_verified_msix_claude_target(
            &[fake_pkg, real_pkg.clone()],
            &[],
            Some(&app_id),
        )
        .unwrap();
        assert_eq!(selected.apps_folder_id, "Claude_pzs8sxrjxfjjc!ClaudeApp");

        let roots = trusted_windows_claude_roots(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            selected.install_location.as_deref(),
        );
        assert!(is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\AnthropicClaude\app-0.9.1\Claude.exe",
            &roots
        ));
        assert!(is_trusted_windows_claude_exe_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            &roots
        ));
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Temp\Claude.exe",
            &roots
        ));
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\ClaudeGuard\Claude.exe",
            &roots
        ));
    }
}
