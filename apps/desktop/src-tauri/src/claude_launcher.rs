use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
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

    #[error("{0}")]
    Scan(String),

    #[cfg(target_os = "macos")]
    #[error(transparent)]
    DesktopScan(#[from] DesktopScanFailure),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DesktopScanFailure {
    #[cfg(any(target_os = "macos", test))]
    #[error("枚举进程：{0}")]
    Enumeration(String),
    #[cfg(any(target_os = "macos", test))]
    #[error("核验进程 PID {pid}：{diagnostic}")]
    Inspect { pid: u32, diagnostic: String },
    #[error("进程扫描任务未完成，请刷新状态后重试")]
    Task,
    #[error("系统进程查询失败，请刷新状态后重试")]
    Platform,
}

impl DesktopScanFailure {
    fn log(&self) {
        let (stage, pid): (&str, Option<u32>) = match self {
            #[cfg(any(target_os = "macos", test))]
            Self::Enumeration(_) => ("enumerate", None),
            #[cfg(any(target_os = "macos", test))]
            Self::Inspect { pid, .. } => ("inspect", Some(*pid)),
            Self::Task => ("task", None),
            Self::Platform => ("platform", None),
        };
        tracing::warn!(stage, pid, diagnostic = %self, "Claude Desktop process scan failed");
    }
}

impl From<ClaudeLaunchError> for DesktopScanFailure {
    fn from(error: ClaudeLaunchError) -> Self {
        match error {
            #[cfg(target_os = "macos")]
            ClaudeLaunchError::DesktopScan(failure) => failure,
            ClaudeLaunchError::Scan(_) | ClaudeLaunchError::Process(_) | ClaudeLaunchError::NotInstalled => {
                Self::Platform
            }
        }
    }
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
    /// `true` when `Ready` and a running Claude Desktop instance may predate readiness.
    pub needs_restart: bool,
    /// `true` while a running instance is tracked as known or potentially pre-Ready.
    pub running_before_ready: bool,
    pub pre_ready_pids: Vec<u32>,
    /// `true` when the latest process scan failed; previously tracked pre-Ready state is preserved.
    pub scan_error: bool,
    pub scan_diagnostic: Option<String>,
    pub message: Option<String>,
}

/// State tracker detecting Claude Desktop instances started before the tunnel became `Ready`
/// so the UI can prompt/assist restarting them to discard pre-tunnel direct connections (SPEC §6.2 #1).
///
/// Tracks `ProcInstanceId` (`(pid, start_stamp)`) so OS PID reuse cannot masquerade as the same
/// pre-Ready Desktop process, and preserves prior state fail-closed whenever a scan fails.
#[derive(Debug, Default)]
pub struct EarlyLaunchTracker {
    pre_ready_instances: BTreeSet<os_proc::ProcInstanceId>,
    had_unconfirmed_pre_ready_scan: bool,
    last_scan_failure: Option<DesktopScanFailure>,
}

impl EarlyLaunchTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &mut self,
        service_ready: bool,
        running_claude: Result<&[os_proc::ProcInstanceId], &DesktopScanFailure>,
    ) -> ClaudeEarlyLaunchStatus {
        let failure = running_claude.as_ref().err().copied();
        if failure != self.last_scan_failure.as_ref() {
            if let Some(failure) = failure {
                failure.log();
            }
            self.last_scan_failure = failure.cloned();
        }
        let scan_error = failure.is_some();
        if let Ok(instances) = running_claude {
            let live: BTreeSet<os_proc::ProcInstanceId> = instances
                .iter()
                .filter(|inst| inst.pid != 0)
                .cloned()
                .collect();

            // Drop only pre-ready process instances verified to have exited; PID reuse with a
            // different start_stamp is NOT contained in `live` and is safely dropped.
            self.pre_ready_instances.retain(|inst| live.contains(inst));

            if !service_ready || self.had_unconfirmed_pre_ready_scan {
                self.pre_ready_instances.extend(live);
            }
            self.had_unconfirmed_pre_ready_scan = false;
        } else if !service_ready {
            self.had_unconfirmed_pre_ready_scan = true;
        }

        let unique_pids: BTreeSet<u32> = self.pre_ready_instances.iter().map(|i| i.pid).collect();
        let pre_ready_pids: Vec<u32> = unique_pids.into_iter().collect();
        let running_before_ready = !self.pre_ready_instances.is_empty();
        let needs_restart = service_ready && running_before_ready;
        let message = if needs_restart {
            Some(
                "检测到 Claude 桌面端仍在运行，可能在新加坡固定出口就绪前已启动并保留直连长连接，请立即重启 Claude 桌面端"
                    .to_string(),
            )
        } else if running_before_ready {
            Some(
                "检测到可能在专线就绪前已启动的 Claude 桌面端实例，专线就绪后请重启 Claude 桌面端"
                    .to_string(),
            )
        } else if scan_error {
            Some("未能确认 Claude 桌面端运行状态（进程扫描失败），已暂停普通启动".to_string())
        } else {
            None
        };

        ClaudeEarlyLaunchStatus {
            needs_restart,
            running_before_ready,
            pre_ready_pids,
            scan_error,
            scan_diagnostic: failure.map(ToString::to_string),
            message,
        }
    }

    pub fn mark_restarted(&mut self) {
        self.pre_ready_instances.clear();
        self.had_unconfirmed_pre_ready_scan = false;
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
pub struct MsixManifestApp {
    pub app_id: String,
    pub executable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMsixClaudeTarget {
    pub apps_folder_id: String,
    pub install_location: Option<PathBuf>,
    pub manifest_executable: Option<String>,
}

const PINNED_OFFICIAL_CLAUDE_PFN: &str = "Claude_pzs8sxrjxfjjc";

/// Parse an X.500 Distinguished Name string (`CN=..., O="Anthropic, PBC", C=US`) into
/// `(UPPER_KEY, unquoted_value)` attributes without loose substring matching.
pub fn parse_x500_dn_attributes(dn: &str) -> Vec<(String, String)> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = dn.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            '\\' if !in_quotes => {
                if let Some(next_ch) = chars.next() {
                    current.push(next_ch);
                }
            }
            ',' if !in_quotes => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }

    parts
        .into_iter()
        .filter_map(|raw| {
            let (k, v) = raw.split_once('=')?;
            let key = k.trim().to_ascii_uppercase();
            let val = v.trim().trim_matches('"').trim().to_string();
            if key.is_empty() || val.is_empty() {
                None
            } else {
                Some((key, val))
            }
        })
        .collect()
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

fn is_exact_anthropic_org_or_cn(value: &str) -> bool {
    let normalized = value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "anthropic" | "anthropic pbc" | "anthropic, pbc"
    )
}

/// Verify an MSIX package belongs to Anthropic's Claude Desktop (R2 P2-F), enforcing strict
/// X.500 DN `O`/`CN` equality OR exact official Microsoft Store pinned PFN instead of substring checks.
pub fn is_verified_anthropic_msix_package(pkg: &AppxPackageInfo) -> bool {
    let name_lower = pkg.name.trim().to_ascii_lowercase();
    let pfn = pkg.package_family_name.trim();
    let name_ok = (name_lower == "claude"
        || name_lower == "anthropic.claude"
        || name_lower.ends_with(".claude"))
        && !name_lower.contains("guard");
    if !name_ok || !is_valid_package_family_name(pfn) {
        return false;
    }

    let attrs = parse_x500_dn_attributes(&pkg.publisher);
    let exact_dn_ok = attrs
        .iter()
        .any(|(k, v)| (k == "O" || k == "CN") && is_exact_anthropic_org_or_cn(v));
    let pinned_store_pfn_ok = pfn.eq_ignore_ascii_case(PINNED_OFFICIAL_CLAUDE_PFN)
        && !attrs.iter().any(|(k, v)| {
            (k == "O" || k == "CN") && {
                let lv = v.to_ascii_lowercase();
                lv.contains("evil") || lv.contains("clone") || lv.contains("fake")
            }
        });

    exact_dn_ok || pinned_store_pfn_ok
}

fn find_xml_attr(tag: &str, attr_name_lower: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val_end = i;
                if i < bytes.len() {
                    i += 1;
                }
                if attr_name.eq_ignore_ascii_case(attr_name_lower) {
                    return Some(tag[val_start..val_end].trim().to_string());
                }
            }
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        }
    }
    None
}

fn sanitize_msix_relative_executable(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
    {
        return None;
    }
    let segs: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() || segs.contains(&"..") {
        return None;
    }
    if !segs
        .last()
        .is_some_and(|s| s.eq_ignore_ascii_case("claude.exe"))
    {
        return None;
    }
    Some(segs.join("\\"))
}

/// Parse `<Application ... Id="..." Executable="...">` strictly at attribute boundaries from
/// a single package's `AppxManifest.xml`.
pub fn parse_msix_manifest_app_metadata(manifest_xml: &str) -> Option<MsixManifestApp> {
    let lower = manifest_xml.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("<application") {
        let tag_start = cursor + rel;
        let after_name = tag_start + "<application".len();
        let Some(next_ch) = manifest_xml.as_bytes().get(after_name) else {
            break;
        };
        if !next_ch.is_ascii_whitespace() {
            cursor = after_name;
            continue;
        }
        let rest_orig = &manifest_xml[after_name..];
        let Some(tag_end_rel) = rest_orig.find('>') else {
            break;
        };
        let attrs_slice = &rest_orig[..tag_end_rel];
        if let Some(app_id) = find_xml_attr(attrs_slice, "id") {
            let trimmed_id = app_id.trim();
            if !trimmed_id.is_empty() && !trimmed_id.chars().any(char::is_whitespace) {
                let executable = find_xml_attr(attrs_slice, "executable")
                    .and_then(|e| sanitize_msix_relative_executable(&e));
                return Some(MsixManifestApp {
                    app_id: trimmed_id.to_string(),
                    executable,
                });
            }
        }
        cursor = after_name + tag_end_rel + 1;
    }
    None
}

/// Extract `<Application Id="...">` from `AppxManifest.xml`.
pub fn parse_msix_manifest_app_id(manifest_xml: &str) -> Option<String> {
    parse_msix_manifest_app_metadata(manifest_xml).map(|m| m.app_id)
}

/// Select ONE verified Anthropic Claude Desktop MSIX target and bind manifest parsing strictly to
/// that selected package's `InstallLocation` so multiple packages can never cross-contaminate.
pub fn select_verified_msix_claude_target_with<F>(
    packages: &[AppxPackageInfo],
    start_apps: &[StartAppInfo],
    read_manifest_for_package: F,
) -> Option<VerifiedMsixClaudeTarget>
where
    F: FnOnce(&Path) -> Option<String>,
{
    let pkg = packages
        .iter()
        .find(|p| is_verified_anthropic_msix_package(p))?;
    let pfn = pkg.package_family_name.trim();
    let expected_prefix = format!("{pfn}!");

    let install_location = if pkg.install_location.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(pkg.install_location.trim()))
    };
    let manifest_app = install_location
        .as_deref()
        .and_then(read_manifest_for_package)
        .and_then(|xml| parse_msix_manifest_app_metadata(&xml));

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
            manifest_app
                .as_ref()
                .map(|m| format!("{pfn}!{}", m.app_id))
        })
        .unwrap_or_else(|| format!("{pfn}!App"));

    Some(VerifiedMsixClaudeTarget {
        apps_folder_id,
        install_location,
        manifest_executable: manifest_app.and_then(|m| m.executable),
    })
}

/// Convenience wrapper selecting a verified Anthropic MSIX target when manifest AppId is supplied.
pub fn select_verified_msix_claude_target(
    packages: &[AppxPackageInfo],
    start_apps: &[StartAppInfo],
    manifest_app_id: Option<&str>,
) -> Option<VerifiedMsixClaudeTarget> {
    select_verified_msix_claude_target_with(packages, start_apps, |_| {
        manifest_app_id.map(|id| format!(r#"<Application Id="{id}" />"#))
    })
}

/// Discover Windows Claude Desktop across fixed approved layouts and verified MSIX; `%LOCALAPPDATA%\Microsoft\WindowsApps\Claude.exe`
/// is only eligible AFTER a verified Anthropic MSIX package exists (R2 P2-F).
pub fn discover_claude_windows_with<F>(
    local_app_data: Option<&Path>,
    program_files: Option<&Path>,
    resolve_msix: F,
) -> Option<ClaudeInstall>
where
    F: FnOnce() -> Option<VerifiedMsixClaudeTarget>,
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

    if let Some(msix) = resolve_msix() {
        if !msix.apps_folder_id.trim().is_empty() {
            return Some(ClaudeInstall::WindowsMsix {
                apps_folder_id: msix.apps_folder_id,
            });
        }
        if let Some(local) = local_app_data {
            let winapps_alias = local.join("Microsoft").join("WindowsApps").join("Claude.exe");
            if winapps_alias.is_file() {
                return Some(ClaudeInstall::WindowsExe {
                    exe_path: winapps_alias,
                });
            }
        }
    }

    None
}

#[cfg(windows)]
fn query_verified_windows_msix_target() -> Option<VerifiedMsixClaudeTarget> {
    let appx_ps = "$ErrorActionPreference = 'Stop'; \
                   [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                   @(Get-AppxPackage | Where-Object { $_.Name -match 'Claude' } | Select-Object Name, Publisher, PackageFamilyName, InstallLocation) | ConvertTo-Json -Compress";
    let appx_out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", appx_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let packages = parse_json_list::<AppxPackageInfo>(&String::from_utf8_lossy(&appx_out.stdout))
        .unwrap_or_default();

    let start_ps = "$ErrorActionPreference = 'Stop'; \
                    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                    @(Get-StartApps | Select-Object Name, AppID) | ConvertTo-Json -Compress";
    let start_apps = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", start_ps])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_json_list::<StartAppInfo>(&String::from_utf8_lossy(&o.stdout)).ok())
        .unwrap_or_default();

    select_verified_msix_claude_target_with(&packages, &start_apps, |install_location| {
        fs::read_to_string(install_location.join("AppxManifest.xml")).ok()
    })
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
        discover_claude_windows_with(local.as_deref(), pf.as_deref(), query_verified_windows_msix_target)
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

const MACOS_CLAUDE_HELPER_NAME_PREFIX: &str = "claude helper (";

fn is_macos_claude_executable_name(name: &str) -> bool {
    let name = name.trim_end().to_ascii_lowercase();
    name == "claude"
        || name == "claude helper"
        || (name.starts_with(MACOS_CLAUDE_HELPER_NAME_PREFIX) && name.ends_with(')'))
        || matches!(
            name.as_str(),
            "app_shim_loader" | "chrome_crashpad_handler" | "electron" | "shipit"
        )
}

#[cfg(target_os = "macos")]
fn is_macos_claude_helper_prefix(prefix: &[u8]) -> bool {
    let helper = MACOS_CLAUDE_HELPER_NAME_PREFIX.as_bytes();
    prefix
        .get(..helper.len())
        .is_some_and(|name| name.eq_ignore_ascii_case(helper))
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
    after_contents == "macos/claude"
        || (after_contents.starts_with("frameworks/")
            && after_contents
                .rsplit('/')
                .next()
                .is_some_and(is_macos_claude_executable_name))
}

/// Normalize Windows-style path into lowercase slash-separated components (rejecting `..`).
fn win_path_segments(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let segs: Vec<String> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if segs.is_empty() || segs.iter().any(|s| s == "..") {
        return None;
    }
    Some(segs)
}

/// Exact approved Windows Claude Desktop install layout (R2 P2-F + R2 P1-B mutual exclusion).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustedWindowsClaudeLayout {
    pub local_app_data: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub msix_install_location: Option<PathBuf>,
    pub msix_manifest_executable: Option<String>,
    pub msix_verified: bool,
}

impl TrustedWindowsClaudeLayout {
    pub fn from_msix_target(
        local_app_data: Option<&Path>,
        program_files: Option<&Path>,
        msix_target: Option<&VerifiedMsixClaudeTarget>,
    ) -> Self {
        Self {
            local_app_data: local_app_data.map(Path::to_path_buf),
            program_files: program_files.map(Path::to_path_buf),
            msix_install_location: msix_target.and_then(|t| t.install_location.clone()),
            msix_manifest_executable: msix_target.and_then(|t| t.manifest_executable.clone()),
            msix_verified: msix_target.is_some(),
        }
    }
}

/// Verify Windows `Claude.exe` matches an exact approved Anthropic Desktop layout or verified
/// MSIX manifest executable path (rejecting arbitrary subdirectories under `AnthropicClaude\*`,
/// `Programs\*`, or unverified `WindowsApps\Claude.exe`).
pub fn is_trusted_windows_claude_exe_path(
    exe_path: &str,
    layout: &TrustedWindowsClaudeLayout,
) -> bool {
    let Some(exe_segs) = win_path_segments(exe_path) else {
        return false;
    };
    let lower_full = exe_segs.join("/");
    if lower_full.contains("claudeguard") || lower_full.contains("claude-guard") {
        return false;
    }
    if exe_segs.last().map(String::as_str) != Some("claude.exe") {
        return false;
    }

    if let Some(ref local) = layout.local_app_data {
        if let Some(local_segs) = win_path_segments(&local.to_string_lossy()) {
            if exe_segs.len() > local_segs.len() && exe_segs[..local_segs.len()] == local_segs[..] {
                let rel: Vec<&str> = exe_segs[local_segs.len()..]
                    .iter()
                    .map(String::as_str)
                    .collect();
                match rel.as_slice() {
                    ["anthropicclaude", "claude.exe"]
                    | ["programs", "claude-desktop", "claude.exe"]
                    | ["programs", "claude", "claude.exe"] => return true,
                    ["anthropicclaude", app_dir, "claude.exe"]
                        if app_dir.starts_with("app-") && app_dir.len() > 4 =>
                    {
                        return true;
                    }
                    ["microsoft", "windowsapps", "claude.exe"] if layout.msix_verified => {
                        return true;
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(ref pf) = layout.program_files {
        if let Some(pf_segs) = win_path_segments(&pf.to_string_lossy()) {
            if exe_segs.len() > pf_segs.len() && exe_segs[..pf_segs.len()] == pf_segs[..] {
                let rel: Vec<&str> = exe_segs[pf_segs.len()..]
                    .iter()
                    .map(String::as_str)
                    .collect();
                if matches!(
                    rel.as_slice(),
                    ["anthropic", "claude", "claude.exe"] | ["claude", "claude.exe"]
                ) {
                    return true;
                }
            }
        }
    }

    if layout.msix_verified {
        if let Some(ref msix_loc) = layout.msix_install_location {
            if let Some(msix_segs) = win_path_segments(&msix_loc.to_string_lossy()) {
                if exe_segs.len() > msix_segs.len() && exe_segs[..msix_segs.len()] == msix_segs[..]
                {
                    let rel = &exe_segs[msix_segs.len()..];
                    if let Some(ref manifest_exe) = layout.msix_manifest_executable {
                        if let Some(expected_rel) = win_path_segments(manifest_exe) {
                            if rel == expected_rel.as_slice() {
                                return true;
                            }
                        }
                    } else {
                        let rel_strs: Vec<&str> = rel.iter().map(String::as_str).collect();
                        if matches!(rel_strs.as_slice(), ["app", "claude.exe"] | ["claude.exe"]) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

fn matches_exact_claude_pkg_spec(spec: &str) -> bool {
    let normalized = spec.replace('\\', "/");
    if let Some(after) = normalized.strip_prefix("@anthropic-ai/claude-code") {
        after.is_empty() || after.starts_with('@') || after.starts_with('/')
    } else {
        false
    }
}

fn looks_like_inspect_endpoint(tok: &str) -> bool {
    if tok.is_empty() || tok.starts_with('/') || tok.starts_with('\\') {
        return false;
    }
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((_, port)) = tok.rsplit_once(':') {
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Strictly verify whether an extracted runtime entrypoint refers to Claude Code CLI without
/// matching broad substrings or colon-containing filesystem paths as package specifiers (R5 P2-1).
fn is_claude_code_runtime_entrypoint(entry: &str, is_windows: bool) -> bool {
    let raw = entry.trim();
    if raw.is_empty() {
        return false;
    }
    let lower = raw.to_ascii_lowercase();

    // 1. Explicit `npm:` / `jsr:` specifier ONLY when anchored at the start of the token.
    if let Some(spec) = lower
        .strip_prefix("npm:")
        .or_else(|| lower.strip_prefix("jsr:"))
    {
        return matches_exact_claude_pkg_spec(spec);
    }

    // 2. Bare scoped package specifier (e.g. `bun x @anthropic-ai/claude-code@latest`).
    if lower.starts_with("@anthropic-ai/") || (is_windows && lower.starts_with("@anthropic-ai\\")) {
        return matches_exact_claude_pkg_spec(&lower);
    }

    // 3. Filesystem entrypoint path matched strictly at path-component boundaries.
    let segs: Vec<&str> = if is_windows {
        lower
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect()
    } else {
        lower
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect()
    };
    if segs.is_empty() {
        return false;
    }
    if segs.iter().any(|s| {
        s.contains("claude-guard")
            || s.contains("claudeguard")
            || (!is_windows && *s == "claude.app")
    }) {
        return false;
    }

    segs.windows(2)
        .any(|w| w[0] == "@anthropic-ai" && w[1] == "claude-code")
        || segs.last().copied() == Some("claude")
}

/// Extract the script entrypoint token for a JS/TS runtime (`node`/`nodejs`/`bun`/`bunx`/`deno`),
/// consuming runtime-specific standalone value flags, handling subcommands (`bun run`, `bun x`,
/// `deno run`), treating `--` as end-of-runtime-options (`args.get(i + 1)`), and stopping cleanly at
/// the script entrypoint so user arguments after `--` or after the script never trigger/suppress (R5 P1-1).
fn find_js_runtime_entrypoint_arg<'a>(exe_base: &str, argv: &'a [String]) -> Option<&'a str> {
    let base_no_ext = exe_base.strip_suffix(".exe").unwrap_or(exe_base);
    let is_deno = base_no_ext == "deno";
    let is_bun = matches!(base_no_ext, "bun" | "bunx");
    let is_node = matches!(base_no_ext, "node" | "nodejs");
    let mut skipped_subcommand = false;
    let mut idx = 1usize;

    while idx < argv.len() {
        let tok = argv[idx].as_str();
        if tok == "--" {
            // `--` terminates runtime flags: the very next token (if non-empty) IS the entrypoint.
            return argv.get(idx + 1).map(String::as_str).filter(|s| !s.is_empty());
        }
        if matches!(tok, "-e" | "--eval" | "-p" | "--print") {
            return None;
        }

        if tok.starts_with('-') {
            if !tok.contains('=') {
                if (is_bun || is_node)
                    && matches!(tok, "--inspect" | "--inspect-brk" | "--inspect-wait")
                {
                    if let Some(next_tok) = argv.get(idx + 1) {
                        if !next_tok.starts_with('-') && looks_like_inspect_endpoint(next_tok) {
                            idx += 2;
                            continue;
                        }
                    }
                    idx += 1;
                    continue;
                }

                // Greedy optional-value (`[<VALUE>]`, e.g. Deno `--lock [<FILE>]`): unlike
                // `[=<VALUE>]` flags (`--env-file[=<FILE>]`), clap consumes the next token when
                // present and not starting with `-`, otherwise takes 0 tokens.
                let takes_greedy_optional_value = is_deno && tok == "--lock";
                if takes_greedy_optional_value {
                    if let Some(next_tok) = argv.get(idx + 1) {
                        if !next_tok.starts_with('-') {
                            idx += 2;
                            continue;
                        }
                    }
                    idx += 1;
                    continue;
                }

                // Only include mandatory `<VALUE>` options that ALWAYS consume the following
                // separate argv token when written without `=`. Optional `[=<VALUE>]` flags
                // (`--env-file`, `--v8-flags`, Deno `--inspect*`, etc.) never consume a bare
                // separate token.
                let takes_value = if is_bun {
                    matches!(
                        tok,
                        "--port"
                            | "--define"
                            | "-d"
                            | "--origin"
                            | "--filter"
                            | "-F"
                            | "--shell"
                            | "--elide-lines"
                            | "--install"
                            | "--extension-order"
                            | "--main-fields"
                            | "--jsx-factory"
                            | "--jsx-fragment"
                            | "--jsx-import-source"
                            | "--jsx-runtime"
                            | "--cwd"
                            | "--env-file"
                            | "--preload"
                            | "-r"
                            | "--config"
                            | "-c"
                            | "--tsconfig"
                            | "--tsconfig-override"
                            | "--conditions"
                            | "--package"
                            | "--loader"
                            | "-l"
                            | "--import"
                            | "--require"
                            | "-C"
                            | "--fetch-preconnect"
                            | "--max-http-header-size"
                            | "--dns-result-order"
                            | "--title"
                            | "--unhandled-rejections"
                            | "--console-depth"
                            | "--user-agent"
                            | "--cron-title"
                            | "--cron-period"
                            | "--drop"
                            | "--feature"
                            | "--cpu-prof-name"
                            | "--cpu-prof-dir"
                            | "--cpu-prof-interval"
                            | "--heap-prof-name"
                            | "--heap-prof-dir"
                    )
                } else if is_deno {
                    matches!(
                        tok,
                        "--config"
                            | "-c"
                            | "--import-map"
                            | "--location"
                            | "--seed"
                            | "--cert"
                            | "--ext"
                    )
                } else if is_node {
                    matches!(
                        tok,
                        "-r" | "--require"
                            | "--import"
                            | "--loader"
                            | "--experimental-loader"
                            | "-C"
                            | "--conditions"
                            | "--env-file"
                            | "--env-file-if-exists"
                            | "--title"
                            | "--diagnostic-dir"
                            | "--redirect-warnings"
                            | "--cpu-prof-dir"
                            | "--cpu-prof-name"
                            | "--cpu-prof-interval"
                            | "--heap-prof-dir"
                            | "--heap-prof-name"
                            | "--heap-prof-interval"
                            | "--inspect-port"
                            | "--debug-port"
                            | "--max-http-header-size"
                            | "--heapsnapshot-near-heap-limit"
                            | "--heapsnapshot-signal"
                            | "--input-type"
                            | "--test-name-pattern"
                            | "--test-reporter"
                            | "--test-reporter-destination"
                            | "--test-concurrency"
                            | "--test-coverage-branches"
                            | "--test-coverage-exclude"
                            | "--test-coverage-functions"
                            | "--test-coverage-include"
                            | "--test-coverage-lines"
                            | "--test-global-setup"
                            | "--test-isolation"
                            | "--test-random-seed"
                            | "--test-rerun-failures"
                            | "--test-shard"
                            | "--test-skip-pattern"
                            | "--test-timeout"
                            | "--watch-path"
                            | "--watch-kill-signal"
                            | "--openssl-config"
                            | "--icu-data-dir"
                            | "--secure-heap"
                            | "--secure-heap-min"
                            | "--trace-event-categories"
                            | "--trace-event-file-pattern"
                            | "--trace-require-module"
                            | "--report-directory"
                            | "--report-dir"
                            | "--report-filename"
                            | "--report-signal"
                            | "--build-snapshot-config"
                            | "--snapshot-blob"
                            | "--experimental-config-file"
                            | "--experimental-sea-config"
                            | "--disable-proto"
                            | "--disable-warning"
                            | "--dns-result-order"
                            | "--inspect-publish-uid"
                            | "--localstorage-file"
                            | "--max-old-space-size-percentage"
                            | "--network-family-autoselection-attempt-timeout"
                            | "--run"
                            | "--tls-cipher-list"
                            | "--tls-keylog"
                            | "--unhandled-rejections"
                            | "--use-largepages"
                            | "--v8-pool-size"
                            | "--allow-fs-read"
                            | "--allow-fs-write"
                    )
                } else {
                    false
                };

                if takes_value {
                    idx += 2;
                    continue;
                }
            }
            idx += 1;
            continue;
        }

        if !skipped_subcommand
            && ((is_deno && tok.eq_ignore_ascii_case("run"))
                || (base_no_ext == "bun"
                    && (tok.eq_ignore_ascii_case("run") || tok.eq_ignore_ascii_case("x"))))
        {
            skipped_subcommand = true;
            idx += 1;
            continue;
        }
        return Some(tok);
    }
    None
}

/// Determine whether a Unix process `(exe_path, argv)` is a terminal `claude` CLI session,
/// enforcing strict mutual exclusion with macOS/Linux Claude Desktop and Claude Guard ONLY on
/// the executable/entrypoint path — never dropping CLI sessions due to user prompt arguments (R5 P1-1 / P2-1).
pub fn classify_unix_claude_cli_exe_and_argv(exe_path: &str, argv: &[String]) -> bool {
    let exe_trimmed = exe_path.trim();
    if exe_trimmed.is_empty() {
        return false;
    }
    let exe_lower = exe_trimmed.to_ascii_lowercase();
    if exe_lower.contains("claude-guard")
        || exe_lower.contains("claudeguard")
        || is_trusted_macos_claude_exe(exe_trimmed)
        || is_trusted_linux_claude_exe(exe_trimmed)
    {
        return false;
    }

    let exe_base = Path::new(exe_trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if exe_base == "claude" {
        return true;
    }

    // JS/TS runtime launchers: inspect ONLY the runtime's script entrypoint token, never later user args.
    if is_unix_claude_cli_runtime(&exe_base) {
        let Some(entry) = find_js_runtime_entrypoint_arg(&exe_base, argv) else {
            return false;
        };
        return is_claude_code_runtime_entrypoint(entry, false);
    }

    false
}

fn is_unix_claude_cli_runtime(name: &str) -> bool {
    ["node", "nodejs", "bun", "bunx", "deno"]
        .iter()
        .any(|runtime| name.eq_ignore_ascii_case(runtime))
}

#[cfg(target_os = "macos")]
fn is_macos_claude_cli_candidate_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("claude") || is_unix_claude_cli_runtime(name)
}

#[cfg(target_os = "macos")]
fn is_macos_claude_version_name(name: &[u8]) -> bool {
    let mut parts = name.split(|&byte| byte == b'.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit))
    }) && parts.next().is_none()
}

#[cfg(target_os = "macos")]
fn is_macos_claude_version_prefix(prefix: &[u8]) -> bool {
    let mut parts = prefix.split(|&byte| byte == b'.').peekable();
    let mut count = 0;
    while let Some(part) = parts.next() {
        count += 1;
        if count > 3
            || !part.iter().all(u8::is_ascii_digit)
            || (part.is_empty() && parts.peek().is_some())
        {
            return false;
        }
    }
    !prefix.is_empty()
}

#[cfg(target_os = "macos")]
fn macos_claude_version_home(
    exe: &Path,
    home: &impl Fn() -> Result<PathBuf, String>,
) -> Result<Option<PathBuf>, String> {
    let Some(parent) = exe.parent() else {
        return Ok(None);
    };
    let versions = Path::new(".local/share/claude/versions");
    if !parent.ends_with(versions)
        || !exe
            .file_name()
            .is_some_and(|name| is_macos_claude_version_name(name.as_encoded_bytes()))
    {
        return Ok(None);
    }
    let home = home()?;
    Ok((parent == home.join(versions)).then_some(home))
}

/// A version-like BSD name alone cannot distinguish an unlinked Claude from another application's
/// versioned binary. Inspect the mapped vnode before deciding whether ENOENT can be ignored.
#[cfg(target_os = "macos")]
fn inspect_unlinked_macos_claude_version(
    pid: u32,
    bsd: &os_proc::MacOsProcBsd,
    home: &impl Fn() -> Result<PathBuf, String>,
) -> Option<Result<os_proc::ProcInspectStatus<String>, String>> {
    use os_proc::ProcInspectStatus::{Alive, ForeignOrNonTarget, Gone};

    let name = bsd.complete_exec_name().map(str::as_bytes);
    let prefix = bsd.truncated_exec_name_prefix();
    if !name.is_some_and(is_macos_claude_version_name)
        && !prefix.is_some_and(is_macos_claude_version_prefix)
    {
        return None;
    }
    Some(
        (|| {
            let image = match os_proc::query_macos_main_image(pid)? {
                Alive(image) => image,
                Gone => return Ok(Gone),
                ForeignOrNonTarget => return Ok(ForeignOrNonTarget),
            };
            let basename = image.path.file_name().map(|name| name.as_encoded_bytes());
            if basename.is_some_and(|basename| {
                name.map_or_else(
                    || prefix.is_some_and(|prefix| basename.starts_with(prefix)),
                    |name| basename == name,
                )
            }) && macos_claude_version_home(&image.path, home)?.is_none()
            {
                return Ok(ForeignOrNonTarget);
            }
            Err("mapped image cannot rule out a native Claude CLI candidate".to_owned())
        })()
        .map_err(|error| format!("proc_pidpath returned ENOENT for live pid {pid}: {error}")),
    )
}

#[cfg(target_os = "macos")]
fn inspect_macos_claude_version(
    pid: u32,
    uid: u32,
    stamp: &str,
    exe: &Path,
    home: &Path,
) -> Result<os_proc::ProcInspectStatus<bool>, String> {
    use os_proc::ProcInspectStatus::{Alive, ForeignOrNonTarget, Gone};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let fail =
        |reason: &str| format!("native Claude CLI image for pid {pid} is unconfirmed: {reason}");
    let before = match os_proc::query_macos_main_image(pid)? {
        Alive(image) => image,
        Gone => return Ok(Gone),
        ForeignOrNonTarget => return Ok(ForeignOrNonTarget),
    };
    if before.path.as_os_str() != exe.as_os_str() {
        return Err(fail("mapped vnode path differs from the executable path"));
    }
    let matches_image = |metadata: &fs::Metadata| {
        metadata.is_file()
            && metadata.dev() == u64::from(before.file_id.dev)
            && metadata.ino() == before.file_id.ino
    };
    let alias = home.join(".local/bin/claude");
    // Hold the resolved alias target open through the recheck. O_NONBLOCK prevents a bad alias
    // pointing to a FIFO from hanging the scan.
    let alias_target = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(alias)
        .map_err(|error| fail(&format!("cannot open the launch alias target: {error}")))?;
    let alias_metadata = alias_target
        .metadata()
        .map_err(|error| fail(&format!("cannot inspect the launch alias target: {error}")))?;
    let exe_metadata = fs::symlink_metadata(exe)
        .map_err(|error| fail(&format!("cannot inspect the version file: {error}")))?;
    if !matches_image(&alias_metadata) || !matches_image(&exe_metadata) {
        return Err(fail(
            "launch alias target or direct version file differs from the mapped vnode",
        ));
    }
    match os_proc::query_macos_proc_path_checked(pid, uid, stamp)? {
        Alive(path) if Path::new(&path).as_os_str() == exe.as_os_str() => {}
        Alive(_) => return Err(fail("executable path changed during inspection")),
        Gone => return Ok(Gone),
        ForeignOrNonTarget => return Ok(ForeignOrNonTarget),
    }
    match os_proc::query_macos_main_image(pid)? {
        Alive(after) if after == before => Ok(Alive(true)),
        Alive(_) => Err(fail("mapped vnode changed during inspection")),
        Gone => Ok(Gone),
        ForeignOrNonTarget => Ok(ForeignOrNonTarget),
    }
}

fn is_trusted_linux_claude_exe(exe_path: &str) -> bool {
    let lower = exe_path.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains("claude-guard") || !lower.starts_with('/') {
        return false;
    }
    matches!(
        lower.as_str(),
        "/usr/bin/claude-desktop" | "/usr/local/bin/claude-desktop"
    ) || lower.starts_with("/opt/claude-desktop/")
        || lower.ends_with("/claude-desktop")
        || lower.ends_with("/claude.appimage")
}

/// Evaluate whether an active Windows process `(exe_path, cmdline)` is a terminal `claude` CLI session.
/// Fails closed (`Err`) if an active JS runtime process (`node.exe`/`bun.exe`/`bunx.exe`/`deno.exe`)
/// lacks `CommandLine` or supplies only whitespace (`cmdline.trim().is_empty()`) (R4 P1-1).
pub fn evaluate_windows_cli_candidate(
    exe_path: &str,
    cmdline: Option<&str>,
    desktop_layout: &TrustedWindowsClaudeLayout,
) -> Result<bool, ClaudeLaunchError> {
    if is_trusted_windows_claude_exe_path(exe_path, desktop_layout) {
        return Ok(false);
    }
    let Some(exe_segs) = win_path_segments(exe_path) else {
        return Ok(false);
    };
    let lower_full = exe_segs.join("/");
    if lower_full.contains("claudeguard") || lower_full.contains("claude-guard") {
        return Ok(false);
    }
    let Some(exe_base) = exe_segs.last().map(String::as_str) else {
        return Ok(false);
    };

    // Standalone `claude.exe` outside verified Desktop layouts IS CLI regardless of user arguments.
    if exe_base == "claude.exe" {
        return Ok(true);
    }

    if matches!(
        exe_base,
        "node.exe" | "nodejs.exe" | "bun.exe" | "bunx.exe" | "deno.exe"
    ) {
        let Some(cmd) = cmdline.filter(|c| !c.trim().is_empty()) else {
            return Err(ClaudeLaunchError::Scan(format!(
                "active Windows runtime `{exe_path}` omitted or returned blank CommandLine metadata (fail-closed)"
            )));
        };
        let parsed_argv = crate::chrome_launcher::parse_windows_command_line(cmd);
        let Some(entry) = find_js_runtime_entrypoint_arg(exe_base, &parsed_argv) else {
            return Ok(false);
        };
        return Ok(is_claude_code_runtime_entrypoint(entry, true));
    }

    Ok(false)
}

/// Bind Windows CIM `CreationDate.ToFileTimeUtc()` tightly to live handle `GetProcessTimes` (15ms)
/// before running [`evaluate_windows_cli_candidate`] so missing/reused timestamps never slip through (R4 P1-1).
pub fn evaluate_windows_cli_row_details(
    exe_path: &str,
    cmdline: Option<&str>,
    row_creation_filetime: Option<i64>,
    handle_creation_filetime: u64,
    desktop_layout: &TrustedWindowsClaudeLayout,
) -> Result<bool, ClaudeLaunchError> {
    if is_trusted_windows_claude_exe_path(exe_path, desktop_layout) {
        return Ok(false);
    }
    let Some(cim_ft) = row_creation_filetime else {
        return Err(ClaudeLaunchError::Scan(format!(
            "active Windows CLI/runtime candidate `{exe_path}` omitted CreationDate metadata (fail-closed)"
        )));
    };
    if !os_proc::windows_cim_filetime_matches_handle(handle_creation_filetime, cim_ft) {
        return Err(ClaudeLaunchError::Scan(format!(
            "Windows CLI/runtime candidate `{exe_path}` CIM creation timestamp `{cim_ft}` diverged from handle `{handle_creation_filetime}` (fail-closed)"
        )));
    }
    evaluate_windows_cli_candidate(exe_path, cmdline, desktop_layout)
}

/// Pure boolean wrapper evaluating Windows CLI candidacy when `CommandLine` is present.
pub fn classify_windows_claude_cli_candidate(
    exe_path: &str,
    cmdline: Option<&str>,
    desktop_layout: &TrustedWindowsClaudeLayout,
) -> bool {
    matches!(
        evaluate_windows_cli_candidate(exe_path, cmdline, desktop_layout),
        Ok(true)
    )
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
        if is_trusted_macos_claude_exe(exe_part) || is_trusted_linux_claude_exe(exe_part) {
            pids.push(pid);
        }
    }
    pids
}

/// Pure Unix `ps -axo pid=,uid=,args=` parser detecting terminal `claude` CLI processes
/// (strictly mutually exclusive with Claude Desktop and `claude-guard`).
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
        let exe_part = args
            .find(" -")
            .map(|idx| args[..idx].trim())
            .unwrap_or(args);
        let exe_lower = exe_part.to_ascii_lowercase();
        if exe_lower.contains("claude.app")
            || exe_lower.contains("claude-guard")
            || exe_lower.contains("claudeguard")
        {
            continue;
        }
        let tokens: Vec<String> = args.split_whitespace().map(str::to_string).collect();
        let Some(first_tok) = tokens.first() else {
            continue;
        };
        if classify_unix_claude_cli_exe_and_argv(first_tok, &tokens) {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(target_os = "macos")]
fn query_macos_proc_argv_checked(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<os_proc::ProcInspectStatus<Vec<String>>, String> {
    os_proc::query_macos_kern_procargs2_argv_checked(pid, expected_uid, prior_stamp)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn parse_linux_proc_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect()
}

#[cfg(target_os = "macos")]
pub(crate) fn scan_macos_claude_desktop_instances_in_pids(
    my_uid: u32,
    pids: &[u32],
) -> Result<Vec<os_proc::ProcInstanceId>, ClaudeLaunchError> {
    let self_pid = std::process::id();
    let mut matched = Vec::new();
    for &pid in pids {
        if pid == 0 || pid == self_pid {
            continue;
        }
        let (start_stamp, exe_path) = match os_proc::inspect_macos_named_instance(
            pid,
            my_uid,
            is_macos_claude_executable_name,
            is_macos_claude_helper_prefix,
            |path, _| Ok(os_proc::ProcInspectStatus::Alive(path)),
        )
        .map_err(|diagnostic| DesktopScanFailure::Inspect { pid, diagnostic })?
        {
            os_proc::ProcInspectStatus::Alive(v) => v,
            os_proc::ProcInspectStatus::Gone | os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                continue;
            }
        };
        if is_trusted_macos_claude_exe(&exe_path) {
            matched.push(os_proc::ProcInstanceId { pid, start_stamp });
        }
    }
    Ok(matched)
}

#[cfg(target_os = "macos")]
pub(crate) fn scan_macos_claude_desktop_with(
    uid: u32,
    list_pids: impl FnOnce(u32) -> Result<Vec<u32>, String>,
) -> Result<Vec<os_proc::ProcInstanceId>, ClaudeLaunchError> {
    let pids = list_pids(uid).map_err(DesktopScanFailure::Enumeration)?;
    scan_macos_claude_desktop_instances_in_pids(uid, &pids)
}

/// Detect running Claude Desktop `(pid, start_stamp)` instances on the host OS. Fails closed!
pub fn detect_running_claude_desktop_instances(
) -> Result<Vec<os_proc::ProcInstanceId>, ClaudeLaunchError> {
    #[cfg(target_os = "macos")]
    {
        let my_uid = unsafe { libc::geteuid() };
        scan_macos_claude_desktop_with(my_uid, os_proc::list_macos_uid_pids)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();
        let entries = fs::read_dir("/proc").map_err(|e| {
            ClaudeLaunchError::Scan(format!("failed reading /proc for Claude Desktop scan: {e}"))
        })?;
        let mut matched = Vec::new();
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            if pid == 0 || pid == self_pid {
                continue;
            }
            let meta = match fs::metadata(entry.path()) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(ClaudeLaunchError::Scan(format!(
                        "stat /proc/{pid} failed: {e}"
                    )));
                }
            };
            if meta.uid() != my_uid {
                continue;
            }
            let stamp = match os_proc::query_linux_proc_starttime(pid)
                .map_err(ClaudeLaunchError::Scan)?
            {
                os_proc::ProcInspectStatus::Alive(s) => s,
                os_proc::ProcInspectStatus::Gone
                | os_proc::ProcInspectStatus::ForeignOrNonTarget => continue,
            };
            let exe_path = match fs::read_link(entry.path().join("exe")) {
                Ok(p) => p.to_string_lossy().to_string(),
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(ClaudeLaunchError::Scan(format!(
                        "readlink /proc/{pid}/exe failed: {e}"
                    )));
                }
            };
            if is_trusted_linux_claude_exe(&exe_path) {
                matched.push(os_proc::ProcInstanceId {
                    pid,
                    start_stamp: stamp,
                });
            }
        }
        Ok(matched)
    }

    #[cfg(windows)]
    {
        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ClaudeLaunchError::Scan)?;
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let msix_target = query_verified_windows_msix_target();
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            local.as_deref(),
            pf.as_deref(),
            msix_target.as_ref(),
        );

        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct WinClaudeRow {
            process_id: u32,
            #[serde(default)]
            session_id: Option<u32>,
            #[serde(default)]
            creation_file_time: Option<i64>,
        }

        let ps = "$ErrorActionPreference = 'Stop'; \
                  [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  @(Get-CimInstance Win32_Process -Filter \"Name='Claude.exe'\" | ForEach-Object { [PSCustomObject]@{ ProcessId = $_.ProcessId; SessionId = $_.SessionId; CreationFileTime = if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { $null } } }) | ConvertTo-Json -Compress";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ClaudeLaunchError::Scan(format!("failed running Windows Claude Desktop scan: {e}"))
            })?;
        if !out.status.success() {
            return Err(ClaudeLaunchError::Scan(format!(
                "Windows Claude Desktop scan failed with status {}",
                out.status
            )));
        }
        let rows = parse_json_list::<WinClaudeRow>(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| {
                ClaudeLaunchError::Scan(format!("malformed Windows Claude Desktop scan JSON: {e}"))
            })?;
        let mut matched = Vec::new();
        for row in rows {
            let pid = row.process_id;
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            let details = match os_proc::inspect_windows_process_strict(
                pid,
                &my_sid,
                my_session,
                row.session_id,
                row.creation_file_time,
            )
            .map_err(ClaudeLaunchError::Scan)?
            {
                os_proc::ProcInspectStatus::Alive(d) => d,
                os_proc::ProcInspectStatus::Gone
                | os_proc::ProcInspectStatus::ForeignOrNonTarget => continue,
            };
            if is_trusted_windows_claude_exe_path(&details.image_path, &layout) {
                if row.creation_file_time.is_none() {
                    return Err(ClaudeLaunchError::Scan(format!(
                        "Windows Claude Desktop pid {pid} omitted CreationDate"
                    )));
                }
                matched.push(os_proc::ProcInstanceId {
                    pid,
                    start_stamp: details.creation_filetime.to_string(),
                });
            }
        }
        Ok(matched)
    }
}

/// Detect running Claude Desktop PIDs on the host OS. Fails closed (`Err`) if OS process scan fails!
pub fn detect_running_claude_desktop_pids() -> Result<Vec<u32>, ClaudeLaunchError> {
    detect_running_claude_desktop_instances().map(|v| v.into_iter().map(|i| i.pid).collect())
}

/// The confirmed matches and any uncertainty from the same CLI scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliScanOutcome {
    pub matched_pids: Vec<u32>,
    pub scan_error: Option<String>,
}

impl CliScanOutcome {
    pub(crate) fn from_inspections(
        inspections: impl IntoIterator<Item = Result<Option<u32>, String>>,
    ) -> Self {
        let mut outcome = Self::default();
        for inspection in inspections {
            match inspection {
                Ok(Some(pid)) => outcome.matched_pids.push(pid),
                Ok(None) => {}
                Err(error) => {
                    outcome.scan_error.get_or_insert(error);
                }
            }
        }
        outcome
    }

    fn into_strict_result(self) -> Result<Vec<u32>, ClaudeLaunchError> {
        match self.scan_error {
            Some(error) => Err(ClaudeLaunchError::Scan(error)),
            None => Ok(self.matched_pids),
        }
    }
}

impl From<Result<Vec<u32>, String>> for CliScanOutcome {
    fn from(result: Result<Vec<u32>, String>) -> Self {
        match result {
            Ok(matched_pids) => Self {
                matched_pids,
                scan_error: None,
            },
            Err(error) => Self {
                matched_pids: Vec::new(),
                scan_error: Some(error),
            },
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn scan_macos_claude_cli_pids_in_pids(my_uid: u32, pids: &[u32]) -> CliScanOutcome {
    scan_macos_claude_cli_with_home(my_uid, pids, || os_proc::macos_uid_home_dir(my_uid))
}

#[cfg(target_os = "macos")]
pub(crate) fn scan_macos_claude_cli_with_home(
    my_uid: u32,
    pids: &[u32],
    home: impl Fn() -> Result<PathBuf, String>,
) -> CliScanOutcome {
    use os_proc::ProcInspectStatus::{Alive, ForeignOrNonTarget, Gone};

    let self_pid = std::process::id();
    CliScanOutcome::from_inspections(pids.iter().copied().map(|pid| {
        if pid == 0 || pid == self_pid {
            return Ok(None);
        }
        let match_status = os_proc::inspect_macos_named_instance_with_unlinked(
            pid,
            my_uid,
            is_macos_claude_cli_candidate_name,
            |_| false,
            |bsd| inspect_unlinked_macos_claude_version(pid, bsd, &home),
            |exe, stamp| {
                let path = Path::new(&exe);
                if let Some(home) = macos_claude_version_home(path, &home)? {
                    return inspect_macos_claude_version(pid, my_uid, stamp, path, &home);
                }
                if is_trusted_macos_claude_exe(&exe)
                    || exe.to_ascii_lowercase().contains("claude-guard")
                {
                    return Ok(ForeignOrNonTarget);
                }
                let exe_base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if exe_base.eq_ignore_ascii_case("claude") {
                    return Ok(Alive(classify_unix_claude_cli_exe_and_argv(&exe, &[])));
                }
                if is_unix_claude_cli_runtime(exe_base) {
                    return Ok(match query_macos_proc_argv_checked(pid, my_uid, stamp)? {
                        Alive(args) => Alive(classify_unix_claude_cli_exe_and_argv(&exe, &args)),
                        Gone => Gone,
                        ForeignOrNonTarget => ForeignOrNonTarget,
                    });
                }
                Ok(ForeignOrNonTarget)
            },
        )?;
        Ok(matches!(match_status, Alive((_, true))).then_some(pid))
    }))
}

/// Strict CLI scan for callers requiring a complete result.
pub fn detect_running_claude_cli_pids() -> Result<Vec<u32>, ClaudeLaunchError> {
    scan_running_claude_cli_processes().into_strict_result()
}

/// Scan every available PID, preserving confirmed CLI PIDs even if a peer inspection fails.
pub(crate) fn scan_running_claude_cli_processes() -> CliScanOutcome {
    scan_claude_cli_on_host().unwrap_or_else(|error| CliScanOutcome::from(Err(error)))
}

fn scan_claude_cli_on_host() -> Result<CliScanOutcome, String> {
    #[cfg(target_os = "macos")]
    {
        let my_uid = unsafe { libc::geteuid() };
        let all_pids = os_proc::list_macos_uid_pids(my_uid)?;
        Ok(scan_macos_claude_cli_pids_in_pids(my_uid, &all_pids))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();
        let entries = fs::read_dir("/proc")
            .map_err(|e| format!("failed reading /proc for Claude CLI scan: {e}"))?;
        Ok(CliScanOutcome::from_inspections(entries.map(|entry| {
            let entry = entry.map_err(|e| format!("failed reading a /proc entry: {e}"))?;
            let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                return Ok(None);
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                return Ok(None);
            };
            if pid == 0 || pid == self_pid {
                return Ok(None);
            }
            let meta = match fs::metadata(entry.path()) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("stat /proc/{pid} failed: {e}")),
            };
            if meta.uid() != my_uid {
                return Ok(None);
            }
            let exe_path = match fs::read_link(entry.path().join("exe")) {
                Ok(p) => p.to_string_lossy().to_string(),
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(format!("readlink /proc/{pid}/exe failed: {e}")),
            };
            let raw_cmd = match fs::read(entry.path().join("cmdline")) {
                Ok(b) => b,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(format!("read /proc/{pid}/cmdline failed: {e}")),
            };
            let argv = parse_linux_proc_cmdline(&raw_cmd);
            Ok(classify_unix_claude_cli_exe_and_argv(&exe_path, &argv).then_some(pid))
        })))
    }

    #[cfg(windows)]
    {
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct WinCliRow {
            process_id: u32,
            #[serde(default)]
            session_id: Option<u32>,
            #[serde(default)]
            command_line: Option<String>,
            #[serde(default)]
            creation_file_time: Option<i64>,
        }

        let (my_sid, my_session) = os_proc::current_windows_sid_and_session()?;
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let msix_target = query_verified_windows_msix_target();
        let desktop_layout = TrustedWindowsClaudeLayout::from_msix_target(
            local.as_deref(),
            pf.as_deref(),
            msix_target.as_ref(),
        );

        let ps = "$ErrorActionPreference = 'Stop'; \
                  [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  @(Get-CimInstance Win32_Process | Where-Object { $_.Name -ieq 'claude.exe' -or $_.Name -ieq 'node.exe' -or $_.Name -ieq 'nodejs.exe' -or $_.Name -ieq 'bun.exe' -or $_.Name -ieq 'bunx.exe' -or $_.Name -ieq 'deno.exe' } | ForEach-Object { [PSCustomObject]@{ ProcessId = $_.ProcessId; SessionId = $_.SessionId; CommandLine = $_.CommandLine; CreationFileTime = if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { $null } } }) | ConvertTo-Json -Compress";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("failed running Windows Claude CLI scan: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Windows Claude CLI scan failed with status {}",
                out.status
            ));
        }
        let rows = parse_json_list::<WinCliRow>(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| format!("malformed Windows Claude CLI scan JSON: {e}"))?;

        Ok(CliScanOutcome::from_inspections(rows.into_iter().map(|row| {
            let pid = row.process_id;
            if pid == 0 || pid == std::process::id() {
                return Ok(None);
            }
            let details = match os_proc::inspect_windows_process_strict(
                pid,
                &my_sid,
                my_session,
                row.session_id,
                row.creation_file_time,
            )? {
                os_proc::ProcInspectStatus::Alive(d) => d,
                os_proc::ProcInspectStatus::Gone
                | os_proc::ProcInspectStatus::ForeignOrNonTarget => return Ok(None),
            };
            evaluate_windows_cli_row_details(
                &details.image_path,
                row.command_line.as_deref(),
                row.creation_file_time,
                details.creation_filetime,
                &desktop_layout,
            )
            .map(|matched| matched.then_some(pid))
            .map_err(|error| error.to_string())
        })))
    }
}

/// Gracefully terminate running Claude Desktop processes (verified by PID + start_stamp + image)
/// and confirm actual process exit.
pub fn terminate_claude_desktop_instances() -> Result<Vec<u32>, ClaudeLaunchError> {
    let instances = detect_running_claude_desktop_instances()?;
    if instances.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    {
        let mut terminated = Vec::new();
        for inst in instances {
            let pid = inst.pid;
            os_proc::terminate_verified_unix_pid(pid, Some(&inst.start_stamp), |p| {
                #[cfg(target_os = "macos")]
                {
                    let my_uid = unsafe { libc::geteuid() };
                    match os_proc::query_macos_proc_path_checked(p, my_uid, &inst.start_stamp)? {
                        os_proc::ProcInspectStatus::Gone => {
                            Ok(os_proc::VerifyTargetResult::AlreadyExited)
                        }
                        os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                            Ok(os_proc::VerifyTargetResult::Mismatch)
                        }
                        os_proc::ProcInspectStatus::Alive(exe) => {
                            if is_trusted_macos_claude_exe(&exe) {
                                Ok(os_proc::VerifyTargetResult::Confirmed)
                            } else {
                                Ok(os_proc::VerifyTargetResult::Mismatch)
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    match fs::read_link(format!("/proc/{p}/exe")) {
                        Ok(exe_path) => {
                            if is_trusted_linux_claude_exe(&exe_path.to_string_lossy()) {
                                Ok(os_proc::VerifyTargetResult::Confirmed)
                            } else {
                                Ok(os_proc::VerifyTargetResult::Mismatch)
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || e.raw_os_error() == Some(libc::ESRCH) =>
                        {
                            Ok(os_proc::VerifyTargetResult::AlreadyExited)
                        }
                        Err(e) => Err(format!("readlink /proc/{p}/exe failed: {e}")),
                    }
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
        let msix_target = query_verified_windows_msix_target();
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            local.as_deref(),
            pf.as_deref(),
            msix_target.as_ref(),
        );

        let mut terminated = Vec::new();
        for inst in instances {
            let pid = inst.pid;
            let expected_ct = inst.start_stamp.parse::<u64>().map_err(|_| {
                ClaudeLaunchError::Process(format!(
                    "invalid creation stamp for Claude Desktop pid {pid}"
                ))
            })?;
            os_proc::terminate_verified_windows_process(
                pid,
                &my_sid,
                my_session,
                Some(expected_ct),
                |live_image| {
                    if !is_trusted_windows_claude_exe_path(live_image, &layout) {
                        return Err(format!(
                            "refusing to terminate pid {pid}: `{live_image}` is not a verified Claude Desktop install"
                        ));
                    }
                    Ok(())
                },
            )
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

        // Unverified WindowsApps\Claude.exe alone MUST NOT be launched without MSIX verification!
        let unverified_winapps = local
            .join("Microsoft")
            .join("WindowsApps")
            .join("Claude.exe");
        fs::create_dir_all(unverified_winapps.parent().unwrap()).unwrap();
        fs::write(&unverified_winapps, b"exe").unwrap();
        assert_eq!(
            discover_claude_windows_with(Some(&local), Some(&pf), || None),
            None
        );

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

        // 4. Verified MSIX fallback AFTER native paths (with WindowsApps alias only allowed when MSIX verified)
        let msix = parse_msix_launch_target("", "Claude_pzs8sxrjxfjjc\n").unwrap();
        assert_eq!(msix, "Claude_pzs8sxrjxfjjc!App");
        let found_msix = discover_claude_windows_with(Some(&local), Some(&pf), || {
            Some(VerifiedMsixClaudeTarget {
                apps_folder_id: "Claude_pzs8sxrjxfjjc!Claude".into(),
                install_location: None,
                manifest_executable: None,
            })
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
    fn early_launch_tracker_detects_pre_ready_clears_on_pid_reuse_and_preserves_on_scan_error() {
        let mut tracker = EarlyLaunchTracker::new();
        let inst_4201_a = os_proc::ProcInstanceId {
            pid: 4201,
            start_stamp: "100:1".into(),
        };
        let inst_4201_reused = os_proc::ProcInstanceId {
            pid: 4201,
            start_stamp: "200:1".into(),
        };
        let inst_5002 = os_proc::ProcInstanceId {
            pid: 5002,
            start_stamp: "300:1".into(),
        };

        // Started while tunnel is Stopped -> recorded as pre-ready.
        let s1 = tracker.observe(false, Ok(std::slice::from_ref(&inst_4201_a)));
        assert!(!s1.needs_restart);
        assert!(s1.running_before_ready);
        assert!(!s1.scan_error);
        assert_eq!(s1.pre_ready_pids, vec![4201]);

        // Tunnel transitions to Ready while 4201 is still alive -> prompt restart!
        let s2 = tracker.observe(true, Ok(std::slice::from_ref(&inst_4201_a)));
        assert!(s2.needs_restart);
        assert_eq!(s2.pre_ready_pids, vec![4201]);
        assert!(s2.message.is_some());

        // Transient scan failure (None) MUST preserve pre_ready_pids AND needs_restart = true!
        let s_err = tracker.observe(true, Err(&DesktopScanFailure::Task));
        assert!(s_err.scan_error);
        assert!(s_err.needs_restart);
        assert!(s_err.running_before_ready);
        assert_eq!(s_err.pre_ready_pids, vec![4201]);

        // If 4201 exited and OS reused PID 4201 with a different start_stamp -> NOT stale pre-ready!
        let s_reused = tracker.observe(true, Ok(&[inst_4201_reused]));
        assert!(!s_reused.needs_restart);
        assert!(!s_reused.running_before_ready);
        assert!(s_reused.pre_ready_pids.is_empty());

        // Re-record a pre-ready instance and clear via mark_restarted, leaving 5002 clean.
        let _ = tracker.observe(false, Ok(&[inst_4201_a]));
        let _ = tracker.observe(false, Err(&DesktopScanFailure::Task));
        tracker.mark_restarted();
        let s3 = tracker.observe(true, Ok(&[inst_5002]));
        assert!(!s3.needs_restart);
        assert!(!s3.running_before_ready);
        assert!(s3.pre_ready_pids.is_empty());
    }

    #[test]
    fn unix_and_windows_desktop_vs_cli_matchers_are_mutually_exclusive() {
        let ps = "\
  101   501 /Applications/Claude.app/Contents/MacOS/Claude
  102   501 /Applications/Claude Guard.app/Contents/MacOS/claude-guard-ui
  103   501 /usr/local/bin/claude --continue
  104   502 /Applications/Claude.app/Contents/MacOS/Claude
  105   501 /usr/bin/vim /Applications/Claude.app/Contents/MacOS/Claude
  106   501 /opt/homebrew/bin/node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js
";
        assert_eq!(parse_unix_claude_desktop_pids(ps, 501, 9999), vec![101]);
        assert_eq!(parse_unix_claude_cli_pids(ps, 501, 9999), vec![103, 106]);

        // Direct native macOS classifier guarantees Claude.app & Claude Guard NEVER classify as CLI.
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/Applications/Claude.app/Contents/MacOS/Claude",
            &["/Applications/Claude.app/Contents/MacOS/Claude".into()]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/Users/alice/Applications/Claude.app/Contents/MacOS/Claude",
            &["Claude".into()]
        ));
        // `--` terminates runtime flags so `node -- <claude-code cli.js>` MUST match as CLI,
        // while `node /tmp/unrelated.js -- <claude-code cli.js>` MUST NOT match!
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/usr/bin/node",
            &[
                "node".into(),
                "--".into(),
                "/tmp/node_modules/@anthropic-ai/claude-code/cli.js".into()
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/usr/bin/node",
            &[
                "node".into(),
                "/tmp/unrelated.js".into(),
                "--".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into()
            ]
        ));

        // Windows Desktop vs CLI mutual exclusion across Programs\Claude, Program Files\Claude, MSIX & npm CLI:
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            Some(&VerifiedMsixClaudeTarget {
                apps_folder_id: "Claude_pzs8sxrjxfjjc!Claude".into(),
                install_location: Some(PathBuf::from(
                    r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc",
                )),
                manifest_executable: Some(r"app\Claude.exe".into()),
            }),
        );
        for desktop_exe in [
            r"C:\Users\Alice\AppData\Local\Programs\Claude\Claude.exe",
            r"C:\Users\Alice\AppData\Local\Programs\claude-desktop\Claude.exe",
            r"C:\Program Files\Claude\Claude.exe",
            r"C:\Program Files\Anthropic\Claude\Claude.exe",
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            r"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\Claude.exe",
        ] {
            assert!(
                !classify_windows_claude_cli_candidate(desktop_exe, None, &layout),
                "Windows Desktop path `{desktop_exe}` MUST NOT be misclassified as CLI"
            );
        }
        assert!(classify_windows_claude_cli_candidate(
            r"C:\Users\Alice\.local\bin\claude.exe",
            Some(r#""C:\Users\Alice\.local\bin\claude.exe" --continue"#),
            &layout
        ));
        assert!(classify_windows_claude_cli_candidate(
            r"C:\Program Files\nodejs\node.exe",
            Some(
                r#""C:\Program Files\nodejs\node.exe" "C:\Users\Alice\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js""#
            ),
            &layout
        ));
    }

    #[test]
    fn windows_msix_and_exe_identity_verification_rejects_lookalikes_and_arbitrary_subdirs() {
        // Lookalike DN containing "Anthropic" inside a fake CN/O MUST be rejected!
        let spoof_dn_pkg = AppxPackageInfo {
            name: "Claude".into(),
            publisher: "CN=Evil Anthropic Clone Corp, O=Not Anthropic Inc".into(),
            package_family_name: "Claude_evil12345".into(),
            install_location: r"C:\Program Files\WindowsApps\Claude_evil".into(),
        };
        assert!(!is_verified_anthropic_msix_package(&spoof_dn_pkg));

        let quoted_real_pkg = AppxPackageInfo {
            name: "Claude".into(),
            publisher: r#"CN=Anthropic, O="Anthropic, PBC", C=US"#.into(),
            package_family_name: "Claude_pzs8sxrjxfjjc".into(),
            install_location: r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc".into(),
        };
        assert!(is_verified_anthropic_msix_package(&quoted_real_pkg));

        // Attribute parsing rejects `OtherId="..."` before real `Id="..."`, and captures `Executable`.
        let manifest = r#"<Package><Applications><Application OtherId="Bad" Id="ClaudeApp" Executable="app\Claude.exe" /></Applications></Package>"#;
        let parsed_app = parse_msix_manifest_app_metadata(manifest).unwrap();
        assert_eq!(parsed_app.app_id, "ClaudeApp");
        assert_eq!(parsed_app.executable.as_deref(), Some(r"app\Claude.exe"));

        // Single-package binding ignores spoof package and reads ONLY the verified package's location.
        let selected = select_verified_msix_claude_target_with(
            &[spoof_dn_pkg, quoted_real_pkg],
            &[],
            |loc| {
                assert_eq!(
                    loc,
                    Path::new(r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc")
                );
                Some(manifest.to_string())
            },
        )
        .unwrap();
        assert_eq!(selected.apps_folder_id, "Claude_pzs8sxrjxfjjc!ClaudeApp");
        assert_eq!(selected.manifest_executable.as_deref(), Some(r"app\Claude.exe"));

        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            Some(&selected),
        );
        assert!(is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\AnthropicClaude\app-0.9.1\Claude.exe",
            &layout
        ));
        assert!(is_trusted_windows_claude_exe_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            &layout
        ));
        // Arbitrary subdirectories under approved roots MUST be rejected!
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\AnthropicClaude\evil\Claude.exe",
            &layout
        ));
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\AnthropicClaude\app-0.9.1\nested\Claude.exe",
            &layout
        ));
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Program Files\WindowsApps\Claude_1.0.0_x64__pzs8sxrjxfjjc\other\Claude.exe",
            &layout
        ));
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\ClaudeGuard\Claude.exe",
            &layout
        ));

        // WindowsApps\Claude.exe MUST be rejected when msix_verified == false!
        let no_msix_layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );
        assert!(!is_trusted_windows_claude_exe_path(
            r"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\Claude.exe",
            &no_msix_layout
        ));
    }

    #[test]
    fn r3_p1_2_cli_user_args_never_suppress_detection_and_missing_runtime_cmdline_fails_closed() {
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );

        // 1. Standalone Windows `claude.exe` carrying `claude-guard`, `claudeguard`, or `--type=renderer`
        //    in user prompt args MUST still classify as CLI (`Ok(true)`).
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.local\bin\claude.exe",
                Some(r#""C:\Users\Alice\.local\bin\claude.exe" --type=renderer "review claude-guard and claudeguard""#),
                &layout
            )
            .unwrap()
        );

        // 2. Windows JS runtime running `@anthropic-ai/claude-code` with `claude-guard` in prompt args
        //    after the entrypoint script MUST still classify as CLI (`Ok(true)`).
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Program Files\nodejs\node.exe",
                Some(
                    r#""C:\Program Files\nodejs\node.exe" --max-old-space-size=4096 "C:\Users\Alice\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js" --prompt "fix claude-guard --type=renderer""#
                ),
                &layout
            )
            .unwrap()
        );

        // 3. Windows JS runtime whose entrypoint ITSELF is `claude-guard` stays excluded (`Ok(false)`).
        assert!(
            !evaluate_windows_cli_candidate(
                r"C:\Program Files\nodejs\node.exe",
                Some(r#""C:\Program Files\nodejs\node.exe" "C:\repo\claude-guard\build.js""#),
                &layout
            )
            .unwrap()
        );

        // 4. Active Windows JS runtime with `command_line: None` MUST fail closed (`Err`), NEVER `Ok(false)`!
        assert!(evaluate_windows_cli_candidate(
            r"C:\Program Files\nodejs\node.exe",
            None,
            &layout
        )
        .is_err());

        // 5. Unix native `claude` & JS runtime carrying `claude-guard` or `--type=renderer` in prompt args
        //    MUST classify as CLI (`true`).
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/usr/local/bin/claude",
            &[
                "claude".into(),
                "--type=renderer".into(),
                "inspect claude-guard repo".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
                "-p".into(),
                "claude-guard".into(),
            ]
        ));
    }

    #[test]
    fn r4_p1_1_bun_deno_node_subcommands_blank_cmdline_and_creation_time_precision() {
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );

        // 1. `bun run <claude-code cli.js>` (with runtime flags and user args containing claude-guard/--type=renderer)
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--bun".into(),
                "--cwd".into(),
                "/tmp/work".into(),
                "run".into(),
                "/Users/alice/.bun/install/global/node_modules/@anthropic-ai/claude-code/cli.js"
                    .into(),
                "--prompt".into(),
                "claude-guard --type=renderer".into(),
            ]
        ));
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.bun\bin\bun.exe",
                Some(
                    r#""C:\Users\Alice\.bun\bin\bun.exe" --cwd C:\work run "C:\Users\Alice\.bun\install\global\node_modules\@anthropic-ai\claude-code\cli.js" --prompt "claude-guard --type=renderer""#
                ),
                &layout
            )
            .unwrap()
        );

        // 2. `bun x @anthropic-ai/claude-code`, `bunx @anthropic-ai/claude-code`, `deno run <claude-code>`, and `node <claude-code>`
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &["bun".into(), "x".into(), "@anthropic-ai/claude-code".into()]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bunx",
            &["bunx".into(), "@anthropic-ai/claude-code@latest".into()]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/deno",
            &[
                "deno".into(),
                "run".into(),
                "-A".into(),
                "npm:@anthropic-ai/claude-code".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "--env-file".into(),
                ".env".into(),
                "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));

        // 3. `bun run /tmp/unrelated.js --prompt claude` MUST NOT false-positive!
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "run".into(),
                "/tmp/unrelated.js".into(),
                "--prompt".into(),
                "claude".into(),
            ]
        ));
        assert!(
            !evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.bun\bin\bun.exe",
                Some(r#""C:\Users\Alice\.bun\bin\bun.exe" run C:\tmp\unrelated.js --prompt claude"#),
                &layout
            )
            .unwrap()
        );

        // 4. Windows blank/whitespace CommandLine AND missing/mismatched CreationDate MUST fail closed (Err)!
        assert!(evaluate_windows_cli_candidate(
            r"C:\Users\Alice\.bun\bin\bun.exe",
            Some("   "),
            &layout
        )
        .is_err());
        assert!(evaluate_windows_cli_candidate(
            r"C:\Program Files\nodejs\node.exe",
            Some(""),
            &layout
        )
        .is_err());

        let base_ft: i64 = 133_500_000_000_000_000;
        assert!(evaluate_windows_cli_row_details(
            r"C:\Users\Alice\.bun\bin\bun.exe",
            Some(r#""C:\Users\Alice\.bun\bin\bun.exe" run C:\Users\Alice\.bun\install\global\node_modules\@anthropic-ai\claude-code\cli.js"#),
            None,
            base_ft as u64,
            &layout
        ).is_err());
        assert!(evaluate_windows_cli_row_details(
            r"C:\Users\Alice\.bun\bin\bun.exe",
            Some(r#""C:\Users\Alice\.bun\bin\bun.exe" run C:\Users\Alice\.bun\install\global\node_modules\@anthropic-ai\claude-code\cli.js"#),
            Some(base_ft),
            (base_ft + 2_000_000) as u64,
            &layout
        ).is_err());
        assert!(evaluate_windows_cli_row_details(
            r"C:\Users\Alice\.bun\bin\bun.exe",
            Some(r#""C:\Users\Alice\.bun\bin\bun.exe" run C:\Users\Alice\.bun\install\global\node_modules\@anthropic-ai\claude-code\cli.js"#),
            Some(base_ft),
            base_ft as u64,
            &layout
        ).unwrap());
    }

    #[test]
    fn r5_p1_1_and_p2_1_separate_value_flags_double_dash_and_exact_pkg_spec_boundaries() {
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );

        // 1. Standalone and inline `--port` options + `bun run --port` + user args containing `claude-guard`.
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--port".into(),
                "3000".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--port=3000".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "run".into(),
                "--port".into(),
                "3000".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                "--prompt".into(),
                "claude-guard".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--inspect".into(),
                "9229".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--inspect".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));

        // 2. `--` ends runtime options across node/bun/deno, while post-entrypoint `--` is ignored!
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "--cpu-prof-dir".into(),
                "/tmp/prof".into(),
                "--".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/deno",
            &[
                "deno".into(),
                "run".into(),
                "--import-map".into(),
                "/tmp/map.json".into(),
                "--".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "/tmp/unrelated.js".into(),
                "--".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ]
        ));

        // 3. Colon in ancestor directory MUST NOT trigger package-specifier substring false positives!
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "run".into(),
                "/tmp/dir:colon/@anthropic-ai/claude-code-tools/index.js".into(),
            ]
        ));

        // 4. Exact `npm:` / `jsr:` package boundaries vs similar package names (`claude-code-tools`).
        assert!(classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "x".into(),
                "npm:@anthropic-ai/claude-code@1.0.0".into(),
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "x".into(),
                "npm:@anthropic-ai/claude-code-tools@1.0.0".into(),
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bunx",
            &["bunx".into(), "@anthropic-ai/claude-code-tools@1.0.0".into()]
        ));

        // 5. Windows standalone value options & `--` terminator consistency check.
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.bun\bin\bun.exe",
                Some(
                    r#""C:\Users\Alice\.bun\bin\bun.exe" --port 3000 "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#
                ),
                &layout
            )
            .unwrap()
        );
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Program Files\nodejs\node.exe",
                Some(
                    r#""C:\Program Files\nodejs\node.exe" -- "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#
                ),
                &layout
            )
            .unwrap()
        );
    }

    #[test]
    fn r6_p1_1_deno_optional_lock_env_file_and_node_debug_port() {
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );
        let cli_js = "/path/to/@anthropic-ai/claude-code/cli.js";

        // 1. Deno optional-value `=` flags (`--lock`, `--env-file`, `--v8-flags`) never swallow
        // a following flag or entrypoint when written without `=`.
        let positive_unix: Vec<(&str, Vec<&str>)> = vec![
            (
                "/opt/homebrew/bin/deno",
                vec!["deno", "run", "--cached-only", "--lock", "--config", "/tmp/deno.json", cli_js],
            ),
            (
                "/opt/homebrew/bin/deno",
                vec!["deno", "run", "--cached-only", "--env-file", cli_js],
            ),
            (
                "/opt/homebrew/bin/deno",
                vec!["deno", "run", "--cached-only", "--v8-flags=--max-old-space-size=4096", cli_js],
            ),
            (
                "/opt/homebrew/bin/deno",
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock=/tmp/deno.lock",
                    "--config",
                    "/tmp/deno.json",
                    cli_js,
                ],
            ),
            (
                "/opt/homebrew/bin/deno",
                vec!["deno", "run", "--cached-only", "--env-file=/tmp/.env", cli_js],
            ),
            // 2. Node mandatory separate-value flags (`--debug-port`, `--report-directory`, etc.)
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--debug-port", "9229", cli_js],
            ),
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--debug-port=9229", cli_js],
            ),
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--report-directory", "/tmp/reports", cli_js],
            ),
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--icu-data-dir", "/tmp/icu", cli_js],
            ),
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--openssl-config", "/tmp/openssl.cnf", cli_js],
            ),
            // 3. Bun mandatory separate-value flags and defensive `--inspect` handling
            (
                "/opt/homebrew/bin/bun",
                vec!["bun", "run", "--shell", "bun", "--elide-lines", "10", "-F", "@anthropic-ai/app", cli_js],
            ),
            (
                "/opt/homebrew/bin/node",
                vec!["node", "--inspect", cli_js],
            ),
            (
                "/opt/homebrew/bin/bun",
                vec!["bun", "--inspect", "-unknown", cli_js],
            ),
        ];

        for (exe, raw_argv) in positive_unix {
            let argv: Vec<String> = raw_argv.into_iter().map(str::to_string).collect();
            assert!(
                classify_unix_claude_cli_exe_and_argv(exe, &argv),
                "expected positive classification for {exe} {argv:?}"
            );
        }

        // Non-Claude entrypoints and post-entrypoint flags remain negative.
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/deno",
            &[
                "deno".into(),
                "run".into(),
                "--cached-only".into(),
                "--lock".into(),
                "--config".into(),
                "/tmp/deno.json".into(),
                "/tmp/unrelated.js".into(),
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "--debug-port".into(),
                "9229".into(),
                "/tmp/unrelated.js".into(),
            ]
        ));
        assert!(!classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "/tmp/unrelated.js".into(),
                "--debug-port".into(),
                "9229".into(),
                cli_js.into(),
            ]
        ));

        // Windows CommandLine equivalents via shared `find_js_runtime_entrypoint_arg`.
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.deno\bin\deno.exe",
                Some(
                    r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock --config C:\tmp\deno.json "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#
                ),
                &layout
            )
            .unwrap()
        );
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Users\Alice\.deno\bin\deno.exe",
                Some(
                    r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --env-file "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#
                ),
                &layout
            )
            .unwrap()
        );
        assert!(
            evaluate_windows_cli_candidate(
                r"C:\Program Files\nodejs\node.exe",
                Some(
                    r#""C:\Program Files\nodejs\node.exe" --debug-port 9229 "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#
                ),
                &layout
            )
            .unwrap()
        );
    }

    #[test]
    fn r7_p1_1_deno_greedy_optional_lock_file_and_windows_cmdlines() {
        let layout = TrustedWindowsClaudeLayout::from_msix_target(
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
            None,
        );
        let deno_exe = "/opt/homebrew/bin/deno";
        let cli_js = "/path/to/@anthropic-ai/claude-code/cli.js";

        let unix_cases: Vec<(Vec<&str>, bool)> = vec![
            (
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock",
                    "/tmp/deno.lock",
                    "--config",
                    "/tmp/deno.json",
                    cli_js,
                ],
                true,
            ),
            (
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock",
                    "/tmp/deno.lock",
                    cli_js,
                ],
                true,
            ),
            (
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock",
                    "--config",
                    "/tmp/deno.json",
                    cli_js,
                ],
                true,
            ),
            (
                vec!["deno", "run", "--cached-only", "--lock", "--", cli_js],
                true,
            ),
            (
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock",
                    "/tmp/@anthropic-ai/claude-code/deno.lock",
                    "/tmp/unrelated.js",
                    cli_js,
                ],
                false,
            ),
            (
                vec![
                    "deno",
                    "run",
                    "--cached-only",
                    "--lock=/tmp/@anthropic-ai/claude-code/deno.lock",
                    "/tmp/unrelated.js",
                    cli_js,
                ],
                false,
            ),
            (vec!["deno", "run", "--cached-only", "--lock"], false),
            (vec!["deno", "run", "--inspect", "9229", cli_js], false),
        ];

        for (raw_argv, expected) in unix_cases {
            let argv: Vec<String> = raw_argv.into_iter().map(str::to_string).collect();
            assert_eq!(
                classify_unix_claude_cli_exe_and_argv(deno_exe, &argv),
                expected,
                "unexpected Deno classification for {argv:?}"
            );
        }

        let win_deno = r"C:\Users\Alice\.deno\bin\deno.exe";
        let win_cases: Vec<(&str, bool)> = vec![
            (
                r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock C:\tmp\deno.lock --config C:\tmp\deno.json "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#,
                true,
            ),
            (
                r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock C:\tmp\deno.lock "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#,
                true,
            ),
            (
                r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock --config C:\tmp\deno.json "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#,
                true,
            ),
            (
                r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock -- "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#,
                true,
            ),
            (
                r#""C:\Users\Alice\.deno\bin\deno.exe" run --cached-only --lock C:\tmp\@anthropic-ai\claude-code\deno.lock C:\tmp\unrelated.js "C:\Users\Alice\node_modules\@anthropic-ai\claude-code\cli.js""#,
                false,
            ),
        ];

        for (cmdline, expected) in win_cases {
            assert_eq!(
                evaluate_windows_cli_candidate(win_deno, Some(cmdline), &layout).unwrap(),
                expected,
                "unexpected Windows Deno classification for {cmdline}"
            );
        }

        // Scan error variant formats cleanly without misleading launch prefix.
        let scan_err = ClaudeLaunchError::Scan("proc_pidpath failed for pid 42 (errno=Some(1))".into());
        assert_eq!(scan_err.to_string(), "proc_pidpath failed for pid 42 (errno=Some(1))");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_claude_scan_is_empty_with_real_foreign_pid_and_unlinked_non_candidate() {
        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let my_uid = unsafe { libc::geteuid() };
        assert_ne!(my_uid, 0, "foreign-PID probe must run as a standard user");
        assert_eq!(os_proc::query_macos_live_effective_uid(1).unwrap(), 0);
        let listed = os_proc::list_macos_uid_pids(my_uid).unwrap();
        assert!(listed.contains(&std::process::id()));
        assert!(!listed.contains(&1));

        let dir = TempDir::new().unwrap();
        let executable = dir.path().join("unrelated-updater");
        let mut process = spawn_macos_fixture(&executable);
        let pid = process.id();
        let identity = os_proc::capture_proc_instance_id(pid).unwrap();
        fs::remove_file(&executable).unwrap();
        let direct_path = os_proc::query_macos_proc_path_checked(pid, my_uid, &identity.start_stamp);
        let scan = scan_macos_claude_desktop_instances_in_pids(my_uid, &[1, pid]);
        let running = process.try_wait();
        finish_macos_fixture(process);

        assert!(matches!(running, Ok(None)));
        assert!(direct_path.unwrap_err().contains("ENOENT"));
        assert!(scan.unwrap().is_empty());
    }

    #[cfg(target_os = "macos")]
    fn spawn_macos_fixture(executable: &Path) -> std::process::Child {
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::copy("/bin/cat", executable).unwrap();
        Command::new(executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[cfg(target_os = "macos")]
    fn finish_macos_fixture(mut process: std::process::Child) {
        drop(process.stdin.take());
        assert!(process.wait().unwrap().success());
    }

    #[cfg(target_os = "macos")]
    fn scan_macos_fixture(relative_path: &str) -> (u32, Vec<os_proc::ProcInstanceId>) {
        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let dir = TempDir::new().unwrap();
        let process = spawn_macos_fixture(&dir.path().join(relative_path));
        let pid = process.id();
        let actual = scan_macos_claude_desktop_instances_in_pids(unsafe { libc::geteuid() }, &[pid]);
        finish_macos_fixture(process);
        (pid, actual.unwrap())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_claude_system_app_is_detected_and_requires_restart_before_ready() {
        let relative_path = "Applications/Claude.app/Contents/MacOS/Claude";
        assert!(is_trusted_macos_claude_exe(&format!("/{relative_path}")));
        let (pid, instances) = scan_macos_fixture(relative_path);
        assert_eq!(instances.len(), 1);
        let mut tracker = EarlyLaunchTracker::new();
        assert!(tracker.observe(false, Ok(&instances)).running_before_ready);
        let ready = tracker.observe(true, Ok(&instances));
        assert!(ready.needs_restart);
        assert!(!ready.scan_error);
        assert_eq!(ready.pre_ready_pids, vec![pid]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_claude_user_app_is_detected() {
        let relative_path = "Users/fixture/Applications/Claude.app/Contents/MacOS/Claude";
        assert!(is_trusted_macos_claude_exe(&format!("/{relative_path}")));
        let (pid, instances) = scan_macos_fixture(relative_path);
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].pid, pid);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_claude_executable_and_electron_helpers_require_the_bundle() {
        let (_, same_name) = scan_macos_fixture("Applications/Other.app/Contents/MacOS/Claude");
        let (_, trailing_space) =
            scan_macos_fixture("Applications/Claude.app/Contents/MacOS/Claude ");
        let (helper_pid, helper) = scan_macos_fixture(
            "Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
        );
        for name in ["app_shim_loader", "chrome_crashpad_handler"] {
            let (pid, instances) = scan_macos_fixture(&format!(
                "Applications/Claude.app/Contents/Frameworks/Electron Framework.framework/Versions/A/Helpers/{name}"
            ));
            assert_eq!(instances.len(), 1);
            assert_eq!(instances[0].pid, pid);
        }
        let (_, unrelated) =
            scan_macos_fixture("Applications/Claude.app/Contents/Frameworks/unrelated-updater");
        assert!(same_name.is_empty());
        assert_eq!(trailing_space.len(), 1);
        assert_eq!(helper.len(), 1);
        assert_eq!(helper[0].pid, helper_pid);
        assert!(unrelated.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cli_scan_skips_live_unlinked_noncandidates_with_16_to_30_byte_names() {
        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let uid = unsafe { libc::geteuid() };
        let dir = TempDir::new().unwrap();
        for name in ["a".repeat(16), "orca-provider-exec".into(), "b".repeat(30)] {
            let exe = dir.path().join(name);
            let child = spawn_macos_fixture(&exe);
            let pid = child.id();
            let instance = os_proc::capture_proc_instance_id(pid).unwrap();
            fs::remove_file(exe).unwrap();
            let path = os_proc::query_macos_proc_path_checked(pid, uid, &instance.start_stamp);
            let scan = scan_macos_claude_cli_pids_in_pids(uid, &[pid]).into_strict_result();
            let after = os_proc::capture_proc_instance_id(pid);
            finish_macos_fixture(child);
            assert_eq!(after, Some(instance));
            assert!(path.unwrap_err().contains("ENOENT"));
            assert_eq!(scan.unwrap(), Vec::<u32>::new());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cli_scan_blocks_live_unlinked_candidates_case_insensitively() {
        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let uid = unsafe { libc::geteuid() };
        let dir = TempDir::new().unwrap();
        for name in [
            "claude", "node", "nodejs", "bun", "bunx", "deno", "ClAuDe", "NoDe", "NoDeJs",
            "BuN", "BuNx", "DeNo",
        ] {
            let exe = dir.path().join(name);
            let child = spawn_macos_fixture(&exe);
            let pid = child.id();
            fs::remove_file(exe).unwrap();
            let result = scan_macos_claude_cli_pids_in_pids(uid, &[pid]).into_strict_result();
            finish_macos_fixture(child);
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("ENOENT") && error.contains("live process"),
                "{name}: {error}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_claude_scans_fail_closed_on_live_unlinked_binary_and_skip_gone_or_szomb() {
        let _lock = crate::os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let my_uid = unsafe { libc::geteuid() };
        let dir = TempDir::new().unwrap();
        let ephemeral = dir.path().join("Claude.app/Contents/MacOS/Claude");
        let mut child = spawn_macos_fixture(&ephemeral);
        let child_pid = child.id();
        fs::remove_file(&ephemeral).unwrap();

        let desktop_err = scan_macos_claude_desktop_instances_in_pids(my_uid, &[child_pid])
            .unwrap_err()
            .to_string();
        assert!(
            desktop_err.contains("ENOENT") && desktop_err.contains(&child_pid.to_string()),
            "Claude Desktop scan must fail closed on live unlinked child, got: {desktop_err}"
        );
        let cli_err = scan_macos_claude_cli_pids_in_pids(my_uid, &[child_pid])
            .into_strict_result()
            .unwrap_err()
            .to_string();
        assert!(
            cli_err.contains("ENOENT") && cli_err.contains(&child_pid.to_string()),
            "Claude CLI scan must fail closed on live unlinked child, got: {cli_err}"
        );
        assert!(matches!(child.try_wait(), Ok(None)));

        finish_macos_fixture(child);

        let trailing_path = dir.path().join("Claude.app/Contents/MacOS/Claude ");
        let trailing_child = spawn_macos_fixture(&trailing_path);
        let trailing_pid = trailing_child.id();
        fs::remove_file(trailing_path).unwrap();
        let trailing_result = scan_macos_claude_desktop_instances_in_pids(my_uid, &[trailing_pid]);
        finish_macos_fixture(trailing_child);
        assert!(trailing_result.unwrap_err().to_string().contains("ENOENT"));

        let helper = dir
            .path()
            .join("Claude.app/Contents/Frameworks/Claude Helper (UnfinishedRenderer");
        let helper_child = spawn_macos_fixture(&helper);
        let helper_pid = helper_child.id();
        fs::remove_file(helper).unwrap();
        let helper_result = scan_macos_claude_desktop_instances_in_pids(my_uid, &[helper_pid]);
        finish_macos_fixture(helper_child);
        assert!(helper_result
            .unwrap_err()
            .to_string()
            .contains("BSD name prefix is compatible"));

        // Real zombie (SZOMB) controlled child MUST NOT block either scan (independent of host user apps!).
        let mut zombie = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let zombie_pid = zombie.id();
        std::thread::sleep(std::time::Duration::from_millis(80));
        let desktop_ok = scan_macos_claude_desktop_instances_in_pids(my_uid, &[zombie_pid]);
        let cli_ok = scan_macos_claude_cli_pids_in_pids(my_uid, &[zombie_pid]).into_strict_result();
        let _ = zombie.wait();

        assert!(
            desktop_ok.is_ok(),
            "Claude Desktop scan must skip controlled zombie/exited child, got: {desktop_ok:?}"
        );
        assert!(
            cli_ok.is_ok(),
            "Claude CLI scan must skip controlled zombie/exited child, got: {cli_ok:?}"
        );
    }
}
