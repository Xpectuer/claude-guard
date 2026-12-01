use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value};
use thiserror::Error;

use crate::fs_guard::{
    self, ensure_verified_dir_chain, open_verified_regular_file, verify_existing_dir_chain,
    write_verified_private_file_atomic, TrustChainPolicy,
};
use crate::{os_proc, user_storage};

pub const CLAUDE_WEB_URL: &str = "https://claude.ai";
const MAX_CHROME_JSON_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ChromeLaunchError {
    #[error("unable to locate Google Chrome (or Chromium) executable on this system")]
    BrowserNotFound,

    #[error("isolated Chrome profile error on `{path}`: {reason}")]
    ProfileBoundary { path: PathBuf, reason: String },

    #[error("storage error: {0}")]
    Storage(#[from] user_storage::StorageError),

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed launching or managing isolated Chrome: {0}")]
    Process(String),
}

fn ensure_safe_dir(dir: &Path) -> Result<(), ChromeLaunchError> {
    ensure_verified_dir_chain(dir, &TrustChainPolicy::current_user_private()).map_err(|reason| {
        ChromeLaunchError::ProfileBoundary {
            path: dir.to_path_buf(),
            reason,
        }
    })?;
    Ok(())
}

fn verify_existing_ancestors_when_absent(path: &Path) -> Result<(), ChromeLaunchError> {
    let mut cur_opt = path.parent();
    while let Some(cur) = cur_opt {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                verify_existing_dir_chain(cur, &TrustChainPolicy::current_user_private()).map_err(
                    |reason| ChromeLaunchError::ProfileBoundary {
                        path: cur.to_path_buf(),
                        reason,
                    },
                )?;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur_opt = cur.parent();
            }
            Err(source) => {
                return Err(ChromeLaunchError::Io {
                    path: cur.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

fn read_existing_json_object(path: &Path) -> Result<Map<String, Value>, ChromeLaunchError> {
    let normalized = fs_guard::normalize_os_alias_path(path).map_err(|reason| {
        ChromeLaunchError::ProfileBoundary {
            path: path.to_path_buf(),
            reason,
        }
    })?;
    verify_existing_ancestors_when_absent(&normalized)?;

    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ChromeLaunchError::ProfileBoundary {
                    path: path.to_path_buf(),
                    reason: "Chrome profile config file must not be a symlink, FIFO, or directory"
                        .into(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(source) => {
            return Err(ChromeLaunchError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let verified = open_verified_regular_file(&normalized, &TrustChainPolicy::current_user_private())
        .map_err(|reason| ChromeLaunchError::ProfileBoundary {
            path: path.to_path_buf(),
            reason,
        })?;
    let mut raw = Vec::new();
    verified
        .file
        .take((MAX_CHROME_JSON_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|source| ChromeLaunchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if raw.len() > MAX_CHROME_JSON_BYTES {
        return Ok(Map::new());
    }

    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Ok(Map::new()),
    }
}

fn atomic_write_json(path: &Path, obj: &Map<String, Value>) -> Result<(), ChromeLaunchError> {
    let bytes = serde_json::to_vec_pretty(&Value::Object(obj.clone()))
        .map_err(|e| ChromeLaunchError::Process(format!("failed serializing Chrome JSON: {e}")))?;
    write_verified_private_file_atomic(path, &bytes, &TrustChainPolicy::current_user_private())
        .map_err(|reason| ChromeLaunchError::ProfileBoundary {
            path: path.to_path_buf(),
            reason,
        })?;
    Ok(())
}

/// Force-rewrite `Local State` and `Default/Preferences` inside `profile_dir` BEFORE every launch:
/// - `dns_over_https.mode = "off"`
/// - `dns_over_https.templates = ""`
/// - Removes any profile-level `proxy` overrides from `Default/Preferences`.
pub fn prepare_isolated_chrome_profile(profile_dir: &Path) -> Result<(), ChromeLaunchError> {
    ensure_safe_dir(profile_dir)?;
    let default_dir = profile_dir.join("Default");
    ensure_safe_dir(&default_dir)?;

    let doh_settings = serde_json::json!({
        "mode": "off",
        "templates": ""
    });

    let local_state_path = profile_dir.join("Local State");
    let mut local_state = read_existing_json_object(&local_state_path)?;
    local_state.insert("dns_over_https".to_string(), doh_settings.clone());
    atomic_write_json(&local_state_path, &local_state)?;

    let prefs_path = default_dir.join("Preferences");
    let mut prefs = read_existing_json_object(&prefs_path)?;
    prefs.insert("dns_over_https".to_string(), doh_settings);
    prefs.remove("proxy");
    atomic_write_json(&prefs_path, &prefs)?;

    Ok(())
}

/// Build the mandatory zero-proxy, QUIC-disabled launch arguments for isolated Chrome.
///
/// Guarantees:
/// - Includes `--user-data-dir=<profile>`, `--no-proxy-server`, `--disable-quic`, `--no-first-run`, `https://claude.ai`
/// - NEVER passes `--proxy-server`
pub fn build_isolated_chrome_args(profile_dir: &Path) -> Vec<String> {
    vec![
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-proxy-server".to_string(),
        "--disable-quic".to_string(),
        "--no-first-run".to_string(),
        CLAUDE_WEB_URL.to_string(),
    ]
}

/// Candidate Chrome/Chromium executable paths for the current OS.
pub fn candidate_chrome_paths() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ));
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(
                home.join("Applications")
                    .join("Google Chrome.app")
                    .join("Contents")
                    .join("MacOS")
                    .join("Google Chrome"),
            );
            candidates.push(
                home.join("Applications")
                    .join("Chromium.app")
                    .join("Contents")
                    .join("MacOS")
                    .join("Chromium"),
            );
        }
        candidates.push(PathBuf::from(
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ));
    }
    #[cfg(windows)]
    {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var).map(PathBuf::from) {
                candidates.push(
                    base.join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                );
            }
        }
        for var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(var).map(PathBuf::from) {
                candidates.push(
                    base.join("Microsoft")
                        .join("Edge")
                        .join("Application")
                        .join("msedge.exe"),
                );
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for path in [
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
        ] {
            candidates.push(PathBuf::from(path));
        }
    }
    candidates
}

pub fn discover_chrome_executable() -> Result<PathBuf, ChromeLaunchError> {
    for candidate in candidate_chrome_paths() {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(ChromeLaunchError::BrowserNotFound)
}

/// Outcome of launching or reusing isolated Chrome cleanly under managed governance (P2-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromeLaunchOutcome {
    pub spawned_pid: u32,
    pub terminated_unmanaged_pids: Vec<u32>,
    pub active_managed_pids: Vec<u32>,
}

/// Launch isolated Chrome pointing at `https://claude.ai` with zero proxy env vars and forced DoH off.
pub fn launch_isolated_chrome() -> Result<u32, ChromeLaunchError> {
    Ok(launch_isolated_chrome_managed(&[])?.spawned_pid)
}

/// Governance-aware launch: terminate any unmanaged/pre-existing isolated Chrome instances
/// for this profile FIRST (so no stale-config browser absorbs the URL or overwrites prefs),
/// then force-reset `Local State` / `Default/Preferences`, launch Chrome, and return managed PIDs.
pub fn launch_isolated_chrome_managed(
    known_managed_pids: &[u32],
) -> Result<ChromeLaunchOutcome, ChromeLaunchError> {
    let profile_dir = user_storage::isolated_chrome_profile_dir()?;
    let browser_exe = discover_chrome_executable()?;
    launch_isolated_chrome_managed_with(&browser_exe, &profile_dir, known_managed_pids)
}

/// Identify pre-existing/unmanaged isolated Chrome PIDs that are running against this profile
/// outside the current session's `known_managed_pids` (used by P2-3 launch governance).
pub fn classify_unmanaged_chrome_pids(
    detected_pids: &[u32],
    known_managed_pids: &[u32],
) -> Vec<u32> {
    detected_pids
        .iter()
        .copied()
        .filter(|pid| *pid != 0 && !known_managed_pids.contains(pid))
        .collect()
}

pub fn launch_isolated_chrome_managed_with(
    browser_exe: &Path,
    profile_dir: &Path,
    known_managed_pids: &[u32],
) -> Result<ChromeLaunchOutcome, ChromeLaunchError> {
    ensure_safe_dir(profile_dir)?;
    let existing = detect_isolated_chrome_pids_for_profile(profile_dir)?;
    let unmanaged = classify_unmanaged_chrome_pids(&existing, known_managed_pids);
    let mut terminated_unmanaged_pids = Vec::new();
    if !unmanaged.is_empty() {
        terminated_unmanaged_pids = terminate_specific_isolated_chrome_pids(profile_dir, &unmanaged)?;
    }

    let spawned_pid = launch_isolated_chrome_with(browser_exe, profile_dir)?;

    let mut active_managed_pids: Vec<u32> = existing
        .into_iter()
        .filter(|pid| known_managed_pids.contains(pid))
        .collect();
    if !active_managed_pids.contains(&spawned_pid) {
        active_managed_pids.push(spawned_pid);
    }

    Ok(ChromeLaunchOutcome {
        spawned_pid,
        terminated_unmanaged_pids,
        active_managed_pids,
    })
}

pub fn launch_isolated_chrome_with(
    browser_exe: &Path,
    profile_dir: &Path,
) -> Result<u32, ChromeLaunchError> {
    prepare_isolated_chrome_profile(profile_dir)?;
    let args = build_isolated_chrome_args(profile_dir);

    let mut cmd = Command::new(browser_exe);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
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

    let child = cmd
        .spawn()
        .map_err(|e| ChromeLaunchError::Process(format!("spawn failed: {}", e.kind())))?;
    Ok(child.id())
}

/// Normalize path separators and `.` / empty segments without resolving untrusted symlinks.
fn clean_profile_segments(raw: &str, windows_case_fold: bool) -> Option<Vec<String>> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return None;
    }
    let mut segs = Vec::new();
    for part in trimmed.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        if windows_case_fold {
            segs.push(part.to_ascii_lowercase());
        } else {
            segs.push(part.to_string());
        }
    }
    if segs.is_empty() {
        None
    } else {
        Some(segs)
    }
}

fn is_trusted_chrome_executable_name(exe_path: &str) -> bool {
    let trimmed = exe_path.trim().trim_matches('"');
    let file_name = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        "google chrome"
            | "chromium"
            | "chromium-browser"
            | "google-chrome"
            | "chrome"
            | "chrome.exe"
            | "chromium.exe"
            | "msedge.exe"
    )
}

fn profile_value_matches(raw_val: &str, expected_profile: Option<&Path>, windows_fold: bool) -> bool {
    let Some(actual_segs) = clean_profile_segments(raw_val, windows_fold) else {
        return false;
    };
    if let Some(expected) = expected_profile {
        let mut expected_variants = Vec::new();
        if let Some(segs) = clean_profile_segments(&expected.to_string_lossy(), windows_fold) {
            expected_variants.push(segs);
        }
        if let Ok(norm) = fs_guard::normalize_os_alias_path(expected) {
            if let Some(segs) = clean_profile_segments(&norm.to_string_lossy(), windows_fold) {
                if !expected_variants.contains(&segs) {
                    expected_variants.push(segs);
                }
            }
        }
        expected_variants.contains(&actual_segs)
    } else {
        // Strict suffix component equality: rejects `chrome-profile-backup` or child files!
        if actual_segs.len() < 2 {
            return false;
        }
        let n = actual_segs.len();
        actual_segs[n - 2].eq_ignore_ascii_case("ClaudeGuard")
            && actual_segs[n - 1] == "chrome-profile"
            && if !windows_fold {
                actual_segs[n - 2] == "ClaudeGuard"
            } else {
                true
            }
    }
}

/// Exact browser executable + Chromium argv `--user-data-dir` matching (zero substring false positives).
pub fn browser_argv_matches_isolated_chrome(
    exe_path: &str,
    argv: &[String],
    expected_profile: Option<&Path>,
    windows_case_fold: bool,
) -> bool {
    if !is_trusted_chrome_executable_name(exe_path) {
        return false;
    }
    let mut last_udd: Option<String> = None;
    let mut idx = 0usize;
    while idx < argv.len() {
        let arg = argv[idx].trim();
        if let Some(val) = arg.strip_prefix("--user-data-dir=") {
            last_udd = Some(val.to_string());
        } else if arg == "--user-data-dir" {
            if let Some(next_val) = argv.get(idx + 1) {
                last_udd = Some(next_val.clone());
                idx += 1;
            }
        }
        idx += 1;
    }
    last_udd.is_some_and(|val| profile_value_matches(&val, expected_profile, windows_case_fold))
}

/// Parse a Win32 process command line string following `CommandLineToArgvW` backslash/quote rules.
pub fn parse_windows_command_line(cmdline: &str) -> Vec<String> {
    let chars: Vec<char> = cmdline.chars().collect();
    let mut args = Vec::new();
    let mut i = 0usize;
    let n = chars.len();

    while i < n {
        while i < n && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut current = String::new();
        let mut in_quotes = false;
        while i < n {
            let c = chars[i];
            if !in_quotes && (c == ' ' || c == '\t') {
                break;
            }
            if c == '\\' {
                let mut slashes = 0usize;
                while i < n && chars[i] == '\\' {
                    slashes += 1;
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    for _ in 0..(slashes / 2) {
                        current.push('\\');
                    }
                    if slashes % 2 == 1 {
                        current.push('"');
                        i += 1;
                    } else {
                        // Followed by closing/opening unescaped quote: handle quote rule cleanly.
                        if in_quotes && i + 1 < n && chars[i + 1] == '"' {
                            current.push('"');
                            i += 2;
                        } else {
                            in_quotes = !in_quotes;
                            i += 1;
                        }
                    }
                } else {
                    for _ in 0..slashes {
                        current.push('\\');
                    }
                }
            } else if c == '"' {
                if in_quotes && i + 1 < n && chars[i + 1] == '"' {
                    current.push('"');
                    i += 2;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                }
            } else {
                current.push(c);
                i += 1;
            }
        }
        args.push(current);
    }
    args
}

/// Parse an unquoted Unix `ps -axo pid=,uid=,args=` command string into `(exe_path, flag_tokens)`.
fn split_unix_ps_exe_and_argv(args_raw: &str) -> (String, Vec<String>) {
    let s = args_raw.trim();
    if let Some(pos) = s.find(" -") {
        let exe = s[..pos].trim().to_string();
        let rest = s[pos + 1..].trim();
        let tokens = split_unix_ps_flags(rest);
        (exe, tokens)
    } else {
        (s.to_string(), Vec::new())
    }
}

fn split_unix_ps_flags(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if rest[i..].starts_with(" --") && !cur.is_empty() {
            tokens.push(cur.trim().to_string());
            cur.clear();
            i += 1;
            continue;
        }
        // Also split `--user-data-dir <path>` boundary cleanly when not using `=`
        if cur == "--user-data-dir" && bytes[i] == b' ' {
            tokens.push(cur.clone());
            cur.clear();
            i += 1;
            continue;
        }
        let ch = rest[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }
    if !cur.trim().is_empty() {
        tokens.push(cur.trim().to_string());
    }
    tokens
}

/// Pure Unix `ps -axo pid=,uid=,args=` matcher selecting ONLY isolated Chrome instances launched
/// with `--user-data-dir=<ClaudeGuard/chrome-profile>` (NEVER editors, backups, or daily Chrome!).
pub fn parse_unix_isolated_chrome_pids(
    ps_pid_uid_args: &str,
    allowed_uid: u32,
    profile_dir: Option<&Path>,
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
        let (exe_path, argv) = split_unix_ps_exe_and_argv(args_raw);
        if browser_argv_matches_isolated_chrome(&exe_path, &argv, profile_dir, false) {
            pids.push(pid);
        }
    }
    pids
}

/// Backward-compatible Windows command-line matcher used in tests & scanning.
pub fn win_cmdline_matches_isolated_chrome(
    exe_path: &str,
    cmdline: &str,
    profile_dir: Option<&Path>,
) -> bool {
    let argv = parse_windows_command_line(cmdline);
    let args_slice = if argv.len() > 1 { &argv[1..] } else { &argv[..] };
    browser_argv_matches_isolated_chrome(exe_path, args_slice, profile_dir, true)
}

#[cfg(target_os = "macos")]
fn query_macos_proc_path_and_argv(pid: u32) -> Option<(String, Vec<String>)> {
    const KERN_PROCARGS2: libc::c_int = 49;

    let exe_path = os_proc::query_macos_proc_path(pid)?;
    if !is_trusted_chrome_executable_name(&exe_path) {
        return None;
    }

    let mut mib = [libc::CTL_KERN, KERN_PROCARGS2, pid as libc::c_int];
    let mut size: libc::size_t = 0;
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || !(8..=512 * 1024).contains(&size)
    {
        return None;
    }
    let mut abuf = vec![0u8; size];
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            abuf.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size < 8
    {
        return None;
    }
    let abuf = &abuf[..size];
    let argc = i32::from_ne_bytes(abuf[..4].try_into().ok()?);
    if argc <= 0 {
        return None;
    }
    let mut pos = 4usize;
    while pos < abuf.len() && abuf[pos] != 0 {
        pos += 1;
    }
    while pos < abuf.len() && abuf[pos] == 0 {
        pos += 1;
    }
    let mut argv = Vec::new();
    for _ in 0..argc {
        if pos >= abuf.len() {
            break;
        }
        let start = pos;
        while pos < abuf.len() && abuf[pos] != 0 {
            pos += 1;
        }
        if let Ok(s) = std::str::from_utf8(&abuf[start..pos]) {
            argv.push(s.to_string());
        }
        pos += 1;
    }
    Some((exe_path, argv))
}

#[cfg(windows)]
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WinBrowserProcRow {
    process_id: u32,
    #[serde(default)]
    command_line: Option<String>,
}

#[cfg(windows)]
fn scan_windows_isolated_chrome_candidates(
    profile_dir: &Path,
) -> Result<Vec<(u32, String)>, ChromeLaunchError> {
    let (my_sid, my_session) =
        os_proc::current_windows_sid_and_session().map_err(ChromeLaunchError::Process)?;
    let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
              $rows = @(Get-CimInstance Win32_Process -Filter \"Name='chrome.exe' OR Name='chromium.exe' OR Name='msedge.exe'\" | \
              Select-Object ProcessId, CommandLine); \
              $rows | ConvertTo-Json -Compress";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ChromeLaunchError::Process(format!("failed running Windows Chrome scan: {e}")))?;
    if !out.status.success() {
        return Err(ChromeLaunchError::Process(format!(
            "Windows Chrome process scan failed with status {}",
            out.status
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let rows: Vec<WinBrowserProcRow> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| {
            ChromeLaunchError::Process(format!("malformed Windows Chrome scan JSON: {e}"))
        })?
    } else {
        let one: WinBrowserProcRow = serde_json::from_str(trimmed).map_err(|e| {
            ChromeLaunchError::Process(format!("malformed Windows Chrome scan JSON row: {e}"))
        })?;
        vec![one]
    };

    let mut matched = Vec::new();
    for row in rows {
        let pid = row.process_id;
        if pid == 0 || pid == std::process::id() {
            continue;
        }
        let Some(ref cmdline) = row.command_line else {
            continue;
        };
        let Some(live_image) =
            os_proc::inspect_windows_process_if_same_session(pid, &my_sid, my_session)
        else {
            continue;
        };
        if !is_trusted_chrome_executable_name(&live_image) {
            continue;
        }
        if win_cmdline_matches_isolated_chrome(&live_image, cmdline, Some(profile_dir)) {
            matched.push((pid, cmdline.clone()));
        }
    }
    Ok(matched)
}

/// Detect PIDs of currently running isolated Chrome processes using the default profile
/// (never matches daily Chrome, editors, or arbitrary flags). Fails closed on scan error!
pub fn detect_isolated_chrome_pids() -> Result<Vec<u32>, ChromeLaunchError> {
    let profile = user_storage::isolated_chrome_profile_dir()?;
    detect_isolated_chrome_pids_for_profile(&profile)
}

pub fn detect_isolated_chrome_pids_for_profile(
    profile_dir: &Path,
) -> Result<Vec<u32>, ChromeLaunchError> {
    #[cfg(target_os = "macos")]
    {
        let my_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();
        let all_pids = os_proc::list_macos_all_pids().map_err(ChromeLaunchError::Process)?;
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
            let Some((exe_path, argv)) = query_macos_proc_path_and_argv(pid) else {
                continue;
            };
            if browser_argv_matches_isolated_chrome(&exe_path, &argv, Some(profile_dir), false) {
                matched.push(pid);
            }
        }
        Ok(matched)
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let self_pid = std::process::id();
        let entries = fs::read_dir("/proc").map_err(|source| ChromeLaunchError::Io {
            path: PathBuf::from("/proc"),
            source,
        })?;
        let mut matched = Vec::new();
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == 0 || pid == self_pid {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(meta) = fs::metadata(&proc_dir) else {
                continue;
            };
            if meta.uid() != my_uid {
                continue;
            }
            let Ok(exe) = fs::read_link(proc_dir.join("exe")) else {
                continue;
            };
            let exe_str = exe.to_string_lossy();
            if !is_trusted_chrome_executable_name(&exe_str) {
                continue;
            }
            let Ok(raw_cmd) = fs::read(proc_dir.join("cmdline")) else {
                continue;
            };
            let argv: Vec<String> = raw_cmd
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok().map(|v| v.to_string()))
                .collect();
            if browser_argv_matches_isolated_chrome(&exe_str, &argv, Some(profile_dir), false) {
                matched.push(pid);
            }
        }
        Ok(matched)
    }

    #[cfg(windows)]
    {
        let rows = scan_windows_isolated_chrome_candidates(profile_dir)?;
        Ok(rows.into_iter().map(|(pid, _)| pid).collect())
    }
}

/// Gracefully terminate ONLY isolated Chrome instances (never daily Chrome!), re-verifying
/// live OS identity right before signaling and confirming actual process exit.
pub fn terminate_isolated_chrome_instances() -> Result<Vec<u32>, ChromeLaunchError> {
    let profile = user_storage::isolated_chrome_profile_dir()?;
    let pids = detect_isolated_chrome_pids_for_profile(&profile)?;
    terminate_specific_isolated_chrome_pids(&profile, &pids)
}

fn terminate_specific_isolated_chrome_pids(
    profile_dir: &Path,
    target_pids: &[u32],
) -> Result<Vec<u32>, ChromeLaunchError> {
    if target_pids.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    {
        let mut terminated = Vec::new();
        for &pid in target_pids {
            os_proc::terminate_verified_unix_pid(pid, |p| {
                #[cfg(target_os = "macos")]
                {
                    let Some((exe_path, argv)) = query_macos_proc_path_and_argv(p) else {
                        return Ok(true);
                    };
                    Ok(browser_argv_matches_isolated_chrome(
                        &exe_path,
                        &argv,
                        Some(profile_dir),
                        false,
                    ))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (p, profile_dir);
                    Ok(true)
                }
            })
            .map_err(ChromeLaunchError::Process)?;
            terminated.push(pid);
        }
        Ok(terminated)
    }

    #[cfg(windows)]
    {
        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ChromeLaunchError::Process)?;
        let live_candidates = scan_windows_isolated_chrome_candidates(profile_dir)?;
        let mut terminated = Vec::new();

        for &pid in target_pids {
            let Some((_, ref cmdline)) = live_candidates.iter().find(|(p, _)| *p == pid) else {
                terminated.push(pid);
                continue;
            };
            os_proc::terminate_verified_windows_process(pid, &my_sid, my_session, |image| {
                if !is_trusted_chrome_executable_name(image)
                    || !win_cmdline_matches_isolated_chrome(image, cmdline, Some(profile_dir))
                {
                    return Err(format!(
                        "isolated Chrome pid {pid} image/cmdline drifted before termination"
                    ));
                }
                Ok(())
            })
            .map_err(ChromeLaunchError::Process)?;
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
    fn prelaunch_always_resets_tampered_doh_and_proxy_and_builds_required_args() {
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("chrome-profile");
        let default_dir = profile.join("Default");
        fs::create_dir_all(&default_dir).unwrap();

        // Simulate user having re-enabled DoH ("secure") and set custom proxy overrides!
        fs::write(
            profile.join("Local State"),
            serde_json::to_string_pretty(&serde_json::json!({
                "dns_over_https": {
                    "mode": "secure",
                    "templates": "https://dns.google/dns-query"
                },
                "user_experience_metrics": { "reporting_enabled": false }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            default_dir.join("Preferences"),
            serde_json::to_string_pretty(&serde_json::json!({
                "dns_over_https": {
                    "mode": "automatic",
                    "templates": "https://cloudflare-dns.com/dns-query"
                },
                "proxy": {
                    "mode": "fixed_servers",
                    "server": "127.0.0.1:7890"
                },
                "browser": { "has_seen_welcome_page": true }
            }))
            .unwrap(),
        )
        .unwrap();

        prepare_isolated_chrome_profile(&profile).unwrap();

        let local_state: Value =
            serde_json::from_str(&fs::read_to_string(profile.join("Local State")).unwrap())
                .unwrap();
        assert_eq!(local_state["dns_over_https"]["mode"], "off");
        assert_eq!(local_state["dns_over_https"]["templates"], "");
        assert_eq!(
            local_state["user_experience_metrics"]["reporting_enabled"],
            false
        );

        let prefs: Value =
            serde_json::from_str(&fs::read_to_string(default_dir.join("Preferences")).unwrap())
                .unwrap();
        assert_eq!(prefs["dns_over_https"]["mode"], "off");
        assert_eq!(prefs["dns_over_https"]["templates"], "");
        assert!(prefs.get("proxy").is_none());
        assert_eq!(prefs["browser"]["has_seen_welcome_page"], true);

        let args = build_isolated_chrome_args(&profile);
        assert!(args.contains(&format!("--user-data-dir={}", profile.display())));
        assert!(args.contains(&"--no-proxy-server".to_string()));
        assert!(args.contains(&"--disable-quic".to_string()));
        assert!(args.contains(&"--no-first-run".to_string()));
        assert!(args.contains(&CLAUDE_WEB_URL.to_string()));
        assert!(!args.iter().any(|a| a.starts_with("--proxy-server")));
    }

    #[test]
    fn isolated_chrome_process_matcher_never_hits_daily_chrome_or_lookalikes() {
        let ps = "\
  101   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/Google/Chrome
  102   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile --no-proxy-server --disable-quic
  103   502 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/bob/Library/Application Support/ClaudeGuard/chrome-profile
  104   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile-backup --no-proxy-server
  105   501 /usr/bin/vim /Users/alice/Library/Application Support/ClaudeGuard/chrome-profile/Preferences
  106   501 /Applications/Visual Studio Code.app/Contents/MacOS/Electron --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile
  107   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --disk-cache-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile https://example.com
  108   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir /Users/alice/Library/Application Support/ClaudeGuard/chrome-profile --no-proxy-server
  109   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome file:///Users/alice/Library/Application Support/ClaudeGuard/chrome-profile/Preferences
";
        let matched = parse_unix_isolated_chrome_pids(ps, 501, None, 9999);
        assert_eq!(matched, vec![102, 108]);
    }

    #[test]
    fn windows_cmdline_parser_and_exact_profile_matcher() {
        let profile = Path::new(r"C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile");

        // Exact match with quoted --user-data-dir
        assert!(win_cmdline_matches_isolated_chrome(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" "--user-data-dir=C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile" --no-proxy-server"#,
            Some(profile),
        ));

        // Negative: `-backup` suffix must NOT match
        assert!(!win_cmdline_matches_isolated_chrome(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" "--user-data-dir=C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile-backup""#,
            Some(profile),
        ));

        // Negative: non-browser editor opening file inside profile dir must NOT match
        assert!(!win_cmdline_matches_isolated_chrome(
            r"C:\Program Files\Microsoft VS Code\Code.exe",
            r#""C:\Program Files\Microsoft VS Code\Code.exe" "C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile\Preferences""#,
            Some(profile),
        ));

        // Negative: Chrome opening profile file without `--user-data-dir` flag must NOT match
        assert!(!win_cmdline_matches_isolated_chrome(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --disk-cache-dir=C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile"#,
            Some(profile),
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_profile_ancestors_and_config_files() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let real_parent = dir.path().join("real-parent");
        fs::create_dir(&real_parent).unwrap();
        let sym_parent = dir.path().join("sym-parent");
        symlink(&real_parent, &sym_parent).unwrap();

        let err = prepare_isolated_chrome_profile(&sym_parent.join("chrome-profile")).unwrap_err();
        assert!(matches!(err, ChromeLaunchError::ProfileBoundary { .. }));
    }

    #[test]
    fn unmanaged_chrome_governance_separates_managed_from_preexisting_pids() {
        let unmanaged = classify_unmanaged_chrome_pids(&[101, 202, 303], &[202]);
        assert_eq!(unmanaged, vec![101, 303]);
    }
}
