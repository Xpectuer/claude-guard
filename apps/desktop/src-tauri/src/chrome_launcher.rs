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

    #[error("{0}")]
    Scan(String),
}

fn ensure_safe_dir(dir: &Path) -> Result<(), ChromeLaunchError> {
    ensure_verified_dir_chain(dir, &TrustChainPolicy::current_user_private()).map_err(
        |reason| ChromeLaunchError::ProfileBoundary {
            path: dir.to_path_buf(),
            reason,
        },
    )?;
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

    let verified =
        open_verified_regular_file(&normalized, &TrustChainPolicy::current_user_private())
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

/// Outcome of launching or reusing isolated Chrome cleanly under managed governance (P2-3 / R2 P2-C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromeLaunchOutcome {
    pub spawned_pid: u32,
    pub terminated_unmanaged: Vec<os_proc::ProcInstanceId>,
    pub active_managed: Vec<os_proc::ProcInstanceId>,
}

/// Launch isolated Chrome pointing at `https://claude.ai` with zero proxy env vars and forced DoH off.
pub fn launch_isolated_chrome() -> Result<u32, ChromeLaunchError> {
    Ok(launch_isolated_chrome_managed(&[])?.spawned_pid)
}

/// Governance-aware launch: terminate any unmanaged/pre-existing isolated Chrome instances
/// Launch isolated Chrome using an explicit pre-spawn verification closure executed strictly AFTER
/// unmanaged Chrome cleanup, post-cleanup rescan, and DoH/proxy profile preparation, immediately
/// before `Command::spawn`.
pub fn launch_isolated_chrome_managed(
    known_managed: &[os_proc::ProcInstanceId],
) -> Result<ChromeLaunchOutcome, ChromeLaunchError> {
    launch_isolated_chrome_managed_gated(known_managed, || Ok(()))
}

pub fn launch_isolated_chrome_managed_gated<FGate>(
    known_managed: &[os_proc::ProcInstanceId],
    pre_spawn_verify: FGate,
) -> Result<ChromeLaunchOutcome, ChromeLaunchError>
where
    FGate: FnMut() -> Result<(), String>,
{
    let profile_dir = user_storage::isolated_chrome_profile_dir()?;
    let browser_exe = discover_chrome_executable()?;
    launch_isolated_chrome_managed_with_gate(
        &browser_exe,
        &profile_dir,
        known_managed,
        pre_spawn_verify,
    )
}

/// Identify pre-existing/unmanaged isolated Chrome instances running outside the current
/// session's `(pid, start_stamp)` tracked set (catches PID reuse cleanly!).
pub fn classify_unmanaged_chrome_instances(
    detected: &[os_proc::ProcInstanceId],
    known_managed: &[os_proc::ProcInstanceId],
) -> Vec<os_proc::ProcInstanceId> {
    detected
        .iter()
        .filter(|inst| inst.pid != 0 && !known_managed.contains(inst))
        .cloned()
        .collect()
}

pub fn launch_isolated_chrome_managed_with(
    browser_exe: &Path,
    profile_dir: &Path,
    known_managed: &[os_proc::ProcInstanceId],
) -> Result<ChromeLaunchOutcome, ChromeLaunchError> {
    launch_isolated_chrome_managed_with_gate(browser_exe, profile_dir, known_managed, || Ok(()))
}

pub fn launch_isolated_chrome_managed_with_gate<FGate>(
    browser_exe: &Path,
    profile_dir: &Path,
    known_managed: &[os_proc::ProcInstanceId],
    pre_spawn_verify: FGate,
) -> Result<ChromeLaunchOutcome, ChromeLaunchError>
where
    FGate: FnMut() -> Result<(), String>,
{
    launch_isolated_chrome_managed_with_gate_and_scanner(
        browser_exe,
        profile_dir,
        known_managed,
        pre_spawn_verify,
        detect_isolated_chrome_instances_for_profile,
    )
}

fn launch_isolated_chrome_managed_with_gate_and_scanner<FGate, FDetect>(
    browser_exe: &Path,
    profile_dir: &Path,
    known_managed: &[os_proc::ProcInstanceId],
    mut pre_spawn_verify: FGate,
    mut detect_instances: FDetect,
) -> Result<ChromeLaunchOutcome, ChromeLaunchError>
where
    FGate: FnMut() -> Result<(), String>,
    FDetect: FnMut(&Path) -> Result<Vec<os_proc::ProcInstanceId>, ChromeLaunchError>,
{
    ensure_safe_dir(profile_dir)?;
    let existing = detect_instances(profile_dir)?;
    let unmanaged = classify_unmanaged_chrome_instances(&existing, known_managed);
    let mut terminated_unmanaged = Vec::new();
    if !unmanaged.is_empty() {
        terminated_unmanaged =
            terminate_specific_isolated_chrome_instances(profile_dir, &unmanaged)?;
        // R2 P2-C: Rescan after cleanup to prove no unmanaged/reused Chrome instance still holds profile.
        let post_clean = detect_instances(profile_dir)?;
        let still_unmanaged = classify_unmanaged_chrome_instances(&post_clean, known_managed);
        if !still_unmanaged.is_empty() {
            return Err(ChromeLaunchError::Process(format!(
                "isolated Chrome cleanup incomplete; unmanaged instances still active: {still_unmanaged:?}"
            )));
        }
    }

    // R3 P2-2: Reset DoH / proxy preferences BEFORE running final live readiness/clean check & spawn.
    prepare_isolated_chrome_profile(profile_dir)?;
    pre_spawn_verify().map_err(ChromeLaunchError::Process)?;

    let mut child = spawn_isolated_chrome_prepared(browser_exe, profile_dir)?;
    let spawned_pid = child.id();

    for _ in 0..5 {
        if !matches!(child.try_wait(), Ok(None)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }

    let mut active_managed: Vec<os_proc::ProcInstanceId> = existing
        .into_iter()
        .filter(|inst| known_managed.contains(inst))
        .collect();

    match child.try_wait() {
        Ok(Some(exit_status)) => {
            if !exit_status.success() {
                return Err(ChromeLaunchError::Process(format!(
                    "isolated Chrome exited immediately with status {exit_status}"
                )));
            }
            // Browser handed off tab/window to an already-running managed Chrome instance: verify
            // at least one known managed instance is STILL live holding this profile!
            let live_after = detect_instances(profile_dir)?;
            let live_known: Vec<os_proc::ProcInstanceId> = live_after
                .into_iter()
                .filter(|inst| known_managed.contains(inst))
                .collect();
            if live_known.is_empty() {
                return Err(ChromeLaunchError::Process(
                    "isolated Chrome exited without any active verified managed profile instance"
                        .into(),
                ));
            }
            active_managed = live_known;
        }
        Ok(None) => {
            if let Some(new_inst) = os_proc::capture_proc_instance_id(spawned_pid) {
                if !active_managed.contains(&new_inst) {
                    active_managed.push(new_inst);
                }
            }
        }
        Err(e) => {
            return Err(ChromeLaunchError::Process(format!(
                "failed checking spawned Chrome status: {e}"
            )));
        }
    }

    Ok(ChromeLaunchOutcome {
        spawned_pid,
        terminated_unmanaged,
        active_managed,
    })
}

fn spawn_isolated_chrome_prepared(
    browser_exe: &Path,
    profile_dir: &Path,
) -> Result<std::process::Child, ChromeLaunchError> {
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

    cmd.spawn()
        .map_err(|e| ChromeLaunchError::Process(format!("spawn failed: {}", e.kind())))
}

pub fn launch_isolated_chrome_with(
    browser_exe: &Path,
    profile_dir: &Path,
) -> Result<u32, ChromeLaunchError> {
    prepare_isolated_chrome_profile(profile_dir)?;
    let child = spawn_isolated_chrome_prepared(browser_exe, profile_dir)?;
    Ok(child.id())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedProfilePath {
    is_absolute: bool,
    segments: Vec<String>,
}

fn is_windows_absolute_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return true;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Normalize path segments strictly per platform WITHOUT trimming whitespace/quotes from Unix argv
/// values and preserving absolute vs relative distinction (R3 P1-1):
/// - Unix/macOS: NEVER `.trim()` or strip quotes; ONLY `/` separates components; `is_absolute = raw.starts_with('/')`.
/// - Windows: `/` and `\` separate components, case-folded ASCII; `is_absolute` distinguishes UNC/drive-root paths from relative ones.
fn clean_profile_segments(raw: &str, is_windows: bool) -> Option<NormalizedProfilePath> {
    if raw.is_empty() {
        return None;
    }
    let effective = if is_windows {
        let stripped = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
            &raw[1..raw.len() - 1]
        } else {
            raw
        };
        if stripped.is_empty() {
            return None;
        }
        stripped
    } else {
        raw
    };

    let is_absolute = if is_windows {
        is_windows_absolute_path(effective)
    } else {
        effective.starts_with('/')
    };

    let mut segs = Vec::new();
    let iter: Box<dyn Iterator<Item = &str>> = if is_windows {
        Box::new(effective.split(['/', '\\']))
    } else {
        Box::new(effective.split('/'))
    };
    for part in iter {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        if is_windows {
            segs.push(part.to_ascii_lowercase());
        } else {
            segs.push(part.to_string());
        }
    }
    if segs.is_empty() {
        None
    } else {
        Some(NormalizedProfilePath {
            is_absolute,
            segments: segs,
        })
    }
}

fn is_trusted_chrome_executable_name(exe_path: &str, is_windows: bool) -> bool {
    let effective = if is_windows {
        exe_path.trim().trim_matches('"')
    } else {
        exe_path
    };
    let file_name = if is_windows {
        effective.rsplit(['/', '\\']).next().unwrap_or("")
    } else {
        effective.rsplit('/').next().unwrap_or("")
    };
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

fn profile_value_matches(raw_val: &str, expected_profile: Option<&Path>, is_windows: bool) -> bool {
    let Some(actual) = clean_profile_segments(raw_val, is_windows) else {
        return false;
    };
    if let Some(expected) = expected_profile {
        let mut expected_variants = Vec::new();
        if let Some(norm_p) = clean_profile_segments(&expected.to_string_lossy(), is_windows) {
            expected_variants.push(norm_p);
        }
        if let Ok(norm) = fs_guard::normalize_os_alias_path(expected) {
            if let Some(norm_p) = clean_profile_segments(&norm.to_string_lossy(), is_windows) {
                if !expected_variants.contains(&norm_p) {
                    expected_variants.push(norm_p);
                }
            }
        }
        expected_variants.contains(&actual)
    } else {
        // Strict absolute path + adjacent component suffix equality; rejects relative paths,
        // `chrome-profile-backup`, trailing-space names, or `ClaudeGuard\chrome-profile` on Unix!
        if !actual.is_absolute || actual.segments.len() < 2 {
            return false;
        }
        let n = actual.segments.len();
        if is_windows {
            actual.segments[n - 2].eq_ignore_ascii_case("ClaudeGuard")
                && actual.segments[n - 1].eq_ignore_ascii_case("chrome-profile")
        } else {
            actual.segments[n - 2] == "ClaudeGuard" && actual.segments[n - 1] == "chrome-profile"
        }
    }
}

/// Exact browser executable + Chromium argv `--user-data-dir` matching (respects `--` terminator,
/// preserves whitespace/quotes on parsed Unix argv tokens, and preserves absolute vs relative paths).
pub fn browser_argv_matches_isolated_chrome(
    exe_path: &str,
    argv: &[String],
    expected_profile: Option<&Path>,
    is_windows: bool,
) -> bool {
    if !is_trusted_chrome_executable_name(exe_path, is_windows) {
        return false;
    }
    let mut last_udd: Option<String> = None;
    let mut idx = 0usize;
    while idx < argv.len() {
        let arg = argv[idx].as_str();
        if arg == "--" {
            // Stop parsing options after POSIX/Chromium `--` option terminator.
            break;
        }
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
    last_udd.is_some_and(|val| profile_value_matches(&val, expected_profile, is_windows))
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
    let args_slice = if argv.len() > 1 {
        &argv[1..]
    } else {
        &argv[..]
    };
    browser_argv_matches_isolated_chrome(exe_path, args_slice, profile_dir, true)
}

pub use crate::os_proc::parse_kern_procargs2_buffer;

#[cfg(target_os = "macos")]
fn query_macos_chrome_path_and_argv(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<os_proc::ProcInspectStatus<(String, Vec<String>)>, String> {
    let exe_path = match os_proc::query_macos_proc_path_checked(pid, expected_uid, prior_stamp)? {
        os_proc::ProcInspectStatus::Gone => return Ok(os_proc::ProcInspectStatus::Gone),
        os_proc::ProcInspectStatus::ForeignOrNonTarget => {
            return Ok(os_proc::ProcInspectStatus::ForeignOrNonTarget);
        }
        os_proc::ProcInspectStatus::Alive(p) => p,
    };

    query_macos_chrome_argv_for_path(pid, expected_uid, prior_stamp, exe_path)
}

#[cfg(target_os = "macos")]
fn query_macos_chrome_argv_for_path(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
    exe_path: String,
) -> Result<os_proc::ProcInspectStatus<(String, Vec<String>)>, String> {
    if !is_trusted_chrome_executable_name(&exe_path, false) {
        return Ok(os_proc::ProcInspectStatus::ForeignOrNonTarget);
    }

    match os_proc::query_macos_kern_procargs2_argv_checked(pid, expected_uid, prior_stamp)? {
        os_proc::ProcInspectStatus::Gone => Ok(os_proc::ProcInspectStatus::Gone),
        os_proc::ProcInspectStatus::ForeignOrNonTarget => {
            Ok(os_proc::ProcInspectStatus::ForeignOrNonTarget)
        }
        os_proc::ProcInspectStatus::Alive(argv) => {
            Ok(os_proc::ProcInspectStatus::Alive((exe_path, argv)))
        }
    }
}

#[cfg(windows)]
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WinBrowserProcRow {
    process_id: u32,
    #[serde(default)]
    session_id: Option<u32>,
    #[serde(default)]
    creation_file_time: Option<i64>,
    #[serde(default)]
    command_line: Option<String>,
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct WinChromeCandidate {
    instance: os_proc::ProcInstanceId,
    creation_filetime: u64,
    cmdline: String,
}

#[cfg(windows)]
fn scan_windows_isolated_chrome_candidates(
    profile_dir: &Path,
) -> Result<Vec<WinChromeCandidate>, ChromeLaunchError> {
    let (my_sid, my_session) =
        os_proc::current_windows_sid_and_session().map_err(ChromeLaunchError::Scan)?;
    let ps = "$ErrorActionPreference = 'Stop'; \
              [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
              $rows = @(Get-CimInstance Win32_Process -Filter \"Name='chrome.exe' OR Name='chromium.exe' OR Name='msedge.exe'\" | \
              Select-Object ProcessId, SessionId, CommandLine, @{Name='CreationFileTime';Expression={ if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { $null } }}); \
              $rows | ConvertTo-Json -Compress";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ChromeLaunchError::Scan(format!("failed running Windows Chrome scan: {e}")))?;
    if !out.status.success() {
        return Err(ChromeLaunchError::Scan(format!(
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
            ChromeLaunchError::Scan(format!("malformed Windows Chrome scan JSON: {e}"))
        })?
    } else {
        let one: WinBrowserProcRow = serde_json::from_str(trimmed).map_err(|e| {
            ChromeLaunchError::Scan(format!("malformed Windows Chrome scan JSON row: {e}"))
        })?;
        vec![one]
    };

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
        .map_err(ChromeLaunchError::Scan)?
        {
            os_proc::ProcInspectStatus::Gone | os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                continue;
            }
            os_proc::ProcInspectStatus::Alive(d) => d,
        };

        // Fail closed if an active same-user/same-session Chrome row lacks CommandLine or CreationFileTime.
        let Some(ref cmdline) = row.command_line else {
            return Err(ChromeLaunchError::Scan(format!(
                "active Windows browser candidate pid {pid} is missing CommandLine metadata (fail-closed)"
            )));
        };
        if row.creation_file_time.is_none() {
            return Err(ChromeLaunchError::Scan(format!(
                "active Windows browser candidate pid {pid} is missing CreationFileTime metadata (fail-closed)"
            )));
        }

        if !is_trusted_chrome_executable_name(&details.image_path, true) {
            continue;
        }
        if win_cmdline_matches_isolated_chrome(&details.image_path, cmdline, Some(profile_dir)) {
            matched.push(WinChromeCandidate {
                instance: os_proc::ProcInstanceId {
                    pid,
                    start_stamp: details.creation_filetime.to_string(),
                },
                creation_filetime: details.creation_filetime,
                cmdline: cmdline.clone(),
            });
        }
    }
    Ok(matched)
}

#[cfg(target_os = "macos")]
fn scan_macos_isolated_chrome_instances_in_pids(
    profile_dir: &Path,
    my_uid: u32,
    pids: &[u32],
) -> Result<Vec<os_proc::ProcInstanceId>, ChromeLaunchError> {
    let self_pid = std::process::id();
    let mut matched = Vec::new();
    for &pid in pids {
        if pid == 0 || pid == self_pid {
            continue;
        }
        let (start_stamp, (exe_path, argv)) = match os_proc::inspect_macos_named_instance(
            pid,
            my_uid,
            |name| {
                // An unreadable renderer path cannot rule out an isolated Chrome instance.
                is_trusted_chrome_executable_name(name, false)
                    || name.eq_ignore_ascii_case("Google Chrome Helper (Renderer)")
            },
            |_| false,
            |path, stamp| query_macos_chrome_argv_for_path(pid, my_uid, stamp, path),
        )
        .map_err(ChromeLaunchError::Scan)?
        {
            os_proc::ProcInspectStatus::Gone | os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                continue;
            }
            os_proc::ProcInspectStatus::Alive(v) => v,
        };
        let flags = argv.get(1..).unwrap_or(&[]);
        if browser_argv_matches_isolated_chrome(&exe_path, flags, Some(profile_dir), false) {
            matched.push(os_proc::ProcInstanceId { pid, start_stamp });
        }
    }
    Ok(matched)
}

/// Detect `(pid, start_stamp)` instances of running isolated Chrome processes using `profile_dir`.
pub fn detect_isolated_chrome_instances_for_profile(
    profile_dir: &Path,
) -> Result<Vec<os_proc::ProcInstanceId>, ChromeLaunchError> {
    #[cfg(target_os = "macos")]
    {
        let my_uid = unsafe { libc::geteuid() };
        let uid_pids = os_proc::list_macos_uid_pids(my_uid).map_err(ChromeLaunchError::Scan)?;
        scan_macos_isolated_chrome_instances_in_pids(profile_dir, my_uid, &uid_pids)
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
            let meta = match fs::metadata(&proc_dir) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(ChromeLaunchError::Io {
                        path: proc_dir,
                        source,
                    });
                }
            };
            if meta.uid() != my_uid {
                continue;
            }
            let start_stamp =
                match os_proc::query_linux_proc_starttime(pid).map_err(ChromeLaunchError::Scan)? {
                    os_proc::ProcInspectStatus::Gone
                    | os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                        continue;
                    }
                    os_proc::ProcInspectStatus::Alive(s) => s,
                };
            let exe = match fs::read_link(proc_dir.join("exe")) {
                Ok(e) => e,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue;
                }
                Err(source) => {
                    return Err(ChromeLaunchError::Io {
                        path: proc_dir.join("exe"),
                        source,
                    });
                }
            };
            let exe_str = exe.to_string_lossy();
            if !is_trusted_chrome_executable_name(&exe_str, false) {
                continue;
            }
            let raw_cmd = match fs::read(proc_dir.join("cmdline")) {
                Ok(b) => b,
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue;
                }
                Err(source) => {
                    return Err(ChromeLaunchError::Io {
                        path: proc_dir.join("cmdline"),
                        source,
                    });
                }
            };
            let mut argv = Vec::new();
            for chunk in raw_cmd.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                let s = std::str::from_utf8(chunk).map_err(|_| {
                    ChromeLaunchError::Scan(format!(
                        "/proc/{pid}/cmdline contains non-UTF-8 argument"
                    ))
                })?;
                argv.push(s.to_string());
            }
            let flags = argv.get(1..).unwrap_or(&[]);
            if browser_argv_matches_isolated_chrome(&exe_str, flags, Some(profile_dir), false) {
                matched.push(os_proc::ProcInstanceId { pid, start_stamp });
            }
        }
        Ok(matched)
    }

    #[cfg(windows)]
    {
        let rows = scan_windows_isolated_chrome_candidates(profile_dir)?;
        Ok(rows.into_iter().map(|r| r.instance).collect())
    }
}

/// Detect PIDs of currently running isolated Chrome processes using the default profile.
pub fn detect_isolated_chrome_pids() -> Result<Vec<u32>, ChromeLaunchError> {
    let profile = user_storage::isolated_chrome_profile_dir()?;
    detect_isolated_chrome_pids_for_profile(&profile)
}

pub fn detect_isolated_chrome_pids_for_profile(
    profile_dir: &Path,
) -> Result<Vec<u32>, ChromeLaunchError> {
    Ok(detect_isolated_chrome_instances_for_profile(profile_dir)?
        .into_iter()
        .map(|i| i.pid)
        .collect())
}

/// Gracefully terminate ONLY isolated Chrome instances (never daily Chrome!), re-verifying
/// live OS identity `(pid, start_stamp)` + argv right before signaling and confirming exit.
pub fn terminate_isolated_chrome_instances() -> Result<Vec<u32>, ChromeLaunchError> {
    let profile = user_storage::isolated_chrome_profile_dir()?;
    let instances = detect_isolated_chrome_instances_for_profile(&profile)?;
    let terminated = terminate_specific_isolated_chrome_instances(&profile, &instances)?;
    Ok(terminated.into_iter().map(|i| i.pid).collect())
}

fn terminate_specific_isolated_chrome_instances(
    profile_dir: &Path,
    targets: &[os_proc::ProcInstanceId],
) -> Result<Vec<os_proc::ProcInstanceId>, ChromeLaunchError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    {
        let mut terminated = Vec::new();
        for target in targets {
            let expected_stamp = target.start_stamp.clone();
            os_proc::terminate_verified_unix_pid(target.pid, Some(&target.start_stamp), |p| {
                #[cfg(target_os = "macos")]
                {
                    let my_uid = unsafe { libc::geteuid() };
                    match query_macos_chrome_path_and_argv(p, my_uid, &expected_stamp)? {
                        os_proc::ProcInspectStatus::Gone => {
                            Ok(os_proc::VerifyTargetResult::AlreadyExited)
                        }
                        os_proc::ProcInspectStatus::ForeignOrNonTarget => {
                            Ok(os_proc::VerifyTargetResult::Mismatch)
                        }
                        os_proc::ProcInspectStatus::Alive((exe_path, argv)) => {
                            let flags = argv.get(1..).unwrap_or(&[]);
                            if browser_argv_matches_isolated_chrome(
                                &exe_path,
                                flags,
                                Some(profile_dir),
                                false,
                            ) {
                                Ok(os_proc::VerifyTargetResult::Confirmed)
                            } else {
                                Ok(os_proc::VerifyTargetResult::Mismatch)
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (p, profile_dir, &expected_stamp);
                    Ok(os_proc::VerifyTargetResult::Confirmed)
                }
            })
            .map_err(ChromeLaunchError::Process)?;
            terminated.push(target.clone());
        }
        Ok(terminated)
    }

    #[cfg(windows)]
    {
        let (my_sid, my_session) =
            os_proc::current_windows_sid_and_session().map_err(ChromeLaunchError::Process)?;
        let live_candidates = scan_windows_isolated_chrome_candidates(profile_dir)?;
        let mut terminated = Vec::new();

        for target in targets {
            let Some(cand) = live_candidates.iter().find(|c| c.instance == *target) else {
                // Verify target PID did not merely swap to another unverified instance!
                if let os_proc::ProcInspectStatus::Alive(d) =
                    os_proc::inspect_windows_process_strict(
                        target.pid,
                        &my_sid,
                        my_session,
                        Some(my_session),
                        None,
                    )
                    .map_err(ChromeLaunchError::Process)?
                {
                    if d.creation_filetime.to_string() == target.start_stamp {
                        return Err(ChromeLaunchError::Process(format!(
                            "isolated Chrome instance {:?} disappeared from match set while still alive",
                            target
                        )));
                    }
                }
                terminated.push(target.clone());
                continue;
            };
            os_proc::terminate_verified_windows_process(
                target.pid,
                &my_sid,
                my_session,
                Some(cand.creation_filetime),
                |image| {
                    if !is_trusted_chrome_executable_name(image, true)
                        || !win_cmdline_matches_isolated_chrome(
                            image,
                            &cand.cmdline,
                            Some(profile_dir),
                        )
                    {
                        return Err(format!(
                            "isolated Chrome pid {} image/cmdline drifted before termination",
                            target.pid
                        ));
                    }
                    Ok(())
                },
            )
            .map_err(ChromeLaunchError::Process)?;
            terminated.push(target.clone());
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
  110   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome -- --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile
  111   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard\\chrome-profile
";
        let matched = parse_unix_isolated_chrome_pids(ps, 501, None, 9999);
        assert_eq!(matched, vec![102, 108]);
    }

    #[test]
    fn r2_p1_a_chrome_argv_stops_at_option_terminator_and_unix_ignores_backslash() {
        let unix_profile =
            Path::new("/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile");
        let after_terminator = vec![
            "--no-proxy-server".into(),
            "--".into(),
            "--user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile"
                .into(),
        ];
        assert!(!browser_argv_matches_isolated_chrome(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            &after_terminator,
            Some(unix_profile),
            false
        ));

        let backslash_unix = vec![
            r"--user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard\chrome-profile"
                .into(),
        ];
        assert!(!browser_argv_matches_isolated_chrome(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            &backslash_unix,
            Some(unix_profile),
            false
        ));
    }

    #[test]
    fn r2_p1_a_kern_procargs2_rejects_truncation_bad_argc_and_invalid_utf8() {
        // 1. Short buffer
        assert!(parse_kern_procargs2_buffer(&[1, 0, 0]).is_err());

        // 2. Declared argc=2 but only 1 arg present (truncated)
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&2i32.to_ne_bytes());
        trunc.extend_from_slice(b"/bin/chrome\0\0chrome\0");
        assert!(parse_kern_procargs2_buffer(&trunc).is_err());

        // 3. Invalid UTF-8 in argv
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&1i32.to_ne_bytes());
        bad_utf8.extend_from_slice(b"/bin/chrome\0\0\xff\xfe\0");
        assert!(parse_kern_procargs2_buffer(&bad_utf8).is_err());

        // 4. Exact valid buffer
        let mut valid = Vec::new();
        valid.extend_from_slice(&2i32.to_ne_bytes());
        valid.extend_from_slice(b"/bin/chrome\0\0\0chrome\0--no-proxy-server\0");
        assert_eq!(
            parse_kern_procargs2_buffer(&valid).unwrap(),
            vec!["chrome".to_string(), "--no-proxy-server".to_string()]
        );
    }

    #[test]
    fn unmanaged_chrome_governance_detects_pid_reuse_by_start_stamp() {
        let managed = vec![os_proc::ProcInstanceId {
            pid: 202,
            start_stamp: "1000:50".into(),
        }];
        let detected = vec![
            os_proc::ProcInstanceId {
                pid: 202,
                start_stamp: "1000:50".into(),
            },
            os_proc::ProcInstanceId {
                pid: 202,
                start_stamp: "2000:99".into(), // Same PID, different start timestamp -> unmanaged!
            },
            os_proc::ProcInstanceId {
                pid: 303,
                start_stamp: "1001:0".into(),
            },
        ];
        let unmanaged = classify_unmanaged_chrome_instances(&detected, &managed);
        assert_eq!(
            unmanaged,
            vec![
                os_proc::ProcInstanceId {
                    pid: 202,
                    start_stamp: "2000:99".into(),
                },
                os_proc::ProcInstanceId {
                    pid: 303,
                    start_stamp: "1001:0".into(),
                },
            ]
        );
    }

    #[test]
    fn windows_cmdline_parser_and_exact_profile_matcher() {
        let exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let cmd = r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --user-data-dir="C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile" --no-first-run -- https://claude.ai"#;
        let argv = parse_windows_command_line(cmd);
        assert_eq!(
            argv,
            vec![
                exe,
                r"--user-data-dir=C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile",
                "--no-first-run",
                "--",
                "https://claude.ai",
            ]
        );
        let expected_win = Path::new(r"C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile");
        assert!(win_cmdline_matches_isolated_chrome(
            exe,
            cmd,
            Some(expected_win)
        ));
        assert!(!win_cmdline_matches_isolated_chrome(
            exe,
            cmd,
            Some(Path::new(
                r"C:\Users\Alice\AppData\Local\ClaudeGuard\chrome-profile-2"
            ))
        ));

        // Options appearing after `--` must be treated as positional operands, never `--user-data-dir`.
        let mac_exe = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let post_dash_cmd = [
            mac_exe.to_string(),
            "--no-first-run".to_string(),
            "--".to_string(),
            "--user-data-dir=/tmp/cg/chrome-profile".to_string(),
        ];
        assert!(!browser_argv_matches_isolated_chrome(
            mac_exe,
            &post_dash_cmd,
            Some(Path::new("/tmp/cg/chrome-profile")),
            false
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_profile_ancestors_and_config_files() {
        let root = std::env::temp_dir().join(format!(
            "cg-chrome-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let real_target = root.join("real-target");
        let symlink_parent = root.join("symlink-parent");
        fs::create_dir_all(&real_target).unwrap();
        std::os::unix::fs::symlink(&real_target, &symlink_parent).unwrap();

        let err =
            prepare_isolated_chrome_profile(&symlink_parent.join("chrome-profile")).unwrap_err();
        assert!(err.to_string().contains("symlink"));

        let safe_profile = root.join("safe-profile");
        let default_dir = safe_profile.join("Default");
        fs::create_dir_all(&default_dir).unwrap();
        let target_json = root.join("evil.json");
        fs::write(&target_json, "{}").unwrap();
        std::os::unix::fs::symlink(&target_json, default_dir.join("Preferences")).unwrap();

        let err = prepare_isolated_chrome_profile(&safe_profile).unwrap_err();
        assert!(err.to_string().contains("symlink"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn kern_procargs2_parser_rejects_truncation_and_parses_valid_buffer() {
        assert!(parse_kern_procargs2_buffer(&[1, 0, 0]).is_err());

        // Valid layout: argc=2, exec_path="/opt/chrome\0\0", argv0="chrome\0", argv1="--user-data-dir=/p\0"
        let mut buf = Vec::new();
        buf.extend_from_slice(&2i32.to_ne_bytes());
        buf.extend_from_slice(b"/opt/chrome\0\0chrome\0--user-data-dir=/p\0");
        let argv = parse_kern_procargs2_buffer(&buf).unwrap();
        assert_eq!(argv, vec!["chrome", "--user-data-dir=/p"]);

        // Truncated before second arg completes.
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&2i32.to_ne_bytes());
        trunc.extend_from_slice(b"/opt/chrome\0chrome\0");
        assert!(parse_kern_procargs2_buffer(&trunc).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn r2_p1_a_terminate_refuses_mismatched_start_time_without_killing_self() {
        let my_pid = std::process::id();
        let wrong_stamp = "0:99999999";
        let err = os_proc::terminate_verified_unix_pid(my_pid, Some(wrong_stamp), |_| {
            Ok(os_proc::VerifyTargetResult::Confirmed)
        })
        .unwrap_err();
        assert!(err.contains("start time") || err.contains("differs"));
    }

    #[test]
    fn r3_p1_1_unix_trailing_space_quotes_and_relative_vs_absolute_paths_never_alias() {
        let mac_exe = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let expected_abs =
            Path::new("/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile");

        // Trailing whitespace or quotes on parsed Unix argv tokens MUST NOT match clean path.
        assert!(!browser_argv_matches_isolated_chrome(
            mac_exe,
            &["--user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile ".into()],
            Some(expected_abs),
            false,
        ));
        assert!(!browser_argv_matches_isolated_chrome(
            mac_exe,
            &[
                "--user-data-dir".into(),
                "\"/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile\"".into(),
            ],
            Some(expected_abs),
            false,
        ));

        // Relative path MUST NOT match an expected absolute path (or absolute fallback when expected is None).
        assert!(!browser_argv_matches_isolated_chrome(
            mac_exe,
            &["--user-data-dir=Users/alice/Library/Application Support/ClaudeGuard/chrome-profile".into()],
            Some(expected_abs),
            false,
        ));
        assert!(!browser_argv_matches_isolated_chrome(
            mac_exe,
            &["--user-data-dir=ClaudeGuard/chrome-profile".into()],
            None,
            false,
        ));

        // Exact absolute path still matches cleanly.
        assert!(browser_argv_matches_isolated_chrome(
            mac_exe,
            &["--user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile".into()],
            Some(expected_abs),
            false,
        ));
    }

    #[cfg(unix)]
    #[test]
    fn r3_p2_2_gate_runs_after_profile_prep_and_blocks_spawn_on_failure() {
        use std::os::unix::fs::PermissionsExt;
        #[cfg(target_os = "macos")]
        let _lock = crate::os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();

        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("chrome-profile");
        let marker = dir.path().join("spawned.txt");
        let stub = dir.path().join("fake-chrome.sh");
        fs::write(
            &stub,
            format!("#!/bin/sh\necho spawned > {}\n", marker.display()),
        )
        .unwrap();
        let mut perms = fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub, perms).unwrap();

        let err = launch_isolated_chrome_managed_with_gate_and_scanner(
            &stub,
            &profile,
            &[],
            || {
                // By the time pre_spawn_verify executes, DoH & profile prep MUST already be complete!
                assert!(profile.join("Local State").is_file());
                assert!(profile.join("Default").join("Preferences").is_file());
                Err("tunnel became unhealthy right before spawn".into())
            },
            |_| Ok(Vec::new()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("unhealthy"));
        assert!(
            !marker.exists(),
            "stub executable MUST NOT be spawned when pre-spawn gate fails"
        );

        // When gate passes but spawned process exits 0 immediately with NO active managed instance,
        // takeover verification MUST fail closed (`Err`) instead of falsely succeeding.
        let exit_err = launch_isolated_chrome_managed_with_gate_and_scanner(
            Path::new("/usr/bin/true"),
            &profile,
            &[],
            || Ok(()),
            |_| Ok(Vec::new()),
        )
        .unwrap_err();
        assert!(exit_err.to_string().contains("managed profile instance"));

        // Scan error variant formats without misleading/duplicated launch prefix.
        let scan_err =
            ChromeLaunchError::Scan("proc_pidpath failed for pid 42 (errno=Some(1))".into());
        assert_eq!(
            scan_err.to_string(),
            "proc_pidpath failed for pid 42 (errno=Some(1))"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_chrome_scan_checks_live_truncated_kernel_exec_names_on_enoent() {
        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let uid = unsafe { libc::geteuid() };
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("chrome-profile");
        for (name, candidate) in [
            ("unrelated-provider-helper-executable", false),
            ("Google Chrome Helper (Renderer)", true),
            ("Google Chrome Helper (Renderer)-launch-suffix", true),
        ] {
            let exe = dir.path().join(name);
            fs::copy("/bin/cat", &exe).unwrap();
            let mut child = Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let instance = os_proc::capture_proc_instance_id(pid).unwrap();
            fs::remove_file(exe).unwrap();
            let path = os_proc::query_macos_proc_path_checked(pid, uid, &instance.start_stamp);
            let scan = scan_macos_isolated_chrome_instances_in_pids(&profile, uid, &[pid]);
            let after = os_proc::capture_proc_instance_id(pid);
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
            assert_eq!(after, Some(instance));
            assert!(path.unwrap_err().contains("ENOENT"));
            if candidate {
                assert!(scan
                    .unwrap_err()
                    .to_string()
                    .contains("BSD name prefix is compatible with a candidate"));
            } else {
                assert!(scan.unwrap().is_empty());
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_chrome_scan_fails_closed_on_live_unlinked_binary_and_skips_gone_or_szomb() {
        let _lock = crate::os_proc::MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let my_uid = unsafe { libc::geteuid() };
        let dir = TempDir::new().unwrap();
        let profile = dir.path().join("ClaudeGuard").join("chrome-profile");

        // 1. Controlled live child with unlinked executable -> PROC_PIDTBSDINFO confirms still alive
        //    even though proc_pidpath returns ENOENT -> scan MUST fail closed (`Err`), never skip!
        let ephemeral = dir.path().join("Google Chrome");
        fs::copy("/bin/cat", &ephemeral).unwrap();
        let mut child = Command::new(&ephemeral)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        // Observe the existing launcher fixture through the libproc entrypoint.
        // Keep stdin open across both identity reads and the launcher scan.
        let before = os_proc::capture_proc_instance_id(child_pid);
        let fixture_ready = fs::remove_file(&ephemeral);
        let path_query = before.as_ref().map(|instance| {
            os_proc::query_macos_proc_path_checked(child_pid, my_uid, &instance.start_stamp)
        });
        let scan = scan_macos_isolated_chrome_instances_in_pids(&profile, my_uid, &[child_pid]);
        let after = os_proc::capture_proc_instance_id(child_pid);
        let running = child.try_wait();
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        fixture_ready.unwrap();
        assert!(matches!(running, Ok(None)));
        assert!(before.is_some());
        assert_eq!(
            before, after,
            "PID and start time must still identify the same live child"
        );
        let error = path_query.unwrap().unwrap_err();
        assert!(
            error.contains("ENOENT")
                && error.contains("live process")
                && error.contains(&child_pid.to_string()),
            "expected live-instance path rejection: {error}"
        );

        let err_live = scan.unwrap_err();
        let msg = err_live.to_string();
        assert!(
            msg.contains("ENOENT") && msg.contains(&child_pid.to_string()),
            "isolated Chrome scan must fail closed on live unlinked pid, got: {msg}"
        );
        let unrelated = dir.path().join("unrelated-updater");
        fs::copy("/bin/cat", &unrelated).unwrap();
        let mut updater = Command::new(&unrelated)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        fs::remove_file(unrelated).unwrap();
        let scan = scan_macos_isolated_chrome_instances_in_pids(&profile, my_uid, &[updater.id()]);
        let running = updater.try_wait();
        drop(updater.stdin.take());
        assert!(updater.wait().unwrap().success());
        assert!(matches!(running, Ok(None)));
        assert!(scan.unwrap().is_empty());
        // 2. Real zombie (SZOMB, exited before wait) controlled child MUST NOT block scan!
        let mut zombie = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let zombie_pid = zombie.id();
        let exited = os_proc::observe_child_exit_without_reaping(&zombie);
        let clean_scan =
            scan_macos_isolated_chrome_instances_in_pids(&profile, my_uid, &[zombie_pid]);
        assert!(zombie.wait().unwrap().success());
        exited.unwrap();
        assert!(
            clean_scan.is_ok(),
            "isolated Chrome scan must not fail on zombie/exited controlled child, got: {clean_scan:?}"
        );
    }
}
