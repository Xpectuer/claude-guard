use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::user_storage;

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

fn is_windows_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn ensure_safe_dir(dir: &Path) -> Result<(), ChromeLaunchError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || !meta.is_dir() {
                return Err(ChromeLaunchError::ProfileBoundary {
                    path: dir.to_path_buf(),
                    reason: "must be a regular non-symlink directory".into(),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|source| ChromeLaunchError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            Ok(())
        }
        Err(source) => Err(ChromeLaunchError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

fn read_existing_json_object(path: &Path) -> Result<Map<String, Value>, ChromeLaunchError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || !meta.is_file() {
                return Err(ChromeLaunchError::ProfileBoundary {
                    path: path.to_path_buf(),
                    reason: "Chrome profile config file must not be a symlink or directory".into(),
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

    let file = File::open(path).map_err(|source| ChromeLaunchError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut raw = Vec::new();
    file.take((MAX_CHROME_JSON_BYTES + 1) as u64)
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
    let parent = path.parent().ok_or_else(|| ChromeLaunchError::ProfileBoundary {
        path: path.to_path_buf(),
        reason: "missing parent directory".into(),
    })?;
    let bytes = serde_json::to_vec_pretty(&Value::Object(obj.clone()))
        .map_err(|e| ChromeLaunchError::Process(format!("failed serializing Chrome JSON: {e}")))?;

    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| ChromeLaunchError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
    }
    use std::io::Write;
    tmp.write_all(&bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|source| ChromeLaunchError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    tmp.persist(path).map_err(|e| ChromeLaunchError::Io {
        path: path.to_path_buf(),
        source: e.error,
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

/// Launch isolated Chrome pointing at `https://claude.ai` with zero proxy env vars and forced DoH off.
pub fn launch_isolated_chrome() -> Result<u32, ChromeLaunchError> {
    let profile_dir = user_storage::isolated_chrome_profile_dir()?;
    let browser_exe = discover_chrome_executable()?;
    launch_isolated_chrome_with(&browser_exe, &profile_dir)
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

/// Pure Unix `ps -axo pid=,uid=,args=` matcher selecting ONLY isolated Chrome instances launched
/// with `ClaudeGuard/chrome-profile` (NEVER personal daily Chrome windows!).
pub fn parse_unix_isolated_chrome_pids(
    ps_pid_uid_args: &str,
    allowed_uid: u32,
    profile_dir: Option<&Path>,
    self_pid: u32,
) -> Vec<u32> {
    let custom_marker = profile_dir.map(|p| p.to_string_lossy().to_ascii_lowercase());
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
        let is_browser =
            lower.contains("chrome") || lower.contains("chromium") || lower.contains("msedge");
        let is_isolated_profile = lower.contains("claudeguard/chrome-profile")
            || lower.contains("claudeguard\\chrome-profile")
            || custom_marker
                .as_deref()
                .is_some_and(|m| !m.is_empty() && lower.contains(m));
        if is_browser && is_isolated_profile {
            pids.push(pid);
        }
    }
    pids
}

/// Detect PIDs of currently running isolated Chrome processes (never personal Chrome).
pub fn detect_isolated_chrome_pids() -> Vec<u32> {
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        let profile = user_storage::isolated_chrome_profile_dir().ok();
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
        parse_unix_isolated_chrome_pids(
            &String::from_utf8_lossy(&out.stdout),
            uid,
            profile.as_deref(),
            std::process::id(),
        )
    }
    #[cfg(windows)]
    {
        let ps = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); \
                  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | \
                  Where-Object { ($_.Name -match '^(?i)(chrome|chromium|msedge)\\.exe$') -and ($_.CommandLine -match '(?i)ClaudeGuard(\\\\|/)chrome-profile') } | \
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

/// Gracefully terminate ONLY isolated Chrome instances (never daily Chrome!).
pub fn terminate_isolated_chrome_instances() -> Result<Vec<u32>, ChromeLaunchError> {
    let pids = detect_isolated_chrome_pids();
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
                return Err(ChromeLaunchError::Process(format!(
                    "SIGTERM isolated Chrome pid {pid} failed (errno={errno:?})"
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
                return Err(ChromeLaunchError::Process(format!(
                    "isolated Chrome pid {pid} did not exit"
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
            .map_err(|e| ChromeLaunchError::Process(format!("powershell stop failed: {e}")))?;
        if !out.status.success() {
            return Err(ChromeLaunchError::Process(
                "failed terminating isolated Chrome processes on Windows".into(),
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
    fn isolated_chrome_process_matcher_never_hits_daily_chrome() {
        let ps = "\
  101   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/Google/Chrome
  102   501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/alice/Library/Application Support/ClaudeGuard/chrome-profile --no-proxy-server --disable-quic
  103   502 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --user-data-dir=/Users/bob/Library/Application Support/ClaudeGuard/chrome-profile
";
        let matched = parse_unix_isolated_chrome_pids(ps, 501, None, 9999);
        assert_eq!(matched, vec![102]);
    }
}
