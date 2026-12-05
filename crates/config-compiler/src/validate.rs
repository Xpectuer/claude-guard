use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::compiler::MAX_RUNTIME_YAML_BYTES;
use crate::error::CompileError;
use crate::fs_trust::{verify_protected_dir_chain, ProtectedFileAclPolicy, ProtectedTempFile};

const DEFAULT_MIHOMO_VALIDATE_TIMEOUT_SECS: u64 = 30;
const MAX_DIAGNOSTIC_LINES: usize = 12;
const MAX_DIAGNOSTIC_BYTES: usize = 1024;
const MAX_CAPTURED_STREAM_BYTES: usize = 64 * 1024;

/// Sanitized, bounded output captured from a successful `mihomo -t -d <data_dir> -f <config>` run.
#[derive(Clone)]
pub struct MihomoValidationResult {
    pub stdout: String,
    pub stderr: String,
}

impl fmt::Debug for MihomoValidationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MihomoValidationResult")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .finish()
    }
}

/// Returns `true` when `CLAUDE_GUARD_REQUIRE_REAL_MIHOMO` explicitly demands running live
/// `mihomo -t` + offline Geo validation (fail-closed if binary or Geo assets are missing).
pub fn require_real_mihomo_enabled() -> bool {
    parse_truthy_env(env::var("CLAUDE_GUARD_REQUIRE_REAL_MIHOMO").ok().as_deref())
}

fn parse_truthy_env(raw: Option<&str>) -> bool {
    let Some(val) = raw else {
        return false;
    };
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_valid_mihomo_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() => meta.is_file(),
        _ => path.is_file(),
    }
}

fn resolve_test_mihomo_binary_from_inputs(
    explicit_bin: Option<&OsStr>,
    path_env: Option<&OsStr>,
    require_real: bool,
) -> Result<Option<PathBuf>, CompileError> {
    if let Some(raw) = explicit_bin {
        let trimmed = raw.to_string_lossy();
        if !trimmed.trim().is_empty() {
            let path = PathBuf::from(raw);
            let canonical = fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false);
            if !canonical {
                return Err(CompileError::SecurityBoundary {
                    path,
                    reason: "MIHOMO_BIN is explicitly set to a missing or non-file path (no PATH fallback)"
                        .into(),
                });
            }
            return Ok(Some(path));
        }
    }

    let bin_name = if cfg!(windows) {
        "mihomo.exe"
    } else {
        "mihomo"
    };

    if let Some(paths) = path_env {
        for dir in env::split_paths(paths) {
            let candidate = dir.join(bin_name);
            if is_valid_mihomo_file(&candidate) {
                return Ok(Some(candidate));
            }
        }
    }

    if require_real {
        return Err(CompileError::SecurityBoundary {
            path: PathBuf::from(bin_name),
            reason:
                "CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1 is set but no usable mihomo binary was found"
                    .into(),
        });
    }

    Ok(None)
}

/// Locate a `mihomo` binary via `MIHOMO_BIN` env var or system `PATH`.
///
/// If `MIHOMO_BIN` is set and non-empty but does NOT point to a valid file, returns `None`
/// immediately without silently falling back to `PATH` (P2-03).
///
/// NOTE: Privileged callers (`guard-service`) MUST NOT rely on `PATH`/`MIHOMO_BIN` lookup;
/// they must pass a SHA-256 verified absolute binary path directly to `validate_and_atomic_write`.
pub fn find_mihomo_binary() -> Option<PathBuf> {
    resolve_test_mihomo_binary_from_inputs(
        env::var_os("MIHOMO_BIN").as_deref(),
        env::var_os("PATH").as_deref(),
        false,
    )
    .ok()
    .flatten()
}

/// Fail-closed test resolver honoring `CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1` and disallowing
/// `PATH` fallback whenever `MIHOMO_BIN` is explicitly configured (P2-03).
pub fn resolve_test_mihomo_binary() -> Result<Option<PathBuf>, CompileError> {
    resolve_test_mihomo_binary_from_inputs(
        env::var_os("MIHOMO_BIN").as_deref(),
        env::var_os("PATH").as_deref(),
        require_real_mihomo_enabled(),
    )
}

/// Locate a directory containing offline `geoip.metadb` and `geosite.dat` for test validation.
///
/// Checks `CLAUDE_GUARD_TEST_GEO_DIR` first (failing loudly if explicitly configured to an
/// incomplete directory), then falls back to `mihomo_bin.parent()` if both Geo assets exist there.
///
/// NOTE: Privileged callers (`guard-service`) MUST NOT use this helper; they enforce pinned
/// SHA-256 verification on their own locked `data_dir` via `integrity::verify_integrity_manifest`.
pub fn find_test_geo_dir(mihomo_bin: Option<&Path>) -> Result<Option<PathBuf>, CompileError> {
    if let Some(raw) = env::var_os("CLAUDE_GUARD_TEST_GEO_DIR") {
        let trimmed = raw.to_string_lossy();
        if !trimmed.trim().is_empty() {
            let dir = PathBuf::from(raw);
            if !dir.join("geoip.metadb").is_file() || !dir.join("geosite.dat").is_file() {
                return Err(CompileError::SecurityBoundary {
                    path: dir,
                    reason:
                        "CLAUDE_GUARD_TEST_GEO_DIR must contain both geoip.metadb and geosite.dat"
                            .into(),
                });
            }
            return Ok(Some(dir));
        }
    }

    if let Some(parent) = mihomo_bin.and_then(Path::parent) {
        if parent.join("geoip.metadb").is_file() && parent.join("geosite.dat").is_file() {
            return Ok(Some(parent.to_path_buf()));
        }
    }

    Ok(None)
}

fn open_verified_regular_source(src: &Path) -> Result<fs::File, CompileError> {
    let meta = fs::symlink_metadata(src).map_err(|source| CompileError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CompileError::SecurityBoundary {
            path: src.to_path_buf(),
            reason: "geo asset source must be a regular file, not a symlink or directory".into(),
        });
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(src).map_err(|source| CompileError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    let fd_meta = file.metadata().map_err(|source| CompileError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    if !fd_meta.is_file() {
        return Err(CompileError::SecurityBoundary {
            path: src.to_path_buf(),
            reason: "opened geo asset source is not a regular file".into(),
        });
    }
    Ok(file)
}

fn create_new_geo_dest(dst: &Path) -> Result<fs::File, CompileError> {
    if let Ok(existing) = fs::symlink_metadata(dst) {
        let kind = if existing.file_type().is_symlink() {
            "symlink"
        } else {
            "existing entry"
        };
        return Err(CompileError::SecurityBoundary {
            path: dst.to_path_buf(),
            reason: format!("refusing to overwrite pre-existing geo asset {kind}"),
        });
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(dst).map_err(|source| CompileError::Io {
        path: dst.to_path_buf(),
        source,
    })
}

/// Safely copy `geoip.metadb` and `geosite.dat` from `geo_dir` into `data_dir` for offline
/// `mihomo -t` test runs so `mihomo` does not attempt network downloads when validating Geo rules.
///
/// Enforces: canonical `src != dst`, regular non-symlink sources (`O_NOFOLLOW`), no overwrite of
/// pre-existing destinations (`create_new(true)`), and full rollback of partial copies on failure.
pub fn copy_test_geo_assets_from_dir(geo_dir: &Path, data_dir: &Path) -> Result<(), CompileError> {
    let src_canon = fs::canonicalize(geo_dir).map_err(|source| CompileError::Io {
        path: geo_dir.to_path_buf(),
        source,
    })?;
    let dst_canon = fs::canonicalize(data_dir).map_err(|source| CompileError::Io {
        path: data_dir.to_path_buf(),
        source,
    })?;
    if src_canon == dst_canon {
        return Err(CompileError::SecurityBoundary {
            path: data_dir.to_path_buf(),
            reason: "geo_dir and data_dir resolve to the same canonical directory".into(),
        });
    }

    let mut copied: Vec<PathBuf> = Vec::with_capacity(2);
    for asset in ["geoip.metadb", "geosite.dat"] {
        let src = geo_dir.join(asset);
        let dst = data_dir.join(asset);
        let res = (|| -> Result<(), CompileError> {
            let mut src_file = open_verified_regular_source(&src)?;
            let mut dst_file = create_new_geo_dest(&dst)?;
            copied.push(dst.clone());
            std::io::copy(&mut src_file, &mut dst_file).map_err(|source| CompileError::Io {
                path: dst.clone(),
                source,
            })?;
            dst_file.sync_all().map_err(|source| CompileError::Io {
                path: dst.clone(),
                source,
            })?;
            Ok(())
        })();

        if let Err(err) = res {
            for partial in copied.drain(..) {
                let _ = fs::remove_file(partial);
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Discover and stage offline `geoip.metadb` / `geosite.dat` into `data_dir` for `case7` tests.
/// Returns `Ok(true)` when offline Geo databases were staged, or `Ok(false)` if none were found.
pub fn stage_test_geo_assets(
    data_dir: &Path,
    mihomo_bin: Option<&Path>,
) -> Result<bool, CompileError> {
    if let Some(geo_dir) = find_test_geo_dir(mihomo_bin)? {
        copy_test_geo_assets_from_dir(&geo_dir, data_dir)?;
        return Ok(true);
    }
    Ok(false)
}

/// Validate a YAML configuration file using `mihomo -t -d <data_dir> -f <yaml_path>`
/// with bounded execution timeout and merged, sanitized stdout/stderr diagnostics.
pub fn validate_yaml_with_mihomo(
    mihomo_bin: &Path,
    data_dir: &Path,
    yaml_path: &Path,
) -> Result<MihomoValidationResult, CompileError> {
    validate_yaml_with_mihomo_timeout(
        mihomo_bin,
        data_dir,
        yaml_path,
        Duration::from_secs(DEFAULT_MIHOMO_VALIDATE_TIMEOUT_SECS),
    )
}

/// Validate a YAML configuration file using `mihomo -t` with a single unified absolute deadline
/// covering child execution, process-group teardown, and pipe draining (R3-11).
pub fn validate_yaml_with_mihomo_timeout(
    mihomo_bin: &Path,
    data_dir: &Path,
    yaml_path: &Path,
    timeout: Duration,
) -> Result<MihomoValidationResult, CompileError> {
    verify_directory_trust_boundary(data_dir, "mihomo data_dir")?;

    let mut cmd = Command::new(mihomo_bin);
    cmd.arg("-t")
        .arg("-d")
        .arg(data_dir)
        .arg("-f")
        .arg(yaml_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // R3-11: Place validation subprocess in its own process group (Unix) so any descendant
    // inheriting stdout/stderr pipes is terminated together with the validator on exit/timeout!
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setpgid(0, 0);
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|source| CompileError::MihomoSpawn {
        binary: mihomo_bin.to_path_buf(),
        source,
    })?;
    let child_pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<String>(1);
    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<String>(1);
    let _stdout_thread = thread::spawn(move || {
        let _ = stdout_tx.send(read_bounded_stream_and_drain(
            stdout_pipe,
            MAX_CAPTURED_STREAM_BYTES,
        ));
    });
    let _stderr_thread = thread::spawn(move || {
        let _ = stderr_tx.send(read_bounded_stream_and_drain(
            stderr_pipe,
            MAX_CAPTURED_STREAM_BYTES,
        ));
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_validator_process_tree(&mut child, child_pid);
                    return Err(CompileError::MihomoTimeout {
                        timeout_secs: timeout.as_secs().max(1),
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(source) => {
                terminate_validator_process_tree(&mut child, child_pid);
                return Err(CompileError::MihomoSpawn {
                    binary: mihomo_bin.to_path_buf(),
                    source,
                });
            }
        }
    };

    // R3-11: Terminate any lingering descendants in the validator's process group so an orphaned
    // grandchild holding stdout/stderr pipes NEVER blocks draining, and bound channel recv to the
    // remaining deadline (at most 500ms after child exit).
    kill_validator_process_group(child_pid);
    let drain_deadline = deadline.min(Instant::now() + Duration::from_millis(500));
    let raw_stdout = stdout_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let raw_stderr = stderr_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();

    let sanitized_stdout = sanitize_subprocess_text(&raw_stdout);
    let sanitized_stderr = sanitize_subprocess_text(&raw_stderr);

    if !status.success() {
        let summary = build_merged_error_summary(&sanitized_stdout, &sanitized_stderr);
        return Err(CompileError::MihomoValidationFailed {
            exit_code: status.code(),
            summary,
        });
    }

    Ok(MihomoValidationResult {
        stdout: sanitized_stdout,
        stderr: sanitized_stderr,
    })
}

fn kill_validator_process_group(child_pid: u32) {
    #[cfg(unix)]
    {
        if child_pid > 0 {
            let _ = unsafe { libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL) };
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child_pid;
    }
}

fn terminate_validator_process_tree(child: &mut std::process::Child, child_pid: u32) {
    kill_validator_process_group(child_pid);
    let _ = child.kill();
    let reap_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < reap_deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Write `runtime_yaml` to a restricted temporary file in `target_path`'s directory,
/// validate it with `mihomo -t -d <data_dir> -f <tmp>`, and atomically replace `target_path`
/// only when validation succeeds (SPEC Section 5.4).
///
/// Security boundary guarantees:
/// - Rejects symlink / Windows reparse-point `parent`, `data_dir`, and `target_path`.
/// - Unix: verifies `parent` and `data_dir` are real directories owned by the current user or root
///   and have no group/world write bits (`(mode & 0o022) == 0`); sets `0o600` on the open temporary
///   file descriptor before writing secrets and verifies `0o600` on the persisted path.
/// - Windows: rejects reparse points and explicitly applies a protected DACL (`D:P`, inheritance
///   disabled) granting access exclusively to `SYSTEM`, `Administrators`, and the current user SID
///   on the directory, open temp file handle, and persisted file.
/// - If validation fails, the temporary file is automatically removed and any previous `target_path`
///   is preserved untouched.
pub fn validate_and_atomic_write(
    mihomo_bin: &Path,
    data_dir: &Path,
    target_path: &Path,
    runtime_yaml: &str,
) -> Result<MihomoValidationResult, CompileError> {
    stage_runtime_config(mihomo_bin, data_dir, target_path, runtime_yaml)?.commit()
}

/// A validated protected temporary file. Dropping it leaves the current
/// runtime configuration untouched.
pub struct StagedRuntimeConfig {
    file: ProtectedTempFile,
    target: PathBuf,
    validation: MihomoValidationResult,
}

impl StagedRuntimeConfig {
    pub fn commit(self) -> Result<MihomoValidationResult, CompileError> {
        self.file.persist_to(&self.target)?;
        Ok(self.validation)
    }
}

pub fn stage_runtime_config(
    mihomo_bin: &Path,
    data_dir: &Path,
    target_path: &Path,
    runtime_yaml: &str,
) -> Result<StagedRuntimeConfig, CompileError> {
    if runtime_yaml.len() > MAX_RUNTIME_YAML_BYTES {
        return Err(CompileError::SecurityBoundary {
            path: target_path.to_path_buf(),
            reason: format!(
                "runtime.yaml exceeds maximum allowed size ({MAX_RUNTIME_YAML_BYTES} bytes)"
            ),
        });
    }

    let abs_target = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|source| CompileError::Io {
                path: target_path.to_path_buf(),
                source,
            })?
            .join(target_path)
    };
    let parent = abs_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| CompileError::SecurityBoundary {
            path: abs_target.clone(),
            reason: "runtime.yaml target path has no parent directory".into(),
        })?;

    ensure_secure_runtime_dir_and_target(parent, data_dir, &abs_target)?;

    // N-02 + R3-02: Unified protected temporary file creation (requests WRITE_DAC without DELETE
    // on Windows and closes the write handle BEFORE invoking external `mihomo -t` so Go's
    // `os.ReadFile` never hits a sharing violation!).
    let mut tmp = ProtectedTempFile::create_in(
        parent,
        "runtime.yaml.tmp.",
        ProtectedFileAclPolicy::ServiceOnly,
    )?;
    tmp.write_all_and_sync(runtime_yaml.as_bytes())?;
    tmp.close_handle()?;

    // Validate before replacing target_path; if validation fails, `tmp` is dropped & deleted.
    let validation = validate_yaml_with_mihomo(mihomo_bin, data_dir, tmp.path())?;

    Ok(StagedRuntimeConfig {
        file: tmp,
        target: abs_target,
        validation,
    })
}

fn ensure_secure_runtime_dir_and_target(
    parent: &Path,
    data_dir: &Path,
    target_path: &Path,
) -> Result<(), CompileError> {
    // Check deepest existing component of `parent` before creating missing subdirectories.
    let deepest_existing = find_deepest_existing_ancestor(parent);
    if let Some(ref existing) = deepest_existing {
        verify_directory_trust_boundary(existing, "runtime.yaml parent directory")?;
    }

    match fs::symlink_metadata(parent) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            crate::fs_trust::create_private_dir_all_0700(parent, "runtime.yaml parent directory")?;
        }
        Err(source) => {
            return Err(CompileError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
        Ok(_) => {}
    }

    verify_directory_trust_boundary(parent, "runtime.yaml parent directory")?;
    verify_directory_trust_boundary(data_dir, "mihomo data_dir")?;
    reject_symlink_or_reparse_point(target_path, "runtime.yaml target")?;

    Ok(())
}

fn find_deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
        if cur.as_os_str().is_empty() {
            return None;
        }
    }
}

/// Verify that a directory (and its full existing ancestor chain from root, R-03) is NOT a
/// symlink/reparse point, is a real directory, and satisfies strict ownership/permission bounds.
fn verify_directory_trust_boundary(dir: &Path, label: &str) -> Result<(), CompileError> {
    if dir.is_absolute() {
        return verify_protected_dir_chain(dir, label);
    }

    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(CompileError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    };

    if meta.file_type().is_symlink() {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} must not be a symlink"),
        });
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} must not be a Windows reparse point/junction"),
            });
        }
    }

    if !meta.is_dir() {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} must be a directory"),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!(
                    "{label} must not be group- or world-writable (got mode {mode:04o})"
                ),
            });
        }
        let owner = meta.uid();
        let euid = unix_geteuid();
        if owner != euid && owner != 0 {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!(
                    "{label} must be owned by current user (uid {euid}) or root, got uid {owner}"
                ),
            });
        }
    }

    Ok(())
}

#[cfg(unix)]
fn unix_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` is always safe to call and has no preconditions.
    unsafe { geteuid() }
}

fn reject_symlink_or_reparse_point(path: &Path, label: &str) -> Result<(), CompileError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label} must not be a symlink"),
                });
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!("{label} must not be a Windows reparse point/junction"),
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CompileError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Read up to `max_bytes` into memory for diagnostics, then continue draining the stream until EOF
/// (discarding excess bytes) so the child process never suffers SIGPIPE / broken pipe (P2-4).
fn read_bounded_stream_and_drain<R: Read>(stream: Option<R>, max_bytes: usize) -> String {
    let Some(mut reader) = stream else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let take = n.min(max_bytes - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Sanitize and bound subprocess output so error messages remain actionable without leaking
/// embedded secrets, UUIDs, IPv4 addresses, URLs, unlabeled keys/tokens, or space-separated
/// key-value secrets (P1-4).
pub fn sanitize_subprocess_text(raw: &str) -> String {
    let mut cleaned_lines = Vec::new();
    let mut total_bytes = 0usize;

    for line in raw.lines() {
        let stripped_ctrl: String = line
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        let trimmed = stripped_ctrl.trim();
        if trimmed.is_empty() {
            continue;
        }
        let redacted = redact_sensitive_line(trimmed);
        if cleaned_lines.len() >= MAX_DIAGNOSTIC_LINES {
            cleaned_lines.push("...(truncated)".to_string());
            break;
        }
        if total_bytes + redacted.len() > MAX_DIAGNOSTIC_BYTES {
            let remain = MAX_DIAGNOSTIC_BYTES.saturating_sub(total_bytes);
            if remain > 16 {
                let mut slice = redacted.chars().take(remain - 14).collect::<String>();
                slice.push_str("...(truncated)");
                cleaned_lines.push(slice);
            } else {
                cleaned_lines.push("...(truncated)".to_string());
            }
            break;
        }
        total_bytes += redacted.len() + 1;
        cleaned_lines.push(redacted);
    }

    cleaned_lines.join(" | ")
}

fn build_merged_error_summary(sanitized_stdout: &str, sanitized_stderr: &str) -> String {
    let extract_priority = |s: &str| -> Vec<String> {
        s.split(" | ")
            .filter(|part| {
                let lower = part.to_ascii_lowercase();
                lower.contains("level=error")
                    || lower.contains("level=fatal")
                    || lower.contains("error")
                    || lower.contains("failed")
                    || lower.contains("invalid")
            })
            .map(str::to_string)
            .collect()
    };

    let mut merged = Vec::new();
    for src in [sanitized_stderr, sanitized_stdout] {
        if src.is_empty() {
            continue;
        }
        let priority = extract_priority(src);
        if !priority.is_empty() {
            merged.extend(priority);
        } else {
            merged.push(src.to_string());
        }
    }

    if merged.is_empty() {
        "mihomo exited with non-zero status (no output)".to_string()
    } else {
        let combined = merged.join(" | ");
        if combined.len() > MAX_DIAGNOSTIC_BYTES {
            let mut cut: String = combined.chars().take(MAX_DIAGNOSTIC_BYTES - 14).collect();
            cut.push_str("...(truncated)");
            cut
        } else {
            combined
        }
    }
}

const SENSITIVE_KV_KEYS: &[&str] = &[
    "pre-shared-key",
    "pre_shared_key",
    "obfs-password",
    "obfs_password",
    "authorization",
    "private-key",
    "private_key",
    "public-key",
    "public_key",
    "credential",
    "short-id",
    "short_id",
    "password",
    "auth-str",
    "auth_str",
    "api-key",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "bearer",
    "cookie",
    "token",
    "uuid",
    "auth",
    "pwd",
    "psk",
    "key",
];

/// Multi-pass redactor for subprocess log lines:
/// 1. Redact PEM headers/blocks.
/// 2. Redact all embedded UUIDs anywhere in the line.
/// 3. Redact all URLs (`scheme://...`) anywhere in the line.
/// 4. Redact sensitive key-value pairs even with spaces around `=`/`:` or quoted multi-word values.
/// 5. Redact unlabeled secrets (IPv4 literals, JWTs, long hex strings, high-entropy base64/API tokens).
fn redact_sensitive_line(line: &str) -> String {
    if line.contains("-----BEGIN ") || line.contains("-----END ") {
        return "<redacted-pem>".to_string();
    }

    let step1 = redact_embedded_uuids(line);
    let step2 = redact_embedded_urls(&step1);
    let step3 = redact_sensitive_kv_pairs(&step2);

    let mut out = String::with_capacity(step3.len());
    for (idx, token) in step3.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&redact_unlabeled_token(token));
    }
    out
}

/// Truncate `s` to at most `max_bytes` bytes without ever splitting a multi-byte UTF-8 scalar.
pub fn truncate_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn redact_embedded_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(slice) = input.get(i..i + 36) {
            if looks_like_uuid(slice) {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_alphanumeric();
                if prev_ok && next_ok {
                    out.push_str("<redacted-uuid>");
                    i += 36;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_embedded_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_sep) = rest.find("://") {
        // Walk backwards from `scheme_sep` to find the start of the URL scheme (UTF-8 char-boundary safe).
        let before = &rest[..scheme_sep];
        let scheme_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |pos| {
                pos + before[pos..].chars().next().map_or(1, char::len_utf8)
            });
        let scheme = &before[scheme_start..];
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));

        if !valid_scheme {
            out.push_str(&rest[..scheme_sep + 3]);
            rest = &rest[scheme_sep + 3..];
            continue;
        }

        out.push_str(&rest[..scheme_start]);
        out.push_str("<redacted-url>");

        let after_sep = &rest[scheme_sep + 3..];
        let url_end = after_sep
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')
            })
            .unwrap_or(after_sep.len());
        rest = &after_sep[url_end..];
    }

    out.push_str(rest);
    out
}

fn redact_sensitive_kv_pairs(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let at_word_boundary = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'-');

        let mut matched = false;
        if at_word_boundary {
            for &key in SENSITIVE_KV_KEYS {
                let klen = key.len();
                if i + klen <= bytes.len() && lower[i..].starts_with(key) {
                    let after_key_idx = i + klen;
                    let key_end_boundary = after_key_idx == bytes.len()
                        || !(bytes[after_key_idx].is_ascii_alphanumeric()
                            || bytes[after_key_idx] == b'_'
                            || bytes[after_key_idx] == b'-');
                    if !key_end_boundary {
                        continue;
                    }

                    // Special case: `Bearer <token>` (whitespace separator without `=`/`:`).
                    if key == "bearer" {
                        let mut ws = after_key_idx;
                        while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                            ws += 1;
                        }
                        if ws > after_key_idx && ws < bytes.len() {
                            let val_end = consume_kv_value(input, ws);
                            out.push_str(&input[i..after_key_idx]);
                            out.push_str(" <redacted>");
                            i = val_end;
                            matched = true;
                            break;
                        }
                    }

                    // Skip optional closing quote around JSON key name (`"secret": ...`) and whitespace.
                    let mut p = after_key_idx;
                    if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                        p += 1;
                    }
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                        let sep = bytes[p] as char;
                        let mut val_start = p + 1;
                        while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                            val_start += 1;
                        }
                        let val_end = if val_start < bytes.len() {
                            consume_kv_value(input, val_start)
                        } else {
                            val_start
                        };
                        out.push_str(&input[i..after_key_idx]);
                        out.push(sep);
                        out.push_str("<redacted>");
                        i = val_end;
                        matched = true;
                        break;
                    }
                }
            }
        }

        if !matched {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

fn consume_kv_value(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    if start >= bytes.len() || !input.is_char_boundary(start) {
        return bytes.len();
    }
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        let mut idx = start + 1;
        while idx < bytes.len() {
            let ch = input[idx..].chars().next().unwrap();
            if ch == '\\' {
                idx += 1;
                if idx < bytes.len() {
                    let escaped = input[idx..].chars().next().unwrap();
                    idx += escaped.len_utf8();
                }
                continue;
            }
            if ch as u32 == u32::from(first) {
                return idx + 1;
            }
            idx += ch.len_utf8();
        }
        return bytes.len();
    }

    let mut idx = start;
    while idx < bytes.len() {
        let ch = input[idx..].chars().next().unwrap();
        if ch.is_ascii_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '}' | '"' | '\'') {
            break;
        }
        idx += ch.len_utf8();
    }
    idx
}

fn redact_unlabeled_token(token: &str) -> String {
    if token.starts_with("<redacted") {
        return token.to_string();
    }

    // Preserve prefix/suffix punctuation while inspecting core token.
    let prefix_len = token
        .find(|c: char| !matches!(c, '"' | '\'' | '(' | '[' | '{' | ',' | ';'))
        .unwrap_or(token.len());
    let rest = &token[prefix_len..];
    let suffix_start = rest
        .rfind(|c: char| !matches!(c, '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '.'))
        .map_or(0, |pos| {
            pos + rest[pos..].chars().next().unwrap().len_utf8()
        });
    let prefix = &token[..prefix_len];
    let core = &rest[..suffix_start];
    let suffix = &rest[suffix_start..];

    if core.is_empty() {
        return token.to_string();
    }

    if let Some(replacement) = classify_unlabeled_secret(core) {
        return format!("{prefix}{replacement}{suffix}");
    }

    // Handle inline `foo=SECRET` or `host:port` where only one side is an unlabeled secret/IP.
    if let Some((lhs, rhs)) = core.split_once('=') {
        if !rhs.starts_with("<redacted") {
            let rhs_trimmed = rhs.trim_matches(|c: char| matches!(c, '"' | '\''));
            if let Some(replacement) = classify_unlabeled_secret(rhs_trimmed) {
                return format!("{prefix}{lhs}={replacement}{suffix}");
            }
        }
    }

    token.to_string()
}

fn classify_unlabeled_secret(s: &str) -> Option<&'static str> {
    if s.starts_with("<redacted") {
        return None;
    }

    // 1. IPv4 literal or IPv4:port literal.
    if s.parse::<Ipv4Addr>().is_ok() {
        return Some("<redacted-ip>");
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if host.parse::<Ipv4Addr>().is_ok() && port.parse::<u16>().is_ok() {
            return Some("<redacted-ip>");
        }
    }

    // 2. Known credential prefixes (API keys / tokens).
    for pref in [
        "sk-", "ghp_", "gho_", "ghu_", "ghs_", "glpat-", "xoxb-", "xoxp-", "AKIA",
    ] {
        if s.starts_with(pref) && s.len() >= 12 {
            return Some("<redacted-token>");
        }
    }

    // 3. JWT (`header.payload.signature`).
    let dot_parts: Vec<&str> = s.split('.').collect();
    if dot_parts.len() == 3
        && s.len() >= 24
        && dot_parts.iter().all(|p| {
            p.len() >= 4
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
    {
        return Some("<redacted-token>");
    }

    // 4. Long hexadecimal string (>= 16 hex chars, e.g. keys/nonces/hashes/short-ids).
    if s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some("<redacted-hex>");
    }

    // 5. Unlabeled high-entropy base64 / base64url / random secret tokens (e.g. 43-char Reality pubkeys).
    if s.len() >= 20
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = s.bytes().any(|b| b.is_ascii_digit());
        let has_b64_sym = s.bytes().any(|b| matches!(b, b'+' | b'/' | b'='));
        let classes = usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit);

        // Require mixed character classes so normal kebab-case identifiers (e.g. `external-controller`)
        // or pure words are preserved, while high-entropy keys/tokens are always redacted.
        if classes >= 3 || (s.len() >= 28 && (classes >= 2 || has_b64_sym)) {
            return Some("<redacted-token>");
        }
    }

    None
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn r3_11_validator_with_grandchild_holding_stdout_pipe_completes_within_deadline() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let yaml_path = dir.path().join("runtime.yaml");
        fs::write(&yaml_path, "mixed-port: 0\n").unwrap();

        // Validator spawns a background grandchild that holds stdout open for 30s, then exits 0.
        let fake_mihomo = dir.path().join("grandchild-mihomo");
        fs::write(
            &fake_mihomo,
            "#!/bin/sh\nsleep 30 &\necho \"configuration test is successful\"\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_mihomo, fs::Permissions::from_mode(0o755)).unwrap();

        let started = Instant::now();
        let res = validate_yaml_with_mihomo_timeout(
            &fake_mihomo,
            &data_dir,
            &yaml_path,
            Duration::from_secs(3),
        )
        .expect("validator must succeed promptly without blocking on grandchild pipe");
        assert!(res.stdout.contains("configuration test is successful"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "process-group kill + bounded recv must return promptly, elapsed={:?}",
            started.elapsed()
        );
    }

    #[test]
    fn test_geo_asset_staging_copies_both_geo_databases() {
        let dir = TempDir::new().unwrap();
        let src_dir = dir.path().join("geo-src");
        let dst_dir = dir.path().join("data");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        fs::write(src_dir.join("geoip.metadb"), b"synthetic-geoip").unwrap();
        fs::write(src_dir.join("geosite.dat"), b"synthetic-geosite").unwrap();

        copy_test_geo_assets_from_dir(&src_dir, &dst_dir).unwrap();
        assert_eq!(
            fs::read(dst_dir.join("geoip.metadb")).unwrap(),
            b"synthetic-geoip"
        );
        assert_eq!(
            fs::read(dst_dir.join("geosite.dat")).unwrap(),
            b"synthetic-geosite"
        );
    }

    #[test]
    fn p2_03_mihomo_bin_rejects_path_fallback_and_geo_copy_rejects_symlinks_existing_and_rolls_back(
    ) {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let path_dir = dir.path().join("path-bin");
        fs::create_dir_all(&path_dir).unwrap();
        let path_mihomo = path_dir.join("mihomo");
        fs::write(&path_mihomo, b"dummy").unwrap();
        fs::set_permissions(&path_mihomo, fs::Permissions::from_mode(0o755)).unwrap();

        // Explicit missing MIHOMO_BIN MUST error rather than falling back to PATH.
        let missing = dir.path().join("does-not-exist-mihomo");
        let err = resolve_test_mihomo_binary_from_inputs(
            Some(missing.as_os_str()),
            Some(path_dir.as_os_str()),
            false,
        )
        .unwrap_err();
        assert!(matches!(err, CompileError::SecurityBoundary { .. }));

        // CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1 with empty PATH and no MIHOMO_BIN MUST error.
        let err_req =
            resolve_test_mihomo_binary_from_inputs(None, Some(OsStr::new("")), true).unwrap_err();
        assert!(matches!(err_req, CompileError::SecurityBoundary { .. }));

        // geo_dir == data_dir rejected cleanly.
        let same_dir = dir.path().join("same");
        fs::create_dir_all(&same_dir).unwrap();
        fs::write(same_dir.join("geoip.metadb"), b"a").unwrap();
        fs::write(same_dir.join("geosite.dat"), b"b").unwrap();
        assert!(matches!(
            copy_test_geo_assets_from_dir(&same_dir, &same_dir),
            Err(CompileError::SecurityBoundary { .. })
        ));

        // Partial copy rolls back first asset when second asset is a symlink!
        let src_bad = dir.path().join("src-bad");
        let dst_partial = dir.path().join("dst-partial");
        fs::create_dir_all(&src_bad).unwrap();
        fs::create_dir_all(&dst_partial).unwrap();
        let real_geosite = dir.path().join("outside-geosite.dat");
        fs::write(&real_geosite, b"evil").unwrap();
        fs::write(src_bad.join("geoip.metadb"), b"ok-geoip").unwrap();
        symlink(&real_geosite, src_bad.join("geosite.dat")).unwrap();
        let err_sym = copy_test_geo_assets_from_dir(&src_bad, &dst_partial).unwrap_err();
        assert!(matches!(err_sym, CompileError::SecurityBoundary { .. }));
        assert!(
            !dst_partial.join("geoip.metadb").exists(),
            "first copied asset must be rolled back when second asset fails"
        );

        // Pre-existing destination refuses overwrite and rolls back cleanly.
        let src_good = dir.path().join("src-good");
        fs::create_dir_all(&src_good).unwrap();
        fs::write(src_good.join("geoip.metadb"), b"ok1").unwrap();
        fs::write(src_good.join("geosite.dat"), b"ok2").unwrap();
        let dst_existing = dir.path().join("dst-existing");
        fs::create_dir_all(&dst_existing).unwrap();
        fs::write(dst_existing.join("geosite.dat"), b"keep-me").unwrap();
        let err_exist = copy_test_geo_assets_from_dir(&src_good, &dst_existing).unwrap_err();
        assert!(matches!(err_exist, CompileError::SecurityBoundary { .. }));
        assert!(!dst_existing.join("geoip.metadb").exists());
        assert_eq!(
            fs::read(dst_existing.join("geosite.dat")).unwrap(),
            b"keep-me"
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_dir_creation_sets_0700_under_umask_0002_and_never_relaxes_existing_0775() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        if let Some(target_raw) = std::env::var_os("CG_UMASK_0002_VALIDATE_RUNTIME") {
            unsafe { libc::umask(0o002) };
            let runtime_yaml = PathBuf::from(target_raw);
            let parent = runtime_yaml.parent().unwrap();
            ensure_secure_runtime_dir_and_target(parent, parent, &runtime_yaml).unwrap();
            assert_eq!(
                fs::symlink_metadata(parent.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(parent).unwrap().permissions().mode() & 0o777,
                0o700
            );
            return;
        }

        let dir = TempDir::new().unwrap();
        let runtime_yaml = dir
            .path()
            .join("fresh_wrap")
            .join("data")
            .join("runtime.yaml");
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(&exe)
            .args([
                "--exact",
                "validate::tests::runtime_dir_creation_sets_0700_under_umask_0002_and_never_relaxes_existing_0775",
                "--nocapture",
            ])
            .env("CG_UMASK_0002_VALIDATE_RUNTIME", &runtime_yaml)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "child runtime dir umask check failed: {status}"
        );

        // Existing 0o775 parent directory MUST still be rejected without touching its mode.
        let bad_parent = dir.path().join("existing_0775_data");
        fs::create_dir_all(&bad_parent).unwrap();
        fs::set_permissions(&bad_parent, fs::Permissions::from_mode(0o775)).unwrap();
        let err = ensure_secure_runtime_dir_and_target(
            &bad_parent,
            &bad_parent,
            &bad_parent.join("runtime.yaml"),
        )
        .unwrap_err();
        assert!(matches!(err, CompileError::SecurityBoundary { .. }));
        assert_eq!(
            fs::symlink_metadata(&bad_parent)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775
        );
    }
}
