use std::env;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::Builder;

use crate::error::CompileError;
use crate::fs_trust::verify_protected_dir_chain;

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

/// Locate a `mihomo` binary via `MIHOMO_BIN` env var or system `PATH`.
///
/// NOTE: Privileged callers (`guard-service`) MUST NOT rely on `PATH`/`MIHOMO_BIN` lookup;
/// they must pass a SHA-256 verified absolute binary path directly to `validate_and_atomic_write`.
pub fn find_mihomo_binary() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("MIHOMO_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }

    let bin_name = if cfg!(windows) {
        "mihomo.exe"
    } else {
        "mihomo"
    };

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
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

/// Validate a YAML configuration file using `mihomo -t` with an explicit execution timeout.
pub fn validate_yaml_with_mihomo_timeout(
    mihomo_bin: &Path,
    data_dir: &Path,
    yaml_path: &Path,
    timeout: Duration,
) -> Result<MihomoValidationResult, CompileError> {
    verify_directory_trust_boundary(data_dir, "mihomo data_dir")?;

    let mut child = Command::new(mihomo_bin)
        .arg("-t")
        .arg("-d")
        .arg(data_dir)
        .arg("-f")
        .arg(yaml_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| CompileError::MihomoSpawn {
            binary: mihomo_bin.to_path_buf(),
            source,
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle =
        thread::spawn(move || read_bounded_stream_and_drain(stdout_pipe, MAX_CAPTURED_STREAM_BYTES));
    let stderr_handle =
        thread::spawn(move || read_bounded_stream_and_drain(stderr_pipe, MAX_CAPTURED_STREAM_BYTES));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CompileError::MihomoTimeout {
                        timeout_secs: timeout.as_secs().max(1),
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(CompileError::MihomoSpawn {
                    binary: mihomo_bin.to_path_buf(),
                    source,
                });
            }
        }
    };

    let raw_stdout = stdout_handle.join().unwrap_or_default();
    let raw_stderr = stderr_handle.join().unwrap_or_default();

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
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    ensure_secure_runtime_dir_and_target(parent, data_dir, target_path)?;

    let mut tmp = Builder::new()
        .prefix("runtime.yaml.tmp.")
        .tempfile_in(parent)
        .map_err(|source| CompileError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

    // Tighten permissions on the open file descriptor/handle BEFORE writing any credential-bearing YAML.
    harden_temp_file_permissions(tmp.as_file(), tmp.path())?;

    tmp.write_all(runtime_yaml.as_bytes())
        .map_err(|source| CompileError::Io {
            path: tmp.path().to_path_buf(),
            source,
        })?;
    tmp.as_file().sync_all().map_err(|source| CompileError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;

    // Validate before replacing target_path; if validation fails, `tmp` is dropped & deleted.
    let validation = validate_yaml_with_mihomo(mihomo_bin, data_dir, tmp.path())?;

    // Re-check parent trust boundary and target path right before atomic replace.
    verify_directory_trust_boundary(parent, "runtime.yaml parent directory")?;
    reject_symlink_or_reparse_point(target_path, "runtime.yaml target")?;

    tmp.persist(target_path).map_err(|err| CompileError::Io {
        path: target_path.to_path_buf(),
        source: err.error,
    })?;

    verify_persisted_file_permissions(target_path)?;

    Ok(validation)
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

    let parent_existed = fs::symlink_metadata(parent).is_ok();
    if !parent_existed {
        fs::create_dir_all(parent).map_err(|source| CompileError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
                CompileError::Io {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
        }
    }

    verify_directory_trust_boundary(parent, "runtime.yaml parent directory")?;
    verify_directory_trust_boundary(data_dir, "mihomo data_dir")?;
    reject_symlink_or_reparse_point(target_path, "runtime.yaml target")?;

    #[cfg(windows)]
    {
        windows_acl::apply_protected_dacl_to_path(parent, true)?;
    }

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

#[cfg(unix)]
fn harden_temp_file_permissions(file: &fs::File, path: &Path) -> Result<(), CompileError> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| CompileError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(windows)]
fn harden_temp_file_permissions(file: &fs::File, path: &Path) -> Result<(), CompileError> {
    reject_symlink_or_reparse_point(path, "temporary runtime.yaml")?;
    windows_acl::apply_protected_dacl_to_file_handle(file, path)
}

#[cfg(not(any(unix, windows)))]
fn harden_temp_file_permissions(_file: &fs::File, _path: &Path) -> Result<(), CompileError> {
    Ok(())
}

#[cfg(unix)]
fn verify_persisted_file_permissions(path: &Path) -> Result<(), CompileError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|source| CompileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "persisted runtime.yaml must not be a symlink".into(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("expected mode 0600 on runtime.yaml, got {mode:04o}"),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn verify_persisted_file_permissions(path: &Path) -> Result<(), CompileError> {
    reject_symlink_or_reparse_point(path, "persisted runtime.yaml")?;
    windows_acl::apply_protected_dacl_to_path(path, false)
}

#[cfg(not(any(unix, windows)))]
fn verify_persisted_file_permissions(_path: &Path) -> Result<(), CompileError> {
    Ok(())
}

/// Explicit Windows DACL enforcement using Win32 security APIs (`advapi32`/`kernel32`):
/// builds a protected DACL (`D:P`, inheritance disabled) granting full control ONLY to
/// `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, and the current process user SID.
#[cfg(windows)]
mod windows_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use crate::error::CompileError;
use crate::fs_trust::verify_protected_dir_chain;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn current_user_sid_string(path: &Path) -> Result<String, CompileError> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to open Windows process token for ACL enforcement".into(),
            });
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to query Windows TokenUser buffer size".into(),
            });
        }

        // Aligned `Vec<usize>` avoids alignment UB when reading `TokenUser` (R-02).
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TokenUser>() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to read Windows TokenUser SID".into(),
            });
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut wide_sid: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut wide_sid) };
        if ok == 0 || wide_sid.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to convert Windows user SID to string".into(),
            });
        }
        let _sid_guard = LocalMemGuard(wide_sid.cast::<c_void>());

        let mut len = 0usize;
        unsafe {
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    fn build_protected_sddl(path: &Path, is_dir: bool) -> Result<String, CompileError> {
        let user_sid = current_user_sid_string(path)?;
        let flags = if is_dir { "OICI" } else { "" };
        let mut sddl = format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
        if user_sid != "S-1-5-18" && user_sid != "S-1-5-32-544" {
            sddl.push_str(&format!("(A;{flags};FA;;;{user_sid})"));
        }
        Ok(sddl)
    }

    fn with_protected_dacl<F>(path: &Path, is_dir: bool, apply: F) -> Result<(), CompileError>
    where
        F: FnOnce(*mut c_void) -> u32,
    {
        let sddl = build_protected_sddl(path, is_dir)?;
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to build Windows protected security descriptor".into(),
            });
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to extract Windows DACL from security descriptor".into(),
            });
        }

        let rc = apply(dacl);
        if rc != ERROR_SUCCESS {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("failed to apply Windows protected DACL (win32 error {rc})"),
            });
        }
        Ok(())
    }

    pub(super) fn apply_protected_dacl_to_file_handle(
        file: &File,
        path: &Path,
    ) -> Result<(), CompileError> {
        let handle = file.as_raw_handle();
        with_protected_dacl(path, false, |dacl| unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }

    pub(super) fn apply_protected_dacl_to_path(
        path: &Path,
        is_dir: bool,
    ) -> Result<(), CompileError> {
        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        with_protected_dacl(path, is_dir, |dacl| unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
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

fn redact_embedded_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && looks_like_uuid(&input[i..i + 36]) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let next_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                out.push_str("<redacted-uuid>");
                i += 36;
                continue;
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
        // Walk backwards from `scheme_sep` to find the start of the URL scheme.
        let before = &rest[..scheme_sep];
        let scheme_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |pos| pos + 1);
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
    if start >= bytes.len() {
        return start;
    }
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        let mut idx = start + 1;
        while idx < bytes.len() {
            if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            if bytes[idx] == first {
                return idx + 1;
            }
            idx += 1;
        }
        return bytes.len();
    }

    let mut idx = start;
    while idx < bytes.len()
        && !bytes[idx].is_ascii_whitespace()
        && !matches!(bytes[idx], b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'')
    {
        idx += 1;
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
        .map_or(0, |pos| pos + rest[pos..].chars().next().unwrap().len_utf8());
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
    for pref in ["sk-", "ghp_", "gho_", "ghu_", "ghs_", "glpat-", "xoxb-", "xoxp-", "AKIA"] {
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
