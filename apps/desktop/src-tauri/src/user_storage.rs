use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use shared_types::crypto::TeamKeyEnvelope;
use thiserror::Error;

use crate::fs_guard::{
    self, open_verified_regular_file, remove_verified_regular_file, verify_existing_dir_chain,
    write_verified_private_file_atomic, TrustChainPolicy,
};

/// Maximum personal subscription YAML size accepted by `guard-service` (8 MiB, F-19).
pub const MAX_PERSONAL_YAML_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("unable to resolve current user's local application data directory")]
    MissingUserDataDir,

    #[error(
        "personal subscription exceeds maximum allowed size ({MAX_PERSONAL_YAML_BYTES} bytes)"
    )]
    PayloadTooLarge,

    #[error("personal subscription must be valid UTF-8")]
    InvalidUtf8,

    #[error("security boundary violation on `{path}`: {reason}")]
    SecurityBoundary { path: PathBuf, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Resolve the unprivileged per-user Claude Guard data directory:
/// - macOS: `~/Library/Application Support/ClaudeGuard`
/// - Windows: `%LOCALAPPDATA%\ClaudeGuard`
/// - Linux: `$XDG_DATA_HOME/ClaudeGuard` or `~/.local/share/ClaudeGuard`
pub fn user_data_dir() -> Result<PathBuf, StorageError> {
    #[cfg(target_os = "macos")]
    {
        let home = resolve_unix_home_dir().ok_or(StorageError::MissingUserDataDir)?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("ClaudeGuard"))
    }
    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local_app_data).join("ClaudeGuard"));
        }
        let profile = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .ok_or(StorageError::MissingUserDataDir)?;
        Ok(PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("ClaudeGuard"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("ClaudeGuard"));
        }
        let home = resolve_unix_home_dir().ok_or(StorageError::MissingUserDataDir)?;
        Ok(home.join(".local").join("share").join("ClaudeGuard"))
    }
}

#[cfg(unix)]
fn resolve_unix_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    use std::ffi::CStr;
    use std::ptr;
    let uid = unsafe { libc::geteuid() };
    let mut buf_len = 4096usize;
    while buf_len <= 65536 {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut res: *mut libc::passwd = ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::ERANGE {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || res.is_null() {
            return None;
        }
        let dir_ptr = unsafe { (*res).pw_dir };
        if dir_ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(dir_ptr) }.to_str().ok()?;
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
        return None;
    }
    None
}

/// Default `personal.yaml` path in the unprivileged user data directory.
pub fn personal_yaml_path() -> Result<PathBuf, StorageError> {
    Ok(user_data_dir()?.join("personal.yaml"))
}

/// Default isolated Chrome `--user-data-dir` in the unprivileged user data directory.
pub fn isolated_chrome_profile_dir() -> Result<PathBuf, StorageError> {
    Ok(user_data_dir()?.join("chrome-profile"))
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

/// Validate personal subscription YAML payload size and forbid storing `.teamkey` envelopes.
pub fn validate_personal_yaml_payload(
    yaml_content: &str,
    path_hint: &Path,
) -> Result<(), StorageError> {
    if yaml_content.len() > MAX_PERSONAL_YAML_BYTES {
        return Err(StorageError::PayloadTooLarge);
    }
    if is_teamkey_container(yaml_content) {
        return Err(StorageError::SecurityBoundary {
            path: path_hint.to_path_buf(),
            reason: "refusing to handle .teamkey credential material as personal.yaml".into(),
        });
    }
    Ok(())
}

/// Validate and atomically write raw personal subscription YAML to `path`.
///
/// Enforces:
/// - `<= MAX_PERSONAL_YAML_BYTES` (8 MiB)
/// - Full ancestor directory & leaf symlink/reparse/FIFO protection via `fs_guard`
/// - Rejects `.teamkey` credential containers (both JSON map and Serde sequence formats)
pub fn save_personal_yaml_at(path: &Path, yaml_content: &str) -> Result<(), StorageError> {
    validate_personal_yaml_payload(yaml_content, path)?;
    write_verified_private_file_atomic(
        path,
        yaml_content.as_bytes(),
        &TrustChainPolicy::current_user_private(),
    )
    .map_err(|reason| StorageError::SecurityBoundary {
        path: path.to_path_buf(),
        reason,
    })?;
    Ok(())
}

/// Check if an ancestor prefix exists without any untrusted symlink/reparse component.
fn verify_existing_ancestors_when_absent(path: &Path) -> Result<(), StorageError> {
    let mut deepest_existing = path.parent();
    while let Some(cur) = deepest_existing {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                verify_existing_dir_chain(cur, &TrustChainPolicy::current_user_private()).map_err(
                    |reason| StorageError::SecurityBoundary {
                        path: cur.to_path_buf(),
                        reason,
                    },
                )?;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                deepest_existing = cur.parent();
            }
            Err(source) => {
                return Err(StorageError::Io {
                    path: cur.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

/// Load `personal.yaml` from `path` with strict size cap (`<= 8 MiB`), full ancestor/handle
/// symlink & FIFO protection, UTF-8 validation, and `.teamkey` container rejection.
/// Returns `Ok(None)` if `personal.yaml` does not exist yet.
pub fn load_personal_yaml_at(path: &Path) -> Result<Option<String>, StorageError> {
    let normalized = fs_guard::normalize_os_alias_path(path).map_err(|reason| {
        StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason,
        }
    })?;

    if let Some(parent) = normalized.parent() {
        verify_existing_ancestors_when_absent(&normalized)?;
        if fs::symlink_metadata(parent).is_ok() {
            verify_existing_dir_chain(parent, &TrustChainPolicy::current_user_private()).map_err(
                |reason| StorageError::SecurityBoundary {
                    path: parent.to_path_buf(),
                    reason,
                },
            )?;
        }
    }

    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || !meta.is_file() {
                return Err(StorageError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: "personal.yaml must be a regular non-symlink file".into(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StorageError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let verified =
        open_verified_regular_file(&normalized, &TrustChainPolicy::current_user_private())
            .map_err(|reason| StorageError::SecurityBoundary {
                path: path.to_path_buf(),
                reason,
            })?;

    let mut bytes = Vec::new();
    verified
        .file
        .take((MAX_PERSONAL_YAML_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_PERSONAL_YAML_BYTES {
        return Err(StorageError::PayloadTooLarge);
    }

    let text = String::from_utf8(bytes).map_err(|_| StorageError::InvalidUtf8)?;
    if is_teamkey_container(&text) {
        return Err(StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "refusing to load .teamkey credential material from personal.yaml".into(),
        });
    }
    Ok(Some(text))
}

/// Remove `personal.yaml` at `path` safely via verified parent handle (`unlinkat` / pinned-dir
/// handle deletion), rejecting symlinks, FIFOs, and non-regular files.
pub fn clear_personal_yaml_at(path: &Path) -> Result<(), StorageError> {
    remove_verified_regular_file(path, &TrustChainPolicy::current_user_private()).map_err(
        |reason| StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason,
        },
    )
}

pub fn save_personal_yaml(yaml_content: &str) -> Result<PathBuf, StorageError> {
    let path = personal_yaml_path()?;
    save_personal_yaml_at(&path, yaml_content)?;
    Ok(path)
}

pub fn load_personal_yaml() -> Result<Option<String>, StorageError> {
    let path = personal_yaml_path()?;
    load_personal_yaml_at(&path)
}

pub fn clear_personal_yaml() -> Result<(), StorageError> {
    let path = personal_yaml_path()?;
    clear_personal_yaml_at(&path)
}

/// Detect whether content looks like a `.teamkey` encrypted container (both JSON map object
/// `{"v":1,"nonce":...}` and Serde sequence tuple `[1,"nonce","ct","sig"]`).
pub fn is_teamkey_container(content: &str) -> bool {
    let trimmed = content.trim();
    if serde_json::from_str::<TeamKeyEnvelope>(trimmed).is_ok() {
        return true;
    }
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return map.contains_key("ciphertext")
            && map.contains_key("signature")
            && map.contains_key("nonce");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn roundtrip_save_load_clear_and_rejects_oversized_or_teamkey() {
        let dir = TempDir::new().unwrap();
        let yaml_path = dir.path().join("ClaudeGuard").join("personal.yaml");

        assert_eq!(load_personal_yaml_at(&yaml_path).unwrap(), None);

        let sample = "proxies:\n  - { name: hk-01, type: ss, server: 1.1.1.1, port: 443 }\n";
        save_personal_yaml_at(&yaml_path, sample).unwrap();
        assert_eq!(
            load_personal_yaml_at(&yaml_path).unwrap().as_deref(),
            Some(sample)
        );

        // Oversized (> 8 MiB) must fail and preserve existing valid file.
        let huge = "a".repeat(MAX_PERSONAL_YAML_BYTES + 1);
        assert!(matches!(
            save_personal_yaml_at(&yaml_path, &huge),
            Err(StorageError::PayloadTooLarge)
        ));
        assert_eq!(
            load_personal_yaml_at(&yaml_path).unwrap().as_deref(),
            Some(sample)
        );

        // Refuse storing .teamkey encrypted containers in personal.yaml.
        let fake_tk = r#"{"v":1,"nonce":"abc","ciphertext":"def","signature":"ghi"}"#;
        assert!(matches!(
            save_personal_yaml_at(&yaml_path, fake_tk),
            Err(StorageError::SecurityBoundary { .. })
        ));

        // Also refuse Serde sequence-encoded `.teamkey` envelope (`[1,"nonce","ct","sig"]`).
        let seq_tk = r#"[1, "nonce", "ct", "sig"]"#;
        assert!(matches!(
            save_personal_yaml_at(&yaml_path, seq_tk),
            Err(StorageError::SecurityBoundary { .. })
        ));
        fs::write(&yaml_path, seq_tk).unwrap();
        assert!(matches!(
            load_personal_yaml_at(&yaml_path),
            Err(StorageError::SecurityBoundary { .. })
        ));
        // Restore valid YAML before cleanup test
        save_personal_yaml_at(&yaml_path, sample).unwrap();

        clear_personal_yaml_at(&yaml_path).unwrap();
        assert_eq!(load_personal_yaml_at(&yaml_path).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_ancestor_and_fifo_personal_yaml() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let real_sub = dir.path().join("real");
        fs::create_dir(&real_sub).unwrap();
        let sym_sub = dir.path().join("sym");
        symlink(&real_sub, &sym_sub).unwrap();
        let via_sym = sym_sub.join("personal.yaml");

        assert!(matches!(
            save_personal_yaml_at(&via_sym, "proxies: []\n"),
            Err(StorageError::SecurityBoundary { .. })
        ));
        assert!(matches!(
            load_personal_yaml_at(&via_sym),
            Err(StorageError::SecurityBoundary { .. })
        ));

        let fifo_path = dir.path().join("fifo.yaml");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            load_personal_yaml_at(&fifo_path),
            Err(StorageError::SecurityBoundary { .. })
        ));
        assert!(matches!(
            clear_personal_yaml_at(&fifo_path),
            Err(StorageError::SecurityBoundary { .. })
        ));
        assert!(matches!(
            clear_personal_yaml_at(&via_sym),
            Err(StorageError::SecurityBoundary { .. })
        ));
    }

    #[test]
    fn load_rejects_invalid_utf8_and_oversized_on_disk() {
        let dir = TempDir::new().unwrap();
        let yaml_path = dir.path().join("personal.yaml");

        fs::write(&yaml_path, [0xffu8, 0xfeu8, 0xfdu8]).unwrap();
        let utf8_res = load_personal_yaml_at(&yaml_path);
        assert!(
            matches!(utf8_res, Err(StorageError::InvalidUtf8)),
            "expected Err(StorageError::InvalidUtf8), got {utf8_res:?}"
        );

        let big_bytes = vec![b'x'; MAX_PERSONAL_YAML_BYTES + 10];
        fs::write(&yaml_path, big_bytes).unwrap();
        let big_res = load_personal_yaml_at(&yaml_path);
        assert!(
            matches!(big_res, Err(StorageError::PayloadTooLarge)),
            "expected Err(StorageError::PayloadTooLarge), got {big_res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_personal_yaml() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("secret.txt");
        fs::write(&target, "do-not-overwrite").unwrap();
        let link = dir.path().join("personal.yaml");
        symlink(&target, &link).unwrap();

        assert!(matches!(
            save_personal_yaml_at(&link, "proxies: []\n"),
            Err(StorageError::SecurityBoundary { .. })
        ));
        assert!(matches!(
            load_personal_yaml_at(&link),
            Err(StorageError::SecurityBoundary { .. })
        ));
        assert_eq!(fs::read_to_string(&target).unwrap(), "do-not-overwrite");
    }
}
