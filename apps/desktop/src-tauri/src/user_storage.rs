use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use thiserror::Error;

/// Maximum personal subscription YAML size accepted by `guard-service` (8 MiB, F-19).
pub const MAX_PERSONAL_YAML_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("unable to resolve current user's local application data directory")]
    MissingUserDataDir,

    #[error("personal subscription exceeds maximum allowed size ({MAX_PERSONAL_YAML_BYTES} bytes)")]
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

fn ensure_safe_user_dir(dir: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || !meta.is_dir() {
                return Err(StorageError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: "user data path exists and is not a regular directory".into(),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|source| StorageError::Io {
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
        Err(source) => Err(StorageError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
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

fn reject_existing_symlink_or_dir(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || meta.is_dir() {
                return Err(StorageError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: "target must be a regular non-symlink file".into(),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StorageError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Validate and atomically write raw personal subscription YAML to `path`.
///
/// Enforces:
/// - `<= MAX_PERSONAL_YAML_BYTES` (8 MiB)
/// - Rejects symlinks/reparse points
/// - Never writes team credential containers into user storage
pub fn save_personal_yaml_at(path: &Path, yaml_content: &str) -> Result<(), StorageError> {
    if yaml_content.len() > MAX_PERSONAL_YAML_BYTES {
        return Err(StorageError::PayloadTooLarge);
    }
    if looks_like_teamkey_container(yaml_content) {
        return Err(StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "refusing to store .teamkey credential material inside personal.yaml".into(),
        });
    }

    let parent = path
        .parent()
        .ok_or_else(|| StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "personal.yaml path has no parent directory".into(),
        })?;
    ensure_safe_user_dir(parent)?;
    reject_existing_symlink_or_dir(path)?;

    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| StorageError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600)).map_err(|source| {
            StorageError::Io {
                path: tmp.path().to_path_buf(),
                source,
            }
        })?;
    }
    tmp.write_all(yaml_content.as_bytes())
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    tmp.as_file()
        .sync_all()
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    tmp.persist(path).map_err(|e| StorageError::Io {
        path: path.to_path_buf(),
        source: e.error,
    })?;

    Ok(())
}

/// Load `personal.yaml` from `path` with strict size cap (`<= 8 MiB`), symlink protection, and UTF-8 validation.
/// Returns `Ok(None)` if `personal.yaml` does not exist yet.
pub fn load_personal_yaml_at(path: &Path) -> Result<Option<String>, StorageError> {
    match fs::symlink_metadata(path) {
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

    let file = open_nofollow(path)?;
    let fd_meta = file.metadata().map_err(|source| StorageError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fd_meta.is_file() {
        return Err(StorageError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "opened personal.yaml handle is not a regular file".into(),
        });
    }

    let mut bytes = Vec::new();
    file.take((MAX_PERSONAL_YAML_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_PERSONAL_YAML_BYTES {
        return Err(StorageError::PayloadTooLarge);
    }

    let text = String::from_utf8(bytes).map_err(|_| StorageError::InvalidUtf8)?;
    Ok(Some(text))
}

/// Remove `personal.yaml` at `path` if it exists (ignoring `NotFound`, rejecting symlinks).
pub fn clear_personal_yaml_at(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse(&meta) || meta.is_dir() {
                return Err(StorageError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: "refusing to unlink non-regular personal.yaml path".into(),
                });
            }
            fs::remove_file(path).map_err(|source| StorageError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StorageError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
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

#[cfg(unix)]
fn open_nofollow(path: &Path) -> Result<File, StorageError> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(not(unix))]
fn open_nofollow(path: &Path) -> Result<File, StorageError> {
    File::open(path).map_err(|source| StorageError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn looks_like_teamkey_container(content: &str) -> bool {
    let trimmed = content.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return false;
    }
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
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

        clear_personal_yaml_at(&yaml_path).unwrap();
        assert_eq!(load_personal_yaml_at(&yaml_path).unwrap(), None);
    }

    #[test]
    fn load_rejects_invalid_utf8_and_oversized_on_disk() {
        let dir = TempDir::new().unwrap();
        let yaml_path = dir.path().join("personal.yaml");

        fs::write(&yaml_path, [0xffu8, 0xfeu8, 0xfdu8]).unwrap();
        assert!(matches!(
            load_personal_yaml_at(&yaml_path),
            Err(StorageError::InvalidUtf8)
        ));

        let big_bytes = vec![b'x'; MAX_PERSONAL_YAML_BYTES + 10];
        fs::write(&yaml_path, big_bytes).unwrap();
        assert!(matches!(
            load_personal_yaml_at(&yaml_path),
            Err(StorageError::PayloadTooLarge)
        ));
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
