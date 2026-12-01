use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::config::IntegrityManifest;
use crate::error::ServiceError;

/// Compute the lowercase hex SHA-256 digest of a regular, non-symlink file.
pub fn compute_file_sha256(path: &Path, artifact: &'static str) -> Result<String, ServiceError> {
    if !path.is_absolute() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "path must be absolute".into(),
        });
    }

    let meta = fs::symlink_metadata(path).map_err(|e| ServiceError::Integrity {
        artifact,
        reason: format!("unable to stat file: {}", e.kind()),
    })?;

    if meta.file_type().is_symlink() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "file must not be a symlink".into(),
        });
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: "file must not be a Windows reparse point".into(),
            });
        }
    }

    if !meta.is_file() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "path must be a regular file".into(),
        });
    }

    let mut file = open_nofollow_readonly(path).map_err(|e| ServiceError::Integrity {
        artifact,
        reason: format!("unable to open file: {}", e.kind()),
    })?;

    // Re-check file metadata on the open handle to close symlink swap races.
    let fd_meta = file.metadata().map_err(|e| ServiceError::Integrity {
        artifact,
        reason: format!("unable to fstat file: {}", e.kind()),
    })?;
    if !fd_meta.is_file() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "opened descriptor is not a regular file".into(),
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| ServiceError::Integrity {
            artifact,
            reason: format!("read error while hashing: {}", e.kind()),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(unix)]
fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// Verify a single file's absolute path, non-symlink boundary, optional Unix permissions, and SHA-256 digest.
pub fn verify_file_integrity(
    path: &Path,
    expected_sha256: &str,
    artifact: &'static str,
    enforce_unix_permissions: bool,
) -> Result<(), ServiceError> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "expected SHA-256 digest in manifest is malformed".into(),
        });
    }

    if !path.is_absolute() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "path must be absolute".into(),
        });
    }

    if let Some(parent) = path.parent() {
        verify_parent_trust(parent, artifact, enforce_unix_permissions)?;
    }

    #[cfg(unix)]
    if enforce_unix_permissions {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(path).map_err(|e| ServiceError::Integrity {
            artifact,
            reason: format!("unable to stat file: {}", e.kind()),
        })?;
        if meta.file_type().is_symlink() {
            return Err(ServiceError::Integrity {
                artifact,
                reason: "file must not be a symlink".into(),
            });
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!("file must not be group- or world-writable (mode {mode:04o})"),
            });
        }
        let owner = meta.uid();
        let euid = unsafe { libc::geteuid() };
        if owner != euid && owner != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!("file must be owned by current user ({euid}) or root (got {owner})"),
            });
        }
    }

    let actual = compute_file_sha256(path, artifact)?;
    if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "SHA-256 digest mismatch (binary or Geo database may be tampered)".into(),
        });
    }

    Ok(())
}

fn verify_parent_trust(
    parent: &Path,
    artifact: &'static str,
    enforce_unix_permissions: bool,
) -> Result<(), ServiceError> {
    let meta = fs::symlink_metadata(parent).map_err(|e| ServiceError::Integrity {
        artifact,
        reason: format!("unable to stat parent directory: {}", e.kind()),
    })?;
    if meta.file_type().is_symlink() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "parent directory must not be a symlink".into(),
        });
    }
    if !meta.is_dir() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "parent path is not a directory".into(),
        });
    }

    #[cfg(unix)]
    if enforce_unix_permissions {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!(
                    "parent directory must not be group- or world-writable (mode {mode:04o})"
                ),
            });
        }
        let owner = meta.uid();
        let euid = unsafe { libc::geteuid() };
        if owner != euid && owner != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!(
                    "parent directory must be owned by current user ({euid}) or root (got {owner})"
                ),
            });
        }
    }

    let _ = enforce_unix_permissions;
    Ok(())
}

/// Verify an offline asset exists as a trusted, non-symlink regular file (without requiring a
/// caller-supplied digest when only offline presence is asserted).
fn verify_offline_asset_present(
    path: &Path,
    artifact: &'static str,
    enforce_unix_permissions: bool,
) -> Result<(), ServiceError> {
    if !path.is_absolute() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "path must be absolute".into(),
        });
    }
    if let Some(parent) = path.parent() {
        verify_parent_trust(parent, artifact, enforce_unix_permissions)?;
    }
    let meta = fs::symlink_metadata(path).map_err(|e| ServiceError::Integrity {
        artifact,
        reason: format!("offline asset missing or unreadable: {}", e.kind()),
    })?;
    if meta.file_type().is_symlink() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "file must not be a symlink".into(),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: "file must not be a Windows reparse point".into(),
            });
        }
    }
    if !meta.is_file() {
        return Err(ServiceError::Integrity {
            artifact,
            reason: "path must be a regular file".into(),
        });
    }
    #[cfg(unix)]
    if enforce_unix_permissions {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!("file must not be group- or world-writable (mode {mode:04o})"),
            });
        }
        let owner = meta.uid();
        let euid = unsafe { libc::geteuid() };
        if owner != euid && owner != 0 {
            return Err(ServiceError::Integrity {
                artifact,
                reason: format!("file must be owned by current user ({euid}) or root (got {owner})"),
            });
        }
    }
    let _ = enforce_unix_permissions;
    Ok(())
}

/// Verify `mihomo` binary, `geoip.metadb`, mandatory/optional `geosite.dat`, and optional `wintun.dll`.
pub fn verify_integrity_manifest(
    mihomo_bin: &Path,
    data_dir: &Path,
    manifest: &IntegrityManifest,
) -> Result<(), ServiceError> {
    verify_file_integrity(
        mihomo_bin,
        &manifest.mihomo_sha256,
        "mihomo binary",
        manifest.enforce_unix_permissions,
    )?;

    let geoip_path = data_dir.join("geoip.metadb");
    verify_file_integrity(
        &geoip_path,
        &manifest.geoip_metadb_sha256,
        "geoip.metadb",
        manifest.enforce_unix_permissions,
    )?;

    let geosite_path = data_dir.join("geosite.dat");
    if let Some(ref expected_geosite) = manifest.geosite_dat_sha256 {
        verify_file_integrity(
            &geosite_path,
            expected_geosite,
            "geosite.dat",
            manifest.enforce_unix_permissions,
        )?;
    } else if manifest.require_geosite_dat {
        verify_offline_asset_present(
            &geosite_path,
            "geosite.dat",
            manifest.enforce_unix_permissions,
        )?;
    }

    if let Some(ref expected_wintun) = manifest.wintun_dll_sha256 {
        let alongside_bin = mihomo_bin
            .parent()
            .map(|p| p.join("wintun.dll"))
            .filter(|p| p.exists());
        let wintun_path = alongside_bin.unwrap_or_else(|| data_dir.join("wintun.dll"));
        verify_file_integrity(
            &wintun_path,
            expected_wintun,
            "wintun.dll",
            manifest.enforce_unix_permissions,
        )?;
    }

    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
