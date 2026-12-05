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
                reason: format!(
                    "file must be owned by current user ({euid}) or root (got {owner})"
                ),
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

/// Validate that a SHA-256 hex digest string is 64 ASCII hex characters.
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Production startup CLI pin validator (P1-E): unless `allow_dev_unpinned_assets` is explicitly
/// enabled for local development, `geosite.dat` MUST carry a valid 64-char SHA-256 digest and
/// NEVER downgrade to existence-only checks.
///
/// Note on Windows Wintun (`mihomo v1.19.34` + `sing-tun v0.4.29`): Windows x64 embeds `wintun.dll`
/// inside `mihomo.exe` via `go:embed` and loads it from memory via `memmod.LoadLibrary`, so pinning
/// `mihomo.exe`'s SHA-256 already cryptographically locks the embedded Wintun payload. `--wintun-sha256`
/// is therefore optional (only for custom non-embedded builds), but if supplied MUST be valid 64-hex.
pub fn validate_production_asset_pins(
    geosite_sha256: Option<&str>,
    wintun_sha256: Option<&str>,
    _is_windows: bool,
    allow_dev_unpinned_assets: bool,
) -> Result<(), ServiceError> {
    if let Some(w) = wintun_sha256 {
        if !is_valid_sha256_hex(w) {
            return Err(ServiceError::Integrity {
                artifact: "wintun.dll",
                reason: "provided --wintun-sha256 digest is malformed (expected 64 hex chars)"
                    .into(),
            });
        }
    }

    if allow_dev_unpinned_assets {
        if let Some(g) = geosite_sha256 {
            if !is_valid_sha256_hex(g) {
                return Err(ServiceError::Integrity {
                    artifact: "geosite.dat",
                    reason: "provided --geosite-sha256 digest is malformed".into(),
                });
            }
        }
        return Ok(());
    }

    match geosite_sha256 {
        Some(g) if is_valid_sha256_hex(g) => {}
        Some(_) => {
            return Err(ServiceError::Integrity {
                artifact: "geosite.dat",
                reason: "provided --geosite-sha256 digest is malformed (expected 64 hex chars)"
                    .into(),
            });
        }
        None => {
            return Err(ServiceError::Integrity {
                artifact: "geosite.dat",
                reason: "production startup requires --geosite-sha256 (pass --allow-dev-unpinned-assets only for local dev)".into(),
            });
        }
    }

    Ok(())
}

/// Resolve an optional external `wintun.dll` path for custom non-embedded builds:
/// checks `mihomo_bin.parent()/wintun.dll` first, then falls back to `data_dir/wintun.dll`.
/// Note: pinned `mihomo v1.19.34` embeds Wintun inside `mihomo.exe` via `sing-tun` `go:embed`
/// and does not load an external `wintun.dll` from disk.
pub fn resolve_wintun_dll_path(mihomo_bin: &Path, data_dir: &Path) -> std::path::PathBuf {
    if let Some(parent) = mihomo_bin.parent() {
        let alongside = parent.join("wintun.dll");
        if fs::symlink_metadata(&alongside).is_ok() {
            return alongside;
        }
    }
    data_dir.join("wintun.dll")
}

/// Verify `mihomo` binary, `geoip.metadb`, mandatory/optional `geosite.dat`, and `wintun.dll` (P1-E).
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
        // P1-E: Never silently downgrade a required offline asset to an existence-only check!
        return Err(ServiceError::Integrity {
            artifact: "geosite.dat",
            reason: "strict integrity manifest requires a pinned SHA-256 digest for geosite.dat (existence-only fallback is forbidden)".into(),
        });
    }

    if let Some(ref expected_wintun) = manifest.wintun_dll_sha256 {
        let wintun_path = resolve_wintun_dll_path(mihomo_bin, data_dir);
        verify_file_integrity(
            &wintun_path,
            expected_wintun,
            "wintun.dll",
            manifest.enforce_unix_permissions,
        )?;
    } else if manifest.require_wintun_dll {
        return Err(ServiceError::Integrity {
            artifact: "wintun.dll",
            reason:
                "strict Windows integrity manifest requires a pinned SHA-256 digest for wintun.dll"
                    .into(),
        });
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn p1_e_strict_manifest_and_cli_pins_reject_missing_geosite_and_windows_wintun_hashes() {
        let valid_sha = "a".repeat(64);
        // 1. CLI pin validation fails closed in production when geosite hash is omitted;
        //    Windows does NOT require an external `--wintun-sha256` because pinned `mihomo v1.19.34`
        //    embeds Wintun via `sing-tun` `go:embed` (covered by `--mihomo-sha256`), while any
        //    explicitly provided `--wintun-sha256` must still be valid 64-hex!
        assert!(validate_production_asset_pins(None, None, false, false).is_err());
        assert!(validate_production_asset_pins(None, None, true, false).is_err());
        assert!(validate_production_asset_pins(Some(&valid_sha), None, false, false).is_ok());
        assert!(validate_production_asset_pins(Some(&valid_sha), None, true, false).is_ok());
        assert!(
            validate_production_asset_pins(Some(&valid_sha), Some("bad-hex"), true, false).is_err()
        );
        assert!(
            validate_production_asset_pins(Some(&valid_sha), Some(&valid_sha), true, false).is_ok()
        );
        // Dev flag explicitly permits omitted hashes (but still rejects malformed ones).
        assert!(validate_production_asset_pins(None, None, true, true).is_ok());
        assert!(validate_production_asset_pins(Some("not-hex"), None, false, true).is_err());
        assert!(validate_production_asset_pins(None, Some("not-hex"), true, true).is_err());

        // 2. IntegrityManifest fails closed when require_geosite_dat / require_wintun_dll is true without hash.
        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        let mihomo = bin_dir.join("mihomo");
        let geoip = data_dir.join("geoip.metadb");
        let geosite = data_dir.join("geosite.dat");
        let wintun = bin_dir.join("wintun.dll");
        fs::write(&mihomo, b"mihomo-bin").unwrap();
        fs::write(&geoip, b"geoip-db").unwrap();
        fs::write(&geosite, b"geosite-db").unwrap();
        fs::write(&wintun, b"wintun-dll").unwrap();

        let mihomo_sha = compute_file_sha256(&mihomo, "mihomo").unwrap();
        let geoip_sha = compute_file_sha256(&geoip, "geoip").unwrap();
        let geosite_sha = compute_file_sha256(&geosite, "geosite").unwrap();
        let wintun_sha = compute_file_sha256(&wintun, "wintun").unwrap();

        let missing_geosite_hash = IntegrityManifest {
            mihomo_sha256: mihomo_sha.clone(),
            geoip_metadb_sha256: geoip_sha.clone(),
            geosite_dat_sha256: None,
            require_geosite_dat: true,
            wintun_dll_sha256: None,
            require_wintun_dll: false,
            enforce_unix_permissions: false,
        };
        assert!(matches!(
            verify_integrity_manifest(&mihomo, &data_dir, &missing_geosite_hash),
            Err(ServiceError::Integrity {
                artifact: "geosite.dat",
                ..
            })
        ));

        let missing_wintun_hash = IntegrityManifest {
            mihomo_sha256: mihomo_sha.clone(),
            geoip_metadb_sha256: geoip_sha.clone(),
            geosite_dat_sha256: Some(geosite_sha.clone()),
            require_geosite_dat: true,
            wintun_dll_sha256: None,
            require_wintun_dll: true,
            enforce_unix_permissions: false,
        };
        assert!(matches!(
            verify_integrity_manifest(&mihomo, &data_dir, &missing_wintun_hash),
            Err(ServiceError::Integrity {
                artifact: "wintun.dll",
                ..
            })
        ));

        let full_pinned = IntegrityManifest {
            mihomo_sha256: mihomo_sha,
            geoip_metadb_sha256: geoip_sha,
            geosite_dat_sha256: Some(geosite_sha),
            require_geosite_dat: true,
            wintun_dll_sha256: Some(wintun_sha),
            require_wintun_dll: true,
            enforce_unix_permissions: false,
        };
        assert!(verify_integrity_manifest(&mihomo, &data_dir, &full_pinned).is_ok());
        assert_eq!(resolve_wintun_dll_path(&mihomo, &data_dir), wintun);
    }
}
