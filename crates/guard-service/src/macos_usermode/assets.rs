//! Fixed signed assets for the private mihomo runtime. The signed executable
//! has a different checksum from the pinned upstream binary before signing.
use serde::Deserialize;
use shared_types::managed_session::bundle::Bundle;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct BuildManifest {
    schema: u16,
    arch: String,
    programs: Programs,
}

#[derive(Deserialize)]
struct Programs {
    mihomo: Program,
}

#[derive(Deserialize)]
struct Program {
    digest_stage: String,
    sha256: String,
}

/// Resolve the system temp alias before allocating so staging, execution and
/// TempDir cleanup all use the same physical parent.
pub fn private_run_dir(parent: &Path) -> io::Result<tempfile::TempDir> {
    let parent = parent.canonicalize()?;
    let uid = unsafe { libc::geteuid() };
    for ancestor in parent.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        let sticky_root = m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir()
            || (m.uid() != 0 && m.uid() != uid)
            || (m.mode() & 0o022 != 0 && !sticky_root)
        {
            return Err(io::Error::other("untrusted mihomo temporary parent"));
        }
    }
    tempfile::Builder::new()
        .prefix("claude-guard-connect-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

fn checked_work_dir(work: &Path) -> io::Result<PathBuf> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(work)?;
    let meta = opened.metadata()?;
    let physical = work.canonicalize()?;
    let resolved = fs::symlink_metadata(&physical)?;
    if (meta.dev(), meta.ino()) != (resolved.dev(), resolved.ino())
        || !resolved.is_dir()
        || resolved.uid() != unsafe { libc::geteuid() }
        || resolved.mode() & 0o7777 != 0o700
        || fs::read_dir(&physical)?.next().is_some()
    {
        return Err(io::Error::other(
            "expected a fresh private mihomo run directory",
        ));
    }
    config_compiler::fs_trust::verify_macos_handle_has_no_acl(
        &opened,
        &physical,
        "mihomo run directory",
    )
    .map_err(io::Error::other)?;
    Ok(physical)
}

pub fn stage(bundle: &Bundle, work: &Path) -> io::Result<PathBuf> {
    let work = checked_work_dir(work)?;
    let manifest = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(bundle.manifest()?)?;
    let mut data = Vec::new();
    manifest.take(128 * 1024 + 1).read_to_end(&mut data)?;
    if data.len() > 128 * 1024 {
        return Err(io::Error::other("signed asset manifest is oversized"));
    }
    let manifest: BuildManifest = serde_json::from_slice(&data)?;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        _ => return Err(io::Error::other("unsupported user-mode architecture")),
    };
    if manifest.schema != 1
        || manifest.arch != arch
        || manifest.programs.mihomo.digest_stage != "signed"
    {
        return Err(io::Error::other(
            "signed asset manifest does not match the bundle build",
        ));
    }
    let kernel = work.join("mihomo");
    copy_verified(&bundle.mihomo()?, &kernel, &manifest.programs.mihomo.sha256)?;
    Ok(kernel)
}

fn copy_verified(src: &Path, dst: &Path, digest: &str) -> io::Result<()> {
    if !crate::is_valid_sha256_hex(digest) {
        return Err(io::Error::other("invalid bundled asset digest"));
    }
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)?;
    if !source.metadata()?.is_file() {
        return Err(io::Error::other("bundled asset must be a regular file"));
    }
    let mut dest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)?;
    io::copy(&mut source, &mut dest)?;
    dest.sync_all()?;
    crate::verify_file_integrity(dst, digest, "signed user-mode asset", true)
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn stage_accepts_parent_alias_but_rejects_unsafe_directories() {
        let root = private_run_dir(&std::env::temp_dir()).unwrap();
        let alias = root.path().join("alias");
        let parent = root.path().join("real");
        fs::create_dir(&parent).unwrap();
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        let run = private_run_dir(&alias).unwrap();
        let via_alias = alias.join(run.path().file_name().unwrap());
        assert_eq!(checked_work_dir(&via_alias).unwrap(), run.path());
        let leaf = root.path().join("leaf-link");
        std::os::unix::fs::symlink(run.path(), &leaf).unwrap();
        assert!(checked_work_dir(&leaf).is_err());
        fs::set_permissions(run.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(checked_work_dir(run.path()).is_err());
        fs::set_permissions(run.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(run.path().join("existing"), b"x").unwrap();
        assert!(checked_work_dir(run.path()).is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_run_dir(&alias).is_err());
    }

    #[test]
    fn only_a_regular_asset_with_the_signed_digest_can_be_staged() {
        let fixture = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let source = root.join("bundle-file");
        let dest = root.join("staged-file");
        let bytes = b"synthetic signed asset";
        let digest = hex::encode(Sha256::digest(bytes));
        fs::write(&source, bytes).unwrap();
        copy_verified(&source, &dest, &digest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o700);
        let link = root.join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(copy_verified(&link, &root.join("other-file"), &digest).is_err());
        assert!(copy_verified(&source, &root.join("mismatch"), &"a".repeat(64)).is_err());
    }
}
