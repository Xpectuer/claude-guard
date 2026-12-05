//! Fixed signed assets for the private mihomo runtime. The signed executable
//! has a different checksum from the pinned upstream binary before signing.
use serde::Deserialize;
use shared_types::managed_session::bundle::Bundle;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct BuildManifest {
    schema: u16,
    arch: String,
    programs: Programs,
    geo: Geo,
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

#[derive(Deserialize)]
struct Geo {
    #[serde(rename = "geoip.metadb")]
    geoip: String,
    #[serde(rename = "geosite.dat")]
    geosite: String,
}

pub fn stage(bundle: &Bundle, work: &Path) -> io::Result<PathBuf> {
    let meta = fs::symlink_metadata(work)?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o700
        || work.canonicalize()? != work
        || fs::read_dir(work)?.next().is_some()
    {
        return Err(io::Error::other(
            "expected a fresh private mihomo run directory",
        ));
    }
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
    let locked: serde_json::Value =
        serde_json::from_str(include_str!("../../../../packaging/assets-manifest.json"))?;
    for (name, digest) in [
        ("geoip.metadb", &manifest.geo.geoip),
        ("geosite.dat", &manifest.geo.geosite),
    ] {
        if locked["geo_databases"]["assets"][name]["sha256"].as_str() != Some(digest) {
            return Err(io::Error::other(
                "bundled Geo differs from the frozen asset pin",
            ));
        }
    }
    let kernel = work.join("mihomo");
    copy_verified(
        &bundle.mihomo()?,
        &kernel,
        &manifest.programs.mihomo.sha256,
        true,
    )?;
    copy_verified(
        &bundle.geoip()?,
        &work.join("geoip.metadb"),
        &manifest.geo.geoip,
        false,
    )?;
    copy_verified(
        &bundle.geosite()?,
        &work.join("geosite.dat"),
        &manifest.geo.geosite,
        false,
    )?;
    Ok(kernel)
}

fn copy_verified(src: &Path, dst: &Path, digest: &str, executable: bool) -> io::Result<()> {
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
        .mode(if executable { 0o700 } else { 0o600 })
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
        copy_verified(&source, &dest, &digest, false).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
        let link = root.join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(copy_verified(&link, &root.join("other-file"), &digest, false).is_err());
        assert!(copy_verified(&source, &root.join("mismatch"), &"a".repeat(64), false).is_err());
    }
}
