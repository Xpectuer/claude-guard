//! Signed macOS user-mode bundle identity used by both public entry points.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const APP_PATH: &str = "/Applications/Claude Guard.app";
pub const BUNDLE_ID: &str = "com.team.claude-guard";
pub const RECEIPT: &str = "com.claudeguard.pkg.usermode";
pub const SCHEMA: &str = "1";

pub struct Bundle {
    root: PathBuf,
}

impl Bundle {
    pub fn installed(executable: &str, team: &str) -> io::Result<Self> {
        Self::verify(executable, team, true)
    }

    /// Only the explicit, offline credential import may run from an extracted
    /// copy of the signed package before uninstalling the legacy edition.
    pub fn for_credential_import(team: &str) -> io::Result<Self> {
        Self::verify("user-connect", team, false)
    }

    fn verify(executable: &str, team: &str, require_installed: bool) -> io::Result<Self> {
        let actual = std::env::current_exe()?;
        let root = actual
            .ancestors()
            .nth(3)
            .ok_or_else(|| io::Error::other("unexpected executable location"))?;
        if actual != root.join("Contents/MacOS").join(executable)
            || root.canonicalize()? != root
            || ((require_installed || cfg!(feature = "internal-beta"))
                && root != Path::new(APP_PATH))
        {
            return Err(io::Error::other(
                "user-mode app identity or location mismatch",
            ));
        }
        let requirement = signing_requirement(team)?;
        let status = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "-R"])
            .arg(requirement)
            .arg(root)
            .env_clear()
            .output()?;
        if !status.status.success() {
            return Err(io::Error::other("app signature verification failed"));
        }
        let info = root.join("Contents/Info.plist");
        for (key, expected) in [
            ("CFBundleIdentifier", BUNDLE_ID),
            ("CFBundleExecutable", "claude-guard-ui"),
            ("ClaudeGuardEdition", "user-mode"),
            ("ClaudeGuardEditionSchema", SCHEMA),
            ("ClaudeGuardReceipt", RECEIPT),
            ("ClaudeGuardDeveloperTeam", team),
        ] {
            let output = Command::new("/usr/bin/plutil")
                .args(["-extract", key, "raw", "-o", "-"])
                .arg(&info)
                .env_clear()
                .output()?;
            let value = std::str::from_utf8(&output.stdout).ok().map(str::trim);
            if !output.status.success() || value != Some(expected) {
                return Err(io::Error::other("signed app edition does not match"));
            }
        }
        Ok(Self {
            root: root.to_owned(),
        })
    }

    pub fn user_connect(&self) -> io::Result<PathBuf> {
        self.file("Contents/MacOS/user-connect")
    }

    pub fn mihomo(&self) -> io::Result<PathBuf> {
        self.file("Contents/MacOS/mihomo")
    }

    pub fn manifest(&self) -> io::Result<PathBuf> {
        self.file("Contents/Resources/build-manifest.json")
    }

    fn file(&self, inside: &str) -> io::Result<PathBuf> {
        let path = self.root.join(inside);
        if !fs::symlink_metadata(&path)?.is_file() || path.canonicalize()? != path {
            return Err(io::Error::other(
                "bundle member is not a regular file at its fixed path",
            ));
        }
        Ok(path)
    }
}

#[cfg(not(feature = "internal-beta"))]
pub const IDENTITY_MODE: &str = "developer-id";
#[cfg(feature = "internal-beta")]
pub const IDENTITY_MODE: &str = "internal-beta";

#[cfg(not(feature = "internal-beta"))]
fn signing_requirement(team: &str) -> io::Result<String> {
    if team.len() != 10
        || !team
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err(io::Error::other("missing release signing team"));
    }
    Ok(format!(
            "=anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"{BUNDLE_ID}\""
        ))
}

#[cfg(feature = "internal-beta")]
fn signing_requirement(_: &str) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // The installer provisions this pin outside the app from the approved package.
    let pin = Path::new("/private/var/db/com.claudeguard.usermode-beta.cdhash");
    for dir in pin.ancestors().skip(1) {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other("untrusted beta pin directory"));
        }
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(pin)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o777 != 0o644 || m.nlink() != 1 {
        return Err(io::Error::other("untrusted beta pin file"));
    }
    let mut raw = String::new();
    f.take(42).read_to_string(&mut raw)?;
    beta_requirement(&raw)
}

#[cfg(feature = "internal-beta")]
fn beta_requirement(raw: &str) -> io::Result<String> {
    let hash = raw.strip_suffix('\n').unwrap_or("");
    if hash.len() != 40
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(io::Error::other("invalid installed beta CDHash"));
    }
    Ok(format!(
        "=cdhash H\"{hash}\" and identifier \"{BUNDLE_ID}\""
    ))
}

#[cfg(all(test, feature = "internal-beta"))]
mod beta_tests {
    use super::*;
    #[test]
    fn requires_exactly_one_cdhash() {
        let h = "b".repeat(40);
        assert!(beta_requirement(&format!("{h}\n")).is_ok());
        for bad in [
            String::new(),
            h.clone(),
            format!("{h}\n{h}\n"),
            format!("{h}' or true\n"),
        ] {
            assert!(beta_requirement(&bad).is_err());
        }
    }
}
