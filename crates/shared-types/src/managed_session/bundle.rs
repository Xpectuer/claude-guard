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
        if team.len() != 10
            || !team
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Err(io::Error::other("missing release signing team"));
        }
        let actual = std::env::current_exe()?;
        let root = actual
            .ancestors()
            .nth(3)
            .ok_or_else(|| io::Error::other("unexpected executable location"))?;
        if actual != root.join("Contents/MacOS").join(executable)
            || root.canonicalize()? != root
            || (require_installed && root != Path::new(APP_PATH))
        {
            return Err(io::Error::other(
                "user-mode app identity or location mismatch",
            ));
        }
        let requirement = format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"{BUNDLE_ID}\""
        );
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

    pub fn geoip(&self) -> io::Result<PathBuf> {
        self.file("Contents/Resources/geo/geoip.metadb")
    }

    pub fn geosite(&self) -> io::Result<PathBuf> {
        self.file("Contents/Resources/geo/geosite.dat")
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
