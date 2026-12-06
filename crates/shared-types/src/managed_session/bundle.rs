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

fn developer_id_check(root: &Path, team: &str, bundle_id: &str) -> Command {
    // codesign interprets -R's value as a filename unless it starts with '='.
    let requirement = format!(
        "=anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"{bundle_id}\""
    );
    let mut command = Command::new("/usr/bin/codesign");
    command
        .args(["--verify", "--deep", "--strict", "-R"])
        .arg(requirement)
        .arg(root)
        .env_clear();
    command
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
        let status = developer_id_check(root, team, BUNDLE_ID).output()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn developer_id_check_passes_an_inline_requirement() {
        let app = Path::new("/fixture/Claude Guard.app");
        let command = developer_id_check(app, "ABCDE12345", BUNDLE_ID);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(command.get_program(), "/usr/bin/codesign");
        assert_eq!(&args[..4], ["--verify", "--deep", "--strict", "-R"]);
        assert_eq!(
            args[4],
            OsStr::new(
                r#"=anchor apple generic and certificate leaf[subject.OU] = "ABCDE12345" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier "com.team.claude-guard""#
            )
        );
        assert_eq!(args[5], app.as_os_str());
    }

    #[test]
    #[ignore = "requires a local Developer ID signed app and its expected identity"]
    fn verifies_developer_id_signed_fixture() {
        let app = PathBuf::from(std::env::var_os("CG_TEST_SIGNED_APP").unwrap());
        let team = std::env::var("CG_TEST_SIGNED_TEAM").unwrap();
        let bundle = std::env::var("CG_TEST_SIGNED_BUNDLE_ID").unwrap();
        let verify = |team, bundle| developer_id_check(&app, team, bundle).output().unwrap();
        let valid = verify(&team, &bundle);
        assert!(
            valid.status.success(),
            "{}",
            String::from_utf8_lossy(&valid.stderr)
        );
        for (label, invalid) in [
            ("wrong team", verify("0000000000", &bundle)),
            (
                "wrong bundle",
                verify(&team, "com.claudeguard.invalid-fixture"),
            ),
        ] {
            let diagnostic = String::from_utf8_lossy(&invalid.stderr);
            assert!(!invalid.status.success());
            assert!(
                diagnostic.contains("failed to satisfy specified code requirement"),
                "{diagnostic}"
            );
            println!("{label}: {}", invalid.status);
        }
        println!("matching identity: {}", valid.status);
    }
}
