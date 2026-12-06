//! Signed macOS user-mode bundle identity used by both public entry points.
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const APP_PATH: &str = "/Applications/Claude Guard.app";
pub const BUNDLE_ID: &str = "com.team.claude-guard";
pub const RECEIPT: &str = "com.claudeguard.pkg.usermode";
pub const SCHEMA: &str = "1";

pub struct Bundle {
    root: PathBuf,
}

#[cfg(any(test, not(feature = "internal-beta")))]
fn developer_id_check(root: &Path, team: &str, bundle_id: &str) -> Command {
    // codesign interprets -R's value as a filename unless it starts with '='.
    let requirement = format!(
        "=anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"{bundle_id}\""
    );
    codesign_check(root, &requirement)
}

fn codesign_check(root: &Path, requirement: &str) -> Command {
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
        Self::verify("user-connect", team, cfg!(feature = "internal-beta"))
    }

    /// Both checks must attest the same app and runner across the rename.
    /// The caller supplies only numeric identity, never a verification path.
    pub fn for_uninstall(team: &str, expected: &str) -> io::Result<Self> {
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::other(
                "system idle verification requires administrator access",
            ));
        }
        let actual = std::env::current_exe()?;
        let root = actual
            .ancestors()
            .nth(3)
            .ok_or_else(|| io::Error::other("unrecognized uninstall verifier location"))?;
        check_uninstall_location(root, Path::new(APP_PATH), 0)?;
        let bundle = Self::verify("user-connect", team, false)?;
        if bundle.root != root || uninstall_identity(root, &actual, 0)? != expected {
            return Err(io::Error::other(
                "uninstall verifier no longer belongs to the same signed app",
            ));
        }
        Ok(bundle)
    }

    fn verify(executable: &str, team: &str, require_installed: bool) -> io::Result<Self> {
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
        let status = signature_check(root, team)?.output()?;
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
fn signature_check(root: &Path, team: &str) -> io::Result<Command> {
    if team.len() != 10
        || !team
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err(io::Error::other("missing release signing team"));
    }
    Ok(developer_id_check(root, team, BUNDLE_ID))
}

#[cfg(feature = "internal-beta")]
fn signature_check(root: &Path, _: &str) -> io::Result<Command> {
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
    Ok(codesign_check(root, &beta_requirement(&raw)?))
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

fn uninstall_identity(app: &Path, runner: &Path, owner: u32) -> io::Result<String> {
    let root = fs::symlink_metadata(app)?;
    let exec = fs::symlink_metadata(runner)?;
    if !root.is_dir()
        || !exec.is_file()
        || root.uid() != owner
        || exec.uid() != owner
        || root.mode() & 0o022 != 0
        || exec.mode() & 0o022 != 0
    {
        return Err(io::Error::other("untrusted app or runner for uninstall"));
    }
    Ok(format!(
        "{}:{}:{}:{}",
        root.dev(),
        root.ino(),
        exec.dev(),
        exec.ino()
    ))
}

fn check_uninstall_location(root: &Path, installed: &Path, owner: u32) -> io::Result<()> {
    if root == installed {
        return Ok(());
    }
    let stage = root
        .parent()
        .ok_or_else(|| io::Error::other("missing app staging parent"))?;
    let name = stage
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(".claude-guard-removal."));
    if stage.parent() != installed.parent()
        || root.file_name() != installed.file_name()
        || !name.is_some_and(|suffix| {
            suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    {
        return Err(io::Error::other("unrecognized app staging location"));
    }
    let meta = fs::symlink_metadata(stage)?;
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other("untrusted app staging directory"));
    }
    match fs::symlink_metadata(installed) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other(
            "standard app still exists during staged verification",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn uninstall_binds_original_and_stage_to_same_app_and_runner() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let fixture = tempfile::tempdir().unwrap();
        let work = fixture.path().canonicalize().unwrap();
        let uid = unsafe { libc::geteuid() };
        let app = work.join("Claude Guard.app");
        let member = "Contents/MacOS/user-connect";
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(app.join(member), b"test runner").unwrap();
        let identity = uninstall_identity(&app, &app.join(member), uid).unwrap();
        check_uninstall_location(&app, &app, uid).unwrap();
        let stage = work.join(".claude-guard-removal.12345678");
        fs::DirBuilder::new().mode(0o700).create(&stage).unwrap();
        let moved = stage.join("Claude Guard.app");
        assert!(check_uninstall_location(&moved, &app, uid).is_err());
        fs::rename(&app, &moved).unwrap();
        check_uninstall_location(&moved, &app, uid).unwrap();
        assert_eq!(
            uninstall_identity(&moved, &moved.join(member), uid).unwrap(),
            identity
        );
        let foreign = stage.join("different-runner");
        fs::write(&foreign, b"different").unwrap();
        fs::rename(&foreign, moved.join(member)).unwrap();
        assert_ne!(
            uninstall_identity(&moved, &moved.join(member), uid).unwrap(),
            identity
        );
        let link = work.join(".claude-guard-removal.87654321");
        symlink(&stage, &link).unwrap();
        assert!(check_uninstall_location(&link.join("Claude Guard.app"), &app, uid).is_err());
    }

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
