//! Read-only verifier used by the signed runner before and after an app move.
use super::private_dir::{BUNDLE, STORAGE};
use super::profile::{boot_time, boot_uuid, valid_boot_uuid, CliRecord};
use config_compiler::fs_trust::verify_macos_handle_has_no_acl;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

fn text(program: &str, args: &[&str]) -> io::Result<String> {
    let result = Command::new(program).args(args).env_clear().output()?;
    if !result.status.success() || result.stdout.is_empty() {
        return Err(io::Error::other("system inventory is unavailable"));
    }
    String::from_utf8(result.stdout).map_err(io::Error::other)
}

fn check_processes(snapshot: &str, verifier: u32) -> io::Result<BTreeMap<u32, bool>> {
    let mut users = BTreeMap::new();
    let mut found_self = false;
    for row in snapshot.lines() {
        let (pid, rest) = field(row)?;
        let (uid, exec) = field(rest)?;
        let pid: u32 = pid.parse().map_err(io::Error::other)?;
        let uid: u32 = uid.parse().map_err(io::Error::other)?;
        let orphan_notifier = exec == "/usr/sbin/distnoted";
        users
            .entry(uid)
            .and_modify(|only_notifier| *only_notifier &= orphan_notifier)
            .or_insert(orphan_notifier);
        if pid == verifier {
            found_self = uid == 0;
            continue;
        }
        let exec = exec.strip_suffix(" (deleted)").unwrap_or(exec);
        let name = Path::new(exec).file_name().and_then(|name| name.to_str());
        if matches!(name, Some("user-connect" | "claude-guard-ui"))
            || (name == Some("mihomo")
                && (!Path::new(exec).is_absolute() || exec.contains("/claude-guard-connect-")))
        {
            return Err(io::Error::other(
                "a Guard runner, UI or private relay is still live",
            ));
        }
    }
    if !found_self {
        return Err(io::Error::other(
            "process inventory did not include this administrator verifier",
        ));
    }
    Ok(users)
}

fn field(row: &str) -> io::Result<(&str, &str)> {
    row.trim_start()
        .split_once(char::is_whitespace)
        .map(|(left, rest)| (left, rest.trim_start()))
        .filter(|(_, rest)| !rest.is_empty())
        .ok_or_else(|| io::Error::other("malformed process inventory"))
}

fn real_dir(path: &Path, expected_uid: u32) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
        Ok(meta)
            if meta.is_dir()
                && meta.uid() == expected_uid
                && meta.mode() & 0o7777 == 0o700
                && path.canonicalize()? == path =>
        {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(path)?;
            let opened = dir.metadata()?;
            if (opened.dev(), opened.ino(), opened.uid(), opened.mode())
                != (meta.dev(), meta.ino(), meta.uid(), meta.mode())
            {
                return Err(io::Error::other(
                    "user-mode storage changed during verification",
                ));
            }
            verify_macos_handle_has_no_acl(&dir, path, "user-mode storage")
                .map_err(io::Error::other)?;
            Ok(true)
        }
        Ok(_) => Err(io::Error::other("ambiguous user-mode storage identity")),
    }
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
        Ok(_) => Ok(true),
    }
}

fn open_record(path: &Path, uid: u32) -> io::Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.uid() != uid
                || meta.mode() & 0o7777 != 0o600
                || meta.nlink() != 1
            {
                return Err(io::Error::other("ambiguous user-mode record"));
            }
            verify_macos_handle_has_no_acl(&file, path, "user-mode record")
                .map_err(io::Error::other)?;
            Ok(Some(file))
        }
    }
}

fn cli_hold_is_inactive(path: &Path, uid: u32) -> io::Result<bool> {
    let file = open_record(path, uid)?
        .ok_or_else(|| io::Error::other("CLI record changed during verification"))?;
    let mut bytes = Vec::new();
    (&file).take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err(io::Error::other("oversized CLI record"));
    }
    let hold: CliRecord = serde_json::from_slice(&bytes)?;
    // A PATH wrapper can change the process group and close inherited
    // descriptors. Only a verified boot boundary rules out its descendants.
    Ok(valid_boot_uuid(&hold.boot)
        && !hold.boot.eq_ignore_ascii_case(&boot_uuid()?)
        && file.metadata()?.mtime() < boot_time()?)
}

fn check_store(root: &Path, uid: u32) -> io::Result<()> {
    let bundle = root.join(BUNDLE);
    if !real_dir(root, uid)? || !real_dir(&bundle, uid)? {
        return Ok(());
    }
    let lock = open_record(&bundle.join("managed-chrome.lock"), uid)?;
    if let Some(file) = &lock {
        file.try_lock()
            .map_err(|_| io::Error::other("managed Chrome's exclusive slot is held"))?;
    }
    for entry in fs::read_dir(&bundle)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| io::Error::other("unknown storage entry identity"))?;
        if matches!(
            name,
            "managed-chrome.active" | "managed-chrome.reset-pending"
        ) {
            return Err(io::Error::other(
                "a session or reset has no confirmed closure",
            ));
        }
        if name.starts_with("cli-")
            && name.ends_with(".active")
            && !cli_hold_is_inactive(&entry.path(), uid)?
        {
            return Err(io::Error::other(
                "受管 CLI 后代未确认退出，请重启本机后再检查卸载",
            ));
        }
    }
    let profile = bundle.join("managed-chrome");
    if real_dir(&profile, uid)? {
        for name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            if exists(&profile.join(name))? {
                return Err(io::Error::other(
                    "managed Chrome still has an unresolved holder",
                ));
            }
        }
    }
    drop(lock);
    Ok(())
}

pub fn verify_system_idle() -> io::Result<()> {
    let observe = || text("/bin/ps", &["-ww", "-axo", "pid=,uid=,comm="]);
    let mut users = check_processes(&observe()?, std::process::id())?;
    let mut registered = BTreeSet::new();
    let local_users = text("/usr/bin/dscl", &[".", "-list", "/Users", "UniqueID"])?;
    for line in local_users.lines() {
        let uid = line
            .split_whitespace()
            .last()
            .ok_or_else(|| io::Error::other("malformed account inventory"))?;
        if uid == "-2" {
            continue;
        }
        let uid = uid.parse().map_err(io::Error::other)?;
        registered.insert(uid);
        users.entry(uid).or_insert(false);
    }
    let mut ignored_notifiers = BTreeSet::new();
    for (&uid, &only_notifier) in users
        .iter()
        .filter(|&(&uid, _)| uid != 0 && uid != u32::MAX - 1)
    {
        // Query the account database instead of guessing /Users or trusting HOME.
        let home = match crate::platform_user::resolve_unix_home_dir_for_uid(uid) {
            Some(home) => home,
            None if only_notifier && !registered.contains(&uid) => {
                // An orphaned system notification daemon may survive removal of
                // its login account. It cannot be one of our managed children.
                ignored_notifiers.insert(uid);
                continue;
            }
            None => return Err(io::Error::other("could not establish an account home")),
        };
        if !home.is_absolute() {
            return Err(io::Error::other("account home is not absolute"));
        }
        check_store(&home.join(STORAGE), uid)?;
    }
    for (uid, only_notifier) in check_processes(&observe()?, std::process::id())? {
        if !users.contains_key(&uid) || (ignored_notifiers.contains(&uid) && !only_notifier) {
            return Err(io::Error::other(
                "new account process appeared during the idle check",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos_usermode::{profile::CliActive, PrivateDir};
    use shared_types::managed_session::macos::process_identity;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    #[test]
    fn process_scan_allows_only_the_verifier_and_unrelated_apps() {
        let base = "1 0 /sbin/launchd\n88 0 /Applications/.claude-guard-removal.12345678/Claude Guard.app/Contents/MacOS/user-connect\n89 501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n";
        assert!(check_processes(base, 88).is_ok());
        for live in [
            "/Applications/Claude Guard.app/Contents/MacOS/user-connect",
            "/Applications/Claude Guard.app/Contents/MacOS/claude-guard-ui",
            "/private/var/folders/x/T/claude-guard-connect-id/mihomo",
        ] {
            assert!(check_processes(&format!("{base}90 501 {live}\n"), 88).is_err());
        }
        assert!(check_processes(base, 100).is_err());
        let notifier = format!("{base} 91 502 /usr/sbin/distnoted\n");
        assert!(check_processes(&notifier, 88).unwrap()[&502]);
        let other = format!("{notifier} 92 502 /bin/sleep\n");
        assert!(!check_processes(&other, 88).unwrap()[&502]);
    }

    #[test]
    fn storage_scan_refuses_a_held_lock_and_unresolved_run_without_mutating_files() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bundle = root.join(BUNDLE);
        fs::DirBuilder::new().mode(0o700).create(&bundle).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(check_store(&root, uid).is_ok());
        let slot = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(bundle.join("managed-chrome.lock"))
            .unwrap();
        slot.try_lock().unwrap();
        assert!(check_store(&root, uid).is_err());
        drop(slot);
        let record = bundle.join("cli-fixture.active");
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&record)
            .unwrap();
        let current =
            serde_json::json!({"boot": boot_uuid().unwrap(), "group": i32::MAX}).to_string();
        fs::write(&record, &current).unwrap();
        assert!(check_store(&root, uid).is_err());
        assert_eq!(fs::read_to_string(&record).unwrap(), current);
        let previous = r#"{"boot":"11111111-2222-3333-4444-555555555555"}"#;
        fs::write(&record, previous).unwrap();
        assert!(check_store(&root, uid).is_err());
        created
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
        assert!(check_store(&root, uid).is_ok());
        assert_eq!(fs::read_to_string(&record).unwrap(), previous);
        fs::remove_file(record).unwrap();
        assert!(check_store(&root, uid).is_ok());
    }

    #[test]
    fn cli_that_did_not_reach_spawn_clears_its_hold_but_normal_exit_does_not() {
        let (_dir, root, bundle, uid) = cli_fixture();
        let denied = CliActive::reserve_in(PrivateDir::open(&bundle, uid).unwrap()).unwrap();
        assert!(check_store(&root, uid).is_err());
        denied.clear_unattempted().unwrap();
        assert!(check_store(&root, uid).is_ok());

        let active = CliActive::reserve_in(PrivateDir::open(&bundle, uid).unwrap()).unwrap();
        assert!(Command::new("/usr/bin/true").status().unwrap().success());
        drop(active);
        assert!(check_store(&root, uid).is_err());
    }

    fn cli_fixture() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::path::PathBuf,
        u32,
    ) {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bundle = root.join(BUNDLE);
        fs::DirBuilder::new().mode(0o700).create(&bundle).unwrap();
        (dir, root, bundle, unsafe { libc::geteuid() })
    }

    #[test]
    fn wrapper_exit_with_detached_child_and_no_inherited_lock_stays_on_hold() {
        let (_dir, root, bundle, uid) = cli_fixture();
        let active = CliActive::reserve_in(PrivateDir::open(&bundle, uid).unwrap()).unwrap();
        let mut wrapper = Command::new("/usr/bin/perl")
            .args([
                "-MPOSIX=setsid",
                "-e",
                r#"defined(my $pid = fork) or die "fork: $!";
                   if ($pid) { waitpid($pid, 0); exit }
                   setsid() >= 0 or die "setsid: $!";
                   $| = 1;
                   print "$$\n";
                   open STDOUT, ">", "/dev/null" or die $!;
                   exec "/bin/sleep", "5" or die $!;"#,
            ])
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let old_group = wrapper.id() as i32;
        let mut line = String::new();
        BufReader::new(wrapper.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let descendant: u32 = line.trim().parse().unwrap();
        let identity = process_identity(descendant, uid).unwrap().unwrap();
        wrapper.kill().unwrap();
        wrapper.wait().unwrap();
        drop(active);
        assert_eq!(process_identity(descendant, uid).unwrap(), Some(identity));
        assert_eq!(
            unsafe { libc::getpgid(descendant as i32) },
            descendant as i32
        );
        assert_eq!(unsafe { libc::kill(-old_group, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        let marker = fs::read_dir(&bundle)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let probe = open_record(&marker, uid).unwrap().unwrap();
        probe.try_lock().unwrap();
        drop(probe);
        let record = fs::read(&marker).unwrap();
        assert!(check_store(&root, uid).is_err());

        assert_eq!(process_identity(descendant, uid).unwrap(), Some(identity));
        assert_eq!(unsafe { libc::kill(descendant as i32, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + Duration::from_secs(3);
        while process_identity(descendant, uid).unwrap() == Some(identity) {
            assert!(Instant::now() < deadline, "detached fixture did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(check_store(&root, uid).is_err());
        assert_eq!(fs::read(marker).unwrap(), record);
    }
}
