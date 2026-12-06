use super::*;
use shared_types::managed_session::macos::process_identity;
use socket2::{Domain, SockAddr, Socket, Type};
use std::ffi::{CString, OsStr};
use std::os::unix::fs::FileTypeExt;

pub(super) fn put_once<T>(root: &PrivateDir, name: &CStr, value: &T) -> io::Result<()>
where
    T: Serialize + serde::de::DeserializeOwned + PartialEq,
{
    match write_record(root, name, value) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if &read_record::<T>(&root.open_private(name, false)?)? == value {
                Ok(())
            } else {
                Err(io::Error::other("已有关闭回执与本轮身份不符"))
            }
        }
        Err(e) => Err(e),
    }
}

fn hostname() -> io::Result<String> {
    let mut buf = [0i8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .map(str::to_owned)
        .map_err(io::Error::other)
}

fn socket_idle(path: &Path, uid: u32) -> io::Result<()> {
    if !path.is_absolute() || path.file_name() != Some(OsStr::new("SingletonSocket")) {
        return Err(io::Error::other("SingletonSocket 指向未知地址"));
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.file_type().is_socket() && m.uid() == uid => (),
        Ok(_) => return Err(io::Error::other("SingletonSocket 类型或归属异常")),
        Err(e) => return Err(e),
    }
    let s = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    s.set_nonblocking(true)?;
    match s.connect(&SockAddr::unix(path)?) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ECONNREFUSED | libc::ENOENT)) => Ok(()),
        _ => Err(io::Error::other(
            "Chrome 的 SingletonSocket 仍可接收连接或无法确认空闲",
        )),
    }
}

// Only unlink the three owned links inside the managed profile, never their
// external targets. Remove the singleton lock last so interrupted cleanup is retryable.
pub(super) fn clear_idle_holders(profile: &PrivateDir) -> io::Result<()> {
    profile.recheck()?;
    let uid = unsafe { libc::geteuid() };
    let mut links = Vec::new();
    for name in ["SingletonSocket", "SingletonCookie", "SingletonLock"] {
        let path = profile.path().join(name);
        if absent(&path)? {
            continue;
        }
        let m = fs::symlink_metadata(&path)?;
        if !m.file_type().is_symlink() || m.uid() != uid {
            return Err(io::Error::other("Chrome 占用标记类型或属主异常"));
        }
        let dest = fs::read_link(&path)?;
        match name {
            "SingletonLock" => {
                let (host, pid) = dest
                    .to_str()
                    .and_then(|v| v.rsplit_once('-'))
                    .ok_or_else(|| io::Error::other("无法识别 Chrome 锁持有人"))?;
                let pid: u32 = pid.parse().map_err(io::Error::other)?;
                if host != hostname()? || process_identity(pid, uid)?.is_some() {
                    return Err(io::Error::other("Chrome 锁仍有持有人或主机名不匹配"));
                }
            }
            "SingletonSocket" => socket_idle(&dest, uid)?,
            _ => (),
        }
        links.push((path, dest, m.dev(), m.ino()));
    }
    for (path, dest, dev, ino) in links {
        profile.recheck()?;
        let m = fs::symlink_metadata(&path)?;
        if (m.dev(), m.ino()) != (dev, ino) || fs::read_link(&path)? != dest {
            return Err(io::Error::other("检查期间 Chrome 占用发生变化"));
        }
        fs::remove_file(path)?;
    }
    profile.sync()?;
    no_chrome_holders(profile)
}

pub(crate) fn boot_time() -> io::Result<i64> {
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&tv);
    if unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != std::mem::size_of_val(&tv) || tv.tv_sec <= 0 {
        return Err(io::Error::other("无法确认本次系统启动时间"));
    }
    Ok(tv.tv_sec)
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Receipt {
    run_id: String,
    generation: String,
    profile: Ownership,
    owner: ProcessIdentity,
    basis: String,
    #[serde(default)]
    recorded_profile: Option<Ownership>,
    #[serde(default)]
    boot_relation: String,
    #[serde(default)]
    identity_rule: String,
}

pub fn recover(expected_run: Option<&SupervisedRun>) -> io::Result<String> {
    recover_product(PrivateDir::product(false), expected_run)
}

fn recover_product(
    root: io::Result<PrivateDir>,
    expected_run: Option<&SupervisedRun>,
) -> io::Result<String> {
    let root = match root {
        Err(error) if error.kind() == io::ErrorKind::NotFound && expected_run.is_some() => {
            return Err(io::Error::other("会话资料目录不可见，无法确认本轮关闭"));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "会话资料目录不存在",
            ));
        }
        result => result?,
    };
    recover_in(&root, boot_time()?, expected_run)
}

pub fn recover_before_first_launch() -> io::Result<String> {
    recover_before_first_launch_with(PrivateDir::recovery_root, scan_first_use_processes)
}

fn recover_before_first_launch_with(
    read_root: impl Fn() -> io::Result<Option<PrivateDir>>,
    scan: impl FnOnce() -> io::Result<()>,
) -> io::Result<String> {
    let Some(root) = read_root()? else {
        scan().map_err(|error| {
            io::Error::other(shared_types::managed_session::IncompleteFirstUseScan(error))
        })?;
        if read_root()?.is_some() {
            return Err(io::Error::other("检查期间隔离资料发生变化，请重试"));
        }
        return Ok("尚未初始化隔离资料，未发现遗留会话。".into());
    };
    recover_in(&root, boot_time()?, None)
}

fn scan_first_use_processes() -> io::Result<()> {
    let uid = unsafe { libc::geteuid() }.to_string();
    let processes = ps(&["-ww", "-U", &uid, "-o", "pid=,comm="])?;
    check_first_use_processes(&processes, std::process::id(), |pid| {
        ps(&["-ww", "-p", &pid.to_string(), "-o", "args="])
    })
}

fn ps(args: &[&str]) -> io::Result<String> {
    let output = std::process::Command::new("/bin/ps")
        .args(args)
        .env_clear()
        .output()?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(io::Error::other("无法确认会话进程清单"));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn check_first_use_processes(
    snapshot: &str,
    verifier: u32,
    chrome_args: impl Fn(u32) -> io::Result<String>,
) -> io::Result<()> {
    let mut saw_verifier = false;
    for row in snapshot.lines() {
        let (pid, executable) = row
            .trim()
            .split_once(char::is_whitespace)
            .ok_or_else(|| io::Error::other("无法解析会话进程清单"))?;
        let pid = pid.parse::<u32>().map_err(io::Error::other)?;
        if pid == verifier {
            saw_verifier = true;
            continue;
        }
        let executable = executable.trim_start();
        let executable = executable.strip_suffix(" (deleted)").unwrap_or(executable);
        let name = Path::new(executable).file_name().and_then(OsStr::to_str);
        let occupied = match name {
            Some("user-connect") => true,
            Some("mihomo") => {
                !executable.starts_with('/') || executable.contains("/claude-guard-connect-")
            }
            Some("Google Chrome") => {
                let args = chrome_args(pid)?;
                if args.trim().is_empty() {
                    return Err(io::Error::other("无法确认 Chrome 启动参数"));
                }
                args.contains("/ClaudeGuardUserMode/com.team.claude-guard/managed-chrome")
            }
            _ => false,
        };
        if occupied {
            return Err(io::Error::other("检测到仍在运行的 Guard 会话或隔离 Chrome"));
        }
    }
    if !saw_verifier {
        return Err(io::Error::other("会话进程清单不完整"));
    }
    Ok(())
}

fn recover_in(
    root: &PrivateDir,
    boot: i64,
    expected_run: Option<&SupervisedRun>,
) -> io::Result<String> {
    let slot = lock(root)?;
    let result = recover_locked(root, boot, expected_run);
    // A concurrent fork may still hold a copy of this descriptor until exec.
    // The recovery critical section has ended, so release the lock explicitly.
    let unlocked = slot.unlock();
    result.and_then(|detail| unlocked.map(|()| detail))
}

fn recover_locked(
    root: &PrivateDir,
    boot: i64,
    expected_run: Option<&SupervisedRun>,
) -> io::Result<String> {
    if !absent(&root.path().join("managed-chrome.reset-pending"))? {
        return Err(io::Error::other("资料重置尚未完成；已保留现场"));
    }
    let file = match root.open_private(ACTIVE, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound && expected_run.is_some() => {
            let run = expected_run.expect("known run");
            verify_closed_locked(root, run)
                .map_err(|e| io::Error::other(format!("本轮缺少经复核的关闭证据：{e}")))?;
            return Ok("本轮会话已确认关闭，登录资料已保留。".into());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !absent(&root.path().join(PROFILE))? {
                let (p, owner) = profile_at_boot(root, false, boot)?;
                no_chrome_holders(&p)?;
                refresh_markers(root, &owner, boot)?;
            }
            return Ok("无活动记录；可以重新执行启动前检查。".into());
        }
        Err(e) => return Err(e),
    };
    let r = match read_record::<ActiveRecord>(&file)? {
        ActiveRecord::Established(record) => record,
        ActiveRecord::Starting(record) => {
            if expected_run.is_some_and(|expected| {
                expected.run_id != record.run_id || expected.runner != record.runner
            }) {
                return Err(io::Error::other("初始化记录属于另一轮会话"));
            }
            record.check(true)?;
            record.record_closed(root)?;
            root.remove_record(ACTIVE, &file)?;
            return Ok("已确认本轮初始化资源关闭。".into());
        }
    };
    if expected_run
        .is_some_and(|expected| expected.run_id != r.run_id || expected.runner != r.owner)
    {
        return Err(io::Error::other("活动记录属于另一轮会话，无法确认本轮关闭"));
    }
    let (profile, owner) = profile_at_boot(root, false, boot)?;
    let legacy_prior = file.metadata()?.mtime() < boot
        && r.owner.started_seconds > 0
        && r.owner.started_seconds < boot as u64;
    let older_boot = r.profile.previous_boot(&owner, legacy_prior);
    if !r.profile.matches(&owner, legacy_prior) || !valid_id(&r.run_id) || !valid_id(&r.generation)
    {
        return Err(io::Error::other("活动记录与资料身份不符"));
    }
    if process_identity(r.owner.pid, owner.uid)? == Some(r.owner) {
        return Err(io::Error::other("原 Guard 会话仍在运行"));
    }
    if !absent(&root.path().join(FIRST_RELEASE.to_str().unwrap()))? {
        check_marker(root, FIRST_RELEASE, &owner, boot, false)?;
    }
    let mut closed = None;
    let basis = match &r.resources {
        Some(res) => {
            if res.ports.contains(&0) || res.ports[0] == res.ports[1] {
                return Err(io::Error::other("端口证据无效"));
            }
            let target = match res.target {
                Target::Created(id) => Some(id),
                Target::Reserved => None,
                Target::Spawning => match root.open_private(&closed_name(&r.run_id)?, false) {
                    Ok(file) => {
                        let existing: Closed = read_record(&file)?;
                        r.check_closure_identity(&existing)?;
                        existing.target
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound && older_boot => None,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(io::Error::other("Chrome 创建期间记录中断；请保存现场并重启本机后重新检查占用"));
                    }
                    Err(error) => return Err(error),
                },
            };
            let evidence = Closed {
                run_id: r.run_id.clone(), runner: r.owner, target,
                kernel: res.kernel, ports: res.ports, workspace: res.workspace.clone(),
            };
            evidence.check(true)?;
            if target.is_some() || !matches!(res.target, Target::Spawning) {
                r.check_closure_identity(&evidence)?;
                closed = Some(evidence);
            }
            if closed.is_some() { "recorded_processes_and_ports" } else { "reboot_after_spawn_gap" }
        }
        None if older_boot => "legacy_after_reboot",
        None => return Err(io::Error::other("旧版记录缺少端口及中继身份；请保存现场并重启此 guest 或 Mac，再点重新检查占用。登录资料将保留。")),
    };
    if expected_run.is_some() && closed.is_none() {
        return Err(io::Error::other("本轮缺少可复核的关闭证据"));
    }
    clear_idle_holders(&profile)?;
    if let Some(c) = closed {
        c.check(true)?;
        c.record_in(root)?;
    }
    refresh_markers(root, &owner, boot)?;
    let name = CString::new(format!("recovered-{}", r.run_id)).unwrap();
    let receipt = Receipt {
        run_id: r.run_id.clone(),
        generation: r.generation,
        profile: owner,
        owner: r.owner,
        basis: basis.into(),
        boot_relation: if older_boot {
            "prior_boot"
        } else {
            "same_or_unproven"
        }
        .into(),
        identity_rule: match (older_boot, r.profile.volume_uuid.is_some()) {
            (true, true) => "uid_inode_path_volume_uuid_dev_observed",
            (true, false) => "legacy_uid_inode_path_dev_observed",
            (false, true) => "uid_inode_path_volume_uuid_dev_required",
            (false, false) => "legacy_uid_inode_path_dev_required",
        }
        .into(),
        recorded_profile: Some(r.profile),
    };
    // An earlier attempt may have synced the receipt and stopped before unlinking active.
    // Preserve its original boot observations after rechecking the current occupants.
    match root.open_private(&name, false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            write_record(root, &name, &receipt)?;
        }
        Err(e) => return Err(e),
        Ok(f) => {
            let prior: Receipt = read_record(&f)?;
            if prior.run_id != receipt.run_id
                || prior.generation != receipt.generation
                || prior.owner != receipt.owner
                || prior.basis != receipt.basis
                || prior
                    .recorded_profile
                    .as_ref()
                    .is_some_and(|o| Some(o) != receipt.recorded_profile.as_ref())
                || !prior
                    .profile
                    .matches(&receipt.profile, f.metadata()?.mtime() < boot)
            {
                return Err(io::Error::other("已有恢复回执与活动记录不一致"));
            }
        }
    }
    root.remove_record(ACTIVE, &file)?;
    Ok(format!(
        "已恢复隔离资料，登录数据已保留。回执 recovered-{}",
        r.run_id
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::{
        fs::{symlink, PermissionsExt},
        net::UnixListener,
        process::CommandExt,
    };
    use std::process::Command;
    fn fixture() -> (tempfile::TempDir, PrivateDir, PrivateDir, Active) {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let uid = unsafe { libc::geteuid() };
        let root = PrivateDir::open(&temp.path().canonicalize().unwrap(), uid).unwrap();
        let (profile, owner) = profile_and_ownership(&root, true).unwrap();
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let old = process_identity(child.id(), uid).unwrap().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        fs::write(profile.path().join("login-sentinel"), "keep").unwrap();
        let active = Active {
            profile: owner,
            run_id: "d".repeat(32),
            generation: "e".repeat(32),
            owner: old,
            resources: None,
        };
        (temp, root, profile, active)
    }

    #[test]
    fn first_use_retry_reads_storage_and_processes_again() {
        use shared_types::managed_session::IncompleteFirstUseScan;
        use std::cell::Cell;
        let (temp, _, _, _) = fixture();
        let storage = temp.path().canonicalize().unwrap().join("unused-storage");
        let roots = Cell::new(0);
        let scans = Cell::new(0);
        let root = || {
            roots.set(roots.get() + 1);
            PrivateDir::recovery_root_at(&storage, unsafe { libc::geteuid() })
        };
        let retry = |snapshot| {
            recover_before_first_launch_with(root, || {
                scans.set(scans.get() + 1);
                check_first_use_processes(snapshot, 1, |_| {
                    Err(io::Error::other("Chrome 参数不可读"))
                })
            })
        };
        for snapshot in [
            "1 /app/user-connect\n2 /app/Google Chrome",
            "1 /app/user-connect\n3 /app/user-connect",
        ] {
            assert!(IncompleteFirstUseScan::is_reported_by(
                &retry(snapshot).unwrap_err()
            ));
        }
        assert!(retry("1 /app/user-connect").is_ok());
        assert_eq!((roots.get(), scans.get()), (4, 3));
        fs::create_dir(&storage).unwrap();
        let error = retry("1 /app/user-connect").unwrap_err();
        assert!(!IncompleteFirstUseScan::is_reported_by(&error));
        assert_eq!((roots.get(), scans.get()), (5, 3));
    }

    #[test]
    fn appearing_storage_between_first_use_checks_refuses_success() {
        let (_temp, root, _, _) = fixture();
        let checked = std::cell::Cell::new(false);
        let result = recover_before_first_launch_with(
            || {
                if checked.replace(true) {
                    PrivateDir::open(root.path(), unsafe { libc::geteuid() }).map(Some)
                } else {
                    Ok(None)
                }
            },
            || Ok(()),
        );
        assert!(result.unwrap_err().to_string().contains("检查期间"));
    }

    #[test]
    fn first_use_requires_absent_product_and_no_lingering_session() {
        let (temp, _root, _p, _) = fixture();
        let storage = temp.path().canonicalize().unwrap().join("unused-storage");
        let uid = unsafe { libc::geteuid() };
        assert!(PrivateDir::recovery_root_at(&storage, uid)
            .unwrap()
            .is_none());
        assert!(PrivateDir::open(&storage, uid).is_err());
        symlink("/nonexistent-fixture", &storage).unwrap();
        assert!(PrivateDir::recovery_root_at(&storage, uid).is_err());
        fs::remove_file(&storage).unwrap();
        fs::create_dir(&storage).unwrap();
        assert!(PrivateDir::recovery_root_at(&storage, uid).is_err());
        let snapshot = "1 /app/user-connect\n2 /app/Google Chrome";
        assert!(check_first_use_processes(snapshot, 1, |_| Ok("normal chrome".into())).is_ok());
        assert!(check_first_use_processes(snapshot, 1, |_| Ok("--user-data-dir=/Users/u/Library/Application Support/ClaudeGuardUserMode/com.team.claude-guard/managed-chrome".into())).is_err());
        assert!(
            check_first_use_processes(snapshot, 1, |_| Err(io::Error::other("unreadable")))
                .is_err()
        );
        assert!(check_first_use_processes(
            "1 /app/user-connect\n3 /app/user-connect",
            1,
            |_| unreachable!()
        )
        .is_err());
        assert!(check_first_use_processes("7 /app/unrelated", 1, |_| unreachable!()).is_err());
    }

    #[test]
    fn spawning_rename_sync_failure_can_close_and_reenter_on_same_boot() {
        let (_temp, root, profile, mut record) = fixture();
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let ports = [
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        ];
        let closed = Closed {
            run_id: record.run_id.clone(),
            runner: record.owner,
            kernel: record.owner,
            ports,
            target: None,
            workspace: None,
        };
        record.resources = Some(Resources {
            ports,
            kernel: record.owner,
            target: Target::Reserved,
            workspace: None,
        });
        let mut managed = ManagedPersistent {
            active: write_record(&root, ACTIVE, &record).unwrap(),
            owner: record.profile.clone(),
            _lock: lock(&root).unwrap(),
            profile,
            root: PrivateDir::open(root.path(), unsafe { libc::geteuid() }).unwrap(),
            record,
        };
        managed.root.fail_replacement_sync.set(true);
        assert_eq!(
            managed.spawning().unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        let saved: Active = read_record(&root.open_private(ACTIVE, false).unwrap()).unwrap();
        assert!(matches!(saved.resources.unwrap().target, Target::Reserved));
        drop((a, b));
        managed.finish(&closed).unwrap();
        let receipt: Closed = read_record(
            &root
                .open_private(&closed_name(&closed.run_id).unwrap(), false)
                .unwrap(),
        )
        .unwrap();
        assert!(receipt == closed);
        recover_in(&root, boot_time().unwrap(), None).unwrap();
        let _slot = lock(&root).unwrap();
        no_active_session(&root).unwrap();
    }

    #[test]
    fn created_rename_survives_sync_error_and_recovers_with_matching_receipt() {
        for report_target in [true, false] {
            let (_temp, root, p, mut r) = fixture();
            let uid = unsafe { libc::geteuid() };
            let a = TcpListener::bind("127.0.0.1:0").unwrap();
            let b = TcpListener::bind("127.0.0.1:0").unwrap();
            let ports = [
                a.local_addr().unwrap().port(),
                b.local_addr().unwrap().port(),
            ];
            let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
            let target = process_identity(child.id(), uid).unwrap().unwrap();
            let closed = Closed {
                run_id: r.run_id.clone(),
                runner: r.owner,
                kernel: r.owner,
                ports,
                target: report_target.then_some(target),
                workspace: None,
            };
            r.resources = Some(Resources {
                ports,
                kernel: r.owner,
                target: Target::Spawning,
                workspace: None,
            });
            let mut managed = ManagedPersistent {
                active: write_record(&root, ACTIVE, &r).unwrap(),
                owner: r.profile.clone(),
                _lock: lock(&root).unwrap(),
                profile: p,
                root: PrivateDir::open(root.path(), uid).unwrap(),
                record: r,
            };
            managed.root.fail_replacement_sync.set(true);
            assert_eq!(
                managed.created(target).unwrap_err().raw_os_error(),
                Some(libc::EIO)
            );
            let active: Active = read_record(&root.open_private(ACTIVE, false).unwrap()).unwrap();
            assert!(
                matches!(active.resources.unwrap().target, Target::Created(id) if id == target)
            );
            child.kill().unwrap();
            child.wait().unwrap();
            drop((a, b));
            let finished = managed.finish(&closed);
            let name = closed_name(&closed.run_id).unwrap();
            if report_target {
                finished.unwrap();
                assert!(!root.path().join(ACTIVE.to_str().unwrap()).exists());
                let prior: Closed = read_record(&root.open_private(&name, false).unwrap()).unwrap();
                assert_eq!(prior.target, Some(target));
            } else {
                assert!(finished
                    .unwrap_err()
                    .to_string()
                    .contains("target_identity"));
                assert!(root.open_private(&name, false).is_err());
            }
            recover_in(&root, 0, None).unwrap();
            recover_in(&root, 0, None).unwrap();
            let saved: Closed = read_record(&root.open_private(&name, false).unwrap()).unwrap();
            assert_eq!(saved.target, Some(target));
            assert!(!root.path().join(ACTIVE.to_str().unwrap()).exists());
        }
    }

    #[test]
    fn missing_directory_requires_first_use_and_missing_record_requires_known_run_evidence() {
        let (_temp, root, _profile, active) = fixture();
        let expected = SupervisedRun {
            run_id: active.run_id.clone(),
            runner: active.owner,
        };
        let uid = unsafe { libc::geteuid() };
        let missing = root.path().join("not-mounted");
        assert_eq!(
            recover_product(PrivateDir::open(&missing, uid), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(recover_product(PrivateDir::open(&missing, uid), Some(&expected)).is_err());
        assert!(recover_in(&root, boot_time().unwrap(), None).is_ok());
        assert!(recover_in(&root, boot_time().unwrap(), Some(&expected)).is_err());
        assert!(!root
            .path()
            .join(format!("closed-{}", active.run_id))
            .exists());
    }

    #[test]
    fn early_refusal_can_be_rechecked_only_for_the_bound_reaped_runner() {
        const FIXTURE: &str = "CG_TEST_EARLY_REFUSAL_FIXTURE_DIR";
        let run = "f".repeat(32);
        let uid = unsafe { libc::geteuid() };
        if let Some(path) = std::env::var_os(FIXTURE) {
            let root = PrivateDir::open(Path::new(&path), uid).unwrap();
            let runner = process_identity(std::process::id(), uid).unwrap().unwrap();
            record_early_refusal(&root, &run, runner).unwrap();
            assert!(
                recover_product(
                    Ok(root),
                    Some(&SupervisedRun {
                        run_id: run,
                        runner
                    })
                )
                .is_err(),
                "runner is still alive"
            );
            return;
        }
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().canonicalize().unwrap();
        let fixture = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "macos_usermode::profile::recovery::tests::early_refusal_can_be_rechecked_only_for_the_bound_reaped_runner"])
            .env(FIXTURE, &path).output().unwrap();
        assert!(
            fixture.status.success(),
            "{}",
            String::from_utf8_lossy(&fixture.stdout)
        );
        let root = PrivateDir::open(&path, uid).unwrap();
        let boot = boot_time().unwrap();
        let receipt: EarlyRefusal = read_record(
            &root
                .open_private(&early_refusal_name(&run).unwrap(), false)
                .unwrap(),
        )
        .unwrap();
        let expected = SupervisedRun {
            run_id: run.clone(),
            runner: receipt.runner,
        };
        let wrong_run = SupervisedRun {
            run_id: "1".repeat(32),
            runner: receipt.runner,
        };
        let (_, _, _, other) = self::fixture();
        let wrong_runner = SupervisedRun {
            run_id: run,
            runner: other.owner,
        };
        assert_ne!(wrong_runner.runner, expected.runner);
        assert!(recover_in(&root, boot, Some(&wrong_run)).is_err());
        assert!(recover_in(&root, boot, Some(&wrong_runner)).is_err());
        recover_in(&root, boot, Some(&expected)).unwrap();
        recover_in(&root, boot, Some(&expected)).unwrap();
        assert!(!root.path().join(PROFILE).exists());
        let active = root.open_private(ACTIVE, true).unwrap();
        assert!(recover_in(&root, boot, Some(&expected)).is_err());
        drop(active);
    }

    #[test]
    fn failed_first_bind_records_no_resources_and_does_not_touch_the_existing_listener() {
        let (_t, root, _p, active) = fixture();
        let expected = SupervisedRun {
            run_id: active.run_id,
            runner: active.owner,
        };
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let uid = unsafe { libc::geteuid() };
        let mut startup = Starting::reserve_in(
            PrivateDir::open(root.path(), uid).unwrap(),
            &expected.run_id,
            &active.generation,
            expected.runner,
        )
        .unwrap();
        startup.begin(StartupOperation::PublicListener).unwrap();
        assert!(matches!(
            read_record::<ActiveRecord>(&root.open_private(ACTIVE, false).unwrap()).unwrap(),
            ActiveRecord::Starting(StartupRecord {
                pending: Some(StartupOperation::PublicListener),
                ..
            })
        ));
        assert_eq!(
            TcpListener::bind(addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        startup.rejected(StartupOperation::PublicListener).unwrap();
        assert!(startup.finish().unwrap());
        assert!(recover_in(&root, 0, Some(&expected)).is_ok());
        assert_eq!(
            TcpListener::bind(addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn initialization_recovery_requires_the_actual_relay_listener_and_directory_to_be_gone() {
        let (_t, root, _p, active) = fixture();
        let uid = unsafe { libc::geteuid() };
        let expected = SupervisedRun {
            run_id: active.run_id,
            runner: active.owner,
        };
        let mut journal = Starting::reserve_in(
            PrivateDir::open(root.path(), uid).unwrap(),
            &expected.run_id,
            &active.generation,
            expected.runner,
        )
        .unwrap();
        journal.begin(StartupOperation::PublicListener).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let public_addr = listener.local_addr().unwrap();
        journal.public(public_addr.port()).unwrap();
        journal.begin(StartupOperation::Workspace).unwrap();
        let directory = tempfile::tempdir_in(root.path()).unwrap();
        journal.workspace(directory.path().to_owned()).unwrap();
        journal.begin(StartupOperation::RelayPort).unwrap();
        let port_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = port_probe.local_addr().unwrap();
        journal.relay_port(relay_addr.port()).unwrap();
        // Model a second descriptor still holding the recorded port after the
        // allocating handle is dropped (e.g. across a concurrent fork).
        let relay_holder = port_probe.try_clone().unwrap();
        drop(port_probe);
        journal.begin(StartupOperation::RelayProcess).unwrap();
        let mut relay = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        journal.relay_spawned(relay.id()).unwrap();
        journal
            .relay(process_identity(relay.id(), uid).unwrap().unwrap())
            .unwrap();
        let receipt = startup_closed_name(&expected.run_id).unwrap();
        let refuses = |reason: &str| {
            let error = recover_in(&root, 0, Some(&expected)).unwrap_err();
            assert!(
                error.to_string().contains(reason),
                "expected {reason}, got {error}"
            );
            assert!(root.open_private(ACTIVE, false).is_ok());
            assert_eq!(
                root.open_private(&receipt, false).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        };
        refuses("profile is occupied");
        journal.lock.unlock().unwrap();
        drop(journal);
        refuses("运行者或中继尚未退出");
        relay.kill().unwrap();
        relay.wait().unwrap();
        refuses(&format!("回环端口 {} ", public_addr.port()));
        drop(listener);
        await_fixture_release(|| TcpListener::bind(public_addr).map(drop));
        refuses(&format!("回环端口 {} ", relay_addr.port()));
        drop(relay_holder);
        await_fixture_release(|| TcpListener::bind(relay_addr).map(drop));
        refuses("中继临时目录未确认清理");
        directory.close().unwrap();
        recover_in(&root, 0, Some(&expected)).unwrap();
        recover_in(&root, 0, Some(&expected)).unwrap();
        assert!(root.open_private(&receipt, false).is_ok());
        assert!(!root.path().join("managed-chrome.active").exists());
    }

    #[test]
    fn initialized_record_that_replaced_startup_is_recovered_without_a_conflicting_receipt() {
        let (_t, root, _p, mut active) = fixture();
        let uid = unsafe { libc::geteuid() };
        let expected = SupervisedRun {
            run_id: active.run_id.clone(),
            runner: active.owner,
        };
        let start = Starting::reserve_in(
            PrivateDir::open(root.path(), uid).unwrap(),
            &active.run_id,
            &active.generation,
            active.owner,
        )
        .unwrap();
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        active.resources = Some(Resources {
            ports: [
                first.local_addr().unwrap().port(),
                second.local_addr().unwrap().port(),
            ],
            kernel: active.owner,
            target: Target::Reserved,
            workspace: None,
        });
        replace_active(&root, &start.active, &active).unwrap();
        drop((first, second));
        assert!(start.finish().is_err());
        assert!(!root
            .path()
            .join(
                startup_closed_name(&active.run_id)
                    .unwrap()
                    .to_str()
                    .unwrap()
            )
            .exists());
        recover_in(&root, 0, Some(&expected)).unwrap();
        recover_in(&root, 0, Some(&expected)).unwrap();
    }

    fn before_relay_registration(
        root: &PrivateDir,
        active: &Active,
    ) -> (Starting, TcpListener, tempfile::TempDir) {
        let uid = unsafe { libc::geteuid() };
        let mut journal = Starting::reserve_in(
            PrivateDir::open(root.path(), uid).unwrap(),
            &active.run_id,
            &active.generation,
            active.owner,
        )
        .unwrap();
        journal.begin(StartupOperation::PublicListener).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        journal
            .public(listener.local_addr().unwrap().port())
            .unwrap();
        journal.begin(StartupOperation::Workspace).unwrap();
        let workspace = tempfile::tempdir_in(root.path()).unwrap();
        journal.workspace(workspace.path().to_owned()).unwrap();
        journal.begin(StartupOperation::RelayPort).unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        journal
            .relay_port(reservation.local_addr().unwrap().port())
            .unwrap();
        journal.begin(StartupOperation::RelayProcess).unwrap();
        (journal, listener, workspace)
    }

    #[test]
    fn persisted_relay_wait_survives_a_busy_port_and_allows_idempotent_recovery() {
        let (_t, root, _p, active) = fixture();
        let expected = SupervisedRun {
            run_id: active.run_id.clone(),
            runner: active.owner,
        };
        let (mut journal, listener, workspace) = before_relay_registration(&root, &active);
        let address = listener.local_addr().unwrap();
        let receipt_name = startup_closed_name(&expected.run_id).unwrap();
        let mut relay = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = relay.id();
        journal.relay_spawned(pid).unwrap();
        assert!(relay.wait().unwrap().success());
        journal.record_relay_wait(&expected, pid).unwrap();
        workspace.close().unwrap();

        assert!(journal
            .finish()
            .unwrap_err()
            .to_string()
            .contains("回环端口"));
        assert!(root.open_private(&receipt_name, false).is_err());
        let partial: StartupRecord =
            read_record(&root.open_private(ACTIVE, false).unwrap()).unwrap();
        assert!(partial.pending.is_none());
        assert_eq!(partial.relay_pid, Some(pid));
        assert_eq!(partial.relay_reaped, Some(pid));
        assert!(partial.relay.is_none());
        assert!(recover_in(&root, 0, Some(&expected)).is_err());
        assert!(root.open_private(&receipt_name, false).is_err());

        drop(listener);
        await_fixture_release(|| TcpListener::bind(address).map(drop));
        let mut wrong_runner = expected.clone();
        wrong_runner.runner.started_seconds += 1;
        assert!(recover_in(&root, 0, Some(&wrong_runner)).is_err());
        assert!(root.open_private(&receipt_name, false).is_err());
        recover_in(&root, 0, Some(&expected)).unwrap();
        recover_in(&root, 0, Some(&expected)).unwrap();
        assert!(root.open_private(ACTIVE, false).is_err());
        let receipt: StartupRecord =
            read_record(&root.open_private(&receipt_name, false).unwrap()).unwrap();
        assert!(receipt == partial);
    }

    #[test]
    fn a_pending_relay_stays_unconfirmed_without_a_matching_owned_wait() {
        let (_t, root, _p, active) = fixture();
        let expected = SupervisedRun {
            run_id: active.run_id.clone(),
            runner: active.owner,
        };
        let (mut journal, listener, workspace) = before_relay_registration(&root, &active);
        let mut relay = Command::new("/usr/bin/true").spawn().unwrap();
        let mut other = Command::new("/usr/bin/true").spawn().unwrap();
        let (pid, other_pid) = (relay.id(), other.id());
        journal.relay_spawned(pid).unwrap();
        assert!(other.wait().unwrap().success());
        assert!(journal.record_relay_wait(&expected, other_pid).is_err());
        let mut wrong_run = expected.clone();
        wrong_run.run_id = active.generation;
        assert!(relay.wait().unwrap().success());
        assert!(journal.record_relay_wait(&wrong_run, pid).is_err());
        let mut wrong_start = expected.clone();
        wrong_start.runner.started_microseconds =
            (expected.runner.started_microseconds + 1) % 1_000_000;
        assert!(journal.record_relay_wait(&wrong_start, pid).is_err());
        drop(listener);
        workspace.close().unwrap();
        assert!(journal.finish().is_err());

        let partial: StartupRecord =
            read_record(&root.open_private(ACTIVE, false).unwrap()).unwrap();
        assert!(partial.pending == Some(StartupOperation::RelayProcess));
        assert_eq!(partial.relay_pid, Some(pid));
        assert_eq!(partial.relay_reaped, None);
        for _ in 0..2 {
            assert!(recover_in(&root, 0, Some(&expected)).is_err());
        }
        assert!(root
            .open_private(&startup_closed_name(&expected.run_id).unwrap(), false)
            .is_err());
        assert!(root.open_private(ACTIVE, false).is_ok());
    }

    #[test]
    fn retained_spawning_only_reenters_with_a_matching_target_receipt() {
        for fault in [
            "no_target",
            "runner",
            "kernel",
            "port",
            "live_target",
            "none",
        ] {
            let (_t, root, _p, mut active) = fixture();
            let (_, _, _, prior) = fixture();
            let uid = unsafe { libc::geteuid() };
            let mut browser = Command::new("/bin/sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .unwrap();
            let target = process_identity(browser.id(), uid).unwrap().unwrap();
            if fault != "live_target" {
                browser.kill().unwrap();
                browser.wait().unwrap();
            }
            let first = TcpListener::bind("127.0.0.1:0").unwrap();
            let second = TcpListener::bind("127.0.0.1:0").unwrap();
            let ports = [
                first.local_addr().unwrap().port(),
                second.local_addr().unwrap().port(),
            ];
            drop((first, second));
            active.resources = Some(Resources {
                ports,
                kernel: prior.owner,
                target: Target::Spawning,
                workspace: None,
            });
            write_record(&root, ACTIVE, &active).unwrap();
            let expected = SupervisedRun {
                run_id: active.run_id.clone(),
                runner: active.owner,
            };
            let closed = Closed {
                run_id: active.run_id.clone(),
                runner: if fault == "runner" {
                    prior.owner
                } else {
                    active.owner
                },
                kernel: if fault == "kernel" {
                    active.owner
                } else {
                    prior.owner
                },
                ports: if fault == "port" {
                    [ports[1], ports[0]]
                } else {
                    ports
                },
                target: (fault != "no_target").then_some(target),
                workspace: None,
            };
            closed.record_in(&root).unwrap();
            let result = recover_in(&root, 0, Some(&expected));
            if fault == "none" {
                result.unwrap();
                recover_in(&root, 0, Some(&expected)).unwrap();
                assert!(!root.path().join("managed-chrome.active").exists());
                assert_eq!(
                    read_record::<Closed>(
                        &root
                            .open_private(&closed_name(&expected.run_id).unwrap(), false)
                            .unwrap()
                    )
                    .unwrap(),
                    closed
                );
            } else {
                assert!(result.is_err(), "{fault}");
                assert!(
                    root.path().join("managed-chrome.active").exists(),
                    "{fault}"
                );
            }
            if browser.try_wait().unwrap().is_none() {
                browser.kill().unwrap();
            }
            browser.wait().unwrap();
        }
    }
    #[test]
    fn legacy_requires_boot_boundary_and_refuses_a_live_socket_then_preserves_data() {
        let (_t, root, p, mut r) = fixture();
        r.profile.boot_uuid = None;
        r.profile.volume_uuid = None;
        write_record(&root, ACTIVE, &r).unwrap();
        let outside = root.path().join("SingletonSocket");
        let socket = UnixListener::bind(&outside).unwrap();
        symlink(&outside, p.path().join("SingletonSocket")).unwrap();
        symlink(
            format!("{}-{}", hostname().unwrap(), r.owner.pid),
            p.path().join("SingletonLock"),
        )
        .unwrap();
        symlink("123", p.path().join("SingletonCookie")).unwrap();
        assert!(recover_in(&root, boot_time().unwrap(), None)
            .unwrap_err()
            .to_string()
            .contains("旧版"));
        let later = chrono::Utc::now().timestamp() + 10;
        assert!(recover_in(&root, later, None).is_err());
        assert!(root.path().join("managed-chrome.active").exists());
        drop(socket);
        await_fixture_release(|| socket_idle(&outside, unsafe { libc::geteuid() }));
        recover_in(&root, later, None).unwrap();
        assert!(outside.exists());
        assert_eq!(fs::read(p.path().join("login-sentinel")).unwrap(), b"keep");
        assert!(root.path().join(format!("recovered-{}", r.run_id)).exists());
        assert!(!root.path().join(format!("closed-{}", r.run_id)).exists());
        assert!(recover_in(&root, later, None).is_ok());
    }
    #[test]
    fn legacy_device_change_requires_reboot_and_preserves_first_release() {
        let (_t, root, p, mut r) = fixture();
        let actual = r.profile.clone();
        r.profile.dev = actual.dev + 1;
        r.profile.boot_uuid = None;
        r.profile.volume_uuid = None;
        let owner = root.open_private(OWNER, false).unwrap();
        root.remove_record(OWNER, &owner).unwrap();
        write_record(&root, OWNER, &r.profile).unwrap();
        write_record(&root, FIRST_RELEASE, &r.profile).unwrap();
        write_record(&root, ACTIVE, &r).unwrap();
        symlink(
            root.path().join("gone/SingletonSocket"),
            p.path().join("SingletonSocket"),
        )
        .unwrap();
        assert!(recover_in(&root, 0, None).is_err());
        assert!(root.path().join("managed-chrome.active").exists());
        let later = chrono::Utc::now().timestamp() + 10;
        recover_in(&root, later, None).unwrap();
        let (_, now) = profile_and_ownership(&root, false).unwrap();
        assert!(first_release(&root, &now).unwrap());
        assert_eq!(
            read_record::<Ownership>(&root.open_private(OWNER, false).unwrap()).unwrap(),
            actual
        );
        let name = CString::new(format!("recovered-{}", r.run_id)).unwrap();
        let receipt: Receipt = read_record(&root.open_private(&name, false).unwrap()).unwrap();
        assert_eq!(receipt.recorded_profile.unwrap().dev, r.profile.dev);
        assert_eq!(receipt.profile.dev, actual.dev);
        assert_eq!(receipt.identity_rule, "legacy_uid_inode_path_dev_observed");
        assert!(!root.path().join(format!("closed-{}", r.run_id)).exists());
        assert_eq!(fs::read(p.path().join("login-sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn recorded_boot_does_not_override_volume_or_stable_profile_identity() {
        let (_t, _root, _p, r) = fixture();
        let mut other = r.profile.clone();
        other.dev += 1;
        assert!(!r.profile.matches(&other, true));
        other.boot_uuid = Some("a1a1a1a1-2222-3333-4444-555555555555".into());
        assert!(r.profile.matches(&other, false));
        other.volume_uuid = Some("00".repeat(16));
        assert!(!r.profile.matches(&other, true));
        other.volume_uuid = r.profile.volume_uuid.clone();
        other.inode += 1;
        assert!(!r.profile.matches(&other, true));
        other.inode = r.profile.inode;
        other.uid += 1;
        assert!(!r.profile.matches(&other, true));
        other.uid = r.profile.uid;
        other.canonical.push("changed");
        assert!(!r.profile.matches(&other, true));
    }

    #[test]
    fn complete_record_checks_lock_process_and_ports_and_can_resume_after_receipt() {
        let (_t, root, p, mut r) = fixture();
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let ports = [
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        ];
        let live = process_identity(std::process::id(), unsafe { libc::geteuid() })
            .unwrap()
            .unwrap();
        r.resources = Some(Resources {
            kernel: r.owner,
            target: Target::Created(live),
            ports,
            workspace: None,
        });
        let file = write_record(&root, ACTIVE, &r).unwrap();
        let slot = lock(&root).unwrap();
        assert!(recover_in(&root, 0, None).is_err());
        slot.unlock().unwrap();
        drop(slot);
        assert!(recover_in(&root, 0, None)
            .unwrap_err()
            .to_string()
            .contains("live"));
        root.remove_record(ACTIVE, &file).unwrap();
        let (_, _, _, exited_target) = fixture();
        r.resources.as_mut().unwrap().target = Target::Created(exited_target.owner);
        write_record(&root, ACTIVE, &r).unwrap();
        assert!(recover_in(&root, 0, None)
            .unwrap_err()
            .to_string()
            .contains("端口"));
        drop((a, b));
        Closed {
            run_id: r.run_id.clone(),
            runner: r.owner,
            kernel: r.owner,
            ports,
            target: Some(exited_target.owner),
            workspace: None,
        }
        .record_in(&root)
        .unwrap();
        let (_, _, _, other) = fixture();
        let expected = SupervisedRun {
            run_id: r.run_id.clone(),
            runner: r.owner,
        };
        let wrong_run = SupervisedRun {
            run_id: "1".repeat(32),
            runner: r.owner,
        };
        let wrong_runner = SupervisedRun {
            run_id: r.run_id.clone(),
            runner: other.owner,
        };
        assert!(recover_in(&root, 0, Some(&wrong_run)).is_err());
        assert!(recover_in(&root, 0, Some(&wrong_runner)).is_err());
        assert!(root.path().join("managed-chrome.active").exists());
        recover_in(&root, 0, Some(&expected)).unwrap();
        assert!(recover_in(&root, 0, Some(&expected)).is_ok());
        assert!(recover_in(&root, 0, Some(&wrong_run)).is_err());
        assert!(recover_in(&root, 0, Some(&wrong_runner)).is_err());
        assert!(root.path().join(format!("closed-{}", r.run_id)).exists());
        assert!(p.path().join("login-sentinel").exists());
    }
}
