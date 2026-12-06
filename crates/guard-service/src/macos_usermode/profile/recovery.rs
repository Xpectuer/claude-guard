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

fn boot_time() -> io::Result<i64> {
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
}

pub fn recover() -> io::Result<String> {
    let root = PrivateDir::product(false)?;
    recover_in(&root, boot_time()?)
}

fn recover_in(root: &PrivateDir, boot: i64) -> io::Result<String> {
    let _slot = lock(root)?;
    if !absent(&root.path().join("managed-chrome.reset-pending"))? {
        return Err(io::Error::other("资料重置尚未完成；已保留现场"));
    }
    let file = match root.open_private(ACTIVE, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !absent(&root.path().join(PROFILE))? {
                let (p, _) = profile_and_ownership(root, false)?;
                no_chrome_holders(&p)?;
            }
            return Ok("无活动记录；可以重新执行启动前检查。".into());
        }
        Err(e) => return Err(e),
    };
    let r: Active = read_record(&file)?;
    let (profile, owner) = profile_and_ownership(root, false)?;
    if owner != r.profile || !valid_id(&r.run_id) || !valid_id(&r.generation) {
        return Err(io::Error::other("活动记录与资料身份不符"));
    }
    if process_identity(r.owner.pid, owner.uid)? == Some(r.owner) {
        return Err(io::Error::other("原 Guard 会话仍在运行"));
    }
    let older_boot = file.metadata()?.mtime() < boot
        && r.owner.started_seconds > 0
        && r.owner.started_seconds < boot as u64;
    let mut closed = None;
    let basis=match r.resources {
        Some(ref res)=>{
            if res.ports.contains(&0) || res.ports[0]==res.ports[1] {return Err(io::Error::other("端口证据无效"));}
            let target=match res.target {Target::Created(id)=>Some(id),Target::Reserved=>None,Target::Spawning if older_boot=>None,Target::Spawning=>return Err(io::Error::other("Chrome 创建期间记录中断；请保存现场并重启本机后重新检查占用"))};
            let evidence=Closed{run_id:r.run_id.clone(),runner:r.owner,target,kernel:res.kernel,ports:res.ports};
            evidence.check(true)?;
            if !matches!(res.target,Target::Spawning) {closed=Some(evidence);}
            if closed.is_some() {"recorded_processes_and_ports"} else {"reboot_after_spawn_gap"}
        }
        None if older_boot=>"legacy_after_reboot",
        None=>return Err(io::Error::other("旧版记录缺少端口及中继身份；请保存现场并重启此 guest 或 Mac，再点重新检查占用。登录资料将保留。")),
    };
    clear_idle_holders(&profile)?;
    if let Some(c) = closed {
        c.check(true)?;
        c.record_in(root)?;
    }
    let name = CString::new(format!("recovered-{}", r.run_id)).unwrap();
    put_once(
        root,
        &name,
        &Receipt {
            run_id: r.run_id.clone(),
            generation: r.generation,
            profile: owner,
            owner: r.owner,
            basis: basis.into(),
        },
    )?;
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
    fn legacy_requires_boot_boundary_and_refuses_a_live_socket_then_preserves_data() {
        let (_t, root, p, r) = fixture();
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
        assert!(recover_in(&root, boot_time().unwrap())
            .unwrap_err()
            .to_string()
            .contains("旧版"));
        let later = chrono::Utc::now().timestamp() + 10;
        assert!(recover_in(&root, later).is_err());
        assert!(root.path().join("managed-chrome.active").exists());
        drop(socket);
        recover_in(&root, later).unwrap();
        assert!(outside.exists());
        assert_eq!(fs::read(p.path().join("login-sentinel")).unwrap(), b"keep");
        assert!(root.path().join(format!("recovered-{}", r.run_id)).exists());
        assert!(!root.path().join(format!("closed-{}", r.run_id)).exists());
        assert!(recover_in(&root, later).is_ok());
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
        });
        let file = write_record(&root, ACTIVE, &r).unwrap();
        let slot = lock(&root).unwrap();
        assert!(recover_in(&root, 0).is_err());
        drop(slot);
        assert!(recover_in(&root, 0)
            .unwrap_err()
            .to_string()
            .contains("live"));
        root.remove_record(ACTIVE, &file).unwrap();
        r.resources.as_mut().unwrap().target = Target::Created(r.owner);
        write_record(&root, ACTIVE, &r).unwrap();
        assert!(recover_in(&root, 0)
            .unwrap_err()
            .to_string()
            .contains("端口"));
        drop((a, b));
        Closed {
            run_id: r.run_id.clone(),
            runner: r.owner,
            kernel: r.owner,
            ports,
            target: Some(r.owner),
        }
        .record_in(&root)
        .unwrap();
        recover_in(&root, 0).unwrap();
        assert!(root.path().join(format!("closed-{}", r.run_id)).exists());
        assert!(p.path().join("login-sentinel").exists());
    }
}
