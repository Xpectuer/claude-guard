//! OS-level process inspection, three-state classification (`Gone`/`ForeignOrNonTarget`/`Alive`),
//! process instance identity (`(pid, start_stamp)`), and graceful-then-bounded termination
//! shared by `chrome_launcher` and `claude_launcher`.

/// Monotonic OS-bound process instance identity preventing PID reuse races between scan and exit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcInstanceId {
    pub pid: u32,
    pub start_stamp: String,
}

/// Result of re-verifying a process's command-line/executable right before signaling it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyTargetResult {
    Confirmed,
    Mismatch,
    AlreadyExited,
}

/// Capture live `(pid, start_stamp)` for a newly spawned child process if still running.
pub fn capture_proc_instance_id(pid: u32) -> Option<ProcInstanceId> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::geteuid() };
        match query_macos_proc_bsd_checked(pid, uid) {
            Ok(ProcInspectStatus::Alive(info)) => Some(ProcInstanceId {
                pid,
                start_stamp: info.start_stamp_string(),
            }),
            Err(error) => {
                tracing::warn!(pid, %error, "could not capture spawned process identity");
                None
            }
            _ => None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        match query_linux_proc_starttime(pid) {
            Ok(ProcInspectStatus::Alive(start_stamp)) => Some(ProcInstanceId { pid, start_stamp }),
            _ => None,
        }
    }
    #[cfg(windows)]
    {
        let Ok((sid, sess)) = current_windows_sid_and_session() else {
            return None;
        };
        match inspect_windows_process_strict(pid, &sid, sess, Some(sess), None) {
            Ok(ProcInspectStatus::Alive(d)) => Some(ProcInstanceId {
                pid,
                start_stamp: d.creation_filetime.to_string(),
            }),
            _ => None,
        }
    }
}

/// Strict three-state result for process inspection (never folds unknown errors into empty!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcInspectStatus<T> {
    Gone,
    ForeignOrNonTarget,
    Alive(T),
}

/// Cross-platform helper matching ONLY `ESRCH (3)` ("no such process") for `PROC_PIDTBSDINFO` /
/// `proc_pidpath` / `KERN_PROCARGS2` direct missing-process confirmation. Note `ENOENT (2)` is
/// NOT treated directly as missing — callers MUST recheck `PROC_PIDTBSDINFO` instance identity so a
/// live process whose on-disk executable was unlinked is never silently skipped as exited.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn is_macos_proc_esrch_errno(errno: Option<i32>) -> bool {
    #[cfg(unix)]
    {
        errno == Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        errno == Some(3)
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn is_macos_proc_enoent_errno(errno: Option<i32>) -> bool {
    #[cfg(unix)]
    {
        errno == Some(libc::ENOENT)
    }
    #[cfg(not(unix))]
    {
        errno == Some(2)
    }
}

pub(crate) fn macos_errno_detail(errno: Option<i32>) -> String {
    match errno.filter(|&code| code != 0) {
        Some(code) => format!("errno={code} ({})", std::io::Error::from_raw_os_error(code)),
        None => "no errno reported".into(),
    }
}

/// Pure helper classifying failed macOS `proc_pidinfo(PROC_PIDTBSDINFO)` errno results.
/// ONLY confirmed `ESRCH (3)` maps to `Gone`; `ENOENT`, `EPERM`, `EACCES`, and unknown errors
/// MUST fail closed.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn classify_macos_proc_bsd_errno<T>(
    pid: u32,
    errno: Option<i32>,
) -> Result<ProcInspectStatus<T>, String> {
    if is_macos_proc_esrch_errno(errno) {
        tracing::debug!(pid, error = %macos_errno_detail(errno), "proc_pidinfo(PROC_PIDTBSDINFO) found no process");
        return Ok(ProcInspectStatus::Gone);
    }
    Err(format!(
        "proc_pidinfo(PROC_PIDTBSDINFO) failed for pid {pid} ({})",
        macos_errno_detail(errno)
    ))
}

/// Pure helper classifying macOS `proc_pidpath` results with instance recheck callback on
/// `ENOENT (2)`: skips `ESRCH (3)` directly as `Gone`, delegates `ENOENT (2)` to `on_enoent`
/// (`PROC_PIDTBSDINFO` instance verification), and fails closed on `EPERM`, `EACCES`, truncation,
/// invalid UTF-8, or unknown errors.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn classify_macos_proc_path_result_with<E>(
    pid: u32,
    plen: isize,
    buf_len: usize,
    errno: Option<i32>,
    raw_bytes: &[u8],
    on_enoent: E,
) -> Result<ProcInspectStatus<String>, String>
where
    E: FnOnce() -> Result<ProcInspectStatus<String>, String>,
{
    if plen <= 0 {
        tracing::debug!(pid, rc = plen, error = %macos_errno_detail(errno), "proc_pidpath(PROC_PIDPATHINFO) did not return a path");
        if is_macos_proc_esrch_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        if is_macos_proc_enoent_errno(errno) {
            return on_enoent();
        }
        return Err(format!(
            "proc_pidpath(PROC_PIDPATHINFO) failed for pid {pid} (rc={plen}, {})",
            macos_errno_detail(errno)
        ));
    }
    let len = plen as usize;
    if len >= buf_len || len > raw_bytes.len() {
        return Err(format!("proc_pidpath(PROC_PIDPATHINFO) truncated output for pid {pid}"));
    }
    let exe = std::str::from_utf8(&raw_bytes[..len])
        .map_err(|_| format!("proc_pidpath(PROC_PIDPATHINFO) returned non-UTF-8 path for pid {pid}"))?;
    Ok(ProcInspectStatus::Alive(exe.to_string()))
}

fn kern_procargs2_header(abuf: &[u8]) -> Result<(usize, std::ops::Range<usize>), String> {
    if abuf.len() < 8 {
        return Err("KERN_PROCARGS2 buffer shorter than 8 bytes".into());
    }
    let argc = i32::from_ne_bytes(
        abuf[..4]
            .try_into()
            .map_err(|_| "KERN_PROCARGS2 header read failed".to_string())?,
    );
    if !(1..=65_536).contains(&argc) {
        return Err(format!("KERN_PROCARGS2 invalid argc ({argc})"));
    }

    let start = size_of::<i32>();
    let Some(exec_rel_end) = abuf[start..].iter().position(|&b| b == 0) else {
        return Err("KERN_PROCARGS2 exec_path truncated without NUL terminator".into());
    };
    Ok((argc as usize, start..start + exec_rel_end))
}

/// Strictly parse a raw macOS `KERN_PROCARGS2` buffer, failing explicitly on truncation,
/// out-of-range `argc`, unterminated arguments, or invalid UTF-8 (R2 P1-A).
pub fn parse_kern_procargs2_buffer(abuf: &[u8]) -> Result<Vec<String>, String> {
    let (argc, exec_path) = kern_procargs2_header(abuf)?;
    let mut pos = exec_path.end + 1;
    while pos < abuf.len() && abuf[pos] == 0 {
        pos += 1;
    }

    let mut argv = Vec::with_capacity(argc);
    for idx in 0..argc {
        if pos >= abuf.len() {
            return Err(format!(
                "KERN_PROCARGS2 buffer truncated before argv[{idx}] of {argc}"
            ));
        }
        let Some(rel_end) = abuf[pos..].iter().position(|&b| b == 0) else {
            return Err(format!(
                "KERN_PROCARGS2 argv[{idx}] missing NUL terminator (truncated)"
            ));
        };
        let arg = std::str::from_utf8(&abuf[pos..pos + rel_end]).map_err(|_| {
            format!("KERN_PROCARGS2 argv[{idx}] contains invalid UTF-8 bytes")
        })?;
        argv.push(arg.to_string());
        pos += rel_end + 1;
    }
    Ok(argv)
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacOsProcBsd {
    pub uid: u32,
    pub start_tvsec: u64,
    pub start_tvusec: u64,
    exec_name: [u8; 32],
}

#[cfg(any(target_os = "macos", test))]
impl MacOsProcBsd {
    #[cfg(target_os = "macos")]
    pub fn start_stamp_string(&self) -> String {
        format!("{}:{}", self.start_tvsec, self.start_tvusec)
    }

    pub(crate) fn complete_exec_name(&self) -> Option<&str> {
        let end = self.exec_name.iter().position(|&byte| byte == 0)?;
        if end == 0 || end == self.exec_name.len() - 1 {
            return None;
        }
        std::str::from_utf8(&self.exec_name[..end]).ok()
    }

    pub(crate) fn truncated_exec_name_prefix(&self) -> Option<&[u8]> {
        let (&terminator, prefix) = self.exec_name.split_last()?;
        (terminator == 0 && !prefix.contains(&0)).then_some(prefix)
    }
}

/// Read the live effective UID across user boundaries. The caller must also bind the PID to an
/// instance, since this flavor only returns basic attributes and can observe a reused PID.
#[cfg(target_os = "macos")]
pub(crate) fn query_macos_live_effective_uid(pid: libc::pid_t) -> Result<u32, String> {
    match query_macos_short_uid(pid)? {
        ProcInspectStatus::Alive(uid) => Ok(uid),
        _ => Err(format!(
            "proc_pidinfo(PROC_PIDT_SHORTBSDINFO) found no live pid {pid}"
        )),
    }
}

#[cfg(target_os = "macos")]
fn query_macos_short_uid(pid: libc::pid_t) -> Result<ProcInspectStatus<u32>, String> {
    const OP: &str = "proc_pidinfo(PROC_PIDT_SHORTBSDINFO)";
    const SZOMB: u32 = 5;
    let mut info = unsafe { std::mem::zeroed::<libc::proc_bsdshortinfo>() };
    let size = size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdshortinfo).cast(),
            size,
        )
    };
    if rc <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if is_macos_proc_esrch_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        return Err(format!(
            "{OP} failed for pid {pid} (rc={rc}, {})",
            macos_errno_detail(errno)
        ));
    }
    if rc != size {
        return Err(format!(
            "{OP} returned {rc} bytes for pid {pid}, expected {size}"
        ));
    }
    if info.pbsi_pid != pid as u32 {
        return Err(format!(
            "{OP} returned pid {} when querying pid {pid}",
            info.pbsi_pid
        ));
    }
    if info.pbsi_status == SZOMB {
        return Ok(ProcInspectStatus::Gone);
    }
    Ok(ProcInspectStatus::Alive(info.pbsi_uid))
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_bsd_checked(
    pid: u32,
    expected_uid: u32,
) -> Result<ProcInspectStatus<MacOsProcBsd>, String> {
    const PROC_PIDTBSDINFO: libc::c_int = 3;
    const MAXCOMLEN: usize = 16;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        pbi_uid: libc::uid_t,
        pbi_gid: libc::gid_t,
        pbi_ruid: libc::uid_t,
        pbi_rgid: libc::gid_t,
        pbi_svuid: libc::uid_t,
        pbi_svgid: libc::gid_t,
        rfu_1: u32,
        pbi_comm: [u8; MAXCOMLEN],
        pbi_name: [u8; 2 * MAXCOMLEN],
        pbi_nfiles: u32,
        pbi_pgid: u32,
        pbi_pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        pbi_nice: i32,
        pbi_start_tvsec: u64,
        pbi_start_tvusec: u64,
    }

    extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let expected_sz = std::mem::size_of::<ProcBsdInfo>() as libc::c_int;
    let rc = unsafe {
        proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut ProcBsdInfo).cast::<libc::c_void>(),
            expected_sz,
        )
    };
    if rc <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::EPERM) {
            match query_macos_short_uid(pid as libc::pid_t) {
                Ok(ProcInspectStatus::Alive(uid)) if uid != expected_uid => {
                    return Ok(ProcInspectStatus::ForeignOrNonTarget);
                }
                Ok(ProcInspectStatus::Gone) => return Ok(ProcInspectStatus::Gone),
                Err(error) => {
                    return Err(format!(
                        "proc_pidinfo(PROC_PIDTBSDINFO) failed for pid {pid} ({}); {error}",
                        macos_errno_detail(errno)
                    ));
                }
                _ => {}
            }
        }
        return classify_macos_proc_bsd_errno(pid, errno);
    }
    if rc != expected_sz || info.pbi_pid != pid {
        return Err(format!(
            "proc_pidinfo(PROC_PIDTBSDINFO) returned mismatched size/pid for {pid}"
        ));
    }
    // Darwin <sys/proc.h>: `SZOMB = 5` (terminated process awaiting parent waitpid).
    const SZOMB: u32 = 5;
    if info.pbi_status == SZOMB {
        return Ok(ProcInspectStatus::Gone);
    }
    if info.pbi_uid != expected_uid {
        return Ok(ProcInspectStatus::ForeignOrNonTarget);
    }
    Ok(ProcInspectStatus::Alive(MacOsProcBsd {
        uid: info.pbi_uid,
        start_tvsec: info.pbi_start_tvsec,
        start_tvusec: info.pbi_start_tvusec,
        exec_name: info.pbi_name,
    }))
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_path_checked(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<String>, String> {
    read_macos_proc_path(pid, || {
        recheck_macos_proc_instance(
            "proc_pidpath(PROC_PIDPATHINFO)",
            "ENOENT",
            pid,
            expected_uid,
            prior_stamp,
        )
    })
}

#[cfg(target_os = "macos")]
fn read_macos_proc_path(
    pid: u32,
    on_enoent: impl FnOnce() -> Result<ProcInspectStatus<String>, String>,
) -> Result<ProcInspectStatus<String>, String> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    let mut pbuf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let plen = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            pbuf.as_mut_ptr().cast::<libc::c_void>(),
            pbuf.len() as u32,
        )
    };
    let errno = if plen <= 0 {
        std::io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    classify_macos_proc_path_result_with(pid, plen as isize, pbuf.len(), errno, &pbuf, on_enoent)
}

/// Verify that a pre-read and post-read instance stamp match identically.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn verify_before_after_stamp_match(
    pid: u32,
    before_stamp: &str,
    after_stamp: &str,
) -> Result<(), String> {
    if before_stamp != after_stamp {
        return Err(format!(
            "pid {pid} start time drifted during inspection (`{before_stamp}` -> `{after_stamp}`, possible PID reuse)"
        ));
    }
    Ok(())
}

/// Pure helper classifying unreadable macOS `proc_pidpath` / `KERN_PROCARGS2` (`ENOENT`/`EINVAL`)
/// results AFTER rechecking live BSD process identity (`PROC_PIDTBSDINFO`): ONLY confirmed `Gone`
/// (`ESRCH`/`SZOMB`), `ForeignOrNonTarget` (UID changed), or a changed `start_stamp` (old instance
/// already exited) maps to `Gone`/`ForeignOrNonTarget`. If the exact original instance is still
/// `Alive` (e.g. executable was unlinked on disk while process kept running) or recheck fails,
/// fails closed with `Err` so unknown live processes never get silently skipped or allow TUN stop!
#[cfg_attr(not(unix), allow(dead_code))]
pub fn classify_macos_recheck_result<T>(
    op: &str,
    reason: &str,
    pid: u32,
    bsd_recheck: Result<ProcInspectStatus<String>, String>,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
    let diagnostic = match reason {
        "ENOENT" => format!("ENOENT ({})", macos_errno_detail(Some(2))),
        "EINVAL" => format!("EINVAL ({})", macos_errno_detail(Some(22))),
        reason => reason.to_owned(),
    };
    match bsd_recheck {
        Ok(ProcInspectStatus::Gone) => Ok(ProcInspectStatus::Gone),
        Ok(ProcInspectStatus::ForeignOrNonTarget) => {
            Ok(ProcInspectStatus::ForeignOrNonTarget)
        }
        Ok(ProcInspectStatus::Alive(live_stamp)) => {
            if live_stamp != prior_stamp {
                Ok(ProcInspectStatus::Gone)
            } else {
                Err(format!(
                    "{op} returned {diagnostic} for live process pid {pid} (stamp={prior_stamp})"
                ))
            }
        }
        Err(err) => Err(format!(
            "{op} returned {diagnostic} for pid {pid} and BSD recheck failed: {err}"
        )),
    }
}

/// Pure helper classifying `sysctl KERN_PROCARGS2` returning `EINVAL` after checking live BSD info.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn classify_macos_einval_recheck_result<T>(
    pid: u32,
    bsd_recheck: Result<ProcInspectStatus<String>, String>,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
    classify_macos_recheck_result("sysctl(KERN_PROCARGS2)", "EINVAL", pid, bsd_recheck, prior_stamp)
}

#[cfg(target_os = "macos")]
pub fn recheck_macos_proc_instance<T>(
    op: &str,
    reason: &str,
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
    let recheck = query_macos_proc_bsd_checked(pid, expected_uid).map(|st| match st {
        ProcInspectStatus::Gone => ProcInspectStatus::Gone,
        ProcInspectStatus::ForeignOrNonTarget => ProcInspectStatus::ForeignOrNonTarget,
        ProcInspectStatus::Alive(b) => ProcInspectStatus::Alive(b.start_stamp_string()),
    });
    classify_macos_recheck_result(op, reason, pid, recheck, prior_stamp)
}

#[cfg(target_os = "macos")]
pub fn recheck_macos_einval_after_sysctl<T>(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
    recheck_macos_proc_instance("sysctl(KERN_PROCARGS2)", "EINVAL", pid, expected_uid, prior_stamp)
}

#[cfg(target_os = "macos")]
pub(crate) fn inspect_macos_named_instance<T>(
    pid: u32,
    expected_uid: u32,
    is_candidate_name: impl Fn(&str) -> bool,
    is_candidate_prefix: impl Fn(&[u8]) -> bool,
    read: impl FnOnce(String, &str) -> Result<ProcInspectStatus<T>, String>,
) -> Result<ProcInspectStatus<(String, T)>, String> {
    inspect_macos_named_instance_with_unlinked(
        pid,
        expected_uid,
        is_candidate_name,
        is_candidate_prefix,
        |_| None,
        read,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn inspect_macos_named_instance_with_unlinked<T>(
    pid: u32,
    expected_uid: u32,
    is_candidate_name: impl Fn(&str) -> bool,
    is_candidate_prefix: impl Fn(&[u8]) -> bool,
    inspect_unlinked: impl FnOnce(&MacOsProcBsd) -> Option<Result<ProcInspectStatus<String>, String>>,
    read: impl FnOnce(String, &str) -> Result<ProcInspectStatus<T>, String>,
) -> Result<ProcInspectStatus<(String, T)>, String> {
    inspect_macos_instance_with_bsd(pid, expected_uid, |before, stamp| {
        let path = read_macos_proc_path(pid, || {
            let recheck = query_macos_proc_bsd_checked(pid, expected_uid);
            if let Ok(ProcInspectStatus::Alive(after)) = &recheck {
                if before == *after {
                    if let Some(result) = inspect_unlinked(&before) {
                        if matches!(result, Ok(ProcInspectStatus::ForeignOrNonTarget))
                            && query_macos_proc_bsd_checked(pid, expected_uid)?
                                != ProcInspectStatus::Alive(before)
                        {
                            return Err(format!(
                                "proc_pidpath returned ENOENT for pid {pid} and BSD identity changed during mapped image inspection"
                            ));
                        }
                        return result;
                    }
                    if let Some(name) = before.complete_exec_name() {
                        if !is_candidate_name(name) {
                            return Ok(ProcInspectStatus::ForeignOrNonTarget);
                        }
                    } else if let Some(prefix) = before.truncated_exec_name_prefix() {
                        let exec_basename = query_macos_kern_procargs2_checked(
                            pid,
                            expected_uid,
                            stamp,
                            parse_kern_procargs2_exec_basename,
                        );
                        let after_procargs = query_macos_proc_bsd_checked(pid, expected_uid);
                        return classify_macos_truncated_name_enoent(
                            pid,
                            before,
                            prefix,
                            exec_basename,
                            after_procargs,
                            &is_candidate_name,
                            &is_candidate_prefix,
                        );
                    }
                } else if before.truncated_exec_name_prefix().is_some() {
                    return Err(format!(
                        "proc_pidpath returned ENOENT for pid {pid} and BSD identity changed before KERN_PROCARGS2"
                    ));
                }
            }
            classify_macos_recheck_result(
                "proc_pidpath(PROC_PIDPATHINFO)",
                "ENOENT",
                pid,
                recheck.map(|status| match status {
                    ProcInspectStatus::Alive(after) => {
                        ProcInspectStatus::Alive(after.start_stamp_string())
                    }
                    ProcInspectStatus::Gone => ProcInspectStatus::Gone,
                    ProcInspectStatus::ForeignOrNonTarget => ProcInspectStatus::ForeignOrNonTarget,
                }),
                stamp,
            )
        })?;
        match path {
            ProcInspectStatus::Alive(path) => read(path, stamp),
            ProcInspectStatus::Gone => Ok(ProcInspectStatus::Gone),
            ProcInspectStatus::ForeignOrNonTarget => Ok(ProcInspectStatus::ForeignOrNonTarget),
        }
    })
}

#[cfg(any(target_os = "macos", test))]
fn parse_kern_procargs2_exec_basename(abuf: &[u8]) -> Result<String, String> {
    let (_, exec_path) = kern_procargs2_header(abuf)?;
    let basename = abuf[exec_path]
        .rsplit(|&byte| byte == b'/')
        .next()
        .unwrap_or_default();
    if basename.is_empty() {
        return Err("KERN_PROCARGS2 returned an empty exec_path basename".into());
    }
    std::str::from_utf8(basename)
        .map(str::to_owned)
        .map_err(|_| "KERN_PROCARGS2 returned a non-UTF-8 exec_path basename".into())
}

#[cfg(any(target_os = "macos", test))]
fn classify_macos_truncated_name_enoent(
    pid: u32,
    before: MacOsProcBsd,
    prefix: &[u8],
    exec_basename: Result<ProcInspectStatus<String>, String>,
    after_procargs: Result<ProcInspectStatus<MacOsProcBsd>, String>,
    is_candidate_name: impl Fn(&str) -> bool,
    is_candidate_prefix: impl Fn(&[u8]) -> bool,
) -> Result<ProcInspectStatus<String>, String> {
    let fail = |reason: &str| {
        format!("proc_pidpath returned ENOENT for pid {pid}; KERN_PROCARGS2 could not rule out a candidate: {reason}")
    };
    let ProcInspectStatus::Alive(basename) = exec_basename.map_err(|err| fail(&err))? else {
        return Err(fail("no live exec_path"));
    };
    if after_procargs.map_err(|err| fail(&err))? != ProcInspectStatus::Alive(before) {
        return Err(fail("BSD identity changed during exec_path read"));
    }
    // Compare raw bytes: pbi_name may truncate in the middle of a UTF-8 code point.
    // exec_path can describe the launch path, so it must agree with the kernel name.
    if !basename.as_bytes().starts_with(prefix) {
        return Err(fail("exec_path basename does not match the BSD name prefix"));
    }
    // The launch path's suffix cannot disprove a candidate in the truncated kernel name.
    if std::str::from_utf8(prefix).is_ok_and(&is_candidate_name) || is_candidate_prefix(prefix) {
        return Err(fail("BSD name prefix is compatible with a candidate"));
    }
    if is_candidate_name(&basename) {
        return Err(fail("exec_path basename is a candidate"));
    }
    Ok(ProcInspectStatus::ForeignOrNonTarget)
}

#[cfg(target_os = "macos")]
fn inspect_macos_instance_with_bsd<T>(
    pid: u32,
    expected_uid: u32,
    read: impl FnOnce(MacOsProcBsd, &str) -> Result<ProcInspectStatus<T>, String>,
) -> Result<ProcInspectStatus<(String, T)>, String> {
    let before = match query_macos_proc_bsd_checked(pid, expected_uid)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Ok(ProcInspectStatus::ForeignOrNonTarget);
        }
        ProcInspectStatus::Alive(info) => info,
    };
    let before_stamp = before.start_stamp_string();
    let payload = match read(before, &before_stamp)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Ok(ProcInspectStatus::ForeignOrNonTarget);
        }
        ProcInspectStatus::Alive(v) => v,
    };

    let after = match query_macos_proc_bsd_checked(pid, expected_uid)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!(
                "pid {pid} UID changed during inspection (before_stamp={before_stamp})"
            ));
        }
        ProcInspectStatus::Alive(info) => info,
    };
    verify_before_after_stamp_match(pid, &before_stamp, &after.start_stamp_string())?;
    if before.exec_name != after.exec_name {
        return Err(format!(
            "proc_pidinfo(PROC_PIDTBSDINFO): executable identity changed during inspection of pid {pid}"
        ));
    }

    Ok(ProcInspectStatus::Alive((before_stamp, payload)))
}

/// File object identity (`st_dev`, `st_ino`) of a vnode. `dev` keeps the 32-bit Darwin `dev_t`.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct MacOsFileId {
    pub dev: u32,
    pub ino: u64,
}

/// The vnode behind one mapped region, as reported by `PROC_PIDREGIONPATHINFO`.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MacOsMappedVnode {
    pub file_id: MacOsFileId,
    pub path: std::path::PathBuf,
}

/// Find the file object behind a live process's main executable mapping.
///
/// For the native Mach-O layout, the first file-backed region is the main image's `__TEXT`.
/// The caller must also corroborate its path against `proc_pidpath` before using its identity.
#[cfg(target_os = "macos")]
pub(crate) fn query_macos_main_image(
    pid: u32,
) -> Result<ProcInspectStatus<MacOsMappedVnode>, String> {
    use std::os::unix::ffi::OsStrExt;

    const VREG: libc::c_int = 1;
    let fail =
        |reason: &str| format!("main executable mapping of pid {pid} is unverifiable: {reason}");
    let mut address = 0u64;
    for _ in 0..4096 {
        let info = match read_macos_region_with_path(pid, address)? {
            ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
            ProcInspectStatus::ForeignOrNonTarget => {
                return Ok(ProcInspectStatus::ForeignOrNonTarget)
            }
            ProcInspectStatus::Alive(info) => info,
        };
        let region = info.prp_prinfo;
        let vnode = info.prp_vip.vip_vi;
        if vnode.vi_type != 0 || info.prp_vip.vip_path[0][0] != 0 {
            if vnode.vi_type != VREG
                || vnode.vi_stat.vst_mode & libc::S_IFMT != libc::S_IFREG
                || vnode.vi_stat.vst_ino == 0
                || region.pri_protection & libc::VM_PROT_EXECUTE as u32 == 0
            {
                return Err(fail(
                    "first file-backed region is not executable regular-file text",
                ));
            }
            let path: Vec<u8> = info
                .prp_vip
                .vip_path
                .iter()
                .flatten()
                .map(|&byte| byte as u8)
                .collect();
            let path = std::ffi::CStr::from_bytes_until_nul(&path)
                .map_err(|_| fail("unterminated vnode path"))?;
            let path = std::path::Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
            if !path.is_absolute() {
                return Err(fail("first file-backed region has no absolute vnode path"));
            }
            return Ok(ProcInspectStatus::Alive(MacOsMappedVnode {
                file_id: MacOsFileId {
                    dev: vnode.vi_stat.vst_dev,
                    ino: vnode.vi_stat.vst_ino,
                },
                path: path.to_owned(),
            }));
        }
        match region.pri_address.checked_add(region.pri_size) {
            Some(next) if next > address && region.pri_size > 0 => address = next,
            _ => return Err(fail("region walk did not advance")),
        }
    }
    Err(fail("too many regions before the first file-backed region"))
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct ProcRegionInfo {
    pri_protection: u32,
    pri_max_protection: u32,
    pri_inheritance: u32,
    pri_flags: u32,
    pri_offset: u64,
    pri_behavior: u32,
    pri_user_wired_count: u32,
    pri_user_tag: u32,
    pri_pages_resident: u32,
    pri_pages_shared_now_private: u32,
    pri_pages_swapped_out: u32,
    pri_pages_dirtied: u32,
    pri_ref_count: u32,
    pri_shadow_depth: u32,
    pri_share_mode: u32,
    pri_private_pages_resident: u32,
    pri_shared_pages_resident: u32,
    pri_obj_id: u32,
    pri_depth: u32,
    pri_address: u64,
    pri_size: u64,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct ProcRegionWithPathInfo {
    prp_prinfo: ProcRegionInfo,
    prp_vip: libc::vnode_info_path,
}

#[cfg(target_os = "macos")]
fn read_macos_region_with_path(
    pid: u32,
    address: u64,
) -> Result<ProcInspectStatus<ProcRegionWithPathInfo>, String> {
    // <sys/proc_info.h>: public flavor PROC_PIDREGIONPATHINFO and its C layout above.
    const PROC_PIDREGIONPATHINFO: libc::c_int = 8;

    let mut info: ProcRegionWithPathInfo = unsafe { std::mem::zeroed() };
    let size = size_of::<ProcRegionWithPathInfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            PROC_PIDREGIONPATHINFO,
            address,
            (&mut info as *mut ProcRegionWithPathInfo).cast(),
            size,
        )
    };
    if rc <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if is_macos_proc_esrch_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        return Err(format!(
            "proc_pidinfo(PROC_PIDREGIONPATHINFO) failed for pid {pid} (rc={rc}, {})",
            macos_errno_detail(errno)
        ));
    }
    if rc != size {
        return Err(format!(
            "proc_pidinfo(PROC_PIDREGIONPATHINFO) returned {rc} bytes for pid {pid}, expected {size}"
        ));
    }
    Ok(ProcInspectStatus::Alive(info))
}

/// Resolve the home directory recorded for `uid` in the user database (not `$HOME`).
#[cfg(target_os = "macos")]
pub(crate) fn macos_uid_home_dir(uid: u32) -> Result<std::path::PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf_len = 4096usize;
    while buf_len <= 65536 {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::ERANGE {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || res.is_null() {
            return Err(format!("getpwuid_r({uid}) found no user record (rc={rc})"));
        }
        let dir = unsafe { (*res).pw_dir };
        if dir.is_null() {
            return Err(format!("getpwuid_r({uid}) returned no home directory"));
        }
        let dir = unsafe { std::ffi::CStr::from_ptr(dir) }.to_bytes();
        if dir.is_empty() {
            return Err(format!(
                "getpwuid_r({uid}) returned an empty home directory"
            ));
        }
        return Ok(std::ffi::OsStr::from_bytes(dir).into());
    }
    Err(format!("getpwuid_r({uid}) record exceeds 64 KiB"))
}

/// Pure testable buffer-growth loop for `proc_listpids(PROC_UID_ONLY, uid)` (current user session
/// UID scope, R2 P1-B). Rejects 0-byte returns, empty snapshots, and incomplete snapshots missing
/// `required_self_pid` so enumeration failures never collapse into an empty process list.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn collect_macos_uid_pids_with<F>(
    uid: u32,
    required_self_pid: Option<u32>,
    bytes_hint: usize,
    initial_min_elems: usize,
    mut fill_buf: F,
) -> Result<Vec<u32>, String>
where
    F: FnMut(&mut [i32]) -> Result<usize, String>,
{
    let pid_sz = std::mem::size_of::<i32>();
    let mut cap_elems = (bytes_hint / pid_sz)
        .saturating_add(128)
        .max(initial_min_elems.max(1));

    for _ in 0..8 {
        let mut pids = vec![0i32; cap_elems];
        let cap_bytes = cap_elems.saturating_mul(pid_sz);
        if i32::try_from(cap_bytes).is_err() {
            return Err("proc_listpids buffer size overflow".into());
        }
        let filled_bytes = fill_buf(&mut pids)?;
        if filled_bytes == 0 {
            return Err(format!(
                "proc_listpids(PROC_UID_ONLY, {uid}) returned 0 bytes (enumeration failed)"
            ));
        }
        if filled_bytes >= cap_bytes {
            cap_elems = cap_elems.saturating_mul(2);
            continue;
        }
        let count = filled_bytes / pid_sz;
        let out: Vec<u32> = pids
            .into_iter()
            .take(count)
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .collect();
        if out.is_empty() {
            return Err(format!(
                "proc_listpids(PROC_UID_ONLY, {uid}) returned empty PID snapshot"
            ));
        }
        if let Some(self_pid) = required_self_pid {
            if !out.contains(&self_pid) {
                return Err(format!(
                    "proc_listpids(PROC_UID_ONLY, {uid}) returned incomplete snapshot missing current process pid {self_pid}"
                ));
            }
        }
        return Ok(out);
    }

    Err(format!(
        "proc_listpids(PROC_UID_ONLY, {uid}) buffer repeatedly filled without fitting current user session UID processes"
    ))
}

/// Enumerate PIDs owned by `uid` within the current user session scope on macOS (`PROC_UID_ONLY`),
/// growing capacity until output fits strictly below buffer capacity (R2 P1-B). Fails closed on
/// any `<= 0` return (including `0`, which Apple XNU returns on error) or snapshot missing self PID.
#[cfg(target_os = "macos")]
pub fn list_macos_uid_pids(uid: u32) -> Result<Vec<u32>, String> {
    const PROC_UID_ONLY: u32 = 4;

    extern "C" {
        fn proc_listpids(
            kind: u32,
            typeinfo: u32,
            buffer: *mut std::ffi::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    let bytes_hint = unsafe { proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if bytes_hint <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        return Err(format!(
            "proc_listpids(PROC_UID_ONLY, {uid}) size query failed (rc={bytes_hint}, {})",
            macos_errno_detail(errno)
        ));
    }

    let euid = unsafe { libc::geteuid() };
    let required_self_pid = (uid == euid).then_some(std::process::id());

    collect_macos_uid_pids_with(uid, required_self_pid, bytes_hint as usize, 512, |pids| {
        let cap_bytes = pids.len().saturating_mul(std::mem::size_of::<i32>());
        let cap_bytes_i32 = libc::c_int::try_from(cap_bytes)
            .map_err(|_| "proc_listpids buffer size overflow".to_string())?;
        let bytes_filled = unsafe {
            proc_listpids(
                PROC_UID_ONLY,
                uid,
                pids.as_mut_ptr().cast::<std::ffi::c_void>(),
                cap_bytes_i32,
            )
        };
        if bytes_filled <= 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            return Err(format!(
                "proc_listpids(PROC_UID_ONLY, {uid}) failed (rc={bytes_filled}, {})",
                macos_errno_detail(errno)
            ));
        }
        Ok(bytes_filled as usize)
    })
}

/// Pure testable retry loop for `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` handling `ESRCH` gone,
/// `ENOENT`/`EINVAL` live-instance `PROC_PIDTBSDINFO` recheck, and `ENOMEM` / full-buffer growth.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn read_macos_kern_procargs2_with<T, R, E>(
    pid: u32,
    initial_cap: usize,
    max_cap: usize,
    mut read_fn: R,
    mut on_unreadable_recheck: E,
    parse: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<ProcInspectStatus<T>, String>
where
    R: FnMut(&mut [u8]) -> Result<usize, Option<i32>>,
    E: FnMut(&str) -> Result<ProcInspectStatus<T>, String>,
{
    const EINVAL_ERRNO: i32 = 22;
    const ENOMEM_ERRNO: i32 = 12;

    let mut cap = initial_cap.max(8).min(max_cap);
    for _ in 0..4 {
        let mut abuf = vec![0u8; cap];
        match read_fn(&mut abuf) {
            Ok(actual_size) => {
                if actual_size > cap {
                    if cap < max_cap {
                        cap = actual_size.min(max_cap);
                        continue;
                    }
                    return Err(format!(
                        "KERN_PROCARGS2 truncated output for pid {pid} (needed {actual_size}, cap {cap})"
                    ));
                }
                if actual_size >= cap && cap < max_cap {
                    cap = cap.saturating_mul(2).min(max_cap);
                    continue;
                }
                if actual_size == 0 {
                    return Err(format!("empty KERN_PROCARGS2 buffer for pid {pid}"));
                }
                return parse(&abuf[..actual_size])
                    .map(ProcInspectStatus::Alive)
                    .map_err(|e| format!("pid {pid}: {e}"));
            }
            Err(errno) => {
                tracing::debug!(pid, error = %macos_errno_detail(errno), "sysctl(KERN_PROCARGS2) read failed");
                if is_macos_proc_esrch_errno(errno) {
                    return Ok(ProcInspectStatus::Gone);
                }
                if is_macos_proc_enoent_errno(errno) {
                    return on_unreadable_recheck("ENOENT");
                }
                if errno == Some(EINVAL_ERRNO) {
                    return on_unreadable_recheck("EINVAL");
                }
                if errno == Some(ENOMEM_ERRNO) && cap < max_cap {
                    cap = cap.saturating_mul(2).min(max_cap);
                    continue;
                }
                return Err(format!(
                    "sysctl(KERN_PROCARGS2) read failed for pid {pid} ({})",
                    macos_errno_detail(errno)
                ));
            }
        }
    }

    Err(format!(
        "KERN_PROCARGS2 buffer exceeded limit or truncated for pid {pid}"
    ))
}

/// Shared macOS `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` command-line reader used by both
/// `chrome_launcher` and `claude_launcher` with fail-closed `ENOENT`/`EINVAL` BSD recheck and
/// buffer-growth handling.
#[cfg(target_os = "macos")]
pub fn query_macos_kern_procargs2_argv_checked(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<Vec<String>>, String> {
    query_macos_kern_procargs2_checked(pid, expected_uid, prior_stamp, parse_kern_procargs2_buffer)
}

#[cfg(target_os = "macos")]
fn query_macos_kern_procargs2_checked<T>(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
    parse: impl Fn(&[u8]) -> Result<T, String>,
) -> Result<ProcInspectStatus<T>, String> {
    const KERN_PROCARGS2: libc::c_int = 49;
    const MAX_CAP: usize = 4 * 1024 * 1024;

    let mut argmax: libc::c_int = 0;
    let mut argmax_len = std::mem::size_of::<libc::c_int>();
    let mut mib_max = [libc::CTL_KERN, libc::KERN_ARGMAX];
    let rc_max = unsafe {
        libc::sysctl(
            mib_max.as_mut_ptr(),
            2,
            (&mut argmax as *mut libc::c_int).cast::<libc::c_void>(),
            &mut argmax_len,
            std::ptr::null_mut(),
            0,
        )
    };
    let effective_max = if rc_max == 0 && argmax > 0 {
        (argmax as usize).clamp(64 * 1024, MAX_CAP)
    } else {
        if rc_max != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            tracing::debug!(pid, error = %macos_errno_detail(errno), "sysctl(KERN_ARGMAX) size query failed");
        }
        256 * 1024
    };

    let mut mib = [libc::CTL_KERN, KERN_PROCARGS2, pid as libc::c_int];
    let mut hint_size: libc::size_t = 0;
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut hint_size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        let errno = std::io::Error::last_os_error().raw_os_error();
        tracing::debug!(pid, error = %macos_errno_detail(errno), "sysctl(KERN_PROCARGS2) size query failed");
        if is_macos_proc_esrch_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        if is_macos_proc_enoent_errno(errno) {
            return recheck_macos_proc_instance(
                "sysctl(KERN_PROCARGS2)",
                "ENOENT",
                pid,
                expected_uid,
                prior_stamp,
            );
        }
        if errno == Some(libc::EINVAL) {
            return recheck_macos_einval_after_sysctl(pid, expected_uid, prior_stamp);
        }
        return Err(format!(
            "sysctl(KERN_PROCARGS2) size query failed for pid {pid} ({})",
            macos_errno_detail(errno)
        ));
    }
    if !(8..=MAX_CAP).contains(&hint_size) {
        return Err(format!(
            "KERN_PROCARGS2 invalid size {hint_size} for pid {pid}"
        ));
    }

    let initial_cap = hint_size.saturating_add(256).min(effective_max);
    read_macos_kern_procargs2_with(
        pid,
        initial_cap,
        effective_max,
        |abuf| {
            let mut actual_size: libc::size_t = abuf.len();
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    abuf.as_mut_ptr().cast::<libc::c_void>(),
                    &mut actual_size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().raw_os_error());
            }
            Ok(actual_size as usize)
        },
        |reason| {
            recheck_macos_proc_instance("sysctl(KERN_PROCARGS2)", reason, pid, expected_uid, prior_stamp)
        },
        parse,
    )
}

#[cfg(target_os = "linux")]
pub fn query_linux_proc_starttime(pid: u32) -> Result<ProcInspectStatus<String>, String> {
    let raw = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ProcInspectStatus::Gone),
        Err(e) => {
            return Err(format!(
                "failed reading /proc/{pid}/stat: {}",
                e.kind()
            ));
        }
    };
    let Some(rparen) = raw.rfind(')') else {
        return Err(format!("malformed /proc/{pid}/stat"));
    };
    let rest = raw[rparen + 1..].trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next().unwrap_or("");
    if state == "Z" || state == "X" {
        return Ok(ProcInspectStatus::Gone);
    }
    let Some(start) = fields.nth(18) else {
        return Err(format!("missing start time field in /proc/{pid}/stat"));
    };
    Ok(ProcInspectStatus::Alive(start.to_string()))
}

/// Evaluate whether a single post-signal poll (`kill(pid, 0)` + OS live identity recheck) proves
/// the original process instance has exited/zombified (`Gone`, `ForeignOrNonTarget`, `ESRCH`,
/// or changed creation stamp). Cross-platform and unit-testable.
#[cfg(any(unix, test))]
pub(crate) fn evaluate_post_signal_exit_status<T>(
    kill_zero_errno: Option<i32>,
    inspect_res: Result<ProcInspectStatus<T>, String>,
    is_same_stamp: impl FnOnce(&T) -> bool,
) -> bool {
    if kill_zero_errno == Some(3) {
        // ESRCH
        return true;
    }
    match inspect_res {
        Ok(ProcInspectStatus::Gone) | Ok(ProcInspectStatus::ForeignOrNonTarget) => true,
        Ok(ProcInspectStatus::Alive(info)) => !is_same_stamp(&info),
        Err(_) => false,
    }
}

/// Poll with bounded sleep up to `attempts` returning `true` immediately once `check_gone` proves
/// the original process instance has exited (handles both `SIGTERM` and `SIGKILL` waits uniformly).
#[cfg(any(unix, test))]
pub(crate) fn poll_until_proc_gone_with(
    attempts: usize,
    interval: std::time::Duration,
    mut check_gone: impl FnMut() -> bool,
) -> bool {
    for _ in 0..attempts {
        if !interval.is_zero() {
            std::thread::sleep(interval);
        }
        if check_gone() {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn unix_pid_is_gone_after_signal(
    pid: u32,
    pid_t: libc::pid_t,
    expected_uid: u32,
    start_before: &str,
) -> bool {
    let alive = unsafe { libc::kill(pid_t, 0) } == 0;
    let kill_errno = if alive {
        None
    } else {
        std::io::Error::last_os_error().raw_os_error()
    };

    #[cfg(target_os = "macos")]
    {
        evaluate_post_signal_exit_status(
            kill_errno,
            query_macos_proc_bsd_checked(pid, expected_uid),
            |now| now.start_stamp_string() == start_before,
        )
    }
    #[cfg(target_os = "linux")]
    {
        let _ = expected_uid;
        evaluate_post_signal_exit_status(kill_errno, query_linux_proc_starttime(pid), |now| {
            now == start_before
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (pid, expected_uid, start_before);
        kill_errno == Some(libc::ESRCH)
    }
}

#[cfg(unix)]
pub fn terminate_verified_unix_pid(
    pid: u32,
    expected_stamp: Option<&str>,
    verify_still_target: impl Fn(u32) -> Result<VerifyTargetResult, String>,
) -> Result<(), String> {
    let my_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "macos")]
    let start_before = match query_macos_proc_bsd_checked(pid, my_uid)? {
        ProcInspectStatus::Gone => return Ok(()),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!("refusing to terminate pid {pid}: UID mismatch"));
        }
        ProcInspectStatus::Alive(info) => {
            let live_stamp = info.start_stamp_string();
            if let Some(exp) = expected_stamp {
                if live_stamp != exp {
                    return Err(format!(
                        "refusing to terminate pid {pid}: process start time `{live_stamp}` differs from captured `{exp}` (PID reused)"
                    ));
                }
            }
            live_stamp
        }
    };
    #[cfg(target_os = "linux")]
    let start_before = match query_linux_proc_starttime(pid)? {
        ProcInspectStatus::Gone => return Ok(()),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!("refusing to terminate pid {pid}"));
        }
        ProcInspectStatus::Alive(live_stamp) => {
            if let Some(exp) = expected_stamp {
                if live_stamp != exp {
                    return Err(format!(
                        "refusing to terminate pid {pid}: Linux start time `{live_stamp}` differs from captured `{exp}`"
                    ));
                }
            }
            live_stamp
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (my_uid, expected_stamp);

    match verify_still_target(pid)? {
        VerifyTargetResult::Confirmed => {}
        VerifyTargetResult::AlreadyExited => return Ok(()),
        VerifyTargetResult::Mismatch => {
            return Err(format!(
                "refusing to terminate pid {pid}: live process identity mismatch"
            ));
        }
    }

    // Re-capture start_stamp strictly AFTER reading/verifying exe+argv and BEFORE signaling SIGTERM
    // so PID reuse cannot occur across the inspection window (macOS lacks pidfd_send_signal; this
    // shrinks the residual PID-signal TOCTOU window to the immediate adjacent syscall).
    #[cfg(target_os = "macos")]
    match query_macos_proc_bsd_checked(pid, my_uid)? {
        ProcInspectStatus::Gone => return Ok(()),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!(
                "refusing to terminate pid {pid}: UID drifted before SIGTERM"
            ));
        }
        ProcInspectStatus::Alive(info) => {
            let after_stamp = info.start_stamp_string();
            verify_before_after_stamp_match(pid, &start_before, &after_stamp)?;
        }
    }
    #[cfg(target_os = "linux")]
    match query_linux_proc_starttime(pid)? {
        ProcInspectStatus::Gone => return Ok(()),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!("refusing to terminate pid {pid}"));
        }
        ProcInspectStatus::Alive(after_stamp) => {
            verify_before_after_stamp_match(pid, &start_before, &after_stamp)?;
        }
    }

    let pid_t = pid as libc::pid_t;
    let rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(format!("SIGTERM pid {pid} failed (errno={errno:?})"));
    }

    let mut gone = poll_until_proc_gone_with(30, std::time::Duration::from_millis(50), || {
        unix_pid_is_gone_after_signal(pid, pid_t, my_uid, &start_before)
    });

    if !gone {
        #[cfg(target_os = "macos")]
        let still_same = match query_macos_proc_bsd_checked(pid, my_uid)? {
            ProcInspectStatus::Gone | ProcInspectStatus::ForeignOrNonTarget => false,
            ProcInspectStatus::Alive(now) => now.start_stamp_string() == start_before,
        };
        #[cfg(target_os = "linux")]
        let still_same = match query_linux_proc_starttime(pid)? {
            ProcInspectStatus::Gone | ProcInspectStatus::ForeignOrNonTarget => false,
            ProcInspectStatus::Alive(now) => now == start_before,
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let still_same = true;

        if still_same {
            let kill_rc = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            if kill_rc != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::ESRCH) {
                    gone = true;
                } else {
                    return Err(format!("SIGKILL pid {pid} failed (errno={errno:?})"));
                }
            } else {
                // Re-check with the SAME helper as SIGTERM so BSD SZOMB zombies (`kill(0) == 0`,
                // `PROC_PIDTBSDINFO == Gone`), ESRCH, UID drift, and PID reuse exit cleanly without timeout!
                gone = poll_until_proc_gone_with(20, std::time::Duration::from_millis(30), || {
                    unix_pid_is_gone_after_signal(pid, pid_t, my_uid, &start_before)
                });
            }
        } else {
            gone = true;
        }
    }

    if !gone {
        return Err(format!("process pid {pid} did not exit"));
    }
    Ok(())
}

#[cfg(windows)]
fn extract_token_sid_from_handle(
    proc_handle: *mut std::ffi::c_void,
    pid: u32,
) -> Result<String, String> {
    use std::ffi::c_void;
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    #[allow(dead_code)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(h: *mut c_void) -> i32;
        fn LocalFree(h: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(proc: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            tok: *mut c_void,
            cls: u32,
            buf: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    }

    let mut tok: *mut c_void = ptr::null_mut();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut tok) } == 0 || tok.is_null() {
        return Err(format!("OpenProcessToken failed for pid {pid}"));
    }
    let mut needed = 0u32;
    unsafe { GetTokenInformation(tok, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed) };
    if (needed as usize) < std::mem::size_of::<TokenUser>() {
        unsafe { CloseHandle(tok) };
        return Err(format!("GetTokenInformation sizing failed for pid {pid}"));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut ret = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast::<c_void>(),
            (buf.len() * std::mem::size_of::<usize>()) as u32,
            &mut ret,
        )
    };
    unsafe { CloseHandle(tok) };
    if ok == 0 {
        return Err(format!("GetTokenInformation failed for pid {pid}"));
    }
    let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
    let mut wide: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(tu.user.sid, &mut wide) } == 0 || wide.is_null() {
        return Err(format!("ConvertSidToStringSidW failed for pid {pid}"));
    }
    let sid = unsafe {
        let mut n = 0usize;
        while *wide.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
        LocalFree(wide.cast::<c_void>());
        s
    };
    Ok(sid)
}

#[cfg(windows)]
pub fn current_windows_sid_and_session() -> Result<(String, u32), String> {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    }

    let mut session_id = 0u32;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) } == 0 {
        return Err("ProcessIdToSessionId failed for current process".into());
    }
    let sid = extract_token_sid_from_handle(unsafe { GetCurrentProcess() }, std::process::id())?;
    Ok((sid, session_id))
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct WinActiveProcDetails {
    pub image_path: String,
    pub creation_filetime: u64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WinFileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(windows)]
impl WinFileTime {
    fn as_u64(self) -> u64 {
        ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
    }
}

#[cfg(windows)]
/// # Safety
/// `proc_handle` must be a valid open Windows process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
pub unsafe fn query_windows_handle_details(
    proc_handle: *mut std::ffi::c_void,
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
) -> Result<ProcInspectStatus<WinActiveProcDetails>, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    const STILL_ACTIVE: u32 = 259;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetExitCodeProcess(h_process: *mut std::ffi::c_void, lp_exit_code: *mut u32) -> i32;
        fn GetProcessTimes(
            h_process: *mut std::ffi::c_void,
            lp_creation_time: *mut WinFileTime,
            lp_exit_time: *mut WinFileTime,
            lp_kernel_time: *mut WinFileTime,
            lp_user_time: *mut WinFileTime,
        ) -> i32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut std::ffi::c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
    }

    let mut exit_code: u32 = 0;
    if unsafe { GetExitCodeProcess(proc_handle, &mut exit_code) } != 0 && exit_code != STILL_ACTIVE
    {
        return Ok(ProcInspectStatus::Gone);
    }

    let mut proc_session = u32::MAX;
    if unsafe { ProcessIdToSessionId(pid, &mut proc_session) } == 0 {
        return Err(format!("ProcessIdToSessionId failed for pid {pid}"));
    }
    if proc_session != expected_session {
        return Ok(ProcInspectStatus::ForeignOrNonTarget);
    }

    let sid = extract_token_sid_from_handle(proc_handle, pid)?;
    if !sid.eq_ignore_ascii_case(expected_sid) {
        return Ok(ProcInspectStatus::ForeignOrNonTarget);
    }

    let (mut ct, mut et, mut kt, mut ut) = (
        WinFileTime::default(),
        WinFileTime::default(),
        WinFileTime::default(),
        WinFileTime::default(),
    );
    if unsafe { GetProcessTimes(proc_handle, &mut ct, &mut et, &mut kt, &mut ut) } == 0 {
        return Err(format!("GetProcessTimes failed for pid {pid}"));
    }

    let mut path_buf = vec![0u16; 4096];
    let mut path_len = path_buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(proc_handle, 0, path_buf.as_mut_ptr(), &mut path_len) }
        == 0
        || path_len == 0
        || (path_len as usize) >= path_buf.len()
    {
        return Err(format!("QueryFullProcessImageNameW failed for pid {pid}"));
    }

    Ok(ProcInspectStatus::Alive(WinActiveProcDetails {
        image_path: OsString::from_wide(&path_buf[..path_len as usize])
            .to_string_lossy()
            .to_string(),
        creation_filetime: ct.as_u64(),
    }))
}

/// Maximum allowed rounding discrepancy between Windows `Win32_Process.CreationDate.ToFileTimeUtc()`
/// and `GetProcessTimes` FILETIME (15 ms = 150,000 100ns ticks) so sub-second PID reuse is rejected.
pub const WINDOWS_CIM_FILETIME_TOLERANCE_TICKS: u64 = 150_000;

/// Compare Win32 live handle `creation_filetime` with CIM `CreationDate.ToFileTimeUtc()` tightly.
pub fn windows_cim_filetime_matches_handle(handle_ft: u64, cim_ft: i64) -> bool {
    if cim_ft < 0 {
        return false;
    }
    handle_ft.abs_diff(cim_ft as u64) <= WINDOWS_CIM_FILETIME_TOLERANCE_TICKS
}

#[cfg(windows)]
pub fn inspect_windows_process_strict(
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
    row_session_id: Option<u32>,
    expected_cim_filetime: Option<i64>,
) -> Result<ProcInspectStatus<WinActiveProcDetails>, String> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    if let Some(sess) = row_session_id {
        if sess != expected_session {
            return Ok(ProcInspectStatus::ForeignOrNonTarget);
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetLastError() -> u32;
        fn SetLastError(err: u32);
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    unsafe { SetLastError(0) };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            return Ok(ProcInspectStatus::Gone);
        }
        return Err(format!(
            "OpenProcess failed for active same-session candidate pid {pid} (win32={err})"
        ));
    }

    let res = unsafe {
        query_windows_handle_details(handle, pid, expected_sid, expected_session)
    };
    unsafe { CloseHandle(handle) };

    let details = match res? {
        ProcInspectStatus::Alive(d) => d,
        other => return Ok(other),
    };

    if let Some(cim_ft) = expected_cim_filetime {
        if !windows_cim_filetime_matches_handle(details.creation_filetime, cim_ft) {
            return Err(format!(
                "pid {pid} creation timestamp `{}` diverged from CIM row `{cim_ft}` (possible PID reuse)",
                details.creation_filetime
            ));
        }
    }

    Ok(ProcInspectStatus::Alive(details))
}

#[cfg(windows)]
fn request_windows_graceful_close(pid: u32) -> usize {
    use std::ffi::c_void;
    const WM_CLOSE: u32 = 0x0010;

    #[repr(C)]
    struct EnumState {
        target_pid: u32,
        posted_count: usize,
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetWindowThreadProcessId(h_wnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn PostMessageW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    extern "system" fn enum_proc(hwnd: *mut c_void, l_param: isize) -> i32 {
        let state = unsafe { &mut *(l_param as *mut EnumState) };
        let mut win_pid: u32 = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
        if win_pid == state.target_pid && unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } != 0 {
            state.posted_count += 1;
        }
        1
    }

    let mut state = EnumState {
        target_pid: pid,
        posted_count: 0,
    };
    unsafe { EnumWindows(enum_proc, (&mut state as *mut EnumState) as isize) };
    state.posted_count
}

#[cfg(windows)]
pub fn terminate_verified_windows_process(
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
    expected_creation_filetime: Option<u64>,
    verify_live_image: impl Fn(&str) -> Result<(), String>,
) -> Result<(), String> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(h_process: *mut c_void, exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetLastError() -> u32;
        fn SetLastError(err: u32);
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    unsafe { SetLastError(0) };
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            return Ok(());
        }
        return Err(format!("OpenProcess failed for pid {pid} (win32={err})"));
    }

    let res = (|| -> Result<(), String> {
        let details = match unsafe {
            query_windows_handle_details(handle, pid, expected_sid, expected_session)
        }? {
            ProcInspectStatus::Gone => return Ok(()),
            ProcInspectStatus::ForeignOrNonTarget => {
                return Err(format!("refusing to terminate pid {pid}: SID/session mismatch"));
            }
            ProcInspectStatus::Alive(d) => d,
        };

        if let Some(exp_ft) = expected_creation_filetime {
            if details.creation_filetime != exp_ft {
                return Err(format!(
                    "refusing to terminate pid {pid}: creation time `{}` differs from `{exp_ft}` (PID reused)",
                    details.creation_filetime
                ));
            }
        }
        verify_live_image(&details.image_path)?;

        // SPEC §6.2: Prefer graceful WM_CLOSE to target PID's top-level windows with bounded wait
        // before falling back to TerminateProcess on the same verified handle.
        let sent_wm_close = request_windows_graceful_close(pid);
        let graceful_ms = if sent_wm_close > 0 { 1500 } else { 250 };
        if unsafe { WaitForSingleObject(handle, graceful_ms) } == WAIT_OBJECT_0 {
            return Ok(());
        }

        // Re-verify process identity on the same handle before force termination.
        if let ProcInspectStatus::Alive(recheck) = unsafe {
            query_windows_handle_details(handle, pid, expected_sid, expected_session)
        }? {
            if recheck.creation_filetime != details.creation_filetime {
                return Ok(());
            }
            verify_live_image(&recheck.image_path)?;
        } else {
            return Ok(());
        }

        if unsafe { TerminateProcess(handle, 1) } == 0 {
            return Err(format!("TerminateProcess failed for pid {pid}"));
        }
        let wait = unsafe { WaitForSingleObject(handle, 3000) };
        if wait != WAIT_OBJECT_0 {
            return Err(format!("pid {pid} did not exit within timeout (wait={wait})"));
        }
        Ok(())
    })();

    unsafe { CloseHandle(handle) };
    res
}

#[cfg(all(target_os = "macos", test))]
pub(crate) static MACOS_LIVE_PROC_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(all(test, target_os = "macos"))]
pub(crate) fn observe_child_exit_without_reaping(
    child: &std::process::Child,
) -> std::io::Result<()> {
    let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
    loop {
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                status.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r3_p1_1_windows_cim_filetime_rejects_200ms_pid_reuse() {
        let base_ft: i64 = 133_500_000_000_000_000;
        assert!(windows_cim_filetime_matches_handle(base_ft as u64, base_ft));
        // Sub-15ms conversion rounding passes.
        assert!(windows_cim_filetime_matches_handle(
            (base_ft + 100_000) as u64,
            base_ft
        ));
        // 200ms (2,000,000 100ns ticks) PID reuse delta MUST be rejected!
        assert!(!windows_cim_filetime_matches_handle(
            (base_ft + 2_000_000) as u64,
            base_ft
        ));
        assert!(!windows_cim_filetime_matches_handle(base_ft as u64, -1));
    }

    #[test]
    fn r3_p1_1_and_p1_2_macos_double_stamp_and_einval_recheck_behave_fail_closed() {
        assert!(verify_before_after_stamp_match(42, "100:1", "100:1").is_ok());
        assert!(verify_before_after_stamp_match(42, "100:1", "100:2").is_err());

        assert!(matches!(
            classify_macos_einval_recheck_result::<Vec<String>>(
                42,
                Ok(ProcInspectStatus::Gone),
                "100:1"
            ),
            Ok(ProcInspectStatus::Gone)
        ));
        assert!(matches!(
            classify_macos_einval_recheck_result::<Vec<String>>(
                42,
                Ok(ProcInspectStatus::Alive("100:2".into())),
                "100:1"
            ),
            Ok(ProcInspectStatus::Gone)
        ));
        // Still-alive same instance returning EINVAL MUST return Err (fail-closed), never Gone!
        assert!(classify_macos_einval_recheck_result::<Vec<String>>(
            42,
            Ok(ProcInspectStatus::Alive("100:1".into())),
            "100:1"
        )
        .is_err());
        assert!(classify_macos_einval_recheck_result::<Vec<String>>(
            42,
            Err("EPERM".into()),
            "100:1"
        )
        .is_err());
    }

    #[test]
    fn macos_proc_errno_skips_esrch_rechecks_enoent_and_rejects_eperm_eacces_and_unknown() {
        // 1. Only ESRCH (3) directly skips as Gone in proc_pidpath & PROC_PIDTBSDINFO.
        assert_eq!(
            classify_macos_proc_path_result_with(17441, 0, 4096, Some(3), &[], || {
                Err("should not recheck on ESRCH".into())
            }),
            Ok(ProcInspectStatus::Gone)
        );
        assert_eq!(
            classify_macos_proc_bsd_errno::<()>(17441, Some(3)),
            Ok(ProcInspectStatus::Gone)
        );
        // ENOENT (2) in PROC_PIDTBSDINFO itself MUST NOT silently map to Gone.
        assert!(classify_macos_proc_bsd_errno::<()>(17441, Some(2)).is_err());

        // 2. ENOENT (2) in proc_pidpath MUST trigger instance recheck via PROC_PIDTBSDINFO:
        //    - same live stamp -> Err (fail-closed)
        //    - BSD ESRCH/SZOMB -> Gone
        //    - changed stamp (PID reused after exit) -> Gone
        //    - foreign UID -> ForeignOrNonTarget
        let err_live = classify_macos_proc_path_result_with(17441, 0, 4096, Some(2), &[], || {
            classify_macos_recheck_result(
                "proc_pidpath",
                "ENOENT",
                17441,
                Ok(ProcInspectStatus::Alive("100:1".into())),
                "100:1",
            )
        })
        .unwrap_err();
        assert!(err_live.contains("ENOENT") && err_live.contains("live process"));
        // A second lookup can itself fail. It supplies no evidence of exit.
        for errno in [Some(1), Some(2), Some(13), None] {
            let result = classify_macos_proc_path_result_with(42, 0, 4096, Some(2), &[], || {
                classify_macos_recheck_result(
                    "proc_pidpath",
                    "ENOENT",
                    42,
                    classify_macos_proc_bsd_errno(42, errno),
                    "100:1",
                )
            });
            assert!(result.is_err(), "BSD recheck errno={errno:?}: {result:?}");
        }

        assert_eq!(
            classify_macos_proc_path_result_with(17441, 0, 4096, Some(2), &[], || {
                classify_macos_recheck_result(
                    "proc_pidpath",
                    "ENOENT",
                    17441,
                    Ok(ProcInspectStatus::Gone),
                    "100:1",
                )
            }),
            Ok(ProcInspectStatus::Gone)
        );
        assert_eq!(
            classify_macos_proc_path_result_with(17441, 0, 4096, Some(2), &[], || {
                classify_macos_recheck_result(
                    "proc_pidpath",
                    "ENOENT",
                    17441,
                    Ok(ProcInspectStatus::Alive("100:2".into())),
                    "100:1",
                )
            }),
            Ok(ProcInspectStatus::Gone)
        );
        assert_eq!(
            classify_macos_proc_path_result_with(17441, 0, 4096, Some(2), &[], || {
                classify_macos_recheck_result(
                    "proc_pidpath",
                    "ENOENT",
                    17441,
                    Ok(ProcInspectStatus::ForeignOrNonTarget),
                    "100:1",
                )
            }),
            Ok(ProcInspectStatus::ForeignOrNonTarget)
        );

        // 3. EPERM (1), EACCES (13), unknown errnos, and None MUST fail closed without skipping.
        for err_errno in [Some(1), Some(13), Some(99), None] {
            let err_path =
                classify_macos_proc_path_result_with(17441, -1, 4096, err_errno, &[], || {
                    Ok(ProcInspectStatus::Gone)
                })
                .unwrap_err();
            assert!(err_path.contains("17441"));
            let err_bsd = classify_macos_proc_bsd_errno::<()>(17441, err_errno).unwrap_err();
            assert!(err_bsd.contains("17441"));
        }

        // 4. Valid path succeeds; truncated output or invalid UTF-8 fails closed.
        let valid = b"/Applications/Claude.app/Contents/MacOS/Claude";
        assert_eq!(
            classify_macos_proc_path_result_with(
                42,
                valid.len() as isize,
                4096,
                None,
                valid,
                || unreachable!()
            ),
            Ok(ProcInspectStatus::Alive(
                "/Applications/Claude.app/Contents/MacOS/Claude".into()
            ))
        );
        assert!(classify_macos_proc_path_result_with(
            42,
            4096,
            4096,
            None,
            &[b'a'; 4096],
            || unreachable!()
        )
        .is_err());
        assert!(classify_macos_proc_path_result_with(
            42,
            2,
            4096,
            None,
            &[0xff, 0xfe],
            || unreachable!()
        )
        .is_err());
    }

    #[test]
    fn macos_buffer_growth_and_proc_listpids_zero_or_missing_self_fail_closed() {
        // 1. `proc_listpids` retries and grows buffer when output fills current capacity,
        //    and succeeds when `required_self_pid` is present.
        let mut calls = 0usize;
        let pids = collect_macos_uid_pids_with(501, Some(101), 0, 1, |buf| {
            calls += 1;
            if calls == 1 {
                for (i, slot) in buf.iter_mut().enumerate() {
                    *slot = (i + 10) as i32;
                }
                return Ok(std::mem::size_of_val(buf));
            }
            buf[0] = 101;
            buf[1] = 202;
            Ok(2 * std::mem::size_of::<i32>())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(pids, vec![101, 202]);

        // 2. `proc_listpids` returning 0 bytes (Apple XNU error convention) MUST fail closed!
        let err_zero =
            collect_macos_uid_pids_with(501, Some(101), 64, 4, |_| Ok(0)).unwrap_err();
        assert!(err_zero.contains("0 bytes"));

        // 3. `proc_listpids` snapshot missing current process self PID MUST fail closed!
        let err_missing_self = collect_macos_uid_pids_with(501, Some(999), 64, 4, |buf| {
            buf[0] = 101;
            buf[1] = 202;
            Ok(2 * std::mem::size_of::<i32>())
        })
        .unwrap_err();
        assert!(err_missing_self.contains("999"));

        // 4. `KERN_PROCARGS2` retries on ENOMEM (12) and full buffer, and rechecks ENOENT (2) / EINVAL (22).
        let mut raw_args = Vec::new();
        raw_args.extend_from_slice(&2i32.to_ne_bytes());
        raw_args.extend_from_slice(b"/usr/bin/node\0\0node\0claude\0");
        let mut argv_attempts = 0usize;
        let parsed = read_macos_kern_procargs2_with(
            88,
            16,
            4096,
            |buf| {
                argv_attempts += 1;
                if argv_attempts == 1 {
                    return Err(Some(12)); // ENOMEM -> grow and retry
                }
                if argv_attempts == 2 {
                    return Ok(buf.len()); // exactly full -> grow and retry
                }
                buf[..raw_args.len()].copy_from_slice(&raw_args);
                Ok(raw_args.len())
            },
            |_| Err("unexpected recheck".into()),
            parse_kern_procargs2_buffer,
        )
        .unwrap();
        assert_eq!(argv_attempts, 3);
        assert_eq!(
            parsed,
            ProcInspectStatus::Alive(vec!["node".into(), "claude".into()])
        );

        // `ESRCH (3)` maps directly to `Gone`; `ENOENT (2)` with live same-stamp recheck fails closed!
        assert_eq!(
            read_macos_kern_procargs2_with(
                89,
                64,
                4096,
                |_| Err(Some(3)),
                |_| Err("unexpected recheck on ESRCH".into()),
                parse_kern_procargs2_buffer,
            )
            .unwrap(),
            ProcInspectStatus::Gone
        );
        let err_enoent_live = read_macos_kern_procargs2_with(
            89,
            64,
            4096,
            |_| Err(Some(2)),
            |reason| {
                classify_macos_recheck_result(
                    "KERN_PROCARGS2",
                    reason,
                    89,
                    Ok(ProcInspectStatus::Alive("100:1".into())),
                    "100:1",
                )
            },
            parse_kern_procargs2_buffer,
        )
        .unwrap_err();
        assert!(err_enoent_live.contains("ENOENT") && err_enoent_live.contains("live process"));

        // Confirmed Gone via BSD recheck on ENOENT maps cleanly to Gone.
        assert_eq!(
            read_macos_kern_procargs2_with(
                89,
                64,
                4096,
                |_| Err(Some(2)),
                |reason| {
                    classify_macos_recheck_result(
                        "KERN_PROCARGS2",
                        reason,
                        89,
                        Ok(ProcInspectStatus::Gone),
                        "100:1",
                    )
                },
                parse_kern_procargs2_buffer,
            )
            .unwrap(),
            ProcInspectStatus::Gone
        );

        assert!(read_macos_kern_procargs2_with(
            90,
            64,
            4096,
            |_| Err(Some(1)), // EPERM
            |_| Err("unexpected recheck".into()),
            parse_kern_procargs2_buffer,
        )
        .is_err());
        assert!(read_macos_kern_procargs2_with(
            91,
            64,
            64,
            |_| Err(Some(12)), // ENOMEM at max_cap
            |_| Err("unexpected recheck".into()),
            parse_kern_procargs2_buffer,
        )
        .is_err());
    }

    #[test]
    fn macos_procargs2_exec_path_parser_uses_kernel_field_before_argv() {
        let mut raw = 1i32.to_ne_bytes().to_vec();
        raw.extend_from_slice(b"/opt/\xff/node\0\0/opt/bin/unrelated-long-name\0");
        assert_eq!(parse_kern_procargs2_exec_basename(&raw).unwrap(), "node");
        assert_eq!(
            parse_kern_procargs2_buffer(&raw).unwrap(),
            ["/opt/bin/unrelated-long-name"]
        );
        for exec_path in [
            b"\0invalid-argv\0".as_slice(),
            b"/bin/\0argv0\0",
            b"/missing-nul",
            b"/bin/\xff\0",
        ] {
            let mut raw = 1i32.to_ne_bytes().to_vec();
            raw.extend_from_slice(exec_path);
            assert!(parse_kern_procargs2_exec_basename(&raw).is_err());
        }
    }

    #[test]
    fn macos_truncated_proc_name_enoent_requires_matching_noncandidate_exec_path() {
        const CHROME_CANDIDATE: &str = "Google Chrome Helper (Renderer)";
        let is_candidate = |name: &str| name == CHROME_CANDIDATE || name == "node";
        let with_name = |name: &str| {
            let mut exec_name = [0; 32];
            exec_name[..31].copy_from_slice(&name.as_bytes()[..31]);
            MacOsProcBsd {
                uid: 501,
                start_tvsec: 100,
                start_tvusec: 1,
                exec_name,
            }
        };
        let name = "unrelated-provider-helper-executable";
        let before = with_name(name);
        let filter = |before: MacOsProcBsd, path, after| {
            assert_eq!(before.complete_exec_name(), None);
            classify_macos_truncated_name_enoent(
                88,
                before,
                before.truncated_exec_name_prefix().unwrap(),
                path,
                after,
                is_candidate,
                |_| false,
            )
        };
        let exec_path = |name: &str, argv0: &str| {
            let mut raw = 1i32.to_ne_bytes().to_vec();
            raw.extend_from_slice(format!("/opt/bin/{name}\0\0{argv0}\0").as_bytes());
            parse_kern_procargs2_exec_basename(&raw).map(ProcInspectStatus::Alive)
        };
        let after = || Ok(ProcInspectStatus::Alive(before));
        assert_eq!(
            filter(before, exec_path(name, "node"), after()).unwrap(),
            ProcInspectStatus::ForeignOrNonTarget
        );
        let utf8_name = format!("{}进程", "x".repeat(30));
        let utf8_before = with_name(&utf8_name);
        assert_eq!(
            filter(
                utf8_before,
                exec_path(&utf8_name, "node"),
                Ok(ProcInspectStatus::Alive(utf8_before)),
            )
            .unwrap(),
            ProcInspectStatus::ForeignOrNonTarget
        );
        for errno in [2, 22] {
            // Darwin ENOENT and EINVAL.
            let unreadable = read_macos_kern_procargs2_with(
                88,
                64,
                64,
                |_| Err(Some(errno)),
                |reason| Err(format!("{reason} ({})", macos_errno_detail(Some(errno)))),
                parse_kern_procargs2_exec_basename,
            );
            let error = filter(before, unreadable, after()).unwrap_err();
            assert!(error.contains("ENOENT") && error.contains(&format!("errno={errno}")));
        }
        assert!(filter(before, exec_path("node", name), after())
            .unwrap_err()
            .contains("does not match"));
        let drifted = MacOsProcBsd {
            start_tvusec: 2,
            ..before
        };
        assert!(filter(before, exec_path(name, name), Ok(ProcInspectStatus::Alive(drifted)))
            .unwrap_err()
            .contains("identity changed"));
        assert!(filter(before, exec_path(name, name), Ok(ProcInspectStatus::Gone))
            .unwrap_err()
            .contains("identity changed"));
        assert!(filter(
            with_name(CHROME_CANDIDATE),
            exec_path(CHROME_CANDIDATE, name),
            Ok(ProcInspectStatus::Alive(with_name(CHROME_CANDIDATE))),
        )
        .unwrap_err()
        .contains("BSD name prefix is compatible with a candidate"));
    }

    #[test]
    fn macos_truncated_candidate_prefix_cannot_be_excluded_by_launch_suffix() {
        const RENDERER: &str = "Google Chrome Helper (Renderer)";
        for (name, candidate, helper_prefix) in [
            (RENDERER, true, false),
            ("Claude Helper (UnfinishedRenderer", true, true),
            ("unrelated-provider-helper-executable", false, false),
        ] {
            let mut exec_name = [0; 32];
            exec_name[..31].copy_from_slice(&name.as_bytes()[..31]);
            let before = MacOsProcBsd {
                uid: 501,
                start_tvsec: 100,
                start_tvusec: 1,
                exec_name,
            };
            let outcome = classify_macos_truncated_name_enoent(
                88,
                before,
                before.truncated_exec_name_prefix().unwrap(),
                Ok(ProcInspectStatus::Alive(format!("{name}-launch-suffix"))),
                Ok(ProcInspectStatus::Alive(before)),
                |name| name.eq_ignore_ascii_case(RENDERER),
                |prefix| helper_prefix && prefix.starts_with(b"Claude Helper ("),
            );
            if candidate {
                assert!(outcome.unwrap_err().contains("BSD name prefix is compatible"));
            } else {
                assert_eq!(outcome.unwrap(), ProcInspectStatus::ForeignOrNonTarget);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_proc_path_rechecks_live_zombie_and_reaped_child() {
        use std::process::{Command, Stdio};

        let _lock = MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();

        // Live self process resolves cleanly via list_macos_uid_pids, proc_pidpath, and KERN_PROCARGS2.
        let self_pid = std::process::id();
        let my_uid = unsafe { libc::geteuid() };
        let uid_pids = list_macos_uid_pids(my_uid).unwrap();
        assert!(uid_pids.contains(&self_pid));
        let bsd = match query_macos_proc_bsd_checked(self_pid, my_uid).unwrap() {
            ProcInspectStatus::Alive(b) => b,
            other => panic!("expected self BSD info Alive, got {other:?}"),
        };
        let self_stamp = bsd.start_stamp_string();
        assert!(matches!(
            query_macos_proc_path_checked(self_pid, my_uid, &self_stamp),
            Ok(ProcInspectStatus::Alive(_))
        ));
        assert!(matches!(
            query_macos_kern_procargs2_argv_checked(self_pid, my_uid, &self_stamp),
            Ok(ProcInspectStatus::Alive(ref args)) if !args.is_empty()
        ));

        // Stdin controls the lifetime. Inject only the proc_pidpath return value;
        // the instance recheck observes the same real child on each side of exit.
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let child_bsd = match query_macos_proc_bsd_checked(child_pid, my_uid).unwrap() {
            ProcInspectStatus::Alive(b) => b,
            other => panic!("expected child BSD info Alive, got {other:?}"),
        };
        let child_stamp = child_bsd.start_stamp_string();
        let recheck_enoent = || {
            classify_macos_proc_path_result_with(child_pid, 0, 4096, Some(libc::ENOENT), &[], || {
                recheck_macos_proc_instance("proc_pidpath", "ENOENT", child_pid, my_uid, &child_stamp)
            })
        };
        let live_error = recheck_enoent().unwrap_err();
        assert!(live_error.contains("live process"), "{live_error}");

        drop(child.stdin.take());
        // WNOWAIT leaves the exited child available for both libproc queries.
        let observed = observe_child_exit_without_reaping(&child);
        let z_bsd = query_macos_proc_bsd_checked(child_pid, my_uid);
        let z_path = recheck_enoent();
        let native_path = query_macos_proc_path_checked(child_pid, my_uid, &child_stamp);
        assert!(child.wait().unwrap().success());
        observed.unwrap();
        assert_eq!(z_bsd.unwrap(), ProcInspectStatus::Gone);
        assert_eq!(z_path.unwrap(), ProcInspectStatus::Gone);
        assert_eq!(native_path.unwrap(), ProcInspectStatus::Gone);
        assert_eq!(
            query_macos_proc_path_checked(child_pid, my_uid, &child_stamp).unwrap(),
            ProcInspectStatus::Gone
        );
    }

    #[test]
    fn post_signal_exit_status_recognizes_zombie_gone_after_sigkill_and_blocks_persistent_alive() {
        // Simulates XNU `kill(pid, 0) == 0` on an unreaped `SZOMB` zombie where
        // `PROC_PIDTBSDINFO` returns `Gone`: poll MUST report exited cleanly immediately.
        let mut polls = 0usize;
        let gone_zombie = poll_until_proc_gone_with(5, std::time::Duration::ZERO, || {
            polls += 1;
            evaluate_post_signal_exit_status::<String>(
                None, // kill(pid, 0) still succeeds on unreaped macOS SZOMB!
                Ok(ProcInspectStatus::Gone),
                |s| s == "100:1",
            )
        });
        assert!(gone_zombie);
        assert_eq!(polls, 1);

        // UID change (`ForeignOrNonTarget`) or stamp reuse (`Alive(different)`) also proves original gone.
        assert!(evaluate_post_signal_exit_status(
            None,
            Ok(ProcInspectStatus::<String>::ForeignOrNonTarget),
            |s| s == "100:1",
        ));
        assert!(evaluate_post_signal_exit_status(
            None,
            Ok(ProcInspectStatus::Alive("200:9".to_string())),
            |s| s == "100:1",
        ));

        // Same live instance (`Alive` with matching stamp and no ESRCH) or error MUST fail closed.
        let still_alive = poll_until_proc_gone_with(3, std::time::Duration::ZERO, || {
            evaluate_post_signal_exit_status(
                None,
                Ok(ProcInspectStatus::Alive("100:1".to_string())),
                |s| s == "100:1",
            )
        });
        assert!(!still_alive);
        assert!(!evaluate_post_signal_exit_status::<String>(
            Some(1), // EPERM
            Err("EPERM".into()),
            |_| true,
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sigkill_escalation_accepts_unreaped_szomb_zombie_without_timeout() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Child, Command, ExitStatus, Stdio};
        use std::time::{Duration, Instant};

        struct BoundedChildGuard {
            child: Option<Child>,
        }

        impl BoundedChildGuard {
            fn new(child: Child) -> Self {
                Self { child: Some(child) }
            }

            fn pid(&self) -> u32 {
                self.child.as_ref().expect("child still owned").id()
            }

            fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
                self.child.as_mut().expect("child still owned").try_wait()
            }

            fn wait_bounded(mut self, timeout: Duration) -> ExitStatus {
                let deadline = Instant::now() + timeout;
                loop {
                    let status = {
                        let child = self.child.as_mut().expect("child still owned");
                        child
                            .try_wait()
                            .unwrap_or_else(|e| panic!("try_wait failed: {e}"))
                    };
                    if let Some(status) = status {
                        // Release ownership ONLY AFTER `try_wait()` reaped the child so any
                        // panic during `try_wait()` or timeout still triggers `Drop`.
                        let _ = self.child.take();
                        return status;
                    }
                    if Instant::now() >= deadline {
                        panic!("child failed to terminate within bounded wait ({timeout:?})");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }

        impl Drop for BoundedChildGuard {
            fn drop(&mut self) {
                if let Some(mut child) = self.child.take() {
                    if matches!(child.try_wait(), Ok(None)) {
                        let _ = child.kill();
                    }
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }

        let _lock = MACOS_LIVE_PROC_TEST_LOCK.blocking_lock();
        let my_uid = unsafe { libc::geteuid() };
        let tmp = tempfile::TempDir::new().unwrap();
        let ready_file = tmp.path().join("sigterm-trap-armed");

        // Child arms `trap '' TERM` first, then creates `ready_file` to signal readiness so
        // `terminate_verified_unix_pid` is guaranteed to hit the trap and escalate to SIGKILL.
        // `BoundedChildGuard` guarantees bounded kill+reap on any assertion/BSD query panic, while
        // NOT reaping beforehand so on XNU the killed child remains an unreaped `SZOMB` zombie.
        let mut child_guard = BoundedChildGuard::new(
            Command::new("/bin/sh")
                .args(["-c", "trap '' TERM; : > \"$1\"; while :; do /bin/sleep 1; done", "sh"])
                .arg(&ready_file)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let pid = child_guard.pid();

        let ready_deadline = Instant::now() + Duration::from_secs(2);
        while !ready_file.exists() {
            if let Ok(Some(early)) = child_guard.try_wait() {
                panic!("SIGTERM-trapping test child exited prematurely with {early:?}");
            }
            if Instant::now() >= ready_deadline {
                panic!("child failed to signal SIGTERM trap readiness within 2s");
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let stamp = match query_macos_proc_bsd_checked(pid, my_uid).unwrap() {
            ProcInspectStatus::Alive(b) => b.start_stamp_string(),
            other => panic!("expected Alive SIGTERM-trapping child, got {other:?}"),
        };

        let term_res = terminate_verified_unix_pid(pid, Some(&stamp), |_| {
            Ok(VerifyTargetResult::Confirmed)
        });
        let status = child_guard.wait_bounded(Duration::from_secs(3));
        assert!(
            term_res.is_ok(),
            "SIGKILL escalation on unreaped zombie must succeed without timeout: {term_res:?}"
        );
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "expected SIGTERM-ignoring child to terminate via SIGKILL (9), got {status:?}"
        );
    }
}
