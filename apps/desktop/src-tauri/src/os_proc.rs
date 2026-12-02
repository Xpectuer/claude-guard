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

/// Returns `true` when a macOS per-PID inspection errno indicates the target process or its
/// resolved executable vnode vanished concurrently during scanning (`ESRCH = 3` or `ENOENT = 2`).
/// Permission and unknown system errors (`EPERM = 1`, `EACCES = 13`, etc.) MUST return `false`
/// so callers continue to fail closed on genuine inspection failures.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn is_macos_proc_missing_errno(errno: Option<i32>) -> bool {
    #[cfg(unix)]
    {
        matches!(errno, Some(libc::ESRCH) | Some(libc::ENOENT))
    }
    #[cfg(not(unix))]
    {
        matches!(errno, Some(2) | Some(3))
    }
}

/// Pure helper classifying failed macOS `proc_pidinfo(PROC_PIDTBSDINFO)` errno results.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn classify_macos_proc_bsd_errno<T>(
    pid: u32,
    errno: Option<i32>,
) -> Result<ProcInspectStatus<T>, String> {
    if is_macos_proc_missing_errno(errno) {
        return Ok(ProcInspectStatus::Gone);
    }
    Err(format!(
        "proc_pidinfo(PROC_PIDTBSDINFO) failed for pid {pid} (errno={errno:?})"
    ))
}

/// Pure helper classifying macOS `proc_pidpath` results: skips `ESRCH`/`ENOENT` as `Gone` and fails
/// closed on permission (`EPERM`/`EACCES`), truncation, invalid UTF-8, or unknown system errors.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn classify_macos_proc_path_result(
    pid: u32,
    plen: isize,
    buf_len: usize,
    errno: Option<i32>,
    raw_bytes: &[u8],
) -> Result<ProcInspectStatus<String>, String> {
    if plen <= 0 {
        if is_macos_proc_missing_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        return Err(format!("proc_pidpath failed for pid {pid} (errno={errno:?})"));
    }
    let len = plen as usize;
    if len >= buf_len || len > raw_bytes.len() {
        return Err(format!("proc_pidpath truncated output for pid {pid}"));
    }
    let exe = std::str::from_utf8(&raw_bytes[..len])
        .map_err(|_| format!("proc_pidpath returned non-UTF-8 path for pid {pid}"))?;
    Ok(ProcInspectStatus::Alive(exe.to_string()))
}

/// Strictly parse a raw macOS `KERN_PROCARGS2` buffer, failing explicitly on truncation,
/// out-of-range `argc`, unterminated arguments, or invalid UTF-8 (R2 P1-A).
pub fn parse_kern_procargs2_buffer(abuf: &[u8]) -> Result<Vec<String>, String> {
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

    let mut pos = 4usize;
    let Some(exec_rel_end) = abuf[pos..].iter().position(|&b| b == 0) else {
        return Err("KERN_PROCARGS2 exec_path truncated without NUL terminator".into());
    };
    pos += exec_rel_end + 1;
    while pos < abuf.len() && abuf[pos] == 0 {
        pos += 1;
    }

    let mut argv = Vec::with_capacity(argc as usize);
    for idx in 0..(argc as usize) {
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

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacOsProcBsd {
    pub uid: u32,
    pub start_tvsec: u64,
    pub start_tvusec: u64,
}

#[cfg(target_os = "macos")]
impl MacOsProcBsd {
    pub fn start_stamp_string(&self) -> String {
        format!("{}:{}", self.start_tvsec, self.start_tvusec)
    }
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
    }))
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_path_checked(pid: u32) -> Result<ProcInspectStatus<String>, String> {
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
    classify_macos_proc_path_result(pid, plen as isize, pbuf.len(), errno, &pbuf)
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_path(pid: u32) -> Option<String> {
    match query_macos_proc_path_checked(pid) {
        Ok(ProcInspectStatus::Alive(p)) => Some(p),
        _ => None,
    }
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

/// Pure helper classifying `sysctl KERN_PROCARGS2` returning `EINVAL` after checking live BSD info:
/// only confirmed `Gone` (`ESRCH`) or a changed `start_stamp` (old process already exited) maps to
/// `Gone`; if the same instance is still `Alive` (or recheck fails), fail closed with `Err`.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn classify_macos_einval_recheck_result<T>(
    pid: u32,
    bsd_recheck: Result<ProcInspectStatus<String>, String>,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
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
                    "KERN_PROCARGS2 returned EINVAL for live process pid {pid} (stamp={prior_stamp})"
                ))
            }
        }
        Err(err) => Err(format!(
            "KERN_PROCARGS2 returned EINVAL for pid {pid} and BSD recheck failed: {err}"
        )),
    }
}

#[cfg(target_os = "macos")]
pub fn recheck_macos_einval_after_sysctl<T>(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<T>, String> {
    let recheck = query_macos_proc_bsd_checked(pid, expected_uid)
        .map(|st| match st {
            ProcInspectStatus::Gone => ProcInspectStatus::Gone,
            ProcInspectStatus::ForeignOrNonTarget => ProcInspectStatus::ForeignOrNonTarget,
            ProcInspectStatus::Alive(b) => ProcInspectStatus::Alive(b.start_stamp_string()),
        });
    classify_macos_einval_recheck_result(pid, recheck, prior_stamp)
}

/// Inspect a macOS process under `before_stamp -> read_fn(pid) -> after_stamp` instance binding
/// so exe/argv reads cannot bridge across PID reuse (R3 P1-1).
#[cfg(target_os = "macos")]
pub fn inspect_macos_same_instance<T, F>(
    pid: u32,
    expected_uid: u32,
    expected_stamp: Option<&str>,
    read_fn: F,
) -> Result<ProcInspectStatus<(String, T)>, String>
where
    F: FnOnce(u32, &str) -> Result<ProcInspectStatus<T>, String>,
{
    let before_stamp = match query_macos_proc_bsd_checked(pid, expected_uid)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Ok(ProcInspectStatus::ForeignOrNonTarget);
        }
        ProcInspectStatus::Alive(b) => b.start_stamp_string(),
    };
    if let Some(exp) = expected_stamp {
        if before_stamp != exp {
            return Err(format!(
                "pid {pid} start time `{before_stamp}` differs from expected `{exp}` (PID reused)"
            ));
        }
    }

    let payload = match read_fn(pid, &before_stamp)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Ok(ProcInspectStatus::ForeignOrNonTarget);
        }
        ProcInspectStatus::Alive(v) => v,
    };

    let after_stamp = match query_macos_proc_bsd_checked(pid, expected_uid)? {
        ProcInspectStatus::Gone => return Ok(ProcInspectStatus::Gone),
        ProcInspectStatus::ForeignOrNonTarget => {
            return Err(format!(
                "pid {pid} UID changed during inspection (before_stamp={before_stamp})"
            ));
        }
        ProcInspectStatus::Alive(b) => b.start_stamp_string(),
    };
    verify_before_after_stamp_match(pid, &before_stamp, &after_stamp)?;

    Ok(ProcInspectStatus::Alive((before_stamp, payload)))
}

/// Pure testable buffer-growth loop for `proc_listpids(PROC_UID_ONLY, uid)` (R2 P1-B).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn collect_macos_uid_pids_with<F>(
    uid: u32,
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
        if filled_bytes >= cap_bytes {
            cap_elems = cap_elems.saturating_mul(2);
            continue;
        }
        let count = filled_bytes / pid_sz;
        return Ok(pids
            .into_iter()
            .take(count)
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .collect());
    }

    Err(format!(
        "proc_listpids(PROC_UID_ONLY, {uid}) buffer repeatedly filled without fitting all UID processes"
    ))
}

/// Enumerate all PIDs owned by `uid` on macOS, growing capacity until output fits strictly below
/// buffer capacity so no live UID processes are ever truncated (R2 P1-B).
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
    if bytes_hint < 0 {
        return Err(format!(
            "proc_listpids(PROC_UID_ONLY, {uid}) size query failed"
        ));
    }

    collect_macos_uid_pids_with(uid, bytes_hint as usize, 512, |pids| {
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
        if bytes_filled < 0 {
            return Err(format!("proc_listpids(PROC_UID_ONLY, {uid}) failed"));
        }
        Ok(bytes_filled as usize)
    })
}

/// Pure testable retry loop for `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` handling `ESRCH`/`ENOENT`
/// disappearance, `EINVAL` live-instance recheck, and `ENOMEM` / full-buffer capacity growth.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn read_macos_kern_procargs2_with<R, E>(
    pid: u32,
    initial_cap: usize,
    max_cap: usize,
    mut read_fn: R,
    mut on_einval: E,
) -> Result<ProcInspectStatus<Vec<String>>, String>
where
    R: FnMut(&mut [u8]) -> Result<usize, Option<i32>>,
    E: FnMut() -> Result<ProcInspectStatus<Vec<String>>, String>,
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
                let argv = parse_kern_procargs2_buffer(&abuf[..actual_size])
                    .map_err(|e| format!("pid {pid}: {e}"))?;
                return Ok(ProcInspectStatus::Alive(argv));
            }
            Err(errno) => {
                if is_macos_proc_missing_errno(errno) {
                    return Ok(ProcInspectStatus::Gone);
                }
                if errno == Some(EINVAL_ERRNO) {
                    return on_einval();
                }
                if errno == Some(ENOMEM_ERRNO) && cap < max_cap {
                    cap = cap.saturating_mul(2).min(max_cap);
                    continue;
                }
                return Err(format!(
                    "KERN_PROCARGS2 read failed for pid {pid} (errno={errno:?})"
                ));
            }
        }
    }

    Err(format!(
        "KERN_PROCARGS2 buffer exceeded limit or truncated for pid {pid}"
    ))
}

/// Shared macOS `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` command-line reader used by both
/// `chrome_launcher` and `claude_launcher` with fail-closed `EINVAL` and buffer-growth handling.
#[cfg(target_os = "macos")]
pub fn query_macos_kern_procargs2_argv_checked(
    pid: u32,
    expected_uid: u32,
    prior_stamp: &str,
) -> Result<ProcInspectStatus<Vec<String>>, String> {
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
        if is_macos_proc_missing_errno(errno) {
            return Ok(ProcInspectStatus::Gone);
        }
        if errno == Some(libc::EINVAL) {
            return recheck_macos_einval_after_sysctl(pid, expected_uid, prior_stamp);
        }
        return Err(format!(
            "KERN_PROCARGS2 size query failed for pid {pid} (errno={errno:?})"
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
        || recheck_macos_einval_after_sysctl(pid, expected_uid, prior_stamp),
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
    let Some(start) = rest.split_whitespace().nth(19) else {
        return Err(format!("missing start time field in /proc/{pid}/stat"));
    };
    Ok(ProcInspectStatus::Alive(start.to_string()))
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

    let mut gone = false;
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let alive = unsafe { libc::kill(pid_t, 0) } == 0;
        if !alive && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            gone = true;
            break;
        }
        #[cfg(target_os = "macos")]
        match query_macos_proc_bsd_checked(pid, my_uid) {
            Ok(ProcInspectStatus::Gone) | Ok(ProcInspectStatus::ForeignOrNonTarget) => {
                gone = true;
                break;
            }
            Ok(ProcInspectStatus::Alive(now)) if now.start_stamp_string() != start_before => {
                gone = true;
                break;
            }
            _ => {}
        }
        #[cfg(target_os = "linux")]
        match query_linux_proc_starttime(pid) {
            Ok(ProcInspectStatus::Gone) => {
                gone = true;
                break;
            }
            Ok(ProcInspectStatus::Alive(now)) if now != start_before => {
                gone = true;
                break;
            }
            _ => {}
        }
    }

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
            let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            for _ in 0..20 {
                std::thread::sleep(std::time::Duration::from_millis(30));
                let alive = unsafe { libc::kill(pid_t, 0) } == 0;
                if !alive && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    gone = true;
                    break;
                }
                #[cfg(target_os = "macos")]
                if let Ok(ProcInspectStatus::Alive(now)) =
                    query_macos_proc_bsd_checked(pid, my_uid)
                {
                    if now.start_stamp_string() != start_before {
                        gone = true;
                        break;
                    }
                }
                #[cfg(target_os = "linux")]
                if let Ok(ProcInspectStatus::Alive(now)) = query_linux_proc_starttime(pid) {
                    if now != start_before {
                        gone = true;
                        break;
                    }
                }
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
    fn macos_proc_errno_skips_esrch_and_enoent_while_rejecting_eperm_eacces_and_unknown() {
        // ENOENT (2) and ESRCH (3) must be treated cleanly as gone across both BSD and proc_pidpath.
        for gone_errno in [2, 3] {
            assert_eq!(
                classify_macos_proc_path_result(17441, 0, 4096, Some(gone_errno), &[]),
                Ok(ProcInspectStatus::Gone)
            );
            assert_eq!(
                classify_macos_proc_bsd_errno::<MacOsProcBsd>(17441, Some(gone_errno)),
                Ok(ProcInspectStatus::Gone)
            );
        }

        // EPERM (1), EACCES (13), unknown errnos, and None MUST fail closed (never swallowed).
        for err_errno in [Some(1), Some(13), Some(99), None] {
            let err_path =
                classify_macos_proc_path_result(17441, -1, 4096, err_errno, &[]).unwrap_err();
            assert!(err_path.contains("17441"));
            let err_bsd =
                classify_macos_proc_bsd_errno::<MacOsProcBsd>(17441, err_errno).unwrap_err();
            assert!(err_bsd.contains("17441"));
        }

        // Valid path succeeds; truncated output or invalid UTF-8 fails closed.
        let valid = b"/Applications/Claude.app/Contents/MacOS/Claude";
        assert_eq!(
            classify_macos_proc_path_result(42, valid.len() as isize, 4096, None, valid),
            Ok(ProcInspectStatus::Alive(
                "/Applications/Claude.app/Contents/MacOS/Claude".into()
            ))
        );
        assert!(classify_macos_proc_path_result(42, 4096, 4096, None, &[b'a'; 4096]).is_err());
        assert!(classify_macos_proc_path_result(42, 2, 4096, None, &[0xff, 0xfe]).is_err());
    }

    #[test]
    fn macos_buffer_growth_retries_on_enomem_and_full_buffer_and_fails_closed_at_limit() {
        // 1. `proc_listpids` retries and grows buffer when output fills current capacity.
        let mut calls = 0usize;
        let pids = collect_macos_uid_pids_with(501, 0, 1, |buf| {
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

        // 2. `KERN_PROCARGS2` retries on ENOMEM (12) and succeeds once buffer is large enough.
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
            || Err("unexpected einval".into()),
        )
        .unwrap();
        assert_eq!(argv_attempts, 3);
        assert_eq!(
            parsed,
            ProcInspectStatus::Alive(vec!["node".into(), "claude".into()])
        );

        // 3. `KERN_PROCARGS2` treats ENOENT (2) & ESRCH (3) as Gone, fails closed on EPERM (1) or cap overflow.
        for gone_errno in [2, 3] {
            let status = read_macos_kern_procargs2_with(
                89,
                64,
                4096,
                |_| Err(Some(gone_errno)),
                || Err("unexpected einval".into()),
            )
            .unwrap();
            assert_eq!(status, ProcInspectStatus::Gone);
        }
        assert!(read_macos_kern_procargs2_with(
            90,
            64,
            4096,
            |_| Err(Some(1)), // EPERM
            || Err("unexpected einval".into()),
        )
        .is_err());
        assert!(read_macos_kern_procargs2_with(
            91,
            64,
            64,
            |_| Err(Some(12)), // ENOMEM at max_cap
            || Err("unexpected einval".into()),
        )
        .is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_real_proc_queries_skip_unlinked_binary_enoent_and_exited_esrch_pids() {
        use std::process::{Command, Stdio};
        use tempfile::TempDir;

        // Live self process resolves cleanly via both proc_pidpath and KERN_PROCARGS2.
        let self_pid = std::process::id();
        assert!(matches!(
            query_macos_proc_path_checked(self_pid),
            Ok(ProcInspectStatus::Alive(_))
        ));
        let my_uid = unsafe { libc::geteuid() };
        let bsd = match query_macos_proc_bsd_checked(self_pid, my_uid).unwrap() {
            ProcInspectStatus::Alive(b) => b,
            other => panic!("expected self BSD info Alive, got {other:?}"),
        };
        assert!(matches!(
            query_macos_kern_procargs2_argv_checked(self_pid, my_uid, &bsd.start_stamp_string()),
            Ok(ProcInspectStatus::Alive(ref args)) if !args.is_empty()
        ));

        // Live child whose copied binary is unlinked causes XNU proc_pidpath to return ENOENT (2):
        // query_macos_proc_path_checked MUST treat it cleanly as Gone instead of aborting scans!
        let dir = TempDir::new().unwrap();
        let ephemeral_bin = dir.path().join("ephemeral-helper");
        std::fs::copy("/bin/sleep", &ephemeral_bin).unwrap();
        let mut child = Command::new(&ephemeral_bin)
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        std::fs::remove_file(&ephemeral_bin).unwrap();

        let status_unlinked = query_macos_proc_path_checked(child_pid).unwrap();
        assert_eq!(status_unlinked, ProcInspectStatus::Gone);

        let _ = child.kill();
        let _ = child.wait();

        // Exited child (ESRCH) MUST also return Gone cleanly.
        assert_eq!(
            query_macos_proc_path_checked(child_pid).unwrap(),
            ProcInspectStatus::Gone
        );
    }
}
