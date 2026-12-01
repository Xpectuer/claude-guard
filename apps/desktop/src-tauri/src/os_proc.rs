//! OS-level process inspection and handle/identity-pinned termination helpers
//! shared by `chrome_launcher` and `claude_launcher`.

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacOsProcBsd {
    pub uid: u32,
    pub start_tvsec: u64,
    pub start_tvusec: u64,
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_bsd(pid: u32) -> Option<MacOsProcBsd> {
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
    if rc != expected_sz || info.pbi_pid != pid {
        return None;
    }
    Some(MacOsProcBsd {
        uid: info.pbi_uid,
        start_tvsec: info.pbi_start_tvsec,
        start_tvusec: info.pbi_start_tvusec,
    })
}

#[cfg(target_os = "macos")]
pub fn query_macos_proc_path(pid: u32) -> Option<String> {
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
    if plen <= 0 || (plen as usize) >= pbuf.len() {
        return None;
    }
    std::str::from_utf8(&pbuf[..(plen as usize)])
        .ok()
        .map(|s| s.to_string())
}

#[cfg(target_os = "macos")]
pub fn list_macos_all_pids() -> Result<Vec<u32>, String> {
    extern "C" {
        fn proc_listallpids(buffer: *mut std::ffi::c_void, buffersize: libc::c_int) -> libc::c_int;
    }
    let count_hint = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count_hint < 0 {
        return Err("proc_listallpids count query failed".into());
    }
    let cap = (count_hint as usize).saturating_add(64);
    let mut pids = vec![0 as libc::pid_t; cap];
    let bytes_filled = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast::<std::ffi::c_void>(),
            (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if bytes_filled < 0 {
        return Err("proc_listallpids failed".into());
    }
    let n = bytes_filled as usize;
    Ok(pids
        .into_iter()
        .take(n)
        .filter(|&p| p > 0)
        .map(|p| p as u32)
        .collect())
}

#[cfg(unix)]
pub fn terminate_verified_unix_pid(
    pid: u32,
    verify_still_target: impl Fn(u32) -> Result<bool, String>,
) -> Result<(), String> {
    let my_uid = unsafe { libc::geteuid() };
    #[cfg(target_os = "macos")]
    let start_before = {
        let Some(info) = query_macos_proc_bsd(pid) else {
            return Ok(());
        };
        if info.uid != my_uid {
            return Err(format!("refusing to terminate pid {pid}: UID mismatch"));
        }
        (info.start_tvsec, info.start_tvusec)
    };
    #[cfg(not(target_os = "macos"))]
    let _ = my_uid;

    if !verify_still_target(pid)? {
        return Err(format!(
            "refusing to terminate pid {pid}: live process identity mismatch"
        ));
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
        if let Some(info_now) = query_macos_proc_bsd(pid) {
            if (info_now.start_tvsec, info_now.start_tvusec) != start_before {
                gone = true;
                break;
            }
        }
    }

    if !gone {
        #[cfg(target_os = "macos")]
        let still_same = query_macos_proc_bsd(pid)
            .is_some_and(|i| (i.start_tvsec, i.start_tvusec) == start_before && i.uid == my_uid);
        #[cfg(not(target_os = "macos"))]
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
                if let Some(info_now) = query_macos_proc_bsd(pid) {
                    if (info_now.start_tvsec, info_now.start_tvusec) != start_before {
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
/// # Safety
/// `proc_handle` must be a valid open Windows process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
pub unsafe fn query_windows_handle_sid_session_and_image(
    proc_handle: *mut std::ffi::c_void,
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
) -> Result<String, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut std::ffi::c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
    }

    let mut proc_session = u32::MAX;
    if unsafe { ProcessIdToSessionId(pid, &mut proc_session) } == 0
        || proc_session != expected_session
    {
        return Err(format!("pid {pid} session mismatch"));
    }

    let sid = extract_token_sid_from_handle(proc_handle, pid)?;
    if !sid.eq_ignore_ascii_case(expected_sid) {
        return Err(format!("pid {pid} belongs to another SID"));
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
    Ok(OsString::from_wide(&path_buf[..path_len as usize])
        .to_string_lossy()
        .to_string())
}

#[cfg(windows)]
pub fn inspect_windows_process_if_same_session(
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
) -> Option<String> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let res = unsafe {
        query_windows_handle_sid_session_and_image(handle, pid, expected_sid, expected_session)
    };
    unsafe { CloseHandle(handle) };
    res.ok()
}

#[cfg(windows)]
pub fn terminate_verified_windows_process(
    pid: u32,
    expected_sid: &str,
    expected_session: u32,
    verify_live_image: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    use std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(h_process: *mut c_void, exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return Err(format!("OpenProcess failed for pid {pid}"));
    }

    let res = (|| -> Result<(), String> {
        let image = unsafe {
            query_windows_handle_sid_session_and_image(
                handle,
                pid,
                expected_sid,
                expected_session,
            )
        }?;
        verify_live_image(&image)?;
        if unsafe { TerminateProcess(handle, 1) } == 0 {
            return Err(format!("TerminateProcess failed for pid {pid}"));
        }
        let wait = unsafe { WaitForSingleObject(handle, 5000) };
        if wait != WAIT_OBJECT_0 {
            return Err(format!("pid {pid} did not exit within timeout (wait={wait})"));
        }
        Ok(())
    })();

    unsafe { CloseHandle(handle) };
    res
}
