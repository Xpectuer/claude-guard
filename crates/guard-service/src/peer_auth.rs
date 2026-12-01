use std::fs;
use std::path::{Path, PathBuf};

use crate::config::PeerAuthConfig;
use crate::error::ServiceError;

/// Authenticated local peer process identity extracted from OS kernel IPC credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub exe_path: PathBuf,
}

/// Verify that a connected peer process executable matches the configured allowlist (fail-closed).
pub fn verify_peer_identity(
    peer: &PeerIdentity,
    config: &PeerAuthConfig,
) -> Result<(), ServiceError> {
    if config.allowed_executables.is_empty() {
        return Err(ServiceError::UnauthorizedPeer(
            "peer allowlist is empty (fail-closed)".into(),
        ));
    }

    let canonical_peer = fs::canonicalize(&peer.exe_path).unwrap_or_else(|_| peer.exe_path.clone());

    for allowed in &config.allowed_executables {
        let canonical_allowed = fs::canonicalize(allowed).unwrap_or_else(|_| allowed.clone());
        if paths_equal(&canonical_peer, &canonical_allowed) {
            return Ok(());
        }
    }

    Err(ServiceError::UnauthorizedPeer(format!(
        "peer pid {} executable is not in the authorized allowlist",
        peer.pid
    )))
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Extract peer PID and executable path from an accepted Unix Domain Socket stream.
#[cfg(unix)]
pub fn unix_peer_identity(stream: &tokio::net::UnixStream) -> Result<PeerIdentity, ServiceError> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    unix_peer_identity_from_fd(fd)
}

#[cfg(target_os = "macos")]
fn unix_peer_identity_from_fd(fd: std::os::fd::RawFd) -> Result<PeerIdentity, ServiceError> {
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 0x002;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    let mut pid: libc::pid_t = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;

    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 || pid <= 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "failed to retrieve macOS LOCAL_PEERPID".into(),
        ));
    }

    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let path_len = unsafe {
        proc_pidpath(
            pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if path_len <= 0 {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "proc_pidpath failed for peer pid {pid}"
        )));
    }

    let path_slice = &buf[..(path_len as usize)];
    let path_str = std::str::from_utf8(path_slice).map_err(|_| {
        ServiceError::UnauthorizedPeer("peer executable path is not valid UTF-8".into())
    })?;

    Ok(PeerIdentity {
        pid: pid as u32,
        exe_path: PathBuf::from(path_str),
    })
}

#[cfg(target_os = "linux")]
fn unix_peer_identity_from_fd(fd: std::os::fd::RawFd) -> Result<PeerIdentity, ServiceError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 || cred.pid <= 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "failed to retrieve Linux SO_PEERCRED".into(),
        ));
    }

    let exe_path = fs::read_link(format!("/proc/{}/exe", cred.pid)).map_err(|_| {
        ServiceError::UnauthorizedPeer(format!("failed to read /proc/{}/exe", cred.pid))
    })?;

    Ok(PeerIdentity {
        pid: cred.pid as u32,
        exe_path,
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn unix_peer_identity_from_fd(_fd: std::os::fd::RawFd) -> Result<PeerIdentity, ServiceError> {
    Err(ServiceError::UnauthorizedPeer(
        "peer PID authentication not supported on this Unix platform".into(),
    ))
}

/// Extract peer PID and executable path from a connected Windows Named Pipe handle.
#[cfg(windows)]
pub fn windows_pipe_peer_identity(handle: *mut std::ffi::c_void) -> Result<PeerIdentity, ServiceError> {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut pid) };
    if ok == 0 || pid == 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "GetNamedPipeClientProcessId failed".into(),
        ));
    }

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "OpenProcess failed for peer pid {pid}"
        )));
    }

    let mut buf = vec![0u16; 4096];
    let mut len = buf.len() as u32;
    let queried = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(proc_handle);
    }

    if queried == 0 || len == 0 {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "QueryFullProcessImageNameW failed for peer pid {pid}"
        )));
    }

    let path_str = String::from_utf16_lossy(&buf[..(len as usize)]);
    Ok(PeerIdentity {
        pid,
        exe_path: PathBuf::from(path_str),
    })
}
