use std::fs;
use std::path::{Path, PathBuf};

use crate::config::PeerAuthConfig;
use crate::error::ServiceError;
use crate::platform_user;

/// Authenticated local peer process identity extracted from OS kernel IPC credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub exe_path: PathBuf,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(windows)]
    pub user_sid: String,
}

/// Verify that a connected peer process matches BOTH the executable allowlist AND the
/// allowed user identity (Unix peer UID / Windows peer SID) — strictly fail-closed (F-4).
pub fn verify_peer_identity(
    peer: &PeerIdentity,
    config: &PeerAuthConfig,
) -> Result<(), ServiceError> {
    if peer.pid == 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "peer reported invalid PID 0".into(),
        ));
    }

    verify_peer_executable(peer.pid, &peer.exe_path, &config.allowed_executables)?;

    #[cfg(unix)]
    {
        let daemon_euid = platform_user::current_euid();
        verify_unix_peer_uid_for_context(
            peer.pid,
            peer.uid,
            config.allowed_uids.as_deref(),
            daemon_euid,
            platform_user::resolve_interactive_console_uid,
        )?;
    }

    #[cfg(windows)]
    {
        let current_sid = platform_user::resolve_current_process_user_sid();
        verify_windows_peer_sid_for_context(
            peer.pid,
            &peer.user_sid,
            config.allowed_sids.as_deref(),
            current_sid.as_deref(),
            platform_user::resolve_interactive_console_user_sid,
        )?;
    }

    Ok(())
}

fn verify_peer_executable(
    pid: u32,
    exe_path: &Path,
    allowed_executables: &[PathBuf],
) -> Result<(), ServiceError> {
    if allowed_executables.is_empty() {
        return Err(ServiceError::UnauthorizedPeer(
            "peer allowlist is empty (fail-closed)".into(),
        ));
    }

    let canonical_peer = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());

    for allowed in allowed_executables {
        let canonical_allowed = fs::canonicalize(allowed).unwrap_or_else(|_| allowed.clone());
        if paths_equal(&canonical_peer, &canonical_allowed) {
            return Ok(());
        }
    }

    Err(ServiceError::UnauthorizedPeer(format!(
        "peer pid {pid} executable is not in the authorized allowlist"
    )))
}

/// Pure, testable Unix peer UID verification policy (F-4):
/// - Explicit `allowed_uids`: peer UID must be in the list (empty list fails closed).
/// - Root daemon (`daemon_euid == 0`): peer UID must match the active interactive console user UID
///   (and never UID 0 unless explicitly allowlisted).
/// - Non-root daemon: peer UID must equal `daemon_euid`.
pub fn verify_unix_peer_uid_for_context<F>(
    pid: u32,
    peer_uid: u32,
    allowed_uids: Option<&[u32]>,
    daemon_euid: u32,
    resolve_console_uid: F,
) -> Result<(), ServiceError>
where
    F: FnOnce() -> Option<u32>,
{
    if let Some(explicit) = allowed_uids {
        if explicit.contains(&peer_uid) {
            return Ok(());
        }
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} uid {peer_uid} is not in allowed_uids"
        )));
    }

    if daemon_euid == 0 {
        let Some(console_uid) = resolve_console_uid().filter(|&u| u != 0) else {
            return Err(ServiceError::UnauthorizedPeer(
                "no active non-root interactive console user detected (fail-closed)".into(),
            ));
        };
        if peer_uid == console_uid {
            Ok(())
        } else {
            Err(ServiceError::UnauthorizedPeer(format!(
                "peer pid {pid} uid {peer_uid} does not match active console user uid {console_uid}"
            )))
        }
    } else if peer_uid == daemon_euid {
        Ok(())
    } else {
        Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} uid {peer_uid} does not match daemon uid {daemon_euid}"
        )))
    }
}

/// Pure, testable Windows peer user SID verification policy (F-4):
/// - Explicit `allowed_sids`: peer SID must match an entry (case-insensitive; empty fails closed).
/// - `LocalSystem` (`S-1-5-18`): peer SID must match active interactive console user SID.
/// - Non-SYSTEM process: peer SID must match current process user SID.
pub fn verify_windows_peer_sid_for_context<F>(
    pid: u32,
    peer_sid: &str,
    allowed_sids: Option<&[String]>,
    current_process_sid: Option<&str>,
    resolve_console_sid: F,
) -> Result<(), ServiceError>
where
    F: FnOnce() -> Option<String>,
{
    let trimmed_peer = peer_sid.trim();
    if trimmed_peer.is_empty() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} has empty Windows user SID"
        )));
    }

    if let Some(explicit) = allowed_sids {
        if explicit
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(trimmed_peer))
        {
            return Ok(());
        }
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} user SID is not in allowed_sids"
        )));
    }

    let is_system = current_process_sid.is_some_and(|s| s.eq_ignore_ascii_case("S-1-5-18"));
    if is_system {
        let Some(console_sid) = resolve_console_sid().filter(|s| !s.trim().is_empty()) else {
            return Err(ServiceError::UnauthorizedPeer(
                "no active interactive console user SID detected (fail-closed)".into(),
            ));
        };
        if trimmed_peer.eq_ignore_ascii_case(console_sid.trim()) {
            Ok(())
        } else {
            Err(ServiceError::UnauthorizedPeer(format!(
                "peer pid {pid} user SID does not match active console user"
            )))
        }
    } else {
        let Some(expected_sid) = current_process_sid.filter(|s| !s.trim().is_empty()) else {
            return Err(ServiceError::UnauthorizedPeer(
                "failed to determine daemon Windows user SID (fail-closed)".into(),
            ));
        };
        if trimmed_peer.eq_ignore_ascii_case(expected_sid.trim()) {
            Ok(())
        } else {
            Err(ServiceError::UnauthorizedPeer(format!(
                "peer pid {pid} user SID does not match daemon user SID"
            )))
        }
    }
}

/// Build a tightened Windows Named Pipe protected DACL SDDL string (F-4).
///
/// NEVER grants `AU` (`Authenticated Users`). Instead grants:
/// - `SY` (`NT AUTHORITY\SYSTEM`): `GA`
/// - `BA` (`BUILTIN\Administrators`): `GA`
/// - Exact active interactive console user SID (`GRGW`) when available, or current non-SYSTEM
///   user SID in dev/test runs, or `IU` (`INTERACTIVE` `S-1-5-4`) only as a boot-time fallback
///   when LocalSystem starts before interactive logon (always paired with per-connection peer
///   SID + executable verification).
pub fn build_windows_pipe_sddl(console_sid: Option<&str>, current_sid: Option<&str>) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = console_sid.and_then(sanitize_windows_sid) {
        sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
        return sddl;
    }
    if let Some(sid) = current_sid
        .and_then(sanitize_windows_sid)
        .filter(|s| !s.eq_ignore_ascii_case("S-1-5-18") && !s.eq_ignore_ascii_case("S-1-5-32-544"))
    {
        sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
        return sddl;
    }
    // Boot-before-login LocalSystem fallback: strictly Interactive logon users (`IU`), NEVER `AU`.
    sddl.push_str("(A;;GRGW;;;IU)");
    sddl
}

fn sanitize_windows_sid(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("S-1-") {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Constant-time comparison for optional pre-RPC handshake tokens (F-4).
pub fn verify_handshake_token(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Extract peer PID, UID, and executable path from an accepted Unix Domain Socket stream.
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

    // F-4: Also retrieve kernel-verified peer effective UID via `getpeereid` (`LOCAL_PEERCRED`).
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let eid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if eid_rc != 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "failed to retrieve macOS peer UID via getpeereid".into(),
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
        uid: peer_uid,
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
        uid: cred.uid,
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn unix_peer_identity_from_fd(_fd: std::os::fd::RawFd) -> Result<PeerIdentity, ServiceError> {
    Err(ServiceError::UnauthorizedPeer(
        "peer PID/UID authentication not supported on this Unix platform".into(),
    ))
}

/// Extract peer PID, user SID, and executable path from a connected Windows Named Pipe handle.
#[cfg(windows)]
pub fn windows_pipe_peer_identity(
    handle: *mut std::ffi::c_void,
) -> Result<PeerIdentity, ServiceError> {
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
    let user_sid = platform_user::resolve_process_user_sid(pid)?;

    Ok(PeerIdentity {
        pid,
        exe_path: PathBuf::from(path_str),
        user_sid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f4_unix_peer_uid_policy_enforces_console_user_and_euid_boundaries() {
        // Root daemon: allows active console user 501, rejects other user 502 and uid 0.
        assert!(verify_unix_peer_uid_for_context(100, 501, None, 0, || Some(501)).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 502, None, 0, || Some(501)).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 0, None, 0, || Some(501)).is_err());
        // Root daemon with no active console user fails closed.
        assert!(verify_unix_peer_uid_for_context(100, 501, None, 0, || None).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 0, None, 0, || Some(0)).is_err());

        // Non-root daemon: allows matching euid, rejects other uid.
        assert!(verify_unix_peer_uid_for_context(100, 501, None, 501, || None).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 502, None, 501, || None).is_err());

        // Explicit allowlist overrides dynamic lookup; empty fails closed.
        assert!(verify_unix_peer_uid_for_context(100, 502, Some(&[501, 502]), 0, || None).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 503, Some(&[501, 502]), 0, || None).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 501, Some(&[]), 501, || Some(501)).is_err());
    }

    #[test]
    fn f4_windows_peer_sid_policy_and_sddl_never_use_broad_au() {
        let alice_sid = "S-1-5-21-1000-2000-3000-1001";
        let bob_sid = "S-1-5-21-1000-2000-3000-1002";

        // LocalSystem daemon accepts active console user SID and rejects other users.
        assert!(verify_windows_peer_sid_for_context(
            200,
            alice_sid,
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into())
        )
        .is_ok());
        assert!(verify_windows_peer_sid_for_context(
            200,
            bob_sid,
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into())
        )
        .is_err());
        // No active console user fails closed.
        assert!(verify_windows_peer_sid_for_context(
            200,
            alice_sid,
            None,
            Some("S-1-5-18"),
            || None
        )
        .is_err());

        // Non-SYSTEM daemon accepts same SID, rejects other SID.
        assert!(
            verify_windows_peer_sid_for_context(200, alice_sid, None, Some(alice_sid), || None)
                .is_ok()
        );
        assert!(
            verify_windows_peer_sid_for_context(200, bob_sid, None, Some(alice_sid), || None)
                .is_err()
        );

        // SDDL must NEVER contain broad Authenticated Users (`;;;AU`).
        let sddl_with_console = build_windows_pipe_sddl(Some(alice_sid), Some("S-1-5-18"));
        assert!(sddl_with_console.contains(alice_sid));
        assert!(!sddl_with_console.contains(";;;AU"));

        let sddl_boot_fallback = build_windows_pipe_sddl(None, Some("S-1-5-18"));
        assert!(sddl_boot_fallback.contains(";;;IU"));
        assert!(!sddl_boot_fallback.contains(";;;AU"));
    }

    #[test]
    fn f4_handshake_token_comparison_rejects_empty_and_mismatch() {
        assert!(verify_handshake_token("tok-12345", "tok-12345"));
        assert!(!verify_handshake_token("tok-12345", "tok-12346"));
        assert!(!verify_handshake_token("tok-12345", "tok-1234"));
        assert!(!verify_handshake_token("", ""));
    }
}
