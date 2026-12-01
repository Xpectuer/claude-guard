use std::fs;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;

use crate::config::PeerAuthConfig;
use crate::error::ServiceError;
use crate::platform_user;

type HmacSha256 = Hmac<Sha256>;

/// Client-only Windows Named Pipe access mask (R-01):
/// `FILE_GENERIC_READ` (0x00120089) | `FILE_WRITE_DATA` (0x0002) |
/// `FILE_WRITE_ATTRIBUTES` (0x0100) | `FILE_WRITE_EA` (0x0010) | `SYNCHRONIZE` (0x00100000)
/// = `0x0012019b`.
///
/// Explicitly EXCLUDES `FILE_CREATE_PIPE_INSTANCE` (0x0004), `GENERIC_WRITE` (`GW`),
/// and `GENERIC_ALL` (`GA`) so non-privileged interactive users CANNOT create competing
/// server-side instances of `\\.\pipe\claude-guard`.
pub const WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX: &str = "0x0012019b";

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
/// allowed user identity (Unix peer UID / Windows peer SID) — strictly fail-closed (F-4, R-01).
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
    verify_peer_session_still_active(peer, config)?;
    Ok(())
}

/// Re-verify that an already-connected peer's user identity still matches the LIVE active
/// interactive console user (R-01, R-02: revokes existing connections immediately on account switch).
pub fn verify_peer_session_still_active(
    peer: &PeerIdentity,
    config: &PeerAuthConfig,
) -> Result<(), ServiceError> {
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

/// Pure, testable Unix peer UID verification policy (F-4, R-01):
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

/// Pure, testable Windows peer user SID verification policy (F-4, R-01):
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

/// Build a tightened Windows Named Pipe protected DACL SDDL string (R-01).
///
/// Security invariants:
/// - NEVER grants `AU` (`Authenticated Users`).
/// - NEVER grants `GRGW`, `GW`, or `GA` to client ACEs (because `GENERIC_WRITE` implies
///   `FILE_CREATE_PIPE_INSTANCE`, which would let an interactive user create a competing
///   server-side pipe instance).
/// - Grants `GA` ONLY to `SY` (`NT AUTHORITY\SYSTEM`) and `BA` (`BUILTIN\Administrators`).
/// - Grants the explicit client-only mask `0x0012019b` (`FILE_GENERIC_READ | FILE_WRITE_DATA |
///   FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | SYNCHRONIZE`, excluding `FILE_CREATE_PIPE_INSTANCE`)
///   ONLY to the active interactive console user SID (or current non-SYSTEM user SID in dev/test,
///   or `IU` as boot-before-login fallback refreshed on session changes).
pub fn build_windows_pipe_sddl(console_sid: Option<&str>, current_sid: Option<&str>) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = console_sid.and_then(sanitize_windows_sid) {
        sddl.push_str(&format!(
            "(A;;{WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX};;;{sid})"
        ));
        return sddl;
    }
    if let Some(sid) = current_sid
        .and_then(sanitize_windows_sid)
        .filter(|s| !s.eq_ignore_ascii_case("S-1-5-18") && !s.eq_ignore_ascii_case("S-1-5-32-544"))
    {
        sddl.push_str(&format!(
            "(A;;{WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX};;;{sid})"
        ));
        return sddl;
    }
    // Boot-before-login LocalSystem fallback: Interactive logon users (`IU`) with client-only mask
    // (no `FILE_CREATE_PIPE_INSTANCE`), refreshed dynamically when console session changes.
    sddl.push_str(&format!("(A;;{WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX};;;IU)"));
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

/// Generate a fresh 32-byte CSPRNG challenge nonce (64 lowercase hex chars) for per-connection
/// HMAC-SHA256 IPC handshake (R-02).
pub fn generate_handshake_nonce() -> Result<String, ServiceError> {
    let mut raw = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|_| ServiceError::Internal("OS CSPRNG failed generating handshake nonce".into()))?;
    Ok(hex::encode(raw))
}

/// Compute `hex(HMAC-SHA256(token, "claude-guard-ipc-v2:" || nonce))` for challenge-response
/// authentication so the session secret is NEVER transmitted in plaintext on the wire (R-02).
pub fn compute_handshake_mac(token: &str, nonce: &str) -> Result<String, ServiceError> {
    if token.is_empty() || nonce.is_empty() {
        return Err(ServiceError::UnauthorizedPeer(
            "handshake token and nonce must be non-empty".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .map_err(|_| ServiceError::Internal("failed initializing HMAC-SHA256".into()))?;
    mac.update(b"claude-guard-ipc-v2:");
    mac.update(nonce.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of a client's challenge-response HMAC-SHA256 handshake tag (R-02).
pub fn verify_handshake_mac(token: &str, nonce: &str, provided_hex: &str) -> bool {
    let Ok(expected) = compute_handshake_mac(token, nonce) else {
        return false;
    };
    constant_time_eq(expected.as_bytes(), provided_hex.trim().as_bytes())
}

/// Constant-time comparison helper for handshake tokens/tags.
pub fn verify_handshake_token(expected: &str, provided: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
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

    // F-4: Retrieve kernel-verified peer effective UID via `getpeereid` (`LOCAL_PEERCRED`).
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let eid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if eid_rc != 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "failed to retrieve macOS peer UID via getpeereid".into(),
        ));
    }

    let exe_path = platform_user::resolve_unix_pid_executable_path(pid as u32)?;

    Ok(PeerIdentity {
        pid: pid as u32,
        exe_path,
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

    let exe_path = platform_user::resolve_unix_pid_executable_path(cred.pid as u32)?;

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

/// Extract peer PID, user SID, and executable path from a connected Windows Named Pipe handle
/// using ONE open process handle for both executable path and token SID, cross-checked against
/// the Named Pipe's impersonated client connection token (R-02).
#[cfg(windows)]
pub fn windows_pipe_peer_identity(
    handle: *mut std::ffi::c_void,
) -> Result<PeerIdentity, ServiceError> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetCurrentThread() -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ImpersonateNamedPipeClient(h_named_pipe: *mut c_void) -> i32;
        fn RevertToSelf() -> i32;
        fn OpenThreadToken(
            thread_handle: *mut c_void,
            desired_access: u32,
            open_as_self: i32,
            token_handle: *mut *mut c_void,
        ) -> i32;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    // 1. Extract client token SID directly from the connected Named Pipe impersonation context.
    let pipe_client_sid = {
        let imp_ok = unsafe { ImpersonateNamedPipeClient(handle) };
        if imp_ok == 0 {
            return Err(ServiceError::UnauthorizedPeer(
                "ImpersonateNamedPipeClient failed".into(),
            ));
        }
        let mut thread_token: *mut c_void = ptr::null_mut();
        let open_ok = unsafe {
            OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread_token)
        };
        let rev_ok = unsafe { RevertToSelf() };
        if rev_ok == 0 {
            // Fatal thread-security invariant: abort rather than running with an impersonated token.
            std::process::abort();
        }
        if open_ok == 0 || thread_token.is_null() {
            return Err(ServiceError::UnauthorizedPeer(
                "OpenThreadToken failed after ImpersonateNamedPipeClient".into(),
            ));
        }
        let _tok_guard = HandleGuard(thread_token);
        platform_user::token_user_sid_from_token_handle(thread_token).ok_or_else(|| {
            ServiceError::UnauthorizedPeer("failed extracting SID from pipe client token".into())
        })?
    };

    // 2. Open peer process ONCE and query BOTH image path and process token SID on the same handle (R-02).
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
    let _proc_guard = HandleGuard(proc_handle);

    let mut buf = vec![0u16; 4096];
    let mut len = buf.len() as u32;
    let queried = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
    // Explicitly check `len < buf.len()` so a truncated path is never accepted (R-02).
    if queried == 0 || len == 0 || (len as usize) >= buf.len() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "QueryFullProcessImageNameW failed or truncated for peer pid {pid}"
        )));
    }
    let exe_path = PathBuf::from(OsString::from_wide(&buf[..(len as usize)]));

    let proc_user_sid = platform_user::resolve_process_user_sid_from_handle(proc_handle, pid)?;
    if !proc_user_sid.eq_ignore_ascii_case(&pipe_client_sid) {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} process token SID does not match Named Pipe client token SID"
        )));
    }

    Ok(PeerIdentity {
        pid,
        exe_path,
        user_sid: pipe_client_sid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f4_unix_peer_uid_policy_enforces_console_user_and_euid_boundaries() {
        assert!(verify_unix_peer_uid_for_context(100, 501, None, 0, || Some(501)).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 502, None, 0, || Some(501)).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 0, None, 0, || Some(501)).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 501, None, 0, || None).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 0, None, 0, || Some(0)).is_err());

        assert!(verify_unix_peer_uid_for_context(100, 501, None, 501, || None).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 502, None, 501, || None).is_err());

        assert!(verify_unix_peer_uid_for_context(100, 502, Some(&[501, 502]), 0, || None).is_ok());
        assert!(verify_unix_peer_uid_for_context(100, 503, Some(&[501, 502]), 0, || None).is_err());
        assert!(verify_unix_peer_uid_for_context(100, 501, Some(&[]), 501, || Some(501)).is_err());
    }

    #[test]
    fn r01_windows_pipe_sddl_uses_client_only_mask_and_forbids_grgw_gw_ga_au() {
        let alice_sid = "S-1-5-21-1000-2000-3000-1001";
        let bob_sid = "S-1-5-21-1000-2000-3000-1002";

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
        assert!(verify_windows_peer_sid_for_context(
            200,
            alice_sid,
            None,
            Some("S-1-5-18"),
            || None
        )
        .is_err());

        assert!(
            verify_windows_peer_sid_for_context(200, alice_sid, None, Some(alice_sid), || None)
                .is_ok()
        );
        assert!(
            verify_windows_peer_sid_for_context(200, bob_sid, None, Some(alice_sid), || None)
                .is_err()
        );

        // R-01: Verify client ACEs use exact client-only mask 0x0012019b (NO FILE_CREATE_PIPE_INSTANCE)
        // and NEVER contain GRGW, GW, AU, or GA on non-admin/non-SYSTEM ACEs.
        for sddl in [
            build_windows_pipe_sddl(Some(alice_sid), Some("S-1-5-18")),
            build_windows_pipe_sddl(None, Some("S-1-5-18")),
            build_windows_pipe_sddl(None, Some(alice_sid)),
        ] {
            assert!(
                sddl.contains(WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX),
                "expected explicit client-only mask in SDDL: {sddl}"
            );
            assert!(!sddl.contains("GRGW"), "SDDL must never use GRGW: {sddl}");
            assert!(!sddl.contains(";GW;"), "SDDL must never use GW: {sddl}");
            assert!(!sddl.contains(";;;AU"), "SDDL must never use AU: {sddl}");
            // Verify mask bit 0x0004 (FILE_CREATE_PIPE_INSTANCE) is NOT set.
            let mask_val = u32::from_str_radix(
                WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX.trim_start_matches("0x"),
                16,
            )
            .unwrap();
            assert_eq!(mask_val & 0x0000_0004, 0, "FILE_CREATE_PIPE_INSTANCE must be 0");
        }
    }

    #[test]
    fn r02_challenge_response_hmac_handshake_verification() {
        let token = "synthetic-session-secret-0123456789abcdef";
        let nonce1 = generate_handshake_nonce().unwrap();
        let nonce2 = generate_handshake_nonce().unwrap();
        assert_eq!(nonce1.len(), 64);
        assert_ne!(nonce1, nonce2);

        let mac1 = compute_handshake_mac(token, &nonce1).unwrap();
        assert!(verify_handshake_mac(token, &nonce1, &mac1));
        // Replaying mac1 against a different nonce MUST fail!
        assert!(!verify_handshake_mac(token, &nonce2, &mac1));
        // Wrong token or wrong MAC MUST fail!
        assert!(!verify_handshake_mac("wrong-token", &nonce1, &mac1));
        assert!(!verify_handshake_mac(token, &nonce1, "0000"));
        assert!(!verify_handshake_mac("", &nonce1, &mac1));
    }

    #[test]
    fn f4_handshake_token_comparison_rejects_empty_and_mismatch() {
        assert!(verify_handshake_token("tok-12345", "tok-12345"));
        assert!(!verify_handshake_token("tok-12345", "tok-12346"));
        assert!(!verify_handshake_token("tok-12345", "tok-1234"));
        assert!(!verify_handshake_token("", ""));
    }

    #[cfg(unix)]
    #[test]
    fn r01_verify_peer_session_still_active_rejects_switched_uid() {
        let my_uid = unsafe { libc::geteuid() };
        let peer_ok = PeerIdentity {
            pid: std::process::id(),
            uid: my_uid,
            exe_path: std::env::current_exe().unwrap(),
        };
        let policy = PeerAuthConfig {
            allowed_executables: vec![peer_ok.exe_path.clone()],
            allowed_uids: Some(vec![my_uid]),
            handshake_token: None,
        };
        assert!(verify_peer_session_still_active(&peer_ok, &policy).is_ok());

        // Simulate a peer authenticated under another UID after console/account switch.
        let peer_other = PeerIdentity {
            pid: std::process::id(),
            uid: my_uid.wrapping_add(1),
            exe_path: peer_ok.exe_path.clone(),
        };
        let err = verify_peer_session_still_active(&peer_other, &policy).unwrap_err();
        assert!(
            matches!(err, ServiceError::UnauthorizedPeer(_)),
            "switched account UID on active IPC connection must be rejected: {err:?}"
        );
    }
}
