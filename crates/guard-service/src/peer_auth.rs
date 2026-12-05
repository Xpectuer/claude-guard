use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use config_compiler::{apply_traversable_service_dir_acl, ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES};
use config_compiler::{
    create_traversable_service_dir_all, open_and_verify_protected_file,
    validate_dedicated_product_dir_identity, validate_handshake_token_file_path,
    verify_protected_dir_chain, write_product_root_marker, ProductDirRole, ProtectedFileAclPolicy,
    ProtectedTempFile,
};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::config::PeerAuthConfig;
use crate::error::ServiceError;
use crate::platform_user;

type HmacSha256 = Hmac<Sha256>;

const MAX_HANDSHAKE_TOKEN_FILE_BYTES: usize = 4096;

/// Client-only Windows Named Pipe access mask (R-01, N-03):
/// `FILE_GENERIC_READ` (0x00120089) | `FILE_WRITE_DATA` (0x0002) |
/// `FILE_WRITE_ATTRIBUTES` (0x0100) | `FILE_WRITE_EA` (0x0010) | `SYNCHRONIZE` (0x00100000)
/// = `0x0012_019b`.
///
/// Explicitly EXCLUDES `FILE_CREATE_PIPE_INSTANCE` (0x0004), `GENERIC_WRITE` (`GW`),
/// and `GENERIC_ALL` (`GA`) so non-privileged interactive users CANNOT create competing
/// server-side instances of `\\.\pipe\claude-guard`, while matching our official Windows
/// client `OpenOptions::access_mode(WINDOWS_PIPE_CLIENT_ACCESS_MASK)`.
pub const WINDOWS_PIPE_CLIENT_ACCESS_MASK: u32 = 0x0012_019b;
pub const WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX: &str = "0x0012019b";

/// Explicit Windows Named Pipe client `CreateFileW` flags (R3-08):
/// `FILE_FLAG_OVERLAPPED` (0x4000_0000) | `SECURITY_SQOS_PRESENT` (0x0010_0000) |
/// `SECURITY_IDENTIFICATION` (0x0001_0000) = `0x4011_0000`.
/// Prevents a rogue server from impersonating the client at `Impersonation`/`Delegation` level
/// while still allowing our legitimate `LocalSystem` daemon to query the client token SID/AuthId.
pub const WINDOWS_PIPE_CLIENT_OPEN_FLAGS: u32 = 0x4000_0000 | 0x0010_0000 | 0x0001_0000;

/// Authenticated local peer process identity extracted from OS kernel IPC credentials (N-04, R3-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub exe_path: PathBuf,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(windows)]
    pub user_sid: String,
    /// Login session identifier bound to this peer at authentication time:
    /// - Windows: `TokenSessionId` verified against both pipe client token and process token.
    /// - Unix: active console UID observed at connection authentication (when privileged).
    pub login_session_id: Option<u32>,
    /// True logon session LUID (`AuthenticationId` from `TokenStatistics` on Windows, R3-04) so
    /// distinct logons of the SAME SID/SessionId are strictly separated.
    pub login_auth_id: Option<u64>,
}

/// Live interactive console session snapshot + monotonically increasing epoch (N-04, R3-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEpochState {
    pub epoch: u64,
    pub active_unix_uid: Option<u32>,
    /// macOS `/dev/console` `(ctime, mtime)` stamp so logout+relogin of the SAME UID bumps epoch!
    pub active_unix_console_stamp: Option<(i64, i64)>,
    pub active_windows_sid: Option<String>,
    pub active_windows_session_id: Option<u32>,
    /// Windows 64-bit `AuthenticationId` LUID of the active interactive console logon token (R3-04).
    pub active_windows_auth_id: Option<u64>,
}

/// Revocation context passed into mutating RPC handlers so in-flight RPCs abort before committing
/// state if the active user session switches mid-execution (R3-04).
#[derive(Clone)]
pub struct RpcSessionContext {
    pub conn_epoch: u64,
    pub session_rx: watch::Receiver<SessionEpochState>,
}

impl RpcSessionContext {
    pub fn new(conn_epoch: u64, session_rx: watch::Receiver<SessionEpochState>) -> Self {
        Self {
            conn_epoch,
            session_rx,
        }
    }

    pub fn ensure_not_revoked(&self) -> Result<(), ServiceError> {
        if self.session_rx.borrow().epoch != self.conn_epoch {
            return Err(ServiceError::UnauthorizedPeer(
                "IPC session revoked during in-flight RPC execution (active user session changed)"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl SessionEpochState {
    pub fn snapshot_live(epoch: u64) -> Self {
        #[cfg(unix)]
        {
            let (active_unix_uid, active_unix_console_stamp) = if platform_user::current_euid() == 0
            {
                match platform_user::resolve_interactive_console_stamp() {
                    Some((uid, ct, mt)) => (Some(uid), Some((ct, mt))),
                    None => (None, None),
                }
            } else {
                (Some(platform_user::current_euid()), None)
            };
            Self {
                epoch,
                active_unix_uid,
                active_unix_console_stamp,
                active_windows_sid: None,
                active_windows_session_id: None,
                active_windows_auth_id: None,
            }
        }
        #[cfg(windows)]
        {
            let current_sid = platform_user::resolve_current_process_user_sid();
            let is_system = current_sid
                .as_deref()
                .is_some_and(platform_user::is_local_system_sid);
            let (active_windows_sid, active_windows_session_id, active_windows_auth_id) =
                if is_system {
                    match platform_user::resolve_interactive_console_session_snapshot() {
                        Some((sess_id, sid, auth_id)) => (Some(sid), Some(sess_id), Some(auth_id)),
                        None => (None, None, None),
                    }
                } else {
                    (
                        current_sid,
                        platform_user::resolve_active_console_session_id(),
                        None,
                    )
                };
            Self {
                epoch,
                active_unix_uid: None,
                active_unix_console_stamp: None,
                active_windows_sid,
                active_windows_session_id,
                active_windows_auth_id,
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self {
                epoch,
                active_unix_uid: None,
                active_unix_console_stamp: None,
                active_windows_sid: None,
                active_windows_session_id: None,
                active_windows_auth_id: None,
            }
        }
    }

    /// Returns `true` if `self` and `other` represent the exact same active interactive logon
    /// session (ignoring `epoch`).
    pub fn same_session(&self, other: &Self) -> bool {
        self.active_unix_uid == other.active_unix_uid
            && self.active_unix_console_stamp == other.active_unix_console_stamp
            && self.active_windows_session_id == other.active_windows_session_id
            && self.active_windows_auth_id == other.active_windows_auth_id
            && match (&self.active_windows_sid, &other.active_windows_sid) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// Verify that a connected peer process matches BOTH the executable allowlist AND the
/// allowed user identity + live login session (Unix UID / Windows SID + TokenSessionId) (F-4, R-01, N-04).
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

/// Re-verify that an already-connected peer's user identity & login session still match the LIVE
/// active interactive console session (R-01, R-02, N-04).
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
        // When running privileged as root and bound to a console UID, ensure console UID has not changed.
        if daemon_euid == 0 {
            if let Some(bound_uid) = peer.login_session_id {
                let live = platform_user::resolve_interactive_console_uid();
                if live != Some(bound_uid) {
                    return Err(ServiceError::UnauthorizedPeer(format!(
                        "peer pid {} console session changed (bound uid {bound_uid})",
                        peer.pid
                    )));
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let current_sid = platform_user::resolve_current_process_user_sid();
        let console_snapshot = platform_user::resolve_interactive_console_session_snapshot();
        verify_windows_peer_sid_and_session_for_context(
            peer.pid,
            &peer.user_sid,
            peer.login_session_id,
            peer.login_auth_id,
            config.allowed_sids.as_deref(),
            current_sid.as_deref(),
            || console_snapshot.as_ref().map(|(_, sid, _)| sid.clone()),
            || console_snapshot.as_ref().map(|(sess, _, _)| *sess),
            || console_snapshot.as_ref().map(|(_, _, auth)| *auth),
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
            "allowed_executables list is empty (fail-closed)".into(),
        ));
    }

    let canon_peer = fs::canonicalize(exe_path).map_err(|_| {
        ServiceError::UnauthorizedPeer(format!(
            "unable to canonicalize executable path for pid {pid}"
        ))
    })?;

    for allowed in allowed_executables {
        let Ok(canon_allowed) = fs::canonicalize(allowed) else {
            continue;
        };
        if paths_equal(&canon_peer, &canon_allowed) {
            return Ok(());
        }
    }

    Err(ServiceError::UnauthorizedPeer(format!(
        "peer pid {pid} executable `{}` is not in allowed_executables",
        canon_peer.display()
    )))
}

/// Pure, testable Unix peer UID authorization policy (F-4, R-01).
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
            "peer pid {pid} uid {peer_uid} does not match daemon euid {daemon_euid}"
        )))
    }
}

/// Pure, testable Windows peer user SID + `TokenSessionId` + `AuthenticationId` authorization
/// policy (F-4, R-01, N-04, R3-04).
#[allow(clippy::too_many_arguments)]
pub fn verify_windows_peer_sid_and_session_for_context<F, S, A>(
    pid: u32,
    peer_sid: &str,
    peer_session_id: Option<u32>,
    peer_auth_id: Option<u64>,
    allowed_sids: Option<&[String]>,
    current_process_sid: Option<&str>,
    resolve_console_sid: F,
    resolve_console_session_id: S,
    resolve_console_auth_id: A,
) -> Result<(), ServiceError>
where
    F: FnOnce() -> Option<String>,
    S: FnOnce() -> Option<u32>,
    A: FnOnce() -> Option<u64>,
{
    let trimmed_peer = peer_sid.trim();
    if trimmed_peer.is_empty() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} has empty Windows user SID"
        )));
    }

    let is_system = current_process_sid.is_some_and(|s| s.eq_ignore_ascii_case("S-1-5-18"));

    // N-04 + R3-04: Under LocalSystem, ALWAYS enforce active interactive console session AND
    // 64-bit logon AuthenticationId binding (even if an explicit SID allowlist was provided!).
    if is_system {
        let Some(active_sess) = resolve_console_session_id() else {
            return Err(ServiceError::UnauthorizedPeer(
                "no active Windows console session ID detected (fail-closed)".into(),
            ));
        };
        if peer_session_id != Some(active_sess) {
            return Err(ServiceError::UnauthorizedPeer(format!(
                "peer pid {pid} login session {:?} does not match active console session {active_sess}",
                peer_session_id
            )));
        }
        let Some(active_auth) = resolve_console_auth_id() else {
            return Err(ServiceError::UnauthorizedPeer(
                "no active Windows console logon AuthenticationId detected (fail-closed)".into(),
            ));
        };
        if peer_auth_id != Some(active_auth) {
            return Err(ServiceError::UnauthorizedPeer(format!(
                "peer pid {pid} logon AuthenticationId {:?} does not match active console logon {active_auth}",
                peer_auth_id
            )));
        }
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

/// Build a tightened Windows Named Pipe protected DACL SDDL string (R-01, N-03, P1-01).
///
/// When running as `LocalSystem` with no active interactive console user (`console_sid == None`),
/// strictly grants ONLY `SY` (`SYSTEM`) and `BA` (`BUILTIN\Administrators`) — NEVER falls back
/// to `IU` (`INTERACTIVE`) or `AU`.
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
    sddl
}

/// Classification of why a Windows logon session was quarantined by SCM events (R2-P1-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionQuarantineKind {
    /// Console disconnected (`WTS_CONSOLE_DISCONNECT`): session remains logged on in Windows and
    /// may safely recover when a subsequent `WTS_CONSOLE_CONNECT(session_id)` aligns with the live
    /// interactive console snapshot (issuing a fresh epoch & rotated handshake token while keeping
    /// prior-epoch connections permanently revoked).
    DisconnectedRecoverable,
    /// Interactive session logged off (`WTS_SESSION_LOGOFF`): `AuthenticationId` is terminated and
    /// MUST stay quarantined until a distinct `session_id` or `AuthenticationId` logs on.
    LoggedOffPermanent,
}

/// Revoked Windows logon session barrier (P1-01, R2-P1-02): keeps a disconnected or logged-off
/// `(session_id, auth_id, sid)` tuple blocked across delayed WTS API reads until either a matching
/// `WTS_CONSOLE_CONNECT` recovers a `DisconnectedRecoverable` session or a distinct active logon
/// (`AuthenticationId` / `session_id`) is observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedSessionBarrier {
    pub kind: SessionQuarantineKind,
    pub session_id: Option<u32>,
    pub auth_id: Option<u64>,
    pub sid: Option<String>,
}

impl RevokedSessionBarrier {
    /// Returns `true` if `snap` still represents this revoked session.
    pub fn matches_snapshot(&self, snap: &SessionEpochState) -> bool {
        if snap.active_windows_session_id.is_none()
            && snap.active_windows_auth_id.is_none()
            && snap.active_windows_sid.is_none()
        {
            return false;
        }
        let session_matches = match (self.session_id, snap.active_windows_session_id) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let auth_matches = match (self.auth_id, snap.active_windows_auth_id) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        };
        let sid_matches = match (&self.sid, &snap.active_windows_sid) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
        };
        session_matches && auth_matches && sid_matches
    }

    /// Returns `true` if `peer` belongs to this revoked session.
    pub fn matches_peer(&self, peer: &PeerIdentity) -> bool {
        let session_matches = match (self.session_id, peer.login_session_id) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let auth_matches = match (self.auth_id, peer.login_auth_id) {
            (Some(a), Some(b)) => a == b,
            (None, _) => true,
            (Some(_), None) => false,
        };
        #[cfg(windows)]
        let sid_matches = self
            .sid
            .as_deref()
            .is_none_or(|s| s.eq_ignore_ascii_case(&peer.user_sid));
        #[cfg(not(windows))]
        let sid_matches = true;

        session_matches && auth_matches && sid_matches
    }
}

/// Outcome of evaluating a live Windows session snapshot through `WindowsSessionCoordinator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSessionUpdate {
    pub effective: SessionEpochState,
    pub session_changed: bool,
    pub isolated: bool,
}

#[derive(Debug, Clone)]
struct WindowsSessionCoordinatorInner {
    effective: SessionEpochState,
    revoked_barrier: Option<RevokedSessionBarrier>,
    isolated: bool,
    pending_console_reconnect_session: Option<u32>,
}

/// Cross-platform stateful coordinator enforcing P1-01 & R2-P1-02 session revocation barriers:
/// - `WTS_CONSOLE_DISCONNECT` quarantines the matching active session as `DisconnectedRecoverable`:
///   old connections revoke, handshakes suspend, Pipe DACL locks to `SYSTEM`-only, and stale WTS
///   polls remain quarantined until `WTS_CONSOLE_CONNECT(session_id)` matches the live snapshot,
///   which recovers with a fresh epoch & rotated token while keeping prior epochs dead.
/// - `WTS_SESSION_LOGOFF` quarantines (or upgrades an existing disconnect barrier) as
///   `LoggedOffPermanent` until a strictly new `AuthenticationId` or `session_id` logs on.
/// - Teardown events for unrelated `wts_session_id`s NEVER disrupt the active session.
#[derive(Debug, Clone)]
pub struct WindowsSessionCoordinator {
    inner: std::sync::Arc<std::sync::Mutex<WindowsSessionCoordinatorInner>>,
}

impl WindowsSessionCoordinator {
    pub fn new(initial: SessionEpochState) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(WindowsSessionCoordinatorInner {
                effective: initial,
                revoked_barrier: None,
                isolated: false,
                pending_console_reconnect_session: None,
            })),
        }
    }

    pub fn is_isolated(&self) -> bool {
        self.inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned")
            .isolated
    }

    pub fn revoked_barrier(&self) -> Option<RevokedSessionBarrier> {
        self.inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned")
            .revoked_barrier
            .clone()
    }

    pub fn current_effective(&self) -> SessionEpochState {
        self.inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned")
            .effective
            .clone()
    }

    /// Authorize pending console reconnection when `WTS_CONSOLE_CONNECT(session_id)` arrives for
    /// a currently `DisconnectedRecoverable` barrier (never lifts `LoggedOffPermanent`).
    pub fn on_scm_console_connect(&self, wts_session_id: Option<u32>) {
        let Some(ev_sess) = wts_session_id else {
            return;
        };
        let mut guard = self
            .inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned");
        if guard.isolated {
            if let Some(ref barrier) = guard.revoked_barrier {
                if barrier.kind == SessionQuarantineKind::DisconnectedRecoverable
                    && barrier.session_id == Some(ev_sess)
                {
                    guard.pending_console_reconnect_session = Some(ev_sess);
                }
            }
        }
    }

    /// Process immediate `WTS_CONSOLE_DISCONNECT` (recoverable upon matching `WTS_CONSOLE_CONNECT`).
    pub fn on_scm_disconnect(&self, wts_session_id: Option<u32>) -> Option<SessionEpochState> {
        self.handle_teardown(
            wts_session_id,
            SessionQuarantineKind::DisconnectedRecoverable,
        )
    }

    /// Process immediate `WTS_SESSION_LOGOFF` (permanent until a distinct logon session appears).
    pub fn on_scm_logoff(&self, wts_session_id: Option<u32>) -> Option<SessionEpochState> {
        self.handle_teardown(wts_session_id, SessionQuarantineKind::LoggedOffPermanent)
    }

    /// Backward-compatible alias equating generic teardown to permanent session logoff.
    pub fn on_scm_teardown(&self, wts_session_id: Option<u32>) -> Option<SessionEpochState> {
        self.on_scm_logoff(wts_session_id)
    }

    fn handle_teardown(
        &self,
        wts_session_id: Option<u32>,
        kind: SessionQuarantineKind,
    ) -> Option<SessionEpochState> {
        let mut guard = self
            .inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned");

        // Any teardown invalidates pending console reconnect authorization for that session.
        if wts_session_id.is_none() || guard.pending_console_reconnect_session == wts_session_id {
            guard.pending_console_reconnect_session = None;
        }

        // Upgrade an existing DisconnectedRecoverable barrier to LoggedOffPermanent if LOGOFF follows DISCONNECT.
        if kind == SessionQuarantineKind::LoggedOffPermanent && guard.isolated {
            if let Some(ref mut barrier) = guard.revoked_barrier {
                if wts_session_id.is_none() || barrier.session_id == wts_session_id {
                    barrier.kind = SessionQuarantineKind::LoggedOffPermanent;
                }
            }
        }

        let active_sess = guard.effective.active_windows_session_id;
        match (wts_session_id, active_sess) {
            (Some(ev), Some(act)) if ev != act => {
                // Unrelated session disconnect/logoff MUST NOT disrupt active session.
                return None;
            }
            (Some(_), None) if !guard.isolated => {
                // No active interactive session was tracked; nothing active to disrupt.
                return None;
            }
            (Some(ev), None)
                if guard.isolated
                    && guard.revoked_barrier.as_ref().and_then(|b| b.session_id) == Some(ev) =>
            {
                // Already quarantined for this exact session ID (and upgraded if LOGOFF).
                return None;
            }
            _ => {}
        }

        if guard.effective.active_windows_session_id.is_some()
            || guard.effective.active_windows_auth_id.is_some()
            || guard.effective.active_windows_sid.is_some()
        {
            guard.revoked_barrier = Some(RevokedSessionBarrier {
                kind,
                session_id: guard.effective.active_windows_session_id,
                auth_id: guard.effective.active_windows_auth_id,
                sid: guard.effective.active_windows_sid.clone(),
            });
        } else if let Some(ev_sess) = wts_session_id {
            match guard.revoked_barrier {
                Some(ref mut existing)
                    if kind == SessionQuarantineKind::LoggedOffPermanent
                        && existing.session_id == Some(ev_sess) =>
                {
                    existing.kind = SessionQuarantineKind::LoggedOffPermanent;
                }
                None => {
                    guard.revoked_barrier = Some(RevokedSessionBarrier {
                        kind,
                        session_id: Some(ev_sess),
                        auth_id: None,
                        sid: None,
                    });
                }
                _ => {}
            }
        } else if let Some(ref mut existing) = guard.revoked_barrier {
            if kind == SessionQuarantineKind::LoggedOffPermanent {
                existing.kind = SessionQuarantineKind::LoggedOffPermanent;
            }
        }

        guard.isolated = true;
        guard.effective = SessionEpochState {
            epoch: guard.effective.epoch.saturating_add(1),
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: None,
            active_windows_session_id: None,
            active_windows_auth_id: None,
        };
        Some(guard.effective.clone())
    }

    /// Reconcile a newly queried live WTS snapshot against `revoked_barrier` and current state.
    pub fn evaluate_live_snapshot(
        &self,
        mut live: SessionEpochState,
        force_refresh: bool,
    ) -> WindowsSessionUpdate {
        let mut guard = self
            .inner
            .lock()
            .expect("WindowsSessionCoordinator mutex poisoned");

        if let Some(ref barrier) = guard.revoked_barrier {
            let reconnect_authorized = barrier.kind
                == SessionQuarantineKind::DisconnectedRecoverable
                && guard.pending_console_reconnect_session.is_some()
                && guard.pending_console_reconnect_session == live.active_windows_session_id
                && barrier.session_id == live.active_windows_session_id
                && live.active_windows_sid.is_some()
                && barrier.sid.as_deref().is_none_or(|s| {
                    live.active_windows_sid
                        .as_deref()
                        .is_some_and(|ls| ls.eq_ignore_ascii_case(s))
                });

            if reconnect_authorized {
                guard.revoked_barrier = None;
                guard.pending_console_reconnect_session = None;
                guard.isolated = false;
                live.epoch = guard.effective.epoch.saturating_add(1);
                guard.effective = live.clone();
                return WindowsSessionUpdate {
                    effective: live,
                    session_changed: true,
                    isolated: false,
                };
            }

            if barrier.matches_snapshot(&live) {
                // WTS API lagged or reconnect not yet authorized: stay quarantined!
                guard.isolated = true;
                return WindowsSessionUpdate {
                    effective: guard.effective.clone(),
                    session_changed: false,
                    isolated: true,
                };
            }

            // If live snapshot shows an actual new active interactive session (different session_id
            // or different auth_id), lift quarantine and admit the new session cleanly!
            if live.active_windows_sid.is_some()
                || live.active_windows_session_id.is_some()
                || live.active_windows_auth_id.is_some()
            {
                guard.revoked_barrier = None;
                guard.pending_console_reconnect_session = None;
                guard.isolated = false;
                live.epoch = guard.effective.epoch.saturating_add(1);
                guard.effective = live.clone();
                return WindowsSessionUpdate {
                    effective: live,
                    session_changed: true,
                    isolated: false,
                };
            }

            // Live snapshot is now empty (None, None, None): keep barrier until either authorized
            // console reconnect or an actual new logon is observed.
            return WindowsSessionUpdate {
                effective: guard.effective.clone(),
                session_changed: false,
                isolated: guard.isolated,
            };
        }

        let changed = !guard.effective.same_session(&live);
        if changed || force_refresh {
            live.epoch = guard.effective.epoch.saturating_add(1);
            guard.effective = live.clone();
            guard.isolated = false;
            WindowsSessionUpdate {
                effective: live,
                session_changed: true,
                isolated: false,
            }
        } else {
            WindowsSessionUpdate {
                effective: guard.effective.clone(),
                session_changed: false,
                isolated: guard.isolated,
            }
        }
    }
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

/// Build a tightened Windows Named Pipe protected DACL SDDL string derived from a captured
/// `SessionEpochState` snapshot (R4-01: single-snapshot consistency across token ACL, epoch, and pipe SDDL).
pub fn build_windows_pipe_sddl_for_session(
    session: &SessionEpochState,
    current_sid: Option<&str>,
) -> String {
    build_windows_pipe_sddl(session.active_windows_sid.as_deref(), current_sid)
}

/// Compute the cross-privilege ACL policy for the IPC handshake token file from a single
/// pre-captured `SessionEpochState` snapshot (N-03, R4-01).
pub fn handshake_token_acl_policy_for_session(
    unix_socket_group: Option<&str>,
    session: &SessionEpochState,
) -> ProtectedFileAclPolicy {
    #[cfg(unix)]
    {
        let euid = platform_user::current_euid();
        // R3-03: Explicit `--socket-group` takes priority over per-console-user ACL so root
        // delivers a clean `root:<group>` `0440` token without mixed policies.
        if let Some(gid) =
            unix_socket_group.and_then(|g| platform_user::resolve_unix_group_gid(g).ok())
        {
            return ProtectedFileAclPolicy::ReadableByPrincipal {
                unix_uid: None,
                unix_gid: Some(gid),
                windows_readonly_sid: None,
            };
        }
        let unix_uid = if euid == 0 {
            session.active_unix_uid.filter(|&u| u != 0)
        } else {
            None
        };
        if unix_uid.is_some() {
            ProtectedFileAclPolicy::ReadableByPrincipal {
                unix_uid,
                unix_gid: None,
                windows_readonly_sid: None,
            }
        } else {
            ProtectedFileAclPolicy::ServiceOnly
        }
    }

    #[cfg(windows)]
    {
        let _ = unix_socket_group;
        let console_sid = session.active_windows_sid.clone();
        if console_sid.is_some() {
            ProtectedFileAclPolicy::ReadableByPrincipal {
                unix_uid: None,
                unix_gid: None,
                windows_readonly_sid: console_sid,
            }
        } else {
            ProtectedFileAclPolicy::ServiceOnly
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (unix_socket_group, session);
        ProtectedFileAclPolicy::ServiceOnly
    }
}

/// Compute the cross-privilege ACL policy for the IPC handshake token file (N-03):
/// - Unix root: owned by active interactive console user (`0400` read-only) or socket group (`0640`),
///   falling back to `ServiceOnly` (`0600`) when no console user/group is present.
/// - Unix non-root: `0600` owned by current `euid` (or `0640` if explicit socket group).
/// - Windows LocalSystem: `SYSTEM`/`Administrators` full control + active interactive user SID
///   read-only (`0x00120089`), NEVER write, NEVER `AU`.
pub fn handshake_token_acl_policy(unix_socket_group: Option<&str>) -> ProtectedFileAclPolicy {
    let live = SessionEpochState::snapshot_live(0);
    handshake_token_acl_policy_for_session(unix_socket_group, &live)
}

fn ensure_verified_handshake_parent_dir(
    path: &Path,
    create_missing: bool,
) -> Result<PathBuf, ServiceError> {
    ensure_verified_handshake_parent_dir_with(
        path,
        create_missing,
        validate_dedicated_product_dir_identity,
    )
}

fn ensure_verified_handshake_parent_dir_with<V>(
    path: &Path,
    create_missing: bool,
    validator: V,
) -> Result<PathBuf, ServiceError>
where
    V: FnOnce(
        &Path,
        ProductDirRole,
        Option<&[u32]>,
        Option<&Path>,
        &str,
    ) -> Result<(), config_compiler::CompileError>,
{
    validate_handshake_token_file_path(path).map_err(ServiceError::from_dir_trust_error)?;
    let parent = path
        .parent()
        .ok_or_else(|| ServiceError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "IPC handshake token path has no parent directory".into(),
        })?;

    #[cfg(unix)]
    let allowed_modes = Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES);
    #[cfg(not(unix))]
    let allowed_modes: Option<&[u32]> = None;

    // Validate trust chain, non-host-system path, dedicated product leaf name, existing
    // permissions, AND explicit product-root ownership marker BEFORE creating dirs or calling fchmod.
    validator(
        parent,
        ProductDirRole::StateRoot,
        allowed_modes,
        None,
        "IPC handshake token parent directory",
    )
    .map_err(ServiceError::from_dir_trust_error)?;

    match fs::symlink_metadata(parent) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if create_missing {
                #[cfg(unix)]
                let euid = platform_user::current_euid();
                #[cfg(not(unix))]
                let euid = 0;
                create_traversable_service_dir_all(
                    parent,
                    euid,
                    "IPC handshake token parent directory",
                )
                .map_err(ServiceError::from_dir_trust_error)?;
                // Only after creating a brand-new verified product root directory ourselves,
                // stamp its ServiceOnly product-root marker so future boots can verify ownership.
                write_product_root_marker(parent).map_err(ServiceError::from_dir_trust_error)?;
            }
        }
        Err(source) => {
            return Err(ServiceError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
        Ok(_) => {
            // Self-heal any pre-existing compliant `0700`/`0711`/`0750`/`0755` product service dir
            // to `0755` via verified `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` FD `fchmod`.
            #[cfg(unix)]
            if platform_user::current_euid() == 0 {
                apply_traversable_service_dir_acl(parent)
                    .map_err(ServiceError::from_dir_trust_error)?;
            }
            verify_protected_dir_chain(parent, "IPC handshake token parent directory")
                .map_err(ServiceError::from_dir_trust_error)?;
            // If an existing verified unmarked legacy/empty product root lacked `.claude-guard-product-root`,
            // seal the ownership marker BEFORE writing any custom-named handshake token so next restart
            // accepts the root via its marker rather than failing legacy filename whitelist checks.
            if create_missing {
                let marker_path = parent.join(config_compiler::PRODUCT_ROOT_MARKER_FILENAME);
                match fs::symlink_metadata(&marker_path) {
                    Ok(_) => {
                        config_compiler::verify_product_root_marker(
                            parent,
                            "IPC handshake token parent directory",
                        )
                        .map_err(ServiceError::from_dir_trust_error)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        write_product_root_marker(parent)
                            .map_err(ServiceError::from_dir_trust_error)?;
                    }
                    Err(source) => {
                        return Err(ServiceError::Io {
                            path: marker_path,
                            source,
                        });
                    }
                }
            }
        }
    }

    Ok(parent.to_path_buf())
}

/// Persist a handshake token atomically under the cross-privilege `policy` using unified
/// `ProtectedTempFile` and a traversable daemon-controlled directory (N-02, N-03, N-05, R3-03).
pub fn write_handshake_token_file(
    path: &Path,
    token: &str,
    policy: &ProtectedFileAclPolicy,
) -> Result<(), ServiceError> {
    let parent = ensure_verified_handshake_parent_dir(path, true)?;

    let mut tmp = ProtectedTempFile::create_in(&parent, ".cg-hs-token.", policy.clone())
        .map_err(ServiceError::from_dir_trust_error)?;
    tmp.write_all_and_sync(token.as_bytes())
        .map_err(ServiceError::from_dir_trust_error)?;
    tmp.persist_to(path)
        .map_err(ServiceError::from_dir_trust_error)?;
    Ok(())
}

/// Load and handle-verify an existing IPC handshake token file, or safely replace it with a fresh
/// 256-bit secret under `policy` when absent or stale from a previous user/session (N-02, N-03, N-05, R3-03).
///
/// Security: Parent directory trust chain is ALWAYS verified strictly fail-closed BEFORE any
/// removal or replacement; only an incompatible/stale leaf token file is replaced.
pub fn load_or_create_handshake_token_file(
    path: &Path,
    policy: &ProtectedFileAclPolicy,
) -> Result<Zeroizing<String>, ServiceError> {
    let _parent = ensure_verified_handshake_parent_dir(path, false)?;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            // Never follow or unlink a symlink/directory at the token path; reject fail-closed!
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(ServiceError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: "IPC handshake token path must be a regular file (not a symlink or directory)".into(),
                });
            }
            match open_and_verify_protected_file(path, "IPC handshake token file", policy) {
                Ok(mut file) => {
                    let mut buf = Zeroizing::new(Vec::new());
                    file.by_ref()
                        .take((MAX_HANDSHAKE_TOKEN_FILE_BYTES + 1) as u64)
                        .read_to_end(&mut buf)
                        .map_err(|source| ServiceError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    if buf.len() <= MAX_HANDSHAKE_TOKEN_FILE_BYTES {
                        if let Ok(text) = String::from_utf8(buf.to_vec()) {
                            let trimmed = text.trim();
                            if trimmed.len() >= 32 {
                                return Ok(Zeroizing::new(trimmed.to_string()));
                            }
                        }
                    }
                    // Stale/corrupted regular token file inside verified daemon dir -> rotate safely!
                    rotate_handshake_token_file(path, policy)
                }
                Err(_) => {
                    // R3-03: Existing regular token file does not match current session ACL/owner
                    // (e.g., previous user logged out before restart). Parent directory trust chain
                    // is ALREADY verified, so safely replace atomically with a fresh random token!
                    rotate_handshake_token_file(path, policy)
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            rotate_handshake_token_file(path, policy)
        }
        Err(source) => Err(ServiceError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Generate a fresh 256-bit handshake token and atomically replace `path` with updated ACLs
/// (called on initial creation and whenever the active interactive user/session switches, N-03/N-04).
pub fn rotate_handshake_token_file(
    path: &Path,
    policy: &ProtectedFileAclPolicy,
) -> Result<Zeroizing<String>, ServiceError> {
    let fresh = Zeroizing::new(generate_handshake_nonce()?);
    write_handshake_token_file(path, fresh.as_str(), policy)?;
    Ok(fresh)
}

/// Generate a fresh 32-byte CSPRNG nonce (64 lowercase hex chars) for mutual v2 IPC handshake (N-01).
pub fn generate_handshake_nonce() -> Result<String, ServiceError> {
    let mut raw = [0u8; 32];
    OsRng.try_fill_bytes(&mut raw).map_err(|_| {
        ServiceError::Internal("OS CSPRNG failed generating handshake nonce".into())
    })?;
    Ok(hex::encode(raw))
}

/// Validate a wire nonce is 32..=128 ASCII hex characters (prevents empty/low-entropy/control nonces).
pub fn is_valid_handshake_nonce(nonce: &str) -> bool {
    let len = nonce.len();
    (32..=128).contains(&len) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compute server mutual-auth proof (N-01, N-03):
/// `hex(HMAC-SHA256(token, "claude-guard-ipc-server-v2:" || client_nonce || ":" || server_nonce))`
pub fn compute_server_handshake_proof(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
) -> Result<String, ServiceError> {
    if token.is_empty()
        || !is_valid_handshake_nonce(client_nonce)
        || !is_valid_handshake_nonce(server_nonce)
    {
        return Err(ServiceError::UnauthorizedPeer(
            "invalid token or nonce for server handshake proof".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .map_err(|_| ServiceError::Internal("failed initializing HMAC-SHA256".into()))?;
    mac.update(b"claude-guard-ipc-server-v2:");
    mac.update(client_nonce.as_bytes());
    mac.update(b":");
    mac.update(server_nonce.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of the server's mutual-auth proof (N-01, N-03).
pub fn verify_server_handshake_proof(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
    provided_hex: &str,
) -> bool {
    let Ok(expected) = compute_server_handshake_proof(token, client_nonce, server_nonce) else {
        return false;
    };
    constant_time_eq(expected.as_bytes(), provided_hex.trim().as_bytes())
}

/// Compute client mutual-auth proof (N-01):
/// `hex(HMAC-SHA256(token, "claude-guard-ipc-client-v2:" || server_nonce || ":" || client_nonce))`
pub fn compute_client_handshake_proof(
    token: &str,
    server_nonce: &str,
    client_nonce: &str,
) -> Result<String, ServiceError> {
    if token.is_empty()
        || !is_valid_handshake_nonce(server_nonce)
        || !is_valid_handshake_nonce(client_nonce)
    {
        return Err(ServiceError::UnauthorizedPeer(
            "invalid token or nonce for client handshake proof".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .map_err(|_| ServiceError::Internal("failed initializing HMAC-SHA256".into()))?;
    mac.update(b"claude-guard-ipc-client-v2:");
    mac.update(server_nonce.as_bytes());
    mac.update(b":");
    mac.update(client_nonce.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of the client's mutual-auth proof (N-01).
pub fn verify_client_handshake_proof(
    token: &str,
    server_nonce: &str,
    client_nonce: &str,
    provided_hex: &str,
) -> bool {
    let Ok(expected) = compute_client_handshake_proof(token, server_nonce, client_nonce) else {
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

/// Extract peer PID, UID, login session binding, and executable path from an accepted Unix socket.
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

    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let eid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if eid_rc != 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "failed to retrieve macOS peer UID via getpeereid".into(),
        ));
    }

    let exe_path = platform_user::resolve_unix_pid_executable_path(pid as u32)?;
    let login_session_id = if platform_user::current_euid() == 0 {
        platform_user::resolve_interactive_console_uid()
    } else {
        Some(peer_uid)
    };

    Ok(PeerIdentity {
        pid: pid as u32,
        exe_path,
        uid: peer_uid,
        login_session_id,
        login_auth_id: None,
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
    let login_session_id = if platform_user::current_euid() == 0 {
        platform_user::resolve_interactive_console_uid()
    } else {
        Some(cred.uid)
    };

    Ok(PeerIdentity {
        pid: cred.pid as u32,
        exe_path,
        uid: cred.uid,
        login_session_id,
        login_auth_id: None,
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn unix_peer_identity_from_fd(_fd: std::os::fd::RawFd) -> Result<PeerIdentity, ServiceError> {
    Err(ServiceError::UnauthorizedPeer(
        "peer PID/UID authentication not supported on this Unix platform".into(),
    ))
}

/// Extract peer PID, user SID, login session ID (`TokenSessionId`), and executable path from a
/// Windows Named Pipe handle AFTER the server has read at least one client message (N-01, R-02, N-04).
///
/// Safety & contract:
/// - Caller MUST have already read the client's initial frame so `ImpersonateNamedPipeClient`
///   succeeds per Win32 contract.
/// - Synchronous block with ZERO `.await` between `ImpersonateNamedPipeClient` and `RevertToSelf`.
/// - Cross-checks BOTH user SID AND `TokenSessionId` between the impersonated pipe client token
///   and the single `OpenProcess` handle used to read `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub(crate) fn windows_pipe_peer_identity(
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

    // 1. Synchronously extract client SID, TokenSessionId, AND 64-bit logon AuthenticationId
    //    from the connected Named Pipe impersonation context (safe because caller has already read
    //    the client's first message!).
    let (pipe_client_sid, pipe_client_session_id, pipe_client_auth_id) = {
        let imp_ok = unsafe { ImpersonateNamedPipeClient(handle) };
        if imp_ok == 0 {
            return Err(ServiceError::UnauthorizedPeer(
                "ImpersonateNamedPipeClient failed".into(),
            ));
        }
        let mut thread_token: *mut c_void = ptr::null_mut();
        let open_ok =
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread_token) };
        let rev_ok = unsafe { RevertToSelf() };
        if rev_ok == 0 {
            std::process::abort();
        }
        if open_ok == 0 || thread_token.is_null() {
            return Err(ServiceError::UnauthorizedPeer(
                "OpenThreadToken failed after ImpersonateNamedPipeClient".into(),
            ));
        }
        let _tok_guard = HandleGuard(thread_token);
        let sid =
            platform_user::token_user_sid_from_token_handle(thread_token).ok_or_else(|| {
                ServiceError::UnauthorizedPeer(
                    "failed extracting SID from pipe client token".into(),
                )
            })?;
        let sess =
            platform_user::token_session_id_from_token_handle(thread_token).ok_or_else(|| {
                ServiceError::UnauthorizedPeer(
                    "failed extracting TokenSessionId from pipe client token".into(),
                )
            })?;
        let auth_id = platform_user::token_authentication_id_from_token_handle(thread_token)
            .ok_or_else(|| {
                ServiceError::UnauthorizedPeer(
                    "failed extracting AuthenticationId from pipe client token".into(),
                )
            })?;
        (sid, sess, auth_id)
    };

    // 2. Open peer process ONCE and query image path, SID, TokenSessionId, and AuthenticationId.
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
    let ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 || (len as usize) >= buf.len() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "QueryFullProcessImageNameW failed or truncated for peer pid {pid}"
        )));
    }
    let exe_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));

    let (proc_sid, proc_session_id, proc_auth_id) =
        platform_user::resolve_process_user_sid_session_and_auth_id_from_handle(proc_handle, pid)?;
    if !proc_sid.eq_ignore_ascii_case(&pipe_client_sid)
        || proc_session_id != pipe_client_session_id
        || proc_auth_id != pipe_client_auth_id
    {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "peer pid {pid} process token (sid/session/auth_id) does not match Named Pipe client token"
        )));
    }

    Ok(PeerIdentity {
        pid,
        exe_path,
        user_sid: pipe_client_sid,
        login_session_id: Some(pipe_client_session_id),
        login_auth_id: Some(pipe_client_auth_id),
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
    fn r01_and_n04_windows_pipe_sddl_and_session_id_binding_enforced() {
        let alice_sid = "S-1-5-21-1000-2000-3000-1001";
        let bob_sid = "S-1-5-21-1000-2000-3000-1002";

        // Matching SID + matching active console session + matching AuthenticationId -> OK.
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            alice_sid,
            Some(2),
            Some(0x1001),
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into()),
            || Some(2),
            || Some(0x1001),
        )
        .is_ok());

        // R3-04: SAME SID and SAME TokenSessionId, but DIFFERENT logon AuthenticationId -> REJECTED!
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            alice_sid,
            Some(2),
            Some(0x1001),
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into()),
            || Some(2),
            || Some(0x2002),
        )
        .is_err());

        // N-04: SAME SID (alice) from a STALE login session (session 1 vs active session 2) -> REJECTED!
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            alice_sid,
            Some(1),
            Some(0x1001),
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into()),
            || Some(2),
            || Some(0x1001),
        )
        .is_err());

        // N-04: Even with explicit allowed_sids, LocalSystem rejects a stale logon session!
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            alice_sid,
            Some(1),
            Some(0x1001),
            Some(&[alice_sid.to_string()]),
            Some("S-1-5-18"),
            || Some(alice_sid.into()),
            || Some(2),
            || Some(0x1001),
        )
        .is_err());

        // Different SID -> REJECTED.
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            bob_sid,
            Some(2),
            Some(0x1001),
            None,
            Some("S-1-5-18"),
            || Some(alice_sid.into()),
            || Some(2),
            || Some(0x1001),
        )
        .is_err());

        // Non-SYSTEM dev/test mode checks current process SID.
        assert!(verify_windows_peer_sid_and_session_for_context(
            200,
            alice_sid,
            Some(1),
            Some(0x1001),
            None,
            Some(alice_sid),
            || None,
            || None,
            || None,
        )
        .is_ok());

        // R3-08: Verify Windows client open flags explicitly set SECURITY_SQOS_PRESENT |
        // SECURITY_IDENTIFICATION and NEVER SECURITY_IMPERSONATION (0x0002_0000) or
        // SECURITY_DELEGATION (0x0003_0000).
        const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
        const SECURITY_IMPERSONATION_MASK: u32 = 0x0003_0000;
        assert_ne!(WINDOWS_PIPE_CLIENT_OPEN_FLAGS & SECURITY_SQOS_PRESENT, 0);
        assert_eq!(
            WINDOWS_PIPE_CLIENT_OPEN_FLAGS & SECURITY_IMPERSONATION_MASK,
            SECURITY_IDENTIFICATION
        );

        // Verify client ACEs use exact client-only mask 0x0012019b (NO FILE_CREATE_PIPE_INSTANCE),
        // and P1-01: LocalSystem with no active console user strictly grants ONLY SY + BA (NEVER IU/AU!).
        assert_eq!(WINDOWS_PIPE_CLIENT_ACCESS_MASK & 0x0000_0004, 0);
        for sddl in [
            build_windows_pipe_sddl(Some(alice_sid), Some("S-1-5-18")),
            build_windows_pipe_sddl(None, Some(alice_sid)),
        ] {
            assert!(sddl.contains(WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX));
            assert!(!sddl.contains("GRGW"));
            assert!(!sddl.contains(";GW;"));
            assert!(!sddl.contains(";;;AU"));
            assert!(!sddl.contains(";;;IU"));
        }
        let system_only_sddl = build_windows_pipe_sddl(None, Some("S-1-5-18"));
        assert_eq!(system_only_sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        assert!(!system_only_sddl.contains(";;;IU"));
        assert!(!system_only_sddl.contains(";;;AU"));
        assert!(!system_only_sddl.contains(WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX));
    }

    #[test]
    fn p1_01_windows_session_coordinator_quarantines_stale_wts_reads_and_ignores_unrelated_teardown(
    ) {
        let alice = SessionEpochState {
            epoch: 0,
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: Some("S-1-5-21-1000-1001".into()),
            active_windows_session_id: Some(1),
            active_windows_auth_id: Some(111),
        };
        let coord = WindowsSessionCoordinator::new(alice.clone());

        // 1. Teardown on unrelated session 2 MUST NOT disrupt active session 1!
        assert!(coord.on_scm_teardown(Some(2)).is_none());
        assert!(!coord.is_isolated());
        assert_eq!(coord.current_effective().active_windows_session_id, Some(1));

        // 2. Teardown on active session 1 immediately clears effective session, sets isolated, and advances epoch.
        let cleared = coord
            .on_scm_teardown(Some(1))
            .expect("active session 1 teardown must fire");
        assert!(coord.is_isolated());
        assert_eq!(cleared.epoch, 1);
        assert_eq!(cleared.active_windows_sid, None);
        assert_eq!(
            build_windows_pipe_sddl_for_session(&cleared, Some("S-1-5-18")),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );

        // 3. Delayed WTS queries returning the exact same stale Alice snapshot TWICE stay blocked!
        for _ in 0..2 {
            let upd = coord.evaluate_live_snapshot(alice.clone(), false);
            assert!(upd.isolated);
            assert!(!upd.session_changed);
            assert_eq!(upd.effective.active_windows_sid, None);
            assert_eq!(
                build_windows_pipe_sddl_for_session(&upd.effective, Some("S-1-5-18")),
                "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
            );
        }
        let barrier = coord.revoked_barrier().expect("barrier must remain active");
        assert!(barrier.matches_snapshot(&alice));

        // 4. Even a transient empty WTS read followed by stale Alice (1, 111) still stays barred!
        let empty_wts = SessionEpochState {
            epoch: 0,
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: None,
            active_windows_session_id: None,
            active_windows_auth_id: None,
        };
        let empty_upd = coord.evaluate_live_snapshot(empty_wts, false);
        assert!(empty_upd.isolated);
        let stale_retry = coord.evaluate_live_snapshot(alice.clone(), false);
        assert!(stale_retry.isolated);

        // 5. Real new login (same user with new AuthenticationId=222, OR new session 2) lifts barrier!
        let alice_relogon = SessionEpochState {
            epoch: 0,
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: Some("S-1-5-21-1000-1001".into()),
            active_windows_session_id: Some(1),
            active_windows_auth_id: Some(222),
        };
        let admitted = coord.evaluate_live_snapshot(alice_relogon, false);
        assert!(!admitted.isolated);
        assert!(admitted.session_changed);
        assert_eq!(admitted.effective.epoch, 2);
        assert_eq!(admitted.effective.active_windows_auth_id, Some(222));
        assert!(coord.revoked_barrier().is_none());
    }

    #[test]
    fn r2_p1_02_windows_disconnect_recovers_same_logon_while_logoff_stays_barred() {
        let alice_same_logon = SessionEpochState {
            epoch: 0,
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: Some("S-1-5-21-1000-1001".into()),
            active_windows_session_id: Some(1),
            active_windows_auth_id: Some(111),
        };
        let coord = WindowsSessionCoordinator::new(alice_same_logon.clone());

        // A. WTS_CONSOLE_DISCONNECT(1) quarantines session 1 as DisconnectedRecoverable.
        let cleared = coord
            .on_scm_disconnect(Some(1))
            .expect("active session 1 disconnect must quarantine");
        assert!(coord.is_isolated());
        assert_eq!(cleared.epoch, 1);
        assert_eq!(
            coord.revoked_barrier().unwrap().kind,
            SessionQuarantineKind::DisconnectedRecoverable
        );

        // Stale WTS read returning exact same (1, Alice, 111) BEFORE WTS_CONSOLE_CONNECT stays quarantined!
        let stale_poll = coord.evaluate_live_snapshot(alice_same_logon.clone(), false);
        assert!(stale_poll.isolated);
        assert!(!stale_poll.session_changed);
        assert_eq!(stale_poll.effective.active_windows_sid, None);

        // Unrelated WTS_CONSOLE_CONNECT(99) does NOT unlock session 1!
        coord.on_scm_console_connect(Some(99));
        let wrong_connect = coord.evaluate_live_snapshot(alice_same_logon.clone(), true);
        assert!(wrong_connect.isolated);

        // Matching WTS_CONSOLE_CONNECT(1) + verified live console snapshot (1, Alice, 111) recovers
        // with a strictly bumped fresh epoch while keeping epoch 0 permanently revoked!
        coord.on_scm_console_connect(Some(1));
        let recovered = coord.evaluate_live_snapshot(alice_same_logon.clone(), true);
        assert!(!recovered.isolated);
        assert!(recovered.session_changed);
        assert_eq!(recovered.effective.epoch, 2);
        assert_eq!(recovered.effective.active_windows_session_id, Some(1));
        assert_eq!(recovered.effective.active_windows_auth_id, Some(111));
        assert!(coord.revoked_barrier().is_none());

        // B. If WTS_SESSION_LOGOFF(1) follows WTS_CONSOLE_DISCONNECT(1), barrier MUST upgrade to
        //    LoggedOffPermanent so even a subsequent WTS_CONSOLE_CONNECT(1) CANNOT admit old auth_id 111!
        let _ = coord.on_scm_disconnect(Some(1)).unwrap();
        assert!(coord.on_scm_logoff(Some(1)).is_none());
        assert_eq!(
            coord.revoked_barrier().unwrap().kind,
            SessionQuarantineKind::LoggedOffPermanent
        );
        coord.on_scm_console_connect(Some(1));
        let logoff_stale = coord.evaluate_live_snapshot(alice_same_logon, true);
        assert!(logoff_stale.isolated);
        assert!(!logoff_stale.session_changed);

        // Only a genuinely new logon (AuthenticationId 333) recovers after logoff.
        let alice_new_auth = SessionEpochState {
            epoch: 0,
            active_unix_uid: None,
            active_unix_console_stamp: None,
            active_windows_sid: Some("S-1-5-21-1000-1001".into()),
            active_windows_session_id: Some(1),
            active_windows_auth_id: Some(333),
        };
        let new_logon = coord.evaluate_live_snapshot(alice_new_auth, false);
        assert!(!new_logon.isolated);
        assert!(new_logon.session_changed);
        assert_eq!(new_logon.effective.active_windows_auth_id, Some(333));
        assert!(new_logon.effective.epoch > 2);
    }

    #[test]
    fn n01_mutual_authentication_v2_server_and_client_proofs() {
        let token = "synthetic-session-secret-0123456789abcdef";
        let client_nonce = generate_handshake_nonce().unwrap();
        let server_nonce = generate_handshake_nonce().unwrap();
        assert_ne!(client_nonce, server_nonce);

        let server_proof =
            compute_server_handshake_proof(token, &client_nonce, &server_nonce).unwrap();
        let client_proof =
            compute_client_handshake_proof(token, &server_nonce, &client_nonce).unwrap();

        // Domain separation: server_proof != client_proof even with same nonces/token!
        assert_ne!(server_proof, client_proof);

        assert!(verify_server_handshake_proof(
            token,
            &client_nonce,
            &server_nonce,
            &server_proof
        ));
        assert!(!verify_server_handshake_proof(
            "wrong-token",
            &client_nonce,
            &server_nonce,
            &server_proof
        ));
        // Replaying server_proof as client_proof MUST fail!
        assert!(!verify_client_handshake_proof(
            token,
            &server_nonce,
            &client_nonce,
            &server_proof
        ));
        assert!(verify_client_handshake_proof(
            token,
            &server_nonce,
            &client_nonce,
            &client_proof
        ));
        // Replaying client_proof with a different server_nonce MUST fail!
        let other_nonce = generate_handshake_nonce().unwrap();
        assert!(!verify_client_handshake_proof(
            token,
            &other_nonce,
            &client_nonce,
            &client_proof
        ));
    }

    #[cfg(unix)]
    #[test]
    fn r01_verify_peer_session_still_active_rejects_switched_uid() {
        let my_uid = unsafe { libc::geteuid() };
        let peer_ok = PeerIdentity {
            pid: std::process::id(),
            uid: my_uid,
            exe_path: std::env::current_exe().unwrap(),
            login_session_id: Some(my_uid),
            login_auth_id: None,
        };
        let policy = PeerAuthConfig {
            allowed_executables: vec![peer_ok.exe_path.clone()],
            allowed_uids: Some(vec![my_uid]),
            handshake_token: None,
            handshake_token_path: None,
        };
        assert!(verify_peer_session_still_active(&peer_ok, &policy).is_ok());

        let peer_other = PeerIdentity {
            pid: std::process::id(),
            uid: my_uid.wrapping_add(1),
            exe_path: peer_ok.exe_path.clone(),
            login_session_id: Some(my_uid.wrapping_add(1)),
            login_auth_id: None,
        };
        let err = verify_peer_session_still_active(&peer_other, &policy).unwrap_err();
        assert!(matches!(err, ServiceError::UnauthorizedPeer(_)));
    }

    #[cfg(unix)]
    #[test]
    fn n03_handshake_token_file_creation_verification_and_rotation() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("ClaudeGuard");
        config_compiler::init_verified_product_root(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let tok_path = state_dir.join("ipc-handshake.token");

        let policy = ProtectedFileAclPolicy::ServiceOnly;
        let t1 = load_or_create_handshake_token_file(&tok_path, &policy).unwrap();
        assert_eq!(t1.len(), 64);
        let mode = fs::symlink_metadata(&tok_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Reloading returns the exact same token.
        let t1_reload = load_or_create_handshake_token_file(&tok_path, &policy).unwrap();
        assert_eq!(t1.as_str(), t1_reload.as_str());

        // Rotating produces a fresh distinct token atomically with 0600 preserved.
        let t2 = rotate_handshake_token_file(&tok_path, &policy).unwrap();
        assert_ne!(t1.as_str(), t2.as_str());
        assert_eq!(
            fs::symlink_metadata(&tok_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // R3-03: Startup safe replacement when existing regular token has stale/incompatible mode (0644).
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
        let t3 = load_or_create_handshake_token_file(&tok_path, &policy).unwrap();
        assert_ne!(t2.as_str(), t3.as_str());
        assert_eq!(
            fs::symlink_metadata(&tok_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn service_dir_0755_handshake_token_coexists_with_isolated_0700_data_and_0600_teamkey() {
        use config_compiler::{
            apply_protected_dir_acl, apply_traversable_service_dir_acl_for_euid,
        };
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let support_dir = dir.path().join("ClaudeGuard");
        config_compiler::init_verified_product_root(&support_dir).unwrap();
        let data_dir = support_dir.join("data");
        config_compiler::create_private_dir_all_0700(&data_dir, "test data dir").unwrap();
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o700)).unwrap();
        apply_protected_dir_acl(&data_dir).unwrap();

        // Simulate root daemon upgrading SUPPORT_DIR from 0700 -> 0755 while leaving data/ at 0700.
        apply_traversable_service_dir_acl_for_euid(&support_dir, 0).unwrap();
        assert_eq!(
            fs::symlink_metadata(&support_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Persisted teamkey remains 0600 ServiceOnly inside 0755 SUPPORT_DIR.
        let teamkey_path = support_dir.join("teamkey.bin");
        crate::mihomo::atomic_write_protected_file(&teamkey_path, b"synthetic-teamkey").unwrap();
        assert_eq!(
            fs::symlink_metadata(&teamkey_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Handshake token creation & reload succeed inside 0755 SUPPORT_DIR.
        let tok_path = support_dir.join("ipc-handshake.token");
        let tok1 =
            load_or_create_handshake_token_file(&tok_path, &ProtectedFileAclPolicy::ServiceOnly)
                .unwrap();
        assert_eq!(tok1.len(), 64);

        // Group-writable or symlinked SUPPORT_DIR MUST still be rejected fail-closed.
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            rotate_handshake_token_file(&tok_path, &ProtectedFileAclPolicy::ServiceOnly).is_err()
        );
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let sym_support = dir.path().join("sym-support");
        symlink(&support_dir, &sym_support).unwrap();
        assert!(rotate_handshake_token_file(
            &sym_support.join("ipc-handshake.token"),
            &ProtectedFileAclPolicy::ServiceOnly
        )
        .is_err());

        // External pre-existing directories named `state`, non-product names, unmarked `ClaudeGuard`,
        // or non-compliant `0555` product dirs MUST all be rejected BEFORE creating files or altering
        // permissions on disk!
        for (subdir, mode) in [
            ("state", 0o700),
            ("external-non-product", 0o755),
            ("ClaudeGuard", 0o700),
        ] {
            let wrap = dir.path().join(format!("wrap_{subdir}_{mode:o}"));
            let ext_dir = wrap.join(subdir);
            fs::create_dir_all(&ext_dir).unwrap();
            fs::set_permissions(&ext_dir, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                rotate_handshake_token_file(
                    &ext_dir.join("ipc-handshake.token"),
                    &ProtectedFileAclPolicy::ServiceOnly
                ),
                Err(ServiceError::SecurityBoundary { .. })
            ));
            assert!(!ext_dir.join("ipc-handshake.token").exists());
            assert_eq!(
                fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
                mode,
                "unverified external dir `{subdir}` permissions must remain untouched"
            );
        }

        let ro_state_container = dir.path().join("ro_container");
        let ro_state = ro_state_container.join("ClaudeGuard");
        fs::create_dir_all(&ro_state).unwrap();
        fs::set_permissions(&ro_state, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_res = rotate_handshake_token_file(
            &ro_state.join("ipc-handshake.token"),
            &ProtectedFileAclPolicy::ServiceOnly,
        );
        assert!(matches!(ro_res, Err(ServiceError::SecurityBoundary { .. })));
        assert_eq!(
            fs::symlink_metadata(&ro_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        fs::set_permissions(&ro_state, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reserved_token_paths_and_corrupt_marker_rejected_before_touching_disk() {
        use config_compiler::{
            init_verified_product_root, PRODUCT_ROOT_MARKER_CONTENT, PRODUCT_ROOT_MARKER_FILENAME,
        };
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();

        // 1. Reserved filenames rejected BEFORE creating non-existent parent dirs.
        let uncreated_root = dir.path().join("never_created").join("ClaudeGuard");
        for reserved in [PRODUCT_ROOT_MARKER_FILENAME, "teamkey.bin", "runtime.yaml"] {
            let target = uncreated_root.join(reserved);
            assert!(matches!(
                write_handshake_token_file(
                    &target,
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    &ProtectedFileAclPolicy::ServiceOnly,
                ),
                Err(ServiceError::SecurityBoundary { .. })
            ));
            assert!(matches!(
                rotate_handshake_token_file(&target, &ProtectedFileAclPolicy::ServiceOnly),
                Err(ServiceError::SecurityBoundary { .. })
            ));
            assert!(
                !uncreated_root.parent().unwrap().exists(),
                "reserved filename `{reserved}` must reject BEFORE creating parent dir"
            );
        }

        // 2. Existing verified root keeps intact `.claude-guard-product-root` and `teamkey.bin`.
        let verified_root = dir.path().join("verified").join("ClaudeGuard");
        init_verified_product_root(&verified_root).unwrap();
        let marker = verified_root.join(PRODUCT_ROOT_MARKER_FILENAME);
        let teamkey = verified_root.join("teamkey.bin");
        crate::mihomo::atomic_write_protected_file(&teamkey, b"teamkey-bytes").unwrap();

        for target in [&marker, &teamkey] {
            assert!(matches!(
                load_or_create_handshake_token_file(target, &ProtectedFileAclPolicy::ServiceOnly),
                Err(ServiceError::SecurityBoundary { .. })
            ));
            assert!(matches!(
                rotate_handshake_token_file(target, &ProtectedFileAclPolicy::ServiceOnly),
                Err(ServiceError::SecurityBoundary { .. })
            ));
        }
        assert_eq!(fs::read(&marker).unwrap(), PRODUCT_ROOT_MARKER_CONTENT);
        assert_eq!(fs::read(&teamkey).unwrap(), b"teamkey-bytes");

        // 2b. Existing validated unmarked legacy/empty root migrates `.claude-guard-product-root`
        // BEFORE writing a custom handshake token so subsequent boots validate via the marker!
        let legacy_unmarked_root = dir.path().join("legacy_unmarked").join("ClaudeGuard");
        fs::create_dir_all(&legacy_unmarked_root).unwrap();
        let custom_tok = legacy_unmarked_root.join("custom-ipc-handshake.token");
        let ensured_parent = ensure_verified_handshake_parent_dir_with(
            &custom_tok,
            true,
            |_dir, _role, _modes, _root, _lbl| Ok(()),
        )
        .unwrap();
        assert_eq!(ensured_parent, legacy_unmarked_root);
        let mut custom_tmp = config_compiler::ProtectedTempFile::create_in(
            &ensured_parent,
            ".cg-hs-token.",
            ProtectedFileAclPolicy::ServiceOnly,
        )
        .unwrap();
        custom_tmp
            .write_all_and_sync(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap();
        custom_tmp.persist_to(&custom_tok).unwrap();
        assert_eq!(
            fs::read(legacy_unmarked_root.join(PRODUCT_ROOT_MARKER_FILENAME)).unwrap(),
            PRODUCT_ROOT_MARKER_CONTENT
        );
        validate_dedicated_product_dir_identity(
            &legacy_unmarked_root,
            ProductDirRole::StateRoot,
            Some(config_compiler::ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
            None,
            "restarted legacy root with custom token",
        )
        .unwrap();

        // 3. Corrupt `.claude-guard-product-root` inside existing root fails BEFORE fchmod or token write.
        fs::set_permissions(&verified_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&marker, b"corrupt-marker\n").unwrap();
        let tok_path = verified_root.join("ipc-handshake.token");
        assert!(matches!(
            rotate_handshake_token_file(&tok_path, &ProtectedFileAclPolicy::ServiceOnly),
            Err(ServiceError::SecurityBoundary { .. })
        ));
        assert!(!tok_path.exists());
        assert_eq!(
            fs::symlink_metadata(&verified_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}
