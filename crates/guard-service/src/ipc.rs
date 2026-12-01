#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shared_types::ipc::{error_codes, RpcRequest, RpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::error::ServiceError;
use crate::peer_auth::{
    compute_handshake_mac, generate_handshake_nonce, verify_handshake_mac,
    verify_peer_session_still_active, PeerIdentity,
};
use crate::service::GuardService;

const MAX_HANDSHAKE_FRAME_BYTES: usize = 4096;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Server-to-client challenge sent immediately on connection when handshake is enabled (R-02).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeChallengeFrame {
    claude_guard_challenge_v2: String,
}

/// Client-to-server HMAC-SHA256 response proving possession of the session secret without
/// ever transmitting the secret in plaintext on the wire (R-02).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeResponseFrame {
    claude_guard_response_v2: String,
}

/// Global aggregate in-flight frame byte budget shared across all concurrent IPC connections (R-11).
#[derive(Clone)]
struct InflightByteBudget {
    used: Arc<AtomicUsize>,
    limit: usize,
}

impl InflightByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    fn try_reserve(&self, bytes: usize) -> Option<InflightByteReservation> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(InflightByteReservation {
                        used: Arc::clone(&self.used),
                        reserved: bytes,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

struct InflightByteReservation {
    used: Arc<AtomicUsize>,
    reserved: usize,
}

impl InflightByteReservation {
    fn empty(budget: &InflightByteBudget) -> Self {
        Self {
            used: Arc::clone(&budget.used),
            reserved: 0,
        }
    }

    fn try_grow(&mut self, budget: &InflightByteBudget, delta: usize) -> bool {
        if delta == 0 {
            return true;
        }
        if let Some(extra) = budget.try_reserve(delta) {
            self.reserved = self.reserved.saturating_add(extra.reserved);
            std::mem::forget(extra);
            true
        } else {
            false
        }
    }

    fn release_all(&mut self) {
        if self.reserved > 0 {
            self.used.fetch_sub(self.reserved, Ordering::AcqRel);
            self.reserved = 0;
        }
    }
}

impl Drop for InflightByteReservation {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// Handle a single authenticated IPC connection using bounded newline-delimited JSON-RPC 2.0
/// with:
/// - Per-connection challenge-response HMAC-SHA256 handshake (R-02)
/// - Per-request active interactive user session revalidation (R-01, R-02)
/// - Per-frame idle read timeout & response write timeout (F-17, R-11)
/// - Global aggregate in-flight frame byte budget (R-11)
async fn serve_rpc_connection<S>(
    stream: S,
    peer: PeerIdentity,
    service: Arc<GuardService>,
    inflight_budget: InflightByteBudget,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_frame_bytes = service.config().ipc.max_frame_bytes;
    let read_timeout = service.config().ipc.read_timeout;
    let write_timeout = service.config().ipc.write_timeout;

    let (reader_half, mut writer_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader_half);
    let mut buf = Vec::with_capacity(1024);

    // R-02: Challenge-response HMAC-SHA256 handshake when configured (enabled by default in main.rs).
    if let Some(ref expected_token) = service.config().peer_auth.handshake_token {
        let Ok(nonce) = generate_handshake_nonce() else {
            return;
        };
        let challenge = HandshakeChallengeFrame {
            claude_guard_challenge_v2: nonce.clone(),
        };
        if write_serialized_line_timeout(&mut writer_half, &challenge, write_timeout)
            .await
            .is_err()
        {
            return;
        }

        buf.clear();
        let mut hs_reservation = InflightByteReservation::empty(&inflight_budget);
        let hs_res = tokio::time::timeout(
            read_timeout,
            read_bounded_line(
                &mut reader,
                &mut buf,
                MAX_HANDSHAKE_FRAME_BYTES,
                &inflight_budget,
                &mut hs_reservation,
            ),
        )
        .await;
        let hs_ok = match hs_res {
            Ok(Ok(BoundedLine::Line)) => std::str::from_utf8(&buf)
                .ok()
                .and_then(|s| serde_json::from_str::<HandshakeResponseFrame>(s.trim()).ok())
                .is_some_and(|frame| {
                    verify_handshake_mac(
                        expected_token.as_str(),
                        &nonce,
                        &frame.claude_guard_response_v2,
                    )
                }),
            _ => false,
        };
        hs_reservation.release_all();
        if !hs_ok {
            let resp = RpcResponse::failure(
                None,
                error_codes::UNAUTHORIZED_PEER,
                "IPC challenge-response handshake verification failed",
                None,
            );
            let _ = write_json_line_timeout(&mut writer_half, &resp, write_timeout).await;
            return;
        }
    }

    loop {
        if service.is_shutting_down() {
            break;
        }
        buf.clear();
        let mut frame_reservation = InflightByteReservation::empty(&inflight_budget);
        let read_result = match tokio::time::timeout(
            read_timeout,
            read_bounded_line(
                &mut reader,
                &mut buf,
                max_frame_bytes,
                &inflight_budget,
                &mut frame_reservation,
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                // Idle / slowloris read timeout: close connection cleanly without hanging tasks.
                break;
            }
        };

        // R-01/R-02: Re-verify that the connected peer's user identity still matches the active
        // interactive console user before handling every request (revokes sessions on account switch).
        if let Err(err) = verify_peer_session_still_active(&peer, &service.config().peer_auth) {
            let resp = RpcResponse::failure(
                None,
                error_codes::UNAUTHORIZED_PEER,
                err.to_string(),
                None,
            );
            let _ = write_json_line_timeout(&mut writer_half, &resp, write_timeout).await;
            break;
        }

        if service.is_shutting_down() {
            let resp = RpcResponse::failure(
                None,
                error_codes::INTERNAL_ERROR,
                "service is shutting down",
                None,
            );
            let _ = write_json_line_timeout(&mut writer_half, &resp, write_timeout).await;
            break;
        }

        match read_result {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLarge) => {
                let err_resp = RpcResponse::failure(
                    None,
                    error_codes::INVALID_REQUEST,
                    "IPC request frame exceeds maximum allowed size or global in-flight budget",
                    None,
                );
                let _ = write_json_line_timeout(&mut writer_half, &err_resp, write_timeout).await;
                break;
            }
            Ok(BoundedLine::Line) => {
                let trimmed = std::str::from_utf8(&buf).map(str::trim);
                let response = match trimmed {
                    Ok("") => continue,
                    Ok(line) => match serde_json::from_str::<RpcRequest>(line) {
                        Ok(req) => service.handle_rpc_request(req).await,
                        Err(_) => RpcResponse::parse_error(
                            "malformed or non-compliant JSON-RPC 2.0 request",
                        ),
                    },
                    Err(_) => RpcResponse::parse_error("IPC request is not valid UTF-8"),
                };
                // Release request-frame budget before writing response.
                frame_reservation.release_all();
                if write_json_line_timeout(&mut writer_half, &response, write_timeout)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

enum BoundedLine {
    Eof,
    Line,
    TooLarge,
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    inflight_budget: &InflightByteBudget,
    reservation: &mut InflightByteReservation,
) -> std::io::Result<BoundedLine> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line)
            };
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes
                || !reservation.try_grow(inflight_budget, take)
            {
                reader.consume(take);
                return Ok(BoundedLine::TooLarge);
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line);
        }

        let len = available.len();
        if out.len().saturating_add(len) > max_bytes || !reservation.try_grow(inflight_budget, len)
        {
            reader.consume(len);
            return Ok(BoundedLine::TooLarge);
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn write_serialized_line_timeout<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    encoded.push(b'\n');
    tokio::time::timeout(write_timeout, async {
        writer.write_all(&encoded).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out"))?
}

async fn write_json_line_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &RpcResponse,
    write_timeout: Duration,
) -> std::io::Result<()> {
    write_serialized_line_timeout(writer, response, write_timeout).await
}

async fn drain_active_connections(active_tasks: &mut JoinSet<()>) {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while !active_tasks.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            active_tasks.abort_all();
            while active_tasks.join_next().await.is_some() {}
            break;
        }
        match tokio::time::timeout(remaining, active_tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                active_tasks.abort_all();
                while active_tasks.join_next().await.is_some() {}
                break;
            }
        }
    }
}

/// Run the local IPC server until `shutdown_rx` signals `true`, then drain active connection
/// tasks cleanly before returning (R-05).
///
/// - Unix/macOS: Unix Domain Socket with full ancestor-chain verification, exclusive single-instance
///   lockfile + live-listener check, atomic staged bind/chmod/chown/rename, inode-verified cleanup
///   (R-08), bounded concurrency + read/write timeouts + global in-flight byte budget (R-11),
///   kernel peer PID + UID + executable verification, and challenge-response HMAC-SHA256 handshake.
/// - Windows: Named Pipe with client-only access mask `0x0012019b` (excluding
///   `FILE_CREATE_PIPE_INSTANCE`, never `AU`/`GRGW`) refreshed on console session switches (R-01),
///   bounded concurrency + read/write timeouts + in-flight byte budget, handle-bound peer identity
///   + impersonated pipe token SID check, and challenge-response HMAC-SHA256 handshake (R-02).
pub async fn run_ipc_server(
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    #[cfg(unix)]
    {
        unix_ipc::run_unix_server(service, shutdown_rx).await
    }

    #[cfg(windows)]
    {
        windows_ipc::run_windows_pipe_server(service, shutdown_rx).await
    }
}

#[cfg(unix)]
mod unix_ipc {
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use config_compiler::verify_protected_dir_chain;
    use tempfile::Builder;
    use tokio::net::UnixListener;
    use tokio::sync::watch;

    use crate::error::ServiceError;
    use crate::platform_user;
    use crate::service::GuardService;

    /// RAII guard holding the exclusive single-instance lockfile and bound socket inode so
    /// shutdown only unlinks the exact socket created by THIS daemon instance (R-08).
    pub struct BoundUnixSocket {
        pub listener: UnixListener,
        socket_path: PathBuf,
        socket_dev: u64,
        socket_ino: u64,
        _lock_file: File,
    }

    impl BoundUnixSocket {
        pub fn into_listener(self) -> UnixListener {
            // Note: callers using `bind_unix_listener` directly manage socket removal themselves.
            self.listener
        }

        pub fn cleanup_if_owned(self) {
            if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
                if meta.file_type().is_socket()
                    && meta.dev() == self.socket_dev
                    && meta.ino() == self.socket_ino
                {
                    let _ = fs::remove_file(&self.socket_path);
                }
            }
            drop(self._lock_file);
        }
    }

    /// Prepare a Unix Domain Socket listener after validating full parent ancestor chain,
    /// checking no active listener owns the path, and publishing atomically from a private 0700 stage.
    pub fn bind_unix_listener(
        socket_path: &Path,
        socket_mode: u32,
    ) -> Result<UnixListener, ServiceError> {
        Ok(bind_unix_socket_guarded(socket_path, socket_mode, None, None)?.into_listener())
    }

    /// Bind a Unix Domain Socket with explicit mode and optional owner UID / group name `chown` (F-2, R-08).
    pub fn bind_unix_listener_with_options(
        socket_path: &Path,
        socket_mode: u32,
        owner_uid: Option<u32>,
        group_name: Option<&str>,
    ) -> Result<UnixListener, ServiceError> {
        Ok(
            bind_unix_socket_guarded(socket_path, socket_mode, owner_uid, group_name)?
                .into_listener(),
        )
    }

    /// Bind a guarded single-instance Unix Domain Socket with exclusive `flock`, live-listener
    /// protection, atomic staged permission publication, and inode-verified cleanup (R-08).
    pub fn bind_unix_socket_guarded(
        socket_path: &Path,
        socket_mode: u32,
        owner_uid: Option<u32>,
        group_name: Option<&str>,
    ) -> Result<BoundUnixSocket, ServiceError> {
        if !socket_path.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: socket_path.to_path_buf(),
                reason: "Unix socket path must be absolute".into(),
            });
        }

        if (socket_mode & !0o666) != 0 || (socket_mode & 0o600) != 0o600 {
            return Err(ServiceError::InvalidParams(format!(
                "invalid Unix socket mode {socket_mode:04o}"
            )));
        }

        let resolved_gid = match group_name {
            Some(name) => Some(platform_user::resolve_unix_group_gid(name)?),
            None => None,
        };

        let parent = socket_path
            .parent()
            .ok_or_else(|| ServiceError::SecurityBoundary {
                path: socket_path.to_path_buf(),
                reason: "Unix socket path has no parent directory".into(),
            })?;

        // R-08: Validate the ENTIRE existing ancestor chain from `/` down to `parent`.
        verify_protected_dir_chain(parent, "IPC socket parent directory")
            .map_err(ServiceError::from_dir_trust_error)?;

        // Acquire exclusive non-blocking lockfile beside socket_path to prevent two daemons
        // from unlinking or racing on the same socket endpoint.
        let lock_path = sibling_lock_path(socket_path);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|source| ServiceError::Io {
                path: lock_path.clone(),
                source,
            })?;
        let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if flock_rc != 0 {
            return Err(ServiceError::ConflictDetected(format!(
                "IPC endpoint `{}` is already owned by another running guard-service instance",
                socket_path.display()
            )));
        }

        // Never unlink arbitrary files, symlinks, or a socket with an active listener!
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(ServiceError::SecurityBoundary {
                        path: socket_path.to_path_buf(),
                        reason: "refusing to overwrite existing non-socket path".into(),
                    });
                }
                // Probe whether an existing listener is actively accepting connections on this socket.
                match std::os::unix::net::UnixStream::connect(socket_path) {
                    Ok(_) => {
                        return Err(ServiceError::ConflictDetected(format!(
                            "IPC socket `{}` already has an active listener",
                            socket_path.display()
                        )));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(ServiceError::SecurityBoundary {
                            path: socket_path.to_path_buf(),
                            reason:
                                "refusing to remove existing Unix socket whose liveness could not be confirmed stale"
                                    .into(),
                        });
                    }
                }
                fs::remove_file(socket_path).map_err(|source| ServiceError::Io {
                    path: socket_path.to_path_buf(),
                    source,
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ServiceError::Io {
                    path: socket_path.to_path_buf(),
                    source,
                });
            }
        }

        // R-08: Bind inside a private 0700 staging directory, apply exact owner/group + mode,
        // and atomically `rename` to `socket_path` so the published path NEVER has a umask or
        // wrong-owner permission window!
        let stage_dir = Builder::new()
            .prefix(".cg-sock-stage.")
            .tempdir_in(parent)
            .map_err(|source| ServiceError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        fs::set_permissions(stage_dir.path(), fs::Permissions::from_mode(0o700)).map_err(
            |source| ServiceError::Io {
                path: stage_dir.path().to_path_buf(),
                source,
            },
        )?;

        let staged_sock = stage_dir.path().join("s.sock");
        let listener = UnixListener::bind(&staged_sock).map_err(|source| ServiceError::Io {
            path: staged_sock.clone(),
            source,
        })?;

        fs::set_permissions(&staged_sock, fs::Permissions::from_mode(0o600)).map_err(|source| {
            ServiceError::Io {
                path: staged_sock.clone(),
                source,
            }
        })?;

        if owner_uid.is_some() || resolved_gid.is_some() {
            let cpath = CString::new(staged_sock.as_os_str().as_bytes()).map_err(|_| {
                ServiceError::InvalidParams("Unix socket path contains interior NUL".into())
            })?;
            let uid_arg = owner_uid
                .map(|u| u as libc::uid_t)
                .unwrap_or(libc::uid_t::MAX);
            let gid_arg = resolved_gid
                .map(|g| g as libc::gid_t)
                .unwrap_or(libc::gid_t::MAX);
            let rc = unsafe { libc::chown(cpath.as_ptr(), uid_arg, gid_arg) };
            if rc != 0 {
                return Err(ServiceError::Io {
                    path: staged_sock,
                    source: std::io::Error::last_os_error(),
                });
            }
        }

        fs::set_permissions(&staged_sock, fs::Permissions::from_mode(socket_mode & 0o777))
            .map_err(|source| ServiceError::Io {
                path: staged_sock.clone(),
                source,
            })?;

        fs::rename(&staged_sock, socket_path).map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;
        drop(stage_dir);

        let bound_meta = fs::symlink_metadata(socket_path).map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

        Ok(BoundUnixSocket {
            listener,
            socket_path: socket_path.to_path_buf(),
            socket_dev: bound_meta.dev(),
            socket_ino: bound_meta.ino(),
            _lock_file: lock_file,
        })
    }

    fn sibling_lock_path(socket_path: &Path) -> PathBuf {
        let mut os = socket_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    pub(super) async fn run_unix_server(
        service: Arc<GuardService>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ServiceError> {
        let ipc_cfg = &service.config().ipc;
        let socket_path = PathBuf::from(&ipc_cfg.endpoint);
        let bound = bind_unix_socket_guarded(
            &socket_path,
            ipc_cfg.unix_socket_mode,
            ipc_cfg.unix_socket_owner_uid,
            ipc_cfg.unix_socket_group.as_deref(),
        )?;
        super::serve_unix_listener_ref(&bound.listener, service, shutdown_rx).await;
        bound.cleanup_if_owned();
        Ok(())
    }
}

/// Bind and run a Unix IPC server from an already-bound listener (convenient for zero-race tests).
#[cfg(unix)]
pub use unix_ipc::{
    bind_unix_listener, bind_unix_listener_with_options, bind_unix_socket_guarded, BoundUnixSocket,
};

#[cfg(unix)]
pub async fn serve_unix_listener(
    listener: tokio::net::UnixListener,
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
) {
    serve_unix_listener_ref(&listener, service, shutdown_rx).await;
}

#[cfg(unix)]
async fn serve_unix_listener_ref(
    listener: &tokio::net::UnixListener,
    service: Arc<GuardService>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let write_timeout = service.config().ipc.write_timeout;
    let conn_semaphore = Arc::new(Semaphore::new(
        service.config().ipc.max_concurrent_connections.max(1),
    ));
    let inflight_budget = InflightByteBudget::new(service.config().ipc.max_total_inflight_bytes);
    let mut active_tasks: JoinSet<()> = JoinSet::new();

    loop {
        // Reap any finished tasks opportunistically so JoinSet doesn't grow unbounded.
        while active_tasks.try_join_next().is_some() {}

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    // R-05: Immediately reject all new mutating RPCs before draining connections.
                    service.begin_shutdown();
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                if service.is_shutting_down() {
                    let _ = stream.shutdown().await;
                    continue;
                }
                // F-17: Enforce bounded concurrency without stalling the accept loop.
                let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                    let _ = stream.shutdown().await;
                    continue;
                };
                let svc = Arc::clone(&service);
                let budget = inflight_budget.clone();
                active_tasks.spawn(async move {
                    let _permit = permit;
                    let peer = match crate::peer_auth::unix_peer_identity(&stream).and_then(|peer| {
                        crate::peer_auth::verify_peer_identity(&peer, &svc.config().peer_auth)?;
                        Ok(peer)
                    }) {
                        Ok(peer) => peer,
                        Err(err) => {
                            let resp = RpcResponse::failure(
                                None,
                                error_codes::UNAUTHORIZED_PEER,
                                err.to_string(),
                                None,
                            );
                            let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                    };
                    serve_rpc_connection(stream, peer, svc, budget).await;
                });
            }
        }
    }

    // R-05: Wait (with bounded timeout) for in-flight RPC tasks to settle before returning.
    drain_active_connections(&mut active_tasks).await;
}

#[cfg(windows)]
mod windows_ipc {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::Arc;
    use std::time::Duration;

    use shared_types::ipc::{error_codes, RpcResponse};
    use tokio::io::AsyncWriteExt;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::{watch, Semaphore};
    use tokio::task::JoinSet;

    use crate::error::ServiceError;
    use crate::ipc::{
        drain_active_connections, serve_rpc_connection, write_json_line_timeout, InflightByteBudget,
    };
    use crate::peer_auth::{
        build_windows_pipe_sddl, verify_peer_identity, windows_pipe_peer_identity,
    };
    use crate::platform_user;
    use crate::service::GuardService;

    const SDDL_REVISION_1: u32 = 1;
    const PIPE_SESSION_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    fn current_pipe_sddl() -> String {
        let console_sid = platform_user::resolve_interactive_console_user_sid();
        let current_sid = platform_user::resolve_current_process_user_sid();
        build_windows_pipe_sddl(console_sid.as_deref(), current_sid.as_deref())
    }

    fn create_secure_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
        sddl: &str,
    ) -> Result<NamedPipeServer, ServiceError> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(ServiceError::Internal(
                "failed to create Windows Named Pipe security descriptor".into(),
            ));
        }

        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);

        let created = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SecurityAttributes).cast::<c_void>(),
            )
        };

        unsafe {
            LocalFree(sd);
        }

        created.map_err(|source| ServiceError::Io {
            path: pipe_name.into(),
            source,
        })
    }

    pub(super) async fn run_windows_pipe_server(
        service: Arc<GuardService>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ServiceError> {
        let pipe_name = service.config().ipc.endpoint.clone();
        let write_timeout = service.config().ipc.write_timeout;
        let conn_semaphore = Arc::new(Semaphore::new(
            service.config().ipc.max_concurrent_connections.max(1),
        ));
        let inflight_budget =
            InflightByteBudget::new(service.config().ipc.max_total_inflight_bytes);
        let mut active_tasks: JoinSet<()> = JoinSet::new();

        let mut active_sddl = current_pipe_sddl();
        let mut server = create_secure_pipe_instance(&pipe_name, true, &active_sddl)?;

        loop {
            while active_tasks.try_join_next().is_some() {}

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        service.begin_shutdown();
                        break;
                    }
                }
                // R-01: Periodically check if the interactive console user switched so a waiting
                // pipe instance created for the previous user does not block the newly logged-in user!
                _ = tokio::time::sleep(PIPE_SESSION_REFRESH_INTERVAL) => {
                    let latest_sddl = current_pipe_sddl();
                    if latest_sddl != active_sddl {
                        drop(server);
                        active_sddl = latest_sddl;
                        server = create_secure_pipe_instance(&pipe_name, false, &active_sddl)?;
                    }
                }
                res = server.connect() => {
                    let latest_sddl = current_pipe_sddl();
                    active_sddl = latest_sddl;
                    if res.is_err() {
                        server = create_secure_pipe_instance(&pipe_name, false, &active_sddl)?;
                        continue;
                    }
                    let mut connected = server;
                    server = create_secure_pipe_instance(&pipe_name, false, &active_sddl)?;

                    if service.is_shutting_down() {
                        let _ = connected.shutdown().await;
                        continue;
                    }

                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                        let _ = connected.shutdown().await;
                        continue;
                    };

                    let svc = Arc::clone(&service);
                    let budget = inflight_budget.clone();
                    active_tasks.spawn(async move {
                        let _permit = permit;
                        let peer = match windows_pipe_peer_identity(connected.as_raw_handle())
                            .and_then(|peer| {
                                verify_peer_identity(&peer, &svc.config().peer_auth)?;
                                Ok(peer)
                            }) {
                            Ok(peer) => peer,
                            Err(err) => {
                                let resp = RpcResponse::failure(
                                    None,
                                    error_codes::UNAUTHORIZED_PEER,
                                    err.to_string(),
                                    None,
                                );
                                let _ = write_json_line_timeout(&mut connected, &resp, write_timeout).await;
                                let _ = connected.shutdown().await;
                                return;
                            }
                        };
                        serve_rpc_connection(connected, peer, svc, budget).await;
                    });
                }
            }
        }

        drop(server);
        drain_active_connections(&mut active_tasks).await;
        Ok(())
    }
}

/// Lightweight local Unix Domain Socket JSON-RPC 2.0 client (used by tests and UI integration).
#[cfg(unix)]
pub async fn send_unix_rpc(
    socket_path: &Path,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError> {
    send_unix_rpc_with_handshake(socket_path, None, request).await
}

/// Local Unix Domain Socket JSON-RPC 2.0 client supporting v2 challenge-response HMAC-SHA256
/// handshake (R-02).
#[cfg(unix)]
pub async fn send_unix_rpc_with_handshake(
    socket_path: &Path,
    handshake_token: Option<&str>,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError> {
    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    if let Some(token) = handshake_token {
        // Read server challenge frame (or immediate UNAUTHORIZED_PEER if kernel peer auth failed).
        let mut challenge_line = String::new();
        reader
            .read_line(&mut challenge_line)
            .await
            .map_err(|source| ServiceError::Io {
                path: socket_path.to_path_buf(),
                source,
            })?;
        let trimmed = challenge_line.trim();
        if let Ok(rpc_err) = serde_json::from_str::<RpcResponse>(trimmed) {
            return Ok(rpc_err);
        }
        let challenge: HandshakeChallengeFrame =
            serde_json::from_str(trimmed).map_err(|_| {
                ServiceError::Internal(
                    "invalid handshake challenge frame from IPC server".into(),
                )
            })?;
        let mac = compute_handshake_mac(token, &challenge.claude_guard_challenge_v2)?;
        let resp_frame = HandshakeResponseFrame {
            claude_guard_response_v2: mac,
        };
        let mut hs_bytes = serde_json::to_vec(&resp_frame)
            .map_err(|_| ServiceError::Internal("failed serializing handshake response".into()))?;
        hs_bytes.push(b'\n');
        let _ = write_half.write_all(&hs_bytes).await;
        let _ = write_half.flush().await;
    }

    let mut payload = serde_json::to_vec(request)
        .map_err(|_| ServiceError::Internal("failed serializing RPC request".into()))?;
    payload.push(b'\n');

    // Note: if peer auth or handshake fails, the server writes an UNAUTHORIZED_PEER response and
    // closes the socket; ignore BrokenPipe on write so we can read that response cleanly.
    let _ = write_half.write_all(&payload).await;
    let _ = write_half.flush().await;

    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

    // If the server expects a handshake and client sent none, the server's first line was the
    // challenge frame, followed by UNAUTHORIZED_PEER after receiving our non-handshake request.
    if serde_json::from_str::<HandshakeChallengeFrame>(line.trim()).is_ok() {
        line.clear();
        reader
            .read_line(&mut line)
            .await
            .map_err(|source| ServiceError::Io {
                path: socket_path.to_path_buf(),
                source,
            })?;
    }

    serde_json::from_str::<RpcResponse>(line.trim())
        .map_err(|_| ServiceError::Internal("invalid JSON-RPC 2.0 response from IPC server".into()))
}
