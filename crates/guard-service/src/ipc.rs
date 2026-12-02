use std::collections::VecDeque;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use shared_types::ipc::{error_codes, RpcRequest, RpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch, Notify};
#[cfg(unix)]
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::DEFAULT_MAX_IPC_FRAME_BYTES;
use crate::error::ServiceError;
use crate::peer_auth::{
    compute_client_handshake_proof, compute_server_handshake_proof, generate_handshake_nonce,
    is_valid_handshake_nonce, verify_client_handshake_proof, verify_peer_session_still_active,
    verify_server_handshake_proof, PeerIdentity, RpcSessionContext, SessionEpochState,
    WindowsSessionCoordinator,
};
use crate::service::GuardService;

const MAX_HANDSHAKE_FRAME_BYTES: usize = 4096;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const POST_ABORT_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const SESSION_POLL_INTERVAL: Duration = Duration::from_secs(2);
const CLIENT_IPC_HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_IPC_FAST_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_IPC_SLOW_RPC_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_IPC_SHUTDOWN_GRACE: Duration = Duration::from_secs(4);
pub const DEFAULT_FORCE_STOP_TIMEOUT: Duration = Duration::from_secs(6);

const MAX_QUEUED_SESSION_NOTICES: usize = 64;

/// Classification of an interactive session transition event (P1-01, R2-P1-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionChangeKind {
    ConsoleConnect,
    ConsoleDisconnect,
    SessionLogon,
    SessionLogoff,
}

impl SessionChangeKind {
    pub fn is_teardown(self) -> bool {
        matches!(self, Self::ConsoleDisconnect | Self::SessionLogoff)
    }
}

/// Exact SCM/session change notification including `WTSSESSION_NOTIFICATION.dwSessionId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionChangeNotice {
    pub kind: SessionChangeKind,
    pub wts_session_id: Option<u32>,
}

#[derive(Clone)]
struct ImmediateSessionRevocationHook {
    session_tx: watch::Sender<SessionEpochState>,
    coordinator: WindowsSessionCoordinator,
    service: Weak<GuardService>,
}

/// Cross-platform wakeup signal used by Windows SCM (`SERVICE_CONTROL_SESSIONCHANGE`) and
/// tests to immediately invalidate revoked sessions, advance `SessionEpochState`, revoke old
/// session connections, rotate the handshake token, and refresh Named Pipe DACLs without waiting
/// for the 2s poll tick (P1-01).
#[derive(Clone, Default)]
pub struct SessionRefreshSignal {
    notify: Arc<Notify>,
    pending_notices: Arc<Mutex<VecDeque<SessionChangeNotice>>>,
    immediate_hook: Arc<Mutex<Option<ImmediateSessionRevocationHook>>>,
    trigger_count: Arc<AtomicU64>,
}

impl SessionRefreshSignal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the live IPC server session state so `WTS_CONSOLE_DISCONNECT` / `WTS_SESSION_LOGOFF`
    /// can immediately invalidate the matching active session epoch and suspend handshakes
    /// synchronously inside `HandlerEx` before the async pipe loop even runs its next iteration.
    pub fn attach_windows_session_hook(
        &self,
        session_tx: watch::Sender<SessionEpochState>,
        coordinator: WindowsSessionCoordinator,
        service: Weak<GuardService>,
    ) {
        if let Ok(mut guard) = self.immediate_hook.lock() {
            *guard = Some(ImmediateSessionRevocationHook {
                session_tx,
                coordinator,
                service,
            });
        }
    }

    /// Clear the live hook when the IPC server exits.
    pub fn clear_windows_session_hook(&self) {
        if let Ok(mut guard) = self.immediate_hook.lock() {
            *guard = None;
        }
    }

    /// Deliver an exact SCM session change notice (non-blocking).
    pub fn notify_session_change(&self, notice: SessionChangeNotice) {
        if notice.kind.is_teardown() {
            let hook_opt = self
                .immediate_hook
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(hook) = hook_opt {
                let cleared_opt = match notice.kind {
                    SessionChangeKind::ConsoleDisconnect => {
                        hook.coordinator.on_scm_disconnect(notice.wts_session_id)
                    }
                    SessionChangeKind::SessionLogoff => {
                        hook.coordinator.on_scm_logoff(notice.wts_session_id)
                    }
                    _ => None,
                };
                if let Some(cleared) = cleared_opt {
                    if let Some(svc) = hook.service.upgrade() {
                        svc.suspend_handshakes_immediately();
                    }
                    let _ = hook.session_tx.send(cleared);
                }
            }
        }

        if let Ok(mut queue) = self.pending_notices.lock() {
            if queue.len() >= MAX_QUEUED_SESSION_NOTICES {
                queue.pop_front();
            }
            queue.push_back(notice);
        }
        self.trigger_count.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Convenience trigger preserving legacy boolean signature (`force_epoch_bump`).
    pub fn trigger(&self, force_epoch_bump: bool) {
        let kind = if force_epoch_bump {
            SessionChangeKind::SessionLogoff
        } else {
            SessionChangeKind::SessionLogon
        };
        self.notify_session_change(SessionChangeNotice {
            kind,
            wts_session_id: None,
        });
    }

    /// Total number of refresh triggers delivered since construction.
    pub fn trigger_count(&self) -> u64 {
        self.trigger_count.load(Ordering::SeqCst)
    }

    /// Wait until at least one refresh notice arrives, returning all queued notices.
    pub async fn wait_for_notices(&self) -> Vec<SessionChangeNotice> {
        self.notify.notified().await;
        self.drain_notices()
    }

    /// Drain all currently queued notices synchronously.
    pub fn drain_notices(&self) -> Vec<SessionChangeNotice> {
        if let Ok(mut queue) = self.pending_notices.lock() {
            queue.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    /// Wait until a refresh trigger arrives, returning `true` if any queued notice is a teardown.
    pub async fn wait_for_refresh(&self) -> bool {
        let notices = self.wait_for_notices().await;
        notices.iter().any(|n| n.kind.is_teardown())
    }
}

async fn wait_optional_session_notices(
    signal: &Option<SessionRefreshSignal>,
) -> Vec<SessionChangeNotice> {
    match signal {
        Some(sig) => sig.wait_for_notices().await,
        None => std::future::pending::<Vec<SessionChangeNotice>>().await,
    }
}

fn map_ipc_join_result(
    service: &GuardService,
    joined: Result<Result<(), ServiceError>, tokio::task::JoinError>,
) -> Result<(), ServiceError> {
    match joined {
        Ok(res) => res,
        Err(join_err) => {
            service.begin_shutdown();
            if join_err.is_panic() {
                Err(ServiceError::Internal("IPC server task panicked".into()))
            } else {
                Err(ServiceError::Internal("IPC server task cancelled".into()))
            }
        }
    }
}

async fn wait_until_shutdown_true(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow_and_update() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Run an IPC server future inside an isolated spawned Tokio task alongside unified STOP budgets
/// (`ipc_shutdown_grace` for graceful IPC teardown once `shutdown_rx` signals, followed by
/// `stop_timeout` for `force_shutdown_stop()`). Guarantees that even a hung or panicking IPC task
/// NEVER skips or outlives the SCM stop budget (P1-03, R2-P1-03).
pub async fn run_service_with_bounded_cleanup<F>(
    service: Arc<GuardService>,
    server_future: F,
    mut shutdown_rx: watch::Receiver<bool>,
    ipc_shutdown_grace: Duration,
    stop_timeout: Duration,
) -> (Result<(), ServiceError>, Result<(), ServiceError>)
where
    F: std::future::Future<Output = Result<(), ServiceError>> + Send + 'static,
{
    let mut server_handle = tokio::spawn(server_future);

    let abort_reap = if ipc_shutdown_grace >= Duration::from_millis(500) {
        Duration::from_millis(250)
    } else {
        ipc_shutdown_grace / 2
    };
    let wait_budget = ipc_shutdown_grace.saturating_sub(abort_reap);

    let server_res = tokio::select! {
        joined = &mut server_handle => map_ipc_join_result(&service, joined),
        _ = wait_until_shutdown_true(&mut shutdown_rx) => {
            service.begin_shutdown();
            match tokio::time::timeout(wait_budget, &mut server_handle).await {
                Ok(joined) => map_ipc_join_result(&service, joined),
                Err(_) => {
                    server_handle.abort();
                    let _ = tokio::time::timeout(abort_reap, server_handle).await;
                    Err(ServiceError::Internal(format!(
                        "IPC server task did not exit within {}s STOP grace period and was aborted",
                        ipc_shutdown_grace.as_secs().max(1)
                    )))
                }
            }
        }
    };

    service.begin_shutdown();
    let stop_res = match tokio::time::timeout(stop_timeout, service.force_shutdown_stop()).await {
        Ok(res) => res,
        Err(_) => Err(ServiceError::MihomoOperation(format!(
            "timed out waiting {}s for force_shutdown_stop()",
            stop_timeout.as_secs().max(1)
        ))),
    };

    (server_res, stop_res)
}

/// Method-aware client RPC response timeout (R4-05): slow mutating operations (`tunnel.start`,
/// `subscription.apply`, `env.stop_legacy_singbox`) allow up to 120s for remote provider fetches,
/// compilation, `mihomo` startup, and exit-IP probing, while handshake I/O stays tightly bounded.
pub fn rpc_response_timeout_for_method(method: &str) -> Duration {
    match method {
        shared_types::ipc::methods::TUNNEL_START
        | shared_types::ipc::methods::SUBSCRIPTION_APPLY
        | shared_types::ipc::methods::ENV_STOP_LEGACY_SINGBOX => CLIENT_IPC_SLOW_RPC_TIMEOUT,
        _ => CLIENT_IPC_FAST_RPC_TIMEOUT,
    }
}

/// Client-to-server v2 mutual-authentication initial frame (N-01).
///
/// Sent FIRST by the client before any server impersonation or RPC so Windows
/// `ImpersonateNamedPipeClient` always operates on an already-read client message.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeHelloFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    client_nonce: String,
}

/// Server-to-client v2 mutual-authentication challenge + server identity proof (N-01, N-03).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeChallengeFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    server_nonce: String,
    server_proof: String,
}

/// Client-to-server v2 mutual-authentication client proof (N-01).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeAuthFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    client_proof: String,
}

/// Global aggregate in-flight frame byte budget shared across all concurrent IPC connections (R-11, N-11).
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

    /// Atomically add `delta` bytes to the shared in-flight counter without allocating or leaking
    /// any extra `Arc` reference (N-11).
    fn try_add(&self, delta: usize) -> bool {
        if delta == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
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
        if budget.try_add(delta) {
            self.reserved = self.reserved.saturating_add(delta);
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

/// Release per-connection frame buffer back to 0 capacity when idle or after JSON decoding so
/// idle connections retain zero residual heap allocation beyond the global in-flight budget (R3-13).
fn release_frame_buf(buf: &mut Vec<u8>) {
    *buf = Vec::new();
}

/// Complete server-side v2 mutual-authentication handshake (N-01, N-03, N-04).
///
/// If `pre_read_hello` is `Some(bytes)`, those bytes were already read by the caller (used on
/// Windows so `ImpersonateNamedPipeClient` runs AFTER reading the client's first frame!).
#[allow(clippy::too_many_arguments)]
async fn run_server_v2_mutual_handshake<S>(
    stream: &mut S,
    expected_token: &str,
    pre_read_hello: Option<&[u8]>,
    read_timeout: Duration,
    write_timeout: Duration,
    inflight_budget: &InflightByteBudget,
    session_rx: &mut watch::Receiver<SessionEpochState>,
    conn_epoch: u64,
) -> Result<(), ServiceError>
where
    S: AsyncBufReadExt + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let hello_bytes: &[u8] = if let Some(existing) = pre_read_hello {
        existing
    } else {
        let mut hs_res = InflightByteReservation::empty(inflight_budget);
        let read_outcome = read_line_with_session_and_timeout(
            stream,
            &mut buf,
            MAX_HANDSHAKE_FRAME_BYTES,
            inflight_budget,
            &mut hs_res,
            read_timeout,
            session_rx,
            conn_epoch,
        )
        .await;
        hs_res.release_all();
        match read_outcome {
            ReadOrRevoked::Line(BoundedLine::Line) => &buf,
            ReadOrRevoked::SessionRevoked => {
                return Err(ServiceError::UnauthorizedPeer(
                    "IPC session revoked during handshake".into(),
                ));
            }
            _ => {
                return Err(ServiceError::UnauthorizedPeer(
                    "IPC v2 handshake missing or timed out waiting for client hello".into(),
                ));
            }
        }
    };

    let hello: HandshakeHelloFrame = std::str::from_utf8(hello_bytes)
        .ok()
        .and_then(|s| serde_json::from_str(s.trim()).ok())
        .ok_or_else(|| {
            ServiceError::UnauthorizedPeer("malformed IPC v2 handshake hello frame".into())
        })?;

    if hello.kind != "hello" || hello.v != 2 || !is_valid_handshake_nonce(&hello.client_nonce) {
        return Err(ServiceError::UnauthorizedPeer(
            "invalid IPC v2 handshake hello version or client nonce".into(),
        ));
    }

    let server_nonce = generate_handshake_nonce()?;
    let server_proof =
        compute_server_handshake_proof(expected_token, &hello.client_nonce, &server_nonce)?;
    let challenge = HandshakeChallengeFrame {
        kind: "challenge".into(),
        v: 2,
        server_nonce: server_nonce.clone(),
        server_proof,
    };
    write_serialized_line_timeout(stream, &challenge, write_timeout)
        .await
        .map_err(|_| {
            ServiceError::UnauthorizedPeer("failed writing IPC v2 handshake challenge".into())
        })?;

    // Read client's `auth` proof frame under strict frame limit, timeout, and session epoch watch.
    release_frame_buf(&mut buf);
    let mut auth_res = InflightByteReservation::empty(inflight_budget);
    let auth_outcome = read_line_with_session_and_timeout(
        stream,
        &mut buf,
        MAX_HANDSHAKE_FRAME_BYTES,
        inflight_budget,
        &mut auth_res,
        read_timeout,
        session_rx,
        conn_epoch,
    )
    .await;
    auth_res.release_all();

    let auth: HandshakeAuthFrame = match auth_outcome {
        ReadOrRevoked::Line(BoundedLine::Line) => std::str::from_utf8(&buf)
            .ok()
            .and_then(|s| serde_json::from_str(s.trim()).ok())
            .ok_or_else(|| {
                ServiceError::UnauthorizedPeer("malformed IPC v2 handshake auth frame".into())
            })?,
        ReadOrRevoked::SessionRevoked => {
            return Err(ServiceError::UnauthorizedPeer(
                "IPC session revoked during handshake".into(),
            ));
        }
        _ => {
            return Err(ServiceError::UnauthorizedPeer(
                "IPC v2 handshake timed out or closed before client auth".into(),
            ));
        }
    };

    if auth.kind != "auth"
        || auth.v != 2
        || !verify_client_handshake_proof(
            expected_token,
            &server_nonce,
            &hello.client_nonce,
            &auth.client_proof,
        )
    {
        return Err(ServiceError::UnauthorizedPeer(
            "IPC v2 mutual handshake client proof verification failed".into(),
        ));
    }

    Ok(())
}

/// Handle a single authenticated IPC connection over a buffered bidirectional stream with:
/// - Fail-closed suspension when online handshake token rotation failed (R3-03)
/// - v2 mutual-authentication HMAC-SHA256 handshake (`hello` -> `challenge(server_proof)` -> `auth(client_proof)`) (N-01, N-03)
/// - Active `SessionEpochState` cancellation via `tokio::select!`, per-request identity re-check,
///   AND in-flight RPC revocation context (`RpcSessionContext`, R3-04)
/// - Per-frame idle read timeout & response write timeout (F-17, R-11)
/// - Leak-free global aggregate in-flight frame byte budget held across JSON parse & RPC execution
///   with zero-capacity idle buffer release (R-11, N-11, R3-13)
#[allow(clippy::too_many_arguments)]
async fn serve_rpc_connection_stream<S>(
    mut stream: S,
    peer: PeerIdentity,
    service: Arc<GuardService>,
    inflight_budget: InflightByteBudget,
    mut session_rx: watch::Receiver<SessionEpochState>,
    conn_epoch: u64,
    pre_read_first_line: Option<Vec<u8>>,
) where
    S: AsyncBufReadExt + AsyncWrite + Unpin,
{
    let max_frame_bytes = service.config().ipc.max_frame_bytes;
    let read_timeout = service.config().ipc.read_timeout;
    let write_timeout = service.config().ipc.write_timeout;

    // R3-03 + P1-01: Fail closed if handshakes are suspended or token is temporarily unavailable
    // when handshake authentication is configured.
    let expected_token_opt = service.current_handshake_token();
    if service.is_handshake_suspended()
        || (expected_token_opt.is_none()
            && service.config().peer_auth.handshake_token_path.is_some())
    {
        let resp = RpcResponse::failure(
            None,
            error_codes::UNAUTHORIZED_PEER,
            "IPC handshakes are temporarily suspended pending secret rotation",
            None,
        );
        let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
        return;
    }

    let mut pending_rpc_line: Option<Vec<u8>> = None;

    if let Some(expected_token) = expected_token_opt {
        if let Err(err) = run_server_v2_mutual_handshake(
            &mut stream,
            expected_token.as_str(),
            pre_read_first_line.as_deref(),
            read_timeout,
            write_timeout,
            &inflight_budget,
            &mut session_rx,
            conn_epoch,
        )
        .await
        {
            let resp = RpcResponse::failure(
                None,
                error_codes::UNAUTHORIZED_PEER,
                err.to_string(),
                None,
            );
            let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
            return;
        }
    } else {
        pending_rpc_line = pre_read_first_line;
    }

    // R3-13: Idle connections retain 0-byte frame buffer capacity.
    let mut buf = Vec::new();
    let rpc_session = RpcSessionContext::new(conn_epoch, session_rx.clone());

    loop {
        if service.is_shutting_down() {
            break;
        }
        if session_rx.borrow().epoch != conn_epoch || service.is_handshake_suspended() {
            break;
        }

        release_frame_buf(&mut buf);
        let mut frame_reservation = InflightByteReservation::empty(&inflight_budget);

        let read_outcome = if let Some(first) = pending_rpc_line.take() {
            if first.len() > max_frame_bytes
                || !frame_reservation.try_grow(&inflight_budget, first.len())
            {
                ReadOrRevoked::Line(BoundedLine::TooLarge)
            } else {
                buf = first;
                ReadOrRevoked::Line(BoundedLine::Line)
            }
        } else {
            read_line_with_session_and_timeout(
                &mut stream,
                &mut buf,
                max_frame_bytes,
                &inflight_budget,
                &mut frame_reservation,
                read_timeout,
                &mut session_rx,
                conn_epoch,
            )
            .await
        };

        // N-04: Immediate active revocation whenever session epoch advances (including switch-away
        // and switch-back to the SAME account!).
        if matches!(read_outcome, ReadOrRevoked::SessionRevoked)
            || session_rx.borrow().epoch != conn_epoch
        {
            let resp = RpcResponse::failure(
                None,
                error_codes::UNAUTHORIZED_PEER,
                "IPC connection revoked due to active user session change",
                None,
            );
            let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
            break;
        }

        if let Err(err) = verify_peer_session_still_active(&peer, &service.config().peer_auth) {
            let resp = RpcResponse::failure(
                None,
                error_codes::UNAUTHORIZED_PEER,
                err.to_string(),
                None,
            );
            let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
            break;
        }

        if service.is_shutting_down() {
            let resp = RpcResponse::failure(
                None,
                error_codes::INTERNAL_ERROR,
                "service is shutting down",
                None,
            );
            let _ = write_json_line_timeout(&mut stream, &resp, write_timeout).await;
            break;
        }

        match read_outcome {
            ReadOrRevoked::Line(BoundedLine::Eof) | ReadOrRevoked::TimedOutOrIoErr => break,
            ReadOrRevoked::SessionRevoked => break,
            ReadOrRevoked::Line(BoundedLine::TooLarge) => {
                frame_reservation.release_all();
                release_frame_buf(&mut buf);
                let err_resp = RpcResponse::failure(
                    None,
                    error_codes::INVALID_REQUEST,
                    "IPC request frame exceeds maximum allowed size or global in-flight budget",
                    None,
                );
                let _ = write_json_line_timeout(&mut stream, &err_resp, write_timeout).await;
                break;
            }
            ReadOrRevoked::Line(BoundedLine::Line) => {
                let parsed = match std::str::from_utf8(&buf).map(str::trim) {
                    Ok("") => {
                        frame_reservation.release_all();
                        release_frame_buf(&mut buf);
                        continue;
                    }
                    Ok(line) => serde_json::from_str::<RpcRequest>(line).map_err(|_| {
                        RpcResponse::parse_error("malformed or non-compliant JSON-RPC 2.0 request")
                    }),
                    Err(_) => Err(RpcResponse::parse_error("IPC request is not valid UTF-8")),
                };
                // R3-13: Immediately release the raw byte buffer to 0 capacity after decoding,
                // while keeping `frame_reservation` alive throughout RPC execution so concurrent
                // decoded payloads remain bounded by `max_total_inflight_bytes`!
                release_frame_buf(&mut buf);

                let response = match parsed {
                    Ok(req) => {
                        if session_rx.borrow().epoch != conn_epoch {
                            RpcResponse::failure(
                                Some(req.id),
                                error_codes::UNAUTHORIZED_PEER,
                                "IPC connection revoked due to active user session change",
                                None,
                            )
                        } else {
                            service
                                .handle_rpc_request_with_session(req, Some(&rpc_session))
                                .await
                        }
                    }
                    Err(err_resp) => err_resp,
                };

                // Release global in-flight byte reservation only AFTER the decoded RPC request
                // has finished executing and been dropped.
                frame_reservation.release_all();

                if write_json_line_timeout(&mut stream, &response, write_timeout)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

enum BoundedLine {
    Eof,
    Line,
    TooLarge,
}

enum ReadOrRevoked {
    Line(BoundedLine),
    SessionRevoked,
    TimedOutOrIoErr,
}

#[allow(clippy::too_many_arguments)]
async fn read_line_with_session_and_timeout<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
    inflight_budget: &InflightByteBudget,
    reservation: &mut InflightByteReservation,
    read_timeout: Duration,
    session_rx: &mut watch::Receiver<SessionEpochState>,
    conn_epoch: u64,
) -> ReadOrRevoked {
    if session_rx.borrow_and_update().epoch != conn_epoch {
        return ReadOrRevoked::SessionRevoked;
    }

    let deadline = tokio::time::Instant::now() + read_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return ReadOrRevoked::TimedOutOrIoErr;
        }
        tokio::select! {
            changed = session_rx.changed() => {
                if changed.is_err() || session_rx.borrow_and_update().epoch != conn_epoch {
                    return ReadOrRevoked::SessionRevoked;
                }
                // Same epoch notification; continue awaiting read within remaining timeout.
            }
            res = tokio::time::timeout(
                remaining,
                read_bounded_line(reader, out, max_bytes, inflight_budget, reservation),
            ) => {
                return match res {
                    Ok(Ok(line)) => ReadOrRevoked::Line(line),
                    _ => ReadOrRevoked::TimedOutOrIoErr,
                };
            }
        }
    }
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

        let take = available.len();
        if out.len().saturating_add(take) > max_bytes
            || !reservation.try_grow(inflight_budget, take)
        {
            reader.consume(take);
            return Ok(BoundedLine::TooLarge);
        }
        out.extend_from_slice(available);
        reader.consume(take);
    }
}

async fn write_serialized_line_timeout<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(value)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "JSON encode failed"))?;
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

/// Drain active IPC tasks with a STRICT upper time bound even after `abort_all()` (N-08).
async fn drain_active_connections(active_tasks: &mut JoinSet<()>) {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
    while !active_tasks.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, active_tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => break,
        }
    }

    if !active_tasks.is_empty() {
        active_tasks.abort_all();
        // N-08: Strictly bound post-abort reaping so a wedged task can NEVER stall daemon shutdown.
        let _ = tokio::time::timeout(POST_ABORT_REAP_TIMEOUT, async {
            while active_tasks.join_next().await.is_some() {}
        })
        .await;
    }
}

/// Run the local IPC server until `shutdown_rx` signals `true`, then drain active connection
/// tasks within bounded time before returning (R-05, N-01, N-04, N-08).
pub async fn run_ipc_server(
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    let initial_session = SessionEpochState::snapshot_live(0);
    run_ipc_server_with_initial_session(service, shutdown_rx, initial_session).await
}

/// Run the local IPC server seeded from a single pre-captured startup `SessionEpochState`
/// snapshot so the initial handshake token ACL, session epoch, and Windows Named Pipe SDDL are
/// strictly consistent (R4-01).
pub async fn run_ipc_server_with_initial_session(
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
    initial_session: SessionEpochState,
) -> Result<(), ServiceError> {
    run_ipc_server_with_options(service, shutdown_rx, initial_session, None, None).await
}

/// Run the local IPC server with an optional external `SessionRefreshSignal` (used by Windows SCM
/// `SERVICE_CONTROL_SESSIONCHANGE`) and a one-shot listener readiness notification.
pub async fn run_ipc_server_with_options(
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
    initial_session: SessionEpochState,
    session_refresh: Option<SessionRefreshSignal>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<(), ServiceError> {
    #[cfg(unix)]
    {
        unix_ipc::run_unix_server(
            service,
            shutdown_rx,
            initial_session,
            session_refresh,
            ready_tx,
        )
        .await
    }

    #[cfg(windows)]
    {
        windows_ipc::run_windows_pipe_server(
            service,
            shutdown_rx,
            initial_session,
            session_refresh,
            ready_tx,
        )
        .await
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
    use rand::rngs::OsRng;
    use rand::RngCore;
    use tokio::net::UnixListener;
    use tokio::sync::watch;

    use crate::error::ServiceError;
    use crate::peer_auth::SessionEpochState;
    use crate::platform_user;
    use crate::service::GuardService;

    /// Maximum usable byte length of `sockaddr_un.sun_path` excluding the trailing NUL byte (N-12).
    pub(super) fn max_unix_sun_path_bytes() -> usize {
        // `sun_path` is 104 bytes on macOS/BSD and 108 bytes on Linux (including NUL terminator).
        let dummy: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        dummy.sun_path.len().saturating_sub(1)
    }

    /// RAII guard for a private `0700` staging directory that cleans itself up on drop.
    struct StageDirGuard(PathBuf);
    impl Drop for StageDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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

    pub fn bind_unix_listener(
        socket_path: &Path,
        socket_mode: u32,
    ) -> Result<UnixListener, ServiceError> {
        Ok(bind_unix_socket_guarded(socket_path, socket_mode, None, None)?.into_listener())
    }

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
    /// protection, short private `0700` staged permission publication + explicit `sun_path` length
    /// validation (N-12), and inode-verified cleanup (R-08).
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

        let max_sun = max_unix_sun_path_bytes();
        let target_len = socket_path.as_os_str().as_bytes().len();
        if target_len > max_sun {
            return Err(ServiceError::InvalidParams(format!(
                "Unix socket path `{}` is {} bytes, exceeding OS sockaddr_un limit ({max_sun} bytes)",
                socket_path.display(),
                target_len
            )));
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

        verify_protected_dir_chain(parent, "IPC socket parent directory")
            .map_err(ServiceError::from_dir_trust_error)?;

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

        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(ServiceError::SecurityBoundary {
                        path: socket_path.to_path_buf(),
                        reason: "refusing to overwrite existing non-socket path".into(),
                    });
                }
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

        // N-12: Use ultra-short private `0700` staging path (`<parent>/.cgXXXX/s`, only +10 bytes)
        // and explicitly validate against `sockaddr_un.sun_path` limit before binding!
        let mut stage_dir_guard = None;
        for _ in 0..16 {
            let mut rnd = [0u8; 2];
            OsRng.fill_bytes(&mut rnd);
            let candidate = parent.join(format!(".cg{}", hex::encode(rnd)));
            let staged_sock_preview = candidate.join("s");
            let staged_len = staged_sock_preview.as_os_str().as_bytes().len();
            if staged_len > max_sun {
                return Err(ServiceError::InvalidParams(format!(
                    "Unix socket staging path `{}` is {staged_len} bytes, exceeding OS sockaddr_un limit ({max_sun} bytes); use a shorter IPC socket directory",
                    staged_sock_preview.display()
                )));
            }
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |source| ServiceError::Io {
                            path: candidate.clone(),
                            source,
                        },
                    )?;
                    stage_dir_guard = Some(StageDirGuard(candidate));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(ServiceError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        let stage_dir = stage_dir_guard.ok_or_else(|| ServiceError::Io {
            path: parent.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed creating private Unix socket staging directory",
            ),
        })?;

        let staged_sock = stage_dir.0.join("s");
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
        initial_session: SessionEpochState,
        session_refresh: Option<super::SessionRefreshSignal>,
        ready_tx: Option<super::oneshot::Sender<()>>,
    ) -> Result<(), ServiceError> {
        let ipc_cfg = &service.config().ipc;
        let socket_path = PathBuf::from(&ipc_cfg.endpoint);
        let bound = bind_unix_socket_guarded(
            &socket_path,
            ipc_cfg.unix_socket_mode,
            ipc_cfg.unix_socket_owner_uid,
            ipc_cfg.unix_socket_group.as_deref(),
        )?;
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        let (session_tx, session_rx) = watch::channel(initial_session);
        super::serve_unix_listener_ref_with_session(
            &bound.listener,
            service,
            shutdown_rx,
            Some(session_tx),
            session_rx,
            session_refresh,
        )
        .await;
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
    let (session_tx, session_rx) = watch::channel(SessionEpochState::snapshot_live(0));
    serve_unix_listener_ref_with_session(
        &listener,
        service,
        shutdown_rx,
        Some(session_tx),
        session_rx,
        None,
    )
    .await;
}

/// Serve a Unix listener using an externally driven `SessionEpochState` watch channel so tests
/// can deterministically simulate interactive user/session switches and verify immediate revocation (N-04).
#[cfg(unix)]
pub async fn serve_unix_listener_with_session_watch(
    listener: tokio::net::UnixListener,
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
    session_rx: watch::Receiver<SessionEpochState>,
) {
    serve_unix_listener_ref_with_session(&listener, service, shutdown_rx, None, session_rx, None)
        .await;
}

/// Serve a Unix listener driven by an internal `SessionEpochState` watch plus an immediate
/// external `SessionRefreshSignal` wakeup (useful for cross-platform session-refresh tests).
#[cfg(unix)]
pub async fn serve_unix_listener_with_session_and_refresh(
    listener: tokio::net::UnixListener,
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
    session_tx: watch::Sender<SessionEpochState>,
    session_rx: watch::Receiver<SessionEpochState>,
    session_refresh: SessionRefreshSignal,
) {
    serve_unix_listener_ref_with_session(
        &listener,
        service,
        shutdown_rx,
        Some(session_tx),
        session_rx,
        Some(session_refresh),
    )
    .await;
}

#[cfg(unix)]
fn refresh_unix_session_epoch(
    service: &GuardService,
    tx: &watch::Sender<SessionEpochState>,
    force_epoch_bump: bool,
    token_rotation_dirty: &mut bool,
) {
    let prev = tx.borrow().clone();
    let next_live = SessionEpochState::snapshot_live(prev.epoch.saturating_add(1));
    let session_changed = !prev.same_session(&next_live) || force_epoch_bump;
    if session_changed || *token_rotation_dirty {
        let rotated_ok = service.rotate_handshake_token_for_session(&next_live);
        *token_rotation_dirty = !rotated_ok;
        if session_changed {
            let _ = tx.send(next_live);
        }
    }
}

#[cfg(unix)]
async fn serve_unix_listener_ref_with_session(
    listener: &tokio::net::UnixListener,
    service: Arc<GuardService>,
    mut shutdown_rx: watch::Receiver<bool>,
    session_tx: Option<watch::Sender<SessionEpochState>>,
    session_rx: watch::Receiver<SessionEpochState>,
    session_refresh: Option<SessionRefreshSignal>,
) {
    let write_timeout = service.config().ipc.write_timeout;
    let conn_semaphore = Arc::new(Semaphore::new(
        service.config().ipc.max_concurrent_connections.max(1),
    ));
    let inflight_budget = InflightByteBudget::new(service.config().ipc.max_total_inflight_bytes);
    let mut active_tasks: JoinSet<()> = JoinSet::new();
    let mut session_tick = tokio::time::interval(SESSION_POLL_INTERVAL);
    session_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut token_rotation_dirty = false;

    loop {
        while active_tasks.try_join_next().is_some() {}

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    service.begin_shutdown();
                    break;
                }
            }
            notices = wait_optional_session_notices(&session_refresh), if session_tx.is_some() => {
                if service.is_shutting_down() || *shutdown_rx.borrow() {
                    service.begin_shutdown();
                    break;
                }
                let force_bump = notices
                    .iter()
                    .any(|n| n.kind.is_teardown());
                if let Some(ref tx) = session_tx {
                    refresh_unix_session_epoch(&service, tx, force_bump, &mut token_rotation_dirty);
                }
            }
            _ = session_tick.tick(), if session_tx.is_some() => {
                if service.is_shutting_down() || *shutdown_rx.borrow() {
                    service.begin_shutdown();
                    break;
                }
                if let Some(ref tx) = session_tx {
                    refresh_unix_session_epoch(&service, tx, false, &mut token_rotation_dirty);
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
                let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                    let _ = stream.shutdown().await;
                    continue;
                };
                let svc = Arc::clone(&service);
                let budget = inflight_budget.clone();
                let mut conn_session_rx = session_rx.clone();
                let conn_epoch = conn_session_rx.borrow_and_update().epoch;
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
                    serve_rpc_connection_stream(
                        BufReader::new(stream),
                        peer,
                        svc,
                        budget,
                        conn_session_rx,
                        conn_epoch,
                        None,
                    )
                    .await;
                });
            }
        }
    }

    drain_active_connections(&mut active_tasks).await;
}

#[cfg(windows)]
mod windows_ipc {
    use std::ffi::c_void;
    use std::future::Future;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::Arc;

    use shared_types::ipc::{error_codes, RpcResponse};
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::{watch, Semaphore};
    use tokio::task::JoinSet;

    use crate::error::ServiceError;
    use crate::ipc::{
        drain_active_connections, read_line_with_session_and_timeout, serve_rpc_connection_stream,
        write_json_line_timeout, BoundedLine, InflightByteBudget, InflightByteReservation,
        ReadOrRevoked, SessionChangeKind, SessionChangeNotice, MAX_HANDSHAKE_FRAME_BYTES,
        SESSION_POLL_INTERVAL,
    };
    use crate::peer_auth::{
        build_windows_pipe_sddl_for_session, verify_peer_identity, windows_pipe_peer_identity,
        SessionEpochState, WindowsSessionCoordinator,
    };
    use crate::platform_user;
    use crate::service::GuardService;

    const SDDL_REVISION_1: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;

    /// Compile-time `Send` assertion ensuring Windows connection futures NEVER capture `!Send`
    /// Win32 raw handles (`*mut c_void`) across `.await` points (R3-01).
    #[inline]
    fn assert_send<F: Future + Send>(future: F) -> F {
        future
    }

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
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    fn apply_pipe_dacl_to_handle(handle: *mut c_void, sddl: &str) -> Result<(), ServiceError> {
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
                "failed building Windows Named Pipe security descriptor for DACL update".into(),
            ));
        }

        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let mut dacl: *mut c_void = ptr::null_mut();
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        let rc = if got != 0 && dacl_present != 0 && !dacl.is_null() {
            unsafe {
                SetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl,
                    ptr::null_mut(),
                )
            }
        } else {
            u32::MAX
        };
        unsafe {
            LocalFree(sd);
        }

        if rc != ERROR_SUCCESS {
            return Err(ServiceError::Internal(format!(
                "failed updating Windows Named Pipe kernel DACL (win32 error {rc})"
            )));
        }
        Ok(())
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

        // R3-05: Explicitly request `WRITE_DAC` on server pipe instances so subsequent
        // `SetSecurityInfo` DACL refreshes on interactive user switch NEVER fail with ERROR_ACCESS_DENIED.
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .write_dac(true);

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

    #[allow(clippy::too_many_arguments)]
    fn apply_windows_pipe_sddl_update(
        pipe_name: &str,
        latest_sddl: String,
        server: &mut NamedPipeServer,
        active_sddl: &mut String,
        pipe_dacl_dirty: &mut bool,
    ) {
        if latest_sddl != *active_sddl || *pipe_dacl_dirty {
            // Create replacement instance FIRST so the pipe object NEVER loses reservation,
            // and explicitly update the kernel pipe object DACL via SetSecurityInfo!
            match create_secure_pipe_instance(pipe_name, false, &latest_sddl) {
                Ok(replacement) => {
                    match apply_pipe_dacl_to_handle(replacement.as_raw_handle(), &latest_sddl) {
                        Ok(()) => {
                            *active_sddl = latest_sddl;
                            *pipe_dacl_dirty = false;
                            let old_waiting = std::mem::replace(server, replacement);
                            drop(old_waiting);
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Windows Named Pipe DACL update failed; keeping existing reserved instance and suspending client accepts until retry succeeds: {err}"
                            );
                            drop(replacement);
                            *pipe_dacl_dirty = true;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "Failed creating replacement Windows Named Pipe instance for DACL update; keeping existing reserved instance and retrying next event/tick: {err}"
                    );
                    *pipe_dacl_dirty = true;
                }
            }
        }
    }

    const ISOLATION_REJECT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

    #[allow(clippy::too_many_arguments)]
    fn refresh_windows_session_and_pipe(
        service: &GuardService,
        pipe_name: &str,
        current_sid: Option<&str>,
        coordinator: &WindowsSessionCoordinator,
        session_tx: &watch::Sender<SessionEpochState>,
        server: &mut NamedPipeServer,
        active_sddl: &mut String,
        token_rotation_dirty: &mut bool,
        pipe_dacl_dirty: &mut bool,
        notices: &[SessionChangeNotice],
    ) {
        let mut saw_teardown = false;
        let mut force_refresh = false;
        for notice in notices {
            match notice.kind {
                SessionChangeKind::ConsoleDisconnect => {
                    saw_teardown = true;
                    if let Some(cleared) = coordinator.on_scm_disconnect(notice.wts_session_id) {
                        service.suspend_handshakes_immediately();
                        let _ = session_tx.send(cleared);
                    }
                }
                SessionChangeKind::SessionLogoff => {
                    saw_teardown = true;
                    if let Some(cleared) = coordinator.on_scm_logoff(notice.wts_session_id) {
                        service.suspend_handshakes_immediately();
                        let _ = session_tx.send(cleared);
                    }
                }
                SessionChangeKind::ConsoleConnect => {
                    force_refresh = true;
                    coordinator.on_scm_console_connect(notice.wts_session_id);
                }
                SessionChangeKind::SessionLogon => {
                    force_refresh = true;
                }
            }
        }

        // Tighten pipe DACL to `SYSTEM`-only immediately on disconnect/logoff even before WTS query settles.
        if coordinator.is_isolated() || saw_teardown {
            let isolated_sddl = build_windows_pipe_sddl_for_session(
                &coordinator.current_effective(),
                current_sid,
            );
            apply_windows_pipe_sddl_update(
                pipe_name,
                isolated_sddl,
                server,
                active_sddl,
                pipe_dacl_dirty,
            );
        }

        let seed_epoch = coordinator.current_effective().epoch.saturating_add(1);
        let live = SessionEpochState::snapshot_live(seed_epoch);
        let update = coordinator.evaluate_live_snapshot(live, force_refresh);

        if update.isolated {
            service.suspend_handshakes_immediately();
            let rotated_ok = service
                .rotate_handshake_token_for_session_with_isolation(&update.effective, true);
            *token_rotation_dirty = !rotated_ok;
            session_tx.send_if_modified(|cur| {
                if *cur != update.effective {
                    *cur = update.effective.clone();
                    true
                } else {
                    false
                }
            });
        } else if update.session_changed || *token_rotation_dirty {
            let rotated_ok = service
                .rotate_handshake_token_for_session_with_isolation(&update.effective, false);
            *token_rotation_dirty = !rotated_ok;
            if update.session_changed {
                let _ = session_tx.send(update.effective.clone());
            }
        }

        let latest_sddl = build_windows_pipe_sddl_for_session(&update.effective, current_sid);
        apply_windows_pipe_sddl_update(
            pipe_name,
            latest_sddl,
            server,
            active_sddl,
            pipe_dacl_dirty,
        );
    }

    pub(super) async fn run_windows_pipe_server(
        service: Arc<GuardService>,
        mut shutdown_rx: watch::Receiver<bool>,
        initial_session: SessionEpochState,
        session_refresh: Option<super::SessionRefreshSignal>,
        ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<(), ServiceError> {
        let pipe_name = service.config().ipc.endpoint.clone();
        let read_timeout = service.config().ipc.read_timeout;
        let write_timeout = service.config().ipc.write_timeout;
        let max_frame_bytes = service.config().ipc.max_frame_bytes;
        let conn_semaphore = Arc::new(Semaphore::new(
            service.config().ipc.max_concurrent_connections.max(1),
        ));
        let inflight_budget =
            InflightByteBudget::new(service.config().ipc.max_total_inflight_bytes);
        let mut active_tasks: JoinSet<()> = JoinSet::new();

        // R4-01 + P1-01: Seed the initial pipe SDDL, coordinator, and session epoch from the SAME
        // pre-captured single-WTS-token startup snapshot.
        let current_sid = platform_user::resolve_current_process_user_sid();
        let mut active_sddl =
            build_windows_pipe_sddl_for_session(&initial_session, current_sid.as_deref());
        let coordinator = WindowsSessionCoordinator::new(initial_session.clone());
        let (session_tx, session_rx) = watch::channel(initial_session);
        let mut server = create_secure_pipe_instance(&pipe_name, true, &active_sddl)?;

        if let Some(ref signal) = session_refresh {
            signal.attach_windows_session_hook(
                session_tx.clone(),
                coordinator.clone(),
                Arc::downgrade(&service),
            );
            // Catch any disconnect/logon notices queued during startup before loop entry.
            let queued = signal.drain_notices();
            if !queued.is_empty() {
                let mut init_tok_dirty = false;
                let mut init_dacl_dirty = false;
                refresh_windows_session_and_pipe(
                    &service,
                    &pipe_name,
                    current_sid.as_deref(),
                    &coordinator,
                    &session_tx,
                    &mut server,
                    &mut active_sddl,
                    &mut init_tok_dirty,
                    &mut init_dacl_dirty,
                    &queued,
                );
            }
        }

        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }

        // Persistent interval outside the loop so accepts do not starve session-switch detection (N-04).
        let mut session_tick = tokio::time::interval(SESSION_POLL_INTERVAL);
        session_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut token_rotation_dirty = false;
        let mut pipe_dacl_dirty = false;

        loop {
            while active_tasks.try_join_next().is_some() {}

            if service.is_shutting_down() || *shutdown_rx.borrow() {
                service.begin_shutdown();
                break;
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        service.begin_shutdown();
                        break;
                    }
                }
                // Immediate wakeup from Windows SCM `SERVICE_CONTROL_SESSIONCHANGE` (`WTS_*`),
                // bypassing the 2s fallback poll interval so old sessions revoke and pipe DACLs
                // tighten instantaneously.
                notices = super::wait_optional_session_notices(&session_refresh) => {
                    if service.is_shutting_down() || *shutdown_rx.borrow() {
                        service.begin_shutdown();
                        break;
                    }
                    refresh_windows_session_and_pipe(
                        &service,
                        &pipe_name,
                        current_sid.as_deref(),
                        &coordinator,
                        &session_tx,
                        &mut server,
                        &mut active_sddl,
                        &mut token_rotation_dirty,
                        &mut pipe_dacl_dirty,
                        &notices,
                    );
                }
                // N-04 + R3-03 + R3-05: Periodic safety-net poll for interactive session changes,
                // token rotation, and Named Pipe kernel DACL updates.
                _ = session_tick.tick() => {
                    if service.is_shutting_down() || *shutdown_rx.borrow() {
                        service.begin_shutdown();
                        break;
                    }
                    refresh_windows_session_and_pipe(
                        &service,
                        &pipe_name,
                        current_sid.as_deref(),
                        &coordinator,
                        &session_tx,
                        &mut server,
                        &mut active_sddl,
                        &mut token_rotation_dirty,
                        &mut pipe_dacl_dirty,
                        &[],
                    );
                }
                res = server.connect() => {
                    let latest_sddl = build_windows_pipe_sddl_for_session(
                        &coordinator.current_effective(),
                        current_sid.as_deref(),
                    );
                    // R4-04: Create replacement instance FIRST before releasing `server`.
                    // If transient replacement creation fails, NEVER `?` out of the accept loop
                    // (which would drop the last handle and allow pipe-name squatting); keep the
                    // existing reserved handle alive, disconnect the client, mark dirty, and retry!
                    let replacement = match create_secure_pipe_instance(&pipe_name, false, &latest_sddl) {
                        Ok(inst) => inst,
                        Err(err) => {
                            tracing::warn!(
                                "Failed creating replacement Windows Named Pipe instance on accept; keeping existing reserved handle alive and backing off: {err}"
                            );
                            pipe_dacl_dirty = true;
                            let _ = server.disconnect();
                            tokio::select! {
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        service.begin_shutdown();
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                            }
                            continue;
                        }
                    };
                    if latest_sddl != active_sddl || pipe_dacl_dirty {
                        match apply_pipe_dacl_to_handle(replacement.as_raw_handle(), &latest_sddl) {
                            Ok(()) => {
                                active_sddl = latest_sddl;
                                pipe_dacl_dirty = false;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    "Windows Named Pipe DACL update failed during accept; suspending client accepts until retry succeeds: {err}"
                                );
                                pipe_dacl_dirty = true;
                            }
                        }
                    }
                    let mut connected = std::mem::replace(&mut server, replacement);
                    if res.is_err() {
                        continue;
                    }

                    if service.is_shutting_down() || *shutdown_rx.borrow() {
                        service.begin_shutdown();
                        drop(connected);
                        break;
                    }

                    if pipe_dacl_dirty
                        || coordinator.is_isolated()
                        || service.is_handshake_suspended()
                    {
                        let resp = RpcResponse::failure(
                            None,
                            error_codes::UNAUTHORIZED_PEER,
                            "IPC session isolated or pipe DACL update pending; client connections temporarily suspended",
                            None,
                        );
                        tokio::select! {
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    service.begin_shutdown();
                                    drop(connected);
                                    break;
                                }
                            }
                            _ = async {
                                let _ = write_json_line_timeout(
                                    &mut connected,
                                    &resp,
                                    ISOLATION_REJECT_WRITE_TIMEOUT,
                                ).await;
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_millis(200),
                                    connected.shutdown(),
                                ).await;
                            } => {}
                        }
                        continue;
                    }

                    let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                        drop(connected);
                        continue;
                    };

                    let svc = Arc::clone(&service);
                    let coord = coordinator.clone();
                    let budget = inflight_budget.clone();
                    let mut conn_session_rx = session_rx.clone();
                    let conn_epoch = conn_session_rx.borrow_and_update().epoch;
                    active_tasks.spawn(assert_send(async move {
                        let _permit = permit;

                        // N-01 + R3-01 CRITICAL WIN32 CONTRACT:
                        // Wrap `NamedPipeServer` (`Send`) directly in `BufReader` so:
                        // 1. We read the client's first bounded frame BEFORE calling
                        //    `ImpersonateNamedPipeClient`, without losing any buffered bytes;
                        // 2. ZERO `RawHandle` (`*mut c_void`, `!Send`) is ever created before or
                        //    held across any `.await` point!
                        let mut buffered_conn = BufReader::new(connected);
                        let mut first_buf = Vec::new();
                        let first_limit = if svc.current_handshake_token().is_some()
                            || svc.config().peer_auth.handshake_token_path.is_some()
                        {
                            MAX_HANDSHAKE_FRAME_BYTES
                        } else {
                            max_frame_bytes
                        };
                        let mut first_res = InflightByteReservation::empty(&budget);
                        let first_outcome = read_line_with_session_and_timeout(
                            &mut buffered_conn,
                            &mut first_buf,
                            first_limit,
                            &budget,
                            &mut first_res,
                            read_timeout,
                            &mut conn_session_rx,
                            conn_epoch,
                        )
                        .await;
                        first_res.release_all();

                        match first_outcome {
                            ReadOrRevoked::Line(BoundedLine::Line) => {}
                            ReadOrRevoked::SessionRevoked => {
                                let resp = RpcResponse::failure(
                                    None,
                                    error_codes::UNAUTHORIZED_PEER,
                                    "IPC connection revoked due to active user session change",
                                    None,
                                );
                                let _ = write_json_line_timeout(
                                    &mut buffered_conn,
                                    &resp,
                                    write_timeout,
                                )
                                .await;
                                return;
                            }
                            _ => return,
                        }

                        // Synchronous post-read impersonation & same-handle PID/SID/Session/AuthId
                        // verification (ZERO `.await` inside this block; `raw_handle` drops before
                        // the block ends so the enclosing future remains strictly `Send`!).
                        let peer_res = {
                            let raw_handle = buffered_conn.get_ref().as_raw_handle();
                            windows_pipe_peer_identity(raw_handle).and_then(|peer| {
                                verify_peer_identity(&peer, &svc.config().peer_auth)?;
                                if coord
                                    .revoked_barrier()
                                    .is_some_and(|b| b.matches_peer(&peer))
                                {
                                    return Err(ServiceError::UnauthorizedPeer(
                                        "peer belongs to a revoked Windows logon session (quarantine barrier)".into(),
                                    ));
                                }
                                Ok(peer)
                            })
                        };
                        let peer = match peer_res {
                            Ok(peer) => peer,
                            Err(err) => {
                                let resp = RpcResponse::failure(
                                    None,
                                    error_codes::UNAUTHORIZED_PEER,
                                    err.to_string(),
                                    None,
                                );
                                let _ = write_json_line_timeout(
                                    &mut buffered_conn,
                                    &resp,
                                    write_timeout,
                                )
                                .await;
                                return;
                            }
                        };

                        serve_rpc_connection_stream(
                            buffered_conn,
                            peer,
                            svc,
                            budget,
                            conn_session_rx,
                            conn_epoch,
                            Some(first_buf),
                        )
                        .await;
                    }));
                }
            }
        }

        if let Some(ref signal) = session_refresh {
            signal.clear_windows_session_hook();
        }
        drop(server);
        drain_active_connections(&mut active_tasks).await;
        Ok(())
    }
}

/// Bounded, timeout-enforced client line reader (R3-09) so a malicious/stuck local server can
/// NEVER cause unbounded memory allocation or an infinite client hang.
async fn read_client_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    io_timeout: Duration,
    endpoint_label: &str,
) -> Result<String, ServiceError> {
    let budget = InflightByteBudget::new(max_bytes);
    let mut reservation = InflightByteReservation::empty(&budget);
    let mut buf = Vec::new();
    let res = tokio::time::timeout(
        io_timeout,
        read_bounded_line(reader, &mut buf, max_bytes, &budget, &mut reservation),
    )
    .await
    .map_err(|_| ServiceError::Io {
        path: endpoint_label.into(),
        source: std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC client read timed out waiting for server frame",
        ),
    })?
    .map_err(|source| ServiceError::Io {
        path: endpoint_label.into(),
        source,
    })?;

    match res {
        BoundedLine::Line => String::from_utf8(buf).map_err(|_| {
            ServiceError::Internal("IPC server sent non-UTF-8 response frame".into())
        }),
        BoundedLine::Eof => Err(ServiceError::Io {
            path: endpoint_label.into(),
            source: std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "IPC server closed connection before sending a response frame",
            ),
        }),
        BoundedLine::TooLarge => Err(ServiceError::UnauthorizedPeer(format!(
            "IPC server frame exceeded client maximum allowed size ({max_bytes} bytes)"
        ))),
    }
}

/// Shared client-side v2 mutual-authentication handshake + single JSON-RPC 2.0 exchange
/// (N-01, N-03, R3-09):
/// - Propagates ALL write/flush errors (never ignores with `let _ =`)
/// - Uses bounded line reads + strict per-step timeout (never unbounded `read_line`)
/// - Before `server_proof` passes, maps error `RpcResponse` to handshake rejection AND rejects
///   any unauthenticated success `RpcResponse` (`error.is_none()`) as a protocol violation!
async fn client_exchange_over_stream<S>(
    stream: S,
    endpoint_label: &str,
    handshake_token: Option<&str>,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rpc_timeout = rpc_response_timeout_for_method(&request.method);
    client_exchange_over_stream_with_timeouts(
        stream,
        endpoint_label,
        handshake_token,
        request,
        CLIENT_IPC_HANDSHAKE_IO_TIMEOUT,
        rpc_timeout,
    )
    .await
}

#[cfg(test)]
async fn client_exchange_over_stream_with_timeout<S>(
    stream: S,
    endpoint_label: &str,
    handshake_token: Option<&str>,
    request: &RpcRequest,
    io_timeout: Duration,
) -> Result<RpcResponse, ServiceError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client_exchange_over_stream_with_timeouts(
        stream,
        endpoint_label,
        handshake_token,
        request,
        io_timeout,
        io_timeout,
    )
    .await
}

async fn client_exchange_over_stream_with_timeouts<S>(
    stream: S,
    endpoint_label: &str,
    handshake_token: Option<&str>,
    request: &RpcRequest,
    io_timeout: Duration,
    rpc_response_timeout: Duration,
) -> Result<RpcResponse, ServiceError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // R4-05: Serialize and validate outbound request frame size BEFORE writing to the server so
    // oversized frames fail fast locally without wasting IPC I/O or tripping server disconnects.
    let mut payload = serde_json::to_vec(request)
        .map_err(|_| ServiceError::Internal("failed serializing RPC request".into()))?;
    payload.push(b'\n');
    if payload.len() > DEFAULT_MAX_IPC_FRAME_BYTES {
        return Err(ServiceError::InvalidParams(format!(
            "IPC request frame ({} bytes) exceeds maximum allowed size ({DEFAULT_MAX_IPC_FRAME_BYTES} bytes)",
            payload.len()
        )));
    }

    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    if let Some(token) = handshake_token {
        let client_nonce = generate_handshake_nonce()?;
        let hello = HandshakeHelloFrame {
            kind: "hello".into(),
            v: 2,
            client_nonce: client_nonce.clone(),
        };
        let mut hello_bytes = serde_json::to_vec(&hello)
            .map_err(|_| ServiceError::Internal("failed serializing handshake hello".into()))?;
        hello_bytes.push(b'\n');

        let write_hello_res = tokio::time::timeout(io_timeout, async {
            write_half.write_all(&hello_bytes).await?;
            write_half.flush().await
        })
        .await
        .map_err(|_| ServiceError::Io {
            path: endpoint_label.into(),
            source: std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC client timed out writing handshake hello",
            ),
        })?;

        if let Err(write_err) = write_hello_res {
            // If server rejected peer credentials immediately and closed after sending an error
            // frame, surface that server rejection if readable; otherwise propagate the write error.
            if matches!(
                write_err.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) {
                if let Ok(line) = read_client_bounded_line(
                    &mut reader,
                    MAX_HANDSHAKE_FRAME_BYTES,
                    Duration::from_millis(500),
                    endpoint_label,
                )
                .await
                {
                    if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(line.trim()) {
                        if let Some(err) = rpc_resp.error() {
                            return Err(ServiceError::UnauthorizedPeer(format!(
                                "IPC handshake rejected by server ({}): {}",
                                err.code, err.message
                            )));
                        }
                    }
                }
            }
            return Err(ServiceError::Io {
                path: endpoint_label.into(),
                source: write_err,
            });
        }

        let challenge_line = read_client_bounded_line(
            &mut reader,
            MAX_HANDSHAKE_FRAME_BYTES,
            io_timeout,
            endpoint_label,
        )
        .await?;
        let trimmed = challenge_line.trim();
        if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(trimmed) {
            // R3-09: BEFORE `server_proof` passes, NEVER accept a success RpcResponse!
            if let Some(err) = rpc_resp.error() {
                return Err(ServiceError::UnauthorizedPeer(format!(
                    "IPC handshake rejected by server ({}): {}",
                    err.code, err.message
                )));
            }
            return Err(ServiceError::UnauthorizedPeer(
                "IPC v2 handshake protocol violation: server sent unauthenticated success RpcResponse before server_proof".into(),
            ));
        }
        let challenge: HandshakeChallengeFrame = serde_json::from_str(trimmed).map_err(|_| {
            ServiceError::UnauthorizedPeer(
                "invalid IPC v2 handshake challenge frame from server".into(),
            )
        })?;
        if challenge.kind != "challenge"
            || challenge.v != 2
            || !is_valid_handshake_nonce(&challenge.server_nonce)
            || !verify_server_handshake_proof(
                token,
                &client_nonce,
                &challenge.server_nonce,
                &challenge.server_proof,
            )
        {
            // N-01/N-03: Abort immediately BEFORE transmitting client proof or any RPC payload!
            return Err(ServiceError::UnauthorizedPeer(
                "IPC server failed v2 mutual-authentication server_proof verification".into(),
            ));
        }

        let client_proof =
            compute_client_handshake_proof(token, &challenge.server_nonce, &client_nonce)?;
        let auth = HandshakeAuthFrame {
            kind: "auth".into(),
            v: 2,
            client_proof,
        };
        let mut auth_bytes = serde_json::to_vec(&auth)
            .map_err(|_| ServiceError::Internal("failed serializing handshake auth".into()))?;
        auth_bytes.push(b'\n');
        tokio::time::timeout(io_timeout, async {
            write_half.write_all(&auth_bytes).await?;
            write_half.flush().await
        })
        .await
        .map_err(|_| ServiceError::Io {
            path: endpoint_label.into(),
            source: std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC client timed out writing handshake auth",
            ),
        })?
        .map_err(|source| ServiceError::Io {
            path: endpoint_label.into(),
            source,
        })?;
    }

    let write_req_res = tokio::time::timeout(io_timeout, async {
        write_half.write_all(&payload).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| ServiceError::Io {
        path: endpoint_label.into(),
        source: std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC client timed out writing RPC request",
        ),
    })?;
    if let Err(write_err) = write_req_res {
        // When `handshake_token` is None and server immediately rejected peer credentials before
        // reading our RPC frame, return the server's error response if readable.
        if handshake_token.is_none()
            && matches!(
                write_err.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            )
        {
            if let Ok(line) = read_client_bounded_line(
                &mut reader,
                DEFAULT_MAX_IPC_FRAME_BYTES,
                Duration::from_millis(500),
                endpoint_label,
            )
            .await
            {
                if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(line.trim()) {
                    if rpc_resp.error().is_some() {
                        return Ok(rpc_resp);
                    }
                }
            }
        }
        return Err(ServiceError::Io {
            path: endpoint_label.into(),
            source: write_err,
        });
    }

    let line = read_client_bounded_line(
        &mut reader,
        DEFAULT_MAX_IPC_FRAME_BYTES,
        rpc_response_timeout,
        endpoint_label,
    )
    .await?;

    serde_json::from_str::<RpcResponse>(line.trim())
        .map_err(|_| ServiceError::Internal("invalid JSON-RPC 2.0 response from IPC server".into()))
}

/// Lightweight local Unix Domain Socket JSON-RPC 2.0 client (used by tests and UI integration).
#[cfg(unix)]
pub async fn send_unix_rpc(
    socket_path: &Path,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError> {
    send_unix_rpc_with_handshake(socket_path, None, request).await
}

/// Local Unix Domain Socket JSON-RPC 2.0 client performing full v2 mutual-auth HMAC-SHA256
/// handshake (`hello` -> verify `server_proof` -> `auth(client_proof)` -> RPC) (N-01, N-03).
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
    let label = socket_path.display().to_string();
    client_exchange_over_stream(stream, &label, handshake_token, request).await
}

/// Official Windows Named Pipe JSON-RPC 2.0 client opening `pipe_name` with the explicit minimal
/// client access mask `WINDOWS_PIPE_CLIENT_ACCESS_MASK` (`0x0012_019b`, excluding `GENERIC_WRITE`
/// and `FILE_CREATE_PIPE_INSTANCE`) AND explicit `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`
/// impersonation cap (`WINDOWS_PIPE_CLIENT_OPEN_FLAGS`), then running full v2 mutual-auth
/// HMAC-SHA256 handshake (N-01, N-03, R3-08).
#[cfg(windows)]
pub async fn send_windows_pipe_rpc_with_handshake(
    pipe_name: &str,
    handshake_token: Option<&str>,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::IntoRawHandle;
    use tokio::net::windows::named_pipe::NamedPipeClient;

    // Open with exact client-only mask `0x0012019b` AND `SECURITY_SQOS_PRESENT |
    // SECURITY_IDENTIFICATION` (R3-08: server can inspect identity, NEVER impersonate/delegate!).
    let file = std::fs::OpenOptions::new()
        .access_mode(crate::peer_auth::WINDOWS_PIPE_CLIENT_ACCESS_MASK)
        .custom_flags(crate::peer_auth::WINDOWS_PIPE_CLIENT_OPEN_FLAGS)
        .open(pipe_name)
        .map_err(|source| ServiceError::Io {
            path: pipe_name.into(),
            source,
        })?;
    let client = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }.map_err(
        |source| ServiceError::Io {
            path: pipe_name.into(),
            source,
        },
    )?;
    client_exchange_over_stream(client, pipe_name, handshake_token, request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn n11_inflight_budget_releases_cleanly_without_arc_leak_and_shrinks_oversized_buf() {
        let budget = InflightByteBudget::new(4096);
        assert_eq!(Arc::strong_count(&budget.used), 1);

        {
            let mut res = InflightByteReservation::empty(&budget);
            assert_eq!(Arc::strong_count(&budget.used), 2);
            assert!(res.try_grow(&budget, 1024));
            assert!(res.try_grow(&budget, 2048));
            assert!(!res.try_grow(&budget, 2048));
            // Zero extra Arc references leaked despite repeated `try_grow` calls!
            assert_eq!(Arc::strong_count(&budget.used), 2);
            assert_eq!(budget.used.load(Ordering::SeqCst), 3072);
            res.release_all();
            assert_eq!(budget.used.load(Ordering::SeqCst), 0);
        }
        assert_eq!(Arc::strong_count(&budget.used), 1);

        // R3-13: Idle per-connection buffer is released completely back to 0 capacity.
        let mut buf = Vec::with_capacity(256 * 1024);
        buf.extend_from_slice(&[b'x'; 128 * 1024]);
        release_frame_buf(&mut buf);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_09_client_rejects_unauthenticated_success_rpc_oversized_challenge_and_timeout() {
        use tempfile::TempDir;
        use tokio::net::UnixListener;

        let req = RpcRequest::new(
            shared_types::ipc::RpcId::Number(7),
            shared_types::ipc::methods::SERVICE_STATUS,
            None,
        );

        // Case 1: Malicious server skips `challenge` and sends a fake SUCCESS `RpcResponse`!
        // Client MUST reject it as a protocol violation rather than returning Ok(fake_success)!
        {
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("fake-success.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let srv = tokio::spawn(async move {
                if let Ok((stream, _)) = listener.accept().await {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line).await;
                    let forged = RpcResponse::success(
                        shared_types::ipc::RpcId::Number(7),
                        serde_json::json!({ "state": "Ready", "spoofed": true }),
                    );
                    let mut msg = serde_json::to_vec(&forged).unwrap();
                    msg.push(b'\n');
                    let _ = w.write_all(&msg).await;
                    let _ = w.flush().await;
                }
            });

            let err = send_unix_rpc_with_handshake(&sock, Some("real-secret-token"), &req)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ServiceError::UnauthorizedPeer(ref m) if m.contains("protocol violation")),
                "client MUST reject unauthenticated success RpcResponse before server_proof, got {err:?}"
            );
            let _ = srv.await;
        }

        // Case 2: Server sends an error `RpcResponse` during challenge phase -> mapped to UnauthorizedPeer.
        {
            let dir = TempDir::new().unwrap();
            let sock = dir.path().join("err-reject.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let srv = tokio::spawn(async move {
                if let Ok((stream, _)) = listener.accept().await {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line).await;
                    let rejected = RpcResponse::failure(
                        None,
                        error_codes::UNAUTHORIZED_PEER,
                        "peer rejected",
                        None,
                    );
                    let mut msg = serde_json::to_vec(&rejected).unwrap();
                    msg.push(b'\n');
                    let _ = w.write_all(&msg).await;
                    let _ = w.flush().await;
                }
            });

            let err = send_unix_rpc_with_handshake(&sock, Some("real-secret-token"), &req)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ServiceError::UnauthorizedPeer(ref m) if m.contains("peer rejected")),
                "error RpcResponse during handshake must map to UnauthorizedPeer, got {err:?}"
            );
            let _ = srv.await;
        }

        // Case 3: Malicious server floods oversized challenge frame (> MAX_HANDSHAKE_FRAME_BYTES) -> bounded rejection.
        {
            let (client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut junk = vec![b'A'; MAX_HANDSHAKE_FRAME_BYTES + 256];
                junk.push(b'\n');
                let _ = server_stream.write_all(&junk).await;
                let _ = server_stream.flush().await;
            });

            let err = client_exchange_over_stream_with_timeout(
                client_stream,
                "duplex-oversized",
                Some("real-secret-token"),
                &req,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, ServiceError::UnauthorizedPeer(ref m) if m.contains("maximum allowed size")),
                "oversized challenge frame must be rejected by bounded reader, got {err:?}"
            );
            let _ = srv.await;
        }

        // Case 4: Stuck server never replies -> client times out promptly within `io_timeout`.
        {
            let (client_stream, _server_stream) = tokio::io::duplex(4096);
            let err = client_exchange_over_stream_with_timeout(
                client_stream,
                "duplex-timeout",
                Some("real-secret-token"),
                &req,
                Duration::from_millis(120),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, ServiceError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::TimedOut),
                "stuck server must fail with TimedOut, got {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn n12_unix_socket_bind_checks_sun_path_limit_with_clear_error() {
        let too_long = std::path::PathBuf::from(format!("/tmp/{}/g.sock", "a".repeat(120)));
        let err = bind_unix_socket_guarded(&too_long, 0o600, None, None)
            .err()
            .expect("overlong sun_path must fail with clear InvalidParams error");
        assert!(
            matches!(err, ServiceError::InvalidParams(ref msg) if msg.contains("sockaddr_un")),
            "expected sockaddr_un InvalidParams error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n01_client_rejects_forged_server_proof_before_sending_auth_or_rpc() {
        use std::sync::atomic::AtomicBool;
        use tempfile::TempDir;
        use tokio::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("fake-srv.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let received_second_frame = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&received_second_frame);

        let fake_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (r, mut w) = tokio::io::split(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                // Send forged server_proof!
                let fake_challenge = serde_json::json!({
                    "type": "challenge",
                    "v": 2,
                    "server_nonce": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "server_proof": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                });
                let mut msg = serde_json::to_vec(&fake_challenge).unwrap();
                msg.push(b'\n');
                let _ = w.write_all(&msg).await;
                let _ = w.flush().await;

                // Wait to see if client sends ANY second frame (auth or RPC) -> MUST NOT!
                line.clear();
                if let Ok(n) = reader.read_line(&mut line).await {
                    if n > 0 {
                        flag.store(true, Ordering::SeqCst);
                    }
                }
            }
        });

        let req = RpcRequest::new(
            shared_types::ipc::RpcId::Number(1),
            shared_types::ipc::methods::SERVICE_STATUS,
            None,
        );
        let err = send_unix_rpc_with_handshake(
            &sock,
            Some("synthetic-real-token-0123456789abcdef"),
            &req,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ServiceError::UnauthorizedPeer(ref m) if m.contains("server_proof")),
            "expected mutual-auth server_proof rejection, got {err:?}"
        );

        let _ = fake_srv.await;
        assert!(
            !received_second_frame.load(Ordering::SeqCst),
            "client MUST NOT send auth proof or RPC to an unauthenticated server!"
        );
    }

    #[tokio::test]
    async fn r4_05_client_splits_slow_rpc_timeout_and_rejects_oversized_outbound_frame_before_write()
    {
        assert!(
            rpc_response_timeout_for_method(shared_types::ipc::methods::TUNNEL_START)
                >= Duration::from_secs(90)
        );
        assert!(
            rpc_response_timeout_for_method(shared_types::ipc::methods::SUBSCRIPTION_APPLY)
                >= Duration::from_secs(90)
        );
        assert!(
            rpc_response_timeout_for_method(shared_types::ipc::methods::SERVICE_STATUS)
                <= Duration::from_secs(30)
        );

        let oversized_param = "X".repeat(DEFAULT_MAX_IPC_FRAME_BYTES + 1024);
        let req = RpcRequest::new(
            shared_types::ipc::RpcId::Number(99),
            shared_types::ipc::methods::SUBSCRIPTION_APPLY,
            serde_json::json!({ "personal_yaml": oversized_param })
                .as_object()
                .cloned(),
        );
        let (client_stream, _server_stream) = tokio::io::duplex(4096);
        let err = client_exchange_over_stream_with_timeout(
            client_stream,
            "duplex-oversized-req",
            None,
            &req,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ServiceError::InvalidParams(ref m) if m.contains("exceeds maximum allowed size")),
            "oversized outbound request must fail locally with InvalidParams before sending, got {err:?}"
        );
    }
}
