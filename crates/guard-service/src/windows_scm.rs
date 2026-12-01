use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::ipc::{SessionChangeKind, SessionChangeNotice, SessionRefreshSignal};
use crate::service::GuardService;

/// Registered Windows SCM service name (SPEC Section 8.2).
pub const WINDOWS_SERVICE_NAME: &str = "ClaudeGuardService";

/// Win32 `SERVICE_WIN32_OWN_PROCESS` (`0x00000010`).
pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;

/// Win32 `SERVICE_STATUS.dwCurrentState` constants (`winsvc.h`).
pub const SERVICE_STOPPED: u32 = 0x0000_0001;
pub const SERVICE_START_PENDING: u32 = 0x0000_0002;
pub const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
pub const SERVICE_RUNNING: u32 = 0x0000_0004;

/// Win32 `SERVICE_STATUS.dwControlsAccepted` bitflags (`winsvc.h`).
pub const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
pub const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
pub const SERVICE_ACCEPT_SESSIONCHANGE: u32 = 0x0000_0080;

/// Win32 `HandlerEx` `dwControl` codes (`winsvc.h`).
pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
pub const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
pub const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
pub const SERVICE_CONTROL_SESSIONCHANGE: u32 = 0x0000_000E;

/// Win32 `SERVICE_CONTROL_SESSIONCHANGE` `dwEventType` constants (`winuser.h`).
pub const WTS_CONSOLE_CONNECT: u32 = 0x0000_0001;
pub const WTS_CONSOLE_DISCONNECT: u32 = 0x0000_0002;
pub const WTS_SESSION_LOGON: u32 = 0x0000_0005;
pub const WTS_SESSION_LOGOFF: u32 = 0x0000_0006;

/// Win32 status return codes (`winerror.h`).
pub const NO_ERROR: u32 = 0;
pub const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;
pub const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

/// Service-specific exit codes reported to Windows SCM when startup or shutdown fails.
pub const SERVICE_EXIT_CODE_INIT_FAILED: u32 = 1;
pub const SERVICE_EXIT_CODE_IPC_FAILED: u32 = 2;
pub const SERVICE_EXIT_CODE_STOP_UNCONFIRMED: u32 = 3;

/// Default SCM pending wait hint in milliseconds.
pub const DEFAULT_SCM_WAIT_HINT_MS: u32 = 15_000;

/// Unified Windows SCM STOP deadline budget (`1s STOP_PENDING + 4s IPC + 6s force_stop + 2s runtime + 1s STOPPED = 14s <= 15s`).
pub const DEFAULT_TOTAL_STOP_BUDGET: Duration = Duration::from_secs(14);
pub const DEFAULT_STATUS_PUBLISH_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_STOP_PENDING_PUBLISH_TIMEOUT: Duration = Duration::from_secs(1);
pub const DEFAULT_STOPPED_PUBLISH_TIMEOUT: Duration = Duration::from_secs(1);

/// Configurable timeouts for `ScmRuntimeBridge` publish acknowledgments and unified STOP deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmPublishTimeouts {
    pub status_ack: Duration,
    pub stop_pending_ack: Duration,
    pub stopped_ack: Duration,
    pub total_stop_budget: Duration,
}

impl Default for ScmPublishTimeouts {
    fn default() -> Self {
        Self {
            status_ack: DEFAULT_STATUS_PUBLISH_TIMEOUT,
            stop_pending_ack: DEFAULT_STOP_PENDING_PUBLISH_TIMEOUT,
            stopped_ack: DEFAULT_STOPPED_PUBLISH_TIMEOUT,
            total_stop_budget: DEFAULT_TOTAL_STOP_BUDGET,
        }
    }
}

/// Controls accepted once the daemon is actively serving IPC (`SERVICE_RUNNING`).
pub const RUNNING_CONTROLS_ACCEPTED: u32 =
    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;

/// Typed lifecycle states for the Windows SCM service state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmLifecycleState {
    Uninitialized,
    StartPending,
    Running,
    StopPending,
    Stopped,
}

impl ScmLifecycleState {
    pub fn as_win32_state(self) -> u32 {
        match self {
            Self::Uninitialized | Self::Stopped => SERVICE_STOPPED,
            Self::StartPending => SERVICE_START_PENDING,
            Self::Running => SERVICE_RUNNING,
            Self::StopPending => SERVICE_STOP_PENDING,
        }
    }
}

/// Binary-compatible `#[repr(C)]` mirror of Win32 `SERVICE_STATUS` (`winsvc.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmStatusReport {
    pub dw_service_type: u32,
    pub dw_current_state: u32,
    pub dw_controls_accepted: u32,
    pub dw_win32_exit_code: u32,
    pub dw_service_specific_exit_code: u32,
    pub dw_check_point: u32,
    pub dw_wait_hint: u32,
}

impl Default for ScmStatusReport {
    fn default() -> Self {
        Self {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: SERVICE_STOPPED,
            dw_controls_accepted: 0,
            dw_win32_exit_code: NO_ERROR,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        }
    }
}

/// Invalid state transition error for `ScmStateMachine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmTransitionError {
    pub from: ScmLifecycleState,
    pub attempted: ScmLifecycleState,
}

impl fmt::Display for ScmTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid Windows SCM state transition from {:?} to {:?}",
            self.from, self.attempted
        )
    }
}

impl std::error::Error for ScmTransitionError {}

/// Pure, cross-platform Windows Service Control Manager lifecycle state machine.
#[derive(Debug, Clone)]
pub struct ScmStateMachine {
    state: ScmLifecycleState,
    status: ScmStatusReport,
}

impl Default for ScmStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScmStateMachine {
    pub fn new() -> Self {
        Self {
            state: ScmLifecycleState::Uninitialized,
            status: ScmStatusReport::default(),
        }
    }

    pub fn state(&self) -> ScmLifecycleState {
        self.state
    }

    pub fn current_status(&self) -> ScmStatusReport {
        self.status
    }

    /// Transition `Uninitialized -> StartPending`.
    pub fn enter_start_pending(
        &mut self,
        wait_hint_ms: u32,
    ) -> Result<ScmStatusReport, ScmTransitionError> {
        if self.state != ScmLifecycleState::Uninitialized {
            return Err(ScmTransitionError {
                from: self.state,
                attempted: ScmLifecycleState::StartPending,
            });
        }
        self.state = ScmLifecycleState::StartPending;
        self.status = ScmStatusReport {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: SERVICE_START_PENDING,
            dw_controls_accepted: 0,
            dw_win32_exit_code: NO_ERROR,
            dw_service_specific_exit_code: 0,
            dw_check_point: 1,
            dw_wait_hint: wait_hint_ms,
        };
        Ok(self.status)
    }

    /// Bump checkpoint while in `StartPending`.
    pub fn advance_start_pending(
        &mut self,
        wait_hint_ms: u32,
    ) -> Result<ScmStatusReport, ScmTransitionError> {
        if self.state != ScmLifecycleState::StartPending {
            return Err(ScmTransitionError {
                from: self.state,
                attempted: ScmLifecycleState::StartPending,
            });
        }
        self.status.dw_check_point = self.status.dw_check_point.saturating_add(1).max(1);
        self.status.dw_wait_hint = wait_hint_ms;
        Ok(self.status)
    }

    /// Transition `StartPending -> Running`.
    pub fn enter_running(&mut self) -> Result<ScmStatusReport, ScmTransitionError> {
        if self.state != ScmLifecycleState::StartPending {
            return Err(ScmTransitionError {
                from: self.state,
                attempted: ScmLifecycleState::Running,
            });
        }
        self.state = ScmLifecycleState::Running;
        self.status = ScmStatusReport {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: SERVICE_RUNNING,
            dw_controls_accepted: RUNNING_CONTROLS_ACCEPTED,
            dw_win32_exit_code: NO_ERROR,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        Ok(self.status)
    }

    /// Transition `StartPending | Running -> StopPending`.
    /// Repeated calls while already `StopPending` advance the stop checkpoint cleanly.
    pub fn enter_stop_pending(
        &mut self,
        wait_hint_ms: u32,
    ) -> Result<ScmStatusReport, ScmTransitionError> {
        match self.state {
            ScmLifecycleState::StartPending | ScmLifecycleState::Running => {
                self.state = ScmLifecycleState::StopPending;
                self.status = ScmStatusReport {
                    dw_service_type: SERVICE_WIN32_OWN_PROCESS,
                    dw_current_state: SERVICE_STOP_PENDING,
                    dw_controls_accepted: 0,
                    dw_win32_exit_code: NO_ERROR,
                    dw_service_specific_exit_code: 0,
                    dw_check_point: 1,
                    dw_wait_hint: wait_hint_ms,
                };
                Ok(self.status)
            }
            ScmLifecycleState::StopPending => {
                self.status.dw_check_point = self.status.dw_check_point.saturating_add(1).max(1);
                self.status.dw_wait_hint = wait_hint_ms;
                Ok(self.status)
            }
            ScmLifecycleState::Uninitialized | ScmLifecycleState::Stopped => {
                Err(ScmTransitionError {
                    from: self.state,
                    attempted: ScmLifecycleState::StopPending,
                })
            }
        }
    }

    /// Transition from any active/pending state into `Stopped` with explicit exit codes.
    pub fn enter_stopped(
        &mut self,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
    ) -> ScmStatusReport {
        if self.state == ScmLifecycleState::Stopped {
            return self.status;
        }
        let normalized_win32 = if service_specific_exit_code != 0 && win32_exit_code == NO_ERROR {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            win32_exit_code
        };
        self.state = ScmLifecycleState::Stopped;
        self.status = ScmStatusReport {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: SERVICE_STOPPED,
            dw_controls_accepted: 0,
            dw_win32_exit_code: normalized_win32,
            dw_service_specific_exit_code: service_specific_exit_code,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        self.status
    }
}

/// Interactive Windows Terminal Services session transition events handled immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WtsSessionEvent {
    ConsoleConnect,
    ConsoleDisconnect,
    SessionLogon,
    SessionLogoff,
}

impl WtsSessionEvent {
    pub fn from_event_type(event_type: u32) -> Option<Self> {
        match event_type {
            WTS_CONSOLE_CONNECT => Some(Self::ConsoleConnect),
            WTS_CONSOLE_DISCONNECT => Some(Self::ConsoleDisconnect),
            WTS_SESSION_LOGON => Some(Self::SessionLogon),
            WTS_SESSION_LOGOFF => Some(Self::SessionLogoff),
            _ => None,
        }
    }

    /// Whether this event indicates an active user session teardown that should force an
    /// immediate `SessionEpochState` bump even if OS session queries lag slightly.
    pub fn should_force_epoch_bump(self) -> bool {
        matches!(self, Self::ConsoleDisconnect | Self::SessionLogoff)
    }
}

/// Decoded action for a Win32 `HandlerEx(dwControl, dwEventType, ...)` invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmControlAction {
    Stop {
        reason: &'static str,
    },
    Interrogate,
    SessionRefresh {
        event: WtsSessionEvent,
        force_epoch_bump: bool,
    },
    IgnoreSessionEvent(u32),
    Unsupported(u32),
}

/// Map a Win32 SCM `(dwControl, dwEventType)` pair into `(ScmControlAction, handler_return_code)`.
pub fn classify_scm_control(control: u32, event_type: u32) -> (ScmControlAction, u32) {
    match control {
        SERVICE_CONTROL_STOP => (
            ScmControlAction::Stop {
                reason: "SERVICE_CONTROL_STOP",
            },
            NO_ERROR,
        ),
        SERVICE_CONTROL_SHUTDOWN => (
            ScmControlAction::Stop {
                reason: "SERVICE_CONTROL_SHUTDOWN",
            },
            NO_ERROR,
        ),
        SERVICE_CONTROL_INTERROGATE => (ScmControlAction::Interrogate, NO_ERROR),
        SERVICE_CONTROL_SESSIONCHANGE => {
            if let Some(event) = WtsSessionEvent::from_event_type(event_type) {
                (
                    ScmControlAction::SessionRefresh {
                        event,
                        force_epoch_bump: event.should_force_epoch_bump(),
                    },
                    NO_ERROR,
                )
            } else {
                (ScmControlAction::IgnoreSessionEvent(event_type), NO_ERROR)
            }
        }
        other => (ScmControlAction::Unsupported(other), ERROR_CALL_NOT_IMPLEMENTED),
    }
}

/// Map service startup, IPC loop, and `force_shutdown_stop()` outcomes into Win32 SCM exit codes.
pub fn compute_stopped_exit_codes(init_ok: bool, ipc_ok: bool, stop_ok: bool) -> (u32, u32) {
    if !init_ok {
        return (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED);
    }
    if !stop_ok {
        return (
            ERROR_SERVICE_SPECIFIC_ERROR,
            SERVICE_EXIT_CODE_STOP_UNCONFIRMED,
        );
    }
    if !ipc_ok {
        return (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_IPC_FAILED);
    }
    (NO_ERROR, 0)
}

pub type StatusSink = Box<dyn Fn(ScmStatusReport) + Send + Sync>;
pub type FallibleStatusSink = Box<dyn Fn(ScmStatusReport) -> Result<(), u32> + Send + Sync>;

/// Unified Windows SCM bridge error distinguishing state-machine transition errors from
/// Win32 `SetServiceStatus` publish failures so callers abort immediately rather than serving
/// unnoticed after a failed `SERVICE_RUNNING` publish (R2-P1-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScmError {
    InvalidTransition(ScmTransitionError),
    StatusPublishFailed {
        state: ScmLifecycleState,
        win32_error: u32,
    },
    PublishTimeout {
        state: ScmLifecycleState,
        timeout: Duration,
    },
    PublisherUnavailable,
}

impl From<ScmTransitionError> for ScmError {
    fn from(err: ScmTransitionError) -> Self {
        Self::InvalidTransition(err)
    }
}

impl fmt::Display for ScmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition(e) => write!(f, "{e}"),
            Self::StatusPublishFailed { state, win32_error } => write!(
                f,
                "SetServiceStatus failed while publishing {:?} (win32 error {win32_error})",
                state
            ),
            Self::PublishTimeout { state, timeout } => write!(
                f,
                "timed out after {:?} waiting for SetServiceStatus({:?}) acknowledgment",
                timeout, state
            ),
            Self::PublisherUnavailable => write!(f, "Windows SCM status publisher actor exited"),
        }
    }
}

impl std::error::Error for ScmError {}

enum PublisherCmd {
    StartPending {
        wait_hint_ms: u32,
        reply: mpsc::SyncSender<Result<(), ScmError>>,
    },
    Running {
        reply: mpsc::SyncSender<Result<(), ScmError>>,
    },
    StopPendingSync {
        wait_hint_ms: u32,
        reply: mpsc::SyncSender<Result<(), ScmError>>,
    },
    StopPendingAsync {
        wait_hint_ms: u32,
    },
    Stopped {
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        reply: mpsc::SyncSender<Result<(), ScmError>>,
    },
    Query {
        reply: mpsc::SyncSender<(ScmLifecycleState, ScmStatusReport, Option<u32>)>,
    },
}

struct ScmStatusPublisher {
    machine: ScmStateMachine,
    stopped_published: bool,
    first_publish_error: Option<u32>,
    sink: FallibleStatusSink,
}

impl ScmStatusPublisher {
    fn emit_locked(
        &mut self,
        state: ScmLifecycleState,
        status: ScmStatusReport,
    ) -> Result<(), ScmError> {
        if let Err(win32_error) = (self.sink)(status) {
            if self.first_publish_error.is_none() {
                self.first_publish_error = Some(win32_error);
            }
            return Err(ScmError::StatusPublishFailed { state, win32_error });
        }
        Ok(())
    }

    fn run_actor(
        mut self,
        rx: mpsc::Receiver<PublisherCmd>,
        stop_requested: Arc<AtomicBool>,
    ) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                PublisherCmd::StartPending {
                    wait_hint_ms,
                    reply,
                } => {
                    let res = if self.stopped_published {
                        Err(ScmError::InvalidTransition(ScmTransitionError {
                            from: self.machine.state(),
                            attempted: ScmLifecycleState::StartPending,
                        }))
                    } else {
                        match self.machine.enter_start_pending(wait_hint_ms) {
                            Ok(status) => self.emit_locked(ScmLifecycleState::StartPending, status),
                            Err(e) => Err(ScmError::InvalidTransition(e)),
                        }
                    };
                    let _ = reply.send(res);
                }
                PublisherCmd::Running { reply } => {
                    let res = if self.stopped_published
                        || stop_requested.load(Ordering::SeqCst)
                        || self.machine.state() == ScmLifecycleState::StopPending
                        || self.machine.state() == ScmLifecycleState::Stopped
                    {
                        Err(ScmError::InvalidTransition(ScmTransitionError {
                            from: self.machine.state(),
                            attempted: ScmLifecycleState::Running,
                        }))
                    } else {
                        match self.machine.enter_running() {
                            Ok(status) => self.emit_locked(ScmLifecycleState::Running, status),
                            Err(e) => Err(ScmError::InvalidTransition(e)),
                        }
                    };
                    let _ = reply.send(res);
                }
                PublisherCmd::StopPendingSync {
                    wait_hint_ms,
                    reply,
                } => {
                    let res = if self.stopped_published
                        || self.machine.state() == ScmLifecycleState::Stopped
                    {
                        Err(ScmError::InvalidTransition(ScmTransitionError {
                            from: self.machine.state(),
                            attempted: ScmLifecycleState::StopPending,
                        }))
                    } else {
                        match self.machine.enter_stop_pending(wait_hint_ms) {
                            Ok(status) => self.emit_locked(ScmLifecycleState::StopPending, status),
                            Err(e) => Err(ScmError::InvalidTransition(e)),
                        }
                    };
                    let _ = reply.send(res);
                }
                PublisherCmd::StopPendingAsync { wait_hint_ms } => {
                    if !self.stopped_published && self.machine.state() != ScmLifecycleState::Stopped
                    {
                        if let Ok(status) = self.machine.enter_stop_pending(wait_hint_ms) {
                            let _ = self.emit_locked(ScmLifecycleState::StopPending, status);
                        }
                    }
                }
                PublisherCmd::Stopped {
                    win32_exit_code,
                    service_specific_exit_code,
                    reply,
                } => {
                    let res = if self.stopped_published
                        || self.machine.state() == ScmLifecycleState::Stopped
                    {
                        Ok(())
                    } else {
                        let status = self
                            .machine
                            .enter_stopped(win32_exit_code, service_specific_exit_code);
                        self.stopped_published = true;
                        self.emit_locked(ScmLifecycleState::Stopped, status)
                    };
                    let _ = reply.send(res);
                }
                PublisherCmd::Query { reply } => {
                    let _ = reply.send((
                        self.machine.state(),
                        self.machine.current_status(),
                        self.first_publish_error,
                    ));
                }
            }
        }
    }
}

/// Cross-platform coordination bridge shared between Windows SCM callbacks (`ServiceMain` /
/// `HandlerEx`), the Tokio IPC server (`SessionRefreshSignal` + `shutdown_tx`), and `GuardService`.
///
/// All `ScmStateMachine` transitions and `SetServiceStatus` emissions are executed exclusively by a
/// single dedicated publisher actor thread so:
/// 1) `HandlerEx` NEVER holds a publisher lock or synchronously invokes Win32 `SetServiceStatus` (R2-P1-03);
/// 2) Out-of-order states (e.g. `RUNNING` after `STOP_PENDING` or anything after `STOPPED`) are
///    structurally impossible (P1-02);
/// 3) `SetServiceStatus` publish errors propagate synchronously to callers like `report_running()`.
pub struct ScmRuntimeBridge {
    cmd_tx: Mutex<Option<mpsc::Sender<PublisherCmd>>>,
    actor_handle: Mutex<Option<JoinHandle<()>>>,
    service: OnceLock<Arc<GuardService>>,
    shutdown_tx: watch::Sender<bool>,
    stop_requested: Arc<AtomicBool>,
    stop_deadline: Mutex<Option<Instant>>,
    publish_timed_out: AtomicBool,
    timeouts: ScmPublishTimeouts,
    session_refresh: SessionRefreshSignal,
}

impl Drop for ScmRuntimeBridge {
    fn drop(&mut self) {
        if let Ok(mut tx) = self.cmd_tx.lock() {
            *tx = None;
        }
        // R3-P1-02: If a SetServiceStatus sink already timed out (hung Win32 SCM call), do NOT
        // block indefinitely waiting to join the stuck actor thread during drop/exit.
        if self.publish_timed_out.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut h) = self.actor_handle.lock() {
            if let Some(handle) = h.take() {
                let _ = handle.join();
            }
        }
    }
}

impl ScmRuntimeBridge {
    pub fn new(
        shutdown_tx: watch::Sender<bool>,
        session_refresh: SessionRefreshSignal,
        status_sink: StatusSink,
    ) -> Self {
        Self::with_fallible_sink(
            shutdown_tx,
            session_refresh,
            Box::new(move |status| {
                status_sink(status);
                Ok(())
            }),
        )
    }

    pub fn with_fallible_sink(
        shutdown_tx: watch::Sender<bool>,
        session_refresh: SessionRefreshSignal,
        status_sink: FallibleStatusSink,
    ) -> Self {
        Self::with_fallible_sink_and_timeouts(
            shutdown_tx,
            session_refresh,
            status_sink,
            ScmPublishTimeouts::default(),
        )
    }

    pub fn with_fallible_sink_and_timeouts(
        shutdown_tx: watch::Sender<bool>,
        session_refresh: SessionRefreshSignal,
        status_sink: FallibleStatusSink,
        timeouts: ScmPublishTimeouts,
    ) -> Self {
        let stop_requested = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let publisher = ScmStatusPublisher {
            machine: ScmStateMachine::new(),
            stopped_published: false,
            first_publish_error: None,
            sink: status_sink,
        };
        let actor_stop = Arc::clone(&stop_requested);
        let handle = std::thread::Builder::new()
            .name("scm-status-publisher".into())
            .spawn(move || publisher.run_actor(cmd_rx, actor_stop))
            .expect("failed spawning scm-status-publisher thread");

        Self {
            cmd_tx: Mutex::new(Some(cmd_tx)),
            actor_handle: Mutex::new(Some(handle)),
            service: OnceLock::new(),
            shutdown_tx,
            stop_requested,
            stop_deadline: Mutex::new(None),
            publish_timed_out: AtomicBool::new(false),
            timeouts,
            session_refresh,
        }
    }

    fn send_cmd(&self, cmd: PublisherCmd) -> Result<(), ScmError> {
        let tx_opt = self
            .cmd_tx
            .lock()
            .ok()
            .and_then(|g| g.as_ref().cloned());
        let Some(tx) = tx_opt else {
            return Err(ScmError::PublisherUnavailable);
        };
        tx.send(cmd).map_err(|_| ScmError::PublisherUnavailable)
    }

    fn ensure_stop_deadline(&self) -> Instant {
        if let Ok(mut slot) = self.stop_deadline.lock() {
            if let Some(deadline) = *slot {
                return deadline;
            }
            let deadline = Instant::now() + self.timeouts.total_stop_budget;
            *slot = Some(deadline);
            deadline
        } else {
            Instant::now() + self.timeouts.total_stop_budget
        }
    }

    pub fn stop_deadline(&self) -> Option<Instant> {
        self.stop_deadline.lock().ok().and_then(|g| *g)
    }

    pub fn remaining_stop_budget(&self) -> Duration {
        match self.stop_deadline() {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()),
            None => self.timeouts.total_stop_budget,
        }
    }

    pub fn has_publish_timed_out(&self) -> bool {
        self.publish_timed_out.load(Ordering::SeqCst)
    }

    fn recv_publish_ack(
        &self,
        rx: mpsc::Receiver<Result<(), ScmError>>,
        state: ScmLifecycleState,
        timeout: Duration,
    ) -> Result<(), ScmError> {
        if timeout.is_zero() {
            self.publish_timed_out.store(true, Ordering::SeqCst);
            return Err(ScmError::PublishTimeout {
                state,
                timeout: Duration::ZERO,
            });
        }
        match rx.recv_timeout(timeout) {
            Ok(inner) => inner,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.publish_timed_out.store(true, Ordering::SeqCst);
                Err(ScmError::PublishTimeout { state, timeout })
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ScmError::PublisherUnavailable),
        }
    }

    pub fn session_refresh_signal(&self) -> SessionRefreshSignal {
        self.session_refresh.clone()
    }

    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    fn query_snapshot(&self) -> (ScmLifecycleState, ScmStatusReport, Option<u32>) {
        let (reply, rx) = mpsc::sync_channel(1);
        if self.send_cmd(PublisherCmd::Query { reply }).is_ok() {
            if let Ok(snap) = rx.recv_timeout(self.timeouts.status_ack) {
                return snap;
            }
        }
        (
            ScmLifecycleState::Stopped,
            ScmStatusReport::default(),
            None,
        )
    }

    pub fn current_state(&self) -> ScmLifecycleState {
        self.query_snapshot().0
    }

    pub fn current_status(&self) -> ScmStatusReport {
        self.query_snapshot().1
    }

    pub fn first_publish_error(&self) -> Option<u32> {
        self.query_snapshot().2
    }

    /// Attach the initialized `GuardService`; if SCM already delivered STOP/SHUTDOWN during
    /// startup, latch `service.begin_shutdown()` immediately. Lock-free for `HandlerEx` reads.
    pub fn attach_service(&self, service: Arc<GuardService>) {
        let _ = self.service.set(service);
        if self.is_stop_requested() {
            if let Some(svc) = self.service.get() {
                svc.begin_shutdown();
            }
        }
    }

    /// Non-blocking shutdown trigger used when `HandlerEx` or a failed `report_running()`
    /// immediately aborts service lifecycle, anchors the unified STOP deadline, and wakes IPC.
    pub fn request_stop_and_signal_shutdown(&self) {
        let _ = self.ensure_stop_deadline();
        self.stop_requested.store(true, Ordering::SeqCst);
        let _ = self.send_cmd(PublisherCmd::StopPendingAsync {
            wait_hint_ms: DEFAULT_SCM_WAIT_HINT_MS,
        });
        if let Some(svc) = self.service.get() {
            svc.begin_shutdown();
        }
        let _ = self.shutdown_tx.send(true);
    }

    pub fn report_start_pending(&self, wait_hint_ms: u32) -> Result<(), ScmError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(PublisherCmd::StartPending {
            wait_hint_ms,
            reply,
        })?;
        self.recv_publish_ack(rx, ScmLifecycleState::StartPending, self.timeouts.status_ack)
    }

    pub fn report_running(&self) -> Result<(), ScmError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(PublisherCmd::Running { reply })?;
        let timeout = match self.stop_deadline() {
            Some(deadline) => deadline
                .saturating_duration_since(Instant::now())
                .min(self.timeouts.status_ack),
            None => self.timeouts.status_ack,
        };
        self.recv_publish_ack(rx, ScmLifecycleState::Running, timeout)
    }

    pub fn report_stop_pending(&self, wait_hint_ms: u32) -> Result<(), ScmError> {
        let deadline = self.ensure_stop_deadline();
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(PublisherCmd::StopPendingSync {
            wait_hint_ms,
            reply,
        })?;
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(self.timeouts.stop_pending_ack);
        self.recv_publish_ack(rx, ScmLifecycleState::StopPending, timeout)
    }

    pub fn report_stopped(
        &self,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
    ) -> Result<(), ScmError> {
        let deadline = self.ensure_stop_deadline();
        let (reply, rx) = mpsc::sync_channel(1);
        self.send_cmd(PublisherCmd::Stopped {
            win32_exit_code,
            service_specific_exit_code,
            reply,
        })?;
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(self.timeouts.stopped_ack);
        self.recv_publish_ack(rx, ScmLifecycleState::Stopped, timeout)
    }

    /// Handle an SCM control event (`SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_SHUTDOWN`,
    /// `SERVICE_CONTROL_INTERROGATE`, `SERVICE_CONTROL_SESSIONCHANGE`), returning the Win32
    /// `HandlerEx` status code (`NO_ERROR` or `ERROR_CALL_NOT_IMPLEMENTED`).
    pub fn handle_control(&self, control: u32, event_type: u32) -> u32 {
        self.handle_control_with_session(control, event_type, None)
    }

    /// Handle an SCM control event along with the parsed `WTSSESSION_NOTIFICATION.dwSessionId`.
    ///
    /// Never holds the publisher lock or invokes Win32 `SetServiceStatus` synchronously inside
    /// `HandlerEx`; posts state/control intents non-blockingly and returns immediately (R2-P1-03).
    pub fn handle_control_with_session(
        &self,
        control: u32,
        event_type: u32,
        wts_session_id: Option<u32>,
    ) -> u32 {
        let (action, return_code) = classify_scm_control(control, event_type);
        match action {
            ScmControlAction::Stop { reason: _ } => {
                self.request_stop_and_signal_shutdown();
            }
            ScmControlAction::Interrogate => {
                // Microsoft HandlerEx contract & P1-02: return NO_ERROR without calling `SetServiceStatus`.
            }
            ScmControlAction::SessionRefresh { event, .. } => {
                let kind = match event {
                    WtsSessionEvent::ConsoleConnect => SessionChangeKind::ConsoleConnect,
                    WtsSessionEvent::ConsoleDisconnect => SessionChangeKind::ConsoleDisconnect,
                    WtsSessionEvent::SessionLogon => SessionChangeKind::SessionLogon,
                    WtsSessionEvent::SessionLogoff => SessionChangeKind::SessionLogoff,
                };
                self.session_refresh.notify_session_change(SessionChangeNotice {
                    kind,
                    wts_session_id,
                });
            }
            ScmControlAction::IgnoreSessionEvent(_) | ScmControlAction::Unsupported(_) => {}
        }
        return_code
    }
}

#[cfg(windows)]
mod win32_scm {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::{Arc, Mutex, OnceLock};

    use tokio::sync::watch;

    use super::{
        ScmRuntimeBridge, ScmStatusReport, DEFAULT_SCM_WAIT_HINT_MS,
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
        ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_CONTROL_SESSIONCHANGE,
        SERVICE_EXIT_CODE_INIT_FAILED, WINDOWS_SERVICE_NAME,
    };
    use crate::error::ServiceError;
    use crate::ipc::SessionRefreshSignal;

    const ERROR_INVALID_HANDLE: u32 = 6;

    type ServiceMainFn =
        unsafe extern "system" fn(dw_num_services_args: u32, lp_service_arg_vectors: *mut *mut u16);
    type HandlerExFn = unsafe extern "system" fn(
        dw_control: u32,
        dw_event_type: u32,
        lp_event_data: *mut c_void,
        lp_context: *mut c_void,
    ) -> u32;

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *mut u16,
        lp_service_proc: Option<ServiceMainFn>,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WtsSessionNotification {
        cb_size: u32,
        dw_session_id: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            lp_service_name: *const u16,
            lp_handler_proc: Option<HandlerExFn>,
            lp_context: *mut c_void,
        ) -> *mut c_void;
        fn SetServiceStatus(
            h_service_status: *mut c_void,
            lp_service_status: *const ScmStatusReport,
        ) -> i32;
    }

    type LaunchCallback =
        Box<dyn FnOnce(Arc<ScmRuntimeBridge>, watch::Receiver<bool>) -> (u32, u32) + Send>;

    type SharedResultCell = Arc<Mutex<Option<Result<(u32, u32), ServiceError>>>>;

    struct PendingLaunch {
        callback: LaunchCallback,
        result_cell: SharedResultCell,
    }

    static PENDING_LAUNCH: OnceLock<Mutex<Option<PendingLaunch>>> = OnceLock::new();
    static ACTIVE_BRIDGE: OnceLock<Mutex<Option<Arc<ScmRuntimeBridge>>>> = OnceLock::new();
    static ACTIVE_RESULT_CELL: OnceLock<Mutex<Option<SharedResultCell>>> = OnceLock::new();

    fn pending_launch_slot() -> &'static Mutex<Option<PendingLaunch>> {
        PENDING_LAUNCH.get_or_init(|| Mutex::new(None))
    }

    fn active_bridge_slot() -> &'static Mutex<Option<Arc<ScmRuntimeBridge>>> {
        ACTIVE_BRIDGE.get_or_init(|| Mutex::new(None))
    }

    fn active_result_slot() -> &'static Mutex<Option<SharedResultCell>> {
        ACTIVE_RESULT_CELL.get_or_init(|| Mutex::new(None))
    }

    fn record_result(cell: Option<&SharedResultCell>, result: Result<(u32, u32), ServiceError>) {
        if let Some(cell) = cell {
            if let Ok(mut g) = cell.lock() {
                if g.is_none() {
                    *g = Some(result);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_win32_service_status(
        status_handle: *mut c_void,
        status: ScmStatusReport,
    ) -> Result<(), u32> {
        if status_handle.is_null() {
            return Err(ERROR_INVALID_HANDLE);
        }
        let ok = unsafe { SetServiceStatus(status_handle, &status) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(if code == 0 { 1 } else { code });
        }
        Ok(())
    }

    unsafe fn parse_wts_session_id(dw_control: u32, lp_event_data: *mut c_void) -> Option<u32> {
        if dw_control != SERVICE_CONTROL_SESSIONCHANGE || lp_event_data.is_null() {
            return None;
        }
        let notif = ptr::read_unaligned(lp_event_data.cast::<WtsSessionNotification>());
        if (notif.cb_size as usize) < std::mem::size_of::<WtsSessionNotification>() {
            return None;
        }
        Some(notif.dw_session_id)
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        dw_event_type: u32,
        lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let wts_session_id = parse_wts_session_id(dw_control, lp_event_data);
            let bridge_opt = active_bridge_slot()
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(Arc::clone));
            match bridge_opt {
                Some(bridge) => {
                    bridge.handle_control_with_session(dw_control, dw_event_type, wts_session_id)
                }
                None => ERROR_CALL_NOT_IMPLEMENTED,
            }
        }));
        res.unwrap_or(ERROR_CALL_NOT_IMPLEMENTED)
    }

    fn service_main_inner(fallback_cell: Option<&SharedResultCell>) {
        let launch_opt = pending_launch_slot()
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let result_cell = launch_opt
            .as_ref()
            .map(|p| Arc::clone(&p.result_cell))
            .or_else(|| fallback_cell.cloned());

        let wide_name = to_wide_null(WINDOWS_SERVICE_NAME);
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                wide_name.as_ptr(),
                Some(service_ctrl_handler),
                ptr::null_mut(),
            )
        };
        if status_handle.is_null() {
            let err_code = unsafe { GetLastError() };
            tracing::error!(
                win32_error = err_code,
                "RegisterServiceCtrlHandlerExW failed"
            );
            record_result(
                result_cell.as_ref(),
                Err(ServiceError::Internal(format!(
                    "RegisterServiceCtrlHandlerExW failed (win32 error {err_code})"
                ))),
            );
            return;
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let session_refresh = SessionRefreshSignal::new();
        let status_addr = status_handle as usize;
        let bridge = Arc::new(ScmRuntimeBridge::with_fallible_sink(
            shutdown_tx,
            session_refresh,
            Box::new(move |status| {
                set_win32_service_status(status_addr as *mut c_void, status)
            }),
        ));

        if let Ok(mut slot) = active_bridge_slot().lock() {
            *slot = Some(Arc::clone(&bridge));
        }

        if let Err(start_err) = bridge.report_start_pending(DEFAULT_SCM_WAIT_HINT_MS) {
            tracing::error!(
                error = %start_err,
                "SetServiceStatus(SERVICE_START_PENDING) failed"
            );
            if !bridge.has_publish_timed_out() {
                let _ = bridge.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
            }
            let _ = bridge.report_stopped(
                ERROR_SERVICE_SPECIFIC_ERROR,
                SERVICE_EXIT_CODE_INIT_FAILED,
            );
            if let Ok(mut slot) = active_bridge_slot().lock() {
                *slot = None;
            }
            record_result(
                result_cell.as_ref(),
                Err(ServiceError::Internal(format!(
                    "SetServiceStatus(SERVICE_START_PENDING) failed ({start_err})"
                ))),
            );
            return;
        }

        let mut panicked_in_runner = false;
        let (win32_exit, specific_exit) = match launch_opt {
            Some(pending) => {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (pending.callback)(Arc::clone(&bridge), shutdown_rx)
                }));
                match outcome {
                    Ok(codes) => codes,
                    Err(_) => {
                        panicked_in_runner = true;
                        tracing::error!("panic inside Windows ServiceMain daemon runner");
                        (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED)
                    }
                }
            }
            None => {
                tracing::error!("Windows ServiceMain started without a registered launch callback");
                (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED)
            }
        };

        if !bridge.has_publish_timed_out() && bridge.stop_deadline().is_none() {
            let _ = bridge.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
        }
        let stopped_res = bridge.report_stopped(win32_exit, specific_exit);

        if let Ok(mut slot) = active_bridge_slot().lock() {
            *slot = None;
        }

        if let Err(ref stop_err) = stopped_res {
            tracing::error!(
                error = %stop_err,
                "SetServiceStatus(SERVICE_STOPPED) failed or timed out during shutdown"
            );
            if win32_exit == 0 && specific_exit == 0 {
                record_result(
                    result_cell.as_ref(),
                    Err(ServiceError::Internal(format!(
                        "SetServiceStatus(SERVICE_STOPPED) failed or timed out ({stop_err})"
                    ))),
                );
                return;
            }
        }

        if !bridge.has_publish_timed_out() {
            if let Some(status_err) = bridge.first_publish_error() {
                tracing::error!(
                    win32_error = status_err,
                    "SetServiceStatus failed during Windows SCM lifecycle"
                );
                if win32_exit == 0 && specific_exit == 0 {
                    record_result(
                        result_cell.as_ref(),
                        Err(ServiceError::Internal(format!(
                            "SetServiceStatus failed during Windows SCM lifecycle (win32 error {status_err})"
                        ))),
                    );
                    return;
                }
            }
        }

        if panicked_in_runner && win32_exit == 0 && specific_exit == 0 {
            record_result(
                result_cell.as_ref(),
                Err(ServiceError::Internal(
                    "panic inside Windows ServiceMain daemon runner".into(),
                )),
            );
        } else {
            record_result(result_cell.as_ref(), Ok((win32_exit, specific_exit)));
        }
    }

    unsafe extern "system" fn service_main(
        _dw_num_services_args: u32,
        _lp_service_arg_vectors: *mut *mut u16,
    ) {
        let fallback_cell = active_result_slot()
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            service_main_inner(fallback_cell.as_ref());
        }));
        if outcome.is_err() {
            if let Ok(mut slot) = active_bridge_slot().lock() {
                if let Some(ref bridge) = *slot {
                    if !bridge.has_publish_timed_out() {
                        let _ = bridge.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
                    }
                    let _ = bridge.report_stopped(
                        ERROR_SERVICE_SPECIFIC_ERROR,
                        SERVICE_EXIT_CODE_INIT_FAILED,
                    );
                }
                *slot = None;
            }
            if let Ok(mut pending_slot) = pending_launch_slot().lock() {
                *pending_slot = None;
            }
            record_result(
                fallback_cell.as_ref(),
                Err(ServiceError::Internal(
                    "unhandled panic inside Windows ServiceMain".into(),
                )),
            );
        }
    }

    /// Connect to the Windows Service Control Manager (`StartServiceCtrlDispatcherW`) and run
    /// the daemon until SCM signals `SERVICE_CONTROL_STOP` or `SERVICE_CONTROL_SHUTDOWN`.
    pub fn run_windows_service<F>(launch: F) -> Result<(u32, u32), ServiceError>
    where
        F: FnOnce(Arc<ScmRuntimeBridge>, watch::Receiver<bool>) -> (u32, u32) + Send + 'static,
    {
        let result_cell: SharedResultCell = Arc::new(Mutex::new(None));

        {
            let mut slot = pending_launch_slot()
                .lock()
                .map_err(|_| ServiceError::Internal("SCM launch mutex poisoned".into()))?;
            if slot.is_some() {
                return Err(ServiceError::Internal(
                    "Windows SCM dispatcher may only be started once per process".into(),
                ));
            }
            if let Ok(mut res_slot) = active_result_slot().lock() {
                *res_slot = Some(Arc::clone(&result_cell));
            }
            *slot = Some(PendingLaunch {
                callback: Box::new(launch),
                result_cell: Arc::clone(&result_cell),
            });
        }

        let mut wide_name = to_wide_null(WINDOWS_SERVICE_NAME);
        let table = [
            ServiceTableEntryW {
                lp_service_name: wide_name.as_mut_ptr(),
                lp_service_proc: Some(service_main),
            },
            ServiceTableEntryW {
                lp_service_name: ptr::null_mut(),
                lp_service_proc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if let Ok(mut pending_slot) = pending_launch_slot().lock() {
            *pending_slot = None;
        }
        if let Ok(mut res_slot) = active_result_slot().lock() {
            *res_slot = None;
        }

        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
                return Err(ServiceError::Internal(
                    "StartServiceCtrlDispatcherW failed (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT): `--service` must be launched by Windows Service Control Manager (SCM); omit `--service` for foreground mode".into(),
                ));
            }
            return Err(ServiceError::Internal(format!(
                "StartServiceCtrlDispatcherW failed: {err}"
            )));
        }

        let recorded = result_cell
            .lock()
            .map_err(|_| ServiceError::Internal("SCM result mutex poisoned".into()))?
            .take();
        match recorded {
            Some(Ok(codes)) => Ok(codes),
            Some(Err(err)) => Err(err),
            None => Err(ServiceError::Internal(
                "Windows ServiceMain exited without recording an execution result".into(),
            )),
        }
    }
}

#[cfg(windows)]
pub use win32_scm::run_windows_service;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::sync::watch;

    use super::*;

    #[test]
    fn scm_state_machine_transitions_and_exit_codes() {
        let mut sm = ScmStateMachine::new();
        assert_eq!(sm.state(), ScmLifecycleState::Uninitialized);

        // Cannot jump straight to Running or StopPending from Uninitialized.
        assert!(sm.enter_running().is_err());
        assert!(sm.enter_stop_pending(1000).is_err());

        let start = sm
            .enter_start_pending(15_000)
            .expect("Uninitialized -> StartPending must succeed");
        assert_eq!(start.dw_current_state, SERVICE_START_PENDING);
        assert_eq!(start.dw_controls_accepted, 0);
        assert_eq!(start.dw_check_point, 1);
        assert_eq!(start.dw_wait_hint, 15_000);

        let start2 = sm.advance_start_pending(15_000).unwrap();
        assert_eq!(start2.dw_check_point, 2);

        let running = sm
            .enter_running()
            .expect("StartPending -> Running must succeed");
        assert_eq!(running.dw_current_state, SERVICE_RUNNING);
        assert_eq!(
            running.dw_controls_accepted,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
        );
        assert_eq!(running.dw_check_point, 0);

        let stop_pending = sm
            .enter_stop_pending(15_000)
            .expect("Running -> StopPending must succeed");
        assert_eq!(stop_pending.dw_current_state, SERVICE_STOP_PENDING);
        assert_eq!(stop_pending.dw_controls_accepted, 0);
        assert_eq!(stop_pending.dw_check_point, 1);

        // Repeated StopPending bumps checkpoint cleanly; cannot go back to Running.
        let stop_pending2 = sm.enter_stop_pending(15_000).unwrap();
        assert_eq!(stop_pending2.dw_check_point, 2);
        assert!(sm.enter_running().is_err());

        // Non-zero service-specific exit code auto-sets ERROR_SERVICE_SPECIFIC_ERROR.
        let stopped = sm.enter_stopped(NO_ERROR, SERVICE_EXIT_CODE_STOP_UNCONFIRMED);
        assert_eq!(stopped.dw_current_state, SERVICE_STOPPED);
        assert_eq!(stopped.dw_controls_accepted, 0);
        assert_eq!(stopped.dw_win32_exit_code, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_eq!(
            stopped.dw_service_specific_exit_code,
            SERVICE_EXIT_CODE_STOP_UNCONFIRMED
        );

        // Clean shutdown reports (0, 0).
        assert_eq!(compute_stopped_exit_codes(true, true, true), (NO_ERROR, 0));
        assert_eq!(
            compute_stopped_exit_codes(false, true, true),
            (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED)
        );
        assert_eq!(
            compute_stopped_exit_codes(true, true, false),
            (
                ERROR_SERVICE_SPECIFIC_ERROR,
                SERVICE_EXIT_CODE_STOP_UNCONFIRMED
            )
        );
        assert_eq!(
            compute_stopped_exit_codes(true, false, true),
            (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_IPC_FAILED)
        );
    }

    #[test]
    fn scm_control_classification_maps_stop_shutdown_interrogate_and_wts_events() {
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_STOP, 0),
            (
                ScmControlAction::Stop {
                    reason: "SERVICE_CONTROL_STOP"
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SHUTDOWN, 0),
            (
                ScmControlAction::Stop {
                    reason: "SERVICE_CONTROL_SHUTDOWN"
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_INTERROGATE, 0),
            (ScmControlAction::Interrogate, NO_ERROR)
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SESSIONCHANGE, WTS_CONSOLE_CONNECT),
            (
                ScmControlAction::SessionRefresh {
                    event: WtsSessionEvent::ConsoleConnect,
                    force_epoch_bump: false
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SESSIONCHANGE, WTS_CONSOLE_DISCONNECT),
            (
                ScmControlAction::SessionRefresh {
                    event: WtsSessionEvent::ConsoleDisconnect,
                    force_epoch_bump: true
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SESSIONCHANGE, WTS_SESSION_LOGON),
            (
                ScmControlAction::SessionRefresh {
                    event: WtsSessionEvent::SessionLogon,
                    force_epoch_bump: false
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SESSIONCHANGE, WTS_SESSION_LOGOFF),
            (
                ScmControlAction::SessionRefresh {
                    event: WtsSessionEvent::SessionLogoff,
                    force_epoch_bump: true
                },
                NO_ERROR
            )
        );
        assert_eq!(
            classify_scm_control(SERVICE_CONTROL_SESSIONCHANGE, 0x7),
            (ScmControlAction::IgnoreSessionEvent(0x7), NO_ERROR)
        );
        assert_eq!(
            classify_scm_control(0xFF, 0),
            (ScmControlAction::Unsupported(0xFF), ERROR_CALL_NOT_IMPLEMENTED)
        );
    }

    #[tokio::test]
    async fn scm_bridge_dispatches_wts_session_change_immediately_and_handles_stop() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let session_refresh = SessionRefreshSignal::new();
        let recorded = Arc::new(Mutex::new(Vec::<ScmStatusReport>::new()));
        let recorded_clone = Arc::clone(&recorded);

        let bridge = Arc::new(ScmRuntimeBridge::new(
            shutdown_tx,
            session_refresh.clone(),
            Box::new(move |status| {
                recorded_clone.lock().unwrap().push(status);
            }),
        ));

        bridge.report_start_pending(15_000).unwrap();
        bridge.report_running().unwrap();
        assert_eq!(bridge.current_state(), ScmLifecycleState::Running);

        // Simulate real-time WTS_CONSOLE_CONNECT, WTS_SESSION_LOGON, WTS_CONSOLE_DISCONNECT, WTS_SESSION_LOGOFF.
        // Each MUST wake the async watcher immediately (< 200ms) rather than waiting for a 2s poll!
        let (epoch_tx, mut epoch_rx) = watch::channel((0u64, false));
        let watcher_refresh = session_refresh.clone();
        let mut watcher_shutdown = shutdown_rx.clone();
        let watcher = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watcher_shutdown.changed() => {
                        if *watcher_shutdown.borrow() {
                            break;
                        }
                    }
                    force_bump = watcher_refresh.wait_for_refresh() => {
                        let (prev_epoch, _) = *epoch_tx.borrow();
                        let _ = epoch_tx.send((prev_epoch + 1, force_bump));
                    }
                }
            }
        });

        for (event_code, expected_epoch, expected_force) in [
            (WTS_CONSOLE_CONNECT, 1u64, false),
            (WTS_SESSION_LOGON, 2u64, false),
            (WTS_CONSOLE_DISCONNECT, 3u64, true),
            (WTS_SESSION_LOGOFF, 4u64, true),
        ] {
            let rc = bridge.handle_control(SERVICE_CONTROL_SESSIONCHANGE, event_code);
            assert_eq!(rc, NO_ERROR);
            tokio::time::timeout(Duration::from_millis(250), epoch_rx.changed())
                .await
                .expect("WTS session event must wake epoch refresh immediately without 2s poll")
                .unwrap();
            assert_eq!(*epoch_rx.borrow(), (expected_epoch, expected_force));
        }
        assert_eq!(session_refresh.trigger_count(), 4);

        // Interrogate preserves Running and returns NO_ERROR WITHOUT emitting SetServiceStatus (P1-02).
        assert_eq!(
            bridge.handle_control(SERVICE_CONTROL_INTERROGATE, 0),
            NO_ERROR
        );

        // Exact dwSessionId from SESSIONCHANGE is preserved in queued SessionChangeNotice (P1-01).
        assert_eq!(
            bridge.handle_control_with_session(
                SERVICE_CONTROL_SESSIONCHANGE,
                WTS_CONSOLE_DISCONNECT,
                Some(42),
            ),
            NO_ERROR
        );
        let notices = session_refresh.drain_notices();
        assert_eq!(
            notices.last().copied(),
            Some(SessionChangeNotice {
                kind: SessionChangeKind::ConsoleDisconnect,
                wts_session_id: Some(42),
            })
        );

        // Unknown control code returns ERROR_CALL_NOT_IMPLEMENTED.
        assert_eq!(
            bridge.handle_control(0x77, 0),
            ERROR_CALL_NOT_IMPLEMENTED
        );

        // SERVICE_CONTROL_STOP transitions immediately to StopPending and wakes shutdown_rx.
        assert_eq!(bridge.handle_control(SERVICE_CONTROL_STOP, 0), NO_ERROR);
        assert!(bridge.is_stop_requested());
        assert_eq!(bridge.current_state(), ScmLifecycleState::StopPending);
        tokio::time::timeout(Duration::from_millis(250), shutdown_rx.changed())
            .await
            .expect("STOP must notify shutdown_rx immediately")
            .unwrap();
        assert!(*shutdown_rx.borrow());

        watcher.await.unwrap();
        bridge.report_stopped(NO_ERROR, 0).unwrap();
        assert_eq!(bridge.current_state(), ScmLifecycleState::Stopped);

        // No further state changes may publish after SERVICE_STOPPED.
        assert!(bridge.report_running().is_err());
        assert!(bridge.report_stop_pending(1000).is_err());
        bridge
            .report_stopped(ERROR_SERVICE_SPECIFIC_ERROR, 9)
            .unwrap();

        let statuses = recorded.lock().unwrap();
        assert_eq!(
            statuses
                .iter()
                .map(|s| s.dw_current_state)
                .collect::<Vec<_>>(),
            vec![
                SERVICE_START_PENDING,
                SERVICE_RUNNING,
                SERVICE_STOP_PENDING,
                SERVICE_STOPPED
            ]
        );
        assert_eq!(statuses.last().unwrap().dw_win32_exit_code, NO_ERROR);
    }

    #[test]
    fn p1_02_concurrent_stop_interrogate_running_reports_strictly_serialized_2_4_3_1() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let session_refresh = SessionRefreshSignal::new();
        let states = Arc::new(Mutex::new(Vec::<u32>::new()));
        let states_sink = Arc::clone(&states);

        let bridge = Arc::new(ScmRuntimeBridge::with_fallible_sink(
            shutdown_tx,
            session_refresh,
            Box::new(move |status| {
                // Inject brief yield inside sink so any unlocked transition/publish race would interleave!
                std::thread::yield_now();
                states_sink.lock().unwrap().push(status.dw_current_state);
                Ok(())
            }),
        ));

        bridge.report_start_pending(DEFAULT_SCM_WAIT_HINT_MS).unwrap();
        bridge.report_running().unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();

        {
            let b = Arc::clone(&bridge);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                for _ in 0..8 {
                    let _ = b.report_running();
                }
            }));
        }
        {
            let b = Arc::clone(&bridge);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                for _ in 0..16 {
                    assert_eq!(b.handle_control(SERVICE_CONTROL_INTERROGATE, 0), NO_ERROR);
                }
            }));
        }
        {
            let b = Arc::clone(&bridge);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                assert_eq!(b.handle_control(SERVICE_CONTROL_STOP, 0), NO_ERROR);
            }));
        }
        {
            let b = Arc::clone(&bridge);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                while !b.is_stop_requested() {
                    std::thread::yield_now();
                }
                let _ = b.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
                let _ = b.report_stopped(NO_ERROR, 0);
                // Any subsequent emissions must be dropped silently after STOPPED.
                let _ = b.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
                let _ = b.report_stopped(ERROR_SERVICE_SPECIFIC_ERROR, 7);
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let seq = states.lock().unwrap().clone();
        assert_eq!(seq.first().copied(), Some(SERVICE_START_PENDING));
        assert_eq!(seq.get(1).copied(), Some(SERVICE_RUNNING));
        assert_eq!(seq.last().copied(), Some(SERVICE_STOPPED));
        // Every STOP_PENDING must appear strictly before the single final STOPPED, and RUNNING
        // can NEVER appear after STOP_PENDING or STOPPED.
        let stop_idx = seq
            .iter()
            .position(|&s| s == SERVICE_STOPPED)
            .expect("STOPPED missing");
        assert_eq!(stop_idx, seq.len() - 1);
        for &s in &seq[2..stop_idx] {
            assert_eq!(s, SERVICE_STOP_PENDING);
        }
    }

    #[tokio::test]
    async fn r2_p1_03_report_running_sink_failure_returns_err_immediately_and_handlerex_is_nonblocking() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let session_refresh = SessionRefreshSignal::new();
        let events = Arc::new(Mutex::new(Vec::<u32>::new()));
        let events_sink = Arc::clone(&events);

        // Hold sink blocked briefly during STOP_PENDING from another trigger? Here test sink error
        // propagation on RUNNING immediately, plus HandlerEx returning promptly even while sink sleeps!
        let slow_or_fail_sink = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::clone(&slow_or_fail_sink);
        let bridge = Arc::new(ScmRuntimeBridge::with_fallible_sink(
            shutdown_tx,
            session_refresh,
            Box::new(move |status| {
                events_sink.lock().unwrap().push(status.dw_current_state);
                if status.dw_current_state == SERVICE_RUNNING && fail_flag.load(Ordering::SeqCst) {
                    return Err(1359);
                }
                if status.dw_current_state == SERVICE_STOP_PENDING {
                    std::thread::sleep(Duration::from_millis(80));
                }
                Ok(())
            }),
        ));

        bridge.report_start_pending(DEFAULT_SCM_WAIT_HINT_MS).unwrap();
        slow_or_fail_sink.store(true, Ordering::SeqCst);

        // 1. report_running() MUST return Err(ScmError::StatusPublishFailed) immediately, NOT Ok(())!
        let err = bridge
            .report_running()
            .expect_err("failed SetServiceStatus(SERVICE_RUNNING) must propagate synchronously");
        assert_eq!(
            err,
            ScmError::StatusPublishFailed {
                state: ScmLifecycleState::Running,
                win32_error: 1359,
            }
        );
        assert_eq!(bridge.first_publish_error(), Some(1359));

        // 2. Immediately trigger shutdown + Verify HandlerEx does NOT block on slow sink (80ms)
        let started = std::time::Instant::now();
        assert_eq!(bridge.handle_control(SERVICE_CONTROL_STOP, 0), NO_ERROR);
        assert!(
            started.elapsed() < Duration::from_millis(40),
            "HandlerEx must return immediately without synchronously calling SetServiceStatus ({:?})",
            started.elapsed()
        );
        assert!(bridge.is_stop_requested());
        tokio::time::timeout(Duration::from_millis(150), shutdown_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*shutdown_rx.borrow());

        bridge.report_stopped(ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED)
            .unwrap();
        assert_eq!(bridge.current_state(), ScmLifecycleState::Stopped);
        let seq = events.lock().unwrap().clone();
        assert_eq!(seq.last().copied(), Some(SERVICE_STOPPED));
    }

    #[test]
    fn r3_p1_02_blocked_status_sink_returns_publish_timeout_across_running_stop_pending_and_stopped()
    {
        use std::sync::Condvar;

        // 1. Test `report_running()` returning Err(PublishTimeout) within bounded status_ack budget.
        let gate_running = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_running_sink = Arc::clone(&gate_running);
        let (tx1, _rx1) = watch::channel(false);
        let bridge_run = ScmRuntimeBridge::with_fallible_sink_and_timeouts(
            tx1,
            SessionRefreshSignal::new(),
            Box::new(move |status| {
                if status.dw_current_state == SERVICE_RUNNING {
                    let (lk, cv) = &*gate_running_sink;
                    let mut released = lk.lock().unwrap();
                    while !*released {
                        released = cv.wait(released).unwrap();
                    }
                }
                Ok(())
            }),
            ScmPublishTimeouts {
                status_ack: Duration::from_millis(60),
                stop_pending_ack: Duration::from_millis(40),
                stopped_ack: Duration::from_millis(40),
                total_stop_budget: Duration::from_millis(160),
            },
        );
        bridge_run
            .report_start_pending(DEFAULT_SCM_WAIT_HINT_MS)
            .unwrap();
        let t_run = Instant::now();
        let err_run = bridge_run
            .report_running()
            .expect_err("blocked sink on RUNNING must return PublishTimeout");
        assert!(matches!(
            err_run,
            ScmError::PublishTimeout {
                state: ScmLifecycleState::Running,
                ..
            }
        ));
        assert!(
            t_run.elapsed() < Duration::from_millis(300),
            "report_running blocked too long: {:?}",
            t_run.elapsed()
        );
        assert!(bridge_run.has_publish_timed_out());
        {
            let (lk, cv) = &*gate_running;
            *lk.lock().unwrap() = true;
            cv.notify_all();
        }
        drop(bridge_run);

        // 2. Test unified STOP deadline covering `report_stop_pending()` and `report_stopped()`!
        let gate_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_stop_sink = Arc::clone(&gate_stop);
        let (tx2, _rx2) = watch::channel(false);
        let timeouts = ScmPublishTimeouts {
            status_ack: Duration::from_millis(120),
            stop_pending_ack: Duration::from_millis(50),
            stopped_ack: Duration::from_millis(50),
            total_stop_budget: Duration::from_millis(180),
        };
        let bridge_stop = ScmRuntimeBridge::with_fallible_sink_and_timeouts(
            tx2,
            SessionRefreshSignal::new(),
            Box::new(move |status| {
                if status.dw_current_state == SERVICE_STOP_PENDING
                    || status.dw_current_state == SERVICE_STOPPED
                {
                    let (lk, cv) = &*gate_stop_sink;
                    let mut released = lk.lock().unwrap();
                    while !*released {
                        released = cv.wait(released).unwrap();
                    }
                }
                Ok(())
            }),
            timeouts,
        );
        bridge_stop
            .report_start_pending(DEFAULT_SCM_WAIT_HINT_MS)
            .unwrap();
        bridge_stop.report_running().unwrap();

        let stop_started = Instant::now();
        assert_eq!(bridge_stop.handle_control(SERVICE_CONTROL_STOP, 0), NO_ERROR);
        assert!(
            stop_started.elapsed() < Duration::from_millis(30),
            "HandlerEx must remain non-blocking even when STOP_PENDING sink will block"
        );
        assert!(bridge_stop.stop_deadline().is_some());

        // `report_stop_pending()` must fail closed with PublishTimeout within stop_pending_ack.
        let err_pending = bridge_stop
            .report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS)
            .expect_err("blocked STOP_PENDING publish must return PublishTimeout");
        assert!(matches!(
            err_pending,
            ScmError::PublishTimeout {
                state: ScmLifecycleState::StopPending,
                ..
            }
        ));

        // `report_stopped()` must also return PublishTimeout within unified total_stop_budget!
        let err_stopped = bridge_stop
            .report_stopped(NO_ERROR, 0)
            .expect_err("blocked STOPPED publish must return PublishTimeout");
        assert!(matches!(
            err_stopped,
            ScmError::PublishTimeout {
                state: ScmLifecycleState::Stopped,
                ..
            }
        ));
        assert!(
            stop_started.elapsed() < Duration::from_millis(400),
            "unified STOP deadline exceeded budget: {:?}",
            stop_started.elapsed()
        );
        assert!(bridge_stop.has_publish_timed_out());
        {
            let (lk, cv) = &*gate_stop;
            *lk.lock().unwrap() = true;
            cv.notify_all();
        }
        drop(bridge_stop);
    }
}
