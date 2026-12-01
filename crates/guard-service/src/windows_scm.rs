use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::ipc::SessionRefreshSignal;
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

type StatusSink = Box<dyn Fn(ScmStatusReport) + Send + Sync>;

/// Cross-platform coordination bridge shared between Windows SCM callbacks (`ServiceMain` /
/// `HandlerEx`), the Tokio IPC server (`SessionRefreshSignal` + `shutdown_tx`), and `GuardService`.
pub struct ScmRuntimeBridge {
    state_machine: Mutex<ScmStateMachine>,
    service: Mutex<Option<Arc<GuardService>>>,
    shutdown_tx: watch::Sender<bool>,
    stop_requested: AtomicBool,
    session_refresh: SessionRefreshSignal,
    status_sink: StatusSink,
}

impl ScmRuntimeBridge {
    pub fn new(
        shutdown_tx: watch::Sender<bool>,
        session_refresh: SessionRefreshSignal,
        status_sink: StatusSink,
    ) -> Self {
        Self {
            state_machine: Mutex::new(ScmStateMachine::new()),
            service: Mutex::new(None),
            shutdown_tx,
            stop_requested: AtomicBool::new(false),
            session_refresh,
            status_sink,
        }
    }

    pub fn session_refresh_signal(&self) -> SessionRefreshSignal {
        self.session_refresh.clone()
    }

    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    pub fn current_state(&self) -> ScmLifecycleState {
        self.state_machine
            .lock()
            .expect("SCM state machine mutex poisoned")
            .state()
    }

    pub fn current_status(&self) -> ScmStatusReport {
        self.state_machine
            .lock()
            .expect("SCM state machine mutex poisoned")
            .current_status()
    }

    /// Attach the initialized `GuardService`; if SCM already delivered STOP/SHUTDOWN during
    /// startup, latch `service.begin_shutdown()` immediately.
    pub fn attach_service(&self, service: Arc<GuardService>) {
        if self.is_stop_requested() {
            service.begin_shutdown();
        }
        let mut guard = self.service.lock().expect("SCM service mutex poisoned");
        *guard = Some(service);
    }

    pub fn report_start_pending(&self, wait_hint_ms: u32) -> Result<(), ScmTransitionError> {
        let status = {
            let mut sm = self
                .state_machine
                .lock()
                .expect("SCM state machine mutex poisoned");
            sm.enter_start_pending(wait_hint_ms)?
        };
        (self.status_sink)(status);
        Ok(())
    }

    pub fn report_running(&self) -> Result<(), ScmTransitionError> {
        let status = {
            let mut sm = self
                .state_machine
                .lock()
                .expect("SCM state machine mutex poisoned");
            if sm.state() == ScmLifecycleState::StopPending
                || sm.state() == ScmLifecycleState::Stopped
            {
                return Err(ScmTransitionError {
                    from: sm.state(),
                    attempted: ScmLifecycleState::Running,
                });
            }
            sm.enter_running()?
        };
        (self.status_sink)(status);
        Ok(())
    }

    pub fn report_stop_pending(&self, wait_hint_ms: u32) -> Result<(), ScmTransitionError> {
        let status = {
            let mut sm = self
                .state_machine
                .lock()
                .expect("SCM state machine mutex poisoned");
            sm.enter_stop_pending(wait_hint_ms)?
        };
        (self.status_sink)(status);
        Ok(())
    }

    pub fn report_stopped(&self, win32_exit_code: u32, service_specific_exit_code: u32) {
        let status = {
            let mut sm = self
                .state_machine
                .lock()
                .expect("SCM state machine mutex poisoned");
            if sm.state() == ScmLifecycleState::Stopped {
                return;
            }
            sm.enter_stopped(win32_exit_code, service_specific_exit_code)
        };
        (self.status_sink)(status);
    }

    /// Handle an SCM control event (`SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_SHUTDOWN`,
    /// `SERVICE_CONTROL_INTERROGATE`, `SERVICE_CONTROL_SESSIONCHANGE`), returning the Win32
    /// `HandlerEx` status code (`NO_ERROR` or `ERROR_CALL_NOT_IMPLEMENTED`).
    pub fn handle_control(&self, control: u32, event_type: u32) -> u32 {
        let (action, return_code) = classify_scm_control(control, event_type);
        match action {
            ScmControlAction::Stop { reason } => {
                tracing::info!(control_reason = reason, "received Windows SCM stop control");
                self.stop_requested.store(true, Ordering::SeqCst);
                let pending_status = {
                    let mut sm = self
                        .state_machine
                        .lock()
                        .expect("SCM state machine mutex poisoned");
                    sm.enter_stop_pending(DEFAULT_SCM_WAIT_HINT_MS).ok()
                };
                if let Some(status) = pending_status {
                    (self.status_sink)(status);
                }
                if let Some(svc) = self
                    .service
                    .lock()
                    .expect("SCM service mutex poisoned")
                    .as_ref()
                {
                    svc.begin_shutdown();
                }
                let _ = self.shutdown_tx.send(true);
            }
            ScmControlAction::Interrogate => {
                let status = self.current_status();
                (self.status_sink)(status);
            }
            ScmControlAction::SessionRefresh {
                event,
                force_epoch_bump,
            } => {
                tracing::debug!(
                    ?event,
                    force_epoch_bump,
                    "received Windows SCM session change event; waking IPC session monitor"
                );
                self.session_refresh.trigger(force_epoch_bump);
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
        ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED, WINDOWS_SERVICE_NAME,
    };
    use crate::error::ServiceError;
    use crate::ipc::SessionRefreshSignal;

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

    struct PendingLaunch {
        callback: LaunchCallback,
        result_tx: Mutex<Option<(u32, u32)>>,
    }

    static PENDING_LAUNCH: OnceLock<Mutex<Option<PendingLaunch>>> = OnceLock::new();
    static ACTIVE_BRIDGE: OnceLock<Mutex<Option<Arc<ScmRuntimeBridge>>>> = OnceLock::new();

    fn pending_launch_slot() -> &'static Mutex<Option<PendingLaunch>> {
        PENDING_LAUNCH.get_or_init(|| Mutex::new(None))
    }

    fn active_bridge_slot() -> &'static Mutex<Option<Arc<ScmRuntimeBridge>>> {
        ACTIVE_BRIDGE.get_or_init(|| Mutex::new(None))
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_win32_service_status(status_handle: *mut c_void, status: ScmStatusReport) {
        if status_handle.is_null() {
            return;
        }
        let ok = unsafe { SetServiceStatus(status_handle, &status) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                state = status.dw_current_state,
                error = %err,
                "SetServiceStatus failed"
            );
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let bridge_opt = active_bridge_slot()
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(Arc::clone));
            match bridge_opt {
                Some(bridge) => bridge.handle_control(dw_control, dw_event_type),
                None => ERROR_CALL_NOT_IMPLEMENTED,
            }
        }));
        res.unwrap_or(ERROR_CALL_NOT_IMPLEMENTED)
    }

    unsafe extern "system" fn service_main(
        _dw_num_services_args: u32,
        _lp_service_arg_vectors: *mut *mut u16,
    ) {
        let wide_name = to_wide_null(WINDOWS_SERVICE_NAME);
        let status_handle = RegisterServiceCtrlHandlerExW(
            wide_name.as_ptr(),
            Some(service_ctrl_handler),
            ptr::null_mut(),
        );
        if status_handle.is_null() {
            tracing::error!(
                error = %std::io::Error::last_os_error(),
                "RegisterServiceCtrlHandlerExW failed"
            );
            return;
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let session_refresh = SessionRefreshSignal::new();
        let status_addr = status_handle as usize;
        let bridge = Arc::new(ScmRuntimeBridge::new(
            shutdown_tx,
            session_refresh,
            Box::new(move |status| {
                set_win32_service_status(status_addr as *mut c_void, status);
            }),
        ));

        if let Ok(mut slot) = active_bridge_slot().lock() {
            *slot = Some(Arc::clone(&bridge));
        }

        let _ = bridge.report_start_pending(DEFAULT_SCM_WAIT_HINT_MS);

        let launch_opt = pending_launch_slot()
            .lock()
            .ok()
            .and_then(|mut g| g.take());

        let (win32_exit, specific_exit) = match launch_opt {
            Some(pending) => {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    (pending.callback)(Arc::clone(&bridge), shutdown_rx)
                }));
                let codes = match outcome {
                    Ok(codes) => codes,
                    Err(_) => {
                        tracing::error!("panic inside Windows ServiceMain daemon runner");
                        (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED)
                    }
                };
                if let Ok(mut res_slot) = pending.result_tx.lock() {
                    *res_slot = Some(codes);
                }
                codes
            }
            None => (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED),
        };

        let _ = bridge.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS);
        bridge.report_stopped(win32_exit, specific_exit);

        if let Ok(mut slot) = active_bridge_slot().lock() {
            *slot = None;
        }
    }

    /// Connect to the Windows Service Control Manager (`StartServiceCtrlDispatcherW`) and run
    /// the daemon until SCM signals `SERVICE_CONTROL_STOP` or `SERVICE_CONTROL_SHUTDOWN`.
    pub fn run_windows_service<F>(launch: F) -> Result<(u32, u32), ServiceError>
    where
        F: FnOnce(Arc<ScmRuntimeBridge>, watch::Receiver<bool>) -> (u32, u32) + Send + 'static,
    {
        let result_cell: Arc<Mutex<Option<(u32, u32)>>> = Arc::new(Mutex::new(None));
        let result_clone = Arc::clone(&result_cell);

        {
            let mut slot = pending_launch_slot()
                .lock()
                .map_err(|_| ServiceError::Internal("SCM launch mutex poisoned".into()))?;
            if slot.is_some() {
                return Err(ServiceError::Internal(
                    "Windows SCM dispatcher may only be started once per process".into(),
                ));
            }
            *slot = Some(PendingLaunch {
                callback: Box::new(move |bridge, shutdown_rx| {
                    let codes = launch(bridge, shutdown_rx);
                    if let Ok(mut g) = result_clone.lock() {
                        *g = Some(codes);
                    }
                    codes
                }),
                result_tx: Mutex::new(None),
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
        if ok == 0 {
            if let Ok(mut slot) = pending_launch_slot().lock() {
                *slot = None;
            }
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

        let codes = result_cell
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or((super::NO_ERROR, 0));
        Ok(codes)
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

        // Interrogate preserves Running and reports current status.
        assert_eq!(
            bridge.handle_control(SERVICE_CONTROL_INTERROGATE, 0),
            NO_ERROR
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
        bridge.report_stopped(NO_ERROR, 0);
        assert_eq!(bridge.current_state(), ScmLifecycleState::Stopped);

        let statuses = recorded.lock().unwrap();
        assert_eq!(statuses[0].dw_current_state, SERVICE_START_PENDING);
        assert_eq!(statuses[1].dw_current_state, SERVICE_RUNNING);
        assert_eq!(statuses[2].dw_current_state, SERVICE_RUNNING); // interrogate
        assert_eq!(statuses[3].dw_current_state, SERVICE_STOP_PENDING);
        assert_eq!(statuses.last().unwrap().dw_current_state, SERVICE_STOPPED);
        assert_eq!(statuses.last().unwrap().dw_win32_exit_code, NO_ERROR);
    }
}
