use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use config_compiler::{
    create_private_dir_all_0700, open_and_verify_protected_file, sanitize_subprocess_text,
    verify_protected_dir_chain, ProtectedFileAclPolicy, ProtectedTempFile,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use tokio::io::AsyncReadExt;
#[cfg(unix)]
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::controller::MihomoControllerClient;
use crate::error::ServiceError;
#[cfg(unix)]
use crate::platform_user;

const MAX_MIHOMO_STATE_BYTES: usize = 64 * 1024;

const DEFAULT_STDERR_RING_MAX_LINES: usize = 32;
const DEFAULT_STDERR_RING_MAX_BYTES: usize = 4096;
const MAX_SINGLE_STDERR_LINE_BYTES: usize = 512;

/// Bounded, strictly redacted ring buffer capturing recent `mihomo` stderr lines for
/// crash diagnostics and `diagnostics.bundle` (F-23).
#[derive(Clone)]
pub struct StderrRingBuffer {
    inner: Arc<StdMutex<StderrRingInner>>,
}

struct StderrRingInner {
    lines: VecDeque<String>,
    total_bytes: usize,
    max_lines: usize,
    max_bytes: usize,
}

impl fmt::Debug for StderrRingBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self.inner.lock().map(|g| g.lines.len()).unwrap_or(0);
        f.debug_struct("StderrRingBuffer")
            .field("buffered_lines", &len)
            .finish()
    }
}

impl Default for StderrRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_STDERR_RING_MAX_LINES, DEFAULT_STDERR_RING_MAX_BYTES)
    }
}

impl StderrRingBuffer {
    pub fn new(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(StdMutex::new(StderrRingInner {
                lines: VecDeque::new(),
                total_bytes: 0,
                max_lines: max_lines.max(1),
                max_bytes: max_bytes.max(128),
            })),
        }
    }

    /// Redact and append a single stderr line, evicting oldest entries if over budget.
    pub fn push_raw_line(&self, raw: &str) {
        let mut sanitized = sanitize_subprocess_text(raw);
        if sanitized.is_empty() {
            return;
        }
        if sanitized.len() > MAX_SINGLE_STDERR_LINE_BYTES {
            let mut end = MAX_SINGLE_STDERR_LINE_BYTES;
            while end > 0 && !sanitized.is_char_boundary(end) {
                end -= 1;
            }
            sanitized.truncate(end);
            sanitized.push_str("...(truncated)");
        }

        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if sanitized.len() > guard.max_bytes {
            let mut end = guard.max_bytes;
            while end > 0 && !sanitized.is_char_boundary(end) {
                end -= 1;
            }
            sanitized.truncate(end);
        }
        while guard.lines.len() >= guard.max_lines
            || guard.total_bytes.saturating_add(sanitized.len()) > guard.max_bytes
        {
            if let Some(evicted) = guard.lines.pop_front() {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(sanitized.len());
        guard.lines.push_back(sanitized);
    }

    /// Return a redacted snapshot of buffered stderr lines (oldest to newest).
    pub fn snapshot(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|g| g.lines.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Allocate a random available local loopback port (`127.0.0.1:<port>`).
pub fn allocate_random_loopback_port() -> Result<u16, ServiceError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        ServiceError::MihomoOperation(format!(
            "failed to bind ephemeral loopback port: {}",
            e.kind()
        ))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| {
            ServiceError::MihomoOperation(format!("failed to read ephemeral port: {}", e.kind()))
        })?
        .port();
    drop(listener);
    Ok(port)
}

/// Generate a high-entropy 256-bit hex session secret stored in `Zeroizing<String>`.
pub fn generate_controller_secret() -> Result<Zeroizing<String>, ServiceError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(raw.as_mut())
        .map_err(|_| ServiceError::Internal("OS CSPRNG failed generating session secret".into()))?;
    Ok(Zeroizing::new(hex::encode(raw.as_slice())))
}

/// Cross-platform validation of Win32 `ResumeThread(pi.hThread)` return value (R3-10):
/// For a brand-new `CREATE_SUSPENDED` process, `ResumeThread` MUST return `1` (previous suspend
/// count was 1 -> thread is now running with suspend count 0). `u32::MAX` (error), `0` (not
/// suspended as expected), or `> 1` (still suspended!) MUST all be treated as failure!
#[allow(dead_code)]
pub(crate) fn validate_resume_thread_count(prev_suspend_count: u32) -> Result<(), &'static str> {
    match prev_suspend_count {
        1 => Ok(()),
        u32::MAX => Err("ResumeThread returned (DWORD)-1 (Win32 API error)"),
        0 => Err("ResumeThread returned 0 (primary thread was not suspended as expected)"),
        _ => Err("ResumeThread returned > 1 (primary thread remains suspended)"),
    }
}

/// Standard Windows `CommandLineToArgvW` argument quoting used when invoking `CreateProcessW`
/// directly without `cmd.exe` (R3-10).
#[allow(dead_code)]
pub(crate) fn escape_windows_cmdline_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(unix)]
type ManagedChild = Child;

#[cfg(windows)]
type ManagedChild = windows_proc::WindowsManagedChild;

/// Distinguishes whether a managed `mihomo` child had ALREADY exited before the service issued
/// any stop signal (unexpected crash), was force-killed via `SIGKILL` (unconfirmed origin on POSIX),
/// or exited in confirmed response to service-initiated termination (P0-D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    /// No managed child process was running.
    NotRunning,
    /// The managed child had ALREADY exited before any termination signal was sent by the service.
    AlreadyExited(Option<i32>),
    /// The managed child exited with `SIGKILL` after forceful termination (`force=true` or `SIGTERM`
    /// grace-period escalation). On POSIX, `kill(pid, SIGKILL)` on an un-reaped zombie already
    /// killed by an external `SIGKILL` still returns `0` and yields `SIGKILL` from `wait()`, so
    /// the kill origin cannot be proven to be the service — implicit restart MUST conservatively
    /// run crash fallback!
    ForceKilledUnconfirmedOrigin,
    /// The managed child was alive and affirmatively confirmed to exit in response to
    /// service-initiated termination (`SIGTERM` on Unix, or `TerminateProcess` on Windows).
    TerminatedByService,
}

/// Handle to a running managed `mihomo` child process.
pub struct RunningMihomo {
    #[cfg(target_os = "macos")]
    pub(crate) launch_identity: Option<crate::flclash::Instance>,
    pid: u32,
    controller: MihomoControllerClient,
    child: Arc<tokio::sync::Mutex<ManagedChild>>,
    stderr_buffer: StderrRingBuffer,
    startup_events: StderrRingBuffer,
    /// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (F-5, R-05, R3-10)
    /// bound to `PROCESS_INFORMATION.hProcess` BEFORE `ResumeThread(pi.hThread)` so an unexpected
    /// daemon crash cannot leave an orphaned `mihomo.exe` holding Wintun/routes.
    #[cfg(windows)]
    _job_object: windows_proc::JobObjectGuard,
}

impl fmt::Debug for RunningMihomo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningMihomo")
            .field("pid", &self.pid)
            .field("controller", &self.controller)
            .field("stderr_buffer", &self.stderr_buffer)
            .finish()
    }
}

impl RunningMihomo {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn controller(&self) -> &MihomoControllerClient {
        &self.controller
    }

    pub fn controller_port(&self) -> u16 {
        self.controller.port()
    }

    pub fn controller_secret_clone(&self) -> Zeroizing<String> {
        self.controller.secret_clone()
    }

    pub fn stderr_snapshot(&self) -> Vec<String> {
        self.stderr_buffer.snapshot()
    }

    pub(crate) fn startup_events(&self) -> Vec<String> {
        self.startup_events.snapshot()
    }

    /// Waiting on Unix's child is cancellation-safe. The Windows launcher
    /// exposes a process HANDLE rather than a Tokio child.
    pub(crate) async fn wait_for_exit(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            match self.child.lock().await.wait().await {
                Ok(_) => "mihomo 进程提前退出",
                Err(_) => "无法等待 mihomo 进程状态",
            }
        }
        #[cfg(windows)]
        loop {
            match self.try_check_exited() {
                Ok(Some(_)) => return "mihomo 进程提前退出",
                Err(_) => return "无法等待 mihomo 进程状态",
                Ok(None) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }

    /// Non-blocking check whether the child process has exited unexpectedly.
    pub fn try_check_exited(&mut self) -> Result<Option<std::process::ExitStatus>, ServiceError> {
        let mut child = self.child.try_lock().map_err(|_| {
            ServiceError::MihomoOperation("mihomo child stop is in progress".into())
        })?;
        poll_managed_child(&mut child)
    }

    /// Stop the managed `mihomo` child and affirmatively confirm process exit (R-05, R3-10):
    /// - Unix: when `!force`, sends `SIGTERM` and awaits exit up to `grace_period`, then escalates
    ///   to `SIGKILL` + confirmed `wait`. Never swallows `kill`/`wait` errors: only returns `Ok(())`
    ///   when exit is confirmed.
    /// - Windows: terminates the owned `PROCESS_INFORMATION.hProcess` handle directly and confirms
    ///   exit via bounded `WaitForSingleObject`, backed by the mandatory `KILL_ON_JOB_CLOSE` Job Object.
    pub async fn stop(
        &mut self,
        force: bool,
        grace_period: Duration,
    ) -> Result<StopOutcome, ServiceError> {
        self.stop_handle().stop(force, grace_period).await
    }

    pub(crate) fn stop_handle(&self) -> MihomoStopHandle {
        MihomoStopHandle {
            pid: self.pid,
            child: Arc::clone(&self.child),
        }
    }
}

fn poll_managed_child(
    child: &mut ManagedChild,
) -> Result<Option<std::process::ExitStatus>, ServiceError> {
    child.try_wait().map_err(|e| {
        ServiceError::MihomoOperation(format!("failed polling mihomo child status: {}", e.kind()))
    })
}

/// A stop can hold the OS child without blocking readers of service runtime state.
pub(crate) struct MihomoStopHandle {
    pid: u32,
    child: Arc<tokio::sync::Mutex<ManagedChild>>,
}

impl MihomoStopHandle {
    pub(crate) async fn stop(
        self,
        force: bool,
        grace_period: Duration,
    ) -> Result<StopOutcome, ServiceError> {
        let mut child = self.child.lock().await;
        // Distinguish an exit that preceded this operation from our own stop signal.
        if let Some(status) = poll_managed_child(&mut child)? {
            return Ok(StopOutcome::AlreadyExited(status.code()));
        }

        #[cfg(unix)]
        {
            stop_unix_after_initial_liveness_check(&mut child, self.pid, force, grace_period).await
        }

        #[cfg(not(unix))]
        {
            let _ = (force, grace_period);
            force_kill_and_confirm_exit(&mut child, self.pid, Duration::from_secs(3)).await
        }
    }
}

#[cfg(unix)]
fn classify_unix_exit_status(
    status: std::process::ExitStatus,
    sent_sigterm: bool,
    sent_sigkill: bool,
) -> StopOutcome {
    use std::os::unix::process::ExitStatusExt;
    if sent_sigterm && !sent_sigkill && status.signal() == Some(libc::SIGTERM) {
        StopOutcome::TerminatedByService
    } else if sent_sigkill && status.signal() == Some(libc::SIGKILL) {
        // r7 P0-D: POSIX cannot distinguish our `kill(pid, SIGKILL)` from an external `SIGKILL`
        // that turned the child into an un-reaped zombie right between `try_wait()` and
        // `kill(pid, SIGKILL)`. NEVER classify `SIGKILL` as `TerminatedByService`!
        StopOutcome::ForceKilledUnconfirmedOrigin
    } else {
        StopOutcome::AlreadyExited(status.code())
    }
}

/// Execute the Unix stop sequence AFTER the initial `try_check_exited()` check (r5/r6/r7 P0-D).
///
/// Only an un-escalated graceful `SIGTERM` exit (`signal() == Some(SIGTERM)` with
/// `sent_sigkill == false`) returns `StopOutcome::TerminatedByService`. Any pre-signal exit,
/// non-`SIGTERM` exit, or `SIGKILL` termination (`ForceKilledUnconfirmedOrigin`) NEVER returns
/// `TerminatedByService`, ensuring implicit `tunnel.start` conservatively runs crash fallback.
#[cfg(unix)]
async fn stop_unix_after_initial_liveness_check(
    child: &mut Child,
    pid: u32,
    force: bool,
    grace_period: Duration,
) -> Result<StopOutcome, ServiceError> {
    stop_unix_after_initial_liveness_check_inner(
        child,
        pid,
        force,
        grace_period,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(unix)]
async fn stop_unix_after_initial_liveness_check_inner(
    child: &mut Child,
    pid: u32,
    force: bool,
    grace_period: Duration,
    #[cfg(test)] before_sigkill_hook: Option<&(dyn Fn(u32) + Send + Sync)>,
) -> Result<StopOutcome, ServiceError> {
    let mut sent_sigterm = false;
    if !force {
        // Send SIGTERM for graceful TUN & routing teardown.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            sent_sigterm = true;
            match tokio::time::timeout(grace_period, child.wait()).await {
                Ok(Ok(exit_status)) => {
                    // SIGKILL was NOT sent on this path (`sent_sigkill = false`), so an external
                    // SIGKILL zombie or normal exit code is classified as `AlreadyExited`!
                    return Ok(classify_unix_exit_status(exit_status, true, false));
                }
                Ok(Err(wait_err)) => {
                    return Err(ServiceError::MihomoOperation(format!(
                        "failed waiting for graceful mihomo exit after SIGTERM: {}",
                        wait_err.kind()
                    )));
                }
                Err(_elapsed) => {
                    // Grace period expired; fall through to SIGKILL + confirmed wait.
                }
            }
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            if let Some(status) = child.try_wait().map_err(|e| {
                ServiceError::MihomoOperation(format!(
                    "failed polling mihomo child PID {pid} after SIGTERM ESRCH: {}",
                    e.kind()
                ))
            })? {
                return Ok(StopOutcome::AlreadyExited(status.code()));
            }
        }
    }

    // N-07 + P0-D: Propagate exact `StopOutcome` directly from the low-level kill helper
    // instead of folding pre-signal exits or SIGKILL into `TerminatedByService`.
    force_kill_and_confirm_exit_unix_inner(
        child,
        pid,
        Duration::from_secs(3),
        sent_sigterm,
        #[cfg(test)]
        before_sigkill_hook,
    )
    .await
}

/// Immediately signal forceful termination and await exit strictly within `wait_timeout` (N-07, P0-D).
#[cfg(unix)]
async fn force_kill_and_confirm_exit(
    child: &mut Child,
    pid: u32,
    wait_timeout: Duration,
) -> Result<StopOutcome, ServiceError> {
    force_kill_and_confirm_exit_unix_inner(
        child,
        pid,
        wait_timeout,
        false,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(unix)]
async fn force_kill_and_confirm_exit_unix_inner(
    child: &mut Child,
    pid: u32,
    wait_timeout: Duration,
    sent_sigterm: bool,
    #[cfg(test)] before_sigkill_hook: Option<&(dyn Fn(u32) + Send + Sync)>,
) -> Result<StopOutcome, ServiceError> {
    if let Some(status) = child.try_wait().map_err(|e| {
        ServiceError::MihomoOperation(format!(
            "failed polling mihomo child PID {pid} before SIGKILL: {}",
            e.kind()
        ))
    })? {
        // SIGKILL has NOT been sent yet (`sent_sigkill = false`).
        return Ok(classify_unix_exit_status(status, sent_sigterm, false));
    }

    #[cfg(test)]
    if let Some(hook) = before_sigkill_hook {
        hook(pid);
    }

    if pid > 0 {
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                if let Some(status) = child.try_wait().map_err(|e| {
                    ServiceError::MihomoOperation(format!(
                        "failed polling mihomo child PID {pid} after ESRCH: {}",
                        e.kind()
                    ))
                })? {
                    // SIGKILL did NOT succeed (`sent_sigkill = false`).
                    return Ok(classify_unix_exit_status(status, sent_sigterm, false));
                }
            }
            return Err(ServiceError::MihomoOperation(format!(
                "failed signaling SIGKILL to mihomo child PID {pid}: {}",
                err.kind()
            )));
        }
    } else if let Err(kill_err) = child.start_kill() {
        if let Some(status) = child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!(
                "failed polling mihomo child before kill: {}",
                e.kind()
            ))
        })? {
            // SIGKILL did NOT succeed (`sent_sigkill = false`).
            return Ok(classify_unix_exit_status(status, sent_sigterm, false));
        }
        return Err(ServiceError::MihomoOperation(format!(
            "failed signaling termination to mihomo child PID {pid}: {}",
            kill_err.kind()
        )));
    }

    match tokio::time::timeout(wait_timeout, child.wait()).await {
        Ok(Ok(exit_status)) => Ok(classify_unix_exit_status(exit_status, sent_sigterm, true)),
        Ok(Err(wait_err)) => Err(ServiceError::MihomoOperation(format!(
            "failed confirming mihomo child PID {pid} exit: {}",
            wait_err.kind()
        ))),
        Err(_) => Err(ServiceError::MihomoOperation(format!(
            "mihomo child PID {pid} did not exit within {}s kill confirmation timeout",
            wait_timeout.as_secs().max(1)
        ))),
    }
}

#[cfg(windows)]
async fn force_kill_and_confirm_exit(
    child: &mut windows_proc::WindowsManagedChild,
    pid: u32,
    wait_timeout: Duration,
) -> Result<StopOutcome, ServiceError> {
    child.force_kill_and_confirm_exit(pid, wait_timeout).await
}

#[derive(Clone, Copy)]
pub(crate) enum MihomoStartupEvent {
    Spawned(u32),
    VersionReady(u32, Duration),
    ExitedBeforeVersion(u32),
    VersionTimeout(u32, Duration),
}

/// Spawn `mihomo -d <data_dir> -f <runtime_yaml_path>` and wait until its loopback
/// `external-controller` becomes responsive (or detect premature exit).
pub async fn spawn_mihomo(
    mihomo_bin: &Path,
    data_dir: &Path,
    runtime_yaml_path: &Path,
    controller_port: u16,
    controller_secret: Zeroizing<String>,
    startup_timeout: Duration,
) -> Result<RunningMihomo, ServiceError> {
    spawn_mihomo_with_observer(
        mihomo_bin,
        data_dir,
        runtime_yaml_path,
        controller_port,
        controller_secret,
        startup_timeout,
        |_| {},
    )
    .await
}

pub(crate) async fn spawn_mihomo_with_observer(
    mihomo_bin: &Path,
    data_dir: &Path,
    runtime_yaml_path: &Path,
    controller_port: u16,
    controller_secret: Zeroizing<String>,
    startup_timeout: Duration,
    observe: impl FnMut(MihomoStartupEvent),
) -> Result<RunningMihomo, ServiceError> {
    spawn_mihomo_with_permit(
        mihomo_bin,
        data_dir,
        runtime_yaml_path,
        controller_port,
        controller_secret,
        startup_timeout,
        (|| Ok(()), observe),
    )
    .await
}

pub(crate) async fn spawn_mihomo_with_permit<Permit>(
    mihomo_bin: &Path,
    data_dir: &Path,
    runtime_yaml_path: &Path,
    controller_port: u16,
    controller_secret: Zeroizing<String>,
    startup_timeout: Duration,
    (permit, mut observe): (
        impl FnOnce() -> Result<Permit, ServiceError>,
        impl FnMut(MihomoStartupEvent),
    ),
) -> Result<RunningMihomo, ServiceError> {
    let stderr_buffer = StderrRingBuffer::default();
    let startup_events = StderrRingBuffer::new(12, 1024);

    #[cfg(unix)]
    let (mut child, pid) = {
        let mut cmd = Command::new(mihomo_bin);
        cmd.arg("-d")
            .arg(data_dir)
            .arg("-f")
            .arg(runtime_yaml_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = {
            let _permit = permit()?;
            cmd.spawn().map_err(|e| {
                ServiceError::MihomoOperation(format!(
                    "failed to spawn mihomo process: {}",
                    e.kind()
                ))
            })?
        };

        let pid = match child.id() {
            Some(p) => p,
            None => {
                let _ = force_kill_and_confirm_exit(&mut child, 0, Duration::from_secs(2)).await;
                return Err(ServiceError::MihomoOperation(
                    "spawned mihomo process exited immediately without PID".into(),
                ));
            }
        };

        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(drain_tun_events(stdout, startup_events.clone()));
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(drain_stderr_to_ring_buffer(stderr, stderr_buffer.clone()));
        }
        (child, pid)
    };

    // R3-10: On Windows, invoke `CreateProcessW(CREATE_NO_WINDOW | CREATE_SUSPENDED)` directly
    // to retain `PROCESS_INFORMATION.hProcess` and `hThread`, bind `JobObjectGuard` BEFORE
    // calling `ResumeThread(pi.hThread)`, strictly verify `ResumeThread == 1` (else terminate +
    // wait + close both handles + fail closed), and close `pi.hThread` immediately after resume.
    #[cfg(windows)]
    let (mut child, pid, job_object) = {
        let _permit = permit()?;
        windows_proc::spawn_suspended_with_job_object(
            mihomo_bin,
            data_dir,
            runtime_yaml_path,
            stderr_buffer.clone(),
            startup_events.clone(),
        )?
    };

    observe(MihomoStartupEvent::Spawned(pid));
    // R-07: Bind controller client to the exact spawned child PID so ZERO Bearer secrets are
    // ever transmitted unless OS kernel socket tables confirm this PID listens on `controller_port`.
    let controller =
        MihomoControllerClient::new_for_pid(controller_port, controller_secret, Some(pid))?;

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!("failed checking mihomo startup: {}", e.kind()))
        })? {
            observe(MihomoStartupEvent::ExitedBeforeVersion(pid));
            // Give stderr drain task a brief moment to collect final redacted line(s).
            tokio::time::sleep(Duration::from_millis(25)).await;
            let recent = stderr_buffer.snapshot();
            let tail = if recent.is_empty() {
                String::new()
            } else {
                format!("; stderr: {}", recent.join(" | "))
            };
            return Err(ServiceError::MihomoOperation(format!(
                "mihomo exited prematurely during startup (exit_code={:?}){tail}",
                status.code()
            )));
        }

        if controller.health_check().await.is_ok() {
            observe(MihomoStartupEvent::VersionReady(pid, start.elapsed()));
            return Ok(RunningMihomo {
                #[cfg(target_os = "macos")]
                launch_identity: crate::flclash::live_identity(pid),
                pid,
                controller,
                child: Arc::new(tokio::sync::Mutex::new(child)),
                stderr_buffer,
                startup_events,
                #[cfg(windows)]
                _job_object: job_object,
            });
        }

        if start.elapsed() >= startup_timeout {
            observe(MihomoStartupEvent::VersionTimeout(pid, start.elapsed()));
            let kill_res =
                force_kill_and_confirm_exit(&mut child, pid, Duration::from_secs(3)).await;
            let suffix = match kill_res {
                Ok(_) => String::new(),
                Err(e) => format!("; cleanup kill confirmation failed: {e}"),
            };
            return Err(ServiceError::MihomoOperation(format!(
                "mihomo external-controller did not become ready within {}s{suffix}",
                startup_timeout.as_secs().max(1)
            )));
        }

        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// Only known startup categories and safe interface names leave the pipe.
#[derive(Default)]
struct TunLogLines {
    line: Vec<u8>,
    overflow: bool,
}

impl TunLogLines {
    fn push(&mut self, chunk: &[u8], events: &StderrRingBuffer) {
        for &byte in chunk {
            if byte == b'\n' {
                self.finish(events);
            } else if self.line.len() < 1024 {
                self.line.push(byte);
            } else {
                self.overflow = true;
            }
        }
    }

    fn finish(&mut self, events: &StderrRingBuffer) {
        if !self.overflow {
            if let Ok(line) = std::str::from_utf8(&self.line) {
                if let Some(event) = tun_startup_event(line) {
                    events.push_raw_line(&event);
                }
            }
        }
        self.line.clear();
        self.overflow = false;
    }
}

fn tun_startup_event(line: &str) -> Option<String> {
    let msg = line
        .split_once("msg=")
        .map_or(line, |(_, msg)| msg)
        .trim_matches('"');
    if let Some(detail) = msg.strip_prefix("Start TUN listening error: ") {
        let phase = if detail.contains("add route:") {
            "route add"
        } else if detail.contains("configure tun interface") {
            "interface configuration"
        } else {
            "listener startup"
        };
        let reason = [
            "file exists",
            "operation not permitted",
            "permission denied",
            "network is unreachable",
        ]
        .into_iter()
        .find(|reason| detail.contains(reason))
        .unwrap_or("other");
        Some(format!("TUN startup error: {phase}: {reason}"))
    } else if msg.starts_with("[TUN] Tun adapter listening at: ") {
        Some("TUN adapter listening".into())
    } else if let Some(name) = msg.strip_prefix("[TUN] default interface changed by monitor, => ") {
        let name = name.trim();
        let safe = config_compiler::is_macos_physical_interface_name(name)
            || name.strip_prefix("utun").is_some_and(|rest| {
                !rest.is_empty() && rest.len() <= 6 && rest.bytes().all(|b| b.is_ascii_digit())
            });
        Some(format!(
            "TUN default interface changed: {}",
            if safe { name } else { "[redacted]" }
        ))
    } else if msg.starts_with("[TUN] default interface lost by monitor") {
        Some("TUN default interface lost".into())
    } else {
        None
    }
}

#[cfg(unix)]
async fn drain_tun_events<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    events: StderrRingBuffer,
) {
    let mut buf = [0u8; 4096];
    let mut lines = TunLogLines::default();
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        lines.push(&buf[..n], &events);
    }
    lines.finish(&events);
}

#[cfg(unix)]
async fn drain_stderr_to_ring_buffer<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    ring: StderrRingBuffer,
) {
    let mut chunk = [0u8; 4096];
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                if !line_buf.is_empty() {
                    let text = String::from_utf8_lossy(&line_buf);
                    ring.push_raw_line(&text);
                }
                break;
            }
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        let text = String::from_utf8_lossy(&line_buf);
                        ring.push_raw_line(&text);
                        line_buf.clear();
                    } else if line_buf.len() < MAX_SINGLE_STDERR_LINE_BYTES * 2 {
                        line_buf.push(b);
                    }
                }
            }
        }
    }
}

/// Pure, testable Unix parent-directory trust verifier for protected service files (F-3).
///
/// Rejects group/world-writable directories and any directory not owned by `euid` or `root`
/// (in particular, when running as `root` `euid=0`, rejects a normal user's directory `uid=501`
/// so root never writes into or takes over an unprivileged user directory).
#[cfg(unix)]
pub fn verify_unix_protected_parent_meta(
    parent: &Path,
    euid: u32,
    parent_uid: u32,
    parent_mode: u32,
) -> Result<(), ServiceError> {
    let mode = parent_mode & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(ServiceError::SecurityBoundary {
            path: parent.to_path_buf(),
            reason: format!("parent directory must not be group/world-writable (mode {mode:04o})"),
        });
    }
    if parent_uid != euid && parent_uid != 0 {
        return Err(ServiceError::SecurityBoundary {
            path: parent.to_path_buf(),
            reason: format!(
                "parent directory owned by untrusted uid {parent_uid} (expected euid {euid} or root); keep protected service files in the service state directory"
            ),
        });
    }
    Ok(())
}

/// Atomically write sensitive bytes (`runtime.yaml` rollback or persisted `.teamkey`)
/// with full ancestor-chain verification (R-03), strict Unix `0o600` permissions (or Windows
/// protected DACL), and symlink/reparse-point defense.
pub fn atomic_write_protected_file(path: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    if !path.is_absolute() {
        return Err(ServiceError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "protected file path must be absolute".into(),
        });
    }
    let parent = path
        .parent()
        .ok_or_else(|| ServiceError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "protected file path has no parent directory".into(),
        })?;

    // R-03: Verify the ENTIRE existing ancestor directory chain from root before creating
    // missing subdirectories or writing files.
    verify_protected_dir_chain(parent, "protected file parent directory")
        .map_err(ServiceError::from_dir_trust_error)?;

    match fs::symlink_metadata(parent) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_private_dir_all_0700(parent, "protected file parent directory")
                .map_err(ServiceError::from_dir_trust_error)?;
        }
        Err(source) => {
            return Err(ServiceError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
        Ok(_) => {}
    }

    // N-02 + N-05: Unified protected temporary file (Windows requests WRITE_DAC | DELETE so
    // handle-anchored SetSecurityInfo succeeds BEFORE writing secret bytes; post-persist handle
    // verification enforces owner, mode/DACL, and macOS extended ACL).
    let mut tmp = ProtectedTempFile::create_in(
        parent,
        ".claude-guard-protected.tmp.",
        ProtectedFileAclPolicy::ServiceOnly,
    )
    .map_err(ServiceError::from_dir_trust_error)?;
    tmp.write_all_and_sync(bytes)
        .map_err(ServiceError::from_dir_trust_error)?;
    tmp.persist_to(path)
        .map_err(ServiceError::from_dir_trust_error)?;
    Ok(())
}

/// Current schema version for `mihomo.state.json` (P1-C).
/// Version 2 stores full-precision OS creation timestamps in `process_start_time_raw`.
pub const MIHOMO_STATE_SCHEMA_VERSION: u32 = 2;

/// Persisted metadata for an active managed `mihomo` child process, enabling safe startup
/// orphan reclamation with high-precision PID-reuse protection (P1-2, P1-C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMihomoState {
    /// Schema version (`2` for full-precision `process_start_time_raw`; legacy v1 files default to `0`).
    #[serde(default)]
    pub schema_version: u32,
    pub pid: u32,
    /// Full-precision OS process creation timestamp (`schema_version >= 2`):
    /// - macOS: microseconds since epoch (`pbi_start_tvsec * 1_000_000 + pbi_start_tvusec`)
    /// - Linux: raw kernel clock ticks (`/proc/<pid>/stat` field 22)
    /// - Windows: raw 100ns `FILETIME` ticks (`GetProcessTimes` `lpCreationTime`)
    ///
    /// `None` if the OS start timestamp could not be read at spawn time (NEVER persisted as `0`).
    #[serde(default)]
    pub process_start_time_raw: Option<u64>,
    /// Legacy v1 truncated-seconds field kept strictly separate from `process_start_time_raw`
    /// so unit-mismatched legacy records with a still-live PID are NEVER misclassified as PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time_secs: Option<u64>,
    pub runtime_yaml_path: PathBuf,
    pub exe_path: PathBuf,
}

/// Standard protected state file path inside `data_dir` for orphan `mihomo` recovery.
pub fn mihomo_state_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("mihomo.state.json")
}

/// Atomically persist `mihomo.state.json` under `ServiceOnly` ACL protection.
pub fn save_mihomo_state(
    state_path: &Path,
    state: &PersistedMihomoState,
) -> Result<(), ServiceError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|_| ServiceError::Internal("failed serializing persisted mihomo state".into()))?;
    atomic_write_protected_file(state_path, &bytes)
}

/// Best-effort removal of `mihomo.state.json` once `mihomo` exit is affirmatively confirmed.
pub fn clear_mihomo_state(state_path: &Path) {
    let _ = fs::remove_file(state_path);
}

/// Query a process's full-precision OS creation/start timestamp to guard against PID reuse (P1-C).
pub fn query_process_start_time_raw(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            )
        };
        if rc == size {
            Some(
                info.pbi_start_tvsec
                    .saturating_mul(1_000_000)
                    .saturating_add(info.pbi_start_tvusec),
            )
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = stat.rsplit_once(')')?.1;
        // Field 22 in /proc/<pid>/stat is index 19 after the closing `)` of comm (raw kernel ticks).
        after_comm
            .split_whitespace()
            .nth(19)
            .and_then(|s| s.parse::<u64>().ok())
    }

    #[cfg(windows)]
    {
        windows_proc::query_process_start_time_raw_win(pid)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        None
    }
}

fn paths_match_expected_exe(actual: &Path, expected: &Path) -> bool {
    let norm_actual = fs::canonicalize(actual).unwrap_or_else(|_| actual.to_path_buf());
    let norm_expected = fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    #[cfg(windows)]
    {
        norm_actual
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm_expected.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        norm_actual == norm_expected
    }
}

/// Returns `true` ONLY when `pid` is affirmatively confirmed absent (`ESRCH`) or terminated zombie (`Z`/`SZOMB`).
/// Permission errors (`EPERM`) return `false` so uncertain live processes are NEVER treated as exited (P1-C).
#[cfg(unix)]
fn is_unix_pid_definitely_dead_or_zombie(pid: u32) -> bool {
    if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "macos")]
    {
        // Darwin `<sys/proc.h>`: `SZOMB = 5` (process has terminated and is awaiting parent reap).
        const SZOMB: u32 = 5;
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let rc = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                size,
            )
        };
        if rc == size {
            info.pbi_status == SZOMB
        } else {
            // On macOS/XNU, `proc_find()` inside `PROC_PIDTBSDINFO` skips zombie processes and
            // reports `ESRCH` even while `kill(pid, 0)` still succeeds; permission/other errors
            // (`EPERM`) remain `false` fail-closed.
            std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .is_some_and(|state| state == "Z" || state == "X"),
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Reclaim a confirmed orphaned `mihomo` child recorded in `mihomo.state.json` from a prior
/// daemon crash (P1-2, P1-C).
///
/// Safety guarantees:
/// - Reads `state_path` via `open_and_verify_protected_file` (`ServiceOnly` ACL).
/// - Verifies BOTH live executable path == `expected_mihomo_bin` AND full-precision live process
///   start timestamp == recorded `process_start_time_raw` BEFORE signaling, preventing PID-reuse kills.
/// - If the PID is still live and identity inspection FAILS (e.g. `EPERM`/`ERROR_ACCESS_DENIED`)
///   or termination cannot be confirmed, **PRESERVES `state_path` untouched** and returns `Err(...)`
///   fail-closed so the next `tunnel.start` remains blocked until orphan exit is confirmed!
/// - Clears `state_path` ONLY when exit or PID-reuse non-match is affirmatively confirmed.
pub fn reclaim_orphaned_mihomo_state(
    state_path: &Path,
    expected_mihomo_bin: &Path,
) -> Result<Option<u32>, ServiceError> {
    // P1-C: ONLY `ErrorKind::NotFound` proves no orphan state file exists; any other metadata
    // error (e.g. PermissionDenied, NotADirectory, IO error) MUST fail closed!
    match fs::symlink_metadata(state_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ServiceError::Io {
                path: state_path.to_path_buf(),
                source,
            });
        }
    }

    let mut file = open_and_verify_protected_file(
        state_path,
        "mihomo orphan recovery state file",
        &ProtectedFileAclPolicy::ServiceOnly,
    )
    .map_err(ServiceError::from_dir_trust_error)?;

    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_MIHOMO_STATE_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|source| ServiceError::Io {
            path: state_path.to_path_buf(),
            source,
        })?;
    drop(file);

    let state: PersistedMihomoState = serde_json::from_slice(&buf).map_err(|_| {
        ServiceError::MihomoOperation(
            "persisted mihomo.state.json is malformed; preserving state file fail-closed".into(),
        )
    })?;

    if state.pid == 0 || state.pid == std::process::id() {
        clear_mihomo_state(state_path);
        return Ok(None);
    }

    #[cfg(unix)]
    {
        if is_unix_pid_definitely_dead_or_zombie(state.pid) {
            clear_mihomo_state(state_path);
            return Ok(None);
        }

        // P1-C: PID is STILL ALIVE. Reject legacy schema (< v2) or unknown/zero start timestamp
        // fail-closed while PRESERVING `state_path` — NEVER misclassify unit-mismatched or unknown
        // records as confirmed PID reuse!
        if state.schema_version < MIHOMO_STATE_SCHEMA_VERSION {
            return Err(ServiceError::MihomoOperation(format!(
                "persisted mihomo.state.json uses legacy schema version {} while recorded PID {} is still live; preserving state file fail-closed until PID exits",
                state.schema_version, state.pid
            )));
        }
        let Some(expected_start_raw) = state.process_start_time_raw.filter(|&v| v > 0) else {
            return Err(ServiceError::MihomoOperation(format!(
                "persisted mihomo.state.json has unknown/zero start timestamp while recorded PID {} is still live; preserving state file fail-closed until PID exits",
                state.pid
            )));
        };

        // Process is NOT confirmed dead -> identity MUST be positively inspected. If inspection
        // fails while the PID is alive, preserve `state_path` and fail closed (P1-C)!
        let live_exe = match platform_user::resolve_unix_pid_executable_path(state.pid) {
            Ok(p) => p,
            Err(err) => {
                if is_unix_pid_definitely_dead_or_zombie(state.pid) {
                    clear_mihomo_state(state_path);
                    return Ok(None);
                }
                return Err(ServiceError::MihomoOperation(format!(
                    "unable to read executable path of live recorded mihomo PID {} (preserving mihomo.state.json fail-closed): {err}",
                    state.pid
                )));
            }
        };
        let Some(live_start) = query_process_start_time_raw(state.pid) else {
            if is_unix_pid_definitely_dead_or_zombie(state.pid) {
                clear_mihomo_state(state_path);
                return Ok(None);
            }
            return Err(ServiceError::MihomoOperation(format!(
                "unable to read start timestamp of live recorded mihomo PID {} (preserving mihomo.state.json fail-closed)",
                state.pid
            )));
        };

        if live_start != expected_start_raw
            || !paths_match_expected_exe(&live_exe, expected_mihomo_bin)
        {
            // Positively proved PID was reused by another process -> NEVER kill it, clear stale record.
            clear_mihomo_state(state_path);
            return Ok(None);
        }

        let pid_t = state.pid as libc::pid_t;
        let _ = unsafe { libc::kill(pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut exited = false;
        while Instant::now() < deadline {
            if is_unix_pid_definitely_dead_or_zombie(state.pid) {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if !exited {
            // Re-verify full-precision identity right before SIGKILL.
            if query_process_start_time_raw(state.pid) == Some(expected_start_raw) {
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
            }
            let kill_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < kill_deadline {
                if is_unix_pid_definitely_dead_or_zombie(state.pid) {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        if !exited {
            // P1-C: Preserve `state_path` untouched when exit cannot be confirmed!
            return Err(ServiceError::MihomoOperation(format!(
                "failed confirming exit of orphaned mihomo PID {} (preserving mihomo.state.json fail-closed)",
                state.pid
            )));
        }
        clear_mihomo_state(state_path);
        Ok(Some(state.pid))
    }

    #[cfg(windows)]
    {
        let expected_start_raw = if state.schema_version >= MIHOMO_STATE_SCHEMA_VERSION {
            state.process_start_time_raw.filter(|&v| v > 0)
        } else {
            None
        };
        let reclaimed = windows_proc::reclaim_orphaned_mihomo_win(
            state.pid,
            state.schema_version,
            expected_start_raw,
            expected_mihomo_bin,
        )?;
        clear_mihomo_state(state_path);
        Ok(reclaimed)
    }
}

#[cfg(windows)]
mod windows_proc {
    use std::ffi::c_void;
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::ExitStatus;
    use std::ptr;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{
        escape_windows_cmdline_arg, paths_match_expected_exe, validate_resume_thread_count,
        StderrRingBuffer, MAX_SINGLE_STDERR_LINE_BYTES,
    };
    use crate::error::ServiceError;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CreatePipe(
            h_read_pipe: *mut *mut c_void,
            h_write_pipe: *mut *mut c_void,
            lp_pipe_attributes: *mut SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *mut c_void,
            lp_thread_attributes: *mut c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *mut c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *mut c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn GetProcessTimes(
            h_process: *mut c_void,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct OwnedHandle(*mut c_void);

    // SAFETY: Win32 kernel handles can be moved across threads and closed from any thread.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        fn new(raw: *mut c_void) -> Option<Self> {
            let invalid = (-1isize) as *mut c_void;
            if raw.is_null() || raw == invalid {
                None
            } else {
                Some(Self(raw))
            }
        }

        fn as_raw(&self) -> *mut c_void {
            self.0
        }

        fn into_raw(self) -> *mut c_void {
            let raw = self.0;
            std::mem::forget(self);
            raw
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) struct JobObjectGuard {
        _handle: OwnedHandle,
    }

    impl JobObjectGuard {
        pub(super) fn attach_to_process(proc_handle: *mut c_void) -> Result<Self, std::io::Error> {
            let job = OwnedHandle::new(unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) })
                .ok_or_else(std::io::Error::last_os_error)?;
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    job.as_raw(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let assigned = unsafe { AssignProcessToJobObject(job.as_raw(), proc_handle) };
            if assigned == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self { _handle: job })
        }
    }

    #[cfg(test)]
    pub(super) fn wait_for_exit_ms(
        proc_handle: *mut c_void,
        timeout_ms: u32,
    ) -> (u32, Option<u32>) {
        let rc = unsafe { WaitForSingleObject(proc_handle, timeout_ms) };
        if rc == WAIT_OBJECT_0 {
            let mut code: u32 = 1;
            let ok = unsafe { GetExitCodeProcess(proc_handle, &mut code) };
            if ok != 0 {
                return (rc, Some(code));
            }
        }
        (rc, None)
    }

    pub(super) fn query_process_start_time_raw_win(pid: u32) -> Option<u64> {
        let handle =
            OwnedHandle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
        query_handle_start_time_raw(&handle)
    }

    fn query_handle_start_time_raw(handle: &OwnedHandle) -> Option<u64> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe {
            GetProcessTimes(
                handle.as_raw(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        let ticks_100ns =
            ((creation.dw_high_date_time as u64) << 32) | (creation.dw_low_date_time as u64);
        Some(ticks_100ns)
    }

    fn query_handle_image_path(handle: &OwnedHandle) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok =
            unsafe { QueryFullProcessImageNameW(handle.as_raw(), 0, buf.as_mut_ptr(), &mut len) };
        if ok == 0 || len == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        Some(PathBuf::from(s))
    }

    pub(super) fn reclaim_orphaned_mihomo_win(
        pid: u32,
        schema_version: u32,
        expected_start_raw: Option<u64>,
        expected_mihomo_bin: &Path,
    ) -> Result<Option<u32>, ServiceError> {
        // Win32 `ERROR_INVALID_PARAMETER` (87) is returned by `OpenProcess` when `pid` does not exist.
        const ERROR_INVALID_PARAMETER: i32 = 87;

        let handle = match OwnedHandle::new(unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                0,
                pid,
            )
        }) {
            Some(h) => h,
            None => {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
                    return Ok(None);
                }
                // P1-C: `ERROR_ACCESS_DENIED` or any other failure on a live PID MUST fail closed
                // so `mihomo.state.json` is preserved!
                return Err(ServiceError::MihomoOperation(format!(
                    "unable to open recorded mihomo PID {pid} for orphan verification (preserving mihomo.state.json fail-closed, os_err={:?})",
                    err.raw_os_error()
                )));
            }
        };
        // Check if the process has already exited before rejecting legacy/unknown timestamps.
        if unsafe { WaitForSingleObject(handle.as_raw(), 0) } == WAIT_OBJECT_0 {
            return Ok(None);
        }
        if schema_version < super::MIHOMO_STATE_SCHEMA_VERSION {
            return Err(ServiceError::MihomoOperation(format!(
                "persisted mihomo.state.json uses legacy schema version {schema_version} while recorded PID {pid} is still live (preserving mihomo.state.json fail-closed)"
            )));
        }
        let Some(expected_start_raw) = expected_start_raw else {
            return Err(ServiceError::MihomoOperation(format!(
                "persisted mihomo.state.json has unknown/zero start timestamp while recorded PID {pid} is still live (preserving mihomo.state.json fail-closed)"
            )));
        };
        let Some(live_start) = query_handle_start_time_raw(&handle) else {
            return Err(ServiceError::MihomoOperation(format!(
                "unable to query creation timestamp of recorded mihomo PID {pid} (preserving mihomo.state.json fail-closed)"
            )));
        };
        let Some(live_exe) = query_handle_image_path(&handle) else {
            return Err(ServiceError::MihomoOperation(format!(
                "unable to query image path of recorded mihomo PID {pid} (preserving mihomo.state.json fail-closed)"
            )));
        };
        if live_start != expected_start_raw
            || !paths_match_expected_exe(&live_exe, expected_mihomo_bin)
        {
            return Ok(None);
        }
        if !terminate_and_wait_sync(&handle) {
            return Err(ServiceError::MihomoOperation(format!(
                "failed confirming termination of orphaned mihomo PID {pid} (preserving mihomo.state.json fail-closed)"
            )));
        }
        Ok(Some(pid))
    }

    /// Direct Win32 `PROCESS_INFORMATION.hProcess`-backed child handle (R3-10, R4-06).
    /// Wrapped in `Arc<OwnedHandle>` so an async cancellation/drop can NEVER close the kernel
    /// handle while a `spawn_blocking` `WaitForSingleObject` thread is still referencing it.
    pub(super) struct WindowsManagedChild {
        proc_handle: Arc<OwnedHandle>,
        exited: Option<ExitStatus>,
    }

    impl Drop for WindowsManagedChild {
        fn drop(&mut self) {
            if self.exited.is_none() {
                unsafe {
                    TerminateProcess(self.proc_handle.as_raw(), 1);
                }
            }
        }
    }

    impl WindowsManagedChild {
        pub(super) fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            if let Some(status) = self.exited {
                return Ok(Some(status));
            }
            let rc = unsafe { WaitForSingleObject(self.proc_handle.as_raw(), 0) };
            match rc {
                WAIT_TIMEOUT => Ok(None),
                WAIT_OBJECT_0 => {
                    let mut code: u32 = 1;
                    let ok = unsafe { GetExitCodeProcess(self.proc_handle.as_raw(), &mut code) };
                    if ok == 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let status = ExitStatus::from_raw(code);
                    self.exited = Some(status);
                    Ok(Some(status))
                }
                _ => Err(std::io::Error::last_os_error()),
            }
        }

        pub(super) async fn force_kill_and_confirm_exit(
            &mut self,
            pid: u32,
            wait_timeout: Duration,
        ) -> Result<super::StopOutcome, ServiceError> {
            // P0-D: Distinguish already-exited child BEFORE `TerminateProcess` is called!
            if let Some(status) = self.try_wait().map_err(|e| {
                ServiceError::MihomoOperation(format!(
                    "failed polling mihomo child PID {pid} before TerminateProcess: {}",
                    e.kind()
                ))
            })? {
                return Ok(super::StopOutcome::AlreadyExited(status.code()));
            }

            let term_ok = unsafe { TerminateProcess(self.proc_handle.as_raw(), 1) };
            if term_ok == 0 {
                // P0-D: If `TerminateProcess` returned 0 because the process had ALREADY exited
                // right between `try_wait` and `TerminateProcess`, classify as `AlreadyExited`
                // instead of folding to `TerminatedByService`!
                if let Some(status) = self.try_wait().map_err(|e| {
                    ServiceError::MihomoOperation(format!(
                        "failed polling mihomo child PID {pid} after TerminateProcess error: {}",
                        e.kind()
                    ))
                })? {
                    return Ok(super::StopOutcome::AlreadyExited(status.code()));
                }
                let err = std::io::Error::last_os_error();
                return Err(ServiceError::MihomoOperation(format!(
                    "failed terminating mihomo child PID {pid}: {}",
                    err.kind()
                )));
            }

            // R4-06: Clone `Arc<OwnedHandle>` into `spawn_blocking` so the kernel handle remains
            // strictly alive for the full duration of `WaitForSingleObject` even if this future is
            // cancelled or dropped.
            let wait_handle = Arc::clone(&self.proc_handle);
            let timeout_ms = wait_timeout.as_millis().min(u32::MAX as u128) as u32;
            let wait_res = tokio::task::spawn_blocking(move || {
                let h = wait_handle.as_raw();
                let rc = unsafe { WaitForSingleObject(h, timeout_ms) };
                if rc == WAIT_OBJECT_0 {
                    let mut code: u32 = 1;
                    let ok = unsafe { GetExitCodeProcess(h, &mut code) };
                    if ok != 0 {
                        Ok(ExitStatus::from_raw(code))
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                } else if rc == WAIT_TIMEOUT {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "WaitForSingleObject timed out",
                    ))
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
            .await
            .map_err(|_| {
                ServiceError::MihomoOperation(format!(
                    "failed joining exit-wait task for mihomo child PID {pid}"
                ))
            })?;

            match wait_res {
                Ok(status) => {
                    self.exited = Some(status);
                    Ok(super::StopOutcome::TerminatedByService)
                }
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                    Err(ServiceError::MihomoOperation(format!(
                        "mihomo child PID {pid} did not exit within {}s kill confirmation timeout",
                        wait_timeout.as_secs().max(1)
                    )))
                }
                Err(err) => Err(ServiceError::MihomoOperation(format!(
                    "failed confirming mihomo child PID {pid} exit: {}",
                    err.kind()
                ))),
            }
        }
    }

    fn create_child_output_pipe() -> Result<(OwnedHandle, OwnedHandle), ServiceError> {
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let mut read_h: *mut c_void = ptr::null_mut();
        let mut write_h: *mut c_void = ptr::null_mut();
        if unsafe { CreatePipe(&mut read_h, &mut write_h, &mut sa, 0) } == 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "failed creating anonymous output pipe for mihomo: {}",
                std::io::Error::last_os_error().kind()
            )));
        }
        let read_guard = OwnedHandle::new(read_h).ok_or_else(|| {
            ServiceError::MihomoOperation("CreatePipe returned null read handle".into())
        })?;
        let write_guard = OwnedHandle::new(write_h).ok_or_else(|| {
            ServiceError::MihomoOperation("CreatePipe returned null write handle".into())
        })?;
        // Ensure parent read end is NEVER inherited by child so EOF triggers cleanly when child exits.
        if unsafe { SetHandleInformation(read_guard.as_raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "failed clearing inherit flag on mihomo pipe read handle: {}",
                std::io::Error::last_os_error().kind()
            )));
        }
        Ok((read_guard, write_guard))
    }

    fn open_inheritable_nul_stdin() -> Result<OwnedHandle, ServiceError> {
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let wide_nul: Vec<u16> = "NUL".encode_utf16().chain(std::iter::once(0)).collect();
        let raw = unsafe {
            CreateFileW(
                wide_nul.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &mut sa,
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        OwnedHandle::new(raw).ok_or_else(|| {
            ServiceError::MihomoOperation(format!(
                "failed opening NUL stdin handle for mihomo: {}",
                std::io::Error::last_os_error().kind()
            ))
        })
    }

    fn terminate_and_wait_sync(proc_handle: &OwnedHandle) -> bool {
        unsafe {
            TerminateProcess(proc_handle.as_raw(), 1);
            WaitForSingleObject(proc_handle.as_raw(), 3000) == WAIT_OBJECT_0
        }
    }

    /// Spawn `mihomo.exe` directly via Win32 `CreateProcessW(CREATE_NO_WINDOW | CREATE_SUSPENDED)`,
    /// retain `PROCESS_INFORMATION.hProcess` and `hThread`, bind `JobObjectGuard` BEFORE calling
    /// `ResumeThread(pi.hThread)`, strictly verify `ResumeThread == 1` (else `TerminateProcess` +
    /// `WaitForSingleObject` + close both handles + fail closed), and close `pi.hThread` (R3-10, R4-07).
    pub(super) fn spawn_suspended_with_job_object(
        mihomo_bin: &Path,
        data_dir: &Path,
        runtime_yaml_path: &Path,
        stderr_buffer: StderrRingBuffer,
        startup_events: StderrRingBuffer,
    ) -> Result<(WindowsManagedChild, u32, JobObjectGuard), ServiceError> {
        let bin_str = mihomo_bin.to_str().ok_or_else(|| {
            ServiceError::MihomoOperation("mihomo binary path is not valid UTF-8".into())
        })?;
        let data_str = data_dir.to_str().ok_or_else(|| {
            ServiceError::MihomoOperation("mihomo data_dir path is not valid UTF-8".into())
        })?;
        let cfg_str = runtime_yaml_path.to_str().ok_or_else(|| {
            ServiceError::MihomoOperation("runtime.yaml path is not valid UTF-8".into())
        })?;

        let cmdline = format!(
            "{} -d {} -f {}",
            escape_windows_cmdline_arg(bin_str),
            escape_windows_cmdline_arg(data_str),
            escape_windows_cmdline_arg(cfg_str),
        );
        let wide_app: Vec<u16> = mihomo_bin
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut wide_cmdline: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();

        let stdin_read = open_inheritable_nul_stdin()?;
        let (stdout_read, stdout_write) = create_child_output_pipe()?;
        let (stderr_read, stderr_write) = create_child_output_pipe()?;

        let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<StartupInfoW>() as u32;
        si.dw_flags = STARTF_USESTDHANDLES;
        si.h_std_input = stdin_read.as_raw();
        si.h_std_output = stdout_write.as_raw();
        si.h_std_error = stderr_write.as_raw();

        let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                wide_app.as_ptr(),
                wide_cmdline.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                1, // bInheritHandles = TRUE (only explicit inheritable stdio handles)
                CREATE_NO_WINDOW | CREATE_SUSPENDED,
                ptr::null_mut(),
                ptr::null(),
                &si,
                &mut pi,
            )
        };
        // R4-07: Capture `GetLastError()` IMMEDIATELY after `CreateProcessW` BEFORE `CloseHandle`
        // inside `drop(...)` can overwrite the thread's last-error value!
        let create_err = if created == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };

        // Immediately close parent's copies of child stdio handles regardless of CreateProcessW outcome.
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write);

        if let Some(err) = create_err {
            return Err(ServiceError::MihomoOperation(format!(
                "CreateProcessW(CREATE_SUSPENDED) failed spawning mihomo: {} (os_err={:?})",
                err.kind(),
                err.raw_os_error()
            )));
        }

        let proc_handle = OwnedHandle::new(pi.h_process).ok_or_else(|| {
            if !pi.h_thread.is_null() {
                unsafe { CloseHandle(pi.h_thread) };
            }
            ServiceError::MihomoOperation("CreateProcessW returned null hProcess".into())
        })?;
        let thread_handle = OwnedHandle::new(pi.h_thread).ok_or_else(|| {
            let _ = terminate_and_wait_sync(&proc_handle);
            ServiceError::MihomoOperation("CreateProcessW returned null hThread".into())
        })?;
        let pid = pi.dw_process_id;

        // 1. Bind suspended process directly via `pi.hProcess` BEFORE resuming `pi.hThread`.
        let job_object = match JobObjectGuard::attach_to_process(proc_handle.as_raw()) {
            Ok(job) => job,
            Err(attach_err) => {
                let confirmed = terminate_and_wait_sync(&proc_handle);
                drop(thread_handle);
                drop(proc_handle);
                return Err(ServiceError::MihomoOperation(format!(
                    "failed binding suspended mihomo child to Windows Job Object (fail-closed, err={:?}, cleanup_confirmed={confirmed})",
                    attach_err.raw_os_error()
                )));
            }
        };

        // 2. Resume the EXACT primary thread `pi.hThread` directly (ZERO Toolhelp32/OpenThread race!)
        //    and strictly require `ResumeThread(pi.hThread) == 1`.
        let prev_suspend_count = unsafe { ResumeThread(thread_handle.as_raw()) };
        if let Err(reason) = validate_resume_thread_count(prev_suspend_count) {
            let confirmed = terminate_and_wait_sync(&proc_handle);
            drop(thread_handle);
            drop(proc_handle);
            return Err(ServiceError::MihomoOperation(format!(
                "failed resuming suspended mihomo primary thread after Job Object bind: {reason} (cleanup_confirmed={confirmed})"
            )));
        }
        // Close `pi.hThread` immediately once primary thread is running.
        drop(thread_handle);

        // 3. Drain stdout and redacted stderr pipes on lightweight blocking threads so pipe buffers
        //    never stall mihomo.
        let mut stdout_file = unsafe { std::fs::File::from_raw_handle(stdout_read.into_raw()) };
        let _ = std::thread::Builder::new()
            .name("mihomo-stdout-drain".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut lines = super::TunLogLines::default();
                while let Ok(n) = stdout_file.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    lines.push(&buf[..n], &startup_events);
                }
                lines.finish(&startup_events);
            });

        let mut stderr_file = unsafe { std::fs::File::from_raw_handle(stderr_read.into_raw()) };
        let _ = std::thread::Builder::new()
            .name("mihomo-stderr-drain".into())
            .spawn(move || {
                let mut chunk = [0u8; 4096];
                let mut line_buf: Vec<u8> = Vec::with_capacity(256);
                loop {
                    match stderr_file.read(&mut chunk) {
                        Ok(0) | Err(_) => {
                            if !line_buf.is_empty() {
                                let text = String::from_utf8_lossy(&line_buf);
                                stderr_buffer.push_raw_line(&text);
                            }
                            break;
                        }
                        Ok(n) => {
                            for &b in &chunk[..n] {
                                if b == b'\n' {
                                    let text = String::from_utf8_lossy(&line_buf);
                                    stderr_buffer.push_raw_line(&text);
                                    line_buf.clear();
                                } else if line_buf.len() < MAX_SINGLE_STDERR_LINE_BYTES * 2 {
                                    line_buf.push(b);
                                }
                            }
                        }
                    }
                }
            });

        Ok((
            WindowsManagedChild {
                proc_handle: Arc::new(proc_handle),
                exited: None,
            },
            pid,
            job_object,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item80_whitelisted_stdout_events_drop_secrets_and_bound_input() {
        let ring = StderrRingBuffer::new(12, 1024);
        let mut lines = TunLogLines::default();
        lines.push(b"other secret=must-not-escape\nlevel=warning msg=\"[TUN] default interface changed by monitor, => utun10\"\n", &ring);
        lines.push(b"level=error msg=\"Start TUN listening error: configure tun interface: add route: 0/1: file exists https://secret.invalid/opaque\"\n", &ring);
        lines.push(
            b"[TUN] default interface changed by monitor, => customer-secret\n",
            &ring,
        );
        lines.push(&[b'x'; 2000], &ring);
        lines.finish(&ring);
        assert_eq!(
            ring.snapshot(),
            [
                "TUN default interface changed: utun10",
                "TUN startup error: route add: file exists",
                "TUN default interface changed: [redacted]",
            ]
        );
    }

    #[test]
    fn f23_stderr_ring_buffer_bounds_memory_and_redacts_secrets() {
        let ring = StderrRingBuffer::new(4, 512);
        for i in 0..10 {
            ring.push_raw_line(&format!(
                "level=error msg=\"line-{i} id:11111111-2222-4333-8444-555555555555 Bearer supersecrettoken https://sub.example.test/p?token=leaked 203.0.113.10\""
            ));
        }

        let snap = ring.snapshot();
        assert_eq!(snap.len(), 4);
        assert!(snap[0].contains("line-6"));
        assert!(snap[3].contains("line-9"));

        let joined = snap.join("\n");
        for secret in [
            "11111111-2222-4333-8444-555555555555",
            "supersecrettoken",
            "leaked",
            "203.0.113.10",
        ] {
            assert!(
                !joined.contains(secret),
                "stderr ring buffer leaked secret `{secret}`: {joined}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn f3_unix_protected_parent_rejects_root_writing_to_normal_user_dir() {
        let user_dir = Path::new("/Users/alice/Library/Application Support/ClaudeGuard");
        // Daemon running as root (euid=0) MUST reject a normal user's directory (uid=501).
        assert!(matches!(
            verify_unix_protected_parent_meta(user_dir, 0, 501, 0o700),
            Err(ServiceError::SecurityBoundary { .. })
        ));
        // Root daemon writing to root-owned 0700 service state dir succeeds.
        let svc_dir = Path::new("/Library/Application Support/ClaudeGuard");
        assert!(verify_unix_protected_parent_meta(svc_dir, 0, 0, 0o700).is_ok());
        // Group-writable dir rejected.
        assert!(matches!(
            verify_unix_protected_parent_meta(svc_dir, 0, 0, 0o770),
            Err(ServiceError::SecurityBoundary { .. })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n07_start_kill_and_bounded_wait_confirms_exit_on_sigterm_ignoring_child() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        // Let shell install its SIGTERM trap.
        tokio::time::sleep(Duration::from_millis(60)).await;

        let started = Instant::now();
        force_kill_and_confirm_exit(&mut child, pid, Duration::from_secs(2))
            .await
            .expect("start_kill + bounded wait must confirm SIGKILL exit");
        assert!(started.elapsed() < Duration::from_secs(2));
        // Confirm child is reaped / no longer alive.
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn r3_10_resume_thread_validation_requires_exact_suspend_count_one_and_quotes_cmdline() {
        assert!(validate_resume_thread_count(1).is_ok());
        assert!(validate_resume_thread_count(0).is_err());
        assert!(validate_resume_thread_count(2).is_err());
        assert!(validate_resume_thread_count(u32::MAX).is_err());

        assert_eq!(
            escape_windows_cmdline_arg(r"C:\ProgramData\mihomo.exe"),
            r"C:\ProgramData\mihomo.exe"
        );
        assert_eq!(
            escape_windows_cmdline_arg(r"C:\Program Files\Claude Guard\mihomo.exe"),
            r#""C:\Program Files\Claude Guard\mihomo.exe""#
        );
        assert_eq!(
            escape_windows_cmdline_arg(r#"C:\dir with space\"#),
            r#""C:\dir with space\\""#
        );
        assert_eq!(escape_windows_cmdline_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[cfg(unix)]
    #[test]
    fn p1_2_orphan_mihomo_reclaim_protects_against_pid_reuse_and_kills_verified_orphan() {
        use std::process::Command as StdCommand;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let state_path = mihomo_state_file_path(dir.path());

        // Spawn a real benign sleep process to simulate an orphaned child.
        let mut child = StdCommand::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let actual_exe = platform_user::resolve_unix_pid_executable_path(pid).unwrap();
        let actual_start = query_process_start_time_raw(pid).unwrap();

        // 0. P1-C: Malformed state JSON MUST return Err and PRESERVE state file fail-closed!
        atomic_write_protected_file(&state_path, b"{not valid json").unwrap();
        assert!(
            reclaim_orphaned_mihomo_state(&state_path, &actual_exe).is_err(),
            "malformed mihomo.state.json must fail closed"
        );
        assert!(
            state_path.exists(),
            "malformed mihomo.state.json must be preserved fail-closed"
        );

        // 0b. P1-C: Non-NotFound metadata error (ENOTDIR via file-as-parent) MUST return Err, NEVER Ok(None)!
        let not_a_dir_file = dir.path().join("regular-file-not-a-dir");
        fs::write(&not_a_dir_file, b"x").unwrap();
        let bad_state_path = not_a_dir_file.join("mihomo.state.json");
        assert!(
            matches!(
                reclaim_orphaned_mihomo_state(&bad_state_path, &actual_exe),
                Err(ServiceError::Io { .. })
            ),
            "non-NotFound symlink_metadata error must fail closed instead of returning Ok(None)"
        );

        // 0c. P1-C: Legacy v1 JSON (`process_start_time_secs` without schema_version >= 2) with
        //     a still-live PID MUST NOT be misclassified as PID reuse; MUST return Err & preserve file!
        let legacy_json = serde_json::json!({
            "pid": pid,
            "process_start_time_secs": actual_start / 1_000_000,
            "runtime_yaml_path": dir.path().join("runtime.yaml"),
            "exe_path": actual_exe.clone(),
        });
        atomic_write_protected_file(&state_path, legacy_json.to_string().as_bytes()).unwrap();
        assert!(
            reclaim_orphaned_mihomo_state(&state_path, &actual_exe).is_err(),
            "legacy v1 state file with live PID must fail closed instead of misclassifying as PID reuse"
        );
        assert!(
            state_path.exists(),
            "legacy v1 state file must be preserved while recorded PID is still live"
        );
        assert!(child.try_wait().unwrap().is_none());

        // 0d. P1-C: Unknown/None or zero start timestamp with a still-live PID MUST return Err & preserve file!
        for bad_raw in [None, Some(0)] {
            save_mihomo_state(
                &state_path,
                &PersistedMihomoState {
                    schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                    pid,
                    process_start_time_raw: bad_raw,
                    process_start_time_secs: None,
                    runtime_yaml_path: dir.path().join("runtime.yaml"),
                    exe_path: actual_exe.clone(),
                },
            )
            .unwrap();
            assert!(
                reclaim_orphaned_mihomo_state(&state_path, &actual_exe).is_err(),
                "unknown/zero start timestamp ({bad_raw:?}) with live PID must fail closed"
            );
            assert!(
                state_path.exists(),
                "state file with unknown/zero start timestamp must be preserved while PID is live"
            );
            assert!(child.try_wait().unwrap().is_none());
        }

        // 0e. P1-C: Live PID whose identity cannot be read (e.g. PID 1 when running non-root)
        //     MUST return Err and PRESERVE `mihomo.state.json` fail-closed!
        if platform_user::current_euid() != 0 {
            save_mihomo_state(
                &state_path,
                &PersistedMihomoState {
                    schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                    pid: 1,
                    process_start_time_raw: Some(12345),
                    process_start_time_secs: None,
                    runtime_yaml_path: dir.path().join("runtime.yaml"),
                    exe_path: actual_exe.clone(),
                },
            )
            .unwrap();
            assert!(
                reclaim_orphaned_mihomo_state(&state_path, &actual_exe).is_err(),
                "unreadable live PID identity must return Err fail-closed"
            );
            assert!(
                state_path.exists(),
                "mihomo.state.json must be preserved when live PID identity read fails"
            );
        }

        // 1. Simulated PID reuse (wrong full-precision start timestamp) -> MUST NOT kill child, just clears state!
        save_mihomo_state(
            &state_path,
            &PersistedMihomoState {
                schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                pid,
                process_start_time_raw: Some(actual_start.saturating_add(1)),
                process_start_time_secs: None,
                runtime_yaml_path: dir.path().join("runtime.yaml"),
                exe_path: actual_exe.clone(),
            },
        )
        .unwrap();
        let reused = reclaim_orphaned_mihomo_state(&state_path, &actual_exe).unwrap();
        assert_eq!(reused, None, "PID reuse mismatch must never be killed");
        assert!(
            child.try_wait().unwrap().is_none(),
            "child with mismatched start_time must still be alive"
        );
        assert!(!state_path.exists(), "stale state file must be cleared");

        // 2. Simulated wrong exe path -> MUST NOT kill child!
        save_mihomo_state(
            &state_path,
            &PersistedMihomoState {
                schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                pid,
                process_start_time_raw: Some(actual_start),
                process_start_time_secs: None,
                runtime_yaml_path: dir.path().join("runtime.yaml"),
                exe_path: PathBuf::from("/bin/nonexistent-mihomo"),
            },
        )
        .unwrap();
        let wrong_exe =
            reclaim_orphaned_mihomo_state(&state_path, Path::new("/bin/nonexistent-mihomo"))
                .unwrap();
        assert_eq!(wrong_exe, None);
        assert!(child.try_wait().unwrap().is_none());

        // 3. Exact PID + full-precision start_time + exe match -> MUST terminate orphan and return Some(pid)!
        save_mihomo_state(
            &state_path,
            &PersistedMihomoState {
                schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                pid,
                process_start_time_raw: Some(actual_start),
                process_start_time_secs: None,
                runtime_yaml_path: dir.path().join("runtime.yaml"),
                exe_path: actual_exe.clone(),
            },
        )
        .unwrap();
        let reclaimed = reclaim_orphaned_mihomo_state(&state_path, &actual_exe).unwrap();
        assert_eq!(reclaimed, Some(pid));
        assert!(!state_path.exists());
        // Reap zombie in parent.
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn p0_d_running_mihomo_stop_distinguishes_already_exited_from_service_termination() {
        // 1. Child already exited before stop -> `StopOutcome::AlreadyExited(Some(42))`.
        let exited_child = Command::new("/bin/sh")
            .args(["-c", "exit 42"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_exited = exited_child.id().unwrap();
        let mut exited_handle = RunningMihomo {
            #[cfg(target_os = "macos")]
            launch_identity: None,
            pid: pid_exited,
            controller: MihomoControllerClient::new(1, Zeroizing::new("secret".into())).unwrap(),
            child: Arc::new(tokio::sync::Mutex::new(exited_child)),
            stderr_buffer: StderrRingBuffer::new(4, 256),
            startup_events: StderrRingBuffer::default(),
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        let outcome = exited_handle
            .stop(false, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(outcome, StopOutcome::AlreadyExited(Some(42)));

        // 2. Child still alive when graceful stop (`force=false`) is called -> `StopOutcome::TerminatedByService`,
        //    whereas forceful SIGKILL (`force=true`) returns `StopOutcome::ForceKilledUnconfirmedOrigin` (r7 P0-D).
        let live_child_graceful = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_live_graceful = live_child_graceful.id().unwrap();
        let mut live_handle_graceful = RunningMihomo {
            #[cfg(target_os = "macos")]
            launch_identity: None,
            pid: pid_live_graceful,
            controller: MihomoControllerClient::new(1, Zeroizing::new("secret".into())).unwrap(),
            child: Arc::new(tokio::sync::Mutex::new(live_child_graceful)),
            stderr_buffer: StderrRingBuffer::new(4, 256),
            startup_events: StderrRingBuffer::default(),
        };
        let outcome_graceful = live_handle_graceful
            .stop(false, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(outcome_graceful, StopOutcome::TerminatedByService);

        let live_child_force = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_live_force = live_child_force.id().unwrap();
        let mut live_handle_force = RunningMihomo {
            #[cfg(target_os = "macos")]
            launch_identity: None,
            pid: pid_live_force,
            controller: MihomoControllerClient::new(1, Zeroizing::new("secret".into())).unwrap(),
            child: Arc::new(tokio::sync::Mutex::new(live_child_force)),
            stderr_buffer: StderrRingBuffer::new(4, 256),
            startup_events: StderrRingBuffer::default(),
        };
        let outcome_force = live_handle_force
            .stop(true, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(outcome_force, StopOutcome::ForceKilledUnconfirmedOrigin);

        // 3. r4 P0-D: Direct low-level `force_kill_and_confirm_exit` helper MUST return
        // `StopOutcome::AlreadyExited` (never fold to `TerminatedByService`) when a child has
        // already exited before SIGKILL is sent, AND `RunningMihomo::stop(force=true)` must
        // propagate `AlreadyExited` directly!
        let mut pre_exited = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 17")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pre_pid = pre_exited.id().unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let helper_outcome =
            force_kill_and_confirm_exit(&mut pre_exited, pre_pid, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(helper_outcome, StopOutcome::AlreadyExited(Some(17)));

        let force_exited = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 23")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_force_exited = force_exited.id().unwrap();
        let mut force_handle = RunningMihomo {
            #[cfg(target_os = "macos")]
            launch_identity: None,
            pid: pid_force_exited,
            controller: MihomoControllerClient::new(1, Zeroizing::new("secret".into())).unwrap(),
            child: Arc::new(tokio::sync::Mutex::new(force_exited)),
            stderr_buffer: StderrRingBuffer::new(4, 256),
            startup_events: StderrRingBuffer::default(),
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        let force_outcome = force_handle
            .stop(true, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(force_outcome, StopOutcome::AlreadyExited(Some(23)));

        // 4. r5 P0-D: Child exits `23` and remains in un-reaped zombie state `Z` AFTER the outer
        // liveness check and BEFORE `libc::kill(pid, SIGTERM)`. Even though `kill(zombie, SIGTERM)`
        // returns `0`, `stop_unix_after_initial_liveness_check(..., force=false, ...)` MUST return
        // `StopOutcome::AlreadyExited(Some(23))` (NEVER `TerminatedByService`)!
        let mut zombie_child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 23")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let zombie_pid = zombie_child.id().unwrap();
        // Wait for child to finish `exit 23` WITHOUT reaping it so it stays in zombie `Z` state!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let zombie_outcome = stop_unix_after_initial_liveness_check(
            &mut zombie_child,
            zombie_pid,
            false,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            zombie_outcome,
            StopOutcome::AlreadyExited(Some(23)),
            "un-reaped zombie child receiving SIGTERM rc==0 MUST be classified as AlreadyExited(Some(23)), NOT TerminatedByService"
        );

        // 5. Conversely, a genuinely live child killed by SIGTERM (`force=false`) returns `TerminatedByService`.
        let mut live_term_child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let live_term_pid = live_term_child.id().unwrap();
        let live_term_outcome = stop_unix_after_initial_liveness_check(
            &mut live_term_child,
            live_term_pid,
            false,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(live_term_outcome, StopOutcome::TerminatedByService);
    }

    /// r6 P0-D: Child already killed by an EXTERNAL `SIGKILL` (un-reaped zombie `Z`) BEFORE
    /// `stop_unix_after_initial_liveness_check` / `RunningMihomo::stop` sends any signal MUST be
    /// classified as `StopOutcome::AlreadyExited(None)` under BOTH `force=false` and `force=true`!
    #[cfg(unix)]
    #[tokio::test]
    async fn r6_p0_d_external_sigkill_zombie_returns_already_exited_for_both_force_false_and_true()
    {
        // Case A: External SIGKILL zombie -> `stop_unix_after_initial_liveness_check(..., force=false)`
        // sends SIGTERM (`rc == 0`), `wait()` returns `signal() == Some(SIGKILL)` while `sent_sigkill == false`.
        let mut ext_killed_graceful = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_a = ext_killed_graceful.id().unwrap();
        assert_eq!(
            unsafe { libc::kill(pid_a as libc::pid_t, libc::SIGKILL) },
            0
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        let out_a = stop_unix_after_initial_liveness_check(
            &mut ext_killed_graceful,
            pid_a,
            false,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            out_a,
            StopOutcome::AlreadyExited(None),
            "external SIGKILL zombie under force=false MUST return AlreadyExited(None), NOT TerminatedByService"
        );

        // Case B: External SIGKILL zombie -> `stop_unix_after_initial_liveness_check(..., force=true)`
        // observes exit in `try_wait()` BEFORE sending SIGKILL (`sent_sigkill == false`).
        let mut ext_killed_force = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_b = ext_killed_force.id().unwrap();
        assert_eq!(
            unsafe { libc::kill(pid_b as libc::pid_t, libc::SIGKILL) },
            0
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        let out_b = stop_unix_after_initial_liveness_check(
            &mut ext_killed_force,
            pid_b,
            true,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            out_b,
            StopOutcome::AlreadyExited(None),
            "external SIGKILL zombie under force=true MUST return AlreadyExited(None), NOT TerminatedByService"
        );

        // Case C & D: End-to-end `RunningMihomo::stop(false)` and `RunningMihomo::stop(true)`
        // on external SIGKILL zombies.
        for force_flag in [false, true] {
            let child = Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap();
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut handle = RunningMihomo {
                #[cfg(target_os = "macos")]
                launch_identity: None,
                pid,
                controller: MihomoControllerClient::new(1, Zeroizing::new("secret".into()))
                    .unwrap(),
                child: Arc::new(tokio::sync::Mutex::new(child)),
                stderr_buffer: StderrRingBuffer::new(4, 256),
                startup_events: StderrRingBuffer::default(),
            };
            let outcome = handle
                .stop(force_flag, Duration::from_secs(1))
                .await
                .unwrap();
            assert_eq!(
                outcome,
                StopOutcome::AlreadyExited(None),
                "RunningMihomo::stop(force={force_flag}) on external SIGKILL zombie MUST return AlreadyExited(None)"
            );
        }
    }

    #[cfg(unix)]
    async fn spawn_sigterm_ignoring_escalation_child() -> (Child, u32) {
        use tokio::time::{timeout_at, Instant};

        const TIME_LIMIT: Duration = Duration::from_secs(3);
        let spawn_started = Instant::now();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM && printf R && exec /bin/sleep 30 >/dev/null"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|err| {
                panic!(
                    "case 2 (graceful escalation): stage=spawn pid=none elapsed={:?} error={:?} cleanup=no child",
                    spawn_started.elapsed(),
                    err.kind()
                )
            });
        let pid = child.id();
        let started = Instant::now();
        let deadline = started + TIME_LIMIT;

        // SIGTERM remains ignored across exec, which keeps sleep in the same child
        // process. The pipe carries only the byte written after trap succeeds.
        let readiness = match child.stdout.take() {
            Some(mut pipe) => {
                let mut byte = [0];
                match timeout_at(deadline, pipe.read(&mut byte)).await {
                    Err(_) => Err("readiness deadline elapsed".into()),
                    Ok(Err(err)) => Err(format!("read error: {:?}", err.kind())),
                    Ok(Ok(0)) => Err("EOF before readiness byte".into()),
                    Ok(Ok(_)) if byte != [b'R'] => Err("unexpected readiness byte".into()),
                    Ok(Ok(_)) => match child.try_wait() {
                        Ok(Some(status)) => Err(format!("child exited at readiness: {status}")),
                        Ok(None) if Instant::now() >= deadline => {
                            Err("readiness deadline elapsed".into())
                        }
                        Ok(None) => pid.ok_or_else(|| "missing child PID".into()),
                        Err(err) => Err(format!("child liveness check error: {:?}", err.kind())),
                    },
                }
            }
            None => Err("missing readiness pipe".into()),
        };
        match readiness {
            Ok(pid) => (child, pid),
            Err(reason) => {
                let elapsed = started.elapsed();
                let cleanup_deadline = Instant::now() + TIME_LIMIT;
                let kill_error = child.start_kill().err().map(|err| err.kind());
                let cleanup = match timeout_at(cleanup_deadline, child.wait()).await {
                    Ok(Ok(status)) => format!("reaped ({status})"),
                    Ok(Err(err)) => format!("reap unconfirmed (wait error: {:?})", err.kind()),
                    Err(_) => "reap unconfirmed (cleanup deadline elapsed)".into(),
                };
                panic!(
                    "case 2 (graceful escalation): stage=readiness pid={pid:?} elapsed={elapsed:?} error={reason}; cleanup={cleanup} kill_error={kill_error:?}"
                );
            }
        }
    }

    /// r7 P0-D deterministic timing checkpoint:
    /// Inject an external `SIGKILL` strictly AFTER the final `try_wait()` returns `None` and
    /// strictly BEFORE `libc::kill(pid, SIGKILL)` runs, confirming via `waitid(P_PID, pid,
    /// &mut siginfo, WEXITED | WNOWAIT)` that the child is an un-reaped `CLD_KILLED / SIGKILL`
    /// zombie, then allow the service's own `kill(SIGKILL)` + `wait()` + classification to proceed.
    /// Verify BOTH `force=true` AND `force=false` (SIGTERM ignored -> SIGKILL escalation) NEVER
    /// return `StopOutcome::TerminatedByService`!
    #[cfg(unix)]
    #[tokio::test]
    async fn r7_p0_d_external_sigkill_between_final_try_wait_and_kill_never_returns_terminated_by_service(
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};

        let inject_external_sigkill_zombie = |hook_fired: &AtomicBool, target_pid: u32| {
            let krc = unsafe { libc::kill(target_pid as libc::pid_t, libc::SIGKILL) };
            assert_eq!(krc, 0, "external SIGKILL to PID {target_pid} failed");
            let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let wrc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    target_pid as libc::id_t,
                    &mut siginfo,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            assert_eq!(
                wrc, 0,
                "waitid(WEXITED | WNOWAIT) must confirm un-reaped zombie for PID {target_pid}"
            );
            assert_eq!(
                siginfo.si_code,
                libc::CLD_KILLED,
                "expected CLD_KILLED in waitid siginfo"
            );
            assert_eq!(
                siginfo.si_status,
                libc::SIGKILL,
                "expected SIGKILL in waitid siginfo"
            );
            hook_fired.store(true, Ordering::SeqCst);
        };

        // Case 1: Direct force kill (`force=true`) with external SIGKILL right between try_wait() & kill(SIGKILL).
        let hook_fired_1 = AtomicBool::new(false);
        let mut child_force = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid_1 = child_force.id().unwrap();
        let hook_1 = |pid: u32| inject_external_sigkill_zombie(&hook_fired_1, pid);
        let out_1 = stop_unix_after_initial_liveness_check_inner(
            &mut child_force,
            pid_1,
            true,
            Duration::from_secs(1),
            Some(&hook_1),
        )
        .await
        .unwrap();
        assert!(hook_fired_1.load(Ordering::SeqCst));
        assert_eq!(
            out_1,
            StopOutcome::ForceKilledUnconfirmedOrigin,
            "r7 P0-D: force=true with external SIGKILL between try_wait & kill MUST NEVER return TerminatedByService (got {out_1:?})"
        );

        // Case 2: Graceful stop (`force=false`) on a child ignoring SIGTERM -> escalates to SIGKILL,
        // with external SIGKILL injected right between final try_wait() & kill(SIGKILL).
        let hook_fired_2 = AtomicBool::new(false);
        let (mut child_escalate, pid_2) = spawn_sigterm_ignoring_escalation_child().await;
        let hook_2 = |pid: u32| inject_external_sigkill_zombie(&hook_fired_2, pid);
        let out_2 = stop_unix_after_initial_liveness_check_inner(
            &mut child_escalate,
            pid_2,
            false,
            Duration::from_millis(120),
            Some(&hook_2),
        )
        .await
        .unwrap();
        assert!(hook_fired_2.load(Ordering::SeqCst));
        assert_eq!(
            out_2,
            StopOutcome::ForceKilledUnconfirmedOrigin,
            "r7 P0-D: force=false SIGTERM->SIGKILL escalation with external SIGKILL between try_wait & kill MUST NEVER return TerminatedByService (got {out_2:?})"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_kill_on_close_terminates_child_within_3s() {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;

        struct ChildDropGuard(Option<std::process::Child>);
        impl Drop for ChildDropGuard {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        let ping_bin = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .map(|r| r.join("System32").join("ping.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("ping.exe"));

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const WAIT_OBJECT_0: u32 = 0x0000_0000;
        const WAIT_TIMEOUT: u32 = 0x0000_0102;
        const STILL_ACTIVE: u32 = 259;

        let child = std::process::Command::new(&ping_bin)
            .args(["-n", "30", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("must spawn harmless Windows ping.exe child process");
        let mut guard = ChildDropGuard(Some(child));

        let proc_raw = guard.0.as_ref().unwrap().as_raw_handle();
        let job = windows_proc::JobObjectGuard::attach_to_process(proc_raw)
            .expect("must attach child process to production JobObjectGuard");

        // Confirm the child remains alive while JobObjectGuard is held open.
        let (pre_wait_rc, _) = windows_proc::wait_for_exit_ms(proc_raw, 100);
        assert_eq!(
            pre_wait_rc, WAIT_TIMEOUT,
            "child must remain alive before JobObjectGuard drop (rc={pre_wait_rc:#x})"
        );
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "child must still be running before JobObjectGuard drop"
        );

        // Dropping the JobObjectGuard closes the only Job Object handle (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
        drop(job);

        let (wait_rc, exit_code) = windows_proc::wait_for_exit_ms(proc_raw, 3000);
        assert_eq!(
            wait_rc, WAIT_OBJECT_0,
            "Windows kernel must terminate child within 3s of JobObjectGuard close (rc={wait_rc:#x})"
        );
        let code = exit_code.expect("GetExitCodeProcess must succeed after WAIT_OBJECT_0");
        assert_ne!(
            code, STILL_ACTIVE,
            "child exit code must not remain STILL_ACTIVE after JobObjectGuard close"
        );
        let status = guard
            .0
            .as_mut()
            .unwrap()
            .try_wait()
            .expect("try_wait must succeed")
            .expect("child process must have exited");
        let _ = status;
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_protected_file_creates_missing_parent_0700_under_umask_0002() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        if let Some(target_raw) = std::env::var_os("CG_UMASK_0002_MIHOMO_PROTECTED_TARGET") {
            unsafe { libc::umask(0o002) };
            let secret_path = PathBuf::from(target_raw);
            atomic_write_protected_file(&secret_path, b"umask-0002-secret").unwrap();
            let parent = secret_path.parent().unwrap();
            assert_eq!(
                fs::symlink_metadata(parent.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(parent).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(&secret_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            return;
        }

        let dir = TempDir::new().unwrap();
        let target = dir
            .path()
            .join("fresh_teamkey_wrap")
            .join("ClaudeGuard")
            .join("teamkey.bin");
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(&exe)
            .args([
                "--exact",
                "mihomo::tests::atomic_write_protected_file_creates_missing_parent_0700_under_umask_0002",
                "--nocapture",
            ])
            .env("CG_UMASK_0002_MIHOMO_PROTECTED_TARGET", &target)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "child mihomo umask 0002 check failed: {status}"
        );

        // Existing external 0o755 non-product directory MUST NOT be altered to 0700 by
        // `atomic_write_protected_file`, and existing 0o775 dir MUST be rejected.
        let bad_dir = dir.path().join("external_0775");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(atomic_write_protected_file(&bad_dir.join("teamkey.bin"), b"nope").is_err());
        assert_eq!(
            fs::symlink_metadata(&bad_dir).unwrap().permissions().mode() & 0o777,
            0o775
        );
    }
}
