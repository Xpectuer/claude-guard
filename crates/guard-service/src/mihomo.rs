use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
#[cfg(unix)]
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use config_compiler::{
    apply_protected_dir_acl, sanitize_subprocess_text, verify_protected_dir_chain,
    ProtectedFileAclPolicy, ProtectedTempFile,
};
use rand::rngs::OsRng;
use rand::RngCore;
#[cfg(unix)]
use tokio::io::AsyncReadExt;
#[cfg(unix)]
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::controller::MihomoControllerClient;
use crate::error::ServiceError;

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
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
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

/// Handle to a running managed `mihomo` child process.
pub struct RunningMihomo {
    pid: u32,
    controller: MihomoControllerClient,
    child: ManagedChild,
    stderr_buffer: StderrRingBuffer,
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

    /// Non-blocking check whether the child process has exited unexpectedly.
    pub fn try_check_exited(&mut self) -> Result<Option<std::process::ExitStatus>, ServiceError> {
        self.child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!(
                "failed polling mihomo child status: {}",
                e.kind()
            ))
        })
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
    ) -> Result<(), ServiceError> {
        if self.try_check_exited()?.is_some() {
            return Ok(());
        }

        #[cfg(unix)]
        if !force {
            // Send SIGTERM for graceful TUN & routing teardown.
            let rc = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) };
            if rc == 0 {
                match tokio::time::timeout(grace_period, self.child.wait()).await {
                    Ok(Ok(_exit_status)) => return Ok(()),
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
            }
        }

        #[cfg(not(unix))]
        let _ = (force, grace_period);

        // N-07: Non-blocking termination signal followed by strictly bounded exit confirmation.
        force_kill_and_confirm_exit(&mut self.child, self.pid, Duration::from_secs(3)).await
    }
}

/// Immediately signal forceful termination and await exit strictly within `wait_timeout` (N-07).
#[cfg(unix)]
async fn force_kill_and_confirm_exit(
    child: &mut Child,
    pid: u32,
    wait_timeout: Duration,
) -> Result<(), ServiceError> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }

    if let Err(kill_err) = child.start_kill() {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        return Err(ServiceError::MihomoOperation(format!(
            "failed signaling termination to mihomo child PID {pid}: {}",
            kill_err.kind()
        )));
    }

    match tokio::time::timeout(wait_timeout, child.wait()).await {
        Ok(Ok(_exit_status)) => Ok(()),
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
) -> Result<(), ServiceError> {
    child.force_kill_and_confirm_exit(pid, wait_timeout).await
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
    let stderr_buffer = StderrRingBuffer::default();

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

        let mut child = cmd.spawn().map_err(|e| {
            ServiceError::MihomoOperation(format!("failed to spawn mihomo process: {}", e.kind()))
        })?;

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
            tokio::spawn(drain_async_stream(stdout));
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
    let (mut child, pid, job_object) = windows_proc::spawn_suspended_with_job_object(
        mihomo_bin,
        data_dir,
        runtime_yaml_path,
        stderr_buffer.clone(),
    )?;

    // R-07: Bind controller client to the exact spawned child PID so ZERO Bearer secrets are
    // ever transmitted unless OS kernel socket tables confirm this PID listens on `controller_port`.
    let controller = MihomoControllerClient::new_for_pid(
        controller_port,
        controller_secret,
        Some(pid),
    )?;

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!("failed checking mihomo startup: {}", e.kind()))
        })? {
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
            return Ok(RunningMihomo {
                pid,
                controller,
                child,
                stderr_buffer,
                #[cfg(windows)]
                _job_object: job_object,
            });
        }

        if start.elapsed() >= startup_timeout {
            let kill_res =
                force_kill_and_confirm_exit(&mut child, pid, Duration::from_secs(3)).await;
            let suffix = match kill_res {
                Ok(()) => String::new(),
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

#[cfg(unix)]
async fn drain_async_stream<R: tokio::io::AsyncRead + Unpin>(mut reader: R) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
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
            reason: format!(
                "parent directory must not be group/world-writable (mode {mode:04o})"
            ),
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
    let parent = path.parent().ok_or_else(|| ServiceError::SecurityBoundary {
        path: path.to_path_buf(),
        reason: "protected file path has no parent directory".into(),
    })?;

    // R-03: Verify the ENTIRE existing ancestor directory chain from root before creating
    // missing subdirectories or writing files.
    verify_protected_dir_chain(parent, "protected file parent directory")
        .map_err(ServiceError::from_dir_trust_error)?;

    if fs::symlink_metadata(parent).is_err() {
        fs::create_dir_all(parent).map_err(|source| ServiceError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        apply_protected_dir_acl(parent).map_err(ServiceError::from_dir_trust_error)?;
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

#[cfg(windows)]
mod windows_proc {
    use std::ffi::c_void;
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::ExitStatus;
    use std::ptr;
    use std::time::Duration;

    use super::{
        escape_windows_cmdline_arg, validate_resume_thread_count, StderrRingBuffer,
        MAX_SINGLE_STDERR_LINE_BYTES,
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
        fn CreateJobObjectW(
            lp_job_attributes: *mut c_void,
            lp_name: *const u16,
        ) -> *mut c_void;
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
        pub(super) fn attach_to_process(proc_handle: *mut c_void) -> Result<Self, ()> {
            let job = OwnedHandle::new(unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) })
                .ok_or(())?;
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
                return Err(());
            }
            let assigned = unsafe { AssignProcessToJobObject(job.as_raw(), proc_handle) };
            if assigned == 0 {
                return Err(());
            }
            Ok(Self { _handle: job })
        }
    }

    /// Direct Win32 `PROCESS_INFORMATION.hProcess`-backed child handle (R3-10).
    pub(super) struct WindowsManagedChild {
        proc_handle: OwnedHandle,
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
        ) -> Result<(), ServiceError> {
            if matches!(self.try_wait(), Ok(Some(_))) {
                return Ok(());
            }

            let term_ok = unsafe { TerminateProcess(self.proc_handle.as_raw(), 1) };
            if term_ok == 0 && !matches!(self.try_wait(), Ok(Some(_))) {
                let err = std::io::Error::last_os_error();
                return Err(ServiceError::MihomoOperation(format!(
                    "failed terminating mihomo child PID {pid}: {}",
                    err.kind()
                )));
            }

            let raw_addr = self.proc_handle.as_raw() as usize;
            let timeout_ms = wait_timeout.as_millis().min(u32::MAX as u128) as u32;
            let wait_res = tokio::task::spawn_blocking(move || {
                let h = raw_addr as *mut c_void;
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
                    Ok(())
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

    fn terminate_and_wait_sync(proc_handle: &OwnedHandle) {
        unsafe {
            TerminateProcess(proc_handle.as_raw(), 1);
            WaitForSingleObject(proc_handle.as_raw(), 3000);
        }
    }

    /// Spawn `mihomo.exe` directly via Win32 `CreateProcessW(CREATE_NO_WINDOW | CREATE_SUSPENDED)`,
    /// retain `PROCESS_INFORMATION.hProcess` and `hThread`, bind `JobObjectGuard` BEFORE calling
    /// `ResumeThread(pi.hThread)`, strictly verify `ResumeThread == 1` (else `TerminateProcess` +
    /// `WaitForSingleObject` + close both handles + fail closed), and close `pi.hThread` (R3-10).
    pub(super) fn spawn_suspended_with_job_object(
        mihomo_bin: &Path,
        data_dir: &Path,
        runtime_yaml_path: &Path,
        stderr_buffer: StderrRingBuffer,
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
        // Immediately close parent's copies of child stdio handles regardless of CreateProcessW outcome.
        drop(stdin_read);
        drop(stdout_write);
        drop(stderr_write);

        if created == 0 {
            return Err(ServiceError::MihomoOperation(format!(
                "CreateProcessW(CREATE_SUSPENDED) failed spawning mihomo: {}",
                std::io::Error::last_os_error().kind()
            )));
        }

        let proc_handle = OwnedHandle::new(pi.h_process).ok_or_else(|| {
            if !pi.h_thread.is_null() {
                unsafe { CloseHandle(pi.h_thread) };
            }
            ServiceError::MihomoOperation("CreateProcessW returned null hProcess".into())
        })?;
        let thread_handle = OwnedHandle::new(pi.h_thread).ok_or_else(|| {
            terminate_and_wait_sync(&proc_handle);
            ServiceError::MihomoOperation("CreateProcessW returned null hThread".into())
        })?;
        let pid = pi.dw_process_id;

        // 1. Bind suspended process directly via `pi.hProcess` BEFORE resuming `pi.hThread`.
        let job_object = match JobObjectGuard::attach_to_process(proc_handle.as_raw()) {
            Ok(job) => job,
            Err(()) => {
                terminate_and_wait_sync(&proc_handle);
                drop(thread_handle);
                drop(proc_handle);
                return Err(ServiceError::MihomoOperation(
                    "failed binding suspended mihomo child to Windows Job Object (fail-closed)"
                        .into(),
                ));
            }
        };

        // 2. Resume the EXACT primary thread `pi.hThread` directly (ZERO Toolhelp32/OpenThread race!)
        //    and strictly require `ResumeThread(pi.hThread) == 1`.
        let prev_suspend_count = unsafe { ResumeThread(thread_handle.as_raw()) };
        if let Err(reason) = validate_resume_thread_count(prev_suspend_count) {
            terminate_and_wait_sync(&proc_handle);
            drop(thread_handle);
            drop(proc_handle);
            return Err(ServiceError::MihomoOperation(format!(
                "failed resuming suspended mihomo primary thread after Job Object bind: {reason}"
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
                while let Ok(n) = stdout_file.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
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
                proc_handle,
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

        assert_eq!(escape_windows_cmdline_arg(r"C:\ProgramData\mihomo.exe"), r"C:\ProgramData\mihomo.exe");
        assert_eq!(
            escape_windows_cmdline_arg(r"C:\Program Files\Claude Guard\mihomo.exe"),
            r#""C:\Program Files\Claude Guard\mihomo.exe""#
        );
        assert_eq!(
            escape_windows_cmdline_arg(r#"C:\dir with space\"#),
            r#""C:\dir with space\\""#
        );
        assert_eq!(
            escape_windows_cmdline_arg(r#"a"b"#),
            r#""a\"b""#
        );
    }
}
