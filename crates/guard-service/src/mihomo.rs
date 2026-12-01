use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use config_compiler::{
    apply_protected_dir_acl, sanitize_subprocess_text, verify_protected_dir_chain,
    ProtectedFileAclPolicy, ProtectedTempFile,
};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::AsyncReadExt;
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

/// Handle to a running managed `mihomo` child process.
pub struct RunningMihomo {
    pid: u32,
    controller: MihomoControllerClient,
    child: Child,
    stderr_buffer: StderrRingBuffer,
    /// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (F-5, R-05) so an
    /// unexpected daemon crash cannot leave an orphaned `mihomo.exe` holding Wintun/routes.
    /// Mandatory on Windows: spawn fails closed if Job Object binding fails.
    #[cfg(windows)]
    _job_object: windows_job::JobObjectGuard,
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

    /// Stop the managed `mihomo` child and affirmatively confirm process exit (R-05):
    /// - Unix: when `!force`, sends `SIGTERM` and awaits exit up to `grace_period`, then escalates
    ///   to `SIGKILL` + confirmed `wait`. Never swallows `kill`/`wait` errors: only returns `Ok(())`
    ///   when exit is confirmed.
    /// - Windows: because `mihomo.exe` is spawned headless (`CREATE_NO_WINDOW`) without a shared
    ///   service console, `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT)` cannot reliably reach it;
    ///   Windows performs explicit bounded termination (`child.kill()` + confirmed `child.wait()`)
    ///   backed by the mandatory `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object. Real Windows
    ///   Wintun/route teardown requires Step 5 hardware verification.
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

        // N-07: Use non-blocking `start_kill()` followed by a strictly bounded `wait()` timeout
        // (never Tokio's `Child::kill().await`, which internally blocks on an unbounded `wait()`).
        force_kill_and_confirm_exit(&mut self.child, self.pid, Duration::from_secs(3)).await
    }
}

/// Immediately signal forceful termination via `Child::start_kill()` (non-blocking) and await exit
/// strictly within `wait_timeout` (N-07). Never swallows kill or wait errors.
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
    let mut cmd = Command::new(mihomo_bin);
    cmd.arg("-d")
        .arg(data_dir)
        .arg("-f")
        .arg(runtime_yaml_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        // N-07: Spawn headless (`CREATE_NO_WINDOW`) AND suspended (`CREATE_SUSPENDED`) so the
        // child executes ZERO instructions before being bound to our mandatory Job Object!
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    }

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

    // R-05 + N-07: Bind suspended child to mandatory Windows Job Object BEFORE resuming its
    // primary thread; if attach or resume fails, confirm termination and fail closed.
    #[cfg(windows)]
    let job_object = match child
        .raw_handle()
        .ok_or(())
        .and_then(windows_job::JobObjectGuard::attach_to_process)
    {
        Ok(job) => {
            if windows_job::resume_suspended_process_threads(pid).is_err() {
                let kill_res =
                    force_kill_and_confirm_exit(&mut child, pid, Duration::from_secs(3)).await;
                let suffix = match kill_res {
                    Ok(()) => String::new(),
                    Err(e) => format!(" (and termination confirmation failed: {e})"),
                };
                return Err(ServiceError::MihomoOperation(format!(
                    "failed resuming suspended mihomo child after Windows Job Object bind{suffix}"
                )));
            }
            job
        }
        Err(()) => {
            let kill_res =
                force_kill_and_confirm_exit(&mut child, pid, Duration::from_secs(3)).await;
            let suffix = match kill_res {
                Ok(()) => String::new(),
                Err(e) => format!(" (and termination confirmation failed: {e})"),
            };
            return Err(ServiceError::MihomoOperation(format!(
                "failed binding suspended mihomo child to Windows Job Object (fail-closed){suffix}"
            )));
        }
    };

    // R-07: Bind controller client to the exact spawned child PID so ZERO Bearer secrets are
    // ever transmitted unless OS kernel socket tables confirm this PID listens on `controller_port`.
    let controller = MihomoControllerClient::new_for_pid(
        controller_port,
        controller_secret,
        Some(pid),
    )?;

    let stderr_buffer = StderrRingBuffer::default();

    // Drain stdout continuously and capture bounded redacted stderr lines so pipe buffers never stall mihomo.
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(drain_async_stream(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(drain_stderr_to_ring_buffer(stderr, stderr_buffer.clone()));
    }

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

async fn drain_async_stream<R: tokio::io::AsyncRead + Unpin>(mut reader: R) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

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
mod windows_job {
    use std::ffi::c_void;
    use std::ptr;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;

    #[repr(C)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }

    #[repr(C)]
    #[derive(Default)]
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
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Thread32First(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
        fn Thread32Next(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
        fn OpenThread(dw_desired_access: u32, b_inherit_handle: i32, dw_thread_id: u32)
            -> *mut c_void;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub(super) struct JobObjectGuard(*mut c_void);

    // SAFETY: Win32 Job Object handles can be moved across threads and closed from any thread.
    unsafe impl Send for JobObjectGuard {}
    unsafe impl Sync for JobObjectGuard {}

    impl Drop for JobObjectGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    impl JobObjectGuard {
        pub(super) fn attach_to_process(proc_handle: *mut c_void) -> Result<Self, ()> {
            let job = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
            if job.is_null() {
                return Err(());
            }
            let guard = Self(job);
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    guard.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(());
            }
            let assigned = unsafe { AssignProcessToJobObject(guard.0, proc_handle) };
            if assigned == 0 {
                return Err(());
            }
            Ok(guard)
        }
    }

    /// Resume the suspended primary thread(s) of `pid` AFTER `AssignProcessToJobObject` succeeded
    /// so `mihomo.exe` executes ZERO instructions outside its mandatory Job Object (N-07).
    pub(super) fn resume_suspended_process_threads(pid: u32) -> Result<(), ()> {
        let invalid = (-1isize) as *mut c_void;
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap.is_null() || snap == invalid {
            return Err(());
        }
        let mut entry = ThreadEntry32 {
            dw_size: std::mem::size_of::<ThreadEntry32>() as u32,
            cnt_usage: 0,
            th32_thread_id: 0,
            th32_owner_process_id: 0,
            tp_base_pri: 0,
            tp_delta_pri: 0,
            dw_flags: 0,
        };
        let mut resumed_any = false;
        if unsafe { Thread32First(snap, &mut entry) } != 0 {
            loop {
                if entry.th32_owner_process_id == pid {
                    let th = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id) };
                    if !th.is_null() {
                        let prev = unsafe { ResumeThread(th) };
                        unsafe {
                            CloseHandle(th);
                        }
                        if prev != u32::MAX {
                            resumed_any = true;
                        }
                    }
                }
                entry.dw_size = std::mem::size_of::<ThreadEntry32>() as u32;
                if unsafe { Thread32Next(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            CloseHandle(snap);
        }
        if resumed_any {
            Ok(())
        } else {
            Err(())
        }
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
}
