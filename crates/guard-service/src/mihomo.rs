use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use config_compiler::{sanitize_subprocess_text, verify_protected_dir_chain};
use rand::rngs::OsRng;
use rand::RngCore;
use tempfile::Builder;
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

        // Forceful termination fallback with mandatory exit confirmation (never swallow errors).
        if let Err(kill_err) = self.child.kill().await {
            // If the process already exited just before `kill`, `try_wait` will confirm it.
            if self.try_check_exited()?.is_some() {
                return Ok(());
            }
            return Err(ServiceError::MihomoOperation(format!(
                "failed terminating mihomo child PID {}: {}",
                self.pid,
                kill_err.kind()
            )));
        }

        match tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await {
            Ok(Ok(_exit_status)) => Ok(()),
            Ok(Err(wait_err)) => Err(ServiceError::MihomoOperation(format!(
                "failed confirming mihomo child PID {} exit: {}",
                self.pid,
                wait_err.kind()
            ))),
            Err(_) => Err(ServiceError::MihomoOperation(format!(
                "mihomo child PID {} did not exit within 3s kill confirmation timeout",
                self.pid
            ))),
        }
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
        // Suppress console window creation for headless Windows service child processes.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| {
        ServiceError::MihomoOperation(format!("failed to spawn mihomo process: {}", e.kind()))
    })?;

    let pid = match child.id() {
        Some(p) => p,
        None => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(ServiceError::MihomoOperation(
                "spawned mihomo process exited immediately without PID".into(),
            ));
        }
    };

    // R-05: Windows Job Object binding is MANDATORY (fail-closed); if attachment fails,
    // immediately terminate the child so an unguarded process can never continue running.
    #[cfg(windows)]
    let job_object = match child
        .raw_handle()
        .ok_or(())
        .and_then(windows_job::JobObjectGuard::attach_to_process)
    {
        Ok(job) => job,
        Err(()) => {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
            return Err(ServiceError::MihomoOperation(
                "failed binding managed mihomo child to Windows Job Object (fail-closed)".into(),
            ));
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
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(ServiceError::MihomoOperation(format!(
                "mihomo external-controller did not become ready within {}s",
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
    // missing subdirectories or writing files (Unix ownership/mode/symlinks & Windows reparse/owner/DACL).
    verify_protected_dir_chain(parent, "protected file parent directory")
        .map_err(ServiceError::from_dir_trust_error)?;

    if fs::symlink_metadata(parent).is_err() {
        fs::create_dir_all(parent).map_err(|source| ServiceError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
                ServiceError::Io {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
        }
        #[cfg(windows)]
        {
            windows_dacl::apply_protected_dacl_to_path(parent, true)?;
        }
    }

    // Re-verify full ancestor chain now that `parent` is guaranteed to exist.
    verify_protected_dir_chain(parent, "protected file parent directory")
        .map_err(ServiceError::from_dir_trust_error)?;

    if let Ok(target_meta) = fs::symlink_metadata(path) {
        if target_meta.file_type().is_symlink() {
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "target file must not be a symlink".into(),
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (target_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(ServiceError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: "target file must not be a Windows reparse point".into(),
                });
            }
        }
    }

    let mut tmp = Builder::new()
        .prefix(".claude-guard-protected.tmp.")
        .tempfile_in(parent)
        .map_err(|source| ServiceError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| ServiceError::Io {
                path: tmp.path().to_path_buf(),
                source,
            })?;
    }

    #[cfg(windows)]
    {
        windows_dacl::apply_protected_dacl_to_handle(tmp.as_file(), tmp.path())?;
    }

    tmp.write_all(bytes).map_err(|source| ServiceError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| ServiceError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;

    tmp.persist(path).map_err(|e| ServiceError::Io {
        path: path.to_path_buf(),
        source: e.error,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let persisted_meta = fs::symlink_metadata(path).map_err(|source| ServiceError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !persisted_meta.file_type().is_file() {
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "persisted protected file is no longer a regular file".into(),
            });
        }
        let persisted_mode = persisted_meta.permissions().mode() & 0o7777;
        if (persisted_mode & 0o077) != 0 {
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!(
                    "persisted protected file has overly permissive mode {persisted_mode:04o} (expected 0600)"
                ),
            });
        }
    }

    #[cfg(windows)]
    {
        windows_dacl::apply_protected_dacl_to_path(path, false)?;
    }

    Ok(())
}

#[cfg(windows)]
mod windows_job {
    use std::ffi::c_void;
    use std::ptr;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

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
}

#[cfg(windows)]
mod windows_dacl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use crate::error::ServiceError;
    use crate::platform_user;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;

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
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    fn build_protected_sddl(is_dir: bool) -> String {
        let flags = if is_dir { "OICI" } else { "" };
        let mut sddl = format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
        // Include current non-SYSTEM user SID in dev/test runs so tests can read their own TempDir files.
        if let Some(cur) = platform_user::resolve_current_process_user_sid() {
            if !platform_user::is_local_system_sid(&cur)
                && !cur.eq_ignore_ascii_case("S-1-5-32-544")
            {
                sddl.push_str(&format!("(A;{flags};FA;;;{cur})"));
            }
        }
        sddl
    }

    fn with_protected_dacl<F>(path: &Path, is_dir: bool, apply: F) -> Result<(), ServiceError>
    where
        F: FnOnce(*mut c_void) -> u32,
    {
        let sddl = build_protected_sddl(is_dir);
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
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to construct Windows protected file security descriptor".into(),
            });
        }

        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let mut dacl: *mut c_void = ptr::null_mut();
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if got == 0 || dacl_present == 0 || dacl.is_null() {
            unsafe {
                LocalFree(sd);
            }
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to extract Windows file DACL".into(),
            });
        }

        let rc = apply(dacl);
        unsafe {
            LocalFree(sd);
        }

        if rc != ERROR_SUCCESS {
            return Err(ServiceError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("failed to apply Windows protected DACL (win32 error {rc})"),
            });
        }
        Ok(())
    }

    /// Apply protected DACL directly on the open file handle (R-03 handle-anchored ACL).
    pub(super) fn apply_protected_dacl_to_handle(
        file: &File,
        path: &Path,
    ) -> Result<(), ServiceError> {
        let handle = file.as_raw_handle();
        with_protected_dacl(path, false, |dacl| unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }

    pub(super) fn apply_protected_dacl_to_path(
        path: &Path,
        is_dir: bool,
    ) -> Result<(), ServiceError> {
        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        with_protected_dacl(path, is_dir, |dacl| unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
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
}
