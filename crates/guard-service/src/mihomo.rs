use std::fmt;
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use tempfile::Builder;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use zeroize::Zeroizing;

use crate::controller::MihomoControllerClient;
use crate::error::ServiceError;

/// Allocate a random available local loopback port (`127.0.0.1:<port>`).
pub fn allocate_random_loopback_port() -> Result<u16, ServiceError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        ServiceError::MihomoOperation(format!("failed to bind ephemeral loopback port: {}", e.kind()))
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
}

impl fmt::Debug for RunningMihomo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningMihomo")
            .field("pid", &self.pid)
            .field("controller", &self.controller)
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

    /// Non-blocking check whether the child process has exited unexpectedly.
    pub fn try_check_exited(&mut self) -> Result<Option<std::process::ExitStatus>, ServiceError> {
        self.child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!("failed polling mihomo child status: {}", e.kind()))
        })
    }

    /// Gracefully stop the managed `mihomo` child (`SIGTERM` -> timeout -> `SIGKILL` on Unix; terminate on Windows).
    pub async fn stop(
        &mut self,
        force: bool,
        grace_period: Duration,
    ) -> Result<(), ServiceError> {
        if let Ok(Some(_)) = self.child.try_wait() {
            return Ok(());
        }

        #[cfg(unix)]
        if !force {
            // Send SIGTERM for graceful TUN & routing teardown.
            let rc = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGTERM) };
            if rc == 0
                && tokio::time::timeout(grace_period, self.child.wait())
                    .await
                    .is_ok()
            {
                return Ok(());
            }
        }

        #[cfg(not(unix))]
        let _ = (force, grace_period);

        // Fallback or force kill.
        let _ = self.child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        Ok(())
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
    let controller = MihomoControllerClient::new(controller_port, controller_secret)?;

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

    let pid = child.id().ok_or_else(|| {
        ServiceError::MihomoOperation("spawned mihomo process exited immediately without PID".into())
    })?;

    // Drain stdout & stderr continuously so pipe buffers never stall mihomo.
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(drain_async_stream(stdout));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(drain_async_stream(stderr));
    }

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| {
            ServiceError::MihomoOperation(format!("failed checking mihomo startup: {}", e.kind()))
        })? {
            return Err(ServiceError::MihomoOperation(format!(
                "mihomo exited prematurely during startup (exit_code={:?})",
                status.code()
            )));
        }

        if controller.health_check().await.is_ok() {
            return Ok(RunningMihomo {
                pid,
                controller,
                child,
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

/// Atomically write sensitive bytes (`runtime.yaml` rollback or persisted `.teamkey`)
/// with strict Unix `0o600` permissions (or Windows protected DACL) and symlink defense.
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
    }

    let parent_meta = fs::symlink_metadata(parent).map_err(|source| ServiceError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(ServiceError::SecurityBoundary {
            path: parent.to_path_buf(),
            reason: "parent directory must be a real directory (not a symlink)".into(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = parent_meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(ServiceError::SecurityBoundary {
                path: parent.to_path_buf(),
                reason: format!("parent directory must not be group/world-writable (mode {mode:04o})"),
            });
        }
        let owner = parent_meta.uid();
        let euid = unsafe { libc::geteuid() };
        if owner != euid && owner != 0 {
            return Err(ServiceError::SecurityBoundary {
                path: parent.to_path_buf(),
                reason: format!("parent directory owned by untrusted uid {owner}"),
            });
        }
    }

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
        windows_dacl::apply_file_protected_dacl(tmp.path())?;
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

    #[cfg(windows)]
    {
        windows_dacl::apply_file_protected_dacl(path)?;
    }

    Ok(())
}

#[cfg(windows)]
mod windows_dacl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use crate::error::ServiceError;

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

    pub(super) fn apply_file_protected_dacl(path: &Path) -> Result<(), ServiceError> {
        let sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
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

        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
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
}
