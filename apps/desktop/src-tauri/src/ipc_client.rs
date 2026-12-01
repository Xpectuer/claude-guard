use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shared_types::ipc::{
    methods, DiagnosticsBundleResult, EnvInspectResult, OkResult, ProxiesListResult,
    ProxiesSelectParams, RpcId, RpcRequest, RpcResponse, ServiceStatusResult,
    StopLegacySingboxResult, SubscriptionApplyParams, SubscriptionApplyResult, TeamKeyImportParams,
    TeamKeyImportResult, TunnelStartParams, TunnelStartResult, TunnelStopParams, TunnelStopResult,
};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default Unix Domain Socket endpoint matching `guard-service` and SPEC Section 3.1.
pub const DEFAULT_UNIX_SOCKET_PATH: &str = "/var/run/claude-guard.sock";

/// Default Windows Named Pipe endpoint matching `guard-service` and SPEC Section 3.1.
pub const DEFAULT_WINDOWS_PIPE_NAME: &str = r"\\.\pipe\claude-guard";

/// Default privileged service binary path on macOS (SPEC Section 2 & Section 3.1).
pub const DEFAULT_MACOS_SERVICE_BIN: &str =
    "/Library/Application Support/ClaudeGuard/bin/claude-guard-service";

/// Default protected IPC handshake secret path on macOS (SPEC Section 2).
pub const DEFAULT_MACOS_HANDSHAKE_TOKEN_PATH: &str =
    "/Library/Application Support/ClaudeGuard/ipc-handshake.token";

/// Client-only Windows Named Pipe access mask (`0x0012_019b`):
/// `FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | SYNCHRONIZE`.
/// Explicitly excludes `GENERIC_WRITE`, `GENERIC_ALL`, and `FILE_CREATE_PIPE_INSTANCE`.
pub const WINDOWS_PIPE_CLIENT_ACCESS_MASK: u32 = 0x0012_019b;

/// Explicit Windows Named Pipe client flags:
/// `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (`0x4011_0000`).
pub const WINDOWS_PIPE_CLIENT_OPEN_FLAGS: u32 = 0x4000_0000 | 0x0010_0000 | 0x0001_0000;

/// Built-in `LocalSystem` SID on Windows.
pub const WINDOWS_LOCAL_SYSTEM_SID: &str = "S-1-5-18";

const MAX_HANDSHAKE_FRAME_BYTES: usize = 4096;
const MAX_HANDSHAKE_TOKEN_FILE_BYTES: usize = 4096;
const DEFAULT_MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);
const FAST_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SLOW_RPC_TIMEOUT: Duration = Duration::from_secs(120);

/// Return method-aware JSON-RPC response timeout aligned with `guard-service` R4-05.
pub fn rpc_timeout_for_method(method: &str) -> Duration {
    match method {
        methods::TUNNEL_START
        | methods::SUBSCRIPTION_APPLY
        | methods::ENV_STOP_LEGACY_SINGBOX => SLOW_RPC_TIMEOUT,
        _ => FAST_RPC_TIMEOUT,
    }
}

/// Compile-time optional SHA-256 pin for the privileged `claude-guard-service` binary.
pub const BUILTIN_SERVICE_SHA256: Option<&str> = option_env!("CLAUDE_GUARD_SERVICE_SHA256");

/// Errors produced by the desktop IPC client.
#[derive(Debug, Error)]
pub enum IpcClientError {
    #[error("IPC endpoint connection failed ({endpoint}): {source}")]
    Connect {
        endpoint: String,
        #[source]
        source: std::io::Error,
    },

    #[error("IPC server OS identity verification failed (possible server spoofing): {0}")]
    ServerIdentityRejected(String),

    #[error("IPC handshake token unavailable or invalid: {0}")]
    HandshakeToken(String),

    #[error("IPC v2 mutual handshake failed: {0}")]
    HandshakeFailed(String),

    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC request or response exceeded bounds or failed validation: {0}")]
    Protocol(String),

    #[error("guard-service returned RPC error ({code}): {message}")]
    Rpc { code: i32, message: String },
}

/// Optional code-signature verification hook for the connected `guard-service` binary.
pub trait ServiceCodeSignatureVerifier: Send + Sync {
    fn verify_executable(&self, exe_path: &Path) -> Result<(), IpcClientError>;
}

/// OS-level server process identity verification policy (P1-5 / T7).
///
/// Always enforced immediately after socket/pipe connection and strictly BEFORE sending
/// `hello`, `auth`, or any RPC payload.
#[derive(Clone)]
pub struct ServiceIdentityPolicy {
    #[cfg(unix)]
    pub expected_uid: u32,
    #[cfg(windows)]
    pub expected_sid: String,
    pub allowed_executables: Vec<PathBuf>,
    pub expected_sha256: Option<String>,
    pub require_sha256: bool,
    pub enforce_binary_permissions: bool,
    pub code_sig_verifier: Option<Arc<dyn ServiceCodeSignatureVerifier>>,
}

impl std::fmt::Debug for ServiceIdentityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ds = f.debug_struct("ServiceIdentityPolicy");
        #[cfg(unix)]
        ds.field("expected_uid", &self.expected_uid);
        #[cfg(windows)]
        ds.field("expected_sid", &self.expected_sid);
        ds.field("allowed_executables", &self.allowed_executables);
        ds.field("expected_sha256", &self.expected_sha256);
        ds.field("require_sha256", &self.require_sha256);
        ds.field("enforce_binary_permissions", &self.enforce_binary_permissions);
        ds.field("has_code_sig_verifier", &self.code_sig_verifier.is_some());
        ds.finish()
    }
}

impl ServiceIdentityPolicy {
    /// Strict production identity policy matching SPEC Section 2 & 3.1.
    pub fn production() -> Self {
        let pinned_sha = BUILTIN_SERVICE_SHA256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        #[cfg(target_os = "macos")]
        let allowed_executables = vec![PathBuf::from(DEFAULT_MACOS_SERVICE_BIN)];
        #[cfg(all(unix, not(target_os = "macos")))]
        let allowed_executables = vec![PathBuf::from(
            "/usr/local/lib/claude-guard/claude-guard-service",
        )];
        #[cfg(windows)]
        let allowed_executables = vec![default_windows_service_bin_path()];

        Self {
            #[cfg(unix)]
            expected_uid: 0,
            #[cfg(windows)]
            expected_sid: WINDOWS_LOCAL_SYSTEM_SID.to_string(),
            allowed_executables,
            require_sha256: pinned_sha.is_some(),
            expected_sha256: pinned_sha,
            enforce_binary_permissions: true,
            code_sig_verifier: None,
        }
    }
}

/// Source for the v2 mutual HMAC-SHA256 handshake secret.
#[derive(Clone)]
pub enum HandshakeConfig {
    /// Read the active per-session secret from the protected daemon token file.
    TokenFile(PathBuf),
    /// In-memory secret (intended for controlled integration tests).
    InlineToken(Zeroizing<String>),
    /// Explicitly disabled (only compiled in unit/integration tests).
    #[cfg(test)]
    DisabledForTests,
}

impl std::fmt::Debug for HandshakeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TokenFile(p) => f.debug_tuple("TokenFile").field(p).finish(),
            Self::InlineToken(_) => f.debug_tuple("InlineToken").field(&"<redacted>").finish(),
            #[cfg(test)]
            Self::DisabledForTests => f.write_str("DisabledForTests"),
        }
    }
}

/// Full configuration for `IpcClient`.
#[derive(Debug, Clone)]
pub struct IpcClientConfig {
    pub endpoint: String,
    pub handshake: HandshakeConfig,
    pub identity_policy: ServiceIdentityPolicy,
}

impl IpcClientConfig {
    /// Strict production client configuration (SPEC Section 2 & 3.1).
    pub fn production() -> Self {
        #[cfg(windows)]
        let (endpoint, token_path) = (
            DEFAULT_WINDOWS_PIPE_NAME.to_string(),
            default_windows_handshake_token_path(),
        );
        #[cfg(not(windows))]
        let (endpoint, token_path) = (
            DEFAULT_UNIX_SOCKET_PATH.to_string(),
            PathBuf::from(DEFAULT_MACOS_HANDSHAKE_TOKEN_PATH),
        );

        Self {
            endpoint,
            handshake: HandshakeConfig::TokenFile(token_path),
            identity_policy: ServiceIdentityPolicy::production(),
        }
    }
}

#[cfg(windows)]
pub fn default_windows_service_state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("ClaudeGuard")
}

#[cfg(windows)]
pub fn default_windows_service_bin_path() -> PathBuf {
    default_windows_service_state_dir()
        .join("bin")
        .join("claude-guard-service.exe")
}

#[cfg(windows)]
pub fn default_windows_handshake_token_path() -> PathBuf {
    default_windows_service_state_dir().join("ipc-handshake.token")
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeHelloFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    client_nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeChallengeFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    server_nonce: String,
    server_proof: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeAuthFrame {
    #[serde(rename = "type")]
    kind: String,
    v: u8,
    client_proof: String,
}

/// Verified OS process identity of the connected IPC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServerIdentity {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub sha256: String,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(windows)]
    pub sid: String,
}

/// Hardened local IPC client with mandatory OS-level server identity validation (P1-5 / T7)
/// and v2 mutual HMAC-SHA256 handshake.
#[derive(Debug)]
pub struct IpcClient {
    config: IpcClientConfig,
    next_id: AtomicI64,
}

impl IpcClient {
    pub fn new(config: IpcClientConfig) -> Self {
        Self {
            config,
            next_id: AtomicI64::new(1),
        }
    }

    pub fn production() -> Self {
        Self::new(IpcClientConfig::production())
    }

    pub fn config(&self) -> &IpcClientConfig {
        &self.config
    }

    fn alloc_id(&self) -> RpcId {
        RpcId::Number(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    pub async fn service_status(&self) -> Result<ServiceStatusResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::SERVICE_STATUS, None);
        self.call_typed(&req).await
    }

    pub async fn teamkey_import(
        &self,
        raw_bytes_b64: String,
    ) -> Result<TeamKeyImportResult, IpcClientError> {
        let req = RpcRequest::with_typed_params(
            self.alloc_id(),
            methods::TEAMKEY_IMPORT,
            &TeamKeyImportParams { raw_bytes_b64 },
        )
        .map_err(|e| IpcClientError::Protocol(e.to_string()))?;
        self.call_typed(&req).await
    }

    pub async fn tunnel_start(
        &self,
        personal_yaml_opt: Option<String>,
    ) -> Result<TunnelStartResult, IpcClientError> {
        let req = RpcRequest::with_typed_params(
            self.alloc_id(),
            methods::TUNNEL_START,
            &TunnelStartParams { personal_yaml_opt },
        )
        .map_err(|e| IpcClientError::Protocol(e.to_string()))?;
        self.call_typed(&req).await
    }

    pub async fn tunnel_stop(&self, force: bool) -> Result<TunnelStopResult, IpcClientError> {
        let req = RpcRequest::with_typed_params(
            self.alloc_id(),
            methods::TUNNEL_STOP,
            &TunnelStopParams { force },
        )
        .map_err(|e| IpcClientError::Protocol(e.to_string()))?;
        self.call_typed(&req).await
    }

    pub async fn subscription_apply(
        &self,
        personal_yaml: String,
    ) -> Result<SubscriptionApplyResult, IpcClientError> {
        let req = RpcRequest::with_typed_params(
            self.alloc_id(),
            methods::SUBSCRIPTION_APPLY,
            &SubscriptionApplyParams { personal_yaml },
        )
        .map_err(|e| IpcClientError::Protocol(e.to_string()))?;
        self.call_typed(&req).await
    }

    pub async fn proxies_list(&self) -> Result<ProxiesListResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::PROXIES_LIST, None);
        self.call_typed(&req).await
    }

    pub async fn proxies_select(
        &self,
        group: String,
        proxy: String,
    ) -> Result<OkResult, IpcClientError> {
        let req = RpcRequest::with_typed_params(
            self.alloc_id(),
            methods::PROXIES_SELECT,
            &ProxiesSelectParams { group, proxy },
        )
        .map_err(|e| IpcClientError::Protocol(e.to_string()))?;
        self.call_typed(&req).await
    }

    pub async fn env_inspect(&self) -> Result<EnvInspectResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::ENV_INSPECT, None);
        self.call_typed(&req).await
    }

    pub async fn env_disable_system_proxy(&self) -> Result<OkResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::ENV_DISABLE_SYSTEM_PROXY, None);
        self.call_typed(&req).await
    }

    pub async fn env_stop_legacy_singbox(
        &self,
    ) -> Result<StopLegacySingboxResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::ENV_STOP_LEGACY_SINGBOX, None);
        self.call_typed(&req).await
    }

    pub async fn diagnostics_bundle(&self) -> Result<DiagnosticsBundleResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::DIAGNOSTICS_BUNDLE, None);
        self.call_typed(&req).await
    }

    async fn call_typed<T: DeserializeOwned>(
        &self,
        request: &RpcRequest,
    ) -> Result<T, IpcClientError> {
        let resp = self.send_request(request).await?;
        if resp.id() != Some(&request.id) {
            if let Some(err) = resp.error() {
                return Err(IpcClientError::Rpc {
                    code: err.code,
                    message: err.message.clone(),
                });
            }
            return Err(IpcClientError::Protocol(
                "IPC response id did not match outbound request id".into(),
            ));
        }
        if let Some(err) = resp.error() {
            return Err(IpcClientError::Rpc {
                code: err.code,
                message: err.message.clone(),
            });
        }
        let val = resp
            .result()
            .ok_or_else(|| IpcClientError::Protocol("missing RPC result payload".into()))?;
        serde_json::from_value(val.clone())
            .map_err(|e| IpcClientError::Protocol(format!("malformed RPC result payload: {e}")))
    }

    /// Connect, verify OS-level server process identity BEFORE transmitting a single byte,
    /// complete v2 mutual HMAC-SHA256 handshake, and exchange one JSON-RPC 2.0 frame.
    pub async fn send_request(
        &self,
        request: &RpcRequest,
    ) -> Result<RpcResponse, IpcClientError> {
        let token = load_handshake_token(&self.config.handshake)?;
        let token_ref = token.as_ref().map(|z| z.as_str());

        #[cfg(unix)]
        {
            let sock_path = Path::new(&self.config.endpoint);
            let stream = tokio::net::UnixStream::connect(sock_path)
                .await
                .map_err(|source| IpcClientError::Connect {
                    endpoint: self.config.endpoint.clone(),
                    source,
                })?;

            // P1-5 / T7 CRITICAL ORDERING:
            // Verify server OS process identity on the connected kernel descriptor BEFORE
            // writing `hello`, `auth`, or any JSON-RPC frame!
            {
                use std::os::fd::AsRawFd;
                let fd = stream.as_raw_fd();
                let _verified =
                    verify_unix_server_identity(fd, &self.config.identity_policy)?;
            }

            exchange_over_stream(
                stream,
                &self.config.endpoint,
                token_ref,
                request,
                HANDSHAKE_IO_TIMEOUT,
                rpc_timeout_for_method(&request.method),
            )
            .await
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::IntoRawHandle;
            use tokio::net::windows::named_pipe::NamedPipeClient;

            let pipe_name = self.config.endpoint.clone();
            let file = open_windows_pipe_with_busy_retry(&pipe_name)?;
            let client = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
                .map_err(|source| IpcClientError::Connect {
                    endpoint: pipe_name.clone(),
                    source,
                })?;

            // P1-5 / T7 CRITICAL ORDERING:
            // Verify server PID, LocalSystem SID, image path, and SHA-256 on the opened pipe
            // handle synchronously BEFORE sending `hello`, `auth`, or any JSON-RPC frame!
            // Zero `.await` while holding the raw handle keeps the future strictly `Send`.
            {
                let _verified =
                    verify_windows_pipe_handle_server_identity(&client, &self.config.identity_policy)?;
            }

            exchange_over_stream(
                client,
                &pipe_name,
                token_ref,
                request,
                HANDSHAKE_IO_TIMEOUT,
                rpc_timeout_for_method(&request.method),
            )
            .await
        }
    }
}

#[cfg(windows)]
fn open_windows_pipe_with_busy_retry(pipe_name: &str) -> Result<File, IpcClientError> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_PIPE_BUSY: i32 = 231;

    for attempt in 0..6 {
        match std::fs::OpenOptions::new()
            .access_mode(WINDOWS_PIPE_CLIENT_ACCESS_MASK)
            .custom_flags(WINDOWS_PIPE_CLIENT_OPEN_FLAGS)
            .open(pipe_name)
        {
            Ok(file) => return Ok(file),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 5 => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(source) => {
                return Err(IpcClientError::Connect {
                    endpoint: pipe_name.to_string(),
                    source,
                });
            }
        }
    }

    unreachable!("loop returns on final attempt")
}

fn load_handshake_token(
    config: &HandshakeConfig,
) -> Result<Option<Zeroizing<String>>, IpcClientError> {
    match config {
        HandshakeConfig::InlineToken(tok) => {
            let trimmed = tok.trim();
            if trimmed.len() < 32 {
                return Err(IpcClientError::HandshakeToken(
                    "inline handshake token must be at least 32 characters".into(),
                ));
            }
            Ok(Some(Zeroizing::new(trimmed.to_string())))
        }
        HandshakeConfig::TokenFile(path) => read_handshake_token_file(path).map(Some),
        #[cfg(test)]
        HandshakeConfig::DisabledForTests => Ok(None),
    }
}

fn read_handshake_token_file(path: &Path) -> Result<Zeroizing<String>, IpcClientError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(IpcClientError::HandshakeToken(format!(
            "handshake token path `{}` must be absolute without parent traversal",
            path.display()
        )));
    }

    let meta = fs::symlink_metadata(path).map_err(|e| {
        IpcClientError::HandshakeToken(format!(
            "cannot access handshake token `{}`: {}",
            path.display(),
            e.kind()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IpcClientError::HandshakeToken(format!(
            "handshake token `{}` must be a regular non-symlink file",
            path.display()
        )));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(IpcClientError::HandshakeToken(format!(
                "handshake token `{}` must not be a Windows reparse point",
                path.display()
            )));
        }
    }

    let mut file = open_nofollow_readonly(path, true).map_err(|e| {
        IpcClientError::HandshakeToken(format!(
            "failed opening handshake token `{}`: {}",
            path.display(),
            e.kind()
        ))
    })?;

    verify_open_regular_file_handle(&file, path).map_err(|e| {
        IpcClientError::HandshakeToken(format!("handshake token handle check failed: {e}"))
    })?;

    let mut raw = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((MAX_HANDSHAKE_TOKEN_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| {
            IpcClientError::HandshakeToken(format!("failed reading handshake token: {}", e.kind()))
        })?;
    if raw.len() > MAX_HANDSHAKE_TOKEN_FILE_BYTES {
        return Err(IpcClientError::HandshakeToken(
            "handshake token file exceeds maximum allowed size".into(),
        ));
    }
    let text = String::from_utf8(raw.to_vec()).map_err(|_| {
        IpcClientError::HandshakeToken("handshake token file is not valid UTF-8".into())
    })?;
    let trimmed = text.trim();
    if trimmed.len() < 32 {
        return Err(IpcClientError::HandshakeToken(
            "handshake token is shorter than 32 characters".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[cfg(unix)]
fn open_nofollow_readonly(path: &Path, _share_all: bool) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
fn open_nofollow_readonly(path: &Path, share_all: bool) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if share_all {
        opts.share_mode(0x7); // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    }
    opts.open(path)
}

fn verify_open_regular_file_handle(file: &File, path: &Path) -> Result<(), String> {
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("fstat failed for `{}`: {}", path.display(), e.kind()))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "opened handle `{}` is not a regular file",
            path.display()
        ));
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        #[repr(C)]
        #[derive(Default)]
        #[allow(dead_code)]
        struct FileTime {
            dw_low_date_time: u32,
            dw_high_date_time: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        #[allow(dead_code)]
        struct ByHandleFileInformation {
            dw_file_attributes: u32,
            ft_creation_time: FileTime,
            ft_last_access_time: FileTime,
            ft_last_write_time: FileTime,
            dw_volume_serial_number: u32,
            n_file_size_high: u32,
            n_file_size_low: u32,
            n_number_of_links: u32,
            n_file_index_high: u32,
            n_file_index_low: u32,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(
                h_file: *mut c_void,
                lp_file_information: *mut ByHandleFileInformation,
            ) -> i32;
        }

        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return Err(format!(
                "GetFileInformationByHandle failed for `{}`",
                path.display()
            ));
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(format!(
                "file `{}` is a Windows reparse point or directory",
                path.display()
            ));
        }
    }

    Ok(())
}

/// Compute lowercase 64-hex SHA-256 of an executable without following symlinks/reparse points.
pub fn compute_executable_sha256(path: &Path) -> Result<String, IpcClientError> {
    if !path.is_absolute() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "server executable path `{}` is not absolute",
            path.display()
        )));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        IpcClientError::ServerIdentityRejected(format!(
            "cannot stat server executable `{}`: {}",
            path.display(),
            e.kind()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "server executable `{}` must be a regular non-symlink file",
            path.display()
        )));
    }

    let mut file = open_nofollow_readonly(path, true).map_err(|e| {
        IpcClientError::ServerIdentityRejected(format!(
            "cannot open server executable `{}` for SHA-256 verification: {}",
            path.display(),
            e.kind()
        ))
    })?;
    verify_open_regular_file_handle(&file, path)
        .map_err(IpcClientError::ServerIdentityRejected)?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            IpcClientError::ServerIdentityRejected(format!(
                "failed hashing server executable `{}`: {}",
                path.display(),
                e.kind()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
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

fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_server_executable_policy(
    exe_path: &Path,
    expected_unix_uid: Option<u32>,
    policy: &ServiceIdentityPolicy,
) -> Result<(PathBuf, String), IpcClientError> {
    if policy.allowed_executables.is_empty() {
        return Err(IpcClientError::ServerIdentityRejected(
            "allowed_executables list is empty (fail-closed)".into(),
        ));
    }

    let canon_exe = fs::canonicalize(exe_path).map_err(|e| {
        IpcClientError::ServerIdentityRejected(format!(
            "cannot canonicalize server executable `{}`: {}",
            exe_path.display(),
            e.kind()
        ))
    })?;

    let mut matched_allowed: Option<&PathBuf> = None;
    for allowed in &policy.allowed_executables {
        let Ok(allowed_meta) = fs::symlink_metadata(allowed) else {
            continue;
        };
        if allowed_meta.file_type().is_symlink() {
            continue;
        }
        let Ok(canon_allowed) = fs::canonicalize(allowed) else {
            continue;
        };
        if paths_equal(&canon_exe, &canon_allowed) {
            matched_allowed = Some(allowed);
            break;
        }
    }

    let matched = matched_allowed.ok_or_else(|| {
        IpcClientError::ServerIdentityRejected(format!(
            "connected server executable `{}` does not match any trusted service path",
            canon_exe.display()
        ))
    })?;

    #[cfg(unix)]
    if policy.enforce_binary_permissions {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(&canon_exe).map_err(|e| {
            IpcClientError::ServerIdentityRejected(format!(
                "cannot stat server binary `{}`: {}",
                canon_exe.display(),
                e.kind()
            ))
        })?;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(IpcClientError::ServerIdentityRejected(format!(
                "server binary `{}` has insecure group/world write bits ({mode:04o})",
                canon_exe.display()
            )));
        }
        if let Some(exp_uid) = expected_unix_uid {
            let owner = meta.uid();
            if owner != 0 && owner != exp_uid {
                return Err(IpcClientError::ServerIdentityRejected(format!(
                    "server binary `{}` owner uid {owner} is untrusted (expected 0 or {exp_uid})",
                    canon_exe.display()
                )));
            }
        }
        if let Some(parent) = matched.parent() {
            if let Ok(p_meta) = fs::symlink_metadata(parent) {
                let p_mode = p_meta.permissions().mode() & 0o7777;
                if (p_mode & 0o022) != 0 {
                    return Err(IpcClientError::ServerIdentityRejected(format!(
                        "server binary parent directory `{}` is group/world writable ({p_mode:04o})",
                        parent.display()
                    )));
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (expected_unix_uid, matched);

    let actual_sha = compute_executable_sha256(&canon_exe)?;

    if policy.require_sha256 && policy.expected_sha256.is_none() {
        return Err(IpcClientError::ServerIdentityRejected(
            "server executable SHA-256 pin is required but not configured (fail-closed)".into(),
        ));
    }

    if let Some(ref expected_sha) = policy.expected_sha256 {
        let normalized = expected_sha.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&normalized) {
            return Err(IpcClientError::ServerIdentityRejected(
                "configured expected server SHA-256 digest is malformed".into(),
            ));
        }
        if !constant_time_eq(actual_sha.as_bytes(), normalized.as_bytes()) {
            return Err(IpcClientError::ServerIdentityRejected(format!(
                "server executable `{}` SHA-256 mismatch (expected {}, got {})",
                canon_exe.display(),
                normalized,
                actual_sha
            )));
        }
    }

    if let Some(ref verifier) = policy.code_sig_verifier {
        verifier.verify_executable(&canon_exe)?;
    }

    Ok((canon_exe, actual_sha))
}

#[cfg(unix)]
pub fn verify_unix_server_identity(
    fd: std::os::fd::RawFd,
    policy: &ServiceIdentityPolicy,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    let (pid, uid) = extract_unix_peer_pid_uid(fd)?;
    if uid != policy.expected_uid {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "connected IPC server pid {pid} runs as uid {uid}, expected uid {}",
            policy.expected_uid
        )));
    }
    let exe_path = resolve_unix_pid_executable_path(pid)?;
    let (canon_exe, sha256) =
        verify_server_executable_policy(&exe_path, Some(policy.expected_uid), policy)?;
    Ok(VerifiedServerIdentity {
        pid,
        exe_path: canon_exe,
        sha256,
        uid,
    })
}

#[cfg(target_os = "macos")]
fn extract_unix_peer_pid_uid(fd: std::os::fd::RawFd) -> Result<(u32, u32), IpcClientError> {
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
        return Err(IpcClientError::ServerIdentityRejected(
            "failed retrieving macOS LOCAL_PEERPID for IPC server".into(),
        ));
    }

    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let eid_rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if eid_rc != 0 {
        return Err(IpcClientError::ServerIdentityRejected(
            "failed retrieving macOS peer UID via getpeereid".into(),
        ));
    }

    Ok((pid as u32, peer_uid))
}

#[cfg(target_os = "linux")]
fn extract_unix_peer_pid_uid(fd: std::os::fd::RawFd) -> Result<(u32, u32), IpcClientError> {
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
        return Err(IpcClientError::ServerIdentityRejected(
            "failed retrieving Linux SO_PEERCRED for IPC server".into(),
        ));
    }
    Ok((cred.pid as u32, cred.uid))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn extract_unix_peer_pid_uid(_fd: std::os::fd::RawFd) -> Result<(u32, u32), IpcClientError> {
    Err(IpcClientError::ServerIdentityRejected(
        "OS peer credential lookup unsupported on this Unix platform".into(),
    ))
}

#[cfg(target_os = "macos")]
fn resolve_unix_pid_executable_path(pid: u32) -> Result<PathBuf, IpcClientError> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let len = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if len <= 0 || (len as usize) >= buf.len() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "proc_pidpath failed for IPC server pid {pid}"
        )));
    }
    let path_str = std::str::from_utf8(&buf[..(len as usize)]).map_err(|_| {
        IpcClientError::ServerIdentityRejected("server executable path is not valid UTF-8".into())
    })?;
    Ok(PathBuf::from(path_str))
}

#[cfg(target_os = "linux")]
fn resolve_unix_pid_executable_path(pid: u32) -> Result<PathBuf, IpcClientError> {
    fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| {
        IpcClientError::ServerIdentityRejected(format!("failed reading /proc/{pid}/exe"))
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn resolve_unix_pid_executable_path(_pid: u32) -> Result<PathBuf, IpcClientError> {
    Err(IpcClientError::ServerIdentityRejected(
        "PID executable lookup unsupported on this Unix platform".into(),
    ))
}

/// Verify connected Windows Named Pipe server PID, token SID (`LocalSystem` `S-1-5-18`),
/// image path, and SHA-256 via ONE `OpenProcess` handle BEFORE sending any bytes (P1-5 / T7).
#[cfg(windows)]
pub fn verify_windows_pipe_handle_server_identity<H: std::os::windows::io::AsRawHandle>(
    pipe: &H,
    policy: &ServiceIdentityPolicy,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    verify_windows_pipe_server_identity(pipe.as_raw_handle(), policy)
}

#[cfg(windows)]
fn verify_windows_pipe_server_identity(
    pipe_handle: *mut std::ffi::c_void,
    policy: &ServiceIdentityPolicy,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    #[allow(dead_code)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetNamedPipeServerProcessId(pipe: *mut c_void, server_process_id: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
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

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let mut server_pid: u32 = 0;
    let ok = unsafe { GetNamedPipeServerProcessId(pipe_handle, &mut server_pid) };
    if ok == 0 || server_pid == 0 {
        return Err(IpcClientError::ServerIdentityRejected(
            "GetNamedPipeServerProcessId failed for connected pipe".into(),
        ));
    }

    // Single OpenProcess handle pins PID identity for both token SID and image path checks.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
    if proc_handle.is_null() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "OpenProcess failed for IPC server pid {server_pid} (cannot verify LocalSystem privilege)"
        )));
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut token_handle: *mut c_void = ptr::null_mut();
    let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token_handle) };
    if tok_ok == 0 || token_handle.is_null() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "OpenProcessToken failed for IPC server pid {server_pid}"
        )));
    }
    let _tok_guard = HandleGuard(token_handle);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_handle,
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if (needed as usize) < std::mem::size_of::<TokenUser>() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "GetTokenInformation sizing failed for IPC server pid {server_pid}"
        )));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut tok_buf = vec![0usize; words];
    let mut returned: u32 = 0;
    let info_ok = unsafe {
        GetTokenInformation(
            token_handle,
            TOKEN_USER_CLASS,
            tok_buf.as_mut_ptr().cast::<c_void>(),
            (tok_buf.len() * std::mem::size_of::<usize>()) as u32,
            &mut returned,
        )
    };
    if info_ok == 0 || (returned as usize) < std::mem::size_of::<TokenUser>() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "GetTokenInformation failed for IPC server pid {server_pid}"
        )));
    }

    let token_user = unsafe { &*(tok_buf.as_ptr().cast::<TokenUser>()) };
    let mut wide_sid: *mut u16 = ptr::null_mut();
    let sid_ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut wide_sid) };
    if sid_ok == 0 || wide_sid.is_null() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "ConvertSidToStringSidW failed for IPC server pid {server_pid}"
        )));
    }
    let _sid_guard = LocalMemGuard(wide_sid.cast::<c_void>());
    let server_sid = unsafe {
        let mut len = 0usize;
        while *wide_sid.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, len))
    };

    if !server_sid.eq_ignore_ascii_case(policy.expected_sid.trim()) {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server pid {server_pid} runs under SID `{server_sid}`, expected `{}`",
            policy.expected_sid
        )));
    }

    let mut path_buf = vec![0u16; 4096];
    let mut path_len = path_buf.len() as u32;
    let path_ok = unsafe {
        QueryFullProcessImageNameW(proc_handle, 0, path_buf.as_mut_ptr(), &mut path_len)
    };
    if path_ok == 0 || path_len == 0 || (path_len as usize) >= path_buf.len() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "QueryFullProcessImageNameW failed or truncated for IPC server pid {server_pid}"
        )));
    }
    let exe_path = PathBuf::from(OsString::from_wide(&path_buf[..path_len as usize]));
    let (canon_exe, sha256) = verify_server_executable_policy(&exe_path, None, policy)?;

    Ok(VerifiedServerIdentity {
        pid: server_pid,
        exe_path: canon_exe,
        sha256,
        sid: server_sid,
    })
}

fn generate_handshake_nonce() -> Result<String, IpcClientError> {
    let mut raw = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|_| IpcClientError::HandshakeFailed("OS CSPRNG failed".into()))?;
    Ok(hex::encode(raw))
}

fn is_valid_handshake_nonce(nonce: &str) -> bool {
    (32..=128).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn compute_server_handshake_proof(
    token: &str,
    client_nonce: &str,
    server_nonce: &str,
) -> Result<String, IpcClientError> {
    if token.is_empty()
        || !is_valid_handshake_nonce(client_nonce)
        || !is_valid_handshake_nonce(server_nonce)
    {
        return Err(IpcClientError::HandshakeFailed(
            "invalid token or nonce for server handshake proof".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .map_err(|_| IpcClientError::HandshakeFailed("HMAC initialization failed".into()))?;
    mac.update(b"claude-guard-ipc-server-v2:");
    mac.update(client_nonce.as_bytes());
    mac.update(b":");
    mac.update(server_nonce.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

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

pub fn compute_client_handshake_proof(
    token: &str,
    server_nonce: &str,
    client_nonce: &str,
) -> Result<String, IpcClientError> {
    if token.is_empty()
        || !is_valid_handshake_nonce(server_nonce)
        || !is_valid_handshake_nonce(client_nonce)
    {
        return Err(IpcClientError::HandshakeFailed(
            "invalid token or nonce for client handshake proof".into(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(token.as_bytes())
        .map_err(|_| IpcClientError::HandshakeFailed("HMAC initialization failed".into()))?;
    mac.update(b"claude-guard-ipc-client-v2:");
    mac.update(server_nonce.as_bytes());
    mac.update(b":");
    mac.update(client_nonce.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, IpcClientError> {
    let fut = async {
        let mut out = Vec::new();
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if out.is_empty() {
                    return Err(IpcClientError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "IPC server closed connection before completing frame",
                    )));
                }
                break;
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if out.len().saturating_add(take) > max_bytes {
                    reader.consume(take);
                    return Err(IpcClientError::Protocol(format!(
                        "IPC server frame exceeded maximum size ({max_bytes} bytes)"
                    )));
                }
                out.extend_from_slice(&available[..take]);
                reader.consume(take);
                break;
            }
            let take = available.len();
            if out.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(IpcClientError::Protocol(format!(
                    "IPC server frame exceeded maximum size ({max_bytes} bytes)"
                )));
            }
            out.extend_from_slice(available);
            reader.consume(take);
        }
        String::from_utf8(out)
            .map_err(|_| IpcClientError::Protocol("IPC server sent non-UTF-8 frame".into()))
    };

    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        IpcClientError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC client timed out waiting for server frame",
        ))
    })?
}

async fn write_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), IpcClientError> {
    tokio::time::timeout(timeout, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| {
        IpcClientError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC client write timed out",
        ))
    })?
    .map_err(IpcClientError::Io)
}

async fn exchange_over_stream<S>(
    stream: S,
    _endpoint_label: &str,
    handshake_token: Option<&str>,
    request: &RpcRequest,
    io_timeout: Duration,
    rpc_timeout: Duration,
) -> Result<RpcResponse, IpcClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut payload = serde_json::to_vec(request)
        .map_err(|e| IpcClientError::Protocol(format!("failed serializing RPC request: {e}")))?;
    payload.push(b'\n');
    if payload.len() > DEFAULT_MAX_IPC_FRAME_BYTES {
        return Err(IpcClientError::Protocol(format!(
            "outbound RPC frame ({} bytes) exceeds maximum ({DEFAULT_MAX_IPC_FRAME_BYTES} bytes)",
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
            .map_err(|e| IpcClientError::Protocol(format!("failed serializing hello: {e}")))?;
        hello_bytes.push(b'\n');

        if let Err(err) = write_frame_timeout(&mut write_half, &hello_bytes, io_timeout).await {
            if let IpcClientError::Io(ref io_err) = err {
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ) {
                    if let Ok(line) = read_bounded_line(
                        &mut reader,
                        MAX_HANDSHAKE_FRAME_BYTES,
                        Duration::from_millis(500),
                    )
                    .await
                    {
                        if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(line.trim()) {
                            if let Some(rpc_err) = rpc_resp.error() {
                                return Err(IpcClientError::HandshakeFailed(format!(
                                    "server rejected connection ({}): {}",
                                    rpc_err.code, rpc_err.message
                                )));
                            }
                        }
                    }
                }
            }
            return Err(err);
        }

        let challenge_line =
            read_bounded_line(&mut reader, MAX_HANDSHAKE_FRAME_BYTES, io_timeout).await?;
        let trimmed = challenge_line.trim();
        if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(trimmed) {
            if let Some(err) = rpc_resp.error() {
                return Err(IpcClientError::HandshakeFailed(format!(
                    "server rejected handshake ({}): {}",
                    err.code, err.message
                )));
            }
            return Err(IpcClientError::HandshakeFailed(
                "protocol violation: server sent unauthenticated success RpcResponse before server_proof".into(),
            ));
        }

        let challenge: HandshakeChallengeFrame = serde_json::from_str(trimmed).map_err(|_| {
            IpcClientError::HandshakeFailed("invalid v2 handshake challenge frame".into())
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
            return Err(IpcClientError::HandshakeFailed(
                "server_proof verification failed; aborting before auth/RPC".into(),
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
            .map_err(|e| IpcClientError::Protocol(format!("failed serializing auth: {e}")))?;
        auth_bytes.push(b'\n');
        write_frame_timeout(&mut write_half, &auth_bytes, io_timeout).await?;
    }

    write_frame_timeout(&mut write_half, &payload, io_timeout).await?;

    let resp_line = read_bounded_line(&mut reader, DEFAULT_MAX_IPC_FRAME_BYTES, rpc_timeout).await?;
    serde_json::from_str::<RpcResponse>(resp_line.trim()).map_err(|e| {
        IpcClientError::Protocol(format!("invalid JSON-RPC 2.0 response from server: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    #[test]
    fn method_timeouts_and_windows_pipe_constants_match_spec() {
        assert_eq!(
            rpc_timeout_for_method(methods::TUNNEL_START),
            Duration::from_secs(120)
        );
        assert_eq!(
            rpc_timeout_for_method(methods::SUBSCRIPTION_APPLY),
            Duration::from_secs(120)
        );
        assert_eq!(
            rpc_timeout_for_method(methods::ENV_STOP_LEGACY_SINGBOX),
            Duration::from_secs(120)
        );
        assert_eq!(
            rpc_timeout_for_method(methods::SERVICE_STATUS),
            Duration::from_secs(15)
        );

        // Minimal client access mask must NOT contain FILE_CREATE_PIPE_INSTANCE (0x4) or GENERIC_WRITE (0x4000_0000).
        assert_eq!(WINDOWS_PIPE_CLIENT_ACCESS_MASK, 0x0012_019b);
        assert_eq!(WINDOWS_PIPE_CLIENT_ACCESS_MASK & 0x0000_0004, 0);
        assert_eq!(WINDOWS_PIPE_CLIENT_ACCESS_MASK & 0x4000_0000, 0);
        // Must enforce SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION (not Impersonation/Delegation).
        assert_eq!(WINDOWS_PIPE_CLIENT_OPEN_FLAGS, 0x4011_0000);
        assert_eq!(WINDOWS_PIPE_CLIENT_OPEN_FLAGS & 0x0003_0000, 0x0001_0000);
    }

    #[test]
    fn t7_forged_server_proof_rejected_without_sending_auth_or_rpc() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let token = "synthetic-valid-token-0123456789abcdef0123456789abcdef";
            let (client_stream, server_stream) = tokio::io::duplex(8192);
            let received_after_challenge = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&received_after_challenge);

            let srv = tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(server_stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                let challenge = serde_json::json!({
                    "type": "challenge",
                    "v": 2,
                    "server_nonce": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "server_proof": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                });
                let mut msg = serde_json::to_vec(&challenge).unwrap();
                msg.push(b'\n');
                let _ = w.write_all(&msg).await;
                let _ = w.flush().await;

                line.clear();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    line.clear();
                }
            });

            let req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
            let err = exchange_over_stream(
                client_stream,
                "duplex-forged",
                Some(token),
                &req,
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, IpcClientError::HandshakeFailed(_)));
            let _ = srv.await;
            assert_eq!(
                received_after_challenge.load(Ordering::SeqCst),
                0,
                "client MUST NOT send auth or RPC when server_proof is invalid"
            );
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn t7_unix_rogue_same_user_server_holding_valid_token_rejected_with_zero_frames() {
        use tokio::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let token_path = dir.path().join("ipc-handshake.token");
        let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(&token_path, valid_token).unwrap();

        let current_uid = unsafe { libc::geteuid() };
        let current_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let current_sha = compute_executable_sha256(&current_exe).unwrap();

        let spawn_rogue_server = |sock_path: PathBuf, token: String| {
            let listener = UnixListener::bind(&sock_path).unwrap();
            let received_frames = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&received_frames);
            let handle = tokio::spawn(async move {
                // Accept one connection and count ANY frame received (hello, auth, or RPC).
                if let Ok((stream, _)) = listener.accept().await {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 {
                            break;
                        }
                        counter.fetch_add(1, Ordering::SeqCst);
                        // Even if a hello arrived, respond with a REAL valid server_proof!
                        if let Ok(hello) = serde_json::from_str::<HandshakeHelloFrame>(line.trim())
                        {
                            let sn = generate_handshake_nonce().unwrap();
                            let sp = compute_server_handshake_proof(
                                &token,
                                &hello.client_nonce,
                                &sn,
                            )
                            .unwrap();
                            let ch = HandshakeChallengeFrame {
                                kind: "challenge".into(),
                                v: 2,
                                server_nonce: sn,
                                server_proof: sp,
                            };
                            let mut bytes = serde_json::to_vec(&ch).unwrap();
                            bytes.push(b'\n');
                            let _ = w.write_all(&bytes).await;
                            let _ = w.flush().await;
                        }
                        line.clear();
                    }
                }
            });
            (received_frames, handle)
        };

        // Case 1 (T7 UID mismatch): rogue listener runs as current_uid and HAS the real handshake token,
        // while client expects a different UID (e.g. root=0 or current_uid+1).
        {
            let sock = dir.path().join("rogue-uid.sock");
            let (frames, srv) = spawn_rogue_server(sock.clone(), valid_token.into());
            let wrong_uid = if current_uid == 0 { 65534 } else { 0 };
            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: wrong_uid,
                    allowed_executables: vec![current_exe.clone()],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(
                matches!(err, IpcClientError::ServerIdentityRejected(_)),
                "expected ServerIdentityRejected for UID mismatch, got {err:?}"
            );
            let _ = srv.await;
            assert_eq!(
                frames.load(Ordering::SeqCst),
                0,
                "rogue same-user server must receive ZERO hello/auth/RPC frames on UID mismatch"
            );
        }

        // Case 2 (T7 executable path mismatch): UID matches and rogue holds real token,
        // but server proc_pidpath is not in allowed_executables.
        {
            let sock = dir.path().join("rogue-exe.sock");
            let (frames, srv) = spawn_rogue_server(sock.clone(), valid_token.into());
            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: current_uid,
                    allowed_executables: vec![PathBuf::from(
                        "/Library/Application Support/ClaudeGuard/bin/nonexistent-service",
                    )],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(
                matches!(err, IpcClientError::ServerIdentityRejected(_)),
                "expected ServerIdentityRejected for exe path mismatch, got {err:?}"
            );
            let _ = srv.await;
            assert_eq!(
                frames.load(Ordering::SeqCst),
                0,
                "rogue server must receive ZERO frames on executable path mismatch"
            );
        }

        // Case 3 (T7 SHA-256 mismatch): UID and exe path match and rogue holds real token,
        // but server binary SHA-256 differs from pinned digest.
        {
            let sock = dir.path().join("rogue-sha.sock");
            let (frames, srv) = spawn_rogue_server(sock.clone(), valid_token.into());
            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: current_uid,
                    allowed_executables: vec![current_exe.clone()],
                    expected_sha256: Some("f".repeat(64)),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(
                matches!(err, IpcClientError::ServerIdentityRejected(_)),
                "expected ServerIdentityRejected for SHA-256 mismatch, got {err:?}"
            );
            let _ = srv.await;
            assert_eq!(
                frames.load(Ordering::SeqCst),
                0,
                "rogue server must receive ZERO frames on SHA-256 mismatch"
            );
        }

        // Case 3b (T7 Code signature verifier hook mismatch): UID, exe, SHA-256 match and rogue holds real token,
        // but code signature verifier rejects binary before sending any frame.
        {
            struct RejectSig;
            impl ServiceCodeSignatureVerifier for RejectSig {
                fn verify_executable(&self, _exe_path: &Path) -> Result<(), IpcClientError> {
                    Err(IpcClientError::ServerIdentityRejected(
                        "code signature check failed".into(),
                    ))
                }
            }

            let sock = dir.path().join("rogue-sig.sock");
            let (frames, srv) = spawn_rogue_server(sock.clone(), valid_token.into());
            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: current_uid,
                    allowed_executables: vec![current_exe.clone()],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: Some(Arc::new(RejectSig)),
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(matches!(err, IpcClientError::ServerIdentityRejected(_)));
            let _ = srv.await;
            assert_eq!(frames.load(Ordering::SeqCst), 0);
        }

        // Case 3c: Symlinked handshake token file MUST be rejected before opening socket.
        {
            use std::os::unix::fs::symlink;
            let link_token = dir.path().join("symlink.token");
            symlink(&token_path, &link_token).unwrap();
            let sock = dir.path().join("unused.sock");
            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(link_token),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: current_uid,
                    allowed_executables: vec![current_exe.clone()],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(matches!(err, IpcClientError::HandshakeToken(_)));
        }

        // Case 4 (Positive verified server): matching UID + exe + SHA-256 + valid v2 mutual handshake succeeds!
        {
            let sock = dir.path().join("legit.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let token_owned = valid_token.to_string();
            let srv = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let hello: HandshakeHelloFrame = serde_json::from_str(line.trim()).unwrap();
                let sn = generate_handshake_nonce().unwrap();
                let sp =
                    compute_server_handshake_proof(&token_owned, &hello.client_nonce, &sn).unwrap();
                let ch = HandshakeChallengeFrame {
                    kind: "challenge".into(),
                    v: 2,
                    server_nonce: sn.clone(),
                    server_proof: sp,
                };
                let mut msg = serde_json::to_vec(&ch).unwrap();
                msg.push(b'\n');
                w.write_all(&msg).await.unwrap();
                w.flush().await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let auth: HandshakeAuthFrame = serde_json::from_str(line.trim()).unwrap();
                let expected_cp =
                    compute_client_handshake_proof(&token_owned, &sn, &hello.client_nonce).unwrap();
                assert_eq!(auth.client_proof, expected_cp);

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let req: RpcRequest = serde_json::from_str(line.trim()).unwrap();
                let status = serde_json::json!({
                    "state": "STOPPED",
                    "tun_up": false,
                    "mihomo_pid": null,
                    "active_member": null,
                    "expected_exit_ip": null,
                    "dns_profile": null,
                    "probe_urls": [],
                    "last_error": null,
                    "process_alive": false,
                    "tun_interface_confirmed": false,
                    "exit_probe_generation": 0,
                    "killswitch_active": false,
                    "stop_unconfirmed": false
                });
                let resp = RpcResponse::success(req.id, status);
                let mut rbytes = serde_json::to_vec(&resp).unwrap();
                rbytes.push(b'\n');
                w.write_all(&rbytes).await.unwrap();
                w.flush().await.unwrap();
            });

            let client = IpcClient::new(IpcClientConfig {
                endpoint: sock.display().to_string(),
                handshake: HandshakeConfig::TokenFile(token_path),
                identity_policy: ServiceIdentityPolicy {
                    expected_uid: current_uid,
                    allowed_executables: vec![current_exe],
                    expected_sha256: Some(current_sha),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let status = client.service_status().await.unwrap();
            assert_eq!(status.state, shared_types::ipc::ServiceState::Stopped);
            srv.await.unwrap();
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn t7_windows_rogue_same_user_pipe_holding_valid_token_rejected_with_zero_frames() {
        use tokio::net::windows::named_pipe::ServerOptions;

        let dir = TempDir::new().unwrap();
        let token_path = dir.path().join("ipc-handshake.token");
        let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(&token_path, valid_token).unwrap();

        let current_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let current_sha = compute_executable_sha256(&current_exe).unwrap();
        let current_sid = current_process_sid_for_test().unwrap();

        let spawn_rogue_pipe = |pipe_name: String, token: String| {
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&pipe_name)
                .unwrap();
            let received_frames = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&received_frames);
            let handle = tokio::spawn(async move {
                if server.connect().await.is_ok() {
                    let (r, mut w) = tokio::io::split(server);
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 {
                            break;
                        }
                        counter.fetch_add(1, Ordering::SeqCst);
                        if let Ok(hello) = serde_json::from_str::<HandshakeHelloFrame>(line.trim())
                        {
                            let sn = generate_handshake_nonce().unwrap();
                            let sp = compute_server_handshake_proof(
                                &token,
                                &hello.client_nonce,
                                &sn,
                            )
                            .unwrap();
                            let ch = HandshakeChallengeFrame {
                                kind: "challenge".into(),
                                v: 2,
                                server_nonce: sn,
                                server_proof: sp,
                            };
                            let mut bytes = serde_json::to_vec(&ch).unwrap();
                            bytes.push(b'\n');
                            let _ = w.write_all(&bytes).await;
                            let _ = w.flush().await;
                        }
                        line.clear();
                    }
                }
            });
            (received_frames, handle)
        };

        // Case 1 (T7 SID mismatch): rogue same-user pipe holds real handshake token,
        // while client requires LocalSystem (`S-1-5-18`)!
        {
            let pipe = format!(
                r"\\.\pipe\claude-guard-t7-sid-{}",
                std::process::id()
            );
            let (frames, srv) = spawn_rogue_pipe(pipe.clone(), valid_token.into());
            let wrong_sid = if current_sid.eq_ignore_ascii_case(WINDOWS_LOCAL_SYSTEM_SID) {
                "S-1-5-21-999-999-999-1001".to_string()
            } else {
                WINDOWS_LOCAL_SYSTEM_SID.to_string()
            };
            let client = IpcClient::new(IpcClientConfig {
                endpoint: pipe,
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_sid: wrong_sid,
                    allowed_executables: vec![current_exe.clone()],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(matches!(err, IpcClientError::ServerIdentityRejected(_)));
            let _ = srv.await;
            assert_eq!(frames.load(Ordering::SeqCst), 0);
        }

        // Case 2 (T7 exe path mismatch)
        {
            let pipe = format!(
                r"\\.\pipe\claude-guard-t7-exe-{}",
                std::process::id()
            );
            let (frames, srv) = spawn_rogue_pipe(pipe.clone(), valid_token.into());
            let client = IpcClient::new(IpcClientConfig {
                endpoint: pipe,
                handshake: HandshakeConfig::TokenFile(token_path.clone()),
                identity_policy: ServiceIdentityPolicy {
                    expected_sid: current_sid.clone(),
                    allowed_executables: vec![PathBuf::from(
                        r"C:\ProgramData\ClaudeGuard\bin\nonexistent-service.exe",
                    )],
                    expected_sha256: Some(current_sha.clone()),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(matches!(err, IpcClientError::ServerIdentityRejected(_)));
            let _ = srv.await;
            assert_eq!(frames.load(Ordering::SeqCst), 0);
        }

        // Case 3 (T7 SHA-256 mismatch)
        {
            let pipe = format!(
                r"\\.\pipe\claude-guard-t7-sha-{}",
                std::process::id()
            );
            let (frames, srv) = spawn_rogue_pipe(pipe.clone(), valid_token.into());
            let client = IpcClient::new(IpcClientConfig {
                endpoint: pipe,
                handshake: HandshakeConfig::TokenFile(token_path),
                identity_policy: ServiceIdentityPolicy {
                    expected_sid: current_sid,
                    allowed_executables: vec![current_exe],
                    expected_sha256: Some("f".repeat(64)),
                    require_sha256: true,
                    enforce_binary_permissions: false,
                    code_sig_verifier: None,
                },
            });
            let err = client.service_status().await.unwrap_err();
            assert!(matches!(err, IpcClientError::ServerIdentityRejected(_)));
            let _ = srv.await;
            assert_eq!(frames.load(Ordering::SeqCst), 0);
        }
    }

    #[cfg(windows)]
    fn current_process_sid_for_test() -> Option<String> {
        use std::ffi::c_void;
        use std::ptr;

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;

        #[repr(C)]
        #[allow(dead_code)]
        struct SidAndAttributes {
            sid: *mut c_void,
            attributes: u32,
        }
        #[repr(C)]
        struct TokenUser {
            user: SidAndAttributes,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
            fn LocalFree(h: *mut c_void) -> *mut c_void;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(proc: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
            fn GetTokenInformation(
                tok: *mut c_void,
                cls: u32,
                buf: *mut c_void,
                len: u32,
                ret: *mut u32,
            ) -> i32;
            fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        }

        let mut tok: *mut c_void = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0
            || tok.is_null()
        {
            return None;
        }
        let mut needed = 0u32;
        unsafe { GetTokenInformation(tok, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed) };
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            unsafe { CloseHandle(tok) };
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let mut ret = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                tok,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut ret,
            )
        };
        unsafe { CloseHandle(tok) };
        if ok == 0 {
            return None;
        }
        let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut wide: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(tu.user.sid, &mut wide) } == 0 || wide.is_null() {
            return None;
        }
        let sid = unsafe {
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            LocalFree(wide.cast::<c_void>());
            s
        };
        Some(sid)
    }
}
