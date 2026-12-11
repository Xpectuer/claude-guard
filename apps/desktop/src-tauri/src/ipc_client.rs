use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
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

use crate::fs_guard::{
    normalize_os_alias_path, open_verified_regular_file, OpenFileIdentity, TrustChainPolicy,
};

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
        methods::TUNNEL_START | methods::SUBSCRIPTION_APPLY | methods::ENV_STOP_LEGACY_SINGBOX => {
            SLOW_RPC_TIMEOUT
        }
        _ => FAST_RPC_TIMEOUT,
    }
}

mod build_pinned_identity {
    include!(concat!(env!("OUT_DIR"), "/pinned_service_sha256.rs"));
}

/// Compile-time optional SHA-256 pin for the privileged `claude-guard-service` binary.
///
/// Embedded via `build.rs` (mandatory and validated non-zero when compiled with
/// `--features release-service-identity`).
pub const BUILTIN_SERVICE_SHA256: Option<&str> = build_pinned_identity::PINNED_SERVICE_SHA256;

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

    #[error("{0}")]
    ModeRefusal(shared_types::ipc::FlClashRefusal),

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
        ds.field(
            "enforce_binary_permissions",
            &self.enforce_binary_permissions,
        );
        ds.field("has_code_sig_verifier", &self.code_sig_verifier.is_some());
        ds.finish()
    }
}

impl ServiceIdentityPolicy {
    /// Strict production default identity policy matching SPEC Section 2 & 3.1.
    ///
    /// Enforces `require_sha256 = true` in all non-debug builds (`not(debug_assertions)`)
    /// or when `--features release-service-identity` is enabled, as well as whenever a
    /// build-time SHA-256 pin is embedded.
    pub fn production_default() -> Self {
        Self::production_default_for_profile(
            cfg!(not(debug_assertions)) || cfg!(feature = "release-service-identity"),
        )
    }

    /// Profile-parameterized helper backing `production_default()` (also enables deterministic
    /// unit tests verifying release fail-closed policy when no SHA-256 pin is available).
    pub fn production_default_for_profile(strict_release: bool) -> Self {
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
            require_sha256: strict_release || pinned_sha.is_some(),
            expected_sha256: pinned_sha,
            enforce_binary_permissions: true,
            code_sig_verifier: None,
        }
    }

    /// Strict production identity policy (alias for [`Self::production_default`]).
    pub fn production() -> Self {
        Self::production_default()
    }

    /// Validate that the policy itself is complete and fail-closed BEFORE sending any IPC bytes.
    pub fn validate_policy_configuration(&self) -> Result<(), IpcClientError> {
        if self.allowed_executables.is_empty() {
            return Err(IpcClientError::ServerIdentityRejected(
                "allowed_executables list is empty (fail-closed)".into(),
            ));
        }
        if let Some(ref expected_sha) = self.expected_sha256 {
            let normalized = expected_sha.trim().to_ascii_lowercase();
            if !is_valid_non_zero_sha256_hex(&normalized) {
                return Err(IpcClientError::ServerIdentityRejected(
                    "configured expected server SHA-256 digest is malformed or all zeros".into(),
                ));
            }
        }
        if self.require_sha256 && self.expected_sha256.is_none() && self.code_sig_verifier.is_none()
        {
            return Err(IpcClientError::ServerIdentityRejected(
                "server binary identity verification required, but neither expected_sha256 nor code_sig_verifier is configured (fail-closed)".into(),
            ));
        }
        Ok(())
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
        self.service_status_with_observation(false).await
    }

    pub async fn service_status_with_observation(
        &self,
        observe_only: bool,
    ) -> Result<ServiceStatusResult, IpcClientError> {
        let params = observe_only.then(|| {
            serde_json::Map::from_iter([("observe_only".into(), serde_json::Value::Bool(true))])
        });
        let req = RpcRequest::new(self.alloc_id(), methods::SERVICE_STATUS, params);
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
        self.env_inspect_with_observation(false).await
    }

    pub async fn env_inspect_with_observation(
        &self,
        observe_only: bool,
    ) -> Result<EnvInspectResult, IpcClientError> {
        let params = observe_only.then(|| {
            serde_json::Map::from_iter([("observe_only".into(), serde_json::Value::Bool(true))])
        });
        let req = RpcRequest::new(self.alloc_id(), methods::ENV_INSPECT, params);
        self.call_typed(&req).await
    }

    pub async fn env_disable_system_proxy(&self) -> Result<OkResult, IpcClientError> {
        let req = RpcRequest::new(self.alloc_id(), methods::ENV_DISABLE_SYSTEM_PROXY, None);
        self.call_typed(&req).await
    }

    pub async fn env_stop_legacy_singbox(&self) -> Result<StopLegacySingboxResult, IpcClientError> {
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
        Self::decode_response(request, &resp)
    }

    fn decode_response<T: DeserializeOwned>(
        request: &RpcRequest,
        resp: &RpcResponse,
    ) -> Result<T, IpcClientError> {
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
            if request.method == methods::TUNNEL_START
                && err.code == shared_types::ipc::error_codes::FLCLASH_REFUSED
            {
                let codes = err
                    .data
                    .as_ref()
                    .and_then(|data| data.get("reasons"))
                    .and_then(|v| v.as_array());
                let mut reason = shared_types::ipc::FlClashRefusal::default();
                for code in codes.into_iter().flatten() {
                    match code.as_str() {
                        Some("TUN_ACTIVE") => reason.tun = true,
                        Some("FAKE_IP_ACTIVE") => reason.fake_ip = true,
                        _ => reason.unknown = true,
                    }
                }
                if !reason.tun && !reason.fake_ip {
                    reason.unknown = true;
                }
                return Err(IpcClientError::ModeRefusal(reason));
            }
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
    pub async fn send_request(&self, request: &RpcRequest) -> Result<RpcResponse, IpcClientError> {
        let token = load_handshake_token(&self.config.handshake, &self.config.identity_policy)?;
        let token_ref = token.as_ref().map(|z| z.as_str());

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let sock_path = Path::new(&self.config.endpoint);
            let stream = tokio::net::UnixStream::connect(sock_path)
                .await
                .map_err(|source| IpcClientError::Connect {
                    endpoint: self.config.endpoint.clone(),
                    source,
                })?;

            send_over_verified_stream(stream, &self.config.endpoint, token_ref, request, |s| {
                verify_unix_server_identity(s.as_raw_fd(), &self.config.identity_policy)
            })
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

            send_over_verified_stream(client, &pipe_name, token_ref, request, |s| {
                verify_windows_pipe_handle_server_identity(s, &self.config.identity_policy)
            })
            .await
        }
    }
}

/// Core T7 pre-write identity gate shared by Unix and Windows transports (plus in-memory tests).
///
/// Executes `verify_peer` synchronously on the stream BEFORE serializing or writing byte 0 of
/// `hello`, `auth`, or any JSON-RPC frame, ensuring an untrusted peer receives zero bytes.
async fn send_over_verified_stream<S, F>(
    stream: S,
    endpoint: &str,
    token_ref: Option<&str>,
    request: &RpcRequest,
    verify_peer: F,
) -> Result<RpcResponse, IpcClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&S) -> Result<VerifiedServerIdentity, IpcClientError>,
{
    let _verified = verify_peer(&stream).inspect_err(|error| {
        tracing::warn!(%error, "IPC server identity verification blocked the connection");
    })?;
    exchange_over_stream(
        stream,
        endpoint,
        token_ref,
        request,
        HANDSHAKE_IO_TIMEOUT,
        rpc_timeout_for_method(&request.method),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn send_over_verified_stream_for_test<S, F>(
    stream: S,
    endpoint: &str,
    token_ref: Option<&str>,
    request: &RpcRequest,
    verify_peer: F,
) -> Result<RpcResponse, IpcClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&S) -> Result<VerifiedServerIdentity, IpcClientError>,
{
    send_over_verified_stream(stream, endpoint, token_ref, request, verify_peer).await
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
    policy: &ServiceIdentityPolicy,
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
        HandshakeConfig::TokenFile(path) => read_handshake_token_file(path, policy).map(Some),
        #[cfg(test)]
        HandshakeConfig::DisabledForTests => Ok(None),
    }
}

fn read_handshake_token_file(
    path: &Path,
    policy: &ServiceIdentityPolicy,
) -> Result<Zeroizing<String>, IpcClientError> {
    #[cfg(unix)]
    let expected_uid = policy.expected_uid;
    #[cfg(not(unix))]
    let expected_uid = 0;

    let trust_policy =
        TrustChainPolicy::daemon_asset(expected_uid, policy.enforce_binary_permissions);
    let mut verified = open_verified_regular_file(path, &trust_policy).map_err(|e| {
        IpcClientError::HandshakeToken(format!(
            "cannot access handshake token `{}` safely: {e}",
            path.display()
        ))
    })?;

    let mut raw = Zeroizing::new(Vec::new());
    verified
        .file
        .by_ref()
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

fn compute_sha256_of_open_file(
    file: &mut File,
    path_hint: &Path,
) -> Result<String, IpcClientError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            IpcClientError::ServerIdentityRejected(format!(
                "read failed while hashing server executable `{}`: {e}",
                path_hint.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Compute lowercase 64-hex SHA-256 of an executable without following symlinks/reparse points
/// or blocking on FIFOs.
pub fn compute_executable_sha256(path: &Path) -> Result<String, IpcClientError> {
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0;

    let mut verified =
        open_verified_regular_file(path, &TrustChainPolicy::daemon_asset(uid, false))
            .map_err(IpcClientError::ServerIdentityRejected)?;
    compute_sha256_of_open_file(&mut verified.file, &verified.normalized_path)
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

fn is_valid_non_zero_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed.bytes().any(|b| b != b'0')
}

fn verify_server_executable_policy(
    exe_path: &Path,
    #[allow(unused_variables)] expected_unix_uid: Option<u32>,
    policy: &ServiceIdentityPolicy,
) -> Result<(PathBuf, String, OpenFileIdentity, PathBuf), IpcClientError> {
    policy.validate_policy_configuration()?;

    #[cfg(unix)]
    let uid_hint = expected_unix_uid.unwrap_or(0);
    #[cfg(not(unix))]
    let uid_hint = 0;

    let trust_policy = TrustChainPolicy::daemon_asset(uid_hint, policy.enforce_binary_permissions);

    let normalized_exe =
        normalize_os_alias_path(exe_path).map_err(IpcClientError::ServerIdentityRejected)?;

    let mut matched_allowed_path: Option<PathBuf> = None;
    let mut matched_allowed_identity: Option<OpenFileIdentity> = None;
    let mut matching_path_error = None;
    for allowed in &policy.allowed_executables {
        let Ok(norm_allowed) = normalize_os_alias_path(allowed) else {
            continue;
        };
        if !paths_equal(&normalized_exe, &norm_allowed) {
            continue;
        }
        match open_verified_regular_file(allowed, &trust_policy) {
            Ok(opened_allowed) => {
                matched_allowed_path = Some(allowed.clone());
                matched_allowed_identity = Some(opened_allowed.identity);
                break;
            }
            Err(error) => matching_path_error = Some(error),
        }
    }

    let (matched_allowed, allowed_id) = match (matched_allowed_path, matched_allowed_identity) {
        (Some(p), Some(id)) => (p, id),
        _ => {
            if let Some(error) = matching_path_error {
                return Err(IpcClientError::ServerIdentityRejected(error));
            }
            return Err(IpcClientError::ServerIdentityRejected(format!(
                "connected server executable `{}` does not match any verified trusted service path",
                normalized_exe.display()
            )));
        }
    };

    // Open `exe_path` strictly via reparse/symlink-free ancestor walk & O_NOFOLLOW|O_NONBLOCK,
    // verify handle identity matches the trusted `allowed` binary, and hash THAT SAME open handle.
    let mut verified_exe = open_verified_regular_file(exe_path, &trust_policy)
        .map_err(IpcClientError::ServerIdentityRejected)?;
    if verified_exe.identity != allowed_id {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "server executable `{}` file identity drifted from trusted target `{}`",
            normalized_exe.display(),
            matched_allowed.display()
        )));
    }

    let actual_sha =
        compute_sha256_of_open_file(&mut verified_exe.file, &verified_exe.normalized_path)?;

    if let Some(ref expected_sha) = policy.expected_sha256 {
        let normalized = expected_sha.trim().to_ascii_lowercase();
        if !is_valid_non_zero_sha256_hex(&normalized) {
            return Err(IpcClientError::ServerIdentityRejected(
                "configured expected server SHA-256 digest is malformed or all zeros".into(),
            ));
        }
        if !constant_time_eq(actual_sha.as_bytes(), normalized.as_bytes()) {
            return Err(IpcClientError::ServerIdentityRejected(format!(
                "server executable `{}` SHA-256 mismatch (expected {}, got {})",
                verified_exe.normalized_path.display(),
                normalized,
                actual_sha
            )));
        }
    }

    if let Some(ref verifier) = policy.code_sig_verifier {
        verifier.verify_executable(&verified_exe.normalized_path)?;
    }

    Ok((
        verified_exe.normalized_path,
        actual_sha,
        verified_exe.identity,
        matched_allowed,
    ))
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct MacOsAuditToken {
    words: [u32; 8],
}

#[cfg(target_os = "macos")]
#[link(name = "bsm")]
extern "C" {
    fn audit_token_to_pid(token: MacOsAuditToken) -> libc::pid_t;
    fn audit_token_to_euid(token: MacOsAuditToken) -> libc::uid_t;
    fn audit_token_to_pidversion(token: MacOsAuditToken) -> libc::c_int;
}

#[cfg(target_os = "macos")]
type ProcPidPathAuditToken =
    unsafe extern "C" fn(*mut MacOsAuditToken, *mut libc::c_void, u32) -> libc::c_int;

#[cfg(target_os = "macos")]
fn resolve_proc_pidpath_audittoken() -> Option<ProcPidPathAuditToken> {
    static PATH_API: std::sync::OnceLock<Option<ProcPidPathAuditToken>> =
        std::sync::OnceLock::new();

    *PATH_API.get_or_init(|| {
        // SAFETY: Clear the thread's previous loader error before resolving this fixed C symbol.
        // Copy any new error before another loader call can invalidate it.
        let address = unsafe {
            libc::dlerror();
            libc::dlsym(libc::RTLD_DEFAULT, c"proc_pidpath_audittoken".as_ptr())
        };
        let error = unsafe { libc::dlerror() };
        if !error.is_null() {
            let detail = unsafe { std::ffi::CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned();
            tracing::debug!(%detail, "dlsym failed for proc_pidpath_audittoken");
            return None;
        }
        if address.is_null() {
            return None;
        }
        // SAFETY: Darwin dlsym returns a callable address for this libSystem function. The
        // signature matches libproc.h and libSystem stays loaded for the process lifetime.
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, ProcPidPathAuditToken>(address) })
    })
}

#[cfg(target_os = "macos")]
struct MacOsPeerSnapshot {
    pid: u32,
    uid: u32,
    pid_version: libc::c_int,
    exe_path: PathBuf,
}

#[cfg(target_os = "macos")]
fn verify_macos_peer_uid(
    pid: libc::pid_t,
    socket_uid: u32,
    observed_uid: u32,
    source: &str,
) -> Result<(), IpcClientError> {
    if socket_uid != observed_uid {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server pid {pid} UID mismatch between socket ({socket_uid}) and {source} ({observed_uid})"
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_peer_path_from_result(
    pid: libc::pid_t,
    buf: &[u8],
    len: libc::c_int,
    errno: Option<i32>,
) -> Result<PathBuf, IpcClientError> {
    const OP: &str = "proc_pidpath_audittoken(PROC_PIDPATHINFO)";
    if len <= 0 {
        let context = if errno == Some(libc::ESRCH) {
            " (peer exited or possible PID reuse)"
        } else {
            ""
        };
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "{OP} failed for IPC server pid {pid} (rc={len}, {}){context}",
            crate::os_proc::macos_errno_detail(errno)
        )));
    }
    let len = len as usize;
    let path = buf
        .get(..=len)
        .and_then(|bytes| std::ffi::CStr::from_bytes_with_nul(bytes).ok())
        .ok_or_else(|| {
            IpcClientError::ServerIdentityRejected(format!(
                "{OP} returned truncated or malformed path for IPC server pid {pid} (rc={len}, buffer length={})",
                buf.len()
            ))
        })?;
    let path = path.to_str().map_err(|_| {
        IpcClientError::ServerIdentityRejected(format!(
            "{OP} returned a non-UTF-8 path for IPC server pid {pid}"
        ))
    })?;
    Ok(PathBuf::from(path))
}

#[cfg(target_os = "macos")]
fn capture_macos_peer(
    fd: std::os::fd::RawFd,
    expected_uid: u32,
    audited_path: ProcPidPathAuditToken,
) -> Result<MacOsPeerSnapshot, IpcClientError> {
    const TOKEN_OP: &str = "getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)";
    let mut token = MacOsAuditToken { words: [0; 8] };
    let size = size_of::<MacOsAuditToken>() as libc::socklen_t;
    let mut len = size;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            (&mut token as *mut MacOsAuditToken).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "{TOKEN_OP} failed for IPC fd {fd} (rc={rc}, {})",
            crate::os_proc::macos_errno_detail(errno)
        )));
    }
    if len != size {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "{TOKEN_OP} returned {len} bytes for IPC fd {fd}, expected {size}"
        )));
    }
    let pid = unsafe { audit_token_to_pid(token) };
    if pid <= 0 {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "{TOKEN_OP} returned invalid peer pid {pid} for IPC fd {fd}"
        )));
    }
    let token_uid = unsafe { audit_token_to_euid(token) };
    let pid_version = unsafe { audit_token_to_pidversion(token) };

    let mut uid = 0;
    let mut gid = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "getpeereid failed for IPC server pid {pid} (rc={rc}, {})",
            crate::os_proc::macos_errno_detail(errno)
        )));
    }
    if uid != expected_uid {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "connected IPC server pid {pid} runs as uid {uid}, expected uid {expected_uid}"
        )));
    }
    verify_macos_peer_uid(pid, uid, token_uid, TOKEN_OP)?;
    let live_uid = crate::os_proc::query_macos_live_effective_uid(pid)
        .map_err(IpcClientError::ServerIdentityRejected)?;
    verify_macos_peer_uid(pid, uid, live_uid, "proc_pidinfo(PROC_PIDT_SHORTBSDINFO)")?;

    // The kernel checks the token's PID and PID version in the same lookup as it reads the
    // executable path. A PID recycled before the UID query or between the two calls cannot pass.
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe { audited_path(&mut token, buf.as_mut_ptr().cast(), buf.len() as u32) };
    let errno = (len <= 0)
        .then(|| std::io::Error::last_os_error().raw_os_error())
        .flatten();
    let exe_path = macos_peer_path_from_result(pid, &buf, len, errno)?;
    Ok(MacOsPeerSnapshot {
        pid: pid as u32,
        uid,
        pid_version,
        exe_path,
    })
}

#[cfg(target_os = "macos")]
fn verify_macos_server_identity(
    policy: &ServiceIdentityPolicy,
    mut capture_peer: impl FnMut() -> Result<MacOsPeerSnapshot, IpcClientError>,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    policy.validate_policy_configuration()?;

    let before = capture_peer()?;
    let (norm_exe, sha256, verified_id, matched_allowed) =
        verify_server_executable_policy(&before.exe_path, Some(policy.expected_uid), policy)?;

    let trust_policy =
        TrustChainPolicy::daemon_asset(policy.expected_uid, policy.enforce_binary_permissions);
    let recheck_allowed = open_verified_regular_file(&matched_allowed, &trust_policy)
        .map_err(IpcClientError::ServerIdentityRejected)?;
    if recheck_allowed.identity != verified_id {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "server executable {} was modified or replaced during verification",
            matched_allowed.display()
        )));
    }

    let after = capture_peer()?;
    if (before.pid, before.pid_version) != (after.pid, after.pid_version) {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server process instance changed during verification (possible PID reuse): pid {} version {} -> pid {} version {}",
            before.pid, before.pid_version, after.pid, after.pid_version
        )));
    }
    let norm_after =
        normalize_os_alias_path(&after.exe_path).map_err(IpcClientError::ServerIdentityRejected)?;
    if !paths_equal(&norm_exe, &norm_after) {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server pid {} executable path drifted during identity check",
            before.pid
        )));
    }

    Ok(VerifiedServerIdentity {
        pid: before.pid,
        exe_path: norm_exe,
        sha256,
        uid: before.uid,
    })
}

#[cfg(target_os = "macos")]
fn verify_macos_server_identity_with_path_api(
    fd: std::os::fd::RawFd,
    policy: &ServiceIdentityPolicy,
    audited_path: Option<ProcPidPathAuditToken>,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    let audited_path = audited_path.ok_or_else(|| {
        IpcClientError::ServerIdentityRejected(
            "proc_pidpath_audittoken symbol unavailable on this macOS version (requires macOS 11.0+)"
                .into(),
        )
    })?;
    verify_macos_server_identity(policy, || {
        capture_macos_peer(fd, policy.expected_uid, audited_path)
    })
}

#[cfg(target_os = "macos")]
pub fn verify_unix_server_identity(
    fd: std::os::fd::RawFd,
    policy: &ServiceIdentityPolicy,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    verify_macos_server_identity_with_path_api(fd, policy, resolve_proc_pidpath_audittoken())
}

#[cfg(target_os = "linux")]
fn read_linux_proc_start_time(pid: u32) -> Result<String, IpcClientError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| {
        IpcClientError::ServerIdentityRejected(format!("failed reading /proc/{pid}/stat"))
    })?;
    let rparen = raw.rfind(')').ok_or_else(|| {
        IpcClientError::ServerIdentityRejected(format!("malformed /proc/{pid}/stat"))
    })?;
    let rest = raw[rparen + 1..].trim_start();
    // After `(comm)`, field index 0 is state (#3), so #22 `starttime` is index 19.
    rest.split_whitespace()
        .nth(19)
        .map(|s| s.to_string())
        .ok_or_else(|| {
            IpcClientError::ServerIdentityRejected(format!(
                "missing start time in /proc/{pid}/stat"
            ))
        })
}

#[cfg(target_os = "linux")]
fn stat_linux_proc_exe(pid: u32) -> Result<OpenFileIdentity, IpcClientError> {
    let f = File::open(format!("/proc/{pid}/exe")).map_err(|_| {
        IpcClientError::ServerIdentityRejected(format!("failed opening /proc/{pid}/exe"))
    })?;
    open_file_identity(&f, Path::new(&format!("/proc/{pid}/exe")))
        .map_err(IpcClientError::ServerIdentityRejected)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn verify_unix_server_identity(
    fd: std::os::fd::RawFd,
    policy: &ServiceIdentityPolicy,
) -> Result<VerifiedServerIdentity, IpcClientError> {
    policy.validate_policy_configuration()?;

    let (pid, uid) = extract_unix_peer_pid_uid(fd)?;
    if uid != policy.expected_uid {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "connected IPC server pid {pid} runs as uid {uid}, expected uid {}",
            policy.expected_uid
        )));
    }

    #[cfg(target_os = "linux")]
    let (linux_start_before, linux_exe_id_before) =
        (read_linux_proc_start_time(pid)?, stat_linux_proc_exe(pid)?);

    let exe_path = resolve_unix_pid_executable_path(pid)?;
    let (norm_exe, sha256, verified_id, matched_allowed) =
        verify_server_executable_policy(&exe_path, Some(policy.expected_uid), policy)?;

    #[cfg(target_os = "linux")]
    if verified_id != linux_exe_id_before {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "running process `/proc/{pid}/exe` inode does not match on-disk binary `{}` (process replaced or binary swapped)",
            matched_allowed.display()
        )));
    }

    // Post-check binding: ensure PID did not exit/reuse and executable identity remained pinned.
    #[cfg(target_os = "linux")]
    {
        let _ = verified_id;
        let linux_start_after = read_linux_proc_start_time(pid)?;
        let linux_exe_id_after = stat_linux_proc_exe(pid)?;
        if linux_start_after != linux_start_before || linux_exe_id_after != linux_exe_id_before {
            return Err(IpcClientError::ServerIdentityRejected(format!(
                "IPC server pid {pid} process instance drifted during verification"
            )));
        }
    }

    Ok(VerifiedServerIdentity {
        pid,
        exe_path: norm_exe,
        sha256,
        uid,
    })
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

    policy.validate_policy_configuration()?;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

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
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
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

    // Single OpenProcess handle pins PID identity across token SID, creation time, image path,
    // and post-hash liveness verification.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
    if proc_handle.is_null() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "OpenProcess failed for IPC server pid {server_pid} (cannot verify LocalSystem privilege)"
        )));
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut exit_code: u32 = 0;
    if unsafe { GetExitCodeProcess(proc_handle, &mut exit_code) } == 0 || exit_code != STILL_ACTIVE
    {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server pid {server_pid} already exited before verification"
        )));
    }
    let (mut ct_before, mut et_before, mut kt_before, mut ut_before) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    if unsafe {
        GetProcessTimes(
            proc_handle,
            &mut ct_before,
            &mut et_before,
            &mut kt_before,
            &mut ut_before,
        )
    } == 0
    {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "GetProcessTimes failed for IPC server pid {server_pid}"
        )));
    }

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
    let path_ok =
        unsafe { QueryFullProcessImageNameW(proc_handle, 0, path_buf.as_mut_ptr(), &mut path_len) };
    if path_ok == 0 || path_len == 0 || (path_len as usize) >= path_buf.len() {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "QueryFullProcessImageNameW failed or truncated for IPC server pid {server_pid}"
        )));
    }
    let exe_path = PathBuf::from(OsString::from_wide(&path_buf[..path_len as usize]));
    let (norm_exe, sha256, verified_id, matched_allowed) =
        verify_server_executable_policy(&exe_path, None, policy)?;

    let mut exit_after: u32 = 0;
    let (mut ct_after, mut et_after, mut kt_after, mut ut_after) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    if unsafe { GetExitCodeProcess(proc_handle, &mut exit_after) } == 0
        || exit_after != STILL_ACTIVE
        || unsafe {
            GetProcessTimes(
                proc_handle,
                &mut ct_after,
                &mut et_after,
                &mut kt_after,
                &mut ut_after,
            )
        } == 0
        || ct_after != ct_before
    {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "IPC server pid {server_pid} exited or restarted during identity verification"
        )));
    }

    let recheck = open_verified_regular_file(
        &matched_allowed,
        &TrustChainPolicy::daemon_asset(0, policy.enforce_binary_permissions),
    )
    .map_err(IpcClientError::ServerIdentityRejected)?;
    if recheck.identity != verified_id {
        return Err(IpcClientError::ServerIdentityRejected(format!(
            "server executable `{}` file identity changed during verification",
            matched_allowed.display()
        )));
    }

    Ok(VerifiedServerIdentity {
        pid: server_pid,
        exe_path: norm_exe,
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

    let resp_line =
        read_bounded_line(&mut reader, DEFAULT_MAX_IPC_FRAME_BYTES, rpc_timeout).await?;
    serde_json::from_str::<RpcResponse>(resp_line.trim()).map_err(|e| {
        IpcClientError::Protocol(format!("invalid JSON-RPC 2.0 response from server: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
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

    #[cfg(target_os = "macos")]
    fn macos_test_root_policy(exe: &Path) -> ServiceIdentityPolicy {
        ServiceIdentityPolicy {
            expected_uid: 0,
            allowed_executables: vec![exe.to_path_buf()],
            expected_sha256: Some(compute_executable_sha256(exe).unwrap()),
            require_sha256: true,
            enforce_binary_permissions: true,
            code_sig_verifier: None,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_nonroot_client_verifies_real_root_socket_identity() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        assert_ne!(unsafe { libc::geteuid() }, 0, "requires an ordinary user");
        assert_eq!(crate::os_proc::query_macos_live_effective_uid(1), Ok(0));
        // Both are system launchd sockets. The peer can be launchd itself or the daemon
        // once it has inherited the listening socket. No service requests are sent.
        let fixtures = [
            ("/var/run/portmap.socket", "/usr/sbin/rpcbind"),
            ("/var/run/cupsd", "/usr/sbin/cupsd"),
        ];
        let (stream, daemon) = fixtures
            .into_iter()
            .find_map(|(socket, daemon)| match UnixStream::connect(socket) {
                Ok(stream) => Some((stream, daemon)),
                Err(error) => {
                    eprintln!("connect({socket}) failed: {error}");
                    None
                }
            })
            .expect("requires an installed macOS system launchd socket");
        let fd = stream.as_raw_fd();
        let audited_path = resolve_proc_pidpath_audittoken().unwrap();
        let peer = capture_macos_peer(fd, 0, audited_path).unwrap();
        assert!([Path::new("/sbin/launchd"), Path::new(daemon)].contains(&peer.exe_path.as_path()));
        let policy = macos_test_root_policy(&peer.exe_path);
        let verified = verify_unix_server_identity(fd, &policy).unwrap();
        assert_eq!(verified.uid, 0);
        assert_eq!(verified.pid, peer.pid);
        assert_eq!(verified.exe_path, peer.exe_path);
        assert_eq!(Some(verified.sha256), policy.expected_sha256);
    }

    #[cfg(target_os = "macos")]
    async fn assert_macos_rejection_writes_nothing<S>(
        client: S,
        mut server: S,
        verify: impl FnOnce(&S) -> Result<VerifiedServerIdentity, IpcClientError>,
    ) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncReadExt;

        let req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
        let result = send_over_verified_stream(
            client,
            "macos-peer-regression",
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            &req,
            verify,
        )
        .await;

        let mut bytes = Vec::new();
        server.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty(), "a rejected peer received IPC bytes");
        match result {
            Err(IpcClientError::ServerIdentityRejected(message)) => message,
            other => panic!("expected identity rejection, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_missing_audited_path_symbol_blocks_writes_and_keeps_ui_red() {
        use std::os::fd::AsRawFd;
        use tokio::net::{UnixListener, UnixStream};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let exe = std::env::current_exe().unwrap();
        let policy = ServiceIdentityPolicy {
            expected_uid: unsafe { libc::geteuid() },
            expected_sha256: Some(compute_executable_sha256(&exe).unwrap()),
            allowed_executables: vec![exe],
            require_sha256: true,
            enforce_binary_permissions: false,
            code_sig_verifier: None,
        };

        // The real socket and policy pass with the API available. Removing the API must reject
        // that same peer before a PID-only lookup could accept its otherwise trusted path.
        verify_unix_server_identity(client.as_raw_fd(), &policy).unwrap();
        let message = assert_macos_rejection_writes_nothing(client, server, |stream| {
            verify_macos_server_identity_with_path_api(stream.as_raw_fd(), &policy, None)
        })
        .await;
        assert!(message.contains("proc_pidpath_audittoken symbol unavailable"));
        assert!(message.contains("requires macOS 11.0+"));
        crate::tests::assert_identity_rejection_keeps_ui_red(&message);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_socket_and_live_uid_mismatches_reject_before_writing() {
        use std::os::fd::AsRawFd;
        use tokio::net::{UnixListener, UnixStream};

        let caller_uid = unsafe { libc::geteuid() };
        assert_ne!(caller_uid, 0, "requires an ordinary user");
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let policy = macos_test_root_policy(Path::new("/sbin/launchd"));
        let message = assert_macos_rejection_writes_nothing(client, server, |stream| {
            verify_unix_server_identity(stream.as_raw_fd(), &policy)
        })
        .await;
        assert!(message.contains(&format!("runs as uid {caller_uid}, expected uid 0")));

        let (client, server) = tokio::io::duplex(4096);
        let message = assert_macos_rejection_writes_nothing(client, server, |_| {
            verify_macos_peer_uid(42, 0, caller_uid, "proc_pidinfo(PROC_PIDT_SHORTBSDINFO)")?;
            unreachable!("live process UID mismatch must reject")
        })
        .await;
        assert!(message.contains("pid 42 UID mismatch"));
        assert!(message.contains("proc_pidinfo(PROC_PIDT_SHORTBSDINFO)"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_peer_pid_or_version_drift_rejects_before_writing() {
        let policy = macos_test_root_policy(Path::new("/sbin/launchd"));
        for (pid, pid_version) in [(1, 101), (2, 100)] {
            let (client, server) = tokio::io::duplex(4096);
            let mut snapshots = [(1, 100), (pid, pid_version)].into_iter();
            let message = assert_macos_rejection_writes_nothing(client, server, |_| {
                verify_macos_server_identity(&policy, || {
                    let (pid, pid_version) = snapshots.next().unwrap();
                    Ok(MacOsPeerSnapshot {
                        pid,
                        uid: 0,
                        pid_version,
                        exe_path: PathBuf::from("/sbin/launchd"),
                    })
                })
            })
            .await;
            assert!(message.contains("possible PID reuse"), "{message}");
            assert!(message.contains(&format!(
                "pid 1 version 100 -> pid {pid} version {pid_version}"
            )));
            assert!(snapshots.next().is_none());
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_peer_query_errors_and_truncation_reject_with_diagnostics() {
        let policy = macos_test_root_policy(Path::new("/sbin/launchd"));
        let audited_path = resolve_proc_pidpath_audittoken().unwrap();
        let error = match capture_macos_peer(-1, 0, audited_path) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("invalid fd unexpectedly yielded an audit token"),
        };
        assert!(error.contains("getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)"));
        assert!(error.contains("errno=9"));
        assert!(error.contains("Bad file descriptor"));

        for (rc, errno, description) in [
            (0, Some(libc::EPERM), "Operation not permitted"),
            (0, Some(libc::EACCES), "Permission denied"),
            (0, Some(libc::ESRCH), "No such process"),
            (3, None, "truncated or malformed path"),
        ] {
            for fail_after_file_check in [false, true] {
                let (client, server) = tokio::io::duplex(4096);
                let mut first_query = true;
                let message = assert_macos_rejection_writes_nothing(client, server, |_| {
                    verify_macos_server_identity(&policy, || {
                        if fail_after_file_check && std::mem::replace(&mut first_query, false) {
                            return Ok(MacOsPeerSnapshot {
                                pid: 1,
                                uid: 0,
                                pid_version: 100,
                                exe_path: PathBuf::from("/sbin/launchd"),
                            });
                        }
                        let _ = macos_peer_path_from_result(1, b"/ab", rc, errno)?;
                        unreachable!("injected incomplete or failed query must reject")
                    })
                })
                .await;
                assert!(message.contains("proc_pidpath_audittoken(PROC_PIDPATHINFO)"));
                assert!(message.contains("IPC server pid 1"));
                assert!(message.contains(description), "{message}");
                if let Some(errno) = errno {
                    assert!(message.contains(&format!("errno={errno}")), "{message}");
                }
            }
        }
    }

    #[test]
    fn flclash_rpc_codes_render_local_instructions_and_reject_stale_reply() {
        let request = RpcRequest::new(RpcId::Number(8), methods::TUNNEL_START, None);
        let data = serde_json::json!({"reasons":["FAKE_IP_ACTIVE","TUN_ACTIVE"]});
        let reply = |id| {
            RpcResponse::failure(
                Some(RpcId::Number(id)),
                shared_types::ipc::error_codes::FLCLASH_REFUSED,
                "untrusted display text",
                Some(data.clone()),
            )
        };
        let error =
            IpcClient::decode_response::<serde_json::Value>(&request, &reply(8)).unwrap_err();
        assert_eq!(error.to_string(),"请在 FlClash 中关闭 TUN，然后回到 Claude Guard 重试。 请在 FlClash 中将 DNS 增强模式从 fake-ip 改为 redir-host，应用更改后回到 Claude Guard 重试。");
        assert!(!matches!(
            IpcClient::decode_response::<serde_json::Value>(&request, &reply(9)),
            Err(IpcClientError::ModeRefusal(_))
        ));
    }

    #[tokio::test]
    async fn service_status_ipc_legacy_payload_cannot_claim_network_blocking() {
        for proof in [None, Some(false), Some(true)] {
            let request = RpcRequest::new(RpcId::Number(17), methods::SERVICE_STATUS, None);
            let (client, server) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut line = String::new();
                server.read_line(&mut line).await.unwrap();
                let request: RpcRequest = serde_json::from_str(&line).unwrap();
                assert_eq!(request.method, methods::SERVICE_STATUS);
                let mut status = serde_json::json!({
                    "state": "ALERT", "tun_up": true, "probe_urls": [],
                    "killswitch_active": true, "process_alive": true, "tun_interface_confirmed": true,
                });
                if let Some(proof) = proof {
                    status["killswitch_network_blocking"] = proof.into();
                }
                let mut frame =
                    serde_json::to_vec(&RpcResponse::success(request.id, status)).unwrap();
                frame.push(b'\n');
                server.get_mut().write_all(&frame).await.unwrap();
            });
            let response = exchange_over_stream(
                client,
                "status-fixture",
                None,
                &request,
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            let status: ServiceStatusResult =
                IpcClient::decode_response(&request, &response).unwrap();
            assert!(
                status.killswitch_active && status.process_alive && status.tun_interface_confirmed
            );
            assert_eq!(status.killswitch_network_blocking, proof == Some(true));
            server.await.unwrap();
        }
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
                            let sp =
                                compute_server_handshake_proof(&token, &hello.client_nonce, &sn)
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
                    "state": "ALERT",
                    "tun_up": true,
                    "mihomo_pid": 4242,
                    "active_member": null,
                    "expected_exit_ip": null,
                    "dns_profile": null,
                    "probe_urls": [],
                    "last_error": null,
                    "process_alive": true,
                    "tun_interface_confirmed": true,
                    "exit_probe_generation": 0,
                    "killswitch_active": true,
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
            assert_eq!(status.state, shared_types::ipc::ServiceState::Alert);
            assert!(
                status.killswitch_active && status.process_alive && status.tun_interface_confirmed
            );
            assert!(
                !status.killswitch_network_blocking,
                "legacy status has no reject proof"
            );
            srv.await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn p1_1_release_default_without_sha_or_sig_verifier_rejects_with_zero_frames() {
        use tokio::net::UnixListener;

        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("release-failclosed.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let frames = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&frames);

        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (r, _) = tokio::io::split(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    line.clear();
                }
            }
        });

        let mut release_policy = ServiceIdentityPolicy::production_default_for_profile(true);
        assert!(
            release_policy.require_sha256,
            "strict release profile MUST force require_sha256 = true"
        );
        // Simulate misconfigured release binary with no embedded SHA-256 and no code_sig_verifier
        release_policy.expected_sha256 = None;
        release_policy.code_sig_verifier = None;
        release_policy.expected_uid = unsafe { libc::geteuid() };
        release_policy.allowed_executables = vec![std::env::current_exe().unwrap()];
        release_policy.enforce_binary_permissions = false;

        let client = IpcClient::new(IpcClientConfig {
            endpoint: sock.display().to_string(),
            handshake: HandshakeConfig::DisabledForTests,
            identity_policy: release_policy,
        });
        let err = client.service_status().await.unwrap_err();
        assert!(
            matches!(err, IpcClientError::ServerIdentityRejected(_)),
            "expected ServerIdentityRejected when release policy lacks SHA-256 and sig verifier, got {err:?}"
        );
        let _ = srv.await;
        assert_eq!(
            frames.load(Ordering::SeqCst),
            0,
            "must send ZERO frames before failing closed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn p2_2_symlinked_ancestor_and_fifo_token_rejected_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let real_sub = dir.path().join("real-sub");
        fs::create_dir(&real_sub).unwrap();
        let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(real_sub.join("ipc-handshake.token"), valid_token).unwrap();

        // Case A: Symlinked ancestor directory MUST be rejected.
        let sym_ancestor = dir.path().join("sym-sub");
        symlink(&real_sub, &sym_ancestor).unwrap();
        let token_via_sym_dir = sym_ancestor.join("ipc-handshake.token");

        let client = IpcClient::new(IpcClientConfig {
            endpoint: dir.path().join("unused.sock").display().to_string(),
            handshake: HandshakeConfig::TokenFile(token_via_sym_dir),
            identity_policy: ServiceIdentityPolicy {
                expected_uid: unsafe { libc::geteuid() },
                allowed_executables: vec![std::env::current_exe().unwrap()],
                expected_sha256: Some("a".repeat(64)),
                require_sha256: true,
                enforce_binary_permissions: false,
                code_sig_verifier: None,
            },
        });
        let err = tokio::time::timeout(Duration::from_secs(2), client.service_status())
            .await
            .expect("token lookup must not hang")
            .unwrap_err();
        assert!(matches!(err, IpcClientError::HandshakeToken(_)));

        // Case B: FIFO at token path MUST fail immediately without blocking on O_RDONLY.
        let fifo_path = dir.path().join("fifo.token");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let mk_rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(mk_rc, 0);

        let fifo_client = IpcClient::new(IpcClientConfig {
            endpoint: dir.path().join("unused2.sock").display().to_string(),
            handshake: HandshakeConfig::TokenFile(fifo_path),
            identity_policy: client.config().identity_policy.clone(),
        });
        let err_fifo = tokio::time::timeout(Duration::from_secs(2), fifo_client.service_status())
            .await
            .expect("FIFO token trap must not block")
            .unwrap_err();
        assert!(matches!(err_fifo, IpcClientError::HandshakeToken(_)));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn p1_1_windows_release_default_without_sha_or_sig_verifier_rejects_with_zero_frames() {
        use tokio::net::windows::named_pipe::ServerOptions;

        let pipe = format!(r"\\.\pipe\claude-guard-p1-1-release-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe)
            .unwrap();
        let frames = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&frames);
        let srv = tokio::spawn(async move {
            if server.connect().await.is_ok() {
                let (r, _) = tokio::io::split(server);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    line.clear();
                }
            }
        });

        let mut release_policy = ServiceIdentityPolicy::production_default_for_profile(true);
        assert!(release_policy.require_sha256);
        release_policy.expected_sha256 = None;
        release_policy.code_sig_verifier = None;
        release_policy.allowed_executables = vec![std::env::current_exe().unwrap()];
        release_policy.enforce_binary_permissions = false;
        if let Some(sid) = current_process_sid_for_test() {
            release_policy.expected_sid = sid;
        }

        let client = IpcClient::new(IpcClientConfig {
            endpoint: pipe,
            handshake: HandshakeConfig::DisabledForTests,
            identity_policy: release_policy,
        });
        let err = client.service_status().await.unwrap_err();
        assert!(matches!(err, IpcClientError::ServerIdentityRejected(_)));
        let _ = srv.await;
        assert_eq!(frames.load(Ordering::SeqCst), 0);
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
                            let sp =
                                compute_server_handshake_proof(&token, &hello.client_nonce, &sn)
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
            let pipe = format!(r"\\.\pipe\claude-guard-t7-sid-{}", std::process::id());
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
            let pipe = format!(r"\\.\pipe\claude-guard-t7-exe-{}", std::process::id());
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
            let pipe = format!(r"\\.\pipe\claude-guard-t7-sha-{}", std::process::id());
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

    #[tokio::test]
    async fn t7_in_memory_untrusted_peer_verifier_rejects_with_zero_bytes_written() {
        use tokio::io::AsyncReadExt;

        struct RejectSig;
        impl ServiceCodeSignatureVerifier for RejectSig {
            fn verify_executable(&self, _exe_path: &Path) -> Result<(), IpcClientError> {
                Err(IpcClientError::ServerIdentityRejected(
                    "code signature check failed".into(),
                ))
            }
        }

        let current_exe = std::env::current_exe().unwrap();
        let current_sha = compute_executable_sha256(&current_exe).unwrap();
        let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        async fn run_case<F>(
            token: &str,
            verify_peer: F,
        ) -> (Result<RpcResponse, IpcClientError>, usize)
        where
            F: FnOnce(&tokio::io::DuplexStream) -> Result<VerifiedServerIdentity, IpcClientError>,
        {
            let (client_stream, mut server_stream) = tokio::io::duplex(8192);
            let bytes_received = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&bytes_received);
            let srv = tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = server_stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    counter.fetch_add(n, Ordering::SeqCst);
                }
            });

            let req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
            let res = send_over_verified_stream(
                client_stream,
                "in-memory-t7-duplex",
                Some(token),
                &req,
                verify_peer,
            )
            .await;
            let _ = srv.await;
            (res, bytes_received.load(Ordering::SeqCst))
        }

        // Case 1: Injected peer UID / SID mismatch MUST reject before writing byte 0.
        let (res_uid, bytes_uid) = run_case(valid_token, |_| {
            Err(IpcClientError::ServerIdentityRejected(
                "injected peer UID/SID mismatch".into(),
            ))
        })
        .await;
        assert!(matches!(
            res_uid,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        assert_eq!(bytes_uid, 0, "UID/SID mismatch must transmit 0 bytes");

        // Case 2: Executable path not in allowlist via real `verify_server_executable_policy`.
        let mut path_policy = ServiceIdentityPolicy::production_default_for_profile(false);
        path_policy.allowed_executables = vec![PathBuf::from(if cfg!(windows) {
            r"C:\ProgramData\ClaudeGuard\bin\nonexistent-service.exe"
        } else {
            "/Library/Application Support/ClaudeGuard/bin/nonexistent-service"
        })];
        path_policy.expected_sha256 = Some(current_sha.clone());
        path_policy.require_sha256 = true;
        path_policy.enforce_binary_permissions = false;
        let (res_path, bytes_path) = run_case(valid_token, |_| {
            verify_server_executable_policy(&current_exe, None, &path_policy)?;
            unreachable!("path mismatch must reject")
        })
        .await;
        assert!(matches!(
            res_path,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        assert_eq!(
            bytes_path, 0,
            "executable path mismatch must transmit 0 bytes"
        );

        // Case 3: SHA-256 digest mismatch via real `verify_server_executable_policy`.
        let mut sha_policy = ServiceIdentityPolicy::production_default_for_profile(false);
        sha_policy.allowed_executables = vec![current_exe.clone()];
        sha_policy.expected_sha256 = Some("f".repeat(64));
        sha_policy.require_sha256 = true;
        sha_policy.enforce_binary_permissions = false;
        let (res_sha, bytes_sha) = run_case(valid_token, |_| {
            verify_server_executable_policy(&current_exe, None, &sha_policy)?;
            unreachable!("SHA-256 mismatch must reject")
        })
        .await;
        assert!(matches!(
            res_sha,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        assert_eq!(bytes_sha, 0, "SHA-256 mismatch must transmit 0 bytes");

        // Case 4: Code signature verifier failure via real `verify_server_executable_policy`.
        let mut sig_policy = ServiceIdentityPolicy::production_default_for_profile(false);
        sig_policy.allowed_executables = vec![current_exe.clone()];
        sig_policy.expected_sha256 = Some(current_sha);
        sig_policy.require_sha256 = true;
        sig_policy.enforce_binary_permissions = false;
        sig_policy.code_sig_verifier = Some(Arc::new(RejectSig));
        let (res_sig, bytes_sig) = run_case(valid_token, |_| {
            verify_server_executable_policy(&current_exe, None, &sig_policy)?;
            unreachable!("code signature failure must reject")
        })
        .await;
        assert!(matches!(
            res_sig,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        assert_eq!(bytes_sig, 0, "signature failure must transmit 0 bytes");

        // Case 5: `production_default_for_profile(true)` fail-closed with missing pin & sig verifier.
        let mut strict_policy = ServiceIdentityPolicy::production_default_for_profile(true);
        assert!(strict_policy.require_sha256);
        strict_policy.expected_sha256 = None;
        strict_policy.code_sig_verifier = None;
        strict_policy.allowed_executables = vec![current_exe.clone()];
        strict_policy.enforce_binary_permissions = false;
        let (res_strict, bytes_strict) = run_case(valid_token, |_| {
            verify_server_executable_policy(&current_exe, None, &strict_policy)?;
            unreachable!("strict release profile without pin/sig must reject")
        })
        .await;
        assert!(matches!(
            res_strict,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        assert_eq!(
            bytes_strict, 0,
            "missing release identity pin must transmit 0 bytes"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_ipc_client_reads_token_and_verifies_service_bin_across_0755_and_rejects_writable_dir(
    ) {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::AsyncReadExt;

        let current_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let exe_dir = current_exe.parent().unwrap().to_path_buf();
        let dir = tempfile::Builder::new()
            .prefix(".cg-ipc-test-")
            .tempdir_in(&exe_dir)
            .unwrap();
        let support_dir = dir.path().join("ClaudeGuard");
        let bin_dir = support_dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let token_path = support_dir.join("ipc-handshake.token");
        let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        fs::write(&token_path, valid_token).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o400)).unwrap();

        let copy_exe = bin_dir.join("claude-guard-service");
        fs::copy(&current_exe, &copy_exe).unwrap();
        fs::set_permissions(&copy_exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let my_uid = unsafe { libc::geteuid() };
        let mut policy = ServiceIdentityPolicy::production_default_for_profile(false);
        policy.expected_uid = my_uid;
        policy.allowed_executables = vec![copy_exe.clone()];
        policy.expected_sha256 = Some(compute_executable_sha256(&copy_exe).unwrap());
        policy.require_sha256 = true;
        policy.enforce_binary_permissions = true;

        // 1. Handshake token + server binary SHA-256 verification both succeed across 0755 SUPPORT_DIR.
        let tok = read_handshake_token_file(&token_path, &policy).unwrap();
        assert_eq!(tok.as_str(), valid_token);
        let (norm_exe, _sha, _id, _matched) =
            verify_server_executable_policy(&copy_exe, Some(my_uid), &policy).unwrap();
        assert_eq!(norm_exe, copy_exe);

        // 2. macOS O_SEARCH also succeeds across execute-only SUPPORT_DIR (0111 for owner).
        #[cfg(target_os = "macos")]
        {
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o111)).unwrap();
            let res_tok = read_handshake_token_file(&token_path, &policy);
            let res_bin = verify_server_executable_policy(&copy_exe, Some(my_uid), &policy);
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                res_tok.is_ok(),
                "token read over execute-only dir failed: {res_tok:?}"
            );
            assert!(
                res_bin.is_ok(),
                "service binary hash over execute-only dir failed: {res_bin:?}"
            );
        }

        // 3. T7 zero-frame guarantee holds when SUPPORT_DIR is tampered to 0775 (group-writable):
        //    neither handshake nor RPC transmits a single byte!
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o775)).unwrap();
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let bytes_rx = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&bytes_rx);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok(n) = server_stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                counter.fetch_add(n, Ordering::SeqCst);
            }
        });
        let req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
        let tok_res =
            load_handshake_token(&HandshakeConfig::TokenFile(token_path.clone()), &policy);
        assert!(matches!(tok_res, Err(IpcClientError::HandshakeToken(_))));
        let id_res = send_over_verified_stream(
            client_stream,
            "duplex-0775",
            Some(valid_token),
            &req,
            |_| {
                verify_server_executable_policy(&copy_exe, Some(my_uid), &policy).map(
                    |(exe, sha, _, _)| VerifiedServerIdentity {
                        pid: std::process::id(),
                        exe_path: exe,
                        sha256: sha,
                        uid: my_uid,
                    },
                )
            },
        )
        .await;
        assert!(matches!(
            id_res,
            Err(IpcClientError::ServerIdentityRejected(_))
        ));
        let _ = srv.await;
        assert_eq!(bytes_rx.load(Ordering::SeqCst), 0);

        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o775)).unwrap();
        let err_bin_writable =
            verify_server_executable_policy(&copy_exe, Some(my_uid), &policy).unwrap_err();
        assert!(matches!(
            err_bin_writable,
            IpcClientError::ServerIdentityRejected(_)
        ));
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
