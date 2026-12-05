use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use shared_types::ValidationPolicy;
use zeroize::Zeroizing;

use crate::error::ServiceError;
use crate::fetcher::FetcherPolicy;
use crate::platform_user;
pub use crate::trust_root_validation::{
    validate_ed25519_verifying_key_b64, validate_release_trust_root_bytes,
    validate_release_trust_root_env, DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64,
    ED25519_CANONICAL_BASEPOINT_BYTES, ED25519_NEGATIVE_BASEPOINT_BYTES,
};

/// Default Unix Domain Socket path per SPEC Section 3.1.
pub const DEFAULT_UNIX_SOCKET_PATH: &str = "/var/run/claude-guard.sock";

/// Default Windows Named Pipe path per SPEC Section 3.1.
pub const DEFAULT_WINDOWS_PIPE_NAME: &str = r"\\.\pipe\claude-guard";

/// Default legacy `team-rollout` local proxy port (SPEC Section 6.2 #3).
pub const DEFAULT_LEGACY_SINGBOX_PORT: u16 = 17890;

/// Default maximum JSON-RPC frame size (16 MiB + 64 KiB envelope headroom).
///
/// Sized above the 8 MiB `personal_yaml` limit (F-19) so worst-case JSON string escaping
/// (newlines, quotes, backslashes) + JSON-RPC 2.0 envelope overhead never rejects a valid
/// <= 8 MiB personal subscription.
pub const DEFAULT_MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;

/// Default maximum concurrent local IPC connections (F-17).
pub const DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS: usize = 32;

/// Default idle read timeout per IPC request frame (F-17).
pub const DEFAULT_IPC_READ_TIMEOUT_SECS: u64 = 30;

/// Default write timeout per IPC response frame (R-11).
pub const DEFAULT_IPC_WRITE_TIMEOUT_SECS: u64 = 15;

/// Default aggregate in-flight IPC frame buffer budget across all concurrent connections (R-11).
pub const DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES: usize = 32 * 1024 * 1024;

/// Default privileged service state directory on macOS (SPEC Section 2).
///
/// The service's protected verified `.teamkey` copy and `runtime.yaml` live here (root-owned),
/// strictly separated from the normal user's writable `~/Library/Application Support/ClaudeGuard/`
/// directory (which holds `personal.yaml` and `chrome-profile`).
pub const DEFAULT_MACOS_SERVICE_STATE_DIR: &str = "/Library/Application Support/ClaudeGuard";

/// Default protected `runtime.yaml` path on macOS.
pub const DEFAULT_MACOS_RUNTIME_YAML_PATH: &str =
    "/Library/Application Support/ClaudeGuard/runtime.yaml";

/// Default protected cached `.teamkey` path on macOS (owned by service, 0600).
pub const DEFAULT_MACOS_TEAMKEY_PATH: &str = "/Library/Application Support/ClaudeGuard/teamkey.bin";

include!(concat!(env!("OUT_DIR"), "/release_trust_root.rs"));

/// Decode and validate an Ed25519 administrator verifying key strictly fail-closed (F-10).
///
/// Rejects empty strings, malformed base64/curve encodings, small-order weak points,
/// the canonical Ed25519 basepoint `B` (whose discrete log is 1), and (in
/// `release-trust-root` builds) `DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64`.
pub fn parse_verifying_key_b64(raw: &str) -> Result<VerifyingKey, ServiceError> {
    let (vk, _) = validate_ed25519_verifying_key_b64(raw, cfg!(feature = "release-trust-root"))
        .map_err(ServiceError::InvalidParams)?;
    Ok(vk)
}

/// Return the default built-in Ed25519 verifying key, failing closed if invalid (F-10).
pub fn default_builtin_verifying_key() -> Result<VerifyingKey, ServiceError> {
    parse_verifying_key_b64(BUILTIN_ADMIN_VERIFYING_KEY_B64)
}

/// Platform default protected service state directory (`%ProgramData%\ClaudeGuard` on Windows,
/// `/Library/Application Support/ClaudeGuard` on macOS/Unix).
pub fn default_service_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("ClaudeGuard")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(DEFAULT_MACOS_SERVICE_STATE_DIR)
    }
}

/// Platform default protected `runtime.yaml` path inside the service state directory.
pub fn default_protected_runtime_yaml_path() -> PathBuf {
    default_service_state_dir().join("runtime.yaml")
}

/// Platform default protected `.teamkey` cache path inside the service state directory (F-3).
pub fn default_protected_teamkey_path() -> PathBuf {
    default_service_state_dir().join("teamkey.bin")
}

/// Platform default protected session handshake token path inside the service state directory (R-02).
pub fn default_protected_handshake_token_path() -> PathBuf {
    default_service_state_dir().join("ipc-handshake.token")
}

/// SHA-256 integrity manifest for the embedded `mihomo` binary and offline Geo/TUN assets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityManifest {
    /// Expected lowercase 64-char SHA-256 hex digest of the `mihomo` binary.
    pub mihomo_sha256: String,
    /// Expected lowercase 64-char SHA-256 hex digest of `<data_dir>/geoip.metadb`.
    pub geoip_metadb_sha256: String,
    /// Optional expected lowercase 64-char SHA-256 hex digest of `<data_dir>/geosite.dat`.
    pub geosite_dat_sha256: Option<String>,
    /// Require a pinned 64-char SHA-256 digest for `<data_dir>/geosite.dat` (P1-E: production
    /// fails closed if `geosite_dat_sha256` is omitted; never downgrades to existence-only check).
    pub require_geosite_dat: bool,
    /// Optional expected lowercase 64-char SHA-256 hex digest of `wintun.dll` (Windows TUN).
    pub wintun_dll_sha256: Option<String>,
    /// Require a pinned 64-char SHA-256 digest for `wintun.dll` on Windows production installs (P1-E).
    pub require_wintun_dll: bool,
    /// Verify Unix ownership & non-group/world-writable permissions on binary/data files.
    pub enforce_unix_permissions: bool,
}

/// Local IPC server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcConfig {
    /// Unix Domain Socket path on Unix or Named Pipe path on Windows.
    pub endpoint: String,
    /// Unix socket file mode applied immediately after bind (SPEC §3.1: `0o666` by default
    /// paired with mandatory kernel peer UID + executable verification, or `0o660` with
    /// `unix_socket_group`, preventing root LaunchDaemon `0660 root:wheel` EACCES for desktop UI).
    pub unix_socket_mode: u32,
    /// Optional Unix UID to `chown` the bound socket to before relaxing permissions.
    pub unix_socket_owner_uid: Option<u32>,
    /// Optional Unix group name (resolved via `getgrnam_r`) to `chgrp` the bound socket to.
    pub unix_socket_group: Option<String>,
    /// Maximum JSON-RPC request frame size in bytes (prevents OOM DoS; aligned with 8 MiB YAML).
    pub max_frame_bytes: usize,
    /// Maximum concurrent IPC client connections (prevents fd/task exhaustion).
    pub max_concurrent_connections: usize,
    /// Per-frame idle read timeout (prevents slowloris connection pinning).
    pub read_timeout: Duration,
    /// Per-frame response write timeout (R-11: prevents blocked clients pinning connection slots).
    pub write_timeout: Duration,
    /// Aggregate in-flight frame byte budget across all active IPC connections (R-11).
    pub max_total_inflight_bytes: usize,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            endpoint: if cfg!(windows) {
                DEFAULT_WINDOWS_PIPE_NAME.to_string()
            } else {
                DEFAULT_UNIX_SOCKET_PATH.to_string()
            },
            // SPEC §3.1 explicitly allows `0660` (with shared group) or `0666` paired with strict
            // kernel peer authentication (peer UID + executable path). Defaulting to `0666`
            // ensures a root LaunchDaemon socket is reachable by the unprivileged UI while
            // `peer_auth` enforces console-user UID + executable allowlist on every connection.
            unix_socket_mode: 0o666,
            unix_socket_owner_uid: None,
            unix_socket_group: None,
            max_frame_bytes: DEFAULT_MAX_IPC_FRAME_BYTES,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS,
            read_timeout: Duration::from_secs(DEFAULT_IPC_READ_TIMEOUT_SECS),
            write_timeout: Duration::from_secs(DEFAULT_IPC_WRITE_TIMEOUT_SECS),
            max_total_inflight_bytes: DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
        }
    }
}

/// Peer executable and user identity policy for local IPC authentication (SPEC Section 3.1, F-4).
#[derive(Clone, PartialEq, Eq)]
pub struct PeerAuthConfig {
    /// Exact executable paths permitted to invoke `guard-service` IPC methods.
    /// An empty list fails closed (rejects all peers).
    pub allowed_executables: Vec<PathBuf>,
    /// Optional explicit Unix peer UID allowlist.
    /// When `None`:
    /// - Running as root (`euid == 0`): only the active interactive console user UID is permitted.
    /// - Running as non-root: only `current_euid()` is permitted.
    #[cfg(unix)]
    pub allowed_uids: Option<Vec<u32>>,
    /// Optional explicit Windows peer user SID allowlist.
    /// When `None`:
    /// - Running as `LocalSystem` (`S-1-5-18`): only the active interactive console user SID is permitted.
    /// - Running as non-SYSTEM: only the current process user SID is permitted.
    #[cfg(windows)]
    pub allowed_sids: Option<Vec<String>>,
    /// Optional pre-RPC connection handshake token (constant-time verified when configured).
    pub handshake_token: Option<Zeroizing<String>>,
    /// Optional protected file path storing the rotatable per-session IPC handshake token (N-03/N-04).
    pub handshake_token_path: Option<PathBuf>,
}

impl fmt::Debug for PeerAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("PeerAuthConfig");
        ds.field("allowed_executables", &self.allowed_executables);
        #[cfg(unix)]
        ds.field("allowed_uids", &self.allowed_uids);
        #[cfg(windows)]
        ds.field("allowed_sids", &self.allowed_sids);
        ds.field(
            "handshake_token",
            &self.handshake_token.as_ref().map(|_| "<redacted>"),
        );
        ds.field("handshake_token_path", &self.handshake_token_path);
        ds.finish()
    }
}

impl Default for PeerAuthConfig {
    fn default() -> Self {
        let mut allowed = Vec::new();
        #[cfg(target_os = "macos")]
        {
            allowed.push(PathBuf::from(
                "/Applications/Claude Guard.app/Contents/MacOS/claude-guard-ui",
            ));
            allowed.push(PathBuf::from(
                "/Applications/Claude Guard.app/Contents/MacOS/Claude Guard",
            ));
        }
        #[cfg(windows)]
        {
            if let Ok(program_files) = std::env::var("ProgramFiles") {
                allowed.push(
                    PathBuf::from(program_files)
                        .join("ClaudeGuard")
                        .join("claude-guard-ui.exe"),
                );
            }
        }
        Self {
            allowed_executables: allowed,
            #[cfg(unix)]
            allowed_uids: None,
            #[cfg(windows)]
            allowed_sids: None,
            handshake_token: None,
            handshake_token_path: None,
        }
    }
}

/// Periodic exit-IP probe settings (SPEC Section 6.2 #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Whether background patrol executes exit-IP probes. Startup always verifies the exit.
    pub enabled: bool,
    /// Per-URL HTTP request timeout (default 8s).
    pub request_timeout: Duration,
    /// Backoff before the only retry of an initially all-failed probe round.
    pub initial_retry_delay: Duration,
    /// Background patrol interval when tunnel is `READY` (default 20s).
    pub patrol_interval: Duration,
    /// Number of consecutive all-probe failed rounds before entering `ALERT` (default 2).
    pub alert_threshold: u32,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            request_timeout: Duration::from_secs(8),
            initial_retry_delay: Duration::from_millis(1500),
            patrol_interval: Duration::from_secs(20),
            alert_threshold: 2,
        }
    }
}

/// Complete runtime configuration for `GuardService`.
#[derive(Clone)]
pub struct ServiceConfig {
    pub ipc: IpcConfig,
    pub peer_auth: PeerAuthConfig,
    pub verifying_key: VerifyingKey,
    pub validation_policy: ValidationPolicy,
    pub allow_documentation_ips_in_compiler: bool,
    pub mihomo_bin: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_yaml_path: PathBuf,
    pub teamkey_path: PathBuf,
    pub integrity: IntegrityManifest,
    pub fetcher_policy: FetcherPolicy,
    pub probe: ProbeConfig,
    pub mihomo_startup_timeout: Duration,
    pub mihomo_stop_grace_period: Duration,
    pub legacy_singbox_port: u16,
    pub shell_profile_paths: Vec<PathBuf>,
    /// When `shell_profile_paths` is empty and this flag is `true`, dynamically resolve
    /// the current interactive console user's shell profiles on each `env.inspect` call (F-8).
    pub resolve_console_user_profiles: bool,
    pub enforce_precheck_conflicts: bool,
}

impl fmt::Debug for ServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceConfig")
            .field("ipc", &self.ipc)
            .field("peer_auth", &self.peer_auth)
            .field("validation_policy", &self.validation_policy)
            .field(
                "allow_documentation_ips_in_compiler",
                &self.allow_documentation_ips_in_compiler,
            )
            .field("mihomo_bin", &self.mihomo_bin)
            .field("data_dir", &self.data_dir)
            .field("runtime_yaml_path", &self.runtime_yaml_path)
            .field("teamkey_path", &self.teamkey_path)
            .field("integrity", &self.integrity)
            .field("fetcher_policy", &self.fetcher_policy)
            .field("probe", &self.probe)
            .field("legacy_singbox_port", &self.legacy_singbox_port)
            .field(
                "resolve_console_user_profiles",
                &self.resolve_console_user_profiles,
            )
            .field(
                "enforce_precheck_conflicts",
                &self.enforce_precheck_conflicts,
            )
            .finish()
    }
}

/// Component-wise directory containment check that is case-insensitive on Windows
/// (`C:\Users\Alice` matches `c:\users\alice\AppData\Local\...`, while `C:\Users\Alice2` does not).
fn path_is_within_dir(path: &Path, dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut p_comps = path.components();
        for d_comp in dir.components() {
            let Some(p_comp) = p_comps.next() else {
                return false;
            };
            let p_str = p_comp.as_os_str().to_string_lossy();
            let d_str = d_comp.as_os_str().to_string_lossy();
            if !p_str.eq_ignore_ascii_case(&d_str) {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        path.starts_with(dir)
    }
}

/// Pure, testable boundary check ensuring a privileged daemon (`root` / `LocalSystem`)
/// NEVER stores its protected `.teamkey` copy inside an unprivileged user's home directory
/// (which would either fail parent-ownership checks or create a root-owned `0700` dir that
/// breaks the desktop UI's writes to `personal.yaml` and `chrome-profile`, F-3).
pub fn validate_protected_teamkey_path_separation(
    teamkey_path: &Path,
    is_privileged_daemon: bool,
    interactive_user_home: Option<&Path>,
) -> Result<(), ServiceError> {
    if !teamkey_path.is_absolute() {
        return Err(ServiceError::SecurityBoundary {
            path: teamkey_path.to_path_buf(),
            reason: "teamkey_path must be absolute".into(),
        });
    }
    if !is_privileged_daemon {
        return Ok(());
    }

    if let Some(user_home) = interactive_user_home {
        if path_is_within_dir(teamkey_path, user_home) {
            return Err(ServiceError::SecurityBoundary {
                path: teamkey_path.to_path_buf(),
                reason: "privileged daemon teamkey_path must reside in the protected service state directory (e.g. /Library/Application Support/ClaudeGuard or %ProgramData%\\ClaudeGuard), not inside an interactive user home directory".into(),
            });
        }
    }

    // Additional heuristic defense when no console user is logged in yet at boot:
    // reject `/Users/<name>/...` on macOS or `<drive>:\Users\<name>\...` / `\AppData\Local\...` on Windows.
    let normalized = teamkey_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    if normalized.starts_with("/users/")
        || normalized.contains("/appdata/local/")
        || (cfg!(windows) && normalized.contains(":/users/"))
    {
        return Err(ServiceError::SecurityBoundary {
            path: teamkey_path.to_path_buf(),
            reason: "privileged daemon teamkey_path must not point inside a per-user directory; use the service state directory instead".into(),
        });
    }

    Ok(())
}

impl ServiceConfig {
    /// Validate basic config invariants before starting the daemon.
    pub fn validate(&self) -> Result<(), ServiceError> {
        if !self.mihomo_bin.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: self.mihomo_bin.clone(),
                reason: "mihomo binary path must be absolute".into(),
            });
        }
        if !self.data_dir.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: self.data_dir.clone(),
                reason: "data_dir path must be absolute".into(),
            });
        }
        if !self.runtime_yaml_path.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: self.runtime_yaml_path.clone(),
                reason: "runtime_yaml_path must be absolute".into(),
            });
        }
        // Review P1-#4 / mihomo v1.19.34 IsSafePath alignment: `PUT /configs?force=true` rejects
        // any config path outside `mihomo -d <data_dir>` unless SAFE_PATHS is overridden.
        // Require `runtime_yaml_path` to reside strictly inside `data_dir` with no `..` traversal.
        if self
            .runtime_yaml_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            || !path_is_within_dir(&self.runtime_yaml_path, &self.data_dir)
            || self.runtime_yaml_path == self.data_dir
        {
            return Err(ServiceError::SecurityBoundary {
                path: self.runtime_yaml_path.clone(),
                reason: "runtime_yaml_path must reside inside data_dir (required by mihomo v1.19.34 IsSafePath for hot-reload)".into(),
            });
        }
        if !self.teamkey_path.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: self.teamkey_path.clone(),
                reason: "teamkey_path must be absolute".into(),
            });
        }

        // F-3: Enforce separation between privileged service teamkey cache and user home dir.
        #[cfg(unix)]
        let is_privileged = platform_user::current_euid() == 0;
        #[cfg(windows)]
        let is_privileged = platform_user::resolve_current_process_user_sid()
            .as_deref()
            .is_some_and(platform_user::is_local_system_sid);
        let user_home = if is_privileged {
            platform_user::resolve_target_user_home_dir()
        } else {
            None
        };
        validate_protected_teamkey_path_separation(
            &self.teamkey_path,
            is_privileged,
            user_home.as_deref(),
        )?;

        if let Some(ref token_path) = self.peer_auth.handshake_token_path {
            config_compiler::ensure_distinct_service_dirs(
                &self.data_dir,
                token_path,
                &self.teamkey_path,
            )
            .map_err(ServiceError::from_dir_trust_error)?;
        }

        if self.ipc.endpoint.trim().is_empty() {
            return Err(ServiceError::InvalidParams(
                "IPC endpoint must be non-empty".into(),
            ));
        }
        // F-2: Validate Unix socket mode (owner rw required, no execute or special bits).
        let mode = self.ipc.unix_socket_mode;
        if (mode & !0o666) != 0 || (mode & 0o600) != 0o600 {
            return Err(ServiceError::InvalidParams(format!(
                "invalid unix_socket_mode {mode:04o}: must allow owner read/write (0600) and set no execute or special bits (max 0666)"
            )));
        }
        if self.ipc.max_frame_bytes == 0 {
            return Err(ServiceError::InvalidParams(
                "IPC max_frame_bytes must be > 0".into(),
            ));
        }
        if self.ipc.max_concurrent_connections == 0 {
            return Err(ServiceError::InvalidParams(
                "IPC max_concurrent_connections must be > 0".into(),
            ));
        }
        if self.ipc.read_timeout.is_zero() {
            return Err(ServiceError::InvalidParams(
                "IPC read_timeout must be > 0".into(),
            ));
        }
        if self.ipc.write_timeout.is_zero() {
            return Err(ServiceError::InvalidParams(
                "IPC write_timeout must be > 0".into(),
            ));
        }
        if self.ipc.max_total_inflight_bytes < self.ipc.max_frame_bytes {
            return Err(ServiceError::InvalidParams(
                "IPC max_total_inflight_bytes must be >= max_frame_bytes".into(),
            ));
        }

        // F-10 + P1-04/P1-05: Reject weak or basepoint (+/-B) verifying keys even if constructed
        // programmatically. In `release-trust-root` builds, enforce that `verifying_key` is
        // strictly the compiled-in trust root and satisfies full canonical/torsion-free validation.
        if self.verifying_key.is_weak()
            || self.verifying_key.to_bytes() == ED25519_CANONICAL_BASEPOINT_BYTES
            || self.verifying_key.to_bytes() == ED25519_NEGATIVE_BASEPOINT_BYTES
        {
            return Err(ServiceError::InvalidParams(
                "configured verifying_key is a forbidden weak point or canonical basepoint (+/-B)"
                    .into(),
            ));
        }

        #[cfg(feature = "release-trust-root")]
        {
            validate_release_trust_root_bytes(&self.verifying_key.to_bytes())
                .map_err(ServiceError::InvalidParams)?;
            let embedded = default_builtin_verifying_key()?;
            if self.verifying_key.to_bytes() != embedded.to_bytes() {
                return Err(ServiceError::SecurityBoundary {
                    path: self.teamkey_path.clone(),
                    reason: "release-trust-root build requires verifying_key to match compiled-in trust root".into(),
                });
            }
        }

        Ok(())
    }

    /// Default platform paths for the target interactive user's shell profiles (F-8).
    ///
    /// Resolves the interactive console user's home directory via OS user databases rather
    /// than reading the daemon's own `HOME` (`/var/root`) or `USERPROFILE` (`systemprofile`).
    pub fn default_shell_profile_paths() -> Vec<PathBuf> {
        platform_user::resolve_default_shell_profile_paths()
    }

    /// Compute the effective shell profile paths for `env.inspect`: uses explicit configured
    /// paths when non-empty, or dynamically resolves the live console user's profiles when
    /// `resolve_console_user_profiles` is enabled.
    pub fn effective_shell_profile_paths(&self) -> Vec<PathBuf> {
        if !self.shell_profile_paths.is_empty() {
            return self.shell_profile_paths.clone();
        }
        if self.resolve_console_user_profiles {
            return Self::default_shell_profile_paths();
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;

    #[test]
    fn f10_verifying_key_rejects_invalid_empty_and_basepoint_without_fallback() {
        // Default built-in synthetic key decodes cleanly and is neither weak nor basepoint.
        let builtin = default_builtin_verifying_key().expect("builtin key must be valid");
        assert!(!builtin.is_weak());
        assert_ne!(builtin.to_bytes(), ED25519_CANONICAL_BASEPOINT_BYTES);

        // Empty / malformed strings fail closed.
        assert!(parse_verifying_key_b64("").is_err());
        assert!(parse_verifying_key_b64("   ").is_err());
        assert!(parse_verifying_key_b64("not-valid-base64!!!").is_err());
        assert!(parse_verifying_key_b64(&BASE64.encode([0x42u8; 16])).is_err());

        // Canonical Ed25519 basepoint B MUST be rejected (never accepted as a fallback or input!).
        let basepoint_b64 = BASE64.encode(ED25519_CANONICAL_BASEPOINT_BYTES);
        assert!(
            parse_verifying_key_b64(&basepoint_b64).is_err(),
            "canonical Ed25519 basepoint must be rejected"
        );

        // Identity point (small-order weak point) MUST be rejected.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let identity_b64 = BASE64.encode(identity);
        assert!(
            parse_verifying_key_b64(&identity_b64).is_err(),
            "weak identity point must be rejected"
        );
    }

    #[test]
    fn f3_privileged_teamkey_path_separation_blocks_user_home_and_allows_service_dir() {
        #[cfg(windows)]
        let (user_home, bad_user_path, good_service_path) = (
            Path::new(r"C:\Users\Alice"),
            Path::new(r"C:\Users\Alice\AppData\Local\ClaudeGuard\teamkey.bin"),
            Path::new(r"C:\ProgramData\ClaudeGuard\teamkey.bin"),
        );
        #[cfg(not(windows))]
        let (user_home, bad_user_path, good_service_path) = (
            Path::new("/Users/alice"),
            Path::new("/Users/alice/Library/Application Support/ClaudeGuard/teamkey.bin"),
            Path::new("/Library/Application Support/ClaudeGuard/teamkey.bin"),
        );

        assert!(matches!(
            validate_protected_teamkey_path_separation(bad_user_path, true, Some(user_home)),
            Err(ServiceError::SecurityBoundary { .. })
        ));
        #[cfg(windows)]
        {
            // Windows case-insensitive + mixed-separator containment must also be blocked.
            let bad_case_variant =
                Path::new(r"c:/users/alice/AppData/Local/ClaudeGuard/teamkey.bin");
            assert!(matches!(
                validate_protected_teamkey_path_separation(bad_case_variant, true, Some(user_home)),
                Err(ServiceError::SecurityBoundary { .. })
            ));
        }
        assert!(validate_protected_teamkey_path_separation(
            good_service_path,
            true,
            Some(user_home)
        )
        .is_ok());
        // Heuristic catches per-user directories even when console user is not yet logged in at boot.
        assert!(matches!(
            validate_protected_teamkey_path_separation(bad_user_path, true, None),
            Err(ServiceError::SecurityBoundary { .. })
        ));
        // Non-privileged mode allows temp/user test directories.
        assert!(
            validate_protected_teamkey_path_separation(bad_user_path, false, Some(user_home))
                .is_ok()
        );
    }

    #[cfg(feature = "release-trust-root")]
    #[test]
    fn p1_05_release_service_config_validate_rejects_non_embedded_verifying_key() {
        let embedded = default_builtin_verifying_key().unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let other_sk = ed25519_dalek::SigningKey::from_bytes(&[0x59u8; 32]);
        let other_vk = other_sk.verifying_key();
        assert_ne!(embedded.to_bytes(), other_vk.to_bytes());

        let base_dir = dir.path();
        let make_cfg = |vk| ServiceConfig {
            ipc: IpcConfig {
                endpoint: base_dir.join("guard.sock").to_string_lossy().into_owned(),
                ..IpcConfig::default()
            },
            peer_auth: PeerAuthConfig::default(),
            verifying_key: vk,
            validation_policy: ValidationPolicy::strict(),
            allow_documentation_ips_in_compiler: false,
            mihomo_bin: base_dir.join("bin").join("mihomo"),
            data_dir: base_dir.join("data"),
            runtime_yaml_path: base_dir.join("data").join("runtime.yaml"),
            teamkey_path: base_dir.join("teamkey.bin"),
            integrity: IntegrityManifest {
                mihomo_sha256: "a".repeat(64),
                geoip_metadb_sha256: "b".repeat(64),
                geosite_dat_sha256: Some("c".repeat(64)),
                require_geosite_dat: true,
                wintun_dll_sha256: None,
                require_wintun_dll: false,
                enforce_unix_permissions: true,
            },
            fetcher_policy: FetcherPolicy::strict(),
            probe: ProbeConfig::default(),
            mihomo_startup_timeout: Duration::from_secs(5),
            mihomo_stop_grace_period: Duration::from_secs(3),
            legacy_singbox_port: DEFAULT_LEGACY_SINGBOX_PORT,
            shell_profile_paths: Vec::new(),
            resolve_console_user_profiles: false,
            enforce_precheck_conflicts: true,
        };

        assert!(make_cfg(embedded).validate().is_ok());
        assert!(matches!(
            make_cfg(other_vk).validate(),
            Err(ServiceError::SecurityBoundary { .. })
        ));
    }

    #[test]
    fn f2_and_f19_ipc_config_defaults_support_ui_access_and_8mib_yaml_escaping() {
        let cfg = IpcConfig::default();
        assert_eq!(cfg.unix_socket_mode, 0o666);
        assert!(cfg.max_frame_bytes > 16 * 1024 * 1024);
        assert!(cfg.max_concurrent_connections >= 8);
        assert!(cfg.read_timeout >= Duration::from_secs(5));
    }
}
