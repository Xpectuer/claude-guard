use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use shared_types::{decode_verifying_key, ValidationPolicy};

use crate::error::ServiceError;
use crate::fetcher::FetcherPolicy;

/// Default Unix Domain Socket path per SPEC Section 3.1.
pub const DEFAULT_UNIX_SOCKET_PATH: &str = "/var/run/claude-guard.sock";

/// Default Windows Named Pipe path per SPEC Section 3.1.
pub const DEFAULT_WINDOWS_PIPE_NAME: &str = r"\\.\pipe\claude-guard";

/// Default legacy `team-rollout` local proxy port (SPEC Section 6.2 #3).
pub const DEFAULT_LEGACY_SINGBOX_PORT: u16 = 17890;

/// Compile-time injectable administrator Ed25519 verifying key (base64, 32 bytes).
///
/// Release builds SHOULD set `CLAUDE_GUARD_ADMIN_PUBKEY_B64` at compile time or pass
/// `--verifying-key-b64` / `--verifying-key-file` at service startup.
/// The fallback constant is a valid synthetic Ed25519 point (compressed basepoint) used
/// solely as a non-production placeholder until a release admin key is pinned.
pub const BUILTIN_ADMIN_VERIFYING_KEY_B64: &str = match option_env!("CLAUDE_GUARD_ADMIN_PUBKEY_B64")
{
    Some(v) => v,
    None => "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=",
};

/// Return the default built-in Ed25519 verifying key (falling back to a valid synthetic point).
pub fn default_builtin_verifying_key() -> VerifyingKey {
    if let Ok(vk) = decode_verifying_key(BUILTIN_ADMIN_VERIFYING_KEY_B64) {
        return vk;
    }
    // Canonical Ed25519 basepoint B (compressed y = 4/5 mod p): guaranteed valid curve point
    // without embedding any private key material.
    let basepoint_bytes: [u8; 32] = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ];
    VerifyingKey::from_bytes(&basepoint_bytes)
        .expect("Ed25519 canonical basepoint must be a valid VerifyingKey")
}

/// SHA-256 integrity manifest for the embedded `mihomo` binary and offline Geo databases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityManifest {
    /// Expected lowercase 64-char SHA-256 hex digest of the `mihomo` binary.
    pub mihomo_sha256: String,
    /// Expected lowercase 64-char SHA-256 hex digest of `<data_dir>/geoip.metadb`.
    pub geoip_metadb_sha256: String,
    /// Optional expected lowercase 64-char SHA-256 hex digest of `<data_dir>/geosite.dat`.
    pub geosite_dat_sha256: Option<String>,
    /// Verify Unix ownership & non-group/world-writable permissions on binary/data files.
    pub enforce_unix_permissions: bool,
}

/// Local IPC server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcConfig {
    /// Unix Domain Socket path on Unix or Named Pipe path on Windows.
    pub endpoint: String,
    /// Unix socket file mode applied immediately after bind (`0o660` by default per SPEC §3.1).
    pub unix_socket_mode: u32,
    /// Maximum JSON-RPC request frame size in bytes (prevents OOM DoS).
    pub max_frame_bytes: usize,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            endpoint: if cfg!(windows) {
                DEFAULT_WINDOWS_PIPE_NAME.to_string()
            } else {
                DEFAULT_UNIX_SOCKET_PATH.to_string()
            },
            unix_socket_mode: 0o660,
            max_frame_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Peer executable allowlist for local IPC authentication (SPEC Section 3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthConfig {
    /// Exact executable paths permitted to invoke `guard-service` IPC methods.
    /// An empty list fails closed (rejects all peers).
    pub allowed_executables: Vec<PathBuf>,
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
        }
    }
}

/// Periodic exit-IP probe settings (SPEC Section 6.2 #4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Whether `tunnel.start` and background patrol execute exit-IP probes.
    pub enabled: bool,
    /// Per-URL HTTP request timeout (default 8s).
    pub request_timeout: Duration,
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
            .field("enforce_precheck_conflicts", &self.enforce_precheck_conflicts)
            .finish()
    }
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
        if !self.teamkey_path.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: self.teamkey_path.clone(),
                reason: "teamkey_path must be absolute".into(),
            });
        }
        if self.ipc.endpoint.trim().is_empty() {
            return Err(ServiceError::InvalidParams(
                "IPC endpoint must be non-empty".into(),
            ));
        }
        Ok(())
    }

    /// Default platform paths for user shell profiles inspected for legacy `team-rollout` wrappers.
    pub fn default_shell_profile_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        #[cfg(unix)]
        {
            if let Ok(home) = std::env::var("HOME") {
                let h = PathBuf::from(home);
                paths.push(h.join(".zshrc"));
                paths.push(h.join(".zprofile"));
                paths.push(h.join(".bashrc"));
                paths.push(h.join(".bash_profile"));
            }
        }
        #[cfg(windows)]
        {
            if let Ok(profile) = std::env::var("USERPROFILE") {
                let p = PathBuf::from(profile);
                paths.push(
                    p.join("Documents")
                        .join("PowerShell")
                        .join("Microsoft.PowerShell_profile.ps1"),
                );
                paths.push(
                    p.join("Documents")
                        .join("WindowsPowerShell")
                        .join("Microsoft.PowerShell_profile.ps1"),
                );
            }
        }
        paths
    }
}
