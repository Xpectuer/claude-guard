pub mod config;
pub mod controller;
pub mod env_inspect;
pub mod error;
pub mod fetcher;
pub mod integrity;
pub mod ipc;
pub mod mihomo;
pub mod peer_auth;
pub mod probe;
pub mod service;

pub use config::{
    default_builtin_verifying_key, IntegrityManifest, IpcConfig, PeerAuthConfig, ProbeConfig,
    ServiceConfig, DEFAULT_LEGACY_SINGBOX_PORT, DEFAULT_UNIX_SOCKET_PATH,
    DEFAULT_WINDOWS_PIPE_NAME,
};
pub use controller::{is_forbidden_proxy_name, MihomoControllerClient, FORBIDDEN_PROXY_NAMES};
pub use env_inspect::{
    check_legacy_port_listening, inspect_shell_profile_for_legacy_rollout,
    parse_ifconfig_tun_interfaces, parse_networksetup_services, parse_ps_conflicts,
    parse_scutil_proxy_output, parse_windows_tasklist_conflicts, EnvOperations,
    SystemEnvOperations,
};
pub use error::ServiceError;
pub use fetcher::{
    is_allowed_public_ip, ConstrainedFetcher, ExpandedSubscription, FetcherPolicy,
};
pub use integrity::{compute_file_sha256, verify_file_integrity, verify_integrity_manifest};
pub use ipc::run_ipc_server;
#[cfg(unix)]
pub use ipc::{bind_unix_listener, send_unix_rpc, serve_unix_listener};
pub use peer_auth::{verify_peer_identity, PeerIdentity};
pub use probe::{
    redact_probe_host, ExitProbeRunner, HttpExitProbeRunner, ProbeDecision, ProbeRoundOutcome,
    ProbeTracker,
};
pub use service::GuardService;
