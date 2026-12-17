pub mod config;
pub mod controller;
pub mod env_inspect;
pub mod error;
pub mod fetcher;
pub mod flclash;
pub mod integrity;
pub mod ipc;
#[cfg(target_os = "macos")]
pub mod macos_usermode;
pub mod mihomo;
pub mod peer_auth;
pub mod platform_user;
pub mod probe;
pub mod service;
pub mod trust_root_validation;
mod tun_routes;
pub mod windows_scm;

pub use config::{
    default_builtin_verifying_key, default_protected_handshake_token_path,
    default_protected_runtime_yaml_path, default_protected_teamkey_path, default_service_state_dir,
    parse_verifying_key_b64, validate_protected_teamkey_path_separation, IntegrityManifest,
    IpcConfig, PeerAuthConfig, ProbeConfig, ServiceConfig, BUILTIN_ADMIN_VERIFYING_KEY_B64,
    DEFAULT_IPC_READ_TIMEOUT_SECS, DEFAULT_IPC_WRITE_TIMEOUT_SECS, DEFAULT_LEGACY_SINGBOX_PORT,
    DEFAULT_MACOS_RUNTIME_YAML_PATH, DEFAULT_MACOS_SERVICE_STATE_DIR, DEFAULT_MACOS_TEAMKEY_PATH,
    DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, DEFAULT_MAX_IPC_FRAME_BYTES,
    DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES, DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64,
    DEFAULT_UNIX_SOCKET_PATH, DEFAULT_WINDOWS_PIPE_NAME,
};
pub use controller::{
    is_forbidden_proxy_name, verify_established_loopback_connection_owned_by_pid,
    verify_loopback_listener_owned_by_pid, MihomoControllerClient, FORBIDDEN_PROXY_NAMES,
};
pub use env_inspect::{
    check_legacy_port_listening, cmdline_matches_legacy_rollout,
    detect_conflict_processes_with_command, evaluate_windows_proxy_registry_values,
    inspect_shell_profile_for_legacy_rollout, parse_ifconfig_managed_tun_interfaces,
    parse_ifconfig_tun_interfaces, parse_linux_ip_link_names,
    parse_linux_managed_tun_and_dual_stack_routes,
    parse_linux_managed_tun_and_dual_stack_routes_with_baseline, parse_macos_ifconfig_list,
    parse_macos_netstat_ipv4_full_tun_routes_for_iface,
    parse_macos_netstat_ipv6_tun_routes_for_iface, parse_macos_netstat_tun_routes,
    parse_managed_claude_app_candidates, parse_networksetup_services, parse_ps_conflicts,
    parse_scutil_proxy_output, parse_stale_windows_wintun_routes,
    parse_unix_legacy_singbox_candidates, parse_windows_all_adapter_ids_json,
    parse_windows_managed_tun_and_dual_stack_routes,
    parse_windows_managed_tun_and_dual_stack_routes_strict, parse_windows_managed_tun_interfaces,
    parse_windows_netadapter_json, parse_windows_netsh_tun_interfaces,
    parse_windows_tasklist_conflicts, parse_windows_tun_route_evidence,
    verify_macos_managed_tun_dual_stack_evidence,
    verify_macos_managed_tun_dual_stack_evidence_with_baseline, EnvOperations,
    ManagedProcessTerminator, NoopProcessTerminator, SystemEnvOperations, SystemProcessTerminator,
    EXPECTED_MANAGED_TUN_IPV4, EXPECTED_MANAGED_TUN_IPV6, WINDOWS_HKEY_CURRENT_USER_RAW,
    WINDOWS_HKEY_USERS_RAW,
};
pub use error::ServiceError;
pub use fetcher::{
    is_allowed_public_ip, is_fake_ip_ipv4, ConstrainedFetcher, ExpandedSubscription, FetcherPolicy,
};
pub use integrity::{
    compute_file_sha256, is_valid_sha256_hex, resolve_wintun_dll_path,
    validate_production_asset_pins, verify_file_integrity, verify_integrity_manifest,
};
#[cfg(windows)]
pub use ipc::send_windows_pipe_rpc_with_handshake;
#[cfg(unix)]
pub use ipc::{
    bind_unix_listener, bind_unix_listener_with_options, bind_unix_socket_guarded, send_unix_rpc,
    send_unix_rpc_with_handshake, serve_unix_listener,
    serve_unix_listener_with_session_and_refresh, serve_unix_listener_with_session_watch,
    BoundUnixSocket,
};
pub use ipc::{
    rpc_response_timeout_for_method, run_ipc_server, run_ipc_server_with_initial_session,
    run_ipc_server_with_options, run_service_with_bounded_cleanup, SessionChangeKind,
    SessionChangeNotice, SessionRefreshSignal, DEFAULT_FORCE_STOP_TIMEOUT,
    DEFAULT_IPC_SHUTDOWN_GRACE,
};
pub use mihomo::{
    atomic_write_protected_file, clear_mihomo_state, mihomo_state_file_path,
    query_process_start_time_raw, reclaim_orphaned_mihomo_state, save_mihomo_state,
    PersistedMihomoState, StderrRingBuffer, StopOutcome, MIHOMO_STATE_SCHEMA_VERSION,
};
pub use peer_auth::{
    build_windows_pipe_sddl, build_windows_pipe_sddl_for_session, compute_client_handshake_proof,
    compute_server_handshake_proof, generate_handshake_nonce, handshake_token_acl_policy,
    handshake_token_acl_policy_for_session, is_valid_handshake_nonce,
    load_or_create_handshake_token_file, rotate_handshake_token_file,
    verify_client_handshake_proof, verify_handshake_token, verify_peer_identity,
    verify_peer_session_still_active, verify_server_handshake_proof,
    verify_unix_peer_uid_for_context, verify_windows_peer_sid_and_session_for_context,
    write_handshake_token_file, PeerIdentity, RevokedSessionBarrier, RpcSessionContext,
    SessionEpochState, SessionQuarantineKind, WindowsSessionCoordinator, WindowsSessionUpdate,
    WINDOWS_PIPE_CLIENT_ACCESS_MASK, WINDOWS_PIPE_CLIENT_ACCESS_MASK_HEX,
    WINDOWS_PIPE_CLIENT_OPEN_FLAGS,
};
pub use platform_user::{resolve_default_shell_profile_paths, shell_profile_paths_for_home};
pub use probe::{
    redact_probe_host, ExitProbeRunner, HttpExitProbeRunner, ProbeAttempt, ProbeDecision,
    ProbeError, ProbeRoundOutcome, ProbeTracker,
};
pub use service::{
    build_system_proxy_diagnostic_check, build_system_proxy_diagnostic_check_with_state,
    GuardService, MAX_PERSONAL_YAML_BYTES, MAX_TEAMKEY_FILE_BYTES,
};
pub use trust_root_validation::validate_release_trust_root_bytes;
pub use windows_scm::{ScmError, ScmPublishTimeouts};
