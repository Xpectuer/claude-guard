use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use clap::Parser;
use sha2::{Digest, Sha256};
use shared_types::ValidationPolicy;
use tokio::sync::{oneshot, watch};
use tracing::{error, info};

use guard_service::{
    default_builtin_verifying_key, default_protected_handshake_token_path,
    default_protected_teamkey_path, handshake_token_acl_policy_for_session,
    parse_verifying_key_b64, rotate_handshake_token_file, run_ipc_server_with_options,
    run_service_with_bounded_cleanup, validate_production_asset_pins, FetcherPolicy, GuardService,
    IntegrityManifest, IpcConfig, PeerAuthConfig, ProbeConfig, ServiceConfig, ServiceError,
    SessionEpochState, SessionRefreshSignal, BUILTIN_ADMIN_VERIFYING_KEY_B64,
    DEFAULT_FORCE_STOP_TIMEOUT, DEFAULT_IPC_SHUTDOWN_GRACE, DEFAULT_LEGACY_SINGBOX_PORT,
    DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64, DEFAULT_UNIX_SOCKET_PATH, DEFAULT_WINDOWS_PIPE_NAME,
};

// R2-P1-03 + R3-P1-02 unified post-STOP total budget: 1s STOP_PENDING + 4s IPC grace + 6s force_shutdown_stop + 2s runtime + 1s STOPPED = 14s <= 15s SCM wait hint.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, serde::Serialize)]
struct BuildInfoReport<'a> {
    version: &'a str,
    target_os: &'a str,
    target_arch: &'a str,
    trust_root_mode: &'a str,
    release_trust_root: bool,
    builtin_pubkey_b64: &'a str,
    pubkey_sha256: String,
    is_placeholder_pubkey: bool,
}

fn build_build_info_report() -> Result<BuildInfoReport<'static>, String> {
    let trimmed = BUILTIN_ADMIN_VERIFYING_KEY_B64.trim();
    let raw_bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("invalid built-in Ed25519 verifying key base64: {e}"))?;
    #[cfg(feature = "release-trust-root")]
    {
        let key_arr: [u8; 32] = raw_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "built-in Ed25519 verifying key must decode to 32 bytes".to_string())?;
        guard_service::validate_release_trust_root_bytes(&key_arr)
            .map_err(|e| format!("release-trust-root validation failed: {e}"))?;
    }
    let pubkey_sha256 = hex::encode(Sha256::digest(&raw_bytes));
    Ok(BuildInfoReport {
        version: env!("CARGO_PKG_VERSION"),
        target_os: std::env::consts::OS,
        target_arch: std::env::consts::ARCH,
        trust_root_mode: if cfg!(feature = "release-trust-root") {
            "release"
        } else {
            "dev"
        },
        release_trust_root: cfg!(feature = "release-trust-root"),
        builtin_pubkey_b64: trimmed,
        pubkey_sha256,
        is_placeholder_pubkey: trimmed == DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64,
    })
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
    u32::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal socket mode `{raw}`"))
}

#[derive(Debug, Parser)]
#[command(
    name = "claude-guard-service",
    version,
    about = "Privileged background daemon for Claude Guard (新加坡固定出口)"
)]
struct Cli {
    /// Local IPC endpoint (Unix Domain Socket path on macOS/Unix, Named Pipe on Windows).
    #[arg(long)]
    endpoint: Option<String>,

    /// Unix socket permissions in octal (e.g. `0666` or `0660`; defaults to `0660` if
    /// `--socket-group` is set, otherwise `0666` paired with strict kernel peer UID+exe auth).
    #[arg(long, value_parser = parse_octal_mode)]
    socket_mode: Option<u32>,

    /// Optional Unix group name applied to the IPC socket via `chown` before relaxing mode.
    #[arg(long)]
    socket_group: Option<String>,

    /// Protected path for the per-session HMAC-SHA256 IPC handshake secret (R-02).
    /// Always enabled in production (fail-closed): loads an existing 0600 secret or generates a
    /// fresh 256-bit CSPRNG secret at startup and writes it atomically with restricted permissions.
    #[arg(long)]
    handshake_token_file: Option<PathBuf>,

    /// Print machine-readable build & trust-root provenance JSON (`release_trust_root`,
    /// `pubkey_sha256`, `builtin_pubkey_b64`, `target_os`, `target_arch`) and exit.
    #[arg(long, default_value_t = false)]
    print_build_info: bool,

    /// Absolute path to the embedded, SHA-256 verified `mihomo` binary.
    #[arg(long, required_unless_present = "print_build_info")]
    mihomo_bin: Option<PathBuf>,

    /// Expected lowercase SHA-256 hex digest of `mihomo`.
    #[arg(long, required_unless_present = "print_build_info")]
    mihomo_sha256: Option<String>,

    /// Absolute path to the installer-confirmed Claude Guard product root directory
    /// (defaults to `handshake_token_file.parent()` and must carry a verified product marker or
    /// match an official OS product root).
    #[arg(long)]
    product_root: Option<PathBuf>,

    /// Absolute path to the `mihomo` data directory containing offline `geoip.metadb`.
    #[arg(long, required_unless_present = "print_build_info")]
    data_dir: Option<PathBuf>,

    /// Expected lowercase SHA-256 hex digest of `<data_dir>/geoip.metadb`.
    #[arg(long, required_unless_present = "print_build_info")]
    geoip_sha256: Option<String>,

    /// Expected lowercase SHA-256 hex digest of `<data_dir>/geosite.dat` (mandatory in production
    /// unless `--allow-dev-unpinned-assets` is explicitly passed).
    #[arg(long)]
    geosite_sha256: Option<String>,

    /// Optional lowercase SHA-256 hex digest of an external `wintun.dll` for custom non-embedded
    /// builds. Not required for pinned `mihomo v1.19.34` (which embeds Wintun via `sing-tun`
    /// `go:embed` + `memmod.LoadLibrary` and is locked by `--mihomo-sha256`).
    #[arg(long)]
    wintun_sha256: Option<String>,

    /// Development-only escape hatch permitting omitted `--geosite-sha256`.
    /// Production deployments MUST NOT set this flag (P1-E).
    #[arg(long, default_value_t = false)]
    allow_dev_unpinned_assets: bool,

    /// Absolute output path for compiled `runtime.yaml` (defaults to `<data_dir>/runtime.yaml`
    /// to satisfy `mihomo v1.19.34` `IsSafePath` hot-reload containment).
    #[arg(long)]
    runtime_yaml: Option<PathBuf>,

    /// Absolute protected storage path for verified `.teamkey` copy (defaults to protected service state dir).
    #[arg(long)]
    teamkey_path: Option<PathBuf>,

    /// Optional base64 Ed25519 admin verifying key overriding built-in key.
    #[arg(long)]
    verifying_key_b64: Option<String>,

    /// Optional path to a file containing base64 Ed25519 admin verifying key.
    #[arg(long)]
    verifying_key_file: Option<PathBuf>,

    /// Allowed peer executable paths (repeatable; defaults to platform UI app paths).
    #[arg(long = "allow-peer-exe")]
    allow_peer_exe: Vec<PathBuf>,

    /// Allowed Unix peer UIDs (repeatable; defaults to active console user under root, or current euid).
    #[cfg(unix)]
    #[arg(long = "allow-peer-uid")]
    allow_peer_uid: Vec<u32>,

    /// Exit-IP probe interval in seconds (default 20).
    #[arg(long, default_value_t = 20)]
    probe_interval_secs: u64,

    /// Exit-IP probe request timeout in seconds (default 8).
    #[arg(long, default_value_t = 8)]
    probe_timeout_secs: u64,

    /// Run under Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
    /// Not supported on non-Windows hosts (LaunchDaemon / systemd run in the foreground).
    #[arg(long, default_value_t = false)]
    service: bool,
}

/// Wait for OS termination signals (`SIGTERM` or `SIGINT` on Unix; `Ctrl+C` on Windows).
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let sigterm = signal(SignalKind::terminate());
        let sigint = signal(SignalKind::interrupt());
        match (sigterm, sigint) {
            (Ok(mut term), Ok(mut intr)) => {
                tokio::select! {
                    _ = term.recv() => {
                        info!("received SIGTERM; initiating graceful daemon shutdown");
                    }
                    _ = intr.recv() => {
                        info!("received SIGINT; initiating graceful daemon shutdown");
                    }
                }
            }
            (Ok(mut term), Err(_)) => {
                tokio::select! {
                    _ = term.recv() => {
                        info!("received SIGTERM; initiating graceful daemon shutdown");
                    }
                    _ = tokio::signal::ctrl_c() => {
                        info!("received Ctrl+C; initiating graceful daemon shutdown");
                    }
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
                info!("received Ctrl+C; initiating graceful daemon shutdown");
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!("received Ctrl+C; initiating graceful daemon shutdown");
    }
}

fn check_release_trust_root_overrides(
    cli: &Cli,
    env_override: Option<&str>,
) -> Result<(), (i32, String)> {
    if cfg!(feature = "release-trust-root") {
        if cli.verifying_key_b64.is_some() {
            return Err((
                2,
                "--verifying-key-b64 is forbidden in release-trust-root builds (trust root is sealed at compile time)"
                    .into(),
            ));
        }
        if cli.verifying_key_file.is_some() {
            return Err((
                2,
                "--verifying-key-file is forbidden in release-trust-root builds (trust root is sealed at compile time)"
                    .into(),
            ));
        }
        if env_override.is_some_and(|v| !v.is_empty()) {
            return Err((
                2,
                "CLAUDE_GUARD_ADMIN_PUBKEY_B64 runtime override is forbidden in release-trust-root builds"
                    .into(),
            ));
        }
        if cli.allow_dev_unpinned_assets {
            return Err((
                2,
                "--allow-dev-unpinned-assets is forbidden in release-trust-root production builds"
                    .into(),
            ));
        }
    }
    let _ = env_override;
    Ok(())
}

fn prepare_validated_service_storage_dirs(
    data_dir: &Path,
    handshake_token_path: &Path,
    teamkey_path: &Path,
    explicit_product_root: Option<&Path>,
    #[allow(unused_variables)] current_euid: u32,
) -> Result<(), String> {
    config_compiler::ensure_distinct_service_dirs(data_dir, handshake_token_path, teamkey_path)
        .map_err(|e| format!("service directory separation check failed (fail-closed): {e}"))?;

    #[cfg(unix)]
    let allowed_modes = Some(config_compiler::ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES);
    #[cfg(not(unix))]
    let allowed_modes: Option<&[u32]> = None;

    let token_parent = handshake_token_path.parent().ok_or_else(|| {
        format!(
            "handshake_token_file `{}` has no parent directory",
            handshake_token_path.display()
        )
    })?;
    let confirmed_product_root = explicit_product_root.unwrap_or(token_parent);

    config_compiler::validate_dedicated_product_dir_identity(
        confirmed_product_root,
        config_compiler::ProductDirRole::StateRoot,
        allowed_modes,
        explicit_product_root,
        "Claude Guard product root",
    )
    .map_err(|e| format!("product_root failed Claude Guard ownership verification: {e}"))?;

    config_compiler::validate_dedicated_product_dir_identity(
        token_parent,
        config_compiler::ProductDirRole::StateRoot,
        allowed_modes,
        Some(confirmed_product_root),
        "IPC handshake token parent directory",
    )
    .map_err(|e| {
        format!("handshake_token_file parent failed dedicated product directory verification: {e}")
    })?;

    config_compiler::validate_dedicated_product_dir_identity(
        data_dir,
        config_compiler::ProductDirRole::DataDir,
        allowed_modes,
        Some(confirmed_product_root),
        "mihomo data_dir",
    )
    .map_err(|e| format!("data_dir failed dedicated product directory verification: {e}"))?;

    // Apply strict `0700` ServiceOnly mode via verified `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` fchmod
    // ONLY AFTER separation + confirmed product-root ownership + role + mode checks pass.
    #[cfg(unix)]
    if current_euid == 0 && fs::symlink_metadata(data_dir).is_ok() {
        config_compiler::apply_protected_dir_acl(data_dir)
            .map_err(|e| format!("failed enforcing ServiceOnly ACL on data_dir: {e}"))?;
    }

    Ok(())
}

fn build_service_config(
    cli: Cli,
    initial_session: &SessionEpochState,
) -> Result<ServiceConfig, (i32, String)> {
    let runtime_env_pubkey = std::env::var("CLAUDE_GUARD_ADMIN_PUBKEY_B64").ok();
    check_release_trust_root_overrides(&cli, runtime_env_pubkey.as_deref())?;

    let mihomo_bin = cli
        .mihomo_bin
        .ok_or_else(|| (2, "--mihomo-bin is required".to_string()))?;
    let mihomo_sha256 = cli
        .mihomo_sha256
        .ok_or_else(|| (2, "--mihomo-sha256 is required".to_string()))?;
    let data_dir = cli
        .data_dir
        .ok_or_else(|| (2, "--data-dir is required".to_string()))?;
    let geoip_sha256 = cli
        .geoip_sha256
        .ok_or_else(|| (2, "--geoip-sha256 is required".to_string()))?;

    // P1-E: Fail closed at startup if mandatory offline Geo / Windows Wintun SHA-256 pins are omitted.
    if let Err(e) = validate_production_asset_pins(
        cli.geosite_sha256.as_deref(),
        cli.wintun_sha256.as_deref(),
        cfg!(windows),
        cli.allow_dev_unpinned_assets,
    ) {
        return Err((
            2,
            format!("integrity manifest pin requirement failed (fail-closed): {e}"),
        ));
    }

    // F-10 + P1-04/P1-05: Strictly fail-closed verifying key loading (zero silent fallback).
    let verifying_key = if let Some(ref b64) = cli.verifying_key_b64 {
        parse_verifying_key_b64(b64)
            .map_err(|e| (2, format!("invalid --verifying-key-b64: {e}")))?
    } else if let Some(ref path) = cli.verifying_key_file {
        fs::read_to_string(path)
            .map_err(|e| format!("failed reading key file: {}", e.kind()))
            .and_then(|s| parse_verifying_key_b64(&s).map_err(|e| e.to_string()))
            .map_err(|e| (2, format!("failed loading --verifying-key-file: {e}")))?
    } else {
        default_builtin_verifying_key().map_err(|e| {
            (
                2,
                format!("invalid built-in Ed25519 verifying key (fail-closed): {e}"),
            )
        })?
    };

    let endpoint = cli.endpoint.unwrap_or_else(|| {
        if cfg!(windows) {
            DEFAULT_WINDOWS_PIPE_NAME.to_string()
        } else {
            DEFAULT_UNIX_SOCKET_PATH.to_string()
        }
    });

    // F-2: If a dedicated Unix socket group is configured without an explicit mode, default to 0660;
    // otherwise default to IpcConfig::default().unix_socket_mode (0666 + strict peer UID+exe auth).
    let default_ipc = IpcConfig::default();
    let unix_socket_mode = cli.socket_mode.unwrap_or_else(|| {
        if cli.socket_group.is_some() {
            0o660
        } else {
            default_ipc.unix_socket_mode
        }
    });

    // Compute all critical directory paths BEFORE any creation or permission repair so separation
    // and dedicated product-directory identity checks run fail-closed without mutating anything.
    let runtime_yaml_path = cli
        .runtime_yaml
        .unwrap_or_else(|| data_dir.join("runtime.yaml"));
    let teamkey_path = cli
        .teamkey_path
        .unwrap_or_else(default_protected_teamkey_path);

    // R-02, N-01, N-03, N-05, R4-01: Capture ONE single startup `SessionEpochState` snapshot and
    // derive the initial handshake token ACL, fresh 256-bit secret (unconditionally replacing any
    // stale token from a prior boot/session), initial epoch, and Windows Named Pipe SDDL from it!
    let handshake_token_path = cli.handshake_token_file.unwrap_or_else(|| {
        teamkey_path
            .parent()
            .map(|p| p.join("ipc-handshake.token"))
            .unwrap_or_else(default_protected_handshake_token_path)
    });

    #[cfg(unix)]
    let current_euid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let current_euid = 0;

    prepare_validated_service_storage_dirs(
        &data_dir,
        &handshake_token_path,
        &teamkey_path,
        cli.product_root.as_deref(),
        current_euid,
    )
    .map_err(|e| (2, e))?;

    let token_acl_policy =
        handshake_token_acl_policy_for_session(cli.socket_group.as_deref(), initial_session);
    let handshake_token = rotate_handshake_token_file(&handshake_token_path, &token_acl_policy)
        .map_err(|e| {
            (
                2,
                format!("failed initializing IPC handshake secret (fail-closed): {e}"),
            )
        })?;

    let mut peer_auth = if cli.allow_peer_exe.is_empty() {
        PeerAuthConfig::default()
    } else {
        PeerAuthConfig {
            allowed_executables: cli.allow_peer_exe,
            ..PeerAuthConfig::default()
        }
    };
    peer_auth.handshake_token = Some(handshake_token);
    peer_auth.handshake_token_path = Some(handshake_token_path);
    #[cfg(unix)]
    if !cli.allow_peer_uid.is_empty() {
        peer_auth.allowed_uids = Some(cli.allow_peer_uid);
    }

    Ok(ServiceConfig {
        ipc: IpcConfig {
            endpoint,
            unix_socket_mode,
            unix_socket_group: cli.socket_group,
            ..default_ipc
        },
        peer_auth,
        verifying_key,
        validation_policy: ValidationPolicy::strict(),
        allow_documentation_ips_in_compiler: false,
        mihomo_bin,
        data_dir,
        runtime_yaml_path,
        teamkey_path,
        integrity: IntegrityManifest {
            mihomo_sha256,
            geoip_metadb_sha256: geoip_sha256,
            geosite_dat_sha256: cli.geosite_sha256,
            require_geosite_dat: !cli.allow_dev_unpinned_assets,
            wintun_dll_sha256: cli.wintun_sha256,
            // P1-E: Pinned `mihomo v1.19.34` loads `go:embed` Wintun from memory (`sing-tun`),
            // already covered by `mihomo_sha256`; external `wintun.dll` is only verified if pinned.
            require_wintun_dll: false,
            enforce_unix_permissions: true,
        },
        fetcher_policy: FetcherPolicy::strict(),
        probe: ProbeConfig {
            enabled: true,
            request_timeout: Duration::from_secs(cli.probe_timeout_secs),
            initial_retry_delay: ProbeConfig::default().initial_retry_delay,
            patrol_interval: Duration::from_secs(cli.probe_interval_secs),
            alert_threshold: 2,
        },
        mihomo_startup_timeout: Duration::from_secs(5),
        mihomo_stop_grace_period: Duration::from_secs(3),
        legacy_singbox_port: DEFAULT_LEGACY_SINGBOX_PORT,
        // F-8: Leave explicit override empty and dynamically resolve live interactive console user profiles.
        shell_profile_paths: Vec::new(),
        resolve_console_user_profiles: true,
        enforce_precheck_conflicts: true,
    })
}

async fn run_daemon_lifecycle(
    service: Arc<GuardService>,
    initial_session: SessionEpochState,
    shutdown_rx: watch::Receiver<bool>,
    session_refresh: Option<SessionRefreshSignal>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> (Result<(), ServiceError>, Result<(), ServiceError>) {
    info!(
        endpoint = %service.config().ipc.endpoint,
        "starting claude-guard-service IPC server"
    );
    let server_svc = Arc::clone(&service);
    let server_shutdown = shutdown_rx.clone();
    let server_future = async move {
        run_ipc_server_with_options(
            server_svc,
            server_shutdown,
            initial_session,
            session_refresh,
            ready_tx,
        )
        .await
    };

    // P1-03 + R2-P1-03: Unified bounded STOP grace + bounded force_shutdown_stop cleanup even
    // when the IPC server task panics or hangs past STOP grace.
    let (server_res, stop_res) = run_service_with_bounded_cleanup(
        service,
        server_future,
        shutdown_rx,
        DEFAULT_IPC_SHUTDOWN_GRACE,
        DEFAULT_FORCE_STOP_TIMEOUT,
    )
    .await;

    if let Err(ref e) = stop_res {
        error!("error stopping managed tunnel during shutdown: {e}");
    }
    if let Err(ref e) = server_res {
        error!("IPC server terminated with error: {e}");
    }

    (server_res, stop_res)
}

fn run_foreground_mode(cli: Cli) {
    let initial_session = SessionEpochState::snapshot_live(0);
    let config = match build_service_config(cli, &initial_session) {
        Ok(cfg) => cfg,
        Err((code, msg)) => {
            error!("{msg}");
            std::process::exit(code);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("failed starting Tokio runtime: {e}");
            std::process::exit(1);
        }
    };

    let exit_code = rt.block_on(async move {
        let service = match GuardService::new(config) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                error!("failed to initialize claude-guard-service: {e}");
                return 1;
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // R-05: On SIGTERM/SIGINT, immediately latch `service.begin_shutdown()` (rejecting new
        // mutating RPCs even on already-open connections) and stop accepting new connections, then
        // drain active IPC tasks cleanly before executing final `tunnel_stop`.
        let signal_service = Arc::clone(&service);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            signal_service.begin_shutdown();
            let _ = shutdown_tx.send(true);
        });

        let (server_res, stop_res) =
            run_daemon_lifecycle(service, initial_session, shutdown_rx, None, None).await;

        // N-07: Propagate unconfirmed tunnel stop or IPC server failure to a non-zero exit code!
        if server_res.is_err() || stop_res.is_err() {
            1
        } else {
            0
        }
    });

    // P1-03: Bounded Tokio runtime teardown so stalled blocking tasks never hang exit indefinitely.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

#[cfg(windows)]
fn run_windows_scm_mode(cli: Cli) {
    use guard_service::windows_scm::{
        compute_stopped_exit_codes, run_windows_service, DEFAULT_SCM_WAIT_HINT_MS,
        ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR, SERVICE_EXIT_CODE_INIT_FAILED,
    };

    let dispatch_res = run_windows_service(move |bridge, shutdown_rx| {
        let bridge_for_rt = Arc::clone(&bridge);
        let initial_session = SessionEpochState::snapshot_live(0);
        let config = match build_service_config(cli, &initial_session) {
            Ok(cfg) => cfg,
            Err((_code, msg)) => {
                error!("{msg}");
                return (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED);
            }
        };

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                error!("failed starting Tokio runtime under Windows SCM: {e}");
                return (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_INIT_FAILED);
            }
        };

        let exit_codes = rt.block_on(async move {
            let service = match GuardService::new(config) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("failed to initialize claude-guard-service under SCM: {e}");
                    return compute_stopped_exit_codes(false, true, true);
                }
            };

            bridge.attach_service(Arc::clone(&service));
            if bridge.is_stop_requested() {
                service.begin_shutdown();
            }

            let (ready_tx, ready_rx) = oneshot::channel();
            let lifecycle_fut = run_daemon_lifecycle(
                Arc::clone(&service),
                initial_session,
                shutdown_rx,
                Some(bridge.session_refresh_signal()),
                Some(ready_tx),
            );
            tokio::pin!(lifecycle_fut);

            let mut status_publish_failed = false;
            let (server_res, stop_res) = tokio::select! {
                ready_res = ready_rx => {
                    if ready_res.is_ok() && !bridge.is_stop_requested() {
                        if let Err(err) = bridge.report_running() {
                            error!("failed transitioning Windows SCM state to SERVICE_RUNNING (aborting service immediately): {err}");
                            status_publish_failed = true;
                            bridge.request_stop_and_signal_shutdown();
                        }
                    }
                    lifecycle_fut.await
                }
                early_outcome = &mut lifecycle_fut => {
                    early_outcome
                }
            };

            if let Err(err) = bridge.report_stop_pending(DEFAULT_SCM_WAIT_HINT_MS) {
                error!("SetServiceStatus(SERVICE_STOP_PENDING) failed or timed out during shutdown: {err}");
            }
            if status_publish_failed {
                let (_, _ipc_err_unused) = ((), server_res.is_ok());
                return compute_stopped_exit_codes(false, false, stop_res.is_ok());
            }
            compute_stopped_exit_codes(true, server_res.is_ok(), stop_res.is_ok())
        });

        // P1-03 + R3-P1-02: Bounded Tokio runtime teardown clamped to remaining unified STOP budget.
        let runtime_budget = bridge_for_rt
            .remaining_stop_budget()
            .min(RUNTIME_SHUTDOWN_TIMEOUT);
        rt.shutdown_timeout(runtime_budget);
        exit_codes
    });

    match dispatch_res {
        Ok((win32_code, specific_code)) => {
            if win32_code != NO_ERROR || specific_code != 0 {
                error!(
                    win32_code,
                    specific_code, "Windows SCM service terminated with non-zero exit code"
                );
                std::process::exit(1);
            }
        }
        Err(err) => {
            error!("{err}");
            std::process::exit(1);
        }
    }
}

fn main() {
    let cli = Cli::parse();

    if cli.print_build_info {
        match build_build_info_report()
            .and_then(|report| serde_json::to_string(&report).map_err(|e| e.to_string()))
        {
            Ok(json) => {
                println!("{json}");
                return;
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(2);
            }
        }
    }

    tracing_subscriber::fmt()
        .with_ansi(!cli.service)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if cli.service {
        #[cfg(windows)]
        {
            run_windows_scm_mode(cli);
            return;
        }
        #[cfg(not(windows))]
        {
            error!(
                "`--service` is only supported on Windows (Windows Service Control Manager); on macOS/Unix run claude-guard-service in the foreground under LaunchDaemon/systemd"
            );
            std::process::exit(2);
        }
    }

    run_foreground_mode(cli);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn print_build_info_parses_standalone_and_emits_expected_fields() {
        let cli = Cli::try_parse_from(["claude-guard-service", "--print-build-info"])
            .expect("--print-build-info should not require --mihomo-bin or --data-dir");
        assert!(cli.print_build_info);

        // Normal invocation without --print-build-info must still require daemon asset args.
        assert!(Cli::try_parse_from(["claude-guard-service"]).is_err());

        let report = build_build_info_report().expect("build info should succeed");
        assert_eq!(
            report.release_trust_root,
            cfg!(feature = "release-trust-root")
        );
        assert_eq!(
            report.trust_root_mode,
            if cfg!(feature = "release-trust-root") {
                "release"
            } else {
                "dev"
            }
        );
        assert_eq!(report.pubkey_sha256.len(), 64);
        assert!(!report.builtin_pubkey_b64.is_empty());
    }

    #[test]
    fn release_trust_root_cli_rejects_verifying_key_and_env_overrides() {
        let dummy_hex = "0".repeat(64);
        let cli_b64 = Cli::try_parse_from([
            "claude-guard-service",
            "--mihomo-bin",
            "/tmp/mihomo",
            "--mihomo-sha256",
            &dummy_hex,
            "--data-dir",
            "/tmp/data",
            "--geoip-sha256",
            &dummy_hex,
            "--verifying-key-b64",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ])
        .unwrap();
        let cli_file = Cli::try_parse_from([
            "claude-guard-service",
            "--mihomo-bin",
            "/tmp/mihomo",
            "--mihomo-sha256",
            &dummy_hex,
            "--data-dir",
            "/tmp/data",
            "--geoip-sha256",
            &dummy_hex,
            "--verifying-key-file",
            "/tmp/admin.pub",
        ])
        .unwrap();
        let cli_plain = Cli::try_parse_from([
            "claude-guard-service",
            "--mihomo-bin",
            "/tmp/mihomo",
            "--mihomo-sha256",
            &dummy_hex,
            "--data-dir",
            "/tmp/data",
            "--geoip-sha256",
            &dummy_hex,
        ])
        .unwrap();

        #[cfg(feature = "release-trust-root")]
        {
            assert!(check_release_trust_root_overrides(&cli_b64, None).is_err());
            assert!(check_release_trust_root_overrides(&cli_file, None).is_err());
            assert!(check_release_trust_root_overrides(&cli_plain, Some("deadbeef")).is_err());
            assert!(check_release_trust_root_overrides(&cli_plain, None).is_ok());
        }
        #[cfg(not(feature = "release-trust-root"))]
        {
            assert!(check_release_trust_root_overrides(&cli_b64, None).is_ok());
            assert!(check_release_trust_root_overrides(&cli_file, None).is_ok());
            assert!(check_release_trust_root_overrides(&cli_plain, Some("deadbeef")).is_ok());
        }
    }

    #[cfg(unix)]
    #[test]
    fn service_storage_dir_validation_rejects_collisions_and_non_product_dirs_before_repair() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let support = dir.path().join("ClaudeGuard");
        config_compiler::init_verified_product_root(&support).unwrap();
        let data_dir = support.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::set_permissions(&support, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let token_in_support = support.join("ipc-handshake.token");
        let teamkey_in_support = support.join("teamkey.bin");

        // Valid verified product layout (`<SUPPORT>/data` vs `<SUPPORT>/ipc-handshake.token`): succeeds.
        assert!(prepare_validated_service_storage_dirs(
            &data_dir,
            &token_in_support,
            &teamkey_in_support,
            Some(&support),
            1000,
        )
        .is_ok());

        // Mismatched explicit `--product-root` MUST fail without altering `data_dir` permissions.
        let other_root = dir.path().join("other_wrap").join("ClaudeGuard");
        config_compiler::init_verified_product_root(&other_root).unwrap();
        assert!(prepare_validated_service_storage_dirs(
            &data_dir,
            &token_in_support,
            &teamkey_in_support,
            Some(&other_root),
            0,
        )
        .is_err());
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // Coinciding `--data-dir` and `--handshake-token-file.parent()` MUST fail BEFORE repair
        // (leaving `data_dir`'s existing `0o755` permissions untouched!).
        let err = prepare_validated_service_storage_dirs(
            &data_dir,
            &data_dir.join("ipc-handshake.token"),
            &teamkey_in_support,
            Some(&support),
            0,
        )
        .unwrap_err();
        assert!(
            err.contains("separation") || err.contains("distinct"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "coinciding dirs must fail before altering data_dir mode"
        );

        // Symlinked alias mapping token parent onto `data_dir` MUST fail before touching `data_dir`.
        let sym_state = dir.path().join("state");
        symlink(&data_dir, &sym_state).unwrap();
        assert!(prepare_validated_service_storage_dirs(
            &data_dir,
            &sym_state.join("ipc-handshake.token"),
            &teamkey_in_support,
            None,
            0,
        )
        .is_err());

        // Nested `state/` inside `data_dir` MUST fail before touching `data_dir`.
        let nested_state = data_dir.join("state");
        fs::create_dir_all(&nested_state).unwrap();
        assert!(prepare_validated_service_storage_dirs(
            &data_dir,
            &nested_state.join("ipc-handshake.token"),
            &teamkey_in_support,
            None,
            0,
        )
        .is_err());

        // External pre-existing `data` dir outside verified product root MUST fail without altering
        // its `0o755` permissions!
        let foreign_data = dir.path().join("third_party_svc").join("data");
        fs::create_dir_all(&foreign_data).unwrap();
        fs::set_permissions(&foreign_data, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_validated_service_storage_dirs(
            &foreign_data,
            &token_in_support,
            &teamkey_in_support,
            Some(&support),
            0,
        )
        .is_err());
        assert_eq!(
            fs::symlink_metadata(&foreign_data)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // External pre-existing `state` dir (`0700`) and unmarked `ClaudeGuard` dir (`0700`) MUST be
        // rejected before any permission repair, keeping their original modes untouched!
        for (leaf, mode) in [
            ("state", 0o700),
            ("ClaudeGuard", 0o700),
            ("other-external-dir", 0o755),
        ] {
            let wrap = dir.path().join(format!("ext_{leaf}_{mode:o}"));
            let ext_dir = wrap.join(leaf);
            let ext_data = ext_dir.join("data");
            fs::create_dir_all(&ext_data).unwrap();
            fs::set_permissions(&ext_dir, fs::Permissions::from_mode(mode)).unwrap();
            fs::set_permissions(&ext_data, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(prepare_validated_service_storage_dirs(
                &ext_data,
                &ext_dir.join("ipc-handshake.token"),
                &ext_dir.join("teamkey.bin"),
                None,
                0,
            )
            .is_err());
            assert_eq!(
                fs::symlink_metadata(&ext_dir).unwrap().permissions().mode() & 0o777,
                mode
            );
            assert_eq!(
                fs::symlink_metadata(&ext_data)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }

        let ro_support_parent = dir.path().join("ro_wrap");
        let ro_support = ro_support_parent.join("ClaudeGuard");
        config_compiler::init_verified_product_root(&ro_support).unwrap();
        let ro_data = ro_support.join("data");
        fs::create_dir_all(&ro_data).unwrap();
        fs::set_permissions(&ro_data, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ro_support, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(prepare_validated_service_storage_dirs(
            &ro_data,
            &ro_support.join("ipc-handshake.token"),
            &ro_support.join("teamkey.bin"),
            Some(&ro_support),
            0,
        )
        .is_err());
        assert_eq!(
            fs::symlink_metadata(&ro_support)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(&ro_data).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::set_permissions(&ro_support, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
