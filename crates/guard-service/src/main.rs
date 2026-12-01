use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use shared_types::ValidationPolicy;
use tokio::sync::watch;
use tracing::{error, info};

use guard_service::{
    default_builtin_verifying_key, default_protected_handshake_token_path,
    default_protected_teamkey_path, handshake_token_acl_policy_for_session,
    parse_verifying_key_b64, rotate_handshake_token_file, run_ipc_server_with_initial_session,
    validate_production_asset_pins, FetcherPolicy, GuardService, IntegrityManifest, IpcConfig,
    PeerAuthConfig, ProbeConfig, ServiceConfig, SessionEpochState, DEFAULT_LEGACY_SINGBOX_PORT,
    DEFAULT_UNIX_SOCKET_PATH, DEFAULT_WINDOWS_PIPE_NAME,
};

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

    /// Absolute path to the embedded, SHA-256 verified `mihomo` binary.
    #[arg(long)]
    mihomo_bin: PathBuf,

    /// Expected lowercase SHA-256 hex digest of `mihomo`.
    #[arg(long)]
    mihomo_sha256: String,

    /// Absolute path to the `mihomo` data directory containing offline `geoip.metadb`.
    #[arg(long)]
    data_dir: PathBuf,

    /// Expected lowercase SHA-256 hex digest of `<data_dir>/geoip.metadb`.
    #[arg(long)]
    geoip_sha256: String,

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
}

/// Wait for OS termination signals (`SIGTERM` or `SIGINT` on Unix; `Ctrl+C` on Windows).
///
/// NOTE (Step 5 boundary): Full Windows Service Control Manager (`ServiceMain` /
/// `RegisterServiceCtrlHandlerExW`) dispatcher integration is deferred to Step 5 packaging;
/// `mihomo.exe` is additionally protected by a mandatory `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object.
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

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // P1-E: Fail closed at startup if mandatory offline Geo / Windows Wintun SHA-256 pins are omitted.
    if let Err(e) = validate_production_asset_pins(
        cli.geosite_sha256.as_deref(),
        cli.wintun_sha256.as_deref(),
        cfg!(windows),
        cli.allow_dev_unpinned_assets,
    ) {
        error!("integrity manifest pin requirement failed (fail-closed): {e}");
        std::process::exit(2);
    }

    // F-10: Strictly fail-closed verifying key loading (zero silent fallback).
    let verifying_key = if let Some(ref b64) = cli.verifying_key_b64 {
        match parse_verifying_key_b64(b64) {
            Ok(vk) => vk,
            Err(e) => {
                error!("invalid --verifying-key-b64: {e}");
                std::process::exit(2);
            }
        }
    } else if let Some(ref path) = cli.verifying_key_file {
        match fs::read_to_string(path)
            .map_err(|e| format!("failed reading key file: {}", e.kind()))
            .and_then(|s| parse_verifying_key_b64(&s).map_err(|e| e.to_string()))
        {
            Ok(vk) => vk,
            Err(e) => {
                error!("failed loading --verifying-key-file: {e}");
                std::process::exit(2);
            }
        }
    } else {
        match default_builtin_verifying_key() {
            Ok(vk) => vk,
            Err(e) => {
                error!("invalid built-in Ed25519 verifying key (fail-closed): {e}");
                std::process::exit(2);
            }
        }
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

    // Review P1-#4: Default `runtime.yaml` inside `data_dir` so `mihomo v1.19.34` `IsSafePath`
    // accepts `PUT /configs?force=true` hot-reloads without external `SAFE_PATHS` workarounds.
    let runtime_yaml_path = cli
        .runtime_yaml
        .unwrap_or_else(|| cli.data_dir.join("runtime.yaml"));
    let teamkey_path = cli
        .teamkey_path
        .unwrap_or_else(default_protected_teamkey_path);

    // R-02, N-01, N-03, N-05, R4-01: Capture ONE single startup `SessionEpochState` snapshot and
    // derive the initial handshake token ACL, fresh 256-bit secret (unconditionally replacing any
    // stale token from a prior boot/session), initial epoch, and Windows Named Pipe SDDL from it!
    let initial_session = SessionEpochState::snapshot_live(0);
    let handshake_token_path = cli.handshake_token_file.unwrap_or_else(|| {
        teamkey_path
            .parent()
            .map(|p| p.join("ipc-handshake.token"))
            .unwrap_or_else(default_protected_handshake_token_path)
    });
    let token_acl_policy =
        handshake_token_acl_policy_for_session(cli.socket_group.as_deref(), &initial_session);
    let handshake_token =
        match rotate_handshake_token_file(&handshake_token_path, &token_acl_policy) {
            Ok(tok) => tok,
            Err(e) => {
                error!("failed initializing IPC handshake secret (fail-closed): {e}");
                std::process::exit(2);
            }
        };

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

    let config = ServiceConfig {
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
        mihomo_bin: cli.mihomo_bin,
        data_dir: cli.data_dir,
        runtime_yaml_path,
        teamkey_path,
        integrity: IntegrityManifest {
            mihomo_sha256: cli.mihomo_sha256,
            geoip_metadb_sha256: cli.geoip_sha256,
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
    };

    let service = match GuardService::new(config) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!("failed to initialize claude-guard-service: {e}");
            std::process::exit(1);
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

    info!(
        endpoint = %service.config().ipc.endpoint,
        "starting claude-guard-service IPC server"
    );
    let server_res =
        run_ipc_server_with_initial_session(Arc::clone(&service), shutdown_rx, initial_session)
            .await;

    info!("stopping managed mihomo tunnel before process exit");
    let stop_res = service.force_shutdown_stop().await;
    if let Err(ref e) = stop_res {
        error!("error stopping managed tunnel during shutdown: {e}");
    }

    if let Err(ref e) = server_res {
        error!("IPC server terminated with error: {e}");
    }

    // N-07: Propagate unconfirmed tunnel stop or IPC server failure to a non-zero exit code!
    if server_res.is_err() || stop_res.is_err() {
        std::process::exit(1);
    }
}
