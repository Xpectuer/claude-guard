use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use shared_types::{decode_verifying_key, ValidationPolicy};
use tokio::sync::watch;
use tracing::{error, info};

use guard_service::{
    default_builtin_verifying_key, run_ipc_server, FetcherPolicy, GuardService, IntegrityManifest,
    IpcConfig, PeerAuthConfig, ProbeConfig, ServiceConfig, DEFAULT_LEGACY_SINGBOX_PORT,
    DEFAULT_UNIX_SOCKET_PATH, DEFAULT_WINDOWS_PIPE_NAME,
};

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

    /// Optional expected lowercase SHA-256 hex digest of `<data_dir>/geosite.dat`.
    #[arg(long)]
    geosite_sha256: Option<String>,

    /// Absolute output path for compiled `runtime.yaml`.
    #[arg(long)]
    runtime_yaml: PathBuf,

    /// Absolute protected storage path for verified `.teamkey`.
    #[arg(long)]
    teamkey_path: PathBuf,

    /// Optional base64 Ed25519 admin verifying key overriding built-in key.
    #[arg(long)]
    verifying_key_b64: Option<String>,

    /// Optional path to a file containing base64 Ed25519 admin verifying key.
    #[arg(long)]
    verifying_key_file: Option<PathBuf>,

    /// Allowed peer executable paths (repeatable; defaults to platform UI app paths).
    #[arg(long = "allow-peer-exe")]
    allow_peer_exe: Vec<PathBuf>,

    /// Exit-IP probe interval in seconds (default 20).
    #[arg(long, default_value_t = 20)]
    probe_interval_secs: u64,

    /// Exit-IP probe request timeout in seconds (default 8).
    #[arg(long, default_value_t = 8)]
    probe_timeout_secs: u64,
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

    let verifying_key = if let Some(ref b64) = cli.verifying_key_b64 {
        match decode_verifying_key(b64) {
            Ok(vk) => vk,
            Err(e) => {
                error!("invalid --verifying-key-b64: {e}");
                std::process::exit(2);
            }
        }
    } else if let Some(ref path) = cli.verifying_key_file {
        match fs::read_to_string(path).and_then(|s| {
            decode_verifying_key(&s).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(vk) => vk,
            Err(e) => {
                error!("failed loading --verifying-key-file: {e}");
                std::process::exit(2);
            }
        }
    } else {
        default_builtin_verifying_key()
    };

    let endpoint = cli.endpoint.unwrap_or_else(|| {
        if cfg!(windows) {
            DEFAULT_WINDOWS_PIPE_NAME.to_string()
        } else {
            DEFAULT_UNIX_SOCKET_PATH.to_string()
        }
    });

    let peer_auth = if cli.allow_peer_exe.is_empty() {
        PeerAuthConfig::default()
    } else {
        PeerAuthConfig {
            allowed_executables: cli.allow_peer_exe,
        }
    };

    let config = ServiceConfig {
        ipc: IpcConfig {
            endpoint,
            ..IpcConfig::default()
        },
        peer_auth,
        verifying_key,
        validation_policy: ValidationPolicy::strict(),
        allow_documentation_ips_in_compiler: false,
        mihomo_bin: cli.mihomo_bin,
        data_dir: cli.data_dir,
        runtime_yaml_path: cli.runtime_yaml,
        teamkey_path: cli.teamkey_path,
        integrity: IntegrityManifest {
            mihomo_sha256: cli.mihomo_sha256,
            geoip_metadb_sha256: cli.geoip_sha256,
            geosite_dat_sha256: cli.geosite_sha256,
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
        shell_profile_paths: ServiceConfig::default_shell_profile_paths(),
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

    let shutdown_service = Arc::clone(&service);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("shutdown signal received; stopping managed tunnel and IPC server");
        let _ = shutdown_service
            .tunnel_stop(shared_types::ipc::TunnelStopParams { force: false })
            .await;
        let _ = shutdown_tx.send(true);
    });

    info!(
        endpoint = %service.config().ipc.endpoint,
        "starting claude-guard-service IPC server"
    );
    if let Err(e) = run_ipc_server(service, shutdown_rx).await {
        error!("IPC server terminated with error: {e}");
        std::process::exit(1);
    }
}
