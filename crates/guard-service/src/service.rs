use std::collections::BTreeSet;
use std::fs;
use std::future::Future;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use config_compiler::validate::{stage_runtime_config, StagedRuntimeConfig};
use config_compiler::{
    compile_killswitch_config, compile_runtime_config, open_and_verify_protected_file,
    validate_and_atomic_write, CompileOptions, ProtectedFileAclPolicy, MAX_RUNTIME_YAML_BYTES,
};
use shared_types::ipc::{
    DetectionState, DiagnosticCheck, DiagnosticsBundleResult, EnvInspectResult,
    InitialProbeDiagnostic, OkResult, ProxiesListResult, ProxiesSelectParams, RpcRequest,
    RpcResponse, ServiceState, ServiceStatusResult, StopLegacySingboxResult,
    SubscriptionApplyParams, SubscriptionApplyResult, TeamKeyImportParams, TeamKeyImportResult,
    TunnelStartParams, TunnelStartResult, TunnelStopParams, TunnelStopResult, TypedRpcCall,
};
use shared_types::{open_teamkey_from_bytes_with_policy, TeamKey};
use tokio::sync::{watch, Mutex};
use zeroize::Zeroizing;

use crate::config::ServiceConfig;
use crate::controller::{MihomoControllerClient, ReloadCompletion};
use crate::env_inspect::{
    EnvOperations, MacosUplink, MacosUplinkError, ManagedProcessTerminator, NoopProcessTerminator,
    SystemEnvOperations, SystemProcessTerminator, TunEvidence,
};
use crate::error::ServiceError;
use crate::fetcher::ConstrainedFetcher;
use crate::integrity::verify_integrity_manifest;
use crate::mihomo::{
    allocate_random_loopback_port, atomic_write_protected_file, clear_mihomo_state,
    generate_controller_secret, mihomo_state_file_path, query_process_start_time_raw,
    reclaim_orphaned_mihomo_state, save_mihomo_state, spawn_mihomo_with_observer,
    spawn_mihomo_with_permit, MihomoStartupEvent, PersistedMihomoState, RunningMihomo, StopOutcome,
    MIHOMO_STATE_SCHEMA_VERSION,
};
use crate::peer_auth::RpcSessionContext;
use crate::probe::{
    ExitProbeRunner, HttpExitProbeRunner, ProbeDecision, ProbeRoundOutcome, ProbeTracker,
};

use crate::tun_routes::{RouteEvents, TunCancellation};

const MAX_TEAMKEY_IMPORT_B64_BYTES: usize = 64 * 1024;
/// Maximum persisted `.teamkey` file size read at startup (R-03: prevents unbounded `fs::read`).
pub const MAX_TEAMKEY_FILE_BYTES: usize = 64 * 1024;
/// Maximum decoded `personal_yaml` byte size (8 MiB).
/// Note (F-19): `IpcConfig::default().max_frame_bytes` is 16 MiB + 64 KiB so JSON string
/// escaping + JSON-RPC envelope overhead never blocks a valid <= 8 MiB YAML payload.
pub const MAX_PERSONAL_YAML_BYTES: usize = 8 * 1024 * 1024;

const MAX_TUN_LOG_BYTES: usize = 16 * 1024;

#[derive(Clone)]
struct TunDiagnosticWriter {
    sender: mpsc::SyncSender<String>,
    enqueue_drops: Arc<AtomicU64>,
    write_failures: Arc<AtomicU64>,
}

impl TunDiagnosticWriter {
    fn new(mut sink: impl FnMut(&str) -> std::io::Result<()> + Send + 'static) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<String>(8);
        let write_failures = Arc::new(AtomicU64::new(0));
        let sink_failures = Arc::clone(&write_failures);
        // A failed spawn disconnects the receiver. The same drop accounting
        // handles a full queue, missing writer or closed sink.
        let _ = std::thread::Builder::new()
            .name("tun-diagnostics".into())
            .spawn(move || {
                for diagnostic in receiver {
                    if sink(&diagnostic).is_err() {
                        sink_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        Self {
            sender,
            enqueue_drops: Arc::new(AtomicU64::new(0)),
            write_failures,
        }
    }

    fn stderr() -> Self {
        use std::io::Write as _;
        static WRITER: OnceLock<TunDiagnosticWriter> = OnceLock::new();
        WRITER
            .get_or_init(|| Self::new(|message| writeln!(std::io::stderr().lock(), "{message}")))
            .clone()
    }

    fn stdout() -> Self {
        use std::io::Write as _;
        static WRITER: OnceLock<TunDiagnosticWriter> = OnceLock::new();
        WRITER
            .get_or_init(|| {
                Self::new(|message| {
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "{message}")?;
                    stdout.flush()
                })
            })
            .clone()
    }

    fn enqueue(&self, mut diagnostic: String) {
        // Reserve one byte for the line ending added by the sink.
        if diagnostic.len() >= MAX_TUN_LOG_BYTES {
            let end = diagnostic.floor_char_boundary(MAX_TUN_LOG_BYTES - 1);
            diagnostic.truncate(end);
            diagnostic.shrink_to_fit();
        }
        if self.sender.try_send(diagnostic).is_err() {
            self.enqueue_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct TunLifecycleLog {
    writer: Option<TunDiagnosticWriter>,
    mode: &'static str,
}

struct InitialProbeLog<'a> {
    generation: u64,
    uplink: Option<&'a MacosUplink>,
}

impl InitialProbeLog<'_> {
    fn route_binding(&self) -> serde_json::Value {
        let uplink = self.uplink;
        serde_json::json!({
            "source": match uplink {
                Some(uplink) if uplink.is_scoped() => "macos_scoped_route_get",
                Some(_) => "macos_ifconfig_netstat_ipv4",
                None => "unknown",
            },
            "kind": if uplink.is_some() { "relay_route_inference" } else { "unknown" },
            "selected_interface": uplink.map(MacosUplink::interface),
            "next_hop": uplink.and_then(MacosUplink::next_hop),
            "sampled_at": uplink.and_then(MacosUplink::binding_sampled_at),
        })
    }
}

impl TunLifecycleLog {
    fn emit(&self, event: &'static str, pid: u32, detail: impl FnOnce() -> serde_json::Value) {
        let Some(writer) = &self.writer else { return };
        let record = serde_json::json!({
            "event": event, "mode": self.mode, "pid": pid, "detail": detail(),
        })
        .to_string();
        if record.len() < MAX_TUN_LOG_BYTES {
            writer.enqueue(record);
        } else {
            // Preserve a valid, attributable JSON line even if fields grow.
            writer.enqueue(
                serde_json::json!({
                    "event": event, "mode": self.mode, "pid": pid, "detail_truncated": true,
                })
                .to_string(),
            );
        }
    }

    fn exit_probe(
        &self,
        (phase, initial): (&'static str, Option<&InitialProbeLog<'_>>),
        pid: u32,
        outcome: &ProbeRoundOutcome,
        expected_ip: Ipv4Addr,
        decision: &'static str,
        elapsed: Duration,
    ) {
        const MAX_LOGGED_ATTEMPTS: usize = 16;
        self.emit("exit_probe", pid, || {
            let mut detail = serde_json::json!({
                "phase": phase,
                "attempts": outcome.attempts().iter().take(MAX_LOGGED_ATTEMPTS)
                    .enumerate().map(|(index, attempt)| {
                        let mut record = attempt.log_detail(expected_ip);
                        record["attempt"] = serde_json::json!(index + 1);
                        // Reserve space for all legacy fields and the round metadata.
                        if record.to_string().len() > (MAX_TUN_LOG_BYTES - 1024) / MAX_LOGGED_ATTEMPTS {
                            record["evidence"] = serde_json::json!({"state": "unknown", "reason": "log_size_limit"});
                        }
                        record
                    }).collect::<Vec<_>>(),
                "attempts_truncated": outcome.attempts().len() > MAX_LOGGED_ATTEMPTS,
                "observed_ip": outcome.observed_ip(),
                "decision": decision,
                "elapsed_ms": elapsed.as_millis(),
            });
            if let Some(initial) = initial {
                detail["session_generation"] = serde_json::json!(initial.generation);
                detail["route_binding"] = initial.route_binding();
            }
            detail
        });
    }

    fn tunnel_stopped(
        &self,
        reason: &'static str,
        pid: Option<u32>,
        result: &Result<StopOutcome, ServiceError>,
        stop_unconfirmed: bool,
        dns_flush_ok: Option<bool>,
    ) {
        let (stop_outcome, route_cleanup) = match result {
            Err(_) => ("unconfirmed", "not_attempted_exit_unconfirmed"),
            Ok(StopOutcome::NotRunning) => ("not_running", "not_needed"),
            Ok(outcome) => (
                stop_outcome_label(*outcome),
                if cfg!(windows) {
                    "wintun_released_on_exit"
                } else {
                    "kernel_auto_reclaim_on_exit"
                },
            ),
        };
        self.emit("tunnel_stopped", pid.unwrap_or_default(), || {
            serde_json::json!({
                "reason": reason,
                "old_pid": pid,
                "stop_outcome": stop_outcome,
                "stop_unconfirmed": stop_unconfirmed,
                "route_cleanup": route_cleanup,
                "dns_flush_ok": dns_flush_ok,
            })
        });
    }

    fn mihomo(&self, event: MihomoStartupEvent) {
        use serde_json::json;
        match event {
            MihomoStartupEvent::Spawned(pid) => self.emit("mihomo_spawn", pid, || json!({})),
            MihomoStartupEvent::VersionReady(pid, elapsed) => self.emit(
                "mihomo_version_ready",
                pid,
                || json!({"elapsed_ms": elapsed.as_millis()}),
            ),
            MihomoStartupEvent::ExitedBeforeVersion(pid) => {
                self.emit("mihomo_exit_before_version", pid, || json!({}))
            }
            MihomoStartupEvent::VersionTimeout(pid, elapsed) => self.emit(
                "mihomo_version_timeout",
                pid,
                || json!({"elapsed_ms": elapsed.as_millis()}),
            ),
        }
    }

    fn failed(&self, running: &RunningMihomo, failure: &TunConfirmationFailure) {
        self.emit("tun_failed", running.pid(), || {
            serde_json::json!({
                "reason": failure.reason,
                "attempts": failure.attempts,
                "elapsed_ms": failure.elapsed.as_millis(),
                "snapshot": failure.last_snapshot.log_snapshot(),
                "last_command_error": failure.last_command_error,
                "mihomo_events": running.startup_events().into_iter().take(8).collect::<Vec<_>>(),
            })
        });
    }
}

#[derive(Default)]
enum OrdinaryPut {
    #[default]
    Settled,
    Pending(tokio::task::JoinHandle<ReloadCompletion>),
    Uncertain,
}

impl OrdinaryPut {
    async fn precedes_reject(self) -> bool {
        match self {
            Self::Settled => true,
            Self::Pending(task) => matches!(
                tokio::time::timeout(Duration::from_secs(1), task).await,
                Ok(Ok(completion)) if completion.proves_order()
            ),
            Self::Uncertain => false,
        }
    }
}

#[derive(Clone, Copy)]
struct ReloadOwner {
    generation: u64,
    pid: u32,
}

impl ReloadOwner {
    fn matches(self, rt: &RuntimeState) -> bool {
        rt.session_generation == self.generation
            && rt
                .running
                .as_ref()
                .is_some_and(|running| running.pid() == self.pid)
    }
}

enum InitialProbeInterruption {
    StopRequested { force: bool },
    Shutdown,
    SessionRevoked,
    OwnershipLost,
    ChildExited(std::process::ExitStatus),
    ChildStatusUnconfirmed,
}

impl InitialProbeInterruption {
    fn cancellation(signal: TunCancellation, revision: u64, session_revoked: bool) -> Option<Self> {
        if session_revoked {
            Some(Self::SessionRevoked)
        } else if signal.shutting_down {
            Some(Self::Shutdown)
        } else if signal.revision != revision {
            Some(Self::StopRequested {
                force: signal.force_stop,
            })
        } else {
            None
        }
    }
}

struct RuntimeState {
    state: ServiceState,
    tun_up: bool,
    /// Confirmed presence of an active OS TUN/Wintun interface after spawn (Review P1-#2).
    tun_interface_confirmed: bool,
    /// Monotonic session generation incremented on every tunnel start, stop, or crash reap (F-6, R-06).
    session_generation: u64,
    /// Session generation for which the latest exit-IP probe confirmed `expected_exit_ip` (Review P1-#2).
    exit_probe_generation: u64,
    /// P0-1: Latched when service-side fail-closed Kill-Switch has been engaged (`IpMismatch`,
    /// 2x `AllFailed`, `mihomo` crash, or system proxy enabled during tunnel). NEVER auto-cleared
    /// by subsequent healthy probes; cleared only by explicit confirmed `tunnel.stop` or clean `tunnel.start`.
    killswitch_active: bool,
    /// Fault lock engaged when hot-reload snapshot/rollback/re-apply cannot confirm disk+runtime
    /// consistency (R-04, N-06). While true, healthy exit probes MUST NOT clear `Alert` back to
    /// `Ready`; cleared only by a confirmed `tunnel.stop` or clean `tunnel.start`.
    config_desync_locked: bool,
    /// True when stopping managed `mihomo` failed to confirm process exit (N-06, N-08).
    /// While true, `running` handle is preserved, `tun_up` is NOT forced false, and diagnostics
    /// honestly report that the child process may still be running.
    stop_unconfirmed: bool,
    /// P1-C: True when startup orphan reclamation failed to confirm exit (or identity inspection
    /// failed on a live recorded PID). While true, `mihomo.state.json` is preserved fail-closed
    /// and `tunnel.start` / `subscription.apply` remain blocked until a re-check confirms exit.
    orphan_unconfirmed: bool,
    /// P0-D: Guards once-per-crash asynchronous dispatch of `ManagedProcessTerminator` inside
    /// `reap_crashed_mihomo_and_dispatch_fallback_locked` so no early return or RPC cancellation
    /// can ever skip fallback termination.
    crash_fallback_dispatched: bool,
    active_teamkey: Option<TeamKey>,
    /// Personal subscription stored in `Zeroizing<String>` to minimize lingering proxy secrets (F-20).
    personal_yaml: Option<Zeroizing<String>>,
    running: Option<RunningMihomo>,
    /// Skip crash reaping while an unlocked stop owns this child's exit confirmation.
    owned_stop: Option<Weak<()>>,
    probe_tracker: ProbeTracker,
    last_error: Option<String>,
    initial_probe_diagnostic: Option<InitialProbeDiagnostic>,
    /// Bounded, redacted stderr snapshot preserved from the most recent crashed `mihomo` process (F-23).
    last_mihomo_stderr: Vec<String>,
    last_tun_diagnostic: Option<String>,
    tun_diagnostic_writer: TunDiagnosticWriter,
    tun_lifecycle_writer: Option<TunDiagnosticWriter>,
    patrol_cancel: Option<watch::Sender<bool>>,
    tun_cancel: watch::Receiver<TunCancellation>,
    macos_uplink: Option<MacosUplink>,
    /// Interface identities from before the current child was spawned.
    tun_baseline: Arc<BTreeSet<String>>,
}

#[derive(Clone, Copy)]
struct KillSwitchLog {
    trigger_kind: &'static str,
    old_pid: Option<u32>,
    replacement_pid: Option<u32>,
}

impl KillSwitchLog {
    fn new(trigger_kind: &'static str, old_pid: Option<u32>) -> Self {
        Self {
            trigger_kind,
            old_pid,
            replacement_pid: None,
        }
    }

    fn engaged(&self, rt: &RuntimeState, mode: &'static str, terminated_count: Option<usize>) {
        let new_pid = self.replacement_pid;
        rt.logger().emit(
            "killswitch_engaged",
            new_pid.or(self.old_pid).unwrap_or_default(),
            || {
                serde_json::json!({
                    "trigger_kind": self.trigger_kind,
                    "mode": mode,
                    "old_pid": self.old_pid,
                    "new_pid": new_pid,
                    "managed_apps_terminated": terminated_count.is_some(),
                    "managed_apps_terminated_count": terminated_count,
                    "process_alive": rt.running.is_some(),
                    "tun_interface_confirmed": rt.tun_interface_confirmed,
                    "killswitch_active": rt.killswitch_active,
                    "killswitch_network_blocking": rt.killswitch_network_blocking(),
                })
            },
        );
    }
}

#[derive(Clone, Copy)]
struct KillSwitchSnapshot {
    state: ServiceState,
    pid: Option<u32>,
    network_blocking: bool,
}

impl KillSwitchSnapshot {
    fn capture(rt: &RuntimeState) -> Option<Self> {
        rt.killswitch_active.then(|| Self {
            state: rt.state,
            pid: rt.pid(),
            network_blocking: rt.killswitch_network_blocking(),
        })
    }

    fn cleared(self, rt: &RuntimeState, reason: &'static str) {
        rt.logger()
            .emit("killswitch_cleared", self.pid.unwrap_or_default(), || {
                serde_json::json!({
                    "reason": reason,
                    "old_pid": self.pid,
                    "previous_state": self.state,
                    "previous_killswitch_active": true,
                    "previous_killswitch_network_blocking": self.network_blocking,
                })
            });
    }
}

impl RuntimeState {
    fn pid(&self) -> Option<u32> {
        self.running.as_ref().map(RunningMihomo::pid)
    }

    fn killswitch_network_blocking(&self) -> bool {
        self.killswitch_active && self.running.is_some() && self.tun_interface_confirmed
    }

    fn logger(&self) -> TunLifecycleLog {
        TunLifecycleLog {
            writer: self.tun_lifecycle_writer.clone(),
            mode: "runtime",
        }
    }
}

type BeforeOwnedStop = dyn Fn(u32) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

/// Core privileged Claude Guard daemon service implementing all SPEC Section 3.2 IPC methods.
pub struct GuardService {
    config: ServiceConfig,
    /// Dynamic per-session IPC handshake secret (rotatable on console session switches, N-03/N-04).
    handshake_token: std::sync::RwLock<Option<Zeroizing<String>>>,
    /// R3-03: Set `true` when online handshake token rotation fails; while true, ALL new IPC
    /// handshakes are rejected fail-closed (never reusing stale secret or falling back to no-auth)
    /// until a subsequent retry succeeds!
    handshake_suspended: AtomicBool,
    /// Shutdown latch set immediately on `SIGTERM`/`SIGINT` to block all new mutating RPCs
    /// before draining active connections and running final `tunnel.stop` (R-05).
    tun_cancel: watch::Sender<TunCancellation>,
    /// Global serial lock protecting ALL mutating lifecycle & Kill-Switch operations (`teamkey.import`,
    /// `tunnel.start`, `tunnel.stop`, `subscription.apply`, and `engage_killswitch_inner`, P0-B)
    /// from concurrent compilation/write/reload races.
    operation_lock: Arc<Mutex<()>>,
    runtime: Arc<Mutex<RuntimeState>>,
    fetcher: ConstrainedFetcher,
    probe_runner: Arc<dyn ExitProbeRunner>,
    initial_probe_poll_check: Option<Box<dyn Fn() -> Result<(), ServiceError> + Send + Sync>>,
    before_owned_stop: Option<Box<BeforeOwnedStop>>,
    env_ops: Arc<dyn EnvOperations>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
}

impl GuardService {
    /// Construct a production `GuardService` using OS environment operations, live HTTP exit probes,
    /// and the real OS managed-Claude-app kill-switch fallback terminator.
    pub fn new(config: ServiceConfig) -> Result<Self, ServiceError> {
        let probe_runner: Arc<dyn ExitProbeRunner> =
            Arc::new(HttpExitProbeRunner::new(config.probe.request_timeout));
        let env_ops: Arc<dyn EnvOperations> = Arc::new(SystemEnvOperations);
        let terminator: Arc<dyn ManagedProcessTerminator> = Arc::new(SystemProcessTerminator);
        Self::with_hooks_and_terminator(config, probe_runner, env_ops, terminator)
            .map(|service| service.with_tun_lifecycle_writer(TunDiagnosticWriter::stdout()))
    }

    /// Construct a `GuardService` with explicit probe runner and environment hooks (using a safe
    /// no-op process terminator so non-killswitch tests never signal host applications).
    pub fn with_hooks(
        config: ServiceConfig,
        probe_runner: Arc<dyn ExitProbeRunner>,
        env_ops: Arc<dyn EnvOperations>,
    ) -> Result<Self, ServiceError> {
        Self::with_hooks_and_terminator(
            config,
            probe_runner,
            env_ops,
            Arc::new(NoopProcessTerminator),
        )
    }

    /// Construct a `GuardService` with explicit probe runner, environment hooks, and injectable
    /// managed-Claude-app kill-switch fallback terminator (P0-1).
    pub fn with_hooks_and_terminator(
        config: ServiceConfig,
        probe_runner: Arc<dyn ExitProbeRunner>,
        env_ops: Arc<dyn EnvOperations>,
        process_terminator: Arc<dyn ManagedProcessTerminator>,
    ) -> Result<Self, ServiceError> {
        config.validate()?;

        // P1-2 + P1-C: Reclaim any confirmed orphaned `mihomo` child recorded before a prior daemon crash
        // (with strict PID + full-precision start-time + exe verification) and clean up stale Wintun routes.
        // If reclamation cannot confirm exit or identity read fails on a live PID, preserve `mihomo.state.json`
        // and latch `orphan_unconfirmed = true` so `tunnel.start` remains blocked fail-closed!
        let mut initial_state = ServiceState::Stopped;
        let mut initial_error = None;
        let mut initial_orphan_unconfirmed = false;
        let state_path = mihomo_state_file_path(&config.data_dir);
        match reclaim_orphaned_mihomo_state(&state_path, &config.mihomo_bin) {
            Ok(Some(reclaimed_pid)) => {
                tracing::warn!(
                    pid = reclaimed_pid,
                    "reclaimed orphaned mihomo process on guard-service startup"
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed confirming reclamation of orphaned mihomo state on startup; preserving state file fail-closed"
                );
                initial_state = ServiceState::Alert;
                initial_orphan_unconfirmed = true;
                initial_error = Some(format!(
                    "启动恢复孤儿 mihomo 进程失败（已保留 mihomo.state.json 并阻止启动，需确认退出后重试）：{err}"
                ));
            }
        }
        if !initial_orphan_unconfirmed {
            if let Err(err) = env_ops.cleanup_stale_tun_routes() {
                tracing::warn!(error = %err, "startup stale TUN route cleanup reported warning");
            }
        }

        let active_teamkey = load_persisted_teamkey_if_present(&config)?;
        let fetcher = ConstrainedFetcher::new(config.fetcher_policy.clone());
        let probe_tracker = ProbeTracker::new(config.probe.alert_threshold);

        let initial_token = config.peer_auth.handshake_token.clone();

        let (tun_cancel, tun_cancel_rx) = watch::channel(TunCancellation::default());
        Ok(Self {
            config,
            handshake_token: std::sync::RwLock::new(initial_token),
            handshake_suspended: AtomicBool::new(false),
            tun_cancel,
            operation_lock: Arc::new(Mutex::new(())),
            runtime: Arc::new(Mutex::new(RuntimeState {
                state: initial_state,
                tun_up: false,
                tun_interface_confirmed: false,
                session_generation: 0,
                exit_probe_generation: 0,
                killswitch_active: false,
                config_desync_locked: false,
                stop_unconfirmed: false,
                orphan_unconfirmed: initial_orphan_unconfirmed,
                crash_fallback_dispatched: false,
                active_teamkey,
                personal_yaml: None,
                running: None,
                owned_stop: None,
                probe_tracker,
                last_error: initial_error,
                initial_probe_diagnostic: None,
                last_mihomo_stderr: Vec::new(),
                last_tun_diagnostic: None,
                tun_diagnostic_writer: TunDiagnosticWriter::stderr(),
                tun_lifecycle_writer: None,
                patrol_cancel: None,
                tun_cancel: tun_cancel_rx,
                macos_uplink: None,
                tun_baseline: Arc::default(),
            })),
            fetcher,
            probe_runner,
            initial_probe_poll_check: None,
            before_owned_stop: None,
            env_ops,
            process_terminator,
        })
    }

    /// Inject a TUN diagnostic sink when constructing a service with test hooks.
    pub fn with_tun_diagnostic_sink(mut self, mut sink: impl FnMut(&str) + Send + 'static) -> Self {
        Arc::get_mut(&mut self.runtime)
            .expect("service runtime is not shared during construction")
            .get_mut()
            .tun_diagnostic_writer = TunDiagnosticWriter::new(move |message| {
            sink(message);
            Ok(())
        });
        self
    }

    fn with_tun_lifecycle_writer(mut self, writer: TunDiagnosticWriter) -> Self {
        Arc::get_mut(&mut self.runtime)
            .expect("service runtime is not shared during construction")
            .get_mut()
            .tun_lifecycle_writer = Some(writer);
        self
    }

    /// Capture production-format events with an isolated writer in tests.
    pub fn with_tun_lifecycle_sink(
        self,
        sink: impl FnMut(&str) -> std::io::Result<()> + Send + 'static,
    ) -> Self {
        self.with_tun_lifecycle_writer(TunDiagnosticWriter::new(sink))
    }

    /// Inject an error before an initial liveness poll. Process termination still uses the OS.
    #[doc(hidden)]
    pub fn with_initial_probe_poll_check(
        mut self,
        check: impl Fn() -> Result<(), ServiceError> + Send + Sync + 'static,
    ) -> Self {
        self.initial_probe_poll_check = Some(Box::new(check));
        self
    }

    /// Pause a test after the stop claims exit ownership and before it polls or signals the child.
    #[doc(hidden)]
    pub fn with_before_owned_stop<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(u32) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.before_owned_stop = Some(Box::new(move |pid| Box::pin(hook(pid))));
        self
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Return whether IPC handshakes are currently suspended fail-closed due to a failed online
    /// handshake token rotation or active Windows session teardown isolation (R3-03, P1-01).
    pub fn is_handshake_suspended(&self) -> bool {
        self.handshake_suspended.load(Ordering::SeqCst)
    }

    /// Immediately suspend new IPC handshakes and wipe any in-memory file-backed handshake secret
    /// synchronously from an SCM session teardown callback (P1-01).
    pub fn suspend_handshakes_immediately(&self) {
        self.handshake_suspended.store(true, Ordering::SeqCst);
        if self.config.peer_auth.handshake_token_path.is_some() {
            if let Ok(mut guard) = self.handshake_token.write() {
                *guard = None;
            }
        }
    }

    /// Return the currently active IPC handshake secret (if configured and not suspended, N-01/N-03).
    pub fn current_handshake_token(&self) -> Option<Zeroizing<String>> {
        if self.is_handshake_suspended() {
            return None;
        }
        self.handshake_token.read().ok().and_then(|g| g.clone())
    }

    /// Rotate the IPC handshake token file (with updated interactive user ACL) and active in-memory
    /// secret from an explicit `SessionEpochState` snapshot so pipe DACL, epoch, and token ACL
    /// share one consistent view (N-03, N-04, R3-03, R4-01, P1-01).
    ///
    /// When `keep_suspended` is `true` (e.g. session quarantine while awaiting a genuinely new
    /// Windows logon), the on-disk token file is rotated to `ServiceOnly` to strip the prior user's
    /// read ACE while in-memory handshakes remain suspended fail-closed.
    pub fn rotate_handshake_token_for_session_with_isolation(
        &self,
        session: &crate::peer_auth::SessionEpochState,
        keep_suspended: bool,
    ) -> bool {
        let Some(ref path) = self.config.peer_auth.handshake_token_path else {
            if keep_suspended {
                self.handshake_suspended.store(true, Ordering::SeqCst);
            } else {
                self.handshake_suspended.store(false, Ordering::SeqCst);
            }
            return true;
        };
        let policy = if keep_suspended {
            config_compiler::ProtectedFileAclPolicy::ServiceOnly
        } else {
            crate::peer_auth::handshake_token_acl_policy_for_session(
                self.config.ipc.unix_socket_group.as_deref(),
                session,
            )
        };
        match crate::peer_auth::rotate_handshake_token_file(path, &policy) {
            Ok(fresh) => {
                if keep_suspended {
                    self.handshake_suspended.store(true, Ordering::SeqCst);
                    if let Ok(mut guard) = self.handshake_token.write() {
                        *guard = None;
                    }
                } else {
                    if let Ok(mut guard) = self.handshake_token.write() {
                        *guard = Some(fresh);
                    }
                    self.handshake_suspended.store(false, Ordering::SeqCst);
                }
                true
            }
            Err(err) => {
                // R3-03: Fail closed immediately — wipe stale secret & suspend all new handshakes
                // until a retry succeeds!
                self.handshake_suspended.store(true, Ordering::SeqCst);
                if let Ok(mut guard) = self.handshake_token.write() {
                    *guard = None;
                }
                tracing::warn!(
                    error = %err,
                    "IPC handshake token rotation failed; suspending new handshakes fail-closed until retry succeeds"
                );
                false
            }
        }
    }

    /// Rotate the IPC handshake token file from an explicit `SessionEpochState` snapshot.
    pub fn rotate_handshake_token_for_session(
        &self,
        session: &crate::peer_auth::SessionEpochState,
    ) -> bool {
        self.rotate_handshake_token_for_session_with_isolation(session, false)
    }

    /// Rotate the IPC handshake token file using a live session snapshot (N-03, N-04, R3-03).
    pub fn rotate_handshake_token_on_session_change(&self) -> bool {
        let live = crate::peer_auth::SessionEpochState::snapshot_live(0);
        self.rotate_handshake_token_for_session(&live)
    }

    /// Latch shutdown mode so no in-flight connection task can start or mutate the tunnel
    /// while the daemon is stopping (R-05).
    pub fn begin_shutdown(&self) {
        self.tun_cancel
            .send_modify(|cancel| cancel.shutting_down = true);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.tun_cancel.borrow().shutting_down
    }

    fn reject_if_shutting_down(&self) -> Result<(), ServiceError> {
        if self.is_shutting_down() {
            return Err(ServiceError::Internal(
                "guard-service is shutting down; mutating RPC rejected".into(),
            ));
        }
        Ok(())
    }

    fn check_session_revocation(session: Option<&RpcSessionContext>) -> Result<(), ServiceError> {
        if let Some(ctx) = session {
            ctx.ensure_not_revoked()?;
        }
        Ok(())
    }

    async fn validate_and_atomic_write_async(
        &self,
        runtime_yaml: String,
    ) -> Result<(), ServiceError> {
        let mihomo_bin = self.config.mihomo_bin.clone();
        let data_dir = self.config.data_dir.clone();
        let target_path = self.config.runtime_yaml_path.clone();
        tokio::task::spawn_blocking(move || {
            validate_and_atomic_write(&mihomo_bin, &data_dir, &target_path, &runtime_yaml)
        })
        .await
        .map_err(|_| ServiceError::Internal("mihomo validation worker task panicked".into()))?
        .map_err(ServiceError::ConfigCompile)?;
        Ok(())
    }

    /// Dispatch a validated JSON-RPC 2.0 request to the corresponding service handler.
    pub async fn handle_rpc_request(&self, req: RpcRequest) -> RpcResponse {
        self.handle_rpc_request_with_session(req, None).await
    }

    /// Dispatch a validated JSON-RPC 2.0 request bound to an active `RpcSessionContext` so
    /// mutating operations enforce revocation checkpoints before committing state (R3-04).
    pub async fn handle_rpc_request_with_session(
        &self,
        req: RpcRequest,
        session: Option<&RpcSessionContext>,
    ) -> RpcResponse {
        let id = req.id.clone();
        let typed = match req.parse_typed() {
            Ok(t) => t,
            Err(err) => {
                return RpcResponse::failure(Some(id), err.code, err.message, err.data);
            }
        };

        if let Err(err) = Self::check_session_revocation(session) {
            let rpc_err = err.to_rpc_error();
            return RpcResponse::failure(Some(id), rpc_err.code, rpc_err.message, rpc_err.data);
        }

        let result: Result<serde_json::Value, ServiceError> = match typed {
            TypedRpcCall::ServiceStatusObserveOnly => to_json_val(self.status_snapshot(true).await),
            TypedRpcCall::EnvInspectObserveOnly => {
                to_json_val(self.environment_snapshot(true).await)
            }
            TypedRpcCall::ServiceStatus => to_json_val(self.service_status().await),
            TypedRpcCall::TeamKeyImport(p) => self
                .teamkey_import_with_session(p, session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::TunnelStart(p) => self
                .tunnel_start_with_session(p, session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::TunnelStop(p) => self
                .tunnel_stop_with_session(p, session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::SubscriptionApply(p) => self
                .subscription_apply_with_session(p, session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::ProxiesList => self.proxies_list().await.and_then(to_json_val),
            TypedRpcCall::ProxiesSelect(p) => self
                .proxies_select_with_session(p, session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::EnvInspect => to_json_val(self.env_inspect().await),
            TypedRpcCall::EnvDisableSystemProxy => self
                .env_disable_system_proxy_with_session(session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::EnvStopLegacySingbox => self
                .env_stop_legacy_singbox_with_session(session)
                .await
                .and_then(to_json_val),
            TypedRpcCall::DiagnosticsBundle => to_json_val(self.diagnostics_bundle().await),
        };

        if let Err(err) = Self::check_session_revocation(session) {
            let rpc_err = err.to_rpc_error();
            return RpcResponse::failure(Some(id), rpc_err.code, rpc_err.message, rpc_err.data);
        }

        match result {
            Ok(val) => RpcResponse::success(id, val),
            Err(err) => {
                let rpc_err = err.to_rpc_error();
                RpcResponse::failure(Some(id), rpc_err.code, rpc_err.message, rpc_err.data)
            }
        }
    }

    /// `service.status` (SPEC Section 3.2) — never exposes `controller_addr` or `controller_secret`.
    pub async fn service_status(&self) -> ServiceStatusResult {
        self.status_snapshot(false).await
    }

    async fn status_snapshot(&self, observe_only: bool) -> ServiceStatusResult {
        let mut rt = self.runtime.lock().await;
        // Crash termination is dispatched independently. A status read must
        // expose the Alert immediately even if it is the first to find the exit.
        if !observe_only {
            reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &mihomo_state_file_path(&self.config.data_dir),
                &self.runtime,
                &self.process_terminator,
            );
        }

        let (active_member, expected_exit_ip, dns_profile, probe_urls) = match &rt.active_teamkey {
            Some(tk) => (
                Some(tk.member_name.clone()),
                Some(tk.constraints.expected_exit_ip.clone()),
                Some(tk.dns_profile),
                tk.constraints.probe_urls.clone(),
            ),
            None => (None, None, None, Vec::new()),
        };

        // A passive view must not certify a cached READY after the child exited.
        // WNOWAIT leaves the actual exit and all protection work for the normal watcher.
        #[cfg(target_os = "macos")]
        let stale = observe_only
            && rt.running.as_ref().is_some_and(|child| {
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child.pid(),
                        &mut info,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                };
                rc != 0 || info.si_pid != 0
            });
        #[cfg(not(target_os = "macos"))]
        let stale = observe_only && rt.running.is_some();
        ServiceStatusResult {
            state: if stale { ServiceState::Alert } else { rt.state },
            tun_up: rt.tun_up,
            process_alive: !stale && rt.running.is_some(),
            tun_interface_confirmed: !stale && rt.tun_interface_confirmed,
            exit_probe_generation: rt.exit_probe_generation,
            killswitch_active: rt.killswitch_active,
            killswitch_network_blocking: !stale && rt.killswitch_network_blocking(),
            stop_unconfirmed: rt.stop_unconfirmed || rt.orphan_unconfirmed,
            mihomo_pid: rt.running.as_ref().map(RunningMihomo::pid),
            active_member,
            expected_exit_ip,
            dns_profile,
            probe_urls,
            last_error: rt.last_error.clone(),
            initial_probe_diagnostic: rt
                .initial_probe_diagnostic
                .as_ref()
                .filter(|diagnostic| {
                    matches!(
                        (rt.state, diagnostic.retrying),
                        (ServiceState::Verifying, true) | (ServiceState::Alert, false)
                    )
                })
                .cloned(),
        }
    }

    /// `teamkey.import` (SPEC Section 3.2): verify Ed25519 signature, decrypt, validate, persist with 0600/DACL.
    ///
    /// F-11: Refuses silent hot-swap of `.teamkey` while a tunnel is active (`Verifying`/`Ready`/`Alert`
    /// or `mihomo` running) so service status, patrol targets, and running `mihomo` never diverge.
    pub async fn teamkey_import(
        &self,
        params: TeamKeyImportParams,
    ) -> Result<TeamKeyImportResult, ServiceError> {
        self.teamkey_import_with_session(params, None).await
    }

    async fn teamkey_import_with_session(
        &self,
        params: TeamKeyImportParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<TeamKeyImportResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let _op_guard = self.operation_lock.lock().await;
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (crash_handle, conflict_err) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            let blocked = rt.running.is_some()
                || rt.stop_unconfirmed
                || rt.orphan_unconfirmed
                || matches!(
                    rt.state,
                    ServiceState::Precheck
                        | ServiceState::Starting
                        | ServiceState::Verifying
                        | ServiceState::Ready
                        | ServiceState::Alert
                );
            let err = if blocked {
                Some(ServiceError::ConflictDetected(
                    "专线处于活跃或告警状态，禁止热替换 .teamkey；请先调用 tunnel.stop 停止专线后再导入新凭证"
                        .into(),
                ))
            } else {
                None
            };
            (handle, err)
        };
        // P0-D: Even when returning an early conflict error, the detached crash-fallback task was
        // already spawned inside the lock; await it here for deterministic completion before returning.
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }
        if let Some(err) = conflict_err {
            return Err(err);
        }

        if params.raw_bytes_b64.len() > MAX_TEAMKEY_IMPORT_B64_BYTES {
            return Err(ServiceError::InvalidParams(
                "teamkey payload exceeds maximum allowed size".into(),
            ));
        }

        let raw_bytes =
            Zeroizing::new(BASE64.decode(params.raw_bytes_b64.trim()).map_err(|_| {
                ServiceError::InvalidParams("raw_bytes_b64 is not valid base64".into())
            })?);

        let teamkey = open_teamkey_from_bytes_with_policy(
            raw_bytes.as_slice(),
            &self.config.verifying_key,
            self.config.validation_policy,
        )?;

        // R3-04: Revocation checkpoint BEFORE persisting credential to disk or committing state.
        Self::check_session_revocation(session)?;
        atomic_write_protected_file(&self.config.teamkey_path, raw_bytes.as_slice())?;

        let result = TeamKeyImportResult {
            ok: true,
            member_name: teamkey.member_name.clone(),
            expected_exit_ip: teamkey.constraints.expected_exit_ip.clone(),
            dns_profile: teamkey.dns_profile,
            issued_at: teamkey.issued_at.clone(),
        };

        let mut rt = self.runtime.lock().await;
        rt.active_teamkey = Some(teamkey);
        // Switching/importing a `.teamkey` cleanly resets previous session/subscription state so
        // stale personal YAML or fault latches never bleed into the new identity.
        rt.personal_yaml = None;
        rt.killswitch_active = false;
        rt.config_desync_locked = false;
        rt.tun_interface_confirmed = false;
        rt.exit_probe_generation = 0;
        rt.last_error = None;
        rt.probe_tracker.reset();
        Ok(result)
    }

    /// `tunnel.start` (SPEC Section 3.2): precheck -> integrity verify -> provider expand -> compile -> validate -> spawn -> verify probe.
    pub async fn tunnel_start(
        &self,
        params: TunnelStartParams,
    ) -> Result<TunnelStartResult, ServiceError> {
        self.tunnel_start_with_session(params, None).await
    }

    #[cfg(target_os = "macos")]
    async fn admission_read<T: Send + 'static>(
        deadline: std::time::Instant,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        // Dropping the set aborts work still in the blocking queue. A read already
        // executing owns no service guard and its private result receiver is dropped.
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn_blocking(move || (std::time::Instant::now() < deadline).then(read));
        workers.join_next().await?.ok()?
    }

    #[cfg(target_os = "macos")]
    async fn flclash_sample(&self, deadline: std::time::Instant) -> crate::flclash::Sample {
        let env = self.env_ops.clone();
        Self::admission_read(deadline, move || env.flclash_sample(deadline))
            .await
            .unwrap_or_default()
    }

    async fn tunnel_start_with_session(
        &self,
        params: TunnelStartParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<TunnelStartResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        #[cfg(not(target_os = "macos"))]
        let _op_guard = self.operation_lock.lock().await;
        let cancellation = self.tun_cancel.subscribe();
        let cancellation_revision = cancellation.borrow().revision;

        if let Some(ref yaml) = params.personal_yaml_opt {
            if yaml.len() > MAX_PERSONAL_YAML_BYTES {
                return Err(ServiceError::InvalidParams(
                    "personal_yaml_opt exceeds maximum allowed size".into(),
                ));
            }
        }

        #[cfg(target_os = "macos")]
        let (_op_guard, admission_runtime) = {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let mut signal = cancellation.clone();
            let mut request_session = session.cloned();
            let admission = async {
                let op = self.operation_lock.lock().await;
                let mut first = self.flclash_sample(deadline).await;
                let rt = self.runtime.lock().await;
                // Hold this Guard generation while validating the controller between
                // enumerations. Either endpoint of the window can veto exclusion.
                let owned = match rt.running.as_ref() {
                    Some(child) => match child.launch_identity.as_ref() {
                        Some(id)
                            if first.instances.contains_key(id)
                                && child.controller().health_check().await.is_ok() =>
                        {
                            Some(id)
                        }
                        _ => None,
                    },
                    None => None,
                };
                let mut last = self.flclash_sample(deadline).await;
                if let Some(id) = owned {
                    if last.instances.contains_key(id) {
                        first.instances.remove(id);
                        last.instances.remove(id);
                    }
                }
                let decision =
                    Self::admission_read(deadline, move || crate::flclash::decide(&first, &last))
                        .await
                        .unwrap_or_else(|| Err(crate::flclash::unknown()));
                (op, rt, decision)
            };
            let (op, rt, decision) = tokio::select! {
                biased;
                _ = wait_for_tun_cancellation(&mut signal, cancellation_revision, &mut request_session) =>
                    return Err(ServiceError::ConflictDetected("启动已取消".into())),
                _ = tokio::time::sleep_until(deadline.into()) =>
                    return Err(ServiceError::FlClashRefused(crate::flclash::unknown())),
                result = admission => result,
            };
            // A synchronous final poll may have crossed the deadline. Check before
            // publishing ANY decision, including a refusal with a qualified basis.
            if std::time::Instant::now() >= deadline {
                return Err(ServiceError::FlClashRefused(crate::flclash::unknown()));
            }
            self.reject_if_shutting_down()?;
            Self::check_session_revocation(session)?;
            if cancellation.borrow().revision != cancellation_revision {
                return Err(ServiceError::ConflictDetected("启动已取消".into()));
            }
            decision.map_err(ServiceError::FlClashRefused)?;
            (op, rt)
        };
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (
            teamkey,
            effective_personal_yaml,
            personal_yaml_override_provided,
            prior_already_exited,
            prior_lock,
        ) = {
            #[cfg(target_os = "macos")]
            let mut rt = admission_runtime;
            #[cfg(not(target_os = "macos"))]
            let mut rt = self.runtime.lock().await;
            // DEF-NP-02: Refuse starting a new tunnel while a prior stop has not confirmed exit.
            if rt.stop_unconfirmed {
                return Err(ServiceError::ConflictDetected(
                    "上一轮停止流程尚未确认受管 mihomo 退出（stop_unconfirmed=true），禁止启动新隧道；请先调用 tunnel.stop 确认受管内核已退出"
                        .into(),
                ));
            }
            // P1-C: If startup orphan reclamation failed to confirm exit (or failed reading identity
            // of a live recorded PID), re-verify BEFORE allowing `stop_running_locked` or spawn,
            // preserving `mihomo.state.json` fail-closed on failure!
            if rt.orphan_unconfirmed {
                match reclaim_orphaned_mihomo_state(&state_path, &self.config.mihomo_bin) {
                    Ok(_) => {
                        rt.orphan_unconfirmed = false;
                    }
                    Err(err) => {
                        rt.state = ServiceState::Alert;
                        rt.last_error = Some(format!(
                            "上一代孤儿 mihomo 进程退出仍未确认（orphan_unconfirmed=true，已保留 mihomo.state.json 并拒绝启动）：{err}"
                        ));
                        return Err(ServiceError::ConflictDetected(format!(
                            "启动前复核孤儿 mihomo 进程失败，拒绝启动新隧道以防止双实例/双 TUN 冲突：{err}"
                        )));
                    }
                }
            }
            let tk = rt
                .active_teamkey
                .clone()
                .ok_or(ServiceError::NoActiveTeamKey)?;

            // P0-D: Atomically stop any previously running instance inside this single lock and
            // distinguish `StopOutcome::AlreadyExited(_)` (crashed before any stop signal!) from
            // `StopOutcome::TerminatedByService` so ZERO crash window exists between precheck & stop!
            let prior_lock = KillSwitchSnapshot::capture(&rt);
            let stop_outcome = stop_running_locked(
                &mut rt,
                false,
                self.config.mihomo_stop_grace_period,
                &state_path,
            )
            .await?;
            // r4/r7 P0-D: Exhaustively dispatch `ManagedProcessTerminator` crash fallback for ANY
            // outcome other than `NotRunning` or affirmatively confirmed `TerminatedByService` —
            // including both `AlreadyExited(_)` AND `ForceKilledUnconfirmedOrigin` (POSIX `SIGKILL`
            // whose origin cannot be distinguished from an external pre-kill between `try_wait` & `kill`)!
            let needs_crash_fallback = match stop_outcome {
                StopOutcome::NotRunning | StopOutcome::TerminatedByService => false,
                StopOutcome::AlreadyExited(_) | StopOutcome::ForceKilledUnconfirmedOrigin => true,
            };
            let prior_crashed = needs_crash_fallback && !rt.crash_fallback_dispatched;
            if prior_crashed {
                rt.crash_fallback_dispatched = true;
            }
            rt.config_desync_locked = false;
            rt.killswitch_active = false;
            if !prior_crashed {
                rt.crash_fallback_dispatched = false;
            }
            rt.tun_interface_confirmed = false;
            rt.exit_probe_generation = 0;

            // P1-3 cold-start isolation: compute candidate personal YAML WITHOUT mutating
            // `rt.personal_yaml` until expand + compile + `mihomo -t` validation ALL succeed!
            let (candidate_personal, override_provided) = match &params.personal_yaml_opt {
                Some(yaml) if yaml.trim().is_empty() => (None, true),
                Some(yaml) => (Some(Zeroizing::new(yaml.clone())), true),
                None => (rt.personal_yaml.clone(), false),
            };
            rt.state = ServiceState::Precheck;
            rt.last_error = None;
            rt.initial_probe_diagnostic = None;
            rt.last_mihomo_stderr.clear();
            (
                tk,
                candidate_personal,
                override_provided,
                prior_crashed,
                prior_lock,
            )
        };

        // P0-D: If the prior `mihomo` had ALREADY exited abnormally before `tunnel.start` signaled it,
        // execute `ManagedProcessTerminator` synchronously before proceeding with the new start!
        if prior_already_exited {
            let term = Arc::clone(&self.process_terminator);
            let _ = tokio::task::spawn_blocking(move || term.terminate_managed_claude_apps()).await;
            let mut rt = self.runtime.lock().await;
            rt.crash_fallback_dispatched = false;
        }

        // 1. Precheck conflicts & system proxy (F-14 + Review P1-#2: tri-state fail-closed).
        if self.config.enforce_precheck_conflicts {
            let env_ops = Arc::clone(&self.env_ops);
            let legacy_port = self.config.legacy_singbox_port;
            let (detect_res, env_snap) = tokio::task::spawn_blocking(move || {
                let conflicts = env_ops.detect_conflicts(None);
                let snap = env_ops.inspect(None, legacy_port, &[]);
                (conflicts, snap)
            })
            .await
            .map_err(|_| ServiceError::Internal("precheck worker task failed".into()))?;

            let conflicts = match detect_res {
                Ok(list) => list,
                Err(enum_err) => {
                    let msg =
                        format!("启动预检失败：冲突代理进程枚举异常（fail-closed）：{enum_err}");
                    let mut rt = self.runtime.lock().await;
                    rt.state = ServiceState::Alert;
                    rt.last_error = Some(msg.clone());
                    return Err(ServiceError::ConflictDetected(msg));
                }
            };
            if env_snap.conflict_detection_state == DetectionState::Unknown {
                let msg = "启动预检失败：冲突代理进程状态未知（Unknown，fail-closed）".to_string();
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.last_error = Some(msg.clone());
                return Err(ServiceError::ConflictDetected(msg));
            }
            if !conflicts.is_empty() || env_snap.conflict_detection_state == DetectionState::Enabled
            {
                let names: Vec<&str> = if conflicts.is_empty() {
                    env_snap
                        .conflict_processes
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect()
                } else {
                    conflicts.iter().map(|c| c.name.as_str()).collect()
                };
                let msg = format!(
                    "检测到冲突代理软件正在运行（{}），请先关闭后再启动新加坡固定出口专线",
                    names.join(", ")
                );
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.last_error = Some(msg.clone());
                return Err(ServiceError::ConflictDetected(msg));
            }
            if env_snap.system_proxy_enabled
                || env_snap.system_proxy_state == DetectionState::Enabled
            {
                let msg =
                    "检测到 OS 系统代理已开启，可能导致 Claude 绕过新加坡固定出口专线，请先关闭系统代理后再启动"
                        .to_string();
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.last_error = Some(msg.clone());
                return Err(ServiceError::ConflictDetected(msg));
            }
            #[cfg(any(target_os = "macos", windows))]
            if env_snap.system_proxy_state == DetectionState::Unknown {
                let msg = "启动预检失败：系统代理检测状态未知（Unknown，fail-closed）".to_string();
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.last_error = Some(msg.clone());
                return Err(ServiceError::ConflictDetected(msg));
            }
        }

        self.reject_if_shutting_down()?;

        {
            let mut rt = self.runtime.lock().await;
            rt.state = ServiceState::Starting;
        }

        // 2. Verify mihomo binary & offline Geo DB SHA-256 manifest.
        if let Err(err) = verify_integrity_manifest(
            &self.config.mihomo_bin,
            &self.config.data_dir,
            &self.config.integrity,
        ) {
            let mut rt = self.runtime.lock().await;
            rt.state = ServiceState::Alert;
            rt.last_error = Some(err.to_string());
            return Err(err);
        }

        // 3. Pre-fetch & expand remote HTTP providers into static YAML (never pass HTTP providers to mihomo).
        let mut warnings = Vec::new();
        let expanded_yaml: Option<Zeroizing<String>> =
            if let Some(ref raw_personal) = effective_personal_yaml {
                match self
                    .fetcher
                    .expand_personal_subscription(raw_personal.as_str())
                    .await
                {
                    Ok(exp) => {
                        warnings.extend(exp.warnings);
                        Some(exp.yaml)
                    }
                    Err(err) => {
                        let mut rt = self.runtime.lock().await;
                        rt.state = ServiceState::Stopped;
                        rt.last_error = Some(err.to_string());
                        return Err(err);
                    }
                }
            } else {
                None
            };

        self.reject_if_shutting_down()?;

        // 4. Generate ephemeral loopback controller port + high-entropy Zeroizing secret.
        let controller_port = allocate_random_loopback_port()?;
        let controller_secret = generate_controller_secret()?;

        let macos_uplink = match probe_macos_uplink(&self.env_ops, &teamkey).await {
            Ok(interface) => interface,
            Err(err) => {
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.killswitch_active = true;
                rt.last_error = Some(err.to_string());
                KillSwitchLog::new("uplink_missing", None).engaged(&rt, "lock_only", None);
                return Err(err);
            }
        };

        let compile_opts = CompileOptions {
            controller_port,
            controller_secret: controller_secret.as_str().to_string(),
            log_level: None,
            macos_uplink: macos_uplink
                .as_ref()
                .map(|uplink| uplink.interface().to_owned()),
            allow_documentation_ips: self.config.allow_documentation_ips_in_compiler,
        };

        // 5. Compile & `mihomo -t` validate + atomic write runtime.yaml.
        let report = match compile_runtime_config(
            &teamkey,
            expanded_yaml.as_deref().map(String::as_str),
            &compile_opts,
        ) {
            Ok(r) => r,
            Err(err) => {
                let svc_err = ServiceError::ConfigCompile(err);
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Stopped;
                rt.last_error = Some(svc_err.to_string());
                return Err(svc_err);
            }
        };
        warnings.extend(report.warnings.clone());

        if let Err(svc_err) = self
            .validate_and_atomic_write_async(report.runtime_yaml.clone())
            .await
        {
            let mut rt = self.runtime.lock().await;
            rt.state = ServiceState::Stopped;
            rt.last_error = Some(svc_err.to_string());
            return Err(svc_err);
        }

        // Final shutdown & session revocation checkpoint right before spawning external process (R-05, R3-04).
        self.reject_if_shutting_down()?;
        if let Err(rev_err) = Self::check_session_revocation(session) {
            let mut rt = self.runtime.lock().await;
            rt.state = ServiceState::Stopped;
            return Err(rev_err);
        }

        // P1-A: Snapshot ALL pre-existing host network interfaces (including Down and non-"tun"
        // adapters, keyed by stable OS identifiers) BEFORE spawning `mihomo`. Fail closed on error
        // (NEVER degrade a failed baseline snapshot to an empty set)!
        let pre_existing_interfaces = {
            let env_ops_snap = Arc::clone(&self.env_ops);
            match tokio::task::spawn_blocking(move || env_ops_snap.snapshot_pre_spawn_interfaces())
                .await
            {
                Ok(Ok(set)) => set,
                Ok(Err(err)) => {
                    let msg = format!(
                        "启动前采集主机全量网络接口基线失败（fail-closed，无法核验受管 TUN 归属）：{err}"
                    );
                    let mut rt = self.runtime.lock().await;
                    rt.state = ServiceState::Alert;
                    rt.tun_up = false;
                    rt.tun_interface_confirmed = false;
                    rt.killswitch_active = true;
                    rt.exit_probe_generation = 0;
                    rt.last_error = Some(msg.clone());
                    KillSwitchLog::new("tun_confirm_failed", None).engaged(&rt, "lock_only", None);
                    warnings.push(msg);
                    return Ok(TunnelStartResult {
                        ok: false,
                        state: ServiceState::Alert,
                        warnings,
                    });
                }
                Err(_) => {
                    let msg = "启动前采集主机全量网络接口基线任务异常（fail-closed）".to_string();
                    let mut rt = self.runtime.lock().await;
                    rt.state = ServiceState::Alert;
                    rt.tun_up = false;
                    rt.tun_interface_confirmed = false;
                    rt.killswitch_active = true;
                    rt.exit_probe_generation = 0;
                    rt.last_error = Some(msg.clone());
                    KillSwitchLog::new("tun_confirm_failed", None).engaged(&rt, "lock_only", None);
                    warnings.push(msg);
                    return Ok(TunnelStartResult {
                        ok: false,
                        state: ServiceState::Alert,
                        warnings,
                    });
                }
            }
        };

        let expected_ip: Ipv4Addr =
            teamkey.constraints.expected_exit_ip.parse().map_err(|_| {
                ServiceError::Internal("invalid expected_exit_ip in teamkey".into())
            })?;

        let scoped = macos_uplink.as_ref().is_some_and(MacosUplink::is_scoped);
        let spawn_permit = || {
            if !scoped {
                return Ok(None);
            }
            // Serialize the actual spawn against stop, shutdown and session changes.
            let signal = cancellation.borrow();
            let live_session = session.map(|ctx| ctx.session_rx.borrow());
            if live_session
                .as_deref()
                .zip(session)
                .is_some_and(|(live, ctx)| {
                    live.epoch != ctx.conn_epoch || ctx.session_rx.has_changed().is_err()
                })
            {
                return Err(ServiceError::UnauthorizedPeer(
                    "IPC session revoked before mihomo spawn".into(),
                ));
            }
            if signal.shutting_down || signal.revision != cancellation_revision {
                return Err(ServiceError::ConflictDetected("专线启动已取消".into()));
            }
            Ok(Some((signal, live_session)))
        };
        if scoped {
            let mut signal = cancellation.clone();
            let mut request_session = session.cloned();
            let recheck = tokio::select! {
                biased;
                reason = wait_for_tun_cancellation(&mut signal, cancellation_revision, &mut request_session) => {
                    let err = spawn_permit().err().unwrap_or_else(|| ServiceError::ConflictDetected(reason.into()));
                    return Err(self.cancel_unspawned_start(err).await);
                }
                result = recheck_scoped_uplink(&self.env_ops, &teamkey, macos_uplink.as_ref()) => result,
            };
            if let Some(err) = spawn_permit().err() {
                return Err(self.cancel_unspawned_start(err).await);
            }
            if let Err(err) = recheck {
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.killswitch_active = true;
                rt.last_error = Some(err.to_string());
                KillSwitchLog::new("uplink_missing", None).engaged(&rt, "lock_only", None);
                return Err(err);
            }
        }

        // 6. Spawn mihomo child and wait for PID-verified loopback controller readiness (R-07).
        let mut route_events = RouteEvents::open();
        let lifecycle = TunLifecycleLog {
            writer: self.runtime.lock().await.tun_lifecycle_writer.clone(),
            mode: "start",
        };
        let mut running = match spawn_mihomo_with_permit(
            &self.config.mihomo_bin,
            &self.config.data_dir,
            &self.config.runtime_yaml_path,
            controller_port,
            controller_secret,
            self.config.mihomo_startup_timeout,
            (spawn_permit, |event| lifecycle.mihomo(event)),
        )
        .await
        {
            Ok(r) => r,
            Err(err @ (ServiceError::UnauthorizedPeer(_) | ServiceError::ConflictDetected(_))) => {
                return Err(self.cancel_unspawned_start(err).await);
            }
            Err(err) => {
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.tun_up = false;
                rt.tun_interface_confirmed = false;
                rt.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        // P1-2 + P1-C: Persist `mihomo.state.json` atomically with schema v2 & full-precision OS
        // creation timestamp (`None` if unreadable — NEVER persisted as `0`!).
        let spawned_pid = running.pid();
        if let Some(uplink) = &macos_uplink {
            lifecycle.emit("macos_uplink_verified", spawned_pid, || {
                serde_json::json!({
                    "interface": uplink.interface(), "scoped": uplink.is_scoped(),
                })
            });
        }
        let persisted_state = PersistedMihomoState {
            schema_version: MIHOMO_STATE_SCHEMA_VERSION,
            pid: spawned_pid,
            process_start_time_raw: query_process_start_time_raw(spawned_pid).filter(|&v| v > 0),
            process_start_time_secs: None,
            runtime_yaml_path: self.config.runtime_yaml_path.clone(),
            exe_path: self.config.mihomo_bin.clone(),
        };
        if let Err(err) = save_mihomo_state(&state_path, &persisted_state) {
            warnings.push(format!(
                "持久化 mihomo.state.json 告警（不影响当前运行）：{err}"
            ));
        }

        let pre_existing_interfaces = Arc::new(pre_existing_interfaces);
        let confirmation = confirm_tun(
            &mut running,
            Arc::clone(&self.env_ops),
            self.config.legacy_singbox_port,
            (Arc::clone(&pre_existing_interfaces), macos_uplink.clone()),
            (&mut route_events, &lifecycle),
            (cancellation, cancellation_revision),
            session.cloned(),
        )
        .await;
        if let Err(failure) = confirmation {
            lifecycle.failed(&running, &failure);
            let mut rt = self.runtime.lock().await;
            let missing_tun_msg =
                record_tun_confirmation_failure(&mut rt, "启动", &running, &failure);
            rt.running = Some(running);
            let stop_res = stop_running_locked(
                &mut rt,
                false,
                self.config.mihomo_stop_grace_period,
                &state_path,
            )
            .await;
            rt.tun_up = false;
            rt.tun_interface_confirmed = false;
            rt.killswitch_active = true;
            rt.state = ServiceState::Alert;
            rt.exit_probe_generation = 0;
            KillSwitchLog::new("tun_confirm_failed", Some(spawned_pid)).engaged(
                &rt,
                "lock_only",
                None,
            );
            if let Some(reason) = self.interrupted_stop_reason(session) {
                rt.logger().tunnel_stopped(
                    reason,
                    Some(spawned_pid),
                    &stop_res,
                    rt.stop_unconfirmed,
                    None,
                );
            }
            rt.last_error = Some(match stop_res {
                Ok(_) => missing_tun_msg.clone(),
                Err(e) => {
                    rt.stop_unconfirmed = true;
                    format!("{missing_tun_msg}；且停止未确认受管内核失败：{e}")
                }
            });
            Self::check_session_revocation(session)?;
            warnings.push(missing_tun_msg);
            return Ok(TunnelStartResult {
                ok: false,
                state: ServiceState::Alert,
                warnings,
            });
        }

        // F-6 / R-06: Allocate a fresh monotonic session generation for this new mihomo instance.
        // Commit `rt.personal_yaml` ONLY now that expand + compile + validate + spawn + TUN evidence succeeded!
        let session_gen = {
            let mut rt = self.runtime.lock().await;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            rt.config_desync_locked = false;
            rt.killswitch_active = false;
            rt.running = Some(running);
            rt.tun_baseline = pre_existing_interfaces;
            rt.macos_uplink = macos_uplink.clone();
            rt.tun_up = true;
            rt.tun_interface_confirmed = true;
            rt.state = ServiceState::Verifying;
            rt.exit_probe_generation = 0;
            rt.probe_tracker.reset();
            if personal_yaml_override_provided {
                rt.personal_yaml = effective_personal_yaml;
            }
            rt.session_generation
        };

        // 7. Stay in Verifying until an exit probe confirms the expected IP.
        let owner = ReloadOwner {
            generation: session_gen,
            pid: spawned_pid,
        };
        let initial_log = InitialProbeLog {
            generation: session_gen,
            uplink: macos_uplink.as_ref(),
        };
        let mut trigger_killswitch_reason = None;
        let mut retry = false;
        let (final_state, still_active) = loop {
            let backoff_interruption = if retry {
                tokio::select! {
                    biased;
                    reason = self.wait_for_initial_probe_interruption(owner, cancellation_revision, session.cloned()) => Some(reason),
                    _ = tokio::time::sleep(self.config.probe.initial_retry_delay) => None,
                }
            } else {
                None
            };
            let interruption = {
                let mut rt = self.runtime.lock().await;
                backoff_interruption.or_else(|| {
                    self.check_initial_probe_locked(&mut rt, owner, cancellation_revision, session)
                })
            };
            if let Some(reason) = interruption {
                let state = self
                    .finish_interrupted_initial_probe(owner, reason, &state_path)
                    .await?;
                break (state, false);
            }

            let started = Instant::now();
            let outcome = tokio::select! {
                biased;
                reason = self.wait_for_initial_probe_interruption(owner, cancellation_revision, session.cloned()) => Err(reason),
                verified = async {
                    let outcome = self.probe_runner.run_round(&teamkey.constraints.probe_urls, expected_ip).await;
                    let elapsed = started.elapsed();
                    let binding_error = if matches!(outcome, ProbeRoundOutcome::Matched { .. }) {
                        recheck_scoped_uplink(&self.env_ops, &teamkey, macos_uplink.as_ref()).await.err()
                    } else {
                        None
                    };
                    (outcome, elapsed, binding_error)
                } => Ok(verified),
            };
            let phase = if retry {
                "initial_retry"
            } else {
                "initial_attempt_1"
            };
            let (outcome, elapsed, binding_error) = match outcome {
                Ok(verified) => verified,
                Err(reason) => {
                    let state = self
                        .finish_interrupted_initial_probe(owner, reason, &state_path)
                        .await?;
                    break (state, false);
                }
            };
            let will_retry = !retry && matches!(outcome, ProbeRoundOutcome::AllFailed { .. });
            let initial_diagnostic = outcome.initial_diagnostic(will_retry);
            let legacy_failures = outcome.initial_legacy_failures();
            let mut rt = self.runtime.lock().await;
            if let Some(reason) =
                self.check_initial_probe_locked(&mut rt, owner, cancellation_revision, session)
            {
                lifecycle.exit_probe(
                    (phase, Some(&initial_log)),
                    spawned_pid,
                    &outcome,
                    expected_ip,
                    "alert",
                    elapsed,
                );
                drop(rt);
                let state = self
                    .finish_interrupted_initial_probe(owner, reason, &state_path)
                    .await?;
                break (state, false);
            }

            let label = {
                // Hold the watch read guards through synchronous proof commit and patrol handoff.
                let signal = self.tun_cancel.borrow();
                let live_session = session.map(|ctx| ctx.session_rx.borrow());
                let revoked = live_session
                    .as_deref()
                    .zip(session)
                    .is_some_and(|(state, ctx)| {
                        state.epoch != ctx.conn_epoch || ctx.session_rx.has_changed().is_err()
                    });
                if let Some(reason) =
                    InitialProbeInterruption::cancellation(*signal, cancellation_revision, revoked)
                {
                    Err(reason)
                } else if let Some(err) = binding_error {
                    let detail = format!("初始探针后无法确认物理上联：{err}");
                    rt.killswitch_active = true;
                    revoke_tun_proof(&mut rt, &detail);
                    trigger_killswitch_reason = Some(detail);
                    Ok("alert")
                } else {
                    let decision = rt
                        .probe_tracker
                        .record_outcome_with_failures(&outcome, || legacy_failures);
                    Ok(match decision {
                        _ if will_retry => {
                            rt.last_error = rt.probe_tracker.last_error().map(str::to_owned);
                            rt.initial_probe_diagnostic = initial_diagnostic;
                            "retry"
                        }
                        ProbeDecision::Healthy => {
                            rt.state = ServiceState::Ready;
                            rt.exit_probe_generation = session_gen;
                            rt.last_error = None;
                            rt.initial_probe_diagnostic = None;
                            if let Some(previous) = prior_lock {
                                previous.cleared(&rt, "new_start_ready");
                            }
                            self.spawn_patrol_task_locked(&mut rt, session_gen);
                            "healthy"
                        }
                        ProbeDecision::DegradedWarning(msg) | ProbeDecision::Alert(msg) => {
                            rt.initial_probe_diagnostic = initial_diagnostic;
                            rt.killswitch_active = true;
                            revoke_tun_proof(&mut rt, &msg);
                            trigger_killswitch_reason = Some(msg);
                            "alert"
                        }
                    })
                }
            };
            lifecycle.exit_probe(
                (phase, Some(&initial_log)),
                spawned_pid,
                &outcome,
                expected_ip,
                label.as_ref().copied().unwrap_or("alert"),
                elapsed,
            );
            match label {
                Ok("retry") => {}
                Ok(_) => break (rt.state, true),
                Err(reason) => {
                    drop(rt);
                    let state = self
                        .finish_interrupted_initial_probe(owner, reason, &state_path)
                        .await?;
                    break (state, false);
                }
            }
            retry = true;
        };

        if let Some(reason) = trigger_killswitch_reason {
            // Note: `self.operation_lock` is already held by `tunnel_start_with_session`, so pass `None`.
            engage_killswitch_inner(
                Arc::clone(&self.runtime),
                None,
                self.config.clone(),
                Arc::clone(&self.env_ops),
                Arc::clone(&self.process_terminator),
                ("initial_probe_failed", reason),
                Some(session_gen),
            )
            .await;
        }

        // P0-2: Flush OS DNS cache after tunnel reaches Ready (surface error as warning, never swallow).
        if still_active && final_state == ServiceState::Ready {
            let env_ops_dns = Arc::clone(&self.env_ops);
            match tokio::task::spawn_blocking(move || env_ops_dns.flush_dns_cache()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warnings.push(format!("启动后刷新系统 DNS 缓存失败（警告）：{err}"));
                }
                Err(_) => {
                    warnings.push("启动后刷新系统 DNS 缓存任务异常（警告）".into());
                }
            }
        }

        Ok(TunnelStartResult {
            ok: still_active && final_state == ServiceState::Ready,
            state: final_state,
            warnings,
        })
    }

    async fn wait_for_initial_probe_interruption(
        &self,
        owner: ReloadOwner,
        revision: u64,
        mut session: Option<RpcSessionContext>,
    ) -> InitialProbeInterruption {
        let mut cancellation = self.tun_cancel.subscribe();
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                biased;
                _ = wait_for_tun_cancellation(&mut cancellation, revision, &mut session) => {}
                _ = poll.tick() => {}
            }
            let mut rt = self.runtime.lock().await;
            if let Some(reason) =
                self.check_initial_probe_locked(&mut rt, owner, revision, session.as_ref())
            {
                return reason;
            }
        }
    }

    async fn cancel_unspawned_start(&self, error: ServiceError) -> ServiceError {
        reset_stopped_state(&mut *self.runtime.lock().await);
        error
    }

    fn check_initial_probe_locked(
        &self,
        rt: &mut RuntimeState,
        owner: ReloadOwner,
        revision: u64,
        session: Option<&RpcSessionContext>,
    ) -> Option<InitialProbeInterruption> {
        let revoked = session.is_some_and(|ctx| {
            ctx.session_rx.has_changed().is_err() || ctx.ensure_not_revoked().is_err()
        });
        if let Some(reason) =
            InitialProbeInterruption::cancellation(*self.tun_cancel.borrow(), revision, revoked)
        {
            return Some(reason);
        }
        if !owner.matches(rt) {
            return Some(InitialProbeInterruption::OwnershipLost);
        }

        let child = rt
            .running
            .as_mut()
            .expect("owner matches the running child");
        let mut poll = || {
            if let Some(check) = &self.initial_probe_poll_check {
                check()?;
            }
            child.try_check_exited()
        };
        // A transient polling error does not cancel the in-flight probe. The second
        // nonblocking observation must prove liveness or exit before we proceed.
        match poll().or_else(|_| poll()) {
            Ok(None) => None,
            Ok(Some(status)) => Some(InitialProbeInterruption::ChildExited(status)),
            Err(_) => Some(InitialProbeInterruption::ChildStatusUnconfirmed),
        }
    }

    async fn finish_interrupted_initial_probe(
        &self,
        owner: ReloadOwner,
        interruption: InitialProbeInterruption,
        state_path: &Path,
    ) -> Result<ServiceState, ServiceError> {
        let (reason, force) = match interruption {
            InitialProbeInterruption::OwnershipLost => return Ok(self.runtime.lock().await.state),
            InitialProbeInterruption::ChildExited(status) => {
                let mut rt = self.runtime.lock().await;
                if owner.matches(&rt) {
                    let exit = record_crashed_mihomo_locked(&mut rt, state_path, status);
                    dispatch_crash_fallback_locked(
                        &mut rt,
                        &self.runtime,
                        &self.process_terminator,
                        exit,
                    );
                }
                return Ok(rt.state);
            }
            InitialProbeInterruption::ChildStatusUnconfirmed => {
                // A polling error is neither a confirmed crash nor a stop request.
                // Keep the old TUN until the managed applications are confirmed gone.
                let _ = self
                    .protect_owned_forwarder(
                        owner,
                        (
                            "initial_probe_child_unconfirmed",
                            "初始出口验证无法确认受管 mihomo 存活",
                        ),
                        OrdinaryPut::Settled,
                        Some("initial_probe_child_unconfirmed"),
                        None,
                    )
                    .await;
                return Ok(self.runtime.lock().await.state);
            }
            InitialProbeInterruption::StopRequested { force: false } => ("user_stop", false),
            InitialProbeInterruption::StopRequested { force: true } => ("force_stop", true),
            InitialProbeInterruption::Shutdown => ("shutdown", false),
            InitialProbeInterruption::SessionRevoked => ("session_revoked", true),
        };

        {
            let mut rt = self.runtime.lock().await;
            if owner.matches(&rt) {
                reap_crashed_mihomo_and_dispatch_fallback_locked(
                    &mut rt,
                    state_path,
                    &self.runtime,
                    &self.process_terminator,
                );
            }
        }
        // The caller still owns operation_lock. An accepted explicit stop may be
        // revoked while queued, so start completes the teardown of its own child.
        // Shutdown and session revocation also tear down the interrupted startup.
        if let Some((mut rt, result, crash)) = self
            .stop_owned_running(owner, force, state_path, false)
            .await
        {
            rt.logger()
                .tunnel_stopped(reason, Some(owner.pid), &result, rt.stop_unconfirmed, None);
            match result {
                Ok(StopOutcome::TerminatedByService | StopOutcome::NotRunning) => {
                    reset_stopped_state(&mut rt);
                }
                Ok(StopOutcome::AlreadyExited(_) | StopOutcome::ForceKilledUnconfirmedOrigin) => {
                    // Alert and the one-time claim were set under the runtime lock.
                    drop(rt);
                    if let Some(crash) = crash {
                        spawn_crash_fallback(
                            Arc::clone(&self.runtime),
                            Arc::clone(&self.process_terminator),
                            crash,
                        );
                    }
                }
                Err(err) => {
                    let stopped_owner = ReloadOwner {
                        generation: rt.session_generation,
                        pid: owner.pid,
                    };
                    rt.killswitch_active = true;
                    revoke_tun_proof(
                        &mut rt,
                        &format!(
                        "初始出口验证中断后停止受管 mihomo 未确认（stop_unconfirmed=true）：{err}"
                    ),
                    );
                    spawn_killswitch_crash_watcher_locked(
                        &mut rt,
                        Arc::clone(&self.runtime),
                        Arc::clone(&self.process_terminator),
                        state_path.to_path_buf(),
                        stopped_owner.generation,
                    );
                    drop(rt);
                    let terminator = Arc::clone(&self.process_terminator);
                    let termination = tokio::task::spawn_blocking(move || {
                        terminator.terminate_managed_claude_apps()
                    })
                    .await
                    .ok()
                    .and_then(Result::ok);
                    let terminated_count = termination.as_ref().map(Vec::len);
                    let rt = self.runtime.lock().await;
                    if stopped_owner.matches(&rt) {
                        KillSwitchLog::new("initial_probe_stop_unconfirmed", Some(owner.pid))
                            .engaged(
                                &rt,
                                application_lock_mode(terminated_count),
                                terminated_count,
                            );
                    }
                }
            }
        }
        if matches!(interruption, InitialProbeInterruption::SessionRevoked) {
            return Err(ServiceError::UnauthorizedPeer(
                "IPC session revoked during initial exit probe".into(),
            ));
        }
        Ok(self.runtime.lock().await.state)
    }

    /// Keep the owned child in runtime state while waiting on its OS stop outside
    /// the runtime mutex. An abandoned future releases the reap exclusion.
    async fn stop_owned_running(
        &self,
        owner: ReloadOwner,
        force: bool,
        state_path: &Path,
        managed_apps_exit_confirmed: bool,
    ) -> Option<(
        tokio::sync::MutexGuard<'_, RuntimeState>,
        Result<StopOutcome, ServiceError>,
        Option<PendingCrashFallback>,
    )> {
        let stop_waiter = Arc::new(());
        let (stop_owner, child) = {
            let mut rt = self.runtime.lock().await;
            if !owner.matches(&rt) {
                return None;
            }
            let child = rt.running.as_ref()?.stop_handle();
            begin_stop_locked(&mut rt);
            rt.owned_stop = Some(Arc::downgrade(&stop_waiter));
            (
                ReloadOwner {
                    generation: rt.session_generation,
                    pid: owner.pid,
                },
                child,
            )
        };
        if let Some(before_stop) = &self.before_owned_stop {
            before_stop(owner.pid).await;
        }
        let result = child
            .stop(force, self.config.mihomo_stop_grace_period)
            .await;
        let mut rt = self.runtime.lock().await;
        if !stop_owner.matches(&rt) {
            return None;
        }
        rt.owned_stop = None;
        let crash = match result {
            Ok(StopOutcome::TerminatedByService | StopOutcome::NotRunning) => {
                finish_stop_locked(&mut rt, state_path);
                None
            }
            Ok(
                outcome @ (StopOutcome::AlreadyExited(_)
                | StopOutcome::ForceKilledUnconfirmedOrigin),
            ) => {
                // This is the sole consumer of the stop result. The child exit
                // is confirmed, but a stop signal did not prove its origin.
                let status = rt
                    .running
                    .as_mut()
                    .and_then(|running| running.try_check_exited().ok().flatten());
                let exit = record_mihomo_exit_locked(
                    &mut rt,
                    state_path,
                    owner.generation,
                    status,
                    Some(outcome),
                );
                if managed_apps_exit_confirmed {
                    None
                } else {
                    claim_crash_fallback_locked(&mut rt, exit)
                }
            }
            Err(_) => None,
        };
        Some((rt, result, crash))
    }

    /// `tunnel.stop` (SPEC Section 3.2): immediately revoke Ready, terminate mihomo with confirmed exit,
    /// release TUN, clear state file & locks/secrets, and flush OS DNS cache (P0-2, Review P1-#2).
    pub async fn tunnel_stop(
        &self,
        params: TunnelStopParams,
    ) -> Result<TunnelStopResult, ServiceError> {
        self.tunnel_stop_with_session(params, None).await
    }

    async fn tunnel_stop_with_session(
        &self,
        params: TunnelStopParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<TunnelStopResult, ServiceError> {
        Self::check_session_revocation(session)?;
        // Signal in-progress TUN confirmation before waiting for its operation lock.
        self.tun_cancel.send_modify(|signal| {
            signal.revision = signal.revision.wrapping_add(1);
            signal.force_stop = params.force;
        });
        let _op_guard = self.operation_lock.lock().await;
        Self::check_session_revocation(session)?;
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let reason = if params.force {
            "force_stop"
        } else {
            "user_stop"
        };
        let (logger, pid, result) = {
            let mut rt = self.runtime.lock().await;
            let logger = rt.logger();
            let pid = rt.pid();
            let prior_lock = KillSwitchSnapshot::capture(&rt);
            let mut result = stop_running_locked(
                &mut rt,
                params.force,
                self.config.mihomo_stop_grace_period,
                &state_path,
            )
            .await;
            if let Err(ref err) = result {
                rt.last_error = Some(format!(
                    "停止受管 mihomo 内核未确认（子进程可能仍在运行，stop_unconfirmed=true）：{err}"
                ));
            } else if rt.orphan_unconfirmed {
                match reclaim_orphaned_mihomo_state(&state_path, &self.config.mihomo_bin) {
                    Ok(_) => rt.orphan_unconfirmed = false,
                    Err(err) => {
                        rt.state = ServiceState::Alert;
                        rt.last_error = Some(format!(
                            "孤儿 mihomo 进程退出仍未确认（orphan_unconfirmed=true，已保留 mihomo.state.json）：{err}"
                        ));
                        result = Err(err);
                    }
                }
            }
            if result.is_err() {
                logger.tunnel_stopped(reason, pid, &result, true, None);
            }
            let outcome = result?;
            reset_stopped_state(&mut rt);
            if let Some(previous) = prior_lock {
                previous.cleared(&rt, reason);
            }
            (logger, pid, Ok(outcome))
        };

        // Preserve the explicit stop DNS flush and log only its boolean result.
        let dns_flush_ok = self.flush_stop_dns().await;
        logger.tunnel_stopped(reason, pid, &result, false, Some(dns_flush_ok));

        Ok(TunnelStopResult {
            ok: true,
            state: ServiceState::Stopped,
        })
    }

    /// Bounded daemon-shutdown stop called by `main.rs` after IPC server teardown (R3-11, P1-03):
    /// waits up to 3s for `operation_lock` and up to 3s for `runtime` lock in BOTH normal and
    /// contended paths so daemon exit can NEVER hang indefinitely or leave an orphaned `mihomo`.
    pub async fn force_shutdown_stop(&self) -> Result<(), ServiceError> {
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let op_guard =
            tokio::time::timeout(Duration::from_secs(3), self.operation_lock.lock()).await;
        let force = op_guard.is_err();
        let (logger, pid, result) = {
            let mut rt = tokio::time::timeout(Duration::from_secs(3), self.runtime.lock())
                .await
                .map_err(|_| {
                    ServiceError::MihomoOperation(
                        "timed out acquiring runtime lock during daemon shutdown".into(),
                    )
                })?;
            let pid = rt.pid();
            let prior_lock = KillSwitchSnapshot::capture(&rt);
            let grace = if force {
                Duration::from_secs(2)
            } else {
                self.config.mihomo_stop_grace_period
            };
            let mut result = stop_running_locked(&mut rt, force, grace, &state_path).await;
            if result.is_ok() && rt.orphan_unconfirmed {
                rt.state = ServiceState::Alert;
                result = Err(ServiceError::MihomoOperation(
                    "startup orphan mihomo process exit remains unconfirmed during shutdown; preserving state file fail-closed".into(),
                ));
            }
            if result.is_ok() {
                reset_stopped_state(&mut rt);
                if let Some(previous) = prior_lock {
                    previous.cleared(&rt, "shutdown");
                }
            }
            (rt.logger(), pid, result)
        };
        // Explicit stop owns DNS flushing. Shutdown preserves its bounded cleanup budget.
        logger.tunnel_stopped("shutdown", pid, &result, result.is_err(), None);
        result.map(|_| ())
    }

    async fn flush_stop_dns(&self) -> bool {
        let env_ops = Arc::clone(&self.env_ops);
        match tokio::task::spawn_blocking(move || env_ops.flush_dns_cache()).await {
            Ok(Ok(())) => true,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "DNS cache flush after managed tunnel stop reported warning");
                false
            }
            Err(_) => {
                tracing::warn!("DNS cache flush task panicked after managed tunnel stop");
                false
            }
        }
    }

    /// `subscription.apply` (SPEC Section 3.2): pre-fetch remote providers -> compile -> `-t` validate ->
    /// hot-reload running mihomo with full indeterminate-commit recovery & desync fault-lock (F-7, R-04).
    pub async fn subscription_apply(
        &self,
        params: SubscriptionApplyParams,
    ) -> Result<SubscriptionApplyResult, ServiceError> {
        self.subscription_apply_with_session(params, None).await
    }

    /// P0-B secondary transaction checkpoint for `subscription.apply`: verifies neither Kill-Switch,
    /// desync lock, unconfirmed stop/orphan, nor a session generation change occurred since entry.
    async fn ensure_apply_still_permitted(
        &self,
        expected_gen: u64,
        session: Option<&RpcSessionContext>,
    ) -> Result<(), ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let rt = self.runtime.lock().await;
        Self::check_apply_state(&rt, expected_gen)
    }

    fn check_apply_state(rt: &RuntimeState, expected_gen: u64) -> Result<(), ServiceError> {
        if rt.killswitch_active
            || rt.config_desync_locked
            || rt.stop_unconfirmed
            || rt.orphan_unconfirmed
        {
            return Err(ServiceError::ConflictDetected(
                "服务已触发 Kill-Switch 或处于停止/配置不一致锁定状态（Alert），中止订阅热重载以防止覆盖安全配置"
                    .into(),
            ));
        }
        if rt.session_generation != expected_gen {
            return Err(ServiceError::ConflictDetected(
                "隧道会话代次已变更，中止过期的订阅热重载请求".into(),
            ));
        }
        Ok(())
    }

    fn begin_hot_reload_verification_locked(
        &self,
        rt: &mut RuntimeState,
        expected_gen: u64,
        reason: &str,
    ) -> Result<u64, ServiceError> {
        Self::check_apply_state(rt, expected_gen)?;
        revoke_tun_proof(rt, reason);
        // Retire probes from the previous config even though the PID is
        // unchanged. Install the new crash watcher before releasing the lock.
        rt.session_generation = rt.session_generation.wrapping_add(1);
        self.spawn_patrol_task_locked(rt, rt.session_generation);
        Ok(rt.session_generation)
    }

    async fn verify_hot_reload(
        &self,
        teamkey: &TeamKey,
        uplink: Option<&MacosUplink>,
        mut session: Option<RpcSessionContext>,
        revision: u64,
    ) -> Result<ProbeRoundOutcome, String> {
        let mut signal = self.tun_cancel.subscribe();
        let check = async {
            let pid = verify_reloaded_tun(
                &self.runtime,
                &self.env_ops,
                self.config.legacy_singbox_port,
                uplink,
            )
            .await?;
            let expected_ip = teamkey
                .constraints
                .expected_exit_ip
                .parse()
                .map_err(|_| "活动团队凭证出口地址无效".to_owned())?;
            let logger = self.runtime.lock().await.logger();
            let started = Instant::now();
            let outcome = self
                .probe_runner
                .run_round(&teamkey.constraints.probe_urls, expected_ip)
                .await;
            let decision = ProbeTracker::new(1).record_outcome(&outcome);
            logger.exit_probe(
                ("hot_reload", None),
                pid,
                &outcome,
                expected_ip,
                probe_decision_label(&decision),
                started.elapsed(),
            );
            match decision {
                ProbeDecision::Healthy => {}
                ProbeDecision::Alert(detail) | ProbeDecision::DegradedWarning(detail) => {
                    return Err(format!("订阅热重载后未取得新出口探针证明：{detail}"));
                }
            }
            if uplink.is_some()
                && probe_macos_uplink(&self.env_ops, teamkey)
                    .await
                    .map_err(|err| format!("订阅热重载后无法再验证物理上联：{err}"))?
                    .as_ref()
                    != uplink
            {
                return Err("订阅热重载验证期间物理上联再次变化".into());
            }
            Ok(outcome)
        };
        tokio::select! {
            biased;
            reason = wait_for_tun_cancellation(&mut signal, revision, &mut session) => Err(reason.into()),
            result = check => result,
        }
    }

    async fn subscription_apply_with_session(
        &self,
        params: SubscriptionApplyParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<SubscriptionApplyResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let _op_guard = self.operation_lock.lock().await;
        let cancellation_revision = self.tun_cancel.borrow().revision;
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        if params.personal_yaml.len() > MAX_PERSONAL_YAML_BYTES {
            return Err(ServiceError::InvalidParams(
                "personal_yaml exceeds maximum allowed size".into(),
            ));
        }

        let personal_yaml_zero = Zeroizing::new(params.personal_yaml);

        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (crash_handle, precheck_res) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            // P1-B + P1-C + P0-B: Reject immediately when stop/orphan exit is unconfirmed OR
            // desync/Kill-Switch is latched!
            let res = if rt.stop_unconfirmed || rt.orphan_unconfirmed {
                Err(ServiceError::ConflictDetected(
                    "受管 mihomo 进程停止或启动孤儿恢复尚未确认（stop_unconfirmed/orphan_unconfirmed），禁止执行订阅热重载；请先调用 tunnel.stop 确认内核退出"
                        .into(),
                ))
            } else if rt.config_desync_locked || rt.killswitch_active {
                Err(ServiceError::ConflictDetected(
                    "服务处于配置一致性故障或 Kill-Switch 锁定状态（Alert），请先调用 tunnel.stop 重置后再重新启动"
                        .into(),
                ))
            } else {
                match rt.active_teamkey.clone() {
                    Some(tk) => {
                        let ctrl = rt.running.as_ref().map(|r| {
                            (
                                r.controller_port(),
                                r.controller_secret_clone(),
                                r.controller().clone(),
                                r.pid(),
                            )
                        });
                        Ok((tk, ctrl, rt.session_generation))
                    }
                    None => Err(ServiceError::NoActiveTeamKey),
                }
            };
            (handle, res)
        };
        // P0-D: Even if this RPC returns an immediate conflict error after reaping a crashed mihomo,
        // the detached crash-fallback terminator task was already spawned inside the lock; await it
        // here for deterministic completion before returning the error.
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }
        let (teamkey, controller_info, expected_gen) = precheck_res?;

        // 1. Expand remote HTTP providers through constrained fetcher.
        let expanded = self
            .fetcher
            .expand_personal_subscription(personal_yaml_zero.as_str())
            .await?;
        let mut warnings = expanded.warnings;

        // R3-04 + P0-B: Revocation & Kill-Switch checkpoint after remote provider fetch, BEFORE compiling/writing disk.
        self.ensure_apply_still_permitted(expected_gen, session)
            .await?;

        let mut protection = None;
        let mut ordinary_put = OrdinaryPut::Settled;
        let mut failure_reason = String::from("订阅热重载在证明恢复前中止");
        let result = async {
            let (port, secret, controller) = match controller_info {
                Some((port, secret, controller, pid)) => {
                    (port, secret, Some((controller, ReloadOwner { generation: expected_gen, pid })))
                }
                None => (allocate_random_loopback_port()?, generate_controller_secret()?, None),
            };

            let mut uplink_changed = false;
            let mut uplink = None;
            if let Some((_, owner)) = &controller {
                let detected = match probe_macos_uplink(&self.env_ops, &teamkey).await {
                    Ok(detected) => detected,
                    Err(err) => {
                        protection = Some(*owner);
                        failure_reason = format!("订阅热重载无法验证物理上联：{err}");
                        return Err(err);
                    }
                };
                let mut rt = self.runtime.lock().await;
                if !owner.matches(&rt) {
                    return Err(ServiceError::ConflictDetected("受管内核已变更".into()));
                }
                uplink_changed = detected != rt.macos_uplink;
                if uplink_changed {
                    protection = Some(*owner);
                    let generation = self.begin_hot_reload_verification_locked(
                        &mut rt, owner.generation,
                        "订阅热重载发现物理上联变化，正在重新确认双栈路由和出口",
                    )?;
                    protection = Some(ReloadOwner { generation, ..*owner });
                }
                uplink = detected;
            }

            failure_reason = "物理上联切换后编译或完整性校验失败，旧证明已撤销".into();
            let opts = CompileOptions {
                controller_port: port,
                controller_secret: secret.as_str().to_string(),
                log_level: None,
                macos_uplink: uplink.as_ref().map(|uplink| uplink.interface().to_owned()),
                allow_documentation_ips: self.config.allow_documentation_ips_in_compiler,
            };
            let compiled = (|| {
                let report = compile_runtime_config(&teamkey, Some(expanded.yaml.as_str()), &opts)?;
                verify_integrity_manifest(&self.config.mihomo_bin, &self.config.data_dir, &self.config.integrity)?;
                Ok::<_, ServiceError>(report)
            })();
            if controller.is_none() {
                Self::check_apply_cancellation(*self.tun_cancel.borrow(), cancellation_revision)?;
            }
            let report = compiled?;
            warnings.extend(report.warnings.clone());

            let mut rolled_back = None;
            let mut fresh_probe = None;
            let mut offline_stage = None;
            if let Some((controller, original)) = controller {
                failure_reason = "订阅热重载的权限、会话或取消检查失败".into();
                let owner = protection.unwrap_or(original);
                self.check_reload_permitted(owner, session, cancellation_revision).await?;

                let previous = read_protected_snapshot(&self.config.runtime_yaml_path)
                    .inspect_err(|_| {
                        failure_reason = "热重载前无法读取上一版本 runtime.yaml 快照".into();
                    });
                let previous = match previous {
                    Ok(previous) => previous,
                    Err(err) => {
                        // Before an unchanged-uplink write, preserve the existing
                        // snapshot fault lock. No PUT or proof transition has started.
                        if protection.is_none() {
                            let mut rt = self.runtime.lock().await;
                            if original.matches(&rt) {
                                rt.config_desync_locked = true;
                                rt.state = ServiceState::Alert;
                                rt.last_error = Some(failure_reason.clone());
                            }
                        }
                        return Err(err);
                    }
                };

                self.check_reload_permitted(owner, session, cancellation_revision).await?;
                failure_reason = "订阅热重载校验或写入 runtime.yaml 失败".into();
                if let Err(err) = self.validate_and_atomic_write_async(report.runtime_yaml.clone()).await {
                    // An unchanged, still-protected snapshot has never reached the
                    // controller. Any other write outcome needs the owned failure path.
                    let disk_unchanged = read_protected_snapshot(&self.config.runtime_yaml_path)
                        .is_ok_and(|current| current.as_slice() == previous.as_slice());
                    if !disk_unchanged && protection.is_none() {
                        protection = Some(original);
                    }
                    return Err(err);
                }

                let owner = if let Some(owner) = protection {
                    owner
                } else {
                    let mut rt = self.runtime.lock().await;
                    // Patrol may latch Kill-Switch while validation runs. In that case
                    // its pending protection owns the next controller operation.
                    let generation = self.begin_hot_reload_verification_locked(
                        &mut rt, original.generation, "订阅热重载进行中，双栈路由和出口待重验",
                    )?;
                    let owner = ReloadOwner { generation, ..original };
                    protection = Some(owner);
                    owner
                };
                failure_reason = "订阅热重载写盘后会话、代次或取消检查失败".into();
                self.check_reload_permitted(owner, session, cancellation_revision).await?;
                failure_reason = "订阅热重载前无法重新验证物理上联".into();
                recheck_scoped_uplink(&self.env_ops, &teamkey, uplink.as_ref()).await?;
                self.check_reload_permitted(owner, session, cancellation_revision).await?;

                failure_reason = "mihomo 热重载 PUT 失败，无法确认当前内核配置".into();
                if let Err(reload_err) = self.reload_controller(&controller, session, cancellation_revision, &mut ordinary_put).await {
                    if uplink_changed {
                        // Old config binds the invalidated uplink; it is not a recovery candidate.
                        return Err(reload_err);
                    }
                    // A revoked session or a different generation cannot restore disk or issue PUT.
                    self.check_reload_permitted(owner, session, cancellation_revision).await?;
                    failure_reason = "mihomo 热重载失败且上一版本 runtime.yaml 回滚写盘失败".into();
                    if let Err(err) = atomic_write_protected_file(&self.config.runtime_yaml_path, previous.as_slice()) {
                        return Err(ServiceError::MihomoOperation(format!(
                            "{reload_err}; rollback of previous runtime.yaml failed: {err}"
                        )));
                    }
                    // Only a synchronous rejection admits controller rollback. An
                    // unacknowledged PUT may still be applying on the old child.
                    if !reload_err.to_string().contains("mihomo hot-reload rejected with HTTP ") {
                        failure_reason = "mihomo 热重载发生超时或连接中断，无法确认 PUT 是否生效".into();
                        return Err(reload_err);
                    }
                    failure_reason = "上一版本明确回滚前会话、代次或取消检查失败".into();
                    self.check_reload_permitted(owner, session, cancellation_revision).await?;
                    failure_reason = "mihomo 热重载失败且重新加载回滚配置未确认".into();
                    self.reload_controller(&controller, session, cancellation_revision, &mut ordinary_put).await.map_err(|err| {
                        ServiceError::MihomoOperation(format!("{reload_err}; rollback recovery reload failed: {err}"))
                    })?;
                    rolled_back = Some(reload_err);
                }

                failure_reason = "订阅热重载后会话、代次或取消检查失败".into();
                self.check_reload_permitted(owner, session, cancellation_revision).await?;
                fresh_probe = Some(self.verify_hot_reload(
                    &teamkey, uplink.as_ref(), session.cloned(), cancellation_revision,
                ).await.map_err(|reason| {
                    failure_reason = reason.clone();
                    ServiceError::MihomoOperation(reason)
                })?);
            } else {
                self.ensure_apply_still_permitted(expected_gen, session).await?;
                Self::check_apply_cancellation(*self.tun_cancel.borrow(), cancellation_revision)?;
                let mihomo = self.config.mihomo_bin.clone();
                let data = self.config.data_dir.clone();
                let target = self.config.runtime_yaml_path.clone();
                let yaml = report.runtime_yaml.clone();
                let validated = tokio::task::spawn_blocking(move || {
                    stage_runtime_config(&mihomo, &data, &target, &yaml)
                }).await;
                Self::check_apply_cancellation(*self.tun_cancel.borrow(), cancellation_revision)?;
                offline_stage = Some(validated
                    .map_err(|_| ServiceError::Internal("mihomo validation worker task panicked".into()))?
                    .map_err(ServiceError::ConfigCompile)?);
                warnings.push("隧道当前未运行，已通过 mihomo -t 配置校验并缓存个人订阅，将在下次启动专线时生效".into());
            }

            failure_reason = "订阅热重载完成前会话或内核失效，未提交验证证明".into();
            let mut rt = self.runtime.lock().await;
            if let (Some(owner), Some(outcome)) = (protection, fresh_probe) {
                self.check_reload_state(&rt, owner, session, cancellation_revision)?;
                verify_reload_child_alive(&mut rt).map_err(ServiceError::MihomoOperation)?;
                rt.probe_tracker.reset();
                rt.probe_tracker.record_outcome(&outcome);
                rt.macos_uplink = uplink;
                rt.tun_interface_confirmed = true;
                rt.exit_probe_generation = owner.generation;
                rt.state = ServiceState::Ready;
                rt.last_error = None;
                protection = None;
                if let Some(reload_err) = rolled_back {
                    return Err(reload_err);
                }
                rt.personal_yaml = Some(personal_yaml_zero);
            } else {
                // Hold the two watch read guards across the synchronous rename
                // and memory commit, so stop/shutdown or an epoch change cannot
                // land between the final checks and either publication.
                let cancellation = self.tun_cancel.borrow();
                let live_session = session.map(|ctx| ctx.session_rx.borrow());
                if live_session.as_deref().zip(session).is_some_and(|(state, ctx)| {
                    state.epoch != ctx.conn_epoch
                }) {
                    return Err(ServiceError::UnauthorizedPeer(
                        "IPC session revoked during offline subscription apply".into(),
                    ));
                }
                Self::check_apply_state(&rt, expected_gen)?;
                let stage = offline_stage.ok_or_else(|| {
                    ServiceError::Internal("missing staged offline runtime configuration".into())
                })?;
                Self::publish_offline_subscription(
                    *cancellation, cancellation_revision, stage,
                    &mut rt.personal_yaml, personal_yaml_zero,
                )?;
            }
            Ok(SubscriptionApplyResult {
                ok: true,
                stripped_claude_rules_count: report.stripped_claude_rules_count,
                warnings,
            })
        }.await;

        if result.is_err() {
            if let Some(owner) = protection {
                let _ = self
                    .protect_owned_forwarder(
                        owner,
                        ("hot_reload_failed", &failure_reason),
                        ordinary_put,
                        None,
                        session,
                    )
                    .await;
            }
        }
        result
    }

    async fn reload_controller(
        &self,
        controller: &MihomoControllerClient,
        session: Option<&RpcSessionContext>,
        revision: u64,
        ordinary_put: &mut OrdinaryPut,
    ) -> Result<(), ServiceError> {
        let mut signal = self.tun_cancel.subscribe();
        let mut session = session.cloned();
        Self::check_session_revocation(session.as_ref())?;
        Self::check_apply_cancellation(*signal.borrow(), revision)?;
        let controller = controller.clone();
        let path = self.config.runtime_yaml_path.clone();
        let request_session = session.clone();
        let request_signal = signal.clone();
        let mut task = tokio::spawn(async move {
            controller
                .reload_config_tracked(&path, || {
                    Self::check_session_revocation(request_session.as_ref())?;
                    Self::check_apply_cancellation(*request_signal.borrow(), revision)
                })
                .await
        });
        tokio::select! {
            biased;
            reason = wait_for_tun_cancellation(&mut signal, revision, &mut session) => {
                // The ordinary request can still be running on the controller.
                // Its owner must drain it before claiming same-kernel REJECT.
                *ordinary_put = OrdinaryPut::Pending(task);
                Self::check_session_revocation(session.as_ref())?;
                Err(ServiceError::ConflictDetected(reason.into()))
            }
            result = &mut task => {
                let Ok(completion) = result else {
                    *ordinary_put = OrdinaryPut::Uncertain;
                    return Err(ServiceError::MihomoOperation("controller config reload task failed".into()));
                };
                *ordinary_put = if completion.proves_order() {
                    OrdinaryPut::Settled
                } else {
                    OrdinaryPut::Uncertain
                };
                completion.into_result()
            }
        }
    }

    fn check_apply_cancellation(
        signal: TunCancellation,
        revision: u64,
    ) -> Result<(), ServiceError> {
        if signal.shutting_down {
            return Err(ServiceError::ConflictDetected(
                "guard-service is shutting down; subscription apply cancelled".into(),
            ));
        }
        if signal.revision != revision {
            return Err(ServiceError::ConflictDetected(
                "subscription apply cancelled by tunnel.stop".into(),
            ));
        }
        Ok(())
    }

    fn publish_offline_subscription(
        cancellation: TunCancellation,
        revision: u64,
        stage: StagedRuntimeConfig,
        cached: &mut Option<Zeroizing<String>>,
        personal: Zeroizing<String>,
    ) -> Result<(), ServiceError> {
        Self::check_apply_cancellation(cancellation, revision)?;
        stage.commit()?;
        *cached = Some(personal);
        Ok(())
    }

    fn check_reload_state(
        &self,
        rt: &RuntimeState,
        owner: ReloadOwner,
        session: Option<&RpcSessionContext>,
        cancellation_revision: u64,
    ) -> Result<(), ServiceError> {
        Self::check_session_revocation(session)?;
        Self::check_apply_state(rt, owner.generation)?;
        if !owner.matches(rt) {
            return Err(ServiceError::ConflictDetected(
                "订阅热重载的受管内核已变更".into(),
            ));
        }
        Self::check_apply_cancellation(*self.tun_cancel.borrow(), cancellation_revision)
    }

    async fn check_reload_permitted(
        &self,
        owner: ReloadOwner,
        session: Option<&RpcSessionContext>,
        cancellation_revision: u64,
    ) -> Result<(), ServiceError> {
        let rt = self.runtime.lock().await;
        self.check_reload_state(&rt, owner, session, cancellation_revision)
    }

    /// N-06 + P0-B: FIRST latch `config_desync_locked = true`, `killswitch_active = true`, and
    /// `ServiceState::Alert`, THEN confirm `ManagedProcessTerminator::terminate_managed_claude_apps()`
    /// **BEFORE** tearing down the old TUN via `stop_running_locked(force=true)`!
    ///
    /// - If `ManagedProcessTerminator` returns `Ok` (managed apps confirmed exited): force-stops
    ///   the old kernel and affirmatively confirms its OS exit so no indeterminate `PUT /configs`
    ///   tail work survives, with zero exposure window.
    /// - If `ManagedProcessTerminator` returns `Err` (managed apps may still be alive): **NEVER**
    ///   actively call `stop_running_locked` to tear down a still-running old TUN! Writes
    ///   Kill-Switch `runtime.yaml` and makes a best-effort in-place `PUT /configs` +
    ///   `DELETE /connections` on the existing kernel, locks `Alert + config_desync_locked +
    ///   killswitch_active`, records explicit diagnostics in `last_error`, and attaches a 200ms
    ///   background crash-watcher for the preserved PID (reaping only if the old kernel crashes on
    ///   its own).
    async fn protect_owned_forwarder(
        &self,
        owner: ReloadOwner,
        (trigger_kind, reason): (&'static str, &str),
        ordinary_put: OrdinaryPut,
        stop_reason: Option<&'static str>,
        session: Option<&RpcSessionContext>,
    ) -> Result<(), ServiceError> {
        let log = KillSwitchLog::new(trigger_kind, Some(owner.pid));
        let state_path = mihomo_state_file_path(&self.config.data_dir);

        // Step 1: Latch Alert + config_desync_locked (+ killswitch_active if TUN active or already latched)
        // and snapshot controller info BEFORE releasing `runtime` lock.
        let (active_tk, old_ctrl_info) = {
            let mut rt = self.runtime.lock().await;
            if !owner.matches(&rt) {
                return Ok(());
            }
            rt.config_desync_locked = true;
            rt.killswitch_active = true;
            revoke_tun_proof(&mut rt, reason);
            spawn_killswitch_crash_watcher_locked(
                &mut rt,
                Arc::clone(&self.runtime),
                Arc::clone(&self.process_terminator),
                state_path.clone(),
                owner.generation,
            );
            let ctrl_info = rt.running.as_ref().map(|r| {
                (
                    r.controller().clone(),
                    r.controller_port(),
                    r.controller_secret_clone(),
                )
            });
            (rt.active_teamkey.clone(), ctrl_info)
        };

        // Step 2 (r4/r5 P0-B): Confirm termination of managed Claude Desktop / isolated Chrome apps
        // STRICTLY BEFORE calling `stop_running_locked(force=true)` to tear down old TUN!
        let mut pre_stop_notes = String::new();
        let term = Arc::clone(&self.process_terminator);
        let term_res =
            tokio::task::spawn_blocking(move || term.terminate_managed_claude_apps()).await;
        let terminated_count = match term_res {
            Ok(Ok(pids)) => {
                pre_stop_notes.push_str(&format!(
                    "；撤旧 TUN 前已确认终止受管 Claude/隔离 Chrome 进程：{pids:?}"
                ));
                Some(pids.len())
            }
            Ok(Err(err)) => {
                pre_stop_notes.push_str(&format!(
                    "；撤旧 TUN 前终止受管 Claude 进程失败（未确认受管应用阻断）：{err}"
                ));
                None
            }
            Err(_) => {
                pre_stop_notes
                    .push_str("；撤旧 TUN 前终止受管 Claude 进程任务异常（未确认受管应用阻断）");
                None
            }
        };

        // r5 P0-B: When managed-app termination is NOT confirmed (`!term_ok`) while an old
        // TUN kernel was running, NEVER actively call `stop_running_locked` to tear down a
        // still-alive old TUN! Make a best-effort in-place Kill-Switch `PUT /configs` +
        // `DELETE /connections`, lock Alert + config_desync_locked + killswitch_active, and
        // attach a 200ms crash watcher to the preserved PID (only reaping if it died itself).
        if terminated_count.is_none() {
            let prior_put_ordered = ordinary_put.precedes_reject().await;
            if !owner.matches(&*self.runtime.lock().await) {
                return Ok(());
            }
            if !prior_put_ordered {
                pre_stop_notes.push_str(
                    "；在途普通 PUT 尚未确认完成，无法证明原地 REJECT 不会被覆写（保护未确认）",
                );
            }
            if let (Some(tk), Some((old_ctrl, old_port, old_secret))) =
                (active_tk.as_ref(), old_ctrl_info.as_ref())
            {
                match reload_inplace_killswitch(
                    &self.config,
                    &self.env_ops,
                    &self.runtime,
                    tk,
                    owner,
                    prior_put_ordered,
                    (old_ctrl, *old_port, old_secret.as_str()),
                )
                .await
                {
                    Ok(uplink) => {
                        let mut rt = self.runtime.lock().await;
                        if !owner.matches(&rt) {
                            return Ok(());
                        }
                        rt.macos_uplink = uplink;
                        rt.tun_interface_confirmed = true;
                        pre_stop_notes.push_str(
                            "；已对存活旧内核原地下发 Kill-Switch REJECT 配置并切断既有连接，已重验双栈路由",
                        );
                    }
                    Err(err) => pre_stop_notes
                        .push_str(&format!("；原地 Kill-Switch 失败（保护未确认）：{err}")),
                }
            }

            let preserved_gen = {
                let mut rt = self.runtime.lock().await;
                if !owner.matches(&rt) {
                    return Ok(());
                }
                // r6 P0-B: Advance session_generation & cancel old patrol BEFORE reaping so
                // any crash fallback dispatched inside this lock captures the exact final
                // `session_generation` without invalidation!
                rt.session_generation = rt.session_generation.wrapping_add(1);
                if let Some(cancel) = rt.patrol_cancel.take() {
                    let _ = cancel.send(true);
                }
                rt.config_desync_locked = true;
                rt.killswitch_active = true;
                rt.state = ServiceState::Alert;
                rt.crash_fallback_dispatched = false;

                let crash_handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                    &mut rt,
                    &state_path,
                    &self.runtime,
                    &self.process_terminator,
                );
                if let Some(old_pid) = rt.running.as_ref().map(|r| r.pid()) {
                    rt.last_error = Some(format!(
                        "{reason}{pre_stop_notes}（受管应用退出未确认，严禁主动撤掉存活旧 TUN pid={old_pid}；已锁死 config_desync_locked + killswitch_active + Alert 并挂接 200ms 后台崩溃监视，需排查受管应用后显式 tunnel.stop / 重新 tunnel.start）"
                    ));
                    log.engaged(&rt, "inplace_reject", None);
                    Some(rt.session_generation)
                } else {
                    rt.tun_up = false;
                    rt.tun_interface_confirmed = false;
                    rt.last_error = Some(format!(
                        "{reason}{pre_stop_notes}（旧内核已自行退出，受管应用退出未确认；已锁死 config_desync_locked + killswitch_active + Alert 并派发崩溃回退重试终止受管应用）"
                    ));
                    if crash_handle.is_none() {
                        rt.crash_fallback_dispatched = true;
                        let crash_gen = rt.session_generation;
                        let rt_clone = Arc::clone(&self.runtime);
                        let term_clone = Arc::clone(&self.process_terminator);
                        tokio::spawn(async move {
                            run_crash_killswitch_fallback_inner(
                                rt_clone,
                                term_clone,
                                crash_gen,
                                log.old_pid,
                                None,
                            )
                            .await;
                        });
                    }
                    log.engaged(&rt, "lock_only", None);
                    None
                }
            };

            if let Some(ks_gen) = preserved_gen {
                spawn_killswitch_crash_watcher(
                    Arc::clone(&self.runtime),
                    Arc::clone(&self.process_terminator),
                    state_path,
                    ks_gen,
                )
                .await;
            }
            return Ok(());
        }
        // Termination has been confirmed. Recheck ownership before stopping
        // the old child, including any indeterminate controller work.
        let Some((mut rt, res, _)) = self
            .stop_owned_running(owner, true, &state_path, true)
            .await
        else {
            return Ok(());
        };
        if res.is_err() {
            let generation = rt.session_generation;
            spawn_killswitch_crash_watcher_locked(
                &mut rt,
                Arc::clone(&self.runtime),
                Arc::clone(&self.process_terminator),
                state_path,
                generation,
            );
        }
        rt.last_error = Some(match &res {
            Ok(StopOutcome::TerminatedByService | StopOutcome::NotRunning) => {
                format!("{reason}{pre_stop_notes}（已确认停止受管内核）")
            }
            Ok(StopOutcome::AlreadyExited(_) | StopOutcome::ForceKilledUnconfirmedOrigin) => {
                format!("{reason}{pre_stop_notes}（受管内核已退出，退出来源未确认）")
            }
            Err(err) => format!("{reason}{pre_stop_notes}；停止受管内核未确认：{err}"),
        });
        log.engaged(
            &rt,
            application_lock_mode(terminated_count),
            terminated_count,
        );
        if let Some(reason) = stop_reason.or_else(|| self.interrupted_stop_reason(session)) {
            rt.logger()
                .tunnel_stopped(reason, Some(owner.pid), &res, rt.stop_unconfirmed, None);
        }
        res.map(|_| ())
    }

    fn interrupted_stop_reason(&self, session: Option<&RpcSessionContext>) -> Option<&'static str> {
        if Self::check_session_revocation(session).is_err() {
            Some("session_revoked")
        } else if self.is_shutting_down() {
            Some("shutdown")
        } else {
            None
        }
    }

    /// `proxies.list` (SPEC Section 3.2): query local mihomo controller with server-side hard filtering.
    pub async fn proxies_list(&self) -> Result<ProxiesListResult, ServiceError> {
        let controller = self.active_controller().await?;
        controller.list_filtered_proxies().await
    }

    /// `proxies.select` (SPEC Section 3.2): switch personal group member; rejects `TEAM-CLAUDE-EXIT` & built-ins.
    pub async fn proxies_select(
        &self,
        params: ProxiesSelectParams,
    ) -> Result<OkResult, ServiceError> {
        self.proxies_select_with_session(params, None).await
    }

    async fn proxies_select_with_session(
        &self,
        params: ProxiesSelectParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<OkResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        // P1-B: Hold `operation_lock` across gate verification, controller acquisition, and
        // `select_proxy` submission (strict lock order: `operation_lock` -> brief `runtime` lock)
        // so `tunnel.stop` / Kill-Switch cannot interleave between the gate check and the HTTP call!
        let _op_guard = self.operation_lock.lock().await;
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (crash_handle, ctrl_res) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            let res = if rt.stop_unconfirmed || rt.orphan_unconfirmed || rt.killswitch_active {
                Err(ServiceError::ConflictDetected(
                    "服务处于 Kill-Switch 或未确认停止/孤儿恢复锁定状态，禁止切换代理节点".into(),
                ))
            } else {
                rt.running
                    .as_ref()
                    .map(|r| r.controller().clone())
                    .ok_or_else(|| {
                        ServiceError::MihomoOperation(
                            "mihomo tunnel is not currently running".into(),
                        )
                    })
            };
            (handle, res)
        };
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }
        let controller = ctrl_res?;
        Self::check_session_revocation(session)?;
        controller
            .select_proxy(&params.group, &params.proxy)
            .await?;
        Ok(OkResult { ok: true })
    }

    /// `env.inspect` (SPEC Section 3.2).
    ///
    /// R3-11: Offloads blocking OS inspection commands to `spawn_blocking`.
    pub async fn env_inspect(&self) -> EnvInspectResult {
        self.environment_snapshot(false).await
    }

    async fn environment_snapshot(&self, observe_only: bool) -> EnvInspectResult {
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (managed_pid, crash_handle) = {
            let mut rt = self.runtime.lock().await;
            let handle = if observe_only {
                None
            } else {
                reap_crashed_mihomo_and_dispatch_fallback_locked(
                    &mut rt,
                    &state_path,
                    &self.runtime,
                    &self.process_terminator,
                )
            };
            (rt.running.as_ref().map(RunningMihomo::pid), handle)
        };
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }
        let shell_profiles = self.config.effective_shell_profile_paths();
        let env_ops = Arc::clone(&self.env_ops);
        let legacy_port = self.config.legacy_singbox_port;
        tokio::task::spawn_blocking(move || {
            env_ops.inspect(managed_pid, legacy_port, &shell_profiles)
        })
        .await
        .unwrap_or_else(|_| EnvInspectResult {
            system_proxy_enabled: false,
            system_proxy_state: DetectionState::Unknown,
            conflict_detection_state: DetectionState::Unknown,
            conflict_processes: Vec::new(),
            tun_interfaces: Vec::new(),
            legacy_rollout_findings: Vec::new(),
        })
    }

    /// `env.disable_system_proxy` (SPEC Section 3.2).
    pub async fn env_disable_system_proxy(&self) -> Result<OkResult, ServiceError> {
        self.env_disable_system_proxy_with_session(None).await
    }

    async fn env_disable_system_proxy_with_session(
        &self,
        session: Option<&RpcSessionContext>,
    ) -> Result<OkResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let env_ops = Arc::clone(&self.env_ops);
        tokio::task::spawn_blocking(move || env_ops.disable_system_proxy())
            .await
            .map_err(|_| {
                ServiceError::Internal("disable system proxy worker task failed".into())
            })??;
        Ok(OkResult { ok: true })
    }

    /// `env.stop_legacy_singbox` (SPEC Section 3.2).
    ///
    /// N-08: Runs the blocking OS process-stop poll inside `spawn_blocking` so Tokio async
    /// worker threads and graceful shutdown timers are never stalled.
    pub async fn env_stop_legacy_singbox(&self) -> Result<StopLegacySingboxResult, ServiceError> {
        self.env_stop_legacy_singbox_with_session(None).await
    }

    async fn env_stop_legacy_singbox_with_session(
        &self,
        session: Option<&RpcSessionContext>,
    ) -> Result<StopLegacySingboxResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let env_ops = Arc::clone(&self.env_ops);
        let port = self.config.legacy_singbox_port;
        let stopped_pids = tokio::task::spawn_blocking(move || env_ops.stop_legacy_singbox(port))
            .await
            .map_err(|_| ServiceError::Internal("legacy sing-box stop task failed".into()))??;
        Ok(StopLegacySingboxResult {
            ok: true,
            stopped_pids,
        })
    }

    /// `diagnostics.bundle` (SPEC Section 3.2): strictly redacted diagnostic summary & checks.
    ///
    /// Guarantees ZERO leakage of UUID, relay server IP, Reality public_key, short_id,
    /// `controller_addr`, `controller_secret`, personal subscription URLs, or probe query tokens.
    pub async fn diagnostics_bundle(&self) -> DiagnosticsBundleResult {
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (
            state,
            tun_up,
            tun_interface_confirmed,
            killswitch_active,
            killswitch_network_blocking,
            exit_probe_generation,
            stop_unconfirmed,
            orphan_unconfirmed,
            mihomo_pid,
            teamkey_summary,
            has_personal_sub,
            probe_failures,
            last_observed_ip,
            last_probe_host,
            last_error,
            stderr_lines,
            tun_diagnostic,
            stderr_enqueue_drops,
            stderr_write_failures,
            stdout_counts,
            crash_handle,
        ) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            let stderr_snap = rt
                .running
                .as_ref()
                .map(RunningMihomo::stderr_snapshot)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| rt.last_mihomo_stderr.clone());
            (
                rt.state,
                rt.tun_up,
                rt.tun_interface_confirmed,
                rt.killswitch_active,
                rt.killswitch_network_blocking(),
                rt.exit_probe_generation,
                rt.stop_unconfirmed,
                rt.orphan_unconfirmed,
                rt.running.as_ref().map(RunningMihomo::pid),
                rt.active_teamkey.as_ref().map(TeamKey::redacted_summary),
                rt.personal_yaml.is_some(),
                rt.probe_tracker.consecutive_failures(),
                rt.probe_tracker.last_observed_ip(),
                rt.probe_tracker.last_probe_host().map(str::to_string),
                rt.last_error.clone(),
                stderr_snap,
                rt.last_tun_diagnostic.clone(),
                rt.tun_diagnostic_writer
                    .enqueue_drops
                    .load(Ordering::Relaxed),
                rt.tun_diagnostic_writer
                    .write_failures
                    .load(Ordering::Relaxed),
                rt.tun_lifecycle_writer.as_ref().map(|writer| {
                    (
                        writer.enqueue_drops.load(Ordering::Relaxed),
                        writer.write_failures.load(Ordering::Relaxed),
                    )
                }),
                handle,
            )
        };
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }

        let shell_profiles = self.config.effective_shell_profile_paths();
        let env_ops = Arc::clone(&self.env_ops);
        let legacy_port = self.config.legacy_singbox_port;
        let env = tokio::task::spawn_blocking(move || {
            env_ops.inspect(mihomo_pid, legacy_port, &shell_profiles)
        })
        .await
        .unwrap_or_else(|_| EnvInspectResult {
            system_proxy_enabled: false,
            system_proxy_state: DetectionState::Unknown,
            conflict_detection_state: DetectionState::Unknown,
            conflict_processes: Vec::new(),
            tun_interfaces: Vec::new(),
            legacy_rollout_findings: Vec::new(),
        });

        let integrity_ok = verify_integrity_manifest(
            &self.config.mihomo_bin,
            &self.config.data_dir,
            &self.config.integrity,
        );

        let mut checks = Vec::new();

        // 1. TeamKey check (redacted summary only)
        match &teamkey_summary {
            Some(summary) => checks.push(DiagnosticCheck {
                name: "teamkey".into(),
                ok: true,
                detail: format!(
                    "member={}, dns_profile={}, expected_exit_ip={} (新加坡固定出口), probe_hosts=[{}]",
                    summary.member_name,
                    summary.dns_profile,
                    summary.expected_exit_ip,
                    summary.probe_hosts.join(", ")
                ),
            }),
            None => checks.push(DiagnosticCheck {
                name: "teamkey".into(),
                ok: false,
                detail: "尚未导入已验签的 .teamkey 团队凭证".into(),
            }),
        }

        // 2. Tunnel & process state (no controller addr / secret!)
        checks.push(DiagnosticCheck {
            name: "tunnel_state".into(),
            ok: state == ServiceState::Ready
                && tun_up
                && tun_interface_confirmed
                && !stop_unconfirmed
                && !orphan_unconfirmed
                && !killswitch_active,
            detail: format!(
                "state={state:?}, tun_up={tun_up}, tun_interface_confirmed={tun_interface_confirmed}, killswitch_active={killswitch_active}, killswitch_network_blocking={killswitch_network_blocking}, exit_probe_generation={exit_probe_generation}, stop_unconfirmed={stop_unconfirmed}, orphan_unconfirmed={orphan_unconfirmed}, mihomo_pid={:?}, personal_subscription={}",
                mihomo_pid,
                if has_personal_sub {
                    "configured (redacted)"
                } else {
                    "none"
                }
            ),
        });
        // DEF-NP-01: Explicit TUN interface & route takeover evidence check.
        checks.push(DiagnosticCheck {
            name: "tun_interface".into(),
            ok: tun_up && tun_interface_confirmed && !env.tun_interfaces.is_empty(),
            detail: if tun_up && tun_interface_confirmed && !env.tun_interfaces.is_empty() {
                format!(
                    "已确认活跃 TUN 虚拟网卡与路由接管证据：[{}]",
                    env.tun_interfaces.join(", ")
                )
            } else {
                format!(
                    "缺少活跃 TUN 虚拟网卡或路由接管证据（tun_up={tun_up}, tun_interface_confirmed={tun_interface_confirmed}, detected_interfaces={:?}）",
                    env.tun_interfaces
                )
            },
        });
        if let Some((dropped, failures)) = stdout_counts {
            checks.push(DiagnosticCheck {
                name: "tun_lifecycle_stdout".into(),
                ok: dropped == 0 && failures == 0,
                detail: format!("stdout_enqueue_drops={dropped} stdout_write_failures={failures}"),
            });
        }
        if let Some(detail) = tun_diagnostic {
            checks.push(DiagnosticCheck {
                name: "last_tun_confirmation_failure".into(),
                ok: false,
                detail: format!("{detail}；stderr_enqueue_drops={stderr_enqueue_drops} stderr_write_failures={stderr_write_failures}"),
            });
        }
        if stop_unconfirmed {
            checks.push(DiagnosticCheck {
                name: "stop_confirmation".into(),
                ok: false,
                detail: format!(
                    "停止受管 mihomo 内核未确认，子进程（pid={:?}）可能仍在运行，请使用 tunnel.stop(force=true) 重试确认",
                    mihomo_pid
                ),
            });
        }
        if orphan_unconfirmed {
            checks.push(DiagnosticCheck {
                name: "orphan_recovery".into(),
                ok: false,
                detail: "启动阶段孤儿 mihomo 进程退出尚未确认（已保留 mihomo.state.json 并阻断启动），请确认旧进程退出后调用 tunnel.stop 重试".into(),
            });
        }

        // 3. Binary & offline Geo DB integrity
        checks.push(DiagnosticCheck {
            name: "binary_integrity".into(),
            ok: integrity_ok.is_ok(),
            detail: match integrity_ok {
                Ok(()) => "mihomo 二进制与离线 Geo 数据库 SHA-256 校验通过".into(),
                Err(e) => format!("完整性校验失败：{e}"),
            },
        });

        // 4. Exit-IP probe status (redacted host only)
        checks.push(DiagnosticCheck {
            name: "exit_ip_probe".into(),
            ok: probe_failures == 0 && last_observed_ip.is_some(),
            detail: format!(
                "observed_ip={:?}, probe_host={:?}, consecutive_failures={probe_failures}",
                last_observed_ip.map(|ip| ip.to_string()),
                last_probe_host
            ),
        });

        // 5. System proxy check (F-15 + P0-D: honors tri-state read-only detection on both macOS and Windows)
        checks.push(build_system_proxy_diagnostic_check_with_state(
            cfg!(windows),
            env.system_proxy_state,
        ));

        // 6. Conflict processes check
        checks.push(DiagnosticCheck {
            name: "conflict_processes".into(),
            ok: env.conflict_processes.is_empty(),
            detail: if env.conflict_processes.is_empty() {
                "未检测到冲突代理进程".into()
            } else {
                let names: Vec<&str> = env
                    .conflict_processes
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect();
                format!("检测到 {} 个冲突进程：[{}]", names.len(), names.join(", "))
            },
        });

        // 7. Legacy team-rollout check
        checks.push(DiagnosticCheck {
            name: "legacy_rollout".into(),
            ok: env.legacy_rollout_findings.is_empty(),
            detail: if env.legacy_rollout_findings.is_empty() {
                "未检测到旧版 team-rollout 遗留".into()
            } else {
                let kinds: Vec<&str> = env
                    .legacy_rollout_findings
                    .iter()
                    .map(|f| f.kind.as_str())
                    .collect();
                format!(
                    "检测到 {} 项旧版 team-rollout 遗留：[{}]",
                    kinds.len(),
                    kinds.join(", ")
                )
            },
        });

        // 8. Bounded redacted mihomo stderr ring buffer (F-23)
        checks.push(DiagnosticCheck {
            name: "mihomo_stderr".into(),
            ok: stderr_lines.is_empty(),
            detail: if stderr_lines.is_empty() {
                "无最近 mihomo stderr 告警输出".into()
            } else {
                format!(
                    "最近 {} 条脱敏 stderr：{}",
                    stderr_lines.len(),
                    stderr_lines.join(" | ")
                )
            },
        });

        let member_label = teamkey_summary
            .as_ref()
            .map(|s| s.member_name.as_str())
            .unwrap_or("<未导入>");
        let exit_label = teamkey_summary
            .as_ref()
            .map(|s| s.expected_exit_ip.as_str())
            .unwrap_or("<未知>");
        let last_err_label = last_error.as_deref().unwrap_or("none");

        let summary_text = format!(
            "Claude Guard 脱敏诊断报告 | 成员: {member_label} | 状态: {state:?} | 新加坡固定出口期望 IP: {exit_label} | TUN: {tun_up} | 冲突进程: {} | 旧版遗留: {} | 最近告警: {last_err_label}",
            env.conflict_processes.len(),
            env.legacy_rollout_findings.len(),
        );

        DiagnosticsBundleResult {
            summary_text,
            checks,
        }
    }

    /// Execute one exit-IP & system-proxy patrol round against the active `TeamKey` and fold into
    /// service state (P0-1: engages fail-closed Kill-Switch on `IpMismatch`, 2x `AllFailed`,
    /// `mihomo` crash, or system proxy enabled).
    pub async fn run_probe_patrol_once(&self) -> Result<ProbeDecision, ServiceError> {
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (expected_gen, probe_urls, expected_ip, managed_pid, crash_handle) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            if handle.is_some() || rt.running.is_none() {
                (0, Vec::new(), Ipv4Addr::UNSPECIFIED, None, handle)
            } else if rt.state == ServiceState::Verifying || !rt.tun_interface_confirmed {
                return Err(ServiceError::MihomoOperation("TUN 路由证明尚未确认".into()));
            } else {
                let tk = rt
                    .active_teamkey
                    .as_ref()
                    .ok_or(ServiceError::NoActiveTeamKey)?;
                let ip: Ipv4Addr = tk
                    .constraints
                    .expected_exit_ip
                    .parse()
                    .map_err(|_| ServiceError::Internal("invalid expected_exit_ip".into()))?;
                (
                    rt.session_generation,
                    tk.constraints.probe_urls.clone(),
                    ip,
                    rt.running.as_ref().map(RunningMihomo::pid),
                    None,
                )
            }
        };
        if let Some(handle) = crash_handle {
            let _ = handle.await;
            return Err(ServiceError::MihomoOperation(
                "managed mihomo crashed (kill-switch engaged)".into(),
            ));
        }
        let Some(pid) = managed_pid else {
            return Err(ServiceError::MihomoOperation(
                "tunnel is not running".into(),
            ));
        };

        // P0-1 Trigger #4: Detect OS system proxy enabled while tunnel is running.
        if self.config.enforce_precheck_conflicts {
            let env_ops = Arc::clone(&self.env_ops);
            let legacy_port = self.config.legacy_singbox_port;
            let env_snap =
                tokio::task::spawn_blocking(move || env_ops.inspect(managed_pid, legacy_port, &[]))
                    .await
                    .ok();
            if let Some(env) = env_snap {
                if env.system_proxy_enabled || env.system_proxy_state == DetectionState::Enabled {
                    let msg =
                        "运行巡检检测到 OS 系统代理被开启，触发服务端 fail-closed Kill-Switch"
                            .to_string();
                    engage_killswitch_inner(
                        Arc::clone(&self.runtime),
                        Some(Arc::clone(&self.operation_lock)),
                        self.config.clone(),
                        Arc::clone(&self.env_ops),
                        Arc::clone(&self.process_terminator),
                        ("system_proxy_detected", msg.clone()),
                        Some(expected_gen),
                    )
                    .await;
                    return Ok(ProbeDecision::Alert(msg));
                }
            }
        }

        let started = Instant::now();
        let outcome: ProbeRoundOutcome =
            self.probe_runner.run_round(&probe_urls, expected_ip).await;

        let elapsed = started.elapsed();
        let (decision, trigger_killswitch_reason, crash_handle_after) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            if handle.is_some() {
                rt.logger().exit_probe(
                    ("patrol", None),
                    pid,
                    &outcome,
                    expected_ip,
                    "alert",
                    elapsed,
                );
                (
                    ProbeDecision::Alert("managed mihomo crashed during probe".into()),
                    None,
                    handle,
                )
            } else {
                // F-6: Reject stale probe result if session was restarted or stopped while probe was in flight.
                if rt.session_generation != expected_gen || rt.running.is_none() {
                    rt.logger().exit_probe(
                        ("patrol", None),
                        pid,
                        &outcome,
                        expected_ip,
                        "alert",
                        elapsed,
                    );
                    return Err(ServiceError::MihomoOperation(
                        "tunnel stopped or restarted during probe round (stale probe discarded)"
                            .into(),
                    ));
                }

                let decision = rt.probe_tracker.record_outcome(&outcome);
                let ks_reason = match &decision {
                    ProbeDecision::Alert(msg) if !rt.killswitch_active => Some(msg.clone()),
                    _ => None,
                };
                apply_probe_decision_locked(&mut rt, &decision);
                rt.logger().exit_probe(
                    ("patrol", None),
                    pid,
                    &outcome,
                    expected_ip,
                    probe_decision_label(&decision),
                    elapsed,
                );
                (decision, ks_reason, None)
            }
        };

        if let Some(handle) = crash_handle_after {
            let _ = handle.await;
            return Err(ServiceError::MihomoOperation(
                "managed mihomo crashed during probe (kill-switch engaged)".into(),
            ));
        }

        if let Some(reason) = trigger_killswitch_reason {
            engage_killswitch_inner(
                Arc::clone(&self.runtime),
                Some(Arc::clone(&self.operation_lock)),
                self.config.clone(),
                Arc::clone(&self.env_ops),
                Arc::clone(&self.process_terminator),
                ("patrol_probe_alert", reason),
                Some(expected_gen),
            )
            .await;
        }

        Ok(decision)
    }

    async fn active_controller(&self) -> Result<MihomoControllerClient, ServiceError> {
        let state_path = mihomo_state_file_path(&self.config.data_dir);
        let (ctrl_opt, crash_handle) = {
            let mut rt = self.runtime.lock().await;
            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &self.runtime,
                &self.process_terminator,
            );
            (rt.running.as_ref().map(|r| r.controller().clone()), handle)
        };
        if let Some(handle) = crash_handle {
            let _ = handle.await;
        }
        ctrl_opt.ok_or_else(|| {
            ServiceError::MihomoOperation("mihomo tunnel is not currently running".into())
        })
    }

    fn spawn_patrol_task_locked(&self, rt: &mut RuntimeState, expected_gen: u64) {
        let (tx, mut rx) = watch::channel(false);
        if let Some(prev) = rt.patrol_cancel.replace(tx) {
            let _ = prev.send(true);
        }

        let runtime = Arc::clone(&self.runtime);
        let operation_lock = Arc::clone(&self.operation_lock);
        let probe_runner = Arc::clone(&self.probe_runner);
        let env_ops = Arc::clone(&self.env_ops);
        let process_terminator = Arc::clone(&self.process_terminator);
        let config = self.config.clone();
        let probe_enabled = self.config.probe.enabled;
        let patrol_interval = self.config.probe.patrol_interval;
        let state_path = mihomo_state_file_path(&self.config.data_dir);

        tokio::spawn(async move {
            let mut crash_tick = tokio::time::interval(Duration::from_millis(200));
            let mut probe_tick =
                tokio::time::interval(patrol_interval.max(Duration::from_millis(250)));
            // Consume initial immediate ticks.
            crash_tick.tick().await;
            probe_tick.tick().await;

            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = crash_tick.tick() => {
                        let (should_break, crash_handle) = {
                            let mut rt = runtime.lock().await;
                            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                                &mut rt,
                                &state_path,
                                &runtime,
                                &process_terminator,
                            );
                            let done = rt.session_generation != expected_gen
                                || handle.is_some()
                                || rt.running.is_none();
                            (done, handle)
                        };
                        if let Some(handle) = crash_handle {
                            let _ = handle.await;
                        }
                        if should_break {
                            break;
                        }
                    }
                    _ = probe_tick.tick(), if probe_enabled => {
                        let (target, managed_pid, crash_handle, already_ks) = {
                            let mut rt = runtime.lock().await;
                            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                                &mut rt,
                                &state_path,
                                &runtime,
                                &process_terminator,
                            );
                            if rt.session_generation != expected_gen
                                || handle.is_some()
                                || rt.running.is_none()
                                || !rt.tun_interface_confirmed
                            {
                                (None, None, handle, false)
                            } else {
                                let tgt = rt.active_teamkey.as_ref().and_then(|tk| {
                                    tk.constraints.expected_exit_ip.parse::<Ipv4Addr>().ok().map(|ip| {
                                        (tk.constraints.probe_urls.clone(), ip)
                                    })
                                });
                                (tgt, rt.running.as_ref().map(RunningMihomo::pid), None, rt.killswitch_active)
                            }
                        };
                        if let Some(handle) = crash_handle {
                            let _ = handle.await;
                            break;
                        }
                        let Some((urls, expected_ip)) = target else {
                            let rt = runtime.lock().await;
                            if rt.session_generation != expected_gen || rt.running.is_none() {
                                break;
                            }
                            continue;
                        };

                        // P0-1 Trigger #4: Check if system proxy was turned on during active tunnel.
                        if config.enforce_precheck_conflicts && !already_ks {
                            let env_ops_c = Arc::clone(&env_ops);
                            let legacy_port = config.legacy_singbox_port;
                            if let Ok(env) = tokio::task::spawn_blocking(move || {
                                env_ops_c.inspect(managed_pid, legacy_port, &[])
                            })
                            .await
                            {
                                if env.system_proxy_enabled
                                    || env.system_proxy_state == DetectionState::Enabled
                                {
                                    engage_killswitch_inner(
                                        Arc::clone(&runtime),
                                        Some(Arc::clone(&operation_lock)),
                                        config.clone(),
                                        Arc::clone(&env_ops),
                                        Arc::clone(&process_terminator),
                                        (
                                            "system_proxy_detected",
                                            "后台巡检检测到 OS 系统代理被开启，触发服务端 fail-closed Kill-Switch".into(),
                                        ),
                                        Some(expected_gen),
                                    )
                                    .await;
                                    continue;
                                }
                            }
                        }

                        // F-6: Abort slow probe immediately if cancellation fires, AND verify
                        // `session_generation` under lock before applying any outcome.
                        let started = Instant::now();
                        let outcome = tokio::select! {
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = probe_runner.run_round(&urls, expected_ip) => res,
                        };

                        let elapsed = started.elapsed();
                        let pid = managed_pid.unwrap_or_default();
                        let (ks_reason, should_break, crash_handle_after) = {
                            let mut rt = runtime.lock().await;
                            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                                &mut rt,
                                &state_path,
                                &runtime,
                                &process_terminator,
                            );
                            if rt.session_generation != expected_gen || rt.running.is_none() {
                                rt.logger().exit_probe(("patrol", None), pid, &outcome, expected_ip, "alert", elapsed);
                                (None, true, handle)
                            } else {
                                let decision = rt.probe_tracker.record_outcome(&outcome);
                                let ks = match &decision {
                                    ProbeDecision::Alert(msg) if !rt.killswitch_active => {
                                        Some(msg.clone())
                                    }
                                    _ => None,
                                };
                                apply_probe_decision_locked(&mut rt, &decision);
                                rt.logger().exit_probe(("patrol", None), pid, &outcome, expected_ip, probe_decision_label(&decision), elapsed);
                                (ks, false, None)
                            }
                        };
                        if let Some(handle) = crash_handle_after {
                            let _ = handle.await;
                        }
                        if should_break {
                            break;
                        }
                        if let Some(reason) = ks_reason {
                            engage_killswitch_inner(
                                Arc::clone(&runtime),
                                Some(Arc::clone(&operation_lock)),
                                config.clone(),
                                Arc::clone(&env_ops),
                                Arc::clone(&process_terminator),
                                ("patrol_probe_alert", reason),
                                Some(expected_gen),
                            )
                            .await;
                        }
                    }
                }
            }
        });
    }
}

/// P0-1 + P0-B + P0-C: Service-side fail-closed Kill-Switch engine ("terminate managed apps for
/// continuous handover -> confirm old kernel exit -> baseline + spawn clean Kill-Switch kernel ->
/// confirm dual-stack TUN takeover -> hand off background crash watcher").
///
/// 1. Immediately latches `killswitch_active = true` and `ServiceState::Alert` BEFORE waiting for
///    `operation_lock`, so any in-flight `subscription.apply` observes the latch at its checkpoints
///    and aborts without overwriting `runtime.yaml` (P0-B).
/// 2. Acquires `operation_lock` (when not already held by caller) to serialize Kill-Switch against
///    `subscription.apply` / `tunnel.start` / `tunnel.stop` / `proxies.select`.
/// 3. Immediately invokes `ManagedProcessTerminator::terminate_managed_claude_apps()` BEFORE
///    tearing down the old TUN kernel so hosts with a physical default route NEVER expose managed
///    Claude Desktop / isolated Chrome processes during the TUN handover window (P0-C #1).
/// 4. Compiles a minimal Kill-Switch config (`proxies: []`, `SRC-IP-CIDR,::/0,REJECT` +
///    `IP-CIDR6,::/0,REJECT,no-resolve`, every Claude domain + standalone probe host -> `REJECT`,
///    sniffer active, `MATCH,DIRECT`) bound to a brand-new loopback port + controller secret and
///    atomically writes `runtime.yaml`.
/// 5. Force-stops the old `mihomo` instance via `stop_running_locked(force=true)` and affirmatively
///    confirms OS process exit — guaranteeing 100% termination of any queued `PUT /configs`
///    (`ApplyConfig`) AND 100% termination of any in-flight unregistered TCP/UDP dials using old
///    rules (P0-B + P0-C).
/// 6. If old `mihomo` was running and exit is confirmed, collects a fail-closed full pre-spawn
///    interface baseline (`snapshot_pre_spawn_interfaces`), spawns a brand-new clean Kill-Switch
///    `mihomo`, and verifies REAL OS dual-stack TUN + route takeover evidence
///    (`verify_tun_and_route_evidence_with_baseline`) before marking `tun_up = true` +
///    `tun_interface_confirmed = true` and handing off a 200ms background crash-watcher for the
///    replacement kernel's new generation (P0-C #2 & #3).
/// 7. If baseline snapshot, spawn, OR post-spawn TUN/route verification fails, immediately
///    force-stops the replacement kernel, leaves `tun_up = false` / `tun_interface_confirmed = false`,
///    re-invokes `ManagedProcessTerminator`, and records the exact failure cause in `last_error`.
async fn engage_killswitch_inner(
    runtime: Arc<Mutex<RuntimeState>>,
    operation_lock: Option<Arc<Mutex<()>>>,
    config: ServiceConfig,
    env_ops: Arc<dyn EnvOperations>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
    (trigger_kind, reason): (&'static str, String),
    expected_gen: Option<u64>,
) {
    let state_path = mihomo_state_file_path(&config.data_dir);

    // P0-B Step 1: Immediately latch `killswitch_active = true` & `Alert` under `runtime` BEFORE
    // acquiring `operation_lock` (strict lock ordering: never hold `runtime` while awaiting `operation_lock`).
    {
        let mut rt = runtime.lock().await;
        if let Some(gen) = expected_gen {
            if rt.session_generation != gen {
                return;
            }
        }
        if !rt.killswitch_active {
            rt.killswitch_active = true;
            revoke_tun_proof(&mut rt, &reason);
        }
    }

    // P0-B Step 2: Serialize Kill-Switch disk write + old-kernel termination + clean Kill-Switch
    // spawn against `subscription.apply` / `tunnel.start` / `tunnel.stop` / `proxies.select`.
    let _op_guard = match operation_lock {
        Some(ref lock) => Some(lock.lock().await),
        None => None,
    };

    let (active_tk, mut log, had_running, cancellation, cancellation_revision) = {
        let mut rt = runtime.lock().await;
        if let Some(gen) = expected_gen {
            if rt.session_generation != gen {
                return;
            }
        }
        let log = KillSwitchLog::new(trigger_kind, rt.pid());
        if reap_crashed_mihomo_and_dispatch_fallback_locked(
            &mut rt,
            &state_path,
            &runtime,
            &process_terminator,
        )
        .is_some()
        {
            return;
        }
        rt.killswitch_active = true;
        rt.state = ServiceState::Alert;
        rt.last_error = Some(reason.clone());
        let revision = rt.tun_cancel.borrow().revision;
        (
            rt.active_teamkey.clone(),
            log,
            rt.running.is_some(),
            rt.tun_cancel.clone(),
            revision,
        )
    };

    // P0-C Step 3 (Continuous handover protection): Terminate managed Claude Desktop / isolated
    // Chrome apps BEFORE stopping the old TUN forwarder so no traffic can escape over the physical
    // default route during the old-TUN -> new-Kill-Switch-TUN handover window!
    let (handover_terminated_count, pre_handover_term_note) = {
        let term = Arc::clone(&process_terminator);
        match tokio::task::spawn_blocking(move || term.terminate_managed_claude_apps()).await {
            Ok(Ok(pids)) => (
                Some(pids.len()),
                format!("；交接期已确认终止受管 Claude/隔离 Chrome 进程：{pids:?}"),
            ),
            Ok(Err(err)) => (
                None,
                format!("；交接期终止受管 Claude 进程失败（未确认受管应用已阻断）：{err}"),
            ),
            Err(_) => (
                None,
                "；交接期终止受管 Claude 进程任务异常（未确认受管应用已阻断）".into(),
            ),
        }
    };

    // r4/r5 P0-C: If handover app termination FAILED while an old TUN forwarder is still alive,
    // NEVER actively call `stop_running_locked` to tear down the still-live old TUN! Attempt
    // in-place Kill-Switch `runtime.yaml` (`PUT /configs` + `DELETE /connections`) on the existing
    // live kernel. Whether in-place PUT/DELETE succeeds OR fails, as long as the old kernel is
    // still alive we preserve it in `Alert + killswitch_active + config_desync_locked` and attach
    // the 200ms crash watcher (reaping ONLY if the old kernel crashes on its own, and NEVER
    // claiming clean replacement succeeded).
    if handover_terminated_count.is_none() && had_running {
        let old_live_info = {
            let mut rt = runtime.lock().await;
            if let Some(gen) = expected_gen {
                if rt.session_generation != gen && rt.running.is_some() {
                    return;
                }
            }
            // r6 P0-C: If the old kernel already died during the failing handover terminator,
            // reap AND dispatch crash fallback INSIDE this same runtime lock (never drop the
            // crash by ignoring `reap_crashed_mihomo_locked`'s return value!).
            let crashed_now = reap_crashed_mihomo_locked(&mut rt, &state_path);
            if crashed_now.is_some() || rt.running.is_none() {
                if crashed_now.is_none() {
                    rt.session_generation = rt.session_generation.wrapping_add(1);
                }
                if let Some(cancel) = rt.patrol_cancel.take() {
                    let _ = cancel.send(true);
                }
                rt.killswitch_active = true;
                rt.config_desync_locked = true;
                rt.state = ServiceState::Alert;
                rt.tun_up = false;
                rt.tun_interface_confirmed = false;
                rt.crash_fallback_dispatched = true;
                rt.last_error = Some(format!(
                    "{reason}{pre_handover_term_note}（未确认保护告警：交接期旧内核已自行退出且受管应用终止未确认，已锁死 Alert + killswitch_active + config_desync_locked 并立即派发崩溃回退重试终止受管应用）"
                ));
                let crash_gen = rt.session_generation;
                let rt_clone = Arc::clone(&runtime);
                let term_clone = Arc::clone(&process_terminator);
                tokio::spawn(async move {
                    run_crash_killswitch_fallback_inner(
                        rt_clone,
                        term_clone,
                        crash_gen,
                        log.old_pid,
                        crashed_now,
                    )
                    .await;
                });
                log.engaged(&rt, "lock_only", None);
                return;
            }
            rt.running.as_ref().map(|r| {
                (
                    ReloadOwner {
                        generation: rt.session_generation,
                        pid: r.pid(),
                    },
                    r.controller().clone(),
                    r.controller_port(),
                    r.controller_secret_clone(),
                )
            })
        };

        let inplace_outcome = if let (Some(tk), Some((owner, old_ctrl, old_port, old_secret))) =
            (active_tk.as_ref(), old_live_info)
        {
            reload_inplace_killswitch(
                &config,
                &env_ops,
                &runtime,
                tk,
                owner,
                true,
                (&old_ctrl, old_port, old_secret.as_str()),
            )
            .await
            .map(|uplink| (owner.pid, uplink))
        } else {
            Err("旧 mihomo 内核已退出或缺少活动 TeamKey，无法原地阻断".into())
        };

        // Reap ONLY if old kernel died on its own (and immediately dispatch crash fallback inside
        // the SAME lock!); if still alive, NEVER actively tear down old TUN!
        let preserved_gen = {
            let mut rt = runtime.lock().await;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            if let Some(cancel) = rt.patrol_cancel.take() {
                let _ = cancel.send(true);
            }
            rt.killswitch_active = true;
            rt.config_desync_locked = true;
            rt.state = ServiceState::Alert;
            rt.crash_fallback_dispatched = false;

            let crash_handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                &mut rt,
                &state_path,
                &runtime,
                &process_terminator,
            );
            if let Some(live_pid) = rt.running.as_ref().map(|r| r.pid()) {
                rt.last_error = Some(match inplace_outcome {
                    Ok((old_pid, uplink)) => {
                        rt.macos_uplink = uplink;
                        rt.tun_interface_confirmed = true;
                        format!(
                            "{reason}{pre_handover_term_note}（交接期无法确认终止受管应用，拒绝盲目撤旧 TUN；已对存活旧内核 pid={old_pid} 原地下发 Kill-Switch REJECT 配置并切断所有既有连接，维持现有 TUN 阻断保护并挂接 200ms 崩溃监视，需显式 tunnel.stop / 重新 tunnel.start 解除）"
                        )
                    }
                    Err(inplace_err) => {
                        rt.tun_interface_confirmed = false;
                        rt.exit_probe_generation = 0;
                        format!(
                            "{reason}{pre_handover_term_note}；{inplace_err}（未确认保护告警：交接期受管应用终止未确认且原地阻断未完全确认，严禁主动撤掉存活旧 TUN pid={live_pid}；已锁死 Alert + killswitch_active + config_desync_locked 并挂接 200ms 后台崩溃监视，请立即排查受管应用后显式 tunnel.stop / 重新 tunnel.start）"
                        )
                    }
                });
                log.engaged(&rt, "inplace_reject", None);
                Some(rt.session_generation)
            } else {
                rt.tun_up = false;
                rt.tun_interface_confirmed = false;
                let extra = match inplace_outcome {
                    Ok(_) => String::new(),
                    Err(e) => format!("；{e}"),
                };
                rt.last_error = Some(format!(
                    "{reason}{pre_handover_term_note}{extra}（未确认保护告警：旧内核已自行退出且受管应用终止未确认，已立即派发崩溃回退重试终止受管应用，请立即排查受管应用并显式 tunnel.stop / 重新 tunnel.start）"
                ));
                if crash_handle.is_none() {
                    rt.crash_fallback_dispatched = true;
                    let crash_gen = rt.session_generation;
                    let rt_clone = Arc::clone(&runtime);
                    let term_clone = Arc::clone(&process_terminator);
                    tokio::spawn(async move {
                        run_crash_killswitch_fallback_inner(
                            rt_clone,
                            term_clone,
                            crash_gen,
                            log.old_pid,
                            None,
                        )
                        .await;
                    });
                }
                log.engaged(&rt, "lock_only", None);
                None
            }
        };

        if let Some(ks_gen) = preserved_gen {
            spawn_killswitch_crash_watcher(
                Arc::clone(&runtime),
                Arc::clone(&process_terminator),
                state_path,
                ks_gen,
            )
            .await;
        }
        return;
    }

    // Step 4: Compile & atomically write minimal Kill-Switch `runtime.yaml` with a brand-new
    // ephemeral loopback controller port & secret.
    let mut failure_note = None;
    let ks_spawn_creds = if let Some(ref tk) = active_tk {
        match probe_macos_uplink(&env_ops, tk).await {
            Ok(uplink) => {
                let prepared = (|| {
                    let port = allocate_random_loopback_port()?;
                    let secret = generate_controller_secret()?;
                    write_killswitch_config(&config, tk, port, secret.as_str(), uplink.as_ref())?;
                    Ok::<_, ServiceError>((port, secret, uplink))
                })();
                match prepared {
                    Ok(creds) => Some(creds),
                    Err(err) => {
                        failure_note = Some(format!("Kill-Switch 配置准备失败：{err}"));
                        None
                    }
                }
            }
            Err(err) => {
                let mut rt = runtime.lock().await;
                rt.tun_interface_confirmed = false;
                rt.exit_probe_generation = 0;
                failure_note = Some(format!("Kill-Switch 换核无法验证物理上联：{err}"));
                None
            }
        }
    } else {
        None
    };

    // Step 5: Force-stop the old `mihomo` process and affirmatively confirm its OS exit so ZERO
    // queued `PUT /configs` (`ApplyConfig`) and ZERO in-flight unregistered TCP/UDP dials survive!
    let (stop_ok, stop_note) = {
        let mut rt = runtime.lock().await;
        if let Some(gen) = expected_gen {
            if rt.session_generation != gen && rt.running.is_some() {
                return;
            }
        }
        let stop_res =
            stop_running_locked(&mut rt, true, config.mihomo_stop_grace_period, &state_path).await;
        rt.killswitch_active = true;
        rt.state = ServiceState::Alert;
        match stop_res {
            Ok(_) => (true, String::new()),
            Err(e) => {
                rt.stop_unconfirmed = true;
                (false, format!("；强制停止旧 mihomo 未确认：{e}"))
            }
        }
    };

    // Step 6: If old `mihomo` was alive, exit is confirmed, and Kill-Switch `runtime.yaml` is ready:
    // collect fail-closed full pre-spawn baseline -> spawn brand-new clean Kill-Switch `mihomo` ->
    // verify real OS dual-stack TUN + route takeover -> hand off background crash-watcher!
    if had_running && stop_ok {
        if let Some((ks_port, ks_secret, uplink)) = ks_spawn_creds {
            let baseline_res = {
                let env_ops_snap = Arc::clone(&env_ops);
                tokio::task::spawn_blocking(move || env_ops_snap.snapshot_pre_spawn_interfaces())
                    .await
            };
            match baseline_res {
                Ok(Ok(pre_spawn_baseline)) => {
                    let mut route_events = RouteEvents::open();
                    let lifecycle = TunLifecycleLog {
                        writer: runtime.lock().await.tun_lifecycle_writer.clone(),
                        mode: "killswitch_replace",
                    };
                    match spawn_mihomo_with_observer(
                        &config.mihomo_bin,
                        &config.data_dir,
                        &config.runtime_yaml_path,
                        ks_port,
                        ks_secret,
                        config.mihomo_startup_timeout,
                        |event| lifecycle.mihomo(event),
                    )
                    .await
                    {
                        Ok(mut ks_running) => {
                            let ks_pid = ks_running.pid();
                            log.replacement_pid = Some(ks_pid);
                            let persisted = PersistedMihomoState {
                                schema_version: MIHOMO_STATE_SCHEMA_VERSION,
                                pid: ks_pid,
                                process_start_time_raw: query_process_start_time_raw(ks_pid)
                                    .filter(|&v| v > 0),
                                process_start_time_secs: None,
                                runtime_yaml_path: config.runtime_yaml_path.clone(),
                                exe_path: config.mihomo_bin.clone(),
                            };
                            let _ = save_mihomo_state(&state_path, &persisted);

                            let pre_spawn_baseline = Arc::new(pre_spawn_baseline);
                            let confirmation = confirm_tun(
                                &mut ks_running,
                                Arc::clone(&env_ops),
                                config.legacy_singbox_port,
                                (Arc::clone(&pre_spawn_baseline), uplink.clone()),
                                (&mut route_events, &lifecycle),
                                (cancellation, cancellation_revision),
                                None,
                            )
                            .await;
                            if let Err(failure) = confirmation {
                                lifecycle.failed(&ks_running, &failure);
                                let mut rt = runtime.lock().await;
                                let summary = record_tun_confirmation_failure(
                                    &mut rt,
                                    "Kill-Switch 换核",
                                    &ks_running,
                                    &failure,
                                );
                                rt.running = Some(ks_running);
                                let cleanup = stop_running_locked(
                                    &mut rt,
                                    true,
                                    config.mihomo_stop_grace_period,
                                    &state_path,
                                )
                                .await;
                                rt.tun_up = false;
                                rt.tun_interface_confirmed = false;
                                rt.killswitch_active = true;
                                rt.state = ServiceState::Alert;
                                failure_note = Some(match cleanup {
                                    Ok(_) => summary,
                                    Err(stop_err) => {
                                        format!("{summary}；强停新内核未确认：{stop_err}")
                                    }
                                });
                                rt.last_error = failure_note.clone();
                            } else {
                                let ks_gen = {
                                    let mut rt = runtime.lock().await;
                                    rt.session_generation = rt.session_generation.wrapping_add(1);
                                    rt.running = Some(ks_running);
                                    rt.tun_baseline = pre_spawn_baseline;
                                    rt.macos_uplink = uplink;
                                    rt.killswitch_active = true;
                                    rt.state = ServiceState::Alert;
                                    rt.tun_up = true;
                                    rt.tun_interface_confirmed = true;
                                    rt.crash_fallback_dispatched = false;
                                    rt.last_error = Some(format!(
                                        "{reason}{pre_handover_term_note}（已触发服务端 fail-closed Kill-Switch：已确认终止旧 mihomo 内核、拉起干净 Kill-Switch 新内核 pid={ks_pid} 并确认双栈 TUN 路由接管生效，所有 Claude/探针/IPv6 流量已阻断为 REJECT，需显式 tunnel.stop / 重新 tunnel.start 解除）"
                                    ));
                                    log.engaged(
                                        &rt,
                                        "replacement_kernel",
                                        handover_terminated_count,
                                    );
                                    rt.session_generation
                                };

                                // P0-C #3: Hand off a 200ms background crash-watcher for the new
                                // Kill-Switch kernel generation so any subsequent crash triggers
                                // crash fallback automatically even with zero incoming RPCs!
                                spawn_killswitch_crash_watcher(
                                    Arc::clone(&runtime),
                                    Arc::clone(&process_terminator),
                                    state_path,
                                    ks_gen,
                                )
                                .await;
                                return;
                            }
                        }
                        Err(err) => {
                            failure_note =
                                Some(format!("拉起干净 Kill-Switch mihomo 新内核失败：{err}"));
                        }
                    }
                }
                Ok(Err(err)) => {
                    failure_note = Some(format!(
                        "Kill-Switch 换核前采集全量网络接口基线失败（fail-closed）：{err}"
                    ));
                }
                Err(_) => {
                    failure_note = Some(
                        "Kill-Switch 换核前采集全量网络接口基线任务异常（fail-closed）".into(),
                    );
                }
            }
        }
    }

    // Step 7 (Fallback): Old `mihomo` was already dead, stop confirmation failed, or clean
    // Kill-Switch replacement failed TUN confirmation -> re-ensure managed Claude apps are terminated!
    let term_res =
        tokio::task::spawn_blocking(move || process_terminator.terminate_managed_claude_apps())
            .await;
    let terminated_count = term_res
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(Vec::len);
    let term_note = match term_res {
        Ok(Ok(pids)) => format!("；回退已再次确认终止受管 Claude/隔离 Chrome 进程：{pids:?}"),
        Ok(Err(err)) => format!("；回退终止受管 Claude 进程失败：{err}"),
        Err(_) => "；回退终止受管 Claude 进程任务异常".into(),
    };
    let fail_note = failure_note.map(|n| format!("；{n}")).unwrap_or_default();

    let mut rt = runtime.lock().await;
    rt.killswitch_active = true;
    rt.tun_up = false;
    rt.tun_interface_confirmed = false;
    rt.state = ServiceState::Alert;
    rt.last_error = Some(format!(
        "{reason}{pre_handover_term_note}{fail_note}{stop_note}{term_note}（Kill-Switch 已锁定告警，需显式 tunnel.stop 后重启）"
    ));
    let terminated_count = terminated_count.or(handover_terminated_count);
    log.engaged(
        &rt,
        application_lock_mode(terminated_count),
        terminated_count,
    );
}

/// P0-C #3: Lightweight 200ms background crash-watcher attached to a replacement Kill-Switch
/// `mihomo` kernel generation so a subsequent crash automatically reaps state and invokes
/// `ManagedProcessTerminator` even when no new RPC arrives.
async fn spawn_killswitch_crash_watcher(
    runtime: Arc<Mutex<RuntimeState>>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
    state_path: std::path::PathBuf,
    expected_gen: u64,
) {
    let mut rt = runtime.lock().await;
    if rt.session_generation == expected_gen && rt.running.is_some() {
        spawn_killswitch_crash_watcher_locked(
            &mut rt,
            Arc::clone(&runtime),
            process_terminator,
            state_path,
            expected_gen,
        );
    }
}

fn spawn_killswitch_crash_watcher_locked(
    rt: &mut RuntimeState,
    runtime: Arc<Mutex<RuntimeState>>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
    state_path: std::path::PathBuf,
    expected_gen: u64,
) {
    let (tx, mut rx) = watch::channel(false);
    if let Some(prev) = rt.patrol_cancel.replace(tx) {
        let _ = prev.send(true);
    }

    tokio::spawn(async move {
        let mut crash_tick = tokio::time::interval(Duration::from_millis(200));
        crash_tick.tick().await;
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                _ = crash_tick.tick() => {
                    let (should_break, crash_handle) = {
                        let mut rt = runtime.lock().await;
                        if rt.session_generation != expected_gen {
                            (true, None)
                        } else {
                            let handle = reap_crashed_mihomo_and_dispatch_fallback_locked(
                                &mut rt,
                                &state_path,
                                &runtime,
                                &process_terminator,
                            );
                            let done = handle.is_some() || rt.running.is_none();
                            (done, handle)
                        }
                    };
                    if let Some(handle) = crash_handle {
                        let _ = handle.await;
                    }
                    if should_break {
                        break;
                    }
                }
            }
        }
    });
}

fn stop_outcome_label(outcome: StopOutcome) -> &'static str {
    match outcome {
        StopOutcome::NotRunning => "not_running",
        StopOutcome::AlreadyExited(_) => "already_exited",
        StopOutcome::ForceKilledUnconfirmedOrigin => "force_killed_unconfirmed_origin",
        StopOutcome::TerminatedByService => "terminated_by_service",
    }
}

struct MihomoExitLog {
    pid: u32,
    generation: u64,
    status: Option<std::process::ExitStatus>,
    stop_outcome: Option<StopOutcome>,
    stderr_tail: Vec<&'static str>,
    stderr_tail_truncated: bool,
}

impl MihomoExitLog {
    fn new(
        pid: u32,
        generation: u64,
        status: Option<std::process::ExitStatus>,
        stop_outcome: Option<StopOutcome>,
        stderr: &[String],
    ) -> Self {
        // Child output is untrusted. Emit only allowlisted severity categories.
        const MAX_STDERR_LINES: usize = 8;
        let stderr_tail = stderr[stderr.len().saturating_sub(MAX_STDERR_LINES)..]
            .iter()
            .map(|line| {
                let line = line.to_ascii_lowercase();
                if line.contains("level=fatal") || line.contains("panic:") {
                    "fatal"
                } else if line.contains("level=error") {
                    "error"
                } else if line.contains("level=warning") || line.contains("level=warn") {
                    "warning"
                } else {
                    "redacted"
                }
            })
            .collect();
        Self {
            pid,
            generation,
            status,
            stop_outcome,
            stderr_tail,
            stderr_tail_truncated: stderr.len() > MAX_STDERR_LINES,
        }
    }

    fn exit_code(&self) -> Option<i32> {
        match self.stop_outcome {
            Some(StopOutcome::AlreadyExited(code)) => code,
            _ => self.status.and_then(|status| status.code()),
        }
    }

    fn emit(&self, rt: &RuntimeState, stage: &'static str, terminated_count: Option<usize>) {
        #[cfg(unix)]
        let signal = self
            .status
            .as_ref()
            .and_then(std::os::unix::process::ExitStatusExt::signal);
        #[cfg(not(unix))]
        let signal: Option<i32> = None;
        rt.logger().emit("mihomo_exited", self.pid, || serde_json::json!({
            "stage": stage,
            "generation": self.generation,
            "exit_code": self.exit_code(),
            "stop_outcome": self.stop_outcome.map(stop_outcome_label),
            "signal": signal,
            "stderr_tail": self.stderr_tail,
            "stderr_tail_truncated": self.stderr_tail_truncated,
            "managed_apps_terminated": (stage == "fallback_completed").then_some(terminated_count.is_some()),
            "managed_apps_terminated_count": terminated_count,
        }));
    }
}

async fn run_crash_killswitch_fallback_inner(
    runtime: Arc<Mutex<RuntimeState>>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
    crash_generation: u64,
    old_pid: Option<u32>,
    exit: Option<MihomoExitLog>,
) {
    let term_res =
        tokio::task::spawn_blocking(move || process_terminator.terminate_managed_claude_apps())
            .await;
    let terminated_count = term_res
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok())
        .map(Vec::len);
    let term_note = match term_res {
        Ok(Ok(pids)) => {
            format!("；已触发崩溃 Kill-Switch 并终止受管 Claude/隔离 Chrome 进程：{pids:?}")
        }
        Ok(Err(err)) => format!("；崩溃 Kill-Switch 终止受管 Claude 进程失败：{err}"),
        Err(_) => "；崩溃 Kill-Switch 终止受管 Claude 进程任务异常".into(),
    };
    let mut rt = runtime.lock().await;
    if let Some(exit) = exit {
        exit.emit(&rt, "fallback_completed", terminated_count);
    }
    // P0-D: Guard late-arriving crash fallback writeback against session generation advancement
    // (explicit confirmed `tunnel.stop` or clean `tunnel.start`), so a slow terminator can NEVER
    // re-latch Kill-Switch or overwrite a newer session's state!
    if rt.session_generation != crash_generation || rt.state == ServiceState::Stopped {
        return;
    }
    rt.killswitch_active = true;
    rt.state = ServiceState::Alert;
    let base = rt
        .last_error
        .take()
        .unwrap_or_else(|| "mihomo 内核异常退出".into());
    rt.last_error = Some(format!("{base}{term_note}"));
    KillSwitchLog::new("mihomo_crashed", old_pid).engaged(
        &rt,
        application_lock_mode(terminated_count),
        terminated_count,
    );
}

fn application_lock_mode(terminated_count: Option<usize>) -> &'static str {
    if terminated_count.is_some() {
        "app_termination_only"
    } else {
        "lock_only"
    }
}

fn probe_decision_label(decision: &ProbeDecision) -> &'static str {
    match decision {
        ProbeDecision::Healthy => "healthy",
        ProbeDecision::DegradedWarning(_) => "degraded_warning",
        ProbeDecision::Alert(_) => "alert",
    }
}

/// Apply a patrol probe decision while respecting `config_desync_locked` (R-04),
/// `killswitch_active` (P0-1), and `tun_interface_confirmed` (DEF-NP-01): a healthy exit IP MUST
/// NEVER clear a latched configuration-desync / Kill-Switch Alert or unconfirmed TUN back to `Ready`!
fn apply_probe_decision_locked(rt: &mut RuntimeState, decision: &ProbeDecision) {
    if rt.config_desync_locked || rt.killswitch_active || !rt.tun_interface_confirmed {
        rt.state = ServiceState::Alert;
        return;
    }
    match decision {
        ProbeDecision::Healthy => {
            rt.state = ServiceState::Ready;
            rt.exit_probe_generation = rt.session_generation;
            rt.last_error = None;
        }
        ProbeDecision::DegradedWarning(msg) => {
            rt.last_error = Some(msg.clone());
        }
        ProbeDecision::Alert(msg) => {
            rt.killswitch_active = true;
            revoke_tun_proof(rt, msg);
        }
    }
}

/// Build the `system_proxy` diagnostic entry (F-15 + P0-D) from the tri-state `DetectionState`.
pub fn build_system_proxy_diagnostic_check_with_state(
    is_windows: bool,
    state: DetectionState,
) -> DiagnosticCheck {
    match state {
        DetectionState::Disabled => DiagnosticCheck {
            name: "system_proxy".into(),
            ok: true,
            detail: if is_windows {
                "未检测到冲突系统代理（只读检查当前交互用户注册表 Internet Settings 通过）".into()
            } else {
                "未检测到冲突系统代理".into()
            },
        },
        DetectionState::Enabled => DiagnosticCheck {
            name: "system_proxy".into(),
            ok: false,
            detail: if is_windows {
                "检测到 Windows 系统代理已开启，可能导致 Claude 绕过新加坡固定出口专线（请由桌面 UI 进程关闭当前用户 HKCU 系统代理）".into()
            } else {
                "检测到 OS 系统代理已开启，可能导致 Claude 绕过新加坡固定出口专线".into()
            },
        },
        DetectionState::Unknown => DiagnosticCheck {
            name: "system_proxy".into(),
            ok: false,
            detail: if is_windows {
                "不适用或状态未知（Windows 侧未能读取交互用户 HKCU/HKEY_USERS 注册表，需由桌面 UI 进程在当前交互用户上下文检测）".into()
            } else {
                "系统代理检测状态未知（Unknown，fail-closed）".into()
            },
        },
    }
}

/// Build the `system_proxy` diagnostic entry (F-15 legacy helper).
pub fn build_system_proxy_diagnostic_check(
    is_windows: bool,
    system_proxy_enabled: bool,
) -> DiagnosticCheck {
    if is_windows {
        build_system_proxy_diagnostic_check_with_state(
            true,
            if system_proxy_enabled {
                DetectionState::Enabled
            } else {
                DetectionState::Unknown
            },
        )
    } else {
        build_system_proxy_diagnostic_check_with_state(
            false,
            if system_proxy_enabled {
                DetectionState::Enabled
            } else {
                DetectionState::Disabled
            },
        )
    }
}

/// Read an on-disk `runtime.yaml` rollback snapshot through handle-anchored trust verification
/// with unified `MAX_RUNTIME_YAML_BYTES` enforcement (R3-07): reads at most
/// `MAX_RUNTIME_YAML_BYTES + 1` bytes and fails closed on overflow rather than silently truncating.
fn read_protected_snapshot(path: &Path) -> Result<Zeroizing<Vec<u8>>, ServiceError> {
    let mut file = open_and_verify_protected_file(
        path,
        "runtime.yaml snapshot",
        &ProtectedFileAclPolicy::ServiceOnly,
    )
    .map_err(ServiceError::from_dir_trust_error)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((MAX_RUNTIME_YAML_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| ServiceError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_RUNTIME_YAML_BYTES {
        return Err(ServiceError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!(
                "runtime.yaml snapshot exceeds MAX_RUNTIME_YAML_BYTES ({MAX_RUNTIME_YAML_BYTES} bytes); refusing silent truncation"
            ),
        });
    }
    Ok(bytes)
}

fn to_json_val<T: serde::Serialize>(val: T) -> Result<serde_json::Value, ServiceError> {
    serde_json::to_value(val)
        .map_err(|_| ServiceError::Internal("failed to serialize RPC response".into()))
}

/// Safely load a persisted `.teamkey` at daemon startup using unified handle-anchored verification
/// (R-03, N-05):
/// - Verifies full parent ancestor chain (Unix & Windows) before opening;
/// - Unix: `O_NOFOLLOW` + `fstat` regular file/owner/`0600` + macOS zero extended ACLs;
/// - Windows: `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` + `GetSecurityInfo`
///   owner SID & fail-closed DACL verification on the SAME handle;
/// - Enforces hard `MAX_TEAMKEY_FILE_BYTES` read cap (never unbounded `fs::read`).
fn load_persisted_teamkey_if_present(
    config: &ServiceConfig,
) -> Result<Option<TeamKey>, ServiceError> {
    match fs::symlink_metadata(&config.teamkey_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ServiceError::Io {
                path: config.teamkey_path.clone(),
                source,
            });
        }
    }

    let mut file = open_and_verify_protected_file(
        &config.teamkey_path,
        "persisted teamkey file",
        &ProtectedFileAclPolicy::ServiceOnly,
    )
    .map_err(ServiceError::from_dir_trust_error)?;

    // R-03: Bounded read preventing startup OOM on corrupted/oversized persisted file.
    let mut raw = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((MAX_TEAMKEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|source| ServiceError::Io {
            path: config.teamkey_path.clone(),
            source,
        })?;
    if raw.len() > MAX_TEAMKEY_FILE_BYTES {
        return Err(ServiceError::SecurityBoundary {
            path: config.teamkey_path.clone(),
            reason: format!(
                "persisted teamkey file exceeds maximum allowed size ({MAX_TEAMKEY_FILE_BYTES} bytes)"
            ),
        });
    }

    let tk = open_teamkey_from_bytes_with_policy(
        raw.as_slice(),
        &config.verifying_key,
        config.validation_policy,
    )?;
    Ok(Some(tk))
}

/// Reap an unexpectedly exited `mihomo` child AND immediately dispatch the crash Kill-Switch
/// fallback terminator on an independent Tokio task while still inside the lock (P0-D).
///
/// Because dispatch happens atomically when the crash is first reaped and executes on a detached
/// Tokio task, NO early-return path (e.g. `subscription.apply` / `teamkey.import` returning
/// `ConflictDetected`) and NO RPC future cancellation can ever skip `ManagedProcessTerminator`.
fn reap_crashed_mihomo_and_dispatch_fallback_locked(
    rt: &mut RuntimeState,
    state_path: &Path,
    runtime: &Arc<Mutex<RuntimeState>>,
    process_terminator: &Arc<dyn ManagedProcessTerminator>,
) -> Option<tokio::task::JoinHandle<()>> {
    let exit = reap_crashed_mihomo_locked(rt, state_path)?;
    dispatch_crash_fallback_locked(rt, runtime, process_terminator, exit)
}

fn dispatch_crash_fallback_locked(
    rt: &mut RuntimeState,
    runtime: &Arc<Mutex<RuntimeState>>,
    process_terminator: &Arc<dyn ManagedProcessTerminator>,
    exit: MihomoExitLog,
) -> Option<tokio::task::JoinHandle<()>> {
    claim_crash_fallback_locked(rt, exit).map(|crash| {
        spawn_crash_fallback(Arc::clone(runtime), Arc::clone(process_terminator), crash)
    })
}

struct PendingCrashFallback {
    generation: u64,
    exit: MihomoExitLog,
}

fn claim_crash_fallback_locked(
    rt: &mut RuntimeState,
    exit: MihomoExitLog,
) -> Option<PendingCrashFallback> {
    if rt.crash_fallback_dispatched {
        return None;
    }
    rt.crash_fallback_dispatched = true;
    Some(PendingCrashFallback {
        generation: rt.session_generation,
        exit,
    })
}

fn spawn_crash_fallback(
    runtime: Arc<Mutex<RuntimeState>>,
    process_terminator: Arc<dyn ManagedProcessTerminator>,
    crash: PendingCrashFallback,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_crash_killswitch_fallback_inner(
        runtime,
        process_terminator,
        crash.generation,
        Some(crash.exit.pid),
        Some(crash.exit),
    ))
}

/// Check if the running `mihomo` child exited unexpectedly; if so, clean up state, latch
/// `killswitch_active = true`, clear `mihomo.state.json`, and transition to `ALERT`.
fn reap_crashed_mihomo_locked(rt: &mut RuntimeState, state_path: &Path) -> Option<MihomoExitLog> {
    if rt
        .owned_stop
        .as_ref()
        .is_some_and(|stop| stop.strong_count() != 0)
    {
        return None;
    }
    let status = rt.running.as_mut()?.try_check_exited().ok()??;
    Some(record_crashed_mihomo_locked(rt, state_path, status))
}

fn record_crashed_mihomo_locked(
    rt: &mut RuntimeState,
    state_path: &Path,
    status: std::process::ExitStatus,
) -> MihomoExitLog {
    record_mihomo_exit_locked(rt, state_path, rt.session_generation, Some(status), None)
}

fn record_mihomo_exit_locked(
    rt: &mut RuntimeState,
    state_path: &Path,
    generation: u64,
    status: Option<std::process::ExitStatus>,
    stop_outcome: Option<StopOutcome>,
) -> MihomoExitLog {
    let running = rt
        .running
        .take()
        .expect("exited child remains owned until reaped");
    rt.last_mihomo_stderr = running.stderr_snapshot();
    let exit = MihomoExitLog::new(
        running.pid(),
        generation,
        status,
        stop_outcome,
        &rt.last_mihomo_stderr,
    );
    if !rt.orphan_unconfirmed {
        clear_mihomo_state(state_path);
    }
    rt.session_generation = rt.session_generation.wrapping_add(1);
    rt.tun_up = false;
    rt.tun_interface_confirmed = false;
    rt.tun_baseline = Arc::default();
    rt.exit_probe_generation = 0;
    rt.stop_unconfirmed = false;
    rt.killswitch_active = true;
    rt.state = ServiceState::Alert;
    let stderr_note = if rt.last_mihomo_stderr.is_empty() {
        String::new()
    } else {
        format!("；stderr: {}", rt.last_mihomo_stderr.join(" | "))
    };
    let stop_note = stop_outcome
        .map(|outcome| format!("，停核结果={}", stop_outcome_label(outcome)))
        .unwrap_or_default();
    rt.last_error = Some(format!(
        "mihomo 内核异常退出（exit_code={:?}{stop_note}），已释放会话状态并进入告警{stderr_note}",
        exit.exit_code()
    ));
    if let Some(cancel) = rt.patrol_cancel.take() {
        let _ = cancel.send(true);
    }
    exit.emit(rt, "reaped", None);
    exit
}

/// Stop managed `mihomo` IN PLACE while keeping `RunningMihomo` ownership inside `RuntimeState`
/// across `.await` (N-06, N-08):
/// - If the calling RPC future is cancelled mid-stop, `rt.running` STILL retains the child handle
///   so final `tunnel.stop` can affirmatively confirm process exit instead of losing ownership.
/// - If `running.stop(...)` fails, `rt.running` is retained, `rt.stop_unconfirmed = true`, and
///   `rt.tun_up` is NOT falsely cleared to `false`.
async fn stop_running_locked(
    rt: &mut RuntimeState,
    force: bool,
    grace_period: Duration,
    state_path: &Path,
) -> Result<StopOutcome, ServiceError> {
    begin_stop_locked(rt);
    let outcome = if let Some(running) = rt.running.as_mut() {
        match running.stop(force, grace_period).await {
            Ok(outcome) => outcome,
            Err(stop_err) => {
                rt.stop_unconfirmed = true;
                rt.state = ServiceState::Alert;
                return Err(stop_err);
            }
        }
    } else {
        StopOutcome::NotRunning
    };
    finish_stop_locked(rt, state_path);
    Ok(outcome)
}

fn begin_stop_locked(rt: &mut RuntimeState) {
    rt.owned_stop = None;
    // Advance generation before stopping so any concurrent patrol result is immediately stale (F-6).
    rt.session_generation = rt.session_generation.wrapping_add(1);
    if let Some(cancel) = rt.patrol_cancel.take() {
        let _ = cancel.send(true);
    }
    if rt.running.is_some() {
        // DEF-NP-02: Immediately revoke `Ready` and mark `stop_unconfirmed = true` BEFORE
        // awaiting child exit! If this stop future is cancelled mid-await (e.g. `abort()`),
        // subsequent `service.status` and `diagnostics.bundle` MUST immediately reflect `Alert`
        // + `stop_unconfirmed = true` (NEVER `Ready` or `Stopped`), and `tunnel.start` MUST stay
        // blocked until a follow-up `tunnel.stop` affirmatively confirms exit!
        rt.state = ServiceState::Alert;
        rt.stop_unconfirmed = true;
        let stop_note = "停止受管 mihomo 内核进行中或被取消，子进程退出尚未确认（stop_unconfirmed=true）；请再次调用 tunnel.stop 确认退出";
        rt.last_error = Some(match (&rt.last_error, &rt.last_tun_diagnostic) {
            (Some(error), Some(diagnostic)) if error == diagnostic => {
                format!("{error}；{stop_note}")
            }
            _ => stop_note.into(),
        });
    }
}

fn finish_stop_locked(rt: &mut RuntimeState, state_path: &Path) {
    // Clear ownership, persisted state file, & `tun_up` ONLY AFTER process exit is affirmatively confirmed
    // AND no unconfirmed startup orphan remains (P1-C)!
    if !rt.orphan_unconfirmed {
        clear_mihomo_state(state_path);
    }
    rt.running = None;
    rt.stop_unconfirmed = false;
    rt.tun_up = false;
    rt.tun_interface_confirmed = false;
    rt.tun_baseline = Arc::default();
    rt.exit_probe_generation = 0;
}

fn reset_stopped_state(rt: &mut RuntimeState) {
    rt.state = ServiceState::Stopped;
    rt.killswitch_active = false;
    rt.config_desync_locked = false;
    rt.crash_fallback_dispatched = false;
    rt.last_error = None;
    rt.initial_probe_diagnostic = None;
    rt.probe_tracker.reset();
}

#[derive(Debug)]
struct TunConfirmationFailure {
    reason: &'static str,
    attempts: u32,
    elapsed: Duration,
    last_snapshot: TunEvidence,
    last_command_error: Option<(&'static str, &'static str)>,
}

async fn wait_for_tun_cancellation(
    signal: &mut watch::Receiver<TunCancellation>,
    revision: u64,
    session: &mut Option<RpcSessionContext>,
) -> &'static str {
    tokio::select! {
        _ = signal.wait_for(|c| c.shutting_down || c.revision != revision) => "收到取消或关闭信号",
        _ = async {
            if let Some(session) = session {
                let _ = session.session_rx.wait_for(|s| s.epoch != session.conn_epoch).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => "启动会话已吊销",
    }
}

async fn confirm_tun(
    running: &mut RunningMihomo,
    env_ops: Arc<dyn EnvOperations>,
    legacy_port: u16,
    (baseline, uplink): (Arc<BTreeSet<String>>, Option<MacosUplink>),
    (events, lifecycle): (&mut RouteEvents, &TunLifecycleLog),
    (mut signal, revision): (watch::Receiver<TunCancellation>, u64),
    mut session: Option<RpcSessionContext>,
) -> Result<(), TunConfirmationFailure> {
    let pid = running.pid();
    let mut observed = false;
    converge_tun(
        || {
            let env = Arc::clone(&env_ops);
            let baseline = Arc::clone(&baseline);
            let uplink = uplink.clone();
            async move {
                tokio::task::spawn_blocking(move || env.tun_evidence(pid, legacy_port, &baseline, uplink.as_ref()))
                    .await
                    .unwrap_or_else(|_| TunEvidence::error("TUN inspection", "worker failed"))
            }
        },
        running.wait_for_exit(),
        wait_for_tun_cancellation(&mut signal, revision, &mut session),
        events,
        Duration::from_secs(5),
        |sample, attempts, elapsed| {
            if !observed {
                if let Some(interface) = sample.observed_interface() {
                    observed = true;
                    lifecycle.emit("tun_observed", pid, || serde_json::json!({
                        "interface": interface, "attempts": attempts, "elapsed_ms": elapsed.as_millis(),
                    }));
                }
            }
            if sample.confirmed() {
                lifecycle.emit("tun_confirmed", pid, || serde_json::json!({
                    "interface": sample.confirmed_interface(), "attempts": attempts,
                    "elapsed_ms": elapsed.as_millis(),
                }));
            }
        },
    )
    .await
}

async fn converge_tun<S, F>(
    mut snapshot: S,
    exited: impl std::future::Future<Output = &'static str>,
    cancelled: impl std::future::Future<Output = &'static str>,
    events: &mut RouteEvents,
    timeout: Duration,
    mut observe: impl FnMut(&TunEvidence, u32, Duration),
) -> Result<(), TunConfirmationFailure>
where
    S: FnMut() -> F,
    F: std::future::Future<Output = TunEvidence>,
{
    let start = tokio::time::Instant::now();
    let deadline = tokio::time::sleep_until(start + timeout);
    tokio::pin!(deadline, exited, cancelled);
    let mut attempts = 0;
    let mut last_snapshot = TunEvidence::default();
    let mut last_command_error = None;
    let mut delay = Duration::from_millis(200);
    let reason = loop {
        attempts += 1;
        let sample = tokio::select! {
            biased;
            reason = &mut cancelled => break reason,
            reason = &mut exited => break reason,
            _ = &mut deadline => break "双栈 TUN 证据收敛超时",
            sample = snapshot() => sample,
        };
        observe(&sample, attempts, start.elapsed());
        if sample.confirmed() {
            return Ok(());
        }
        last_command_error = sample.command_error;
        if last_command_error.is_none() {
            last_snapshot = sample;
        }

        tokio::select! {
            biased;
            reason = &mut cancelled => break reason,
            reason = &mut exited => break reason,
            _ = &mut deadline => break "双栈 TUN 证据收敛超时",
            _ = events.changed() => {},
            _ = tokio::time::sleep(delay) => {
                delay = (delay * 2).min(Duration::from_millis(800));
            },
        }
    };
    Err(TunConfirmationFailure {
        reason,
        attempts,
        elapsed: start.elapsed(),
        last_snapshot,
        last_command_error,
    })
}

async fn probe_macos_uplink(
    env: &Arc<dyn EnvOperations>,
    teamkey: &TeamKey,
) -> Result<Option<MacosUplink>, ServiceError> {
    let env = Arc::clone(env);
    let relay_server = teamkey.relay.server.clone();
    tokio::task::spawn_blocking(move || env.macos_physical_uplink(&relay_server))
        .await
        .map_err(|_| ServiceError::Internal("macOS 物理上联检测任务异常".into()))?
}

async fn recheck_scoped_uplink(
    env: &Arc<dyn EnvOperations>,
    teamkey: &TeamKey,
    uplink: Option<&MacosUplink>,
) -> Result<(), ServiceError> {
    if uplink.is_some_and(MacosUplink::is_scoped)
        && probe_macos_uplink(env, teamkey).await?.as_ref() != uplink
    {
        return Err(MacosUplinkError::Changed.into());
    }
    Ok(())
}

fn write_killswitch_config(
    config: &ServiceConfig,
    teamkey: &TeamKey,
    port: u16,
    secret: &str,
    uplink: Option<&MacosUplink>,
) -> Result<(), ServiceError> {
    let opts = CompileOptions {
        controller_port: port,
        controller_secret: secret.to_owned(),
        log_level: None,
        macos_uplink: uplink.map(|uplink| uplink.interface().to_owned()),
        allow_documentation_ips: config.allow_documentation_ips_in_compiler,
    };
    let report = compile_killswitch_config(teamkey, &opts)?;
    atomic_write_protected_file(&config.runtime_yaml_path, report.runtime_yaml.as_bytes())
}

fn revoke_tun_proof(rt: &mut RuntimeState, reason: &str) {
    rt.tun_interface_confirmed = false;
    rt.exit_probe_generation = 0;
    rt.state = ServiceState::Alert;
    rt.last_error = Some(reason.into());
}

fn verify_reload_child_alive(rt: &mut RuntimeState) -> Result<u32, String> {
    let running = rt.running.as_mut().ok_or("受管 mihomo 已停止")?;
    match running.try_check_exited() {
        Ok(None) => Ok(running.pid()),
        Ok(Some(_)) => Err("受管 mihomo 已退出".into()),
        Err(_) => Err("无法确认受管 mihomo 存活".into()),
    }
}

async fn verify_reloaded_tun(
    runtime: &Arc<Mutex<RuntimeState>>,
    env: &Arc<dyn EnvOperations>,
    legacy_port: u16,
    uplink: Option<&MacosUplink>,
) -> Result<u32, String> {
    let (pid, baseline, generation) = {
        let mut rt = runtime.lock().await;
        let pid = verify_reload_child_alive(&mut rt)?;
        (pid, Arc::clone(&rt.tun_baseline), rt.session_generation)
    };
    let env = Arc::clone(env);
    let uplink = uplink.cloned();
    let snapshot = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            env.tun_evidence(pid, legacy_port, &baseline, uplink.as_ref())
        }),
    )
    .await
    .map_err(|_| "重载后双栈路由重新采样超时")?
    .map_err(|_| "重载后双栈路由重新采样任务异常")?;
    if !snapshot.confirmed() {
        return Err(format!(
            "重载后双栈路由保护未确认：{}",
            snapshot.diagnostic()
        ));
    }
    let mut rt = runtime.lock().await;
    if rt.session_generation != generation || verify_reload_child_alive(&mut rt)? != pid {
        return Err("重载后双栈路由验证期间受管进程已变更".into());
    }
    Ok(pid)
}

async fn reload_inplace_killswitch(
    config: &ServiceConfig,
    env: &Arc<dyn EnvOperations>,
    runtime: &Arc<Mutex<RuntimeState>>,
    teamkey: &TeamKey,
    owner: ReloadOwner,
    prior_put_ordered: bool,
    (controller, port, secret): (&MihomoControllerClient, u16, &str),
) -> Result<Option<MacosUplink>, String> {
    {
        let mut rt = runtime.lock().await;
        if !owner.matches(&rt) {
            return Err("原地重载前受管内核已变更".into());
        }
        revoke_tun_proof(&mut rt, "正在原地重载 Kill-Switch，双栈路由保护待重验");
    }
    let uplink = match probe_macos_uplink(env, teamkey).await {
        Ok(uplink) => uplink,
        Err(err) => {
            // If applications could not be terminated, keep the old tunnel
            // and try to close open connections without loading an unbound config.
            let close = controller.close_all_connections().await;
            return Err(format!(
                "无法验证物理上联：{err}；切断既有连接={}",
                close.is_ok()
            ));
        }
    };
    if !owner.matches(&*runtime.lock().await) {
        return Err("探测上联期间受管内核已变更".into());
    }
    if let Err(err) = write_killswitch_config(config, teamkey, port, secret, uplink.as_ref()) {
        let close = controller.close_all_connections().await;
        return Err(format!(
            "原地 Kill-Switch 配置编译/写盘失败：{err}；切断既有连接={}",
            close.is_ok()
        ));
    }
    let reload = controller.reload_config(&config.runtime_yaml_path).await;
    let close = controller.close_all_connections().await;
    reload.map_err(|e| format!("原地 Kill-Switch PUT /configs 失败（旧内核不可控）：{e}"))?;
    close.map_err(|e| {
        format!("原地 Kill-Switch DELETE /connections 失败（旧连接未确认切断）：{e}")
    })?;
    if !prior_put_ordered {
        return Err("已尝试原地 REJECT 并切断既有连接，在途普通 PUT 的执行顺序仍未确认".into());
    }
    verify_reloaded_tun(runtime, env, config.legacy_singbox_port, uplink.as_ref()).await?;
    Ok(uplink)
}

fn record_tun_confirmation_failure(
    rt: &mut RuntimeState,
    operation: &str,
    running: &RunningMihomo,
    failure: &TunConfirmationFailure,
) -> String {
    let errors = failure
        .last_command_error
        .map_or_else(String::new, |(command, error)| {
            format!("；{command}={error}")
        });
    let diagnostic = format!(
        "{operation}未检测到活跃 TUN 虚拟网卡与路由接管证据（tun_interface_confirmed=false）：{}，pid={}，尝试={}，耗时={}ms；{}{}；mihomo 事件=[{}]",
        failure.reason, running.pid(), failure.attempts, failure.elapsed.as_millis(), failure.last_snapshot.diagnostic(),
        errors, running.startup_events().join(", "),
    );
    rt.last_error = Some(diagnostic.clone());
    rt.last_tun_diagnostic = Some(diagnostic.clone());
    rt.tun_diagnostic_writer.enqueue(diagnostic.clone());
    diagnostic
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item80_r2_bounded_logger_counts_drops_while_sink_is_blocked() {
        let (entered, entered_rx) = mpsc::channel();
        let (release, blocked) = mpsc::channel::<()>();
        let writer = TunDiagnosticWriter::new(move |message| {
            let _ = entered.send(message.to_owned());
            let _ = blocked.recv();
            Ok(())
        });
        writer.enqueue("first".into());
        assert_eq!(
            entered_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            "first"
        );
        for _ in 0..20 {
            writer.enqueue("bounded snapshot".into());
        }
        assert_eq!(writer.enqueue_drops.load(Ordering::Relaxed), 12);
        assert_eq!(writer.write_failures.load(Ordering::Relaxed), 0);
        drop(release);
    }

    #[test]
    fn item80_r3_logger_distinguishes_stderr_write_errors_from_enqueue_drops() {
        let writer = TunDiagnosticWriter::new(|_| Err(std::io::ErrorKind::BrokenPipe.into()));
        writer.enqueue("test".into());
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while writer.write_failures.load(Ordering::Relaxed) == 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(writer.write_failures.load(Ordering::Relaxed), 1);
        assert_eq!(writer.enqueue_drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn item80_convergence_waits_for_delayed_routes_and_reports_exact_timeout() {
        use std::future::{pending, ready};
        let mut observer = RouteEvents::disabled();
        let mut attempts = 0;
        converge_tun(
            || {
                attempts += 1;
                ready(TunEvidence {
                    legacy_confirmed: attempts > 1,
                    ..TunEvidence::default()
                })
            },
            pending(),
            pending(),
            &mut observer,
            Duration::from_secs(2),
            |_, _, _| {},
        )
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        let failure = converge_tun(
            || {
                ready(TunEvidence {
                    interfaces: vec![crate::env_inspect::TunCandidate {
                        interface: "utun11".into(),
                        in_baseline: false,
                        active: true,
                        flags: "UP,RUNNING".into(),
                        has_ipv4: true,
                        has_ipv6: true,
                        missing_ipv4: vec!["1.1.1.0/24".into()],
                        missing_ipv6: Vec::new(),
                        route_conflicts: Vec::new(),
                    }],
                    ..TunEvidence::default()
                })
            },
            pending(),
            pending(),
            &mut observer,
            Duration::from_millis(60),
            |_, _, _| {},
        )
        .await
        .unwrap_err();
        assert!(failure.reason.contains("超时"));
        assert_eq!(failure.attempts, 1);
        assert!(failure.last_snapshot.diagnostic().contains("1.1.1.0/24"));
    }

    #[tokio::test]
    async fn item80_convergence_interrupts_pending_snapshot_on_exit_or_stop() {
        use std::future::pending;
        let mut observer = RouteEvents::disabled();
        let started = tokio::time::Instant::now();
        let failure = converge_tun(
            pending,
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                "exited"
            },
            pending(),
            &mut observer,
            Duration::from_secs(5),
            |_, _, _| {},
        )
        .await
        .unwrap_err();
        assert_eq!(failure.reason, "exited");
        assert!(started.elapsed() < Duration::from_secs(2));
        let (tx, mut rx) = watch::channel(TunCancellation::default());
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.send_modify(|s| s.revision += 1);
        });
        let failure = converge_tun(
            pending,
            pending(),
            wait_for_tun_cancellation(&mut rx, 0, &mut None),
            &mut observer,
            Duration::from_secs(5),
            |_, _, _| {},
        )
        .await
        .unwrap_err();
        sender.await.unwrap();
        assert!(failure.reason.contains("取消"));
        assert!(failure.elapsed < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn item80_r5_offline_publication_rejects_cancelled_stage_and_preserves_memory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let validator = dir.path().join("test-mihomo");
        fs::write(&validator, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&validator, fs::Permissions::from_mode(0o700)).unwrap();
        let target = dir.path().join("runtime.yaml");
        atomic_write_protected_file(&target, b"synthetic old config").unwrap();

        for signal in [
            TunCancellation {
                revision: 1,
                shutting_down: false,
                ..TunCancellation::default()
            },
            TunCancellation {
                revision: 0,
                shutting_down: true,
                ..TunCancellation::default()
            },
        ] {
            let stage =
                stage_runtime_config(&validator, dir.path(), &target, "synthetic new config")
                    .unwrap();
            let mut cached = Some(Zeroizing::new(String::from("synthetic old subscription")));
            let result = GuardService::publish_offline_subscription(
                signal,
                0,
                stage,
                &mut cached,
                Zeroizing::new(String::from("cancelled subscription")),
            );
            assert!(matches!(result, Err(ServiceError::ConflictDetected(_))));
            assert_eq!(cached.unwrap().as_str(), "synthetic old subscription");
            assert_eq!(fs::read(&target).unwrap(), b"synthetic old config");
        }
    }

    #[test]
    fn f15_windows_system_proxy_diagnostic_is_not_misleading_ok_true() {
        let win_check = build_system_proxy_diagnostic_check(true, false);
        assert_eq!(win_check.name, "system_proxy");
        assert!(!win_check.ok);
        assert!(win_check.detail.contains("不适用"));
        assert!(win_check.detail.contains("HKCU"));
        assert!(!win_check.detail.contains("未检测到冲突系统代理"));

        let mac_clean = build_system_proxy_diagnostic_check(false, false);
        assert!(mac_clean.ok);
        let mac_dirty = build_system_proxy_diagnostic_check(false, true);
        assert!(!mac_dirty.ok);

        // P0-D: Tri-state Windows registry diagnostic reflects real Disabled / Enabled / Unknown.
        let win_disabled =
            build_system_proxy_diagnostic_check_with_state(true, DetectionState::Disabled);
        assert!(win_disabled.ok);
        let win_enabled =
            build_system_proxy_diagnostic_check_with_state(true, DetectionState::Enabled);
        assert!(!win_enabled.ok);
        assert!(win_enabled.detail.contains("HKCU"));
        let win_unknown =
            build_system_proxy_diagnostic_check_with_state(true, DetectionState::Unknown);
        assert!(!win_unknown.ok);
    }

    #[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
    #[tokio::test]
    async fn flclash_native_mihomo_restarts_via_authenticated_rpc_and_production_enumeration() {
        use std::future::Future;
        use std::net::{Ipv4Addr, TcpListener};
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::pin::Pin;
        use std::process::{Child, Command, Stdio};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
        use base64::Engine;
        use shared_types::ipc::{
            error_codes, methods, ConflictProcess, RpcId, RpcRequest, ServiceStatusResult,
            TeamKeyImportParams, TunnelStartResult,
        };
        use shared_types::{
            generate_keypair, seal_teamkey_to_json_with_policy, DnsProfile, RelayConfig,
            TeamConstraints, TeamKey, ValidationPolicy, DEFAULT_CLAUDE_DOMAINS,
            TEAMKEY_SCHEMA_VERSION,
        };
        use tokio::sync::watch;

        use crate::config::{
            IntegrityManifest, IpcConfig, PeerAuthConfig, ProbeConfig, ServiceConfig,
            DEFAULT_MAX_IPC_FRAME_BYTES, DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
        };
        use crate::fetcher::FetcherPolicy;
        use crate::flclash::{live_identity, system_sample_for_process_tree, Evidence};
        use crate::integrity::compute_file_sha256;
        use crate::ipc::{bind_unix_listener, send_unix_rpc_with_handshake, serve_unix_listener};
        use crate::probe::{ExitProbeRunner, ProbeRoundOutcome};

        struct ChildGuard(Vec<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        struct AlwaysMatchProbe(Ipv4Addr);
        impl ExitProbeRunner for AlwaysMatchProbe {
            fn run_round<'a>(
                &'a self,
                _probe_urls: &'a [String],
                _expected_exit_ip: Ipv4Addr,
            ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
                let ip = self.0;
                Box::pin(async move {
                    ProbeRoundOutcome::Matched {
                        observed_ip: ip,
                        host: "probe-primary.example.test".into(),
                        attempts: Vec::new(),
                    }
                })
            }
        }

        struct ProductionTreeEnvOps {
            samples: AtomicUsize,
            last_complete: AtomicBool,
            observed_pids: StdMutex<Vec<Vec<u32>>>,
        }

        impl ProductionTreeEnvOps {
            fn new() -> Self {
                Self {
                    samples: AtomicUsize::new(0),
                    last_complete: AtomicBool::new(false),
                    observed_pids: StdMutex::new(Vec::new()),
                }
            }
        }

        impl EnvOperations for ProductionTreeEnvOps {
            fn flclash_sample(&self, deadline: std::time::Instant) -> crate::flclash::Sample {
                self.samples.fetch_add(1, Ordering::SeqCst);
                let sample = system_sample_for_process_tree(std::process::id(), &[], deadline);
                self.last_complete.store(sample.complete, Ordering::SeqCst);
                let pids: Vec<u32> = sample
                    .instances
                    .iter()
                    .filter_map(|(inst, ev)| (*ev == Evidence::Unknown).then_some(inst.pid))
                    .collect();
                self.observed_pids.lock().unwrap().push(pids);
                sample
            }

            fn inspect(
                &self,
                _managed_mihomo_pid: Option<u32>,
                _legacy_port: u16,
                _shell_profiles: &[PathBuf],
            ) -> EnvInspectResult {
                EnvInspectResult {
                    system_proxy_enabled: false,
                    system_proxy_state: DetectionState::Disabled,
                    conflict_detection_state: DetectionState::Disabled,
                    conflict_processes: Vec::new(),
                    tun_interfaces: vec!["utun9".into()],
                    legacy_rollout_findings: Vec::new(),
                }
            }

            fn detect_conflicts(
                &self,
                _managed_mihomo_pid: Option<u32>,
            ) -> Result<Vec<ConflictProcess>, ServiceError> {
                Ok(Vec::new())
            }

            fn disable_system_proxy(&self) -> Result<(), ServiceError> {
                Ok(())
            }

            fn stop_legacy_singbox(&self, _legacy_port: u16) -> Result<Vec<u32>, ServiceError> {
                Ok(Vec::new())
            }
        }

        fn compile_c(dir: &Path, name: &str, src: &str) -> PathBuf {
            let c_path = dir.join(format!("{name}.c"));
            let out_path = dir.join(name);
            fs::write(&c_path, src).unwrap();
            let status = Command::new("cc")
                .args(["-O2", "-Wall", "-Wextra"])
                .arg(&c_path)
                .arg("-o")
                .arg(&out_path)
                .status()
                .expect("failed invoking macOS C compiler");
            assert!(status.success(), "cc failed compiling {name}");
            fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755)).unwrap();
            out_path
        }

        const NATIVE_MIHOMO_C: &str = r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;
static void on_term(int sig) { (void)sig; running = 0; }

static void trim_value(char *s) {
    char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '"' || *p == '\'') p++;
    size_t n = strlen(p);
    while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == '\n' || p[n - 1] == ' '
                     || p[n - 1] == '\t' || p[n - 1] == '"' || p[n - 1] == '\'')) {
        p[--n] = '\0';
    }
    memmove(s, p, n + 1);
}

static int has_bearer_auth(const char *req, const char *secret) {
    if (secret[0] == '\0') return 1;
    char expected[320];
    snprintf(expected, sizeof(expected), "authorization: Bearer %s", secret);
    size_t exp_len = strlen(expected);
    const char *line = req;
    while (line && *line) {
        const char *eol = strstr(line, "\r\n");
        size_t len = eol ? (size_t)(eol - line) : strlen(line);
        if (len == exp_len && strncasecmp(line, expected, exp_len) == 0) return 1;
        if (!eol) break;
        line = eol + 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *cfg_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0) return 0;
        if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) cfg_path = argv[++i];
    }
    if (!cfg_path) return 2;

    FILE *f = fopen(cfg_path, "r");
    if (!f) return 3;
    int port = 0;
    char secret[256] = {0};
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "external-controller:", 20) == 0) {
            char val[256];
            strncpy(val, line + 20, sizeof(val) - 1);
            val[sizeof(val) - 1] = '\0';
            trim_value(val);
            char *colon = strrchr(val, ':');
            if (colon) port = atoi(colon + 1);
        } else if (strncmp(line, "secret:", 7) == 0) {
            strncpy(secret, line + 7, sizeof(secret) - 1);
            secret[sizeof(secret) - 1] = '\0';
            trim_value(secret);
        }
    }
    fclose(f);
    if (port <= 0 || port > 65535) return 4;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 5;
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 6;
    if (listen(srv, 16) != 0) return 7;

    struct sigaction sa = {0};
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    char ready_path[1024];
    snprintf(ready_path, sizeof(ready_path), "%s.ready", cfg_path);
    FILE *rf = fopen(ready_path, "w");
    if (rf) { fputs("ready\n", rf); fclose(rf); }

    char unhealthy_path[1024];
    snprintf(unhealthy_path, sizeof(unhealthy_path), "%s.unhealthy", cfg_path);
    char hits_path[1024];
    snprintf(hits_path, sizeof(hits_path), "%s.version_hits.%d", cfg_path, (int)getpid());

    while (running) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (!running) break;
            continue;
        }
        char req[4096];
        size_t total = 0;
        while (total + 1 < sizeof(req)) {
            ssize_t n = read(cli, req + total, sizeof(req) - 1 - total);
            if (n <= 0) break;
            total += (size_t)n;
            req[total] = '\0';
            if (strstr(req, "\r\n\r\n") != NULL) break;
        }
        if (total > 0) {
            const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            if (!has_bearer_auth(req, secret)) {
                resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strncmp(req, "GET /version ", 13) == 0) {
                if (access(unhealthy_path, F_OK) == 0) {
                    resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else {
                    FILE *hf = fopen(hits_path, "a");
                    if (hf) { fputs("version\n", hf); fclose(hf); }
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"version\":\"v1.19.32\"}";
                }
            } else if (strncmp(req, "GET /configs ", 13) == 0 || strncmp(req, "GET /proxies ", 13) == 0) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            } else if (strncmp(req, "DELETE /connections", 19) == 0 || strncmp(req, "PUT /configs", 12) == 0) {
                resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            (void)write(cli, resp, strlen(resp));
        }
        close(cli);
    }
    close(srv);
    return 0;
}
"#;

        let dir = tempfile::TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        let state_dir = dir.path().join("ClaudeGuard");
        let data_dir = state_dir.join("data");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        config_compiler::init_verified_product_root(&state_dir).unwrap();
        config_compiler::create_private_dir_all_0700(&data_dir, "test data dir").unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let mihomo_bin = compile_c(&bin_dir, "mihomo", NATIVE_MIHOMO_C);
        let unrelated_bin = compile_c(
            dir.path(),
            "unrelated-tool",
            "#include <unistd.h>\nint main(void){pause();return 0;}\n",
        );
        let unnamed_bg_bin = compile_c(
            dir.path(),
            "bg-worker",
            r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
    if (listen(fd, 4) != 0) return 3;
    if (argc > 1) {
        FILE *f = fopen(argv[1], "w");
        if (f) { fputs("ready\n", f); fclose(f); }
    }
    pause();
    return 0;
}
"#,
        );

        let geoip_path = data_dir.join("geoip.metadb");
        let geosite_path = data_dir.join("geosite.dat");
        fs::write(&geoip_path, b"synthetic-offline-geoip-metadb-v1").unwrap();
        fs::write(&geosite_path, b"synthetic-offline-geosite-dat-v1").unwrap();
        fs::set_permissions(&geoip_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&geosite_path, fs::Permissions::from_mode(0o644)).unwrap();

        let (sk, vk) = generate_keypair().unwrap();
        let sock_path = state_dir.join("claude-guard.sock");
        let token = "native-mihomo-rpc-test-token";
        let runtime_yaml_path = data_dir.join("runtime.yaml");
        let cfg = ServiceConfig {
            ipc: IpcConfig {
                endpoint: sock_path.to_string_lossy().into_owned(),
                unix_socket_mode: 0o600,
                unix_socket_owner_uid: None,
                unix_socket_group: None,
                max_frame_bytes: DEFAULT_MAX_IPC_FRAME_BYTES,
                max_concurrent_connections: 32,
                read_timeout: Duration::from_secs(10),
                write_timeout: Duration::from_secs(10),
                max_total_inflight_bytes: DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
            },
            peer_auth: PeerAuthConfig {
                allowed_executables: vec![std::env::current_exe().unwrap()],
                allowed_uids: None,
                handshake_token: Some(Zeroizing::new(token.into())),
                handshake_token_path: None,
            },
            verifying_key: vk,
            validation_policy: ValidationPolicy::allow_documentation(),
            allow_documentation_ips_in_compiler: true,
            mihomo_bin: mihomo_bin.clone(),
            data_dir: data_dir.clone(),
            runtime_yaml_path: runtime_yaml_path.clone(),
            teamkey_path: state_dir.join("teamkey.bin"),
            integrity: IntegrityManifest {
                mihomo_sha256: compute_file_sha256(&mihomo_bin, "mihomo").unwrap(),
                geoip_metadb_sha256: compute_file_sha256(&geoip_path, "geoip").unwrap(),
                geosite_dat_sha256: Some(compute_file_sha256(&geosite_path, "geosite").unwrap()),
                require_geosite_dat: true,
                wintun_dll_sha256: None,
                require_wintun_dll: false,
                enforce_unix_permissions: true,
            },
            fetcher_policy: FetcherPolicy::strict(),
            probe: ProbeConfig {
                enabled: true,
                request_timeout: Duration::from_secs(3),
                initial_retry_delay: ProbeConfig::default().initial_retry_delay,
                patrol_interval: Duration::from_secs(60),
                alert_threshold: 2,
            },
            mihomo_startup_timeout: Duration::from_secs(5),
            mihomo_stop_grace_period: Duration::from_secs(2),
            legacy_singbox_port: 17890,
            shell_profile_paths: Vec::new(),
            resolve_console_user_profiles: false,
            enforce_precheck_conflicts: true,
        };

        let env = Arc::new(ProductionTreeEnvOps::new());
        let svc = Arc::new(
            GuardService::with_hooks(
                cfg,
                Arc::new(AlwaysMatchProbe("198.51.100.95".parse().unwrap())),
                env.clone(),
            )
            .unwrap(),
        );
        let listener = bind_unix_listener(&sock_path, 0o600).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve_unix_listener(listener, svc.clone(), shutdown_rx));

        let mut pubkey_bytes = [0u8; 32];
        for (i, b) in pubkey_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(23);
        }
        let tk = TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: "member-native-mihomo-test".into(),
            issued_at: "2026-12-01T08:00:00Z".into(),
            dns_profile: DnsProfile::Cn,
            relay: RelayConfig {
                server: "203.0.113.10".into(),
                port: 443,
                uuid: uuid::Uuid::new_v4().to_string(),
                flow: "xtls-rprx-vision".into(),
                sni: "www.icloud.com".into(),
                fingerprint: "chrome".into(),
                public_key: URL_SAFE_NO_PAD.encode(pubkey_bytes),
                short_id: "0123abcd".into(),
            },
            constraints: TeamConstraints {
                expected_exit_ip: "198.51.100.95".into(),
                probe_urls: vec!["https://probe-primary.example.test/ip".into()],
                claude_domains: DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            },
        };
        let sealed =
            seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
                .unwrap();
        let import_req = RpcRequest::with_typed_params(
            RpcId::Number(1),
            methods::TEAMKEY_IMPORT,
            &TeamKeyImportParams {
                raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
            },
        )
        .unwrap();
        let import_reply = send_unix_rpc_with_handshake(&sock_path, Some(token), &import_req)
            .await
            .unwrap();
        assert!(
            import_reply.is_success(),
            "teamkey.import failed: {import_reply:?}"
        );

        // Keep normal unrelated processes running across every start/restart control.
        let mut children = ChildGuard(Vec::new());
        children.0.push(
            Command::new("/bin/sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        children.0.push(
            Command::new(&unrelated_bin)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let rpc_start = |id: i64| {
            let sock = sock_path.clone();
            async move {
                let req = RpcRequest::with_typed_params(
                    RpcId::Number(id),
                    methods::TUNNEL_START,
                    &TunnelStartParams {
                        personal_yaml_opt: None,
                    },
                )
                .unwrap();
                send_unix_rpc_with_handshake(&sock, Some(token), &req)
                    .await
                    .unwrap()
            }
        };
        let rpc_status = |id: i64| {
            let sock = sock_path.clone();
            async move {
                let req = RpcRequest::with_typed_params(
                    RpcId::Number(id),
                    methods::SERVICE_STATUS,
                    &serde_json::json!({"observe_only": true}),
                )
                .unwrap();
                let resp = send_unix_rpc_with_handshake(&sock, Some(token), &req)
                    .await
                    .unwrap();
                serde_json::from_value::<ServiceStatusResult>(resp.result().unwrap().clone())
                    .unwrap()
            }
        };
        let version_hits = |pid: u32| -> usize {
            let p = PathBuf::from(format!(
                "{}.version_hits.{pid}",
                runtime_yaml_path.display()
            ));
            fs::read_to_string(p)
                .map(|s| s.lines().count())
                .unwrap_or(0)
        };

        // 1. First authenticated RPC start with real native `mihomo` image & unrelated children.
        let r1 = rpc_start(10).await;
        let res1: TunnelStartResult =
            serde_json::from_value(r1.result().expect("start 1 must succeed").clone()).unwrap();
        assert_eq!(res1.state, ServiceState::Ready);
        assert_eq!(env.samples.load(Ordering::SeqCst), 2);
        assert!(env.last_complete.load(Ordering::SeqCst));
        let pid1 = rpc_status(11).await.mihomo_pid.unwrap();
        let id1 = live_identity(pid1).unwrap();
        assert_eq!(id1.image.file_name().unwrap(), "mihomo");
        assert!(id1.signing_id.is_some());
        let hits1_before = version_hits(pid1);
        assert!(
            hits1_before >= 1,
            "gen1 controller must answer authenticated GET /version"
        );

        // 2. Second authenticated RPC start (own restart): production enumeration discovers
        //    real native `mihomo` gen1 in both E1 and E2, controller health_check runs on
        //    gen1 between E1/E2, and Guard replaces gen1 with a fresh native `mihomo` gen2.
        let r2 = rpc_start(20).await;
        let res2: TunnelStartResult =
            serde_json::from_value(r2.result().expect("restart 2 must succeed").clone()).unwrap();
        assert_eq!(res2.state, ServiceState::Ready);
        assert_eq!(env.samples.load(Ordering::SeqCst), 4);
        assert!(env.last_complete.load(Ordering::SeqCst));
        {
            let log = env.observed_pids.lock().unwrap();
            assert!(
                log[2].contains(&pid1) && log[3].contains(&pid1),
                "production enumeration E1/E2 must actually observe own native mihomo pid1={pid1}: {log:?}"
            );
        }
        assert!(
            version_hits(pid1) > hits1_before,
            "restart must verify live controller health between E1 and E2"
        );
        let pid2 = rpc_status(21).await.mihomo_pid.unwrap();
        let id2 = live_identity(pid2).unwrap();
        assert_ne!(id1, id2);
        assert_eq!(id2.image.file_name().unwrap(), "mihomo");
        assert!(id2.signing_id.is_some());

        // 3. Negative control: when own child's controller fails health check, restart refuses.
        let unhealthy_flag = PathBuf::from(format!("{}.unhealthy", runtime_yaml_path.display()));
        fs::write(&unhealthy_flag, b"1").unwrap();
        let r_unhealthy = rpc_start(30).await;
        let err_unhealthy = r_unhealthy
            .error()
            .expect("unhealthy controller must refuse restart");
        assert_eq!(err_unhealthy.code, error_codes::FLCLASH_REFUSED);
        assert_eq!(
            err_unhealthy.data.as_ref().unwrap()["unknown_basis"],
            "MODE_OR_IDENTITY_UNVERIFIED"
        );
        assert_eq!(env.samples.load(Ordering::SeqCst), 6);
        assert_eq!(rpc_status(31).await.mihomo_pid, Some(pid2));
        fs::remove_file(&unhealthy_flag).unwrap();

        // 4. Negative control: unnamed background core listening on loopback TCP cannot be
        //    excluded (retained as Unknown AND marks enumeration incomplete) and blocks restart.
        let bg_ready = dir.path().join("bg.ready");
        let mut bg_child = Command::new(&unnamed_bg_bin)
            .arg(&bg_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let bg_pid = bg_child.id();
        for _ in 0..300 {
            if bg_ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(bg_ready.exists());
        let r_bg = rpc_start(40).await;
        let err_bg = r_bg
            .error()
            .expect("unnamed background listener must refuse restart");
        assert_eq!(err_bg.code, error_codes::FLCLASH_REFUSED);
        assert_eq!(
            err_bg.data.as_ref().unwrap()["reasons"],
            serde_json::json!(["MODE_UNKNOWN"])
        );
        assert!(!env.last_complete.load(Ordering::SeqCst));
        {
            let log = env.observed_pids.lock().unwrap();
            assert!(
                log.last().unwrap().contains(&bg_pid),
                "production enumeration must retain unnamed background pid={bg_pid}"
            );
        }
        assert_eq!(rpc_status(41).await.mihomo_pid, Some(pid2));
        let _ = bg_child.kill();
        let _ = bg_child.wait();

        // 5. Negative control: second unowned real native `mihomo` blocks restart.
        let extra_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let extra_cfg = dir.path().join("other-mihomo.yaml");
        fs::write(
            &extra_cfg,
            format!("external-controller: 127.0.0.1:{extra_port}\nsecret: other-secret\n"),
        )
        .unwrap();
        let mut other_mihomo = Command::new(&mihomo_bin)
            .args([
                "-d",
                dir.path().to_str().unwrap(),
                "-f",
                extra_cfg.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let extra_ready = PathBuf::from(format!("{}.ready", extra_cfg.display()));
        for _ in 0..300 {
            if extra_ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(extra_ready.exists());
        let r_other = rpc_start(50).await;
        let err_other = r_other
            .error()
            .expect("second unowned mihomo must refuse restart");
        assert_eq!(err_other.code, error_codes::FLCLASH_REFUSED);
        assert_eq!(rpc_status(51).await.mihomo_pid, Some(pid2));
        let _ = other_mihomo.kill();
        let _ = other_mihomo.wait();

        // 6. Positive control: once unowned cores exit (unrelated children still running),
        //    external authenticated RPC restart succeeds again with a third native `mihomo`.
        let r3 = rpc_start(60).await;
        let res3: TunnelStartResult =
            serde_json::from_value(r3.result().expect("restart 3 must succeed").clone()).unwrap();
        assert_eq!(res3.state, ServiceState::Ready);
        let pid3 = rpc_status(61).await.mihomo_pid.unwrap();
        let id3 = live_identity(pid3).unwrap();
        assert_ne!(id2, id3);
        assert_eq!(id3.image.file_name().unwrap(), "mihomo");

        // Clean stop via external authenticated RPC.
        let stop_req = RpcRequest::with_typed_params(
            RpcId::Number(70),
            methods::TUNNEL_STOP,
            &TunnelStopParams { force: false },
        )
        .unwrap();
        let stop_reply = send_unix_rpc_with_handshake(&sock_path, Some(token), &stop_req)
            .await
            .unwrap();
        assert!(
            stop_reply.is_success(),
            "tunnel.stop failed: {stop_reply:?}"
        );

        shutdown_tx.send(true).unwrap();
        server.await.unwrap();
    }
}
