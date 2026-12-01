use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use config_compiler::{
    compile_runtime_config, open_and_verify_protected_file, validate_and_atomic_write,
    CompileOptions, ProtectedFileAclPolicy, MAX_RUNTIME_YAML_BYTES,
};
use shared_types::ipc::{
    DiagnosticCheck, DiagnosticsBundleResult, EnvInspectResult, OkResult, ProxiesListResult,
    ProxiesSelectParams, RpcRequest, RpcResponse, ServiceState, ServiceStatusResult,
    StopLegacySingboxResult, SubscriptionApplyParams, SubscriptionApplyResult, TeamKeyImportParams,
    TeamKeyImportResult, TunnelStartParams, TunnelStartResult, TunnelStopParams, TunnelStopResult,
    TypedRpcCall,
};
use shared_types::{open_teamkey_from_bytes_with_policy, TeamKey};
use tokio::sync::{watch, Mutex};
use zeroize::Zeroizing;

use crate::config::ServiceConfig;
use crate::controller::MihomoControllerClient;
use crate::env_inspect::{EnvOperations, SystemEnvOperations};
use crate::error::ServiceError;
use crate::fetcher::ConstrainedFetcher;
use crate::integrity::verify_integrity_manifest;
use crate::mihomo::{
    allocate_random_loopback_port, atomic_write_protected_file, generate_controller_secret,
    spawn_mihomo, RunningMihomo,
};
use crate::peer_auth::RpcSessionContext;
use crate::probe::{
    ExitProbeRunner, HttpExitProbeRunner, ProbeDecision, ProbeRoundOutcome, ProbeTracker,
};

const MAX_TEAMKEY_IMPORT_B64_BYTES: usize = 64 * 1024;
/// Maximum persisted `.teamkey` file size read at startup (R-03: prevents unbounded `fs::read`).
pub const MAX_TEAMKEY_FILE_BYTES: usize = 64 * 1024;
/// Maximum decoded `personal_yaml` byte size (8 MiB).
/// Note (F-19): `IpcConfig::default().max_frame_bytes` is 16 MiB + 64 KiB so JSON string
/// escaping + JSON-RPC envelope overhead never blocks a valid <= 8 MiB YAML payload.
pub const MAX_PERSONAL_YAML_BYTES: usize = 8 * 1024 * 1024;

struct RuntimeState {
    state: ServiceState,
    tun_up: bool,
    /// Monotonic session generation incremented on every tunnel start, stop, or crash reap (F-6, R-06).
    session_generation: u64,
    /// Fault lock engaged when hot-reload snapshot/rollback/re-apply cannot confirm disk+runtime
    /// consistency (R-04, N-06). While true, healthy exit probes MUST NOT clear `Alert` back to
    /// `Ready`; cleared only by a confirmed `tunnel.stop` or clean `tunnel.start`.
    config_desync_locked: bool,
    /// True when stopping managed `mihomo` failed to confirm process exit (N-06, N-08).
    /// While true, `running` handle is preserved, `tun_up` is NOT forced false, and diagnostics
    /// honestly report that the child process may still be running.
    stop_unconfirmed: bool,
    active_teamkey: Option<TeamKey>,
    /// Personal subscription stored in `Zeroizing<String>` to minimize lingering proxy secrets (F-20).
    personal_yaml: Option<Zeroizing<String>>,
    running: Option<RunningMihomo>,
    probe_tracker: ProbeTracker,
    last_error: Option<String>,
    /// Bounded, redacted stderr snapshot preserved from the most recent crashed `mihomo` process (F-23).
    last_mihomo_stderr: Vec<String>,
    patrol_cancel: Option<watch::Sender<bool>>,
}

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
    shutting_down: AtomicBool,
    /// Global serial lock protecting mutating lifecycle operations (`teamkey.import`,
    /// `tunnel.start`, `tunnel.stop`, `subscription.apply`) from concurrent compilation/reload races.
    operation_lock: Mutex<()>,
    runtime: Arc<Mutex<RuntimeState>>,
    fetcher: ConstrainedFetcher,
    probe_runner: Arc<dyn ExitProbeRunner>,
    env_ops: Arc<dyn EnvOperations>,
}

impl GuardService {
    /// Construct a production `GuardService` using OS environment operations and live HTTP exit probes.
    pub fn new(config: ServiceConfig) -> Result<Self, ServiceError> {
        let probe_runner: Arc<dyn ExitProbeRunner> =
            Arc::new(HttpExitProbeRunner::new(config.probe.request_timeout));
        let env_ops: Arc<dyn EnvOperations> = Arc::new(SystemEnvOperations);
        Self::with_hooks(config, probe_runner, env_ops)
    }

    /// Construct a `GuardService` with explicit probe runner and environment hooks (ideal for tests).
    pub fn with_hooks(
        config: ServiceConfig,
        probe_runner: Arc<dyn ExitProbeRunner>,
        env_ops: Arc<dyn EnvOperations>,
    ) -> Result<Self, ServiceError> {
        config.validate()?;

        let active_teamkey = load_persisted_teamkey_if_present(&config)?;
        let fetcher = ConstrainedFetcher::new(config.fetcher_policy.clone());
        let probe_tracker = ProbeTracker::new(config.probe.alert_threshold);

        let initial_token = config.peer_auth.handshake_token.clone();

        Ok(Self {
            config,
            handshake_token: std::sync::RwLock::new(initial_token),
            handshake_suspended: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            operation_lock: Mutex::new(()),
            runtime: Arc::new(Mutex::new(RuntimeState {
                state: ServiceState::Stopped,
                tun_up: false,
                session_generation: 0,
                config_desync_locked: false,
                stop_unconfirmed: false,
                active_teamkey,
                personal_yaml: None,
                running: None,
                probe_tracker,
                last_error: None,
                last_mihomo_stderr: Vec::new(),
                patrol_cancel: None,
            })),
            fetcher,
            probe_runner,
            env_ops,
        })
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Return whether IPC handshakes are currently suspended fail-closed due to a failed online
    /// handshake token rotation (R3-03).
    pub fn is_handshake_suspended(&self) -> bool {
        self.handshake_suspended.load(Ordering::SeqCst)
    }

    /// Return the currently active IPC handshake secret (if configured and not suspended, N-01/N-03).
    pub fn current_handshake_token(&self) -> Option<Zeroizing<String>> {
        if self.is_handshake_suspended() {
            return None;
        }
        self.handshake_token
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    /// Rotate the IPC handshake token file (with updated interactive user ACL) and active in-memory
    /// secret whenever the active console session switches (N-03, N-04, R3-03).
    ///
    /// Returns `true` when rotation succeeded (or no token file is configured).
    /// On failure, IMMEDIATELY invalidates the in-memory secret and latches `handshake_suspended`
    /// so stale secrets are NEVER accepted while retries remain pending!
    pub fn rotate_handshake_token_on_session_change(&self) -> bool {
        let Some(ref path) = self.config.peer_auth.handshake_token_path else {
            return true;
        };
        let policy = crate::peer_auth::handshake_token_acl_policy(
            self.config.ipc.unix_socket_group.as_deref(),
        );
        match crate::peer_auth::rotate_handshake_token_file(path, &policy) {
            Ok(fresh) => {
                if let Ok(mut guard) = self.handshake_token.write() {
                    *guard = Some(fresh);
                }
                self.handshake_suspended.store(false, Ordering::SeqCst);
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

    /// Latch shutdown mode so no in-flight connection task can start or mutate the tunnel
    /// while the daemon is stopping (R-05).
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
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

    async fn validate_and_atomic_write_async(&self, runtime_yaml: String) -> Result<(), ServiceError> {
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
        let mut rt = self.runtime.lock().await;
        reap_crashed_mihomo_locked(&mut rt);

        let (active_member, expected_exit_ip, dns_profile, probe_urls) = match &rt.active_teamkey {
            Some(tk) => (
                Some(tk.member_name.clone()),
                Some(tk.constraints.expected_exit_ip.clone()),
                Some(tk.dns_profile),
                tk.constraints.probe_urls.clone(),
            ),
            None => (None, None, None, Vec::new()),
        };

        ServiceStatusResult {
            state: rt.state,
            tun_up: rt.tun_up,
            mihomo_pid: rt.running.as_ref().map(RunningMihomo::pid),
            active_member,
            expected_exit_ip,
            dns_profile,
            probe_urls,
            last_error: rt.last_error.clone(),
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

        {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            if rt.running.is_some()
                || matches!(
                    rt.state,
                    ServiceState::Precheck
                        | ServiceState::Starting
                        | ServiceState::Verifying
                        | ServiceState::Ready
                        | ServiceState::Alert
                )
            {
                return Err(ServiceError::ConflictDetected(
                    "专线处于活跃或告警状态，禁止热替换 .teamkey；请先调用 tunnel.stop 停止专线后再导入新凭证"
                        .into(),
                ));
            }
        }

        if params.raw_bytes_b64.len() > MAX_TEAMKEY_IMPORT_B64_BYTES {
            return Err(ServiceError::InvalidParams(
                "teamkey payload exceeds maximum allowed size".into(),
            ));
        }

        let raw_bytes = Zeroizing::new(
            BASE64
                .decode(params.raw_bytes_b64.trim())
                .map_err(|_| ServiceError::InvalidParams("raw_bytes_b64 is not valid base64".into()))?,
        );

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
        Ok(result)
    }

    /// `tunnel.start` (SPEC Section 3.2): precheck -> integrity verify -> provider expand -> compile -> validate -> spawn -> verify probe.
    pub async fn tunnel_start(
        &self,
        params: TunnelStartParams,
    ) -> Result<TunnelStartResult, ServiceError> {
        self.tunnel_start_with_session(params, None).await
    }

    async fn tunnel_start_with_session(
        &self,
        params: TunnelStartParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<TunnelStartResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let _op_guard = self.operation_lock.lock().await;
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        if let Some(ref yaml) = params.personal_yaml_opt {
            if yaml.len() > MAX_PERSONAL_YAML_BYTES {
                return Err(ServiceError::InvalidParams(
                    "personal_yaml_opt exceeds maximum allowed size".into(),
                ));
            }
        }

        let (teamkey, effective_personal_yaml) = {
            let mut rt = self.runtime.lock().await;
            let tk = rt
                .active_teamkey
                .clone()
                .ok_or(ServiceError::NoActiveTeamKey)?;

            // Stop any previously running instance cleanly and advance session generation
            // so any in-flight patrol from the previous session is invalidated (F-6).
            stop_running_locked(&mut rt, false, self.config.mihomo_stop_grace_period).await?;
            rt.config_desync_locked = false;

            if let Some(ref yaml) = params.personal_yaml_opt {
                if yaml.trim().is_empty() {
                    rt.personal_yaml = None;
                } else {
                    rt.personal_yaml = Some(Zeroizing::new(yaml.clone()));
                }
            }
            rt.state = ServiceState::Precheck;
            rt.last_error = None;
            rt.last_mihomo_stderr.clear();
            (tk, rt.personal_yaml.clone())
        };

        // 1. Precheck conflicts (F-14: fail-closed; R3-11: offload blocking OS command to spawn_blocking).
        if self.config.enforce_precheck_conflicts {
            let env_ops = Arc::clone(&self.env_ops);
            let detect_res = tokio::task::spawn_blocking(move || env_ops.detect_conflicts(None))
                .await
                .map_err(|_| {
                    ServiceError::Internal("conflict detection worker task failed".into())
                })?;
            let conflicts = match detect_res {
                Ok(list) => list,
                Err(enum_err) => {
                    let msg = format!(
                        "启动预检失败：冲突代理进程枚举异常（fail-closed）：{enum_err}"
                    );
                    let mut rt = self.runtime.lock().await;
                    rt.state = ServiceState::Alert;
                    rt.last_error = Some(msg.clone());
                    return Err(ServiceError::ConflictDetected(msg));
                }
            };
            if !conflicts.is_empty() {
                let names: Vec<&str> = conflicts.iter().map(|c| c.name.as_str()).collect();
                let msg = format!(
                    "检测到冲突代理软件正在运行（{}），请先关闭后再启动新加坡固定出口专线",
                    names.join(", ")
                );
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

        let compile_opts = CompileOptions {
            controller_port,
            controller_secret: controller_secret.as_str().to_string(),
            log_level: None,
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

        // 6. Spawn mihomo child and wait for PID-verified loopback controller readiness (R-07).
        let running = match spawn_mihomo(
            &self.config.mihomo_bin,
            &self.config.data_dir,
            &self.config.runtime_yaml_path,
            controller_port,
            controller_secret,
            self.config.mihomo_startup_timeout,
        )
        .await
        {
            Ok(r) => r,
            Err(err) => {
                let mut rt = self.runtime.lock().await;
                rt.state = ServiceState::Alert;
                rt.tun_up = false;
                rt.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        // F-6 / R-06: Allocate a fresh monotonic session generation for this new mihomo instance.
        let session_gen = {
            let mut rt = self.runtime.lock().await;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            rt.config_desync_locked = false;
            rt.running = Some(running);
            rt.tun_up = true;
            rt.state = ServiceState::Verifying;
            rt.probe_tracker.reset();
            rt.session_generation
        };

        // 7. Initial exit-IP probe verification (SPEC Section 6.1: VERIFYING -> READY or ALERT).
        // R-06: Before committing initial probe result, ALWAYS reap any exited child and verify
        // `rt.session_generation == session_gen && rt.running.is_some()` under lock!
        let (final_state, still_active) = if self.config.probe.enabled {
            let expected_ip: Ipv4Addr = teamkey
                .constraints
                .expected_exit_ip
                .parse()
                .map_err(|_| ServiceError::Internal("invalid expected_exit_ip in teamkey".into()))?;
            let outcome = self
                .probe_runner
                .run_round(&teamkey.constraints.probe_urls, expected_ip)
                .await;

            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            if let Err(rev_err) = Self::check_session_revocation(session) {
                // R3-04: Session switched during initial probe -> cleanly stop spawned mihomo and abort!
                let _ = stop_running_locked(&mut rt, true, self.config.mihomo_stop_grace_period)
                    .await;
                rt.state = ServiceState::Stopped;
                return Err(rev_err);
            }
            if rt.session_generation != session_gen
                || rt.running.is_none()
                || self.is_shutting_down()
            {
                // Managed mihomo exited (or was stopped/reaped concurrently) during initial probe.
                // Discard stale probe outcome and preserve crash/stop state (R-06).
                (rt.state, false)
            } else {
                match rt.probe_tracker.record_outcome(&outcome) {
                    ProbeDecision::Healthy => {
                        rt.state = ServiceState::Ready;
                        rt.last_error = None;
                        (ServiceState::Ready, true)
                    }
                    ProbeDecision::DegradedWarning(msg) | ProbeDecision::Alert(msg) => {
                        // Initial startup verification fails closed: never report READY without verified exit IP.
                        rt.state = ServiceState::Alert;
                        rt.last_error = Some(msg);
                        (ServiceState::Alert, true)
                    }
                }
            }
        } else {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            if let Err(rev_err) = Self::check_session_revocation(session) {
                // R3-04: Session switched during initial probe -> cleanly stop spawned mihomo and abort!
                let _ = stop_running_locked(&mut rt, true, self.config.mihomo_stop_grace_period)
                    .await;
                rt.state = ServiceState::Stopped;
                return Err(rev_err);
            }
            if rt.session_generation != session_gen
                || rt.running.is_none()
                || self.is_shutting_down()
            {
                (rt.state, false)
            } else {
                rt.state = ServiceState::Ready;
                rt.last_error = None;
                (ServiceState::Ready, true)
            }
        };

        // 8. Spawn background crash-watcher & periodic exit-IP patrol task only if still active.
        if still_active {
            self.spawn_patrol_task(session_gen).await;
        }

        Ok(TunnelStartResult {
            ok: still_active && final_state == ServiceState::Ready,
            state: final_state,
            warnings,
        })
    }

    /// `tunnel.stop` (SPEC Section 3.2): terminate mihomo with confirmed exit, release TUN, clear locks/secrets.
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
        let _op_guard = self.operation_lock.lock().await;
        Self::check_session_revocation(session)?;
        let mut rt = self.runtime.lock().await;
        stop_running_locked(&mut rt, params.force, self.config.mihomo_stop_grace_period).await?;
        rt.state = ServiceState::Stopped;
        rt.tun_up = false;
        rt.config_desync_locked = false;
        rt.last_error = None;
        rt.probe_tracker.reset();

        Ok(TunnelStopResult {
            ok: true,
            state: ServiceState::Stopped,
        })
    }

    /// Bounded daemon-shutdown stop called by `main.rs` after IPC server teardown (R3-11):
    /// waits up to 3s for `operation_lock`; if a wedged operation still holds `operation_lock`,
    /// bypasses it and acquires `runtime` with a bounded timeout to force-stop managed `mihomo`
    /// so daemon exit can NEVER hang indefinitely or leave an orphaned `mihomo`.
    pub async fn force_shutdown_stop(&self) -> Result<(), ServiceError> {
        match tokio::time::timeout(Duration::from_secs(3), self.operation_lock.lock()).await {
            Ok(_op_guard) => {
                let mut rt = self.runtime.lock().await;
                stop_running_locked(&mut rt, false, self.config.mihomo_stop_grace_period).await?;
                rt.state = ServiceState::Stopped;
                rt.tun_up = false;
                rt.config_desync_locked = false;
                rt.last_error = None;
                rt.probe_tracker.reset();
                Ok(())
            }
            Err(_) => {
                let mut rt = tokio::time::timeout(Duration::from_secs(3), self.runtime.lock())
                    .await
                    .map_err(|_| {
                        ServiceError::MihomoOperation(
                            "timed out acquiring runtime lock during forced daemon shutdown".into(),
                        )
                    })?;
                stop_running_locked(&mut rt, true, Duration::from_secs(2)).await?;
                rt.state = ServiceState::Stopped;
                rt.tun_up = false;
                Ok(())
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

    async fn subscription_apply_with_session(
        &self,
        params: SubscriptionApplyParams,
        session: Option<&RpcSessionContext>,
    ) -> Result<SubscriptionApplyResult, ServiceError> {
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;
        let _op_guard = self.operation_lock.lock().await;
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        if params.personal_yaml.len() > MAX_PERSONAL_YAML_BYTES {
            return Err(ServiceError::InvalidParams(
                "personal_yaml exceeds maximum allowed size".into(),
            ));
        }

        let personal_yaml_zero = Zeroizing::new(params.personal_yaml);

        let (teamkey, controller_info) = {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            if rt.config_desync_locked {
                return Err(ServiceError::ConflictDetected(
                    "服务处于配置一致性故障锁定状态（Alert），请先调用 tunnel.stop 重置后再重新启动"
                        .into(),
                ));
            }
            let tk = rt
                .active_teamkey
                .clone()
                .ok_or(ServiceError::NoActiveTeamKey)?;
            let ctrl = rt.running.as_ref().map(|r| {
                (
                    r.controller_port(),
                    r.controller_secret_clone(),
                    r.controller().clone(),
                )
            });
            (tk, ctrl)
        };

        // 1. Expand remote HTTP providers through constrained fetcher.
        let expanded = self
            .fetcher
            .expand_personal_subscription(personal_yaml_zero.as_str())
            .await?;
        let mut warnings = expanded.warnings;

        // R3-04: Revocation checkpoint after remote provider fetch, BEFORE compiling/writing disk.
        self.reject_if_shutting_down()?;
        Self::check_session_revocation(session)?;

        // 2. Compile new runtime.yaml reusing active session port & secret when running.
        let (port, secret, controller_opt) = match controller_info {
            Some((p, s, c)) => (p, s, Some(c)),
            None => (
                allocate_random_loopback_port()?,
                generate_controller_secret()?,
                None,
            ),
        };

        let compile_opts = CompileOptions {
            controller_port: port,
            controller_secret: secret.as_str().to_string(),
            log_level: None,
            allow_documentation_ips: self.config.allow_documentation_ips_in_compiler,
        };

        let report =
            compile_runtime_config(&teamkey, Some(expanded.yaml.as_str()), &compile_opts)?;
        warnings.extend(report.warnings.clone());

        // Verify mihomo & Geo integrity before running `mihomo -t` (both running and stopped paths, F-12).
        verify_integrity_manifest(
            &self.config.mihomo_bin,
            &self.config.data_dir,
            &self.config.integrity,
        )?;

        Self::check_session_revocation(session)?;

        if let Some(controller) = controller_opt {
            // F-7 + R-04 + R3-07: Snapshot previous runtime.yaml MUST succeed before hot-reload (SPEC §5.4).
            // If runtime.yaml is missing/unreadable/oversized while mihomo is running, enter config-desync fault lock!
            let previous_backup = match read_protected_snapshot(&self.config.runtime_yaml_path) {
                Ok(snap) => snap,
                Err(snap_err) => {
                    let mut rt = self.runtime.lock().await;
                    rt.config_desync_locked = true;
                    rt.state = ServiceState::Alert;
                    rt.last_error = Some(
                        "热重载前无法读取上一版本 runtime.yaml 快照，磁盘与运行中内核一致性已不可确认，已锁定告警状态".into(),
                    );
                    return Err(snap_err);
                }
            };

            // R3-11: Run blocking `mihomo -t` validation + atomic write inside `spawn_blocking`.
            if let Err(write_err) = self
                .validate_and_atomic_write_async(report.runtime_yaml.clone())
                .await
            {
                // N-06: NEVER skip security/ACL confirmation via raw byte equality! Verify the
                // on-disk file handle ACL/permissions AND bytes; if EITHER is invalid or modified,
                // restore `previous_backup` through `atomic_write_protected_file`.
                let on_disk_verified_and_unchanged =
                    read_protected_snapshot(&self.config.runtime_yaml_path)
                        .ok()
                        .is_some_and(|cur| cur.as_slice() == previous_backup.as_slice());

                if !on_disk_verified_and_unchanged {
                    if let Err(rb_err) = atomic_write_protected_file(
                        &self.config.runtime_yaml_path,
                        previous_backup.as_slice(),
                    ) {
                        let stop_res = self
                            .lock_config_desync_and_stop(
                                "runtime.yaml 写入或权限校验失败且无法恢复上一版本快照，已锁定告警",
                            )
                            .await;
                        let stop_note = match stop_res {
                            Ok(()) => String::new(),
                            Err(e) => format!("; stop unconfirmed: {e}"),
                        };
                        return Err(ServiceError::MihomoOperation(format!(
                            "{write_err}; rollback of previous runtime.yaml failed: {rb_err}{stop_note}"
                        )));
                    }
                }
                return Err(write_err);
            }

            // R3-04: If session was revoked while `mihomo -t` was validating, restore previous_backup
            // BEFORE hot-reloading running mihomo so the revoked caller leaves zero disk/kernel mutation.
            if let Err(rev_err) = Self::check_session_revocation(session) {
                if let Err(rb_err) = atomic_write_protected_file(
                    &self.config.runtime_yaml_path,
                    previous_backup.as_slice(),
                ) {
                    let _ = self
                        .lock_config_desync_and_stop(
                            "会话吊销回滚 runtime.yaml 写盘失败，已锁定告警",
                        )
                        .await;
                    return Err(ServiceError::MihomoOperation(format!(
                        "{rev_err}; rollback of previous runtime.yaml failed: {rb_err}"
                    )));
                }
                return Err(rev_err);
            }

            // Trigger hot-reload via TCP 4-tuple PID-verified local loopback controller API (N-09).
            if let Err(reload_err) = controller.reload_config(&self.config.runtime_yaml_path).await
            {
                // R-04 + N-06: Indeterminate commit recovery!
                if let Err(rollback_err) = atomic_write_protected_file(
                    &self.config.runtime_yaml_path,
                    previous_backup.as_slice(),
                ) {
                    let stop_res = self
                        .lock_config_desync_and_stop(
                            "mihomo 热重载失败且回滚上一版本 runtime.yaml 写盘失败，已锁定告警（巡检不可自动解除）",
                        )
                        .await;
                    let stop_note = match stop_res {
                        Ok(()) => String::new(),
                        Err(e) => format!("; stop unconfirmed: {e}"),
                    };
                    return Err(ServiceError::MihomoOperation(format!(
                        "{reload_err}; rollback of previous runtime.yaml failed: {rollback_err}{stop_note}"
                    )));
                }

                if let Err(reapply_err) = controller
                    .reload_config(&self.config.runtime_yaml_path)
                    .await
                {
                    let stop_res = self
                        .lock_config_desync_and_stop(
                            "mihomo 热重载失败且无法向运行中内核重新加载旧版 runtime.yaml（磁盘与运行态一致性无法确认），已锁定告警",
                        )
                        .await;
                    let stop_note = match stop_res {
                        Ok(()) => String::new(),
                        Err(e) => format!("; stop unconfirmed: {e}"),
                    };
                    return Err(ServiceError::MihomoOperation(format!(
                        "{reload_err}; rollback recovery reload failed: {reapply_err}{stop_note}"
                    )));
                }

                return Err(reload_err);
            }

            // R3-04: If session was revoked during hot-reload, roll back disk AND re-apply previous
            // config to running mihomo before refusing to commit `personal_yaml`.
            if let Err(rev_err) = Self::check_session_revocation(session) {
                let rollback_ok = atomic_write_protected_file(
                    &self.config.runtime_yaml_path,
                    previous_backup.as_slice(),
                )
                .is_ok()
                    && controller
                        .reload_config(&self.config.runtime_yaml_path)
                        .await
                        .is_ok();
                if !rollback_ok {
                    let _ = self
                        .lock_config_desync_and_stop(
                            "会话吊销后回滚已热重载的 runtime.yaml 失败，已锁定告警",
                        )
                        .await;
                }
                return Err(rev_err);
            }
        } else {
            // F-12 + R3-11: Even when tunnel is stopped, validate with `mihomo -t` in `spawn_blocking`
            // and write cleanly so invalid personal subscriptions fail immediately.
            let previous_backup_opt = read_protected_snapshot(&self.config.runtime_yaml_path).ok();
            self.validate_and_atomic_write_async(report.runtime_yaml.clone())
                .await?;
            if let Err(rev_err) = Self::check_session_revocation(session) {
                if let Some(prev) = previous_backup_opt {
                    let _ = atomic_write_protected_file(
                        &self.config.runtime_yaml_path,
                        prev.as_slice(),
                    );
                }
                return Err(rev_err);
            }
            warnings.push(
                "隧道当前未运行，已通过 mihomo -t 配置校验并缓存个人订阅，将在下次启动专线时生效"
                    .into(),
            );
        }

        {
            let mut rt = self.runtime.lock().await;
            Self::check_session_revocation(session)?;
            rt.personal_yaml = Some(personal_yaml_zero);
        }

        Ok(SubscriptionApplyResult {
            ok: true,
            stripped_claude_rules_count: report.stripped_claude_rules_count,
            warnings,
        })
    }

    /// N-06: FIRST latch `config_desync_locked = true` and `ServiceState::Alert`, THEN attempt to
    /// stop managed `mihomo` without swallowing stop errors or falsely claiming `tun_up = false`
    /// if child exit could not be confirmed.
    async fn lock_config_desync_and_stop(&self, reason: &str) -> Result<(), ServiceError> {
        let mut rt = self.runtime.lock().await;
        rt.config_desync_locked = true;
        rt.state = ServiceState::Alert;
        rt.last_error = Some(reason.to_string());

        match stop_running_locked(&mut rt, false, self.config.mihomo_stop_grace_period).await {
            Ok(()) => {
                rt.last_error = Some(format!("{reason}（已确认停止受管内核）"));
                Ok(())
            }
            Err(stop_err) => {
                // N-06: Keep `rt.running`, keep `rt.stop_unconfirmed = true`, NEVER force `tun_up = false`!
                rt.stop_unconfirmed = true;
                rt.last_error = Some(format!(
                    "{reason}；且停止受管内核未确认（子进程可能仍在运行，stop_unconfirmed=true）：{stop_err}"
                ));
                Err(stop_err)
            }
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
        let controller = self.active_controller().await?;
        Self::check_session_revocation(session)?;
        controller.select_proxy(&params.group, &params.proxy).await?;
        Ok(OkResult { ok: true })
    }

    /// `env.inspect` (SPEC Section 3.2).
    ///
    /// R3-11: Offloads blocking OS inspection commands to `spawn_blocking`.
    pub async fn env_inspect(&self) -> EnvInspectResult {
        let managed_pid = {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            rt.running.as_ref().map(RunningMihomo::pid)
        };
        let shell_profiles = self.config.effective_shell_profile_paths();
        let env_ops = Arc::clone(&self.env_ops);
        let legacy_port = self.config.legacy_singbox_port;
        tokio::task::spawn_blocking(move || {
            env_ops.inspect(managed_pid, legacy_port, &shell_profiles)
        })
        .await
        .unwrap_or_else(|_| EnvInspectResult {
            system_proxy_enabled: false,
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
            .map_err(|_| ServiceError::Internal("disable system proxy worker task failed".into()))??;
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
        let (
            state,
            tun_up,
            stop_unconfirmed,
            mihomo_pid,
            teamkey_summary,
            has_personal_sub,
            probe_failures,
            last_observed_ip,
            last_probe_host,
            last_error,
            stderr_lines,
        ) = {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            let stderr_snap = rt
                .running
                .as_ref()
                .map(RunningMihomo::stderr_snapshot)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| rt.last_mihomo_stderr.clone());
            (
                rt.state,
                rt.tun_up,
                rt.stop_unconfirmed,
                rt.running.as_ref().map(RunningMihomo::pid),
                rt.active_teamkey.as_ref().map(TeamKey::redacted_summary),
                rt.personal_yaml.is_some(),
                rt.probe_tracker.consecutive_failures(),
                rt.probe_tracker.last_observed_ip(),
                rt.probe_tracker.last_probe_host().map(str::to_string),
                rt.last_error.clone(),
                stderr_snap,
            )
        };

        let shell_profiles = self.config.effective_shell_profile_paths();
        let env_ops = Arc::clone(&self.env_ops);
        let legacy_port = self.config.legacy_singbox_port;
        let env = tokio::task::spawn_blocking(move || {
            env_ops.inspect(mihomo_pid, legacy_port, &shell_profiles)
        })
        .await
        .unwrap_or_else(|_| EnvInspectResult {
            system_proxy_enabled: false,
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
            ok: state == ServiceState::Ready && tun_up && !stop_unconfirmed,
            detail: format!(
                "state={state:?}, tun_up={tun_up}, stop_unconfirmed={stop_unconfirmed}, mihomo_pid={:?}, personal_subscription={}",
                mihomo_pid,
                if has_personal_sub {
                    "configured (redacted)"
                } else {
                    "none"
                }
            ),
        });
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

        // 5. System proxy check (F-15: never report false ok=true on Windows where UI owns HKCU)
        checks.push(build_system_proxy_diagnostic_check(
            cfg!(windows),
            env.system_proxy_enabled,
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

    /// Execute one exit-IP patrol round against the active `TeamKey` and fold into service state.
    pub async fn run_probe_patrol_once(&self) -> Result<ProbeDecision, ServiceError> {
        let (expected_gen, probe_urls, expected_ip) = {
            let mut rt = self.runtime.lock().await;
            reap_crashed_mihomo_locked(&mut rt);
            if rt.running.is_none() {
                return Err(ServiceError::MihomoOperation(
                    "tunnel is not running".into(),
                ));
            }
            let tk = rt
                .active_teamkey
                .as_ref()
                .ok_or(ServiceError::NoActiveTeamKey)?;
            let ip: Ipv4Addr = tk
                .constraints
                .expected_exit_ip
                .parse()
                .map_err(|_| ServiceError::Internal("invalid expected_exit_ip".into()))?;
            (rt.session_generation, tk.constraints.probe_urls.clone(), ip)
        };

        let outcome: ProbeRoundOutcome = self.probe_runner.run_round(&probe_urls, expected_ip).await;

        let mut rt = self.runtime.lock().await;
        reap_crashed_mihomo_locked(&mut rt);
        // F-6: Reject stale probe result if session was restarted or stopped while probe was in flight.
        if rt.session_generation != expected_gen || rt.running.is_none() {
            return Err(ServiceError::MihomoOperation(
                "tunnel stopped or restarted during probe round (stale probe discarded)".into(),
            ));
        }

        let decision = rt.probe_tracker.record_outcome(&outcome);
        apply_probe_decision_locked(&mut rt, &decision);
        Ok(decision)
    }

    async fn active_controller(&self) -> Result<MihomoControllerClient, ServiceError> {
        let mut rt = self.runtime.lock().await;
        reap_crashed_mihomo_locked(&mut rt);
        rt.running
            .as_ref()
            .map(|r| r.controller().clone())
            .ok_or_else(|| {
                ServiceError::MihomoOperation("mihomo tunnel is not currently running".into())
            })
    }

    async fn spawn_patrol_task(&self, expected_gen: u64) {
        let (tx, mut rx) = watch::channel(false);
        {
            let mut rt = self.runtime.lock().await;
            if let Some(prev) = rt.patrol_cancel.take() {
                let _ = prev.send(true);
            }
            rt.patrol_cancel = Some(tx);
        }

        let runtime = Arc::clone(&self.runtime);
        let probe_runner = Arc::clone(&self.probe_runner);
        let probe_enabled = self.config.probe.enabled;
        let patrol_interval = self.config.probe.patrol_interval;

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
                        let mut rt = runtime.lock().await;
                        if rt.session_generation != expected_gen
                            || reap_crashed_mihomo_locked(&mut rt)
                            || rt.running.is_none()
                        {
                            break;
                        }
                    }
                    _ = probe_tick.tick(), if probe_enabled => {
                        let target = {
                            let mut rt = runtime.lock().await;
                            if rt.session_generation != expected_gen
                                || reap_crashed_mihomo_locked(&mut rt)
                                || rt.running.is_none()
                            {
                                break;
                            }
                            rt.active_teamkey.as_ref().and_then(|tk| {
                                tk.constraints.expected_exit_ip.parse::<Ipv4Addr>().ok().map(|ip| {
                                    (tk.constraints.probe_urls.clone(), ip)
                                })
                            })
                        };
                        let Some((urls, expected_ip)) = target else {
                            continue;
                        };

                        // F-6: Abort slow probe immediately if cancellation fires, AND verify
                        // `session_generation` under lock before applying any outcome.
                        let outcome = tokio::select! {
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = probe_runner.run_round(&urls, expected_ip) => res,
                        };

                        let mut rt = runtime.lock().await;
                        reap_crashed_mihomo_locked(&mut rt);
                        if rt.session_generation != expected_gen || rt.running.is_none() {
                            break;
                        }
                        let decision = rt.probe_tracker.record_outcome(&outcome);
                        apply_probe_decision_locked(&mut rt, &decision);
                    }
                }
            }
        });
    }
}

/// Apply a patrol probe decision while respecting `config_desync_locked` (R-04):
/// a healthy exit IP MUST NEVER clear a latched configuration-desync Alert back to `Ready`!
fn apply_probe_decision_locked(rt: &mut RuntimeState, decision: &ProbeDecision) {
    if rt.config_desync_locked {
        rt.state = ServiceState::Alert;
        return;
    }
    match decision {
        ProbeDecision::Healthy => {
            rt.state = ServiceState::Ready;
            rt.last_error = None;
        }
        ProbeDecision::DegradedWarning(msg) => {
            rt.last_error = Some(msg.clone());
        }
        ProbeDecision::Alert(msg) => {
            rt.state = ServiceState::Alert;
            rt.last_error = Some(msg.clone());
        }
    }
}

/// Build the `system_proxy` diagnostic entry (F-15):
/// on Windows, `guard-service` runs as `LocalSystem` and cannot inspect interactive `HKCU`
/// system proxy settings, so it MUST NOT emit a misleading `ok: true` ("未检测到冲突系统代理").
pub fn build_system_proxy_diagnostic_check(
    is_windows: bool,
    system_proxy_enabled: bool,
) -> DiagnosticCheck {
    if is_windows {
        DiagnosticCheck {
            name: "system_proxy".into(),
            ok: false,
            detail: "不适用（Windows 侧 HKCU 系统代理需由桌面 UI 进程在当前交互用户上下文检测，guard-service 无法代查）".into(),
        }
    } else {
        DiagnosticCheck {
            name: "system_proxy".into(),
            ok: !system_proxy_enabled,
            detail: if system_proxy_enabled {
                "检测到 OS 系统代理已开启，可能导致 Claude 绕过新加坡固定出口专线".into()
            } else {
                "未检测到冲突系统代理".into()
            },
        }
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

/// Check if the running `mihomo` child exited unexpectedly; if so, clean up state and transition to `ALERT`.
fn reap_crashed_mihomo_locked(rt: &mut RuntimeState) -> bool {
    let exited = match rt.running.as_mut() {
        Some(running) => running.try_check_exited().ok().flatten(),
        None => None,
    };

    if let Some(status) = exited {
        if let Some(running) = rt.running.take() {
            rt.last_mihomo_stderr = running.stderr_snapshot();
        }
        rt.session_generation = rt.session_generation.wrapping_add(1);
        rt.tun_up = false;
        rt.state = ServiceState::Alert;
        let stderr_note = if rt.last_mihomo_stderr.is_empty() {
            String::new()
        } else {
            format!("；stderr: {}", rt.last_mihomo_stderr.join(" | "))
        };
        rt.last_error = Some(format!(
            "mihomo 内核异常退出（exit_code={:?}），已释放会话状态并进入告警{stderr_note}",
            status.code()
        ));
        if let Some(cancel) = rt.patrol_cancel.take() {
            let _ = cancel.send(true);
        }
        return true;
    }
    false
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
) -> Result<(), ServiceError> {
    // Advance generation before stopping so any concurrent patrol result is immediately stale (F-6).
    rt.session_generation = rt.session_generation.wrapping_add(1);
    if let Some(cancel) = rt.patrol_cancel.take() {
        let _ = cancel.send(true);
    }
    if let Some(running) = rt.running.as_mut() {
        if let Err(stop_err) = running.stop(force, grace_period).await {
            rt.stop_unconfirmed = true;
            return Err(stop_err);
        }
    }
    // Clear ownership & `tun_up` ONLY AFTER process exit is affirmatively confirmed!
    rt.running = None;
    rt.stop_unconfirmed = false;
    rt.tun_up = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
