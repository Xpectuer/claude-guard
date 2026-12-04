pub mod chrome_launcher;
pub mod claude_launcher;
mod exit_request;
pub mod fs_guard;
pub mod ipc_client;
pub mod os_proc;
pub mod tray;
pub mod user_storage;
pub mod win_proxy;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use shared_types::ipc::{
    DetectionState, DiagnosticCheck, DiagnosticsBundleResult, EnvInspectResult, ProxiesListResult,
    ProxyGroupInfo, ServiceState, ServiceStatusResult, StopLegacySingboxResult,
    SubscriptionApplyResult, TeamKeyImportResult, TunnelStartResult, TunnelStopResult,
};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::Mutex;

use crate::claude_launcher::{
    ClaudeEarlyLaunchStatus, CliScanOutcome, DesktopScanFailure, EarlyLaunchTracker,
};
use crate::exit_request::{ExitPrompt, ExitRequests};
use crate::ipc_client::{IpcClient, IpcClientError};
use crate::tray::{
    can_exit_without_tunnel_risk, evaluate_exit_plan, evaluate_launch_readiness, EnvCheckState,
    ExitPromptPayload, LaunchReadiness, TrafficLight, TrayController, TrayHolder,
    MENU_ID_OPEN_CHROME, MENU_ID_OPEN_CLAUDE, MENU_ID_QUIT, MENU_ID_SHOW,
};
#[cfg(windows)]
use crate::win_proxy::DisableWinProxyResult;
use crate::win_proxy::WinProxyStatus;

const MAX_TEAMKEY_B64_BYTES: usize = 64 * 1024;
const MAX_TEAMKEY_RAW_BYTES: usize = 48 * 1024;
const MONITOR_INTERVAL: Duration = Duration::from_secs(4);
const EXIT_PROMPT_DISPLAY_TIMEOUT: Duration = Duration::from_secs(5);
const MENU_ID_APP_QUIT: &str = "app_quit";
const SUBSCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const SUBSCRIPTION_SYNC_TOTAL_TIMEOUT: Duration = Duration::from_secs(25);
// Use the Mihomo version pinned in packaging/assets-manifest.json to request Clash Meta YAML.
// Some providers select the format by User-Agent or reject a missing header with a WAF 403.
const SUBSCRIPTION_USER_AGENT: &str = "clash.meta/1.19.34";

const FORBIDDEN_UI_PROXY_NAMES: &[&str] = &[
    "TEAM-CLAUDE-EXIT",
    "GLOBAL",
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "DEFAULT",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertItem {
    pub code: String,
    pub title: String,
    pub detail: String,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiSnapshot {
    pub snapshot_seq: u64,
    pub platform: String,
    pub traffic_light: TrafficLight,
    pub ready_for_launch: bool,
    pub ready_for_restart: bool,
    pub env_state: EnvCheckState,
    pub ipc_connected: bool,
    pub ipc_identity_error: Option<String>,
    pub ipc_error: Option<String>,
    pub env_inspect_error: Option<String>,
    pub status: Option<ServiceStatusResult>,
    pub orphan_unconfirmed: bool,
    pub env: Option<EnvInspectResult>,
    pub win_proxy: WinProxyStatus,
    pub early_launch: ClaudeEarlyLaunchStatus,
    pub has_personal_yaml: bool,
    pub personal_yaml_bytes: usize,
    pub proxy_groups: Vec<ProxyGroupInfo>,
    pub claude_install_path: Option<String>,
    pub alerts: Vec<AlertItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsUiReport {
    pub summary_text: String,
    pub full_text: String,
    pub checks: Vec<DiagnosticCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionSyncResult {
    pub apply_result: SubscriptionApplyResult,
    pub byte_len: usize,
    pub source_label: String,
}

pub type ProxySelectionMap = HashMap<(String, String), (String, String)>;

#[derive(Debug, Default)]
pub struct SnapshotCommitState {
    pub committed_seq: u64,
    pub early_tracker: EarlyLaunchTracker,
    pub last_status: Option<ServiceStatusResult>,
    pub proxy_token_map: ProxySelectionMap,
    pub last_snapshot: Option<UiSnapshot>,
}

pub struct SnapshotRawInputs {
    pub capture_seq: u64,
    pub status: Option<ServiceStatusResult>,
    pub ipc_identity_error: Option<String>,
    pub ipc_error: Option<String>,
    pub env_res: Option<Result<EnvInspectResult, String>>,
    pub win_proxy: WinProxyStatus,
    pub scanned_claude_desktop: Result<Vec<os_proc::ProcInstanceId>, DesktopScanFailure>,
    pub has_personal_yaml: bool,
    pub personal_yaml_bytes: usize,
    pub proxy_groups: Vec<ProxyGroupInfo>,
    pub proxy_map: ProxySelectionMap,
    pub claude_install_path: Option<String>,
}

pub struct AppState {
    pub ipc: Arc<IpcClient>,
    pub commit_state: Arc<Mutex<SnapshotCommitState>>,
    pub lifecycle_lock: Arc<Mutex<()>>,
    exit_requests: ExitRequests,
    pub managed_chrome_instances: Arc<Mutex<Vec<os_proc::ProcInstanceId>>>,
    pub snapshot_seq: Arc<AtomicU64>,
    pub subscription_gen: Arc<AtomicU64>,
    pub tray: Arc<std::sync::Mutex<TrayHolder<tauri::Wry>>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ipc: Arc::new(IpcClient::production()),
            commit_state: Arc::new(Mutex::new(SnapshotCommitState::default())),
            lifecycle_lock: Arc::new(Mutex::new(())),
            exit_requests: ExitRequests::default(),
            managed_chrome_instances: Arc::new(Mutex::new(Vec::new())),
            snapshot_seq: Arc::new(AtomicU64::new(0)),
            subscription_gen: Arc::new(AtomicU64::new(0)),
            tray: Arc::new(std::sync::Mutex::new(TrayHolder::default())),
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Defense-in-depth client-side proxy group filter ensuring `TEAM-CLAUDE-EXIT` and built-in
/// targets are NEVER surfaced in UI dropdowns even if an upstream response included them.
///
/// Also sanitizes any UI-visible proxy group/node names and records a safe mapping in
/// `proxy_token_map` so `select_proxy` can still transmit the exact daemon identifier while
/// preventing forbidden brand/protocol terms from reaching the WebView DOM.
pub fn sanitize_proxy_groups_with_map(
    raw: ProxiesListResult,
) -> (Vec<ProxyGroupInfo>, ProxySelectionMap) {
    let mut map = HashMap::new();
    let mut used_group_names = std::collections::HashSet::new();
    let mut sanitized_groups = Vec::new();

    for g in raw.groups {
        if is_forbidden_proxy_name(&g.name) {
            continue;
        }
        let mut safe_group = sanitize_display_text(&g.name);
        if used_group_names.contains(&safe_group) {
            let mut idx = 2usize;
            while used_group_names.contains(&format!("{safe_group} ({idx})")) {
                idx += 1;
            }
            safe_group = format!("{safe_group} ({idx})");
        }
        used_group_names.insert(safe_group.clone());

        let mut used_items = std::collections::HashSet::new();
        let mut safe_all = Vec::new();
        let mut safe_now = String::new();
        let raw_now = g.now.clone();

        for item in g.all {
            if is_forbidden_proxy_name(&item) {
                continue;
            }
            let mut safe_item = sanitize_display_text(&item);
            if used_items.contains(&safe_item) {
                let mut idx = 2usize;
                while used_items.contains(&format!("{safe_item} ({idx})")) {
                    idx += 1;
                }
                safe_item = format!("{safe_item} ({idx})");
            }
            used_items.insert(safe_item.clone());
            if item == raw_now {
                safe_now = safe_item.clone();
            }
            map.insert(
                (safe_group.clone(), safe_item.clone()),
                (g.name.clone(), item),
            );
            safe_all.push(safe_item);
        }

        if safe_now.is_empty() && !raw_now.is_empty() && !is_forbidden_proxy_name(&raw_now) {
            safe_now = sanitize_display_text(&raw_now);
            map.insert((safe_group.clone(), safe_now.clone()), (g.name.clone(), raw_now));
        }

        sanitized_groups.push(ProxyGroupInfo {
            name: safe_group,
            group_type: sanitize_display_text(&g.group_type),
            now: safe_now,
            all: safe_all,
        });
    }

    (sanitized_groups, map)
}

pub fn filter_user_proxy_groups(raw: ProxiesListResult) -> Vec<ProxyGroupInfo> {
    sanitize_proxy_groups_with_map(raw).0
}

pub fn is_forbidden_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    FORBIDDEN_UI_PROXY_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

/// Case-insensitive runtime display sanitizer (P2-7) translating internal engine, brand,
/// protocol, and core policy names into neutral Chinese terminology across all dynamic
/// UI-visible text while keeping structural flags/error semantics clear.
pub fn sanitize_display_text(raw: &str) -> String {
    const REPLACEMENTS: &[(&str, &str)] = &[
        ("team-claude-exit", "固定出口链路"),
        ("mihomo party", "第三方代理工具"),
        ("clash verge", "第三方代理工具"),
        ("flclash", "第三方代理工具"),
        ("sing-box", "旧版代理进程"),
        ("sing_box", "旧版代理进程"),
        ("mihomo", "专线核心引擎"),
        ("clash", "第三方代理"),
        ("reality", "加密通道"),
        ("vless", "专线协议"),
        ("dmit", "中转服务"),
    ];

    let mut out = String::with_capacity(raw.len());
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut idx = 0usize;

    while idx < raw.len() {
        let mut matched: Option<(usize, &str)> = None;
        for &(needle, replacement) in REPLACEMENTS {
            if bytes[idx..].starts_with(needle.as_bytes()) {
                matched = Some((needle.len(), replacement));
                break;
            }
        }
        if let Some((len, replacement)) = matched {
            out.push_str(replacement);
            idx += len;
        } else {
            let ch = raw[idx..].chars().next().unwrap();
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

pub fn sanitize_error_for_end_user(raw: &str) -> String {
    sanitize_display_text(raw)
}

fn sanitize_env_inspect(mut env: EnvInspectResult) -> EnvInspectResult {
    for proc in &mut env.conflict_processes {
        proc.name = sanitize_display_text(&proc.name);
        if let Some(ref mut detail) = proc.detail {
            *detail = sanitize_display_text(detail);
        }
    }
    for finding in &mut env.legacy_rollout_findings {
        finding.location = sanitize_display_text(&finding.location);
        finding.description = sanitize_display_text(&finding.description);
    }
    env
}

fn sanitize_status_for_ui(mut st: ServiceStatusResult) -> ServiceStatusResult {
    if let Some(ref mut member) = st.active_member {
        *member = sanitize_display_text(member);
    }
    if let Some(ref mut err) = st.last_error {
        *err = sanitize_display_text(err);
    }
    st
}

fn sanitize_win_proxy_for_ui(mut wp: WinProxyStatus) -> WinProxyStatus {
    wp.detail = sanitize_display_text(&wp.detail);
    wp
}

fn sanitize_early_launch_for_ui(mut early: ClaudeEarlyLaunchStatus) -> ClaudeEarlyLaunchStatus {
    if let Some(ref mut msg) = early.message {
        *msg = sanitize_display_text(msg);
    }
    if let Some(ref mut diagnostic) = early.scan_diagnostic {
        *diagnostic = sanitize_display_text(diagnostic);
    }
    early
}

/// Infer `orphan_unconfirmed` from `ServiceStatusResult` (`stop_unconfirmed` + `last_error` context).
pub fn detect_orphan_unconfirmed(status: &ServiceStatusResult) -> bool {
    status.stop_unconfirmed
        && status
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("orphan_unconfirmed") || e.contains("孤儿"))
}

pub(crate) const KILLSWITCH_BLOCKING_UNCONFIRMED: &str =
    "网络阻断未确认，不可依赖；本应用已禁止启动 Claude";

pub fn build_alert_items(
    status: Option<&ServiceStatusResult>,
    env: Option<&EnvInspectResult>,
    env_inspect_error: Option<&str>,
    win_proxy: &WinProxyStatus,
    ipc_identity_error: Option<&str>,
    ipc_error: Option<&str>,
    early_launch: &ClaudeEarlyLaunchStatus,
) -> Vec<AlertItem> {
    let mut alerts = Vec::new();

    if let Some(id_err) = ipc_identity_error {
        alerts.push(AlertItem {
            code: "ipc_identity_rejected".into(),
            title: "守护服务身份校验未通过（已阻断连接）".into(),
            detail: format!(
                "本地守护服务未通过操作系统进程身份/路径/哈希校验，客户端已拒绝发送凭证与指令：{}",
                sanitize_display_text(id_err)
            ),
            action: None,
        });
        return alerts;
    }

    if let Some(conn_err) = ipc_error {
        alerts.push(AlertItem {
            code: "ipc_offline".into(),
            title: "未连接到守护服务".into(),
            detail: format!(
                "请确认后台守护服务已安装并运行：{}",
                sanitize_display_text(conn_err)
            ),
            action: None,
        });
    }

    if let Some(env_err) = env_inspect_error {
        alerts.push(AlertItem {
            code: "env_inspect_failed".into(),
            title: "运行环境安全检查失败（已阻止启动）".into(),
            detail: format!(
                "无法获取系统代理与冲突进程检查结果，为防误判为绿灯，已暂停应用启动：{}",
                sanitize_display_text(env_err)
            ),
            action: None,
        });
    }

    if let Some(st) = status {
        let orphan = detect_orphan_unconfirmed(st);
        if orphan {
            alerts.push(AlertItem {
                code: "orphan_unconfirmed".into(),
                title: "启动孤儿进程恢复未确认（orphan_unconfirmed）".into(),
                detail: "检测到上一代残留专线进程退出状态未能确认，已阻止启动新专线以防双开冲突。请点击「强制停止确认」清理后再重启专线。".into(),
                action: Some("stop_force".into()),
            });
        } else if st.stop_unconfirmed {
            alerts.push(AlertItem {
                code: "stop_unconfirmed".into(),
                title: "后台专线停止尚未确认（stop_unconfirmed）".into(),
                detail: "上一轮停止未能确认后台核心进程已完全退出，当前禁止启动新隧道。请点击「强制停止确认」重试。".into(),
                action: Some("stop_force".into()),
            });
        }

        if st.killswitch_active {
            let (title, detail) = if st.killswitch_network_blocking {
                (
                    "安全阻断生效中",
                    "受管虚拟网卡正在拦截 Claude 流量。请排查后点击「停止并重置专线」。".to_owned(),
                )
            } else {
                (
                    "安全告警已锁定",
                    format!("{KILLSWITCH_BLOCKING_UNCONFIRMED}。请先停止并重置专线后排查。"),
                )
            };
            alerts.push(AlertItem {
                code: "killswitch_active".into(),
                title: title.into(),
                detail,
                action: Some("stop_reset".into()),
            });
        }

        if (st.tun_up || st.state == ServiceState::Ready || st.state == ServiceState::Alert)
            && !st.tun_interface_confirmed
            && st.state != ServiceState::Stopped
        {
            alerts.push(AlertItem {
                code: "tun_interface_unconfirmed".into(),
                title: "虚拟网卡与全机路由未确认（tun_interface_confirmed=false）".into(),
                detail: "未能确认系统虚拟网卡已接管双栈流量，专线禁止进入就绪态。请停止专线并检查冲突代理软件后重试。".into(),
                action: Some("stop_reset".into()),
            });
        }

        if let Some(ref err) = st.last_error {
            if st.state == ServiceState::Alert || st.killswitch_active || st.stop_unconfirmed {
                alerts.push(AlertItem {
                    code: "service_last_error".into(),
                    title: "守护服务告警详情".into(),
                    detail: sanitize_display_text(err),
                    action: None,
                });
            }
        }
    }

    let win_proxy_bad = win_proxy.applicable && win_proxy.state != DetectionState::Disabled;
    let service_proxy_bad = env.is_some_and(|e| {
        e.system_proxy_enabled || e.system_proxy_state != DetectionState::Disabled
    });
    if win_proxy_bad || service_proxy_bad {
        let detail = if win_proxy.applicable && win_proxy.state == DetectionState::Enabled {
            sanitize_display_text(&win_proxy.detail)
        } else if win_proxy.applicable && win_proxy.state == DetectionState::Unknown {
            "未能确认 Windows HKCU 系统代理状态，已禁止启动应用，请点击「一键关闭系统代理」以确保直连虚拟网卡。".into()
        } else {
            "检测到系统代理已开启或状态未知，可能导致 Claude 绕过新加坡固定出口专线。".into()
        };
        alerts.push(AlertItem {
            code: "system_proxy_conflict".into(),
            title: "系统代理冲突".into(),
            detail,
            action: Some("disable_proxy".into()),
        });
    }

    if let Some(env_info) = env {
        if !env_info.conflict_processes.is_empty()
            || env_info.conflict_detection_state == DetectionState::Unknown
        {
            let detail = if env_info.conflict_processes.is_empty() {
                "系统冲突代理进程检测未确认（已阻止启动），请检查是否有其他代理工具正在运行。".into()
            } else {
                let names: Vec<String> = env_info
                    .conflict_processes
                    .iter()
                    .map(|p| sanitize_display_text(&p.name))
                    .collect();
                format!(
                    "检测到其他代理软件正在运行（{}），请先退出后再使用新加坡固定出口。",
                    names.join("、")
                )
            };
            alerts.push(AlertItem {
                code: "conflict_processes".into(),
                title: "存在冲突代理软件".into(),
                detail,
                action: None,
            });
        }

        if !env_info.legacy_rollout_findings.is_empty() {
            let has_legacy_proc = env_info
                .legacy_rollout_findings
                .iter()
                .any(|f| f.kind == "legacy_singbox_process" || f.kind == "legacy_proxy_port");
            let descs: Vec<String> = env_info
                .legacy_rollout_findings
                .iter()
                .map(|f| sanitize_display_text(&f.description))
                .collect();
            alerts.push(AlertItem {
                code: "legacy_rollout".into(),
                title: "检测到旧版代理配置遗留".into(),
                detail: descs.join("；"),
                action: if has_legacy_proc {
                    Some("stop_legacy".into())
                } else {
                    None
                },
            });
        }
    }

    if early_launch.needs_restart {
        alerts.push(AlertItem {
            code: "early_claude_restart".into(),
            title: "建议重启 Claude 桌面端".into(),
            detail: sanitize_display_text(early_launch.message.as_deref().unwrap_or("")),
            action: Some("restart_claude".into()),
        });
    }

    if early_launch.scan_error {
        let diagnostic = early_launch.scan_diagnostic.as_deref().unwrap_or("未提供诊断");
        alerts.push(AlertItem {
            code: "claude_scan_failed".into(),
            title: "Claude 桌面端进程状态未确认（已暂停普通启动）".into(),
            detail: format!("本机 Claude 桌面端运行态扫描失败，已禁止绿灯与普通启动。请刷新状态，或在专线与环境检查通过后执行「重启 Claude 桌面端」重新核验。诊断：{diagnostic}"),
            action: Some("restart_claude".into()),
        });
    }

    alerts
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_ui_snapshot(
    snapshot_seq: u64,
    status: Option<ServiceStatusResult>,
    ipc_identity_error: Option<String>,
    ipc_error: Option<String>,
    env_res: Option<Result<EnvInspectResult, String>>,
    win_proxy: WinProxyStatus,
    early_launch: ClaudeEarlyLaunchStatus,
    has_personal_yaml: bool,
    personal_yaml_bytes: usize,
    proxy_groups: Vec<ProxyGroupInfo>,
    claude_install_path: Option<String>,
) -> UiSnapshot {
    let (raw_env, env_inspect_failed, raw_env_err) = match env_res {
        Some(Ok(e)) => (Some(e), false, None),
        Some(Err(err)) => (None, true, Some(err)),
        None => (None, false, None),
    };

    let readiness: LaunchReadiness = evaluate_launch_readiness(
        status.as_ref(),
        ipc_identity_error.is_some(),
        raw_env.as_ref(),
        env_inspect_failed,
        &win_proxy,
        early_launch.needs_restart,
        early_launch.scan_error,
    );

    let sanitized_status = status.map(sanitize_status_for_ui);
    let sanitized_env = raw_env.map(sanitize_env_inspect);
    let sanitized_win_proxy = sanitize_win_proxy_for_ui(win_proxy);
    let sanitized_early = sanitize_early_launch_for_ui(early_launch);
    let sanitized_id_err = ipc_identity_error.as_deref().map(sanitize_display_text);
    let sanitized_ipc_err = ipc_error.as_deref().map(sanitize_display_text);
    let sanitized_env_err = raw_env_err.as_deref().map(sanitize_display_text);

    let orphan_unconfirmed = sanitized_status.as_ref().is_some_and(detect_orphan_unconfirmed);
    let alerts = build_alert_items(
        sanitized_status.as_ref(),
        sanitized_env.as_ref(),
        sanitized_env_err.as_deref(),
        &sanitized_win_proxy,
        sanitized_id_err.as_deref(),
        sanitized_ipc_err.as_deref(),
        &sanitized_early,
    );

    UiSnapshot {
        snapshot_seq,
        platform: std::env::consts::OS.to_string(),
        traffic_light: readiness.traffic_light,
        ready_for_launch: readiness.ready_for_launch,
        ready_for_restart: readiness.ready_for_restart,
        env_state: readiness.env_state,
        ipc_connected: sanitized_status.is_some(),
        ipc_identity_error: sanitized_id_err,
        ipc_error: sanitized_ipc_err,
        env_inspect_error: sanitized_env_err,
        status: sanitized_status,
        orphan_unconfirmed,
        env: sanitized_env,
        win_proxy: sanitized_win_proxy,
        early_launch: sanitized_early,
        has_personal_yaml,
        personal_yaml_bytes,
        proxy_groups,
        claude_install_path,
        alerts,
    }
}

/// Atomically commit snapshot data + `EarlyLaunchTracker` + `proxy_token_map` ONLY when
/// `capture_seq > state.committed_seq`. Stale background polls perform zero state mutations.
pub fn commit_snapshot_if_latest(
    state: &mut SnapshotCommitState,
    inputs: SnapshotRawInputs,
) -> Option<UiSnapshot> {
    if inputs.capture_seq <= state.committed_seq {
        return None;
    }
    state.committed_seq = inputs.capture_seq;

    let base_ready = inputs.status.as_ref().is_some_and(|st| {
        st.state == ServiceState::Ready
            && st.tun_up
            && st.tun_interface_confirmed
            && !st.killswitch_active
            && !st.stop_unconfirmed
    });
    let early_launch = state
        .early_tracker
        .observe(base_ready, inputs.scanned_claude_desktop.as_deref());
    state.last_status = inputs.status.clone();
    state.proxy_token_map = inputs.proxy_map;

    let snap = assemble_ui_snapshot(
        inputs.capture_seq,
        inputs.status,
        inputs.ipc_identity_error,
        inputs.ipc_error,
        inputs.env_res,
        inputs.win_proxy,
        early_launch,
        inputs.has_personal_yaml,
        inputs.personal_yaml_bytes,
        inputs.proxy_groups,
        inputs.claude_install_path,
    );
    state.last_snapshot = Some(snap.clone());
    Some(snap)
}

async fn collect_snapshot_checked(state: &AppState) -> (UiSnapshot, bool) {
    let capture_seq = state.snapshot_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let status_res = state.ipc.service_status().await;

    let mut ipc_identity_error = None;
    let mut ipc_error = None;
    let status = match status_res {
        Ok(st) => Some(st),
        Err(IpcClientError::ServerIdentityRejected(msg)) => {
            ipc_identity_error = Some(msg);
            None
        }
        Err(IpcClientError::HandshakeFailed(msg)) => {
            ipc_identity_error = Some(msg);
            None
        }
        Err(err) => {
            // If identity policy itself is unconfigured fail-closed (e.g. missing release SHA-256),
            // surface it immediately as identity alert rather than generic offline gray.
            if let Err(IpcClientError::ServerIdentityRejected(cfg_msg)) =
                state.ipc.config().identity_policy.validate_policy_configuration()
            {
                ipc_identity_error = Some(cfg_msg);
            } else {
                ipc_error = Some(err.to_string());
            }
            None
        }
    };

    let env_res = if status.is_some() {
        Some(
            state
                .ipc
                .env_inspect()
                .await
                .map_err(|e| e.to_string()),
        )
    } else {
        None
    };

    let win_proxy = tokio::task::spawn_blocking(win_proxy::inspect_hkcu_system_proxy)
        .await
        .unwrap_or_else(|_| WinProxyStatus {
            applicable: cfg!(windows),
            state: DetectionState::Unknown,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: "检测 HKCU 系统代理任务异常".into(),
        });

    let scanned_claude_desktop =
        tokio::task::spawn_blocking(claude_launcher::detect_running_claude_desktop_instances)
            .await
            .map_err(|_| DesktopScanFailure::Task)
            .and_then(|result| result.map_err(DesktopScanFailure::from));

    let (proxy_groups, proxy_map) = if status
        .as_ref()
        .is_some_and(|st| st.process_alive && !st.killswitch_active && !st.stop_unconfirmed)
    {
        match state.ipc.proxies_list().await {
            Ok(list) => sanitize_proxy_groups_with_map(list),
            Err(_) => (Vec::new(), HashMap::new()),
        }
    } else {
        (Vec::new(), HashMap::new())
    };

    let (has_personal_yaml, personal_yaml_bytes) = match user_storage::load_personal_yaml() {
        Ok(Some(text)) => (!text.trim().is_empty(), text.len()),
        _ => (false, 0),
    };

    let claude_install_path = tokio::task::spawn_blocking(|| {
        claude_launcher::discover_claude_desktop().map(|i| i.display_location())
    })
    .await
    .ok()
    .flatten();

    let (committed, snap) = {
        let mut guard = state.commit_state.lock().await;
        if let Some(committed_snap) = commit_snapshot_if_latest(
            &mut guard,
            SnapshotRawInputs {
                capture_seq,
                status,
                ipc_identity_error,
                ipc_error,
                env_res,
                win_proxy,
                scanned_claude_desktop,
                has_personal_yaml,
                personal_yaml_bytes,
                proxy_groups,
                proxy_map,
                claude_install_path,
            },
        ) {
            (true, committed_snap)
        } else {
            let fallback = guard.last_snapshot.clone().unwrap_or_else(|| {
                assemble_ui_snapshot(
                    guard.committed_seq,
                    None,
                    None,
                    Some("状态快照已由更新周期接管".into()),
                    None,
                    WinProxyStatus {
                        applicable: cfg!(windows),
                        state: DetectionState::Unknown,
                        proxy_enable: None,
                        proxy_server_set: false,
                        auto_config_url_set: false,
                        detail: String::new(),
                    },
                    guard.early_tracker.observe(true, Err(&DesktopScanFailure::Task)),
                    has_personal_yaml,
                    personal_yaml_bytes,
                    Vec::new(),
                    None,
                )
            });
            (false, fallback)
        }
    };

    let tray_applied = if committed {
        if let Ok(mut guard) = state.tray.lock() {
            guard.apply_snapshot(snap.snapshot_seq, snap.traffic_light, snap.ready_for_launch)
        } else {
            false
        }
    } else {
        false
    };

    (snap, committed && tray_applied)
}

async fn collect_snapshot(state: &AppState) -> UiSnapshot {
    collect_snapshot_checked(state).await.0
}

async fn refresh_and_emit(app: &AppHandle, state: &AppState) -> UiSnapshot {
    let (snap, committed) = collect_snapshot_checked(state).await;
    if committed {
        let _ = app.emit("claude-guard://snapshot", &snap);
    }
    snap
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<UiSnapshot, String> {
    Ok(collect_snapshot(&state).await)
}

#[tauri::command]
async fn import_teamkey(
    app: AppHandle,
    state: State<'_, AppState>,
    raw_bytes_b64: String,
) -> Result<TeamKeyImportResult, String> {
    let trimmed = raw_bytes_b64.trim();
    if trimmed.is_empty() {
        return Err("请选择有效的 .teamkey 文件".into());
    }
    if trimmed.len() > MAX_TEAMKEY_B64_BYTES {
        return Err("所选 .teamkey 文件体积超过安全限制（64 KiB）".into());
    }
    let decoded = BASE64
        .decode(trimmed)
        .map_err(|_| "团队凭证文件格式无效（Base64 解码失败）".to_string())?;
    if decoded.is_empty() || decoded.len() > MAX_TEAMKEY_RAW_BYTES {
        return Err("团队凭证内容为空或超过最大允许长度（48 KiB）".into());
    }

    let mut res = state
        .ipc
        .teamkey_import(trimmed.to_string())
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
    res.member_name = sanitize_display_text(&res.member_name);

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn start_tunnel(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<TunnelStartResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let personal_yaml_opt = user_storage::load_personal_yaml()
        .map_err(|e| sanitize_display_text(&format!("读取本地个人订阅失败：{e}")))?
        .filter(|s| !s.trim().is_empty());

    let mut res = state
        .ipc
        .tunnel_start(personal_yaml_opt)
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    res.warnings = res
        .warnings
        .into_iter()
        .map(|w| sanitize_display_text(&w))
        .collect();

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn stop_tunnel(
    app: AppHandle,
    state: State<'_, AppState>,
    force: bool,
) -> Result<TunnelStopResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let res = state
        .ipc
        .tunnel_stop(force)
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn load_personal_subscription_text() -> Result<String, String> {
    match user_storage::load_personal_yaml() {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Ok(String::new()),
        Err(e) => Err(sanitize_display_text(&format!("读取个人订阅失败：{e}"))),
    }
}

/// Reject private/loopback/link-local/unspecified/multicast/CGNAT/ULA IPs (including IPv4-mapped IPv6).
pub fn is_forbidden_subscription_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
            let is_ietf_reserved = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
            v4.is_unspecified()
                || oct[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || oct[0] >= 240
                || is_cgnat
                || is_benchmark
                || is_ietf_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_subscription_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
        }
    }
}

/// Validate and redact a personal subscription URL so embedded secrets/tokens are NEVER echoed
/// and plaintext `http://`, userinfo, local hostnames, or non-public IP literals are rejected (R2 P2-D).
pub fn validate_and_redact_subscription_url(raw: &str) -> Result<(url::Url, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入个人机场订阅 URL".into());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "个人订阅 URL 格式无效（仅支持 https://）".to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" {
        return Err("个人订阅 URL 仅支持安全的 https:// 协议".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("个人订阅 URL 不允许包含内嵌用户名或密码".into());
    }
    let Some(raw_host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("个人订阅 URL 缺少有效主机名".into());
    };
    let host_unbracketed = raw_host.trim_start_matches('[').trim_end_matches(']');
    let host_lower = host_unbracketed.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err("个人订阅 URL 不允许指向本机或内网域名".into());
    }
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_forbidden_subscription_ip(ip) {
            return Err("个人订阅 URL 不允许指向内网、回环或保留 IP 地址".into());
        }
    }

    let redacted = match parsed.port() {
        Some(port) => format!("https://{raw_host}:{port}/***"),
        None => format!("https://{raw_host}/***"),
    };
    Ok((parsed, redacted))
}

/// Validate a redirect target URL, forbidding HTTPS downgrade and cross-origin hops (R2 P2-D).
pub fn validate_subscription_redirect_target(
    current: &url::Url,
    location: &str,
    redacted_label: &str,
) -> Result<url::Url, String> {
    let next = current
        .join(location.trim())
        .map_err(|_| format!("拉取个人订阅失败（来源：{redacted_label}，原因：重定向地址无效）"))?;
    let (validated, _) = validate_and_redact_subscription_url(next.as_str()).map_err(|reason| {
        format!("拉取个人订阅失败（来源：{redacted_label}，原因：{reason}）")
    })?;
    if validated.origin() != current.origin() {
        return Err(format!(
            "拉取个人订阅失败（来源：{redacted_label}，原因：禁止跨站重定向）"
        ));
    }
    Ok(validated)
}

async fn resolve_and_validate_public_addrs(
    parsed_url: &url::Url,
    redacted_label: &str,
) -> Result<(String, Vec<SocketAddr>), String> {
    let raw_host = parsed_url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("拉取个人订阅失败（来源：{redacted_label}，原因：缺少主机名）"))?;
    let host_unbracketed = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed_url.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_unbracketed.as_str(), port))
        .await
        .map_err(|_| format!("拉取个人订阅失败（来源：{redacted_label}，原因：域名解析失败）"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "拉取个人订阅失败（来源：{redacted_label}，原因：未解析到可用公网地址）"
        ));
    }
    if addrs.iter().any(|a| is_forbidden_subscription_ip(a.ip())) {
        return Err(format!(
            "拉取个人订阅失败（来源：{redacted_label}，原因：目标解析至内网或保留地址，已拦截）"
        ));
    }
    Ok((host_unbracketed, addrs))
}

fn subscription_client_builder(host_for_tls: &str, addrs: &[SocketAddr]) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
        .no_proxy()
        .referer(false)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host_for_tls, addrs)
        .user_agent(SUBSCRIPTION_USER_AGENT)
}

async fn request_subscription_hop(
    client: &reqwest::Client,
    url: &url::Url,
    redacted_label: &str,
) -> Result<reqwest::Response, String> {
    let resp = client.get(url.clone()).send().await.map_err(|e| {
        let reason = if e.is_timeout() {
            "请求超时"
        } else if e.is_connect() {
            "无法连接服务器"
        } else if e.is_redirect() {
            "重定向次数过多或异常"
        } else {
            "网络请求失败"
        };
        format!("拉取个人订阅失败（来源：{redacted_label}，原因：{reason}）")
    })?;

    let status = resp.status();
    if !status.is_redirection() && !status.is_success() {
        return Err(format!(
            "拉取个人订阅失败（来源：{redacted_label}，HTTP 状态 {}）",
            status.as_u16()
        ));
    }
    Ok(resp)
}

/// Enforce a single overall deadline across DNS resolution, redirect hops, and body streaming
/// while redacting secret query tokens on timeout (R3 P2-3).
pub async fn with_subscription_total_timeout<T, F>(
    total_timeout: Duration,
    redacted_label: &str,
    fut: F,
) -> Result<T, String>
where
    F: Future<Output = Result<T, String>>,
{
    tokio::time::timeout(total_timeout, fut)
        .await
        .map_err(|_| format!("拉取个人订阅整体超时（来源：{redacted_label}）"))?
}

async fn apply_and_persist_personal_yaml(
    state: &AppState,
    yaml_content: String,
) -> Result<SubscriptionApplyResult, String> {
    user_storage::validate_personal_yaml_payload(&yaml_content, Path::new("personal.yaml"))
        .map_err(|e| sanitize_display_text(&format!("个人订阅校验失败：{e}")))?;

    // P2-4 invariant: apply to daemon & pass validation FIRST; ONLY persist personal.yaml on success!
    let mut res = state
        .ipc
        .subscription_apply(yaml_content.clone())
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    res.warnings = res
        .warnings
        .into_iter()
        .map(|w| sanitize_display_text(&w))
        .collect();
    if !res.ok {
        return Err("守护服务未能应用该个人订阅，未写入本地缓存".into());
    }

    user_storage::save_personal_yaml(&yaml_content)
        .map_err(|e| sanitize_display_text(&format!("保存个人订阅缓存失败：{e}")))?;
    Ok(res)
}

/// Verify that subscription generation has not been bumped by a newer save/clear while an async
/// URL download was in flight, and finalize persistence monotonically under `lifecycle_lock` (R4 P2-1).
pub fn verify_subscription_generation_current(
    subscription_gen: &AtomicU64,
    expected_gen: u64,
    redacted_label: &str,
) -> Result<(), String> {
    if subscription_gen.load(Ordering::SeqCst) != expected_gen {
        return Err(format!(
            "订阅配置已在下载期间被清空或手动更新，已取消应用过时下载结果（来源：{redacted_label}）"
        ));
    }
    Ok(())
}

pub async fn finalize_subscription_sync_with<FApply, FApplyFut>(
    subscription_gen: &AtomicU64,
    expected_gen: u64,
    redacted_label: &str,
    apply_and_persist: FApply,
) -> Result<SubscriptionApplyResult, String>
where
    FApply: FnOnce() -> FApplyFut,
    FApplyFut: Future<Output = Result<SubscriptionApplyResult, String>>,
{
    verify_subscription_generation_current(subscription_gen, expected_gen, redacted_label)?;
    let res = apply_and_persist().await?;
    subscription_gen.fetch_add(1, Ordering::SeqCst);
    Ok(res)
}

#[tauri::command]
async fn save_and_apply_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    yaml_content: String,
) -> Result<SubscriptionApplyResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let res = apply_and_persist_personal_yaml(&state, yaml_content).await?;
    state.subscription_gen.fetch_add(1, Ordering::SeqCst);
    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn sync_subscription_url(
    app: AppHandle,
    state: State<'_, AppState>,
    subscription_url: String,
) -> Result<SubscriptionSyncResult, String> {
    const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;
    let (mut current_url, redacted_label) = validate_and_redact_subscription_url(&subscription_url)?;
    let start_gen = state.subscription_gen.load(Ordering::SeqCst);
    let label_for_fetch = redacted_label.clone();

    // Execute ALL network/DNS/redirect/body work OUTSIDE `state.lifecycle_lock` and under a single
    // overall deadline so slow DNS/streams cannot starve tunnel/exit lifecycle operations (R3 P2-3).
    let yaml_text = with_subscription_total_timeout(
        SUBSCRIPTION_SYNC_TOTAL_TIMEOUT,
        &redacted_label,
        async move {
            let mut final_resp = None;
            for hop in 0..=MAX_SUBSCRIPTION_REDIRECTS {
                let (host, addrs) =
                    resolve_and_validate_public_addrs(&current_url, &label_for_fetch).await?;
                let client = subscription_client_builder(&host, &addrs)
                    .build()
                    .map_err(|_| format!("初始化订阅同步客户端失败（来源：{label_for_fetch}）"))?;

                let resp = request_subscription_hop(&client, &current_url, &label_for_fetch).await?;

                if resp.status().is_redirection() {
                    if hop == MAX_SUBSCRIPTION_REDIRECTS {
                        return Err(format!(
                            "拉取个人订阅失败（来源：{label_for_fetch}，原因：重定向次数过多或异常）"
                        ));
                    }
                    let location = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            format!(
                                "拉取个人订阅失败（来源：{label_for_fetch}，原因：重定向缺少目标地址）"
                            )
                        })?;
                    current_url = validate_subscription_redirect_target(
                        &current_url,
                        location,
                        &label_for_fetch,
                    )?;
                    continue;
                }

                final_resp = Some(resp);
                break;
            }

            let mut resp = final_resp.ok_or_else(|| {
                format!("拉取个人订阅失败（来源：{label_for_fetch}，原因：未获得有效响应）")
            })?;

            if let Some(cl) = resp.content_length() {
                if cl > user_storage::MAX_PERSONAL_YAML_BYTES as u64 {
                    return Err(format!(
                        "订阅响应体积超过 8 MiB 安全限制（来源：{label_for_fetch}）"
                    ));
                }
            }

            let mut raw_bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|_| format!("读取个人订阅响应流失败（来源：{label_for_fetch}）"))?
            {
                if raw_bytes.len().saturating_add(chunk.len())
                    > user_storage::MAX_PERSONAL_YAML_BYTES
                {
                    return Err(format!(
                        "个人订阅内容超过 8 MiB 安全限制，已中止同步（来源：{label_for_fetch}）"
                    ));
                }
                raw_bytes.extend_from_slice(&chunk);
            }

            let text = String::from_utf8(raw_bytes)
                .map_err(|_| format!("个人订阅内容不是有效的 UTF-8 文本（来源：{label_for_fetch}）"))?;
            if text.trim().is_empty() {
                return Err(format!("个人订阅返回为空内容（来源：{label_for_fetch}）"));
            }
            Ok(text)
        },
    )
    .await?;

    let byte_len = yaml_text.len();
    let _guard = state.lifecycle_lock.lock().await;
    let apply_result = finalize_subscription_sync_with(
        &state.subscription_gen,
        start_gen,
        &redacted_label,
        || apply_and_persist_personal_yaml(&state, yaml_text),
    )
    .await?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(SubscriptionSyncResult {
        apply_result,
        byte_len,
        source_label: redacted_label,
    })
}

#[tauri::command]
async fn clear_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    user_storage::clear_personal_yaml()
        .map_err(|e| sanitize_display_text(&format!("清除本地个人订阅失败：{e}")))?;
    state.subscription_gen.fetch_add(1, Ordering::SeqCst);
    if let Err(err) = state.ipc.subscription_apply(String::new()).await {
        // If no teamkey is imported yet or service is stopped/offline, local clear still succeeds.
        if !matches!(
            err,
            IpcClientError::Connect { .. } | IpcClientError::Rpc { code: -32002, .. }
        ) {
            return Err(sanitize_display_text(&err.to_string()));
        }
    }
    let _ = refresh_and_emit(&app, &state).await;
    Ok(())
}

#[tauri::command]
async fn list_proxies(state: State<'_, AppState>) -> Result<Vec<ProxyGroupInfo>, String> {
    let raw = state
        .ipc
        .proxies_list()
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    let (sanitized, map) = sanitize_proxy_groups_with_map(raw);
    {
        let mut guard = state.commit_state.lock().await;
        guard.proxy_token_map = map;
    }
    Ok(sanitized)
}

#[tauri::command]
async fn select_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    group: String,
    proxy: String,
) -> Result<(), String> {
    if is_forbidden_proxy_name(&group) || is_forbidden_proxy_name(&proxy) {
        return Err("禁止修改受保护的团队核心线路或内置策略".into());
    }
    let (raw_group, raw_proxy) = {
        let guard = state.commit_state.lock().await;
        guard
            .proxy_token_map
            .get(&(group.clone(), proxy.clone()))
            .cloned()
            .unwrap_or((group, proxy))
    };
    if is_forbidden_proxy_name(&raw_group) || is_forbidden_proxy_name(&raw_proxy) {
        return Err("禁止修改受保护的团队核心线路或内置策略".into());
    }
    state
        .ipc
        .proxies_select(raw_group, raw_proxy)
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(())
}

async fn verify_live_ready_and_clean_before_spawn(ipc: &IpcClient) -> Result<(), String> {
    let status = ipc
        .service_status()
        .await
        .map_err(|e| sanitize_display_text(&format!("启动前复核守护服务状态失败：{e}")))?;
    if status.state != ServiceState::Ready
        || !status.tun_up
        || !status.tun_interface_confirmed
        || status.killswitch_active
        || status.stop_unconfirmed
    {
        return Err("启动前复核发现新加坡固定出口专线未处于稳定就绪态，已阻止启动".into());
    }

    let env = ipc
        .env_inspect()
        .await
        .map_err(|e| sanitize_display_text(&format!("启动前复核运行环境失败：{e}")))?;
    if env.system_proxy_enabled
        || env.system_proxy_state != DetectionState::Disabled
        || env.conflict_detection_state != DetectionState::Disabled
        || !env.conflict_processes.is_empty()
    {
        return Err("启动前复核检测到系统代理或冲突进程，已阻止启动".into());
    }

    let win_proxy = tokio::task::spawn_blocking(win_proxy::inspect_hkcu_system_proxy)
        .await
        .map_err(|_| "启动前复核 HKCU 系统代理任务异常".to_string())?;
    if win_proxy.applicable && win_proxy.state != DetectionState::Disabled {
        return Err("启动前复核检测到 Windows HKCU 系统代理未关闭，已阻止启动".into());
    }
    Ok(())
}

async fn perform_launch_isolated_chrome(state: &AppState) -> Result<u32, String> {
    let snap = collect_snapshot(state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪、存在未确认环境检查或待重启应用，已阻止启动隔离浏览器".into());
    }
    let known_managed = {
        let guard = state.managed_chrome_instances.lock().await;
        guard.clone()
    };

    // R3 P2-2: Execute live ready/env/HKCU verification INSIDE `launch_isolated_chrome_managed_gated`
    // strictly AFTER unmanaged Chrome cleanup, post-cleanup rescan, AND DoH/proxy profile prep,
    // immediately before `Command::spawn`.
    let ipc_for_gate = Arc::clone(&state.ipc);
    let rt_handle = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || {
        chrome_launcher::launch_isolated_chrome_managed_gated(&known_managed, || {
            rt_handle.block_on(verify_live_ready_and_clean_before_spawn(&ipc_for_gate))
        })
    })
    .await
    .map_err(|_| "启动隔离浏览器任务异常".to_string())?
    .map_err(|e| sanitize_display_text(&e.to_string()))?;

    {
        let mut guard = state.managed_chrome_instances.lock().await;
        *guard = outcome.active_managed;
    }
    Ok(outcome.spawned_pid)
}

async fn perform_launch_claude_desktop(state: &AppState) -> Result<String, String> {
    let snap = collect_snapshot(state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪、存在未确认环境检查或待重启应用，已阻止启动 Claude 桌面端".into());
    }
    verify_live_ready_and_clean_before_spawn(&state.ipc).await?;

    let install = tokio::task::spawn_blocking(claude_launcher::launch_claude_desktop)
        .await
        .map_err(|_| "启动 Claude 桌面端任务异常".to_string())?
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    Ok(install.display_location())
}

#[tauri::command]
async fn launch_isolated_chrome(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<u32, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let pid = perform_launch_isolated_chrome(&state).await?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(pid)
}

#[tauri::command]
async fn launch_claude_desktop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let loc = perform_launch_claude_desktop(&state).await?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(loc)
}

#[tauri::command]
async fn restart_claude_desktop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let snap = collect_snapshot(&state).await;
    if !(snap.ready_for_restart || snap.ready_for_launch) {
        return Err("新加坡固定出口专线尚未就绪或存在系统代理/环境异常，禁止在此状态下重启 Claude 桌面端".into());
    }

    tokio::task::spawn_blocking(|| {
        claude_launcher::terminate_claude_desktop_instances().map(|_| ())
    })
    .await
    .map_err(|_| "终止旧 Claude 桌面端任务异常".to_string())?
    .map_err(|e| sanitize_display_text(&e.to_string()))?;

    // Strictly re-verify Ready + clean environment AFTER terminating old Desktop and BEFORE spawning new one.
    verify_live_ready_and_clean_before_spawn(&state.ipc).await?;

    let install = tokio::task::spawn_blocking(claude_launcher::launch_claude_desktop)
        .await
        .map_err(|_| "启动 Claude 桌面端任务异常".to_string())?
        .map_err(|e| sanitize_display_text(&e.to_string()))?;

    {
        let new_seq = state.snapshot_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let mut guard = state.commit_state.lock().await;
        guard.early_tracker.mark_restarted();
        if new_seq > guard.committed_seq {
            guard.committed_seq = new_seq;
        }
    }
    let _ = refresh_and_emit(&app, &state).await;
    Ok(install.display_location())
}

#[tauri::command]
async fn disable_system_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let _guard = state.lifecycle_lock.lock().await;
    #[cfg(windows)]
    {
        let res: DisableWinProxyResult =
            tokio::task::spawn_blocking(win_proxy::disable_hkcu_system_proxy)
                .await
                .map_err(|_| "执行 Windows HKCU 系统代理关闭任务异常".to_string())?
                .map_err(|e| sanitize_display_text(&e.to_string()))?;
        let _ = refresh_and_emit(&app, &state).await;
        if let Some(warn) = res.broadcast_warning {
            return Ok(format!(
                "已关闭 HKCU 系统代理（提示：{}）",
                sanitize_display_text(&warn)
            ));
        }
        Ok("已关闭当前用户 Windows HKCU 系统代理并通知系统刷新".into())
    }

    #[cfg(not(windows))]
    {
        state
            .ipc
            .env_disable_system_proxy()
            .await
            .map_err(|e| sanitize_display_text(&e.to_string()))?;
        let _ = refresh_and_emit(&app, &state).await;
        Ok("已关闭 macOS 系统代理".into())
    }
}

#[tauri::command]
async fn stop_legacy_singbox(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<StopLegacySingboxResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let res = state
        .ipc
        .env_stop_legacy_singbox()
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

/// Build a fully redacted diagnostics report (R2 P2-E): sanitizes every bundle/UI check name,
/// detail, summary_text, and rendered full_text so internal engine/brand/policy terms never leak.
pub fn build_sanitized_diagnostics_report(
    bundle_res: Result<DiagnosticsBundleResult, String>,
    win_check: Option<DiagnosticCheck>,
    profile_dir_ok: &str,
    claude_loc: Option<&str>,
) -> DiagnosticsUiReport {
    let mut checks = Vec::new();
    let mut summary_text = match bundle_res {
        Ok(bundle) => {
            for chk in bundle.checks {
                checks.push(DiagnosticCheck {
                    name: sanitize_display_text(&chk.name),
                    ok: chk.ok,
                    detail: sanitize_display_text(&chk.detail),
                });
            }
            sanitize_display_text(&bundle.summary_text)
        }
        Err(ipc_err) => format!(
            "Claude Guard 脱敏诊断报告 | 守护服务未连接或身份校验失败: {}",
            sanitize_display_text(&ipc_err)
        ),
    };

    if let Some(wc) = win_check {
        summary_text.push_str(&format!(
            " | UI HKCU 代理: {}",
            if wc.ok { "Disabled" } else { "Alert" }
        ));
        checks.push(DiagnosticCheck {
            name: sanitize_display_text(&wc.name),
            ok: wc.ok,
            detail: sanitize_display_text(&wc.detail),
        });
    }

    checks.push(DiagnosticCheck {
        name: "ui_isolated_chrome_profile".into(),
        ok: true,
        detail: sanitize_display_text(&format!("隔离浏览器配置目录：{profile_dir_ok}")),
    });

    checks.push(DiagnosticCheck {
        name: "ui_claude_desktop_install".into(),
        ok: claude_loc.is_some(),
        detail: sanitize_display_text(
            &claude_loc
                .map(|p| format!("已检测到 Claude 桌面端：{p}"))
                .unwrap_or_else(|| "未检测到本机 Claude 桌面端安装".into()),
        ),
    });

    summary_text = sanitize_display_text(&summary_text);
    let mut lines = vec![summary_text.clone(), String::new(), "检查明细：".to_string()];
    for chk in &checks {
        let icon = if chk.ok { "PASS" } else { "WARN" };
        lines.push(format!("- [{icon}] {}: {}", chk.name, chk.detail));
    }
    let full_text = sanitize_display_text(&lines.join("\n"));

    DiagnosticsUiReport {
        summary_text,
        full_text,
        checks,
    }
}

#[tauri::command]
async fn collect_diagnostics(state: State<'_, AppState>) -> Result<DiagnosticsUiReport, String> {
    let bundle_res = state
        .ipc
        .diagnostics_bundle()
        .await
        .map_err(|e| e.to_string());

    let win_check = tokio::task::spawn_blocking(win_proxy::build_ui_proxy_diagnostic_check)
        .await
        .ok()
        .flatten();

    let profile_dir_ok = user_storage::isolated_chrome_profile_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "<unresolved>".into());

    let claude_loc = tokio::task::spawn_blocking(claude_launcher::discover_claude_desktop)
        .await
        .ok()
        .flatten()
        .map(|i| i.display_location());

    Ok(build_sanitized_diagnostics_report(
        bundle_res,
        win_check,
        &profile_dir_ok,
        claude_loc.as_deref(),
    ))
}

#[tauri::command]
async fn copy_to_clipboard(text: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || write_system_clipboard(&text))
        .await
        .map_err(|_| "剪贴板写入任务异常".to_string())?
}

fn write_system_clipboard(text: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 pbcopy 失败：{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("写入剪贴板失败：{e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("等待 pbcopy 失败：{e}"))?;
        if !status.success() {
            return Err("pbcopy 返回非零状态".into());
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr;

        const CF_UNICODETEXT: u32 = 13;
        const GMEM_MOVEABLE: u32 = 0x0002;

        #[link(name = "user32")]
        extern "system" {
            fn OpenClipboard(h_wnd_new_owner: *mut c_void) -> i32;
            fn EmptyClipboard() -> i32;
            fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
            fn CloseClipboard() -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
            fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
            fn GlobalUnlock(h_mem: *mut c_void) -> i32;
            fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
        }

        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes_len = wide.len() * std::mem::size_of::<u16>();

        unsafe {
            if OpenClipboard(ptr::null_mut()) == 0 {
                return Err("无法打开 Windows 剪贴板".into());
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return Err("清空 Windows 剪贴板失败".into());
            }
            let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes_len);
            if h_mem.is_null() {
                CloseClipboard();
                return Err("分配剪贴板全局内存失败".into());
            }
            let ptr_mem = GlobalLock(h_mem).cast::<u16>();
            if ptr_mem.is_null() {
                GlobalFree(h_mem);
                CloseClipboard();
                return Err("锁定剪贴板全局内存失败".into());
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), ptr_mem, wide.len());
            GlobalUnlock(h_mem);

            let res = SetClipboardData(CF_UNICODETEXT, h_mem);
            CloseClipboard();
            if res.is_null() {
                GlobalFree(h_mem);
                return Err("设置 Windows 剪贴板数据失败".into());
            }
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = text;
        Err("当前环境未实现剪贴板 CLI 回退，请使用系统复制快捷键".into())
    }
}

async fn build_exit_prompt_payload(state: &AppState) -> ExitPromptPayload {
    let status_res = state
        .ipc
        .service_status()
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()));
    let (claude_res, chrome_res, cli_res) = tokio::task::spawn_blocking(|| {
        (
            claude_launcher::detect_running_claude_desktop_pids()
                .map_err(|e| sanitize_display_text(&e.to_string())),
            chrome_launcher::detect_isolated_chrome_pids()
                .map_err(|e| sanitize_display_text(&e.to_string())),
            claude_launcher::scan_running_claude_cli_processes(),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            Err("扫描 Claude 桌面端进程任务异常".into()),
            Err("扫描工作浏览器进程任务异常".into()),
            CliScanOutcome::from(Err("扫描 Claude CLI 进程任务异常".into())),
        )
    });

    evaluate_exit_plan(status_res.as_ref().map_err(|e| e.as_str()), claude_res, chrome_res, cli_res)
}

/// Fail-closed exit pipeline (P1-3): never trusts unverified frontend hints or swallowed errors.
/// Guarantees managed apps exit and ZERO terminal `claude` CLI sessions are running BEFORE stopping TUN,
/// and permits an unreadable CLI scan only after confirming the tunnel is stopped.
#[allow(clippy::too_many_arguments)]
pub async fn execute_confirmed_exit_with<FStatus, FCli, FScanApps, FTerminateApps, FStop, FStatusFut, FCliFut, FScanFut, FTermFut, FStopFut, CliResult>(
    force_stop: bool,
    mut query_status: FStatus,
    mut scan_cli: FCli,
    mut scan_apps: FScanApps,
    mut terminate_apps: FTerminateApps,
    mut stop_tunnel: FStop,
) -> Result<(), String>
where
    FStatus: FnMut() -> FStatusFut,
    FStatusFut: Future<Output = Result<ServiceStatusResult, String>>,
    FCli: FnMut() -> FCliFut,
    FCliFut: Future<Output = CliResult>,
    CliResult: Into<CliScanOutcome>,
    FScanApps: FnMut() -> FScanFut,
    FScanFut: Future<Output = Result<(Vec<u32>, Vec<u32>), String>>,
    FTerminateApps: FnMut() -> FTermFut,
    FTermFut: Future<Output = Result<(), String>>,
    FStop: FnMut(bool) -> FStopFut,
    FStopFut: Future<Output = Result<TunnelStopResult, String>>,
{
    // 1. Live service status is mandatory (fail closed if unreachable/unknown).
    let status = query_status()
        .await
        .map_err(|e| format!("无法确认守护服务状态，已阻止退出并保持当前保护状态：{e}"))?;
    let exit_without_tunnel_risk = can_exit_without_tunnel_risk(&status);

    // 2. Confirmed CLI matches take priority over incomplete scan diagnostics.
    let CliScanOutcome {
        matched_pids: cli_pids,
        scan_error,
    } = scan_cli().await.into();
    if !cli_pids.is_empty() {
        return Err(format!(
            "检测到 {} 个终端 claude CLI 会话正在运行（PID: {:?}），为防切回直连，已阻断退出；请先关闭 CLI 后再重试。",
            cli_pids.len(),
            cli_pids
        ));
    }
    let cli_scan_degraded = match scan_error {
        None => false,
        Some(error) if exit_without_tunnel_risk => {
            // Log a fixed error category to keep arbitrary process and path data out of the log.
            let scan_error = ["ENOENT", "EINVAL", "ESRCH", "EPERM", "EACCES"]
                .into_iter()
                .find(|code| error.contains(*code))
                .unwrap_or("unclassified");
            tracing::warn!(
                state = ?status.state,
                tun_up = status.tun_up,
                process_alive = status.process_alive,
                tun_interface_confirmed = status.tun_interface_confirmed,
                killswitch_active = status.killswitch_active,
                stop_unconfirmed = status.stop_unconfirmed,
                scan_error,
                "confirmed exit will continue after CLI scan failure with tunnel stopped"
            );
            true
        }
        Some(error) => {
            return Err(format!(
                "无法检测终端 claude CLI 状态，已阻止退出：{}",
                sanitize_display_text(&error)
            ));
        }
    };

    // 3. Scan & gracefully terminate any running Claude Desktop / isolated Chrome BEFORE stopping TUN,
    //    then re-verify zero remaining instances.
    let (desktop_pids, chrome_pids) = scan_apps()
        .await
        .map_err(|e| format!("无法确认受管应用进程状态，已阻止退出：{e}"))?;
    if !desktop_pids.is_empty() || !chrome_pids.is_empty() {
        terminate_apps()
            .await
            .map_err(|e| format!("未能安全关闭 Claude 桌面端或工作浏览器，已保留专线与主窗口：{e}"))?;
        let (rem_desktop, rem_chrome) = scan_apps()
            .await
            .map_err(|e| format!("关闭后复检应用进程失败，已保留专线与主窗口：{e}"))?;
        if !rem_desktop.is_empty() || !rem_chrome.is_empty() {
            return Err("检测到 Claude 桌面端或工作浏览器仍未退出，已阻止停机与退出".into());
        }
    }

    if cli_scan_degraded {
        let rechecked_status = query_status().await.map_err(|error| {
            format!("退出前无法重新确认守护服务状态，已保留主窗口：{error}")
        })?;
        if !can_exit_without_tunnel_risk(&rechecked_status) {
            return Err("退出前检测到专线状态变化，请重新检查后再退出。已保留主窗口。".into());
        }
        return Ok(());
    }

    // 4. Stop tunnel if still active/killswitched/unconfirmed, ONLY after a mandatory final full rescan
    //    (CLI + managed apps) strictly preceding `stop_tunnel` so races during app exit are blocked (R2 P1-B).
    if !exit_without_tunnel_risk {
        let CliScanOutcome {
            matched_pids: final_cli,
            scan_error,
        } = scan_cli().await.into();
        if !final_cli.is_empty() {
            return Err(format!(
                "停止专线前检测到 {} 个终端 claude CLI 会话正在运行（PID: {:?}），为防切回直连，已阻断退出；请先关闭 CLI 后再重试。",
                final_cli.len(),
                final_cli
            ));
        }
        if let Some(error) = scan_error {
            return Err(format!(
                "停止专线前终端 claude CLI 复检失败，已阻止退出：{}",
                sanitize_display_text(&error)
            ));
        }
        let (final_desktop, final_chrome) = scan_apps()
            .await
            .map_err(|e| format!("停止专线前受管应用复检失败，已阻止退出：{e}"))?;
        if !final_desktop.is_empty() || !final_chrome.is_empty() {
            return Err("停止专线前检测到受管应用重新启动，已阻止停机与退出".into());
        }

        let use_force = force_stop || status.killswitch_active || status.stop_unconfirmed;
        let stop_res = stop_tunnel(use_force)
            .await
            .map_err(|e| format!("停止专线失败，已保留主窗口避免遗留断网状态：{e}"))?;
        if !stop_res.ok || stop_res.state != ServiceState::Stopped {
            return Err("停止专线未确认退出，已取消应用退出以避免残留孤儿状态".into());
        }
    }

    Ok(())
}

#[tauri::command]
fn get_exit_prompt(state: State<'_, AppState>) -> Option<ExitPrompt> {
    state.exit_requests.current_prompt()
}

#[tauri::command]
fn exit_prompt_shown(state: State<'_, AppState>, id: u64) -> bool {
    state.exit_requests.mark_shown(id)
}

#[tauri::command]
fn cancel_exit(state: State<'_, AppState>, id: u64) {
    state.exit_requests.cancel(id);
}

#[tauri::command]
async fn confirm_exit(app: AppHandle, state: State<'_, AppState>, id: u64) -> Result<(), String> {
    state
        .exit_requests
        .confirm_with(
            id,
            &state.lifecycle_lock,
            |force_stop| confirm_exit_cleanup(&app, &state, force_stop),
            || app.exit(0),
        )
        .await
}

async fn confirm_exit_cleanup(
    app: &AppHandle,
    state: &AppState,
    force_stop: bool,
) -> Result<(), String> {
    let ipc = Arc::clone(&state.ipc);

    let res = execute_confirmed_exit_with(
        force_stop,
        || {
            let ipc = Arc::clone(&ipc);
            async move {
                ipc.service_status()
                    .await
                    .map_err(|e| sanitize_display_text(&e.to_string()))
            }
        },
        || async move {
            tokio::task::spawn_blocking(claude_launcher::scan_running_claude_cli_processes)
                .await
                .unwrap_or_else(|_| CliScanOutcome::from(Err("Claude CLI 扫描任务异常".into())))
        },
        || async move {
            tokio::task::spawn_blocking(|| -> Result<(Vec<u32>, Vec<u32>), String> {
                let d = claude_launcher::detect_running_claude_desktop_pids()
                    .map_err(|e| sanitize_display_text(&e.to_string()))?;
                let c = chrome_launcher::detect_isolated_chrome_pids()
                    .map_err(|e| sanitize_display_text(&e.to_string()))?;
                Ok((d, c))
            })
            .await
            .map_err(|_| "受管应用扫描任务异常".to_string())?
        },
        || async move {
            tokio::task::spawn_blocking(|| -> Result<(), String> {
                claude_launcher::terminate_claude_desktop_instances()
                    .map_err(|e| sanitize_display_text(&e.to_string()))?;
                chrome_launcher::terminate_isolated_chrome_instances()
                    .map_err(|e| sanitize_display_text(&e.to_string()))?;
                Ok(())
            })
            .await
            .map_err(|_| "关闭受管应用任务异常".to_string())?
        },
        |force| {
            let ipc = Arc::clone(&ipc);
            async move {
                ipc.tunnel_stop(force)
                    .await
                    .map_err(|e| sanitize_display_text(&e.to_string()))
            }
        },
    )
    .await;

    if let Err(err) = res {
        let _ = refresh_and_emit(app, state).await;
        return Err(err);
    }

    state.managed_chrome_instances.lock().await.clear();
    Ok(())
}

fn request_safe_exit(app: &AppHandle) {
    if !app.state::<AppState>().exit_requests.begin() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let prompt = {
            let _guard = state.lifecycle_lock.lock().await;
            let payload = build_exit_prompt_payload(&state).await;
            let Some(prompt) = state.exit_requests.finish_scan(payload) else {
                app.exit(0);
                return;
            };
            prompt
        };
        let dispatched = app.get_webview_window("main").is_some_and(|window| {
            if window.show().is_err() || window.unminimize().is_err() {
                return false;
            }
            let _ = window.set_focus();
            app.emit("claude-guard://exit-prompt", &prompt).is_ok()
        });
        if dispatched {
            // An emit can succeed while the webview has no listener. Release only
            // this unacknowledged prompt so another quit request can retry.
            tokio::time::sleep(EXIT_PROMPT_DISPLAY_TIMEOUT).await;
        }
        if state.exit_requests.abandon_unshown(prompt.id) {
            tracing::warn!("safe exit prompt was not displayed");
        }
    });
}

#[cfg(target_os = "macos")]
fn macos_app_menu(app: &AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{Menu, MenuItem, MenuItemKind, PredefinedMenuItem};

    let menu = Menu::default(app)?;
    let Some(MenuItemKind::Submenu(app_menu)) = menu.items()?.into_iter().next() else {
        return Err(tauri::Error::UnexpectedMenuKind);
    };
    let quit_text = PredefinedMenuItem::quit(app, None)?.text()?;
    for (position, item) in app_menu.items()?.into_iter().enumerate() {
        if let MenuItemKind::Predefined(native) = item {
            if native.text()? == quit_text {
                // The predefined Quit calls AppKit's terminate: directly.
                // A regular item dispatches one MenuEvent for clicks and Cmd+Q.
                let quit =
                    MenuItem::with_id(app, MENU_ID_APP_QUIT, &quit_text, true, Some("Cmd+Q"))?;
                app_menu.remove(&native)?;
                app_menu.insert(&quit, position)?;
                return Ok(menu);
            }
        }
    }
    Err(tauri::Error::UnexpectedMenuKind)
}

fn handle_menu_event(app: &AppHandle, menu_id: &str) {
    match menu_id {
        MENU_ID_SHOW => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }
        MENU_ID_OPEN_CHROME => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let _guard = state.lifecycle_lock.lock().await;
                if perform_launch_isolated_chrome(&state).await.is_err() {
                    if let Some(window) = app_clone.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                }
                let _ = refresh_and_emit(&app_clone, &state).await;
            });
        }
        MENU_ID_OPEN_CLAUDE => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let _guard = state.lifecycle_lock.lock().await;
                if perform_launch_claude_desktop(&state).await.is_err() {
                    if let Some(window) = app_clone.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                }
                let _ = refresh_and_emit(&app_clone, &state).await;
            });
        }
        MENU_ID_QUIT | MENU_ID_APP_QUIT => request_safe_exit(app),
        _ => {}
    }
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let app_state = AppState::new();

    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.menu(macos_app_menu);

    builder
        .manage(app_state)
        .on_menu_event(|app, event| handle_menu_event(app, event.id().as_ref()))
        .setup(|app| {
            let handle = app.handle().clone();
            let controller = TrayController::build(&handle)?;
            {
                let state = app.state::<AppState>();
                if let Ok(mut guard) = state.tray.lock() {
                    guard.controller = Some(controller);
                };
            }

            let monitor_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(MONITOR_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    let state = monitor_app.state::<AppState>();
                    let _ = refresh_and_emit(&monitor_app, &state).await;
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    // Close button minimizes to system tray without stopping the tunnel.
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            import_teamkey,
            start_tunnel,
            stop_tunnel,
            load_personal_subscription_text,
            save_and_apply_subscription,
            sync_subscription_url,
            clear_subscription,
            list_proxies,
            select_proxy,
            launch_isolated_chrome,
            launch_claude_desktop,
            restart_claude_desktop,
            disable_system_proxy,
            stop_legacy_singbox,
            collect_diagnostics,
            copy_to_clipboard,
            get_exit_prompt,
            exit_prompt_shown,
            cancel_exit,
            confirm_exit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Claude Guard desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_types::DnsProfile;

    #[derive(Clone, Default)]
    struct TestLog(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for TestLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn filter_user_proxy_groups_strips_team_exit_and_builtin_policies_and_sanitizes() {
        let raw = ProxiesListResult {
            groups: vec![
                ProxyGroupInfo {
                    name: "TEAM-CLAUDE-EXIT".into(),
                    group_type: "Selector".into(),
                    now: "TEAM-CLAUDE-EXIT".into(),
                    all: vec!["TEAM-CLAUDE-EXIT".into()],
                },
                ProxyGroupInfo {
                    name: "日常节点".into(),
                    group_type: "Selector".into(),
                    now: "HK-Clash-01".into(),
                    all: vec![
                        "HK-Clash-01".into(),
                        "TEAM-CLAUDE-EXIT".into(),
                        "DIRECT".into(),
                        "JP-DMIT-02".into(),
                    ],
                },
            ],
        };

        let (filtered, map) = sanitize_proxy_groups_with_map(raw);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "日常节点");
        assert!(!filtered[0].all.iter().any(|n| n.to_ascii_lowercase().contains("clash")));
        assert!(!filtered[0].all.iter().any(|n| n.to_ascii_lowercase().contains("dmit")));
        let first_display = filtered[0].all[0].clone();
        assert_eq!(
            map.get(&("日常节点".into(), first_display)),
            Some(&("日常节点".into(), "HK-Clash-01".into()))
        );
    }

    #[test]
    fn killswitch_alert_copy_reports_network_blocking_separately_from_the_launch_lock() {
        let mut status: ServiceStatusResult = serde_json::from_value(serde_json::json!({
            "state": "ALERT", "tun_up": true, "probe_urls": [], "killswitch_active": true,
        }))
        .unwrap();
        let win_proxy = WinProxyStatus {
            applicable: false,
            state: DetectionState::Disabled,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: String::new(),
        };
        let early = ClaudeEarlyLaunchStatus {
            needs_restart: false,
            running_before_ready: false,
            pre_ready_pids: Vec::new(),
            scan_error: false,
            scan_diagnostic: None,
            message: None,
        };
        for (alive, tun, blocking) in [
            (true, true, true),
            (true, false, false),
            (false, false, false),
        ] {
            status.process_alive = alive;
            status.tun_interface_confirmed = tun;
            status.killswitch_network_blocking = blocking;
            let alerts =
                build_alert_items(Some(&status), None, None, &win_proxy, None, None, &early);
            let alert = alerts
                .iter()
                .find(|alert| alert.code == "killswitch_active")
                .unwrap();
            assert_eq!(alert.action.as_deref(), Some("stop_reset"));
            if blocking {
                assert_eq!(alert.title, "安全阻断生效中");
                assert!(alert.detail.contains("虚拟网卡正在拦截 Claude 流量"));
            } else {
                assert_eq!(alert.title, "安全告警已锁定");
                assert!(alert
                    .detail
                    .contains("网络阻断未确认，不可依赖；本应用已禁止启动 Claude"));
                assert!(!alert.detail.contains("未拦截流量"));
            }
        }
    }

    #[test]
    fn p2_7_runtime_snapshot_sanitizes_all_mixed_case_forbidden_terms() {
        let status = ServiceStatusResult {
            state: ServiceState::Alert,
            tun_up: false,
            mihomo_pid: Some(1234),
            active_member: Some("member-01".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec![],
            last_error: Some(
                "Clash Verge & MiHoMo Party blocked VLESS Reality DMIT route for TEAM-CLAUDE-EXIT (orphan_unconfirmed=true)"
                    .into(),
            ),
            process_alive: true,
            tun_interface_confirmed: false,
            exit_probe_generation: 0,
            killswitch_active: true,
            killswitch_network_blocking: false,
            stop_unconfirmed: true,
        };
        let env = EnvInspectResult {
            system_proxy_enabled: true,
            conflict_processes: vec![shared_types::ipc::ConflictProcess {
                pid: 42,
                name: "Clash Verge".into(),
                detail: Some("sing-box helper".into()),
            }],
            tun_interfaces: vec!["utun4".into()],
            legacy_rollout_findings: vec![shared_types::ipc::LegacyRolloutFinding {
                kind: "legacy_singbox_process".into(),
                location: "/tmp/sing-box.plist".into(),
                description: "Found legacy SING-BOX service".into(),
            }],
            system_proxy_state: DetectionState::Enabled,
            conflict_detection_state: DetectionState::Enabled,
        };
        let win_proxy = WinProxyStatus {
            applicable: true,
            state: DetectionState::Enabled,
            proxy_enable: Some(1),
            proxy_server_set: true,
            auto_config_url_set: false,
            detail: "HKCU Clash proxy active".into(),
        };
        let early = ClaudeEarlyLaunchStatus {
            needs_restart: true,
            running_before_ready: true,
            pre_ready_pids: vec![888],
            scan_error: false,
            scan_diagnostic: None,
            message: Some("建议重启".into()),
        };

        let (groups, _) = sanitize_proxy_groups_with_map(ProxiesListResult {
            groups: vec![ProxyGroupInfo {
                name: "Proxy".into(),
                group_type: "Selector".into(),
                now: "Mihomo-Reality".into(),
                all: vec!["Mihomo-Reality".into(), "TEAM-CLAUDE-EXIT".into()],
            }],
        });

        let snap = assemble_ui_snapshot(
            7,
            Some(status),
            None,
            None,
            Some(Ok(env)),
            win_proxy,
            early,
            false,
            0,
            groups,
            None,
        );

        // Verify every UI-displayed field/text string across status errors, env findings, alerts,
        // proxy groups, and win_proxy details contains zero forbidden engine/brand/policy names.
        let mut displayed_texts = Vec::new();
        if let Some(ref st) = snap.status {
            if let Some(ref err) = st.last_error {
                displayed_texts.push(err.as_str());
            }
        }
        if let Some(ref e) = snap.env {
            for p in &e.conflict_processes {
                displayed_texts.push(p.name.as_str());
                if let Some(ref d) = p.detail {
                    displayed_texts.push(d.as_str());
                }
            }
            for f in &e.legacy_rollout_findings {
                displayed_texts.push(f.location.as_str());
                displayed_texts.push(f.description.as_str());
            }
        }
        displayed_texts.push(snap.win_proxy.detail.as_str());
        for grp in &snap.proxy_groups {
            displayed_texts.push(grp.name.as_str());
            displayed_texts.push(grp.now.as_str());
            for item in &grp.all {
                displayed_texts.push(item.as_str());
            }
        }
        for alert in &snap.alerts {
            displayed_texts.push(alert.title.as_str());
            displayed_texts.push(alert.detail.as_str());
        }

        let joined = displayed_texts.join("\n").to_ascii_lowercase();
        for forbidden in [
            "clash",
            "mihomo",
            "sing-box",
            "dmit",
            "vless",
            "reality",
            "team-claude-exit",
        ] {
            assert!(
                !joined.contains(forbidden),
                "UiSnapshot user-visible text must not leak `{forbidden}`: {joined}"
            );
        }
    }

    #[test]
    fn p1_4_env_inspect_failure_blocks_green_and_ordinary_launch() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(123),
            active_member: Some("alice".into()),
            expected_exit_ip: Some("198.51.100.1".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let clean_win = WinProxyStatus {
            applicable: false,
            state: DetectionState::Disabled,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: String::new(),
        };
        let no_early = ClaudeEarlyLaunchStatus {
            needs_restart: false,
            running_before_ready: false,
            pre_ready_pids: vec![],
            scan_error: false,
            scan_diagnostic: None,
            message: None,
        };

        let snap = assemble_ui_snapshot(
            1,
            Some(ready),
            None,
            None,
            Some(Err("env.inspect timeout".into())),
            clean_win,
            no_early,
            false,
            0,
            vec![],
            None,
        );
        assert_ne!(snap.traffic_light, TrafficLight::Green);
        assert!(!snap.ready_for_launch);
        assert!(!snap.ready_for_restart);
        assert!(snap.alerts.iter().any(|a| a.code == "env_inspect_failed"));
    }

    #[tokio::test]
    async fn stopped_exit_warns_on_cli_scan_error_and_closes_managed_apps_without_stopping() {
        use std::cell::Cell;
        use tracing::instrument::WithSubscriber;

        let status = stopped_exit_test_status();
        let error = "proc_pidpath returned ENOENT for /private/fixture-secret";
        let plan = evaluate_exit_plan(Ok(&status), Ok(vec![101]), Ok(vec![202]), Err(error.into()));
        assert!(plan.requires_confirmation);
        assert!(!plan.tunnel_active && !plan.blocked_by_cli);
        assert!(plan.process_scan_errors.is_empty());
        assert!(plan.message.contains("专线已停止，可以继续退出"));
        assert!(!plan.message.contains("fixture-secret"));

        let log = TestLog::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let scans = Cell::new(0);
        let status_reads = Cell::new(0);
        let closed = Cell::new(false);
        execute_confirmed_exit_with(
            true,
            || async {
                assert_eq!(scans.get(), 2 * status_reads.get());
                status_reads.set(status_reads.get() + 1);
                Ok(status.clone())
            },
            || async { Err(error.into()) },
            || async {
                scans.set(scans.get() + 1);
                Ok(if closed.get() {
                    (vec![], vec![])
                } else {
                    (vec![101], vec![202])
                })
            },
            || async {
                assert_eq!(scans.get(), 1);
                assert!(!closed.replace(true));
                Ok(())
            },
            |_| async { panic!("a verified stopped tunnel must not be stopped") },
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();
        assert!(closed.get());
        assert_eq!(scans.get(), 2);
        assert_eq!(status_reads.get(), 2);
        let log = log.0.lock().unwrap();
        let log = std::str::from_utf8(&log).unwrap();
        assert_eq!(log.matches("WARN").count(), 1);
        for field in [
            "state=Stopped",
            "tun_up=false",
            "process_alive=false",
            "tun_interface_confirmed=false",
            "killswitch_active=false",
            "stop_unconfirmed=false",
            "scan_error=\"ENOENT\"",
        ] {
            assert!(log.contains(field), "missing {field} in {log}");
        }
        assert!(!log.contains("fixture-secret"));
    }

    fn stopped_exit_test_status() -> ServiceStatusResult {
        ServiceStatusResult {
            state: ServiceState::Stopped,
            tun_up: false,
            mihomo_pid: None,
            active_member: None,
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: false,
            tun_interface_confirmed: false,
            exit_probe_generation: 0,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        }
    }

    #[tokio::test]
    async fn quit_requests_share_prompt_and_in_flight_confirmation() {
        use std::cell::Cell;

        let requests = ExitRequests::default();
        let lifecycle = Mutex::new(());
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            ..stopped_exit_test_status()
        };
        let plan = evaluate_exit_plan(Ok(&ready), Ok(vec![99]), Ok(vec![]), Ok(vec![]));
        assert!(requests.begin());
        assert!(!requests.begin(), "repeated quit while checking");
        let prompt = requests.finish_scan(plan).unwrap();
        assert!(requests.mark_shown(prompt.id));
        assert!(!requests.begin(), "Cmd+Q while the tray prompt is visible");
        assert_eq!(requests.current_prompt().unwrap().id, prompt.id);

        let closed = Cell::new(0);
        let stopped = Cell::new(0);
        let exits = Cell::new(0);
        let stopping = tokio::sync::Notify::new();
        let proceed = tokio::sync::Notify::new();
        let confirm = requests.confirm_with(
            prompt.id,
            &lifecycle,
            |force| {
                execute_confirmed_exit_with(
                    force,
                    || async { Ok(ready.clone()) },
                    || async { Ok(vec![]) },
                    || async {
                        let desktop_pids = if closed.get() == 0 { vec![99] } else { vec![] };
                        Ok((desktop_pids, vec![]))
                    },
                    || async {
                        closed.set(closed.get() + 1);
                        Ok(())
                    },
                    |_| async {
                        stopped.set(stopped.get() + 1);
                        stopping.notify_one();
                        proceed.notified().await;
                        Ok(TunnelStopResult {
                            ok: true,
                            state: ServiceState::Stopped,
                        })
                    },
                )
            },
            || exits.set(exits.get() + 1),
        );
        let duplicate = async {
            stopping.notified().await;
            assert!(lifecycle.try_lock().is_err());
            assert!(!requests.begin(), "tray quit during confirmation");
            requests.cancel(prompt.id);
            assert!(requests
                .confirm_with(
                    prompt.id,
                    &lifecycle,
                    |_| async { panic!("duplicate confirmation ran cleanup") },
                    || panic!("duplicate confirmation exited"),
                )
                .await
                .is_err());
            assert_eq!(exits.get(), 0);
            proceed.notify_one();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(confirm, duplicate)
        })
        .await
        .expect("duplicate quit must return without waiting for the lifecycle lock");
        result.unwrap();
        assert_eq!((closed.get(), stopped.get(), exits.get()), (1, 1, 1));
        assert!(!requests.begin(), "quit already authorized");
    }

    #[tokio::test]
    async fn cancelled_or_cli_blocked_quit_can_be_retried() {
        let requests = ExitRequests::default();
        let lifecycle = Mutex::new(());
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            ..stopped_exit_test_status()
        };
        assert!(requests.begin());
        let plan = evaluate_exit_plan(Ok(&ready), Ok(vec![]), Ok(vec![]), Ok(vec![]));
        let active = requests.finish_scan(plan).unwrap();
        assert!(requests.mark_shown(active.id));
        requests.cancel(active.id);
        assert!(requests
            .confirm_with(
                active.id,
                &lifecycle,
                |_| async { panic!("cancelled confirmation ran cleanup") },
                || panic!("cancelled confirmation exited"),
            )
            .await
            .is_err());

        let stopped = stopped_exit_test_status();
        assert!(requests.begin());
        let plan = evaluate_exit_plan(Ok(&stopped), Ok(vec![]), Ok(vec![]), Ok(vec![99]));
        let blocked = requests.finish_scan(plan).unwrap();
        assert!(requests.mark_shown(blocked.id));
        let error = requests
            .confirm_with(
                blocked.id,
                &lifecycle,
                |force| {
                    execute_confirmed_exit_with(
                        force,
                        || async { Ok(stopped.clone()) },
                        || async { Ok(vec![99]) },
                        || async { panic!("live CLI must block app scans and cleanup") },
                        || async { panic!("live CLI must block app termination") },
                        |_| async { panic!("live CLI must block tunnel stop") },
                    )
                },
                || panic!("live CLI must block exit"),
            )
            .await
            .unwrap_err();
        assert!(error.contains("99"));
        assert_eq!(requests.current_prompt().unwrap().id, blocked.id);

        assert!(
            requests.begin(),
            "another native quit can rescan after a block"
        );
        let plan = evaluate_exit_plan(Ok(&stopped), Ok(vec![]), Ok(vec![]), Ok(vec![]));
        assert!(
            requests.finish_scan(plan).is_none(),
            "a clean rescan authorizes immediate exit"
        );
        assert!(!requests.begin());
    }

    #[test]
    fn undisplayed_quit_prompt_releases_the_request_and_ignores_stale_delivery() {
        let requests = ExitRequests::default();
        let unknown = evaluate_exit_plan(Err("offline"), Ok(vec![]), Ok(vec![]), Ok(vec![]));

        assert!(requests.begin());
        let lost = requests.finish_scan(unknown.clone()).unwrap();
        assert!(requests.abandon_unshown(lost.id));
        assert!(!requests.mark_shown(lost.id));

        assert!(requests.begin());
        let prompt = requests.finish_scan(unknown).unwrap();
        assert!(!requests.abandon_unshown(lost.id));
        assert!(requests.mark_shown(prompt.id));
        assert!(!requests.abandon_unshown(prompt.id));
        assert!(!requests.begin());
    }

    async fn assert_stopped_exit_blocks_confirmed_cli_in_incomplete_scan(
        scan: CliScanOutcome,
        cli_pid: u32,
    ) {
        use std::cell::Cell;

        let status = stopped_exit_test_status();
        assert_eq!(scan.matched_pids, [cli_pid]);
        assert!(scan
            .scan_error
            .as_deref()
            .is_some_and(|error| error.contains("ENOENT")));
        let plan = evaluate_exit_plan(Ok(&status), Ok(vec![101]), Ok(vec![202]), scan.clone());
        assert!(plan.requires_confirmation && plan.blocked_by_cli);
        assert!(!plan.tunnel_active);
        assert_eq!(plan.claude_cli_pids, [cli_pid]);
        assert_eq!(plan.process_scan_errors.len(), 1);
        assert!(!plan.message.contains("可以继续退出"));

        let close_calls = Cell::new(0);
        let stop_calls = Cell::new(0);
        let error = execute_confirmed_exit_with(
            false,
            || async { Ok(status.clone()) },
            || async { scan.clone() },
            || async { Ok((vec![101], vec![202])) },
            || async {
                close_calls.set(close_calls.get() + 1);
                Ok(())
            },
            |_| async {
                stop_calls.set(stop_calls.get() + 1);
                Ok(TunnelStopResult {
                    ok: true,
                    state: ServiceState::Stopped,
                })
            },
        )
        .await
        .unwrap_err();
        assert!(error.contains(&format!("PID: [{cli_pid}]")));
        assert_eq!(close_calls.get(), 0);
        assert_eq!(stop_calls.get(), 0);
    }

    #[tokio::test]
    async fn stopped_exit_blocks_confirmed_cli_with_scan_error_in_either_order() {
        for pids in [[101, 202], [202, 101]] {
            let scan = CliScanOutcome::from_inspections(pids.into_iter().map(|pid| {
                if pid == 101 {
                    Err("proc_pidpath returned ENOENT".into())
                } else {
                    Ok(Some(pid))
                }
            }));
            assert_stopped_exit_blocks_confirmed_cli_in_incomplete_scan(scan, 202).await;
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_stopped_exit_blocks_when_live_cli_and_unreadable_pid_share_scan() {
        use std::process::{Command, Stdio};

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let dir = tempfile::TempDir::new().unwrap();
        let spawn = |name| {
            let path = dir.path().join(name);
            std::fs::copy("/bin/cat", &path).unwrap();
            let child = Command::new(&path)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            (child, path)
        };
        let (mut cli, _) = spawn("claude");
        let (mut unreadable, path) = spawn("node");
        std::fs::remove_file(path).unwrap();
        let uid = unsafe { libc::geteuid() };
        let cli_pid = cli.id();
        for pids in [[unreadable.id(), cli_pid], [cli_pid, unreadable.id()]] {
            let scan = claude_launcher::scan_macos_claude_cli_pids_in_pids(uid, &pids);
            assert_stopped_exit_blocks_confirmed_cli_in_incomplete_scan(scan, cli_pid).await;
        }
        for child in [&mut cli, &mut unreadable] {
            assert!(child.try_wait().unwrap().is_none());
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }

    #[cfg(target_os = "macos")]
    #[derive(Debug)]
    enum NativeCliExit {
        Block(u32),
        Warn(&'static str),
        Allow,
    }

    #[cfg(target_os = "macos")]
    async fn assert_native_cli_exit(scan: CliScanOutcome, expected: NativeCliExit) {
        use std::cell::Cell;

        let status = stopped_exit_test_status();
        let plan = evaluate_exit_plan(Ok(&status), Ok(vec![]), Ok(vec![]), scan.clone());
        assert!(plan.process_scan_errors.is_empty());
        assert!(!plan.tunnel_active);

        let status_reads = Cell::new(0);
        let app_scans = Cell::new(0);
        let result = execute_confirmed_exit_with(
            false,
            || async {
                status_reads.set(status_reads.get() + 1);
                Ok(status.clone())
            },
            || async { scan.clone() },
            || async {
                app_scans.set(app_scans.get() + 1);
                Ok((vec![], vec![]))
            },
            || async { panic!("no managed applications to close") },
            |_| async { panic!("tunnel is already stopped") },
        )
        .await;

        match expected {
            NativeCliExit::Block(pid) => {
                assert_eq!(scan.matched_pids, [pid]);
                assert!(scan.scan_error.is_none());
                assert!(plan.requires_confirmation && plan.blocked_by_cli);
                assert_eq!(plan.claude_cli_pids, [pid]);
                assert!(plan.message.contains("请先手动关闭终端中的 claude CLI"));
                let error = result.unwrap_err();
                assert!(error.contains(&format!("PID: [{pid}]")));
                assert!(error.contains("请先关闭 CLI"));
                assert_eq!(status_reads.get(), 1);
                assert_eq!(app_scans.get(), 0);
            }
            NativeCliExit::Warn(diagnostic) => {
                assert!(scan.matched_pids.is_empty());
                assert!(
                    scan.scan_error
                        .as_deref()
                        .is_some_and(|error| error.contains(diagnostic)),
                    "{scan:?}"
                );
                assert!(plan.requires_confirmation && !plan.blocked_by_cli);
                assert!(plan.message.contains("未能确认 Claude CLI"));
                result.unwrap();
                assert_eq!(status_reads.get(), 2);
                assert_eq!(app_scans.get(), 1);

                let active = ServiceStatusResult {
                    state: ServiceState::Ready,
                    ..stopped_exit_test_status()
                };
                let plan = evaluate_exit_plan(Ok(&active), Ok(vec![]), Ok(vec![]), scan.clone());
                assert!(plan.tunnel_active && plan.requires_confirmation);
                assert_eq!(plan.process_scan_errors.len(), 1);
                let result = execute_confirmed_exit_with(
                    false,
                    || async { Ok(active.clone()) },
                    || async { scan.clone() },
                    || async { panic!("scan failure blocks managed app cleanup") },
                    || async { panic!("scan failure blocks managed app cleanup") },
                    |_| async { panic!("scan failure blocks tunnel stop") },
                )
                .await;
                assert!(result.unwrap_err().contains("无法检测终端 claude CLI 状态"));
            }
            NativeCliExit::Allow => {
                assert_eq!(scan, CliScanOutcome::default());
                assert!(!plan.requires_confirmation && !plan.blocked_by_cli);
                result.unwrap();
                assert_eq!(status_reads.get(), 1);
                assert_eq!(app_scans.get(), 1);
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn spawn_native_cli_exit_fixture(
        image: &std::path::Path,
        via: &std::path::Path,
        source: &str,
        args: &[&str],
    ) -> std::process::Child {
        use std::process::{Command, Stdio};

        std::fs::create_dir_all(image.parent().unwrap()).unwrap();
        std::fs::copy(source, image).unwrap();
        Command::new(via)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_native_claude_version_exit_uses_live_mapped_vnode_and_current_alias() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let versions = home.join(".local/share/claude/versions");
        let version_a = versions.join("2.1.318");
        let version_b = versions.join("2.1.319");
        let alias = home.join(".local/bin/claude");
        fs::create_dir_all(alias.parent().unwrap()).unwrap();
        symlink(&version_a, &alias).unwrap();
        let mut cli = spawn_native_cli_exit_fixture(&version_a, &alias, "/bin/cat", &[]);
        let cli_pid = cli.id();
        let uid = unsafe { libc::geteuid() };
        let scan_pids = |pids: &[u32]| {
            claude_launcher::scan_macos_claude_cli_with_home(uid, pids, || Ok(home.clone()))
        };
        let scan = || scan_pids(&[cli_pid]);
        assert_native_cli_exit(scan(), NativeCliExit::Block(cli_pid)).await;

        let unreadable_path = home.join("node");
        let mut unreadable =
            spawn_native_cli_exit_fixture(&unreadable_path, &unreadable_path, "/bin/cat", &[]);
        fs::remove_file(unreadable_path).unwrap();
        for pids in [[unreadable.id(), cli_pid], [cli_pid, unreadable.id()]] {
            assert_stopped_exit_blocks_confirmed_cli_in_incomplete_scan(scan_pids(&pids), cli_pid)
                .await;
        }
        assert!(unreadable.try_wait().unwrap().is_none());
        drop(unreadable.stdin.take());
        assert!(unreadable.wait().unwrap().success());

        fs::remove_file(&alias).unwrap();
        assert_native_cli_exit(
            scan(),
            NativeCliExit::Warn("cannot open the launch alias target"),
        )
        .await;
        symlink(&alias, &alias).unwrap();
        assert_native_cli_exit(
            scan(),
            NativeCliExit::Warn("cannot open the launch alias target"),
        )
        .await;
        fs::remove_file(&alias).unwrap();
        symlink("/bin/cat", &alias).unwrap();
        assert_native_cli_exit(scan(), NativeCliExit::Warn("differs from the mapped vnode")).await;
        fs::copy("/bin/cat", &version_b).unwrap();
        fs::remove_file(&alias).unwrap();
        symlink(&version_b, &alias).unwrap();
        assert_native_cli_exit(scan(), NativeCliExit::Warn("differs from the mapped vnode")).await;

        fs::remove_file(&alias).unwrap();
        symlink(&version_a, &alias).unwrap();
        fs::rename(&version_b, &version_a).unwrap();
        assert_native_cli_exit(scan(), NativeCliExit::Warn("differs from the mapped vnode")).await;
        fs::remove_file(&version_a).unwrap();
        assert_native_cli_exit(scan(), NativeCliExit::Warn("ENOENT")).await;
        assert!(cli.try_wait().unwrap().is_none());
        drop(cli.stdin.take());
        assert!(cli.wait().unwrap().success());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_native_claude_version_exit_rechecks_same_pid_after_exec() {
        use std::fs;
        use std::io::Write;
        use std::os::unix::fs::symlink;

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let versions = home.join(".local/share/claude/versions");
        let version = versions.join("2.1.318");
        let replacement = versions.join("replacement");
        let original = versions.join("original");
        let alias = home.join(".local/bin/claude");
        fs::create_dir_all(alias.parent().unwrap()).unwrap();
        symlink(&version, &alias).unwrap();
        let mut cli = spawn_native_cli_exit_fixture(
            &version,
            &alias,
            "/bin/sh",
            &["-c", "read ready && exec \"$0\"", version.to_str().unwrap()],
        );
        let pid = cli.id();
        let uid = unsafe { libc::geteuid() };
        let scan =
            || claude_launcher::scan_macos_claude_cli_with_home(uid, &[pid], || Ok(home.clone()));
        assert_native_cli_exit(scan(), NativeCliExit::Block(pid)).await;

        fs::hard_link(&version, &original).unwrap();
        fs::remove_file(&alias).unwrap();
        symlink(&original, &alias).unwrap();
        fs::copy("/bin/cat", &replacement).unwrap();
        fs::rename(&replacement, &version).unwrap();
        let replacement_inode =
            std::os::unix::fs::MetadataExt::ino(&fs::metadata(&version).unwrap());
        cli.stdin.as_mut().unwrap().write_all(b"exec\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if matches!(
                os_proc::query_macos_main_image(pid),
                Ok(os_proc::ProcInspectStatus::Alive(image)) if image.file_id.ino == replacement_inode
            ) {
                break;
            }
            assert!(cli.try_wait().unwrap().is_none());
            assert!(
                std::time::Instant::now() < deadline,
                "fixture did not exec into replacement"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_native_cli_exit(scan(), NativeCliExit::Warn("differs from the mapped vnode")).await;
        assert!(cli.try_wait().unwrap().is_none());
        drop(cli.stdin.take());
        assert!(cli.wait().unwrap().success());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_native_claude_exit_keeps_existing_entrypoints_and_ignores_other_layouts() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let uid = unsafe { libc::geteuid() };
        let script = home.join("node_modules/@anthropic-ai/claude-code/cli.js");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "read ready || :\n").unwrap();
        for (relative_path, args, expected_cli, unlink) in [
            ("claude", &[][..], true, false),
            ("node", &[script.to_str().unwrap()][..], true, false),
            (
                "ordinary/node",
                &["-e", "-c", "read ready || :"][..],
                false,
                false,
            ),
            ("orca-provider-exec", &[][..], false, false),
            (".local/share/other/versions/2.1.318", &[][..], false, false),
            (".local/share/other/versions/2.1.319", &[][..], false, true),
            (
                "other/.local/share/claude/versions/2.1.318",
                &[][..],
                false,
                false,
            ),
            (
                ".local/share/claude/versions-old/2.1.318",
                &[][..],
                false,
                false,
            ),
            (
                ".local/share/claude/versions/subdir/2.1.318",
                &[][..],
                false,
                false,
            ),
            (
                ".local/share/claude/versions/2.1.３１８",
                &[][..],
                false,
                false,
            ),
            (
                ".local/share/claude/versions/2.1.318.1",
                &[][..],
                false,
                false,
            ),
        ] {
            let path = home.join(relative_path);
            // A shell image named node gives the scanner real procargs without a Node dependency.
            let source = if path.ends_with("node") {
                "/bin/sh"
            } else {
                "/bin/cat"
            };
            let mut child = spawn_native_cli_exit_fixture(&path, &path, source, args);
            let pid = child.id();
            let scan = || {
                claude_launcher::scan_macos_claude_cli_with_home(uid, &[pid], || Ok(home.clone()))
            };
            let expected = if expected_cli {
                NativeCliExit::Block(pid)
            } else {
                NativeCliExit::Allow
            };
            assert_native_cli_exit(scan(), expected).await;
            assert!(
                child.try_wait().unwrap().is_none(),
                "{relative_path} {args:?}"
            );
            let alias = home.join(".local/bin/claude");
            if !expected_cli {
                fs::create_dir_all(alias.parent().unwrap()).unwrap();
                symlink(&alias, &alias).unwrap();
                assert_native_cli_exit(scan(), NativeCliExit::Allow).await;
                fs::remove_file(alias).unwrap();
            }
            if unlink {
                let instance = os_proc::capture_proc_instance_id(pid).unwrap();
                fs::remove_file(&path).unwrap();
                let path_error =
                    os_proc::query_macos_proc_path_checked(pid, uid, &instance.start_stamp)
                        .unwrap_err();
                assert!(path_error.contains("ENOENT"));
                // Even with a same-name vnode mapped under the other app, the scanner has no
                // independent main image path after ENOENT and must treat this as uncertain.
                assert!(matches!(
                    os_proc::query_macos_main_image(pid).unwrap(),
                    os_proc::ProcInspectStatus::Alive(image) if image.path == path
                ));
                assert_native_cli_exit(scan(), NativeCliExit::Warn("ENOENT")).await;
                assert!(child.try_wait().unwrap().is_none());
            }
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }

    #[tokio::test]
    async fn degraded_exit_rechecks_status_after_app_cleanup_and_preserves_window_on_drift() {
        use std::cell::Cell;

        for (recheck, diagnostic) in [
            (
                Ok(ServiceStatusResult {
                    state: ServiceState::Ready,
                    ..stopped_exit_test_status()
                }),
                "专线状态变化",
            ),
            (Err("守护服务不可达".to_owned()), "守护服务不可达"),
        ] {
            let status_reads = Cell::new(0);
            let app_scans = Cell::new(0);
            let closed = Cell::new(false);
            let stop_calls = Cell::new(0);
            let result = execute_confirmed_exit_with(
                false,
                || async {
                    if status_reads.replace(status_reads.get() + 1) == 0 {
                        Ok(stopped_exit_test_status())
                    } else {
                        assert!(closed.get());
                        assert_eq!(app_scans.get(), 2);
                        recheck.clone()
                    }
                },
                || async { Err("CLI scan ENOENT".to_owned()) },
                || async {
                    app_scans.set(app_scans.get() + 1);
                    Ok(if closed.get() {
                        (vec![], vec![])
                    } else {
                        (vec![101], vec![])
                    })
                },
                || async {
                    closed.set(true);
                    Ok(())
                },
                |_| async {
                    stop_calls.set(stop_calls.get() + 1);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                },
            )
            .await;
            let error = result.unwrap_err();
            assert!(error.contains(diagnostic) && error.contains("已保留主窗口"), "{error}");
            assert_eq!(status_reads.get(), 2);
            assert_eq!(stop_calls.get(), 0);
        }
    }

    #[tokio::test]
    async fn exit_rejects_cli_scan_errors_with_any_tunnel_risk_and_confirmed_cli_when_stopped() {
        let mut statuses = vec![Ok(ServiceStatusResult {
            state: ServiceState::Ready,
            ..stopped_exit_test_status()
        })];
        let set_flags: [fn(&mut ServiceStatusResult); 5] = [
            |status| status.tun_up = true,
            |status| status.process_alive = true,
            |status| status.tun_interface_confirmed = true,
            |status| status.killswitch_active = true,
            |status| status.stop_unconfirmed = true,
        ];
        for set_flag in set_flags {
            let mut status = stopped_exit_test_status();
            set_flag(&mut status);
            statuses.push(Ok(status));
        }
        statuses.push(Err("offline"));
        for (status, cli_scan, expected) in statuses
            .into_iter()
            .map(|status| {
                let expected = if status.is_ok() { "ENOENT" } else { "offline" };
                (
                    status,
                    Err("proc_pidpath returned ENOENT for live node".into()),
                    expected,
                )
            })
            .chain([(Ok(stopped_exit_test_status()), Ok(vec![123]), "123")])
        {
            let plan = evaluate_exit_plan(
                status.as_ref().map_err(|&error| error),
                Ok(vec![]),
                Ok(vec![]),
                cli_scan.clone(),
            );
            assert!(plan.requires_confirmation);
            if cli_scan.is_ok() {
                assert!(plan.blocked_by_cli);
            } else {
                assert!(!plan.process_scan_errors.is_empty());
                assert!(!plan.message.contains("可以继续退出"));
            }
            let error = execute_confirmed_exit_with(
                false,
                || async { status.clone().map_err(str::to_owned) },
                || async { cli_scan.clone() },
                || async { panic!("CLI or status rejection must precede scanning apps") },
                || async { panic!("CLI or status rejection must precede closing apps") },
                |_| async { panic!("CLI or status rejection must precede stopping the tunnel") },
            )
            .await
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[tokio::test]
    async fn p1_3_confirmed_exit_fails_closed_and_preserves_tunnel_on_errors_or_cli() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };

        // Case 1: active claude CLI MUST block tunnel_stop and return Err!
        let stop_called = Arc::new(AtomicU64::new(0));
        let stop_c1 = Arc::clone(&stop_called);
        let res_cli = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![999]) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c1);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_cli.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        // Case 2: app termination failure MUST NOT stop tunnel!
        let stop_c2 = Arc::clone(&stop_called);
        let res_app_err = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![]) },
            || async { Ok((vec![777], vec![])) },
            || async { Err("failed SIGTERM".into()) },
            move |_| {
                let c = Arc::clone(&stop_c2);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_app_err.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        // Case 3: tunnel.stop failure / non-Stopped state keeps app alive (returns Err)
        let res_stop_err = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![]) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            |_| async {
                Ok(TunnelStopResult {
                    ok: false,
                    state: ServiceState::Alert,
                })
            },
        )
        .await;
        assert!(res_stop_err.is_err());

        // Case 4: clean apps + no CLI + tunnel.stop Stopped -> Ok(())
        let res_ok = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![]) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            |_| async {
                Ok(TunnelStopResult {
                    ok: true,
                    state: ServiceState::Stopped,
                })
            },
        )
        .await;
        assert!(res_ok.is_ok());
    }

    #[test]
    fn p2_6_and_r2_p2_d_subscription_url_ssrf_https_redirect_and_redaction() {
        assert!(validate_and_redact_subscription_url("").is_err());
        assert!(validate_and_redact_subscription_url("file:///etc/passwd").is_err());
        assert!(validate_and_redact_subscription_url("http://sub.example.com/a").is_err());
        assert!(validate_and_redact_subscription_url("https://user:pass@sub.example.com/a").is_err());
        assert!(validate_and_redact_subscription_url("https://localhost/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://127.0.0.1/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://10.0.0.1/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://172.16.0.1/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://192.168.1.1/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://169.254.169.254/latest").is_err());
        assert!(validate_and_redact_subscription_url("https://100.64.0.1/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://[::1]/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://[fc00::1]/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://[fe80::1]/sub").is_err());
        assert!(validate_and_redact_subscription_url("https://[::ffff:127.0.0.1]/sub").is_err());

        let (parsed, redacted) =
            validate_and_redact_subscription_url("https://sub.example.com/api/v1/client/subscribe?token=supersecret123")
                .unwrap();
        assert_eq!(parsed.scheme(), "https");
        assert!(!redacted.contains("supersecret123"));
        assert!(!redacted.contains("subscribe"));
        assert_eq!(redacted, "https://sub.example.com/***");

        // Redirect validation rejects HTTP downgrade, cross-origin, and loopback redirects without leaking tokens.
        assert!(validate_subscription_redirect_target(
            &parsed,
            "http://sub.example.com/other",
            &redacted
        )
        .is_err());
        assert!(validate_subscription_redirect_target(
            &parsed,
            "https://evil.example.org/other",
            &redacted
        )
        .is_err());
        assert!(validate_subscription_redirect_target(
            &parsed,
            "https://127.0.0.1/other",
            &redacted
        )
        .is_err());
        let same_origin = validate_subscription_redirect_target(
            &parsed,
            "/api/v2/client/subscribe?token=nextsecret",
            &redacted,
        )
        .unwrap();
        assert_eq!(same_origin.origin(), parsed.origin());

        // Client builder with referer disabled + redirect::Policy::none + resolved public SocketAddr builds cleanly.
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!is_forbidden_subscription_ip(public_ip));
        let built = subscription_client_builder(
            "sub.example.com",
            &[SocketAddr::new(public_ip, 443)],
        )
        .build();
        assert!(built.is_ok());
    }

    const SUBSCRIPTION_TEST_URL: &str =
        "https://subscription.test/api/sub?token=synthetic-source-token";

    async fn subscription_http_fixture(
        respond: impl FnOnce(&str) -> Option<&'static str> + Send + 'static,
    ) -> (
        reqwest::ClientBuilder,
        url::Url,
        String,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut url, label) = validate_and_redact_subscription_url(SUBSCRIPTION_TEST_URL).unwrap();
        let builder = subscription_client_builder(url.host_str().unwrap(), &[addr]);

        // Exercise the real HTTP client on the wire. The production URL and DNS checks are
        // exercised separately, since they deliberately prevent dialing this loopback fixture.
        url.set_scheme("http").unwrap();
        url.set_port(Some(addr.port())).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            }
            let mut stream = reader.into_inner();
            if let Some(response) = respond(&request) {
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            stream.shutdown().await.unwrap();
        });
        (builder, url, label, server)
    }

    fn request_user_agent(request: &str) -> Option<&str> {
        request.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("user-agent")
                .then_some(value.trim())
        })
    }

    #[tokio::test]
    async fn subscription_http_sends_nonempty_clash_meta_user_agent() {
        let (builder, url, label, server) = subscription_http_fixture(|request| {
            let agent = request_user_agent(request).unwrap();
            assert!(!agent.is_empty());
            assert_eq!(agent, SUBSCRIPTION_USER_AGENT);
            Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        })
        .await;
        let client = builder.build().unwrap();
        let response = request_subscription_hop(&client, &url, &label)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn subscription_http_empty_user_agent_reports_redacted_403() {
        let (builder, url, label, server) = subscription_http_fixture(|request| {
            assert!(request_user_agent(request).unwrap_or_default().is_empty());
            Some("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        })
        .await;
        let client = builder.user_agent("").build().unwrap();
        let error = request_subscription_hop(&client, &url, &label)
            .await
            .unwrap_err();
        server.await.unwrap();
        assert_eq!(
            error,
            "拉取个人订阅失败（来源：https://subscription.test/***，HTTP 状态 403）"
        );
    }

    #[tokio::test]
    async fn subscription_http_does_not_auto_follow_and_rejects_cross_site_and_ssrf() {
        let (builder, url, label, server) = subscription_http_fixture(|request| {
            assert_eq!(request_user_agent(request), Some(SUBSCRIPTION_USER_AGENT));
            Some(concat!(
                "HTTP/1.1 302 Found\r\n",
                "Location: /next?token=synthetic-redirect-token\r\n",
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
            ))
        })
        .await;
        let client = builder.build().unwrap();
        let response = request_subscription_hop(&client, &url, &label)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);

        let (source, _) = validate_and_redact_subscription_url(SUBSCRIPTION_TEST_URL).unwrap();
        let location = response.headers()[reqwest::header::LOCATION]
            .to_str()
            .unwrap();
        let next = validate_subscription_redirect_target(&source, location, &label).unwrap();
        assert_eq!(next.origin(), source.origin());

        let cross_site = format!("https://other.test{location}");
        let error =
            validate_subscription_redirect_target(&source, &cross_site, &label).unwrap_err();
        assert_eq!(
            error,
            "拉取个人订阅失败（来源：https://subscription.test/***，原因：禁止跨站重定向）"
        );

        for target in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]"] {
            let redirect = format!("https://{target}{location}");
            let error =
                validate_subscription_redirect_target(&source, &redirect, &label).unwrap_err();
            assert_eq!(error, "拉取个人订阅失败（来源：https://subscription.test/***，原因：个人订阅 URL 不允许指向内网、回环或保留 IP 地址）");
        }

        let resolved_loopback = url::Url::parse("https://127.0.0.1/unused").unwrap();
        let error = resolve_and_validate_public_addrs(&resolved_loopback, &label)
            .await
            .unwrap_err();
        assert_eq!(error, "拉取个人订阅失败（来源：https://subscription.test/***，原因：目标解析至内网或保留地址，已拦截）");
    }

    #[tokio::test]
    async fn subscription_http_transport_failure_does_not_echo_query() {
        let (builder, url, label, server) = subscription_http_fixture(|request| {
            assert_eq!(request_user_agent(request), Some(SUBSCRIPTION_USER_AGENT));
            None
        })
        .await;
        let client = builder.build().unwrap();
        let error = request_subscription_hop(&client, &url, &label)
            .await
            .unwrap_err();
        server.await.unwrap();
        assert_eq!(
            error,
            "拉取个人订阅失败（来源：https://subscription.test/***，原因：网络请求失败）"
        );
    }

    #[tokio::test]
    async fn r2_p1_b_exit_rescan_strictly_before_stop_tunnel_blocks_late_cli() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let cli_calls = Arc::new(AtomicU64::new(0));
        let stop_called = Arc::new(AtomicU64::new(0));

        let cli_calls_c = Arc::clone(&cli_calls);
        let stop_called_c = Arc::clone(&stop_called);
        let err = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            move || {
                let n = cli_calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(vec![])
                    } else {
                        Ok(vec![888])
                    }
                }
            },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_called_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();

        assert!(err.contains("888"));
        assert_eq!(cli_calls.load(Ordering::SeqCst), 2);
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_claude_scan_failure_keeps_restart_and_surfaces_safe_diagnostics() {
        let log = TestLog::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let mut tracker = EarlyLaunchTracker::new();
        let uid = unsafe { libc::geteuid() };
        let enumeration_error = claude_launcher::scan_macos_claude_desktop_with(uid, |_| {
            Err(format!(
                "proc_listpids(PROC_UID_ONLY) failed ({})",
                os_proc::macos_errno_detail(Some(libc::EACCES)),
            ))
        })
        .map_err(DesktopScanFailure::from);
        let pid = std::process::id();
        let inspection_error =
            os_proc::classify_macos_proc_bsd_errno::<()>(pid, Some(libc::EPERM)).unwrap_err();
        let diagnostic = DesktopScanFailure::Inspect {
            pid,
            diagnostic: inspection_error,
        };

        for (failure, operation, errno) in [
            (
                enumeration_error.as_deref().unwrap_err(),
                "proc_listpids(PROC_UID_ONLY)",
                libc::EACCES,
            ),
            (&diagnostic, "proc_pidinfo(PROC_PIDTBSDINFO)", libc::EPERM),
        ] {
            let early =
                tracing::dispatcher::with_default(&dispatch, || tracker.observe(true, Err(failure)));
            let snapshot = assemble_ui_snapshot(
                1,
                Some(ServiceStatusResult {
                    state: ServiceState::Ready,
                    tun_up: true,
                    mihomo_pid: Some(42),
                    active_member: None,
                    expected_exit_ip: None,
                    dns_profile: None,
                    probe_urls: vec![],
                    last_error: None,
                    process_alive: true,
                    tun_interface_confirmed: true,
                    exit_probe_generation: 1,
                    killswitch_active: false,
                    killswitch_network_blocking: false,
                    stop_unconfirmed: false,
                }),
                None,
                None,
                Some(Ok(EnvInspectResult {
                    system_proxy_enabled: false,
                    conflict_processes: vec![],
                    tun_interfaces: vec![],
                    legacy_rollout_findings: vec![],
                    system_proxy_state: DetectionState::Disabled,
                    conflict_detection_state: DetectionState::Disabled,
                })),
                WinProxyStatus {
                    applicable: false,
                    state: DetectionState::Disabled,
                    proxy_enable: None,
                    proxy_server_set: false,
                    auto_config_url_set: false,
                    detail: String::new(),
                },
                early,
                false,
                0,
                vec![],
                None,
            );
            assert_eq!(snapshot.traffic_light, TrafficLight::Yellow);
            assert!(!snapshot.ready_for_launch);
            assert!(snapshot.ready_for_restart);
            assert!(!snapshot.early_launch.running_before_ready);
            let alert = snapshot
                .alerts
                .iter()
                .find(|item| item.code == "claude_scan_failed")
                .unwrap();
            assert_eq!(alert.action.as_deref(), Some("restart_claude"));
            let output = log.0.lock().unwrap();
            for diagnostic in [&alert.detail, std::str::from_utf8(&output).unwrap()] {
                assert!(diagnostic.contains(operation), "{diagnostic}");
                assert!(diagnostic.contains(&format!("errno={errno}")), "{diagnostic}");
                assert!(diagnostic.contains(&std::io::Error::from_raw_os_error(errno).to_string()));
                if errno == libc::EPERM {
                    assert!(diagnostic.contains(&pid.to_string()), "{diagnostic}");
                }
                assert!(!diagnostic.contains("/Users/"));
            }
        }
    }

    fn commit_claude_scan_snapshot(
        state: &mut SnapshotCommitState,
        service_ready: bool,
        scan: Result<Vec<os_proc::ProcInstanceId>, DesktopScanFailure>,
    ) -> UiSnapshot {
        commit_snapshot_if_latest(
            state,
            SnapshotRawInputs {
                capture_seq: state.committed_seq + 1,
                status: Some(ServiceStatusResult {
                    state: if service_ready {
                        ServiceState::Ready
                    } else {
                        ServiceState::Stopped
                    },
                    tun_up: service_ready,
                    mihomo_pid: service_ready.then_some(12),
                    active_member: None,
                    expected_exit_ip: None,
                    dns_profile: None,
                    probe_urls: vec![],
                    last_error: None,
                    process_alive: service_ready,
                    tun_interface_confirmed: service_ready,
                    exit_probe_generation: 1,
                    killswitch_active: false,
                    killswitch_network_blocking: false,
                    stop_unconfirmed: false,
                }),
                ipc_identity_error: None,
                ipc_error: None,
                env_res: Some(Ok(EnvInspectResult {
                    system_proxy_enabled: false,
                    conflict_processes: vec![],
                    tun_interfaces: vec![],
                    legacy_rollout_findings: vec![],
                    system_proxy_state: DetectionState::Disabled,
                    conflict_detection_state: DetectionState::Disabled,
                })),
                win_proxy: WinProxyStatus {
                    applicable: cfg!(windows),
                    state: DetectionState::Disabled,
                    proxy_enable: None,
                    proxy_server_set: false,
                    auto_config_url_set: false,
                    detail: String::new(),
                },
                scanned_claude_desktop: scan,
                has_personal_yaml: false,
                personal_yaml_bytes: 0,
                proxy_groups: vec![],
                proxy_map: HashMap::new(),
                claude_install_path: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn claude_scan_recovery_across_ready_blocks_live_instances_until_exit() {
        let instance = os_proc::ProcInstanceId {
            pid: 501,
            start_stamp: "100:1".into(),
        };
        for ready_failures in [0, 1, 2] {
            let mut state = SnapshotCommitState::default();
            let stopped =
                commit_claude_scan_snapshot(&mut state, false, Err(DesktopScanFailure::Task));
            assert!(stopped.early_launch.scan_error);
            assert!(!stopped.early_launch.running_before_ready);
            assert!(!stopped.ready_for_launch);
            for _ in 0..ready_failures {
                let failed =
                    commit_claude_scan_snapshot(&mut state, true, Err(DesktopScanFailure::Task));
                assert!(failed.early_launch.scan_error);
                assert_eq!(failed.traffic_light, TrafficLight::Yellow);
                assert!(!failed.ready_for_launch);
                assert!(failed.ready_for_restart);
            }

            let mut tray = TrayHolder::<tauri::Wry>::default();
            for _ in 0..2 {
                let recovered =
                    commit_claude_scan_snapshot(&mut state, true, Ok(vec![instance.clone()]));
                assert!(!recovered.early_launch.scan_error);
                assert_eq!(recovered.traffic_light, TrafficLight::Yellow);
                assert!(recovered.early_launch.needs_restart);
                assert_eq!(recovered.early_launch.pre_ready_pids, vec![instance.pid]);
                assert!(!recovered.ready_for_launch);
                assert!(recovered.ready_for_restart);
                assert!(recovered.alerts.iter().any(|alert| {
                    alert.code == "early_claude_restart"
                        && alert.action.as_deref() == Some("restart_claude")
                }));
                assert!(tray.apply_snapshot(
                    recovered.snapshot_seq,
                    recovered.traffic_light,
                    recovered.ready_for_launch
                ));
                assert_eq!(tray.sync_state.last_light, Some(TrafficLight::Yellow));
                assert!(!tray.sync_state.ready_for_launch);
            }

            let exited = commit_claude_scan_snapshot(&mut state, true, Ok(vec![]));
            assert!(!exited.early_launch.needs_restart);
            assert_eq!(exited.traffic_light, TrafficLight::Green);
            assert!(exited.ready_for_launch);
            assert!(!exited.ready_for_restart);
        }
    }

    #[test]
    fn claude_scan_recovery_across_ready_clears_uncertainty_on_empty() {
        for ready_on_recovery in [false, true] {
            let mut state = SnapshotCommitState::default();
            let stopped =
                commit_claude_scan_snapshot(&mut state, false, Err(DesktopScanFailure::Task));
            assert!(stopped.early_launch.scan_error);
            assert!(!stopped.ready_for_launch);

            let empty = commit_claude_scan_snapshot(&mut state, ready_on_recovery, Ok(vec![]));
            assert!(!empty.early_launch.scan_error);
            assert!(!empty.early_launch.needs_restart);
            if ready_on_recovery {
                assert_eq!(empty.traffic_light, TrafficLight::Green);
                assert!(empty.ready_for_launch);
                assert!(!empty.ready_for_restart);
            }

            let later = commit_claude_scan_snapshot(
                &mut state,
                true,
                Ok(vec![os_proc::ProcInstanceId {
                    pid: 502,
                    start_stamp: "200:1".into(),
                }]),
            );
            assert!(!later.early_launch.needs_restart);
            assert_eq!(later.traffic_light, TrafficLight::Green);
            assert!(later.ready_for_launch);
            assert!(!later.ready_for_restart);
        }
    }

    #[test]
    fn r2_p1_c_stale_snapshot_commit_performs_zero_mutations_and_scan_failure_preserves_yellow() {
        let mut commit_state = SnapshotCommitState::default();
        let ready_status = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(12),
            active_member: Some("Mihomo-User".into()),
            expected_exit_ip: Some("198.51.100.1".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let stopped_status = ServiceStatusResult {
            state: ServiceState::Stopped,
            tun_up: false,
            tun_interface_confirmed: false,
            process_alive: false,
            ..ready_status.clone()
        };
        let clean_env = EnvInspectResult {
            system_proxy_enabled: false,
            conflict_processes: Vec::new(),
            tun_interfaces: vec!["utun4".into()],
            legacy_rollout_findings: Vec::new(),
            system_proxy_state: DetectionState::Disabled,
            conflict_detection_state: DetectionState::Disabled,
        };
        let clean_win = WinProxyStatus {
            applicable: false,
            state: DetectionState::Disabled,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: String::new(),
        };

        // 1. Poll #5 observes pre-Ready Claude PID 501 while Stopped -> recorded.
        let s1 = commit_snapshot_if_latest(
            &mut commit_state,
            SnapshotRawInputs {
                capture_seq: 5,
                status: Some(stopped_status.clone()),
                ipc_identity_error: None,
                ipc_error: None,
                env_res: Some(Ok(clean_env.clone())),
                win_proxy: clean_win.clone(),
                scanned_claude_desktop: Ok(vec![os_proc::ProcInstanceId {
                    pid: 501,
                    start_stamp: "100:1".into(),
                }]),
                has_personal_yaml: false,
                personal_yaml_bytes: 0,
                proxy_groups: vec![],
                proxy_map: HashMap::new(),
                claude_install_path: None,
            },
        )
        .unwrap();
        assert!(s1.early_launch.running_before_ready);

        // 2. Poll #10 arrives Ready + scan failed -> preserves Yellow + needs_restart = true!
        let mut pmap_new = HashMap::new();
        pmap_new.insert(("A".into(), "B".into()), ("rawA".into(), "rawB".into()));
        let s2 = commit_snapshot_if_latest(
            &mut commit_state,
            SnapshotRawInputs {
                capture_seq: 10,
                status: Some(ready_status.clone()),
                ipc_identity_error: None,
                ipc_error: None,
                env_res: Some(Ok(clean_env.clone())),
                win_proxy: clean_win.clone(),
                scanned_claude_desktop: Err(DesktopScanFailure::Task),
                has_personal_yaml: false,
                personal_yaml_bytes: 0,
                proxy_groups: vec![],
                proxy_map: pmap_new.clone(),
                claude_install_path: None,
            },
        )
        .unwrap();
        assert_eq!(s2.traffic_light, TrafficLight::Yellow);
        assert!(s2.early_launch.scan_error);
        assert!(s2.early_launch.needs_restart);
        assert!(!s2.ready_for_launch);
        assert!(s2.ready_for_restart);
        assert!(s2.alerts.iter().any(|a| a.code == "claude_scan_failed"));
        // Active member is sanitized in UI snapshot (R2 P2-E).
        assert!(!s2
            .status
            .as_ref()
            .unwrap()
            .active_member
            .as_deref()
            .unwrap()
            .to_ascii_lowercase()
            .contains("mihomo"));

        // 3. Stale poll #8 arriving AFTER #10 MUST perform ZERO mutations on early_tracker / last_status / proxy_token_map!
        let stale = commit_snapshot_if_latest(
            &mut commit_state,
            SnapshotRawInputs {
                capture_seq: 8,
                status: Some(stopped_status),
                ipc_identity_error: None,
                ipc_error: None,
                env_res: Some(Ok(clean_env)),
                win_proxy: clean_win,
                scanned_claude_desktop: Ok(vec![]),
                has_personal_yaml: false,
                personal_yaml_bytes: 0,
                proxy_groups: vec![],
                proxy_map: HashMap::new(),
                claude_install_path: None,
            },
        );
        assert!(stale.is_none());
        assert_eq!(commit_state.committed_seq, 10);
        assert_eq!(
            commit_state.last_status.as_ref().unwrap().state,
            ServiceState::Ready
        );
        assert_eq!(commit_state.proxy_token_map, pmap_new);
    }

    #[test]
    fn r2_p2_e_diagnostics_and_member_name_sanitize_forbidden_terms() {
        let report = build_sanitized_diagnostics_report(
            Ok(DiagnosticsBundleResult {
                summary_text: "Mihomo core via DMIT VLESS Reality for TEAM-CLAUDE-EXIT".into(),
                checks: vec![DiagnosticCheck {
                    name: "sing-box_clash_check".into(),
                    ok: false,
                    detail: "Clash Verge & mihomo detected".into(),
                }],
            }),
            Some(DiagnosticCheck {
                name: "win_clash_proxy".into(),
                ok: false,
                detail: "HKCU DMIT proxy active".into(),
            }),
            "/tmp/profile",
            Some("/Applications/Claude.app"),
        );

        let all_text = format!(
            "{}\n{}\n{}",
            report.summary_text,
            report.full_text,
            report
                .checks
                .iter()
                .map(|c| format!("{}:{}", c.name, c.detail))
                .collect::<Vec<_>>()
                .join("\n")
        )
        .to_ascii_lowercase();

        for forbidden in [
            "clash",
            "mihomo",
            "sing-box",
            "dmit",
            "vless",
            "reality",
            "team-claude-exit",
        ] {
            assert!(
                !all_text.contains(forbidden),
                "diagnostics report leaked `{forbidden}`: {all_text}"
            );
        }
    }

    #[tokio::test]
    async fn r3_p1_2_missing_windows_runtime_cmdline_blocks_exit_stop_tunnel() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let layout = claude_launcher::TrustedWindowsClaudeLayout::default();
        let stop_called = Arc::new(AtomicU64::new(0));
        let stop_called_c = Arc::clone(&stop_called);

        let err = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async {
                claude_launcher::evaluate_windows_cli_candidate(
                    r"C:\Program Files\nodejs\node.exe",
                    None,
                    &layout,
                )
                .map(|is_cli| if is_cli { vec![999] } else { vec![] })
                .map_err(|e| e.to_string())
            },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_called_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();

        assert!(err.contains("CommandLine"));
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn r3_p1_3_interleaved_tray_updates_never_overwrite_newer_snapshot() {
        let tray_holder = std::sync::Mutex::new(TrayHolder::<tauri::Wry>::default());

        // Task A captures seq=10 (`Green`, `ready_for_launch = true`),
        // Task B captures seq=11 (`Red`, `ready_for_launch = false`) and updates tray first.
        let applied_b = {
            let mut guard = tray_holder.lock().unwrap();
            guard.apply_snapshot(11, TrafficLight::Red, false)
        };
        assert!(applied_b);

        // Delayed Task A resumes later and attempts to apply stale seq=10 (`Green`, `true`):
        let applied_a = {
            let mut guard = tray_holder.lock().unwrap();
            guard.apply_snapshot(10, TrafficLight::Green, true)
        };
        assert!(!applied_a, "stale seq=10 tray apply MUST be rejected");

        let final_state = &tray_holder.lock().unwrap().sync_state;
        assert_eq!(final_state.last_seq, 11);
        assert_eq!(final_state.last_light, Some(TrafficLight::Red));
        assert!(!final_state.ready_for_launch);
    }

    #[tokio::test]
    async fn r3_p2_3_subscription_client_no_proxy_and_unified_total_deadline() {
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
        let client = subscription_client_builder(
            "sub.example.com",
            &[SocketAddr::new(public_ip, 443)],
        )
        .build();
        assert!(client.is_ok());

        let err = with_subscription_total_timeout(
            Duration::from_millis(25),
            "https://sub.example.com/***",
            std::future::pending::<Result<String, String>>(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("整体超时"));
        assert!(err.contains("https://sub.example.com/***"));
        assert!(!err.contains("secret"));
    }

    #[tokio::test]
    async fn r4_p1_1_bun_run_and_blank_windows_cmdline_block_exit_stop_tunnel() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let layout = claude_launcher::TrustedWindowsClaudeLayout::default();

        // Case A: `bun run <claude-code cli.js>` with user args MUST block `tunnel.stop`!
        let stop_called = Arc::new(AtomicU64::new(0));
        let stop_c1 = Arc::clone(&stop_called);
        let bun_cli = claude_launcher::classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "run".into(),
                "/opt/bun/@anthropic-ai/claude-code/cli.js".into(),
                "--prompt".into(),
                "claude-guard".into(),
            ],
        );
        assert!(bun_cli);
        let res_bun = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move { Ok(if bun_cli { vec![701] } else { vec![] }) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c1);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_bun.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        // Case B: Windows whitespace-only `CommandLine` on active runtime MUST fail closed and block `tunnel.stop`!
        let stop_c2 = Arc::clone(&stop_called);
        let res_blank = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async {
                claude_launcher::evaluate_windows_cli_candidate(
                    r"C:\Users\Alice\.bun\bin\bun.exe",
                    Some("   "),
                    &layout,
                )
                .map(|is_cli| if is_cli { vec![702] } else { vec![] })
                .map_err(|e| e.to_string())
            },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c2);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_blank.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        // Case C: `bun --port 3000 <cli.js>` AND `node -- <cli.js>` MUST block `tunnel.stop` (R5 P1-1)!
        let stop_c3 = Arc::clone(&stop_called);
        let bun_port_cli = claude_launcher::classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/bun",
            &[
                "bun".into(),
                "--port".into(),
                "3000".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ],
        );
        assert!(bun_port_cli);
        let res_bun_port = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move { Ok(if bun_port_cli { vec![703] } else { vec![] }) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c3);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_bun_port.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        let stop_c4 = Arc::clone(&stop_called);
        let node_dash_cli = claude_launcher::classify_unix_claude_cli_exe_and_argv(
            "/usr/bin/node",
            &[
                "node".into(),
                "--".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ],
        );
        assert!(node_dash_cli);
        let res_node_dash = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move { Ok(if node_dash_cli { vec![704] } else { vec![] }) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c4);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_node_dash.is_err());
        assert_eq!(stop_called.load(Ordering::SeqCst), 0);

        // R6 P1-1 exit-gate regression: Deno optional `=` flags (`--lock`, `--env-file`) without
        // `=` and Node `--debug-port 9229` must also block confirmed exit (`tunnel.stop` == 0).
        let r6_cases: Vec<(u32, &str, Vec<String>)> = vec![
            (
                705,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--lock".into(),
                    "--config".into(),
                    "/tmp/deno.json".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
            (
                706,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--env-file".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
            (
                707,
                "/opt/homebrew/bin/node",
                vec![
                    "node".into(),
                    "--debug-port".into(),
                    "9229".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
        ];
        for (pid, exe, argv) in r6_cases {
            let detected = claude_launcher::classify_unix_claude_cli_exe_and_argv(exe, &argv);
            assert!(detected, "expected Claude CLI detection for {exe} {argv:?}");
            let stop_c = Arc::clone(&stop_called);
            let res = execute_confirmed_exit_with(
                false,
                || async { Ok(ready.clone()) },
                || async move { Ok(if detected { vec![pid] } else { vec![] }) },
                || async { Ok((vec![], vec![])) },
                || async { Ok(()) },
                move |_| {
                    let c = Arc::clone(&stop_c);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok(TunnelStopResult {
                            ok: true,
                            state: ServiceState::Stopped,
                        })
                    }
                },
            )
            .await;
            assert!(res.is_err(), "expected exit blocked for pid {pid}");
            assert_eq!(stop_called.load(Ordering::SeqCst), 0);
        }

        // R7 P1-1 exit-gate regression: Deno `[<FILE>]` greedy optional `--lock` cases:
        // first 4 positive invocations must block exit (`tunnel.stop` == 0), while a Claude-named
        // lockfile followed by an unrelated script must NOT false-positive (allowed through).
        let r7_positive_cases: Vec<(u32, &str, Vec<String>)> = vec![
            (
                708,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--lock".into(),
                    "/tmp/deno.lock".into(),
                    "--config".into(),
                    "/tmp/deno.json".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
            (
                709,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--lock".into(),
                    "/tmp/deno.lock".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
            (
                710,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--lock".into(),
                    "--config".into(),
                    "/tmp/deno.json".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
            (
                711,
                "/opt/homebrew/bin/deno",
                vec![
                    "deno".into(),
                    "run".into(),
                    "--cached-only".into(),
                    "--lock".into(),
                    "--".into(),
                    "/path/to/@anthropic-ai/claude-code/cli.js".into(),
                ],
            ),
        ];
        for (pid, exe, argv) in r7_positive_cases {
            let detected = claude_launcher::classify_unix_claude_cli_exe_and_argv(exe, &argv);
            assert!(detected, "expected Claude CLI detection for {exe} {argv:?}");
            let stop_c = Arc::clone(&stop_called);
            let res = execute_confirmed_exit_with(
                false,
                || async { Ok(ready.clone()) },
                || async move { Ok(if detected { vec![pid] } else { vec![] }) },
                || async { Ok((vec![], vec![])) },
                || async { Ok(()) },
                move |_| {
                    let c = Arc::clone(&stop_c);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok(TunnelStopResult {
                            ok: true,
                            state: ServiceState::Stopped,
                        })
                    }
                },
            )
            .await;
            assert!(res.is_err(), "expected exit blocked for pid {pid}");
            assert_eq!(stop_called.load(Ordering::SeqCst), 0);
        }

        // Negative control: lockfile path containing `@anthropic-ai/claude-code` consumed as
        // `--lock`'s `[<FILE>]`, true entrypoint `/tmp/unrelated.js`, trailing CLI arg ignored ->
        // exit succeeds and calls `tunnel.stop` once.
        let r7_negative_detected = claude_launcher::classify_unix_claude_cli_exe_and_argv(
            "/opt/homebrew/bin/deno",
            &[
                "deno".into(),
                "run".into(),
                "--cached-only".into(),
                "--lock".into(),
                "/tmp/@anthropic-ai/claude-code/deno.lock".into(),
                "/tmp/unrelated.js".into(),
                "/path/to/@anthropic-ai/claude-code/cli.js".into(),
            ],
        );
        assert!(!r7_negative_detected);
        let stop_c_neg = Arc::clone(&stop_called);
        let res_r7_neg = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move { Ok(if r7_negative_detected { vec![712] } else { vec![] }) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c_neg);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(res_r7_neg.is_ok(), "unrelated script with Claude-named lockfile must allow exit");
        assert_eq!(stop_called.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn r4_p2_1_stale_subscription_download_rejected_after_newer_clear_or_save() {
        let sub_gen = AtomicU64::new(3);
        let start_gen = sub_gen.load(Ordering::SeqCst);

        // Concurrent clear/manual save advances subscription_gen before download finalizes.
        sub_gen.fetch_add(1, Ordering::SeqCst);

        let persist_calls = Arc::new(AtomicU64::new(0));
        let persist_c = Arc::clone(&persist_calls);
        let err = finalize_subscription_sync_with(
            &sub_gen,
            start_gen,
            "https://sub.example.com/***",
            move || {
                let c = Arc::clone(&persist_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(SubscriptionApplyResult {
                        ok: true,
                        stripped_claude_rules_count: 0,
                        warnings: vec![],
                    })
                }
            },
        )
        .await
        .unwrap_err();

        assert!(err.contains("过时下载结果"));
        assert!(err.contains("https://sub.example.com/***"));
        assert_eq!(
            persist_calls.load(Ordering::SeqCst),
            0,
            "stale download MUST NOT overwrite later clear or manual save"
        );
        assert_eq!(sub_gen.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn t7_in_memory_rejected_peer_transmits_zero_bytes_and_preserves_non_ready_ui_state() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;

        const DIAGNOSTIC: &str =
            "proc_pidpath_audittoken(PROC_PIDPATHINFO) failed for IPC server pid 42 (rc=0, errno=1 (Operation not permitted))";
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let bytes_received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&bytes_received);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok(n) = server_stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                counter.fetch_add(n, Ordering::SeqCst);
            }
        });

        let req = shared_types::ipc::RpcRequest::new(
            shared_types::ipc::RpcId::Number(1),
            shared_types::ipc::methods::SERVICE_STATUS,
            None,
        );
        let err = ipc_client::send_over_verified_stream_for_test(
            client_stream,
            "in-memory-ui-t7",
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            &req,
            |_| Err(IpcClientError::ServerIdentityRejected(DIAGNOSTIC.into())),
        )
        .await
        .unwrap_err();
        let _ = srv.await;

        assert_eq!(
            bytes_received.load(Ordering::SeqCst),
            0,
            "rejected peer must receive 0 bytes from UI IPC client"
        );
        let id_err = match err {
            IpcClientError::ServerIdentityRejected(msg) => msg,
            other => panic!("expected ServerIdentityRejected, got {other:?}"),
        };

        assert_eq!(id_err, DIAGNOSTIC);
        assert_identity_rejection_keeps_ui_red(&id_err);
    }

    pub(super) fn assert_identity_rejection_keeps_ui_red(id_err: &str) {
        let mut commit_state = SnapshotCommitState::default();
        let mut tray = TrayHolder::<tauri::Wry>::default();
        let snap = commit_snapshot_if_latest(
            &mut commit_state,
            SnapshotRawInputs {
                capture_seq: 1,
                status: None,
                ipc_identity_error: Some(id_err.into()),
                ipc_error: None,
                env_res: None,
                win_proxy: WinProxyStatus {
                    applicable: cfg!(windows),
                    state: DetectionState::Disabled,
                    proxy_enable: None,
                    proxy_server_set: false,
                    auto_config_url_set: false,
                    detail: String::new(),
                },
                scanned_claude_desktop: Err(DesktopScanFailure::Task),
                has_personal_yaml: false,
                personal_yaml_bytes: 0,
                proxy_groups: vec![],
                proxy_map: HashMap::new(),
                claude_install_path: None,
            },
        )
        .expect("latest identity rejection snapshot must commit fail-closed");

        assert!(tray.apply_snapshot(snap.snapshot_seq, snap.traffic_light, snap.ready_for_launch));
        assert_eq!(snap.traffic_light, TrafficLight::Red);
        assert_eq!(tray.sync_state.last_light, Some(TrafficLight::Red));
        assert!(!tray.sync_state.ready_for_launch);
        assert!(!snap.ready_for_launch);
        assert!(!snap.ipc_connected);
        assert!(commit_state.last_status.is_none());
        assert!(commit_state.proxy_token_map.is_empty());
        assert_eq!(snap.ipc_identity_error.as_deref(), Some(id_err));
        assert!(snap.alerts.iter().any(|alert| {
            alert.code == "ipc_identity_rejected" && alert.detail.contains(id_err)
        }));
    }

    #[tokio::test]
    async fn proc_listpids_zero_or_incomplete_snapshot_blocks_confirmed_exit_and_stop_tunnel() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };

        // 1. Simulated `proc_listpids` returning 0 bytes MUST reject and transmit 0 stop_tunnel calls.
        let stop_calls_zero = Arc::new(AtomicU64::new(0));
        let stop_c1 = Arc::clone(&stop_calls_zero);
        let err_zero = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async {
                os_proc::collect_macos_uid_pids_with(501, Some(100), 64, 4, |_| Ok(0))
            },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c1);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();
        assert!(err_zero.contains("0 bytes"));
        assert_eq!(stop_calls_zero.load(Ordering::SeqCst), 0);

        // 2. Simulated incomplete snapshot missing current process self PID MUST block stop_tunnel.
        let stop_calls_missing = Arc::new(AtomicU64::new(0));
        let stop_c2 = Arc::clone(&stop_calls_missing);
        let err_missing = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![]) },
            || async {
                let pids = os_proc::collect_macos_uid_pids_with(501, Some(777), 64, 4, |buf| {
                    buf[0] = 101;
                    Ok(std::mem::size_of::<i32>())
                })?;
                Ok((pids, vec![]))
            },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c2);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();
        assert!(err_missing.contains("777"));
        assert_eq!(stop_calls_missing.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn controlled_scan_errors_and_active_pids_block_exit_while_clean_scan_stops_tunnel() {
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };

        // 1. Scan failure (e.g. ENOENT on live unlinked binary) MUST preserve TUN (`stop_calls == 0`).
        let stop_err_calls = Arc::new(AtomicU64::new(0));
        let stop_ec = Arc::clone(&stop_err_calls);
        let err_scan = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async {
                Err("proc_pidpath failed with ENOENT (2) while live process pid 9999 still present".into())
            },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_ec);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();
        assert!(err_scan.contains("ENOENT"));
        assert_eq!(stop_err_calls.load(Ordering::SeqCst), 0);

        // 2. Clean/empty controlled scan proceeds to terminate Chrome (0) and stop TUN once.
        let stop_ok_calls = Arc::new(AtomicU64::new(0));
        let stop_oc = Arc::clone(&stop_ok_calls);
        let ok_res = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async { Ok(vec![]) },
            || async { Ok((vec![], vec![])) },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_oc);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        assert!(ok_res.is_ok(), "clean controlled scan must stop tunnel: {ok_res:?}");
        assert_eq!(stop_ok_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_cli_scan_enoent_and_active_cli_control_exit_plan_and_tunnel_stop() {
        use std::cell::Cell;
        use std::process::{Command, Stdio};
        use tempfile::TempDir;

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let uid = unsafe { libc::geteuid() };
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let dir = TempDir::new().unwrap();
        for (name, unlink) in [
            ("orca-provider-exec", true),
            ("ClAuDe", true),
            ("NoDe", true),
            ("NoDeJs", true),
            ("BuN", true),
            ("BuNx", true),
            ("DeNo", true),
            ("claude", false),
        ] {
            let exe = dir.path().join(name);
            std::fs::copy("/bin/cat", &exe).unwrap();
            let mut child = Command::new(&exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            if unlink {
                std::fs::remove_file(&exe).unwrap();
            }
            let scan_cli = || {
                claude_launcher::scan_macos_claude_cli_pids_in_pids(uid, &[pid])
            };
            let plan = evaluate_exit_plan(Ok(&ready), Ok(vec![]), Ok(vec![]), scan_cli());
            let stop_calls = Cell::new(0);
            let scan_calls = Cell::new(0);
            let result = execute_confirmed_exit_with(
                false,
                || async { Ok(ready.clone()) },
                || async {
                    scan_calls.set(scan_calls.get() + 1);
                    scan_cli()
                },
                || async { Ok((vec![], vec![])) },
                || async { panic!("no managed applications to terminate") },
                |_| async {
                    stop_calls.set(stop_calls.get() + 1);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                },
            )
            .await;
            let running = child.try_wait().unwrap().is_none();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
            assert!(running);
            assert!(plan.requires_confirmation && plan.tunnel_active);
            if name == "orca-provider-exec" {
                assert!(!plan.blocked_by_cli);
                assert!(plan.process_scan_errors.is_empty());
                result.unwrap();
                assert_eq!(scan_calls.get(), 2);
                assert_eq!(stop_calls.get(), 1);
            } else {
                if unlink {
                    assert_eq!(plan.process_scan_errors.len(), 1);
                    assert!(plan.process_scan_errors[0].contains("ENOENT"));
                    assert!(result.unwrap_err().contains("ENOENT"));
                } else {
                    assert!(plan.process_scan_errors.is_empty());
                    assert!(plan.blocked_by_cli);
                    assert_eq!(plan.claude_cli_pids, [pid]);
                    assert!(result.unwrap_err().contains(&format!("PID: [{pid}]")));
                }
                assert_eq!(scan_calls.get(), 1);
                assert_eq!(stop_calls.get(), 0);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_live_unlinked_child_blocks_exit_without_killing_and_gone_or_szomb_proceeds() {
        use std::process::{Command, Stdio};
        use tempfile::TempDir;

        let _lock = os_proc::MACOS_LIVE_PROC_TEST_LOCK.lock().await;
        let my_uid = unsafe { libc::geteuid() };
        let ready = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(42),
            active_member: Some("alice".into()),
            expected_exit_ip: None,
            dns_profile: None,
            probe_urls: vec![],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };

        let dir = TempDir::new().unwrap();
        let ephemeral = dir.path().join("claude");
        std::fs::copy("/bin/sleep", &ephemeral).unwrap();
        let mut child = Command::new(&ephemeral)
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        std::fs::remove_file(&ephemeral).unwrap();

        let stop_calls = Arc::new(AtomicU64::new(0));
        let stop_c = Arc::clone(&stop_calls);
        let err = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move {
                claude_launcher::scan_macos_claude_cli_pids_in_pids(my_uid, &[child_pid])
            },
            || async move {
                let d: Vec<u32> = claude_launcher::scan_macos_claude_desktop_instances_in_pids(
                    my_uid,
                    &[child_pid],
                )
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|i| i.pid)
                .collect();
                Ok((d, vec![]))
            },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("ENOENT"));
        assert_eq!(
            stop_calls.load(Ordering::SeqCst),
            0,
            "live unlinked CLI candidate must block stopping TUN"
        );
        // The CLI candidate remains alive on scan failure.
        assert!(matches!(child.try_wait(), Ok(None)));

        let _ = child.kill();
        let _ = child.wait();

        // Controlled SZOMB zombie PID MUST resolve as Gone and allow clean stop (independent of host user apps!).
        let mut zombie = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let zombie_pid = zombie.id();
        std::thread::sleep(std::time::Duration::from_millis(80));

        let stop_after = Arc::new(AtomicU64::new(0));
        let stop_ca = Arc::clone(&stop_after);
        let ok_res = execute_confirmed_exit_with(
            false,
            || async { Ok(ready.clone()) },
            || async move {
                claude_launcher::scan_macos_claude_cli_pids_in_pids(my_uid, &[zombie_pid])
            },
            || async move {
                let d: Vec<u32> = claude_launcher::scan_macos_claude_desktop_instances_in_pids(
                    my_uid,
                    &[zombie_pid],
                )
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|i| i.pid)
                .collect();
                Ok((d, vec![]))
            },
            || async { Ok(()) },
            move |_| {
                let c = Arc::clone(&stop_ca);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(TunnelStopResult {
                        ok: true,
                        state: ServiceState::Stopped,
                    })
                }
            },
        )
        .await;
        let _ = zombie.wait();
        assert!(
            ok_res.is_ok(),
            "controlled zombie/exited child must not block confirmed exit: {ok_res:?}"
        );
        assert_eq!(stop_after.load(Ordering::SeqCst), 1);
    }
}
