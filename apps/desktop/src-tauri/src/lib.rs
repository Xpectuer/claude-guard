pub mod chrome_launcher;
pub mod claude_launcher;
pub mod fs_guard;
pub mod ipc_client;
pub mod os_proc;
pub mod tray;
pub mod user_storage;
pub mod win_proxy;

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use shared_types::ipc::{
    DetectionState, DiagnosticCheck, EnvInspectResult, ProxiesListResult, ProxyGroupInfo,
    ServiceState, ServiceStatusResult, StopLegacySingboxResult, SubscriptionApplyResult,
    TeamKeyImportResult, TunnelStartResult, TunnelStopResult,
};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::Mutex;

use crate::claude_launcher::{ClaudeEarlyLaunchStatus, EarlyLaunchTracker};
use crate::ipc_client::{IpcClient, IpcClientError};
use crate::tray::{
    evaluate_exit_plan, evaluate_launch_readiness, EnvCheckState, ExitPromptPayload,
    LaunchReadiness, TrafficLight, TrayController, MENU_ID_OPEN_CHROME, MENU_ID_OPEN_CLAUDE,
    MENU_ID_QUIT, MENU_ID_SHOW,
};
#[cfg(windows)]
use crate::win_proxy::DisableWinProxyResult;
use crate::win_proxy::WinProxyStatus;

const MAX_TEAMKEY_B64_BYTES: usize = 64 * 1024;
const MAX_TEAMKEY_RAW_BYTES: usize = 48 * 1024;
const MONITOR_INTERVAL: Duration = Duration::from_secs(4);
const SUBSCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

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

pub struct AppState {
    pub ipc: Arc<IpcClient>,
    pub early_tracker: Arc<Mutex<EarlyLaunchTracker>>,
    pub last_status: Arc<Mutex<Option<ServiceStatusResult>>>,
    pub lifecycle_lock: Arc<Mutex<()>>,
    pub managed_chrome_pids: Arc<Mutex<Vec<u32>>>,
    pub proxy_token_map: Arc<Mutex<ProxySelectionMap>>,
    pub snapshot_seq: Arc<AtomicU64>,
    pub last_committed_seq: Arc<Mutex<u64>>,
    pub tray: Arc<std::sync::Mutex<Option<TrayController<tauri::Wry>>>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ipc: Arc::new(IpcClient::production()),
            early_tracker: Arc::new(Mutex::new(EarlyLaunchTracker::new())),
            last_status: Arc::new(Mutex::new(None)),
            lifecycle_lock: Arc::new(Mutex::new(())),
            managed_chrome_pids: Arc::new(Mutex::new(Vec::new())),
            proxy_token_map: Arc::new(Mutex::new(HashMap::new())),
            snapshot_seq: Arc::new(AtomicU64::new(0)),
            last_committed_seq: Arc::new(Mutex::new(0)),
            tray: Arc::new(std::sync::Mutex::new(None)),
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
            alerts.push(AlertItem {
                code: "killswitch_active".into(),
                title: "安全阻断保护已激活（killswitch_active）".into(),
                detail: "出口探测异常、系统代理冲突或核心中断已触发自动断网阻断，防止 Claude 走本地宽带直连。请排查告警后点击「停止并重置专线」。".into(),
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

async fn collect_snapshot(state: &AppState) -> UiSnapshot {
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

    let running_claude_pids =
        tokio::task::spawn_blocking(claude_launcher::detect_running_claude_desktop_pids)
            .await
            .map_err(|_| "Claude 桌面端扫描任务异常".to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
            .unwrap_or_default();

    let base_ready = status.as_ref().is_some_and(|st| {
        st.state == ServiceState::Ready
            && st.tun_up
            && st.tun_interface_confirmed
            && !st.killswitch_active
            && !st.stop_unconfirmed
    });

    let early_launch = {
        let mut tracker = state.early_tracker.lock().await;
        tracker.observe(base_ready, &running_claude_pids)
    };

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

    let raw_status_for_cache = status.clone();
    let snap = assemble_ui_snapshot(
        capture_seq,
        status,
        ipc_identity_error,
        ipc_error,
        env_res,
        win_proxy,
        early_launch,
        has_personal_yaml,
        personal_yaml_bytes,
        proxy_groups,
        claude_install_path,
    );

    // Commit monotonically so stale async background polls never overwrite newer tray/state.
    let should_commit = {
        let mut committed = state.last_committed_seq.lock().await;
        if capture_seq > *committed {
            *committed = capture_seq;
            true
        } else {
            false
        }
    };

    if should_commit {
        {
            let mut guard = state.last_status.lock().await;
            *guard = raw_status_for_cache;
        }
        {
            let mut pmap = state.proxy_token_map.lock().await;
            *pmap = proxy_map;
        }
        if let Ok(guard) = state.tray.lock() {
            if let Some(ref tray) = *guard {
                tray.sync(snap.traffic_light, snap.ready_for_launch);
            }
        }
    }

    snap
}

async fn refresh_and_emit(app: &AppHandle, state: &AppState) -> UiSnapshot {
    let snap = collect_snapshot(state).await;
    let committed = *state.last_committed_seq.lock().await;
    if snap.snapshot_seq >= committed {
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

    let res = state
        .ipc
        .teamkey_import(trimmed.to_string())
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;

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

    let res = state
        .ipc
        .tunnel_start(personal_yaml_opt)
        .await
        .map_err(|e| sanitize_display_text(&e.to_string()))?;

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

/// Validate and redact a personal subscription URL so embedded secrets/tokens are NEVER echoed
/// in UI text, alerts, or error strings (P2-6).
pub fn validate_and_redact_subscription_url(raw: &str) -> Result<(url::Url, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入个人机场订阅 URL".into());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "个人订阅 URL 格式无效（仅支持 http:// 或 https://）".to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("个人订阅 URL 仅支持 http:// 或 https:// 协议".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("个人订阅 URL 不允许包含内嵌用户名或密码".into());
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("个人订阅 URL 缺少有效主机名".into());
    };
    let redacted = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}/***"),
        None => format!("{scheme}://{host}/***"),
    };
    Ok((parsed, redacted))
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

#[tauri::command]
async fn save_and_apply_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    yaml_content: String,
) -> Result<SubscriptionApplyResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let res = apply_and_persist_personal_yaml(&state, yaml_content).await?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn sync_subscription_url(
    app: AppHandle,
    state: State<'_, AppState>,
    subscription_url: String,
) -> Result<SubscriptionSyncResult, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let (parsed_url, redacted_label) = validate_and_redact_subscription_url(&subscription_url)?;

    let client = reqwest::Client::builder()
        .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|_| format!("初始化订阅同步客户端失败（来源：{redacted_label}）"))?;

    let mut resp = client
        .get(parsed_url)
        .send()
        .await
        .map_err(|e| {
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

    if !resp.status().is_success() {
        return Err(format!(
            "拉取个人订阅失败（来源：{redacted_label}，HTTP 状态 {}）",
            resp.status().as_u16()
        ));
    }

    if let Some(cl) = resp.content_length() {
        if cl > user_storage::MAX_PERSONAL_YAML_BYTES as u64 {
            return Err(format!(
                "订阅响应体积超过 8 MiB 安全限制（来源：{redacted_label}）"
            ));
        }
    }

    let mut raw_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| format!("读取个人订阅响应流失败（来源：{redacted_label}）"))?
    {
        if raw_bytes.len().saturating_add(chunk.len()) > user_storage::MAX_PERSONAL_YAML_BYTES {
            return Err(format!(
                "个人订阅内容超过 8 MiB 安全限制，已中止同步（来源：{redacted_label}）"
            ));
        }
        raw_bytes.extend_from_slice(&chunk);
    }

    let yaml_text = String::from_utf8(raw_bytes)
        .map_err(|_| format!("个人订阅内容不是有效的 UTF-8 文本（来源：{redacted_label}）"))?;
    if yaml_text.trim().is_empty() {
        return Err(format!("个人订阅返回为空内容（来源：{redacted_label}）"));
    }

    let byte_len = yaml_text.len();
    let apply_result = apply_and_persist_personal_yaml(&state, yaml_text).await?;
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
        let mut guard = state.proxy_token_map.lock().await;
        *guard = map;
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
        let guard = state.proxy_token_map.lock().await;
        guard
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

async fn perform_launch_isolated_chrome(state: &AppState) -> Result<u32, String> {
    let snap = collect_snapshot(state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪、存在未确认环境检查或待重启应用，已阻止启动隔离浏览器".into());
    }
    let known_managed = {
        let guard = state.managed_chrome_pids.lock().await;
        guard.clone()
    };
    let outcome = tokio::task::spawn_blocking(move || {
        chrome_launcher::launch_isolated_chrome_managed(&known_managed)
    })
    .await
    .map_err(|_| "启动隔离浏览器任务异常".to_string())?
    .map_err(|e| sanitize_display_text(&e.to_string()))?;

    {
        let mut guard = state.managed_chrome_pids.lock().await;
        *guard = outcome.active_managed_pids;
    }
    Ok(outcome.spawned_pid)
}

async fn perform_launch_claude_desktop(state: &AppState) -> Result<String, String> {
    let snap = collect_snapshot(state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪、存在未确认环境检查或待重启应用，已阻止启动 Claude 桌面端".into());
    }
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

    let install = tokio::task::spawn_blocking(|| {
        claude_launcher::terminate_claude_desktop_instances()?;
        claude_launcher::launch_claude_desktop()
    })
    .await
    .map_err(|_| "重启 Claude 桌面端任务异常".to_string())?
    .map_err(|e| sanitize_display_text(&e.to_string()))?;

    {
        let mut tracker = state.early_tracker.lock().await;
        tracker.mark_restarted();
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

#[tauri::command]
async fn collect_diagnostics(state: State<'_, AppState>) -> Result<DiagnosticsUiReport, String> {
    let (bundle_res, ipc_err_opt) = match state.ipc.diagnostics_bundle().await {
        Ok(b) => (Some(b), None),
        Err(err) => (None, Some(err.to_string())),
    };

    let mut checks = Vec::new();
    let mut summary_text = if let Some(bundle) = bundle_res {
        checks.extend(bundle.checks);
        bundle.summary_text
    } else {
        format!(
            "Claude Guard 脱敏诊断报告 | 守护服务未连接或身份校验失败: {}",
            ipc_err_opt.as_deref().unwrap_or("unknown")
        )
    };

    if let Some(win_check) =
        tokio::task::spawn_blocking(win_proxy::build_ui_proxy_diagnostic_check)
            .await
            .ok()
            .flatten()
    {
        summary_text.push_str(&format!(
            " | UI HKCU 代理: {}",
            if win_check.ok { "Disabled" } else { "Alert" }
        ));
        checks.push(win_check);
    }

    let profile_dir_ok = user_storage::isolated_chrome_profile_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "<unresolved>".into());
    checks.push(DiagnosticCheck {
        name: "ui_isolated_chrome_profile".into(),
        ok: true,
        detail: format!("隔离浏览器配置目录：{profile_dir_ok}"),
    });

    let claude_loc = tokio::task::spawn_blocking(claude_launcher::discover_claude_desktop)
        .await
        .ok()
        .flatten()
        .map(|i| i.display_location());
    checks.push(DiagnosticCheck {
        name: "ui_claude_desktop_install".into(),
        ok: claude_loc.is_some(),
        detail: claude_loc
            .map(|p| format!("已检测到 Claude 桌面端：{p}"))
            .unwrap_or_else(|| "未检测到本机 Claude 桌面端安装".into()),
    });

    let mut lines = vec![summary_text.clone(), String::new(), "检查明细：".to_string()];
    for chk in &checks {
        let icon = if chk.ok { "PASS" } else { "WARN" };
        lines.push(format!("- [{icon}] {}: {}", chk.name, chk.detail));
    }

    Ok(DiagnosticsUiReport {
        summary_text,
        full_text: lines.join("\n"),
        checks,
    })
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
            claude_launcher::detect_running_claude_cli_pids()
                .map_err(|e| sanitize_display_text(&e.to_string())),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            Err("扫描 Claude 桌面端进程任务异常".into()),
            Err("扫描工作浏览器进程任务异常".into()),
            Err("扫描 Claude CLI 进程任务异常".into()),
        )
    });

    evaluate_exit_plan(status_res.as_ref().map_err(|e| e.as_str()), claude_res, chrome_res, cli_res)
}

/// Fail-closed exit pipeline (P1-3): never trusts unverified frontend hints or swallowed errors.
/// Guarantees managed apps exit and ZERO terminal `claude` CLI sessions are running BEFORE stopping TUN,
/// and refuses exit (keeping TUN & UI window alive) if any step fails.
#[allow(clippy::too_many_arguments)]
pub async fn execute_confirmed_exit_with<FStatus, FCli, FScanApps, FTerminateApps, FStop, FStatusFut, FCliFut, FScanFut, FTermFut, FStopFut>(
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
    FCliFut: Future<Output = Result<Vec<u32>, String>>,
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

    // 2. Refuse tearing down TUN/exiting if any terminal `claude` CLI session is running (or scan failed).
    let cli_pids = scan_cli()
        .await
        .map_err(|e| format!("无法检测终端 claude CLI 状态，已阻止退出：{e}"))?;
    if !cli_pids.is_empty() {
        return Err(format!(
            "检测到 {} 个终端 claude CLI 会话正在运行（PID: {:?}），为防切回直连，已阻断退出；请先关闭 CLI 后再重试。",
            cli_pids.len(),
            cli_pids
        ));
    }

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

    // 4. Stop tunnel if still active/killswitched/unconfirmed, confirming Stopped before UI exit.
    let tunnel_active = status.tun_up
        || status.process_alive
        || status.killswitch_active
        || status.stop_unconfirmed
        || status.state != ServiceState::Stopped;
    if tunnel_active {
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
async fn request_exit_prompt(state: State<'_, AppState>) -> Result<ExitPromptPayload, String> {
    let _guard = state.lifecycle_lock.lock().await;
    Ok(build_exit_prompt_payload(&state).await)
}

#[tauri::command]
async fn confirm_exit(
    app: AppHandle,
    state: State<'_, AppState>,
    _stop_tunnel: bool,
    _close_apps: bool,
    force_stop: bool,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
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
            tokio::task::spawn_blocking(claude_launcher::detect_running_claude_cli_pids)
                .await
                .map_err(|_| "Claude CLI 扫描任务异常".to_string())?
                .map_err(|e| sanitize_display_text(&e.to_string()))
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
        let _ = refresh_and_emit(&app, &state).await;
        return Err(err);
    }

    {
        let mut guard = state.managed_chrome_pids.lock().await;
        guard.clear();
    }
    app.exit(0);
    Ok(())
}

fn handle_tray_menu(app: &AppHandle, menu_id: &str) {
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
        MENU_ID_QUIT => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let _guard = state.lifecycle_lock.lock().await;
                let prompt = build_exit_prompt_payload(&state).await;
                if !prompt.requires_confirmation
                    && !prompt.status_unknown
                    && prompt.process_scan_errors.is_empty()
                {
                    app_clone.exit(0);
                    return;
                }
                if let Some(window) = app_clone.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
                let _ = app_clone.emit("claude-guard://exit-prompt", &prompt);
            });
        }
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

    tauri::Builder::default()
        .manage(app_state)
        .setup(|app| {
            let handle = app.handle().clone();
            let controller = TrayController::build(&handle, |app_handle, menu_id| {
                handle_tray_menu(app_handle, menu_id);
            })?;
            {
                let state = app.state::<AppState>();
                if let Ok(mut guard) = state.tray.lock() {
                    *guard = Some(controller);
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
            request_exit_prompt,
            confirm_exit,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Claude Guard desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_types::DnsProfile;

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
    fn p2_6_subscription_url_validator_redacts_secrets_and_rejects_bad_schemes() {
        assert!(validate_and_redact_subscription_url("").is_err());
        assert!(validate_and_redact_subscription_url("file:///etc/passwd").is_err());
        assert!(validate_and_redact_subscription_url("https://user:pass@sub.example.com/a").is_err());

        let (parsed, redacted) =
            validate_and_redact_subscription_url("https://sub.example.com/api/v1/client/subscribe?token=supersecret123")
                .unwrap();
        assert_eq!(parsed.scheme(), "https");
        assert!(!redacted.contains("supersecret123"));
        assert!(!redacted.contains("subscribe"));
        assert_eq!(redacted, "https://sub.example.com/***");
    }
}
