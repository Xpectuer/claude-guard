pub mod chrome_launcher;
pub mod claude_launcher;
pub mod ipc_client;
pub mod tray;
pub mod user_storage;
pub mod win_proxy;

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
    compute_traffic_light, evaluate_exit_plan, ExitPromptPayload, TrafficLight, TrayController,
    MENU_ID_OPEN_CHROME, MENU_ID_OPEN_CLAUDE, MENU_ID_QUIT, MENU_ID_SHOW,
};
use crate::win_proxy::{DisableWinProxyResult, WinProxyStatus};

const MAX_TEAMKEY_B64_BYTES: usize = 64 * 1024;
const MAX_TEAMKEY_RAW_BYTES: usize = 48 * 1024;
const MONITOR_INTERVAL: Duration = Duration::from_secs(4);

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
    pub platform: String,
    pub traffic_light: TrafficLight,
    pub ready_for_launch: bool,
    pub ipc_connected: bool,
    pub ipc_identity_error: Option<String>,
    pub ipc_error: Option<String>,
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

pub struct AppState {
    pub ipc: Arc<IpcClient>,
    pub early_tracker: Arc<Mutex<EarlyLaunchTracker>>,
    pub last_status: Arc<Mutex<Option<ServiceStatusResult>>>,
    pub tray: Arc<std::sync::Mutex<Option<TrayController<tauri::Wry>>>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            ipc: Arc::new(IpcClient::production()),
            early_tracker: Arc::new(Mutex::new(EarlyLaunchTracker::new())),
            last_status: Arc::new(Mutex::new(None)),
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
pub fn filter_user_proxy_groups(raw: ProxiesListResult) -> Vec<ProxyGroupInfo> {
    raw.groups
        .into_iter()
        .filter(|g| !is_forbidden_proxy_name(&g.name))
        .map(|mut g| {
            g.all.retain(|item| !is_forbidden_proxy_name(item));
            if is_forbidden_proxy_name(&g.now) {
                g.now.clear();
            }
            g
        })
        .collect()
}

pub fn is_forbidden_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    FORBIDDEN_UI_PROXY_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

/// Translate internal technical engine names that might appear in service-side error messages
/// into end-user friendly Chinese terminology while preserving explicit status flag names.
pub fn sanitize_error_for_end_user(raw: &str) -> String {
    raw.replace("mihomo", "专线核心引擎")
        .replace("Mihomo", "专线核心引擎")
        .replace("sing-box", "旧版代理进程")
        .replace("sing_box", "旧版代理进程")
        .replace("DMIT", "中转服务")
        .replace("VLESS", "专线协议")
        .replace("Reality", "加密通道")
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
                sanitize_error_for_end_user(id_err)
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
                sanitize_error_for_end_user(conn_err)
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
                    detail: sanitize_error_for_end_user(err),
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
            win_proxy.detail.clone()
        } else if win_proxy.applicable && win_proxy.state == DetectionState::Unknown {
            "未能确认 Windows HKCU 系统代理状态，请点击「一键关闭系统代理」以确保直连虚拟网卡。".into()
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
                "系统冲突代理进程检测未确认，请检查是否有其他代理工具正在运行。".into()
            } else {
                let names: Vec<String> = env_info
                    .conflict_processes
                    .iter()
                    .map(|p| sanitize_error_for_end_user(&p.name))
                    .collect();
                format!(
                    "检测到其他代理软件正在运行（{}），请先退出后再启动新加坡固定出口。",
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
                .map(|f| sanitize_error_for_end_user(&f.description))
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
            detail: early_launch.message.clone().unwrap_or_default(),
            action: Some("restart_claude".into()),
        });
    }

    alerts
}

async fn collect_snapshot(state: &AppState) -> UiSnapshot {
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
            ipc_error = Some(err.to_string());
            None
        }
    };

    {
        let mut guard = state.last_status.lock().await;
        *guard = status.clone();
    }

    let env = if status.is_some() {
        state.ipc.env_inspect().await.ok()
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

    let sys_proxy_conflict = (win_proxy.applicable && win_proxy.state != DetectionState::Disabled)
        || env.as_ref().is_some_and(|e| {
            e.system_proxy_enabled || e.system_proxy_state != DetectionState::Disabled
        });

    let traffic_light = compute_traffic_light(
        status.as_ref(),
        ipc_identity_error.is_some(),
        sys_proxy_conflict,
        early_launch.needs_restart,
    );

    let ready_for_launch = base_ready && !sys_proxy_conflict && ipc_identity_error.is_none();

    let proxy_groups = if status
        .as_ref()
        .is_some_and(|st| st.process_alive && !st.killswitch_active && !st.stop_unconfirmed)
    {
        state
            .ipc
            .proxies_list()
            .await
            .map(filter_user_proxy_groups)
            .unwrap_or_default()
    } else {
        Vec::new()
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

    let orphan_unconfirmed = status.as_ref().is_some_and(detect_orphan_unconfirmed);
    let alerts = build_alert_items(
        status.as_ref(),
        env.as_ref(),
        &win_proxy,
        ipc_identity_error.as_deref(),
        ipc_error.as_deref(),
        &early_launch,
    );

    if let Ok(guard) = state.tray.lock() {
        if let Some(ref tray) = *guard {
            tray.sync(traffic_light, ready_for_launch);
        }
    }

    UiSnapshot {
        platform: std::env::consts::OS.to_string(),
        traffic_light,
        ready_for_launch,
        ipc_connected: status.is_some(),
        ipc_identity_error,
        ipc_error,
        status,
        orphan_unconfirmed,
        env,
        win_proxy,
        early_launch,
        has_personal_yaml,
        personal_yaml_bytes,
        proxy_groups,
        claude_install_path,
        alerts,
    }
}

async fn refresh_and_emit(app: &AppHandle, state: &AppState) -> UiSnapshot {
    let snap = collect_snapshot(state).await;
    let _ = app.emit("claude-guard://snapshot", &snap);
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
    let personal_yaml_opt = user_storage::load_personal_yaml()
        .map_err(|e| format!("读取本地个人订阅失败：{e}"))?
        .filter(|s| !s.trim().is_empty());

    let res = state
        .ipc
        .tunnel_start(personal_yaml_opt)
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn stop_tunnel(
    app: AppHandle,
    state: State<'_, AppState>,
    force: bool,
) -> Result<TunnelStopResult, String> {
    let res = state
        .ipc
        .tunnel_stop(force)
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn load_personal_subscription_text() -> Result<String, String> {
    match user_storage::load_personal_yaml() {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Ok(String::new()),
        Err(e) => Err(format!("读取个人订阅失败：{e}")),
    }
}

#[tauri::command]
async fn save_and_apply_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    yaml_content: String,
) -> Result<SubscriptionApplyResult, String> {
    user_storage::save_personal_yaml(&yaml_content)
        .map_err(|e| format!("保存个人订阅失败：{e}"))?;

    let res = state
        .ipc
        .subscription_apply(yaml_content)
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;

    let _ = refresh_and_emit(&app, &state).await;
    Ok(res)
}

#[tauri::command]
async fn clear_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    user_storage::clear_personal_yaml().map_err(|e| format!("清除本地个人订阅失败：{e}"))?;
    if let Err(err) = state.ipc.subscription_apply(String::new()).await {
        // If no teamkey is imported yet or service is stopped/offline, local clear still succeeds.
        if !matches!(
            err,
            IpcClientError::Connect { .. } | IpcClientError::Rpc { code: -32002, .. }
        ) {
            return Err(sanitize_error_for_end_user(&err.to_string()));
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
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
    Ok(filter_user_proxy_groups(raw))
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
    state
        .ipc
        .proxies_select(group, proxy)
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
    let _ = refresh_and_emit(&app, &state).await;
    Ok(())
}

#[tauri::command]
async fn launch_isolated_chrome(state: State<'_, AppState>) -> Result<u32, String> {
    let snap = collect_snapshot(&state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪或存在安全告警，已阻止启动隔离浏览器".into());
    }
    tokio::task::spawn_blocking(chrome_launcher::launch_isolated_chrome)
        .await
        .map_err(|_| "启动隔离浏览器任务异常".to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn launch_claude_desktop(state: State<'_, AppState>) -> Result<String, String> {
    let snap = collect_snapshot(&state).await;
    if !snap.ready_for_launch {
        return Err("新加坡固定出口专线尚未就绪或存在安全告警，已阻止启动 Claude 桌面端".into());
    }
    let install = tokio::task::spawn_blocking(claude_launcher::launch_claude_desktop)
        .await
        .map_err(|_| "启动 Claude 桌面端任务异常".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(install.display_location())
}

#[tauri::command]
async fn restart_claude_desktop(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let snap = collect_snapshot(&state).await;
    let base_ready = snap.status.as_ref().is_some_and(|st| {
        st.state == ServiceState::Ready
            && st.tun_up
            && st.tun_interface_confirmed
            && !st.killswitch_active
            && !st.stop_unconfirmed
    });
    if !base_ready {
        return Err("新加坡固定出口专线未处于就绪状态，请先确保专线就绪后再重启 Claude 桌面端".into());
    }

    let install = tokio::task::spawn_blocking(|| {
        claude_launcher::terminate_claude_desktop_instances()?;
        claude_launcher::launch_claude_desktop()
    })
    .await
    .map_err(|_| "重启 Claude 桌面端任务异常".to_string())?
    .map_err(|e| e.to_string())?;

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
    #[cfg(windows)]
    {
        let res: DisableWinProxyResult =
            tokio::task::spawn_blocking(win_proxy::disable_hkcu_system_proxy)
                .await
                .map_err(|_| "执行 Windows HKCU 系统代理关闭任务异常".to_string())?
                .map_err(|e| e.to_string())?;
        let _ = refresh_and_emit(&app, &state).await;
        if let Some(warn) = res.broadcast_warning {
            return Ok(format!("已关闭 HKCU 系统代理（提示：{warn}）"));
        }
        Ok("已关闭当前用户 Windows HKCU 系统代理并通知系统刷新".into())
    }

    #[cfg(not(windows))]
    {
        let _disabled: std::marker::PhantomData<DisableWinProxyResult> = std::marker::PhantomData;
        state
            .ipc
            .env_disable_system_proxy()
            .await
            .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
        let _ = refresh_and_emit(&app, &state).await;
        Ok("已关闭 macOS 系统代理".into())
    }
}

#[tauri::command]
async fn stop_legacy_singbox(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<StopLegacySingboxResult, String> {
    let res = state
        .ipc
        .env_stop_legacy_singbox()
        .await
        .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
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
    let status = state.ipc.service_status().await.ok();
    let (claude_pids, chrome_pids, cli_pids) = tokio::task::spawn_blocking(|| {
        (
            claude_launcher::detect_running_claude_desktop_pids(),
            chrome_launcher::detect_isolated_chrome_pids(),
            claude_launcher::detect_running_claude_cli_pids(),
        )
    })
    .await
    .unwrap_or_default();

    evaluate_exit_plan(status.as_ref(), claude_pids, chrome_pids, cli_pids)
}

#[tauri::command]
async fn request_exit_prompt(state: State<'_, AppState>) -> Result<ExitPromptPayload, String> {
    Ok(build_exit_prompt_payload(&state).await)
}

#[tauri::command]
async fn confirm_exit(
    app: AppHandle,
    state: State<'_, AppState>,
    stop_tunnel: bool,
    close_apps: bool,
    force_stop: bool,
) -> Result<(), String> {
    if close_apps {
        tokio::task::spawn_blocking(|| -> Result<(), String> {
            claude_launcher::terminate_claude_desktop_instances().map_err(|e| e.to_string())?;
            chrome_launcher::terminate_isolated_chrome_instances().map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
        .map_err(|_| "关闭受管应用任务异常".to_string())??;
    }

    if stop_tunnel {
        let status_opt = state.ipc.service_status().await.ok();
        let active = status_opt.as_ref().is_some_and(|s| {
            s.tun_up
                || s.process_alive
                || s.killswitch_active
                || s.stop_unconfirmed
                || s.state != ServiceState::Stopped
        });
        if active {
            let stop_res = state
                .ipc
                .tunnel_stop(force_stop)
                .await
                .map_err(|e| sanitize_error_for_end_user(&e.to_string()))?;
            if !stop_res.ok || stop_res.state != ServiceState::Stopped {
                let _ = refresh_and_emit(&app, &state).await;
                return Err("停止专线未确认退出，已取消应用退出以避免残留孤儿状态".into());
            }
        }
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
                let snap = collect_snapshot(&state).await;
                if snap.ready_for_launch {
                    let _ =
                        tokio::task::spawn_blocking(chrome_launcher::launch_isolated_chrome).await;
                } else if let Some(window) = app_clone.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            });
        }
        MENU_ID_OPEN_CLAUDE => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let snap = collect_snapshot(&state).await;
                if snap.ready_for_launch {
                    let _ = tokio::task::spawn_blocking(claude_launcher::launch_claude_desktop)
                        .await;
                } else if let Some(window) = app_clone.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            });
        }
        MENU_ID_QUIT => {
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_clone.state::<AppState>();
                let prompt = build_exit_prompt_payload(&state).await;
                if !prompt.requires_confirmation {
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
    fn filter_user_proxy_groups_strips_team_exit_and_builtin_policies() {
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
                    now: "HK-01".into(),
                    all: vec![
                        "HK-01".into(),
                        "TEAM-CLAUDE-EXIT".into(),
                        "DIRECT".into(),
                        "JP-02".into(),
                    ],
                },
            ],
        };

        let filtered = filter_user_proxy_groups(raw);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "日常节点");
        assert_eq!(filtered[0].all, vec!["HK-01", "JP-02"]);
    }

    #[test]
    fn alert_builder_surfaces_tun_killswitch_stop_and_orphan_unconfirmed() {
        let status = ServiceStatusResult {
            state: ServiceState::Alert,
            tun_up: false,
            mihomo_pid: Some(1234),
            active_member: Some("member-01".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec![],
            last_error: Some(
                "启动恢复孤儿 mihomo 进程失败（orphan_unconfirmed=true）".into(),
            ),
            process_alive: true,
            tun_interface_confirmed: false,
            exit_probe_generation: 0,
            killswitch_active: true,
            stop_unconfirmed: true,
        };
        let win_proxy = WinProxyStatus {
            applicable: true,
            state: DetectionState::Enabled,
            proxy_enable: Some(1),
            proxy_server_set: true,
            auto_config_url_set: false,
            detail: "HKCU 系统代理已开启".into(),
        };
        let early = ClaudeEarlyLaunchStatus {
            needs_restart: true,
            running_before_ready: true,
            pre_ready_pids: vec![888],
            message: Some("建议重启".into()),
        };

        let alerts = build_alert_items(Some(&status), None, &win_proxy, None, None, &early);
        let codes: Vec<&str> = alerts.iter().map(|a| a.code.as_str()).collect();
        assert!(codes.contains(&"orphan_unconfirmed"));
        assert!(codes.contains(&"killswitch_active"));
        assert!(codes.contains(&"tun_interface_unconfirmed"));
        assert!(codes.contains(&"system_proxy_conflict"));
        assert!(codes.contains(&"early_claude_restart"));

        // Sanitized message must NOT expose `mihomo`.
        let err_alert = alerts
            .iter()
            .find(|a| a.code == "service_last_error")
            .unwrap();
        assert!(!err_alert.detail.to_ascii_lowercase().contains("mihomo"));
    }
}
