use serde::Serialize;
use shared_types::ipc::{DetectionState, EnvInspectResult, ServiceState, ServiceStatusResult};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

use crate::{claude_launcher::CliScanOutcome, sanitize_display_text, win_proxy::WinProxyStatus};

pub const MENU_ID_STATUS: &str = "status";
pub const MENU_ID_SHOW: &str = "show";
pub const MENU_ID_OPEN_CHROME: &str = "open_chrome";
pub const MENU_ID_OPEN_CLAUDE: &str = "open_claude";
pub const MENU_ID_QUIT: &str = "quit";

/// Four-state traffic light matching SPEC Section 7 & prompt requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficLight {
    Green,
    Yellow,
    Red,
    Gray,
}

impl TrafficLight {
    pub fn tray_tooltip(self) -> &'static str {
        match self {
            Self::Green => "Claude Guard · 新加坡固定出口已就绪",
            Self::Yellow => "Claude Guard · 新加坡固定出口处理中 / 需注意",
            Self::Red => "Claude Guard · 异常告警或安全阻断",
            Self::Gray => "Claude Guard · 未连接新加坡固定出口",
        }
    }

    pub fn menu_status_label(self) -> &'static str {
        match self {
            Self::Green => "状态：绿灯 · 新加坡固定出口已就绪",
            Self::Yellow => "状态：黄灯 · 新加坡固定出口连接中/待确认",
            Self::Red => "状态：红灯 · 异常告警（点击查看详情）",
            Self::Gray => "状态：灰灯 · 新加坡固定出口未连接",
        }
    }
}

/// Aggregate host environment cleanliness derived from both daemon `env.inspect` and Windows HKCU check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvCheckState {
    Clean,
    Conflict,
    Unknown,
}

/// Single source of truth governing traffic light, ordinary app launch, and explicit restart permission (P1-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LaunchReadiness {
    pub traffic_light: TrafficLight,
    pub ready_for_launch: bool,
    pub ready_for_restart: bool,
    pub env_state: EnvCheckState,
}

/// Single authoritative evaluator for `TrafficLight`, `ready_for_launch`, and `ready_for_restart`.
///
/// Fail-closed invariants:
/// - Any environment check failure (`env_inspect_failed`, `env` missing while connected,
///   `system_proxy_state == Unknown`, `conflict_detection_state == Unknown`, or Windows HKCU `Unknown`)
///   or active conflict (`Conflict`) MUST prevent `Green` and MUST forbid ordinary launch.
/// - `early_needs_restart == true` keeps traffic light `Yellow` and disables ordinary launch
///   (`ready_for_launch = false`), enabling ONLY explicit `ready_for_restart = true` when core
///   tunnel & environment checks are otherwise clean.
/// - `claude_scan_failed == true` fails closed by preventing `Green` and blocking ordinary launch
///   (`ready_for_launch = false`) while allowing explicit restart to retry process verification.
pub fn evaluate_launch_readiness(
    status: Option<&ServiceStatusResult>,
    ipc_identity_or_auth_error: bool,
    env: Option<&EnvInspectResult>,
    env_inspect_failed: bool,
    win_proxy: &WinProxyStatus,
    early_needs_restart: bool,
    claude_scan_failed: bool,
) -> LaunchReadiness {
    let win_conflict = win_proxy.applicable && win_proxy.state == DetectionState::Enabled;
    let win_unknown = win_proxy.applicable && win_proxy.state == DetectionState::Unknown;

    let svc_proxy_conflict = env
        .is_some_and(|e| e.system_proxy_enabled || e.system_proxy_state == DetectionState::Enabled);
    let svc_proc_conflict = env.is_some_and(|e| !e.conflict_processes.is_empty());

    let svc_unknown = env_inspect_failed
        || (status.is_some() && env.is_none())
        || env.is_some_and(|e| {
            e.system_proxy_state == DetectionState::Unknown
                || e.conflict_detection_state == DetectionState::Unknown
        });

    let env_state = if win_conflict || svc_proxy_conflict || svc_proc_conflict {
        EnvCheckState::Conflict
    } else if win_unknown || svc_unknown {
        EnvCheckState::Unknown
    } else {
        EnvCheckState::Clean
    };

    let base_ready = status.is_some_and(|st| {
        st.state == ServiceState::Ready
            && st.tun_up
            && st.tun_interface_confirmed
            && !st.killswitch_active
            && !st.stop_unconfirmed
    });

    let traffic_light = if ipc_identity_or_auth_error {
        TrafficLight::Red
    } else if let Some(st) = status {
        if st.state == ServiceState::Alert || st.killswitch_active || st.stop_unconfirmed {
            TrafficLight::Red
        } else if st.state == ServiceState::Ready {
            if !st.tun_up || !st.tun_interface_confirmed || env_state == EnvCheckState::Conflict {
                TrafficLight::Red
            } else if env_state == EnvCheckState::Unknown
                || early_needs_restart
                || claude_scan_failed
            {
                TrafficLight::Yellow
            } else {
                TrafficLight::Green
            }
        } else if matches!(
            st.state,
            ServiceState::Precheck | ServiceState::Starting | ServiceState::Verifying
        ) {
            if env_state == EnvCheckState::Conflict {
                TrafficLight::Red
            } else {
                TrafficLight::Yellow
            }
        } else if env_state != EnvCheckState::Clean || claude_scan_failed {
            TrafficLight::Yellow
        } else {
            TrafficLight::Gray
        }
    } else {
        TrafficLight::Gray
    };

    let ready_for_launch = traffic_light == TrafficLight::Green
        && base_ready
        && env_state == EnvCheckState::Clean
        && !early_needs_restart
        && !claude_scan_failed
        && !ipc_identity_or_auth_error;

    let ready_for_restart = !ipc_identity_or_auth_error
        && base_ready
        && env_state == EnvCheckState::Clean
        && (early_needs_restart || claude_scan_failed);

    LaunchReadiness {
        traffic_light,
        ready_for_launch,
        ready_for_restart,
        env_state,
    }
}

/// Convenience traffic light helper backed directly by [`evaluate_launch_readiness`].
pub fn compute_traffic_light(
    status: Option<&ServiceStatusResult>,
    ipc_identity_or_auth_error: bool,
    sys_proxy_conflict: bool,
    early_needs_restart: bool,
) -> TrafficLight {
    let synthetic_win = WinProxyStatus {
        applicable: sys_proxy_conflict,
        state: if sys_proxy_conflict {
            DetectionState::Enabled
        } else {
            DetectionState::Disabled
        },
        proxy_enable: None,
        proxy_server_set: false,
        auto_config_url_set: false,
        detail: String::new(),
    };
    let clean_env = EnvInspectResult {
        system_proxy_enabled: sys_proxy_conflict,
        conflict_processes: Vec::new(),
        tun_interfaces: Vec::new(),
        legacy_rollout_findings: Vec::new(),
        system_proxy_state: if sys_proxy_conflict {
            DetectionState::Enabled
        } else {
            DetectionState::Disabled
        },
        conflict_detection_state: DetectionState::Disabled,
    };
    evaluate_launch_readiness(
        status,
        ipc_identity_or_auth_error,
        status.map(|_| &clean_env),
        false,
        &synthetic_win,
        early_needs_restart,
        false,
    )
    .traffic_light
}

/// Payload emitted to the UI when user requests quitting Claude Guard from the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitPromptPayload {
    pub requires_confirmation: bool,
    pub tunnel_active: bool,
    pub status_unknown: bool,
    pub killswitch_active: bool,
    pub stop_unconfirmed: bool,
    pub blocked_by_cli: bool,
    pub process_scan_errors: Vec<String>,
    pub claude_desktop_pids: Vec<u32>,
    pub isolated_chrome_pids: Vec<u32>,
    pub claude_cli_pids: Vec<u32>,
    pub message: String,
}

pub fn is_tunnel_active(status: &ServiceStatusResult) -> bool {
    status.tun_up
        || status.process_alive
        || status.tun_interface_confirmed
        || status.killswitch_active
        || status.stop_unconfirmed
        || status.state != ServiceState::Stopped
}

pub fn can_exit_without_tunnel_risk(status: &ServiceStatusResult) -> bool {
    !is_tunnel_active(status)
}

/// Evaluate whether quitting requires confirmation or fails closed due to active CLI/unknown status/scan errors.
pub fn evaluate_exit_plan(
    status_res: Result<&ServiceStatusResult, &str>,
    claude_desktop_pids: Result<Vec<u32>, String>,
    isolated_chrome_pids: Result<Vec<u32>, String>,
    cli_scan: impl Into<CliScanOutcome>,
) -> ExitPromptPayload {
    let mut process_scan_errors = Vec::new();
    let claude_desktop_pids = match claude_desktop_pids {
        Ok(v) => v,
        Err(e) => {
            process_scan_errors.push(format!("Claude 桌面端进程扫描失败：{e}"));
            Vec::new()
        }
    };
    let isolated_chrome_pids = match isolated_chrome_pids {
        Ok(v) => v,
        Err(e) => {
            process_scan_errors.push(format!("工作浏览器进程扫描失败：{e}"));
            Vec::new()
        }
    };
    let (status_unknown, status_opt) = match status_res {
        Ok(st) => (false, Some(st)),
        Err(err) => {
            process_scan_errors.push(format!("读取守护服务状态失败（已阻止静默退出）：{err}"));
            (true, None)
        }
    };

    let exit_without_tunnel_risk = status_opt.is_some_and(can_exit_without_tunnel_risk);
    let tunnel_active = !status_unknown && !exit_without_tunnel_risk;
    let CliScanOutcome {
        matched_pids: claude_cli_pids,
        scan_error,
    } = cli_scan.into();
    let blocked_by_cli = !claude_cli_pids.is_empty();
    let cli_scan_warning = !blocked_by_cli && exit_without_tunnel_risk && scan_error.is_some();
    if let Some(error) = scan_error.filter(|_| !cli_scan_warning) {
        process_scan_errors.push(format!(
            "Claude CLI 进程扫描失败：{}",
            sanitize_display_text(&error)
        ));
    }
    let killswitch_active = status_opt.is_some_and(|s| s.killswitch_active);
    let stop_unconfirmed = status_opt.is_some_and(|s| s.stop_unconfirmed);

    let has_apps =
        !claude_desktop_pids.is_empty() || !isolated_chrome_pids.is_empty() || blocked_by_cli;
    let requires_confirmation = status_unknown
        || tunnel_active
        || has_apps
        || cli_scan_warning
        || !process_scan_errors.is_empty();

    let mut parts = Vec::new();
    if status_unknown {
        parts.push("无法确认守护服务状态，为防止残留孤儿进程与断网路由，禁止跳过停止检查直接退出；请确认后台守护服务已运行或使用「一键诊断并复制报告」排查后重试".to_string());
    } else if tunnel_active {
        if stop_unconfirmed {
            parts.push("检测到后台专线内核停止尚未确认，退出前必须停止并确认内核退出".to_string());
        } else if killswitch_active {
            let detail = if status_opt.is_some_and(|s| s.killswitch_network_blocking) {
                "安全阻断生效中，退出前将停止并确认阻断内核退出".to_owned()
            } else {
                format!(
                    "安全告警已锁定。{}。退出前将停止并重置专线",
                    crate::KILLSWITCH_BLOCKING_UNCONFIRMED
                )
            };
            parts.push(detail);
        } else {
            parts
                .push("当前新加坡固定出口专线仍在运行，退出前将调用停止专线并确认退出".to_string());
        }
    }
    if !claude_desktop_pids.is_empty() || !isolated_chrome_pids.is_empty() {
        parts.push(
            "退出前将关闭 Claude 桌面端与工作浏览器并确认进程退出（不会关闭日常个人浏览器）"
                .to_string(),
        );
    }
    if blocked_by_cli {
        parts.push("检测到终端中仍有运行中的 claude CLI 会话：为防直连泄漏，请先手动关闭终端中的 claude CLI 后再确认退出".to_string());
    }
    if cli_scan_warning {
        parts.push("未能确认 Claude CLI 进程状态。专线已停止，可以继续退出。".to_string());
    }
    for err in &process_scan_errors {
        parts.push(err.clone());
    }

    let message = if parts.is_empty() {
        "确认退出 Claude Guard？".to_string()
    } else {
        parts.join("；")
    };

    ExitPromptPayload {
        requires_confirmation,
        tunnel_active,
        status_unknown,
        killswitch_active,
        stop_unconfirmed,
        blocked_by_cli,
        process_scan_errors,
        claude_desktop_pids,
        isolated_chrome_pids,
        claude_cli_pids,
        message,
    }
}

/// Render a crisp 32x32 RGBA circle icon for the system tray representing the 4 traffic light states.
pub fn render_traffic_light_rgba(light: TrafficLight) -> (Vec<u8>, u32, u32) {
    let size: u32 = 32;
    let (fill_r, fill_g, fill_b) = match light {
        TrafficLight::Green => (22u8, 163u8, 74u8),
        TrafficLight::Yellow => (234u8, 179u8, 8u8),
        TrafficLight::Red => (220u8, 38u8, 38u8),
        TrafficLight::Gray => (100u8, 116u8, 139u8),
    };
    let (ring_r, ring_g, ring_b) = (15u8, 23u8, 42u8);

    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    let center = (size as f32 - 1.0) / 2.0;
    let outer_r = 13.0f32;
    let inner_r = 10.2f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist <= inner_r {
                rgba.extend_from_slice(&[fill_r, fill_g, fill_b, 255]);
            } else if dist <= outer_r {
                rgba.extend_from_slice(&[ring_r, ring_g, ring_b, 255]);
            } else if dist <= outer_r + 1.0 {
                let alpha = ((outer_r + 1.0 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                rgba.extend_from_slice(&[ring_r, ring_g, ring_b, alpha]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }

    (rgba, size, size)
}

/// Monotonic tray & emit state gate preventing out-of-order async polls from overwriting newer tray
/// state with stale icons or enabled quick-launch items (R3 P1-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySyncState {
    pub last_seq: u64,
    pub last_light: Option<TrafficLight>,
    pub ready_for_launch: bool,
}

impl Default for TraySyncState {
    fn default() -> Self {
        Self {
            last_seq: 0,
            last_light: Some(TrafficLight::Gray),
            ready_for_launch: false,
        }
    }
}

impl TraySyncState {
    /// Advance tray state strictly monotonically; returns `Some(light_changed)` when `seq > last_seq`,
    /// or `None` when `seq <= last_seq` (no-op for stale snapshots).
    pub fn try_advance(
        &mut self,
        seq: u64,
        light: TrafficLight,
        ready_for_launch: bool,
    ) -> Option<bool> {
        if seq <= self.last_seq {
            return None;
        }
        self.last_seq = seq;
        self.ready_for_launch = ready_for_launch;
        let light_changed = self.last_light != Some(light);
        if light_changed {
            self.last_light = Some(light);
        }
        Some(light_changed)
    }
}

/// Synchronized tray holder binding monotonic sequence tracking and OS tray controller together
/// under a single mutex so check-and-apply cannot race across threads (R3 P1-3).
pub struct TrayHolder<R: Runtime> {
    pub controller: Option<TrayController<R>>,
    pub sync_state: TraySyncState,
}

impl<R: Runtime> Default for TrayHolder<R> {
    fn default() -> Self {
        Self {
            controller: None,
            sync_state: TraySyncState::default(),
        }
    }
}

impl<R: Runtime> TrayHolder<R> {
    pub fn apply_snapshot(
        &mut self,
        seq: u64,
        light: TrafficLight,
        ready_for_launch: bool,
    ) -> bool {
        let Some(light_changed) = self.sync_state.try_advance(seq, light, ready_for_launch) else {
            return false;
        };
        if let Some(ref ctrl) = self.controller {
            ctrl.apply_ui_update(light, ready_for_launch, light_changed);
        }
        true
    }
}

/// Tray controller synchronizing the OS tray icon, tooltip, and dynamic quick-launch items.
pub struct TrayController<R: Runtime> {
    tray: TrayIcon<R>,
    status_item: MenuItem<R>,
    open_chrome_item: MenuItem<R>,
    open_claude_item: MenuItem<R>,
    sync_state: std::sync::Mutex<TraySyncState>,
}

impl<R: Runtime> TrayController<R> {
    pub fn build<FMenu>(app: &AppHandle<R>, on_menu: FMenu) -> tauri::Result<Self>
    where
        FMenu: Fn(&AppHandle<R>, &str) + Send + Sync + 'static,
    {
        let status_item = MenuItem::with_id(
            app,
            MENU_ID_STATUS,
            TrafficLight::Gray.menu_status_label(),
            false,
            None::<&str>,
        )?;
        let show_item = MenuItem::with_id(app, MENU_ID_SHOW, "显示主窗口", true, None::<&str>)?;
        let open_chrome_item = MenuItem::with_id(
            app,
            MENU_ID_OPEN_CHROME,
            "打开 Claude 网页版（隔离浏览器）",
            false,
            None::<&str>,
        )?;
        let open_claude_item = MenuItem::with_id(
            app,
            MENU_ID_OPEN_CLAUDE,
            "打开 Claude 桌面端",
            false,
            None::<&str>,
        )?;
        let sep1 = PredefinedMenuItem::separator(app)?;
        let sep2 = PredefinedMenuItem::separator(app)?;
        let quit_item =
            MenuItem::with_id(app, MENU_ID_QUIT, "退出 Claude Guard", true, None::<&str>)?;

        let menu = Menu::with_items(
            app,
            &[
                &status_item,
                &sep1,
                &show_item,
                &open_chrome_item,
                &open_claude_item,
                &sep2,
                &quit_item,
            ],
        )?;

        let (rgba, w, h) = render_traffic_light_rgba(TrafficLight::Gray);
        let icon = Image::new_owned(rgba, w, h);

        let tray = TrayIconBuilder::with_id("claude-guard-tray")
            .icon(icon)
            .tooltip(TrafficLight::Gray.tray_tooltip())
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_menu_event(move |app_handle, event| {
                on_menu(app_handle, event.id().as_ref());
            })
            .on_tray_icon_event(|tray_icon, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    if let Some(window) = tray_icon.app_handle().get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                }
            })
            .build(app)?;

        Ok(Self {
            tray,
            status_item,
            open_chrome_item,
            open_claude_item,
            sync_state: std::sync::Mutex::new(TraySyncState::default()),
        })
    }

    fn apply_ui_update(&self, light: TrafficLight, ready_for_launch: bool, light_changed: bool) {
        if light_changed {
            let (rgba, w, h) = render_traffic_light_rgba(light);
            let _ = self.tray.set_icon(Some(Image::new_owned(rgba, w, h)));
            let _ = self.tray.set_tooltip(Some(light.tray_tooltip()));
            let _ = self.status_item.set_text(light.menu_status_label());
        }

        let _ = self.open_chrome_item.set_enabled(ready_for_launch);
        let _ = self.open_claude_item.set_enabled(ready_for_launch);
    }

    pub fn sync_with_seq(&self, seq: u64, light: TrafficLight, ready_for_launch: bool) -> bool {
        let mut guard = self
            .sync_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(light_changed) = guard.try_advance(seq, light, ready_for_launch) else {
            return false;
        };
        self.apply_ui_update(light, ready_for_launch, light_changed);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_types::DnsProfile;

    fn base_status(state: ServiceState) -> ServiceStatusResult {
        ServiceStatusResult {
            state,
            tun_up: false,
            mihomo_pid: None,
            active_member: Some("member-01".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec!["https://example.test/ip".into()],
            last_error: None,
            process_alive: false,
            tun_interface_confirmed: false,
            initial_probe_diagnostic: None,
            exit_probe_generation: 0,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        }
    }

    #[test]
    fn traffic_light_honors_four_states_and_fail_closed_flags() {
        assert_eq!(
            compute_traffic_light(None, false, false, false),
            TrafficLight::Gray
        );
        assert_eq!(
            compute_traffic_light(None, true, false, false),
            TrafficLight::Red
        );

        let stopped = base_status(ServiceState::Stopped);
        assert_eq!(
            compute_traffic_light(Some(&stopped), false, false, false),
            TrafficLight::Gray
        );
        assert_eq!(
            compute_traffic_light(Some(&stopped), false, true, false),
            TrafficLight::Yellow
        );

        let starting = base_status(ServiceState::Verifying);
        assert_eq!(
            compute_traffic_light(Some(&starting), false, false, false),
            TrafficLight::Yellow
        );

        let mut ready = base_status(ServiceState::Ready);
        ready.tun_up = true;
        ready.tun_interface_confirmed = true;
        assert_eq!(
            compute_traffic_light(Some(&ready), false, false, false),
            TrafficLight::Green
        );
        assert_eq!(
            compute_traffic_light(Some(&ready), false, false, true),
            TrafficLight::Yellow
        );
        assert_eq!(
            compute_traffic_light(Some(&ready), false, true, false),
            TrafficLight::Red
        );

        // Ready without confirmed TUN interface must fail closed to Red!
        let mut unconfirmed_tun = ready.clone();
        unconfirmed_tun.tun_interface_confirmed = false;
        assert_eq!(
            compute_traffic_light(Some(&unconfirmed_tun), false, false, false),
            TrafficLight::Red
        );

        // Kill-switch or stop_unconfirmed must stay Red!
        let mut ks = ready.clone();
        ks.killswitch_active = true;
        assert_eq!(
            compute_traffic_light(Some(&ks), false, false, false),
            TrafficLight::Red
        );
        let mut stop_unconf = base_status(ServiceState::Stopped);
        stop_unconf.stop_unconfirmed = true;
        assert_eq!(
            compute_traffic_light(Some(&stop_unconf), false, false, false),
            TrafficLight::Red
        );
    }

    #[test]
    fn unified_launch_readiness_fails_closed_on_unknown_env_and_early_launch() {
        let mut ready = base_status(ServiceState::Ready);
        ready.tun_up = true;
        ready.tun_interface_confirmed = true;

        let clean_env = EnvInspectResult {
            system_proxy_enabled: false,
            conflict_processes: Vec::new(),
            tun_interfaces: vec!["utun4".into()],
            legacy_rollout_findings: Vec::new(),
            system_proxy_state: DetectionState::Disabled,
            conflict_detection_state: DetectionState::Disabled,
        };
        let clean_win = WinProxyStatus {
            applicable: true,
            state: DetectionState::Disabled,
            proxy_enable: Some(0),
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: String::new(),
        };

        // 1. Clean + Ready + no early launch -> Green + ready_for_launch
        let ok = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&clean_env),
            false,
            &clean_win,
            false,
            false,
        );
        assert_eq!(ok.traffic_light, TrafficLight::Green);
        assert!(ok.ready_for_launch);
        assert!(!ok.ready_for_restart);

        // 2. env.inspect failed -> NOT Green, launch BLOCKED!
        let env_fail =
            evaluate_launch_readiness(Some(&ready), false, None, true, &clean_win, false, false);
        assert_ne!(env_fail.traffic_light, TrafficLight::Green);
        assert!(!env_fail.ready_for_launch);
        assert!(!env_fail.ready_for_restart);
        assert_eq!(env_fail.env_state, EnvCheckState::Unknown);

        // 3. Windows HKCU proxy Unknown -> NOT Green, launch BLOCKED!
        let mut unknown_win = clean_win.clone();
        unknown_win.state = DetectionState::Unknown;
        let win_unk = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&clean_env),
            false,
            &unknown_win,
            false,
            false,
        );
        assert_ne!(win_unk.traffic_light, TrafficLight::Green);
        assert!(!win_unk.ready_for_launch);

        // 4. Service env conflict_detection_state Unknown -> NOT Green, launch BLOCKED!
        let mut unk_env = clean_env.clone();
        unk_env.conflict_detection_state = DetectionState::Unknown;
        let proc_unk = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&unk_env),
            false,
            &clean_win,
            false,
            false,
        );
        assert_ne!(proc_unk.traffic_light, TrafficLight::Green);
        assert!(!proc_unk.ready_for_launch);

        // 5. Early launch pending: Yellow + ordinary launch BLOCKED + explicit restart ALLOWED ONLY when env is clean!
        let early = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&clean_env),
            false,
            &clean_win,
            true,
            false,
        );
        assert_eq!(early.traffic_light, TrafficLight::Yellow);
        assert!(!early.ready_for_launch);
        assert!(early.ready_for_restart);

        // 6. Early launch pending + Unknown env -> BOTH launch AND restart blocked!
        let early_unk =
            evaluate_launch_readiness(Some(&ready), false, None, true, &clean_win, true, false);
        assert!(!early_unk.ready_for_launch);
        assert!(!early_unk.ready_for_restart);

        // 7. Claude Desktop process scan failed -> NOT Green, ordinary launch BLOCKED,
        //    and explicit restart stays available if early_needs_restart was already true!
        let scan_err_no_early = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&clean_env),
            false,
            &clean_win,
            false,
            true,
        );
        assert_eq!(scan_err_no_early.traffic_light, TrafficLight::Yellow);
        assert!(!scan_err_no_early.ready_for_launch);
        assert!(scan_err_no_early.ready_for_restart);

        let scan_err_with_early = evaluate_launch_readiness(
            Some(&ready),
            false,
            Some(&clean_env),
            false,
            &clean_win,
            true,
            true,
        );
        assert_eq!(scan_err_with_early.traffic_light, TrafficLight::Yellow);
        assert!(!scan_err_with_early.ready_for_launch);
        assert!(scan_err_with_early.ready_for_restart);
    }

    #[test]
    fn exit_plan_reports_unconfirmed_killswitch_blocking() {
        let mut status = base_status(ServiceState::Alert);
        status.killswitch_active = true;
        status.process_alive = true;
        status.tun_interface_confirmed = true;
        let unconfirmed = evaluate_exit_plan(Ok(&status), Ok(vec![]), Ok(vec![]), Ok(vec![]));
        assert!(unconfirmed.requires_confirmation);
        assert!(unconfirmed
            .message
            .contains("网络阻断未确认，不可依赖；本应用已禁止启动 Claude"));
        assert!(!unconfirmed.message.contains("未拦截流量"));

        status.killswitch_network_blocking = true;
        let confirmed = evaluate_exit_plan(Ok(&status), Ok(vec![]), Ok(vec![]), Ok(vec![]));
        assert!(confirmed.message.contains("安全阻断生效中"));
    }

    #[test]
    fn can_exit_without_tunnel_risk_matches_every_status_flag_combination() {
        for state in [
            ServiceState::Stopped,
            ServiceState::Precheck,
            ServiceState::Starting,
            ServiceState::Verifying,
            ServiceState::Ready,
            ServiceState::Alert,
        ] {
            for flags in 0..32 {
                let status = ServiceStatusResult {
                    tun_up: flags & 1 != 0,
                    process_alive: flags & 2 != 0,
                    tun_interface_confirmed: flags & 4 != 0,
                    killswitch_active: flags & 8 != 0,
                    stop_unconfirmed: flags & 16 != 0,
                    ..base_status(state)
                };
                let safe = state == ServiceState::Stopped && flags == 0;
                assert_eq!(can_exit_without_tunnel_risk(&status), safe, "{status:?}");
                assert_eq!(is_tunnel_active(&status), !safe, "{status:?}");
                let plan =
                    evaluate_exit_plan(Ok(&status), Ok(vec![]), Ok(vec![]), Err("ENOENT".into()));
                assert_eq!(plan.tunnel_active, !safe, "{status:?}");
                assert_eq!(plan.process_scan_errors.is_empty(), safe, "{status:?}");
                assert!(plan.requires_confirmation);
            }
        }
    }

    #[test]
    fn exit_plan_requires_confirmation_for_active_tunnel_apps_cli_or_errors() {
        let stopped = base_status(ServiceState::Stopped);
        let clean = evaluate_exit_plan(Ok(&stopped), Ok(vec![]), Ok(vec![]), Ok(vec![]));
        assert!(!clean.requires_confirmation);
        assert!(!clean.tunnel_active);
        assert!(!clean.status_unknown);
        assert!(!clean.blocked_by_cli);

        let mut ready = base_status(ServiceState::Ready);
        ready.tun_up = true;
        ready.process_alive = true;
        let active = evaluate_exit_plan(Ok(&ready), Ok(vec![101]), Ok(vec![202]), Ok(vec![303]));
        assert!(active.requires_confirmation);
        assert!(active.tunnel_active);
        assert!(active.blocked_by_cli);
        assert!(active.message.contains("停止专线"));
        assert!(active.message.contains("Claude 桌面端"));
        assert!(active.message.contains("claude CLI"));

        // Unknown service status or failed process scan MUST fail closed to requires_confirmation = true!
        let status_err = evaluate_exit_plan(
            Err("ipc offline"),
            Ok(vec![]),
            Err("scan failed".into()),
            Ok(vec![]),
        );
        assert!(status_err.requires_confirmation);
        assert!(status_err.status_unknown);
        assert_eq!(status_err.process_scan_errors.len(), 2);
    }

    #[test]
    fn tray_icon_renderer_produces_valid_32x32_rgba_for_all_states() {
        for light in [
            TrafficLight::Green,
            TrafficLight::Yellow,
            TrafficLight::Red,
            TrafficLight::Gray,
        ] {
            let (rgba, w, h) = render_traffic_light_rgba(light);
            assert_eq!((w, h), (32, 32));
            assert_eq!(rgba.len(), 32 * 32 * 4);
        }
    }
}
