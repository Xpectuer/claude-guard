use serde::Serialize;
use shared_types::ipc::{ServiceState, ServiceStatusResult};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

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

/// Evaluate the honest 4-state traffic light from service status, IPC health, system proxy state,
/// and Claude Desktop early-launch status.
pub fn compute_traffic_light(
    status: Option<&ServiceStatusResult>,
    ipc_identity_or_auth_error: bool,
    sys_proxy_conflict: bool,
    early_needs_restart: bool,
) -> TrafficLight {
    if ipc_identity_or_auth_error {
        return TrafficLight::Red;
    }

    let Some(st) = status else {
        return TrafficLight::Gray;
    };

    if st.state == ServiceState::Alert || st.killswitch_active || st.stop_unconfirmed {
        return TrafficLight::Red;
    }

    if st.state == ServiceState::Ready {
        if !st.tun_up || !st.tun_interface_confirmed || sys_proxy_conflict {
            return TrafficLight::Red;
        }
        if early_needs_restart {
            return TrafficLight::Yellow;
        }
        return TrafficLight::Green;
    }

    if matches!(
        st.state,
        ServiceState::Precheck | ServiceState::Starting | ServiceState::Verifying
    ) {
        if sys_proxy_conflict {
            return TrafficLight::Red;
        }
        return TrafficLight::Yellow;
    }

    // `Stopped`: warn Yellow if conflicting system proxy is currently enabled, otherwise Gray.
    if sys_proxy_conflict {
        TrafficLight::Yellow
    } else {
        TrafficLight::Gray
    }
}

/// Payload emitted to the UI when user requests quitting Claude Guard from the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitPromptPayload {
    pub requires_confirmation: bool,
    pub tunnel_active: bool,
    pub killswitch_active: bool,
    pub stop_unconfirmed: bool,
    pub claude_desktop_pids: Vec<u32>,
    pub isolated_chrome_pids: Vec<u32>,
    pub claude_cli_pids: Vec<u32>,
    pub message: String,
}

/// Evaluate whether quitting requires user confirmation and what processes/tunnel need shutdown.
pub fn evaluate_exit_plan(
    status: Option<&ServiceStatusResult>,
    claude_desktop_pids: Vec<u32>,
    isolated_chrome_pids: Vec<u32>,
    claude_cli_pids: Vec<u32>,
) -> ExitPromptPayload {
    let tunnel_active = status.is_some_and(|s| {
        s.tun_up
            || s.process_alive
            || s.killswitch_active
            || s.stop_unconfirmed
            || s.state != ServiceState::Stopped
    });
    let killswitch_active = status.is_some_and(|s| s.killswitch_active);
    let stop_unconfirmed = status.is_some_and(|s| s.stop_unconfirmed);

    let has_apps = !claude_desktop_pids.is_empty()
        || !isolated_chrome_pids.is_empty()
        || !claude_cli_pids.is_empty();
    let requires_confirmation = tunnel_active || has_apps;

    let mut parts = Vec::new();
    if tunnel_active {
        if stop_unconfirmed {
            parts.push("检测到后台专线内核停止尚未确认，退出前必须停止并确认内核退出");
        } else {
            parts.push("当前新加坡固定出口专线仍在运行，退出前将调用停止专线");
        }
    }
    if !claude_desktop_pids.is_empty() || !isolated_chrome_pids.is_empty() {
        parts.push("将自动关闭 Claude 桌面端与工作浏览器（不会关闭日常个人浏览器），防止切回本地宽带直连");
    }
    if !claude_cli_pids.is_empty() {
        parts.push("检测到终端中仍有运行中的 claude CLI，请在退出后手动关闭对应终端会话");
    }

    let message = if parts.is_empty() {
        "确认退出 Claude Guard？".to_string()
    } else {
        parts.join("；")
    };

    ExitPromptPayload {
        requires_confirmation,
        tunnel_active,
        killswitch_active,
        stop_unconfirmed,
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

/// Tray controller synchronizing the OS tray icon, tooltip, and dynamic quick-launch items.
pub struct TrayController<R: Runtime> {
    tray: TrayIcon<R>,
    status_item: MenuItem<R>,
    open_chrome_item: MenuItem<R>,
    open_claude_item: MenuItem<R>,
    last_light: std::sync::Mutex<Option<TrafficLight>>,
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
        let show_item =
            MenuItem::with_id(app, MENU_ID_SHOW, "显示主窗口", true, None::<&str>)?;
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
            last_light: std::sync::Mutex::new(Some(TrafficLight::Gray)),
        })
    }

    pub fn sync(&self, light: TrafficLight, ready_for_launch: bool) {
        let changed = {
            let mut guard = self
                .last_light
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *guard == Some(light) {
                false
            } else {
                *guard = Some(light);
                true
            }
        };

        if changed {
            let (rgba, w, h) = render_traffic_light_rgba(light);
            let _ = self.tray.set_icon(Some(Image::new_owned(rgba, w, h)));
            let _ = self.tray.set_tooltip(Some(light.tray_tooltip()));
            let _ = self.status_item.set_text(light.menu_status_label());
        }

        let _ = self.open_chrome_item.set_enabled(ready_for_launch);
        let _ = self.open_claude_item.set_enabled(ready_for_launch);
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
            exit_probe_generation: 0,
            killswitch_active: false,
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
    fn exit_plan_requires_confirmation_for_active_tunnel_or_managed_apps() {
        let stopped = base_status(ServiceState::Stopped);
        let clean = evaluate_exit_plan(Some(&stopped), vec![], vec![], vec![]);
        assert!(!clean.requires_confirmation);
        assert!(!clean.tunnel_active);

        let mut ready = base_status(ServiceState::Ready);
        ready.tun_up = true;
        ready.process_alive = true;
        let active = evaluate_exit_plan(Some(&ready), vec![101], vec![202], vec![303]);
        assert!(active.requires_confirmation);
        assert!(active.tunnel_active);
        assert!(active.message.contains("停止专线"));
        assert!(active.message.contains("Claude 桌面端"));
        assert!(active.message.contains("claude CLI"));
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
