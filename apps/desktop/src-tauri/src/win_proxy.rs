use serde::Serialize;
use shared_types::ipc::{DetectionState, DiagnosticCheck};
use thiserror::Error;

/// Sign-extended Win32/Win64 predefined `HKEY_CURRENT_USER` (`(HKEY)(ULONG_PTR)(LONG)0x80000001`).
/// On Win64 this sign-extends to `0xFFFF_FFFF_8000_0001` (matching Windows SDK / `windows-sys`).
pub const WINDOWS_HKEY_CURRENT_USER_RAW: usize = (-2_147_483_647_i32) as isize as usize;

/// Windows registry subkey holding per-user WinINET proxy settings.
pub const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(windows)]
const INTERNET_OPTION_REFRESH: u32 = 37;
#[cfg(windows)]
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
#[cfg(windows)]
const WM_SETTINGCHANGE: u32 = 0x001A;
#[cfg(windows)]
const SMTO_ABORTIFHUNG: u32 = 0x0002;
#[cfg(windows)]
const BROADCAST_TIMEOUT_MS: u32 = 2000;

#[derive(Debug, Error)]
pub enum WinProxyError {
    #[error("HKCU Windows proxy control is only supported on Windows")]
    UnsupportedOnPlatform,

    #[error("Windows HKCU registry operation `{op}` failed (win32 error {code})")]
    Registry { op: &'static str, code: i32 },

    #[error("Windows InternetSetOptionW({option}) failed (win32 error {code})")]
    WinInetBroadcast { option: &'static str, code: u32 },

    #[error("Windows HKCU proxy disable readback check failed ({state:?}): {detail}")]
    ReadbackVerificationFailed {
        state: DetectionState,
        detail: String,
    },
}

/// Snapshot of the current user's HKCU WinINET system proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WinProxyStatus {
    pub applicable: bool,
    pub state: DetectionState,
    pub proxy_enable: Option<u32>,
    pub proxy_server_set: bool,
    pub auto_config_url_set: bool,
    pub detail: String,
}

/// Result returned after disabling HKCU system proxy and verifying readback (P2-5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisableWinProxyResult {
    pub ok: bool,
    pub registry_write_ok: bool,
    pub wininet_refreshed: bool,
    pub readback_confirmed: bool,
    pub status: WinProxyStatus,
    pub broadcast_warning: Option<String>,
}

/// Decode a Windows `REG_SZ` / `REG_EXPAND_SZ` UTF-16LE byte buffer strictly,
/// rejecting odd byte lengths or invalid UTF-16 surrogates rather than silently truncating.
pub fn decode_windows_reg_utf16_bytes(bytes: &[u8]) -> Result<String, &'static str> {
    if !bytes.len().is_multiple_of(2) {
        return Err("Windows registry UTF-16 value has odd byte length");
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16(&units)
        .map_err(|_| "Windows registry UTF-16 value contains invalid surrogate")
}

/// Enforce fail-closed HKCU disable readback confirmation before returning success to the UI.
pub fn verify_disable_readback(
    status: WinProxyStatus,
    registry_write_ok: bool,
    wininet_refreshed: bool,
    broadcast_warning: Option<String>,
) -> Result<DisableWinProxyResult, WinProxyError> {
    if status.state != DetectionState::Disabled {
        return Err(WinProxyError::ReadbackVerificationFailed {
            state: status.state,
            detail: status.detail,
        });
    }
    Ok(DisableWinProxyResult {
        ok: true,
        registry_write_ok,
        wininet_refreshed,
        readback_confirmed: true,
        status,
        broadcast_warning,
    })
}

/// Pure evaluator for Windows `Internet Settings` HKCU registry values (`ProxyEnable`, `ProxyServer`, `AutoConfigURL`).
///
/// Matches Windows WinINET semantics and `guard-service` `evaluate_windows_proxy_registry_values`:
/// active when `ProxyEnable != 0` or `AutoConfigURL` is non-empty; also surfaces whether residual
/// `ProxyServer` text exists.
pub fn evaluate_hkcu_proxy_values(
    proxy_enable: Option<u32>,
    proxy_server: Option<&str>,
    auto_config_url: Option<&str>,
) -> WinProxyStatus {
    let proxy_server_set = proxy_server.is_some_and(|s| !s.trim().is_empty());
    let auto_config_url_set = auto_config_url.is_some_and(|s| !s.trim().is_empty());
    let enabled_by_flag = proxy_enable.is_some_and(|v| v != 0);

    let state = if enabled_by_flag || auto_config_url_set {
        DetectionState::Enabled
    } else {
        DetectionState::Disabled
    };

    let detail = match state {
        DetectionState::Enabled => {
            let mut reasons = Vec::new();
            if enabled_by_flag {
                reasons.push("ProxyEnable=1");
            }
            if auto_config_url_set {
                reasons.push("AutoConfigURL 已配置");
            }
            if proxy_server_set {
                reasons.push("ProxyServer 已配置");
            }
            format!(
                "当前用户 HKCU 系统代理已开启（{}），可能导致 Claude 绕过新加坡固定出口专线",
                reasons.join("、")
            )
        }
        DetectionState::Disabled => {
            if proxy_server_set {
                "当前用户 HKCU 系统代理已关闭（保留未激活的历史 ProxyServer 字段）".into()
            } else {
                "当前用户 HKCU 系统代理已关闭".into()
            }
        }
        DetectionState::Unknown => "当前用户 HKCU 系统代理状态未知".into(),
    };

    WinProxyStatus {
        applicable: true,
        state,
        proxy_enable,
        proxy_server_set,
        auto_config_url_set,
        detail,
    }
}

/// Inspect the current user's HKCU WinINET proxy status (UI process context).
pub fn inspect_hkcu_system_proxy() -> WinProxyStatus {
    #[cfg(windows)]
    {
        windows_impl::read_hkcu_proxy_status()
    }
    #[cfg(not(windows))]
    {
        WinProxyStatus {
            applicable: false,
            state: DetectionState::Disabled,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: "非 Windows 平台由守护服务检测系统代理".into(),
        }
    }
}

/// Disable HKCU `ProxyEnable`, clear `AutoConfigURL` & `ProxyServer`, and broadcast changes via
/// `wininet.dll` (`InternetSetOptionW`) and `user32.dll` (`SendMessageTimeoutW`).
pub fn disable_hkcu_system_proxy() -> Result<DisableWinProxyResult, WinProxyError> {
    #[cfg(windows)]
    {
        windows_impl::disable_hkcu_proxy_and_broadcast()
    }
    #[cfg(not(windows))]
    {
        Err(WinProxyError::UnsupportedOnPlatform)
    }
}

/// Build an optional UI-side `DiagnosticCheck` for Windows HKCU system proxy state.
pub fn build_ui_proxy_diagnostic_check() -> Option<DiagnosticCheck> {
    #[cfg(windows)]
    {
        let status = inspect_hkcu_system_proxy();
        Some(DiagnosticCheck {
            name: "ui_hkcu_system_proxy".into(),
            ok: status.state == DetectionState::Disabled,
            detail: status.detail,
        })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::c_void;
    use std::ptr;

    use super::*;

    const HKEY_CURRENT_USER: *mut c_void = (-2_147_483_647_i32) as isize as *mut c_void;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_INVALID_DATA: i32 = 13;
    const ERROR_MORE_DATA: i32 = 234;
    const HWND_BROADCAST: *mut c_void = 0xFFFFusize as *mut c_void;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: *mut c_void, lp_value_name: *const u16) -> i32;
        fn RegCloseKey(h_key: *mut c_void) -> i32;
    }

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn SendMessageTimeoutW(
            h_wnd: *mut c_void,
            msg: u32,
            w_param: usize,
            l_param: isize,
            fu_flags: u32,
            u_timeout: u32,
            lpdw_result: *mut usize,
        ) -> isize;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn SetLastError(dw_err_code: u32);
    }

    struct RegKeyGuard(*mut c_void);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_dword(key: *mut c_void, name: &str) -> Result<Option<u32>, i32> {
        let wide_name = to_wide(name);
        let mut reg_type: u32 = 0;
        let mut buf = [0u8; 4];
        let mut len: u32 = 4;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc == ERROR_SUCCESS && reg_type == REG_DWORD && len == 4 {
            Ok(Some(u32::from_le_bytes(buf)))
        } else if rc == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else {
            Err(rc)
        }
    }

    fn query_string(key: *mut c_void, name: &str) -> Result<Option<String>, i32> {
        let wide_name = to_wide(name);
        let mut reg_type: u32 = 0;
        let mut buf = vec![0u8; 2048];
        let mut len: u32 = buf.len() as u32;
        let mut rc = unsafe {
            RegQueryValueExW(
                key,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc == ERROR_MORE_DATA && len > 0 && len <= 64 * 1024 {
            buf.resize(len as usize, 0);
            rc = unsafe {
                RegQueryValueExW(
                    key,
                    wide_name.as_ptr(),
                    ptr::null_mut(),
                    &mut reg_type,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
        }
        if rc == ERROR_SUCCESS && (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ) {
            let valid = (len as usize).min(buf.len());
            decode_windows_reg_utf16_bytes(&buf[..valid])
                .map(Some)
                .map_err(|_| ERROR_INVALID_DATA)
        } else if rc == ERROR_FILE_NOT_FOUND {
            Ok(None)
        } else {
            Err(rc)
        }
    }

    pub(super) fn read_hkcu_proxy_status() -> WinProxyStatus {
        let wide_subkey = to_wide(INTERNET_SETTINGS_SUBKEY);
        let mut raw_key: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide_subkey.as_ptr(),
                0,
                KEY_READ,
                &mut raw_key,
            )
        };
        if rc != ERROR_SUCCESS || raw_key.is_null() {
            return WinProxyStatus {
                applicable: true,
                state: DetectionState::Unknown,
                proxy_enable: None,
                proxy_server_set: false,
                auto_config_url_set: false,
                detail: format!("无法读取 HKCU 系统代理配置（win32 error {rc}）"),
            };
        }
        let key = RegKeyGuard(raw_key);

        let Ok(proxy_enable) = query_dword(key.0, "ProxyEnable") else {
            return WinProxyStatus {
                applicable: true,
                state: DetectionState::Unknown,
                proxy_enable: None,
                proxy_server_set: false,
                auto_config_url_set: false,
                detail: "读取 HKCU ProxyEnable 失败（状态未知）".into(),
            };
        };
        let Ok(proxy_server) = query_string(key.0, "ProxyServer") else {
            return WinProxyStatus {
                applicable: true,
                state: DetectionState::Unknown,
                proxy_enable,
                proxy_server_set: false,
                auto_config_url_set: false,
                detail: "读取 HKCU ProxyServer 失败（状态未知）".into(),
            };
        };
        let Ok(auto_config_url) = query_string(key.0, "AutoConfigURL") else {
            return WinProxyStatus {
                applicable: true,
                state: DetectionState::Unknown,
                proxy_enable,
                proxy_server_set: false,
                auto_config_url_set: false,
                detail: "读取 HKCU AutoConfigURL 失败（状态未知）".into(),
            };
        };

        evaluate_hkcu_proxy_values(
            proxy_enable,
            proxy_server.as_deref(),
            auto_config_url.as_deref(),
        )
    }

    pub(super) fn disable_hkcu_proxy_and_broadcast() -> Result<DisableWinProxyResult, WinProxyError>
    {
        let wide_subkey = to_wide(INTERNET_SETTINGS_SUBKEY);
        let mut raw_key: *mut c_void = ptr::null_mut();
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide_subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut raw_key,
            )
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return verify_disable_readback(
                evaluate_hkcu_proxy_values(None, None, None),
                true,
                false,
                None,
            );
        }
        if open_rc != ERROR_SUCCESS || raw_key.is_null() {
            return Err(WinProxyError::Registry {
                op: "RegOpenKeyExW",
                code: open_rc,
            });
        }

        {
            let key = RegKeyGuard(raw_key);

            let wide_enable = to_wide("ProxyEnable");
            let disabled_val = 0u32.to_le_bytes();
            let set_rc = unsafe {
                RegSetValueExW(
                    key.0,
                    wide_enable.as_ptr(),
                    0,
                    REG_DWORD,
                    disabled_val.as_ptr(),
                    disabled_val.len() as u32,
                )
            };
            if set_rc != ERROR_SUCCESS {
                return Err(WinProxyError::Registry {
                    op: "RegSetValueExW(ProxyEnable=0)",
                    code: set_rc,
                });
            }

            for val_name in ["AutoConfigURL", "ProxyServer"] {
                let wide_name = to_wide(val_name);
                let del_rc = unsafe { RegDeleteValueW(key.0, wide_name.as_ptr()) };
                if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
                    return Err(WinProxyError::Registry {
                        op: "RegDeleteValueW",
                        code: del_rc,
                    });
                }
            }
        }

        unsafe { SetLastError(0) };
        let changed_ok = unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null_mut(),
                0,
            )
        };
        if changed_ok == 0 {
            return Err(WinProxyError::WinInetBroadcast {
                option: "INTERNET_OPTION_SETTINGS_CHANGED",
                code: unsafe { GetLastError() },
            });
        }

        unsafe { SetLastError(0) };
        let refresh_ok = unsafe {
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0)
        };
        if refresh_ok == 0 {
            return Err(WinProxyError::WinInetBroadcast {
                option: "INTERNET_OPTION_REFRESH",
                code: unsafe { GetLastError() },
            });
        }

        let wide_param = to_wide("Internet Settings");
        let mut msg_result: usize = 0;
        unsafe { SetLastError(0) };
        let send_rc = unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide_param.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                BROADCAST_TIMEOUT_MS,
                &mut msg_result,
            )
        };
        let broadcast_warning = if send_rc == 0 {
            Some(format!(
                "SendMessageTimeoutW(WM_SETTINGCHANGE) 未完全广播到所有窗口（win32 error {}），WinINET 选项已刷新",
                unsafe { GetLastError() }
            ))
        } else {
            None
        };

        let status = read_hkcu_proxy_status();
        verify_disable_readback(status, true, true, broadcast_warning)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_hkcu_handle_sign_extends_correctly() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(WINDOWS_HKEY_CURRENT_USER_RAW, 0xFFFF_FFFF_8000_0001usize);
    }

    #[test]
    fn reg_utf16_decoder_rejects_odd_bytes_and_decodes_valid_strings() {
        assert!(decode_windows_reg_utf16_bytes(&[b'a', 0, b'b']).is_err());
        let valid: Vec<u8> = "http://127.0.0.1:7890"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode_windows_reg_utf16_bytes(&valid).unwrap(),
            "http://127.0.0.1:7890"
        );
    }

    #[test]
    fn disable_readback_fails_closed_when_still_enabled_or_unknown() {
        let enabled = evaluate_hkcu_proxy_values(Some(1), Some("127.0.0.1:7890"), None);
        assert!(matches!(
            verify_disable_readback(enabled, true, true, None),
            Err(WinProxyError::ReadbackVerificationFailed {
                state: DetectionState::Enabled,
                ..
            })
        ));

        let unknown = WinProxyStatus {
            applicable: true,
            state: DetectionState::Unknown,
            proxy_enable: None,
            proxy_server_set: false,
            auto_config_url_set: false,
            detail: "readback failed".into(),
        };
        assert!(matches!(
            verify_disable_readback(unknown, true, true, None),
            Err(WinProxyError::ReadbackVerificationFailed {
                state: DetectionState::Unknown,
                ..
            })
        ));

        let clean = evaluate_hkcu_proxy_values(Some(0), None, None);
        let ok = verify_disable_readback(clean, true, true, Some("warn".into())).unwrap();
        assert!(ok.ok);
        assert!(ok.registry_write_ok);
        assert!(ok.wininet_refreshed);
        assert!(ok.readback_confirmed);
        assert_eq!(ok.broadcast_warning.as_deref(), Some("warn"));
    }

    #[test]
    fn hkcu_proxy_evaluator_detects_enable_pac_and_clean_states() {
        let enabled_dword = evaluate_hkcu_proxy_values(Some(1), Some("127.0.0.1:7890"), None);
        assert_eq!(enabled_dword.state, DetectionState::Enabled);
        assert!(enabled_dword.proxy_server_set);

        let enabled_pac =
            evaluate_hkcu_proxy_values(Some(0), None, Some("http://127.0.0.1:17890/proxy.pac"));
        assert_eq!(enabled_pac.state, DetectionState::Enabled);
        assert!(enabled_pac.auto_config_url_set);

        let disabled_residual =
            evaluate_hkcu_proxy_values(Some(0), Some("127.0.0.1:7890"), Some("   "));
        assert_eq!(disabled_residual.state, DetectionState::Disabled);
        assert!(disabled_residual.proxy_server_set);
        assert!(!disabled_residual.auto_config_url_set);

        let clean = evaluate_hkcu_proxy_values(None, None, None);
        assert_eq!(clean.state, DetectionState::Disabled);
        assert!(!clean.proxy_server_set);
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_hkcu_read_returns_known_state() {
        let status = inspect_hkcu_system_proxy();
        assert!(status.applicable);
        assert!(matches!(
            status.state,
            DetectionState::Enabled | DetectionState::Disabled
        ));
    }
}
