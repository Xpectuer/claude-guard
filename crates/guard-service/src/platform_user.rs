use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::error::ServiceError;

/// Build standard shell profile paths for a resolved user home directory (SPEC §6.2 #3).
pub fn shell_profile_paths_for_home(home: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(unix)]
    {
        paths.push(home.join(".zshrc"));
        paths.push(home.join(".zprofile"));
        paths.push(home.join(".bashrc"));
        paths.push(home.join(".bash_profile"));
    }
    #[cfg(windows)]
    {
        paths.push(
            home.join("Documents")
                .join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
        paths.push(
            home.join("Documents")
                .join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
    }
    paths
}

/// Resolve the shell profile paths for the target interactive user (never `/var/root` or
/// Windows `systemprofile` when running as a privileged daemon).
pub fn resolve_default_shell_profile_paths() -> Vec<PathBuf> {
    match resolve_target_user_home_dir() {
        Some(home) => shell_profile_paths_for_home(&home),
        None => Vec::new(),
    }
}

/// Pure, testable Unix target-home resolution policy:
/// - When running as root (`euid == 0`), ONLY inspect the interactive console user's home
///   resolved via passwd database (never `/var/root`, never ambient `HOME`).
/// - When running as a non-root user, prefer passwd database lookup for `euid` over `HOME`.
#[cfg(unix)]
pub(crate) fn resolve_unix_target_home_with<F>(
    euid: u32,
    console_uid: Option<u32>,
    lookup_home_by_uid: F,
    env_home_fallback: Option<PathBuf>,
) -> Option<PathBuf>
where
    F: Fn(u32) -> Option<PathBuf>,
{
    if euid == 0 {
        let uid = console_uid.filter(|&u| u != 0)?;
        let home = lookup_home_by_uid(uid)?;
        if is_privileged_system_home(&home) {
            return None;
        }
        return Some(home);
    }

    lookup_home_by_uid(euid).or(env_home_fallback)
}

#[cfg(unix)]
fn is_privileged_system_home(path: &Path) -> bool {
    path == Path::new("/var/root") || path == Path::new("/root") || path == Path::new("/")
}

#[cfg(unix)]
pub fn current_euid() -> u32 {
    // SAFETY: POSIX `geteuid` has no preconditions.
    unsafe { libc::geteuid() }
}

/// Resolve the active interactive GUI console user's UID on macOS.
///
/// Uses `/dev/console` ownership (`st_uid`), which macOS maintains as the active Aqua/GUI
/// console user's UID (and `0` / root when at the login window with no active interactive user).
#[cfg(target_os = "macos")]
pub fn resolve_interactive_console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/dev/console").ok()?;
    let uid = meta.uid();
    if uid == 0 {
        None
    } else {
        Some(uid)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn resolve_interactive_console_uid() -> Option<u32> {
    None
}

/// Look up a Unix user's home directory from the system passwd database via thread-safe `getpwuid_r`,
/// completely independent of the `HOME` environment variable.
#[cfg(unix)]
pub fn resolve_unix_home_dir_for_uid(uid: u32) -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::ptr;

    let mut buf_len = 4096usize;
    while buf_len <= 65536 {
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::passwd = ptr::null_mut();

        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == libc::ERANGE {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }

        let pwd_ref = unsafe { &*result };
        if pwd_ref.pw_dir.is_null() {
            return None;
        }
        let dir_cstr = unsafe { CStr::from_ptr(pwd_ref.pw_dir) };
        let dir_str = dir_cstr.to_str().ok()?;
        if dir_str.is_empty() {
            return None;
        }
        return Some(PathBuf::from(dir_str));
    }
    None
}

/// Resolve a Unix group name to its numeric GID via thread-safe `getgrnam_r`.
#[cfg(unix)]
pub fn resolve_unix_group_gid(group_name: &str) -> Result<u32, ServiceError> {
    use std::ffi::CString;
    use std::ptr;

    let trimmed = group_name.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::InvalidParams(
            "unix_socket_group must be non-empty when specified".into(),
        ));
    }
    let cname = CString::new(trimmed).map_err(|_| {
        ServiceError::InvalidParams("unix_socket_group contains interior NUL byte".into())
    })?;

    let mut buf_len = 4096usize;
    while buf_len <= 65536 {
        let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::group = ptr::null_mut();

        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == libc::ERANGE {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return Err(ServiceError::SecurityBoundary {
                path: PathBuf::from(trimmed),
                reason: format!("unknown Unix group `{trimmed}`"),
            });
        }

        let grp_ref = unsafe { &*result };
        return Ok(grp_ref.gr_gid);
    }

    Err(ServiceError::Internal(
        "failed resolving Unix group (buffer limit exceeded)".into(),
    ))
}

/// Resolve the home directory of the target interactive desktop user.
#[cfg(unix)]
pub fn resolve_target_user_home_dir() -> Option<PathBuf> {
    let euid = current_euid();
    let console_uid = if euid == 0 {
        resolve_interactive_console_uid()
    } else {
        None
    };
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_unix_target_home_with(euid, console_uid, resolve_unix_home_dir_for_uid, env_home)
}

#[cfg(windows)]
pub use windows_user::{
    is_local_system_sid, resolve_current_process_user_sid, resolve_interactive_console_user_sid,
    resolve_process_user_sid, resolve_target_user_home_dir,
};

#[cfg(windows)]
mod windows_user {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::ptr;

    use crate::error::ServiceError;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn WTSGetActiveConsoleSessionId() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    }

    #[link(name = "userenv")]
    extern "system" {
        fn GetUserProfileDirectoryW(
            h_token: *mut c_void,
            lp_profile_dir: *mut u16,
            lpcch_size: *mut u32,
        ) -> i32;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub fn is_local_system_sid(sid: &str) -> bool {
        sid.eq_ignore_ascii_case("S-1-5-18")
    }

    fn token_user_sid(token: *mut c_void) -> Option<String> {
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return None;
        }
        let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut wide_sid: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut wide_sid) };
        if ok == 0 || wide_sid.is_null() {
            return None;
        }
        let _sid_guard = LocalMemGuard(wide_sid.cast::<c_void>());
        let mut len = 0usize;
        unsafe {
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    fn token_profile_dir(token: *mut c_void) -> Option<PathBuf> {
        let mut size: u32 = 0;
        unsafe {
            GetUserProfileDirectoryW(token, ptr::null_mut(), &mut size);
        }
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u16; size as usize];
        let ok = unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut size) };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let dir = String::from_utf16_lossy(&buf[..end]);
        if dir.is_empty() {
            None
        } else {
            Some(PathBuf::from(dir))
        }
    }

    fn open_active_console_user_token() -> Option<HandleGuard> {
        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == INVALID_SESSION_ID {
            return None;
        }
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { WTSQueryUserToken(session_id, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        Some(HandleGuard(token))
    }

    pub fn resolve_current_process_user_sid() -> Option<String> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _guard = HandleGuard(token);
        token_user_sid(token)
    }

    pub fn resolve_interactive_console_user_sid() -> Option<String> {
        let token = open_active_console_user_token()?;
        let sid = token_user_sid(token.0)?;
        if is_local_system_sid(&sid) {
            None
        } else {
            Some(sid)
        }
    }

    pub fn resolve_process_user_sid(pid: u32) -> Result<String, ServiceError> {
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return Err(ServiceError::UnauthorizedPeer(format!(
                "OpenProcess failed while querying user SID for peer pid {pid}"
            )));
        }
        let _proc_guard = HandleGuard(proc_handle);

        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(ServiceError::UnauthorizedPeer(format!(
                "OpenProcessToken failed for peer pid {pid}"
            )));
        }
        let _tok_guard = HandleGuard(token);

        token_user_sid(token).ok_or_else(|| {
            ServiceError::UnauthorizedPeer(format!("failed extracting user SID for peer pid {pid}"))
        })
    }

    pub fn resolve_target_user_home_dir() -> Option<PathBuf> {
        if let Some(console_token) = open_active_console_user_token() {
            if let Some(dir) = token_profile_dir(console_token.0) {
                return Some(dir);
            }
        }

        // Non-LocalSystem dev/test fallback: never use systemprofile.
        let current_sid = resolve_current_process_user_sid();
        if current_sid
            .as_deref()
            .is_some_and(is_local_system_sid)
        {
            return None;
        }

        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .filter(|p| {
                !p.to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("systemprofile")
            })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn root_context_resolves_console_user_home_and_never_var_root() {
        let resolved = resolve_unix_target_home_with(
            0,
            Some(501),
            |uid| {
                if uid == 501 {
                    Some(PathBuf::from("/Users/alice"))
                } else {
                    Some(PathBuf::from("/var/root"))
                }
            },
            Some(PathBuf::from("/var/root")),
        );
        assert_eq!(resolved, Some(PathBuf::from("/Users/alice")));

        // No logged-in console user -> None (never falls back to /var/root!).
        let none_when_no_console = resolve_unix_target_home_with(
            0,
            None,
            |_| Some(PathBuf::from("/var/root")),
            Some(PathBuf::from("/var/root")),
        );
        assert_eq!(none_when_no_console, None);

        // Console uid 0 (loginwindow) -> None.
        let none_when_root_console = resolve_unix_target_home_with(
            0,
            Some(0),
            |_| Some(PathBuf::from("/var/root")),
            Some(PathBuf::from("/var/root")),
        );
        assert_eq!(none_when_root_console, None);
    }

    #[test]
    fn non_root_passwd_home_lookup_does_not_rely_on_home_env() {
        let euid = current_euid();
        let passwd_home = resolve_unix_home_dir_for_uid(euid)
            .expect("getpwuid_r should resolve current user home directory");
        assert!(passwd_home.is_absolute());
        assert!(passwd_home.is_dir());

        // Even if env fallback is poisoned to /nonexistent, passwd lookup takes precedence.
        let chosen = resolve_unix_target_home_with(
            euid.max(1),
            None,
            |_| Some(passwd_home.clone()),
            Some(PathBuf::from("/poisoned/home")),
        );
        assert_eq!(chosen, Some(passwd_home));
    }
}
