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
        paths.extend(shell_profile_paths_for_documents_dir(
            &home.join("Documents"),
        ));
    }
    paths
}

/// Build PowerShell profile paths under a Windows `Documents` directory (supports redirected
/// Documents folders via `SHGetKnownFolderPath(FOLDERID_Documents)`, R-09).
#[cfg(windows)]
pub fn shell_profile_paths_for_documents_dir(docs_dir: &Path) -> Vec<PathBuf> {
    vec![
        docs_dir
            .join("PowerShell")
            .join("Microsoft.PowerShell_profile.ps1"),
        docs_dir
            .join("WindowsPowerShell")
            .join("Microsoft.PowerShell_profile.ps1"),
    ]
}

/// Resolve the shell profile paths for the target interactive user (never `/var/root` or
/// Windows `systemprofile` when running as a privileged daemon).
pub fn resolve_default_shell_profile_paths() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(docs) = windows_user::resolve_target_user_documents_dir() {
            return shell_profile_paths_for_documents_dir(&docs);
        }
    }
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

/// Return `(uid, ctime, mtime)` of `/dev/console` on macOS so a fast user switch away and back
/// (or logout + relogin of the SAME UID) changes the console ownership/timestamp stamp (R3-04).
#[cfg(target_os = "macos")]
pub fn resolve_interactive_console_stamp() -> Option<(u32, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/dev/console").ok()?;
    let uid = meta.uid();
    if uid == 0 {
        None
    } else {
        Some((uid, meta.ctime(), meta.mtime()))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn resolve_interactive_console_stamp() -> Option<(u32, i64, i64)> {
    resolve_interactive_console_uid().map(|u| (u, 0, 0))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn resolve_interactive_console_uid() -> Option<u32> {
    None
}

/// Resolve the true OS executable path of a Unix PID (`proc_pidpath` on macOS, `/proc/<pid>/exe`
/// on Linux) rather than trusting mutable argv text (R-10).
#[cfg(target_os = "macos")]
pub fn resolve_unix_pid_executable_path(pid: u32) -> Result<PathBuf, ServiceError> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    if pid == 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "invalid PID 0 for executable lookup".into(),
        ));
    }

    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let path_len = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if path_len <= 0 || (path_len as usize) >= buf.len() {
        return Err(ServiceError::UnauthorizedPeer(format!(
            "proc_pidpath failed for pid {pid}"
        )));
    }

    let path_str = std::str::from_utf8(&buf[..(path_len as usize)])
        .map_err(|_| ServiceError::UnauthorizedPeer("executable path is not valid UTF-8".into()))?;
    Ok(PathBuf::from(path_str))
}

#[cfg(target_os = "linux")]
pub fn resolve_unix_pid_executable_path(pid: u32) -> Result<PathBuf, ServiceError> {
    if pid == 0 {
        return Err(ServiceError::UnauthorizedPeer(
            "invalid PID 0 for executable lookup".into(),
        ));
    }
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|_| ServiceError::UnauthorizedPeer(format!("failed to read /proc/{pid}/exe")))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn resolve_unix_pid_executable_path(_pid: u32) -> Result<PathBuf, ServiceError> {
    Err(ServiceError::UnsupportedOnPlatform(
        "PID executable lookup not supported on this Unix platform".into(),
    ))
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
    is_local_system_sid, resolve_active_console_session_id, resolve_current_process_user_sid,
    resolve_interactive_console_auth_id, resolve_interactive_console_session_snapshot,
    resolve_interactive_console_user_sid, resolve_target_user_home_dir,
};
#[cfg(windows)]
pub(crate) use windows_user::{
    open_active_console_user_token_raw, resolve_current_process_token_owner_sid,
    resolve_process_user_sid_session_and_auth_id_from_handle,
    token_authentication_id_from_token_handle, token_session_id_from_token_handle,
    token_user_sid_from_token_handle,
};

#[cfg(windows)]
mod windows_user {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr;

    use crate::error::ServiceError;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_OWNER_CLASS: u32 = 4;
    const TOKEN_STATISTICS_CLASS: u32 = 10;
    const TOKEN_SESSION_ID_CLASS: u32 = 12;
    const INVALID_SESSION_ID: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct TokenStatistics {
        token_id: Luid,
        authentication_id: Luid,
        expiration_time: i64,
        token_type: u32,
        impersonation_level: u32,
        dynamic_charged: u32,
        dynamic_available: u32,
        group_count: u32,
        privilege_count: u32,
        modified_id: Luid,
    }

    // FOLDERID_Documents = {FDD39AD0-238F-46AF-ADB4-6C85480369C7}
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const FOLDERID_DOCUMENTS: Guid = Guid {
        data1: 0xFDD3_9AD0,
        data2: 0x238F,
        data3: 0x46AF,
        data4: [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
    };

    #[repr(C)]
    #[allow(dead_code)]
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

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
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

    struct CoTaskMemGuard(*mut c_void);
    impl Drop for CoTaskMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(self.0);
                }
            }
        }
    }

    pub fn is_local_system_sid(sid: &str) -> bool {
        sid.eq_ignore_ascii_case("S-1-5-18")
    }

    /// Extract the `TokenUser` SID string from an open Windows access token using a properly
    /// pointer-aligned buffer (`Vec<usize>`) and explicit returned-length check (R-02).
    pub(crate) fn token_user_sid_from_token_handle(token: *mut c_void) -> Option<String> {
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TokenUser>() {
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

    /// Extract the Windows login session ID (`TokenSessionId`) from an open access token (N-04).
    pub(crate) fn token_session_id_from_token_handle(token: *mut c_void) -> Option<u32> {
        let mut session_id: u32 = 0;
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_SESSION_ID_CLASS,
                (&mut session_id as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<u32>() {
            None
        } else {
            Some(session_id)
        }
    }

    /// Extract the 64-bit Windows logon `AuthenticationId` LUID (`TokenStatistics`) from an open
    /// access token — uniquely identifies each interactive logon session even for the same SID/SessionId (R3-04).
    pub(crate) fn token_authentication_id_from_token_handle(token: *mut c_void) -> Option<u64> {
        let mut stats = TokenStatistics::default();
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_STATISTICS_CLASS,
                (&mut stats as *mut TokenStatistics).cast::<c_void>(),
                std::mem::size_of::<TokenStatistics>() as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TokenStatistics>() {
            None
        } else {
            let hi = (stats.authentication_id.high_part as u32) as u64;
            let lo = stats.authentication_id.low_part as u64;
            Some((hi << 32) | lo)
        }
    }

    /// Return the active Windows interactive console session ID (`WTSGetActiveConsoleSessionId`),
    /// or `None` when no interactive session is attached (N-04).
    pub fn resolve_active_console_session_id() -> Option<u32> {
        let id = unsafe { WTSGetActiveConsoleSessionId() };
        if id == INVALID_SESSION_ID {
            None
        } else {
            Some(id)
        }
    }

    /// Open and return a raw token handle for the active interactive console user (caller MUST
    /// close via `CloseHandle`). Used for impersonated profile reads (R3-14).
    pub(crate) fn open_active_console_user_token_raw() -> Option<*mut c_void> {
        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == INVALID_SESSION_ID {
            return None;
        }
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { WTSQueryUserToken(session_id, &mut token) };
        if ok == 0 || token.is_null() {
            None
        } else {
            Some(token)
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
        if end == 0 {
            None
        } else {
            Some(PathBuf::from(OsString::from_wide(&buf[..end])))
        }
    }

    fn known_documents_dir_for_token(token: *mut c_void) -> Option<PathBuf> {
        let mut wide_path: *mut u16 = ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_DOCUMENTS, 0, token, &mut wide_path) };
        if hr < 0 || wide_path.is_null() {
            return None;
        }
        let _guard = CoTaskMemGuard(wide_path.cast::<c_void>());
        let mut len = 0usize;
        unsafe {
            while *wide_path.add(len) != 0 {
                len += 1;
            }
            if len == 0 {
                return None;
            }
            Some(PathBuf::from(OsString::from_wide(
                std::slice::from_raw_parts(wide_path, len),
            )))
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
        token_user_sid_from_token_handle(token)
    }

    /// Return the current process token's default `TokenOwner` SID (e.g. `S-1-5-32-544` for an
    /// elevated administrator process, or the user's own SID for a standard token). Used only
    /// when NOT running as `LocalSystem` so files created by an elevated non-SYSTEM process match
    /// its own default owner SID.
    pub(crate) fn resolve_current_process_token_owner_sid() -> Option<String> {
        #[repr(C)]
        struct TokenOwner {
            owner: *mut c_void,
        }

        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _guard = HandleGuard(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_OWNER_CLASS, ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TokenOwner>() {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; words];
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_OWNER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TokenOwner>() {
            return None;
        }
        let token_owner = unsafe { &*(buf.as_ptr().cast::<TokenOwner>()) };
        let mut wide_sid: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(token_owner.owner, &mut wide_sid) };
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

    /// Atomically query `(session_id, user_sid, authentication_id)` from ONE single
    /// `WTSQueryUserToken` handle so fast user switches can never mix fields from two
    /// different logon sessions (P1-01).
    pub fn resolve_interactive_console_session_snapshot() -> Option<(u32, String, u64)> {
        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == INVALID_SESSION_ID {
            return None;
        }
        let mut raw_token: *mut c_void = ptr::null_mut();
        let ok = unsafe { WTSQueryUserToken(session_id, &mut raw_token) };
        if ok == 0 || raw_token.is_null() {
            return None;
        }
        let token = HandleGuard(raw_token);
        let sid = token_user_sid_from_token_handle(token.0)?;
        if is_local_system_sid(&sid) {
            return None;
        }
        let token_session_id = token_session_id_from_token_handle(token.0)?;
        if token_session_id != session_id {
            return None;
        }
        let auth_id = token_authentication_id_from_token_handle(token.0)?;
        Some((session_id, sid, auth_id))
    }

    pub fn resolve_interactive_console_user_sid() -> Option<String> {
        resolve_interactive_console_session_snapshot().map(|(_, sid, _)| sid)
    }

    pub fn resolve_interactive_console_auth_id() -> Option<u64> {
        resolve_interactive_console_session_snapshot().map(|(_, _, auth_id)| auth_id)
    }

    /// Query user SID, `TokenSessionId`, AND 64-bit `AuthenticationId` from ONE already-open
    /// Windows process handle (R-02, N-04, R3-04).
    pub(crate) fn resolve_process_user_sid_session_and_auth_id_from_handle(
        proc_handle: *mut c_void,
        pid: u32,
    ) -> Result<(String, u32, u64), ServiceError> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(ServiceError::UnauthorizedPeer(format!(
                "OpenProcessToken failed for peer pid {pid}"
            )));
        }
        let _tok_guard = HandleGuard(token);

        let sid = token_user_sid_from_token_handle(token).ok_or_else(|| {
            ServiceError::UnauthorizedPeer(format!("failed extracting user SID for peer pid {pid}"))
        })?;
        let session_id = token_session_id_from_token_handle(token).ok_or_else(|| {
            ServiceError::UnauthorizedPeer(format!(
                "failed extracting login session ID for peer pid {pid}"
            ))
        })?;
        let auth_id = token_authentication_id_from_token_handle(token).ok_or_else(|| {
            ServiceError::UnauthorizedPeer(format!(
                "failed extracting logon AuthenticationId for peer pid {pid}"
            ))
        })?;
        Ok((sid, session_id, auth_id))
    }

    /// Resolve the interactive user's `Documents` folder via `SHGetKnownFolderPath(FOLDERID_Documents)`
    /// so redirected OneDrive / custom Documents profiles are scanned accurately (R-09).
    pub(super) fn resolve_target_user_documents_dir() -> Option<PathBuf> {
        if let Some(console_token) = open_active_console_user_token() {
            if let Some(docs) = known_documents_dir_for_token(console_token.0) {
                return Some(docs);
            }
        }
        // Fail closed when LocalSystem or process SID is unknown (R-02).
        let current_sid = resolve_current_process_user_sid()?;
        if is_local_system_sid(&current_sid) {
            return None;
        }
        known_documents_dir_for_token(ptr::null_mut())
    }

    pub fn resolve_target_user_home_dir() -> Option<PathBuf> {
        if let Some(console_token) = open_active_console_user_token() {
            if let Some(dir) = token_profile_dir(console_token.0) {
                return Some(dir);
            }
        }

        // R-02: Fail closed when running as LocalSystem OR when current process SID cannot be
        // determined; NEVER fall back to ambient `USERPROFILE` in privileged/unknown contexts.
        let current_sid = resolve_current_process_user_sid()?;
        if is_local_system_sid(&current_sid) {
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

        let none_when_no_console = resolve_unix_target_home_with(
            0,
            None,
            |_| Some(PathBuf::from("/var/root")),
            Some(PathBuf::from("/var/root")),
        );
        assert_eq!(none_when_no_console, None);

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

        let chosen = resolve_unix_target_home_with(
            euid.max(1),
            None,
            |_| Some(passwd_home.clone()),
            Some(PathBuf::from("/poisoned/home")),
        );
        assert_eq!(chosen, Some(passwd_home));
    }

    #[test]
    fn r10_unix_pid_executable_path_matches_current_exe() {
        let self_path = resolve_unix_pid_executable_path(std::process::id()).unwrap();
        let expected = std::env::current_exe().unwrap();
        assert_eq!(
            std::fs::canonicalize(&self_path).unwrap(),
            std::fs::canonicalize(&expected).unwrap()
        );
    }
}
