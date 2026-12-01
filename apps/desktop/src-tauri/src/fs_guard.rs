//! Handle-bound, symlink/reparse-free filesystem trust helpers shared across
//! `ipc_client`, `chrome_launcher`, and `user_storage`.
//!
//! Avoids TOCTOU races caused by `fs::canonicalize` followed by path-based
//! reopen, protects against FIFO blocking on Unix (`O_NONBLOCK`), and verifies
//! the entire existing ancestor directory chain from filesystem root down to the
//! leaf target.

use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

/// Platform-specific stable file identity extracted from an already-open handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFileIdentity {
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(windows)]
    pub volume_serial: u32,
    #[cfg(windows)]
    pub file_index_high: u32,
    #[cfg(windows)]
    pub file_index_low: u32,
}

/// Verified regular file opened without following symlinks/reparse points along
/// either the target or any ancestor component.
pub struct VerifiedOpenFile {
    pub file: File,
    pub identity: OpenFileIdentity,
    pub normalized_path: PathBuf,
}

/// Policy controlling ancestor and leaf ownership/permission verification.
#[derive(Debug, Clone)]
pub struct TrustChainPolicy {
    /// Expected owner UIDs for leaf directory and leaf file on Unix.
    #[cfg(unix)]
    pub allowed_uids: Vec<u32>,
    /// Allowed owner UIDs on ancestor directories above leaf on Unix.
    #[cfg(unix)]
    pub allowed_ancestor_uids: Vec<u32>,
    /// Strictly reject group/world writable bits on the leaf parent directory & leaf file.
    pub enforce_leaf_permissions: bool,
    /// Require strict private file mode (`(mode & 0o077) == 0`) on leaf regular files.
    pub require_private_leaf_file: bool,
    /// Allow sticky root-owned temp dirs (`/tmp`, `/var/tmp`, `/private/tmp`) as ancestors.
    pub allow_sticky_tmp_ancestors: bool,
}

impl TrustChainPolicy {
    /// Strict policy for root-owned daemon binaries and daemon handshake assets.
    pub fn daemon_asset(#[allow(unused_variables)] expected_uid: u32, enforce_perms: bool) -> Self {
        #[cfg(unix)]
        let (allowed_uids, allowed_ancestor_uids) = {
            let mut uids = vec![0];
            if expected_uid != 0 {
                uids.push(expected_uid);
            }
            if enforce_perms {
                (uids.clone(), uids)
            } else {
                let current_uid = unsafe { libc::geteuid() };
                if !uids.contains(&current_uid) {
                    uids.push(current_uid);
                }
                (uids.clone(), uids)
            }
        };
        Self {
            #[cfg(unix)]
            allowed_uids,
            #[cfg(unix)]
            allowed_ancestor_uids,
            enforce_leaf_permissions: enforce_perms,
            require_private_leaf_file: false,
            allow_sticky_tmp_ancestors: !enforce_perms,
        }
    }

    /// Strict policy for interactive user-owned local files (`personal.yaml`, isolated Chrome profile).
    pub fn current_user_private() -> Self {
        #[cfg(unix)]
        let (allowed_uids, allowed_ancestor_uids) = {
            let uid = unsafe { libc::geteuid() };
            let leaf = if uid == 0 { vec![0] } else { vec![uid] };
            let anc = if uid == 0 { vec![0] } else { vec![0, uid] };
            (leaf, anc)
        };
        Self {
            #[cfg(unix)]
            allowed_uids,
            #[cfg(unix)]
            allowed_ancestor_uids,
            enforce_leaf_permissions: true,
            require_private_leaf_file: false,
            allow_sticky_tmp_ancestors: true,
        }
    }
}

/// Normalize a path across allowed immutable OS symlinks on Unix without invoking
/// arbitrary `fs::canonicalize` over untrusted directories.
pub fn normalize_os_alias_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("path `{}` must be absolute", path.display()));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "path `{}` must not contain `..` components",
            path.display()
        ));
    }

    #[cfg(target_os = "macos")]
    {
        // Only strip/canonicalize well-known root OS aliases when the OS symlink itself
        // is verified root-owned; never canonicalize user subdirectories.
        let raw = path.to_path_buf();
        for (alias, canonical_prefix) in [
            ("/var", "/private/var"),
            ("/tmp", "/private/tmp"),
            ("/etc", "/private/etc"),
        ] {
            let alias_path = Path::new(alias);
            if let Ok(rest) = raw.strip_prefix(alias_path) {
                if is_verified_root_os_symlink(alias_path) {
                    let mut out = PathBuf::from(canonical_prefix);
                    if !rest.as_os_str().is_empty() {
                        out.push(rest);
                    }
                    return Ok(out);
                }
            }
        }
        Ok(clean_curdir_components(path))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let raw = path.to_path_buf();
        if let Ok(rest) = raw.strip_prefix(Path::new("/var/run")) {
            if is_verified_root_os_symlink(Path::new("/var/run")) {
                let mut out = PathBuf::from("/run");
                if !rest.as_os_str().is_empty() {
                    out.push(rest);
                }
                return Ok(out);
            }
        }
        Ok(clean_curdir_components(path))
    }

    #[cfg(windows)]
    {
        Ok(clean_curdir_components(path))
    }
}

fn clean_curdir_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    out
}

#[cfg(unix)]
fn is_verified_root_os_symlink(alias_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::symlink_metadata(alias_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() || meta.uid() != 0 {
        return false;
    }
    let Ok(target_meta) = fs::metadata(alias_path) else {
        return false;
    };
    target_meta.is_dir() && target_meta.uid() == 0
}

#[cfg(unix)]
fn is_allowed_unix_system_symlink_path(cur: &Path, lstat: &libc::stat) -> bool {
    if lstat.st_uid != 0 {
        return false;
    }
    let s = cur.to_string_lossy();
    #[cfg(target_os = "macos")]
    let allowed = matches!(s.as_ref(), "/var" | "/tmp" | "/etc");
    #[cfg(not(target_os = "macos"))]
    let allowed = matches!(s.as_ref(), "/var/run" | "/lib" | "/lib64" | "/bin" | "/sbin");
    allowed
}

/// Extract stable `(dev, ino)` or Windows volume/file index from an open `File`.
pub fn open_file_identity(file: &File, path_hint: &Path) -> Result<OpenFileIdentity, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("metadata failed for `{}`: {}", path_hint.display(), e.kind()))?;
    if !meta.is_file() {
        return Err(format!(
            "opened handle `{}` is not a regular file",
            path_hint.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(OpenFileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    #[cfg(windows)]
    {
        let info = query_windows_handle_info(file, path_hint)?;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(format!(
                "file `{}` is a Windows reparse point or directory",
                path_hint.display()
            ));
        }
        Ok(OpenFileIdentity {
            volume_serial: info.dw_volume_serial_number,
            file_index_high: info.n_file_index_high,
            file_index_low: info.n_file_index_low,
        })
    }
}

/// Open an existing regular file strictly after verifying every ancestor directory
/// without following untrusted symlinks/reparse points, and using `O_NOFOLLOW | O_NONBLOCK`
/// (Unix) or `FILE_FLAG_OPEN_REPARSE_POINT` (Windows).
pub fn open_verified_regular_file(
    path: &Path,
    policy: &TrustChainPolicy,
) -> Result<VerifiedOpenFile, String> {
    let normalized = normalize_os_alias_path(path)?;
    let parent = normalized
        .parent()
        .ok_or_else(|| format!("path `{}` has no parent directory", normalized.display()))?;
    let file_name = normalized
        .file_name()
        .ok_or_else(|| format!("path `{}` has no leaf file name", normalized.display()))?;

    #[cfg(unix)]
    {
        open_verified_regular_file_unix(&normalized, parent, file_name, policy)
    }

    #[cfg(windows)]
    {
        open_verified_regular_file_windows(&normalized, parent, file_name, policy)
    }
}

/// Verify an existing directory chain (every existing component from root to `dir` must
/// be a trusted non-symlink/non-reparse directory matching ownership/permission policy).
pub fn verify_existing_dir_chain(
    dir: &Path,
    #[allow(unused_variables)] policy: &TrustChainPolicy,
) -> Result<PathBuf, String> {
    let normalized = normalize_os_alias_path(dir)?;
    #[cfg(unix)]
    {
        let _dir_fd = walk_or_create_dir_unix(&normalized, policy, false)?;
        Ok(normalized)
    }
    #[cfg(windows)]
    {
        walk_or_create_dir_windows(&normalized, false)?;
        Ok(normalized)
    }
}

/// Verify the existing ancestor chain and securely create any missing directory
/// components up to `dir` without following symlinks or Windows reparse points.
pub fn ensure_verified_dir_chain(
    dir: &Path,
    #[allow(unused_variables)] policy: &TrustChainPolicy,
) -> Result<PathBuf, String> {
    let normalized = normalize_os_alias_path(dir)?;
    #[cfg(unix)]
    {
        let _dir_fd = walk_or_create_dir_unix(&normalized, policy, true)?;
        Ok(normalized)
    }
    #[cfg(windows)]
    {
        walk_or_create_dir_windows(&normalized, true)?;
        Ok(normalized)
    }
}

/// Atomically write `bytes` to `target_path` inside an anchored, symlink-verified parent
/// directory (creating the parent directory chain safely if needed).
pub fn write_verified_private_file_atomic(
    target_path: &Path,
    bytes: &[u8],
    #[allow(unused_variables)] policy: &TrustChainPolicy,
) -> Result<PathBuf, String> {
    let normalized = normalize_os_alias_path(target_path)?;
    let parent = normalized
        .parent()
        .ok_or_else(|| format!("path `{}` has no parent directory", normalized.display()))?;
    let leaf = normalized
        .file_name()
        .ok_or_else(|| format!("path `{}` has no file name", normalized.display()))?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let dir_fd = walk_or_create_dir_unix(parent, policy, true)?;
        let leaf_c = CString::new(leaf.as_bytes())
            .map_err(|_| format!("invalid NUL byte in file name `{}`", normalized.display()))?;

        // Reject if an untrusted symlink, FIFO, or directory already sits at the leaf path.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let lstat_rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if lstat_rc == 0 {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype != libc::S_IFREG {
                return Err(format!(
                    "target `{}` exists and is not a regular file (symlink/FIFO/dir rejected)",
                    normalized.display()
                ));
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(format!(
                    "fstatat failed for `{}`: {}",
                    normalized.display(),
                    err.kind()
                ));
            }
        }

        let tmp_name = format!(
            ".tmp.{}.{}.{}",
            leaf.to_string_lossy(),
            std::process::id(),
            rand::random::<u32>()
        );
        let tmp_c = CString::new(tmp_name.as_bytes())
            .map_err(|_| "invalid NUL byte in temp filename".to_string())?;
        let tmp_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if tmp_raw < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "failed creating staged file in `{}`: {}",
                parent.display(),
                err.kind()
            ));
        }
        let mut tmp_file = File::from(unsafe { OwnedFd::from_raw_fd(tmp_raw) });
        if let Err(e) = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all()) {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
            }
            return Err(format!(
                "failed writing staged file `{}`: {}",
                normalized.display(),
                e.kind()
            ));
        }
        drop(tmp_file);

        let rename_rc = unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
            )
        };
        if rename_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0);
            }
            return Err(format!(
                "failed persisting file `{}`: {}",
                normalized.display(),
                err.kind()
            ));
        }
        Ok(normalized)
    }

    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        let _pinned_ancestors = walk_or_create_dir_windows(parent, true)?;

        let mut verified_target = parent.to_path_buf();
        verified_target.push(leaf);
        if let Ok(meta) = fs::symlink_metadata(&verified_target) {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!(
                    "target `{}` exists and is a directory, symlink, or reparse point",
                    verified_target.display()
                ));
            }
        }

        let tmp_path = parent.join(format!(
            ".tmp.{}.{}.{}",
            leaf.to_string_lossy(),
            std::process::id(),
            rand::random::<u32>()
        ));
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let mut tmp_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed creating staged file `{}`: {}",
                    tmp_path.display(),
                    e.kind()
                )
            })?;
        verify_windows_final_path_matches(&tmp_file, &tmp_path)?;
        if let Err(e) = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed writing staged file `{}`: {}",
                verified_target.display(),
                e.kind()
            ));
        }
        drop(tmp_file);
        if let Err(e) = fs::rename(&tmp_path, &verified_target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed renaming staged file `{}`: {}",
                verified_target.display(),
                e.kind()
            ));
        }
        Ok(verified_target)
    }
}

/// Remove `target_path` strictly via a verified parent directory handle and handle/lstat
/// regular-file checks (Unix `unlinkat`, Windows `SetFileInformationByHandle` while holding
/// pinned non-reparse ancestor handles). Returns `Ok(())` cleanly if missing.
pub fn remove_verified_regular_file(
    target_path: &Path,
    #[allow(unused_variables)] policy: &TrustChainPolicy,
) -> Result<(), String> {
    let normalized = normalize_os_alias_path(target_path)?;
    let parent = normalized
        .parent()
        .ok_or_else(|| format!("path `{}` has no parent directory", normalized.display()))?;
    let leaf = normalized
        .file_name()
        .ok_or_else(|| format!("path `{}` has no file name", normalized.display()))?;

    // Check any deepest existing ancestor first so absent parent doesn't bypass symlink checks.
    let mut anc_opt: Option<&Path> = Some(parent);
    while let Some(cur) = anc_opt {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                verify_existing_dir_chain(cur, policy)?;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                anc_opt = cur.parent();
            }
            Err(e) => {
                return Err(format!(
                    "cannot inspect ancestor `{}`: {}",
                    cur.display(),
                    e.kind()
                ));
            }
        }
    }

    if fs::symlink_metadata(parent).is_err() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let dir_fd = walk_or_create_dir_unix(parent, policy, false)?;
        let leaf_c = CString::new(leaf.as_bytes())
            .map_err(|_| format!("invalid NUL byte in file name `{}`", normalized.display()))?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                leaf_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(format!(
                "fstatat failed for `{}`: {}",
                normalized.display(),
                err.kind()
            ));
        }

        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!(
                "refusing to unlink non-regular file `{}` (symlink/FIFO/socket/dir rejected)",
                normalized.display()
            ));
        }
        if policy.enforce_leaf_permissions {
            let owner_ok = if policy.allowed_uids.is_empty() {
                st.st_uid == 0 || st.st_uid == unsafe { libc::geteuid() }
            } else {
                policy.allowed_uids.contains(&st.st_uid)
            };
            if !owner_ok || (st.st_mode & 0o022) != 0 {
                return Err(format!(
                    "refusing to unlink untrusted file `{}`",
                    normalized.display()
                ));
            }
        }

        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), 0) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(format!(
                "unlinkat failed for `{}`: {}",
                normalized.display(),
                err.kind()
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;

        const DELETE_ACCESS: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_DISPOSITION_INFO_CLASS: u32 = 4;

        #[repr(C)]
        struct FileDispositionInfo {
            delete_file: u8,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn SetFileInformationByHandle(
                h_file: *mut c_void,
                file_information_class: u32,
                lp_file_information: *const c_void,
                dw_buffer_size: u32,
            ) -> i32;
        }

        let _pinned_ancestors = walk_or_create_dir_windows(parent, false)?;
        let target = parent.join(leaf);
        let file = match fs::OpenOptions::new()
            .access_mode(DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&target)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "failed opening `{}` for deletion: {}",
                    target.display(),
                    e.kind()
                ));
            }
        };

        let info = query_windows_handle_info(&file, &target)?;
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        {
            return Err(format!(
                "refusing to delete directory or Windows reparse point `{}`",
                target.display()
            ));
        }
        verify_windows_final_path_matches(&file, &target)?;

        let disp = FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_DISPOSITION_INFO_CLASS,
                (&disp as *const FileDispositionInfo).cast::<c_void>(),
                std::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "SetFileInformationByHandle delete failed for `{}`",
                target.display()
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn check_unix_dir_stat(
    cur_path: &Path,
    st: &libc::stat,
    is_leaf_dir: bool,
    policy: &TrustChainPolicy,
) -> Result<(), String> {
    let mode = st.st_mode & 0o7777;
    let uid = st.st_uid;

    let owner_ok = if is_leaf_dir && policy.enforce_leaf_permissions {
        policy.allowed_uids.contains(&uid)
    } else {
        policy.allowed_ancestor_uids.contains(&uid)
    };
    if !owner_ok {
        return Err(format!(
            "directory `{}` owner uid {uid} is untrusted",
            cur_path.display()
        ));
    }

    let is_sticky = (mode & 0o1000) != 0;
    let is_sticky_tmp = policy.allow_sticky_tmp_ancestors
        && uid == 0
        && is_sticky
        && !is_leaf_dir
        && matches!(
            cur_path.to_string_lossy().as_ref(),
            "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp"
        );

    if !is_sticky_tmp && (mode & 0o002) != 0 {
        return Err(format!(
            "directory `{}` is world-writable without sticky isolation ({mode:04o})",
            cur_path.display()
        ));
    }

    // Standard macOS `/Applications` has `0775 root:admin`; enforce strict `0o022` on the
    // leaf application/service directory itself (and any directory created under user/root control).
    if is_leaf_dir && policy.enforce_leaf_permissions && (mode & 0o022) != 0 {
        return Err(format!(
            "directory `{}` has insecure group/world write bits ({mode:04o})",
            cur_path.display()
        ));
    }
    if !is_sticky_tmp && (mode & 0o020) != 0 {
        // Reject group-writable non-root-owned ancestors (only root-owned OS system dirs like `/Applications` may have gid=80).
        if uid != 0 {
            return Err(format!(
                "non-root directory `{}` is group-writable ({mode:04o})",
                cur_path.display()
            ));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn walk_or_create_dir_unix(
    dir: &Path,
    policy: &TrustChainPolicy,
    create_missing: bool,
) -> Result<std::os::fd::OwnedFd, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let components: Vec<&std::ffi::OsStr> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();

    let root_c = CString::new("/").unwrap();
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err("failed opening root directory `/`".into());
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
    let mut cur_path = PathBuf::from("/");

    let total = components.len();
    for (idx, comp) in components.into_iter().enumerate() {
        let is_leaf_dir = idx + 1 == total;
        cur_path.push(comp);
        let comp_c = CString::new(comp.as_bytes()).map_err(|_| {
            format!(
                "invalid NUL byte in path component `{}`",
                cur_path.display()
            )
        })?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                cur_fd.as_raw_fd(),
                comp_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) && create_missing {
                let mk_rc = unsafe {
                    libc::mkdirat(cur_fd.as_raw_fd(), comp_c.as_ptr(), 0o700 as libc::mode_t)
                };
                if mk_rc != 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(format!(
                            "failed creating directory `{}`: {}",
                            cur_path.display(),
                            mk_err.kind()
                        ));
                    }
                }
                let retry = unsafe {
                    libc::fstatat(
                        cur_fd.as_raw_fd(),
                        comp_c.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if retry != 0 {
                    return Err(format!(
                        "fstatat failed after mkdirat `{}`",
                        cur_path.display()
                    ));
                }
            } else {
                return Err(format!(
                    "cannot access ancestor directory `{}`: {}",
                    cur_path.display(),
                    err.kind()
                ));
            }
        }

        let ftype = st.st_mode & libc::S_IFMT;
        let next_fd = if ftype == libc::S_IFLNK {
            if !is_allowed_unix_system_symlink_path(&cur_path, &st) {
                return Err(format!(
                    "untrusted symlink detected in directory chain: `{}`",
                    cur_path.display()
                ));
            }
            let raw = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    comp_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(format!(
                    "failed traversing system alias symlink `{}`",
                    cur_path.display()
                ));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut target_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut target_st) } != 0
                || target_st.st_uid != 0
                || (target_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            {
                return Err(format!(
                    "system alias symlink target `{}` is not a root-owned directory",
                    cur_path.display()
                ));
            }
            fd
        } else if ftype == libc::S_IFDIR {
            check_unix_dir_stat(&cur_path, &st, is_leaf_dir, policy)?;
            let raw = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    comp_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "failed opening directory `{}` without following symlinks: {}",
                    cur_path.display(),
                    err.kind()
                ));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut fd_st) } != 0 {
                return Err(format!("fstat failed for `{}`", cur_path.display()));
            }
            if fd_st.st_dev != st.st_dev || fd_st.st_ino != st.st_ino {
                return Err(format!(
                    "directory swap race detected at `{}`",
                    cur_path.display()
                ));
            }
            fd
        } else {
            return Err(format!(
                "ancestor `{}` is not a directory",
                cur_path.display()
            ));
        };

        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

#[cfg(unix)]
fn open_verified_regular_file_unix(
    full_path: &Path,
    parent: &Path,
    leaf_name: &std::ffi::OsStr,
    policy: &TrustChainPolicy,
) -> Result<VerifiedOpenFile, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir_fd = walk_or_create_dir_unix(parent, policy, false)?;
    let leaf_c = CString::new(leaf_name.as_bytes())
        .map_err(|_| format!("invalid NUL byte in path `{}`", full_path.display()))?;

    let mut lstat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            &mut lstat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "cannot stat `{}`: {}",
            full_path.display(),
            err.kind()
        ));
    }
    if (lstat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "`{}` must be a regular file (symlinks, FIFOs, sockets, and directories are rejected)",
            full_path.display()
        ));
    }

    // O_NOFOLLOW + O_NONBLOCK ensures a concurrently swapped FIFO never blocks this process.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "failed opening `{}` safely: {}",
            full_path.display(),
            err.kind()
        ));
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat failed for `{}`: {}", full_path.display(), e.kind()))?;
    if !meta.is_file() {
        return Err(format!(
            "`{}` resolved to non-regular file handle (possible FIFO swap)",
            full_path.display()
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    if meta.dev() != (lstat.st_dev as u64) || meta.ino() != (lstat.st_ino as u64) {
        return Err(format!(
            "file swap race detected while opening `{}`",
            full_path.display()
        ));
    }

    let uid = meta.uid();
    let mode = meta.permissions().mode() & 0o7777;
    if policy.enforce_leaf_permissions {
        let owner_ok = if policy.allowed_uids.is_empty() {
            uid == 0 || uid == unsafe { libc::geteuid() }
        } else {
            policy.allowed_uids.contains(&uid)
        };
        if !owner_ok {
            return Err(format!(
                "file `{}` owner uid {uid} is untrusted",
                full_path.display()
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(format!(
                "file `{}` has insecure group/world write bits ({mode:04o})",
                full_path.display()
            ));
        }
        if policy.require_private_leaf_file && (mode & 0o077) != 0 {
            return Err(format!(
                "private file `{}` must not allow group/other access ({mode:04o})",
                full_path.display()
            ));
        }
    }

    Ok(VerifiedOpenFile {
        identity: OpenFileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        file,
        normalized_path: full_path.to_path_buf(),
    })
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct WindowsFileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct WindowsByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: WindowsFileTime,
    ft_last_access_time: WindowsFileTime,
    ft_last_write_time: WindowsFileTime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

#[cfg(windows)]
fn query_windows_handle_info(
    file: &File,
    path_hint: &Path,
) -> Result<WindowsByHandleFileInformation, String> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut WindowsByHandleFileInformation,
        ) -> i32;
    }

    let mut info = WindowsByHandleFileInformation::default();
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandle failed for `{}`",
            path_hint.display()
        ));
    }
    Ok(info)
}

#[cfg(windows)]
fn open_windows_dir_handle_nofollow(dir: &Path, lock_delete: bool) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // Omit FILE_SHARE_DELETE on pinned leaf/workspace ancestors while held open.
    let share = if lock_delete { 0x3 } else { 0x7 };

    fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
}

#[cfg(windows)]
fn verify_windows_final_path_matches(file: &File, expected_path: &Path) -> Result<(), String> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFinalPathNameByHandleW(
            h_file: *mut c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
    }

    let mut buf = vec![0u16; 4096];
    let len = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
    };
    if len == 0 || (len as usize) >= buf.len() {
        return Err(format!(
            "GetFinalPathNameByHandleW failed for `{}`",
            expected_path.display()
        ));
    }
    let final_raw = OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .to_string();
    let final_clean = final_raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| final_raw.strip_prefix(r"\\?\").map(|s| s.to_string()))
        .unwrap_or(final_raw);

    let norm = |s: &str| {
        s.trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let expected_str = expected_path.to_string_lossy().to_string();
    if norm(&final_clean) != norm(&expected_str) {
        return Err(format!(
            "Windows handle final path `{final_clean}` diverged from verified target `{expected_str}`"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn walk_or_create_dir_windows(dir: &Path, create_missing: bool) -> Result<Vec<File>, String> {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut pinned = Vec::new();
    let mut cur = PathBuf::new();
    let comps: Vec<Component<'_>> = dir.components().collect();
    let total = comps.len();

    for (idx, comp) in comps.into_iter().enumerate() {
        let is_deep = idx + 1 >= total.saturating_sub(1);
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "path `{}` must not contain parent traversal",
                    dir.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                let handle = match open_windows_dir_handle_nofollow(&cur, is_deep) {
                    Ok(h) => h,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_missing => {
                        fs::create_dir(&cur).map_err(|ce| {
                            format!(
                                "failed creating directory `{}`: {}",
                                cur.display(),
                                ce.kind()
                            )
                        })?;
                        open_windows_dir_handle_nofollow(&cur, is_deep).map_err(|re| {
                            format!(
                                "failed opening created directory `{}`: {}",
                                cur.display(),
                                re.kind()
                            )
                        })?
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot open ancestor directory `{}`: {}",
                            cur.display(),
                            e.kind()
                        ));
                    }
                };
                let info = query_windows_handle_info(&handle, &cur)?;
                if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "Windows reparse point / junction rejected in directory chain: `{}`",
                        cur.display()
                    ));
                }
                if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                    return Err(format!(
                        "ancestor `{}` is not a directory",
                        cur.display()
                    ));
                }
                pinned.push(handle);
            }
        }
    }
    Ok(pinned)
}

#[cfg(windows)]
fn open_verified_regular_file_windows(
    full_path: &Path,
    parent: &Path,
    _leaf_name: &std::ffi::OsStr,
    _policy: &TrustChainPolicy,
) -> Result<VerifiedOpenFile, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let _pinned_ancestors = walk_or_create_dir_windows(parent, false)?;

    let lmeta = fs::symlink_metadata(full_path).map_err(|e| {
        format!(
            "cannot stat `{}`: {}",
            full_path.display(),
            e.kind()
        )
    })?;
    if lmeta.file_type().is_symlink()
        || !lmeta.is_file()
        || (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(format!(
            "`{}` must be a regular non-reparse file",
            full_path.display()
        ));
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(0x7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(full_path)
        .map_err(|e| {
            format!(
                "failed opening `{}`: {}",
                full_path.display(),
                e.kind()
            )
        })?;
    verify_windows_final_path_matches(&file, full_path)?;
    let identity = open_file_identity(&file, full_path)?;

    Ok(VerifiedOpenFile {
        file,
        identity,
        normalized_path: full_path.to_path_buf(),
    })
}
