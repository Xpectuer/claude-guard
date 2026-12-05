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
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "path `{}` must not contain `..` components",
            path.display()
        ));
    }
    #[cfg(windows)]
    if path
        .to_string_lossy()
        .split(['\\', '/'])
        .any(|seg| seg == "..")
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
        let cleaned = clean_curdir_components(path);
        if let Some(raw) = cleaned.to_str() {
            if let Some(stripped) = strip_windows_verbatim_prefix(raw) {
                return Ok(PathBuf::from(stripped));
            }
        }
        Ok(cleaned)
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
    let allowed = matches!(
        s.as_ref(),
        "/var/run" | "/lib" | "/lib64" | "/bin" | "/sbin"
    );
    allowed
}

/// Extract stable `(dev, ino)` or Windows volume/file index from an open `File`.
pub fn open_file_identity(file: &File, path_hint: &Path) -> Result<OpenFileIdentity, String> {
    let meta = file.metadata().map_err(|e| {
        format!(
            "metadata failed for `{}`: {}",
            path_hint.display(),
            e.kind()
        )
    })?;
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
        let verified = walk_or_create_dir_windows(&normalized, false)?;
        Ok(verified.final_path)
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
        let verified = walk_or_create_dir_windows(&normalized, true)?;
        Ok(verified.final_path)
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
        let verified_parent = walk_or_create_dir_windows(parent, true)?;
        let leaf_str = leaf.to_str().ok_or_else(|| {
            format!(
                "invalid UTF-16 file name in path `{}`",
                normalized.display()
            )
        })?;

        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        let verified_target = verified_parent.final_path.join(leaf);
        match fs::symlink_metadata(&verified_target) {
            Ok(meta) => {
                use std::os::windows::fs::MetadataExt;
                if meta.file_type().is_symlink()
                    || !meta.is_file()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(format!(
                        "target `{}` exists and is a directory, symlink, or reparse point",
                        verified_target.display()
                    ));
                }
                match fs::OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES)
                    .share_mode(0x7)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&verified_target)
                {
                    Ok(existing_file) => {
                        let existing_info =
                            query_windows_handle_info(&existing_file, &verified_target)?;
                        if (existing_info.dw_file_attributes
                            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                            != 0
                        {
                            return Err(format!(
                                "target `{}` exists and is a directory, symlink, or reparse point",
                                verified_target.display()
                            ));
                        }
                        let _verified_existing = verify_windows_leaf_final_path(
                            &existing_file,
                            &verified_parent.parts,
                            leaf_str,
                        )?;
                        drop(existing_file);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "failed opening existing target `{}` for leaf verification: {}",
                            verified_target.display(),
                            e.kind()
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot inspect target `{}`: {}",
                    verified_target.display(),
                    e.kind()
                ));
            }
        }

        let tmp_name = format!(
            ".tmp.{}.{}.{}",
            leaf_str,
            std::process::id(),
            rand::random::<u32>()
        );
        let tmp_path = verified_parent.final_path.join(&tmp_name);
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
        let tmp_info = query_windows_handle_info(&tmp_file, &tmp_path)?;
        if (tmp_info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            != 0
        {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "staged file `{}` resolved to a Windows reparse point or directory",
                tmp_path.display()
            ));
        }
        if let Err(err) =
            verify_windows_leaf_final_path(&tmp_file, &verified_parent.parts, &tmp_name)
        {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(e) = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all()) {
            drop(tmp_file);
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

        let verified_parent = walk_or_create_dir_windows(parent, false)?;
        let leaf_str = leaf.to_str().ok_or_else(|| {
            format!(
                "invalid UTF-16 file name in path `{}`",
                normalized.display()
            )
        })?;
        let target = verified_parent.final_path.join(leaf);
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
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            != 0
        {
            return Err(format!(
                "refusing to delete directory or Windows reparse point `{}`",
                target.display()
            ));
        }
        let _verified_leaf =
            verify_windows_leaf_final_path(&file, &verified_parent.parts, leaf_str)?;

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
fn unix_dir_open_flags(nofollow: bool) -> libc::c_int {
    // On macOS, `O_SEARCH | O_DIRECTORY` opens a directory descriptor solely for search/traversal
    // (`openat`/`fstatat`/`fstat`), allowing verified traversal through both `0755` and execute-only
    // (`0711`) directories without requesting directory-listing (`O_RDONLY`) capability while still
    // enforcing `O_NOFOLLOW` and `O_DIRECTORY`.
    #[cfg(target_os = "macos")]
    let base = libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "macos"))]
    let base = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

    if nofollow {
        base | libc::O_NOFOLLOW
    } else {
        base
    }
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
    let root_raw = unsafe { libc::open(root_c.as_ptr(), unix_dir_open_flags(true)) };
    if root_raw < 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!("open failed for root directory `/`: {error}"));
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
                    "fstatat failed for ancestor directory `{}`: {err}",
                    cur_path.display()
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
                    unix_dir_open_flags(false),
                )
            };
            if raw < 0 {
                let error = std::io::Error::last_os_error();
                return Err(format!(
                    "openat failed for system alias symlink `{}`: {error}",
                    cur_path.display()
                ));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut target_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut target_st) } != 0 {
                let error = std::io::Error::last_os_error();
                return Err(format!(
                    "fstat failed for system alias symlink target `{}`: {error}",
                    cur_path.display()
                ));
            }
            if target_st.st_uid != 0 || (target_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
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
                    unix_dir_open_flags(true),
                )
            };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "openat with O_NOFOLLOW failed for directory `{}`: {err}",
                    cur_path.display()
                ));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut fd_st) } != 0 {
                let error = std::io::Error::last_os_error();
                return Err(format!(
                    "fstat failed for `{}`: {error}",
                    cur_path.display()
                ));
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
            "fstatat failed for `{}`: {err}",
            full_path.display()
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
            "openat with O_NOFOLLOW failed for `{}`: {err}",
            full_path.display()
        ));
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat failed for `{}`: {e}", full_path.display()))?;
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

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsPathParts {
    root_key: String,
    display_root: String,
    segments: Vec<String>,
}

#[cfg(any(windows, test))]
impl WindowsPathParts {
    fn to_clean_path_string(&self) -> String {
        if self.segments.is_empty() {
            self.display_root.clone()
        } else if self.display_root.ends_with('\\') {
            format!("{}{}", self.display_root, self.segments.join("\\"))
        } else {
            format!("{}\\{}", self.display_root, self.segments.join("\\"))
        }
    }

    fn join_display(&self, child: &str) -> String {
        if self.segments.is_empty() && self.display_root.ends_with('\\') {
            format!("{}{}", self.display_root, child)
        } else {
            format!("{}\\{}", self.to_clean_path_string(), child)
        }
    }
}

#[cfg(any(windows, test))]
fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &[u8]) -> Option<&'a str> {
    debug_assert!(prefix.is_ascii());
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_prefix(raw: &str) -> Option<String> {
    if let Some(rest) = strip_ascii_prefix_ignore_case(raw, br"\\?\UNC\") {
        if !rest.is_empty() && !rest.split(['\\', '/']).any(|seg| seg == "..") {
            return Some(format!(r"\\{rest}"));
        }
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && b[2] == b'\\'
            && !rest.split(['\\', '/']).any(|seg| seg == "..")
        {
            return Some(rest.to_string());
        }
    }
    None
}

#[cfg(any(windows, test))]
fn is_possible_windows_8_3_short_name(seg: &str) -> bool {
    if seg.is_empty() || !seg.is_ascii() {
        return false;
    }
    if seg.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b < 0x20
            || matches!(
                b,
                b'"' | b'/'
                    | b'\\'
                    | b'['
                    | b']'
                    | b':'
                    | b';'
                    | b'='
                    | b','
                    | b'+'
                    | b'*'
                    | b'?'
                    | b'<'
                    | b'>'
                    | b'|'
            )
    }) {
        return false;
    }

    let (stem, ext) = match seg.split_once('.') {
        Some((s, e)) => {
            if e.is_empty() || e.len() > 3 || e.contains('.') {
                return false;
            }
            (s, Some(e))
        }
        None => (seg, None),
    };
    let _ = ext;

    if stem.is_empty() || stem.len() > 8 {
        return false;
    }
    let Some((prefix, digits)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(any(windows, test))]
fn split_windows_segments(
    rest: &str,
    allow_forward_slash: bool,
    reject_curdir: bool,
) -> Result<Vec<String>, String> {
    let mut segments = Vec::new();
    for part in rest.split(|c| c == '\\' || (allow_forward_slash && c == '/')) {
        if part.is_empty() {
            continue;
        }
        if part == ".." || (reject_curdir && part == ".") {
            return Err(format!(
                "Windows path `{rest}` contains forbidden `{part}` segment"
            ));
        }
        if part == "." {
            continue;
        }
        segments.push(part.to_string());
    }
    Ok(segments)
}

#[cfg(any(windows, test))]
fn parse_windows_path_parts(raw: &str) -> Result<WindowsPathParts, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("Windows path cannot be empty or contain NUL".into());
    }

    if let Some(rest) = strip_ascii_prefix_ignore_case(raw, br"\\?\UNC\") {
        let mut iter = rest.split('\\');
        let Some(server) = iter
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        else {
            return Err(format!("malformed Windows UNC verbatim path `{raw}`"));
        };
        let Some(share) = iter
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        else {
            return Err(format!("malformed Windows UNC verbatim path `{raw}`"));
        };
        let mut segments = Vec::new();
        for seg in iter {
            if seg.is_empty() {
                continue;
            }
            if seg == "." || seg == ".." {
                return Err(format!(
                    "Windows path `{raw}` contains forbidden `{seg}` segment"
                ));
            }
            segments.push(seg.to_string());
        }
        return Ok(WindowsPathParts {
            root_key: format!(
                r"\\{}\{}",
                server.to_ascii_lowercase(),
                share.to_ascii_lowercase()
            ),
            display_root: format!(r"\\{server}\{share}"),
            segments,
        });
    }

    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            let drive = b[0] as char;
            let segments = split_windows_segments(&rest[3..], false, true)?;
            return Ok(WindowsPathParts {
                root_key: format!("{}:\\", drive.to_ascii_lowercase()),
                display_root: format!("{}:\\", drive.to_ascii_uppercase()),
                segments,
            });
        }
        return Err(format!("unsupported Windows verbatim path `{raw}`"));
    }

    if raw.starts_with(r"\\.\") || raw.starts_with("//./") {
        return Err(format!("Windows device namespace path `{raw}` is rejected"));
    }

    if let Some(rest) = raw.strip_prefix(r"\\").or_else(|| raw.strip_prefix("//")) {
        let mut iter = rest.split(['\\', '/']);
        let Some(server) = iter
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        else {
            return Err(format!("malformed Windows UNC path `{raw}`"));
        };
        let Some(share) = iter
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        else {
            return Err(format!("malformed Windows UNC path `{raw}`"));
        };
        let tail = iter.collect::<Vec<_>>().join("\\");
        let segments = split_windows_segments(&tail, false, false)?;
        return Ok(WindowsPathParts {
            root_key: format!(
                r"\\{}\{}",
                server.to_ascii_lowercase(),
                share.to_ascii_lowercase()
            ),
            display_root: format!(r"\\{server}\{share}"),
            segments,
        });
    }

    let b = raw.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
        let drive = b[0] as char;
        let segments = split_windows_segments(&raw[3..], true, false)?;
        return Ok(WindowsPathParts {
            root_key: format!("{}:\\", drive.to_ascii_lowercase()),
            display_root: format!("{}:\\", drive.to_ascii_uppercase()),
            segments,
        });
    }

    Err(format!(
        "Windows path `{raw}` must have an anchored drive or UNC root"
    ))
}

#[cfg(any(windows, test))]
fn verify_windows_dir_step_parts(
    prev: &WindowsPathParts,
    expected_seg: &str,
    actual_final_raw: &str,
) -> Result<WindowsPathParts, String> {
    let actual = parse_windows_path_parts(actual_final_raw)?;
    let expected_display = prev.join_display(expected_seg);

    if actual.root_key != prev.root_key || actual.segments.len() != prev.segments.len() + 1 {
        return Err(format!(
            "Windows handle final path `{}` diverged from verified target `{expected_display}`",
            actual.to_clean_path_string()
        ));
    }

    let parent_matches = prev
        .segments
        .iter()
        .zip(actual.segments.iter())
        .all(|(p, a)| p.eq_ignore_ascii_case(a));
    if !parent_matches {
        return Err(format!(
            "Windows handle final path `{}` diverged from verified target `{expected_display}`",
            actual.to_clean_path_string()
        ));
    }

    let actual_seg = actual
        .segments
        .last()
        .expect("verified non-empty child segment");
    if actual_seg.eq_ignore_ascii_case(expected_seg)
        || is_possible_windows_8_3_short_name(expected_seg)
    {
        Ok(actual)
    } else {
        Err(format!(
            "Windows handle final path `{}` diverged from verified target `{expected_display}`",
            actual.to_clean_path_string()
        ))
    }
}

#[cfg(any(windows, test))]
fn verify_windows_leaf_against_parent_parts(
    parent_final: &WindowsPathParts,
    expected_leaf: &str,
    actual_final_raw: &str,
) -> Result<WindowsPathParts, String> {
    if expected_leaf.is_empty()
        || expected_leaf == "."
        || expected_leaf == ".."
        || expected_leaf.contains(['\\', '/'])
    {
        return Err(format!("invalid Windows leaf name `{expected_leaf}`"));
    }

    let actual = parse_windows_path_parts(actual_final_raw)?;
    let expected_display = parent_final.join_display(expected_leaf);

    if actual.root_key != parent_final.root_key
        || actual.segments.len() != parent_final.segments.len() + 1
    {
        return Err(format!(
            "Windows handle final path `{}` diverged from verified target `{expected_display}`",
            actual.to_clean_path_string()
        ));
    }

    let parent_matches = parent_final
        .segments
        .iter()
        .zip(actual.segments.iter())
        .all(|(p, a)| p.eq_ignore_ascii_case(a));
    let leaf_matches = actual
        .segments
        .last()
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(expected_leaf));
    if !parent_matches || !leaf_matches {
        return Err(format!(
            "Windows handle final path `{}` diverged from verified target `{expected_display}`",
            actual.to_clean_path_string()
        ));
    }

    Ok(actual)
}

#[cfg(windows)]
struct VerifiedWindowsDir {
    _pinned: Vec<File>,
    final_path: PathBuf,
    parts: WindowsPathParts,
}

#[cfg(windows)]
fn query_windows_final_path_raw(file: &File, path_hint: &Path) -> Result<String, String> {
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
            path_hint.display()
        ));
    }
    Ok(OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .to_string())
}

#[cfg(windows)]
fn verify_windows_leaf_final_path(
    file: &File,
    parent_parts: &WindowsPathParts,
    expected_leaf: &str,
) -> Result<PathBuf, String> {
    let hint = PathBuf::from(parent_parts.join_display(expected_leaf));
    let actual_raw = query_windows_final_path_raw(file, &hint)?;
    let actual_parts =
        verify_windows_leaf_against_parent_parts(parent_parts, expected_leaf, &actual_raw)?;
    Ok(PathBuf::from(actual_parts.to_clean_path_string()))
}

#[cfg(windows)]
fn walk_or_create_dir_windows(
    dir: &Path,
    create_missing: bool,
) -> Result<VerifiedWindowsDir, String> {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut pinned = Vec::new();
    let mut cur_prefix = PathBuf::new();
    let mut verified_parts: Option<WindowsPathParts> = None;
    let comps: Vec<Component<'_>> = dir.components().collect();
    let total = comps.len();

    for (idx, comp) in comps.into_iter().enumerate() {
        let is_deep = idx + 1 >= total.saturating_sub(1);
        match comp {
            Component::Prefix(p) => cur_prefix.push(p.as_os_str()),
            Component::RootDir => {
                cur_prefix.push(comp.as_os_str());
                verified_parts = Some(parse_windows_path_parts(&cur_prefix.to_string_lossy())?);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "path `{}` must not contain parent traversal",
                    dir.display()
                ));
            }
            Component::Normal(seg) => {
                let prev_parts = verified_parts.as_ref().ok_or_else(|| {
                    format!(
                        "path `{}` must have a root directory before `{}`",
                        dir.display(),
                        seg.to_string_lossy()
                    )
                })?;
                let seg_str = seg.to_str().ok_or_else(|| {
                    format!("invalid UTF-16 path component in `{}`", dir.display())
                })?;
                let candidate = PathBuf::from(prev_parts.to_clean_path_string()).join(seg);
                let handle = match open_windows_dir_handle_nofollow(&candidate, is_deep) {
                    Ok(h) => h,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_missing => {
                        match fs::create_dir(&candidate) {
                            Ok(()) => {}
                            Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                            Err(ce) => {
                                return Err(format!(
                                    "failed creating directory `{}`: {}",
                                    candidate.display(),
                                    ce.kind()
                                ));
                            }
                        }
                        open_windows_dir_handle_nofollow(&candidate, is_deep).map_err(|re| {
                            format!(
                                "failed opening created directory `{}`: {}",
                                candidate.display(),
                                re.kind()
                            )
                        })?
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot open ancestor directory `{}`: {}",
                            candidate.display(),
                            e.kind()
                        ));
                    }
                };
                let info = query_windows_handle_info(&handle, &candidate)?;
                if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "Windows reparse point / junction rejected in directory chain: `{}`",
                        candidate.display()
                    ));
                }
                if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                    return Err(format!(
                        "ancestor `{}` is not a directory",
                        candidate.display()
                    ));
                }
                let actual_final_raw = query_windows_final_path_raw(&handle, &candidate)?;
                let next_parts =
                    verify_windows_dir_step_parts(prev_parts, seg_str, &actual_final_raw)?;
                verified_parts = Some(next_parts);
                pinned.push(handle);
            }
        }
    }

    let final_parts = verified_parts.ok_or_else(|| {
        format!(
            "path `{}` is missing an anchored Windows volume root",
            dir.display()
        )
    })?;
    let final_path = PathBuf::from(final_parts.to_clean_path_string());
    Ok(VerifiedWindowsDir {
        _pinned: pinned,
        final_path,
        parts: final_parts,
    })
}

#[cfg(windows)]
fn open_verified_regular_file_windows(
    full_path: &Path,
    parent: &Path,
    leaf_name: &std::ffi::OsStr,
    _policy: &TrustChainPolicy,
) -> Result<VerifiedOpenFile, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let verified_parent = walk_or_create_dir_windows(parent, false)?;
    let leaf_str = leaf_name
        .to_str()
        .ok_or_else(|| format!("invalid UTF-16 leaf file name in `{}`", full_path.display()))?;
    let verified_target = verified_parent.final_path.join(leaf_name);

    let lmeta = fs::symlink_metadata(&verified_target)
        .map_err(|e| format!("cannot stat `{}`: {}", verified_target.display(), e.kind()))?;
    if lmeta.file_type().is_symlink()
        || !lmeta.is_file()
        || (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(format!(
            "`{}` must be a regular non-reparse file",
            verified_target.display()
        ));
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(0x7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&verified_target)
        .map_err(|e| {
            format!(
                "failed opening `{}`: {}",
                verified_target.display(),
                e.kind()
            )
        })?;
    let identity = open_file_identity(&file, &verified_target)?;
    let verified_leaf_path =
        verify_windows_leaf_final_path(&file, &verified_parent.parts, leaf_str)?;

    Ok(VerifiedOpenFile {
        file,
        identity,
        normalized_path: verified_leaf_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_8_3_short_ancestor_chain_expands_and_verifies_leaf() {
        let root = parse_windows_path_parts(r"C:\").unwrap();
        let step_users = verify_windows_dir_step_parts(&root, "Users", r"\\?\C:\Users").unwrap();
        assert_eq!(step_users.to_clean_path_string(), r"C:\Users");

        // 8.3 short directory name (`RUNNER~1`) expands to `runneradmin` under verified `C:\Users`.
        let step_runner =
            verify_windows_dir_step_parts(&step_users, "RUNNER~1", r"\\?\C:\Users\runneradmin")
                .unwrap();
        assert_eq!(step_runner.to_clean_path_string(), r"C:\Users\runneradmin");

        let step_appdata = verify_windows_dir_step_parts(
            &step_runner,
            "AppData",
            r"\\?\C:\Users\runneradmin\AppData",
        )
        .unwrap();
        let step_local = verify_windows_dir_step_parts(
            &step_appdata,
            "Local",
            r"\\?\C:\Users\runneradmin\AppData\Local",
        )
        .unwrap();
        let step_temp = verify_windows_dir_step_parts(
            &step_local,
            "Temp",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp",
        )
        .unwrap();
        let step_foo = verify_windows_dir_step_parts(
            &step_temp,
            "foo",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo",
        )
        .unwrap();
        assert_eq!(
            step_foo.to_clean_path_string(),
            r"C:\Users\runneradmin\AppData\Local\Temp\foo"
        );

        let leaf_ok = verify_windows_leaf_against_parent_parts(
            &step_foo,
            "personal.yaml",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo\personal.yaml",
        )
        .unwrap();
        assert_eq!(
            leaf_ok.to_clean_path_string(),
            r"C:\Users\runneradmin\AppData\Local\Temp\foo\personal.yaml"
        );

        // Windows case-insensitivity on verified parent and exact leaf name must pass.
        let leaf_case_ok = verify_windows_leaf_against_parent_parts(
            &step_foo,
            "Personal.YAML",
            r"\\?\c:\users\RUNNERADMIN\appdata\local\temp\foo\personal.yaml",
        )
        .unwrap();
        assert_eq!(
            leaf_case_ok.segments.last().map(String::as_str),
            Some("personal.yaml")
        );

        // Other standard 8.3 directory shapes (`PROGRA~1`, `JDOE~1.COR`) also verify cleanly.
        let step_pf =
            verify_windows_dir_step_parts(&root, "PROGRA~1", r"\\?\C:\Program Files").unwrap();
        assert_eq!(step_pf.to_clean_path_string(), r"C:\Program Files");
        let step_domain =
            verify_windows_dir_step_parts(&step_users, "JDOE~1.COR", r"\\?\C:\Users\jdoe.corp")
                .unwrap();
        assert_eq!(step_domain.to_clean_path_string(), r"C:\Users\jdoe.corp");
    }

    #[test]
    fn windows_path_verification_rejects_reparse_redirect_different_leaf_extra_depth_and_8_3_leaf()
    {
        let verified_parent =
            parse_windows_path_parts(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo").unwrap();

        // Cross-directory redirect on leaf handle -> MUST fail with `diverged from verified target`.
        let err_cross_dir = verify_windows_leaf_against_parent_parts(
            &verified_parent,
            "personal.yaml",
            r"\\?\C:\Users\attacker\AppData\Local\Temp\foo\personal.yaml",
        )
        .unwrap_err();
        assert!(err_cross_dir.contains("diverged from verified target"));

        // Different leaf filename (hardlink/rename redirect) -> MUST reject.
        let err_diff_leaf = verify_windows_leaf_against_parent_parts(
            &verified_parent,
            "personal.yaml",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo\evil.yaml",
        )
        .unwrap_err();
        assert!(err_diff_leaf.contains("diverged from verified target"));

        // Extra subdirectory depth -> MUST reject.
        let err_extra_depth = verify_windows_leaf_against_parent_parts(
            &verified_parent,
            "personal.yaml",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo\nested\personal.yaml",
        )
        .unwrap_err();
        assert!(err_extra_depth.contains("diverged from verified target"));

        // Cross-volume redirect -> MUST reject.
        let err_cross_vol = verify_windows_leaf_against_parent_parts(
            &verified_parent,
            "personal.yaml",
            r"\\?\D:\Users\runneradmin\AppData\Local\Temp\foo\personal.yaml",
        )
        .unwrap_err();
        assert!(err_cross_vol.contains("diverged from verified target"));

        // Leaf name itself in 8.3 shape MUST NOT be relaxed to match a different long leaf name.
        let err_leaf_8_3 = verify_windows_leaf_against_parent_parts(
            &verified_parent,
            "PERSON~1.YAM",
            r"\\?\C:\Users\runneradmin\AppData\Local\Temp\foo\personal.yaml",
        )
        .unwrap_err();
        assert!(err_leaf_8_3.contains("diverged from verified target"));

        // Ancestor redirect to extra depth, different volume, or non-8.3 alias MUST reject.
        let users = parse_windows_path_parts(r"\\?\C:\Users").unwrap();
        let err_anc_depth =
            verify_windows_dir_step_parts(&users, "RUNNER~1", r"\\?\C:\Users\attacker\nested")
                .unwrap_err();
        assert!(err_anc_depth.contains("diverged from verified target"));

        let err_anc_vol =
            verify_windows_dir_step_parts(&users, "RUNNER~1", r"\\?\D:\Users\runneradmin")
                .unwrap_err();
        assert!(err_anc_vol.contains("diverged from verified target"));

        let err_non_8_3 =
            verify_windows_dir_step_parts(&users, "victim", r"\\?\C:\Users\attacker").unwrap_err();
        assert!(err_non_8_3.contains("diverged from verified target"));

        let err_trailing_space =
            verify_windows_dir_step_parts(&users, "foo ", r"\\?\C:\Users\foo").unwrap_err();
        assert!(err_trailing_space.contains("diverged from verified target"));
    }

    #[test]
    fn windows_verbatim_and_unc_normalization_rejects_traversal_and_device_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\runneradmin\service.exe").as_deref(),
            Some(r"C:\Users\runneradmin\service.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\filesrv\share\ClaudeGuard").as_deref(),
            Some(r"\\filesrv\share\ClaudeGuard")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\Volume{1234}\ClaudeGuard"),
            None
        );
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\foo\..\bar"), None);

        let unc_parent = parse_windows_path_parts(r"\\filesrv\share\ClaudeGuard").unwrap();
        let unc_leaf = verify_windows_leaf_against_parent_parts(
            &unc_parent,
            "personal.yaml",
            r"\\?\UNC\FILESRV\Share\ClaudeGuard\personal.yaml",
        )
        .unwrap();
        assert_eq!(
            unc_leaf.to_clean_path_string(),
            r"\\FILESRV\Share\ClaudeGuard\personal.yaml"
        );

        assert!(parse_windows_path_parts(r"C:relative\foo").is_err());
        assert!(parse_windows_path_parts(r"\root_relative\foo").is_err());
        assert!(parse_windows_path_parts(r"\\.\pipe\claude-guard").is_err());
        assert!(parse_windows_path_parts(r"\\?\C:\foo\..\bar").is_err());
    }

    #[test]
    fn windows_unicode_paths_do_not_panic_and_handle_supported_vs_unsupported_prefixes() {
        // Byte index 8 falls inside multibyte Chinese character `'户'` in `C:\用户\personal.yaml`.
        let ordinary_cn = r"C:\用户\personal.yaml";
        assert!(!ordinary_cn.is_char_boundary(8));
        assert_eq!(strip_windows_verbatim_prefix(ordinary_cn), None);
        let parsed_cn = parse_windows_path_parts(ordinary_cn).unwrap();
        assert_eq!(parsed_cn.root_key, r"c:\");
        assert_eq!(parsed_cn.segments, vec!["用户", "personal.yaml"]);
        assert_eq!(parsed_cn.to_clean_path_string(), ordinary_cn);

        let verbatim_cn = r"\\?\C:\用户\personal.yaml";
        assert_eq!(
            strip_windows_verbatim_prefix(verbatim_cn).as_deref(),
            Some(ordinary_cn)
        );
        let parsed_verbatim_cn = parse_windows_path_parts(verbatim_cn).unwrap();
        assert_eq!(parsed_verbatim_cn.segments, vec!["用户", "personal.yaml"]);

        let root = parse_windows_path_parts(r"C:\").unwrap();
        let step_cn_dir = verify_windows_dir_step_parts(&root, "用户", r"\\?\C:\用户").unwrap();
        let leaf_cn =
            verify_windows_leaf_against_parent_parts(&step_cn_dir, "personal.yaml", verbatim_cn)
                .unwrap();
        assert_eq!(leaf_cn.to_clean_path_string(), ordinary_cn);

        // UNC verbatim path with multibyte Chinese share name.
        let unc_cn = r"\\?\UNC\server\共享\personal.yaml";
        assert_eq!(
            strip_windows_verbatim_prefix(unc_cn).as_deref(),
            Some(r"\\server\共享\personal.yaml")
        );
        let parsed_unc_cn = parse_windows_path_parts(unc_cn).unwrap();
        assert_eq!(parsed_unc_cn.root_key, r"\\server\共享");
        assert_eq!(parsed_unc_cn.segments, vec!["personal.yaml"]);

        // Unsupported verbatim prefixes (Volume GUID and multibyte non-drive verbatim) must
        // return `None` / `Err` cleanly without panicking on byte offsets.
        let vol_cn = r"\\?\Volume{1234}\用户\file";
        assert_eq!(strip_windows_verbatim_prefix(vol_cn), None);
        let err_vol = parse_windows_path_parts(vol_cn).unwrap_err();
        assert!(
            err_vol.contains("unsupported Windows verbatim path"),
            "unexpected error for Volume GUID verbatim path: {err_vol}"
        );

        let non_drive_cn = r"\\?\用户目录\file";
        assert_eq!(strip_windows_verbatim_prefix(non_drive_cn), None);
        let err_non_drive = parse_windows_path_parts(non_drive_cn).unwrap_err();
        assert!(
            err_non_drive.contains("unsupported Windows verbatim path"),
            "unexpected error for multibyte verbatim path: {err_non_drive}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_write_atomic_enforces_strict_leaf_name_and_handles_existing_target() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        #[link(name = "kernel32")]
        extern "system" {
            fn GetShortPathNameW(
                lpsz_long_path: *const u16,
                lpsz_short_path: *mut u16,
                cch_buffer: u32,
            ) -> u32;
        }

        let dir = tempfile::TempDir::new().unwrap();
        let long_path = dir.path().join("personal.yaml");
        let policy = TrustChainPolicy::current_user_private();

        write_verified_private_file_atomic(&long_path, b"first", &policy).unwrap();
        // Overwriting an existing regular target must verify its leaf handle and succeed.
        write_verified_private_file_atomic(&long_path, b"second", &policy).unwrap();
        assert_eq!(fs::read(&long_path).unwrap(), b"second");

        // If the volume generated an 8.3 short alias for `personal.yaml` (e.g. `PERSON~1.YAM`),
        // atomic replacement via that short leaf alias MUST be rejected with `diverged from verified target`.
        let wide_long: Vec<u16> = long_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut short_buf = vec![0u16; 4096];
        let short_len = unsafe {
            GetShortPathNameW(
                wide_long.as_ptr(),
                short_buf.as_mut_ptr(),
                short_buf.len() as u32,
            )
        };
        if short_len > 0 && (short_len as usize) < short_buf.len() {
            let short_path = PathBuf::from(OsString::from_wide(&short_buf[..short_len as usize]));
            if short_path
                .file_name()
                .is_some_and(|n| !n.to_string_lossy().eq_ignore_ascii_case("personal.yaml"))
            {
                let err = write_verified_private_file_atomic(&short_path, b"hijack", &policy)
                    .unwrap_err();
                assert!(
                    err.contains("diverged from verified target"),
                    "writing via 8.3 short leaf alias must fail strict leaf verification, got: {err}"
                );
                assert_eq!(fs::read(&long_path).unwrap(), b"second");
            }
        }

        let opened = open_verified_regular_file(&long_path, &policy).unwrap();
        drop(opened);
        remove_verified_regular_file(&long_path, &policy).unwrap();
        assert!(!long_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_open_verified_regular_file_supports_0755_and_macos_traverse_only_while_rejecting_writable_or_symlink(
    ) {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let support_dir = dir.path().join("ClaudeGuard");
        let bin_dir = support_dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let token_path = support_dir.join("ipc-handshake.token");
        let service_bin = bin_dir.join("claude-guard-service");
        fs::write(&token_path, "0123456789abcdef0123456789abcdef").unwrap();
        fs::write(&service_bin, b"synthetic-service-binary").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&service_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let my_uid = unsafe { libc::geteuid() };
        let mut policy = TrustChainPolicy::daemon_asset(my_uid, true);
        // Unit test fixtures run under `TempDir` (which lives under sticky `/tmp` / `/private/tmp`).
        policy.allow_sticky_tmp_ancestors = true;

        // 1. Standard 0755 SUPPORT_DIR allows reading both handshake token and bin/claude-guard-service.
        assert!(open_verified_regular_file(&token_path, &policy).is_ok());
        assert!(open_verified_regular_file(&service_bin, &policy).is_ok());

        // 2. macOS O_SEARCH allows traversing execute-only directory (0111 for owner, equivalent to
        //    non-root traversing 0711), while rejecting 0000 (no traverse bit) with permission denied!
        #[cfg(target_os = "macos")]
        {
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o111)).unwrap();
            let res_token = open_verified_regular_file(&token_path, &policy);
            let res_bin = open_verified_regular_file(&service_bin, &policy);
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();
            if let Err(err) = res_token {
                panic!("O_SEARCH must traverse execute-only parent directory for token: {err}");
            }
            if let Err(err) = res_bin {
                panic!(
                    "O_SEARCH must traverse execute-only parent directory for service bin: {err}"
                );
            }

            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let err_no_x = open_verified_regular_file(&token_path, &policy)
                .err()
                .expect("0000 directory without traverse bit must fail");
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                err_no_x.contains(&format!("os error {}", libc::EACCES))
                    && err_no_x.to_ascii_lowercase().contains("permission denied"),
                "expected permission denied for 0000 dir, got: {err_no_x}"
            );
        }

        // 3. Group/world-writable directories (0775 / 0777) MUST still be rejected fail-closed.
        for bad_mode in [0o775, 0o777] {
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = open_verified_regular_file(&token_path, &policy)
                .err()
                .expect("group/world-writable leaf dir must fail");
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                err.contains("insecure group/world write bits") || err.contains("world-writable"),
                "unexpected error for mode {bad_mode:04o}: {err}"
            );
        }

        // 4. Symlink ancestor and symlink leaf MUST still be rejected fail-closed.
        let sym_support = dir.path().join("sym-ClaudeGuard");
        symlink(&support_dir, &sym_support).unwrap();
        let err_sym_dir =
            open_verified_regular_file(&sym_support.join("ipc-handshake.token"), &policy)
                .err()
                .expect("symlink ancestor must fail");
        assert!(err_sym_dir.contains("untrusted symlink"));

        let sym_tok = support_dir.join("sym.token");
        symlink(&token_path, &sym_tok).unwrap();
        let err_sym_leaf = open_verified_regular_file(&sym_tok, &policy)
            .err()
            .expect("symlink leaf must fail");
        assert!(err_sym_leaf.contains("must be a regular file"));

        // Restore writable mode so TempDir cleanup removes read-only 0400 files cleanly.
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
