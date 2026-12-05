use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::CompileError;

/// Access-control policy for protected files created or opened by `claude-guard` (N-02, N-03, N-05).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProtectedFileAclPolicy {
    /// Service-only secrets (`runtime.yaml`, persisted `.teamkey`):
    /// - Unix: mode `0600`, owned by `euid` or `root`, ZERO macOS extended ACL entries.
    /// - Windows: protected DACL (`D:P`) granting access ONLY to `SYSTEM`, `Administrators`
    ///   (and current non-SYSTEM dev/test user SID).
    #[default]
    ServiceOnly,
    /// Cross-privilege read-only delivery (e.g., IPC handshake token file for desktop UI, N-03):
    /// - Unix (root): if `unix_uid` is set -> owner `unix_uid:0`, mode `0400`; else if `unix_gid`
    ///   is set -> owner `0:unix_gid`, mode `0640`; non-root dev/test -> `0600` owned by `euid`.
    ///   ZERO world bits, ZERO group write bits, ZERO macOS extended ACL entries.
    /// - Windows: `SYSTEM`/`Administrators` Full Control (`FA`) + optional interactive console
    ///   user SID **read-only** (`0x00120089` = `FILE_GENERIC_READ`), NEVER write, NEVER `AU`.
    ReadableByPrincipal {
        unix_uid: Option<u32>,
        unix_gid: Option<u32>,
        windows_readonly_sid: Option<String>,
    },
}

/// Fail-closed classification of Windows DACL ACE types (N-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsAceDecision {
    /// Standard `ACCESS_ALLOWED_ACE_TYPE` (0): inspect access mask & trustee SID.
    InspectAllowMask,
    /// Standard `ACCESS_DENIED_ACE_TYPE` (1): only restricts access, safe to permit.
    PermitDenyEntry,
    /// Any other ACE type (callback allow, object allow, compound, audit, or unknown):
    /// reject fail-closed rather than silently ignoring potential grant semantics!
    RejectUnsupported(u8),
}

/// Classify a Windows `ACE_HEADER.AceType` fail-closed (N-05).
pub fn classify_windows_ace_type(ace_type: u8) -> WindowsAceDecision {
    match ace_type {
        0 => WindowsAceDecision::InspectAllowMask, // ACCESS_ALLOWED_ACE_TYPE
        1 => WindowsAceDecision::PermitDenyEntry,  // ACCESS_DENIED_ACE_TYPE
        other => WindowsAceDecision::RejectUnsupported(other),
    }
}

/// Windows read-only file access mask (`FILE_GENERIC_READ` = `0x00120089`):
/// `READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE`.
/// Explicitly excludes ALL write, append, delete, `WRITE_DAC`, and `WRITE_OWNER` bits.
pub const WINDOWS_FILE_READONLY_ACCESS_MASK_HEX: &str = "0x00120089";

/// Build a protected Windows SDDL string (`D:P` — inheritance disabled) for protected directories
/// or files, with optional read-only interactive user SID grant for cross-privilege handshake token
/// delivery (N-02, N-03).
pub fn build_windows_protected_file_sddl(
    is_dir: bool,
    current_sid: Option<&str>,
    readonly_sid: Option<&str>,
) -> String {
    let flags = if is_dir { "OICI" } else { "" };
    let mut sddl = format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");

    // In non-SYSTEM dev/test runs, include current user SID so tests can manage TempDir files.
    if let Some(cur) = current_sid {
        let trimmed = cur.trim();
        if is_valid_windows_sid_literal(trimmed)
            && !trimmed.eq_ignore_ascii_case("S-1-5-18")
            && !trimmed.eq_ignore_ascii_case("S-1-5-32-544")
        {
            sddl.push_str(&format!("(A;{flags};FA;;;{trimmed})"));
        }
    }

    // Optional read-only grant to the active interactive console user SID (NEVER on directories,
    // NEVER write, NEVER `AU`).
    if !is_dir {
        if let Some(ro) = readonly_sid {
            let trimmed = ro.trim();
            let already_full = current_sid
                .map(|c| c.trim().eq_ignore_ascii_case(trimmed))
                .unwrap_or(false);
            if is_valid_windows_sid_literal(trimmed)
                && !already_full
                && !trimmed.eq_ignore_ascii_case("S-1-5-18")
                && !trimmed.eq_ignore_ascii_case("S-1-5-32-544")
            {
                sddl.push_str(&format!(
                    "(A;;{WINDOWS_FILE_READONLY_ACCESS_MASK_HEX};;;{trimmed})"
                ));
            }
        }
    }

    sddl
}

fn is_valid_windows_sid_literal(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() >= 6
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// Verify the ENTIRE existing ancestor directory chain from filesystem root down to `dir`
/// (R-03, R-08, N-05):
/// - Rejects relative paths, `..` traversal components, and any untrusted symlink/reparse point.
/// - Unix: walks `/` component by component; permits ONLY explicit macOS root-owned OS top-level
///   symlinks (`/var`, `/tmp`, `/etc`, `/var/run`); requires every existing ancestor and target
///   directory to be owned by `root` (0) or `euid` and have no group/world write bits (narrow
///   non-root test exception for sticky `/tmp`); on macOS rejects ANY extended ACL entry on the
///   leaf protected directory and any `ACL_EXTENDED_ALLOW` entry on ancestors.
/// - Windows: walks every existing ancestor rejecting reparse points, verifying owner SID and
///   DACL ACEs fail-closed (rejecting any non-standard/callback/object ACE type).
pub fn verify_protected_dir_chain(dir: &Path, label: &str) -> Result<(), CompileError> {
    if !dir.is_absolute() {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} path must be absolute"),
        });
    }

    for comp in dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} path must not contain `..` parent traversal"),
            });
        }
    }

    #[cfg(unix)]
    {
        verify_unix_dir_chain(dir, label)
    }

    #[cfg(windows)]
    {
        windows_trust::verify_windows_dir_chain(dir, label)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = label;
        Ok(())
    }
}

/// Standard service `data_dir` leaf directory names permitted for runtime state & permission hardening.
pub const ALLOWED_PRODUCT_DATA_DIR_NAMES: &[&str] = &["data", "claude-guard-data"];

/// Standard service state / handshake-token parent directory leaf names permitted for service hardening
/// (never generic `state` or `data` names that third-party services also use).
pub const ALLOWED_PRODUCT_STATE_DIR_NAMES: &[&str] = &["ClaudeGuard", "claude-guard"];

/// Product boundary marker written inside verified Claude Guard state roots by official installers
/// and service bootstrap (`ServiceOnly` ACL/owner; never forgeable by unprivileged local users).
pub const PRODUCT_ROOT_MARKER_FILENAME: &str = ".claude-guard-product-root";

/// Exact content stored inside `PRODUCT_ROOT_MARKER_FILENAME`.
pub const PRODUCT_ROOT_MARKER_CONTENT: &[u8] = b"claude-guard-product-root-v1\n";

/// Critical product filenames reserved by Claude Guard that must NEVER be used as an IPC
/// handshake token target.
pub const RESERVED_SERVICE_ROOT_FILENAMES: &[&str] = &[
    PRODUCT_ROOT_MARKER_FILENAME,
    "teamkey.bin",
    "runtime.yaml",
    "mihomo.state.json",
    "assets-manifest.json",
    "managed-network-state.json",
    #[cfg(unix)]
    ".app-cleanup-tx",
    "claude-guard-service",
    "claude-guard-service.exe",
    "mihomo",
    "mihomo.exe",
    "geoip.metadb",
    "geosite.dat",
];

/// Validate that a proposed leaf filename does not contain Windows trailing dot/space alias
/// suffixes, NTFS alternate data stream syntax (`:`), or collide (case-insensitively) with any
/// reserved Claude Guard internal filename (`RESERVED_SERVICE_ROOT_FILENAMES`).
pub(super) fn check_safe_leaf_filename(
    file_name: &str,
    full_path: &Path,
    label: &str,
) -> Result<(), CompileError> {
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(CompileError::SecurityBoundary {
            path: full_path.to_path_buf(),
            reason: format!("{label} filename `{file_name}` is not a valid regular filename"),
        });
    }
    if file_name.ends_with(['.', ' ']) {
        return Err(CompileError::SecurityBoundary {
            path: full_path.to_path_buf(),
            reason: format!(
                "{label} filename `{file_name}` must not end with trailing dots or spaces (Win32 alias risk)"
            ),
        });
    }
    if file_name.contains(':') {
        return Err(CompileError::SecurityBoundary {
            path: full_path.to_path_buf(),
            reason: format!(
                "{label} filename `{file_name}` must not contain `:` (NTFS stream syntax)"
            ),
        });
    }
    let normalized_leaf = file_name.trim_end_matches(['.', ' ']);
    if RESERVED_SERVICE_ROOT_FILENAMES
        .iter()
        .any(|reserved| normalized_leaf.eq_ignore_ascii_case(reserved))
    {
        return Err(CompileError::SecurityBoundary {
            path: full_path.to_path_buf(),
            reason: format!(
                "{label} filename `{file_name}` is reserved for Claude Guard internal files"
            ),
        });
    }
    Ok(())
}

/// Validate that a proposed IPC handshake token file path is absolute, clean, and does not
/// collide with `.claude-guard-product-root`, `teamkey.bin`, or other reserved product filenames
/// (including Windows trailing dot/space alias forms).
pub fn validate_handshake_token_file_path(token_path: &Path) -> Result<(), CompileError> {
    let norm = normalize_lexical_abs_path(token_path, "IPC handshake token path")?;
    let Some(file_name) = norm.file_name().and_then(|n| n.to_str()) else {
        return Err(CompileError::SecurityBoundary {
            path: token_path.to_path_buf(),
            reason: "IPC handshake token path must name a valid regular file".into(),
        });
    };
    check_safe_leaf_filename(file_name, token_path, "IPC handshake token path")
}

/// Role of a dedicated Claude Guard product directory validated prior to creation or ACL mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductDirRole {
    /// Outer Claude Guard state directory (`ClaudeGuard` / `claude-guard`), holding
    /// `ipc-handshake.token`, `teamkey.bin`, `.claude-guard-product-root`, and `bin/`.
    StateRoot,
    /// Private runtime data directory (`data` / `claude-guard-data`), `0700` ServiceOnly.
    DataDir,
}

/// Unix existing directory modes permitted on product directories prior to ACL alignment (never `0555`,
/// never group/world writable `0o022`, never setuid/setgid/sticky `0o7000`).
#[cfg(unix)]
pub const ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES: &[u32] = &[0o700, 0o711, 0o750, 0o755];

/// Normalize an absolute path lexically (`CurDir` removed, `ParentDir` rejected).
fn normalize_lexical_abs_path(path: &Path, label: &str) -> Result<PathBuf, CompileError> {
    if !path.is_absolute() {
        return Err(CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("{label} path must be absolute"),
        });
    }

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label} path must not contain `..` parent traversal"),
                });
            }
        }
    }
    Ok(out)
}

/// Canonicalize the deepest existing ancestor of `path` and re-append any not-yet-created components.
fn resolve_existing_prefix_and_tail(path: &Path, label: &str) -> Result<PathBuf, CompileError> {
    let norm = normalize_lexical_abs_path(path, label)?;
    let mut cur: &Path = &norm;
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                let mut resolved = fs::canonicalize(cur).map_err(|source| CompileError::Io {
                    path: cur.to_path_buf(),
                    source,
                })?;
                for part in missing_tail.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Ok(norm);
                };
                missing_tail.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    return Ok(norm);
                };
                cur = parent;
            }
            Err(source) => {
                return Err(CompileError::Io {
                    path: cur.to_path_buf(),
                    source,
                });
            }
        }
    }
}

#[cfg(unix)]
fn check_unix_host_system_dir_candidate(
    candidate: &Path,
    original: &Path,
    label: &str,
) -> Result<(), CompileError> {
    let parts: Vec<&str> = candidate
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect();

    if parts.len() < 3 {
        return Err(CompileError::SecurityBoundary {
            path: original.to_path_buf(),
            reason: format!(
                "{label} must target a dedicated product subdirectory (shallow or root host path rejected)"
            ),
        });
    }

    let effective: &[&str] = if parts.first().copied() == Some("private") && parts.len() > 1 {
        &parts[1..]
    } else {
        &parts
    };

    let forbidden_prefix = matches!(
        effective.first().copied(),
        Some("bin" | "sbin" | "usr" | "etc" | "System" | "run")
    ) || matches!(
        effective.get(..2),
        Some(["Library", "LaunchDaemons" | "LaunchAgents"]) | Some(["var", "run" | "db"])
    );
    let forbidden_exact = matches!(
        effective,
        ["var", "tmp"] | ["tmp"] | ["var"] | ["var", "folders"]
    ) || matches!(parts.as_slice(), ["Library", "Preferences" | "Caches"]);

    if forbidden_prefix || forbidden_exact {
        return Err(CompileError::SecurityBoundary {
            path: original.to_path_buf(),
            reason: format!(
                "{label} points to or inside a host OS system directory; refusing directory target"
            ),
        });
    }

    Ok(())
}

/// Reject host OS system or shallow root-level directories so directory ACL/mode enforcement
/// can never alter `/etc`, `/tmp`, `/var/run`, `/Library/Application Support`, or arbitrary host trees.
pub fn reject_host_system_dir_target(dir: &Path, label: &str) -> Result<(), CompileError> {
    let norm = normalize_lexical_abs_path(dir, label)?;
    let resolved = resolve_existing_prefix_and_tail(&norm, label)?;

    #[cfg(unix)]
    {
        check_unix_host_system_dir_candidate(&norm, dir, label)?;
        check_unix_host_system_dir_candidate(&resolved, dir, label)?;
    }

    #[cfg(windows)]
    {
        for candidate in [&norm, &resolved] {
            let parts: Vec<String> = candidate
                .components()
                .filter_map(|c| match c {
                    Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
                    _ => None,
                })
                .collect();
            if parts.len() < 2 {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!(
                        "{label} must target a dedicated product subdirectory (shallow or root host path rejected)"
                    ),
                });
            }
            let first = parts[0].as_str();
            let second = parts.get(1).map(|s| s.as_str());
            if matches!(
                first,
                "windows" | "program files" | "program files (x86)" | "system32" | "syswow64"
            ) || (first == "programdata" && second == Some("microsoft"))
            {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!(
                        "{label} points to or inside a host Windows system directory; refusing directory target"
                    ),
                });
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (&norm, &resolved);
    }

    Ok(())
}

fn leaf_matches_allowed_names(
    dir: &Path,
    allowed_leaf_names: &[&str],
    label: &str,
) -> Result<(), CompileError> {
    let leaf =
        dir.file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} has no valid UTF-8 leaf directory name"),
            })?;
    let leaf_ok = if cfg!(windows) {
        allowed_leaf_names
            .iter()
            .any(|allowed| leaf.eq_ignore_ascii_case(allowed))
    } else {
        allowed_leaf_names.contains(&leaf)
    };
    if !leaf_ok {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!(
                "{label} leaf directory {leaf:?} is not a dedicated Claude Guard product directory name (expected one of: {})",
                allowed_leaf_names.join(", ")
            ),
        });
    }
    Ok(())
}

#[cfg(unix)]
fn unix_same_inode(a: &Path, b: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(ma), Ok(mb)) => Some(ma.dev() == mb.dev() && ma.ino() == mb.ino()),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn macos_path_is_case_sensitive(resolved: &Path) -> Option<bool> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let mut cur: Option<&Path> = Some(resolved);
    let existing_dir = loop {
        let cand = cur?;
        match fs::symlink_metadata(cand) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => break cand,
            // If an existing path component is a regular file (e.g. `teamkey.bin` or `DATA`),
            // query the volume's case-sensitivity on its parent directory rather than returning None.
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                cur = cand.parent();
            }
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur = cand.parent();
            }
            Err(_) => return None,
        }
    };

    let c_path = CString::new(existing_dir.as_os_str().as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd` is a newly opened owned directory descriptor.
    let dir_file = unsafe { File::from_raw_fd(raw_fd) };
    match unsafe { libc::fpathconf(dir_file.as_raw_fd(), libc::_PC_CASE_SENSITIVE) } {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

fn host_prefix_is_case_sensitive(existing_prefix: &Path) -> Option<bool> {
    #[cfg(windows)]
    {
        let _ = existing_prefix;
        Some(false)
    }
    #[cfg(target_os = "macos")]
    {
        macos_path_is_case_sensitive(existing_prefix)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = existing_prefix;
        Some(true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = existing_prefix;
        None
    }
}

#[derive(Debug, Clone)]
struct ResolvedPathParts {
    resolved: PathBuf,
    existing_len: usize,
}

fn resolve_existing_prefix_and_tail_parts(norm: &Path) -> Result<ResolvedPathParts, CompileError> {
    let mut cur: &Path = norm;
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                let mut resolved = fs::canonicalize(cur).map_err(|source| CompileError::Io {
                    path: cur.to_path_buf(),
                    source,
                })?;
                let existing_len = resolved.components().count();
                for part in missing_tail.iter().rev() {
                    resolved.push(part);
                }
                return Ok(ResolvedPathParts {
                    resolved,
                    existing_len,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Ok(ResolvedPathParts {
                        resolved: norm.to_path_buf(),
                        existing_len: 0,
                    });
                };
                missing_tail.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    return Ok(ResolvedPathParts {
                        resolved: norm.to_path_buf(),
                        existing_len: 0,
                    });
                };
                cur = parent;
            }
            Err(source) => {
                return Err(CompileError::Io {
                    path: cur.to_path_buf(),
                    source,
                });
            }
        }
    }
}

fn build_path_prefix(path: &Path, take_count: usize) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components().take(take_count) {
        out.push(comp.as_os_str());
    }
    out
}

fn component_eq_under_case(
    ca: Component<'_>,
    cb: Component<'_>,
    case_sensitive: Option<bool>,
    fold_when_unknown: bool,
) -> bool {
    match (ca, cb) {
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            let sa = pa.as_os_str().to_string_lossy().to_lowercase();
            let sb = pb.as_os_str().to_string_lossy().to_lowercase();
            sa.strip_prefix(r"\\?\").unwrap_or(&sa) == sb.strip_prefix(r"\\?\").unwrap_or(&sb)
        }
        (Component::RootDir, Component::RootDir) => true,
        (Component::CurDir, Component::CurDir) => true,
        (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(na), Component::Normal(nb)) => {
            let ignore_case = match case_sensitive {
                Some(false) => true,
                Some(true) => false,
                None => fold_when_unknown,
            };
            if ignore_case {
                na.to_string_lossy().to_lowercase() == nb.to_string_lossy().to_lowercase()
            } else {
                na == nb
            }
        }
        _ => false,
    }
}

#[cfg(any(windows, test))]
fn path_starts_with_case_policy(
    candidate: &Path,
    dir: &Path,
    case_sensitive: Option<bool>,
    fold_when_unknown: bool,
) -> bool {
    let ignore_case = match case_sensitive {
        Some(false) => true,
        Some(true) => false,
        None => fold_when_unknown,
    };
    if !ignore_case {
        return candidate.starts_with(dir);
    }
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    let dir_comps: Vec<Component<'_>> = dir.components().collect();
    if cand_comps.len() < dir_comps.len() {
        return false;
    }
    cand_comps
        .iter()
        .zip(dir_comps.iter())
        .all(|(&ca, &cb)| component_eq_under_case(ca, cb, case_sensitive, fold_when_unknown))
}

#[cfg(windows)]
fn paths_equal_under_case_policy(a: &Path, b: &Path, case_sensitive: Option<bool>) -> bool {
    path_starts_with_case_policy(a, b, case_sensitive, false)
        && path_starts_with_case_policy(b, a, case_sensitive, false)
}

/// Compare two resolved paths geometrically:
/// 1) Shared existing prefix MUST match by OS inode `(dev, ino)` on Unix (never folded even if
///    another mount/side is case-insensitive, preventing distinct mount points from aliasing).
/// 2) Only the remaining missing tail past the matched existing prefix is compared using the
///    case-sensitivity property of that shared existing prefix directory.
///    Callers checking exclusion/collision set `fold_when_unknown = true` (fail-closed); callers
///    checking affirmative identity set `fold_when_unknown = false` (never alias unknown case).
fn resolved_paths_overlap_prefix_with_probe<F>(
    candidate: &ResolvedPathParts,
    dir: &ResolvedPathParts,
    fold_when_unknown: bool,
    case_probe: &mut F,
) -> bool
where
    F: FnMut(&Path) -> Option<bool>,
{
    let cand_comps: Vec<Component<'_>> = candidate.resolved.components().collect();
    let dir_comps: Vec<Component<'_>> = dir.resolved.components().collect();
    if cand_comps.len() < dir_comps.len() {
        return false;
    }
    let k = dir_comps.len();
    let common_existing_len = candidate.existing_len.min(dir.existing_len).min(k);

    if common_existing_len > 0 {
        let cand_existing = build_path_prefix(&candidate.resolved, common_existing_len);
        #[cfg(unix)]
        {
            let dir_existing = build_path_prefix(&dir.resolved, common_existing_len);
            if !matches!(unix_same_inode(&cand_existing, &dir_existing), Some(true)) {
                return false;
            }
        }
        #[cfg(not(unix))]
        if !cand_comps[..common_existing_len]
            .iter()
            .zip(dir_comps[..common_existing_len].iter())
            .all(|(&ca, &cb)| component_eq_under_case(ca, cb, Some(false), false))
        {
            return false;
        }
        if common_existing_len == k {
            return true;
        }
        let tail_case = case_probe(&cand_existing);
        return cand_comps[common_existing_len..k]
            .iter()
            .zip(dir_comps[common_existing_len..k].iter())
            .all(|(&ca, &cb)| component_eq_under_case(ca, cb, tail_case, fold_when_unknown));
    }

    let tail_case = case_probe(&candidate.resolved);
    cand_comps[..k]
        .iter()
        .zip(dir_comps[..k].iter())
        .all(|(&ca, &cb)| component_eq_under_case(ca, cb, tail_case, fold_when_unknown))
}

fn ensure_no_non_ascii_missing_tail(
    parts: &ResolvedPathParts,
    original: &Path,
    label: &str,
) -> Result<(), CompileError> {
    let comps: Vec<Component<'_>> = parts.resolved.components().collect();
    let tail_start = parts.existing_len.min(comps.len());
    for comp in &comps[tail_start..] {
        if let Component::Normal(seg) = comp {
            let Some(s) = seg.to_str() else {
                return Err(CompileError::SecurityBoundary {
                    path: original.to_path_buf(),
                    reason: format!(
                        "{label} contains non-UTF-8 not-yet-created segment on APFS; refusing unverified path before write"
                    ),
                });
            };
            if !s.is_ascii() {
                return Err(CompileError::SecurityBoundary {
                    path: original.to_path_buf(),
                    reason: format!(
                        "{label} contains non-ASCII not-yet-created segment `{s}` with APFS Unicode NFC/NFD normalization risk; create canonical ASCII parent path before writing"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn same_directory_target(a: &Path, b: &Path, label: &str) -> Result<bool, CompileError> {
    let mut probe = host_prefix_is_case_sensitive;
    same_directory_target_with_probe(a, b, label, &mut probe)
}

fn same_directory_target_with_probe<F>(
    a: &Path,
    b: &Path,
    label: &str,
    case_probe: &mut F,
) -> Result<bool, CompileError>
where
    F: FnMut(&Path) -> Option<bool>,
{
    let norm_a = normalize_lexical_abs_path(a, label)?;
    let norm_b = normalize_lexical_abs_path(b, label)?;
    let parts_a = resolve_existing_prefix_and_tail_parts(&norm_a)?;
    let parts_b = resolve_existing_prefix_and_tail_parts(&norm_b)?;

    let comps_a: Vec<Component<'_>> = parts_a.resolved.components().collect();
    let comps_b: Vec<Component<'_>> = parts_b.resolved.components().collect();
    if comps_a.len() != comps_b.len() {
        return Ok(false);
    }

    #[cfg(target_os = "macos")]
    {
        let start_a = parts_a.existing_len.min(comps_a.len());
        let start_b = parts_b.existing_len.min(comps_b.len());
        if comps_a[start_a..] != comps_b[start_b..]
            && (ensure_no_non_ascii_missing_tail(&parts_a, a, label).is_err()
                || ensure_no_non_ascii_missing_tail(&parts_b, b, label).is_err())
        {
            return Err(CompileError::SecurityBoundary {
                path: a.to_path_buf(),
                reason: format!(
                    "{label} contains distinct non-ASCII missing segments with APFS Unicode NFC/NFD ambiguity"
                ),
            });
        }
    }

    Ok(
        resolved_paths_overlap_prefix_with_probe(&parts_a, &parts_b, false, case_probe)
            && resolved_paths_overlap_prefix_with_probe(&parts_b, &parts_a, false, case_probe),
    )
}

fn is_official_os_product_state_root(dir: &Path) -> bool {
    let Ok(norm) = normalize_lexical_abs_path(dir, "official product root check") else {
        return false;
    };
    let resolved = resolve_existing_prefix_and_tail(&norm, "official product root check")
        .unwrap_or_else(|_| norm.clone());

    #[cfg(target_os = "macos")]
    {
        let official = Path::new("/Library/Application Support/ClaudeGuard");
        norm == official || resolved == official
    }
    #[cfg(target_os = "linux")]
    {
        let official = Path::new("/var/lib/claude-guard");
        norm == official || resolved == official
    }
    #[cfg(windows)]
    {
        let mut candidates = vec![PathBuf::from(r"C:\ProgramData\ClaudeGuard")];
        if let Some(pd) = std::env::var_os("ProgramData") {
            candidates.push(PathBuf::from(pd).join("ClaudeGuard"));
        }
        candidates
            .into_iter()
            .any(|official| paths_equal_under_case_policy(&resolved, &official, Some(false)))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = resolved;
        false
    }
}

const BUILTIN_DEV_ADMIN_PUBKEY_B64: &str = "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=";
const PINNED_GEOIP_METADB_SHA256: &str =
    "4fdca2eb5c8a8f90734b606ec37e83fd4a08076a9cd2e29f9ac26a9f99078527";
const PINNED_GEOSITE_DAT_SHA256: &str =
    "65252ad08ae26b88b95e49b5fdf3f0dde7ff096eb39406372c8d8149cccf62e2";

fn expected_mihomo_sha256_candidates() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34",
            "47e7907accf265c611d7a16ff1e922b25c080bb18f42de7d51f6714ac52065f9",
        ]
    }
    #[cfg(target_os = "windows")]
    {
        &["3252ed9449c0e904fd07452b18366b90da77e14a5696e567de11d7839d6cf4b6"]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        &[]
    }
}

fn builtin_legacy_trust_root_verifying_key() -> Option<shared_types::VerifyingKey> {
    let b64 = option_env!("CLAUDE_GUARD_ADMIN_PUBKEY_B64")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(BUILTIN_DEV_ADMIN_PUBKEY_B64);
    shared_types::decode_verifying_key(b64).ok()
}

fn is_exact_hex24_temp_name(name: &str, prefix: &str) -> bool {
    let Some(suffix) = name.strip_prefix(prefix) else {
        return false;
    };
    suffix.len() == 24
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(target_os = "macos")]
fn verify_macos_dir_fd_acl(dir_path: &Path, label: &str) -> Result<(), CompileError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir_path)
        .map_err(|source| CompileError::Io {
            path: dir_path.to_path_buf(),
            source,
        })?;
    let meta = dir_file.metadata().map_err(|source| CompileError::Io {
        path: dir_path.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(CompileError::SecurityBoundary {
            path: dir_path.to_path_buf(),
            reason: format!("{label} must be a non-symlink directory"),
        });
    }
    let euid = unix_geteuid();
    let owner = meta.uid();
    if owner != euid && owner != 0 {
        return Err(CompileError::SecurityBoundary {
            path: dir_path.to_path_buf(),
            reason: format!("{label} owned by untrusted uid {owner}"),
        });
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o022) != 0 || (mode & 0o7000) != 0 {
        return Err(CompileError::SecurityBoundary {
            path: dir_path.to_path_buf(),
            reason: format!("{label} has unsafe permissions {mode:04o}"),
        });
    }
    verify_macos_fd_extended_acl(
        dir_file.as_raw_fd(),
        dir_path,
        label,
        MacosAclPolicy::ForbidAll,
    )
}

fn verify_legacy_dir_security(dir_path: &Path, label: &str) -> Result<(), CompileError> {
    let meta = fs::symlink_metadata(dir_path).map_err(|source| CompileError::Io {
        path: dir_path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CompileError::SecurityBoundary {
            path: dir_path.to_path_buf(),
            reason: format!("{label} must be a non-symlink directory"),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unix_geteuid();
        let owner = meta.uid();
        if owner != euid && owner != 0 {
            return Err(CompileError::SecurityBoundary {
                path: dir_path.to_path_buf(),
                reason: format!("{label} owned by untrusted uid {owner}"),
            });
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 || (mode & 0o7000) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: dir_path.to_path_buf(),
                reason: format!("{label} has unsafe permissions {mode:04o}"),
            });
        }
        #[cfg(target_os = "macos")]
        verify_macos_dir_fd_acl(dir_path, label)?;
    }
    #[cfg(windows)]
    {
        windows_trust::verify_windows_dir_leaf_dacl(dir_path, label)?;
    }
    Ok(())
}

/// Open a legacy tree file once without following symlinks/reparse points and verify its
/// owner, mode, and extended ACL/DACL on that SAME opened descriptor before returning `File`.
fn open_and_verify_legacy_file_handle(
    path: &Path,
    label: &str,
    require_exec: bool,
    secret_strict: bool,
    allow_token_acl: bool,
) -> Result<(File, u64), CompileError> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| CompileError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let meta = file.metadata().map_err(|source| CompileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} opened descriptor is not a regular file"),
            });
        }
        let euid = unix_geteuid();
        let owner = meta.uid();
        if owner != euid && owner != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} owned by untrusted uid {owner}"),
            });
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7000) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} must not have setuid/setgid/sticky bits ({mode:04o})"),
            });
        }
        if secret_strict {
            if (mode & 0o077) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label} secret file has permissive mode {mode:04o}"),
                });
            }
        } else if allow_token_acl {
            if (mode & 0o027) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label} handshake token has permissive mode {mode:04o}"),
                });
            }
        } else if (mode & 0o022) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} is group/world writable (mode {mode:04o})"),
            });
        }
        if require_exec && (mode & 0o111) == 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} executable bit missing (mode {mode:04o})"),
            });
        }
        #[cfg(target_os = "macos")]
        {
            let acl_policy = if allow_token_acl && (mode & 0o077) == 0 {
                MacosAclPolicy::OptionalAnySingleUserReadOnly
            } else {
                MacosAclPolicy::ForbidAll
            };
            verify_macos_fd_extended_acl(file.as_raw_fd(), path, label, acl_policy)?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = allow_token_acl;
        }
        let len = meta.len();
        Ok((file, len))
    }
    #[cfg(windows)]
    {
        let _ = require_exec;
        let policy = if secret_strict {
            ProtectedFileAclPolicy::ServiceOnly
        } else {
            ProtectedFileAclPolicy::ReadableByPrincipal {
                unix_uid: None,
                unix_gid: None,
                windows_readonly_sid: None,
            }
        };
        let (file, len) = windows_trust::open_and_verify_windows_file_with_mask(
            path,
            label,
            &policy,
            allow_token_acl,
        )?;
        Ok((file, len))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (label, require_exec, secret_strict, allow_token_acl);
        let file = File::open(path).map_err(|source| CompileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok((file, len))
    }
}

fn inspect_legacy_subdir_entries(
    sub_dir: &Path,
    allowed_names: &[&str],
    allowed_hex24_prefixes: &[&str],
    allow_log_files: bool,
    subdir_name: &str,
) -> bool {
    if verify_legacy_dir_security(sub_dir, "legacy product subdirectory").is_err() {
        return false;
    }
    let Ok(rd) = fs::read_dir(sub_dir) else {
        return false;
    };
    for entry_res in rd {
        let Ok(entry) = entry_res else {
            return false;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_owned()) else {
            return false;
        };
        let allowed = allowed_names.contains(&name.as_str())
            || allowed_hex24_prefixes
                .iter()
                .any(|prefix| is_exact_hex24_temp_name(&name, prefix))
            || (allow_log_files
                && Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("log")));
        if !allowed {
            return false;
        }
        let is_secret = subdir_name == "data"
            && (matches!(
                name.as_str(),
                "runtime.yaml" | "mihomo.state.json" | "managed-network-state.json"
            ) || (cfg!(unix) && name == ".app-cleanup-tx")
                || allowed_hex24_prefixes
                    .iter()
                    .any(|prefix| is_exact_hex24_temp_name(&name, prefix)));
        let require_exec = subdir_name == "bin"
            && matches!(
                name.as_str(),
                "claude-guard-service" | "claude-guard-service.exe" | "mihomo" | "mihomo.exe"
            );
        if open_and_verify_legacy_file_handle(
            &path,
            "legacy subdir entry",
            require_exec,
            is_secret,
            false,
        )
        .is_err()
        {
            return false;
        }
    }
    true
}

fn verify_native_executable_from_fd(f: &mut File, file_len: u64) -> bool {
    use std::io::{Read, Seek};
    if file_len < 64 {
        return false;
    }
    if f.seek(std::io::SeekFrom::Start(0)).is_err() {
        return false;
    }
    let mut header = [0u8; 4096];
    let Ok(n) = f.read(&mut header) else {
        return false;
    };
    let buf = &header[..n];
    if buf.len() < 4 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            [buf[0], buf[1], buf[2], buf[3]],
            [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xce]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
    }
    #[cfg(target_os = "linux")]
    {
        buf.starts_with(b"\x7fELF")
    }
    #[cfg(windows)]
    {
        if !buf.starts_with(b"MZ") || buf.len() < 0x40 {
            return false;
        }
        let pe_off = u32::from_le_bytes([buf[0x3c], buf[0x3d], buf[0x3e], buf[0x3f]]) as usize;
        if pe_off + 4 <= buf.len() {
            return &buf[pe_off..pe_off + 4] == b"PE\0\0";
        }
        if pe_off <= 1024 * 1024 && f.seek(std::io::SeekFrom::Start(pe_off as u64)).is_ok() {
            let mut sig = [0u8; 4];
            return f.read_exact(&mut sig).is_ok() && &sig == b"PE\0\0";
        }
        false
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

fn is_valid_native_executable(path: &Path) -> bool {
    let Ok((mut f, len)) =
        open_and_verify_legacy_file_handle(path, "native executable", true, false, false)
    else {
        return false;
    };
    verify_native_executable_from_fd(&mut f, len)
}

fn sha256_matches_from_fd(f: &mut File, expected_hexes: &[&str]) -> bool {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek};
    if expected_hexes.is_empty() || f.seek(std::io::SeekFrom::Start(0)).is_err() {
        return false;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    let actual_hex = hex::encode(hasher.finalize());
    expected_hexes
        .iter()
        .any(|exp| actual_hex.eq_ignore_ascii_case(exp))
}

#[cfg(all(test, unix))]
fn file_sha256_hex_matches(path: &Path, expected_hexes: &[&str]) -> bool {
    if expected_hexes.is_empty() {
        return false;
    }
    let Ok((mut f, _)) =
        open_and_verify_legacy_file_handle(path, "pinned asset file", false, false, false)
    else {
        return false;
    };
    sha256_matches_from_fd(&mut f, expected_hexes)
}

fn verify_pinned_official_assets(root_dir: &Path) -> bool {
    let bin_dir = root_dir.join("bin");
    let data_dir = root_dir.join("data");
    if verify_legacy_dir_security(&bin_dir, "legacy bin directory").is_err()
        || verify_legacy_dir_security(&data_dir, "legacy data directory").is_err()
    {
        return false;
    }
    let mihomo_name = if cfg!(windows) {
        "mihomo.exe"
    } else {
        "mihomo"
    };
    let mihomo_path = bin_dir.join(mihomo_name);
    let geoip_path = data_dir.join("geoip.metadb");
    let geosite_path = data_dir.join("geosite.dat");

    let Ok((mut mihomo_fd, mihomo_len)) = open_and_verify_legacy_file_handle(
        &mihomo_path,
        "legacy mihomo binary",
        true,
        false,
        false,
    ) else {
        return false;
    };
    if !verify_native_executable_from_fd(&mut mihomo_fd, mihomo_len)
        || !sha256_matches_from_fd(&mut mihomo_fd, expected_mihomo_sha256_candidates())
    {
        return false;
    }

    let Ok((mut geoip_fd, _)) =
        open_and_verify_legacy_file_handle(&geoip_path, "legacy geoip.metadb", false, false, false)
    else {
        return false;
    };
    if !sha256_matches_from_fd(&mut geoip_fd, &[PINNED_GEOIP_METADB_SHA256]) {
        return false;
    }

    let Ok((mut geosite_fd, _)) = open_and_verify_legacy_file_handle(
        &geosite_path,
        "legacy geosite.dat",
        false,
        false,
        false,
    ) else {
        return false;
    };
    sha256_matches_from_fd(&mut geosite_fd, &[PINNED_GEOSITE_DAT_SHA256])
}

#[cfg(target_os = "macos")]
fn verify_macos_pkgutil_receipt_bound_to_root(root_dir: &Path) -> bool {
    use std::io::Write as _;
    #[derive(serde::Deserialize)]
    struct PkgInfoPlistJson {
        volume: String,
        #[serde(rename = "install-location")]
        install_location: String,
    }

    let Ok(info_out) = std::process::Command::new("/usr/sbin/pkgutil")
        .args(["--pkg-info-plist", "com.claudeguard.pkg.core"])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    if !info_out.status.success() {
        return false;
    }
    let Ok(mut plutil) = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut sin) = plutil.stdin.take() {
        if sin.write_all(&info_out.stdout).is_err() {
            let _ = plutil.kill();
            let _ = plutil.wait();
            return false;
        }
    }
    let Ok(plutil_out) = plutil.wait_with_output() else {
        return false;
    };
    if !plutil_out.status.success() {
        return false;
    }
    let Ok(json_str) = std::str::from_utf8(&plutil_out.stdout) else {
        return false;
    };
    let Ok(pkg_info) = serde_yaml::from_str::<PkgInfoPlistJson>(json_str) else {
        return false;
    };
    let vol = pkg_info.volume.trim_end_matches('/');
    let loc = pkg_info.install_location.trim_matches('/');
    let mut pkg_base = PathBuf::from(if vol.is_empty() { "/" } else { vol });
    if !loc.is_empty() {
        pkg_base.push(loc);
    }
    let Ok(canon_base) = fs::canonicalize(&pkg_base) else {
        return false;
    };
    let Ok(canon_root) = fs::canonicalize(root_dir) else {
        return false;
    };
    let Ok(rel_root) = canon_root.strip_prefix(&canon_base) else {
        return false;
    };
    let Ok(files_out) = std::process::Command::new("/usr/sbin/pkgutil")
        .args(["--files", "com.claudeguard.pkg.core"])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    if !files_out.status.success() {
        return false;
    }
    let Ok(files_str) = std::str::from_utf8(&files_out.stdout) else {
        return false;
    };
    let expected_svc_rel = rel_root.join("bin").join("claude-guard-service");
    let expected_mihomo_rel = rel_root.join("bin").join("mihomo");
    let has_bound_payload = files_str.lines().any(|line| {
        let trimmed = line.trim().trim_start_matches('/');
        let p = Path::new(trimmed);
        (p == expected_svc_rel
            && is_valid_native_executable(&root_dir.join("bin").join("claude-guard-service")))
            || (p == expected_mihomo_rel
                && is_valid_native_executable(&root_dir.join("bin").join("mihomo")))
    });
    has_bound_payload
}

#[cfg(not(target_os = "macos"))]
fn verify_macos_pkgutil_receipt_bound_to_root(_root_dir: &Path) -> bool {
    false
}

#[cfg(windows)]
fn verify_windows_receipt_or_scm_bound_to_root(root_dir: &Path) -> bool {
    let svc_path = root_dir.join("bin").join("claude-guard-service.exe");
    is_valid_native_executable(&svc_path)
        && windows_trust::verify_windows_scm_service_bound_to_root(root_dir)
}

#[cfg(not(windows))]
fn verify_windows_receipt_or_scm_bound_to_root(_root_dir: &Path) -> bool {
    false
}

fn verify_os_receipt_or_service_bound_to_root(root_dir: &Path) -> bool {
    verify_macos_pkgutil_receipt_bound_to_root(root_dir)
        || verify_windows_receipt_or_scm_bound_to_root(root_dir)
}

fn official_legacy_root_looks_genuine(root_dir: &Path) -> bool {
    let trusted_vk = builtin_legacy_trust_root_verifying_key();
    official_legacy_root_looks_genuine_with(
        root_dir,
        verify_os_receipt_or_service_bound_to_root,
        verify_pinned_official_assets,
        trusted_vk.as_ref(),
    )
}

fn official_legacy_root_looks_genuine_with<R, A>(
    root_dir: &Path,
    mut receipt_checker: R,
    mut pinned_assets_verifier: A,
    trusted_verifying_key: Option<&shared_types::VerifyingKey>,
) -> bool
where
    R: FnMut(&Path) -> bool,
    A: FnMut(&Path) -> bool,
{
    if verify_legacy_dir_security(root_dir, "legacy product root").is_err() {
        return false;
    }
    let Ok(rd) = fs::read_dir(root_dir) else {
        return false;
    };

    let mut is_empty = true;
    for entry_res in rd {
        is_empty = false;
        let Ok(entry) = entry_res else {
            return false;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_owned()) else {
            return false;
        };

        if meta.is_file() {
            let allowed_root_file = matches!(
                name.as_str(),
                "teamkey.bin" | "ipc-handshake.token" | "assets-manifest.json"
            ) || is_exact_hex24_temp_name(&name, ".cg-hs-token.")
                || is_exact_hex24_temp_name(&name, ".claude-guard-protected.tmp.")
                || is_exact_hex24_temp_name(&name, ".cg-root-marker.");
            if !allowed_root_file {
                return false;
            }
            let is_secret = name == "teamkey.bin"
                || is_exact_hex24_temp_name(&name, ".claude-guard-protected.tmp.")
                || is_exact_hex24_temp_name(&name, ".cg-root-marker.");
            let is_token =
                name == "ipc-handshake.token" || is_exact_hex24_temp_name(&name, ".cg-hs-token.");
            if open_and_verify_legacy_file_handle(
                &path,
                "legacy root file",
                false,
                is_secret,
                is_token,
            )
            .is_err()
            {
                return false;
            }
        } else if meta.is_dir() {
            let sub_ok = match name.as_str() {
                "bin" => inspect_legacy_subdir_entries(
                    &path,
                    &[
                        "claude-guard-service",
                        "claude-guard-service.exe",
                        "mihomo",
                        "mihomo.exe",
                        "wintun.dll",
                    ],
                    &[],
                    false,
                    "bin",
                ),
                "data" => inspect_legacy_subdir_entries(
                    &path,
                    &[
                        "geoip.metadb",
                        "geosite.dat",
                        "runtime.yaml",
                        "mihomo.state.json",
                        "managed-network-state.json",
                        // Product-generated runtime/temp files allowed ONLY for cleanup/upgrade
                        // once root ownership is independently verified; NEVER proof themselves.
                        "cache.db",
                        #[cfg(unix)]
                        ".app-cleanup-tx",
                    ],
                    &[
                        "runtime.yaml.tmp.",
                        ".claude-guard-protected.tmp.",
                        #[cfg(unix)]
                        ".managed-network-state.tmp.",
                    ],
                    false,
                    "data",
                ),
                "scripts" => inspect_legacy_subdir_entries(
                    &path,
                    #[cfg(unix)]
                    &["uninstall.sh"],
                    #[cfg(not(unix))]
                    &["uninstall-cleanup.ps1"],
                    &[],
                    false,
                    "scripts",
                ),
                "logs" => inspect_legacy_subdir_entries(&path, &[], &[], true, "logs"),
                _ => false,
            };
            if !sub_ok {
                return false;
            }
        } else {
            return false;
        }
    }

    if is_empty {
        return true;
    }

    // Check independent trusted evidence WITHOUT executing any candidate binary:
    // 1) Bound OS receipt (`pkgutil`) or Windows SCM service registration pointing to this root.
    if receipt_checker(root_dir) {
        return true;
    }

    // Without receipt/SCM registration, require a valid static native `claude-guard-service` header
    // opened via verified FD, paired with EITHER an offline-verified Ed25519 `teamkey.bin` read
    // from THAT verified FD against the fixed trust-root public key OR SHA-256 pinned official assets.
    let svc_name = if cfg!(windows) {
        "claude-guard-service.exe"
    } else {
        "claude-guard-service"
    };
    let svc_path = root_dir.join("bin").join(svc_name);
    if !is_valid_native_executable(&svc_path) {
        return false;
    }

    if let Some(trusted_vk) = trusted_verifying_key {
        let teamkey_path = root_dir.join("teamkey.bin");
        if let Ok((tk_file, tk_len)) = open_and_verify_legacy_file_handle(
            &teamkey_path,
            "legacy teamkey.bin",
            false,
            true,
            false,
        ) {
            if tk_len > 0 && tk_len <= 1024 * 1024 {
                use std::io::Read as _;
                let mut teamkey_bytes = Vec::new();
                if tk_file
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut teamkey_bytes)
                    .is_ok()
                    && teamkey_bytes.len() <= 1024 * 1024
                    && shared_types::open_teamkey_from_bytes(&teamkey_bytes, trusted_vk).is_ok()
                {
                    return true;
                }
            }
        }
    }

    pinned_assets_verifier(root_dir)
}

/// Write the `ServiceOnly` product-root boundary marker inside a verified Claude Guard state root.
pub fn write_product_root_marker(root_dir: &Path) -> Result<(), CompileError> {
    verify_protected_dir_chain(root_dir, "Claude Guard product root")?;
    reject_host_system_dir_target(root_dir, "Claude Guard product root")?;
    leaf_matches_allowed_names(
        root_dir,
        ALLOWED_PRODUCT_STATE_DIR_NAMES,
        "Claude Guard product root",
    )?;

    let marker_path = root_dir.join(PRODUCT_ROOT_MARKER_FILENAME);
    let mut tmp = ProtectedTempFile::create_in(
        root_dir,
        ".cg-root-marker.",
        ProtectedFileAclPolicy::ServiceOnly,
    )?;
    tmp.write_all_and_sync(PRODUCT_ROOT_MARKER_CONTENT)?;
    tmp.persist_to(&marker_path)?;
    Ok(())
}

/// Verify that `root_dir` carries a genuine, tamper-protected Claude Guard product-root marker
/// (`ServiceOnly` ACL, root/euid owner, exact `0600`/`0400` Unix mode, non-symlink, exact content).
pub fn verify_product_root_marker(root_dir: &Path, label: &str) -> Result<(), CompileError> {
    use std::io::Read;
    let marker_path = root_dir.join(PRODUCT_ROOT_MARKER_FILENAME);
    let file = open_and_verify_protected_file(
        &marker_path,
        "Claude Guard product root marker",
        &ProtectedFileAclPolicy::ServiceOnly,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(|source| CompileError::Io {
            path: marker_path.clone(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o7777;
        if mode != 0o600 && mode != 0o400 {
            return Err(CompileError::SecurityBoundary {
                path: marker_path,
                reason: format!(
                    "{label} product marker must have exact mode 0600 or 0400 (got {mode:04o})"
                ),
            });
        }
    }
    let mut buf = Vec::new();
    file.take(257)
        .read_to_end(&mut buf)
        .map_err(|source| CompileError::Io {
            path: marker_path.clone(),
            source,
        })?;
    if buf.as_slice() != PRODUCT_ROOT_MARKER_CONTENT {
        return Err(CompileError::SecurityBoundary {
            path: root_dir.to_path_buf(),
            reason: format!("{label} contains invalid or unrecognized Claude Guard product marker"),
        });
    }
    Ok(())
}

fn verify_existing_dir_metadata(
    dir: &Path,
    allowed_existing_unix_modes: Option<&[u32]>,
    label: &str,
) -> Result<bool, CompileError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!("{label} must be an existing non-symlink directory"),
                });
            }
            #[cfg(unix)]
            if let Some(allowed_modes) = allowed_existing_unix_modes {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o7777;
                if !allowed_modes.contains(&mode) {
                    return Err(CompileError::SecurityBoundary {
                        path: dir.to_path_buf(),
                        reason: format!(
                            "{label} has unexpected existing permissions {mode:04o}; refusing to modify external or non-compliant directory"
                        ),
                    });
                }
            }
            #[cfg(not(unix))]
            {
                let _ = allowed_existing_unix_modes;
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CompileError::Io {
            path: dir.to_path_buf(),
            source,
        }),
    }
}

/// Check an existing state root's ownership proof strictly:
/// - If `.claude-guard-product-root` EXISTS (including symlink, wrong type, wrong permissions, ACL,
///   or corrupted bytes), `verify_product_root_marker` MUST succeed with zero fallback (`Ok(true)`).
/// - If `.claude-guard-product-root` is ABSENT (`NotFound`), allow ONLY an official OS product path
///   that is completely empty or already contains genuine legacy Claude Guard artifacts (`Ok(false)`).
fn verify_existing_state_root_ownership(dir: &Path, label: &str) -> Result<bool, CompileError> {
    let marker_path = dir.join(PRODUCT_ROOT_MARKER_FILENAME);
    match fs::symlink_metadata(&marker_path) {
        Ok(_) => {
            verify_product_root_marker(dir, label)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if is_official_os_product_state_root(dir) && official_legacy_root_looks_genuine(dir) {
                Ok(false)
            } else {
                Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!(
                        "{label} is not a verified Claude Guard product root (missing verified {PRODUCT_ROOT_MARKER_FILENAME} marker); refusing to alter external directory"
                    ),
                })
            }
        }
        Err(source) => Err(CompileError::Io {
            path: marker_path,
            source,
        }),
    }
}

fn validate_state_root_identity(
    dir: &Path,
    allowed_existing_unix_modes: Option<&[u32]>,
    label: &str,
) -> Result<bool, CompileError> {
    verify_protected_dir_chain(dir, label)?;
    reject_host_system_dir_target(dir, label)?;
    leaf_matches_allowed_names(dir, ALLOWED_PRODUCT_STATE_DIR_NAMES, label)?;

    let exists = verify_existing_dir_metadata(dir, allowed_existing_unix_modes, label)?;
    if exists {
        return verify_existing_state_root_ownership(dir, label);
    }
    Ok(false)
}

/// Validate that `dir` is a safe, dedicated Claude Guard product directory (trust chain,
/// non-host-system path, product-specific role leaf name, allowed existing permissions/DACL, and
/// explicit product-root ownership marker/official root binding) BEFORE any directory creation or
/// permission hardening runs. Rejects external or non-compliant dirs without modifying them.
pub fn validate_dedicated_product_dir_identity(
    dir: &Path,
    role: ProductDirRole,
    allowed_existing_unix_modes: Option<&[u32]>,
    explicit_product_root: Option<&Path>,
    label: &str,
) -> Result<(), CompileError> {
    if let Some(root) = explicit_product_root {
        validate_state_root_identity(
            root,
            allowed_existing_unix_modes,
            "Claude Guard product root",
        )?;
    }

    match role {
        ProductDirRole::StateRoot => {
            validate_state_root_identity(dir, allowed_existing_unix_modes, label)?;
            if let Some(root) = explicit_product_root {
                if !same_directory_target(dir, root, label)? {
                    return Err(CompileError::SecurityBoundary {
                        path: dir.to_path_buf(),
                        reason: format!(
                            "{label} does not match confirmed Claude Guard product root `{}`",
                            root.display()
                        ),
                    });
                }
            }
        }
        ProductDirRole::DataDir => {
            verify_protected_dir_chain(dir, label)?;
            reject_host_system_dir_target(dir, label)?;
            leaf_matches_allowed_names(dir, ALLOWED_PRODUCT_DATA_DIR_NAMES, label)?;

            let parent_root = dir.parent().ok_or_else(|| CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} has no parent product root directory"),
            })?;
            validate_state_root_identity(
                parent_root,
                allowed_existing_unix_modes,
                "Claude Guard parent product root",
            )?;
            if let Some(root) = explicit_product_root {
                if !same_directory_target(parent_root, root, label)? {
                    return Err(CompileError::SecurityBoundary {
                        path: dir.to_path_buf(),
                        reason: format!(
                            "{label} must reside directly inside confirmed Claude Guard product root `{}`",
                            root.display()
                        ),
                    });
                }
            }

            let data_exists =
                verify_existing_dir_metadata(dir, allowed_existing_unix_modes, label)?;
            if data_exists && fs::symlink_metadata(parent_root).is_err() {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!("{label} parent product root does not exist"),
                });
            }
        }
    }

    Ok(())
}

/// Initialize a fresh verified Claude Guard product root directory (in `StateRoot` mode) and seal its
/// `PRODUCT_ROOT_MARKER_FILENAME` marker. Refuses to hijack any pre-existing directory that lacks a
/// verified marker or official-root proof.
pub fn init_verified_product_root(root_dir: &Path) -> Result<(), CompileError> {
    #[cfg(unix)]
    let euid = unix_geteuid();
    #[cfg(not(unix))]
    let euid = 0;

    let has_verified_marker = validate_state_root_identity(
        root_dir,
        #[cfg(unix)]
        Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
        #[cfg(not(unix))]
        None,
        "Claude Guard product root",
    )?;

    match fs::symlink_metadata(root_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_traversable_service_dir_all(root_dir, euid, "Claude Guard product root")?;
            write_product_root_marker(root_dir)?;
        }
        Err(source) => {
            return Err(CompileError::Io {
                path: root_dir.to_path_buf(),
                source,
            });
        }
        Ok(_) => {
            // Only seal a missing marker on a validated official legacy/empty root; if a marker
            // was already present and invalid, `validate_state_root_identity` already failed above.
            if !has_verified_marker {
                write_product_root_marker(root_dir)?;
            }
        }
    }

    Ok(())
}

/// Enforce clean separation between the private `0700` `data_dir` and the handshake-token parent
/// directory (as well as `teamkey_path`), so hardening `token_parent` to `0755` can NEVER collide
/// with or weaken `data_dir` or place secrets/tokens inside the wrong boundary.
/// Note: `data_dir` (`<SUPPORT_DIR>/data`) MAY live beneath `token_parent` (`<SUPPORT_DIR>`),
/// whereas `token_parent` must NEVER equal or reside inside `data_dir`.
pub fn ensure_distinct_service_dirs(
    data_dir: &Path,
    handshake_token_path: &Path,
    teamkey_path: &Path,
) -> Result<(), CompileError> {
    let mut probe = host_prefix_is_case_sensitive;
    ensure_distinct_service_dirs_with_case_probe(
        data_dir,
        handshake_token_path,
        teamkey_path,
        cfg!(target_os = "macos"),
        &mut probe,
    )
}

fn ensure_distinct_service_dirs_with_case_probe<F>(
    data_dir: &Path,
    handshake_token_path: &Path,
    teamkey_path: &Path,
    reject_non_ascii_missing_tails: bool,
    case_probe: &mut F,
) -> Result<(), CompileError>
where
    F: FnMut(&Path) -> Option<bool>,
{
    validate_handshake_token_file_path(handshake_token_path)?;

    let norm_data = normalize_lexical_abs_path(data_dir, "mihomo data_dir")?;
    let norm_token = normalize_lexical_abs_path(handshake_token_path, "IPC handshake token path")?;
    let norm_teamkey = normalize_lexical_abs_path(teamkey_path, "teamkey_path")?;

    if let Some(teamkey_name) = norm_teamkey.file_name().and_then(|n| n.to_str()) {
        if teamkey_name.eq_ignore_ascii_case(PRODUCT_ROOT_MARKER_FILENAME)
            || teamkey_name.eq_ignore_ascii_case("ipc-handshake.token")
        {
            return Err(CompileError::SecurityBoundary {
                path: teamkey_path.to_path_buf(),
                reason: format!("teamkey_path filename `{teamkey_name}` is reserved"),
            });
        }
    }

    let token_parent = norm_token
        .parent()
        .ok_or_else(|| CompileError::SecurityBoundary {
            path: handshake_token_path.to_path_buf(),
            reason: "IPC handshake token path has no parent directory".into(),
        })?;

    let parts_data = resolve_existing_prefix_and_tail_parts(&norm_data)?;
    let parts_token_parent = resolve_existing_prefix_and_tail_parts(token_parent)?;
    let parts_token = resolve_existing_prefix_and_tail_parts(&norm_token)?;
    let parts_teamkey = resolve_existing_prefix_and_tail_parts(&norm_teamkey)?;

    if reject_non_ascii_missing_tails {
        ensure_no_non_ascii_missing_tail(&parts_data, data_dir, "mihomo data_dir")?;
        ensure_no_non_ascii_missing_tail(
            &parts_token,
            handshake_token_path,
            "IPC handshake token path",
        )?;
        ensure_no_non_ascii_missing_tail(&parts_teamkey, teamkey_path, "teamkey_path")?;
    }

    if token_parent.starts_with(&norm_data)
        || resolved_paths_overlap_prefix_with_probe(
            &parts_token_parent,
            &parts_data,
            true,
            case_probe,
        )
    {
        return Err(CompileError::SecurityBoundary {
            path: handshake_token_path.to_path_buf(),
            reason:
                "handshake_token_file parent directory coincides with or resides inside data_dir"
                    .into(),
        });
    }

    if norm_teamkey.starts_with(&norm_data)
        || resolved_paths_overlap_prefix_with_probe(&parts_teamkey, &parts_data, true, case_probe)
    {
        return Err(CompileError::SecurityBoundary {
            path: teamkey_path.to_path_buf(),
            reason: "teamkey_path must reside outside data_dir".into(),
        });
    }

    #[cfg(unix)]
    let same_token_and_teamkey = unix_same_inode(&parts_token.resolved, &parts_teamkey.resolved)
        .unwrap_or_else(|| {
            resolved_paths_overlap_prefix_with_probe(&parts_token, &parts_teamkey, true, case_probe)
                && resolved_paths_overlap_prefix_with_probe(
                    &parts_teamkey,
                    &parts_token,
                    true,
                    case_probe,
                )
        });
    #[cfg(not(unix))]
    let same_token_and_teamkey =
        resolved_paths_overlap_prefix_with_probe(&parts_token, &parts_teamkey, true, case_probe)
            && resolved_paths_overlap_prefix_with_probe(
                &parts_teamkey,
                &parts_token,
                true,
                case_probe,
            );

    if same_token_and_teamkey {
        return Err(CompileError::SecurityBoundary {
            path: handshake_token_path.to_path_buf(),
            reason: "handshake_token_file must not alias teamkey_path".into(),
        });
    }

    #[cfg(unix)]
    if let Ok(data_meta) = fs::symlink_metadata(&norm_data) {
        use std::os::unix::fs::MetadataExt;
        let data_id = (data_meta.dev(), data_meta.ino());
        for (check_start, target_orig, target_desc) in [
            (
                token_parent,
                handshake_token_path,
                "handshake_token_file parent directory",
            ),
            (&norm_teamkey, teamkey_path, "teamkey_path"),
        ] {
            let mut cursor = Some(check_start.to_path_buf());
            while let Some(dir) = cursor {
                if let Ok(m) = fs::symlink_metadata(&dir) {
                    if (m.dev(), m.ino()) == data_id {
                        return Err(CompileError::SecurityBoundary {
                            path: target_orig.to_path_buf(),
                            reason: format!(
                                "{target_desc} resolves to the same Unix directory inode as data_dir"
                            ),
                        });
                    }
                }
                cursor = dir.parent().map(Path::to_path_buf);
            }
        }
    }

    Ok(())
}

/// Apply an exact Unix directory mode strictly handle-anchored (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
/// O_CLOEXEC`) after verifying the full trust chain, validating owner/mode/ACL on the opened FD,
/// and calling `libc::fchmod(fd, target_mode)` (never path-based `chmod`).
#[cfg(unix)]
fn apply_verified_unix_dir_mode_fd(
    dir: &Path,
    target_mode: u32,
    label: &str,
) -> Result<(), CompileError> {
    apply_verified_unix_dir_mode_fd_inner(dir, target_mode, true, label)
}

#[cfg(unix)]
fn apply_verified_unix_dir_mode_fd_inner(
    dir: &Path,
    target_mode: u32,
    check_target_host_boundary: bool,
    label: &str,
) -> Result<(), CompileError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    verify_protected_dir_chain(dir, label)?;
    if check_target_host_boundary {
        reject_host_system_dir_target(dir, label)?;
    }

    let c_path =
        CString::new(dir.as_os_str().as_bytes()).map_err(|_| CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} contains interior NUL byte"),
        })?;

    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(CompileError::Io {
            path: dir.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `raw_fd` is a newly opened owned directory descriptor.
    let dir_file = unsafe { File::from_raw_fd(raw_fd) };
    let fd = dir_file.as_raw_fd();

    let fd_meta = dir_file.metadata().map_err(|source| CompileError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if !fd_meta.is_dir() {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} opened descriptor is not a directory"),
        });
    }

    let euid = unix_geteuid();
    let owner = fd_meta.uid();
    if owner != euid && owner != 0 {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} owned by untrusted uid {owner} (expected {euid} or root)"),
        });
    }

    let current_mode = fd_meta.permissions().mode() & 0o7777;
    if (current_mode & 0o7022) != 0 || (current_mode & 0o700) != 0o700 {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!(
                "{label} has non-compliant mode {current_mode:04o}; refusing FD mode change"
            ),
        });
    }

    #[cfg(target_os = "macos")]
    verify_macos_fd_extended_acl(fd, dir, label, macos_acl::MacosAclPolicy::ForbidAll)?;

    if current_mode != target_mode {
        let rc = unsafe { libc::fchmod(fd, target_mode as libc::mode_t) };
        if rc != 0 {
            return Err(CompileError::Io {
                path: dir.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    let post_meta = dir_file.metadata().map_err(|source| CompileError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let post_mode = post_meta.permissions().mode() & 0o7777;
    if post_mode != target_mode {
        return Err(CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!(
                "{label} mode verification mismatch after fchmod (expected {target_mode:04o}, got {post_mode:04o})"
            ),
        });
    }

    Ok(())
}

fn create_dir_chain_with_mode(dir: &Path, unix_mode: u32, label: &str) -> Result<(), CompileError> {
    create_dir_chain_with_mode_with(dir, unix_mode, label, |_| Ok(()))
}

fn create_dir_chain_with_mode_with<FAfterCreate>(
    dir: &Path,
    #[allow(unused_variables)] unix_mode: u32,
    label: &str,
    mut after_create_step: FAfterCreate,
) -> Result<(), CompileError>
where
    FAfterCreate: FnMut(&Path) -> Result<(), CompileError>,
{
    verify_protected_dir_chain(dir, label)?;
    reject_host_system_dir_target(dir, label)?;
    let norm = normalize_lexical_abs_path(dir, label)?;

    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), CompileError> {
        let mut current = PathBuf::new();
        for comp in norm.components() {
            match comp {
                Component::Prefix(prefix) => current.push(prefix.as_os_str()),
                Component::RootDir => current.push(Path::new("/")),
                Component::CurDir => continue,
                Component::Normal(part) => {
                    current.push(part);
                    match fs::symlink_metadata(&current) {
                        Ok(_) => {
                            // Never mutate already-existing ancestor directories.
                            continue;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::DirBuilderExt;
                                match fs::DirBuilder::new().mode(unix_mode).create(&current) {
                                    Ok(()) => {
                                        created_dirs.push(current.clone());
                                        // Target-level host/depth boundary was verified on `dir`
                                        // upfront; newly created missing intermediate ancestors
                                        // only need FD ownership/mode/ACL hardening.
                                        let is_final_target = current == norm;
                                        apply_verified_unix_dir_mode_fd_inner(
                                            &current,
                                            unix_mode,
                                            is_final_target,
                                            label,
                                        )?;
                                        after_create_step(&current)?;
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                        verify_protected_dir_chain(&current, label)?;
                                    }
                                    Err(source) => {
                                        return Err(CompileError::Io {
                                            path: current,
                                            source,
                                        });
                                    }
                                }
                            }
                            #[cfg(windows)]
                            {
                                match fs::create_dir(&current) {
                                    Ok(()) => {
                                        created_dirs.push(current.clone());
                                        windows_trust::apply_protected_dacl_to_path(
                                            &current, true, None,
                                        )?;
                                        after_create_step(&current)?;
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                        verify_protected_dir_chain(&current, label)?;
                                    }
                                    Err(source) => {
                                        return Err(CompileError::Io {
                                            path: current,
                                            source,
                                        });
                                    }
                                }
                            }
                            #[cfg(not(any(unix, windows)))]
                            {
                                fs::create_dir(&current).map_err(|source| CompileError::Io {
                                    path: current.clone(),
                                    source,
                                })?;
                                created_dirs.push(current.clone());
                                after_create_step(&current)?;
                            }
                        }
                        Err(source) => {
                            return Err(CompileError::Io {
                                path: current,
                                source,
                            });
                        }
                    }
                }
                Component::ParentDir => {
                    return Err(CompileError::SecurityBoundary {
                        path: dir.to_path_buf(),
                        reason: format!("{label} path must not contain `..` parent traversal"),
                    });
                }
            }
        }

        verify_protected_dir_chain(dir, label)?;
        Ok(())
    })();

    if result.is_err() {
        for created in created_dirs.iter().rev() {
            let _ = fs::remove_dir(created);
        }
    }
    result
}

/// Safely create missing private parent directories component-by-component with explicit `0o700`
/// permissions from creation time (safe under `umask 0002`, NEVER relaxing existing dirs).
pub fn create_private_dir_all_0700(dir: &Path, label: &str) -> Result<(), CompileError> {
    create_dir_chain_with_mode(dir, 0o700, label)
}

/// Safely create missing traversable product root directories component-by-component with explicit
/// `euid`-scoped mode (`0o755` for `root`, `0o700` otherwise) without creating `0775` under `umask 0002`.
pub fn create_traversable_service_dir_all(
    dir: &Path,
    #[allow(unused_variables)] euid: u32,
    label: &str,
) -> Result<(), CompileError> {
    #[cfg(unix)]
    let mode = traversable_service_dir_mode_for_euid(euid);
    #[cfg(not(unix))]
    let mode = 0o700;
    create_dir_chain_with_mode(dir, mode, label)
}

/// Apply service-only protected permissions/DACL to a verified Claude Guard data directory (`DataDir`).
/// Rejects external/unverified directories without altering their permissions.
pub fn apply_protected_dir_acl(dir: &Path) -> Result<(), CompileError> {
    #[cfg(unix)]
    let allowed_modes = Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES);
    #[cfg(not(unix))]
    let allowed_modes: Option<&[u32]> = None;

    validate_dedicated_product_dir_identity(
        dir,
        ProductDirRole::DataDir,
        allowed_modes,
        None,
        "protected service directory",
    )?;
    #[cfg(unix)]
    {
        apply_verified_unix_dir_mode_fd(dir, 0o700, "protected service directory")?;
    }
    #[cfg(windows)]
    {
        windows_trust::apply_protected_dacl_to_path(dir, true, None)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Compute the Unix directory mode for a service directory that holds cross-privilege readable
/// assets (`ipc-handshake.token` and `bin/`), while sensitive subdirectories (`data/`) remain `0o700`:
/// - Unix root (`euid == 0`): `0o755` (`rwxr-xr-x`) so unprivileged desktop clients can open
///   and verify the directory via both `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and `O_SEARCH` to reach
///   `ipc-handshake.token` (`0400` + single-UID ACL) and `bin/claude-guard-service` (`0755`), while
///   `data/` (`0o700`), `teamkey.bin` (`0o600`), and `runtime.yaml` (`0o600`) stay strictly isolated.
/// - Unix non-root (dev/test): `0o700` (owned by current `euid`).
#[cfg(unix)]
pub fn traversable_service_dir_mode_for_euid(euid: u32) -> u32 {
    if euid == 0 {
        0o755
    } else {
        0o700
    }
}

/// Apply traversable-by-client service directory permissions/DACL using an explicit effective UID
/// after verifying Claude Guard product-root ownership (never alters external/unverified directories).
pub fn apply_traversable_service_dir_acl_for_euid(
    dir: &Path,
    #[allow(unused_variables)] euid: u32,
) -> Result<(), CompileError> {
    #[cfg(unix)]
    let allowed_modes = Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES);
    #[cfg(not(unix))]
    let allowed_modes: Option<&[u32]> = None;

    validate_dedicated_product_dir_identity(
        dir,
        ProductDirRole::StateRoot,
        allowed_modes,
        None,
        "traversable service directory",
    )?;
    #[cfg(unix)]
    {
        let mode = traversable_service_dir_mode_for_euid(euid);
        apply_verified_unix_dir_mode_fd(dir, mode, "traversable service directory")?;
    }
    #[cfg(windows)]
    {
        windows_trust::apply_protected_dacl_to_path(dir, true, None)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Apply traversable-by-client service directory permissions/DACL for directories holding the
/// cross-privilege IPC handshake token file (R3-03):
/// - Unix root (`euid == 0`): `0o755` (`rwxr-xr-x`) so the interactive desktop user can safely
///   open/verify the directory (`O_RDONLY` or `O_SEARCH`) to reach `ipc-handshake.token` and
///   `bin/claude-guard-service`, while `data/` (`0o700`) and `0600` secrets remain isolated.
/// - Unix non-root (dev/test): `0o700` (owned by current `euid`).
/// - Windows: protected service DACL (`SY`/`BA` Full Control; standard users retain Windows
///   `SeChangeNotifyPrivilege` bypass-traverse to reach files explicitly granting them read).
pub fn apply_traversable_service_dir_acl(dir: &Path) -> Result<(), CompileError> {
    #[cfg(unix)]
    let euid = unix_geteuid();
    #[cfg(not(unix))]
    let euid = 0;
    apply_traversable_service_dir_acl_for_euid(dir, euid)
}

/// Guarded temporary file created with explicit handle permissions (`WRITE_DAC | DELETE` on Windows,
/// `O_NOFOLLOW` + `0600` on Unix) so handle-anchored ACL hardening succeeds BEFORE writing any
/// secret bytes (N-02). Automatically unlinks on `Drop` if not persisted.
pub struct ProtectedTempFile {
    file: Option<File>,
    path: PathBuf,
    policy: ProtectedFileAclPolicy,
    persisted: bool,
}

impl ProtectedTempFile {
    /// Create a brand-new protected temporary file in `parent`, tighten its ACL/mode on the open
    /// handle immediately, and return the handle ready for secret writes.
    pub fn create_in(
        parent: &Path,
        prefix: &str,
        policy: ProtectedFileAclPolicy,
    ) -> Result<Self, CompileError> {
        verify_protected_dir_chain(parent, "protected temporary file parent directory")?;

        for _ in 0..16 {
            let mut rnd = [0u8; 12];
            OsRng.fill_bytes(&mut rnd);
            let candidate = parent.join(format!("{prefix}{}", hex::encode(rnd)));

            let open_res = open_new_protected_temp(&candidate);
            match open_res {
                Ok(file) => {
                    let mut tmp = Self {
                        file: Some(file),
                        path: candidate,
                        policy,
                        persisted: false,
                    };
                    tmp.apply_handle_acl()?;
                    return Ok(tmp);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CompileError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }

        Err(CompileError::Io {
            path: parent.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed allocating unique protected temporary filename",
            ),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn as_file(&self) -> &File {
        self.file
            .as_ref()
            .expect("ProtectedTempFile handle present until persist")
    }

    pub fn as_file_mut(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("ProtectedTempFile handle present until persist")
    }

    pub fn write_all_and_sync(&mut self, bytes: &[u8]) -> Result<(), CompileError> {
        let path = self.path.clone();
        let file = self.as_file_mut();
        file.write_all(bytes).map_err(|source| CompileError::Io {
            path: path.clone(),
            source,
        })?;
        file.sync_all()
            .map_err(|source| CompileError::Io { path, source })?;
        Ok(())
    }

    /// Flush and close the open write handle BEFORE spawning an external validator (`mihomo -t`)
    /// so Windows processes opening the file via Go `os.ReadFile` never hit a sharing violation
    /// (R3-02). `Drop` still deletes the temporary file unless `persist_to` succeeds.
    pub fn close_handle(&mut self) -> Result<(), CompileError> {
        if let Some(f) = self.file.take() {
            f.sync_all().map_err(|source| CompileError::Io {
                path: self.path.clone(),
                source,
            })?;
            drop(f);
        }
        Ok(())
    }

    /// Atomically replace `target` with this temporary file and verify the persisted file's
    /// handle-level security attributes (NEVER skipping post-persist verification, N-02, N-05, N-06).
    pub fn persist_to(mut self, target: &Path) -> Result<(), CompileError> {
        let parent = target
            .parent()
            .ok_or_else(|| CompileError::SecurityBoundary {
                path: target.to_path_buf(),
                reason: "protected target path has no parent directory".into(),
            })?;
        verify_protected_dir_chain(parent, "protected target parent directory")?;
        reject_target_symlink_or_reparse(target)?;

        if let Some(f) = self.file.take() {
            f.sync_all().map_err(|source| CompileError::Io {
                path: self.path.clone(),
                source,
            })?;
            // Explicit close before Windows MoveFileExW replace.
            drop(f);
        }

        atomic_replace_file(&self.path, target)?;
        self.persisted = true;

        // Verify persisted file via handle-anchored open (checks non-symlink/reparse, owner,
        // mode/DACL, and macOS extended ACL).
        let _verified =
            open_and_verify_protected_file(target, "persisted protected file", &self.policy)?;
        Ok(())
    }

    fn apply_handle_acl(&mut self) -> Result<(), CompileError> {
        let path = self.path.clone();
        let policy = self.policy.clone();
        let file = self.as_file();

        #[cfg(unix)]
        {
            apply_unix_fd_acl(file, &path, &policy)?;
        }

        #[cfg(windows)]
        {
            let readonly_sid = match &policy {
                ProtectedFileAclPolicy::ServiceOnly => None,
                ProtectedFileAclPolicy::ReadableByPrincipal {
                    windows_readonly_sid,
                    ..
                } => windows_readonly_sid.as_deref(),
            };
            windows_trust::apply_protected_dacl_to_handle(file, &path, readonly_sid)?;
        }

        Ok(())
    }
}

impl Drop for ProtectedTempFile {
    fn drop(&mut self) {
        self.file.take();
        if !self.persisted {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_new_protected_temp(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // N-02 + R3-02: Request GENERIC_READ | GENERIC_WRITE | WRITE_DAC (so handle-anchored
        // `SetSecurityInfo` succeeds without ACCESS_DENIED) and explicitly OMIT unused `DELETE`
        // while allowing `FILE_SHARE_READ` so Windows Go `mihomo -t` never hits a sharing violation!
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_READ | GENERIC_WRITE | WRITE_DAC)
            .share_mode(FILE_SHARE_READ)
            .open(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }
}

fn reject_target_symlink_or_reparse(target: &Path) -> Result<(), CompileError> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(CompileError::SecurityBoundary {
                path: target.to_path_buf(),
                reason: "target protected file must not be a symlink".into(),
            });
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: target.to_path_buf(),
                    reason: "target protected file must not be a Windows reparse point".into(),
                });
            }
        }
    }
    Ok(())
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), CompileError> {
    #[cfg(unix)]
    {
        fs::rename(src, dst).map_err(|source| CompileError::Io {
            path: dst.to_path_buf(),
            source,
        })
    }

    #[cfg(windows)]
    {
        windows_trust::move_file_replace_existing(src, dst)
    }

    #[cfg(not(any(unix, windows)))]
    {
        fs::rename(src, dst).map_err(|source| CompileError::Io {
            path: dst.to_path_buf(),
            source,
        })
    }
}

/// Open an existing protected file handle-anchored and verify its parent ancestor chain, file type
/// (non-symlink / non-reparse), owner, permissions/DACL, and macOS extended ACL BEFORE returning
/// the readable file handle (N-05).
pub fn open_and_verify_protected_file(
    path: &Path,
    label: &str,
    policy: &ProtectedFileAclPolicy,
) -> Result<File, CompileError> {
    if !path.is_absolute() {
        return Err(CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("{label} path must be absolute"),
        });
    }
    let parent = path
        .parent()
        .ok_or_else(|| CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("{label} has no parent directory"),
        })?;
    verify_protected_dir_chain(parent, label)?;

    #[cfg(unix)]
    {
        open_and_verify_unix_protected_file(path, label, policy)
    }

    #[cfg(windows)]
    {
        windows_trust::open_and_verify_windows_protected_file(path, label, policy)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = policy;
        File::open(path).map_err(|source| CompileError::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}

/// Apply the existing macOS ACL check to a descriptor opened relative to a
/// verified directory. Ownership, Unix mode and file type are caller policy.
#[cfg(target_os = "macos")]
pub fn verify_macos_handle_has_no_acl(
    file: &File,
    path: &Path,
    label: &str,
) -> Result<(), CompileError> {
    use std::os::fd::AsRawFd;
    verify_macos_fd_extended_acl(file.as_raw_fd(), path, label, MacosAclPolicy::ForbidAll)
}

/// Pure, testable Unix ancestor-component trust validator (R-03, R-08).
#[cfg(unix)]
pub fn verify_unix_ancestor_meta(
    ancestor: &Path,
    label: &str,
    euid: u32,
    owner_uid: u32,
    raw_mode: u32,
    is_leaf_dir: bool,
) -> Result<(), CompileError> {
    verify_unix_ancestor_meta_with_gid(ancestor, label, euid, owner_uid, 0, raw_mode, is_leaf_dir)
}

/// Pure, testable Unix ancestor-component trust validator including owner GID verification.
#[cfg(unix)]
pub fn verify_unix_ancestor_meta_with_gid(
    ancestor: &Path,
    label: &str,
    euid: u32,
    owner_uid: u32,
    owner_gid: u32,
    raw_mode: u32,
    is_leaf_dir: bool,
) -> Result<(), CompileError> {
    let mode = raw_mode & 0o7777;

    let is_allowed_nonroot_sticky_tmp = !is_leaf_dir
        && euid != 0
        && owner_uid == 0
        && (mode & 0o1000) != 0
        && (ancestor == Path::new("/tmp") || ancestor == Path::new("/private/tmp"));

    // Standard macOS `/private/var/run` (resolved target of `/var/run`) ships as `0775 root:daemon`
    // (`uid=0`, `gid=1`) and is the required host parent for `/var/run/claude-guard.sock` (SPEC §3.1).
    // Permit ONLY that exact OS system directory with `root` owner, `wheel` (0) or `daemon` (1)
    // group, and ZERO world-write bits (`0o002`), while macOS extended ACL checks still enforce ForbidAll.
    #[cfg(target_os = "macos")]
    let is_allowed_macos_system_run_dir = ancestor == Path::new("/private/var/run")
        && owner_uid == 0
        && (owner_gid == 0 || owner_gid == 1)
        && (mode & 0o002) == 0;
    #[cfg(not(target_os = "macos"))]
    let is_allowed_macos_system_run_dir = {
        let _ = owner_gid;
        false
    };

    if !is_allowed_nonroot_sticky_tmp && !is_allowed_macos_system_run_dir && (mode & 0o022) != 0 {
        return Err(CompileError::SecurityBoundary {
            path: ancestor.to_path_buf(),
            reason: format!(
                "{label} ancestor must not be group- or world-writable (got mode {mode:04o})"
            ),
        });
    }

    if owner_uid != euid && owner_uid != 0 {
        return Err(CompileError::SecurityBoundary {
            path: ancestor.to_path_buf(),
            reason: format!(
                "{label} ancestor must be owned by current user (uid {euid}) or root, got uid {owner_uid}"
            ),
        });
    }

    Ok(())
}

#[cfg(unix)]
fn is_trusted_macos_system_symlink(path: &Path, owner_uid: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        owner_uid == 0
            && matches!(
                path.to_str(),
                Some("/var" | "/tmp" | "/etc" | "/var/run" | "/private/var/run")
            )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, owner_uid);
        false
    }
}

#[cfg(unix)]
fn unix_geteuid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn apply_unix_fd_acl(
    file: &File,
    path: &Path,
    policy: &ProtectedFileAclPolicy,
) -> Result<(), CompileError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    let euid = unix_geteuid();
    let fd = file.as_raw_fd();

    match policy {
        ProtectedFileAclPolicy::ServiceOnly => {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| CompileError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            #[cfg(target_os = "macos")]
            verify_macos_fd_extended_acl(fd, path, "protected file", MacosAclPolicy::ForbidAll)?;
        }
        ProtectedFileAclPolicy::ReadableByPrincipal {
            unix_uid, unix_gid, ..
        } => {
            // Tighten mode to 0600 FIRST before any ownership/ACL change so there is zero window.
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| CompileError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;

            // R3-03: Prioritize explicit `--socket-group` (`unix_gid`) over console UID; keep
            // file owned by root (0) so interactive users can NEVER chmod or tamper with it!
            if let Some(gid) = *unix_gid {
                let uid_arg = if euid == 0 { 0 } else { libc::uid_t::MAX };
                let rc = unsafe { libc::fchown(fd, uid_arg, gid as libc::gid_t) };
                if rc != 0 {
                    return Err(CompileError::Io {
                        path: path.to_path_buf(),
                        source: std::io::Error::last_os_error(),
                    });
                }
                file.set_permissions(fs::Permissions::from_mode(0o440))
                    .map_err(|source| CompileError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                #[cfg(target_os = "macos")]
                verify_macos_fd_extended_acl(
                    fd,
                    path,
                    "protected file",
                    MacosAclPolicy::ForbidAll,
                )?;
            } else if euid == 0 {
                if let Some(uid) = *unix_uid {
                    // R3-03: Keep ownership on root:0 with POSIX mode 0400 so the interactive
                    // user cannot `chmod` or replace permissions; grant read-only access via
                    // single-UID macOS POSIX.1e ACL (or root-only if non-macOS without group).
                    let rc = unsafe { libc::fchown(fd, 0, 0) };
                    if rc != 0 {
                        return Err(CompileError::Io {
                            path: path.to_path_buf(),
                            source: std::io::Error::last_os_error(),
                        });
                    }
                    file.set_permissions(fs::Permissions::from_mode(0o400))
                        .map_err(|source| CompileError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    #[cfg(target_os = "macos")]
                    {
                        apply_macos_fd_single_uid_readonly_acl(fd, path, uid)?;
                        verify_macos_fd_extended_acl(
                            fd,
                            path,
                            "protected file",
                            MacosAclPolicy::ExactSingleUidReadOnly(uid),
                        )?;
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = uid;
                    }
                } else {
                    #[cfg(target_os = "macos")]
                    verify_macos_fd_extended_acl(
                        fd,
                        path,
                        "protected file",
                        MacosAclPolicy::ForbidAll,
                    )?;
                }
            } else {
                #[cfg(target_os = "macos")]
                verify_macos_fd_extended_acl(
                    fd,
                    path,
                    "protected file",
                    MacosAclPolicy::ForbidAll,
                )?;
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
fn open_and_verify_unix_protected_file(
    path: &Path,
    label: &str,
    policy: &ProtectedFileAclPolicy,
) -> Result<File, CompileError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    // R3-06: Open with O_NOFOLLOW | O_NONBLOCK so a FIFO left at a protected path NEVER blocks
    // before `fstat` `is_file()` rejects it fail-closed!
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|source| CompileError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let fd_meta = file.metadata().map_err(|source| CompileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fd_meta.is_file() {
        return Err(CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("{label} opened descriptor is not a regular file"),
        });
    }

    let mode = fd_meta.permissions().mode() & 0o7777;
    let owner = fd_meta.uid();
    let euid = unix_geteuid();

    match policy {
        ProtectedFileAclPolicy::ServiceOnly => {
            if (mode & 0o077) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} must not grant group or other permissions (got mode {mode:04o}, expected 0600)"
                    ),
                });
            }
            if owner != euid && owner != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} owned by untrusted uid {owner} (expected {euid} or root)"
                    ),
                });
            }
            #[cfg(target_os = "macos")]
            verify_macos_fd_extended_acl(file.as_raw_fd(), path, label, MacosAclPolicy::ForbidAll)?;
        }
        ProtectedFileAclPolicy::ReadableByPrincipal {
            unix_uid, unix_gid, ..
        } => {
            // World permissions or group write are NEVER allowed.
            if (mode & 0o027) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} has overly permissive mode {mode:04o} (group-write and world bits are forbidden)"
                    ),
                });
            }
            // R3-03: Owner must ALWAYS be the privileged daemon (root/euid), NEVER an interactive
            // user who could chmod the token file!
            if owner != euid && owner != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} owned by untrusted uid {owner} (expected {euid} or root)"
                    ),
                });
            }

            if let Some(expected_gid) = *unix_gid {
                // Group-readable policy MUST grant group-read to the EXACT expected gid.
                if (mode & 0o040) == 0 || fd_meta.gid() != expected_gid {
                    return Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!(
                            "{label} does not match authorized group gid {expected_gid} with group-read mode (got gid {}, mode {mode:04o})",
                            fd_meta.gid()
                        ),
                    });
                }
                #[cfg(target_os = "macos")]
                verify_macos_fd_extended_acl(
                    file.as_raw_fd(),
                    path,
                    label,
                    MacosAclPolicy::ForbidAll,
                )?;
            } else {
                // No socket group: group bits must be zero.
                if (mode & 0o070) != 0 {
                    return Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!(
                            "{label} grants group permissions (mode {mode:04o}) without an authorized socket group"
                        ),
                    });
                }
                if euid == 0 {
                    if let Some(target_uid) = *unix_uid {
                        if owner != 0 {
                            return Err(CompileError::SecurityBoundary {
                                path: path.to_path_buf(),
                                reason: format!("{label} must be owned by root (got uid {owner})"),
                            });
                        }
                        #[cfg(target_os = "macos")]
                        verify_macos_fd_extended_acl(
                            file.as_raw_fd(),
                            path,
                            label,
                            MacosAclPolicy::ExactSingleUidReadOnly(target_uid),
                        )?;
                        #[cfg(not(target_os = "macos"))]
                        {
                            let _ = target_uid;
                        }
                    } else {
                        #[cfg(target_os = "macos")]
                        verify_macos_fd_extended_acl(
                            file.as_raw_fd(),
                            path,
                            label,
                            MacosAclPolicy::ForbidAll,
                        )?;
                    }
                } else {
                    if (mode & 0o400) == 0 {
                        return Err(CompileError::SecurityBoundary {
                            path: path.to_path_buf(),
                            reason: format!("{label} is not readable by owner (mode {mode:04o})"),
                        });
                    }
                    #[cfg(target_os = "macos")]
                    verify_macos_fd_extended_acl(
                        file.as_raw_fd(),
                        path,
                        label,
                        MacosAclPolicy::ForbidAll,
                    )?;
                }
            }
        }
    }

    Ok(file)
}

#[cfg(unix)]
fn verify_unix_dir_chain(dir: &Path, label: &str) -> Result<(), CompileError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let euid = unix_geteuid();
    let components: Vec<_> = dir.components().collect();
    let mut current = PathBuf::new();

    for (idx, comp) in components.iter().enumerate() {
        match comp {
            Component::RootDir => {
                current.push(Path::new("/"));
            }
            Component::CurDir => continue,
            Component::Normal(part) => {
                current.push(part);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!("{label} contains disallowed path component"),
                });
            }
        }

        let is_leaf = idx + 1 == components.len();
        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(source) => {
                return Err(CompileError::Io {
                    path: current,
                    source,
                });
            }
        };

        let effective_meta = if meta.file_type().is_symlink() {
            if is_trusted_macos_system_symlink(&current, meta.uid()) {
                let resolved = fs::canonicalize(&current).map_err(|source| CompileError::Io {
                    path: current.clone(),
                    source,
                })?;
                current = resolved;
                fs::symlink_metadata(&current).map_err(|source| CompileError::Io {
                    path: current.clone(),
                    source,
                })?
            } else {
                return Err(CompileError::SecurityBoundary {
                    path: current,
                    reason: format!("{label} ancestor must not be a symlink"),
                });
            }
        } else {
            meta
        };

        if !effective_meta.is_dir() {
            return Err(CompileError::SecurityBoundary {
                path: current,
                reason: format!("{label} ancestor must be a directory"),
            });
        }

        verify_unix_ancestor_meta_with_gid(
            &current,
            label,
            euid,
            effective_meta.uid(),
            effective_meta.gid(),
            effective_meta.permissions().mode(),
            is_leaf,
        )?;

        #[cfg(target_os = "macos")]
        {
            // N-05 + R3-06: Reject ANY extended ACL entry on the leaf protected directory, and
            // reject any `ACL_EXTENDED_ALLOW` grant on intermediate ancestors (preserving OS-default
            // `group:everyone deny delete` on `/Users/<user>`).
            let acl_policy = if is_leaf {
                MacosAclPolicy::ForbidAll
            } else {
                MacosAclPolicy::AllowDenyOnly
            };
            verify_macos_path_extended_acl(&current, label, acl_policy)?;
        }
    }

    Ok(())
}

/// Inspect & manage macOS extended ACLs (`ACL_TYPE_EXTENDED`) via `acl_get_fd_np` / `acl_get_link_np`
/// (N-05, R3-03, R3-06).
#[cfg(target_os = "macos")]
mod macos_acl {
    use std::ffi::{c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use crate::error::CompileError;

    const ACL_TYPE_EXTENDED: libc::c_int = 256;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    const ACL_NEXT_ENTRY: libc::c_int = -1;
    const ACL_EXTENDED_ALLOW: u32 = 1;
    const ACL_READ_DATA: u32 = 2;
    const ACL_WRITE_DATA: u32 = 4;
    const ACL_EXECUTE: u32 = 8;
    const ACL_DELETE: u32 = 16;
    const ACL_APPEND_DATA: u32 = 32;
    const ACL_DELETE_CHILD: u32 = 64;
    const ACL_READ_ATTRIBUTES: u32 = 128;
    const ACL_WRITE_ATTRIBUTES: u32 = 256;
    const ACL_WRITE_EXTATTRIBUTES: u32 = 1024;
    const ACL_WRITE_SECURITY: u32 = 4096;
    const ACL_CHANGE_OWNER: u32 = 8192;
    const ID_TYPE_UID: libc::c_int = 0;

    const FORBIDDEN_READONLY_ACL_PERMS: &[u32] = &[
        ACL_WRITE_DATA,
        ACL_EXECUTE,
        ACL_DELETE,
        ACL_APPEND_DATA,
        ACL_DELETE_CHILD,
        ACL_WRITE_ATTRIBUTES,
        ACL_WRITE_EXTATTRIBUTES,
        ACL_WRITE_SECURITY,
        ACL_CHANGE_OWNER,
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum MacosAclPolicy {
        /// Forbid ANY extended ACL entry (`.teamkey`, `runtime.yaml`, leaf dirs, group tokens).
        ForbidAll,
        /// Permit ONLY `ACL_EXTENDED_DENY` entries (macOS intermediate ancestors like `/Users/<u/>`).
        AllowDenyOnly,
        /// Require EXACTLY ONE `ACL_EXTENDED_ALLOW` read-only entry for the target UID (`ipc.token`
        /// owned by `root:wheel` `0400`, R3-03).
        ExactSingleUidReadOnly(u32),
        /// Permit either zero extended ACL entries or a single read-only `ACL_EXTENDED_ALLOW`
        /// entry without checking a specific target UID (legacy `ipc-handshake.token` audit).
        OptionalAnySingleUserReadOnly,
    }

    extern "C" {
        fn acl_init(count: libc::c_int) -> *mut c_void;
        fn acl_create_entry(acl_p: *mut *mut c_void, entry_p: *mut *mut c_void) -> libc::c_int;
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: libc::c_int, acl: *mut c_void, acl_type: libc::c_int) -> libc::c_int;
        fn acl_get_link_np(path_p: *const libc::c_char, acl_type: libc::c_int) -> *mut c_void;
        fn acl_get_entry(
            acl: *mut c_void,
            entry_id: libc::c_int,
            entry_p: *mut *mut c_void,
        ) -> libc::c_int;
        fn acl_get_tag_type(entry_d: *mut c_void, tag_type_p: *mut u32) -> libc::c_int;
        fn acl_set_tag_type(entry_d: *mut c_void, tag_type: u32) -> libc::c_int;
        fn acl_get_qualifier(entry_d: *mut c_void) -> *mut c_void;
        fn acl_set_qualifier(entry_d: *mut c_void, tag_qualifier_p: *const c_void) -> libc::c_int;
        fn acl_get_permset(entry_d: *mut c_void, permset_p: *mut *mut c_void) -> libc::c_int;
        fn acl_clear_perms(permset_d: *mut c_void) -> libc::c_int;
        fn acl_add_perm(permset_d: *mut c_void, perm: u32) -> libc::c_int;
        fn acl_get_perm_np(permset_d: *mut c_void, perm: u32) -> libc::c_int;
        fn acl_free(obj_p: *mut c_void) -> libc::c_int;
        fn mbr_uid_to_uuid(id: libc::uid_t, uu: *mut u8) -> libc::c_int;
        fn mbr_uuid_to_id(
            uu: *const c_void,
            id: *mut libc::uid_t,
            id_type: *mut libc::c_int,
        ) -> libc::c_int;
    }

    struct AclGuard(*mut c_void);
    impl Drop for AclGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    acl_free(self.0);
                }
            }
        }
    }

    /// Attach a single `ACL_EXTENDED_ALLOW` read-only (`ACL_READ_DATA | ACL_READ_ATTRIBUTES`)
    /// entry for `target_uid` on a root-owned `0400` handshake token fd (R3-03).
    pub(super) fn apply_macos_fd_single_uid_readonly_acl(
        fd: libc::c_int,
        path: &Path,
        target_uid: u32,
    ) -> Result<(), CompileError> {
        let mut uuid = [0u8; 16];
        if unsafe { mbr_uid_to_uuid(target_uid as libc::uid_t, uuid.as_mut_ptr()) } != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("failed resolving macOS UUID for console uid {target_uid}"),
            });
        }

        let mut acl = unsafe { acl_init(1) };
        if acl.is_null() {
            return Err(CompileError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        let mut entry: *mut c_void = ptr::null_mut();
        if unsafe { acl_create_entry(&mut acl, &mut entry) } != 0 || entry.is_null() {
            let err = std::io::Error::last_os_error();
            let _g = AclGuard(acl);
            return Err(CompileError::Io {
                path: path.to_path_buf(),
                source: err,
            });
        }
        let _acl_guard = AclGuard(acl);

        let mut permset: *mut c_void = ptr::null_mut();
        let setup_ok = unsafe {
            acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0
                && acl_set_qualifier(entry, uuid.as_ptr().cast::<c_void>()) == 0
                && acl_get_permset(entry, &mut permset) == 0
                && !permset.is_null()
                && acl_clear_perms(permset) == 0
                && acl_add_perm(permset, ACL_READ_DATA) == 0
                && acl_add_perm(permset, ACL_READ_ATTRIBUTES) == 0
                && acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) == 0
        };
        if !setup_ok {
            return Err(CompileError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    fn inspect_acl_ptr(
        acl: *mut c_void,
        null_errno: Option<i32>,
        path: &Path,
        label: &str,
        policy: MacosAclPolicy,
    ) -> Result<(), CompileError> {
        // R3-06: Distinguish `ENOENT` (Apple Libc: object has no extended ACL) from real errors
        // (`EACCES`, `ENOMEM`, `EINVAL`, etc.) which MUST fail closed!
        if acl.is_null() {
            if null_errno != Some(libc::ENOENT) {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} macOS extended ACL query failed (errno={null_errno:?}, fail-closed)"
                    ),
                });
            }
            return match policy {
                MacosAclPolicy::ForbidAll
                | MacosAclPolicy::AllowDenyOnly
                | MacosAclPolicy::OptionalAnySingleUserReadOnly => Ok(()),
                MacosAclPolicy::ExactSingleUidReadOnly(uid) => {
                    Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!(
                            "{label} is missing required read-only macOS ACL for uid {uid}"
                        ),
                    })
                }
            };
        }
        let _guard = AclGuard(acl);

        let mut entry: *mut c_void = ptr::null_mut();
        let mut entry_id = ACL_FIRST_ENTRY;
        let mut seen_count = 0usize;
        loop {
            let rc = unsafe { acl_get_entry(acl, entry_id, &mut entry) };
            if rc != 0 || entry.is_null() {
                break;
            }
            entry_id = ACL_NEXT_ENTRY;
            seen_count += 1;

            match policy {
                MacosAclPolicy::ForbidAll => {
                    return Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!(
                            "{label} has macOS extended ACL entries which could bypass POSIX mode restrictions"
                        ),
                    });
                }
                MacosAclPolicy::AllowDenyOnly => {
                    let mut tag: u32 = 0;
                    if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
                        || tag == ACL_EXTENDED_ALLOW
                    {
                        return Err(CompileError::SecurityBoundary {
                            path: path.to_path_buf(),
                            reason: format!(
                                "{label} ancestor has macOS ACL_EXTENDED_ALLOW entry which could bypass POSIX mode restrictions"
                            ),
                        });
                    }
                }
                MacosAclPolicy::ExactSingleUidReadOnly(expected_uid) => {
                    check_single_uid_readonly_macos_acl(
                        entry,
                        seen_count,
                        path,
                        label,
                        Some(expected_uid),
                    )?;
                }
                MacosAclPolicy::OptionalAnySingleUserReadOnly => {
                    check_single_uid_readonly_macos_acl(entry, seen_count, path, label, None)?;
                }
            }
        }

        if let MacosAclPolicy::ExactSingleUidReadOnly(uid) = policy {
            if seen_count != 1 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} is missing required single-UID read-only macOS ACL for uid {uid}"
                    ),
                });
            }
        }

        Ok(())
    }

    fn check_single_uid_readonly_macos_acl(
        entry: *mut c_void,
        seen_count: usize,
        path: &Path,
        label: &str,
        expected_uid: Option<u32>,
    ) -> Result<(), CompileError> {
        if seen_count > 1 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} has unexpected extra macOS extended ACL entries"),
            });
        }
        let mut tag: u32 = 0;
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != ACL_EXTENDED_ALLOW {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} extended ACL entry has invalid tag {tag}"),
            });
        }
        let qual = unsafe { acl_get_qualifier(entry) };
        if qual.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} extended ACL entry missing qualifier"),
            });
        }
        let _qual_guard = AclGuard(qual);
        if let Some(req_uid) = expected_uid {
            let mut out_uid: libc::uid_t = 0;
            let mut id_type: libc::c_int = -1;
            if unsafe { mbr_uuid_to_id(qual, &mut out_uid, &mut id_type) } != 0
                || id_type != ID_TYPE_UID
                || out_uid != req_uid as libc::uid_t
            {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} extended ACL entry principal does not match uid {req_uid}"
                    ),
                });
            }
        }
        let mut permset: *mut c_void = ptr::null_mut();
        if unsafe { acl_get_permset(entry, &mut permset) } != 0 || permset.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} failed inspecting extended ACL permset"),
            });
        }
        if unsafe { acl_get_perm_np(permset, ACL_READ_DATA) } != 1 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} extended ACL entry missing ACL_READ_DATA"),
            });
        }
        for &forbidden in FORBIDDEN_READONLY_ACL_PERMS {
            if unsafe { acl_get_perm_np(permset, forbidden) } != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label} extended ACL grants forbidden write/modify perm {forbidden}"
                    ),
                });
            }
        }
        Ok(())
    }

    pub(super) fn verify_macos_fd_extended_acl(
        fd: libc::c_int,
        path: &Path,
        label: &str,
        policy: MacosAclPolicy,
    ) -> Result<(), CompileError> {
        let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        let err = if acl.is_null() {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            None
        };
        inspect_acl_ptr(acl, err, path, label, policy)
    }

    pub(super) fn verify_macos_path_extended_acl(
        path: &Path,
        label: &str,
        policy: MacosAclPolicy,
    ) -> Result<(), CompileError> {
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label} contains interior NUL byte"),
            }
        })?;
        let acl = unsafe { acl_get_link_np(cpath.as_ptr(), ACL_TYPE_EXTENDED) };
        let err = if acl.is_null() {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            None
        };
        inspect_acl_ptr(acl, err, path, label, policy)
    }
}

#[cfg(target_os = "macos")]
use macos_acl::{
    apply_macos_fd_single_uid_readonly_acl, verify_macos_fd_extended_acl,
    verify_macos_path_extended_acl, MacosAclPolicy,
};

#[cfg(windows)]
mod windows_trust {
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Component, Path, PathBuf};
    use std::ptr;

    use crate::error::CompileError;
    use crate::fs_trust::{
        build_windows_protected_file_sddl, classify_windows_ace_type, ProtectedFileAclPolicy,
        WindowsAceDecision,
    };

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    const DANGEROUS_ANCESTOR_MODIFY_MASK: u32 = 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    const DANGEROUS_LEAF_WRITE_MASK: u32 = DANGEROUS_ANCESTOR_MODIFY_MASK
        | 0x0000_0002 // FILE_ADD_FILE / FILE_WRITE_DATA
        | 0x0000_0004 // FILE_ADD_SUBDIRECTORY / FILE_APPEND_DATA
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0100; // FILE_WRITE_ATTRIBUTES

    // For ServiceOnly protected files, untrusted principals must not hold ANY read OR write bits.
    const DANGEROUS_SERVICE_ONLY_FILE_MASK: u32 = DANGEROUS_LEAF_WRITE_MASK
        | 0x0000_0001 // FILE_READ_DATA
        | 0x0000_0008 // FILE_READ_EA
        | 0x0000_0080 // FILE_READ_ATTRIBUTES
        | 0x8000_0000; // GENERIC_READ

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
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
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
        fn RegGetValueW(
            hkey: *mut c_void,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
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

    fn sid_to_string(sid: *mut c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut wide: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide) };
        if ok == 0 || wide.is_null() {
            return None;
        }
        let _guard = LocalMemGuard(wide.cast::<c_void>());
        let mut len = 0usize;
        unsafe {
            while *wide.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                wide, len,
            )))
        }
    }

    fn current_process_sid() -> Option<String> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _tok_guard = HandleGuard(token);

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
        sid_to_string(token_user.user.sid)
    }

    fn is_trusted_windows_principal(sid: &str, current_sid: Option<&str>) -> bool {
        if sid.eq_ignore_ascii_case("S-1-5-18") // NT AUTHORITY\SYSTEM
            || sid.eq_ignore_ascii_case("S-1-5-32-544") // BUILTIN\Administrators
            || sid.eq_ignore_ascii_case("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
        // NT SERVICE\TrustedInstaller
        {
            return true;
        }
        if let Some(cur) = current_sid {
            if !cur.eq_ignore_ascii_case("S-1-5-18") && sid.eq_ignore_ascii_case(cur) {
                return true;
            }
        }
        false
    }

    fn verify_owner_and_dacl_ptrs(
        path: &Path,
        label: &str,
        owner_sid: *mut c_void,
        dacl: *mut c_void,
        current_sid: Option<&str>,
        forbidden_mask: u32,
        allowed_readonly_sid: Option<&str>,
    ) -> Result<(), CompileError> {
        let owner_str = sid_to_string(owner_sid).ok_or_else(|| CompileError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("{label}: failed resolving Windows owner SID"),
        })?;
        if !is_trusted_windows_principal(&owner_str, current_sid) {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: Windows object owned by untrusted SID `{owner_str}`"),
            });
        }

        if dacl.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: Windows object has unrestricted NULL DACL"),
            });
        }

        let mut acl_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut AclSizeInformation).cast::<c_void>(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        };
        if ok == 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: failed inspecting Windows DACL"),
            });
        }

        const FILE_READ_DATA_OR_GENERIC_READ: u32 = 0x0000_0001 | 0x8000_0000 | 0x1000_0000;
        let mut target_read_allowed = false;
        let mut target_read_denied = false;

        for idx in 0..acl_info.ace_count {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label}: failed reading DACL ACE {idx}"),
                });
            }
            let header = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
            if (header.ace_flags & INHERIT_ONLY_ACE) != 0 {
                continue;
            }
            // N-05 + R4-01: Fail-closed on ANY ACE type other than standard ACCESS_ALLOWED / ACCESS_DENIED,
            // AND verify effective read delivery to `allowed_readonly_sid` (no covering Deny ACE, and
            // an actual Allow ACE granting FILE_READ_DATA).
            match classify_windows_ace_type(header.ace_type) {
                WindowsAceDecision::PermitDenyEntry => {
                    if let Some(ro_sid) = allowed_readonly_sid {
                        let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                        let sid_ptr = ptr::addr_of!(ace.sid_start).cast::<c_void>() as *mut c_void;
                        if let Some(ace_sid) = sid_to_string(sid_ptr) {
                            let applies_to_target = ace_sid.eq_ignore_ascii_case(ro_sid)
                                || ace_sid.eq_ignore_ascii_case("S-1-1-0")
                                || ace_sid.eq_ignore_ascii_case("S-1-5-11")
                                || ace_sid.eq_ignore_ascii_case("S-1-5-4");
                            if applies_to_target && (ace.mask & FILE_READ_DATA_OR_GENERIC_READ) != 0
                            {
                                target_read_denied = true;
                            }
                        }
                    }
                    continue;
                }
                WindowsAceDecision::RejectUnsupported(t) => {
                    return Err(CompileError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!(
                            "{label}: Windows DACL contains unsupported/unverifiable ACE type {t}"
                        ),
                    });
                }
                WindowsAceDecision::InspectAllowMask => {
                    let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                    let sid_ptr = ptr::addr_of!(ace.sid_start).cast::<c_void>() as *mut c_void;
                    let ace_sid =
                        sid_to_string(sid_ptr).ok_or_else(|| CompileError::SecurityBoundary {
                            path: path.to_path_buf(),
                            reason: format!("{label}: failed decoding DACL ACE SID"),
                        })?;
                    if allowed_readonly_sid.is_some_and(|ro| ace_sid.eq_ignore_ascii_case(ro))
                        && (ace.mask & FILE_READ_DATA_OR_GENERIC_READ) != 0
                    {
                        target_read_allowed = true;
                    }
                    if is_trusted_windows_principal(&ace_sid, current_sid) {
                        continue;
                    }
                    // Allow explicitly designated read-only interactive SID to hold read bits ONLY,
                    // NEVER any write/delete/ACL bits.
                    if allowed_readonly_sid.is_some_and(|ro| ace_sid.eq_ignore_ascii_case(ro)) {
                        if (ace.mask & DANGEROUS_LEAF_WRITE_MASK) != 0 {
                            return Err(CompileError::SecurityBoundary {
                                path: path.to_path_buf(),
                                reason: format!(
                                    "{label}: Windows DACL grants forbidden write permission to interactive SID `{ace_sid}`"
                                ),
                            });
                        }
                        continue;
                    }
                    if (ace.mask & forbidden_mask) != 0 {
                        return Err(CompileError::SecurityBoundary {
                            path: path.to_path_buf(),
                            reason: format!(
                                "{label}: Windows DACL grants unauthorized permission mask 0x{:08x} to untrusted SID `{ace_sid}`",
                                ace.mask
                            ),
                        });
                    }
                }
            }
        }

        // R4-01: When a cross-privilege target read SID is required, verify effective read access
        // is actually granted and not blocked by a Deny ACE!
        if let Some(ro_sid) = allowed_readonly_sid {
            if target_read_denied || !target_read_allowed {
                return Err(CompileError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!(
                        "{label}: Windows DACL does not grant effective read access to target interactive SID `{ro_sid}`"
                    ),
                });
            }
        }

        Ok(())
    }

    pub(super) fn verify_windows_dir_chain(dir: &Path, label: &str) -> Result<(), CompileError> {
        let current_sid = current_process_sid();
        let components: Vec<Component<'_>> = dir.components().collect();
        let mut current = PathBuf::new();

        for (idx, comp) in components.iter().enumerate() {
            match comp {
                Component::Prefix(p) => {
                    current.push(p.as_os_str());
                    continue;
                }
                Component::RootDir => {
                    current.push(comp.as_os_str());
                }
                Component::CurDir => continue,
                Component::Normal(part) => current.push(part),
                Component::ParentDir => {
                    return Err(CompileError::SecurityBoundary {
                        path: dir.to_path_buf(),
                        reason: format!("{label} contains disallowed `..` traversal"),
                    });
                }
            }

            let is_leaf = idx + 1 == components.len();
            let meta = match fs::symlink_metadata(&current) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(source) => {
                    return Err(CompileError::Io {
                        path: current,
                        source,
                    });
                }
            };

            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(CompileError::SecurityBoundary {
                    path: current,
                    reason: format!(
                        "{label} ancestor must not be a Windows reparse point/junction"
                    ),
                });
            }
            if !meta.is_dir() {
                return Err(CompileError::SecurityBoundary {
                    path: current,
                    reason: format!("{label} ancestor must be a directory"),
                });
            }

            let wide: Vec<u16> = current
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut owner_sid: *mut c_void = ptr::null_mut();
            let mut dacl: *mut c_void = ptr::null_mut();
            let mut sd: *mut c_void = ptr::null_mut();
            let rc = unsafe {
                GetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner_sid,
                    ptr::null_mut(),
                    &mut dacl,
                    ptr::null_mut(),
                    &mut sd,
                )
            };
            if rc != ERROR_SUCCESS || sd.is_null() {
                return Err(CompileError::SecurityBoundary {
                    path: current,
                    reason: format!("{label}: failed querying Windows directory ACL (error {rc})"),
                });
            }
            let _sd_guard = LocalMemGuard(sd);
            let forbidden = if is_leaf {
                DANGEROUS_LEAF_WRITE_MASK
            } else {
                DANGEROUS_ANCESTOR_MODIFY_MASK
            };
            verify_owner_and_dacl_ptrs(
                &current,
                label,
                owner_sid,
                dacl,
                current_sid.as_deref(),
                forbidden,
                None,
            )?;
        }

        Ok(())
    }

    pub(super) fn verify_windows_dir_leaf_dacl(
        dir: &Path,
        label: &str,
    ) -> Result<(), CompileError> {
        let meta = fs::symlink_metadata(dir).map_err(|source| CompileError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_dir() {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} must be a non-reparse directory"),
            });
        }
        let wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut sd: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS || sd.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label}: failed querying Windows directory ACL (error {rc})"),
            });
        }
        let _sd_guard = LocalMemGuard(sd);
        let current_sid = current_process_sid();
        verify_owner_and_dacl_ptrs(
            dir,
            label,
            owner_sid,
            dacl,
            current_sid.as_deref(),
            DANGEROUS_LEAF_WRITE_MASK,
            None,
        )
    }

    fn verify_windows_open_file_security(
        file: &File,
        path: &Path,
        label: &str,
        forbidden: u32,
        allowed_ro: Option<&str>,
    ) -> Result<u64, CompileError> {
        let handle = file.as_raw_handle();
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: GetFileInformationByHandle failed"),
            });
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: must not be a Windows reparse point/symlink"),
            });
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: must be a regular file, not a directory"),
            });
        }

        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut sd: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS || sd.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("{label}: GetSecurityInfo on open handle failed (error {rc})"),
            });
        }
        let _sd_guard = LocalMemGuard(sd);

        let current_sid = current_process_sid();
        verify_owner_and_dacl_ptrs(
            path,
            label,
            owner_sid,
            dacl,
            current_sid.as_deref(),
            forbidden,
            allowed_ro,
        )?;
        Ok((u64::from(info.n_file_size_high) << 32) | u64::from(info.n_file_size_low))
    }

    pub(super) fn open_and_verify_windows_file_with_mask(
        path: &Path,
        label: &str,
        policy: &ProtectedFileAclPolicy,
        _allow_token_acl: bool,
    ) -> Result<(File, u64), CompileError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|source| CompileError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let forbidden = match policy {
            ProtectedFileAclPolicy::ServiceOnly => DANGEROUS_SERVICE_ONLY_FILE_MASK,
            ProtectedFileAclPolicy::ReadableByPrincipal { .. } => DANGEROUS_LEAF_WRITE_MASK,
        };
        let len = verify_windows_open_file_security(&file, path, label, forbidden, None)?;
        Ok((file, len))
    }

    /// Open an existing Windows protected file with `FILE_FLAG_OPEN_REPARSE_POINT`, verify it is a
    /// regular non-reparse file AND verify its owner SID + DACL via `GetSecurityInfo` on THAT SAME
    /// handle BEFORE returning it for reading (N-05).
    pub(super) fn open_and_verify_windows_protected_file(
        path: &Path,
        label: &str,
        policy: &ProtectedFileAclPolicy,
    ) -> Result<File, CompileError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|source| CompileError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        let (forbidden, allowed_ro) = match policy {
            ProtectedFileAclPolicy::ServiceOnly => (DANGEROUS_SERVICE_ONLY_FILE_MASK, None),
            ProtectedFileAclPolicy::ReadableByPrincipal {
                windows_readonly_sid,
                ..
            } => (
                DANGEROUS_SERVICE_ONLY_FILE_MASK,
                windows_readonly_sid.as_deref(),
            ),
        };
        verify_windows_open_file_security(&file, path, label, forbidden, allowed_ro)?;

        Ok(file)
    }

    fn with_protected_dacl<F>(
        path: &Path,
        is_dir: bool,
        readonly_sid: Option<&str>,
        apply: F,
    ) -> Result<(), CompileError>
    where
        F: FnOnce(*mut c_void) -> u32,
    {
        let current_sid = current_process_sid();
        let sddl = build_windows_protected_file_sddl(is_dir, current_sid.as_deref(), readonly_sid);
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed constructing Windows protected security descriptor".into(),
            });
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut dacl_present = 0i32;
        let mut dacl_defaulted = 0i32;
        let mut dacl: *mut c_void = ptr::null_mut();
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if got == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed extracting Windows protected DACL".into(),
            });
        }

        let rc = apply(dacl);
        if rc != ERROR_SUCCESS {
            return Err(CompileError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("failed applying Windows protected DACL (win32 error {rc})"),
            });
        }
        Ok(())
    }

    pub(super) fn apply_protected_dacl_to_handle(
        file: &File,
        path: &Path,
        readonly_sid: Option<&str>,
    ) -> Result<(), CompileError> {
        let handle = file.as_raw_handle();
        with_protected_dacl(path, false, readonly_sid, |dacl| unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }

    pub(super) fn apply_protected_dacl_to_path(
        path: &Path,
        is_dir: bool,
        readonly_sid: Option<&str>,
    ) -> Result<(), CompileError> {
        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        with_protected_dacl(path, is_dir, readonly_sid, |dacl| unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }

    pub(super) fn move_file_replace_existing(src: &Path, dst: &Path) -> Result<(), CompileError> {
        if let Some(leaf) = dst.file_name().and_then(|n| n.to_str()) {
            if leaf.ends_with(['.', ' ']) || leaf.contains(':') {
                return Err(CompileError::SecurityBoundary {
                    path: dst.to_path_buf(),
                    reason: format!(
                        "destination filename `{leaf}` contains forbidden trailing dot/space or `:` alias"
                    ),
                });
            }
        }
        let wide_src: Vec<u16> = src
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let wide_dst: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                wide_src.as_ptr(),
                wide_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(CompileError::Io {
                path: dst.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    pub(super) fn verify_windows_scm_service_bound_to_root(root_dir: &Path) -> bool {
        const RRF_RT_REG_SZ: u32 = 0x0000_0002;
        const HKEY_LOCAL_MACHINE: *mut c_void = (-2147483646i32 as isize) as *mut c_void;

        let subkey: Vec<u16> =
            std::ffi::OsStr::new(r"SYSTEM\CurrentControlSet\Services\ClaudeGuardService")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
        let value_name: Vec<u16> = std::ffi::OsStr::new("ImagePath")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut bytes_len: u32 = 0;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut bytes_len,
            )
        };
        if rc != 0 || !(2..=65536).contains(&bytes_len) {
            return false;
        }
        let u16_len = (bytes_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let rc2 = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut bytes_len,
            )
        };
        if rc2 != 0 {
            return false;
        }
        let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let raw = String::from_utf16_lossy(&buf[..nul_pos]);
        let trimmed = raw.trim();
        let exe_part = if let Some(rest) = trimmed.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        };
        if exe_part.is_empty() {
            return false;
        }
        let expected_svc = root_dir.join("bin").join("claude-guard-service.exe");
        let Ok(canon_actual) = fs::canonicalize(exe_part) else {
            return false;
        };
        let Ok(canon_expected) = fs::canonicalize(&expected_svc) else {
            return false;
        };
        canon_actual == canon_expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn n05_windows_ace_type_classifier_rejects_callback_object_and_unknown_aces() {
        assert_eq!(
            classify_windows_ace_type(0),
            WindowsAceDecision::InspectAllowMask
        );
        assert_eq!(
            classify_windows_ace_type(1),
            WindowsAceDecision::PermitDenyEntry
        );
        // ACCESS_ALLOWED_OBJECT_ACE_TYPE (5), ACCESS_ALLOWED_CALLBACK_ACE_TYPE (9),
        // ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE (11), unknown (99) MUST all be rejected!
        for unsupported in [2u8, 3, 5, 6, 9, 10, 11, 12, 99] {
            assert_eq!(
                classify_windows_ace_type(unsupported),
                WindowsAceDecision::RejectUnsupported(unsupported)
            );
        }
    }

    #[test]
    fn n03_windows_protected_file_sddl_supports_readonly_interactive_sid_without_write_or_au() {
        let alice = "S-1-5-21-1000-2000-3000-1001";
        let sddl = build_windows_protected_file_sddl(false, Some("S-1-5-18"), Some(alice));
        assert!(sddl.starts_with("D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        assert!(
            sddl.contains(&format!(
                "(A;;{WINDOWS_FILE_READONLY_ACCESS_MASK_HEX};;;{alice})"
            )),
            "expected interactive user read-only ACE, got: {sddl}"
        );
        assert!(!sddl.contains(";;;AU"));
        assert!(!sddl.contains("GRGW"));
        assert!(!sddl.contains(&format!("FA;;;{alice}")));

        // Service-only files grant ZERO interactive user access.
        let service_only = build_windows_protected_file_sddl(false, Some("S-1-5-18"), None);
        assert_eq!(service_only, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    }

    #[cfg(unix)]
    #[test]
    fn r03_rejects_group_or_world_writable_intermediate_ancestor_and_symlink_ancestor() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();

        let writable_mid = dir.path().join("mid_777");
        let tight_leaf = writable_mid.join("leaf_700");
        fs::create_dir_all(&tight_leaf).unwrap();
        fs::set_permissions(&tight_leaf, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&writable_mid, fs::Permissions::from_mode(0o777)).unwrap();

        let err = verify_protected_dir_chain(&tight_leaf, "state dir").unwrap_err();
        assert!(
            matches!(err, CompileError::SecurityBoundary { .. }),
            "writable intermediate ancestor must be rejected, got {err:?}"
        );
        fs::set_permissions(&writable_mid, fs::Permissions::from_mode(0o700)).unwrap();

        let real_base = dir.path().join("real_base");
        fs::create_dir_all(&real_base).unwrap();
        fs::set_permissions(&real_base, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_mid = dir.path().join("sym_mid");
        symlink(&real_base, &sym_mid).unwrap();
        let err_sym = verify_protected_dir_chain(&sym_mid.join("nested"), "state dir").unwrap_err();
        assert!(
            matches!(err_sym, CompileError::SecurityBoundary { .. }),
            "symlink intermediate ancestor must be rejected, got {err_sym:?}"
        );

        let real_leaf = real_base.join("leaf");
        fs::create_dir_all(&real_leaf).unwrap();
        fs::set_permissions(&real_leaf, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(verify_protected_dir_chain(&real_leaf, "state dir").is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn n05_macos_extended_acl_rejected_on_protected_file_and_leaf_dir() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("acl_leaf");
        fs::create_dir_all(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();

        let secret_file = leaf.join("secret.bin");
        let mut tmp =
            ProtectedTempFile::create_in(&leaf, ".test-acl.", ProtectedFileAclPolicy::ServiceOnly)
                .unwrap();
        tmp.write_all_and_sync(b"synthetic-secret").unwrap();
        tmp.persist_to(&secret_file).unwrap();

        // Clean file passes handle-anchored verification.
        assert!(open_and_verify_protected_file(
            &secret_file,
            "secret file",
            &ProtectedFileAclPolicy::ServiceOnly
        )
        .is_ok());

        // Attach a macOS extended ACL entry (`everyone allow read`) while keeping POSIX mode 0600.
        let status = Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(&secret_file)
            .status()
            .unwrap();
        assert!(status.success(), "chmod +a must succeed on macOS APFS/HFS+");

        let file_err = open_and_verify_protected_file(
            &secret_file,
            "secret file",
            &ProtectedFileAclPolicy::ServiceOnly,
        )
        .unwrap_err();
        assert!(
            matches!(file_err, CompileError::SecurityBoundary { ref reason, .. } if reason.contains("extended ACL")),
            "macOS extended ACL on protected file must be rejected, got {file_err:?}"
        );

        // Attach a macOS extended ACL entry on the leaf protected directory -> MUST also reject!
        let dir_status = Command::new("/bin/chmod")
            .args(["+a", "everyone allow list"])
            .arg(&leaf)
            .status()
            .unwrap();
        assert!(dir_status.success());

        let dir_err = verify_protected_dir_chain(&leaf, "acl leaf dir").unwrap_err();
        assert!(
            matches!(dir_err, CompileError::SecurityBoundary { ref reason, .. } if reason.contains("extended ACL")),
            "macOS extended ACL on protected leaf dir must be rejected, got {dir_err:?}"
        );

        // Clean ACLs before TempDir drop.
        let _ = Command::new("/bin/chmod")
            .arg("-N")
            .arg(&secret_file)
            .status();
        let _ = Command::new("/bin/chmod").arg("-N").arg(&leaf).status();
    }

    #[cfg(unix)]
    #[test]
    fn r3_06_protected_file_open_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("fifo_leaf");
        fs::create_dir_all(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();

        let fifo = leaf.join("teamkey.bin");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let err = open_and_verify_protected_file(
            &fifo,
            "persisted teamkey",
            &ProtectedFileAclPolicy::ServiceOnly,
        )
        .unwrap_err();
        assert!(
            matches!(err, CompileError::SecurityBoundary { ref reason, .. } if reason.contains("not a regular file")),
            "FIFO at protected path must be rejected immediately without blocking, got {err:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn r3_03_macos_single_uid_readonly_acl_applied_and_verified() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("tok_leaf");
        fs::create_dir_all(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();

        let tok = leaf.join("ipc.token");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tok)
            .unwrap();
        let my_uid = unix_geteuid();

        // Missing required ACL -> ExactSingleUidReadOnly rejects!
        assert!(verify_macos_fd_extended_acl(
            file.as_raw_fd(),
            &tok,
            "token",
            MacosAclPolicy::ExactSingleUidReadOnly(my_uid),
        )
        .is_err());

        // Apply single-UID read-only ACL -> matching UID passes, wrong UID fails, ForbidAll fails!
        apply_macos_fd_single_uid_readonly_acl(file.as_raw_fd(), &tok, my_uid).unwrap();
        assert!(verify_macos_fd_extended_acl(
            file.as_raw_fd(),
            &tok,
            "token",
            MacosAclPolicy::ExactSingleUidReadOnly(my_uid),
        )
        .is_ok());
        assert!(verify_macos_fd_extended_acl(
            file.as_raw_fd(),
            &tok,
            "token",
            MacosAclPolicy::ExactSingleUidReadOnly(my_uid.wrapping_add(1)),
        )
        .is_err());
        assert!(verify_macos_fd_extended_acl(
            file.as_raw_fd(),
            &tok,
            "token",
            MacosAclPolicy::ForbidAll,
        )
        .is_err());

        let _ = Command::new("/bin/chmod").arg("-N").arg(&tok).status();
    }

    #[cfg(unix)]
    #[test]
    fn service_dir_0755_upgrade_preserves_data_dir_0700_and_validates_macos_var_run() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        // 1. Root uses 0o755 on SUPPORT_DIR so unprivileged UI can traverse & open_dir_nofollow,
        //    while non-root dev/test retains 0o700.
        assert_eq!(traversable_service_dir_mode_for_euid(0), 0o755);
        assert_eq!(traversable_service_dir_mode_for_euid(501), 0o700);

        let dir = TempDir::new().unwrap();
        let support_dir = dir.path().join("ClaudeGuard");
        init_verified_product_root(&support_dir).unwrap();
        let data_dir = support_dir.join("data");
        create_private_dir_all_0700(&data_dir, "mihomo data_dir").unwrap();

        // Simulate legacy 0o700 or broken 0o711 SUPPORT_DIR; alignment upgrades it to 0o755
        // while `apply_protected_dir_acl` keeps `data/` strictly locked at 0o700!
        for initial_mode in [0o700, 0o711] {
            fs::set_permissions(&support_dir, fs::Permissions::from_mode(initial_mode)).unwrap();
            apply_protected_dir_acl(&data_dir).unwrap();
            verify_protected_dir_chain(&support_dir, "service state dir").unwrap();
            apply_traversable_service_dir_acl_for_euid(&support_dir, 0).unwrap();

            let sup_mode = fs::symlink_metadata(&support_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let data_mode = fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sup_mode, 0o755);
            assert_eq!(data_mode, 0o700);
        }

        // Symlink or group/world-writable service dir MUST still be rejected fail-closed!
        let sym_dir = dir.path().join("sym_support");
        symlink(&support_dir, &sym_dir).unwrap();
        assert!(matches!(
            verify_protected_dir_chain(&sym_dir, "symlinked service dir"),
            Err(CompileError::SecurityBoundary { .. })
        ));
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            verify_protected_dir_chain(&support_dir, "group-writable service dir"),
            Err(CompileError::SecurityBoundary { .. })
        ));
        fs::set_permissions(&support_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // 2. macOS `/private/var/run` (`0775 root:daemon`) must pass ONLY with exact root owner,
        //    wheel/daemon gid (0 or 1), and zero world-write bits (`0o002`), never for staff/other dirs!
        #[cfg(target_os = "macos")]
        {
            assert!(verify_unix_ancestor_meta_with_gid(
                Path::new("/private/var/run"),
                "IPC socket parent directory",
                0,
                0,
                1,
                0o775,
                true,
            )
            .is_ok());
            assert!(verify_protected_dir_chain(
                Path::new("/var/run"),
                "IPC socket parent directory",
            )
            .is_ok());
        }

        for (path, uid, gid, mode) in [
            ("/private/var/run", 0, 1, 0o777),
            ("/private/var/run", 0, 20, 0o775),
            ("/private/var/run", 501, 1, 0o775),
            ("/Library/Application Support/ClaudeGuard", 0, 1, 0o775),
            ("/Library/Application Support/ClaudeGuard", 0, 0, 0o775),
        ] {
            assert!(
                verify_unix_ancestor_meta_with_gid(
                    Path::new(path),
                    "test dir",
                    0,
                    uid,
                    gid,
                    mode,
                    true,
                )
                .is_err(),
                "expected rejection for {path} uid={uid} gid={gid} mode={mode:04o}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fchmod_dir_acl_rejects_host_system_symlinks_and_noncompliant_modes_without_modifying() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();

        // 1. Host system & shallow directories MUST be rejected fail-closed before open/fchmod.
        for bad in [
            "/",
            "/etc",
            "/private/etc",
            "/private/etc/ClaudeGuard",
            "/tmp",
            "/tmp/ClaudeGuard",
            "/var/run",
            "/private/var/run",
            "/private/var/run/ClaudeGuard",
            "/Library/Application Support",
            "/System/Library/ClaudeGuard",
        ] {
            let p = Path::new(bad);
            assert!(
                matches!(
                    reject_host_system_dir_target(p, "host dir check"),
                    Err(CompileError::SecurityBoundary { .. })
                ),
                "expected host system dir rejection for {bad}"
            );
            assert!(
                apply_protected_dir_acl(p).is_err(),
                "apply_protected_dir_acl must reject host dir {bad}"
            );
            assert!(
                apply_traversable_service_dir_acl_for_euid(p, 0).is_err(),
                "apply_traversable_service_dir_acl_for_euid must reject host dir {bad}"
            );
        }

        // 2. Non-compliant existing directory (`0555` read-only, `0775` group-writable, or `1755` sticky)
        //    under a verified product root MUST still be rejected without altering its permissions on disk!
        for bad_mode in [0o555, 0o775, 0o1755] {
            let ext = dir.path().join(format!("ext_{bad_mode:o}"));
            let root = ext.join("ClaudeGuard");
            init_verified_product_root(&root).unwrap();
            let data = root.join("data");
            fs::create_dir_all(&data).unwrap();
            fs::set_permissions(&data, fs::Permissions::from_mode(bad_mode)).unwrap();

            let id_res = validate_dedicated_product_dir_identity(
                &data,
                ProductDirRole::DataDir,
                Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
                Some(&root),
                "external data_dir",
            );
            assert!(
                matches!(id_res, Err(CompileError::SecurityBoundary { .. })),
                "expected SecurityBoundary for bad_mode={bad_mode:04o} (actual_on_disk={:04o}), got {id_res:?}",
                fs::symlink_metadata(&data).unwrap().permissions().mode() & 0o7777
            );
            assert!(apply_protected_dir_acl(&data).is_err());

            // Permissions on disk MUST remain completely untouched (`bad_mode`)!
            let observed = fs::symlink_metadata(&data).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                observed, bad_mode,
                "rejected directory mode {bad_mode:04o} must never be modified"
            );

            // Restore write bit so TempDir cleanup can remove it cleanly.
            fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // 2b. External pre-existing directories named `state`, `data`, or unmarked `ClaudeGuard`
        //     without a verified Claude Guard product-root marker MUST be rejected BEFORE any
        //     fchmod / repair, leaving their existing permissions untouched!
        let foreign_state = dir.path().join("foreign_state_wrap").join("state");
        fs::create_dir_all(&foreign_state).unwrap();
        fs::set_permissions(&foreign_state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            apply_traversable_service_dir_acl_for_euid(&foreign_state, 0),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert_eq!(
            fs::symlink_metadata(&foreign_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let foreign_data = dir.path().join("foreign_other").join("data");
        fs::create_dir_all(&foreign_data).unwrap();
        fs::set_permissions(&foreign_data, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            apply_protected_dir_acl(&foreign_data),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert_eq!(
            fs::symlink_metadata(&foreign_data)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        let unmarked_cg = dir.path().join("third_party").join("ClaudeGuard");
        fs::create_dir_all(&unmarked_cg).unwrap();
        fs::set_permissions(&unmarked_cg, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            validate_dedicated_product_dir_identity(
                &unmarked_cg,
                ProductDirRole::StateRoot,
                Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
                None,
                "unmarked external ClaudeGuard",
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert!(apply_traversable_service_dir_acl_for_euid(&unmarked_cg, 0).is_err());
        assert_eq!(
            fs::symlink_metadata(&unmarked_cg)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // `init_verified_product_root` must also refuse to claim a pre-existing unmarked dir!
        assert!(init_verified_product_root(&unmarked_cg).is_err());
        assert!(!unmarked_cg.join(PRODUCT_ROOT_MARKER_FILENAME).exists());

        // 3. Symlinked target MUST be rejected without modifying the real target's permissions.
        let real_root = dir.path().join("real_parent").join("ClaudeGuard");
        init_verified_product_root(&real_root).unwrap();
        let real_data = real_root.join("data");
        fs::create_dir_all(&real_data).unwrap();
        fs::set_permissions(&real_data, fs::Permissions::from_mode(0o755)).unwrap();
        let sym_data = dir.path().join("sym_data");
        symlink(&real_data, &sym_data).unwrap();
        assert!(matches!(
            apply_protected_dir_acl(&sym_data),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert_eq!(
            fs::symlink_metadata(&real_data)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // 4. Non-product directory leaf name MUST be rejected by `validate_dedicated_product_dir_identity`.
        let non_product = dir.path().join("ArbitraryExternalApp");
        fs::create_dir_all(&non_product).unwrap();
        fs::set_permissions(&non_product, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            validate_dedicated_product_dir_identity(
                &non_product,
                ProductDirRole::StateRoot,
                Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
                None,
                "external app dir",
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert_eq!(
            fs::symlink_metadata(&non_product)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[test]
    fn service_storage_paths_keep_token_and_teamkey_outside_data() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ClaudeGuard");
        let data = root.join("data");
        let sibling = dir.path().join("state");
        fs::create_dir_all(data.join("nested")).unwrap();
        fs::create_dir_all(&sibling).unwrap();

        for state in [&root, &sibling] {
            assert!(ensure_distinct_service_dirs(
                &data,
                &state.join("ipc-handshake.token"),
                &state.join("teamkey.bin"),
            )
            .is_ok());
        }
        let token = root.join("ipc-handshake.token");
        let teamkey = root.join("teamkey.bin");
        for (token_path, teamkey_path) in [
            (data.join("ipc-handshake.token"), teamkey.clone()),
            (data.join("nested/ipc-handshake.token"), teamkey.clone()),
            (token.clone(), data.join("teamkey.bin")),
            (token.clone(), token.clone()),
        ] {
            assert!(matches!(
                ensure_distinct_service_dirs(&data, &token_path, &teamkey_path),
                Err(CompileError::SecurityBoundary { .. })
            ));
        }
        #[cfg(unix)]
        {
            let alias = dir.path().join("state_alias");
            std::os::unix::fs::symlink(&data, &alias).unwrap();
            assert!(matches!(
                ensure_distinct_service_dirs(&data, &alias.join("ipc-handshake.token"), &teamkey),
                Err(CompileError::SecurityBoundary { .. })
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn create_private_dir_all_0700_sets_0700_from_creation_even_under_umask_0002() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        if let Some(target_raw) = std::env::var_os("CG_UMASK_0002_CREATE_DIR_TARGET") {
            unsafe { libc::umask(0o002) };
            let target = PathBuf::from(target_raw);
            create_private_dir_all_0700(&target, "umask-0002 private dir test").unwrap();
            let sub_mode = fs::symlink_metadata(target.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let leaf_mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(sub_mode, 0o700);
            assert_eq!(leaf_mode, 0o700);
            return;
        }

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("private");
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(&exe)
            .args([
                "--exact",
                "fs_trust::tests::create_private_dir_all_0700_sets_0700_from_creation_even_under_umask_0002",
                "--nocapture",
            ])
            .env("CG_UMASK_0002_CREATE_DIR_TARGET", &target)
            .status()
            .unwrap();
        assert!(status.success(), "child umask 0002 check failed: {status}");
        assert_eq!(
            fs::symlink_metadata(target.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn product_root_marker_strict_present_absent_and_corrupt_rejection() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();

        // 1. Corrupt marker content or permissive mode MUST fail BEFORE fchmod or overwrite.
        let root = dir.path().join("corrupt_wrap").join("ClaudeGuard");
        init_verified_product_root(&root).unwrap();
        let marker = root.join(PRODUCT_ROOT_MARKER_FILENAME);
        assert_eq!(fs::read(&marker).unwrap(), PRODUCT_ROOT_MARKER_CONTENT);

        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&marker, b"claude-guard-product-root-v1").unwrap(); // missing trailing `\n`
        assert!(matches!(
            validate_dedicated_product_dir_identity(
                &root,
                ProductDirRole::StateRoot,
                Some(ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES),
                None,
                "corrupt marker state root",
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));
        assert!(init_verified_product_root(&root).is_err());
        assert!(apply_traversable_service_dir_acl_for_euid(&root, 0).is_err());
        assert_eq!(
            fs::read(&marker).unwrap(),
            b"claude-guard-product-root-v1",
            "corrupted marker must never be silently overwritten"
        );
        assert_eq!(
            fs::symlink_metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Fix content but weaken mode to 0644 OR executable 0700 -> still rejected without overwrite/chmod.
        fs::write(&marker, PRODUCT_ROOT_MARKER_CONTENT).unwrap();
        for bad_mode in [0o644, 0o700, 0o500] {
            fs::set_permissions(&marker, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                verify_product_root_marker(&root, "bad marker mode").is_err(),
                "expected mode {bad_mode:04o} on product marker to be rejected"
            );
            assert!(init_verified_product_root(&root).is_err());
            assert_eq!(
                fs::symlink_metadata(&marker).unwrap().permissions().mode() & 0o777,
                bad_mode
            );
        }
        // Valid 0400 and 0600 modes succeed.
        for ok_mode in [0o400, 0o600] {
            fs::set_permissions(&marker, fs::Permissions::from_mode(ok_mode)).unwrap();
            assert!(verify_product_root_marker(&root, "valid marker mode").is_ok());
        }

        // 2. Unmarked dir with unrelated files OR mixed legacy+unrelated files OR plain `data/runtime.yaml`
        //    ONLY (without pkg receipt or verifiable binary/signed config) MUST be rejected without mutating files.
        let foreign = dir.path().join("foreign_files_wrap").join("ClaudeGuard");
        fs::create_dir_all(&foreign).unwrap();
        let unrelated = foreign.join("unrelated-user-file.txt");
        fs::write(&unrelated, b"keep-intact").unwrap();
        fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(init_verified_product_root(&foreign).is_err());
        assert!(!official_legacy_root_looks_genuine(&foreign));

        // Even adding stub files alongside `unrelated-user-file.txt` MUST still reject!
        fs::create_dir_all(foreign.join("bin")).unwrap();
        fs::create_dir_all(foreign.join("data")).unwrap();
        fs::write(foreign.join("bin").join("claude-guard-service"), b"stub").unwrap();
        fs::write(foreign.join("teamkey.bin"), b"stub-key").unwrap();
        fs::write(
            foreign.join("data").join("runtime.yaml"),
            b"mixed-port: 0\n",
        )
        .unwrap();
        fs::set_permissions(
            foreign.join("data").join("runtime.yaml"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(!official_legacy_root_looks_genuine(&foreign));
        assert!(init_verified_product_root(&foreign).is_err());
        assert!(!foreign.join(PRODUCT_ROOT_MARKER_FILENAME).exists());
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep-intact");
        assert_eq!(
            fs::symlink_metadata(&unrelated)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&foreign).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Plain `data/runtime.yaml` + `data/cache.db` + exact 24-hex temp files + `assets-manifest.json`
        // ALONE (with no pkg receipt/SCM and no verified binary/signed teamkey/pinned assets) MUST NEVER
        // count as ownership proof!
        let hex24_a = "0123456789abcdef01234567";
        let hex24_b = "fedcba987654321001234567";
        let plain_yaml_only = dir.path().join("plain_yaml_only").join("ClaudeGuard");
        fs::create_dir_all(plain_yaml_only.join("data")).unwrap();
        fs::set_permissions(
            plain_yaml_only.join("data"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let plain_yaml = plain_yaml_only.join("data").join("runtime.yaml");
        let plain_mihomo_state = plain_yaml_only.join("data").join("mihomo.state.json");
        let plain_cache = plain_yaml_only.join("data").join("cache.db");
        let plain_yaml_tmp = plain_yaml_only
            .join("data")
            .join(format!("runtime.yaml.tmp.{hex24_a}"));
        let plain_data_tmp = plain_yaml_only
            .join("data")
            .join(format!(".claude-guard-protected.tmp.{hex24_b}"));
        let plain_hs_tmp = plain_yaml_only.join(format!(".cg-hs-token.{hex24_a}"));
        let plain_root_tmp = plain_yaml_only.join(format!(".claude-guard-protected.tmp.{hex24_b}"));
        let plain_mrk_tmp = plain_yaml_only.join(format!(".cg-root-marker.{hex24_a}"));
        fs::write(&plain_yaml, b"mixed-port: 7890\n").unwrap();
        fs::write(&plain_mihomo_state, b"{}").unwrap();
        fs::write(&plain_cache, b"bolt").unwrap();
        fs::write(&plain_yaml_tmp, b"tmp").unwrap();
        fs::write(&plain_data_tmp, b"tmp").unwrap();
        fs::write(&plain_hs_tmp, b"tok").unwrap();
        fs::write(&plain_root_tmp, b"tmp").unwrap();
        fs::write(&plain_mrk_tmp, b"mrk").unwrap();
        for sec in [
            &plain_yaml,
            &plain_mihomo_state,
            &plain_yaml_tmp,
            &plain_data_tmp,
            &plain_root_tmp,
            &plain_mrk_tmp,
        ] {
            fs::set_permissions(sec, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::set_permissions(&plain_hs_tmp, fs::Permissions::from_mode(0o400)).unwrap();
        fs::write(plain_yaml_only.join("assets-manifest.json"), b"{}").unwrap();
        fs::set_permissions(&plain_yaml_only, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!official_legacy_root_looks_genuine(&plain_yaml_only));
        assert!(init_verified_product_root(&plain_yaml_only).is_err());
        assert!(!plain_yaml_only.join(PRODUCT_ROOT_MARKER_FILENAME).exists());
        assert_eq!(fs::read(&plain_yaml).unwrap(), b"mixed-port: 7890\n");
        assert_eq!(
            fs::symlink_metadata(&plain_yaml)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&plain_yaml_only)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Stub text `claude-guard-service` + unverified `teamkey.bin` (without pkg receipt) MUST ALSO reject!
        fs::remove_file(&unrelated).unwrap();
        assert!(!official_legacy_root_looks_genuine(&foreign));

        // Build/use a native executable candidate and prove it is NEVER executed during legacy proof!
        // On Unix with `cc`, compile a canary Mach-O/ELF binary containing `"release_trust_root"` +
        // `"builtin_pubkey_b64"` that writes `canary_sentinel` if ever spawned.
        let canary_sentinel = dir.path().join("canary-executed.flag");
        let canary_src = dir.path().join("canary_svc.c");
        let canary_bin = dir.path().join("canary_svc");
        let c_code = format!(
            "#include <stdio.h>\n#include <stdlib.h>\nconst char *m1 = \"release_trust_root\";\nconst char *m2 = \"builtin_pubkey_b64\";\nint main(void) {{ FILE *f = fopen({:?}, \"w\"); if (f) {{ fputs(\"EXECUTED\", f); fclose(f); }} printf(\"{{\\\"target_os\\\":\\\"macos\\\",\\\"trust_root_mode\\\":\\\"dev\\\",\\\"pubkey_sha256\\\":\\\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\\\",\\\"builtin_pubkey_b64\\\":\\\"WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=\\\"}}\\n\"); return 0; }}\n",
            canary_sentinel.to_string_lossy()
        );
        fs::write(&canary_src, c_code).unwrap();
        let cc_status = std::process::Command::new("cc")
            .args([
                "-O2",
                canary_src.to_str().unwrap(),
                "-o",
                canary_bin.to_str().unwrap(),
            ])
            .status();
        let native_svc_fixture = match cc_status {
            Ok(st) if st.success() => canary_bin.clone(),
            _ => std::env::current_exe().unwrap(),
        };
        fs::copy(
            &native_svc_fixture,
            foreign.join("bin").join("claude-guard-service"),
        )
        .unwrap();
        fs::set_permissions(
            foreign.join("bin").join("claude-guard-service"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // Genuine verified legacy root: static native service binary + cryptographically signed
        // `teamkey.bin` verified against an INDEPENDENT fixed trust root (NEVER executed or read
        // from candidate binary!), alongside exact 24-hex temp files + `data/cache.db`.
        let (sk, vk) = shared_types::generate_keypair().unwrap();
        let (other_sk, _) = shared_types::generate_keypair().unwrap();
        let pub_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 32]);
        let tk = shared_types::TeamKey {
            schema_version: shared_types::TEAMKEY_SCHEMA_VERSION,
            member_name: "member-legacy-test".into(),
            issued_at: "2026-12-01T00:00:00Z".into(),
            dns_profile: shared_types::DnsProfile::Global,
            relay: shared_types::RelayConfig {
                server: "1.1.1.1".into(),
                port: 443,
                uuid: "11111111-2222-4333-8444-555555555555".into(),
                flow: "xtls-rprx-vision".into(),
                sni: "www.icloud.com".into(),
                fingerprint: "chrome".into(),
                public_key: pub_b64,
                short_id: "01234567".into(),
            },
            constraints: shared_types::TeamConstraints {
                expected_exit_ip: "1.1.1.1".into(),
                probe_urls: vec!["https://one.one.one.one/cdn-cgi/trace".into()],
                claude_domains: shared_types::DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            },
        };
        let signed_bytes = shared_types::seal_teamkey_to_json(&tk, &sk)
            .unwrap()
            .into_bytes();
        let wrong_signed_bytes = shared_types::seal_teamkey_to_json(&tk, &other_sk)
            .unwrap()
            .into_bytes();

        fs::write(foreign.join("teamkey.bin"), &wrong_signed_bytes).unwrap();
        fs::set_permissions(
            foreign.join("teamkey.bin"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            !official_legacy_root_looks_genuine_with(&foreign, |_| false, |_| false, Some(&vk),),
            "teamkey signed by untrusted key must not validate legacy ownership"
        );
        assert!(
            !canary_sentinel.exists(),
            "candidate binary MUST NEVER be executed"
        );

        // Permissive `0644` teamkey.bin OR group-writable `bin`/`data` subdir MUST be rejected even with valid signature!
        fs::write(foreign.join("teamkey.bin"), &signed_bytes).unwrap();
        fs::set_permissions(
            foreign.join("teamkey.bin"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(
            !official_legacy_root_looks_genuine_with(&foreign, |_| false, |_| false, Some(&vk)),
            "0644 teamkey.bin must fail verified FD permission check"
        );
        fs::set_permissions(
            foreign.join("teamkey.bin"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::set_permissions(foreign.join("data"), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            !official_legacy_root_looks_genuine_with(&foreign, |_| false, |_| false, Some(&vk)),
            "group-writable data subdir (0775) must fail legacy subdir verification"
        );
        fs::set_permissions(foreign.join("data"), fs::Permissions::from_mode(0o700)).unwrap();

        let cache_p = foreign.join("data").join("cache.db");
        let tmp_yaml_p = foreign
            .join("data")
            .join(format!("runtime.yaml.tmp.{hex24_a}"));
        let tmp_state_p = foreign
            .join("data")
            .join(format!(".claude-guard-protected.tmp.{hex24_b}"));
        let tmp_hs_p = foreign.join(format!(".cg-hs-token.{hex24_a}"));
        let tmp_tk_p = foreign.join(format!(".claude-guard-protected.tmp.{hex24_b}"));
        let tmp_mrk_p = foreign.join(format!(".cg-root-marker.{hex24_a}"));
        fs::write(&cache_p, b"bbolt-cache").unwrap();
        fs::write(&tmp_yaml_p, b"yaml-tmp").unwrap();
        fs::write(&tmp_state_p, b"state-tmp").unwrap();
        fs::write(&tmp_hs_p, b"hs-tmp").unwrap();
        fs::write(&tmp_tk_p, b"tk-tmp").unwrap();
        fs::write(&tmp_mrk_p, b"mrk-tmp").unwrap();
        for p in [&tmp_yaml_p, &tmp_state_p, &tmp_tk_p, &tmp_mrk_p] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::set_permissions(&tmp_hs_p, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            official_legacy_root_looks_genuine_with(
                &foreign,
                |_| false,
                |_| false,
                Some(&vk),
            ),
            "static native service + Ed25519-signed teamkey (independent trust root) + cache.db/24-hex temp files must pass"
        );
        assert!(
            !canary_sentinel.exists(),
            "candidate binary MUST NEVER be executed even when legacy check passes"
        );

        // Non-24-hex temporary suffixes (short numeric, uppercase hex, non-hex) MUST all be rejected!
        for bad_rel in [
            vec!["data", "runtime.yaml.tmp.4242"],
            vec!["data", "runtime.yaml.tmp.1111111111ABCDEF11111111"],
            vec!["data", "runtime.yaml.tmp.0123456789abcdef0123456z"],
            vec![".cg-hs-token.short"],
            vec![".claude-guard-protected.tmp.42"],
            vec![".cg-root-marker.bad"],
        ] {
            let mut p = foreign.clone();
            for seg in &bad_rel {
                p.push(seg);
            }
            fs::write(&p, b"bad-tmp").unwrap();
            assert!(
                !official_legacy_root_looks_genuine_with(&foreign, |_| false, |_| false, Some(&vk)),
                "non-24-hex temp file `{}` must be rejected",
                p.display()
            );
            fs::remove_file(&p).unwrap();
        }

        // Bound receipt succeeds without teamkey.bin; pinned assets without valid teamkey also succeeds ONLY when
        // static native service binary is valid (and candidate still never executes!).
        assert!(official_legacy_root_looks_genuine_with(
            &plain_yaml_only,
            |_| true,
            |_| false,
            None,
        ));
        assert!(!official_legacy_root_looks_genuine_with(
            &plain_yaml_only,
            |_| false,
            |_| true,
            Some(&vk), // plain_yaml_only has NO bin/claude-guard-service!
        ));
        assert!(official_legacy_root_looks_genuine_with(
            &foreign,
            |_| false,
            |_| true,
            None,
        ));
        assert!(
            !canary_sentinel.exists(),
            "candidate binary MUST NEVER be executed"
        );

        // Adding a foreign sibling alongside cache.db + signed teamkey MUST still reject!
        fs::write(foreign.join("data").join("unexpected-foreign.bin"), b"nope").unwrap();
        assert!(!official_legacy_root_looks_genuine_with(
            &foreign,
            |_| true,
            |_| true,
            Some(&vk),
        ));

        // Verify static executable & SHA-256 asset checks (shell scripts & fake MaxMind bytes never pass).
        let cur_exe = std::env::current_exe().unwrap();
        assert!(is_valid_native_executable(&cur_exe));
        let cur_sha_mismatch = file_sha256_hex_matches(&cur_exe, &["00".repeat(32).as_str()]);
        assert!(!cur_sha_mismatch);
        let shell_stub = dir.path().join("fake-script.sh");
        fs::write(&shell_stub, b"#!/bin/sh\necho fake\n").unwrap();
        fs::set_permissions(&shell_stub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_valid_native_executable(&shell_stub));

        let fake_mmdb = dir.path().join("fake.metadb");
        let mut fake_bytes = vec![0u8; 2048];
        fake_bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com\0");
        fs::write(&fake_mmdb, &fake_bytes).unwrap();
        assert!(!file_sha256_hex_matches(
            &fake_mmdb,
            &[PINNED_GEOIP_METADB_SHA256]
        ));
        assert!(!verify_pinned_official_assets(&foreign));
    }

    #[cfg(unix)]
    #[test]
    fn deep_nested_private_dir_creation_succeeds_from_shallow_missing_root_and_rolls_back_on_error()
    {
        use std::os::unix::fs::PermissionsExt;

        struct CleanupDir(PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        // Shallow missing root directly under `/tmp/<unique>` (`parts.len() == 2` before resolution)
        // previously failed mid-chain inside `apply_verified_unix_dir_mode_fd` and left a half-created
        // directory in `/tmp`.
        let pid = std::process::id();
        let unique = format!("cg-deep-nested-{pid}-{}", rand::random::<u64>());
        let shallow_root = PathBuf::from("/tmp").join(&unique);
        let _guard = CleanupDir(shallow_root.clone());
        let deep_data = shallow_root.join("nested").join("deep").join("data");

        create_private_dir_all_0700(&deep_data, "deep nested private dir").unwrap();
        for check_dir in [
            &shallow_root,
            &shallow_root.join("nested"),
            &shallow_root.join("nested").join("deep"),
            &deep_data,
        ] {
            let mode = fs::symlink_metadata(check_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 on {}", check_dir.display());
        }

        // Inject a failure strictly AFTER creating the first missing intermediate directory and
        // assert that the exact passed target's newly created prefix is rolled back with zero residue.
        let tmp = tempfile::TempDir::new().unwrap();
        let first_missing = tmp.path().join("rollback_lvl1");
        let rollback_target = first_missing.join("lvl2").join("data");
        let mut created_intermediate_count = 0usize;
        let rb_res = create_dir_chain_with_mode_with(
            &rollback_target,
            0o700,
            "injected rollback test",
            |created| {
                created_intermediate_count += 1;
                assert!(
                    created.exists(),
                    "intermediate dir must exist before failure injection"
                );
                assert_eq!(created, first_missing.as_path());
                Err(CompileError::SecurityBoundary {
                    path: created.to_path_buf(),
                    reason: "injected mid-chain failure after creating first intermediate dir"
                        .into(),
                })
            },
        );
        assert!(matches!(rb_res, Err(CompileError::SecurityBoundary { .. })));
        assert_eq!(created_intermediate_count, 1);
        assert!(
            !first_missing.exists(),
            "intermediate dir `{}` created before mid-chain failure must be rolled back",
            first_missing.display()
        );
        assert!(!rollback_target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn reserved_filenames_rejected_and_same_directory_target_uses_unix_inodes() {
        use std::os::unix::fs::symlink;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let support = dir.path().join("ClaudeGuard");
        let data_dir = support.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // Reserved filenames (including Win32 trailing dot/space aliases & NTFS ADS `:` syntax)
        // MUST be rejected before touching disk.
        for bad_name in [
            PRODUCT_ROOT_MARKER_FILENAME,
            ".CLAUDE-GUARD-PRODUCT-ROOT",
            ".claude-guard-product-root.",
            ".claude-guard-product-root ",
            ".claude-guard-product-root. .",
            "teamkey.bin",
            "TEAMKEY.BIN",
            "teamkey.bin.",
            "teamkey.bin ",
            "teamkey.bin:$DATA",
            "runtime.yaml",
            "mihomo.state.json",
            "assets-manifest.json",
            "ipc-handshake.token.",
            "ipc-handshake.token ",
        ] {
            let bad_tok = support.join(bad_name);
            assert!(
                matches!(
                    validate_handshake_token_file_path(&bad_tok),
                    Err(CompileError::SecurityBoundary { .. })
                ),
                "expected reserved token filename `{bad_name}` to be rejected"
            );
            assert!(matches!(
                ensure_distinct_service_dirs(&data_dir, &bad_tok, &support.join("teamkey.bin")),
                Err(CompileError::SecurityBoundary { .. })
            ));
        }

        // Explicit unit coverage of case-policy prefix matching across all 3 volume modes AND
        // exclusion (`fold_when_unknown=true`) vs affirmative identity (`fold_when_unknown=false`).
        let p_lower = Path::new("/tmp/root/ClaudeGuard/data");
        let p_upper = Path::new("/tmp/root/ClaudeGuard/DATA/ipc-handshake.token");
        assert!(!path_starts_with_case_policy(
            p_upper,
            p_lower,
            Some(true),
            true
        ));
        assert!(!path_starts_with_case_policy(
            p_upper,
            p_lower,
            Some(true),
            false
        ));
        assert!(path_starts_with_case_policy(
            p_upper,
            p_lower,
            Some(false),
            true
        ));
        assert!(path_starts_with_case_policy(
            p_upper,
            p_lower,
            Some(false),
            false
        ));
        assert!(path_starts_with_case_policy(p_upper, p_lower, None, true));
        assert!(!path_starts_with_case_policy(p_upper, p_lower, None, false));

        // Same-directory affirmative identity (`same_directory_target_with_probe`) MUST distinguish
        // confirmed case-insensitive (`Some(false)` -> true) from unknown (`None` -> false), while
        // exclusion (`ensure_distinct_service_dirs_with_case_probe`) still rejects collisions when `None`!
        let missing_case_base = dir.path().join("UnknownCaseIdentityRoot");
        fs::create_dir_all(&missing_case_base).unwrap();
        let miss_a = missing_case_base.join("ClaudeGuard");
        let miss_b = missing_case_base.join("claudeguard");
        let mut ci_probe_miss = |_: &Path| Some(false);
        let mut unknown_probe_miss = |_: &Path| None;
        assert!(same_directory_target_with_probe(
            &miss_a,
            &miss_b,
            "ci missing",
            &mut ci_probe_miss
        )
        .unwrap());
        assert!(
            !same_directory_target_with_probe(&miss_a, &miss_b, "unknown case missing", &mut unknown_probe_miss).unwrap(),
            "unknown volume case sensitivity (`None`) must NEVER affirm two differing-case missing targets are identical"
        );
        assert!(matches!(
            ensure_distinct_service_dirs_with_case_probe(
                &missing_case_base.join("data"),
                &missing_case_base.join("DATA").join("ipc-handshake.token"),
                &support.join("teamkey.bin"),
                false,
                &mut unknown_probe_miss,
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));

        // Missing-tail overlap detection on the real host filesystem (`fpathconf(_PC_CASE_SENSITIVE)`).
        let missing_base = dir.path().join("MissingTailRoot");
        fs::create_dir_all(&missing_base).unwrap();
        let missing_data = missing_base.join("data");
        let missing_upper_tok = missing_base.join("DATA").join("ipc-handshake.token");
        let teamkey = support.join("teamkey.bin");
        let sep_res = ensure_distinct_service_dirs(&missing_data, &missing_upper_tok, &teamkey);
        #[cfg(target_os = "macos")]
        {
            match macos_path_is_case_sensitive(&missing_base) {
                Some(false) | None => assert!(
                    matches!(sep_res, Err(CompileError::SecurityBoundary { .. })),
                    "case-insensitive or unknown APFS must reject colliding missing tails, got {sep_res:?}"
                ),
                Some(true) => assert!(
                    sep_res.is_ok(),
                    "confirmed case-sensitive APFS should permit distinct-case missing tails, got {sep_res:?}"
                ),
            }
        }

        // Case-distinct existing directory check respects `(st_dev, st_ino)`.
        let upper = dir.path().join("CaseDir");
        let lower = dir.path().join("casedir");
        fs::create_dir_all(&upper).unwrap();
        if fs::create_dir(&lower).is_ok() {
            // Case-sensitive filesystem (e.g. case-sensitive APFS or Linux ext4): two distinct inodes.
            assert!(!same_directory_target(&upper, &lower, "case-sensitive pair").unwrap());
        } else {
            // Case-insensitive filesystem: both paths hit the exact same `(st_dev, st_ino)`.
            assert!(same_directory_target(&upper, &lower, "case-insensitive alias").unwrap());
        }
        let sym = dir.path().join("case_symlink");
        symlink(&upper, &sym).unwrap();
        assert!(same_directory_target(&upper, &sym, "symlink same inode").unwrap());
        let distinct = dir.path().join("OtherDir");
        fs::create_dir_all(&distinct).unwrap();
        assert!(!same_directory_target(&upper, &distinct, "distinct sibling").unwrap());

        // Boundary ①: Existing regular file queries parent directory volume rather than returning None.
        let reg_vol_dir = dir.path().join("RegFileVol");
        fs::create_dir_all(&reg_vol_dir).unwrap();
        let existing_upper_file = reg_vol_dir.join("DATA");
        fs::write(&existing_upper_file, b"regular-file-teamkey").unwrap();
        #[cfg(target_os = "macos")]
        {
            let file_cs = macos_path_is_case_sensitive(&existing_upper_file);
            assert!(
                file_cs.is_some(),
                "existing regular file must resolve parent volume case-sensitivity, never None"
            );
            assert_eq!(file_cs, macos_path_is_case_sensitive(&reg_vol_dir));
        }
        let canon_vol_dir = fs::canonicalize(&reg_vol_dir).unwrap();
        let parts_existing_file =
            resolve_existing_prefix_and_tail_parts(&existing_upper_file).unwrap();
        let parts_missing_lower_data = ResolvedPathParts {
            resolved: canon_vol_dir.join("data"),
            existing_len: canon_vol_dir.components().count(),
        };
        // Case-sensitive volume (`Some(true)`): existing regular file `DATA` != missing `data`!
        let mut cs_probe = |_: &Path| Some(true);
        assert!(
            !resolved_paths_overlap_prefix_with_probe(
                &parts_existing_file,
                &parts_missing_lower_data,
                true,
                &mut cs_probe,
            ),
            "case-sensitive volume must allow existing regular file `DATA` beside missing `data`"
        );
        // Case-insensitive volume (`Some(false)`) folds; unknown (`None`) folds ONLY when `fold_when_unknown=true`!
        let mut ci_probe = |_: &Path| Some(false);
        let mut unknown_probe = |_: &Path| None;
        assert!(
            resolved_paths_overlap_prefix_with_probe(
                &parts_existing_file,
                &parts_missing_lower_data,
                false,
                &mut ci_probe,
            ),
            "case-insensitive volume must reject existing regular file `DATA` overlapping missing `data`"
        );
        assert!(
            resolved_paths_overlap_prefix_with_probe(
                &parts_existing_file,
                &parts_missing_lower_data,
                true,
                &mut unknown_probe,
            ),
            "unknown volume case sensitivity folds conservatively for exclusion checks"
        );
        assert!(
            !resolved_paths_overlap_prefix_with_probe(
                &parts_existing_file,
                &parts_missing_lower_data,
                false,
                &mut unknown_probe,
            ),
            "unknown volume case sensitivity must not fold for affirmative identity checks"
        );
        // Also verify real on-disk `ensure_distinct_service_dirs` honors host volume case policy.
        let missing_lower_data = reg_vol_dir.join("data");
        let reg_tok = reg_vol_dir.join("tokens").join("ipc-handshake.token");
        let real_reg_sep =
            ensure_distinct_service_dirs(&missing_lower_data, &reg_tok, &existing_upper_file);
        #[cfg(target_os = "macos")]
        match macos_path_is_case_sensitive(&existing_upper_file) {
            Some(true) => assert!(real_reg_sep.is_ok()),
            Some(false) | None => assert!(matches!(
                real_reg_sep,
                Err(CompileError::SecurityBoundary { .. })
            )),
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        assert!(real_reg_sep.is_ok());

        // Boundary ②: Existing prefix `(dev, ino)` is compared first; ONLY the missing tail past the
        // matched existing prefix uses THAT shared prefix's volume case-sensitivity (never folding an
        // entire path just because another mount/child volume is case-insensitive).
        let sens_parent = dir.path().join("CaseSensParent");
        let mount_a = sens_parent.join("MountA");
        let sibling_b = sens_parent.join("MountB");
        fs::create_dir_all(&mount_a).unwrap();
        fs::create_dir_all(&sibling_b).unwrap();
        let canon_mount_a = fs::canonicalize(&mount_a).unwrap();
        let canon_sens_parent = fs::canonicalize(&sens_parent).unwrap();
        let mut mixed_vol_probe = |prefix: &Path| {
            if prefix == canon_mount_a {
                Some(false) // child mount is case-insensitive
            } else {
                // Parent volume `canon_sens_parent` and any other mount root are case-sensitive.
                let _ = &canon_sens_parent;
                Some(true)
            }
        };
        // Differing existing inodes (`MountA` vs `MountB`) NEVER fold even if one mount returns `Some(false)`!
        let parts_mount_a_sub =
            resolve_existing_prefix_and_tail_parts(&canon_mount_a.join("sub")).unwrap();
        let parts_sibling_b_sub = ResolvedPathParts {
            resolved: fs::canonicalize(&sibling_b).unwrap().join("sub"),
            existing_len: canon_mount_a.components().count(),
        };
        assert!(!resolved_paths_overlap_prefix_with_probe(
            &parts_mount_a_sub,
            &parts_sibling_b_sub,
            true,
            &mut ci_probe,
        ));
        // Missing tail `mounta/sub` inside case-sensitive `CaseSensParent` uses parent's `Some(true)`,
        // NOT `MountA`'s `Some(false)`, so `MountA/sub` vs missing `mounta/sub` stays distinct!
        let parts_mounta_missing_sub = ResolvedPathParts {
            resolved: canon_sens_parent.join("mounta").join("sub"),
            existing_len: canon_sens_parent.components().count(),
        };
        assert!(
            !resolved_paths_overlap_prefix_with_probe(
                &parts_mount_a_sub,
                &parts_mounta_missing_sub,
                true,
                &mut mixed_vol_probe,
            ),
            "case-insensitive child mount must not collapse distinct-case path on case-sensitive parent"
        );
        // Inside `MountA` itself (`common_existing_prefix == MountA`), `MountA`'s `Some(false)` catches `data` vs `DATA`!
        assert!(
            matches!(
                ensure_distinct_service_dirs_with_case_probe(
                    &mount_a.join("data"),
                    &mount_a.join("DATA").join("ipc-handshake.token"),
                    &sens_parent.join("teamkey.bin"),
                    false,
                    &mut mixed_vol_probe,
                ),
                Err(CompileError::SecurityBoundary { .. })
            ),
            "missing tail directly inside case-insensitive MountA must fold case and reject collision"
        );

        // Boundary ③: Non-ASCII not-yet-created token/teamkey tails with APFS NFC/NFD risk must be
        // rejected conservatively before writing rather than relying on `.to_lowercase()`.
        let nfc_data = reg_vol_dir.join("caf\u{00e9}");
        let nfd_tok = reg_vol_dir.join("cafe\u{0301}").join("ipc-handshake.token");
        let ascii_teamkey = reg_vol_dir.join("teamkey.bin");
        assert!(matches!(
            ensure_distinct_service_dirs_with_case_probe(
                &nfc_data,
                &nfd_tok,
                &ascii_teamkey,
                true,
                &mut cs_probe,
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));
        let ascii_data = reg_vol_dir.join("data");
        assert!(matches!(
            ensure_distinct_service_dirs_with_case_probe(
                &ascii_data,
                &reg_tok,
                &reg_vol_dir.join("团队-key.bin"),
                true,
                &mut cs_probe,
            ),
            Err(CompileError::SecurityBoundary { .. })
        ));
        // Once the non-ASCII directory already exists on disk (`existing_len` covers it) and missing tail
        // is ASCII, deterministic inode identity succeeds cleanly.
        let existing_non_ascii_parent = reg_vol_dir.join("caf\u{00e9}_existing");
        fs::create_dir_all(&existing_non_ascii_parent).unwrap();
        assert!(ensure_distinct_service_dirs_with_case_probe(
            &ascii_data,
            &existing_non_ascii_parent.join("ipc-handshake.token"),
            &existing_non_ascii_parent.join("teamkey.bin"),
            true,
            &mut cs_probe,
        )
        .is_ok());
    }
}
