use std::path::{Component, Path, PathBuf};

use crate::error::CompileError;

/// Verify the ENTIRE existing ancestor directory chain from filesystem root down to `dir`
/// (R-03, R-08):
/// - Rejects relative paths, `..` traversal components, and any untrusted symlink/reparse point.
/// - Unix: walks `/` component by component; permits ONLY explicit macOS root-owned OS top-level
///   symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`,
///   `/var/run` -> `/private/var/run`); requires every existing ancestor and target directory to
///   be owned by `root` (0) or `euid` and have no group/world write bits (`(mode & 0o022) == 0`),
///   with a narrow non-root test exception for intermediate sticky `/tmp` (`/private/tmp`).
/// - Windows: walks every existing ancestor rejecting reparse points, and verifies owner SID +
///   DACL ACEs on the deepest existing service directory (rejecting non-admin/non-SYSTEM write/
///   delete/modify/take-ownership rights).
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
    let mode = raw_mode & 0o7777;

    // Non-root test runs on Linux/macOS may place TempDirs beneath root-owned sticky `/tmp` or
    // `/private/tmp` (mode 1777). NEVER allow a writable ancestor when running as root (`euid == 0`)
    // or on the leaf parent directory itself.
    let is_allowed_nonroot_sticky_tmp = !is_leaf_dir
        && euid != 0
        && owner_uid == 0
        && (mode & 0o1000) != 0
        && (ancestor == Path::new("/tmp") || ancestor == Path::new("/private/tmp"));

    if !is_allowed_nonroot_sticky_tmp && (mode & 0o022) != 0 {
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
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` has no preconditions.
    unsafe { geteuid() }
}

#[cfg(unix)]
fn verify_unix_dir_chain(dir: &Path, label: &str) -> Result<(), CompileError> {
    use std::fs;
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
                // Remaining subdirectories do not exist yet; every existing ancestor up to this
                // point has already been strictly validated.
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

        verify_unix_ancestor_meta(
            &current,
            label,
            euid,
            effective_meta.uid(),
            effective_meta.permissions().mode(),
            is_leaf,
        )?;
    }

    Ok(())
}

#[cfg(windows)]
mod windows_trust {
    use std::ffi::c_void;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};
    use std::ptr;

    use crate::error::CompileError;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ERROR_SUCCESS: u32 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    // Destructive/takeover directory rights that untrusted principals must NEVER hold on ANY
    // ancestor (allows renaming/deleting protected child directories or hijacking ACLs).
    const DANGEROUS_ANCESTOR_MODIFY_MASK: u32 =
        0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    // Full write/add/modify masks forbidden for untrusted principals on the leaf protected directory.
    const DANGEROUS_LEAF_WRITE_MASK: u32 = DANGEROUS_ANCESTOR_MODIFY_MASK
        | 0x0000_0002 // FILE_ADD_FILE / FILE_WRITE_DATA
        | 0x0000_0004; // FILE_ADD_SUBDIRECTORY / FILE_APPEND_DATA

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

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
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
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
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

        // Aligned buffer (`Vec<usize>`) avoids alignment UB when reading `TokenUser` (R-02).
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
        // In non-SYSTEM dev/test runs, allow current process user SID on TempDir paths.
        if let Some(cur) = current_sid {
            if !cur.eq_ignore_ascii_case("S-1-5-18") && sid.eq_ignore_ascii_case(cur) {
                return true;
            }
        }
        false
    }

    fn verify_dir_owner_and_dacl(
        dir: &Path,
        label: &str,
        current_sid: Option<&str>,
        is_leaf: bool,
    ) -> Result<(), CompileError> {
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

        let owner_str = sid_to_string(owner_sid).ok_or_else(|| CompileError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label}: failed resolving Windows directory owner SID"),
        })?;
        if !is_trusted_windows_principal(&owner_str, current_sid) {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!(
                    "{label}: Windows directory owned by untrusted SID `{owner_str}`"
                ),
            });
        }

        // NULL DACL grants Everyone full control -> fail closed.
        if dacl.is_null() {
            return Err(CompileError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label}: Windows directory has unrestricted NULL DACL"),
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
                path: dir.to_path_buf(),
                reason: format!("{label}: failed inspecting Windows directory DACL"),
            });
        }

        let forbidden_mask = if is_leaf {
            DANGEROUS_LEAF_WRITE_MASK
        } else {
            DANGEROUS_ANCESTOR_MODIFY_MASK
        };

        for idx in 0..acl_info.ace_count {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(CompileError::SecurityBoundary {
                    path: dir.to_path_buf(),
                    reason: format!("{label}: failed reading DACL ACE {idx}"),
                });
            }
            let header = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
            // Skip inherit-only ACEs (e.g. CREATOR OWNER on C:\ProgramData) which do not apply to this directory.
            if (header.ace_flags & INHERIT_ONLY_ACE) != 0 {
                continue;
            }
            if header.ace_type == ACCESS_ALLOWED_ACE_TYPE {
                let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                if (ace.mask & forbidden_mask) != 0 {
                    let sid_ptr = ptr::addr_of!(ace.sid_start).cast::<c_void>() as *mut c_void;
                    let ace_sid =
                        sid_to_string(sid_ptr).ok_or_else(|| CompileError::SecurityBoundary {
                            path: dir.to_path_buf(),
                            reason: format!("{label}: failed decoding DACL ACE SID"),
                        })?;
                    if !is_trusted_windows_principal(&ace_sid, current_sid) {
                        return Err(CompileError::SecurityBoundary {
                            path: dir.to_path_buf(),
                            reason: format!(
                                "{label}: Windows directory DACL grants write/modify permission to untrusted SID `{ace_sid}`"
                            ),
                        });
                    }
                }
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
                    reason: format!("{label} ancestor must not be a Windows reparse point/junction"),
                });
            }
            if !meta.is_dir() {
                return Err(CompileError::SecurityBoundary {
                    path: current,
                    reason: format!("{label} ancestor must be a directory"),
                });
            }

            verify_dir_owner_and_dacl(&current, label, current_sid.as_deref(), is_leaf)?;
        }

        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    #[test]
    fn r03_rejects_group_or_world_writable_intermediate_ancestor_and_symlink_ancestor() {
        let dir = TempDir::new().unwrap();

        // Intermediate directory is world-writable even though leaf directory is 0700 -> MUST reject!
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
        // Restore perms so TempDir cleans up cleanly.
        fs::set_permissions(&writable_mid, fs::Permissions::from_mode(0o700)).unwrap();

        // Symlink intermediate ancestor -> MUST reject!
        let real_base = dir.path().join("real_base");
        let real_leaf = real_base.join("nested");
        fs::create_dir_all(&real_leaf).unwrap();
        fs::set_permissions(&real_base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&real_leaf, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_mid = dir.path().join("sym_mid");
        symlink(&real_base, &sym_mid).unwrap();

        let err_sym = verify_protected_dir_chain(&sym_mid.join("nested"), "state dir").unwrap_err();
        assert!(
            matches!(err_sym, CompileError::SecurityBoundary { .. }),
            "symlink intermediate ancestor must be rejected, got {err_sym:?}"
        );

        // Clean 0700 nested chain passes.
        assert!(verify_protected_dir_chain(&real_leaf, "state dir").is_ok());

        // Root daemon (`euid = 0`) rejects sticky `/tmp` ancestor too.
        assert!(
            verify_unix_ancestor_meta(Path::new("/tmp"), "state dir", 0, 0, 0o1777, false).is_err()
        );
        // Non-root test allows intermediate sticky `/tmp` ancestor, but never as leaf.
        assert!(
            verify_unix_ancestor_meta(Path::new("/tmp"), "state dir", 501, 0, 0o1777, false)
                .is_ok()
        );
        assert!(
            verify_unix_ancestor_meta(Path::new("/tmp"), "state dir", 501, 0, 0o1777, true)
                .is_err()
        );
    }
}
