use config_compiler::fs_trust::{
    create_private_dir_all_0700, verify_macos_handle_has_no_acl, verify_protected_dir_chain,
};
use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) const STORAGE: &str = "Library/Application Support/ClaudeGuardUserMode";
pub(super) const BUNDLE: &str = "com.team.claude-guard";

pub struct PrivateDir {
    path: PathBuf,
    pub(super) fd: File,
    uid: u32,
    #[cfg(test)]
    pub(super) fail_replacement_sync: std::cell::Cell<bool>,
}

impl PrivateDir {
    fn product_location() -> io::Result<(PathBuf, u32)> {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 || uid != unsafe { libc::getuid() } {
            return Err(io::Error::other(
                "user-mode storage requires the ordinary user",
            ));
        }
        let home = crate::platform_user::resolve_unix_home_dir_for_uid(uid)
            .ok_or_else(|| io::Error::other("user home could not be established"))?;
        Ok((home.join(STORAGE), uid))
    }

    pub fn product(create: bool) -> io::Result<Self> {
        let (root, uid) = Self::product_location()?;
        let bundle = root.join(BUNDLE);
        if create {
            create_private_dir_all_0700(&bundle, "user-mode storage").map_err(io::Error::other)?;
        }
        Self::open(&root, uid)?;
        Self::open(&bundle, uid)
    }

    pub(super) fn recovery_root() -> io::Result<Option<Self>> {
        let (root, uid) = Self::product_location()?;
        Self::recovery_root_at(&root, uid)
    }

    pub(super) fn recovery_root_at(root: &Path, uid: u32) -> io::Result<Option<Self>> {
        verify_protected_dir_chain(root, "user-mode storage").map_err(io::Error::other)?;
        if let Err(e) = fs::symlink_metadata(root) {
            let parent = root
                .parent()
                .ok_or_else(|| io::Error::other("missing storage parent"))?;
            if e.kind() == io::ErrorKind::NotFound
                && parent.canonicalize()? == parent
                && fs::metadata(parent)?.is_dir()
            {
                return Ok(None);
            }
            return Err(e);
        }
        Self::open(root, uid)?;
        Self::open(&root.join(BUNDLE), uid).map(Some)
    }

    pub(super) fn open(path: &Path, uid: u32) -> io::Result<Self> {
        verify_protected_dir_chain(path, "user-mode storage").map_err(io::Error::other)?;
        if path.canonicalize()? != path {
            return Err(io::Error::other("non-canonical user-mode storage"));
        }
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let dir = Self {
            path: path.to_path_buf(),
            fd,
            #[cfg(test)]
            fail_replacement_sync: Default::default(),
            uid,
        };
        dir.recheck()?;
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sync(&self) -> io::Result<()> {
        self.fd.sync_all()
    }

    pub fn move_owned_dir(&self, from: &CStr, to: &CStr, dir: &PrivateDir) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        self.recheck()?;
        dir.recheck()?;
        if !self.same_inode(from, &dir.fd)? {
            return Err(io::Error::other(
                "source profile directory identity changed",
            ));
        }
        let fd = self.fd.as_raw_fd();
        if unsafe { libc::renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_EXCL) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.sync()
    }

    pub fn recheck(&self) -> io::Result<()> {
        verify_protected_dir_chain(&self.path, "user-mode storage").map_err(io::Error::other)?;
        if self.path.canonicalize()? != self.path {
            return Err(io::Error::other("user-mode storage path changed"));
        }
        let open = self.fd.metadata()?;
        let disk = fs::symlink_metadata(&self.path)?;
        if !disk.is_dir()
            || disk.dev() != open.dev()
            || disk.ino() != open.ino()
            || open.uid() != self.uid
            || open.mode() & 0o7777 != 0o700
        {
            return Err(io::Error::other(
                "user-mode storage identity or mode changed",
            ));
        }
        verify_macos_handle_has_no_acl(&self.fd, &self.path, "user-mode storage")
            .map_err(io::Error::other)
    }

    pub fn open_private(&self, name: &CStr, create: bool) -> io::Result<File> {
        check_name(name)?;
        let access = if create {
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL
        } else {
            libc::O_RDONLY
        };
        let fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600 as libc::mode_t as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if let Err(error) = self.verify_private(&file) {
            if create {
                self.unlink_if_same(name, &file)?;
            }
            return Err(error);
        }
        Ok(file)
    }

    fn verify_private(&self, file: &File) -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != self.uid
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::other(
                "expected a singly linked private user-mode file",
            ));
        }
        verify_macos_handle_has_no_acl(file, &self.path, "user-mode file").map_err(io::Error::other)
    }

    pub fn commit_new(&self, from: &CStr, to: &CStr, file: &File) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        self.recheck()?;
        self.verify_private(file)?;
        if !self.same_inode(from, file)? {
            return Err(io::Error::other(
                "temporary user-mode file identity changed",
            ));
        }
        let fd = self.fd.as_raw_fd();
        if unsafe { libc::renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_EXCL) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let verified = self.fd.sync_all().and_then(|()| {
            self.recheck()?;
            self.open_private(to, false)?;
            if !self.same_inode(to, file)? {
                return Err(io::Error::other(
                    "committed user-mode file identity changed",
                ));
            }
            Ok(())
        });
        if let Err(error) = verified {
            self.unlink_if_same(to, file)?;
            self.fd.sync_all()?;
            return Err(error);
        }
        Ok(())
    }

    pub fn unlink_if_same(&self, name: &CStr, file: &File) -> io::Result<()> {
        check_name(name)?;
        if self.same_inode(name, file)?
            && unsafe { libc::unlinkat(self.fd.as_raw_fd(), name.as_ptr(), 0) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // Callers hold the profile slot lock. Readers always see an entire record.
    pub fn replace_record(&self, from: &CStr, to: &CStr, new: &File, old: &File) -> io::Result<()> {
        self.rename_record(from, to, new, old)?;
        self.sync()
    }

    pub(super) fn sync_replacement(&self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_replacement_sync.replace(false) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        self.sync()
    }

    pub(super) fn rename_record(
        &self,
        from: &CStr,
        to: &CStr,
        new: &File,
        old: &File,
    ) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        self.recheck()?;
        if !self.same_inode(from, new)? || !self.same_inode(to, old)? {
            return Err(io::Error::other("active record changed before replacement"));
        }
        let fd = self.fd.as_raw_fd();
        if unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn remove_record(&self, name: &CStr, file: &File) -> io::Result<()> {
        check_name(name)?;
        self.recheck()?;
        if !self.same_inode(name, file)? {
            return Err(io::Error::other("user-mode record identity changed"));
        }
        if unsafe { libc::unlinkat(self.fd.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.sync()
    }

    fn same_inode(&self, name: &CStr, file: &File) -> io::Result<bool> {
        let mut disk: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                &mut disk,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(error);
        }
        let open = file.metadata()?;
        Ok(disk.st_dev as u64 == open.dev() && disk.st_ino == open.ino())
    }
}

fn check_name(name: &CStr) -> io::Result<()> {
    if matches!(name.to_bytes(), b"" | b"." | b"..") || name.to_bytes().contains(&b'/') {
        return Err(io::Error::other("expected a single user-mode file name"));
    }
    Ok(())
}
