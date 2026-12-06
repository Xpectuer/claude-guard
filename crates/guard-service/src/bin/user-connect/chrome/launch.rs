//! Darwin applies file actions to the new image. No post-fork callback mutates
//! the launcher's descriptors or shares an exec-error channel with Chromium.
use std::{
    ffi::{CString, OsStr},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, process::ExitStatusExt},
    },
    process::ExitStatus,
    ptr,
};
use tokio::signal::unix::{signal, Signal, SignalKind};

fn check(code: libc::c_int) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions {
    fn drop(&mut self) {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut self.0);
        }
    }
}
struct Attr(libc::posix_spawnattr_t);
impl Drop for Attr {
    fn drop(&mut self) {
        unsafe {
            libc::posix_spawnattr_destroy(&mut self.0);
        }
    }
}

struct Strings {
    _storage: Vec<CString>,
    ptrs: Vec<*mut libc::c_char>,
}
impl Strings {
    fn new(values: impl Iterator<Item = impl AsRef<OsStr>>) -> io::Result<Self> {
        let storage = values
            .map(|s| CString::new(s.as_ref().as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let ptrs = storage
            .iter()
            .map(|s| s.as_ptr().cast_mut())
            .chain([ptr::null_mut()])
            .collect();
        Ok(Self {
            _storage: storage,
            ptrs,
        })
    }
}

pub(super) struct Launch {
    actions: Actions,
    attr: Attr,
    _source: OwnedFd,
    args: Strings,
    env: Strings,
    exits: Signal,
}
// The opaque Darwin action/attribute objects have one owner. argv/envp point
// into immutable CString allocations owned by this value, even when it moves.
unsafe impl Send for Launch {}

impl Launch {
    pub(super) fn prepare(
        cmd: &std::process::Command,
        source: OwnedFd,
        own_group: bool,
    ) -> io::Result<Self> {
        // Allocate, never overwrite. The file actions may replace 0..=4 in the
        // child image, so their source must remain distinct and live until spawn.
        let fd = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let source = unsafe { OwnedFd::from_raw_fd(fd) };
        let exits = signal(SignalKind::child())?;
        let args = Strings::new(std::iter::once(cmd.get_program()).chain(cmd.get_args()))?;
        let env = Strings::new(cmd.get_envs().filter_map(|(k, v)| {
            let mut pair = k.to_owned();
            pair.push("=");
            pair.push(v?);
            Some(pair)
        }))?;
        unsafe {
            let mut raw = ptr::null_mut();
            check(libc::posix_spawn_file_actions_init(&mut raw))?;
            let mut actions = Actions(raw);
            for target in 0..=2 {
                let mode = if target == 0 {
                    libc::O_RDONLY
                } else {
                    libc::O_WRONLY
                };
                check(libc::posix_spawn_file_actions_addopen(
                    &mut actions.0,
                    target,
                    c"/dev/null".as_ptr(),
                    mode,
                    0,
                ))?;
            }
            for target in [3, 4] {
                check(libc::posix_spawn_file_actions_adddup2(
                    &mut actions.0,
                    source.as_raw_fd(),
                    target,
                ))?;
            }
            let mut raw = ptr::null_mut();
            check(libc::posix_spawnattr_init(&mut raw))?;
            let mut attr = Attr(raw);
            let mut defaults = std::mem::zeroed();
            if libc::sigemptyset(&mut defaults) < 0
                || libc::sigaddset(&mut defaults, libc::SIGPIPE) < 0
            {
                return Err(io::Error::last_os_error());
            }
            check(libc::posix_spawnattr_setsigdefault(&mut attr.0, &defaults))?;
            let mut flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF;
            if own_group {
                check(libc::posix_spawnattr_setpgroup(&mut attr.0, 0))?;
                flags |= libc::POSIX_SPAWN_SETPGROUP;
            }
            check(libc::posix_spawnattr_setflags(&mut attr.0, flags as _))?;
            Ok(Self {
                actions,
                attr,
                args,
                env,
                _source: source,
                exits,
            })
        }
    }

    pub(super) fn spawn(self) -> io::Result<Child> {
        let mut pid = 0;
        unsafe {
            check(libc::posix_spawn(
                &mut pid,
                self.args.ptrs[0],
                &self.actions.0,
                &self.attr.0,
                self.args.ptrs.as_ptr(),
                self.env.ptrs.as_ptr(),
            ))?;
        }
        Ok(Child::Chrome(NativeChild {
            pid: Some(pid),
            status: None,
            exits: self.exits,
        }))
    }
}

pub struct NativeChild {
    pid: Option<libc::pid_t>,
    status: Option<ExitStatus>,
    exits: Signal,
}
impl NativeChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_some() {
            return Ok(self.status);
        }
        let pid = self
            .pid
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ECHILD))?;
        loop {
            let mut raw = 0;
            match unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) } {
                0 => return Ok(None),
                n if n == pid => {
                    self.pid = None;
                    self.status = Some(ExitStatus::from_raw(raw));
                    return Ok(self.status);
                }
                _ => {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if error.raw_os_error() == Some(libc::ECHILD) {
                        self.pid = None;
                    }
                    return Err(error);
                }
            }
        }
    }
    fn start_kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        // This object alone waits for its original child. Until waitpid reaps
        // it, its PID cannot be reused for a different process.
        if unsafe { libc::kill(self.pid.unwrap(), libc::SIGKILL) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for NativeChild {
    fn drop(&mut self) {
        if self.start_kill().is_err() {
            return;
        }
        if let Some(pid) = self.pid.take() {
            // Cancellation fallback. Normal shutdown waits through the handle.
            let reap = move || {
                while unsafe { libc::waitpid(pid, ptr::null_mut(), 0) } < 0
                    && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                {
                }
            };
            if std::thread::Builder::new()
                .name("chrome-reap".into())
                .spawn(reap)
                .is_err()
            {
                reap();
            }
        }
    }
}

pub enum Child {
    Chrome(NativeChild),
    #[cfg(any(test, not(feature = "release-channel")))]
    Tokio(tokio::process::Child),
}
impl Child {
    pub fn id(&self) -> Option<u32> {
        match self {
            Self::Chrome(child) => child.pid.map(|pid| pid as u32),
            #[cfg(any(test, not(feature = "release-channel")))]
            Self::Tokio(child) => child.id(),
        }
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Chrome(child) => child.try_wait(),
            #[cfg(any(test, not(feature = "release-channel")))]
            Self::Tokio(child) => child.try_wait(),
        }
    }
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Chrome(child) => loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                child
                    .exits
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("child exit signal closed"))?;
            },
            #[cfg(any(test, not(feature = "release-channel")))]
            Self::Tokio(child) => child.wait().await,
        }
    }
    pub async fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Chrome(child) => child.start_kill()?,
            #[cfg(any(test, not(feature = "release-channel")))]
            Self::Tokio(child) => child.start_kill()?,
        }
        self.wait().await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[tokio::test]
    async fn cancellation_retains_and_reaps_the_owned_group_leader() {
        let (_, endpoint) = UnixStream::pair().unwrap();
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("30");
        let mut child = Launch::prepare(&cmd, endpoint.into(), true)
            .unwrap()
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as libc::pid_t;
        assert_eq!(unsafe { libc::getpgid(pid) }, pid);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), child.wait())
                .await
                .is_err()
        );
        assert_eq!(child.id(), Some(pid as u32));
        child.kill().await.unwrap();
        assert_eq!(child.id(), None);
        assert_eq!(child.wait().await.unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(
            unsafe { libc::waitpid(pid, ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}
