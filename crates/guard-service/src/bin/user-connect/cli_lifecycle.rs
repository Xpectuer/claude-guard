//! Observe the managed terminal child before its first exec. Darwin coalesces
//! NOTE_FORK, which can prove a leaf lifecycle but cannot identify its progeny.
use crate::audit::{self, Audit};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, ExitStatus},
    thread,
    time::Duration,
};
use tokio::time::{timeout, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

struct Watch {
    queue: OwnedFd,
    pid: libc::pid_t,
}

fn change(pid: libc::pid_t) -> libc::kevent {
    libc::kevent {
        ident: pid as usize,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ENABLE,
        fflags: libc::NOTE_FORK | libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}

impl Watch {
    fn attach(pid: libc::pid_t) -> io::Result<Self> {
        if pid <= 1 {
            return Err(io::Error::other("invalid CLI process identity"));
        }
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            || unsafe {
                libc::kevent(
                    fd,
                    &change(pid),
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { queue, pid })
    }

    fn observed_leaf_exit(&self) -> bool {
        let mut result = std::mem::MaybeUninit::<libc::kevent>::uninit();
        let immediate = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let count = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                std::ptr::null(),
                0,
                result.as_mut_ptr(),
                1,
                &immediate,
            )
        };
        if count != 1 {
            return false;
        }
        let event = unsafe { result.assume_init() };
        event.ident == self.pid as usize
            && event.filter == libc::EVFILT_PROC
            && event.flags & libc::EV_ERROR == 0
            && event.fflags == libc::NOTE_EXIT
    }
}

fn monitor(mut socket: UnixStream, recheck: impl FnOnce() -> io::Result<()>) -> io::Result<Watch> {
    let mut child = [0; std::mem::size_of::<libc::pid_t>()];
    socket.read_exact(&mut child)?;
    let watched = Watch::attach(libc::pid_t::from_ne_bytes(child));
    // An unavailable watcher preserves the hold. It need not prevent the
    // otherwise-authorized CLI from running.
    let current = recheck();
    socket.write_all(&[u8::from(current.is_ok())])?;
    current?;
    watched
}

fn monotonic_nanos() -> io::Result<u128> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128)
}

// This runs after fork and before exec. Use only async-signal-safe system
// calls and fixed stack buffers.
fn authorize_exec(socket: &UnixStream, deadline: u128) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let pid = unsafe { libc::getpid() }.to_ne_bytes();
    let mut ack = 0u8;
    if unsafe { libc::write(fd, pid.as_ptr().cast(), pid.len()) } != pid.len() as isize
        || unsafe { libc::read(fd, (&mut ack as *mut u8).cast(), 1) } != 1
        || ack != 1
        || monotonic_nanos()? >= deadline
    {
        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
    }
    Ok(())
}

pub(super) struct ManagedCli {
    child: Child,
    watch: Option<Watch>,
}

impl ManagedCli {
    pub(super) fn spawn(
        mut command: Command,
        expires: Instant,
        audit: Option<&mut Audit>,
        recheck: impl FnOnce() -> io::Result<()> + Send,
    ) -> io::Result<Self> {
        let sample = monotonic_nanos()?;
        let remaining = expires.saturating_duration_since(Instant::now());
        let deadline = sample + remaining.as_nanos();
        let (parent, child) = UnixStream::pair()?;
        for socket in [&parent, &child] {
            socket.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
            socket.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
            let yes: libc::c_int = 1;
            if unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&yes as *const libc::c_int).cast(),
                    std::mem::size_of_val(&yes) as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        thread::scope(|scope| {
            let watching =
                thread::Builder::new().spawn_scoped(scope, move || monitor(parent, recheck))?;
            unsafe { command.pre_exec(move || authorize_exec(&child, deadline)) };
            // Use std's actual exec result. Tokio's higher-level spawn may
            // return an error after successful exec while registering the child.
            let child = audit::spawn_cli(&mut command, audit);
            drop(command);
            let watch = watching.join().ok().and_then(Result::ok);
            let child = child?;
            let watch = watch.filter(|watch| watch.pid as u32 == child.id());
            Ok(Self { child, watch })
        })
    }

    pub(super) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(super) async fn wait(&mut self) -> io::Result<ExitStatus> {
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(super) async fn stop(&mut self) -> io::Result<bool> {
        if self.child.try_wait()?.is_none() {
            self.child.kill()?;
            timeout(Duration::from_secs(3), self.wait()).await??;
        }
        Ok(self.watch.as_ref().is_some_and(Watch::observed_leaf_exit))
    }
}

impl Drop for ManagedCli {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn normal_leaf_and_exec_wrapper_have_positive_exit_evidence() {
        let mut wrapper = Command::new("/bin/sh");
        wrapper.args(["-c", "exec /usr/bin/true"]);
        for command in [Command::new("/usr/bin/true"), wrapper] {
            let mut cli = ManagedCli::spawn(
                command,
                Instant::now() + Duration::from_secs(5),
                None,
                || Ok(()),
            )
            .unwrap();
            assert!(cli.wait().await.unwrap().success());
            assert!(cli.stop().await.unwrap());
        }
    }

    #[tokio::test]
    async fn even_a_fully_reaped_short_lived_fork_is_not_evidence_of_a_leaf() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "/usr/bin/true & wait"]);
        let mut cli = ManagedCli::spawn(
            command,
            Instant::now() + Duration::from_secs(5),
            None,
            || Ok(()),
        )
        .unwrap();
        assert!(cli.wait().await.unwrap().success());
        assert!(!cli.stop().await.unwrap());
    }

    #[tokio::test]
    async fn reaping_a_leaf_without_its_watcher_is_not_closure_evidence() {
        let mut cli = ManagedCli::spawn(
            Command::new("/usr/bin/true"),
            Instant::now() + Duration::from_secs(5),
            None,
            || Ok(()),
        )
        .unwrap();
        assert!(cli.watch.take().is_some());
        assert!(cli.wait().await.unwrap().success());
        assert!(!cli.stop().await.unwrap());
    }

    #[tokio::test]
    async fn a_wrapper_cannot_certify_exit_while_its_detached_child_is_still_live() {
        use shared_types::managed_session::macos::process_identity;
        let fixture = tempfile::tempdir().unwrap();
        let record = fixture.path().join("detached-pid");
        let mut command = Command::new("/usr/bin/perl");
        command
            .args([
                "-MPOSIX=setsid",
                "-e",
                r#"defined(my $child = fork) or die "fork: $!";
               if ($child) { waitpid($child, 0); exit }
               setsid() >= 0 or die "setsid: $!";
               open my $file, ">", $ARGV[0] or die $!;
               print $file $$;
               close $file;
               exec "/bin/sleep", "5" or die $!;"#,
            ])
            .arg(&record);
        let mut cli = ManagedCli::spawn(
            command,
            Instant::now() + Duration::from_secs(5),
            None,
            || Ok(()),
        )
        .unwrap();
        assert!(cli.watch.is_some());
        let uid = unsafe { libc::geteuid() };
        let limit = Instant::now() + Duration::from_secs(3);
        let descendant = loop {
            if let Some(pid) = std::fs::read_to_string(&record)
                .ok()
                .and_then(|line| line.parse::<u32>().ok())
            {
                break process_identity(pid, uid).unwrap().unwrap();
            }
            assert!(Instant::now() < limit, "wrapper did not start its child");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_ne!(cli.id(), descendant.pid);
        assert!(!cli.stop().await.unwrap());
        assert_eq!(
            unsafe { libc::getpgid(descendant.pid as i32) },
            descendant.pid as i32
        );
        assert_eq!(
            process_identity(descendant.pid, uid).unwrap(),
            Some(descendant)
        );
        assert_eq!(
            unsafe { libc::kill(descendant.pid as i32, libc::SIGTERM) },
            0
        );
    }

    #[test]
    fn spawn_failure_and_expired_exec_permission_do_not_start_a_cli() {
        let dir = tempfile::tempdir().unwrap();
        let missing = Command::new(dir.path().join("missing-executable"));
        let result = ManagedCli::spawn(
            missing,
            Instant::now() + Duration::from_secs(5),
            None,
            || Ok(()),
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::NotFound);
        let path = dir.path().join("must-not-exist");
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&path);
        let result = ManagedCli::spawn(command, Instant::now(), None, || Ok(()));
        assert_eq!(result.err().unwrap().raw_os_error(), Some(libc::ECANCELED));
        assert!(!path.exists());
        let mut changed = Command::new("/usr/bin/touch");
        changed.arg(&path);
        let result = ManagedCli::spawn(
            changed,
            Instant::now() + Duration::from_secs(5),
            None,
            || Err(io::Error::other("listener identity changed")),
        );
        assert_eq!(result.err().unwrap().raw_os_error(), Some(libc::ECANCELED));
        assert!(!path.exists());
    }
}
