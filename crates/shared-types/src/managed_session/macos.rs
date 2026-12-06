use super::{valid_id, Event, Frame, ProcessIdentity, VERSION};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Machine-wide time base used by Darwin's Rust Instant, shared by the runner and UI.
pub fn uptime_ns() -> io::Result<u64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64)
}

/// The PID has to be obtained from a child handle or from the system observer.
/// Only ESRCH or a zombie conclusively indicates that it is gone.
pub fn process_identity(pid: u32, expected_uid: u32) -> io::Result<Option<ProcessIdentity>> {
    let pid_raw = i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| io::Error::other("invalid process identifier"))?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    let got = unsafe {
        libc::proc_pidinfo(
            pid_raw,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if got <= 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    if got != size || info.pbi_uid != expected_uid || info.pbi_pid != pid {
        return Err(io::Error::other("process identity unavailable or changed"));
    }
    const ZOMBIE: u32 = 5;
    if info.pbi_status == ZOMBIE {
        return Ok(None);
    }
    let identity = ProcessIdentity {
        pid,
        started_seconds: info.pbi_start_tvsec,
        started_microseconds: u32::try_from(info.pbi_start_tvusec)
            .map_err(|_| io::Error::other("invalid process timestamp"))?,
    };
    if !identity.valid() {
        return Err(io::Error::other("invalid process identity"));
    }
    Ok(Some(identity))
}

pub fn process_path(identity: ProcessIdentity, expected_uid: u32) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let length = unsafe {
        libc::proc_pidpath(
            identity.pid as libc::pid_t,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if length <= 0 {
        return Err(io::Error::last_os_error());
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&buf)
        .map_err(|_| io::Error::other("truncated process executable path"))?;
    if path.to_bytes().len() != length as usize
        || process_identity(identity.pid, expected_uid)? != Some(identity)
    {
        return Err(io::Error::other("process executable identity changed"));
    }
    let path = Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
    if !path.is_absolute() {
        return Err(io::Error::other("unresolved process executable path"));
    }
    Ok(path.to_owned())
}

pub struct StatusWriter {
    pipe: File,
    atomic_bytes: usize,
    run_id: String,
    seq: u64,
}

fn checked(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

impl StatusWriter {
    /// FD 1 is the dedicated pipe only in supervised mode. Move it to a
    /// close-on-exec descriptor before any subprocess can inherit it.
    pub fn inherit_stdout(run_id: String) -> io::Result<Self> {
        let fd = checked(unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 5) })?;
        let pipe = unsafe { File::from_raw_fd(fd) };
        let writer = Self::from_owned_pipe(pipe, run_id)?;
        let null = OpenOptions::new().write(true).open("/dev/null")?;
        checked(unsafe { libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO) })?;
        Ok(writer)
    }

    /// Take ownership of a write-only pipe for bounded session frames.
    pub fn from_owned_pipe(pipe: File, run_id: String) -> io::Result<Self> {
        use std::os::unix::fs::FileTypeExt;
        let fd = pipe.as_raw_fd();
        let flags = checked(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
        if !valid_id(&run_id)
            || !pipe.metadata()?.file_type().is_fifo()
            || flags & libc::O_ACCMODE != libc::O_WRONLY
        {
            return Err(io::Error::other("expected a dedicated status pipe writer"));
        }
        checked(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        checked(unsafe { libc::fcntl(fd, libc::F_SETNOSIGPIPE, 1) })?;
        let atomic_bytes = unsafe { libc::fpathconf(fd, libc::_PC_PIPE_BUF) };
        if atomic_bytes <= 0 {
            return Err(io::Error::other(
                "status pipe atomic write limit unavailable",
            ));
        }
        Ok(Self {
            pipe,
            atomic_bytes: atomic_bytes as usize,
            run_id,
            seq: 0,
        })
    }

    pub fn send(&mut self, generation: Option<&str>, event: Event) -> io::Result<()> {
        let seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("session sequence overflow"))?;
        let bytes = Frame {
            version: VERSION,
            run_id: self.run_id.clone(),
            generation: generation.map(str::to_owned),
            seq,
            event,
        }
        .encode()?;
        if bytes.len() > self.atomic_bytes || self.pipe.write(&bytes)? != bytes.len() {
            return Err(io::Error::other("unable to write one atomic status frame"));
        }
        self.seq = seq;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_session::tests::RUN;
    use std::io::{BufRead, BufReader};

    #[test]
    fn reader_closure_is_an_error_and_does_not_signal_the_writer() {
        let mut fds = [-1; 2];
        checked(unsafe { libc::pipe(fds.as_mut_ptr()) }).unwrap();
        let mut reader = BufReader::new(unsafe { File::from_raw_fd(fds[0]) });
        let mut writer =
            StatusWriter::from_owned_pipe(unsafe { File::from_raw_fd(fds[1]) }, RUN.into())
                .unwrap();
        writer.send(None, Event::Heartbeat).unwrap();
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).unwrap();
        assert_eq!(Frame::decode(&line).unwrap().seq, 1);
        drop(reader);
        assert_eq!(
            writer.send(None, Event::Heartbeat).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe,
        );
    }

    #[test]
    fn current_process_identity_is_stable() {
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        let identity = process_identity(pid, uid).unwrap().unwrap();
        assert_eq!(identity.pid, pid);
        assert_eq!(process_identity(pid, uid).unwrap(), Some(identity));
        assert_eq!(
            process_path(identity, uid).unwrap(),
            std::env::current_exe().unwrap()
        );
    }
}
