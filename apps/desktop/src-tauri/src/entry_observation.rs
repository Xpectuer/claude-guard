//! Read-only client for the existing user-connect observation endpoint.
#[cfg(not(feature = "usermode-edition"))]
use crate::os_proc::{
    query_macos_proc_bsd_checked, query_macos_proc_path_checked, ProcInspectStatus,
};
use shared_types::entry_status::EntryStatus;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::UnixStream, task::JoinSet, time::timeout};

#[cfg(not(feature = "usermode-edition"))]
pub(crate) fn identity(pid: u32) -> Option<(String, PathBuf)> {
    let uid = unsafe { libc::geteuid() };
    let ProcInspectStatus::Alive(bsd) = query_macos_proc_bsd_checked(pid, uid).ok()? else {
        return None;
    };
    let stamp = bsd.start_stamp_string();
    let ProcInspectStatus::Alive(path) = query_macos_proc_path_checked(pid, uid, &stamp).ok()?
    else {
        return None;
    };
    Some((stamp, PathBuf::from(path)))
}

#[cfg(feature = "usermode-edition")]
fn identity(pid: u32) -> Option<(shared_types::managed_session::ProcessIdentity, PathBuf)> {
    use shared_types::managed_session::macos::{process_identity, process_path};
    let uid = unsafe { libc::geteuid() };
    let identity = process_identity(pid, uid).ok()??;
    let path = process_path(identity, uid).ok()?;
    Some((identity, path))
}

async fn peer(path: PathBuf, expected: PathBuf) -> Option<EntryStatus> {
    let socket = UnixStream::connect(&path).await.ok()?;
    let cred = socket.peer_cred().ok()?;
    let pid = u32::try_from(cred.pid()?).ok()?;
    if cred.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let id = identity(pid)?;
    if id.1 != expected {
        return None;
    }
    let mut bytes = Vec::new();
    socket.take(4097).read_to_end(&mut bytes).await.ok()?;
    if bytes.len() > 4096 || identity(pid)? != id {
        return None;
    }
    let view: EntryStatus = serde_json::from_slice(&bytes).ok()?;
    if path.file_stem()?.to_str()? != view.generation {
        return None;
    }
    Some(view)
}
pub async fn sessions() -> Vec<EntryStatus> {
    let uid = unsafe { libc::geteuid() };
    let dir = shared_types::entry_status::observation_dir(uid);
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return vec![];
    };
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return vec![];
    }
    let Ok(exe) = std::env::current_exe() else {
        return vec![];
    };
    let Some(expected) = exe
        .parent()
        .and_then(|p| p.join("user-connect").canonicalize().ok())
    else {
        return vec![];
    };
    let Ok(items) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut tasks = JoinSet::new();
    for item in items
        .flatten()
        .filter(|i| i.file_type().is_ok_and(|t| t.is_socket()))
        .take(64)
    {
        tasks.spawn(timeout(
            Duration::from_millis(350),
            peer(item.path(), expected.clone()),
        ));
    }
    let mut result = vec![];
    while let Some(r) = tasks.join_next().await {
        if let Ok(Ok(Some(v))) = r {
            result.push(v);
        }
    }
    result.sort_by(|a, b| (&a.entry, &a.generation).cmp(&(&b.entry, &b.generation)));
    result
}
