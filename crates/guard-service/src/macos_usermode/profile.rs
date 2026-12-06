//! Storage and lifetime of the fixed, user-owned persistent Chrome profile.
//! The caller still owns proof verification and the process creation boundary.
use super::PrivateDir;
use serde::{Deserialize, Serialize};
use shared_types::managed_session::{valid_id, ProcessIdentity, SupervisedRun};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

mod recovery;
pub(super) use recovery::boot_time;
pub use recovery::{recover, recover_before_first_launch};

const PROFILE: &str = "managed-chrome";
const OWNER: &CStr = c"managed-chrome.owner";
const FIRST_RELEASE: &CStr = c"managed-chrome.first-release";
const ACTIVE: &CStr = c"managed-chrome.active";
const LOCK: &CStr = c"managed-chrome.lock";
const RESET_PENDING: &CStr = c"managed-chrome.reset-pending";
const SCHEMA: u16 = 1;
const MAX_RECORD: usize = 4096;
const CHROME_HOLDERS: &[&str] = &["SingletonLock", "SingletonSocket", "SingletonCookie"];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    schema: u16,
    uid: u32,
    dev: u64,
    inode: u64,
    canonical: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume_uuid: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Active {
    profile: Ownership,
    run_id: String,
    generation: String,
    owner: ProcessIdentity,
    #[serde(default)]
    resources: Option<Resources>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Resources {
    ports: [u16; 2],
    kernel: ProcessIdentity,
    target: Target,
    #[serde(default)]
    workspace: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
enum Target {
    Reserved,
    Spawning,
    Created(ProcessIdentity),
}

impl Active {
    fn check_closure_identity(&self, closed: &Closed) -> io::Result<()> {
        let resources = self
            .resources
            .as_ref()
            .ok_or_else(|| io::Error::other("记录缺少运行资源"))?;
        let matches_target = match resources.target {
            Target::Reserved => closed.target.is_none(),
            Target::Created(target) => closed.target == Some(target),
            Target::Spawning => closed.target.is_some(),
        };
        if closed.run_id != self.run_id
            || closed.runner != self.owner
            || closed.kernel != resources.kernel
            || closed.ports != resources.ports
            || closed.workspace != resources.workspace
            || !matches_target
            || closed.target.is_some_and(|target| {
                !target.valid() || target == self.owner || target == resources.kernel
            })
        {
            return Err(io::Error::other(
                "活动记录与关闭回执的会话、资源或目标身份不符",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ActiveRecord {
    Established(Active),
    Starting(StartupRecord),
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
pub enum StartupOperation {
    PublicListener,
    Workspace,
    RelayPort,
    RelayProcess,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct StartupRecord {
    run_id: String,
    generation: String,
    runner: ProcessIdentity,
    pending: Option<StartupOperation>,
    public: Option<u16>,
    workspace: Option<PathBuf>,
    relay_port: Option<u16>,
    relay: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_reaped: Option<u32>,
}

pub struct Starting {
    root: PrivateDir,
    active: File,
    record: StartupRecord,
    lock: File,
}

impl Starting {
    pub fn reserve(run: &str, generation: &str, runner: ProcessIdentity) -> io::Result<Self> {
        Self::reserve_in(PrivateDir::product(false)?, run, generation, runner)
    }

    fn reserve_in(
        root: PrivateDir,
        run: &str,
        generation: &str,
        runner: ProcessIdentity,
    ) -> io::Result<Self> {
        if !valid_id(run) || !valid_id(generation) || !runner.valid() {
            return Err(io::Error::other("invalid initializing Chrome identity"));
        }
        let lock = lock(&root)?;
        no_active_session(&root)?;
        let record = StartupRecord {
            run_id: run.into(),
            generation: generation.into(),
            runner,
            pending: None,
            public: None,
            workspace: None,
            relay_port: None,
            relay: None,
            relay_pid: None,
            relay_reaped: None,
        };
        let active = write_record(&root, ACTIVE, &record)?;
        Ok(Self {
            root,
            active,
            record,
            lock,
        })
    }

    fn change(&mut self, change: impl FnOnce(&mut StartupRecord)) -> io::Result<()> {
        let mut record = self.record.clone();
        change(&mut record);
        self.active = rename_active(&self.root, &self.active, &record)?;
        self.record = record;
        self.root.sync_replacement()
    }

    pub fn begin(&mut self, operation: StartupOperation) -> io::Result<()> {
        if self.record.pending.is_some() {
            return Err(io::Error::other("uncertain initialization operation"));
        }
        self.change(|record| record.pending = Some(operation))
    }

    fn complete(
        &mut self,
        operation: StartupOperation,
        f: impl FnOnce(&mut StartupRecord),
    ) -> io::Result<()> {
        if self.record.pending != Some(operation) {
            return Err(io::Error::other("unexpected initialization operation"));
        }
        self.change(|record| {
            f(record);
            record.pending = None;
        })
    }

    pub fn public(&mut self, port: u16) -> io::Result<()> {
        self.complete(StartupOperation::PublicListener, |record| {
            record.public = Some(port)
        })
    }

    pub fn workspace(&mut self, path: PathBuf) -> io::Result<()> {
        self.complete(StartupOperation::Workspace, |record| {
            record.workspace = Some(path)
        })
    }

    pub fn relay_port(&mut self, port: u16) -> io::Result<()> {
        self.complete(StartupOperation::RelayPort, |record| {
            record.relay_port = Some(port)
        })
    }

    /// Associate the PID from the owned child before querying its start time.
    pub fn relay_spawned(&mut self, pid: u32) -> io::Result<()> {
        self.verify_active()?;
        if self.record.pending != Some(StartupOperation::RelayProcess)
            || self.record.relay_pid.is_some()
            || !self.record.valid_relay_pid(pid)
        {
            return Err(io::Error::other("初始化中继与原始子进程句柄的身份不符"));
        }
        self.change(|record| record.relay_pid = Some(pid))
    }

    pub fn relay(&mut self, relay: ProcessIdentity) -> io::Result<()> {
        if !relay.valid() || self.record.relay_pid != Some(relay.pid) {
            return Err(io::Error::other("初始化中继与原始子进程句柄的身份不符"));
        }
        self.complete(StartupOperation::RelayProcess, |record| {
            record.relay = Some(relay)
        })
    }

    /// Called only when the operation is known to have acquired no resources.
    pub fn rejected(&mut self, operation: StartupOperation) -> io::Result<()> {
        self.complete(operation, |_| ())
    }

    pub fn activate(self) -> Result<ManagedPersistent, (io::Error, Box<Self>)> {
        let prepared = (|| {
            let (Some(public), Some(relay_port), Some(kernel)) = (
                self.record.public,
                self.record.relay_port,
                self.record.relay,
            ) else {
                return Err(io::Error::other("Chrome initialization is incomplete"));
            };
            if self.record.pending.is_some() || self.record.workspace.is_none() {
                return Err(io::Error::other("Chrome initialization is incomplete"));
            }
            let (profile, owner) = prepare_profile(&self.root)?;
            let record = Active {
                profile: owner.clone(),
                run_id: self.record.run_id.clone(),
                generation: self.record.generation.clone(),
                owner: self.record.runner,
                resources: Some(Resources {
                    ports: [public, relay_port],
                    kernel,
                    target: Target::Reserved,
                    workspace: self.record.workspace.clone(),
                }),
            };
            let active = replace_active(&self.root, &self.active, &record)?;
            Ok((profile, owner, record, active))
        })();
        match prepared {
            Ok((profile, owner, record, active)) => Ok(ManagedPersistent {
                root: self.root,
                profile,
                owner,
                active,
                record,
                _lock: self.lock,
            }),
            Err(error) => Err((error, Box::new(self))),
        }
    }

    fn verify_active(&self) -> io::Result<()> {
        let active = self.root.open_private(ACTIVE, false)?;
        let (expected, current) = (self.active.metadata()?, active.metadata()?);
        if (expected.dev(), expected.ino()) != (current.dev(), current.ino())
            || read_record::<StartupRecord>(&active)? != self.record
        {
            return Err(io::Error::other("初始化记录已变更"));
        }
        Ok(())
    }

    /// Called after the original child's wait succeeded while this journal owns the lock.
    pub fn record_relay_wait(&mut self, run: &SupervisedRun, pid: u32) -> io::Result<()> {
        self.verify_active()?;
        if self.record.run_id != run.run_id
            || self.record.runner != run.runner
            || self.record.relay_pid != Some(pid)
            || !self.record.valid_relay_pid(pid)
        {
            return Err(io::Error::other("中继回收证据与会话、运行者或子进程不符"));
        }
        if self.record.pending.is_none()
            && (self.record.relay.is_some_and(|relay| relay.pid == pid)
                || self.record.relay_reaped == Some(pid))
        {
            // Recovery can already verify a registered process identity or a saved wait.
            return Ok(());
        }
        // Store the partial fact before any fallible checks of the other resources.
        self.complete(StartupOperation::RelayProcess, |record| {
            record.relay_reaped = Some(pid);
        })
    }

    pub fn finish(self) -> io::Result<bool> {
        self.verify_active()?;
        self.record.check(false)?;
        let untouched = self.record.public.is_none()
            && self.record.workspace.is_none()
            && self.record.relay_port.is_none()
            && self.record.relay.is_none()
            && self.record.relay_reaped.is_none();
        self.record.record_closed(&self.root)?;
        self.root.remove_record(ACTIVE, &self.active)?;
        Ok(untouched)
    }
}

impl StartupRecord {
    fn valid_relay_pid(&self, pid: u32) -> bool {
        pid > 0 && pid <= i32::MAX as u32 && pid != self.runner.pid
    }

    fn check(&self, check_runner: bool) -> io::Result<()> {
        use shared_types::managed_session::macos::process_identity;
        if self.pending.is_some()
            || !valid_id(&self.run_id)
            || !valid_id(&self.generation)
            || !self.runner.valid()
            || self.relay_pid.is_some_and(|pid| {
                !self.valid_relay_pid(pid)
                    || self.relay.map(|relay| relay.pid).or(self.relay_reaped) != Some(pid)
            })
            || self.relay_reaped.is_some_and(|pid| {
                self.relay_pid != Some(pid)
                    || self.relay.is_some()
                    || self.public.is_none()
                    || self.relay_port.is_none()
                    || self.workspace.is_none()
            })
        {
            return Err(io::Error::other("初始化中的资源身份未确认"));
        }
        let uid = unsafe { libc::geteuid() };
        for process in [check_runner.then_some(self.runner), self.relay]
            .into_iter()
            .flatten()
        {
            if process_identity(process.pid, uid)? == Some(process) {
                return Err(io::Error::other("初始化的运行者或中继尚未退出"));
            }
        }
        check_ports([self.public, self.relay_port].into_iter().flatten())?;
        check_workspace(self.workspace.as_deref())
    }

    fn record_closed(&self, root: &PrivateDir) -> io::Result<()> {
        recovery::put_once(root, &startup_closed_name(&self.run_id)?, self)
    }
}

fn startup_closed_name(run: &str) -> io::Result<std::ffi::CString> {
    if !valid_id(run) {
        return Err(io::Error::other("invalid initialization closure identity"));
    }
    Ok(std::ffi::CString::new(format!("startup-closed-{run}")).unwrap())
}

fn replace_active<T: Serialize>(root: &PrivateDir, active: &File, record: &T) -> io::Result<File> {
    let replacement = rename_active(root, active, record)?;
    root.sync()?;
    Ok(replacement)
}

fn rename_active<T: Serialize>(root: &PrivateDir, active: &File, record: &T) -> io::Result<File> {
    let tmp = std::ffi::CString::new(format!(
        ".active-{}",
        hex::encode(rand::random::<[u8; 16]>())
    ))
    .unwrap();
    let replacement = write_record(root, &tmp, record)?;
    root.rename_record(&tmp, ACTIVE, &replacement, active)?;
    Ok(replacement)
}

#[derive(Serialize)]
struct ResetRecord<'a> {
    schema: u16,
    reset_at_ms: i64,
    old_profile: &'a Ownership,
    new_profile: Option<&'a Ownership>,
    needs_initial_sign_in: bool,
    result: &'static str,
}

pub struct ManagedPersistent {
    root: PrivateDir,
    profile: PrivateDir,
    owner: Ownership,
    active: File,
    record: Active,
    _lock: File,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CliRecord {
    pub boot: String,
    // Accept records produced by earlier user-mode builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<libc::pid_t>,
}

/// Reserve a same-boot uninstall hold before entering the final launch gate.
/// PATH wrappers can detach descendants, so their direct exit alone cannot clear it.
pub struct CliActive {
    root: PrivateDir,
    name: std::ffi::CString,
    active: File,
}

impl CliActive {
    pub fn reserve() -> io::Result<Self> {
        Self::reserve_in(PrivateDir::product(true)?)
    }

    pub(super) fn reserve_in(root: PrivateDir) -> io::Result<Self> {
        let id = hex::encode(rand::random::<[u8; 16]>());
        let name = std::ffi::CString::new(format!("cli-{id}.active")).unwrap();
        let active = write_record(
            &root,
            &name,
            &CliRecord {
                boot: boot_uuid()?,
                group: None,
            },
        )?;
        Ok(Self { root, name, active })
    }

    /// The caller proved that the CLI never started or that its observed
    /// lifetime ended without creating descendants.
    pub fn clear_confirmed(self) -> io::Result<()> {
        self.root.remove_record(&self.name, &self.active)
    }
}

fn read_record<T: serde::de::DeserializeOwned>(file: &File) -> io::Result<T> {
    let mut bytes = Vec::new();
    file.take((MAX_RECORD + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RECORD {
        return Err(io::Error::other("user-mode profile record is oversized"));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_record<T: Serialize>(root: &PrivateDir, name: &CStr, data: &T) -> io::Result<File> {
    let bytes = serde_json::to_vec(data)?;
    if bytes.len() > MAX_RECORD {
        return Err(io::Error::other("user-mode profile record is oversized"));
    }
    let temp = std::ffi::CString::new(format!(
        ".profile.{}",
        hex::encode(rand::random::<[u8; 16]>())
    ))
    .expect("temporary profile record name is hexadecimal");
    let mut file = root.open_private(&temp, true)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        root.commit_new(&temp, name, &file)
    })();
    if let Err(error) = result {
        root.unlink_if_same(&temp, &file)?;
        return Err(error);
    }
    Ok(file)
}

fn absent(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

fn no_chrome_holders(profile: &PrivateDir) -> io::Result<()> {
    profile.recheck()?;
    for name in CHROME_HOLDERS {
        if !absent(&profile.path().join(name))? {
            return Err(io::Error::other("Chrome profile holder is present"));
        }
    }
    Ok(())
}

fn no_active_session(root: &PrivateDir) -> io::Result<()> {
    for marker in [ACTIVE, RESET_PENDING] {
        if !absent(&root.path().join(marker.to_str().unwrap()))? {
            return Err(io::Error::other(
                "previous managed Chrome cleanup or reset is unconfirmed",
            ));
        }
    }
    Ok(())
}

fn lock(root: &PrivateDir) -> io::Result<File> {
    let lock = match root.open_private(LOCK, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            root.open_private(LOCK, false)?
        }
        Err(error) => return Err(error),
    };
    lock.try_lock()
        .map_err(|_| io::Error::other("managed Chrome profile is occupied"))?;
    Ok(lock)
}

pub(super) fn boot_uuid() -> io::Result<String> {
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    if unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let raw = buf
        .get(..len)
        .and_then(|b| CStr::from_bytes_with_nul(b).ok())
        .and_then(|c| c.to_str().ok())
        .ok_or_else(|| io::Error::other("invalid boot UUID"))?;
    if !valid_boot_uuid(raw) {
        return Err(io::Error::other("invalid boot UUID"));
    }
    Ok(raw.to_ascii_lowercase())
}

pub(super) fn valid_boot_uuid(raw: &str) -> bool {
    raw.len() == 36
        && raw.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn volume_uuid(dir: &PrivateDir) -> io::Result<String> {
    let mut attrs: libc::attrlist = unsafe { std::mem::zeroed() };
    attrs.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    attrs.volattr = libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID;
    let mut buf = [0u8; 20]; // u32 result length, then the volume's 16-byte UUID
    if unsafe {
        libc::fgetattrlist(
            dir.fd.as_raw_fd(),
            (&mut attrs as *mut libc::attrlist).cast(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if u32::from_ne_bytes(buf[..4].try_into().unwrap()) != 20 || buf[4..].iter().all(|&b| b == 0) {
        return Err(io::Error::other("missing profile volume UUID"));
    }
    Ok(hex::encode(&buf[4..]))
}

impl Ownership {
    fn previous_boot(&self, current: &Self, legacy_before_boot: bool) -> bool {
        match (&self.boot_uuid, &current.boot_uuid) {
            (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
            (None, Some(_)) => legacy_before_boot,
            _ => false,
        }
    }
    fn matches(&self, current: &Self, legacy_before_boot: bool) -> bool {
        self.schema == current.schema
            && self.uid == current.uid
            && self.inode == current.inode
            && self.canonical == current.canonical
            && self.boot_uuid.as_deref().is_none_or(valid_boot_uuid)
            && self.boot_uuid.is_some() == self.volume_uuid.is_some()
            && self
                .volume_uuid
                .as_ref()
                .is_none_or(|id| Some(id) == current.volume_uuid.as_ref())
            && (self.dev == current.dev || self.previous_boot(current, legacy_before_boot))
    }
}

fn check_marker(
    root: &PrivateDir,
    name: &CStr,
    actual: &Ownership,
    boot: i64,
    refresh: bool,
) -> io::Result<()> {
    let file = root.open_private(name, false)?;
    let prior: Ownership = read_record(&file)?;
    if !prior.matches(actual, file.metadata()?.mtime() < boot) {
        return Err(io::Error::other(
            "managed Chrome profile ownership does not match",
        ));
    }
    if refresh && prior != *actual {
        let tmp = std::ffi::CString::new(format!(
            ".owner-{}",
            hex::encode(rand::random::<[u8; 16]>())
        ))
        .unwrap();
        let new = write_record(root, &tmp, actual)?;
        root.replace_record(&tmp, name, &new, &file)?;
    }
    Ok(())
}

// Call only while holding the exclusive profile slot. A retry after either
// replacement accepts both the old validated marker and its new equivalent.
fn refresh_markers(root: &PrivateDir, actual: &Ownership, boot: i64) -> io::Result<()> {
    let first = !absent(&root.path().join(FIRST_RELEASE.to_str().unwrap()))?;
    if first {
        check_marker(root, FIRST_RELEASE, actual, boot, false)?;
    }
    check_marker(root, OWNER, actual, boot, true)?;
    if first {
        check_marker(root, FIRST_RELEASE, actual, boot, true)?;
    }
    Ok(())
}
fn profile_and_ownership(root: &PrivateDir, create: bool) -> io::Result<(PrivateDir, Ownership)> {
    profile_at_boot(root, create, recovery::boot_time()?)
}

fn profile_at_boot(
    root: &PrivateDir,
    create: bool,
    boot: i64,
) -> io::Result<(PrivateDir, Ownership)> {
    let uid = unsafe { libc::geteuid() };
    let path = root.path().join(PROFILE);
    let new_profile = absent(&path)?;
    if new_profile {
        if !create
            || !absent(&root.path().join(OWNER.to_str().unwrap()))?
            || !absent(&root.path().join(FIRST_RELEASE.to_str().unwrap()))?
        {
            return Err(io::Error::other("profile ownership cannot be determined"));
        }
        fs::DirBuilder::new().mode(0o700).create(&path)?;
    }
    let profile = PrivateDir::open(&path, uid)?;
    let meta = fs::symlink_metadata(&path)?;
    let actual = Ownership {
        schema: SCHEMA,
        uid,
        dev: meta.dev(),
        inode: meta.ino(),
        canonical: path,
        boot_uuid: Some(boot_uuid()?),
        volume_uuid: Some(volume_uuid(&profile)?),
    };
    if new_profile {
        write_record(root, OWNER, &actual)?;
    } else {
        check_marker(root, OWNER, &actual, boot, false)?;
    }
    profile.recheck()?;
    Ok((profile, actual))
}

fn first_release(root: &PrivateDir, owner: &Ownership) -> io::Result<bool> {
    match root.open_private(FIRST_RELEASE, false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
        Ok(file)
            if read_record::<Ownership>(&file)?
                .matches(owner, file.metadata()?.mtime() < recovery::boot_time()?) =>
        {
            Ok(true)
        }
        Ok(_) => Err(io::Error::other(
            "first-release record does not match profile",
        )),
    }
}

pub fn needs_initial_sign_in() -> io::Result<bool> {
    let root = match PrivateDir::product(false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        result => result?,
    };
    no_active_session(&root)?;
    if absent(&root.path().join(PROFILE))? && absent(&root.path().join("managed-chrome.owner"))? {
        return Ok(true);
    }
    let (_, owner) = profile_and_ownership(&root, false)?;
    Ok(!first_release(&root, &owner)?)
}

impl ManagedPersistent {
    #[cfg(test)]
    fn reserve_in(
        root: PrivateDir,
        run_id: &str,
        generation: &str,
        owner: ProcessIdentity,
        ports: [u16; 2],
        kernel: ProcessIdentity,
    ) -> io::Result<Self> {
        if !valid_id(run_id) || !valid_id(generation) {
            return Err(io::Error::other("invalid managed Chrome run identity"));
        }
        let exclusive = lock(&root)?;
        no_active_session(&root)?;
        let (profile, ownership) = prepare_profile(&root)?;
        let record = Active {
            profile: ownership.clone(),
            run_id: run_id.into(),
            generation: generation.into(),
            owner,
            resources: Some(Resources {
                ports,
                kernel,
                target: Target::Reserved,
                workspace: None,
            }),
        };
        let active = write_record(&root, ACTIVE, &record)?;
        Ok(Self {
            root,
            profile,
            owner: ownership,
            active,
            record,
            _lock: exclusive,
        })
    }

    fn update_target(&mut self, target: Target) -> io::Result<()> {
        let mut record = self.record.clone();
        record
            .resources
            .as_mut()
            .expect("new reservation has resources")
            .target = target;
        self.active = rename_active(&self.root, &self.active, &record)?;
        self.record = record;
        self.root.sync_replacement()
    }
    pub fn spawning(&mut self) -> io::Result<()> {
        if let Err(error) = self.update_target(Target::Spawning) {
            if matches!(
                self.record.resources.as_ref().map(|r| &r.target),
                Some(Target::Spawning)
            ) {
                // The caller cannot spawn until this method returns successfully.
                self.spawn_refused()?;
            }
            return Err(error);
        }
        Ok(())
    }
    /// The final gate never invoked the already-prepared spawn closure.
    pub fn spawn_refused(&mut self) -> io::Result<()> {
        if !self
            .record
            .resources
            .as_ref()
            .is_some_and(|resources| matches!(resources.target, Target::Spawning))
        {
            return Err(io::Error::other("Chrome 启动阶段不匹配"));
        }
        self.update_target(Target::Reserved)
    }
    pub fn created(&mut self, target: ProcessIdentity) -> io::Result<()> {
        self.update_target(Target::Created(target))
    }

    pub fn path(&self) -> &Path {
        self.profile.path()
    }

    pub fn recheck_for_spawn(&self) -> io::Result<()> {
        self.root.recheck()?;
        no_chrome_holders(&self.profile)
    }

    pub fn record_release(&self) -> io::Result<()> {
        if !first_release(&self.root, &self.owner)? {
            write_record(&self.root, FIRST_RELEASE, &self.owner)?;
        }
        Ok(())
    }

    /// Invoke only after independent process and listener checks for this run.
    pub fn finish(self, closed: &Closed) -> io::Result<()> {
        let stage = |name: &str, e: io::Error| {
            let file = std::ffi::CString::new(format!("close-failure-{}", closed.run_id)).unwrap();
            let record =
                serde_json::json!({"run_id":closed.run_id,"stage":name,"error":e.to_string()});
            let _ = write_record(&self.root, &file, &record);
            io::Error::other(format!("{name}: {e}"))
        };
        let active: Active = read_record(&self.root.open_private(ACTIVE, false)?)?;
        active
            .check_closure_identity(closed)
            .map_err(|e| stage("target_identity", e))?;
        closed
            .check(false)
            .map_err(|e| stage("process_or_port", e))?;
        recovery::clear_idle_holders(&self.profile).map_err(|e| stage("singleton", e))?;
        closed
            .record_in(&self.root)
            .map_err(|e| stage("closed_receipt", e))?;
        self.root.recheck()?;
        self.root
            .remove_record(ACTIVE, &self.active)
            .map_err(|e| stage("active_removal", e))
    }
}

fn prepare_profile(root: &PrivateDir) -> io::Result<(PrivateDir, Ownership)> {
    let (profile, ownership) = profile_and_ownership(root, true)?;
    first_release(root, &ownership)?;
    no_chrome_holders(&profile)?;
    refresh_markers(root, &ownership, recovery::boot_time()?)?;
    Ok((profile, ownership))
}

/// Only the explicitly confirmed reset entry point calls this. The durable
/// pending marker keeps an interrupted reset from silently becoming first use.
pub fn reset() -> io::Result<()> {
    let root = PrivateDir::product(false)?;
    reset_in(&root)
}

fn reset_in(root: &PrivateDir) -> io::Result<()> {
    let _exclusive = lock(root)?;
    no_active_session(root)?;
    let (old_profile, old_owner) = profile_and_ownership(root, false)?;
    no_chrome_holders(&old_profile)?;
    let owner_file = root.open_private(OWNER, false)?;
    let first = first_release(root, &old_owner)?
        .then(|| root.open_private(FIRST_RELEASE, false))
        .transpose()?;
    let id = hex::encode(rand::random::<[u8; 16]>());
    let retired = std::ffi::CString::new(format!(".managed-chrome-retired-{id}")).unwrap();
    let record = std::ffi::CString::new(format!("managed-chrome.reset-{id}")).unwrap();
    let reset_at_ms = chrono::Utc::now().timestamp_millis();
    let pending = write_record(
        root,
        RESET_PENDING,
        &ResetRecord {
            schema: SCHEMA,
            reset_at_ms,
            old_profile: &old_owner,
            new_profile: None,
            needs_initial_sign_in: true,
            result: "pending",
        },
    )?;
    root.move_owned_dir(c"managed-chrome", &retired, &old_profile)?;
    if let Some(first) = first {
        root.remove_record(FIRST_RELEASE, &first)?;
    }
    root.remove_record(OWNER, &owner_file)?;
    let (_, new_owner) = profile_and_ownership(root, true)?;
    let retired_path = root.path().join(retired.to_str().unwrap());
    let retired_dir = PrivateDir::open(&retired_path, old_owner.uid)?;
    let meta = fs::symlink_metadata(retired_dir.path())?;
    if meta.dev() != old_owner.dev || meta.ino() != old_owner.inode {
        return Err(io::Error::other(
            "retired profile identity changed during reset",
        ));
    }
    no_chrome_holders(&retired_dir)?;
    fs::remove_dir_all(retired_dir.path())?;
    write_record(
        root,
        &record,
        &ResetRecord {
            schema: SCHEMA,
            reset_at_ms,
            old_profile: &old_owner,
            new_profile: Some(&new_owner),
            needs_initial_sign_in: true,
            result: "reset",
        },
    )?;
    root.remove_record(RESET_PENDING, &pending)
}

#[cfg(test)]
fn await_fixture_release(mut probe: impl FnMut() -> io::Result<()>) {
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while let Err(error) = probe() {
        assert!(
            std::time::Instant::now() < limit,
            "fixture resource is still held: {error}"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_types::managed_session::macos::process_identity;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn owned_profile_is_reusable_only_after_ownership_and_holders_check() {
        let fixture = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = PrivateDir::open(&fixture.path().canonicalize().unwrap(), unsafe {
            libc::geteuid()
        })
        .unwrap();
        let path = root.path().join(PROFILE);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::write(path.join("foreign"), "unowned content").unwrap();
        assert!(profile_and_ownership(&root, true).is_err());
        fs::remove_dir_all(&path).unwrap();
        let (profile, owner) = profile_and_ownership(&root, true).unwrap();
        assert!(!first_release(&root, &owner).unwrap());
        fs::write(path.join("session"), "profile content").unwrap();
        write_record(&root, FIRST_RELEASE, &owner).unwrap();
        assert!(first_release(&root, &owner).unwrap());
        assert!(profile_and_ownership(&root, true).is_ok());
        fs::write(path.join("SingletonLock"), "browser holder").unwrap();
        assert!(no_chrome_holders(&profile).is_err());
        assert!(reset_in(&root).is_err());
        fs::remove_file(path.join("SingletonLock")).unwrap();
        reset_in(&root).unwrap();
        let (_, reset) = profile_and_ownership(&root, false).unwrap();
        assert_ne!(reset.inode, owner.inode);
        assert!(!first_release(&root, &reset).unwrap());
        assert!(!path.join("session").exists());
    }

    #[test]
    fn startup_failure_cleanup_preserves_marker_until_children_and_ports_are_gone() {
        let fixture = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let uid = unsafe { libc::geteuid() };
        let path = fixture.path().canonicalize().unwrap();
        let root = PrivateDir::open(&path, uid).unwrap();
        let owner = process_identity(std::process::id(), uid).unwrap().unwrap();
        let mut kernel = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let kernel_identity = process_identity(kernel.id(), uid).unwrap().unwrap();
        let sockets = [
            std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap(),
            std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap(),
        ];
        let ports = sockets
            .each_ref()
            .map(|socket| socket.local_addr().unwrap().port());
        let run = "a".repeat(32);
        let active = ManagedPersistent::reserve_in(
            root,
            &run,
            &"b".repeat(32),
            owner,
            ports,
            kernel_identity,
        )
        .unwrap();
        let closed = Closed {
            run_id: run.clone(),
            runner: owner,
            target: None,
            kernel: kernel_identity,
            ports,
            workspace: None,
        };
        assert!(closed.check(false).is_err());
        assert!(path.join("managed-chrome.active").exists());
        kernel.kill().unwrap();
        kernel.wait().unwrap();
        assert!(closed.check(false).is_err());
        drop(sockets);
        active.finish(&closed).unwrap();
        assert!(!path.join("managed-chrome.active").exists());
        assert!(path.join(format!("closed-{run}")).exists());
    }

    #[test]
    fn spawning_without_an_owned_target_never_becomes_a_no_target_receipt() {
        for proved_no_exec in [false, true] {
            let fixture = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let uid = unsafe { libc::geteuid() };
            let path = fixture.path().canonicalize().unwrap();
            let root = PrivateDir::open(&path, uid).unwrap();
            let owner = process_identity(std::process::id(), uid).unwrap().unwrap();
            let mut relay = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let kernel = process_identity(relay.id(), uid).unwrap().unwrap();
            let a = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let b = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let ports = [
                a.local_addr().unwrap().port(),
                b.local_addr().unwrap().port(),
            ];
            let run = "a".repeat(32);
            let mut active =
                ManagedPersistent::reserve_in(root, &run, &"b".repeat(32), owner, ports, kernel)
                    .unwrap();
            active.spawning().unwrap();
            if proved_no_exec {
                active.spawn_refused().unwrap();
            }
            relay.kill().unwrap();
            relay.wait().unwrap();
            drop((a, b));
            let close = Closed {
                run_id: run.clone(),
                runner: owner,
                target: None,
                kernel,
                ports,
                workspace: None,
            };
            let mut untracked = (!proved_no_exec).then(|| {
                // The harness knows exec succeeded, but the production
                // cleanup path has no handle or identity for this process.
                std::process::Command::new("/bin/sleep")
                    .arg("30")
                    .spawn()
                    .unwrap()
            });
            assert!(!path.join(PROFILE).join("SingletonLock").exists());
            await_fixture_release(|| close.check(false));
            let result = active.finish(&close);
            if proved_no_exec {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().to_string().contains("target_identity"));
            }
            assert_eq!(path.join("managed-chrome.active").exists(), !proved_no_exec);
            assert_eq!(path.join(format!("closed-{run}")).exists(), proved_no_exec);
            if let Some(child) = &mut untracked {
                assert!(child.try_wait().unwrap().is_none());
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
    }
}

/// A successful close can only be re-read for the run that wrote the record.
/// Check the original processes, ports, persistent profile and exclusive slot again.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Closed {
    pub run_id: String,
    pub runner: ProcessIdentity,
    pub target: Option<ProcessIdentity>,
    pub kernel: ProcessIdentity,
    pub ports: [u16; 2],
    #[serde(default)]
    pub workspace: Option<PathBuf>,
}
impl Closed {
    pub fn check(&self, check_runner: bool) -> io::Result<()> {
        use shared_types::managed_session::macos::process_identity;
        let uid = unsafe { libc::geteuid() };
        for process in [
            self.target,
            Some(self.kernel),
            check_runner.then_some(self.runner),
        ]
        .into_iter()
        .flatten()
        {
            if process_identity(process.pid, uid)? == Some(process) {
                return Err(io::Error::other("old process still live"));
            }
        }
        if let Some(target) = self.target {
            let group = i32::try_from(target.pid)
                .ok()
                .filter(|pid| *pid > 0)
                .ok_or_else(|| io::Error::other("invalid Chrome process group"))?;
            // A child in the original Chrome group can outlive its leader.
            if unsafe { libc::kill(-group, 0) } == 0
                || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(io::Error::other(
                    "managed Chrome group is still live or cannot be verified",
                ));
            }
        }
        check_ports(self.ports)?;
        check_workspace(self.workspace.as_deref())
    }
    fn record_in(&self, root: &PrivateDir) -> io::Result<()> {
        recovery::put_once(root, &closed_name(&self.run_id)?, self)?;
        Ok(())
    }
}
fn check_ports(ports: impl IntoIterator<Item = u16>) -> io::Result<()> {
    for port in ports {
        if port == 0 {
            return Err(io::Error::other("invalid recorded loopback port"));
        }
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .map_err(|e| io::Error::other(format!("回环端口 {port} 无法确认释放：{e}")))?;
    }
    Ok(())
}

fn check_workspace(workspace: Option<&Path>) -> io::Result<()> {
    if let Some(path) = workspace {
        if !path.is_absolute() || !absent(path)? {
            return Err(io::Error::other("中继临时目录未确认清理"));
        }
    }
    Ok(())
}
fn closed_name(run: &str) -> io::Result<std::ffi::CString> {
    if !valid_id(run) {
        return Err(io::Error::other("invalid closed run"));
    }
    Ok(std::ffi::CString::new(format!("closed-{run}")).unwrap())
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EarlyRefusal {
    run_id: String,
    runner: ProcessIdentity,
}

fn early_refusal_name(run: &str) -> io::Result<std::ffi::CString> {
    if !valid_id(run) {
        return Err(io::Error::other("invalid refused run"));
    }
    Ok(std::ffi::CString::new(format!("refused-{run}")).unwrap())
}

/// Record an authenticated runner's rejection before it acquired session resources.
pub fn record_early_refusal(
    root: &PrivateDir,
    run: &str,
    runner: ProcessIdentity,
) -> io::Result<()> {
    use shared_types::managed_session::macos::process_identity;
    let uid = unsafe { libc::geteuid() };
    if runner.pid != std::process::id() || process_identity(runner.pid, uid)? != Some(runner) {
        return Err(io::Error::other("unexpected refusal runner identity"));
    }
    match root.open_private(ACTIVE, false) {
        Ok(file) => {
            let active_run = match read_record::<ActiveRecord>(&file)? {
                ActiveRecord::Established(record) => record.run_id,
                ActiveRecord::Starting(record) => record.run_id,
            };
            if active_run == run {
                return Err(io::Error::other("本轮已有初始化或活动记录"));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    recovery::put_once(
        root,
        &early_refusal_name(run)?,
        &EarlyRefusal {
            run_id: run.into(),
            runner,
        },
    )
}

pub fn verify_closed(expected: &SupervisedRun) -> io::Result<()> {
    let root = PrivateDir::product(false)?;
    let _lock = lock(&root)?;
    verify_closed_locked(&root, expected)
}

fn verify_closed_locked(root: &PrivateDir, expected: &SupervisedRun) -> io::Result<()> {
    use shared_types::managed_session::macos::process_identity;
    no_active_session(root)?;
    let run = expected.run_id.as_str();
    let closed_name = closed_name(run)?;
    let startup_name = startup_closed_name(run)?;
    match root.open_private(&early_refusal_name(run)?, false) {
        Ok(file) => {
            let refused: EarlyRefusal = read_record(&file)?;
            let uid = unsafe { libc::geteuid() };
            if refused.run_id != run
                || refused.runner != expected.runner
                || !absent(&root.path().join(closed_name.to_str().unwrap()))?
                || !absent(&root.path().join(startup_name.to_str().unwrap()))?
                || process_identity(refused.runner.pid, uid)? == Some(refused.runner)
            {
                return Err(io::Error::other("本轮早拒回执与运行者或关闭证据不符"));
            }
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    match root.open_private(&startup_name, false) {
        Ok(file) => {
            let closed: StartupRecord = read_record(&file)?;
            if closed.run_id != run
                || closed.runner != expected.runner
                || !absent(&root.path().join(closed_name.to_str().unwrap()))?
            {
                return Err(io::Error::other("初始化关闭回执与本轮不符"));
            }
            return closed.check(true);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let (profile, _) = profile_and_ownership(root, false)?;
    no_chrome_holders(&profile)?;
    let closed: Closed = read_record(&root.open_private(&closed_name, false)?)?;
    if closed.run_id != run || closed.runner != expected.runner {
        return Err(io::Error::other("closure record belongs to another run"));
    }
    closed.check(true)
}
