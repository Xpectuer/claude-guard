#[cfg(not(feature = "release-channel"))]
use super::audit::Entry;
use super::gateway::{self, Gateway};
use super::{
    audit::{self, Audit, ChromeEvent},
    chrome, cli,
    status::{Evidence, Outcome, Source},
};
use clap::Parser;
#[cfg(feature = "release-channel")]
use guard_service::macos_usermode::profile::{Starting, StartupOperation};
use guard_service::{
    default_builtin_verifying_key, verify_loopback_listener_owned_by_pid, HttpExitProbeRunner,
    ProbeRoundOutcome,
};
use shared_types::entry_status::PROBE_INTERVAL_MS;
#[cfg(feature = "release-channel")]
use shared_types::managed_session::SupervisedRun;
use shared_types::open_teamkey_from_bytes;
#[cfg(not(feature = "release-channel"))]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    process::Command,
    sync::watch,
    task::JoinSet,
    time::{timeout, Instant},
};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error>;
const LEGACY_PATHS: &[&str] = &[
    "/Library/LaunchDaemons/com.claudeguard.service.plist",
    "/Library/LaunchDaemons/com.team.claude-guard.plist",
    guard_service::DEFAULT_UNIX_SOCKET_PATH,
    "/Library/Application Support/ClaudeGuard/data/mihomo.state.json",
];

#[derive(Parser)]
#[command(
    about = "Start an isolated macOS user-mode CONNECT session after migrating away from the legacy TUN"
)]
pub struct Options {
    /// User-owned signed team credential. Changing it terminates this generation.
    #[arg(long)]
    teamkey: PathBuf,
    /// Kernel matching the existing release manifest for this architecture.
    #[arg(long)]
    mihomo: PathBuf,
    /// Public loopback port. Zero selects an available port, reported on stdout.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Start an interactive Claude Code child after this generation's first exit check.
    #[arg(long)]
    pub launch_cli: bool,
    /// Reproduce dc372786 revocation on the first failed round for VM baseline measurement.
    #[cfg(feature = "qa-baseline")]
    #[arg(long)]
    pub qa_baseline: bool,
    /// Launch a verified Chrome instance using an empty private profile slot.
    #[arg(long, value_name = "PRIVATE_DIRECTORY", conflicts_with = "launch_cli")]
    pub launch_chrome: Option<PathBuf>,
}

impl Options {
    #[cfg(feature = "release-channel")]
    pub fn formal(
        teamkey: PathBuf,
        mihomo: PathBuf,
        launch_cli: bool,
        launch_chrome: Option<PathBuf>,
    ) -> Self {
        Self {
            teamkey,
            mihomo,
            port: 0,
            launch_cli,
            launch_chrome,
        }
    }
    #[cfg(not(feature = "release-channel"))]
    pub fn entry(&self) -> Option<Entry> {
        if self.launch_chrome.is_some() {
            Some(Entry::Chrome)
        } else {
            self.launch_cli.then_some(Entry::Cli)
        }
    }
}

fn migration_clear() -> io::Result<()> {
    for path in LEGACY_PATHS {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {
                return Err(io::Error::other(
                    "legacy installation present; stop TUN and complete its uninstall before starting user-connect",
                ));
            }
        }
    }
    Ok(())
}

/// A loaded launchd job may outlive removal of its plist. EX_NOSERVICE
/// (113) is the only accepted result; unknown state cannot authorize migration.
async fn legacy_jobs_absent() -> io::Result<()> {
    for label in [
        "system/com.claudeguard.service",
        "system/com.team.claude-guard",
    ] {
        let status = timeout(
            Duration::from_secs(2),
            Command::new("/bin/launchctl")
                .args(["print", label])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if status.code() != Some(113) {
            return Err(io::Error::other(
                "legacy launchd job present or state unknown; finish explicit migration",
            ));
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct FileVersion(u64, u64, u64, i64, i64, i64, i64);
fn version(m: &fs::Metadata) -> FileVersion {
    FileVersion(
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn read_credential(path: &Path) -> io::Result<(Zeroizing<Vec<u8>>, FileVersion)> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "expected user-owned non-writable-by-others credential",
        ));
    }
    let mut data = Zeroizing::new(Vec::new());
    f.take(1024 * 1024 + 1).read_to_end(&mut data)?;
    if data.len() > 1024 * 1024 || version(&fs::symlink_metadata(path)?) != version(&meta) {
        return Err(io::Error::other("oversized or changed credential"));
    }
    Ok((data, version(&meta)))
}

#[cfg(all(test, feature = "release-channel"))]
pub(super) fn read_credential_for_fixture(path: &Path) -> io::Result<()> {
    read_credential(path).map(drop)
}

#[cfg(test)]
async fn bind(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}

// Copy before verifying so the bytes exec'd are the bytes checked, even if
// someone concurrently replaces the caller-supplied source path.
#[cfg(not(feature = "release-channel"))]
fn pinned_kernel(src: &Path, dir: &Path) -> Result<PathBuf, Error> {
    let manifest: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../packaging/assets-manifest.json"
    ))?;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "darwin-arm64",
        "x86_64" => "darwin-amd64",
        _ => return Err("unsupported architecture".into()),
    };
    let digest = manifest["mihomo"]["targets"][arch]["binary_sha256"]
        .as_str()
        .ok_or("missing locked kernel digest")?;
    let dst = dir.join("mihomo");
    fs::copy(src, &dst)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o700))?;
    guard_service::verify_file_integrity(&dst, digest, "user-mode kernel", true)?;
    Ok(dst)
}

fn classify(result: ProbeRoundOutcome) -> Outcome {
    match result {
        ProbeRoundOutcome::Matched { .. } => Outcome::Matched,
        ProbeRoundOutcome::IpMismatch { .. } => Outcome::Mismatch,
        result if result.only_missing_replies() => Outcome::Missing,
        _ => Outcome::Unavailable,
    }
}

#[cfg(feature = "release-channel")]
fn chrome_proof_event(
    outcome: Outcome,
    evidence: &Evidence,
    gate: Option<gateway::Proof>,
    uptime_ns: u64,
    now: Instant,
) -> io::Result<Option<shared_types::managed_session::Event>> {
    use shared_types::managed_session::Event;
    if !evidence.status.valid {
        return Ok(Some(Event::ProofLost));
    }
    if outcome != Outcome::Matched {
        // A tolerated miss keeps the existing gateway proof, including its
        // original deadline. Only a newly matched probe issues a frame.
        return Ok(None);
    }
    let gate = gate.ok_or_else(|| io::Error::other("missing gate proof"))?;
    let remaining = gate.expires.saturating_duration_since(now);
    Ok(Some(Event::ProofVerified {
        expires_at_uptime_ns: uptime_ns.saturating_add(remaining.as_nanos() as u64),
        round: evidence.status.round,
        expires_at_ms: evidence
            .status
            .expires_ms
            .ok_or_else(|| io::Error::other("missing proof deadline"))?,
    }))
}

pub(super) fn begin_shutdown(
    tx: &watch::Sender<Option<gateway::Proof>>,
    listener: TcpListener,
    #[cfg(feature = "release-channel")] session: Option<&mut super::formal::Session>,
) -> io::Result<()> {
    tx.send_replace(None);
    drop(listener);
    #[cfg(feature = "release-channel")]
    if let Some(session) = session {
        session.stop()?;
    }
    Ok(())
}

struct LaunchCheck<'a> {
    public_port: u16,
    relay_port: u16,
    relay_pid: u32,
    generation: u128,
    credential: &'a Path,
    credential_version: &'a FileVersion,
}

impl LaunchCheck<'_> {
    async fn launch<T>(
        &self,
        proof: Option<gateway::Proof>,
        #[cfg(all(test, any(feature = "qa-launch-deadline", feature = "qa-stimulus")))]
        barrier: Option<qa::DeadlineBarrier>,
        spawn: impl FnOnce() -> io::Result<T>,
    ) -> Result<T, cli::Denied> {
        #[cfg(all(test, any(feature = "qa-launch-deadline", feature = "qa-stimulus")))]
        if let (Some(barrier), Some(proof)) = (barrier, proof) {
            barrier.wait(proof.expires).await;
        }
        self.check_and_launch(proof, spawn)
    }

    fn check_and_launch<T>(
        &self,
        proof: Option<gateway::Proof>,
        spawn: impl FnOnce() -> io::Result<T>,
    ) -> Result<T, cli::Denied> {
        let owned = verify_loopback_listener_owned_by_pid(self.public_port, std::process::id())
            .is_ok()
            && verify_loopback_listener_owned_by_pid(self.relay_port, self.relay_pid).is_ok();
        let current = fs::symlink_metadata(self.credential)
            .is_ok_and(|metadata| &version(&metadata) == self.credential_version);
        cli::launch(owned, current, proof, self.generation, spawn)
    }
}

#[derive(Default)]
struct InitialResources {
    listener: Option<TcpListener>,
    relay: Option<tokio::process::Child>,
    relay_pid: Option<u32>,
    directory: Option<tempfile::TempDir>,
}

impl InitialResources {
    async fn close(mut self, persist_wait: impl FnOnce(u32) -> io::Result<()>) -> io::Result<()> {
        drop(self.listener.take());
        let closed = async {
            let Some(relay) = self.relay.as_mut() else {
                return Ok(None);
            };
            let observed = relay.id();
            let pid = match (self.relay_pid, observed) {
                (Some(saved), Some(actual)) if saved != actual => None,
                (saved, actual) => saved.or(actual),
            };
            cli::stop_owned(Some(relay)).await?;
            timeout(Duration::from_secs(3), relay.wait()).await??;
            Ok(pid)
        }
        .await;
        let reaped = match closed {
            Ok(pid) => pid,
            Err(error) => {
                if let Some(dir) = self.directory.take() {
                    let _ = dir.keep();
                }
                return Err(error);
            }
        };
        let recorded = reaped.map_or(Ok(()), persist_wait);
        let workspace = self.directory.take().map_or(Ok(()), |dir| dir.close());
        recorded.and(workspace)
    }
}

fn open_public_listener(
    held: &mut InitialResources,
    port: u16,
    #[cfg(feature = "release-channel")] mut starting: Option<&mut Starting>,
) -> io::Result<std::net::SocketAddr> {
    #[cfg(feature = "release-channel")]
    if let Some(starting) = starting.as_deref_mut() {
        starting.begin(StartupOperation::PublicListener)?;
    }
    let socket = match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(socket) => socket,
        Err(error) => {
            #[cfg(feature = "release-channel")]
            if let Some(starting) = starting {
                starting.rejected(StartupOperation::PublicListener)?;
            }
            return Err(error);
        }
    };
    let addr = socket.local_addr()?;
    #[cfg(feature = "release-channel")]
    if let Some(starting) = starting {
        starting.public(addr.port())?;
    }
    socket.set_nonblocking(true)?;
    held.listener = Some(TcpListener::from_std(socket)?);
    Ok(addr)
}

async fn initialize_relay(
    relay: &mut tokio::process::Child,
    pid: u32,
    port: u16,
    yaml: &[u8],
) -> Result<(), Error> {
    relay
        .stdin
        .take()
        .ok_or("missing config pipe")?
        .write_all(yaml)
        .await?;
    timeout(Duration::from_secs(8), async {
        loop {
            if relay.try_wait()?.is_some() {
                return Err(io::Error::other("private relay exited during startup"));
            }
            if verify_loopback_listener_owned_by_pid(port, pid).is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    })
    .await??;
    Ok(())
}

pub async fn run(
    opts: Options,
    mut audit: Option<&mut Audit>,
    #[cfg(feature = "release-channel")] bundle: &shared_types::managed_session::bundle::Bundle,
    #[cfg(feature = "release-channel")] mut session: Option<&mut super::formal::Session>,
) -> Result<u8, Error> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("run as the ordinary user".into());
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(feature = "release-channel")]
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    migration_clear()?;
    legacy_jobs_absent().await?;
    let (sealed, original) = read_credential(&opts.teamkey)?;
    let signer = guard_service::validate_release_trust_root_bytes(
        default_builtin_verifying_key()?.as_bytes(),
    )?;
    let key = open_teamkey_from_bytes(&sealed, &signer)?;
    let generation = rand::random();
    let expected = key.constraints.expected_exit_ip.parse()?;
    let mut held = InitialResources::default();
    #[cfg(feature = "release-channel")]
    let runner_identity = super::formal::identity(std::process::id())?;
    #[cfg(feature = "release-channel")]
    let mut observed_kernel = None;
    #[cfg(feature = "release-channel")]
    let mut starting = session
        .as_ref()
        .map(|s| {
            guard_service::macos_usermode::profile::Starting::reserve(
                &s.run_id,
                &format!("{generation:032x}"),
                runner_identity,
            )
        })
        .transpose()?;
    #[cfg(feature = "release-channel")]
    if let Some(s) = session.as_deref_mut() {
        s.begin_resource_setup();
    }

    let setup = async {
        #[cfg(feature = "release-channel")]
        let starting = &mut starting;
        let public = open_public_listener(
            &mut held,
            opts.port,
            #[cfg(feature = "release-channel")]
            starting.as_mut(),
        )?;

        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.begin(StartupOperation::Workspace)?;
        }
        #[cfg(feature = "release-channel")]
        let dir = match guard_service::macos_usermode::assets::private_run_dir(&std::env::temp_dir())
        {
            Ok(dir) => dir,
            Err(error) => {
                // The validated allocator returns a TempDir on successful
                // mkdir and leaves no new directory on its error path.
                if let Some(start) = starting.as_mut() {
                    start.rejected(StartupOperation::Workspace)?;
                }
                return Err(error.into());
            }
        };
        #[cfg(not(feature = "release-channel"))]
        let dir = {
            let dir = tempfile::Builder::new()
                .prefix("claude-guard-connect-")
                .tempdir()?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            dir
        };
        held.directory = Some(dir);
        let work = held.directory.as_ref().expect("owns the workspace").path();
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.workspace(work.to_owned())?;
        }
        #[cfg(feature = "release-channel")]
        let kernel = guard_service::macos_usermode::assets::stage(bundle, work)?;
        #[cfg(not(feature = "release-channel"))]
        let kernel = pinned_kernel(&opts.mihomo, work)?;
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.begin(StartupOperation::RelayPort)?;
        }
        let port = match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(socket) => socket.local_addr()?.port(),
            Err(error) => {
                #[cfg(feature = "release-channel")]
                if let Some(start) = starting.as_mut() {
                    start.rejected(StartupOperation::RelayPort)?;
                }
                return Err(error.into());
            }
        };
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.relay_port(port)?;
        }
        let password = hex::encode(rand::random::<[u8; 32]>());
        #[cfg(not(feature = "release-channel"))]
        use config_compiler::compiler::compile_connect_transport as compile_transport;
        #[cfg(feature = "release-channel")]
        use config_compiler::compiler::compile_formal_connect_transport as compile_transport;
        let yaml = Zeroizing::new(compile_transport(&key, port, &password)?);
        let proxy =
            reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?.basic_auth("guard", &password);
        let mut command = Command::new(kernel);
        command
            .args(["-f", "-", "-d"])
            .arg(work)
            .env_clear()
            .current_dir(work)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.begin(StartupOperation::RelayProcess)?;
        }
        held.relay = Some(command.spawn()?);
        let relay = held.relay.as_mut().expect("owns the relay");
        let pid = relay.id().ok_or("missing child PID")?;
        held.relay_pid = Some(pid);
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.relay_spawned(pid)?;
        }
        #[cfg(feature = "release-channel")]
        let kernel_identity = {
            let identity = super::formal::identity(pid)?;
            observed_kernel = Some(identity);
            identity
        };
        #[cfg(feature = "release-channel")]
        if let Some(start) = starting.as_mut() {
            start.relay(kernel_identity)?;
        }
        initialize_relay(relay, pid, port, yaml.as_bytes()).await?;
        #[cfg(feature = "release-channel")]
        let profile = if let Some(s) = session.as_deref() {
            verify_loopback_listener_owned_by_pid(public.port(), std::process::id())?;
            s.bound(public, generation)?;
            match starting.take().expect("supervised startup slot").activate() {
                Ok(profile) => Some(chrome::Profile::Managed(Box::new(profile))),
                Err((error, journal)) => {
                    *starting = Some(*journal);
                    return Err(error.into());
                }
            }
        } else {
            None
        };
        #[cfg(not(feature = "release-channel"))]
        let profile = opts
            .launch_chrome
            .as_deref()
            .map(chrome::Profile::reserve)
            .transpose()?;
        Ok::<_, Error>((public, port, pid, password, proxy, profile))
    };
    let setup = tokio::select! {
        biased;
        _ = term.recv() => Err("中继初始化已取消".into()),
        _ = interrupt.recv() => Err("中继初始化已取消".into()),
        _ = async {
            #[cfg(feature = "release-channel")]
            { hangup.recv().await; }
            #[cfg(not(feature = "release-channel"))]
            std::future::pending::<()>().await;
        } => Err("中继初始化已取消".into()),
        result = setup => result,
    };
    let (public, port, pid, password, proxy, mut profile) = match setup {
        Ok(ready) => ready,
        Err(error) => {
            #[cfg(feature = "release-channel")]
            if let Some(session) = session.as_deref_mut() {
                let _ = session.stop();
            }
            let cleanup = held
                .close(|_pid| {
                    #[cfg(feature = "release-channel")]
                    if let (Some(journal), Some(session)) = (starting.as_mut(), session.as_ref()) {
                        let expected = SupervisedRun {
                            run_id: session.run_id.clone(),
                            runner: runner_identity,
                        };
                        journal.record_relay_wait(&expected, _pid)?;
                    }
                    Ok(())
                })
                .await;
            #[cfg(feature = "release-channel")]
            let cleanup = cleanup.and_then(|()| {
                if let (Some(journal), Some(session)) = (starting, session.as_deref_mut()) {
                    session.initialization_closed(journal.finish()?);
                }
                Ok(())
            });
            if let Err(cleanup) = cleanup {
                audit::stderr(format_args!("初始化资源关闭未确认：{cleanup}"));
            }
            return Err(error);
        }
    };
    let listener = held.listener.take().expect("owns the public listener");
    let dir = held.directory.take().expect("owns the workspace");
    let mut child = held.relay.take().expect("owns the relay");
    #[cfg(feature = "release-channel")]
    let kernel_identity = observed_kernel.expect("observed the owned relay");
    if let Some(audit) = &mut audit {
        audit.generation(generation);
    }
    let gate = Arc::new(Gateway {
        domains: key
            .constraints
            .claude_domains
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        generation,
        backend_port: port,
        pid,
        password,
    });
    let (tx, rx) = watch::channel(None);
    let mut traffic = JoinSet::new();
    let mut checks: JoinSet<Outcome> = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(PROBE_INTERVAL_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut monitor = tokio::time::interval(Duration::from_millis(500));
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let urls = Arc::new(key.constraints.probe_urls);
    let current = || -> Result<(), Error> {
        migration_clear()?;
        if !fs::symlink_metadata(&opts.teamkey).is_ok_and(|m| version(&m) == original) {
            if opts.launch_cli || opts.launch_chrome.is_some() {
                return Err(cli::Denied::Credential.into());
            }
            return Err("credential generation changed; restart user-connect".into());
        }
        Ok(())
    };
    let entry = if profile.is_some() {
        "chrome"
    } else if opts.launch_cli {
        "cli"
    } else {
        "gateway"
    };
    let mut evidence = Evidence::new(
        generation,
        entry,
        #[cfg(feature = "qa-baseline")]
        opts.qa_baseline,
    );
    let mut chrome_observation: Option<(u32, super::cdp::Observation)> = None;
    let mut launch_pending = opts.launch_cli || profile.is_some();
    let mut app_child = None::<chrome::Child>;
    #[cfg(feature = "release-channel")]
    let mut formal_cli = None::<(
        super::cli_lifecycle::ManagedCli,
        guard_service::macos_usermode::profile::CliActive,
    )>;
    let mut pending_browser = None::<chrome::Browser>;
    let mut exit_code = 0;
    let _ = writeln!(
        io::stdout().lock(),
        "CONNECT http://{public} (pending exit verification)"
    );
    let session_result: Result<(), Error> = async {
        if profile.is_some() && !gateway::allowed("claude.ai", &gate.domains) {
            return Err("目标清单未授权 claude.ai".into());
        }
        let source = Source::open(generation)?;
        loop {
            let has_child = app_child.is_some();
            #[cfg(feature="release-channel")]
            let has_child = has_child || formal_cli.is_some();
            tokio::select! {
                biased;
                _ = term.recv() => break,
                _ = async {
                    #[cfg(feature = "release-channel")]
                    { hangup.recv().await; }
                    #[cfg(not(feature = "release-channel"))]
                    std::future::pending::<()>().await;
                } => break,
                _ = interrupt.recv(), if !has_child => break,
                status = async {
                    #[cfg(feature="release-channel")]
                    if let Some((cli, _)) = formal_cli.as_mut() { return cli.wait().await; }
                    std::future::pending::<io::Result<std::process::ExitStatus>>().await
                } => {
                    use std::os::unix::process::ExitStatusExt;
                    let status = status?;
                    exit_code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8;
                    break;
                }
                status = async { app_child.as_mut().expect("guarded child").wait().await }, if app_child.is_some() => {
                    use std::os::unix::process::ExitStatusExt;
                    if let Some((pid, observation)) = &mut chrome_observation {
                        // Child exit can race the last unread pipe bytes.
                        if !observation.lost {
                            if let Some(audit) = &mut audit {
                                audit.chrome(*pid, ChromeEvent::ObservationLost);
                            }
                        }
                        observation.lost = true;
                    }
                    let status = status?;
                    exit_code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8;
                    break;
                }
                status = child.wait() => {
                    status?;
                    return Err("private relay exited".into());
                }
                _ = monitor.tick() => {
                    current()?;
                    #[cfg(feature="release-channel")]
                    if session.as_deref().is_some_and(|s|*s.broken.borrow()) {return Err("session reader disconnected".into());}
                    #[cfg(feature = "qa-baseline")]
                    if opts.qa_baseline { continue; }
                    if verify_loopback_listener_owned_by_pid(port,pid).is_err(){
                        return Err("中继监听身份失效，已撤证".into());
                    }
                }
                Some(result) = checks.join_next(), if !checks.is_empty() => {
                    current()?;
                    let outcome = result?;
                    let next = evidence.finish(outcome, Instant::now(), chrono::Utc::now().timestamp_millis());
                    audit::stderr(format_args!("guard-round {}",serde_json::to_string(&evidence.status)?));
                    #[cfg(feature="release-channel")]
                    if let Some(s)=session.as_deref(){
                        // Sample uptime before Instant so time spent between reads can only shorten the presentation.
                        let uptime = shared_types::managed_session::macos::uptime_ns()?;
                        if let Some(event) = chrome_proof_event(outcome, &evidence, next, uptime, Instant::now())? {
                            s.send(event)?;
                        }
                    }
                    if launch_pending {
                        if let Some(audit) = &mut audit {
                            audit.launch_round(&evidence.status);
                        }
                        let check = LaunchCheck {
                            public_port: public.port(), relay_port: port, relay_pid: pid, generation,
                            credential: &opts.teamkey, credential_version: &original,
                        };
                        if let Some(profile) = &mut profile {
                            #[cfg(feature="release-channel")]
                            {
                                let prepared = check.check_and_launch(next, || {
                                    chrome::Browser::prepare_managed(profile, public.port(), audit.as_deref_mut())
                                })?;
                                profile.managed_mut()?.spawning()?;
                                if let Err(error) = profile.managed_mut()?.recheck_for_spawn() {
                                    profile.managed_mut()?.spawn_refused()?;
                                    return Err(error.into());
                                }
                                let mut attempted = false;
                                let launched = check.launch(next, || {
                                    attempted = true;
                                    prepared.launch(audit.as_deref_mut())
                                }).await;
                                if !attempted {
                                    profile.managed_mut()?.spawn_refused()?;
                                }
                                pending_browser = Some(launched?);
                            }
                            #[cfg(not(feature="release-channel"))]
                            {
                            pending_browser = Some(check.launch(
                                next,
                                #[cfg(all(test, any(feature = "qa-launch-deadline",feature="qa-stimulus")))] None,
                                || chrome::Browser::spawn(profile, public.port(), false, audit.as_deref_mut())
                            ).await?);
                            }
                            let browser = pending_browser.as_mut().expect("owned Chrome");
                            #[cfg(feature="release-channel")]
                            if let Some(s)=session.as_deref_mut(){
                                let identity = s.identify_target(browser.child.id())?;
                                profile.managed_mut()?.created(identity)?;
                                s.report_target_created(identity)?;
                            }
                            let attest = async {
                                let (target, session) = browser.verify(profile, &listener).await?;
                                current()?;
                                if !gateway::authorized(next, generation) {
                                    return Err::<_, Error>(cli::Denied::Expired.into());
                                }
                                verify_loopback_listener_owned_by_pid(port, pid)?;
                                browser.navigate(&session, "https://claude.ai/").await?;
                                Ok((target, session))
                            };
                            let (target, cdp_session) = tokio::select! {
                                biased;
                                _ = term.recv() => return Err("Chrome 启动已取消".into()),
                                _ = interrupt.recv() => return Err("Chrome 启动已取消".into()),
                                _ = async {
                                    #[cfg(feature = "release-channel")]
                                    { hangup.recv().await; }
                                    #[cfg(not(feature = "release-channel"))]
                                    std::future::pending::<()>().await;
                                } => return Err("Chrome 启动已取消".into()),
                                _ = async {
                                    #[cfg(feature = "release-channel")]
                                    if let Some(s)=session.as_deref_mut(){let _ = s.broken.changed().await;return;}
                                    std::future::pending::<()>().await;
                                } => return Err("session reader disconnected".into()),
                                status = child.wait() => return Err(format!("中继提前退出：{}",status?).into()),
                                result = timeout(Duration::from_secs(10), attest) => result.map_err(|_|"Chrome 实例或代理验证超时")??,
                            };
                            #[cfg(feature="release-channel")]
                            if let Some(s)=session.as_deref_mut(){profile.record_release()?;s.released()?;}
                            let (process, observation) = pending_browser.take().expect("owned Chrome").into_parts(target, cdp_session);
                            // verify() already matched the live child to the private profile.
                            chrome_observation = process.id().map(|pid| (pid, observation));
                            app_child = Some(process);
                        } else {
                            #[cfg(feature="release-channel")]
                            let cli_pid = {
                                let active = guard_service::macos_usermode::profile::CliActive::reserve()?;
                                let launched = check.launch(next, || {
                                    let command = cli::command(public.port(), std::env::vars_os()).into_std();
                                    let deadline = next.expect("launch gate requires proof").expires;
                                    super::cli_lifecycle::ManagedCli::spawn(command, deadline, audit.as_deref_mut(), || {
                                        check.check_and_launch(next, || Ok(())).map_err(io::Error::other)
                                    })
                                }).await;
                                match launched {
                                    Ok(cli) => {
                                        let pid = cli.id();
                                        formal_cli = Some((cli, active));
                                        pid
                                    }
                                    Err(error) => {
                                        active.clear_confirmed()?;
                                        return Err(error.into());
                                    }
                                }
                            };
                            #[cfg(not(feature="release-channel"))]
                            let cli_pid = {
                                let mut command = cli::command(public.port(), std::env::vars_os());
                                let child = check.launch(
                                    next,
                                    #[cfg(all(test, any(feature = "qa-launch-deadline",feature="qa-stimulus")))] None,
                                    || audit::spawn(&mut command, audit.as_deref_mut())
                                ).await?;
                                let pid = child.id().expect("freshly spawned CLI");
                                app_child = Some(chrome::Child::Tokio(child));
                                pid
                            };
                            audit::stderr(format_args!("Guard 已启动 Claude Code（PID {cli_pid}，代理 {public}）。若 Guard 被强制杀死，旧 CLI 可能继续使用此地址且无法验证出口。请在原终端用 /exit 退出旧会话，再从 Guard 重新启动。"));
                        }
                        launch_pending = false;
                    }
                    if next.is_none() {
                        traffic.abort_all();
                    }
                    tx.send_replace(next);
                }
                _ = tick.tick(), if checks.is_empty() => {
                    let urls = urls.clone();
                    let proxy = proxy.clone();
                    let round_id=evidence.status.round+1;
                    checks.spawn(async move {
                        if legacy_jobs_absent().await.is_err() || verify_loopback_listener_owned_by_pid(port,pid).is_err() {
                            return Outcome::Unavailable;
                        }
                        let runner = HttpExitProbeRunner::new(Duration::from_secs(4));
                        let observe=|host:&str, event:&str, elapsed_ms:u64| {
                            audit::stderr(format_args!("guard-endpoint {}",serde_json::json!({"generation":format!("{generation:032x}"),"round":round_id,"host":host,"event":event,"elapsed_ms":elapsed_ms,"utc_ms":chrono::Utc::now().timestamp_millis()})));
                        };
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
                        let result=runner.execute_via_proxy_observed(proxy,&urls,expected,Some(deadline),&observe).await;
                        if verify_loopback_listener_owned_by_pid(port,pid).is_err(){return Outcome::Unavailable}
                        classify(result)
                    });
                }
                ended = traffic.join_next(), if !traffic.is_empty() => {
                    #[cfg(feature = "qa-baseline")]
                    if opts.qa_baseline { continue; }
                    if matches!(ended,Some(Ok(Ok(gateway::ConnectionEnd::RelayUnavailable)))) {
                        tx.send_replace(None);
                        evidence.revoke_relay();
                        #[cfg(feature="release-channel")]
                        if let Some(s)=session.as_deref(){s.send(shared_types::managed_session::Event::ProofLost)?;}
                        traffic.abort_all();
                        checks.shutdown().await;
                        audit::stderr(format_args!("guard-revoked {}",serde_json::to_string(&evidence.status)?));
                    }
                }
                Ok((socket,_)) = source.listener.accept() => {
                    current()?;
                    let ready = !launch_pending && verify_loopback_listener_owned_by_pid(port,pid).is_ok();
                    let view = evidence.observation(*rx.borrow(), ready, Instant::now());
                    if let Ok(mut socket)=socket.into_std() { let _=std::io::Write::write_all(&mut socket,&serde_json::to_vec(&view)?); }
                }
                accepted = listener.accept() => {
                    let (client, _) = accepted?;
                    current()?;
                    if traffic.len() < 64 {
                        traffic.spawn(gateway::serve(client, gate.clone(), rx.clone()));
                    }
                }
                observed = async { chrome_observation.as_mut().expect("observed Chrome").1.next().await },
                    if chrome_observation.as_ref().is_some_and(|(_, observation)| !observation.drained) => {
                    let (pid, observation) = chrome_observation.as_mut().expect("observed Chrome");
                    match observed {
                        Ok(Some(event)) => {
                            if let Some(audit) = &mut audit { audit.chrome(*pid, event); }
                        }
                        Ok(None) => (),
                        Err(_) => {
                            // Keep the pipe open for the original lifetime even when evidence fails.
                            observation.lost = true;
                            if let Some(audit) = &mut audit {
                                audit.chrome(*pid, ChromeEvent::ObservationLost);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    // Converge external signals, child exit and errors before any async
    // cleanup. Failure to notify the UI must not interrupt resource reaping.
    let status_stop = begin_shutdown(
        &tx,
        listener,
        #[cfg(feature = "release-channel")]
        session.as_deref_mut(),
    );
    if let (Some(audit), Some((pid, observation))) = (&mut audit, &chrome_observation) {
        if !observation.ready && !observation.lost {
            audit.chrome(*pid, ChromeEvent::ObservationLost);
        }
        audit.chrome(*pid, ChromeEvent::ObservationEnded);
    }
    traffic.shutdown().await;
    checks.shutdown().await;
    let children = reap_run_children(
        pending_browser,
        app_child,
        &mut child,
        #[cfg(feature = "release-channel")]
        session.as_ref().and_then(|s| s.target),
    );
    #[cfg(not(feature = "release-channel"))]
    let children = children.await;
    #[cfg(feature = "release-channel")]
    let (children, cli_closed) = tokio::join!(children, async {
        if let Some((mut cli, active)) = formal_cli {
            if cli.stop().await? {
                active.clear_confirmed()?;
            }
        }
        Ok::<(), io::Error>(())
    });
    drop(chrome_observation);
    if let Err(error) = children {
        let _ = dir.keep();
        audit::stderr(format_args!("本轮子进程未确认终止：{error}"));
        session_result?;
        return Err(error.into());
    }
    #[cfg(feature = "release-channel")]
    let workspace = dir.path().to_owned();
    dir.close()?;
    #[cfg(feature = "release-channel")]
    if let Err(error) = cli_closed {
        audit::stderr(format_args!("受管 CLI 未确认关闭：{error}"));
        session_result?;
        return Err(error.into());
    }
    #[cfg(feature = "release-channel")]
    if let (Some(s), Some(chrome::Profile::Managed(managed))) = (session, profile) {
        if s.unidentified_target {
            return Err("created target identity could not be established".into());
        }
        let closed = guard_service::macos_usermode::profile::Closed {
            run_id: s.run_id.clone(),
            runner: runner_identity,
            target: s.target,
            kernel: kernel_identity,
            ports: [public.port(), port],
            workspace: Some(workspace),
        };
        managed.finish(&closed)?;
        s.closed = true;
    }
    session_result?;
    status_stop?;
    if launch_pending {
        return Err("启动前已取消".into());
    }
    Ok(exit_code)
}

async fn reap_run_children(
    pending_browser: Option<chrome::Browser>,
    app_child: Option<chrome::Child>,
    kernel: &mut tokio::process::Child,
    #[cfg(feature = "release-channel")] expected_chrome: Option<
        shared_types::managed_session::ProcessIdentity,
    >,
) -> io::Result<()> {
    // Before CDP completes the same child is owned by Browser. Prefer its
    // handle on failed status writes, verification errors and cancellation.
    let mut target = pending_browser
        .map(chrome::Browser::into_child)
        .or(app_child);
    #[cfg(feature = "release-channel")]
    let missing_target_handle = expected_chrome.is_some() && target.is_none();
    #[cfg(feature = "release-channel")]
    if let (Some(expected), Some(target)) = (expected_chrome, target.as_mut()) {
        if target.try_wait().is_ok_and(|status| status.is_none())
            && target
                .id()
                .and_then(|pid| super::formal::identity(pid).ok())
                == Some(expected)
        {
            if let Some(pid) = target.id() {
                // Chrome is the verified leader of its own group. Descendants
                // inherit it, and the real child handle remains unreaped here.
                if unsafe { libc::getpgid(pid as i32) } == pid as i32 {
                    unsafe { libc::kill(-(pid as i32), libc::SIGTERM) };
                }
            }
            let _ = timeout(Duration::from_secs(3), target.wait()).await;
        }
    }
    let target_stopped = match target.as_mut() {
        Some(child) => match child.try_wait() {
            Ok(Some(_)) => Ok(()),
            Ok(None) => timeout(Duration::from_secs(3), child.kill())
                .await
                .map_err(io::Error::from)
                .and_then(|result| result),
            Err(error) => Err(error),
        },
        None => Ok(()),
    };
    let kernel_stopped = cli::stop_owned(Some(kernel)).await;
    #[cfg(feature = "release-channel")]
    if missing_target_handle {
        return Err(io::Error::other("缺少已识别 Chrome 的原子进程句柄"));
    }
    target_stopped.and(kernel_stopped)
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use shared_types::managed_session::macos::process_identity;

    #[tokio::test]
    async fn chrome_expiry_during_preparation_prevents_process_creation() {
        let public = bind(0).await.unwrap();
        let relay = bind(0).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let credential = dir.path().join("credential");
        fs::write(&credential, "fixture").unwrap();
        let (_, version) = read_credential(&credential).unwrap();
        let check = LaunchCheck {
            public_port: public.local_addr().unwrap().port(),
            relay_port: relay.local_addr().unwrap().port(),
            relay_pid: std::process::id(),
            generation: 1,
            credential: &credential,
            credential_version: &version,
        };
        let proof = gateway::Proof {
            generation: 1,
            expires: Instant::now() + Duration::from_secs(1),
        };
        let mut attempts = 0;
        check
            .check_and_launch(Some(proof), || {
                let file = fs::File::create(dir.path().join("spawning"))?;
                file.sync_all()?;
                std::thread::sleep(proof.expires.saturating_duration_since(Instant::now()));
                Ok(())
            })
            .unwrap();
        let result = check.check_and_launch(Some(proof), || {
            attempts += 1;
            Ok(())
        });
        assert!(dir.path().join("spawning").exists());
        assert!(matches!(result, Err(cli::Denied::Expired)));
        assert_eq!(attempts, 0);
    }

    fn sleeper() -> tokio::process::Child {
        Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[cfg(feature = "release-channel")]
    #[tokio::test]
    async fn an_identified_chrome_without_its_child_handle_is_not_confirmed_closed() {
        let mut kernel = sleeper();
        let absent = super::super::formal::identity(std::process::id()).unwrap();
        assert!(reap_run_children(None, None, &mut kernel, Some(absent))
            .await
            .is_err());
        assert!(kernel.try_wait().unwrap().is_some());
    }

    #[cfg(feature = "release-channel")]
    #[tokio::test]
    async fn occupied_first_bind_has_no_owned_listener_to_cleanup() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap();
        let mut held = InitialResources::default();
        assert_eq!(
            open_public_listener(&mut held, addr.port(), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        assert!(held.listener.is_none());
        held.close(|_| panic!("no relay was spawned"))
            .await
            .unwrap();
        assert_eq!(occupied.local_addr().unwrap(), addr);
    }

    #[cfg(feature = "release-channel")]
    #[tokio::test]
    async fn initialization_error_after_relay_spawn_reaps_child_and_explicitly_removes_directory() {
        let mut held = InitialResources::default();
        let addr = open_public_listener(&mut held, 0, None).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_owned();
        held.directory = Some(directory);
        let relay = sleeper();
        let pid = relay.id().unwrap();
        held.relay = Some(relay);
        let uid = unsafe { libc::geteuid() };
        let identity = process_identity(pid, uid).unwrap().unwrap();
        assert!(initialize_relay(held.relay.as_mut().unwrap(), pid, 1, b"")
            .await
            .unwrap_err()
            .to_string()
            .contains("missing config pipe"));
        assert_eq!(process_identity(pid, uid).unwrap(), Some(identity));
        held.close(|reaped| {
            assert_eq!(reaped, pid);
            assert_ne!(process_identity(pid, uid).unwrap(), Some(identity));
            assert!(path.exists());
            Ok(())
        })
        .await
        .unwrap();
        assert_ne!(process_identity(pid, uid).unwrap(), Some(identity));
        assert!(!path.exists());
        TcpListener::bind(addr).await.unwrap();
    }

    #[cfg(feature = "release-channel")]
    #[tokio::test]
    async fn relay_that_exited_before_identity_registration_still_requires_owned_wait() {
        let mut held = InitialResources::default();
        let relay = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = relay.id().unwrap();
        held.relay_pid = Some(pid);
        held.relay = Some(relay);
        let uid = unsafe { libc::geteuid() };
        let deadline = Instant::now() + Duration::from_secs(3);
        // Observe the loss of live identity without waiting on the child.
        while process_identity(pid, uid).unwrap().is_some() {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut recorded = None;
        held.close(|reaped| {
            recorded = Some(reaped);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(recorded, Some(pid));
        InitialResources {
            relay_pid: Some(pid),
            ..InitialResources::default()
        }
        .close(|_| panic!("a saved PID without the original handle does not prove wait"))
        .await
        .unwrap();
    }

    #[cfg(feature = "release-channel")]
    #[test]
    fn only_new_matching_rounds_issue_chrome_proofs() {
        use shared_types::managed_session::Event;
        let t = Instant::now();
        let mut evidence = Evidence::new(3, "chrome");
        let first = evidence.finish(Outcome::Matched, t, 30_000);
        assert_eq!(
            chrome_proof_event(
                Outcome::Matched,
                &evidence,
                first,
                1_000_000_000,
                t + Duration::from_secs(1)
            )
            .unwrap(),
            Some(Event::ProofVerified {
                round: 1,
                expires_at_ms: 45_000,
                expires_at_uptime_ns: 15_000_000_000
            })
        );
        evidence
            .finish(Outcome::Missing, t + Duration::from_secs(5), 21_000)
            .unwrap();
        assert_eq!(
            chrome_proof_event(Outcome::Missing, &evidence, None, 0, t).unwrap(),
            None
        );
        assert!(evidence
            .finish(Outcome::Missing, t + Duration::from_secs(10), 26_000)
            .is_none());
        assert_eq!(
            chrome_proof_event(Outcome::Missing, &evidence, None, 0, t).unwrap(),
            Some(Event::ProofLost)
        );
        let fresh = evidence.finish(Outcome::Matched, t + Duration::from_secs(11), 27_000);
        assert_eq!(
            chrome_proof_event(
                Outcome::Matched,
                &evidence,
                fresh,
                11_000_000_000,
                t + Duration::from_secs(11)
            )
            .unwrap(),
            Some(Event::ProofVerified {
                round: 4,
                expires_at_ms: 42_000,
                expires_at_uptime_ns: 26_000_000_000
            })
        );
    }

    #[tokio::test]
    async fn source_initialization_failure_reaps_the_relay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-directory");
        fs::write(&path, b"fixture").unwrap();
        assert!(Source::open_in(path, unsafe { libc::geteuid() }, 1).is_err());
        let mut relay = sleeper();
        reap_run_children(
            None,
            None,
            &mut relay,
            #[cfg(feature = "release-channel")]
            None,
        )
        .await
        .unwrap();
        assert!(relay.try_wait().unwrap().is_some());
    }

    #[tokio::test]
    async fn failed_and_cancelled_handshakes_reap_pending_chrome_and_relay() {
        let dir = tempfile::tempdir().unwrap();
        let profile = chrome::Profile::reserve(&dir.path().join("profile")).unwrap();
        let listener = bind(0).await.unwrap();
        let uid = unsafe { libc::geteuid() };
        for cancel in [false, true] {
            let (mut browser, peer) = chrome::Browser::handshake_fixture();
            let id = process_identity(browser.child.id().unwrap(), uid)
                .unwrap()
                .unwrap();
            let mut relay = sleeper();
            if cancel {
                assert!(timeout(
                    Duration::from_millis(20),
                    browser.verify(&profile, &listener)
                )
                .await
                .is_err());
            } else {
                drop(peer);
                assert!(browser.verify(&profile, &listener).await.is_err());
            }
            reap_run_children(
                Some(browser),
                None,
                &mut relay,
                #[cfg(feature = "release-channel")]
                None,
            )
            .await
            .unwrap();
            assert_eq!(process_identity(id.pid, uid).unwrap(), None);
            assert!(relay.try_wait().unwrap().is_some());
        }
    }
}

#[cfg(all(test, any(feature = "qa-launch-deadline", feature = "qa-stimulus")))]
mod qa {
    use super::*;

    pub enum DeadlineBarrier {
        Before,
        Expired,
    }

    impl DeadlineBarrier {
        // Consumed once by the shared adapter. The original proof is neither
        // edited nor replaced, and the kernel/credential checks still run.
        #[inline(never)]
        pub async fn wait(self, expiry: Instant) {
            let release = match self {
                Self::Before => Instant::now() + Duration::from_millis(20),
                Self::Expired => expiry,
            };
            tokio::time::sleep_until(release).await;
        }
    }

    #[tokio::test]
    async fn qa_launch_deadline_adapter_fixture() {
        let public = bind(0).await.unwrap();
        let relay = bind(0).await.unwrap();
        let generation = rand::random();
        let dir = tempfile::tempdir().unwrap();
        let credential = dir.path().join("fixture.teamkey");
        fs::write(&credential, "fixture credential snapshot").unwrap();
        let (_, credential_version) = read_credential(&credential).unwrap();
        let check = LaunchCheck {
            public_port: public.local_addr().unwrap().port(),
            relay_port: relay.local_addr().unwrap().port(),
            relay_pid: std::process::id(),
            generation,
            credential: &credential,
            credential_version: &credential_version,
        };
        let executable = dir.path().join("claude");
        fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        for (barrier, expected, attempts) in [
            (DeadlineBarrier::Before, 0, 1),
            (DeadlineBarrier::Expired, 76, 0),
        ] {
            let mut evidence = Evidence::new(
                generation,
                "cli",
                #[cfg(feature = "qa-baseline")]
                false,
            );
            let proof = evidence.finish(Outcome::Matched, Instant::now(), 0);
            let expiry = proof.unwrap().expires;
            let (path, mut audit) = audit::tests::file(Entry::Cli);
            audit.generation(generation);
            audit.launch_round(&evidence.status);
            let mut command = cli::command(
                check.public_port,
                [("PATH".into(), dir.path().as_os_str().into())].into_iter(),
            );
            let result = check
                .launch(proof, Some(barrier), || {
                    audit::spawn(&mut command, Some(&mut audit))
                })
                .await;
            assert_eq!(Instant::now() >= expiry, expected == 76);
            let code = match result {
                Ok(mut child) => child.wait().await.unwrap().code().unwrap() as u8,
                Err(error) => error.code(),
            };
            assert_eq!(code, expected);
            audit.finish(code).await;
            let records = audit::tests::read(&path).await;
            let end = records.last().unwrap();
            assert_eq!(end["spawn_attempts"], attempts);
            assert_eq!(end["generation"], format!("{generation:032x}"));
            assert_eq!(end["round"], 1);
            println!("qa_baseline=false fixture exit_code={code} spawn_attempts={attempts} same_generation=true");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "release-channel"))]
    #[tokio::test]
    async fn early_decline_records_zero_attempts_before_generation_for_both_entries() {
        let dir = tempfile::tempdir().unwrap();
        for entry in [Entry::Cli, Entry::Chrome] {
            let options = Options {
                teamkey: dir.path().join("missing.teamkey"),
                mihomo: dir.path().join("missing.kernel"),
                port: 0,
                launch_cli: matches!(entry, Entry::Cli),
                #[cfg(feature = "qa-baseline")]
                qa_baseline: false,
                launch_chrome: matches!(entry, Entry::Chrome).then(|| dir.path().join("chrome")),
            };
            let (path, mut audit) = audit::tests::file(entry);
            assert!(run(options, Some(&mut audit)).await.is_err());
            audit.finish(69).await;
            let records = audit::tests::read(&path).await;
            assert_eq!(records.len(), 2);
            assert_eq!(records[1]["spawn_attempts"], 0);
            assert_eq!(records[1]["spawn"], "not_reached");
            assert!(records[1]["generation"].is_null());
        }
    }

    #[tokio::test]
    async fn occupied_port_is_not_replaced() {
        let first = bind(0).await.unwrap();
        assert_eq!(
            bind(first.local_addr().unwrap().port())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    #[test]
    fn mismatched_exit_never_issues_proof() {
        let wrong = ProbeRoundOutcome::IpMismatch {
            observed_ip: Ipv4Addr::new(192, 0, 2, 1),
            expected_ip: Ipv4Addr::new(192, 0, 2, 2),
            host: "probe.example".into(),
            attempts: vec![],
        };
        assert_eq!(classify(wrong), Outcome::Mismatch);
    }
}
