//! Formal user-mode entry, selected at compile time instead of the fixture CLI.
use crate::{audit, runtime};
use clap::{ArgGroup, Parser};
use guard_service::macos_usermode::{self as product, credential, profile, PrivateDir};
use shared_types::managed_session::{
    bundle::Bundle,
    macos::{process_identity, StatusWriter},
    valid_id, Cleanup, Creation, Delivery, Entry, Event, ProcessIdentity, SupervisedRun,
};
use std::{
    error::Error,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(about = shared_types::managed_session::bundle::IDENTITY_MODE)]
#[command(group(ArgGroup::new("action").required(true).args(["launch_cli","launch_chrome","preflight_chrome","reset_chrome_profile","recover_chrome_profile","import_teamkey_stdin","import_legacy_teamkey","verify_closed_run","verify_system_idle_for_uninstall","print_build_info"])))]
struct Args {
    #[arg(long)]
    launch_cli: bool,
    #[arg(long)]
    launch_chrome: bool,
    #[arg(long, requires = "launch_cli", conflicts_with_all=["launch_chrome","import_teamkey_stdin","import_legacy_teamkey","print_build_info","preflight_chrome","reset_chrome_profile","verify_closed_run"])]
    teamkey: Option<PathBuf>,
    #[arg(long, conflicts_with_all=["launch_cli","import_teamkey_stdin","import_legacy_teamkey","print_build_info","preflight_chrome","reset_chrome_profile","verify_closed_run"], requires="launch_chrome", required_if_eq("launch_chrome","true"), value_parser=id)]
    session_run_id: Option<String>,
    #[arg(long)]
    preflight_chrome: bool,
    #[arg(long)]
    reset_chrome_profile: bool,
    #[arg(long, value_name = "RUN_AND_RUNNER")]
    recover_chrome_profile: Option<Option<SupervisedRun>>,
    #[arg(long, requires = "recover_chrome_profile")]
    allow_uninitialized: bool,
    #[arg(long)]
    import_teamkey_stdin: bool,
    #[arg(long)]
    import_legacy_teamkey: bool,
    #[arg(long, value_name = "RUN_AND_RUNNER")]
    verify_closed_run: Option<SupervisedRun>,
    #[arg(long, value_name = "APP_AND_RUNNER_IDENTITY")]
    verify_system_idle_for_uninstall: Option<String>,
    #[arg(long)]
    print_build_info: bool,
}
fn id(value: &str) -> std::result::Result<String, String> {
    valid_id(value)
        .then(|| value.to_owned())
        .ok_or_else(|| "expected a 128-bit lowercase hexadecimal run ID".into())
}
pub fn identity(pid: u32) -> io::Result<ProcessIdentity> {
    process_identity(pid, unsafe { libc::geteuid() })?
        .ok_or_else(|| io::Error::other("process no longer live"))
}
struct Stream {
    writer: Option<StatusWriter>,
    generation: Option<String>,
}
impl Stream {
    fn send(&mut self, event: Event) -> io::Result<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("session status stream already closed"))?;
        let result = writer.send(self.generation.as_deref(), event);
        if result.is_err() {
            self.writer = None;
        }
        result
    }
}
pub struct Session {
    pub run_id: String,
    runner: ProcessIdentity,
    resource_setup_started: bool,
    early_refusal_recorded: bool,
    stream: Arc<Mutex<Stream>>,
    beat: tokio::task::JoinHandle<()>,
    pub broken: watch::Receiver<bool>,
    pub target: Option<ProcessIdentity>,
    pub unidentified_target: bool,
    target_reported: bool,
    delivery: Delivery,
    stopping: bool,
    pub closed: bool,
}
impl Session {
    fn open(run_id: String) -> io::Result<Self> {
        let writer = StatusWriter::inherit_stdout(run_id.clone())?;
        Self::open_with_writer(run_id, writer)
    }

    fn open_with_writer(run_id: String, mut writer: StatusWriter) -> io::Result<Self> {
        let runner = identity(std::process::id())?;
        writer.send(
            None,
            Event::Hello {
                process: runner,
                entry: Entry::Chrome,
            },
        )?;
        let stream = Arc::new(Mutex::new(Stream {
            writer: Some(writer),
            generation: None,
        }));
        let heartbeat = stream.clone();
        let (stop, broken) = watch::channel(false);
        let beat = tokio::spawn(async move {
            loop {
                tokio::time::sleep(shared_types::managed_session::HEARTBEAT).await;
                if heartbeat.lock().unwrap().send(Event::Heartbeat).is_err() {
                    stop.send_replace(true);
                    break;
                }
            }
        });
        Ok(Self {
            run_id,
            runner,
            resource_setup_started: false,
            early_refusal_recorded: false,
            stream,
            beat,
            broken,
            target: None,
            unidentified_target: false,
            target_reported: false,
            delivery: Delivery::Unknown,
            stopping: false,
            closed: false,
        })
    }
    pub fn begin_resource_setup(&mut self) {
        self.resource_setup_started = true;
    }
    pub fn initialization_closed(&mut self, no_resources: bool) {
        self.closed = true;
        self.early_refusal_recorded = no_resources;
    }
    pub fn send(&self, event: Event) -> io::Result<()> {
        self.stream.lock().unwrap().send(event)
    }
    pub fn bound(&self, addr: SocketAddr, generation: u128) -> io::Result<()> {
        let owner = identity(std::process::id())?;
        let mut stream = self.stream.lock().unwrap();
        stream.generation = Some(format!("{generation:032x}"));
        stream.send(Event::ListenerBound {
            address: addr,
            owner,
        })
    }
    pub fn identify_target(&mut self, pid: Option<u32>) -> io::Result<ProcessIdentity> {
        self.unidentified_target = true;
        let process = identity(pid.ok_or_else(|| io::Error::other("missing Chrome child"))?)?;
        self.unidentified_target = false;
        self.target = Some(process);
        Ok(process)
    }

    pub fn report_target_created(&mut self, process: ProcessIdentity) -> io::Result<()> {
        self.send(Event::TargetCreated {
            process,
            creation_id: self.run_id.clone(),
        })?;
        self.target_reported = true;
        Ok(())
    }
    pub fn released(&mut self) -> io::Result<()> {
        self.send(Event::TargetReleased)?;
        self.delivery = Delivery::Released;
        Ok(())
    }
    pub fn stop(&mut self) -> io::Result<()> {
        if self.stopping {
            return Ok(());
        }
        if self.target.is_some() && self.delivery == Delivery::Unknown {
            if self.target_reported {
                self.send(Event::TargetHeld)?;
            }
            self.delivery = Delivery::Withheld;
        }
        self.send(Event::Stopping)?;
        self.stopping = true;
        Ok(())
    }

    async fn finish(
        &mut self,
        ok: bool,
        record_refusal: impl FnOnce(&str, ProcessIdentity) -> io::Result<()>,
    ) -> io::Result<()> {
        self.beat.abort();
        let _ = (&mut self.beat).await;
        let refused = !ok
            && !self.resource_setup_started
            && self.target.is_none()
            && !self.unidentified_target;
        let early_closed = self.early_refusal_recorded
            || refused
                && match record_refusal(&self.run_id, self.runner) {
                    Ok(()) => true,
                    Err(error) => {
                        audit::stderr(format_args!("无法记录启动前拒绝：{error}"));
                        false
                    }
                };
        self.stop()?;
        self.send(Event::Finished {
            creation: if early_closed {
                Creation::Absent
            } else if self.target.is_some() {
                Creation::Created
            } else {
                Creation::Unknown
            },
            delivery: self.delivery,
            cleanup: if self.closed || early_closed {
                Cleanup::Confirmed
            } else {
                Cleanup::Unconfirmed
            },
            reason: if early_closed {
                "pre_resource_refused"
            } else if ok {
                "session_ended"
            } else {
                "session_error"
            }
            .into(),
        })
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.beat.abort();
    }
}
pub async fn run() -> Result<u8> {
    let args = Args::parse();
    if args.print_build_info {
        println!(
            "{}",
            serde_json::json!({"edition":"user-mode","edition_schema":1,"identity_mode":shared_types::managed_session::bundle::IDENTITY_MODE})
        );
        return Ok(0);
    }
    let team = option_env!("CLAUDE_GUARD_DEVELOPER_TEAM_ID").unwrap_or("");
    if let Some(identity) = args.verify_system_idle_for_uninstall {
        Bundle::for_uninstall(team, &identity)?;
        product::uninstall::verify_system_idle()?;
        return Ok(0);
    }
    if args.import_legacy_teamkey {
        Bundle::for_credential_import(team)?;
        credential::import_for_user(&guard_service::default_builtin_verifying_key()?)?;
        return Ok(0);
    }
    let bundle = Bundle::installed("user-connect", team)?;
    if args.import_teamkey_stdin {
        credential::import_signed(
            io::stdin().lock(),
            &guard_service::default_builtin_verifying_key()?,
        )?;
        return Ok(0);
    }
    if args.reset_chrome_profile {
        profile::reset()?;
        return Ok(0);
    }
    if let Some(run) = args.recover_chrome_profile {
        let detail = match run {
            None if args.allow_uninitialized => {
                use shared_types::managed_session::IncompleteFirstUseScan;
                match profile::recover_before_first_launch() {
                    Err(error) if IncompleteFirstUseScan::is_reported_by(&error) => {
                        eprintln!("{error}");
                        return Ok(IncompleteFirstUseScan::EXIT_CODE);
                    }
                    result => result?,
                }
            }
            expected => profile::recover(expected.as_ref())?,
        };
        println!("{detail}");
        return Ok(0);
    }
    if args.preflight_chrome {
        println!("{}", serde_json::to_string(&product::chrome_preflight()?)?);
        return Ok(0);
    }
    if let Some(run) = args.verify_closed_run {
        profile::verify_closed(&run)?;
        return Ok(0);
    }
    // Authenticating the bundle is a prerequisite to signing any frame.
    // All subsequent launch preparation belongs to the supervised run.
    let mut session = args.session_run_id.map(Session::open).transpose()?;
    let entry = if args.launch_chrome {
        audit::Entry::Chrome
    } else {
        audit::Entry::Cli
    };
    let mut audit = Some(audit::Audit::begin_for_run(
        entry,
        session
            .as_ref()
            .map(|s| s.run_id.clone())
            .unwrap_or_else(|| format!("{:032x}", rand::random::<u128>())),
    ));
    let result: Result<u8> = async {
        let teamkey = match args.teamkey {
            Some(path) => path,
            None => PrivateDir::product(false)?.path().join("teamkey.bin"),
        };
        let opts = runtime::Options::formal(
            teamkey,
            bundle.mihomo()?,
            args.launch_cli,
            if args.launch_chrome {
                Some(PrivateDir::product(false)?.path().join("managed-chrome"))
            } else {
                None
            },
        );
        runtime::run(opts, audit.as_mut(), &bundle, session.as_mut()).await
    }
    .await;
    let code = match &result {
        Ok(code) => *code,
        Err(e) => e
            .downcast_ref::<crate::cli::Denied>()
            .map_or(69, |e| e.code()),
    };
    if let Some(session) = session.as_mut() {
        session
            .finish(result.is_ok(), |run, runner| {
                profile::record_early_refusal(&PrivateDir::product(false)?, run, runner)
            })
            .await?;
    }
    if let Some(audit) = audit {
        audit.finish(code).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chrome_requires_a_valid_id_and_cli_cannot_supply_one() {
        let run = "0123456789abcdef0123456789abcdef";
        assert!(Args::try_parse_from(["uc", "--launch-chrome", "--session-run-id", run]).is_ok());
        for args in [
            vec!["--launch-chrome"],
            vec!["--launch-chrome", "--session-run-id", "bad"],
            vec!["--launch-cli", "--session-run-id", run],
            vec!["--launch-cli", "--import-teamkey-stdin"],
        ] {
            assert!(Args::try_parse_from(std::iter::once("uc").chain(args)).is_err());
        }
        assert!(Args::try_parse_from(["uc", "--import-teamkey-stdin"]).is_ok());
        assert_eq!(
            Args::try_parse_from(["uc", "--recover-chrome-profile"])
                .unwrap()
                .recover_chrome_profile,
            Some(None)
        );
        assert_eq!(
            Args::try_parse_from(["uc", "--recover-chrome-profile", &format!("{run}:5:6:7")])
                .unwrap()
                .recover_chrome_profile,
            Some(Some(SupervisedRun {
                run_id: run.into(),
                runner: ProcessIdentity {
                    pid: 5,
                    started_seconds: 6,
                    started_microseconds: 7
                }
            }))
        );
        let known = Args::try_parse_from([
            "uc",
            "--recover-chrome-profile",
            &format!("{run}:5:6:7"),
            "--allow-uninitialized",
        ])
        .unwrap();
        assert!(known.allow_uninitialized && known.recover_chrome_profile.flatten().is_some());
        assert!(Args::try_parse_from(["uc", "--allow-uninitialized"]).is_err());
        assert!(Args::try_parse_from(["uc", "--recover-chrome-profile", run]).is_err());
        assert!(Args::try_parse_from(["uc", "--verify-closed-run", run]).is_err());
        assert!(Args::try_parse_from(["uc", "--recover-chrome-profile", "bad"]).is_err());
        assert!(
            Args::try_parse_from(["uc", "--launch-cli", "--recover-chrome-profile", run]).is_err()
        );
    }

    #[tokio::test]
    async fn real_early_credential_error_only_confirms_after_binding_its_run_receipt() {
        use shared_types::managed_session::{Frame, Observation};
        use std::{
            fs::File,
            io::{BufRead, BufReader},
            os::fd::FromRawFd,
        };
        let dir = tempfile::tempdir().unwrap();
        // The production credential read fails before the resource boundary.
        assert!(runtime::read_credential_for_fixture(&dir.path().join("missing.teamkey")).is_err());
        for (touched_resources, storage_available) in [(false, true), (false, false), (true, true)]
        {
            let mut fds = [0; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let reader = BufReader::new(unsafe { File::from_raw_fd(fds[0]) });
            let writer = unsafe { File::from_raw_fd(fds[1]) };
            let run = "5".repeat(32);
            let writer = StatusWriter::from_owned_pipe(writer, run.clone()).unwrap();
            let runner = identity(std::process::id()).unwrap();
            let mut session = Session::open_with_writer(run.clone(), writer).unwrap();
            if touched_resources {
                session.begin_resource_setup();
            }
            session
                .finish(false, |recorded_run, recorded_runner| {
                    assert!(!touched_resources);
                    assert_eq!((recorded_run, recorded_runner), (run.as_str(), runner));
                    if storage_available {
                        Ok(())
                    } else {
                        Err(io::Error::other("test receipt unavailable"))
                    }
                })
                .await
                .unwrap();
            drop(session);
            let mut observation = Observation::new(run, runner, Entry::Chrome).unwrap();
            let last = reader
                .lines()
                .map(|line| {
                    observation
                        .accept(Frame::decode(format!("{}\n", line.unwrap()).as_bytes()).unwrap())
                        .unwrap()
                })
                .last()
                .unwrap();
            if !touched_resources && storage_available {
                assert!(matches!(
                    last,
                    Event::Finished {
                        creation: Creation::Absent,
                        cleanup: Cleanup::Confirmed,
                        ..
                    }
                ));
            } else {
                assert!(matches!(
                    last,
                    Event::Finished {
                        creation: Creation::Unknown,
                        cleanup: Cleanup::Unconfirmed,
                        ..
                    }
                ));
            }
        }
    }

    #[tokio::test]
    async fn early_refusal_records_before_reporting_on_the_lost_pipe() {
        use std::{fs::File, os::fd::FromRawFd};
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        let run = "6".repeat(32);
        let mut session = Session::open_with_writer(
            run.clone(),
            StatusWriter::from_owned_pipe(writer, run.clone()).unwrap(),
        )
        .unwrap();
        drop(reader);
        let mut recorded = false;
        let result = session
            .finish(false, |id, _| {
                assert_eq!(id, run);
                recorded = true;
                Ok(())
            })
            .await;
        assert!(recorded);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn external_stop_reaches_the_real_status_pipe_before_delayed_child_reaping() {
        use shared_types::managed_session::{Frame, Observation};
        use std::{
            fs::File,
            io::{BufRead, BufReader},
            os::fd::FromRawFd,
            time::Duration,
        };
        use tokio::{
            net::TcpListener,
            process::Command,
            time::{timeout, Instant},
        };
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let reader = unsafe { File::from_raw_fd(fds[0]) };
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        assert_eq!(
            unsafe { libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let mut reader = BufReader::new(reader);
        let run = "4".repeat(32);
        let writer = StatusWriter::from_owned_pipe(writer, run.clone()).unwrap();
        let mut session = Session::open_with_writer(run.clone(), writer).unwrap();
        let mut observation =
            Observation::new(run, identity(std::process::id()).unwrap(), Entry::Chrome).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        session.bound(port, 3).unwrap();
        session
            .send(Event::ProofVerified {
                round: 1,
                expires_at_ms: 100,
                expires_at_uptime_ns: 15_000_000_000,
            })
            .unwrap();
        let mut target = Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let target_id = session.identify_target(target.id()).unwrap();
        session.report_target_created(target_id).unwrap();
        session.released().unwrap();
        let (gate, active) = watch::channel(Some(crate::gateway::Proof {
            generation: 3,
            expires: Instant::now() + Duration::from_secs(15),
        }));
        // The runner-side entry used by SIGHUP, SIGTERM and relay failure.
        runtime::begin_shutdown(&gate, listener, Some(&mut session)).unwrap();
        assert!(active.borrow().is_none());
        TcpListener::bind(port).await.unwrap();
        let mut next = || loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let event = observation
                .accept(Frame::decode(line.as_bytes()).unwrap())
                .unwrap();
            if !matches!(event, Event::Heartbeat) {
                break event;
            }
        };
        assert!(matches!(next(), Event::Hello { .. }));
        assert!(matches!(next(), Event::ListenerBound { .. }));
        assert!(matches!(next(), Event::ProofVerified { .. }));
        assert!(matches!(next(), Event::TargetCreated { .. }));
        assert!(matches!(next(), Event::TargetReleased));
        assert!(matches!(next(), Event::Stopping));
        assert!(timeout(Duration::from_millis(35), target.wait())
            .await
            .is_err());
        target.kill().await.unwrap();
        session
            .finish(true, |_, _| panic!("run acquired resources"))
            .await
            .unwrap();
        assert!(matches!(next(), Event::Finished { .. }));
    }
}
