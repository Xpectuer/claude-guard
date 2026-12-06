//! Formal user-mode entry, selected at compile time instead of the fixture CLI.
use crate::{audit, runtime};
use clap::{ArgGroup, Parser};
use guard_service::macos_usermode::{self as product, credential, profile, PrivateDir};
use shared_types::managed_session::{
    bundle::Bundle,
    macos::{process_identity, StatusWriter},
    valid_id, Cleanup, Creation, Delivery, Entry, Event, ProcessIdentity,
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
#[command(group(ArgGroup::new("action").required(true).args(["launch_cli","launch_chrome","preflight_chrome","reset_chrome_profile","recover_chrome_profile","import_teamkey_stdin","import_legacy_teamkey","verify_closed_run","print_build_info"])))]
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
    #[arg(long)]
    recover_chrome_profile: bool,
    #[arg(long, requires = "recover_chrome_profile")]
    allow_uninitialized: bool,
    #[arg(long)]
    import_teamkey_stdin: bool,
    #[arg(long)]
    import_legacy_teamkey: bool,
    #[arg(long,value_parser=id)]
    verify_closed_run: Option<String>,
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
    writer: StatusWriter,
    generation: Option<String>,
}
impl Stream {
    fn send(&mut self, event: Event) -> io::Result<()> {
        self.writer.send(self.generation.as_deref(), event)
    }
}
pub struct Session {
    pub run_id: String,
    stream: Arc<Mutex<Stream>>,
    beat: tokio::task::JoinHandle<()>,
    pub broken: watch::Receiver<bool>,
    pub target: Option<ProcessIdentity>,
    pub unidentified_target: bool,
    delivery: Delivery,
    pub closed: bool,
}
impl Session {
    fn open(run_id: String) -> io::Result<Self> {
        let mut writer = StatusWriter::inherit_stdout(run_id.clone())?;
        writer.send(
            None,
            Event::Hello {
                process: identity(std::process::id())?,
                entry: Entry::Chrome,
            },
        )?;
        let stream = Arc::new(Mutex::new(Stream {
            writer,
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
            stream,
            beat,
            broken,
            target: None,
            unidentified_target: false,
            delivery: Delivery::Unknown,
            closed: false,
        })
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
    pub fn created(&mut self, pid: Option<u32>) -> io::Result<ProcessIdentity> {
        self.unidentified_target = true;
        let process = identity(pid.ok_or_else(|| io::Error::other("missing Chrome child"))?)?;
        self.unidentified_target = false;
        self.target = Some(process);
        self.send(Event::TargetCreated {
            process,
            creation_id: self.run_id.clone(),
        })?;
        Ok(process)
    }
    pub fn released(&mut self) -> io::Result<()> {
        self.send(Event::TargetReleased)?;
        self.delivery = Delivery::Released;
        Ok(())
    }
    async fn finish(&mut self, ok: bool) -> io::Result<()> {
        self.beat.abort();
        let _ = (&mut self.beat).await;
        if self.target.is_some() && self.delivery == Delivery::Unknown {
            self.send(Event::TargetHeld)?;
            self.delivery = Delivery::Withheld;
        }
        self.send(Event::Stopping)?;
        self.send(Event::Finished {
            creation: if self.target.is_some() {
                Creation::Created
            } else {
                Creation::Unknown
            },
            delivery: self.delivery,
            cleanup: if self.closed {
                Cleanup::Confirmed
            } else {
                Cleanup::Unconfirmed
            },
            reason: if ok { "session_ended" } else { "session_error" }.into(),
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
    if args.recover_chrome_profile {
        let result = if args.allow_uninitialized {
            use shared_types::managed_session::IncompleteFirstUseScan;
            match profile::recover_before_first_launch() {
                Err(error) if IncompleteFirstUseScan::is_reported_by(&error) => {
                    eprintln!("{error}");
                    return Ok(IncompleteFirstUseScan::EXIT_CODE);
                }
                result => result,
            }
        } else {
            profile::recover()
        }?;
        println!("{result}");
        return Ok(0);
    }
    if args.reset_chrome_profile {
        profile::reset()?;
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
    let mut session = args.session_run_id.map(Session::open).transpose()?;
    let mut audit = opts.entry().map(|entry| {
        audit::Audit::begin_for_run(
            entry,
            session
                .as_ref()
                .map(|s| s.run_id.clone())
                .unwrap_or_else(|| format!("{:032x}", rand::random::<u128>())),
        )
    });
    let result = runtime::run(opts, audit.as_mut(), &bundle, session.as_mut()).await;
    let code = match &result {
        Ok(code) => *code,
        Err(e) => e
            .downcast_ref::<crate::cli::Denied>()
            .map_or(69, |e| e.code()),
    };
    if let Some(session) = session.as_mut() {
        session.finish(result.is_ok()).await?;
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
    }
}
