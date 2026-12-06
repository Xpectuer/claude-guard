//! Bounded local evidence. Gate decisions and application handles never depend on the sink.
use serde::Serialize;
use shared_types::entry_status::{observation_dir, EntryStatus};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::mpsc::{self, SyncSender},
    time::Duration,
};
#[cfg(any(test, not(feature = "release-channel")))]
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

const QUEUE_LEN: usize = 128;
const MAX_RECORDS: u32 = 4096;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Entry {
    Cli,
    Chrome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromeEvent {
    ObservationStarted,
    ObservationEnded,
    ObservationLost,
    NavigationRequested,
    NavigationStarted,
    NavigationCommitted,
    SameDocumentCommitted,
    DocumentRequest,
    DocumentRequestCanceled,
    WindowOpenRequested,
    PageTargetCreated,
    PageTargetDiscovered,
    PageObservationStarted,
    PageObservationEnded,
    PageObservationUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedChromeEvent {
    pub kind: ChromeEvent,
    pub page: Option<u32>,
}

impl From<ChromeEvent> for ObservedChromeEvent {
    fn from(kind: ChromeEvent) -> Self {
        Self { kind, page: None }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Spawn {
    NotReached,
    SetupFailed,
    Failed,
    Started,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Start {
        guard_pid: u32,
        #[cfg(not(feature = "release-channel"))]
        qa_baseline: bool,
    },
    Generation {
        generation: String,
    },
    GuardRound {
        round: u64,
        outcome: &'static str,
        observed_at_ms: Option<i64>,
    },
    SpawnAttempt,
    SpawnResult {
        spawn: Spawn,
        child_pid: Option<u32>,
    },
    Chrome {
        instance_pid: u32,
        kind: ChromeEvent,
        #[serde(skip_serializing_if = "Option::is_none")]
        page: Option<u32>,
    },
    End {
        generation: Option<String>,
        round: Option<u64>,
        outcome: Option<&'static str>,
        spawn_attempts: u32,
        spawn: Spawn,
        exit_code: u8,
    },
}

#[derive(Serialize)]
struct Record {
    run_id: String,
    entry: Entry,
    seq: u32,
    utc_ms: i64,
    #[serde(flatten)]
    event: Event,
}

pub struct Audit {
    sink: Option<SyncSender<Record>>,
    drained: Option<oneshot::Receiver<()>>,
    run_id: String,
    entry: Entry,
    sequence: u32,
    generation: Option<String>,
    round: Option<(u64, &'static str)>,
    spawn_attempts: u32,
    spawn: Spawn,
}

impl Audit {
    #[cfg(not(feature = "release-channel"))]
    pub fn begin(entry: Entry, #[cfg(feature = "qa-baseline")] qa_baseline: bool) -> Self {
        let run_id = format!("{:032x}", rand::random::<u128>());
        Self::begin_for_run(
            entry,
            #[cfg(feature = "qa-baseline")]
            qa_baseline,
            run_id,
        )
    }
    pub fn begin_for_run(
        entry: Entry,
        #[cfg(feature = "qa-baseline")] qa_baseline: bool,
        run_id: String,
    ) -> Self {
        let uid = unsafe { libc::geteuid() };
        let dir = observation_dir(uid);
        let name = format!("{run_id}.jsonl");
        Self::new(
            entry,
            #[cfg(feature = "qa-baseline")]
            qa_baseline,
            run_id,
            move || open_sink(&dir, &name, uid),
        )
    }

    fn new<W: Write>(
        entry: Entry,
        #[cfg(feature = "qa-baseline")] qa_baseline: bool,
        run_id: String,
        open: impl FnOnce() -> io::Result<W> + Send + 'static,
    ) -> Self {
        let (sink, records) = mpsc::sync_channel::<Record>(QUEUE_LEN);
        let (done, drained) = oneshot::channel();
        // A slow or broken filesystem can only hold this thread, not a launch or cleanup.
        let _ = std::thread::Builder::new()
            .name("guard-launch-audit".into())
            .spawn(move || {
                if let Ok(mut file) = open() {
                    for record in records {
                        if write_record(&mut file, &record).is_err() {
                            break;
                        }
                    }
                }
                let _ = done.send(());
            });
        let mut audit = Self {
            sink: Some(sink),
            drained: Some(drained),
            run_id,
            entry,
            sequence: 0,
            generation: None,
            round: None,
            spawn_attempts: 0,
            spawn: Spawn::NotReached,
        };
        audit.emit(Event::Start {
            guard_pid: std::process::id(),
            #[cfg(not(feature = "release-channel"))]
            qa_baseline: {
                #[cfg(feature = "qa-baseline")]
                {
                    qa_baseline
                }
                #[cfg(not(feature = "qa-baseline"))]
                {
                    false
                }
            },
        });
        audit
    }

    fn emit(&mut self, event: Event) {
        let Some(sink) = &self.sink else { return };
        self.sequence += 1;
        if self.sequence > MAX_RECORDS
            || sink
                .try_send(Record {
                    run_id: self.run_id.clone(),
                    entry: self.entry,
                    seq: self.sequence,
                    utc_ms: chrono::Utc::now().timestamp_millis(),
                    event,
                })
                .is_err()
        {
            // Never resume after a dropped record. The missing End invalidates the file.
            self.sink = None;
        }
    }

    pub fn generation(&mut self, generation: u128) {
        let generation = format!("{generation:032x}");
        self.generation = Some(generation.clone());
        self.emit(Event::Generation { generation });
    }

    pub fn launch_round(&mut self, status: &EntryStatus) {
        let outcome = match status.outcome.as_str() {
            "matched" => "matched",
            "no_result" => "no_result",
            "wrong_exit" => "wrong_exit",
            "unavailable" => "unavailable",
            _ => "unknown",
        };
        self.round = Some((status.round, outcome));
        self.emit(Event::GuardRound {
            round: status.round,
            outcome,
            observed_at_ms: status.observed_at_ms,
        });
    }

    pub fn spawn_attempt(&mut self) {
        self.spawn_attempts += 1;
        self.emit(Event::SpawnAttempt);
    }

    pub fn setup_failed(&mut self) {
        self.spawn_result(Spawn::SetupFailed, None);
    }

    fn spawn_result(&mut self, spawn: Spawn, child_pid: Option<u32>) {
        self.spawn = spawn;
        self.emit(Event::SpawnResult { spawn, child_pid });
    }

    pub fn chrome(&mut self, instance_pid: u32, event: impl Into<ObservedChromeEvent>) {
        let ObservedChromeEvent { kind, page } = event.into();
        self.emit(Event::Chrome {
            instance_pid,
            kind,
            page,
        });
    }

    pub async fn finish(mut self, exit_code: u8) {
        self.emit(Event::End {
            generation: self.generation.clone(),
            round: self.round.map(|(round, _)| round),
            outcome: self.round.map(|(_, outcome)| outcome),
            spawn_attempts: self.spawn_attempts,
            spawn: self.spawn,
            exit_code,
        });
        drop(self.sink.take());
        // The exit result is fixed and all application cleanup has already finished.
        if let Some(drained) = self.drained.take() {
            let _ = tokio::time::timeout(Duration::from_millis(50), drained).await;
        }
    }
}

fn open_sink(dir: &Path, name: &str, uid: u32) -> io::Result<File> {
    private_dir(dir, uid)?;
    let dir = dir.join("launch");
    private_dir(&dir, uid)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(dir.join(name))
}

fn private_dir(dir: &Path, uid: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("invalid user observation directory"));
    }
    Ok(())
}

fn write_record(out: &mut impl Write, record: &Record) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');
    out.write_all(&bytes)
}

pub fn stderr(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{args}");
}

#[cfg(any(test, not(feature = "release-channel")))]
pub fn spawn(command: &mut Command, audit: Option<&mut Audit>) -> io::Result<Child> {
    record_spawn(audit, || command.spawn(), Child::id)
}

#[cfg(feature = "release-channel")]
pub fn spawn_cli(
    command: &mut std::process::Command,
    audit: Option<&mut Audit>,
) -> io::Result<std::process::Child> {
    record_spawn(audit, || command.spawn(), |child| Some(child.id()))
}

pub(super) fn record_spawn<T>(
    audit: Option<&mut Audit>,
    spawn: impl FnOnce() -> io::Result<T>,
    id: impl FnOnce(&T) -> Option<u32>,
) -> io::Result<T> {
    if let Some(audit) = audit {
        audit.spawn_attempt();
        let result = spawn();
        match &result {
            Ok(child) => audit.spawn_result(Spawn::Started, id(child)),
            Err(_) => audit.spawn_result(Spawn::Failed, None),
        }
        return result;
    }
    spawn()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::Value;

    pub fn file(entry: Entry) -> (tempfile::TempDir, Audit) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let audit = Audit::new(
            entry,
            #[cfg(feature = "qa-baseline")]
            false,
            format!("{:032x}", rand::random::<u128>()),
            move || File::create(path),
        );
        (dir, audit)
    }

    pub fn closed(entry: Entry) -> Audit {
        // Writes on this end fail once the other end is closed.
        let (out, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(peer);
        Audit::new(
            entry,
            #[cfg(feature = "qa-baseline")]
            false,
            "closed".into(),
            move || Ok(out),
        )
    }

    pub async fn read(dir: &tempfile::TempDir) -> Vec<Value> {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let input = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
                let records: Vec<Value> = input
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .collect();
                if records.last().is_some_and(|row| row["event"] == "end") {
                    for (index, row) in records.iter().enumerate() {
                        assert_eq!(row["seq"], index + 1);
                        assert_eq!(row["run_id"], records[0]["run_id"]);
                    }
                    return records;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("complete audit")
    }

    #[tokio::test]
    async fn truncated_write_cannot_be_followed_by_a_terminal_record() {
        struct Partial(File);
        impl Write for Partial {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.0.metadata()?.len() > 0 {
                    Err(io::ErrorKind::WriteZero.into())
                } else {
                    self.0.write(&bytes[..bytes.len() / 2])
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let output = File::create(&path).unwrap();
        let audit = Audit::new(
            Entry::Cli,
            #[cfg(feature = "qa-baseline")]
            false,
            "partial".into(),
            || Ok(Partial(output)),
        );
        audit.finish(69).await;
        let bytes = fs::read(path).unwrap();
        assert!(!bytes.is_empty());
        assert!(!bytes.contains(&b'\n'));
        assert!(serde_json::from_slice::<Value>(&bytes).is_err());
    }
}
