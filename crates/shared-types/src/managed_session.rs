//! Observations emitted by one directly supervised user-connect process.
//! The wire carries no input to the launch gate.
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

#[cfg(target_os = "macos")]
pub mod bundle;
#[cfg(target_os = "macos")]
pub mod macos;

pub const VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 4096;
pub const HEARTBEAT: Duration = Duration::from_secs(1);
pub const STALE_AFTER: Duration = Duration::from_secs(3);

/// The store was absent, but the first-use process scan did not establish idle.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct IncompleteFirstUseScan(pub io::Error);

impl IncompleteFirstUseScan {
    pub const EXIT_CODE: u8 = 75;

    pub fn is_reported_by(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|cause| cause.is::<Self>())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Entry {
    Chrome,
    Cli,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub started_seconds: u64,
    pub started_microseconds: u32,
}

impl ProcessIdentity {
    pub fn valid(self) -> bool {
        self.pid > 0
            && self.pid <= i32::MAX as u32
            && self.started_seconds > 0
            && self.started_microseconds < 1_000_000
    }
}

/// The run selected by the supervisor and the process it actually observed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisedRun {
    pub run_id: String,
    pub runner: ProcessIdentity,
}

impl std::fmt::Display for SupervisedRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            self.run_id,
            self.runner.pid,
            self.runner.started_seconds,
            self.runner.started_microseconds
        )
    }
}

impl std::str::FromStr for SupervisedRun {
    type Err = io::Error;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut fields = raw.split(':');
        let (Some(run), Some(pid), Some(seconds), Some(micros), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid("expected run:pid:seconds:microseconds"));
        };
        let runner = ProcessIdentity {
            pid: pid.parse().map_err(|_| invalid("invalid runner PID"))?,
            started_seconds: seconds
                .parse()
                .map_err(|_| invalid("invalid runner start time"))?,
            started_microseconds: micros
                .parse()
                .map_err(|_| invalid("invalid runner start time"))?,
        };
        if !valid_id(run) || !runner.valid() {
            return Err(invalid("invalid supervised run identity"));
        }
        Ok(Self {
            run_id: run.into(),
            runner,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Creation {
    Absent,
    Created,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Withheld,
    Released,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cleanup {
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Hello {
        process: ProcessIdentity,
        entry: Entry,
    },
    Heartbeat,
    ListenerBound {
        address: std::net::SocketAddr,
        owner: ProcessIdentity,
    },
    ProofVerified {
        round: u64,
        expires_at_ms: i64,
        #[serde(default)]
        expires_at_uptime_ns: u64,
    },
    ProofLost,
    TargetCreated {
        process: ProcessIdentity,
        creation_id: String,
    },
    TargetReleased,
    TargetHeld,
    Stopping,
    Finished {
        creation: Creation,
        delivery: Delivery,
        cleanup: Cleanup,
        reason: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Frame {
    pub version: u16,
    pub run_id: String,
    pub generation: Option<String>,
    pub seq: u64,
    #[serde(flatten)]
    pub event: Event,
}

impl Frame {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut line = serde_json::to_vec(self)?;
        line.push(b'\n');
        check_length(&line)?;
        Ok(line)
    }

    pub fn decode(line: &[u8]) -> io::Result<Self> {
        check_length(line)?;
        Ok(serde_json::from_slice(line)?)
    }
}

fn check_length(line: &[u8]) -> io::Result<()> {
    if line.len() > MAX_FRAME_BYTES || line.last() != Some(&b'\n') {
        return Err(invalid("missing delimiter or oversized session frame"));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A sticky stream validator. Historical positive events are retained on
/// interruption. Absence and cleanup claims require separate OS observation.
pub struct Observation {
    run_id: String,
    child: ProcessIdentity,
    entry: Entry,
    seq: u64,
    generation: Option<String>,
    proof: bool,
    stopping: bool,
    finished: bool,
    interrupted: bool,
    creation: Creation,
    delivery: Delivery,
}

impl Observation {
    pub fn new(run_id: String, child: ProcessIdentity, entry: Entry) -> io::Result<Self> {
        if !valid_id(&run_id) || !child.valid() {
            return Err(invalid("invalid session identity"));
        }
        Ok(Self {
            run_id,
            child,
            entry,
            seq: 0,
            generation: None,
            proof: false,
            stopping: false,
            finished: false,
            interrupted: false,
            creation: Creation::Unknown,
            delivery: Delivery::Unknown,
        })
    }

    pub fn accept(&mut self, frame: Frame) -> io::Result<Event> {
        if self.valid_frame(&frame) {
            self.seq = frame.seq;
            return Ok(frame.event);
        }
        self.interrupt();
        Err(invalid("unexpected session identity, sequence or event"))
    }

    fn valid_frame(&mut self, frame: &Frame) -> bool {
        if self.finished
            || self.interrupted
            || frame.version != VERSION
            || frame.run_id != self.run_id
            || self.seq.checked_add(1) != Some(frame.seq)
        {
            return false;
        }
        if let Event::ListenerBound { .. } = frame.event {
            if self.generation.is_some() || !frame.generation.as_deref().is_some_and(valid_id) {
                return false;
            }
        } else if frame.generation != self.generation {
            return false;
        }
        if self.seq == 0 {
            return matches!(
                frame.event,
                Event::Hello { process, entry } if process == self.child && entry == self.entry
            );
        }
        match &frame.event {
            Event::Hello { .. } => false,
            Event::Heartbeat => true,
            Event::ListenerBound { address, owner }
                if !self.stopping
                    && address.ip().is_loopback()
                    && address.port() > 0
                    && *owner == self.child =>
            {
                self.generation.clone_from(&frame.generation);
                true
            }
            Event::ProofVerified {
                round,
                expires_at_ms,
                ..
            } if !self.stopping
                && self.generation.is_some()
                && *round > 0
                && *expires_at_ms > 0 =>
            {
                self.proof = true;
                true
            }
            Event::ProofLost if !self.stopping && self.generation.is_some() => {
                self.proof = false;
                true
            }
            Event::TargetCreated {
                process,
                creation_id,
            } if !self.stopping
                && self.proof
                && self.creation == Creation::Unknown
                && process.valid()
                && *process != self.child
                && valid_id(creation_id) =>
            {
                self.creation = Creation::Created;
                true
            }
            Event::TargetReleased | Event::TargetHeld
                if !self.stopping
                    && self.creation == Creation::Created
                    && self.delivery == Delivery::Unknown =>
            {
                self.delivery = if frame.event == Event::TargetReleased {
                    Delivery::Released
                } else {
                    Delivery::Withheld
                };
                true
            }
            Event::Stopping if !self.stopping => {
                self.stopping = true;
                true
            }
            Event::Finished {
                creation,
                delivery,
                reason,
                ..
            } if self.stopping
                && (self.creation != Creation::Created || *creation == Creation::Created)
                && (*delivery == self.delivery
                    || (self.delivery == Delivery::Unknown && *delivery == Delivery::Withheld))
                && !reason.is_empty()
                && reason.len() <= 64
                && reason
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') =>
            {
                self.finished = true;
                if *creation == Creation::Created {
                    self.creation = Creation::Created;
                }
                self.delivery = *delivery;
                true
            }
            _ => false,
        }
    }

    pub fn interrupt(&mut self) {
        self.interrupted = true;
    }

    pub fn records(&self) -> (Creation, Delivery) {
        (self.creation, self.delivery)
    }

    pub fn is_finished(&self) -> bool {
        self.finished && !self.interrupted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const RUN: &str = "00000000000000000000000000000001";
    const GEN: &str = "00000000000000000000000000000002";
    const CHILD: ProcessIdentity = ProcessIdentity {
        pid: 7,
        started_seconds: 100,
        started_microseconds: 1,
    };

    fn feed(obs: &mut Observation, seq: u64, bound: bool, event: Event) -> io::Result<Event> {
        let frame = Frame {
            version: VERSION,
            run_id: RUN.into(),
            generation: bound.then(|| GEN.into()),
            seq,
            event,
        };
        obs.accept(Frame::decode(&frame.encode()?)?)
    }

    fn started() -> Observation {
        let mut obs = Observation::new(RUN.into(), CHILD, Entry::Chrome).unwrap();
        feed(
            &mut obs,
            1,
            false,
            Event::Hello {
                process: CHILD,
                entry: Entry::Chrome,
            },
        )
        .unwrap();
        feed(
            &mut obs,
            2,
            true,
            Event::ListenerBound {
                address: "127.0.0.1:1234".parse().unwrap(),
                owner: CHILD,
            },
        )
        .unwrap();
        obs
    }

    #[test]
    fn empty_history_cannot_establish_absence_after_a_gap() {
        let mut obs = started();
        assert!(feed(&mut obs, 4, true, Event::Heartbeat).is_err());
        assert!(feed(&mut obs, 3, true, Event::Stopping).is_err());
        assert_eq!(obs.records(), (Creation::Unknown, Delivery::Unknown));
    }

    #[test]
    fn created_and_held_survive_loss_of_cleanup_evidence() {
        let mut obs = started();
        feed(
            &mut obs,
            3,
            true,
            Event::ProofVerified {
                round: 1,
                expires_at_ms: 44,
                expires_at_uptime_ns: 100_000_000,
            },
        )
        .unwrap();
        feed(
            &mut obs,
            4,
            true,
            Event::TargetCreated {
                process: ProcessIdentity { pid: 8, ..CHILD },
                creation_id: GEN.into(),
            },
        )
        .unwrap();
        feed(&mut obs, 5, true, Event::TargetHeld).unwrap();
        obs.interrupt();
        assert_eq!(obs.records(), (Creation::Created, Delivery::Withheld));
        assert!(!obs.is_finished());
    }

    #[test]
    fn terminal_is_unique_and_never_establishes_absence_by_itself() {
        let mut obs = started();
        feed(&mut obs, 3, true, Event::Stopping).unwrap();
        let done = Event::Finished {
            creation: Creation::Absent,
            delivery: Delivery::Withheld,
            cleanup: Cleanup::Confirmed,
            reason: "listener_lost".into(),
        };
        feed(&mut obs, 4, true, done.clone()).unwrap();
        assert!(obs.is_finished());
        assert_eq!(obs.records(), (Creation::Unknown, Delivery::Withheld));
        assert!(feed(&mut obs, 5, true, done).is_err());
        assert!(!obs.is_finished());
    }

    #[test]
    fn revoked_proof_cannot_precede_an_observed_target_creation() {
        let mut obs = started();
        feed(
            &mut obs,
            3,
            true,
            Event::ProofVerified {
                round: 1,
                expires_at_ms: 44,
                expires_at_uptime_ns: 100_000_000,
            },
        )
        .unwrap();
        feed(&mut obs, 4, true, Event::ProofLost).unwrap();
        assert!(feed(
            &mut obs,
            5,
            true,
            Event::TargetCreated {
                process: ProcessIdentity { pid: 8, ..CHILD },
                creation_id: GEN.into(),
            },
        )
        .is_err());
        assert_eq!(obs.records(), (Creation::Unknown, Delivery::Unknown));
    }

    #[test]
    fn observation_does_not_follow_heartbeats_to_a_new_generation() {
        let mut obs = started();
        assert!(obs
            .accept(Frame {
                version: VERSION,
                run_id: RUN.into(),
                generation: Some(RUN.into()),
                seq: 3,
                event: Event::Heartbeat,
            })
            .is_err());
        assert!(feed(&mut obs, 3, true, Event::Heartbeat).is_err());
    }
}
