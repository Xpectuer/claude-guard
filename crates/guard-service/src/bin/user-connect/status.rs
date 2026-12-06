use super::gateway::Proof;
use shared_types::entry_status::{observation_dir, EntryStatus, PROOF_LIFETIME_MS};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    time::Duration,
};
use tokio::{net::UnixListener, time::Instant};

pub struct Source {
    pub listener: UnixListener,
    path: PathBuf,
}
impl Source {
    pub fn open(generation: u128) -> io::Result<Self> {
        let uid = unsafe { libc::geteuid() };
        Self::open_in(observation_dir(uid), uid, generation)
    }

    pub(super) fn open_in(dir: PathBuf, uid: u32, generation: u128) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            other => other?,
        }
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other("invalid user observation directory"));
        }
        let path = dir.join(format!("{generation:032x}.sock"));
        Ok(Self {
            listener: UnixListener::bind(&path)?,
            path,
        })
    }
}
impl Drop for Source {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Matched,
    Missing,
    Mismatch,
    Unavailable,
}

pub struct Evidence {
    pub status: EntryStatus,
    proof: Option<Proof>,
    generation: u128,
    misses: u8,
}
impl Evidence {
    pub fn new(
        generation: u128,
        entry: &str,
        #[cfg(feature = "qa-baseline")] baseline: bool,
    ) -> Self {
        #[cfg(not(feature = "qa-baseline"))]
        let baseline = false;
        Self {
            status: EntryStatus {
                entry: entry.into(),
                generation: format!("{generation:032x}"),
                round: 0,
                observed_at_ms: None,
                outcome: "pending".into(),
                last_success_ms: None,
                expires_ms: None,
                valid: false,
                baseline,
            },
            proof: None,
            generation,
            misses: 0,
        }
    }
    pub fn revoke_relay(&mut self) {
        self.proof = None;
        self.status.valid = false;
        self.status.outcome = "unavailable".into();
        self.status.observed_at_ms = Some(chrono::Utc::now().timestamp_millis());
    }
    pub fn finish(&mut self, result: Outcome, now: Instant, wall_ms: i64) -> Option<Proof> {
        self.status.round += 1;
        self.status.observed_at_ms = Some(wall_ms);
        self.status.outcome = match result {
            Outcome::Matched => "matched",
            Outcome::Missing => "no_result",
            Outcome::Mismatch => "wrong_exit",
            Outcome::Unavailable => "unavailable",
        }
        .into();
        if result == Outcome::Matched {
            self.misses = 0;
            self.proof = Some(Proof {
                generation: self.generation,
                expires: now + Duration::from_millis(PROOF_LIFETIME_MS),
            });
            self.status.last_success_ms = Some(wall_ms);
            self.status.expires_ms = Some(wall_ms + PROOF_LIFETIME_MS as i64);
        } else {
            self.misses = self.misses.saturating_add(1);
            if result != Outcome::Missing || self.misses >= 2 {
                self.proof = None;
            }
            #[cfg(feature = "qa-baseline")]
            if self.status.baseline {
                self.proof = None;
            }
        }
        self.proof = self.proof.filter(|p| p.expires > now);
        self.status.valid = self.proof.is_some();
        self.proof
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revocation_contract() {
        let start = Instant::now();
        for first_survives in [
            true,
            #[cfg(feature = "qa-baseline")]
            false,
        ] {
            let mut e = Evidence::new(
                7,
                "chrome",
                #[cfg(feature = "qa-baseline")]
                !first_survives,
            );
            assert!(e.finish(Outcome::Missing, start, 0).is_none());
            e.finish(Outcome::Matched, start, 0);
            assert_eq!(
                e.finish(Outcome::Missing, start + Duration::from_secs(5), 5000)
                    .is_some(),
                first_survives
            );
            assert_eq!(e.status.expires_ms, Some(15000));
            e.finish(Outcome::Matched, start + Duration::from_secs(7), 7000);
            assert_eq!(
                e.finish(Outcome::Missing, start + Duration::from_secs(12), 12000)
                    .is_some(),
                first_survives
            );
            assert!(e
                .finish(Outcome::Missing, start + Duration::from_secs(17), 17000)
                .is_none());
            for hard in [Outcome::Mismatch, Outcome::Unavailable] {
                e.finish(Outcome::Matched, start, 0);
                assert!(e.finish(hard, start, 0).is_none());
            }
            e.finish(Outcome::Matched, start, 0);
            assert!(e
                .finish(Outcome::Missing, start + Duration::from_secs(15), 15000)
                .is_none());
        }
    }
}
