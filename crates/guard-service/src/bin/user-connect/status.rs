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
                remaining_ms: None,
                matched_round: None,
                valid: false,
                baseline,
            },
            proof: None,
            generation,
            misses: 0,
        }
    }
    pub fn observation(&self, gate: Option<Proof>, ready: bool, now: Instant) -> EntryStatus {
        let mut view = self.status.clone();
        view.remaining_ms = gate
            .filter(|p| ready && view.valid && p.generation == self.generation)
            .map(|p| p.expires.saturating_duration_since(now).as_millis() as u64)
            .filter(|ms| *ms > 0);
        view.valid = view.remaining_ms.is_some();
        view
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
            self.status.matched_round = Some(self.status.round);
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
    fn observation_uses_gate_deadline_and_only_matching_rounds_renew_it() {
        let start = Instant::now();
        let mut evidence = Evidence::new(
            1,
            "cli",
            #[cfg(feature = "qa-baseline")]
            false,
        );
        let first = evidence.finish(Outcome::Matched, start, 10000);
        let later = start + Duration::from_secs(1);
        let retained = evidence.finish(Outcome::Missing, later, 0);
        let view = evidence.observation(retained, true, later);
        assert_eq!(
            (view.matched_round, view.remaining_ms),
            (Some(1), Some(14000))
        );
        let expired = evidence.observation(first, true, start + Duration::from_millis(15001));
        assert!(!expired.valid && expired.remaining_ms.is_none());
        let fresh = evidence.finish(Outcome::Matched, later, 0);
        let view = evidence.observation(fresh, true, later);
        assert_eq!(
            (view.matched_round, view.remaining_ms),
            (Some(3), Some(15000))
        );
        assert!(!evidence.observation(None, true, later).valid);
    }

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
