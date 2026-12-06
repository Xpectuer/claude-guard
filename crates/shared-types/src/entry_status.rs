//! User-session observation, independent of the legacy tunnel service.
use serde::{Deserialize, Serialize};

pub const DISPLAY_INTERVAL_MS: u64 = 1000;
pub const PROBE_INTERVAL_MS: u64 = 5000;
pub const PROOF_LIFETIME_MS: u64 = 15000;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EntryStatus {
    pub entry: String,
    pub generation: String,
    pub round: u64,
    pub observed_at_ms: Option<i64>,
    pub outcome: String,
    pub last_success_ms: Option<i64>,
    pub expires_ms: Option<i64>,
    /// Sampled from the actual gate when the observation socket is serviced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_round: Option<u64>,
    pub valid: bool,
    pub baseline: bool,
}

pub fn observation_dir(uid: u32) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/private/tmp/claude-guard-observe-{uid}"))
}
