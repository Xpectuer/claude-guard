use std::path::PathBuf;

use shared_types::TeamKeyError;
use thiserror::Error;

/// Errors returned by the Config Compiler and post-compilation `mihomo -t` validator.
#[derive(Debug, Error)]
pub enum CompileError {
    #[error("invalid teamkey: {0}")]
    InvalidTeamKey(#[from] TeamKeyError),

    #[error("invalid compile options: {0}")]
    InvalidOptions(String),

    #[error("invalid personal subscription YAML: {0}")]
    InvalidPersonalYaml(String),

    #[error("YAML serialization error")]
    YamlSerialization,

    #[error("security boundary violation on `{path}`: {reason}")]
    SecurityBoundary { path: PathBuf, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to execute mihomo binary `{binary}`: {source}")]
    MihomoSpawn {
        binary: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("mihomo -t validation timed out after {timeout_secs}s")]
    MihomoTimeout { timeout_secs: u64 },

    #[error("mihomo -t validation failed (exit_code={exit_code:?}): {summary}")]
    MihomoValidationFailed {
        exit_code: Option<i32>,
        summary: String,
    },
}
