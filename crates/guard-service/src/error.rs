use std::path::PathBuf;

use config_compiler::CompileError;
use shared_types::ipc::{error_codes, RpcError};
use shared_types::TeamKeyError;
use thiserror::Error;

/// Unified error type for `guard-service` operations.
///
/// All error `Display` strings MUST remain strictly redacted (never echoing raw relay IPs,
/// member UUIDs, Reality keys, `controller_secret`, or personal subscription URLs/tokens).
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("unauthorized IPC peer process: {0}")]
    UnauthorizedPeer(String),

    #[error("invalid teamkey: {0}")]
    InvalidTeamKey(#[from] TeamKeyError),

    #[error("no verified teamkey is loaded; import a .teamkey first")]
    NoActiveTeamKey,

    #[error("forbidden proxy target: {0}")]
    ForbiddenProxyTarget(String),

    #[error("conflicting environment detected: {0}")]
    ConflictDetected(String),

    #[error("configuration compilation failed: {0}")]
    ConfigCompile(#[from] CompileError),

    #[error("remote subscription/provider fetch failed: {0}")]
    Fetch(String),

    #[error("integrity verification failed for {artifact}: {reason}")]
    Integrity {
        artifact: &'static str,
        reason: String,
    },

    #[error("mihomo operation failed: {0}")]
    MihomoOperation(String),

    #[error("{0}")]
    FlClashRefused(crate::flclash::Refusal),

    #[error("unsupported on this platform: {0}")]
    UnsupportedOnPlatform(String),

    #[error("invalid parameters: {0}")]
    InvalidParams(String),

    #[error("security boundary violation on `{path}`: {reason}")]
    SecurityBoundary { path: PathBuf, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("internal service error: {0}")]
    Internal(String),
}

impl ServiceError {
    /// Map directory trust-chain verification errors from `config-compiler` directly onto
    /// `ServiceError::SecurityBoundary` / `ServiceError::Io` instead of wrapping them as generic
    /// config compilation errors.
    pub fn from_dir_trust_error(err: CompileError) -> Self {
        match err {
            CompileError::SecurityBoundary { path, reason } => {
                ServiceError::SecurityBoundary { path, reason }
            }
            CompileError::Io { path, source } => ServiceError::Io { path, source },
            other => ServiceError::ConfigCompile(other),
        }
    }

    /// Convert a `ServiceError` into a sanitized JSON-RPC 2.0 `RpcError`.
    pub fn to_rpc_error(&self) -> RpcError {
        let code = match self {
            ServiceError::UnauthorizedPeer(_) => error_codes::UNAUTHORIZED_PEER,
            ServiceError::InvalidTeamKey(_) | ServiceError::NoActiveTeamKey => {
                error_codes::INVALID_TEAMKEY
            }
            ServiceError::ForbiddenProxyTarget(_) => error_codes::FORBIDDEN_PROXY_TARGET,
            ServiceError::FlClashRefused(_) => error_codes::FLCLASH_REFUSED,
            ServiceError::ConflictDetected(_) => error_codes::CONFLICT_DETECTED,
            ServiceError::ConfigCompile(_) | ServiceError::Fetch(_) => {
                error_codes::CONFIG_COMPILE_FAILED
            }
            ServiceError::Integrity { .. } | ServiceError::MihomoOperation(_) => {
                error_codes::MIHOMO_OPERATION_FAILED
            }
            ServiceError::UnsupportedOnPlatform(_) => error_codes::UNSUPPORTED_ON_PLATFORM,
            ServiceError::InvalidParams(_) => error_codes::INVALID_PARAMS,
            ServiceError::SecurityBoundary { .. }
            | ServiceError::Io { .. }
            | ServiceError::Internal(_) => error_codes::INTERNAL_ERROR,
        };

        RpcError {
            code,
            message: self.to_string(),
            data: match self {
                Self::FlClashRefused(reason) => {
                    let mut data = serde_json::json!({"reasons": reason.codes()});
                    if reason.unknown {
                        data["unknown_basis"] = if reason.unknown_after_verified_tun_on {
                            "TUN_ON_DNS_UNATTRIBUTED"
                        } else {
                            "MODE_OR_IDENTITY_UNVERIFIED"
                        }
                        .into();
                    }
                    Some(data)
                }
                _ => None,
            },
        }
    }
}
