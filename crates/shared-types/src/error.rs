use thiserror::Error;

/// Errors returned during `.teamkey` validation, sealing, or opening.
#[derive(Debug, Error)]
pub enum TeamKeyError {
    #[error("unsupported teamkey schema version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },

    #[error("unsupported teamkey container version: expected {expected}, got {actual}")]
    UnsupportedContainerVersion { expected: u32, actual: u32 },

    #[error("invalid teamkey field `{field}`: {reason}")]
    Validation { field: &'static str, reason: String },

    #[error("invalid base64 encoding for `{field}`: {source}")]
    Base64Decode {
        field: &'static str,
        #[source]
        source: base64::DecodeError,
    },

    #[error("invalid key material for `{field}`: {reason}")]
    InvalidKeyMaterial { field: &'static str, reason: String },

    #[error("invalid nonce length: expected {expected} bytes, got {actual}")]
    InvalidNonceLength { expected: usize, actual: usize },

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("teamkey signature verification failed")]
    InvalidSignature,

    #[error("teamkey encryption failed")]
    EncryptionFailed,

    #[error("teamkey decryption failed (ciphertext authentication failed)")]
    DecryptionFailed,

    #[error("OS cryptographic random number generator failed")]
    RngFailed,

    #[error("JSON serialization/deserialization failed: {0}")]
    Json(#[from] serde_json::Error),
}
