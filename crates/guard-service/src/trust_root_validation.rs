use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::VerifyingKey;

/// Development/test-only synthetic Ed25519 verifying key placeholder.
///
/// Production release builds (`--features release-trust-root`) MUST NEVER accept this placeholder
/// as the compiled trust root or runtime override.
pub const DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64: &str =
    "WJg/J6r1cM2K8vG3N4w6T1u7y0b3c5d7e9f1a3b5c78=";

/// Canonical Ed25519 basepoint B (compressed y = 4/5 mod p).
///
/// Because `B = 1 * B` has trivial discrete logarithm 1, it MUST NEVER be accepted as an
/// administrator verifying key (F-10).
pub const ED25519_CANONICAL_BASEPOINT_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Decode and validate a base64-encoded 32-byte Ed25519 verifying key strictly fail-closed.
///
/// Rejects:
/// - empty or whitespace-only values;
/// - invalid base64 or decoded lengths != 32 bytes;
/// - invalid Edwards curve encodings;
/// - small-order weak/torsion points (`VerifyingKey::is_weak`);
/// - the canonical Ed25519 basepoint `B`;
/// - `DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64` (both exact text and decoded bytes) when `reject_placeholder` is true.
pub fn validate_ed25519_verifying_key_b64(
    raw: &str,
    reject_placeholder: bool,
) -> Result<(VerifyingKey, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Ed25519 verifying key must be non-empty".to_string());
    }

    let decoded = BASE64
        .decode(trimmed)
        .map_err(|e| format!("Ed25519 verifying key is not valid standard base64: {e}"))?;
    let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        format!(
            "Ed25519 verifying key must decode to 32 bytes, got {} bytes",
            decoded.len()
        )
    })?;

    let vk = VerifyingKey::from_bytes(&bytes)
        .map_err(|e| format!("Ed25519 verifying key is not a valid curve point: {e}"))?;

    if vk.is_weak() || bytes == ED25519_CANONICAL_BASEPOINT_BYTES {
        return Err(
            "Ed25519 verifying key is a forbidden small-order weak point or canonical basepoint"
                .to_string(),
        );
    }

    if reject_placeholder {
        let placeholder_bytes = BASE64
            .decode(DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64)
            .expect("placeholder constant must be valid base64");
        if trimmed == DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 || bytes.as_slice() == placeholder_bytes
        {
            return Err(
                "DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 is strictly forbidden in `release-trust-root` builds"
                    .to_string(),
            );
        }
    }

    Ok((vk, BASE64.encode(bytes)))
}

/// Validate `CLAUDE_GUARD_ADMIN_PUBKEY_B64` for `--features release-trust-root` builds.
pub fn validate_release_trust_root_env(raw: Option<&str>) -> Result<String, String> {
    let value = raw.ok_or_else(|| {
        "CLAUDE_GUARD_ADMIN_PUBKEY_B64 must be set when compiling with `--features release-trust-root`"
            .to_string()
    })?;
    let (_vk, canonical_b64) = validate_ed25519_verifying_key_b64(value, true)?;
    Ok(canonical_b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_is_valid_curve_point_for_dev_only_and_rejected_in_release() {
        assert!(
            validate_ed25519_verifying_key_b64(DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64, false).is_ok()
        );
        let err = validate_release_trust_root_env(Some(DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64))
            .expect_err("placeholder key MUST be rejected in release-trust-root");
        assert!(err.contains("DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64"));
    }

    #[test]
    fn release_trust_root_rejects_missing_empty_malformed_weak_and_basepoint() {
        assert!(validate_release_trust_root_env(None).is_err());
        assert!(validate_release_trust_root_env(Some("")).is_err());
        assert!(validate_release_trust_root_env(Some("   ")).is_err());
        assert!(validate_release_trust_root_env(Some("not-base64!!!")).is_err());
        assert!(validate_release_trust_root_env(Some(&BASE64.encode([0x42u8; 16]))).is_err());
        assert!(
            validate_release_trust_root_env(Some(&BASE64.encode(ED25519_CANONICAL_BASEPOINT_BYTES)))
                .is_err()
        );

        // Identity point (order 1) and order-4 point [0; 32] are weak.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(validate_release_trust_root_env(Some(&BASE64.encode(identity))).is_err());
        assert!(validate_release_trust_root_env(Some(&BASE64.encode([0u8; 32]))).is_err());

        // Distinct valid curve point (from ed25519_dalek::SigningKey) succeeds.
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x37u8; 32]);
        let valid_b64 = BASE64.encode(sk.verifying_key().to_bytes());
        let padded = format!("  {valid_b64}\n");
        let canonical = validate_release_trust_root_env(Some(&padded))
            .expect("valid non-placeholder Ed25519 key must pass release gate");
        assert_eq!(canonical, valid_b64);
    }
}
