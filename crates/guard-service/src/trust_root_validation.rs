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

/// Canonical Ed25519 negative basepoint `-B` (compressed y = 4/5 mod p with flipped x-sign bit).
///
/// Because `-B = (-1) * B` also has trivial known discrete logarithm, it MUST NEVER be accepted
/// as an administrator verifying key (P1-04).
pub const ED25519_NEGATIVE_BASEPOINT_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0xe6,
];

/// Check that the 255-bit little-endian y-coordinate in `bytes` is strictly less than
/// `p = 2^255 - 19` (`0x7fff...ffed`).
pub fn is_canonical_field_y(bytes: &[u8; 32]) -> bool {
    let top_y = bytes[31] & 0x7f;
    if top_y < 0x7f {
        return true;
    }
    for &b in &bytes[1..31] {
        if b < 0xff {
            return true;
        }
    }
    bytes[0] < 0xed
}

/// Strictly validate raw 32-byte Ed25519 verifying key bytes for `release-trust-root` builds (P1-04):
/// - `y < p = 2^255 - 19` and re-compressed Edwards point matches `bytes` byte-for-byte (canonical encoding);
/// - `is_torsion_free()` is true (strictly in prime-order subgroup; rejects identity, small-order, and mixed-torsion points);
/// - `!vk.is_weak()`;
/// - not canonical `+B` or `-B`;
/// - not `DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64`.
pub fn validate_release_trust_root_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, String> {
    if !is_canonical_field_y(bytes) {
        return Err(
            "Ed25519 verifying key has non-canonical field encoding (y >= 2^255 - 19)".to_string(),
        );
    }

    let vk = VerifyingKey::from_bytes(bytes)
        .map_err(|e| format!("Ed25519 verifying key is not a valid curve point: {e}"))?;

    let edwards = vk.to_edwards();
    if edwards.compress().to_bytes() != *bytes {
        return Err(
            "Ed25519 verifying key has non-canonical compressed Edwards encoding".to_string(),
        );
    }

    if vk.is_weak() || !edwards.is_torsion_free() {
        return Err(
            "Ed25519 verifying key is not torsion-free in the prime-order subgroup (rejects weak/small-order/mixed-torsion points)"
                .to_string(),
        );
    }

    let neg_compressed = (-edwards).compress().to_bytes();
    if *bytes == ED25519_CANONICAL_BASEPOINT_BYTES
        || *bytes == ED25519_NEGATIVE_BASEPOINT_BYTES
        || neg_compressed == ED25519_CANONICAL_BASEPOINT_BYTES
    {
        return Err(
            "Ed25519 verifying key is the forbidden positive or negative basepoint (+/-B)"
                .to_string(),
        );
    }

    let placeholder_bytes = BASE64
        .decode(DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64)
        .expect("placeholder constant must be valid base64");
    if bytes.as_slice() == placeholder_bytes.as_slice() {
        return Err(
            "DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 is strictly forbidden in `release-trust-root` builds"
                .to_string(),
        );
    }

    Ok(vk)
}

/// Decode and validate a base64-encoded 32-byte Ed25519 verifying key fail-closed.
///
/// When `strict_release_mode` is `true`, delegates to `validate_release_trust_root_bytes`
/// (canonical encoding, prime-order `is_torsion_free()`, rejects identity, `+/-B`, and placeholder).
/// When `false` (dev/test builds), preserves compatibility with `DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64`
/// while still rejecting malformed encodings, weak points, and `+/-B`.
pub fn validate_ed25519_verifying_key_b64(
    raw: &str,
    strict_release_mode: bool,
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

    if strict_release_mode {
        if trimmed == DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 {
            return Err(
                "DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 is strictly forbidden in `release-trust-root` builds"
                    .to_string(),
            );
        }
        let vk = validate_release_trust_root_bytes(&bytes)?;
        return Ok((vk, BASE64.encode(bytes)));
    }

    let vk = VerifyingKey::from_bytes(&bytes)
        .map_err(|e| format!("Ed25519 verifying key is not a valid curve point: {e}"))?;
    if vk.is_weak()
        || bytes == ED25519_CANONICAL_BASEPOINT_BYTES
        || bytes == ED25519_NEGATIVE_BASEPOINT_BYTES
    {
        return Err(
            "Ed25519 verifying key is a forbidden weak point or canonical basepoint (+/-B)"
                .to_string(),
        );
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
    fn release_trust_root_rejects_negative_basepoint_mixed_torsion_non_canonical_and_weak() {
        assert!(validate_release_trust_root_env(None).is_err());
        assert!(validate_release_trust_root_env(Some("")).is_err());
        assert!(validate_release_trust_root_env(Some("   ")).is_err());
        assert!(validate_release_trust_root_env(Some("not-base64!!!")).is_err());
        assert!(validate_release_trust_root_env(Some(&BASE64.encode([0x42u8; 16]))).is_err());

        // Positive and negative basepoints (+/-B) MUST be rejected.
        assert!(validate_release_trust_root_env(Some(
            &BASE64.encode(ED25519_CANONICAL_BASEPOINT_BYTES)
        ))
        .is_err());
        assert!(validate_release_trust_root_env(Some(
            &BASE64.encode(ED25519_NEGATIVE_BASEPOINT_BYTES)
        ))
        .is_err());

        // Identity point (order 1) and order-4 point [0; 32] are weak/non-torsion-free.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(validate_release_trust_root_env(Some(&BASE64.encode(identity))).is_err());
        assert!(validate_release_trust_root_env(Some(&BASE64.encode([0u8; 32]))).is_err());

        // Mixed-torsion point: P (prime-order) + T (order-4 torsion [0;32]) -> NOT weak, yet NOT torsion-free!
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x37u8; 32]);
        let prime_point = sk.verifying_key().to_edwards();
        let order4_torsion = VerifyingKey::from_bytes(&[0u8; 32]).unwrap().to_edwards();
        let mixed_point = prime_point + order4_torsion;
        assert!(!mixed_point.is_small_order());
        assert!(!mixed_point.is_torsion_free());
        let mixed_b64 = BASE64.encode(mixed_point.compress().to_bytes());
        let mixed_err = validate_release_trust_root_env(Some(&mixed_b64))
            .expect_err("mixed-torsion point MUST be rejected in release-trust-root");
        assert!(mixed_err.contains("torsion-free"));

        // Non-canonical encoding (y = p + r >= 2^255 - 19 that still decompresses via curve25519-dalek).
        let mut found_noncanon = None;
        for r in 0u8..19u8 {
            let mut candidate = [0xffu8; 32];
            candidate[0] = 0xedu8.wrapping_add(r);
            candidate[31] = 0x7f;
            if VerifyingKey::from_bytes(&candidate).is_ok() {
                found_noncanon = Some(candidate);
                break;
            }
        }
        let noncanon_bytes = found_noncanon.expect("must find non-canonical y >= p encoding");
        assert!(!is_canonical_field_y(&noncanon_bytes));
        let noncanon_err = validate_release_trust_root_env(Some(&BASE64.encode(noncanon_bytes)))
            .expect_err("non-canonical y >= p encoding MUST be rejected in release-trust-root");
        assert!(noncanon_err.contains("non-canonical"));

        // Distinct valid prime-order curve point (from ed25519_dalek::SigningKey) succeeds.
        let valid_b64 = BASE64.encode(sk.verifying_key().to_bytes());
        let padded = format!("  {valid_b64}\n");
        let canonical = validate_release_trust_root_env(Some(&padded))
            .expect("valid non-placeholder prime-order Ed25519 key must pass release gate");
        assert_eq!(canonical, valid_b64);
    }
}
