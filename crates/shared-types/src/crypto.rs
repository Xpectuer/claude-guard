use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::TeamKeyError;
use crate::teamkey::{TeamKey, ValidationPolicy, TEAMKEY_CONTAINER_VERSION};

const NONCE_LEN: usize = 12;
const SIGNATURE_LEN: usize = 64;

/// Domain separation prefix for canonical Ed25519 signing and AES-GCM AAD.
const SIGNING_DOMAIN: &[u8] = b"claude-guard.teamkey.v1\0";

/// Built-in application salt and release key material combined with the team Ed25519 public key
/// via HKDF-SHA256 to derive the AES-256-GCM key (SPEC Section 4.2).
///
/// Encryption prevents accidental plaintext leakage in group chats; authenticity and revocation
/// are enforced by Ed25519 verification and per-member UUID revocation on the relay server.
const APP_ENCRYPTION_SALT: &[u8] = b"claude-guard:teamkey:aes256gcm:salt:v1";
const TEAM_RELEASE_KEY_MATERIAL: &[u8] = b"claude-guard:singapore-fixed-exit:release:v1";
const HKDF_INFO: &[u8] = b"claude-guard-teamkey-cipher-v1";

/// Encrypted and signed `.teamkey` JSON container (SPEC Section 4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamKeyEnvelope {
    pub v: u32,
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,
}

/// Generate a fresh Ed25519 keypair using the fallible OS CSPRNG.
pub fn generate_keypair() -> Result<(SigningKey, VerifyingKey), TeamKeyError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| TeamKeyError::RngFailed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    Ok((signing_key, verifying_key))
}

/// Encode an Ed25519 signing key (32-byte seed) as base64.
pub fn encode_signing_key(key: &SigningKey) -> Zeroizing<String> {
    let bytes = Zeroizing::new(key.to_bytes());
    Zeroizing::new(BASE64.encode(bytes.as_slice()))
}

/// Decode an Ed25519 signing key from base64 (accepts surrounding whitespace/newlines).
pub fn decode_signing_key(encoded: &str) -> Result<SigningKey, TeamKeyError> {
    let raw = Zeroizing::new(BASE64.decode(encoded.trim()).map_err(|source| {
        TeamKeyError::Base64Decode {
            field: "signing_key",
            source,
        }
    })?);
    if raw.len() != 32 {
        return Err(TeamKeyError::InvalidKeyMaterial {
            field: "signing_key",
            reason: format!("expected 32 bytes, got {}", raw.len()),
        });
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&arr))
}

/// Encode an Ed25519 verifying (public) key (32 bytes) as base64.
pub fn encode_verifying_key(key: &VerifyingKey) -> String {
    BASE64.encode(key.as_bytes())
}

/// Decode an Ed25519 verifying (public) key from base64 (accepts surrounding whitespace/newlines).
pub fn decode_verifying_key(encoded: &str) -> Result<VerifyingKey, TeamKeyError> {
    let raw = BASE64
        .decode(encoded.trim())
        .map_err(|source| TeamKeyError::Base64Decode {
            field: "verifying_key",
            source,
        })?;
    let arr: [u8; 32] =
        raw.as_slice()
            .try_into()
            .map_err(|_| TeamKeyError::InvalidKeyMaterial {
                field: "verifying_key",
                reason: format!("expected 32 bytes, got {}", raw.len()),
            })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| TeamKeyError::InvalidKeyMaterial {
        field: "verifying_key",
        reason: e.to_string(),
    })
}

/// Construct the canonical length-prefixed signing payload for `(v, nonce, ciphertext)`.
///
/// Encoding:
/// `SIGNING_DOMAIN || u32_be(v) || u32_be(nonce.len()) || nonce || u32_be(ciphertext.len()) || ciphertext`
///
/// Fixed-width version and length prefixes prevent any concatenation ambiguity.
pub fn build_signing_payload(
    v: u32,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, TeamKeyError> {
    let nonce_len = u32::try_from(nonce.len()).map_err(|_| TeamKeyError::Validation {
        field: "nonce",
        reason: "nonce exceeds u32 length".into(),
    })?;
    let ct_len = u32::try_from(ciphertext.len()).map_err(|_| TeamKeyError::Validation {
        field: "ciphertext",
        reason: "ciphertext exceeds u32 length".into(),
    })?;

    let total_len = SIGNING_DOMAIN.len() + 4 + 4 + nonce.len() + 4 + ciphertext.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(SIGNING_DOMAIN);
    out.extend_from_slice(&v.to_be_bytes());
    out.extend_from_slice(&nonce_len.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

fn build_aad(v: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SIGNING_DOMAIN.len() + 4);
    aad.extend_from_slice(SIGNING_DOMAIN);
    aad.extend_from_slice(&v.to_be_bytes());
    aad
}

fn derive_aes_key(verifying_key: &VerifyingKey) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(TEAM_RELEASE_KEY_MATERIAL.len() + 32));
    ikm.extend_from_slice(TEAM_RELEASE_KEY_MATERIAL);
    ikm.extend_from_slice(verifying_key.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(APP_ENCRYPTION_SALT), ikm.as_slice());
    let mut okm = Zeroizing::new([0u8; 32]);
    // 32 bytes is always <= 255 * SHA256_LEN, so expand cannot fail.
    hk.expand(HKDF_INFO, okm.as_mut())
        .expect("HKDF-SHA256 expand for 32-byte AES-256 key must succeed");
    okm
}

/// Validate (strict production policy), encrypt (AES-256-GCM), and sign (Ed25519) a `TeamKey`.
pub fn seal_teamkey(
    teamkey: &TeamKey,
    signing_key: &SigningKey,
) -> Result<TeamKeyEnvelope, TeamKeyError> {
    seal_teamkey_with_policy(teamkey, signing_key, ValidationPolicy::strict())
}

/// Validate with explicit `ValidationPolicy`, encrypt (AES-256-GCM), and sign (Ed25519) a `TeamKey`.
pub fn seal_teamkey_with_policy(
    teamkey: &TeamKey,
    signing_key: &SigningKey,
    policy: ValidationPolicy,
) -> Result<TeamKeyEnvelope, TeamKeyError> {
    teamkey.validate_with_policy(policy)?;

    let plaintext = Zeroizing::new(serde_json::to_vec(teamkey)?);
    let verifying_key = signing_key.verifying_key();
    let aes_key = derive_aes_key(&verifying_key);
    let cipher =
        Aes256Gcm::new_from_slice(aes_key.as_ref()).map_err(|_| TeamKeyError::EncryptionFailed)?;

    let mut nonce_bytes = Zeroizing::new([0u8; NONCE_LEN]);
    OsRng
        .try_fill_bytes(nonce_bytes.as_mut())
        .map_err(|_| TeamKeyError::RngFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes.as_ref());
    let aad = build_aad(TEAMKEY_CONTAINER_VERSION);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| TeamKeyError::EncryptionFailed)?;

    let signing_payload =
        build_signing_payload(TEAMKEY_CONTAINER_VERSION, nonce_bytes.as_ref(), &ciphertext)?;
    let signature = signing_key.sign(&signing_payload);

    Ok(TeamKeyEnvelope {
        v: TEAMKEY_CONTAINER_VERSION,
        nonce: BASE64.encode(nonce_bytes.as_ref()),
        ciphertext: BASE64.encode(&ciphertext),
        signature: BASE64.encode(signature.to_bytes()),
    })
}

/// Seal a `TeamKey` directly into pretty-printed `.teamkey` JSON (strict production policy).
pub fn seal_teamkey_to_json(
    teamkey: &TeamKey,
    signing_key: &SigningKey,
) -> Result<String, TeamKeyError> {
    seal_teamkey_to_json_with_policy(teamkey, signing_key, ValidationPolicy::strict())
}

/// Seal a `TeamKey` with explicit `ValidationPolicy` into pretty-printed `.teamkey` JSON.
pub fn seal_teamkey_to_json_with_policy(
    teamkey: &TeamKey,
    signing_key: &SigningKey,
    policy: ValidationPolicy,
) -> Result<String, TeamKeyError> {
    let envelope = seal_teamkey_with_policy(teamkey, signing_key, policy)?;
    Ok(serde_json::to_string_pretty(&envelope)?)
}

/// Verify Ed25519 signature, decrypt AES-256-GCM ciphertext, deserialize, and validate (strict policy).
pub fn open_teamkey(
    envelope: &TeamKeyEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<TeamKey, TeamKeyError> {
    open_teamkey_with_policy(envelope, verifying_key, ValidationPolicy::strict())
}

/// Verify Ed25519 signature, decrypt AES-256-GCM ciphertext, deserialize, and validate with explicit policy.
pub fn open_teamkey_with_policy(
    envelope: &TeamKeyEnvelope,
    verifying_key: &VerifyingKey,
    policy: ValidationPolicy,
) -> Result<TeamKey, TeamKeyError> {
    let nonce_bytes =
        BASE64
            .decode(&envelope.nonce)
            .map_err(|source| TeamKeyError::Base64Decode {
                field: "nonce",
                source,
            })?;
    let ciphertext =
        BASE64
            .decode(&envelope.ciphertext)
            .map_err(|source| TeamKeyError::Base64Decode {
                field: "ciphertext",
                source,
            })?;
    let signature_bytes =
        BASE64
            .decode(&envelope.signature)
            .map_err(|source| TeamKeyError::Base64Decode {
                field: "signature",
                source,
            })?;

    if signature_bytes.len() != SIGNATURE_LEN {
        return Err(TeamKeyError::InvalidSignatureLength {
            expected: SIGNATURE_LEN,
            actual: signature_bytes.len(),
        });
    }
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| TeamKeyError::InvalidSignature)?;

    // Always verify Ed25519 signature before trusting `v`, `nonce`, or attempting decryption.
    let signing_payload = build_signing_payload(envelope.v, &nonce_bytes, &ciphertext)?;
    verifying_key
        .verify_strict(&signing_payload, &signature)
        .map_err(|_| TeamKeyError::InvalidSignature)?;

    if envelope.v != TEAMKEY_CONTAINER_VERSION {
        return Err(TeamKeyError::UnsupportedContainerVersion {
            expected: TEAMKEY_CONTAINER_VERSION,
            actual: envelope.v,
        });
    }

    if nonce_bytes.len() != NONCE_LEN {
        return Err(TeamKeyError::InvalidNonceLength {
            expected: NONCE_LEN,
            actual: nonce_bytes.len(),
        });
    }

    let aes_key = derive_aes_key(verifying_key);
    let cipher =
        Aes256Gcm::new_from_slice(aes_key.as_ref()).map_err(|_| TeamKeyError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_aad(envelope.v);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| TeamKeyError::DecryptionFailed)?,
    );

    let teamkey: TeamKey = serde_json::from_slice(&plaintext)?;
    teamkey.validate_with_policy(policy)?;
    Ok(teamkey)
}

/// Parse a `.teamkey` JSON string, verify its signature, decrypt, and validate (strict policy).
pub fn open_teamkey_from_json(
    raw: &str,
    verifying_key: &VerifyingKey,
) -> Result<TeamKey, TeamKeyError> {
    open_teamkey_from_json_with_policy(raw, verifying_key, ValidationPolicy::strict())
}

/// Parse a `.teamkey` JSON string, verify its signature, decrypt, and validate with explicit policy.
pub fn open_teamkey_from_json_with_policy(
    raw: &str,
    verifying_key: &VerifyingKey,
    policy: ValidationPolicy,
) -> Result<TeamKey, TeamKeyError> {
    let envelope: TeamKeyEnvelope = serde_json::from_str(raw)?;
    open_teamkey_with_policy(&envelope, verifying_key, policy)
}

/// Parse raw `.teamkey` UTF-8 JSON bytes, verify signature, decrypt, and validate (strict policy).
pub fn open_teamkey_from_bytes(
    raw: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<TeamKey, TeamKeyError> {
    open_teamkey_from_bytes_with_policy(raw, verifying_key, ValidationPolicy::strict())
}

/// Parse raw `.teamkey` UTF-8 JSON bytes, verify signature, decrypt, and validate with explicit policy.
pub fn open_teamkey_from_bytes_with_policy(
    raw: &[u8],
    verifying_key: &VerifyingKey,
    policy: ValidationPolicy,
) -> Result<TeamKey, TeamKeyError> {
    let envelope: TeamKeyEnvelope = serde_json::from_slice(raw)?;
    open_teamkey_with_policy(&envelope, verifying_key, policy)
}
