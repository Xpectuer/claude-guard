use std::path::PathBuf;

fn validate_sha256_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "CLAUDE_GUARD_SERVICE_SHA256 must be a 64-character hexadecimal SHA-256 digest"
                .to_string(),
        );
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized.bytes().all(|b| b == b'0') {
        return Err("CLAUDE_GUARD_SERVICE_SHA256 cannot be all zeros".to_string());
    }
    Ok(normalized)
}

fn write_pinned_service_sha256() {
    println!("cargo:rerun-if-env-changed=CLAUDE_GUARD_SERVICE_SHA256");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_RELEASE_SERVICE_IDENTITY");

    let release_identity = std::env::var_os("CARGO_FEATURE_RELEASE_SERVICE_IDENTITY").is_some();
    let raw_env = std::env::var("CLAUDE_GUARD_SERVICE_SHA256").ok();

    let pinned = if release_identity {
        let raw = raw_env.unwrap_or_else(|| {
            panic!(
                "feature `release-service-identity` requires CLAUDE_GUARD_SERVICE_SHA256 to be set"
            )
        });
        let valid = validate_sha256_hex(&raw)
            .unwrap_or_else(|err| panic!("invalid CLAUDE_GUARD_SERVICE_SHA256: {err}"));
        Some(valid)
    } else if let Some(raw) = raw_env {
        if raw.trim().is_empty() {
            None
        } else {
            let valid = validate_sha256_hex(&raw)
                .unwrap_or_else(|err| panic!("invalid CLAUDE_GUARD_SERVICE_SHA256: {err}"));
            Some(valid)
        }
    } else {
        None
    };

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let dest = out_dir.join("pinned_service_sha256.rs");
    let contents = match pinned {
        Some(digest) => {
            format!("pub const PINNED_SERVICE_SHA256: Option<&str> = Some({digest:?});\n")
        }
        None => "pub const PINNED_SERVICE_SHA256: Option<&str> = None;\n".to_string(),
    };
    std::fs::write(&dest, contents)
        .unwrap_or_else(|err| panic!("failed writing {}: {err}", dest.display()));
}

fn main() {
    write_pinned_service_sha256();
    if std::env::var_os("CARGO_FEATURE_USERMODE_EDITION").is_some() {
        println!("cargo:rerun-if-changed=../frontend-usermode");
        tauri_build::try_build(
            tauri_build::Attributes::new().config_path("usermode/tauri.conf.json"),
        )
        .expect("build user-mode Tauri metadata");
    } else {
        tauri_build::build();
    }
}
