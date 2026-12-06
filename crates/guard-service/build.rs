use std::env;
use std::fs;
use std::path::PathBuf;

#[path = "src/trust_root_validation.rs"]
mod trust_root_validation;

fn main() {
    if env::var_os("CARGO_FEATURE_RELEASE_CHANNEL").is_some()
        && [
            "CARGO_FEATURE_QA_STIMULUS",
            "CARGO_FEATURE_QA_BASELINE",
            "CARGO_FEATURE_QA_LAUNCH_DEADLINE",
        ]
        .iter()
        .any(|feature| env::var_os(feature).is_some())
    {
        panic!("release-channel cannot be combined with QA features");
    }
    println!("cargo:rerun-if-env-changed=CLAUDE_GUARD_ADMIN_PUBKEY_B64");
    println!("cargo:rerun-if-changed=src/trust_root_validation.rs");
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo must set OUT_DIR"));
    let generated_path = out_dir.join("release_trust_root.rs");
    let release_mode = env::var_os("CARGO_FEATURE_RELEASE_TRUST_ROOT").is_some();

    let generated_code = if release_mode {
        let raw_env = env::var("CLAUDE_GUARD_ADMIN_PUBKEY_B64").ok();
        match trust_root_validation::validate_release_trust_root_env(raw_env.as_deref()) {
            Ok(canonical_b64) => format!(
                "/// Verified compile-time production administrator Ed25519 trust root.\n\
                 pub const BUILTIN_ADMIN_VERIFYING_KEY_B64: &str = {canonical_b64:?};\n"
            ),
            Err(err) => {
                eprintln!(
                    "error: guard-service `release-trust-root` compile-time gate failed: {err}"
                );
                // Emit a hard `compile_error!` too so any direct inspection or fallback compiler run fails closed.
                let _ = fs::write(
                    &generated_path,
                    format!(
                        "compile_error!({:?});\n\
                         pub const BUILTIN_ADMIN_VERIFYING_KEY_B64: &str = \"\";\n",
                        format!("guard-service `release-trust-root` compile gate rejected CLAUDE_GUARD_ADMIN_PUBKEY_B64: {err}")
                    ),
                );
                std::process::exit(1);
            }
        }
    } else {
        "/// Compile-time injectable administrator Ed25519 verifying key (base64, 32 bytes).\n\
         ///\n\
         /// Release builds MUST enable `--features release-trust-root` with\n\
         /// `CLAUDE_GUARD_ADMIN_PUBKEY_B64` set at compile time.\n\
         pub const BUILTIN_ADMIN_VERIFYING_KEY_B64: &str =\n\
             match option_env!(\"CLAUDE_GUARD_ADMIN_PUBKEY_B64\") {\n\
                 Some(v) => v,\n\
                 None => crate::trust_root_validation::DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64,\n\
             };\n"
            .to_string()
    };

    fs::write(&generated_path, generated_code)
        .expect("failed writing OUT_DIR/release_trust_root.rs");
}
