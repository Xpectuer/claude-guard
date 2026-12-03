use std::process::Command;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use tempfile::TempDir;
use uuid::Uuid;

fn synthetic_reality_pubkey() -> String {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn binary_cli_keygen_issue_and_redacted_verify_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_teamkey-gen");
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("admin.key");
    let pub_path = dir.path().join("admin.pub");
    let out_path = dir.path().join("member-cli.teamkey");

    // 1. keygen
    let kg = Command::new(bin)
        .args([
            "keygen",
            "--private-out",
            priv_path.to_str().unwrap(),
            "--public-out",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute teamkey-gen keygen");
    assert!(
        kg.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let pub_b64 = String::from_utf8(kg.stdout).unwrap().trim().to_string();
    assert!(!pub_b64.is_empty());

    // 2. issue
    let synthetic_uuid = Uuid::new_v4().to_string();
    let synthetic_pubkey = synthetic_reality_pubkey();
    let synthetic_short_id = "cafebabe";
    let synthetic_relay_ip = "203.0.113.42";

    let issue = Command::new(bin)
        .args([
            "issue",
            "--allow-doc-ips",
            "--private-key",
            priv_path.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--member-name",
            "member-cli-test",
            "--dns-profile",
            "cn",
            "--relay-server",
            synthetic_relay_ip,
            "--uuid",
            &synthetic_uuid,
            "--reality-public-key",
            &synthetic_pubkey,
            "--short-id",
            synthetic_short_id,
            "--expected-exit-ip",
            "198.51.100.95",
            "--probe-url",
            "https://probe-1.example.test/ip?token=cli-secret-token",
            "--probe-url",
            "https://probe-2.example.test/ip",
        ])
        .output()
        .expect("failed to execute teamkey-gen issue");
    assert!(
        issue.status.success(),
        "issue stderr: {}",
        String::from_utf8_lossy(&issue.stderr)
    );
    let issue_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&issue.stdout),
        String::from_utf8_lossy(&issue.stderr)
    );
    assert!(!issue_combined.contains(&synthetic_uuid));
    assert!(!issue_combined.contains(&synthetic_pubkey));
    assert!(!issue_combined.contains(synthetic_short_id));
    assert!(!issue_combined.contains(synthetic_relay_ip));
    assert!(!issue_combined.contains("cli-secret-token"));

    // 3. verify
    let verify = Command::new(bin)
        .args([
            "verify",
            "--allow-doc-ips",
            "--public-key",
            &pub_b64,
            "--input",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute teamkey-gen verify");
    assert!(
        verify.status.success(),
        "verify stderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_stdout = String::from_utf8(verify.stdout).unwrap();
    assert!(verify_stdout.contains("member-cli-test"));
    assert!(verify_stdout.contains("198.51.100.95"));
    assert!(verify_stdout.contains("probe-1.example.test"));
    assert!(!verify_stdout.contains(&synthetic_uuid));
    assert!(!verify_stdout.contains(&synthetic_pubkey));
    assert!(!verify_stdout.contains(synthetic_short_id));
    assert!(!verify_stdout.contains(synthetic_relay_ip));
    assert!(!verify_stdout.contains("cli-secret-token"));
}

// Isolated CI path-selection sample.
