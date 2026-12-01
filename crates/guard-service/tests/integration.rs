use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine;
use shared_types::ipc::{
    error_codes, methods, ConflictProcess, DiagnosticsBundleResult, EnvInspectResult,
    ProxiesListResult, ProxiesSelectParams, RpcId, RpcRequest, ServiceState, ServiceStatusResult,
    SubscriptionApplyParams, SubscriptionApplyResult, TeamKeyImportParams, TeamKeyImportResult,
    TunnelStartParams, TunnelStartResult, TunnelStopParams, TunnelStopResult,
};
use shared_types::{
    generate_keypair, seal_teamkey_to_json_with_policy, DnsProfile, RelayConfig, TeamConstraints,
    TeamKey, ValidationPolicy, DEFAULT_CLAUDE_DOMAINS, TEAMKEY_SCHEMA_VERSION,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

use guard_service::{
    check_legacy_port_listening, compute_file_sha256, inspect_shell_profile_for_legacy_rollout,
    parse_ifconfig_tun_interfaces, parse_networksetup_services, parse_ps_conflicts,
    parse_scutil_proxy_output, parse_windows_tasklist_conflicts, verify_integrity_manifest,
    ConstrainedFetcher, EnvOperations, ExitProbeRunner, FetcherPolicy, GuardService,
    HttpExitProbeRunner, IntegrityManifest, IpcConfig, MihomoControllerClient, PeerAuthConfig,
    ProbeConfig, ProbeDecision, ProbeRoundOutcome, ProbeTracker, ServiceConfig, ServiceError,
};

#[cfg(unix)]
use guard_service::{bind_unix_listener, send_unix_rpc, serve_unix_listener};

fn synthetic_reality_pubkey() -> String {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(23);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sample_teamkey() -> TeamKey {
    TeamKey {
        schema_version: TEAMKEY_SCHEMA_VERSION,
        member_name: "member-step3-test".into(),
        issued_at: "2026-12-01T08:00:00Z".into(),
        dns_profile: DnsProfile::Cn,
        relay: RelayConfig {
            server: "203.0.113.10".into(),
            port: 443,
            uuid: Uuid::new_v4().to_string(),
            flow: "xtls-rprx-vision".into(),
            sni: "www.icloud.com".into(),
            fingerprint: "chrome".into(),
            public_key: synthetic_reality_pubkey(),
            short_id: "0123abcd".into(),
        },
        constraints: TeamConstraints {
            expected_exit_ip: "198.51.100.95".into(),
            probe_urls: vec![
                "https://probe-primary.example.test/ip?token=super-secret-probe-token-1".into(),
                "https://probe-backup.example.test/ip?api_key=super-secret-probe-token-2".into(),
            ],
            claude_domains: DEFAULT_CLAUDE_DOMAINS
                .iter()
                .map(|d| (*d).to_string())
                .collect(),
        },
    }
}

/// Scripted deterministic probe runner for service lifecycle tests.
struct ScriptedProbeRunner {
    outcomes: StdMutex<Vec<ProbeRoundOutcome>>,
}

impl ScriptedProbeRunner {
    fn always_match(ip: Ipv4Addr) -> Self {
        Self {
            outcomes: StdMutex::new(vec![ProbeRoundOutcome::Matched {
                observed_ip: ip,
                host: "probe-primary.example.test".into(),
            }]),
        }
    }

    fn sequence(mut seq: Vec<ProbeRoundOutcome>) -> Self {
        seq.reverse();
        Self {
            outcomes: StdMutex::new(seq),
        }
    }
}

impl ExitProbeRunner for ScriptedProbeRunner {
    fn run_round<'a>(
        &'a self,
        _probe_urls: &'a [String],
        expected_exit_ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        let next = {
            let mut guard = self.outcomes.lock().unwrap();
            if guard.len() > 1 {
                guard.pop().unwrap()
            } else if let Some(last) = guard.first() {
                last.clone()
            } else {
                ProbeRoundOutcome::Matched {
                    observed_ip: expected_exit_ip,
                    host: "probe-primary.example.test".into(),
                }
            }
        };
        Box::pin(async move { next })
    }
}

/// Deterministic environment operations mock so tests never flake on host proxy apps.
struct MockEnvOps {
    system_proxy_enabled: bool,
    conflicts: Vec<ConflictProcess>,
}

impl MockEnvOps {
    fn clean() -> Self {
        Self {
            system_proxy_enabled: false,
            conflicts: Vec::new(),
        }
    }
}

impl EnvOperations for MockEnvOps {
    fn inspect(
        &self,
        _managed_mihomo_pid: Option<u32>,
        legacy_port: u16,
        shell_profiles: &[PathBuf],
    ) -> EnvInspectResult {
        let mut legacy = Vec::new();
        for p in shell_profiles {
            if let Some(f) = inspect_shell_profile_for_legacy_rollout(p, legacy_port) {
                legacy.push(f);
            }
        }
        EnvInspectResult {
            system_proxy_enabled: self.system_proxy_enabled,
            conflict_processes: self.conflicts.clone(),
            tun_interfaces: vec!["utun9".into()],
            legacy_rollout_findings: legacy,
        }
    }

    fn disable_system_proxy(&self) -> Result<(), ServiceError> {
        Ok(())
    }

    fn stop_legacy_singbox(&self) -> Result<Vec<u32>, ServiceError> {
        Ok(vec![42420])
    }
}

/// Write a real executable Python3 mock `mihomo` script supporting:
/// - `-t -d <dir> -f <cfg>`: validates config (fails if `# MOCK_FAIL_VALIDATE` appears)
/// - `-d <dir> -f <cfg>`: parses `external-controller` and `secret` and serves a real local HTTP
///   controller with `/version`, `/proxies`, `PUT /proxies/<group>`, and `PUT /configs?force=true`
///   (returning HTTP 500 when the new YAML contains `TriggerReloadFailure`).
#[cfg(unix)]
fn create_mock_mihomo_binary(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let script_path = dir.join("mock-mihomo");
    let script = r#"#!/usr/bin/env python3
import http.server
import json
import os
import re
import signal
import sys
import urllib.parse

args = sys.argv[1:]
is_test = "-t" in args
cfg_path = None
for i, a in enumerate(args):
    if a == "-f" and i + 1 < len(args):
        cfg_path = args[i + 1]

if not cfg_path or not os.path.exists(cfg_path):
    sys.stderr.write("missing config file\n")
    sys.exit(1)

with open(cfg_path, "r", encoding="utf-8") as fh:
    content = fh.read()

if is_test:
    if "MOCK_FAIL_VALIDATE" in content:
        sys.stderr.write("level=error msg=\"mock validation failed\"\n")
        sys.exit(1)
    print("configuration test is successful")
    sys.exit(0)

m_ctrl = re.search(r"external-controller:\s*['\"]?127\.0\.0\.1:(\d+)['\"]?", content)
m_sec = re.search(r"secret:\s*['\"]?([^'\"\n]+)['\"]?", content)
if not m_ctrl or not m_sec:
    sys.stderr.write("missing external-controller or secret\n")
    sys.exit(2)

port = int(m_ctrl.group(1))
secret = m_sec.group(1).strip()

state = {
    "selected": "HK-01",
}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def check_auth(self):
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {secret}":
            self.send_response(401)
            self.end_headers()
            return False
        return True

    def do_GET(self):
        if not self.check_auth():
            return
        if self.path == "/version":
            body = json.dumps({"version": "v1.19.34-mock"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/proxies":
            payload = {
                "proxies": {
                    "TEAM-CLAUDE-EXIT": {"name": "TEAM-CLAUDE-EXIT", "type": "Vless"},
                    "GLOBAL": {"name": "GLOBAL", "type": "Selector", "now": "DIRECT", "all": ["DIRECT", "TEAM-CLAUDE-EXIT", "Daily"]},
                    "DIRECT": {"name": "DIRECT", "type": "Direct"},
                    "REJECT": {"name": "REJECT", "type": "Reject"},
                    "REJECT-DROP": {"name": "REJECT-DROP", "type": "RejectDrop"},
                    "PASS": {"name": "PASS", "type": "Pass"},
                    "COMPATIBLE": {"name": "COMPATIBLE", "type": "Compatible"},
                    "Daily": {
                        "name": "Daily",
                        "type": "Selector",
                        "now": state["selected"],
                        "all": ["HK-01", "JP-01", "TEAM-CLAUDE-EXIT", "DIRECT", "GLOBAL", "REJECT"]
                    },
                    "AutoFast": {
                        "name": "AutoFast",
                        "type": "URLTest",
                        "now": "HK-01",
                        "all": ["HK-01", "JP-01"]
                    },
                }
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_PUT(self):
        if not self.check_auth():
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))

        if self.path.startswith("/configs"):
            new_path = data.get("path", "")
            if new_path and os.path.exists(new_path):
                with open(new_path, "r", encoding="utf-8") as fh:
                    new_cfg = fh.read()
                if "TriggerReloadFailure" in new_cfg:
                    self.send_response(500)
                    self.end_headers()
                    return
            self.send_response(204)
            self.end_headers()
        elif self.path.startswith("/proxies/"):
            grp = urllib.parse.unquote(self.path[len("/proxies/"):])
            if grp == "Daily":
                state["selected"] = data.get("name", state["selected"])
                self.send_response(204)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)

def handle_term(signum, frame):
    os._exit(0)

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)
server.serve_forever()
"#;
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    script_path
}

#[cfg(unix)]
fn build_test_service_config(
    dir: &TempDir,
    verifying_key: ed25519_dalek::VerifyingKey,
    allowed_executables: Vec<PathBuf>,
) -> ServiceConfig {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = dir.path().join("bin");
    let data_dir = dir.path().join("data");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let mihomo_bin = create_mock_mihomo_binary(&bin_dir);
    let geoip_path = data_dir.join("geoip.metadb");
    let geosite_path = data_dir.join("geosite.dat");
    fs::write(&geoip_path, b"synthetic-offline-geoip-metadb-v1").unwrap();
    fs::write(&geosite_path, b"synthetic-offline-geosite-dat-v1").unwrap();
    fs::set_permissions(&geoip_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&geosite_path, fs::Permissions::from_mode(0o644)).unwrap();

    let mihomo_sha256 = compute_file_sha256(&mihomo_bin, "mihomo").unwrap();
    let geoip_sha256 = compute_file_sha256(&geoip_path, "geoip").unwrap();
    let geosite_sha256 = compute_file_sha256(&geosite_path, "geosite").unwrap();

    let socket_path = state_dir.join("claude-guard.sock");

    ServiceConfig {
        ipc: IpcConfig {
            endpoint: socket_path.to_string_lossy().into_owned(),
            unix_socket_mode: 0o600,
            max_frame_bytes: 4 * 1024 * 1024,
        },
        peer_auth: PeerAuthConfig {
            allowed_executables,
        },
        verifying_key,
        validation_policy: ValidationPolicy::allow_documentation(),
        allow_documentation_ips_in_compiler: true,
        mihomo_bin,
        data_dir,
        runtime_yaml_path: state_dir.join("runtime.yaml"),
        teamkey_path: state_dir.join("teamkey.bin"),
        integrity: IntegrityManifest {
            mihomo_sha256,
            geoip_metadb_sha256: geoip_sha256,
            geosite_dat_sha256: Some(geosite_sha256),
            enforce_unix_permissions: true,
        },
        fetcher_policy: FetcherPolicy::strict(),
        probe: ProbeConfig {
            enabled: true,
            request_timeout: Duration::from_secs(3),
            patrol_interval: Duration::from_secs(60),
            alert_threshold: 2,
        },
        mihomo_startup_timeout: Duration::from_secs(5),
        mihomo_stop_grace_period: Duration::from_secs(2),
        legacy_singbox_port: 17890,
        shell_profile_paths: Vec::new(),
        enforce_precheck_conflicts: true,
    }
}

/// DoD 1 + 4 + 6: Full end-to-end real Unix Domain Socket JSON-RPC 2.0 test covering:
/// - Peer process authentication (authorized allowed, unauthorized rejected with -32001)
/// - `teamkey.import` (signature verification + 0600 protected persistence)
/// - `tunnel.start`, `service.status` (zero controller_addr/secret exposure)
/// - `proxies.list` & `proxies.select` (server-side hard filter & TEAM-CLAUDE-EXIT rejection)
/// - `subscription.apply` hot-reload success & reload-failure rollback preserving runtime.yaml
/// - `diagnostics.bundle` strict secret redaction & 「新加坡固定出口」 copy check
/// - `tunnel.stop` graceful termination & unexpected crash cleanup
#[cfg(unix)]
#[tokio::test]
async fn e2e_unix_socket_ipc_peer_auth_lifecycle_reload_rollback_crash_and_redaction() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    // 1. Unauthorized peer test: allowlist does NOT contain current test executable.
    {
        let unauth_cfg = build_test_service_config(
            &dir,
            vk,
            vec![PathBuf::from("/nonexistent/unauthorized-ui-binary")],
        );
        let sock = PathBuf::from(&unauth_cfg.ipc.endpoint);
        let svc = Arc::new(
            GuardService::with_hooks(
                unauth_cfg,
                Arc::new(ScriptedProbeRunner::always_match(
                    "198.51.100.95".parse().unwrap(),
                )),
                Arc::new(MockEnvOps::clean()),
            )
            .unwrap(),
        );
        let listener = bind_unix_listener(&sock, 0o600).unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

        let resp = send_unix_rpc(
            &sock,
            &RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap();
        assert!(resp.is_error(), "unauthorized peer must be rejected");
        assert_eq!(
            resp.error().unwrap().code,
            error_codes::UNAUTHORIZED_PEER,
            "expected UNAUTHORIZED_PEER error code"
        );

        let _ = tx.send(true);
        let _ = srv.await;
        let _ = fs::remove_file(&sock);
    }

    // 2. Authorized peer full lifecycle test over real Unix Domain Socket.
    let current_exe = std::env::current_exe().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![current_exe]);
    let zshrc_path = dir.path().join(".zshrc");
    fs::write(
        &zshrc_path,
        "# legacy rollout\nclaude() { HTTP_PROXY=http://127.0.0.1:17890 command claude \"$@\"; }\n",
    )
    .unwrap();
    cfg.shell_profile_paths = vec![zshrc_path.clone()];

    let sock = PathBuf::from(&cfg.ipc.endpoint);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let teamkey_path = cfg.teamkey_path.clone();

    let svc = Arc::new(
        GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps::clean()),
        )
        .unwrap(),
    );

    let listener = bind_unix_listener(&sock, 0o600).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(serve_unix_listener(listener, Arc::clone(&svc), rx));

    // 2a. `teamkey.import` rejects tampered envelope.
    let mut tampered = sealed_json.clone();
    tampered.push(' ');
    let bad_b64 = BASE64.encode(b"{\"v\":1,\"nonce\":\"AA==\",\"ciphertext\":\"AA==\",\"signature\":\"AA==\"}");
    let bad_resp = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(2),
            methods::TEAMKEY_IMPORT,
            &TeamKeyImportParams {
                raw_bytes_b64: bad_b64,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(bad_resp.error().unwrap().code, error_codes::INVALID_TEAMKEY);

    // 2b. `teamkey.import` succeeds with valid signed `.teamkey` and writes 0600 file.
    let import_resp = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(3),
            methods::TEAMKEY_IMPORT,
            &TeamKeyImportParams {
                raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(import_resp.is_success(), "import failed: {import_resp:?}");
    let import_res: TeamKeyImportResult =
        serde_json::from_value(import_resp.result().unwrap().clone()).unwrap();
    assert!(import_res.ok);
    assert_eq!(import_res.member_name, "member-step3-test");
    assert_eq!(import_res.expected_exit_ip, "198.51.100.95");
    let tk_mode = fs::metadata(&teamkey_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(tk_mode, 0o600, "persisted teamkey must be 0600");

    // 2c. `tunnel.start` with personal subscription starts mock mihomo and reaches READY.
    let personal_v1 = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: 198.51.100.21
    port: 8388
    cipher: aes-256-gcm
    password: secret-personal-pass-v1
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - HK-01
rules:
  - DOMAIN-SUFFIX,claude.ai,Daily
  - DOMAIN-SUFFIX,youtube.com,Daily
  - MATCH,Daily
"#;
    let start_resp = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(4),
            methods::TUNNEL_START,
            &TunnelStartParams {
                personal_yaml_opt: Some(personal_v1.into()),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(start_resp.is_success(), "tunnel.start failed: {start_resp:?}");
    let start_res: TunnelStartResult =
        serde_json::from_value(start_resp.result().unwrap().clone()).unwrap();
    assert!(start_res.ok);
    assert_eq!(start_res.state, ServiceState::Ready);

    // 2d. `service.status` returns READY + PID and NEVER leaks controller_addr or controller_secret.
    let status_resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(5), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    let status_raw = serde_json::to_string(&status_resp).unwrap();
    assert!(!status_raw.contains("controller_addr"));
    assert!(!status_raw.contains("controller_secret"));
    let status: ServiceStatusResult =
        serde_json::from_value(status_resp.result().unwrap().clone()).unwrap();
    assert_eq!(status.state, ServiceState::Ready);
    assert!(status.tun_up);
    let mihomo_pid = status.mihomo_pid.expect("running mihomo PID must be present");

    // 2e. `proxies.list` hard-filters TEAM-CLAUDE-EXIT, GLOBAL, DIRECT, REJECT, PASS, COMPATIBLE, URLTest.
    let list_resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(6), methods::PROXIES_LIST, None),
    )
    .await
    .unwrap();
    let list_res: ProxiesListResult =
        serde_json::from_value(list_resp.result().unwrap().clone()).unwrap();
    assert_eq!(list_res.groups.len(), 1);
    assert_eq!(list_res.groups[0].name, "Daily");
    assert_eq!(list_res.groups[0].all, vec!["HK-01", "JP-01"]);

    // 2f. `proxies.select` succeeds for valid personal member and rejects TEAM-CLAUDE-EXIT variants.
    let select_ok = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(7),
            methods::PROXIES_SELECT,
            &ProxiesSelectParams {
                group: "Daily".into(),
                proxy: "JP-01".into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(select_ok.is_success());

    for (g, p) in [
        ("TEAM-CLAUDE-EXIT", "HK-01"),
        ("team-claude-exit", "HK-01"),
        ("Daily", "TEAM-CLAUDE-EXIT"),
        ("Daily", "TeAm-ClAuDe-ExIt"),
        ("GLOBAL", "HK-01"),
        ("Daily", "DIRECT"),
        ("Daily", "REJECT"),
        ("AutoFast", "HK-01"),
    ] {
        let rej = send_unix_rpc(
            &sock,
            &RpcRequest::with_typed_params(
                RpcId::Number(8),
                methods::PROXIES_SELECT,
                &ProxiesSelectParams {
                    group: g.into(),
                    proxy: p.into(),
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            rej.error().unwrap().code,
            error_codes::FORBIDDEN_PROXY_TARGET,
            "expected FORBIDDEN_PROXY_TARGET for ({g}, {p})"
        );
    }

    // 2g. `subscription.apply` hot-reload succeeds and strips claude.ai rules.
    let personal_v2 = r#"
proxies:
  - name: "JP-01"
    type: ss
    server: 198.51.100.22
    port: 8388
    cipher: aes-256-gcm
    password: secret-personal-pass-v2
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - JP-01
rules:
  - DOMAIN-SUFFIX,claude.ai,Daily
  - DOMAIN-SUFFIX,anthropic.com,Daily
  - DOMAIN-SUFFIX,vimeo.com,Daily
  - MATCH,Daily
"#;
    let apply_ok = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(9),
            methods::SUBSCRIPTION_APPLY,
            &SubscriptionApplyParams {
                personal_yaml: personal_v2.into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(apply_ok.is_success(), "apply failed: {apply_ok:?}");
    let apply_res: SubscriptionApplyResult =
        serde_json::from_value(apply_ok.result().unwrap().clone()).unwrap();
    assert!(apply_res.ok);
    assert_eq!(apply_res.stripped_claude_rules_count, 2);

    let good_runtime_yaml_before_fail = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(good_runtime_yaml_before_fail.contains("JP-01"));

    // 2h. `subscription.apply` hot-reload failure rolls back runtime.yaml on disk & preserves READY state!
    let personal_reload_fail = r#"
proxies:
  - name: "TriggerReloadFailure"
    type: ss
    server: 198.51.100.23
    port: 8388
    cipher: aes-256-gcm
    password: secret-personal-pass-v3
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - TriggerReloadFailure
rules:
  - MATCH,Daily
"#;
    let apply_fail = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(10),
            methods::SUBSCRIPTION_APPLY,
            &SubscriptionApplyParams {
                personal_yaml: personal_reload_fail.into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(apply_fail.is_error(), "reload failure must return error");
    assert_eq!(
        apply_fail.error().unwrap().code,
        error_codes::MIHOMO_OPERATION_FAILED
    );
    // Verify runtime.yaml rolled back to previous good version!
    assert_eq!(
        fs::read_to_string(&runtime_yaml_path).unwrap(),
        good_runtime_yaml_before_fail
    );
    let status_after_fail: ServiceStatusResult = serde_json::from_value(
        send_unix_rpc(
            &sock,
            &RpcRequest::new(RpcId::Number(11), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap()
        .result()
        .unwrap()
        .clone(),
    )
    .unwrap();
    assert_eq!(status_after_fail.state, ServiceState::Ready);
    assert_eq!(status_after_fail.mihomo_pid, Some(mihomo_pid));

    // 2i. `env.inspect` detects legacy shell wrapper in ~/.zshrc.
    let env_resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(12), methods::ENV_INSPECT, None),
    )
    .await
    .unwrap();
    let env_res: EnvInspectResult =
        serde_json::from_value(env_resp.result().unwrap().clone()).unwrap();
    assert!(
        env_res
            .legacy_rollout_findings
            .iter()
            .any(|f| f.kind == "legacy_shell_wrapper"),
        "expected legacy_shell_wrapper finding: {env_res:?}"
    );

    // 2j. `diagnostics.bundle` zero-secret redaction & copy standard assertions.
    let diag_resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(13), methods::DIAGNOSTICS_BUNDLE, None),
    )
    .await
    .unwrap();
    let diag: DiagnosticsBundleResult =
        serde_json::from_value(diag_resp.result().unwrap().clone()).unwrap();
    let diag_json = serde_json::to_string(&diag).unwrap();

    assert!(diag_json.contains("新加坡固定出口"));
    assert!(diag_json.contains("probe-primary.example.test"));
    for forbidden in [
        tk.relay.server.as_str(),
        tk.relay.uuid.as_str(),
        tk.relay.public_key.as_str(),
        tk.relay.short_id.as_str(),
        "super-secret-probe-token-1",
        "super-secret-probe-token-2",
        "secret-personal-pass-v2",
        "controller_secret",
        "controller_addr",
        "原生 ISP",
        "本地真家宽",
        "保证零风控",
    ] {
        assert!(
            !diag_json.contains(forbidden),
            "diagnostics bundle leaked forbidden string `{forbidden}`: {diag_json}"
        );
    }

    // 2k. Unexpected child crash detection & state cleanup!
    let rc = unsafe { libc::kill(mihomo_pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(rc, 0, "failed sending SIGKILL to mock mihomo");
    tokio::time::sleep(Duration::from_millis(300)).await;

    let status_after_crash: ServiceStatusResult = serde_json::from_value(
        send_unix_rpc(
            &sock,
            &RpcRequest::new(RpcId::Number(14), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap()
        .result()
        .unwrap()
        .clone(),
    )
    .unwrap();
    assert_eq!(status_after_crash.state, ServiceState::Alert);
    assert!(!status_after_crash.tun_up);
    assert_eq!(status_after_crash.mihomo_pid, None);

    // 2l. `tunnel.stop` returns clean STOPPED state.
    let stop_resp = send_unix_rpc(
        &sock,
        &RpcRequest::with_typed_params(
            RpcId::Number(15),
            methods::TUNNEL_STOP,
            &TunnelStopParams { force: false },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let stop_res: TunnelStopResult =
        serde_json::from_value(stop_resp.result().unwrap().clone()).unwrap();
    assert!(stop_res.ok);
    assert_eq!(stop_res.state, ServiceState::Stopped);

    let _ = tx.send(true);
    let _ = srv.await;
}

/// DoD 2: Standalone mock controller test verifying `proxies.list` hard filter and
/// `proxies.select` rejection of `TEAM-CLAUDE-EXIT` (case variants) & built-in targets,
/// asserting ZERO PUT requests reach the controller on rejected calls.
#[tokio::test]
async fn controller_hard_filters_and_never_forwards_forbidden_select_requests() {
    let put_counter = Arc::new(AtomicUsize::new(0));
    let expected_secret = "synthetic-test-controller-secret-99";
    let selected = Arc::new(StdMutex::new("HK-01".to_string()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let put_counter_srv = Arc::clone(&put_counter);
    let selected_srv = Arc::clone(&selected);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            let has_auth = req
                .lines()
                .any(|l| l.eq_ignore_ascii_case(&format!("Authorization: Bearer {expected_secret}")));
            if !has_auth {
                let _ = stream
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await;
                continue;
            }

            if method == "GET" && path == "/proxies" {
                let now = selected_srv.lock().unwrap().clone();
                let body = serde_json::json!({
                    "proxies": {
                        "TEAM-CLAUDE-EXIT": { "name": "TEAM-CLAUDE-EXIT", "type": "Vless" },
                        "GLOBAL": { "name": "GLOBAL", "type": "Selector", "now": "DIRECT", "all": ["TEAM-CLAUDE-EXIT", "DIRECT", "Daily"] },
                        "DIRECT": { "name": "DIRECT", "type": "Direct" },
                        "REJECT": { "name": "REJECT", "type": "Reject" },
                        "REJECT-DROP": { "name": "REJECT-DROP", "type": "RejectDrop" },
                        "PASS": { "name": "PASS", "type": "Pass" },
                        "COMPATIBLE": { "name": "COMPATIBLE", "type": "Compatible" },
                        "DEFAULT": { "name": "DEFAULT", "type": "Selector", "now": "HK-01", "all": ["HK-01"] },
                        "OnlyReserved": { "name": "OnlyReserved", "type": "Selector", "now": "DIRECT", "all": ["TEAM-CLAUDE-EXIT", "DIRECT"] },
                        "Daily": { "name": "Daily", "type": "Selector", "now": now, "all": ["HK-01", "SG-Personal", "TEAM-CLAUDE-EXIT", "GLOBAL", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"] }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if method == "PUT" && path.starts_with("/proxies/") {
                put_counter_srv.fetch_add(1, Ordering::SeqCst);
                if let Some(body_str) = req.split("\r\n\r\n").nth(1) {
                    if let Ok(v) = serde_json::from_str::<HashMap<String, String>>(body_str) {
                        if let Some(new_name) = v.get("name") {
                            *selected_srv.lock().unwrap() = new_name.clone();
                        }
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
    });

    let client =
        MihomoControllerClient::new(port, Zeroizing::new(expected_secret.into())).unwrap();

    // Verify Debug redacts addr and secret.
    let dbg = format!("{client:?}");
    assert!(!dbg.contains(expected_secret));
    assert!(!dbg.contains(&port.to_string()));

    let listed = client.list_filtered_proxies().await.unwrap();
    assert_eq!(listed.groups.len(), 1);
    assert_eq!(listed.groups[0].name, "Daily");
    assert_eq!(listed.groups[0].all, vec!["HK-01", "SG-Personal"]);

    // Reject all forbidden groups/proxies BEFORE touching controller PUT.
    for (g, p) in [
        ("TEAM-CLAUDE-EXIT", "HK-01"),
        ("team-claude-exit", "HK-01"),
        ("Team-Claude-Exit", "HK-01"),
        ("GLOBAL", "HK-01"),
        ("global", "HK-01"),
        ("DIRECT", "HK-01"),
        ("REJECT", "HK-01"),
        ("COMPATIBLE", "HK-01"),
        ("DEFAULT", "HK-01"),
        ("OnlyReserved", "HK-01"),
        ("Daily", "TEAM-CLAUDE-EXIT"),
        ("Daily", "team-claude-exit"),
        ("Daily", "GLOBAL"),
        ("Daily", "DIRECT"),
        ("Daily", "REJECT"),
        ("Daily", "REJECT-DROP"),
        ("Daily", "PASS"),
        ("Daily", "COMPATIBLE"),
        ("Daily", "UnknownNode"),
        ("Daily/../GLOBAL", "HK-01"),
    ] {
        let err = client.select_proxy(g, p).await.unwrap_err();
        assert!(
            matches!(err, ServiceError::ForbiddenProxyTarget(_)),
            "expected ForbiddenProxyTarget for ({g}, {p}), got {err:?}"
        );
    }
    assert_eq!(
        put_counter.load(Ordering::SeqCst),
        0,
        "zero PUT calls should reach controller for rejected targets"
    );

    // Valid selection forwards exactly 1 PUT.
    client.select_proxy("Daily", "SG-Personal").await.unwrap();
    assert_eq!(put_counter.load(Ordering::SeqCst), 1);

    let listed_after = client.list_filtered_proxies().await.unwrap();
    assert_eq!(listed_after.groups[0].now, "SG-Personal");

    server.abort();
}

/// DoD 4: Integrity verification passes for matching SHA-256 and rejects tampered binaries,
/// tampered Geo DBs, and symlinked artifacts.
#[test]
fn integrity_manifest_verifies_valid_files_and_rejects_tampering_and_symlinks() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mihomo_bin = bin_dir.join("mihomo");
    let geoip = data_dir.join("geoip.metadb");
    let geosite = data_dir.join("geosite.dat");
    fs::write(&mihomo_bin, b"synthetic-mihomo-binary-v1.19.34").unwrap();
    fs::write(&geoip, b"synthetic-geoip-metadb").unwrap();
    fs::write(&geosite, b"synthetic-geosite-dat").unwrap();

    let manifest = IntegrityManifest {
        mihomo_sha256: compute_file_sha256(&mihomo_bin, "mihomo").unwrap(),
        geoip_metadb_sha256: compute_file_sha256(&geoip, "geoip").unwrap(),
        geosite_dat_sha256: Some(compute_file_sha256(&geosite, "geosite").unwrap()),
        enforce_unix_permissions: true,
    };

    assert!(verify_integrity_manifest(&mihomo_bin, &data_dir, &manifest).is_ok());

    // Tamper 1 byte in geoip.metadb -> must fail.
    fs::write(&geoip, b"synthetic-geoip-metadX").unwrap();
    assert!(matches!(
        verify_integrity_manifest(&mihomo_bin, &data_dir, &manifest),
        Err(ServiceError::Integrity {
            artifact: "geoip.metadb",
            ..
        })
    ));
    fs::write(&geoip, b"synthetic-geoip-metadb").unwrap();

    // Tamper 1 byte in geosite.dat -> must fail.
    fs::write(&geosite, b"synthetic-geosite-daX").unwrap();
    assert!(matches!(
        verify_integrity_manifest(&mihomo_bin, &data_dir, &manifest),
        Err(ServiceError::Integrity {
            artifact: "geosite.dat",
            ..
        })
    ));
    fs::write(&geosite, b"synthetic-geosite-dat").unwrap();

    // Tamper 1 byte in mihomo binary -> must fail.
    fs::write(&mihomo_bin, b"synthetic-mihomo-binary-v1.19.3X").unwrap();
    assert!(matches!(
        verify_integrity_manifest(&mihomo_bin, &data_dir, &manifest),
        Err(ServiceError::Integrity {
            artifact: "mihomo binary",
            ..
        })
    ));

    // Symlinked mihomo binary -> must fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = bin_dir.join("real-mihomo");
        fs::write(&real, b"synthetic-mihomo-binary-v1.19.34").unwrap();
        let sym = bin_dir.join("sym-mihomo");
        symlink(&real, &sym).unwrap();
        assert!(matches!(
            verify_integrity_manifest(&sym, &data_dir, &manifest),
            Err(ServiceError::Integrity {
                artifact: "mihomo binary",
                ..
            })
        ));
    }
}

/// DoD 5: Primary/backup `probe_urls` failover, 2-consecutive-round alert hysteresis,
/// IP mismatch immediate alert, and strict query token redaction.
#[tokio::test]
async fn exit_ip_probe_failover_consecutive_alert_and_ip_mismatch() {
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    async fn spawn_probe_server(status: u16, body: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (addr, h)
    }

    let (primary_fail_addr, h1) = spawn_probe_server(503, "unavailable").await;
    let (backup_ok_addr, h2) = spawn_probe_server(200, "  198.51.100.95 \n").await;
    let (mismatch_addr, h3) = spawn_probe_server(200, "192.0.2.88\n").await;

    let runner = HttpExitProbeRunner::new(Duration::from_secs(3));
    let mut tracker = ProbeTracker::new(2);

    // 1. Primary 503 -> falls back to backup 200 matching expected IP.
    let urls_failover = vec![
        format!("http://{primary_fail_addr}/ip?token=secret-tok-primary"),
        format!("http://{backup_ok_addr}/ip?token=secret-tok-backup"),
    ];
    let outcome1 = runner.execute_round(&urls_failover, expected).await;
    assert_eq!(
        outcome1,
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "127.0.0.1".into(),
        }
    );
    assert_eq!(tracker.record_outcome(&outcome1), ProbeDecision::Healthy);
    assert_eq!(tracker.consecutive_failures(), 0);

    // 2. Both primary and backup fail -> round 1 is DegradedWarning (not yet Alert), round 2 triggers Alert!
    let urls_all_fail = vec![
        format!("http://{primary_fail_addr}/ip?token=never-leak-1"),
        format!("http://{primary_fail_addr}/backup?api_key=never-leak-2"),
    ];
    let fail_round1 = runner.execute_round(&urls_all_fail, expected).await;
    let dec1 = tracker.record_outcome(&fail_round1);
    assert!(matches!(dec1, ProbeDecision::DegradedWarning(_)));
    assert_eq!(tracker.consecutive_failures(), 1);

    let fail_round2 = runner.execute_round(&urls_all_fail, expected).await;
    let dec2 = tracker.record_outcome(&fail_round2);
    match dec2 {
        ProbeDecision::Alert(msg) => {
            assert!(msg.contains("新加坡固定出口"));
            assert!(msg.contains("127.0.0.1"));
            assert!(!msg.contains("never-leak-1"));
            assert!(!msg.contains("never-leak-2"));
        }
        other => panic!("expected Alert on 2nd consecutive failure, got {other:?}"),
    }
    assert_eq!(tracker.consecutive_failures(), 2);

    // 3. Recovery resets consecutive failure counter to 0.
    let recover = runner.execute_round(&urls_failover, expected).await;
    assert_eq!(tracker.record_outcome(&recover), ProbeDecision::Healthy);
    assert_eq!(tracker.consecutive_failures(), 0);

    // 4. Wrong IPv4 triggers immediate IP mismatch Alert!
    let urls_mismatch = vec![format!("http://{mismatch_addr}/ip?token=secret-mismatch")];
    let mismatch = runner.execute_round(&urls_mismatch, expected).await;
    assert!(matches!(
        mismatch,
        ProbeRoundOutcome::IpMismatch {
            observed_ip,
            expected_ip,
            ..
        } if observed_ip == "192.0.2.88".parse::<Ipv4Addr>().unwrap() && expected_ip == expected
    ));
    match tracker.record_outcome(&mismatch) {
        ProbeDecision::Alert(msg) => {
            assert!(msg.contains("192.0.2.88"));
            assert!(msg.contains("198.51.100.95"));
            assert!(!msg.contains("secret-mismatch"));
        }
        other => panic!("expected immediate Alert on IP mismatch, got {other:?}"),
    }

    h1.abort();
    h2.abort();
    h3.abort();
}

/// DoD 5 (service state machine): verify `GuardService::run_probe_patrol_once` transitions
/// Ready -> (1st fail keeps Ready) -> (2nd fail switches to Alert) -> (recovery returns Ready).
#[cfg(unix)]
#[tokio::test]
async fn service_probe_patrol_two_round_hysteresis_and_recovery() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        // Startup verify -> Matched
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
        },
        // Patrol 1 -> AllFailed (stays Ready)
        ProbeRoundOutcome::AllFailed {
            failures: vec!["probe-primary.example.test: timeout".into()],
        },
        // Patrol 2 -> AllFailed (transitions to Alert!)
        ProbeRoundOutcome::AllFailed {
            failures: vec!["probe-backup.example.test: HTTP 503".into()],
        },
        // Patrol 3 -> Matched (recovers to Ready!)
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-backup.example.test".into(),
        },
    ]));

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc = GuardService::with_hooks(cfg, probe, Arc::new(MockEnvOps::clean())).unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
    })
    .await
    .unwrap();

    let start = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(start.state, ServiceState::Ready);

    // Patrol round 1: single failure keeps state Ready.
    let d1 = svc.run_probe_patrol_once().await.unwrap();
    assert!(matches!(d1, ProbeDecision::DegradedWarning(_)));
    assert_eq!(svc.service_status().await.state, ServiceState::Ready);

    // Patrol round 2: 2nd consecutive failure enters Alert.
    let d2 = svc.run_probe_patrol_once().await.unwrap();
    assert!(matches!(d2, ProbeDecision::Alert(_)));
    assert_eq!(svc.service_status().await.state, ServiceState::Alert);

    // Patrol round 3: backup succeeds -> recovers to Ready.
    let d3 = svc.run_probe_patrol_once().await.unwrap();
    assert_eq!(d3, ProbeDecision::Healthy);
    assert_eq!(svc.service_status().await.state, ServiceState::Ready);

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// DoD 6: Unit tests for `env.inspect` parsers, conflict detection, legacy shell wrapper detection,
/// and live legacy port 17890 listener check.
#[test]
fn env_inspect_parsers_and_legacy_rollout_detectors() {
    // scutil --proxy parsing
    assert!(!parse_scutil_proxy_output(
        "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n}\n"
    ));
    assert!(parse_scutil_proxy_output(
        "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 1\n  SOCKSEnable : 0\n}\n"
    ));
    assert!(parse_scutil_proxy_output(
        "<dictionary> {\n  ProxyAutoConfigEnable : 1\n}\n"
    ));

    // networksetup service list parsing
    let services = parse_networksetup_services(
        "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nThunderbolt Bridge\n",
    );
    assert_eq!(services, vec!["Wi-Fi", "Thunderbolt Bridge"]);

    // Unix `ps -axo pid=,comm=` conflict parsing (preserves spaces in macOS .app paths; excludes self & managed mihomo PID)
    let ps_sample = "\
  100 /usr/bin/clash-verge
  200 /usr/local/bin/sing-box
  300 /Library/Application Support/ClaudeGuard/bin/mihomo
  400 /usr/local/bin/mihomo
  500 /Applications/Mihomo Party.app/Contents/MacOS/mihomo-party
  600 /usr/bin/zsh
";
    let conflicts = parse_ps_conflicts(ps_sample, 999, Some(300));
    let names: Vec<(&str, u32)> = conflicts
        .iter()
        .map(|c| (c.name.as_str(), c.pid))
        .collect();
    assert_eq!(
        names,
        vec![
            ("clash-verge", 100),
            ("sing-box", 200),
            ("mihomo", 400),
            ("mihomo-party", 500),
        ]
    );

    // Windows tasklist CSV parsing
    let tasklist_sample = "\
\"clash-verge.exe\",\"1024\",\"Console\",\"1\",\"80,000 K\"
\"sing-box.exe\",\"2048\",\"Services\",\"0\",\"25,000 K\"
\"mihomo.exe\",\"3072\",\"Services\",\"0\",\"40,000 K\"
\"explorer.exe\",\"4096\",\"Console\",\"1\",\"90,000 K\"
";
    let win_conflicts = parse_windows_tasklist_conflicts(tasklist_sample, 9999, Some(3072));
    assert_eq!(win_conflicts.len(), 2);
    assert_eq!(win_conflicts[0].name, "clash-verge");
    assert_eq!(win_conflicts[1].name, "sing-box");

    // ifconfig active TUN parser
    let ifconfig_sample = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.50 netmask 0xffffff00
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet6 fe80::1%utun0 prefixlen 64
utun4: flags=8050<POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
";
    let tuns = parse_ifconfig_tun_interfaces(ifconfig_sample);
    assert_eq!(tuns, vec!["utun0", "utun5"]);

    // Legacy shell wrapper detection (never echoes secret tokens from profile)
    let dir = TempDir::new().unwrap();
    let dirty_zshrc = dir.path().join(".zshrc");
    fs::write(
        &dirty_zshrc,
        "export SOME_UNRELATED_SECRET=do-not-echo-this\nclaude() { HTTPS_PROXY=http://127.0.0.1:17890 command claude \"$@\"; }\n",
    )
    .unwrap();
    let finding = inspect_shell_profile_for_legacy_rollout(&dirty_zshrc, 17890)
        .expect("must detect legacy wrapper");
    assert_eq!(finding.kind, "legacy_shell_wrapper");
    assert!(!finding.description.contains("do-not-echo-this"));

    let clean_zshrc = dir.path().join(".zshrc.clean");
    fs::write(&clean_zshrc, "# clean profile\nexport PATH=\"$HOME/bin:$PATH\"\n").unwrap();
    assert!(inspect_shell_profile_for_legacy_rollout(&clean_zshrc, 17890).is_none());

    // Live TCP port listening check against ephemeral mock port
    let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bound_port = tcp_listener.local_addr().unwrap().port();
    assert!(check_legacy_port_listening(bound_port));
    drop(tcp_listener);
}

/// DoD 3 (integration): strict production fetcher rejects remote providers targeting private/loopback IPs.
#[tokio::test]
async fn strict_production_fetcher_rejects_ssrf_providers_in_subscription() {
    let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
    let evil_sub = r#"
proxy-providers:
  ssrf-meta:
    type: http
    url: http://169.254.169.254/latest/meta-data/
proxy-groups:
  - name: "Daily"
    type: select
    use:
      - ssrf-meta
rules:
  - MATCH,Daily
"#;
    let err = fetcher
        .expand_personal_subscription(evil_sub)
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::Fetch(_)));
}

/// Security boundary tests: Unix socket refuses symlink parent, world-writable parent, and non-socket overwrite;
/// precheck blocks startup when conflicting proxy processes exist; persisted teamkey reloads on restart.
#[cfg(unix)]
#[tokio::test]
async fn unix_socket_trust_boundaries_conflict_precheck_and_teamkey_reload() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().unwrap();

    // 1. World-writable parent dir rejected for Unix socket.
    let bad_dir = dir.path().join("world_writable");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        bind_unix_listener(&bad_dir.join("guard.sock"), 0o600),
        Err(ServiceError::SecurityBoundary { .. })
    ));

    // 2. Symlink parent dir rejected.
    let good_dir = dir.path().join("good_dir");
    fs::create_dir_all(&good_dir).unwrap();
    fs::set_permissions(&good_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sym_dir = dir.path().join("sym_dir");
    symlink(&good_dir, &sym_dir).unwrap();
    assert!(matches!(
        bind_unix_listener(&sym_dir.join("guard.sock"), 0o600),
        Err(ServiceError::SecurityBoundary { .. })
    ));

    // 3. Existing regular file at socket path is NEVER unlinked.
    let regular = good_dir.join("not-a-socket");
    fs::write(&regular, b"preserve-me").unwrap();
    assert!(matches!(
        bind_unix_listener(&regular, 0o600),
        Err(ServiceError::SecurityBoundary { .. })
    ));
    assert_eq!(fs::read(&regular).unwrap(), b"preserve-me");

    // 4. Conflict process blocks `tunnel.start` with CONFLICT_DETECTED (-32004) & persisted teamkey reloads on new service instance.
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let cfg_clone = cfg.clone();

    let conflict_env = Arc::new(MockEnvOps {
        system_proxy_enabled: false,
        conflicts: vec![ConflictProcess {
            pid: 55555,
            name: "clash-verge".into(),
            detail: Some("Clash Verge".into()),
        }],
    });
    let svc1 = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        conflict_env,
    )
    .unwrap();

    svc1.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
    })
    .await
    .unwrap();

    let err = svc1
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_rpc_error().code, error_codes::CONFLICT_DETECTED);
    assert_eq!(svc1.service_status().await.state, ServiceState::Alert);

    // Restarting GuardService reloads the persisted 0600 teamkey automatically.
    let svc2 = GuardService::with_hooks(
        cfg_clone,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();
    let st2 = svc2.service_status().await;
    assert_eq!(st2.active_member.as_deref(), Some("member-step3-test"));
    assert_eq!(st2.expected_exit_ip.as_deref(), Some("198.51.100.95"));

    // Verify env.disable_system_proxy & env.stop_legacy_singbox RPC dispatch paths.
    let disable_resp = svc2
        .handle_rpc_request(RpcRequest::new(
            RpcId::Number(100),
            methods::ENV_DISABLE_SYSTEM_PROXY,
            None,
        ))
        .await;
    assert!(disable_resp.is_success());

    let stop_sb_resp = svc2
        .handle_rpc_request(RpcRequest::new(
            RpcId::Number(101),
            methods::ENV_STOP_LEGACY_SINGBOX,
            None,
        ))
        .await;
    assert!(stop_sb_resp.is_success());
    assert_eq!(
        stop_sb_resp.result().unwrap()["stopped_pids"],
        serde_json::json!([42420])
    );
}
