use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::pin::Pin;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

#[cfg(unix)]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(all(unix, not(feature = "release-trust-root")))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(unix)]
use base64::Engine;
#[cfg(all(unix, not(feature = "release-trust-root")))]
use shared_types::ipc::{
    error_codes, methods, DiagnosticsBundleResult, ProxiesListResult, ProxiesSelectParams, RpcId,
    RpcRequest, ServiceState, ServiceStatusResult, SubscriptionApplyParams,
    SubscriptionApplyResult, TeamKeyImportParams, TeamKeyImportResult, TunnelStartParams,
    TunnelStartResult, TunnelStopParams, TunnelStopResult,
};
#[cfg(unix)]
use shared_types::ipc::{ConflictProcess, DetectionState, EnvInspectResult};
#[cfg(unix)]
use shared_types::{generate_keypair, ValidationPolicy};
#[cfg(all(unix, not(feature = "release-trust-root")))]
use shared_types::{
    seal_teamkey_to_json_with_policy, DnsProfile, RelayConfig, TeamConstraints, TeamKey,
    DEFAULT_CLAUDE_DOMAINS, TEAMKEY_SCHEMA_VERSION,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::sync::watch;
#[cfg(all(unix, not(feature = "release-trust-root")))]
use uuid::Uuid;
use zeroize::Zeroizing;

use guard_service::{
    check_legacy_port_listening, compute_file_sha256, inspect_shell_profile_for_legacy_rollout,
    parse_ifconfig_tun_interfaces, parse_networksetup_services, parse_ps_conflicts,
    parse_scutil_proxy_output, parse_windows_tasklist_conflicts,
    resolve_default_shell_profile_paths, shell_profile_paths_for_home, verify_integrity_manifest,
    ConstrainedFetcher, FetcherPolicy, HttpExitProbeRunner, IntegrityManifest,
    MihomoControllerClient, ProbeDecision, ProbeRoundOutcome, ProbeTracker, ServiceError,
};

#[cfg(unix)]
use guard_service::env_inspect::{MacosUplink, MacosUplinkError, TunEvidence};
#[cfg(all(unix, not(feature = "release-trust-root")))]
use guard_service::{
    bind_unix_listener, send_unix_rpc, send_unix_rpc_with_handshake, serve_unix_listener,
    serve_unix_listener_with_session_watch, ProbeAttempt, ProbeError, SessionEpochState,
    MAX_TEAMKEY_FILE_BYTES,
};
#[cfg(unix)]
use guard_service::{
    bind_unix_listener_with_options, bind_unix_socket_guarded, EnvOperations, ExitProbeRunner,
    GuardService, IpcConfig, PeerAuthConfig, ProbeConfig, ServiceConfig,
    DEFAULT_MAX_IPC_FRAME_BYTES, DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
};

#[cfg(all(unix, not(feature = "release-trust-root")))]
fn synthetic_reality_pubkey() -> String {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(23);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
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
#[cfg(unix)]
struct ScriptedProbeRunner {
    outcomes: StdMutex<Vec<ProbeRoundOutcome>>,
}

#[cfg(unix)]
impl ScriptedProbeRunner {
    fn always_match(ip: Ipv4Addr) -> Self {
        Self {
            outcomes: StdMutex::new(vec![ProbeRoundOutcome::Matched {
                observed_ip: ip,
                host: "probe-primary.example.test".into(),
                attempts: Vec::new(),
            }]),
        }
    }

    #[cfg(not(feature = "release-trust-root"))]
    fn sequence(mut seq: Vec<ProbeRoundOutcome>) -> Self {
        seq.reverse();
        Self {
            outcomes: StdMutex::new(seq),
        }
    }
}

#[cfg(unix)]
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
                    attempts: Vec::new(),
                }
            }
        };
        Box::pin(async move { next })
    }
}

#[cfg(target_os = "macos")]
type SampleOverride = Box<dyn Fn(usize, &mut guard_service::flclash::Sample) + Send + Sync>;

/// Deterministic environment operations mock so tests never flake on host proxy apps.
#[cfg(unix)]
struct MockEnvOps {
    #[cfg(target_os = "macos")]
    flclash_reading: Option<guard_service::flclash::Evidence>,
    #[cfg(target_os = "macos")]
    flclash_override: Option<SampleOverride>,
    #[cfg(target_os = "macos")]
    flclash_samples: AtomicUsize,
    system_proxy_enabled: AtomicBool,
    system_proxy_unknown: AtomicBool,
    conflicts: Vec<ConflictProcess>,
    fail_conflict_enumeration: bool,
    conflict_detection_unknown: bool,
    tun_interfaces: Vec<String>,
    tun_route_confirmed: bool,
    tun_route_confirmed_override: AtomicBool,
    fail_pre_spawn_snapshot: AtomicBool,
    dns_flush_calls: AtomicUsize,
    item80_structured: bool,
    item80_observed_pid: AtomicUsize,
    item80_competing_route: AtomicBool,
    item80_uplink: AtomicUsize,
    air_uplink: Option<AirUplinkFixture>,
}

#[cfg(unix)]
impl MockEnvOps {
    fn clean() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            flclash_reading: None,
            #[cfg(target_os = "macos")]
            flclash_override: None,
            #[cfg(target_os = "macos")]
            flclash_samples: AtomicUsize::new(0),
            system_proxy_enabled: AtomicBool::new(false),
            system_proxy_unknown: AtomicBool::new(false),
            conflicts: Vec::new(),
            fail_conflict_enumeration: false,
            conflict_detection_unknown: false,
            tun_interfaces: vec!["utun9".into()],
            tun_route_confirmed: true,
            tun_route_confirmed_override: AtomicBool::new(true),
            fail_pre_spawn_snapshot: AtomicBool::new(false),
            dns_flush_calls: AtomicUsize::new(0),
            item80_structured: false,
            item80_observed_pid: AtomicUsize::new(0),
            item80_competing_route: AtomicBool::new(false),
            item80_uplink: AtomicUsize::new(0),
            air_uplink: None,
        }
    }

    #[cfg(not(feature = "release-trust-root"))]
    fn set_system_proxy_enabled(&self, enabled: bool) {
        self.system_proxy_enabled.store(enabled, Ordering::SeqCst);
    }

    #[cfg(not(feature = "release-trust-root"))]
    fn dns_flush_count(&self) -> usize {
        self.dns_flush_calls.load(Ordering::SeqCst)
    }
}

#[cfg(unix)]
impl EnvOperations for MockEnvOps {
    #[cfg(target_os = "macos")]
    fn flclash_sample(&self, _: std::time::Instant) -> guard_service::flclash::Sample {
        let index = self.flclash_samples.fetch_add(1, Ordering::SeqCst);
        let mut sample = guard_service::flclash::Sample {
            console: Some((501, 1, 1)),
            complete: true,
            ..Default::default()
        };
        if let Some(evidence) = &self.flclash_reading {
            sample.instances.insert(
                guard_service::flclash::Instance {
                    pid: 200,
                    started: (1, 0),
                    uid: 501,
                    image: "/fixture/core".into(),
                    signing_id: Some("fixture".into()),
                },
                evidence.clone(),
            );
        }
        if let Some(override_sample) = &self.flclash_override {
            override_sample(index, &mut sample);
        }
        sample
    }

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
        let sys_proxy_enabled = self.system_proxy_enabled.load(Ordering::SeqCst);
        let system_proxy_state = if self.system_proxy_unknown.load(Ordering::SeqCst) {
            DetectionState::Unknown
        } else if sys_proxy_enabled {
            DetectionState::Enabled
        } else {
            DetectionState::Disabled
        };
        let conflict_detection_state =
            if self.fail_conflict_enumeration || self.conflict_detection_unknown {
                DetectionState::Unknown
            } else if !self.conflicts.is_empty() {
                DetectionState::Enabled
            } else {
                DetectionState::Disabled
            };
        EnvInspectResult {
            system_proxy_enabled: sys_proxy_enabled,
            system_proxy_state,
            conflict_detection_state,
            conflict_processes: self.conflicts.clone(),
            tun_interfaces: self.tun_interfaces.clone(),
            legacy_rollout_findings: legacy,
        }
    }

    fn detect_conflicts(
        &self,
        _managed_mihomo_pid: Option<u32>,
    ) -> Result<Vec<ConflictProcess>, ServiceError> {
        if self.fail_conflict_enumeration {
            return Err(ServiceError::Internal(
                "simulated ps/tasklist execution failure".into(),
            ));
        }
        Ok(self.conflicts.clone())
    }

    fn disable_system_proxy(&self) -> Result<(), ServiceError> {
        self.system_proxy_enabled.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn stop_legacy_singbox(&self, _legacy_port: u16) -> Result<Vec<u32>, ServiceError> {
        Ok(vec![42420])
    }

    fn flush_dns_cache(&self) -> Result<(), ServiceError> {
        self.dns_flush_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn snapshot_pre_spawn_interfaces(
        &self,
    ) -> Result<std::collections::BTreeSet<String>, ServiceError> {
        if self.fail_pre_spawn_snapshot.load(Ordering::SeqCst) {
            return Err(ServiceError::Internal(
                "simulated pre-spawn baseline command failure".into(),
            ));
        }
        if self.air_uplink.is_some() {
            return Ok(["en0", "utun12", "utun13"]
                .into_iter()
                .map(str::to_owned)
                .collect());
        }
        Ok(std::collections::BTreeSet::new())
    }

    fn macos_physical_uplink(
        &self,
        relay_server: &str,
    ) -> Result<Option<MacosUplink>, ServiceError> {
        if let Some(air) = &self.air_uplink {
            return MacosUplink::inspect(relay_server, |cmd, args, _| air.read(cmd, args, false))
                .map(Some)
                .map_err(ServiceError::from);
        }
        let index = self.item80_uplink.load(Ordering::SeqCst);
        if index == 0 {
            return Ok(None);
        }
        let interfaces = "en0: flags=8863<UP,RUNNING>\n\tstatus: active\nen7: flags=8863<UP,RUNNING>\n\tstatus: active\n";
        let mut routes = "default link#10 UGSc utun10\n".to_owned();
        if index != usize::MAX {
            routes.push_str(&format!("default 192.168.12.1 UGSc en{}\n", index - 1));
        }
        MacosUplink::inspect(relay_server, |command, _, _| match command {
            "/sbin/ifconfig" => Ok(interfaces.into()),
            "/usr/sbin/netstat" => Ok(routes.clone()),
            _ => panic!("preferred uplink must not use a scoped lookup"),
        })
        .map(Some)
        .map_err(ServiceError::from)
    }

    fn tun_evidence(
        &self,
        pid: u32,
        legacy_port: u16,
        baseline: &std::collections::BTreeSet<String>,
        uplink: Option<&MacosUplink>,
    ) -> TunEvidence {
        use guard_service::env_inspect::TunCandidate;
        if let Some(air) = &self.air_uplink {
            return uplink
                .expect("Air evidence requires the compiled binding")
                .tun_evidence(baseline, |cmd, args, _| air.read(cmd, args, true));
        }
        let confirmed =
            self.verify_tun_and_route_evidence_with_baseline(Some(pid), legacy_port, baseline);
        if !self.item80_structured {
            return TunEvidence {
                legacy_confirmed: confirmed,
                ..TunEvidence::default()
            };
        }
        self.item80_observed_pid
            .store(pid as usize, Ordering::SeqCst);
        if self.item80_competing_route.load(Ordering::SeqCst) {
            use guard_service::env_inspect::{
                macos_tun_evidence, EXPECTED_MANAGED_TUN_IPV4, EXPECTED_MANAGED_TUN_IPV6,
            };
            return macos_tun_evidence(
                "utun11: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST>\n\tinet 198.18.0.1\n\tinet6 fdfe:dcba:9876::1 prefixlen 126\n",
                "0/1 link#24 US utun11\n128.0/1 link#24 US utun11\n1.1.1/24 link#23 US utun10\n",
                "::/1 link#24 US utun11\n8000::/1 link#24 US utun11\n",
                baseline, EXPECTED_MANAGED_TUN_IPV4, EXPECTED_MANAGED_TUN_IPV6,
            );
        }
        TunEvidence {
            interfaces: vec![TunCandidate {
                interface: "utun11".into(),
                in_baseline: false,
                active: true,
                flags: "UP,RUNNING".into(),
                has_ipv4: true,
                has_ipv6: true,
                missing_ipv4: if confirmed {
                    Vec::new()
                } else {
                    vec!["1.1.1.0/24".into()]
                },
                missing_ipv6: Vec::new(),
                route_conflicts: Vec::new(),
            }],
            ..TunEvidence::default()
        }
    }

    fn verify_tun_and_route_evidence(
        &self,
        _managed_mihomo_pid: Option<u32>,
        _legacy_port: u16,
    ) -> bool {
        !self.tun_interfaces.is_empty()
            && self.tun_route_confirmed
            && self.tun_route_confirmed_override.load(Ordering::SeqCst)
    }
}

#[cfg(unix)]
#[derive(Default)]
struct AirUplinkFixture {
    links: Option<String>,
    routes: Option<String>,
    lookup: Option<String>,
    changed_during_tun: AtomicBool,
    lookups: AtomicUsize,
    pause: Option<AirLookupPause>,
}

#[cfg(unix)]
struct AirLookupPause {
    lookup_number: usize,
    entered: Arc<tokio::sync::Notify>,
    release: StdMutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(unix)]
impl AirUplinkFixture {
    fn read(
        &self,
        command: &str,
        args: &[&str],
        running: bool,
    ) -> Result<String, MacosUplinkError> {
        const LINKS: &str = include_str!("fixtures/air_scoped_ifconfig.txt");
        const ROUTES: &str = include_str!("fixtures/air_scoped_ipv4.txt");
        const TUN: &str = "utun14: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000\n\
            \tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc\n\
            \tinet6 fdfe:dcba:9876::1 prefixlen 126\n";
        match (command, args) {
            ("/sbin/ifconfig", []) => Ok(format!("{}{}",
                self.links.as_deref().unwrap_or(LINKS), if running { TUN } else { "" },
            )),
            ("/usr/sbin/netstat", ["-rn", "-f", "inet"]) => Ok(format!("{}{}",
                self.routes.as_deref().unwrap_or(ROUTES),
                if running { "0/1 link#26 US utun14\n128.0/1 link#26 US utun14\n" } else { "" },
            )),
            ("/usr/sbin/netstat", ["-rn", "-f", "inet6"]) if running => Ok(
                "::/1 link#26 US utun14\n8000::/1 link#26 US utun14\nfd7a:115c:a1e0::/48 link#24 US utun12\n".into(),
            ),
            ("/sbin/route", ["-n", "get", "-inet", "-ifscope", "en0", "203.0.113.10"]) => {
                let lookup = self.lookups.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(pause) = self.pause.as_ref().filter(|pause| pause.lookup_number == lookup) {
                    pause.entered.notify_one();
                    pause.release.lock().unwrap().recv_timeout(Duration::from_secs(5))
                        .map_err(|_| MacosUplinkError::Timeout)?;
                }
                let path = self.lookup.as_deref().unwrap_or("gateway: 192.168.74.1\ninterface: en0");
                let path = if running && self.changed_during_tun.load(Ordering::SeqCst) {
                    "gateway: 192.168.74.2\ninterface: en0"
                } else {
                    path
                };
                Ok(format!("route to: 203.0.113.10\n{path}\nflags: <UP,GATEWAY,DONE,STATIC,PRCLONING,IFSCOPE>\n"))
            }
            _ => panic!("unexpected Air fixture command"),
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct MockProcessTerminator {
    calls: AtomicUsize,
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl MockProcessTerminator {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl guard_service::ManagedProcessTerminator for MockProcessTerminator {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![90001, 90002])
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
import time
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

def r4_gate(base, phase):
    prefix = base + ".r4-" + phase
    with open(prefix + "-entered", "w", encoding="utf-8"):
        pass
    deadline = time.monotonic() + 3.5
    while not os.path.exists(prefix + "-release"):
        if time.monotonic() >= deadline:
            raise TimeoutError("synthetic R4 gate release timed out")
        time.sleep(0.01)

if is_test:
    if "R4ValidateGate" in content:
        r4_gate(os.path.join(os.path.dirname(cfg_path), "runtime.yaml"), "validate")
    if "SlowNode" in content:
        time.sleep(0.25)
    if "MOCK_FAIL_VALIDATE" in content:
        sys.stderr.write("level=error msg=\"mock validation failed\"\n")
        sys.exit(1)
    print("configuration test is successful")
    sys.exit(0)

if os.path.exists(cfg_path + ".fail_killswitch_spawn") and "proxies: []" in content:
    sys.stderr.write("level=error msg=\"injected killswitch spawn failure\"\n")
    sys.exit(1)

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

def r5_event(path, event):
    with open(path + ".r5-order.log", "a", encoding="utf-8") as events:
        events.write(event + "\n")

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
                log_path = new_path + ".reloads.log"
                with open(log_path, "a", encoding="utf-8") as lfh:
                    marker = "unknown"
                    for tag in ["TriggerSlowDropPut", "TriggerDropAfterApply", "TriggerRollbackFailure", "TriggerReloadFailure", "JP-01", "HK-01"]:
                        if tag in new_cfg:
                            marker = tag
                            break
                    lfh.write(marker + "\n")
                if "R5OrdinaryPut" in new_cfg:
                    r5_event(new_path, "ordinary-start")
                    r4_gate(new_path, "r5-ordinary")
                    r5_event(new_path, "ordinary-complete")
                elif os.path.exists(new_path + ".r5-track") and "proxies: []" in new_cfg:
                    r5_event(new_path, "reject")
                if "R4PutSuccess" in new_cfg or "R4PutReject" in new_cfg:
                    r4_gate(new_path, "put")
                    if "R4PutReject" in new_cfg:
                        self.send_response(500)
                        self.end_headers()
                        return
                if "TriggerSlowDropPut" in new_cfg:
                    # Hold the indeterminate PUT until the concurrent patrol has observed the proof state.
                    r4_gate(new_path, "drop-put")
                    self.connection.close()
                    return
                if "TriggerDropAfterApply" in new_cfg:
                    # Simulate indeterminate commit: config applied internally, then TCP dropped before HTTP reply!
                    self.connection.close()
                    return
                if "TriggerRollbackFailure" in new_cfg:
                    # Replace runtime.yaml with a symlink so atomic rollback fails with SecurityBoundary!
                    decoy = new_path + ".decoy"
                    with open(decoy, "w", encoding="utf-8") as dfh:
                        dfh.write("decoy")
                    os.remove(new_path)
                    os.symlink(decoy, new_path)
                    self.send_response(500)
                    self.end_headers()
                    return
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

    def do_DELETE(self):
        if not self.check_auth():
            return
        if self.path == "/connections" or self.path.startswith("/connections/"):
            conn_log = cfg_path + ".connections.log"
            with open(conn_log, "a", encoding="utf-8") as cfh:
                cfh.write(f"DELETE {self.path}\n")
            if os.path.exists(cfg_path + ".r5-track"):
                r5_event(cfg_path, "disconnect")
            if os.path.exists(cfg_path + ".fail_close_connections"):
                self.send_response(500)
                self.end_headers()
                return
            self.send_response(204)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)

def handle_term(signum, frame):
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)
if os.path.exists(cfg_path + ".fixture_stderr_tail"):
    sys.stderr.write("level=error path=/tmp/private-path https://user:private-value@probe.example.test/path?token=private-value\n")
    sys.stderr.flush()
if os.path.exists(cfg_path + ".fixture_startup_events"):
    print("[TUN] Tun adapter listening at: proxy://synthetic-private-value", flush=True)
    print("unrecognized synthetic-private-value", flush=True)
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
    let state_dir = dir.path().join("ClaudeGuard");
    let data_dir = state_dir.join("data");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
    config_compiler::init_verified_product_root(&state_dir).unwrap();
    config_compiler::create_private_dir_all_0700(&data_dir, "test data dir").unwrap();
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
            unix_socket_owner_uid: None,
            unix_socket_group: None,
            max_frame_bytes: DEFAULT_MAX_IPC_FRAME_BYTES,
            max_concurrent_connections: 32,
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            max_total_inflight_bytes: DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
        },
        peer_auth: PeerAuthConfig {
            allowed_executables,
            #[cfg(unix)]
            allowed_uids: None,
            #[cfg(windows)]
            allowed_sids: None,
            handshake_token: None,
            handshake_token_path: None,
        },
        verifying_key,
        validation_policy: ValidationPolicy::allow_documentation(),
        allow_documentation_ips_in_compiler: true,
        mihomo_bin,
        data_dir: data_dir.clone(),
        runtime_yaml_path: data_dir.join("runtime.yaml"),
        teamkey_path: state_dir.join("teamkey.bin"),
        integrity: IntegrityManifest {
            mihomo_sha256,
            geoip_metadb_sha256: geoip_sha256,
            geosite_dat_sha256: Some(geosite_sha256),
            require_geosite_dat: true,
            wintun_dll_sha256: None,
            require_wintun_dll: false,
            enforce_unix_permissions: true,
        },
        fetcher_policy: FetcherPolicy::strict(),
        probe: ProbeConfig {
            enabled: true,
            request_timeout: Duration::from_secs(3),
            initial_retry_delay: ProbeConfig::default().initial_retry_delay,
            patrol_interval: Duration::from_secs(60),
            alert_threshold: 2,
        },
        mihomo_startup_timeout: Duration::from_secs(5),
        mihomo_stop_grace_period: Duration::from_secs(2),
        legacy_singbox_port: 17890,
        shell_profile_paths: Vec::new(),
        resolve_console_user_profiles: false,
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
#[cfg(all(unix, not(feature = "release-trust-root")))]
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
    let bad_b64 = BASE64
        .encode(b"{\"v\":1,\"nonce\":\"AA==\",\"ciphertext\":\"AA==\",\"signature\":\"AA==\"}");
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
    assert!(
        start_resp.is_success(),
        "tunnel.start failed: {start_resp:?}"
    );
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
    let mihomo_pid = status
        .mihomo_pid
        .expect("running mihomo PID must be present");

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

            let has_auth = req.lines().any(|l| {
                l.eq_ignore_ascii_case(&format!("Authorization: Bearer {expected_secret}"))
            });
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

    let client = MihomoControllerClient::new(port, Zeroizing::new(expected_secret.into())).unwrap();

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
        require_geosite_dat: true,
        wintun_dll_sha256: None,
        require_wintun_dll: false,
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

    async fn spawn_probe_server(
        status: u16,
        body: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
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
    assert!(matches!(&outcome1, ProbeRoundOutcome::Matched {
        observed_ip, host, attempts
    } if *observed_ip == expected && host == "127.0.0.1" && attempts.len() == 2));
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
#[cfg(all(unix, not(feature = "release-trust-root")))]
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
            attempts: Vec::new(),
        },
        // Patrol 1 -> AllFailed (stays Ready)
        ProbeRoundOutcome::AllFailed {
            attempts: vec![ProbeAttempt::new(
                "https://probe-primary.example.test",
                Err(ProbeError::Timeout),
                Duration::ZERO,
            )],
        },
        // Patrol 2 -> AllFailed (transitions to Alert!)
        ProbeRoundOutcome::AllFailed {
            attempts: vec![ProbeAttempt::new(
                "https://probe-backup.example.test",
                Err(ProbeError::HttpStatus(503)),
                Duration::ZERO,
            )],
        },
        // Patrol 3 -> Matched (recovers to Ready!)
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-backup.example.test".into(),
            attempts: Vec::new(),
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

    // Patrol round 2: 2nd consecutive failure enters Alert AND latches fail-closed Kill-Switch (P0-1).
    let d2 = svc.run_probe_patrol_once().await.unwrap();
    assert!(matches!(d2, ProbeDecision::Alert(_)));
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(
        st2.killswitch_active,
        "2nd consecutive AllFailed must latch fail-closed Kill-Switch"
    );

    // Patrol round 3: subsequent healthy probe MUST NOT auto-clear latched Kill-Switch Alert (P0-1)!
    let d3 = svc.run_probe_patrol_once().await.unwrap();
    assert_eq!(d3, ProbeDecision::Healthy);
    let st3 = svc.service_status().await;
    assert_eq!(
        st3.state,
        ServiceState::Alert,
        "healthy probe must NEVER auto-clear a latched Kill-Switch Alert"
    );
    assert!(st3.killswitch_active);

    // Explicit tunnel.stop clears the Kill-Switch latch cleanly.
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    let st_stopped = svc.service_status().await;
    assert_eq!(st_stopped.state, ServiceState::Stopped);
    assert!(!st_stopped.killswitch_active);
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
    let names: Vec<(&str, u32)> = conflicts.iter().map(|c| (c.name.as_str(), c.pid)).collect();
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
    fs::write(
        &clean_zshrc,
        "# clean profile\nexport PATH=\"$HOME/bin:$PATH\"\n",
    )
    .unwrap();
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
#[cfg(all(unix, not(feature = "release-trust-root")))]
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
        conflicts: vec![ConflictProcess {
            pid: 55555,
            name: "clash-verge".into(),
            detail: Some("Clash Verge".into()),
        }],
        ..MockEnvOps::clean()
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

/// F-2: Unix socket mode & group configuration contract tests (default 0666 + peer auth,
/// explicit 0660 with valid group name, rejection of unknown group & invalid modes).
#[cfg(unix)]
#[tokio::test]
async fn f2_unix_socket_mode_and_group_permissions_contract() {
    use std::ffi::CStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = TempDir::new().unwrap();
    let sock_dir = dir.path().join("sock_dir");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Default 0666 mode (paired with kernel peer UID+exe auth per SPEC §3.1) is applied cleanly.
    let sock_666 = sock_dir.join("mode666.sock");
    let listener_666 = bind_unix_listener_with_options(&sock_666, 0o666, None, None).unwrap();
    let mode_666 = fs::metadata(&sock_666).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_666, 0o666);
    drop(listener_666);

    // 2. Explicit current primary group + 0660 mode succeeds without root.
    let current_gid = unsafe { libc::getegid() };
    let grp_ptr = unsafe { libc::getgrgid(current_gid) };
    #[cfg(target_os = "macos")]
    assert!(
        !grp_ptr.is_null(),
        "macOS socket-group fixture needs a named primary group"
    );
    if !grp_ptr.is_null() {
        let grp_name = unsafe { CStr::from_ptr((*grp_ptr).gr_name) }
            .to_string_lossy()
            .into_owned();
        let sock_660 = sock_dir.join("mode660.sock");
        let listener_660 =
            bind_unix_listener_with_options(&sock_660, 0o660, None, Some(&grp_name)).unwrap();
        let metadata = fs::metadata(&sock_660).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o660);
        assert_eq!(metadata.gid(), current_gid);
        drop(listener_660);
    }

    // 3. Unknown Unix group fails closed and does not leave a stale socket.
    let sock_bad_grp = sock_dir.join("badgrp.sock");
    assert!(matches!(
        bind_unix_listener_with_options(
            &sock_bad_grp,
            0o660,
            None,
            Some("claude-guard-nonexistent-group-99999"),
        ),
        Err(ServiceError::SecurityBoundary { .. })
    ));
    assert!(!sock_bad_grp.exists());

    // 4. Invalid modes (execute/SUID/0000) fail closed.
    for bad_mode in [0o777, 0o4666, 0o000, 0o066] {
        assert!(
            matches!(
                bind_unix_listener_with_options(
                    &sock_dir.join("badmode.sock"),
                    bad_mode,
                    None,
                    None
                ),
                Err(ServiceError::InvalidParams(_))
            ),
            "expected InvalidParams for socket mode {bad_mode:04o}"
        );
    }
}

/// F-4: Peer UID mismatch and pre-RPC handshake mismatch are rejected over real Unix socket
/// even when the peer executable path matches the allowlist.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f4_peer_uid_mismatch_and_handshake_token_rejected_over_unix_socket() {
    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let current_exe = std::env::current_exe().unwrap();
    let current_euid = unsafe { libc::geteuid() };

    // 1. Authorized exe, but mismatched allowed_uids -> MUST reject with UNAUTHORIZED_PEER (-32001).
    {
        let mut cfg = build_test_service_config(&dir, vk, vec![current_exe.clone()]);
        cfg.peer_auth.allowed_uids = Some(vec![current_euid.wrapping_add(1)]);
        let sock = PathBuf::from(&cfg.ipc.endpoint);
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
        let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

        let resp = send_unix_rpc(
            &sock,
            &RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap();
        assert_eq!(
            resp.error().unwrap().code,
            error_codes::UNAUTHORIZED_PEER,
            "mismatched peer UID must be rejected even when exe matches"
        );

        let _ = tx.send(true);
        let _ = srv.await;
        let _ = fs::remove_file(&sock);
    }

    // 2. Authorized exe + matching UID + handshake_token configured:
    //    missing/wrong token rejected, matching token accepted.
    {
        let mut cfg = build_test_service_config(&dir, vk, vec![current_exe]);
        cfg.peer_auth.allowed_uids = Some(vec![current_euid]);
        cfg.peer_auth.handshake_token = Some(Zeroizing::new("synthetic-session-hs-token".into()));
        let sock = PathBuf::from(&cfg.ipc.endpoint);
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
        let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

        // Missing handshake -> rejected.
        let no_hs = send_unix_rpc(
            &sock,
            &RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap();
        assert_eq!(no_hs.error().unwrap().code, error_codes::UNAUTHORIZED_PEER);

        // Wrong handshake token -> client rejects server_proof BEFORE sending client proof or RPC (N-01/N-03)!
        let wrong_hs = send_unix_rpc_with_handshake(
            &sock,
            Some("wrong-token"),
            &RpcRequest::new(RpcId::Number(2), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(wrong_hs, ServiceError::UnauthorizedPeer(ref m) if m.contains("server_proof")),
            "client must reject server_proof mismatch under mutual v2 auth, got {wrong_hs:?}"
        );

        // Valid handshake token -> succeeds.
        let ok_hs = send_unix_rpc_with_handshake(
            &sock,
            Some("synthetic-session-hs-token"),
            &RpcRequest::new(RpcId::Number(3), methods::SERVICE_STATUS, None),
        )
        .await
        .unwrap();
        assert!(
            ok_hs.is_success(),
            "valid handshake should succeed: {ok_hs:?}"
        );

        let _ = tx.send(true);
        let _ = srv.await;
    }
}

/// F-5 + F-10: Real `claude-guard-service` binary rejects invalid/basepoint verifying key fail-closed,
/// and handles `SIGTERM` with clean shutdown (removing Unix socket and exiting code 0).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f5_and_f10_binary_sigterm_graceful_shutdown_and_invalid_key_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let bin = env!("CARGO_BIN_EXE_claude-guard-service");
    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);

    // 1. F-10: Invalid verifying key & canonical Ed25519 basepoint MUST fail startup non-zero.
    let basepoint_b64 = BASE64.encode([
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ]);
    for bad_vk in ["not-a-key!!!", basepoint_b64.as_str()] {
        let out = std::process::Command::new(bin)
            .args([
                "--endpoint",
                &cfg.ipc.endpoint,
                "--mihomo-bin",
                cfg.mihomo_bin.to_str().unwrap(),
                "--mihomo-sha256",
                &cfg.integrity.mihomo_sha256,
                "--data-dir",
                cfg.data_dir.to_str().unwrap(),
                "--geoip-sha256",
                &cfg.integrity.geoip_metadb_sha256,
                "--runtime-yaml",
                cfg.runtime_yaml_path.to_str().unwrap(),
                "--teamkey-path",
                cfg.teamkey_path.to_str().unwrap(),
                "--verifying-key-b64",
                bad_vk,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "daemon must fail closed on invalid/basepoint verifying key `{bad_vk}`"
        );
    }

    // 1b. P1-E: Omitting `--geosite-sha256` in production mode MUST fail closed at CLI startup!
    let vk_b64 = BASE64.encode(vk.to_bytes());
    let missing_geosite_out = std::process::Command::new(bin)
        .args([
            "--endpoint",
            &cfg.ipc.endpoint,
            "--mihomo-bin",
            cfg.mihomo_bin.to_str().unwrap(),
            "--mihomo-sha256",
            &cfg.integrity.mihomo_sha256,
            "--data-dir",
            cfg.data_dir.to_str().unwrap(),
            "--geoip-sha256",
            &cfg.integrity.geoip_metadb_sha256,
            "--runtime-yaml",
            cfg.runtime_yaml_path.to_str().unwrap(),
            "--teamkey-path",
            cfg.teamkey_path.to_str().unwrap(),
            "--verifying-key-b64",
            &vk_b64,
        ])
        .output()
        .unwrap();
    assert!(
        !missing_geosite_out.status.success(),
        "production daemon must fail closed when --geosite-sha256 is omitted"
    );

    // 2. F-5: Launch real daemon binary with all production asset pins, verify IPC works over 0666
    //    default socket, then send SIGTERM and assert exit 0 + socket cleanup.
    let sock_path = PathBuf::from(&cfg.ipc.endpoint);
    let geosite_sha = cfg.integrity.geosite_dat_sha256.as_deref().unwrap();
    let mut child = tokio::process::Command::new(bin)
        .args([
            "--endpoint",
            &cfg.ipc.endpoint,
            "--mihomo-bin",
            cfg.mihomo_bin.to_str().unwrap(),
            "--mihomo-sha256",
            &cfg.integrity.mihomo_sha256,
            "--data-dir",
            cfg.data_dir.to_str().unwrap(),
            "--geoip-sha256",
            &cfg.integrity.geoip_metadb_sha256,
            "--geosite-sha256",
            geosite_sha,
            "--runtime-yaml",
            cfg.runtime_yaml_path.to_str().unwrap(),
            "--teamkey-path",
            cfg.teamkey_path.to_str().unwrap(),
            "--verifying-key-b64",
            &vk_b64,
            "--allow-peer-exe",
            std::env::current_exe().unwrap().to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    // Wait up to 3s for daemon to bind the Unix socket.
    for _ in 0..60 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock_path.exists(), "daemon did not create Unix socket");
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        sock_mode, 0o666,
        "default daemon socket mode should be 0666"
    );

    // R-02: Production daemon auto-generates a 0600 session handshake token inside the protected
    // service state directory (`teamkey_path.parent()`) and enforces challenge-response HMAC-SHA256.
    let hs_token_path = cfg
        .teamkey_path
        .parent()
        .unwrap()
        .join("ipc-handshake.token");
    assert!(
        hs_token_path.exists(),
        "daemon must create protected ipc-handshake.token"
    );
    let hs_mode = fs::metadata(&hs_token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(hs_mode, 0o600, "handshake token file must be 0600");
    let hs_token = fs::read_to_string(&hs_token_path).unwrap();

    // Missing handshake -> rejected fail-closed with UNAUTHORIZED_PEER!
    let unauth_resp = send_unix_rpc(
        &sock_path,
        &RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    assert_eq!(
        unauth_resp.error().unwrap().code,
        error_codes::UNAUTHORIZED_PEER,
        "production daemon must fail closed when client omits challenge-response handshake"
    );

    // Valid challenge-response HMAC-SHA256 handshake -> succeeds!
    let status_resp = send_unix_rpc_with_handshake(
        &sock_path,
        Some(hs_token.trim()),
        &RpcRequest::new(RpcId::Number(2), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    assert!(
        status_resp.is_success(),
        "valid HMAC handshake should succeed: {status_resp:?}"
    );

    let daemon_pid = child.id().expect("daemon PID must exist");
    #[cfg(target_os = "macos")]
    {
        // Exercise the real listener, OS sampler and start handler using an empty,
        // isolated credential store. Neither possible outcome can start a tunnel.
        let start = RpcRequest::with_typed_params(
            RpcId::Number(31),
            methods::TUNNEL_START,
            &TunnelStartParams {
                personal_yaml_opt: None,
            },
        )
        .unwrap();
        let reply = send_unix_rpc_with_handshake(&sock_path, Some(hs_token.trim()), &start)
            .await
            .unwrap();
        assert_eq!(reply.id(), Some(&start.id));
        let error = reply.error().expect("empty store cannot start a tunnel");
        let basis = match error.code {
            error_codes::FLCLASH_REFUSED => {
                let data = error.data.as_ref().unwrap();
                assert_eq!(data["reasons"], serde_json::json!(["MODE_UNKNOWN"]));
                assert_eq!(
                    error.message,
                    "无法确认 FlClash 当前生效模式，请确认设置已应用后重试。"
                );
                data["unknown_basis"].as_str().unwrap()
            }
            error_codes::INVALID_TEAMKEY => "ORIGINAL_TEAMKEY_CHECK",
            code => panic!("unexpected start result {code}"),
        };
        println!("entry=daemon-unix-v2 daemon_pid={daemon_pid} client_pid={} method=tunnel.start rpc_id=31 basis={basis}", std::process::id());
    }
    let rc = unsafe { libc::kill(daemon_pid as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "failed sending SIGTERM to daemon");

    let exit_status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("daemon did not exit promptly on SIGTERM")
        .unwrap();
    assert!(
        exit_status.success(),
        "daemon should exit cleanly (0) on SIGTERM, got {exit_status:?}"
    );
    assert!(
        !sock_path.exists(),
        "daemon must remove Unix socket on clean SIGTERM shutdown"
    );

    // 3. F-5: Verify full graceful shutdown sequence tears down a running managed `mihomo` child
    //    (IPC stop -> tunnel_stop -> mihomo PID actually terminated).
    let (sk2, vk2) = generate_keypair().unwrap();
    let tk2 = sample_teamkey();
    let sealed2 =
        seal_teamkey_to_json_with_policy(&tk2, &sk2, ValidationPolicy::allow_documentation())
            .unwrap();
    let dir2 = TempDir::new().unwrap();
    let cfg2 = build_test_service_config(&dir2, vk2, vec![std::env::current_exe().unwrap()]);
    let sock2 = PathBuf::from(&cfg2.ipc.endpoint);
    let svc2 = Arc::new(
        GuardService::with_hooks(
            cfg2,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps::clean()),
        )
        .unwrap(),
    );
    let listener2 = bind_unix_listener(&sock2, 0o600).unwrap();
    let (tx2, rx2) = watch::channel(false);
    let srv2 = tokio::spawn(serve_unix_listener(listener2, Arc::clone(&svc2), rx2));

    svc2.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed2.as_bytes()),
    })
    .await
    .unwrap();
    let start2 = svc2
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(start2.state, ServiceState::Ready);
    let mihomo_pid = svc2
        .service_status()
        .await
        .mihomo_pid
        .expect("mihomo PID must be active");
    assert_eq!(
        unsafe { libc::kill(mihomo_pid as libc::pid_t, 0) },
        0,
        "managed mock mihomo should be alive before shutdown"
    );

    // Execute the exact shutdown sequence from main.rs: stop IPC server, then stop tunnel.
    let _ = tx2.send(true);
    let _ = srv2.await;
    svc2.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();

    // Confirm managed mihomo child exited cleanly (not left orphaned).
    assert_ne!(
        unsafe { libc::kill(mihomo_pid as libc::pid_t, 0) },
        0,
        "managed mock mihomo PID {mihomo_pid} must be terminated on graceful shutdown"
    );
}

/// F-6: Stale slow patrol probe from session 1 returning AFTER session 2 starts MUST NOT
/// pollute session 2's state (neither flipping READY -> ALERT nor flipping ALERT -> READY).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f6_stale_patrol_probe_cannot_pollute_restarted_session_state() {
    struct ControllableProbeRunner {
        call_index: AtomicUsize,
        stale_started: Arc<tokio::sync::Notify>,
        release_stale: Arc<tokio::sync::Notify>,
        stale_outcome: ProbeRoundOutcome,
        session2_initial_outcome: ProbeRoundOutcome,
        expected_ip: Ipv4Addr,
    }

    impl ExitProbeRunner for ControllableProbeRunner {
        fn run_round<'a>(
            &'a self,
            _probe_urls: &'a [String],
            _expected_exit_ip: Ipv4Addr,
        ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
            let idx = self.call_index.fetch_add(1, Ordering::SeqCst);
            let expected = self.expected_ip;
            let stale_started = Arc::clone(&self.stale_started);
            let release_stale = Arc::clone(&self.release_stale);
            let stale_outcome = self.stale_outcome.clone();
            let s2_init = self.session2_initial_outcome.clone();
            Box::pin(async move {
                match idx {
                    // Call 0: Session 1 initial verify -> Matched (READY)
                    0 => ProbeRoundOutcome::Matched {
                        observed_ip: expected,
                        host: "probe-primary.example.test".into(),
                        attempts: Vec::new(),
                    },
                    // Call 1: Session 1 slow patrol (blocks until Session 2 starts!)
                    1 => {
                        stale_started.notify_one();
                        release_stale.notified().await;
                        stale_outcome
                    }
                    // Call 2: Session 2 initial verify
                    2 => s2_init,
                    // Subsequent calls: keep matching
                    _ => ProbeRoundOutcome::Matched {
                        observed_ip: expected,
                        host: "probe-primary.example.test".into(),
                        attempts: Vec::new(),
                    },
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    // Case A: Stale Session 1 returns Matched while Session 2 failed initial verify (ALERT).
    // Session 2 MUST stay ALERT (fail-closed) and NEVER flip to READY!
    let stale_started = Arc::new(tokio::sync::Notify::new());
    let release_stale = Arc::new(tokio::sync::Notify::new());
    let runner = Arc::new(ControllableProbeRunner {
        call_index: AtomicUsize::new(0),
        stale_started: Arc::clone(&stale_started),
        release_stale: Arc::clone(&release_stale),
        stale_outcome: ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        session2_initial_outcome: ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.99".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        expected_ip: expected,
    });

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.probe.patrol_interval = Duration::from_secs(60);

    let svc =
        Arc::new(GuardService::with_hooks(cfg, runner, Arc::new(MockEnvOps::clean())).unwrap());
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
    })
    .await
    .unwrap();

    // Start Session 1 -> READY.
    let s1 = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(s1.state, ServiceState::Ready);

    // Kick off Session 1 patrol concurrently (blocks in-flight at Call 1).
    let svc_patrol = Arc::clone(&svc);
    let stale_patrol_task = tokio::spawn(async move { svc_patrol.run_probe_patrol_once().await });
    stale_started.notified().await;

    // Restart into Session 2 while Session 1's probe is still in-flight; Session 2 fails initial verify -> ALERT.
    let s2 = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(s2.state, ServiceState::Alert);

    // Release Session 1's stale Matched probe.
    release_stale.notify_one();
    let stale_res = stale_patrol_task.await.unwrap();
    assert!(
        stale_res.is_err(),
        "stale patrol from previous generation must be discarded, got {stale_res:?}"
    );

    // Session 2 MUST remain ALERT (never polluted by stale Session 1 Matched result).
    assert_eq!(svc.service_status().await.state, ServiceState::Alert);

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();

    // Case B: Background patrol task (spawn_patrol_task) in-flight slow probe returning IpMismatch
    // after Session 2 restarts in READY MUST NOT pollute Session 2 into ALERT!
    let bg_started = Arc::new(tokio::sync::Notify::new());
    let bg_release = Arc::new(tokio::sync::Notify::new());
    let bg_runner = Arc::new(ControllableProbeRunner {
        call_index: AtomicUsize::new(0),
        stale_started: Arc::clone(&bg_started),
        release_stale: Arc::clone(&bg_release),
        stale_outcome: ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.77".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        session2_initial_outcome: ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        expected_ip: expected,
    });

    let dir_bg = TempDir::new().unwrap();
    let mut cfg_bg = build_test_service_config(&dir_bg, vk, vec![std::env::current_exe().unwrap()]);
    // Fast background patrol interval so Call 1 fires automatically inside spawn_patrol_task.
    cfg_bg.probe.patrol_interval = Duration::from_millis(250);

    let svc_bg =
        GuardService::with_hooks(cfg_bg, bg_runner, Arc::new(MockEnvOps::clean())).unwrap();
    svc_bg
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
        })
        .await
        .unwrap();

    let s1_bg = svc_bg
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(s1_bg.state, ServiceState::Ready);

    // Wait for background patrol task of Session 1 to enter `run_round` (Call 1).
    tokio::time::timeout(Duration::from_secs(2), bg_started.notified())
        .await
        .expect("background patrol task should start its probe round");

    // Restart into Session 2 while Session 1's background patrol is blocked in-flight.
    let s2_bg = svc_bg
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(s2_bg.state, ServiceState::Ready);

    // Release Session 1's stale IpMismatch outcome and wait briefly.
    bg_release.notify_one();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let st_bg = svc_bg.service_status().await;
    assert_eq!(
        st_bg.state,
        ServiceState::Ready,
        "stale background patrol IpMismatch must not pollute Session 2"
    );
    assert_eq!(st_bg.last_error, None);

    svc_bg
        .tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// F-7: Hot-reload snapshot read failure aborts immediately, and rollback write failure
/// exits READY into ALERT without swallowing errors.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f7_hot_reload_snapshot_failure_and_rollback_failure_fault_injection() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);

    // 1. Delete runtime.yaml so snapshot read fails -> subscription.apply MUST fail before writing/reloading.
    let saved_runtime = fs::read(&runtime_yaml_path).unwrap();
    fs::remove_file(&runtime_yaml_path).unwrap();
    let snap_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(snap_err, ServiceError::Io { .. }),
        "missing runtime.yaml snapshot must fail with Io error, got {snap_err:?}"
    );
    assert!(
        !runtime_yaml_path.exists(),
        "failed snapshot must abort before touching runtime.yaml"
    );
    assert_eq!(
        svc.service_status().await.state,
        ServiceState::Alert,
        "R-04: missing snapshot during hot-reload must lock service into Alert"
    );

    // Reset the R-04 config-desync fault lock cleanly via tunnel.stop + tunnel.start before Part 2.
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    let restarted = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(restarted.state, ServiceState::Ready);
    let _ = saved_runtime;

    // 2. TriggerRollbackFailure: mock mihomo turns runtime.yaml into a symlink and returns HTTP 500.
    //    Rollback write MUST fail visibly, stop mihomo (R-04), and transition service from READY -> ALERT!
    let rollback_fail_yaml = r#"
proxies:
  - name: "TriggerRollbackFailure"
    type: ss
    server: 198.51.100.24
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-pass-rollback
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - TriggerRollbackFailure
rules:
  - MATCH,Daily
"#;
    let rb_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: rollback_fail_yaml.into(),
        })
        .await
        .unwrap_err();
    assert!(
        rb_err.to_string().contains("rollback"),
        "rollback failure must surface explicitly, got {rb_err}"
    );
    let status = svc.service_status().await;
    assert_eq!(
        status.state,
        ServiceState::Alert,
        "rollback failure must exit READY into ALERT"
    );
    assert_eq!(
        status.mihomo_pid, None,
        "R-04: unrecoverable rollback failure must stop mihomo rather than leave desynced process running"
    );
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("回滚") && !e.contains("synthetic-pass-rollback")),
        "last_error should explain rollback failure without leaking secrets: {:?}",
        status.last_error
    );

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// F-8: Shell profile inspection works from resolved user home directory without relying on `HOME`.
#[test]
fn f8_shell_profile_resolution_independent_of_home_env() {
    let dir = TempDir::new().unwrap();
    let fake_user_home = dir.path().join("alice_home");
    fs::create_dir_all(&fake_user_home).unwrap();

    let profiles = shell_profile_paths_for_home(&fake_user_home);
    assert!(!profiles.is_empty());

    let first_profile = &profiles[0];
    if let Some(parent) = first_profile.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(
        first_profile,
        "claude() { HTTP_PROXY=http://127.0.0.1:17890 command claude \"$@\"; }\n",
    )
    .unwrap();

    let finding = inspect_shell_profile_for_legacy_rollout(first_profile, 17890)
        .expect("must detect legacy wrapper in resolved home");
    assert_eq!(finding.kind, "legacy_shell_wrapper");

    // Current user's passwd-resolved default profile paths are non-empty and absolute.
    let resolved = resolve_default_shell_profile_paths();
    assert!(!resolved.is_empty());
    assert!(resolved.iter().all(|p| p.is_absolute()));
}

/// F-11: Importing a new `.teamkey` while tunnel is active is rejected; allowed after `tunnel.stop`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f11_teamkey_import_rejected_while_tunnel_active_and_allowed_after_stop() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk1 = sample_teamkey();
    let mut tk2 = sample_teamkey();
    tk2.member_name = "member-step3-rotated".into();

    let sealed1 =
        seal_teamkey_to_json_with_policy(&tk1, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let sealed2 =
        seal_teamkey_to_json_with_policy(&tk2, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let teamkey_path = cfg.teamkey_path.clone();
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed1.as_bytes()),
    })
    .await
    .unwrap();
    let disk_before = fs::read(&teamkey_path).unwrap();

    svc.tunnel_start(TunnelStartParams {
        personal_yaml_opt: None,
    })
    .await
    .unwrap();
    assert_eq!(svc.service_status().await.state, ServiceState::Ready);

    // Attempt hot-swap while READY -> MUST reject and leave state + disk untouched!
    let err = svc
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed2.as_bytes()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_rpc_error().code, error_codes::CONFLICT_DETECTED);
    assert_eq!(
        svc.service_status().await.active_member.as_deref(),
        Some("member-step3-test")
    );
    assert_eq!(fs::read(&teamkey_path).unwrap(), disk_before);

    // Stop tunnel -> import now succeeds!
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    let res2 = svc
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed2.as_bytes()),
        })
        .await
        .unwrap();
    assert!(res2.ok);
    assert_eq!(res2.member_name, "member-step3-rotated");
    assert_eq!(
        svc.service_status().await.active_member.as_deref(),
        Some("member-step3-rotated")
    );
}

/// F-12: `subscription.apply` while tunnel is STOPPED still executes `mihomo -t` validation.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f12_subscription_apply_while_stopped_runs_mihomo_validation() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // Failing `mihomo -t` payload while STOPPED must fail immediately.
    let bad_yaml = r#"
proxies:
  - name: "MOCK_FAIL_VALIDATE"
    type: ss
    server: 198.51.100.25
    port: 8388
    cipher: aes-256-gcm
    password: pass
rules:
  - MATCH,DIRECT
"#;
    let err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: bad_yaml.into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::ConfigCompile(_)));

    // Valid payload while STOPPED validates and reports informational warning.
    let ok = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n  - MATCH,DIRECT\n"
                .into(),
        })
        .await
        .unwrap();
    assert!(ok.ok);
    assert!(ok.warnings.iter().any(|w| w.contains("未运行")));
}

#[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
#[tokio::test]
async fn flclash_rpc_refusal_keeps_state_file_and_observe_only_status_intact() {
    use guard_service::flclash::Evidence;
    let observed = |tun| Evidence::Effective {
        source: "fixture".into(),
        applied_generation: "1".into(),
        tun: Some(tun),
    };
    for (reading, expected) in [
        (Evidence::Unknown, "MODE_OR_IDENTITY_UNVERIFIED"),
        (observed(true), "TUN_ON_DNS_UNATTRIBUTED"),
    ] {
        let dir = TempDir::new().unwrap();
        let (sk, vk) = generate_keypair().unwrap();
        let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let token = "ephemeral-test-only";
        cfg.peer_auth.handshake_token = Some(Zeroizing::new(token.into()));
        let sock = PathBuf::from(&cfg.ipc.endpoint);
        let state_file = cfg.data_dir.join("mihomo.state.json");
        let svc = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps {
                flclash_reading: Some(reading),
                ..MockEnvOps::clean()
            }),
        )
        .unwrap();
        // Baseline starts after daemon construction and before the real RPC dispatch.
        let sealed = seal_teamkey_to_json_with_policy(
            &sample_teamkey(),
            &sk,
            ValidationPolicy::allow_documentation(),
        )
        .unwrap();
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        fs::write(&state_file, b"previous generation").unwrap();
        let status = svc.service_status().await;
        let req = RpcRequest::with_typed_params(
            RpcId::Number(1),
            methods::TUNNEL_START,
            &TunnelStartParams {
                personal_yaml_opt: None,
            },
        )
        .unwrap();
        let listener = bind_unix_listener(&sock, 0o600).unwrap();
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve_unix_listener(listener, Arc::new(svc), rx));
        let reply = send_unix_rpc_with_handshake(&sock, Some(token), &req)
            .await
            .unwrap();
        let err = reply.error().unwrap();
        assert_eq!(err.code, error_codes::FLCLASH_REFUSED);
        assert_eq!(
            err.data.as_ref().unwrap()["reasons"],
            serde_json::json!(["MODE_UNKNOWN"])
        );
        assert_eq!(err.data.as_ref().unwrap()["unknown_basis"], expected);
        assert_eq!(
            err.message,
            "无法确认 FlClash 当前生效模式，请确认设置已应用后重试。"
        );
        println!("fixture=unix-rpc root=direct id=1 code=MODE_UNKNOWN basis={expected} state_file_unchanged={}", fs::read(&state_file).unwrap() == b"previous generation");
        for (request_id, method) in [(2, methods::SERVICE_STATUS), (3, methods::ENV_INSPECT)] {
            let request = RpcRequest::with_typed_params(
                RpcId::Number(request_id),
                method,
                &serde_json::json!({"observe_only":true}),
            )
            .unwrap();
            let response = send_unix_rpc_with_handshake(&sock, Some(token), &request)
                .await
                .unwrap();
            assert!(response.error().is_none());
            if method == methods::SERVICE_STATUS {
                assert_eq!(
                    response.result().unwrap(),
                    &serde_json::to_value(&status).unwrap()
                );
            }
        }
        assert_eq!(fs::read(&state_file).unwrap(), b"previous generation");
        shutdown.send(true).unwrap();
        server.await.unwrap();
    }
}

#[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
#[tokio::test]
async fn flclash_absent_or_all_tun_off_reaches_original_teamkey_check() {
    for reading in [
        None,
        Some(guard_service::flclash::Evidence::Effective {
            source: "fixture".into(),
            applied_generation: "1".into(),
            tun: Some(false),
        }),
    ] {
        let dir = TempDir::new().unwrap();
        let (_, vk) = generate_keypair().unwrap();
        let env = Arc::new(MockEnvOps {
            flclash_reading: reading,
            ..MockEnvOps::clean()
        });
        let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let token = "test-only-handshake";
        cfg.peer_auth.handshake_token = Some(Zeroizing::new(token.into()));
        let sock = PathBuf::from(&cfg.ipc.endpoint);
        let svc = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            env.clone(),
        )
        .unwrap();
        let req = RpcRequest::with_typed_params(
            RpcId::Number(10),
            methods::TUNNEL_START,
            &TunnelStartParams {
                personal_yaml_opt: None,
            },
        )
        .unwrap();
        let listener = bind_unix_listener(&sock, 0o600).unwrap();
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve_unix_listener(listener, Arc::new(svc), rx));
        let reply = send_unix_rpc_with_handshake(&sock, Some(token), &req)
            .await
            .unwrap();
        assert_eq!(reply.error().unwrap().code, error_codes::INVALID_TEAMKEY);
        assert_eq!(env.flclash_samples.load(Ordering::SeqCst), 2);
        shutdown.send(true).unwrap();
        server.await.unwrap();
    }
}

#[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
#[test]
fn flclash_queued_blocking_sample_expires_without_running() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TempDir::new().unwrap();
        let (_, vk) = generate_keypair().unwrap();
        let env = Arc::new(MockEnvOps::clean());
        let svc = GuardService::with_hooks(
            build_test_service_config(&dir, vk, vec![]),
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            env.clone(),
        )
        .unwrap();
        let (release, wait) = std::sync::mpsc::channel();
        let (entered, ready) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(8)).unwrap();
        });
        ready.await.unwrap();
        let params = TunnelStartParams {
            personal_yaml_opt: None,
        };
        let error = tokio::time::timeout(Duration::from_secs(5), svc.tunnel_start(params.clone()))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.to_rpc_error().data.unwrap()["unknown_basis"],
            "MODE_OR_IDENTITY_UNVERIFIED"
        );
        release.send(()).unwrap();
        worker.await.unwrap();
        assert!(matches!(
            svc.tunnel_start(params).await,
            Err(ServiceError::NoActiveTeamKey)
        ));
        assert_eq!(env.flclash_samples.load(Ordering::SeqCst), 2);
    });
}

#[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
#[tokio::test]
async fn flclash_deadline_and_stop_release_locks_before_late_second_sample() {
    for cancel in [false, true] {
        let dir = TempDir::new().unwrap();
        let (_, vk) = generate_keypair().unwrap();
        let (release, wait) = std::sync::mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        let entered = Arc::new(tokio::sync::Notify::new());
        let signal = entered.clone();
        let (finished, completion) = std::sync::mpsc::channel();
        let env = MockEnvOps {
            flclash_override: Some(Box::new(move |index, sample| {
                if index < 2 {
                    sample.instances.insert(
                        guard_service::flclash::Instance {
                            pid: 42,
                            started: (1, 1),
                            uid: 501,
                            image: "/fixture/FlClashCore".into(),
                            signing_id: Some("fixture".into()),
                        },
                        guard_service::flclash::Evidence::Effective {
                            source: "fixture".into(),
                            applied_generation: "same".into(),
                            tun: Some(true),
                        },
                    );
                }
                if index == 1 {
                    signal.notify_one();
                    wait.lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap();
                    finished.send(()).unwrap();
                }
            })),
            ..MockEnvOps::clean()
        };
        let svc = Arc::new(
            GuardService::with_hooks(
                build_test_service_config(&dir, vk, vec![]),
                Arc::new(ScriptedProbeRunner::always_match(
                    "198.51.100.95".parse().unwrap(),
                )),
                Arc::new(env),
            )
            .unwrap(),
        );
        let start = svc.clone();
        let pending = tokio::spawn(async move {
            start
                .tunnel_start(TunnelStartParams {
                    personal_yaml_opt: None,
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        if cancel {
            tokio::time::timeout(
                Duration::from_secs(1),
                svc.tunnel_stop(TunnelStopParams { force: false }),
            )
            .await
            .unwrap()
            .unwrap();
        }
        let err = tokio::time::timeout(Duration::from_secs(4), pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        if cancel {
            assert!(matches!(err, ServiceError::ConflictDetected(_)));
        } else {
            assert_eq!(
                err.to_rpc_error().data.unwrap()["unknown_basis"],
                "MODE_OR_IDENTITY_UNVERIFIED"
            );
        }
        // The previous read remains blocked; the next action must acquire both locks.
        let next = tokio::time::timeout(
            Duration::from_secs(1),
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(next, Err(ServiceError::NoActiveTeamKey)));
        release.send(()).unwrap();
        completion.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(svc.service_status().await.state, ServiceState::Stopped);
    }
}

#[cfg(all(target_os = "macos", not(feature = "release-trust-root")))]
#[tokio::test]
async fn flclash_owned_child_restarts_without_excluding_a_second_background_core() {
    use std::net::TcpListener as StdTcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};

    use guard_service::flclash::{live_identity, system_sample_for_process_tree, Evidence};

    struct ChildGuard(Vec<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct ProductionTreeEnvOps {
        samples: AtomicUsize,
        last_complete: AtomicBool,
        observed_pids: StdMutex<Vec<Vec<u32>>>,
    }

    impl ProductionTreeEnvOps {
        fn new() -> Self {
            Self {
                samples: AtomicUsize::new(0),
                last_complete: AtomicBool::new(false),
                observed_pids: StdMutex::new(Vec::new()),
            }
        }
    }

    impl EnvOperations for ProductionTreeEnvOps {
        fn flclash_sample(&self, deadline: std::time::Instant) -> guard_service::flclash::Sample {
            self.samples.fetch_add(1, Ordering::SeqCst);
            let sample = system_sample_for_process_tree(std::process::id(), &[], deadline);
            self.last_complete.store(sample.complete, Ordering::SeqCst);
            let pids: Vec<u32> = sample
                .instances
                .iter()
                .filter_map(|(inst, ev)| (*ev == Evidence::Unknown).then_some(inst.pid))
                .collect();
            self.observed_pids.lock().unwrap().push(pids);
            sample
        }

        fn inspect(
            &self,
            _managed_mihomo_pid: Option<u32>,
            _legacy_port: u16,
            _shell_profiles: &[PathBuf],
        ) -> EnvInspectResult {
            EnvInspectResult {
                system_proxy_enabled: false,
                system_proxy_state: DetectionState::Disabled,
                conflict_detection_state: DetectionState::Disabled,
                conflict_processes: Vec::new(),
                tun_interfaces: vec!["utun9".into()],
                legacy_rollout_findings: Vec::new(),
            }
        }

        fn detect_conflicts(
            &self,
            _managed_mihomo_pid: Option<u32>,
        ) -> Result<Vec<ConflictProcess>, ServiceError> {
            Ok(Vec::new())
        }

        fn disable_system_proxy(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn stop_legacy_singbox(&self, _legacy_port: u16) -> Result<Vec<u32>, ServiceError> {
            Ok(Vec::new())
        }
    }

    fn compile_c(dir: &Path, name: &str, src: &str) -> PathBuf {
        let c_path = dir.join(format!("{name}.c"));
        let out_path = dir.join(name);
        fs::write(&c_path, src).unwrap();
        let status = Command::new("cc")
            .args(["-O2", "-Wall", "-Wextra"])
            .arg(&c_path)
            .arg("-o")
            .arg(&out_path)
            .status()
            .expect("failed invoking macOS C compiler");
        assert!(status.success(), "cc failed compiling {name}");
        fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755)).unwrap();
        out_path
    }

    const NATIVE_MIHOMO_C: &str = r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;
static void on_term(int sig) { (void)sig; running = 0; }

static void trim_value(char *s) {
    char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '"' || *p == '\'') p++;
    size_t n = strlen(p);
    while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == '\n' || p[n - 1] == ' '
                     || p[n - 1] == '\t' || p[n - 1] == '"' || p[n - 1] == '\'')) {
        p[--n] = '\0';
    }
    memmove(s, p, n + 1);
}

static int has_bearer_auth(const char *req, const char *secret) {
    if (secret[0] == '\0') return 1;
    char expected[320];
    snprintf(expected, sizeof(expected), "authorization: Bearer %s", secret);
    size_t exp_len = strlen(expected);
    const char *line = req;
    while (line && *line) {
        const char *eol = strstr(line, "\r\n");
        size_t len = eol ? (size_t)(eol - line) : strlen(line);
        if (len == exp_len && strncasecmp(line, expected, exp_len) == 0) return 1;
        if (!eol) break;
        line = eol + 2;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *cfg_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0) return 0;
        if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) cfg_path = argv[++i];
    }
    if (!cfg_path) return 2;

    FILE *f = fopen(cfg_path, "r");
    if (!f) return 3;
    int port = 0;
    char secret[256] = {0};
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "external-controller:", 20) == 0) {
            char val[256];
            strncpy(val, line + 20, sizeof(val) - 1);
            val[sizeof(val) - 1] = '\0';
            trim_value(val);
            char *colon = strrchr(val, ':');
            if (colon) port = atoi(colon + 1);
        } else if (strncmp(line, "secret:", 7) == 0) {
            strncpy(secret, line + 7, sizeof(secret) - 1);
            secret[sizeof(secret) - 1] = '\0';
            trim_value(secret);
        }
    }
    fclose(f);
    if (port <= 0 || port > 65535) return 4;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 5;
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 6;
    if (listen(srv, 16) != 0) return 7;

    struct sigaction sa = {0};
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    char ready_path[1024];
    snprintf(ready_path, sizeof(ready_path), "%s.ready", cfg_path);
    FILE *rf = fopen(ready_path, "w");
    if (rf) { fputs("ready\n", rf); fclose(rf); }

    char unhealthy_path[1024];
    snprintf(unhealthy_path, sizeof(unhealthy_path), "%s.unhealthy", cfg_path);
    char hits_path[1024];
    snprintf(hits_path, sizeof(hits_path), "%s.version_hits.%d", cfg_path, (int)getpid());

    while (running) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (!running) break;
            continue;
        }
        char req[4096];
        size_t total = 0;
        while (total + 1 < sizeof(req)) {
            ssize_t n = read(cli, req + total, sizeof(req) - 1 - total);
            if (n <= 0) break;
            total += (size_t)n;
            req[total] = '\0';
            if (strstr(req, "\r\n\r\n") != NULL) break;
        }
        if (total > 0) {
            const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            if (!has_bearer_auth(req, secret)) {
                resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strncmp(req, "GET /version ", 13) == 0) {
                if (access(unhealthy_path, F_OK) == 0) {
                    resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else {
                    FILE *hf = fopen(hits_path, "a");
                    if (hf) { fputs("version\n", hf); fclose(hf); }
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"version\":\"v1.19.32\"}";
                }
            } else if (strncmp(req, "GET /configs ", 13) == 0 || strncmp(req, "GET /proxies ", 13) == 0) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            } else if (strncmp(req, "DELETE /connections", 19) == 0 || strncmp(req, "PUT /configs", 12) == 0) {
                resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            (void)write(cli, resp, strlen(resp));
        }
        close(cli);
    }
    close(srv);
    return 0;
}
"#;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let token = "owned-native-mihomo-rpc-token";
    cfg.peer_auth.handshake_token = Some(Zeroizing::new(token.into()));

    // Replace the mock python script with a real native Mach-O executable literally named `mihomo`.
    let bin_dir = cfg.mihomo_bin.parent().unwrap().to_path_buf();
    let native_mihomo = compile_c(&bin_dir, "mihomo", NATIVE_MIHOMO_C);
    cfg.mihomo_bin = native_mihomo.clone();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&native_mihomo, "mihomo").unwrap();
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let sock_path = PathBuf::from(&cfg.ipc.endpoint);

    let unrelated_bin = compile_c(
        dir.path(),
        "unrelated-tool",
        "#include <unistd.h>\nint main(void){pause();return 0;}\n",
    );
    let unnamed_bg_bin = compile_c(
        dir.path(),
        "bg-worker",
        r#"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
    if (listen(fd, 4) != 0) return 3;
    if (argc > 1) {
        FILE *f = fopen(argv[1], "w");
        if (f) { fputs("ready\n", f); fclose(f); }
    }
    pause();
    return 0;
}
"#,
    );

    let env = Arc::new(ProductionTreeEnvOps::new());
    let svc = Arc::new(
        GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            env.clone(),
        )
        .unwrap(),
    );
    let listener = bind_unix_listener(&sock_path, 0o600).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_unix_listener(listener, svc.clone(), shutdown_rx));

    let sealed = seal_teamkey_to_json_with_policy(
        &sample_teamkey(),
        &sk,
        ValidationPolicy::allow_documentation(),
    )
    .unwrap();
    let import_req = RpcRequest::with_typed_params(
        RpcId::Number(1),
        methods::TEAMKEY_IMPORT,
        &TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        },
    )
    .unwrap();
    assert!(
        send_unix_rpc_with_handshake(&sock_path, Some(token), &import_req)
            .await
            .unwrap()
            .is_success()
    );

    // Normal unrelated processes remain running throughout all start/restart steps.
    let mut unrelated = ChildGuard(Vec::new());
    unrelated.0.push(
        Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    unrelated.0.push(
        Command::new(&unrelated_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let rpc_start = |id: i64| {
        let sock = sock_path.clone();
        async move {
            let req = RpcRequest::with_typed_params(
                RpcId::Number(id),
                methods::TUNNEL_START,
                &TunnelStartParams {
                    personal_yaml_opt: None,
                },
            )
            .unwrap();
            send_unix_rpc_with_handshake(&sock, Some(token), &req)
                .await
                .unwrap()
        }
    };
    let rpc_status = |id: i64| {
        let sock = sock_path.clone();
        async move {
            let req = RpcRequest::with_typed_params(
                RpcId::Number(id),
                methods::SERVICE_STATUS,
                &serde_json::json!({"observe_only": true}),
            )
            .unwrap();
            let reply = send_unix_rpc_with_handshake(&sock, Some(token), &req)
                .await
                .unwrap();
            serde_json::from_value::<ServiceStatusResult>(reply.result().unwrap().clone()).unwrap()
        }
    };
    let version_hits = |pid: u32| -> usize {
        let p = PathBuf::from(format!(
            "{}.version_hits.{pid}",
            runtime_yaml_path.display()
        ));
        fs::read_to_string(p)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    // Start 1 & Restart 2 via external authenticated Unix RPC + production enumeration.
    let mut previous = None;
    for gen_idx in 1..=2i64 {
        let prior_pid_and_hits = previous
            .as_ref()
            .map(|id: &guard_service::flclash::Instance| (id.pid, version_hits(id.pid)));
        let reply = rpc_start(gen_idx * 10).await;
        let started: TunnelStartResult = serde_json::from_value(
            reply
                .result()
                .expect("authenticated RPC start/restart must succeed")
                .clone(),
        )
        .unwrap();
        assert_eq!(started.state, ServiceState::Ready);
        let samples = env.samples.load(Ordering::SeqCst);
        assert_eq!(samples, (gen_idx as usize) * 2);
        assert!(env.last_complete.load(Ordering::SeqCst));
        if let Some((old_pid, hits_before)) = prior_pid_and_hits {
            let log = env.observed_pids.lock().unwrap();
            assert!(
                log[samples - 2].contains(&old_pid) && log[samples - 1].contains(&old_pid),
                "production enumeration E1/E2 must observe own native mihomo pid={old_pid}"
            );
            assert!(
                version_hits(old_pid) > hits_before,
                "controller health check must run between E1 and E2 on own native mihomo"
            );
        }
        let pid = rpc_status(gen_idx * 10 + 1).await.mihomo_pid.unwrap();
        let id = live_identity(pid).unwrap();
        assert_ne!(previous.as_ref(), Some(&id));
        assert_eq!(id.image.file_name().unwrap(), "mihomo");
        assert!(id.signing_id.is_some());
        println!(
            "fixture=owned-kernel-rpc gen={gen_idx} pid={} birth={:?} basename=mihomo controller=authenticated samples={samples}",
            id.pid, id.started
        );
        previous = Some(id);
    }
    let gen2_pid = previous.as_ref().unwrap().pid;

    // Unhealthy controller on own child refuses restart.
    let unhealthy_flag = PathBuf::from(format!("{}.unhealthy", runtime_yaml_path.display()));
    fs::write(&unhealthy_flag, b"1").unwrap();
    let unhealthy_reply = rpc_start(30).await;
    let unhealthy_err = unhealthy_reply
        .error()
        .expect("unhealthy own controller must refuse restart");
    assert_eq!(unhealthy_err.code, error_codes::FLCLASH_REFUSED);
    assert_eq!(
        unhealthy_err.data.as_ref().unwrap()["reasons"],
        serde_json::json!(["MODE_UNKNOWN"])
    );
    assert_eq!(rpc_status(31).await.mihomo_pid, Some(gen2_pid));
    fs::remove_file(&unhealthy_flag).unwrap();

    // Unnamed background process with loopback TCP listener refuses and marks incomplete.
    let bg_ready = dir.path().join("bg.ready");
    let mut bg = Command::new(&unnamed_bg_bin)
        .arg(&bg_ready)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..300 {
        if bg_ready.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(bg_ready.exists());
    let bg_reply = rpc_start(40).await;
    let bg_err = bg_reply
        .error()
        .expect("unnamed background listener must refuse restart");
    assert_eq!(bg_err.code, error_codes::FLCLASH_REFUSED);
    assert!(!env.last_complete.load(Ordering::SeqCst));
    assert_eq!(rpc_status(41).await.mihomo_pid, Some(gen2_pid));
    let _ = bg.kill();
    let _ = bg.wait();

    // Second unowned real native `mihomo` process refuses and preserves own gen2 child.
    let extra_port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let extra_cfg = dir.path().join("unowned-mihomo.yaml");
    fs::write(
        &extra_cfg,
        format!("external-controller: 127.0.0.1:{extra_port}\nsecret: other-secret\n"),
    )
    .unwrap();
    let mut other_mihomo = Command::new(&native_mihomo)
        .args([
            "-d",
            dir.path().to_str().unwrap(),
            "-f",
            extra_cfg.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let extra_ready = PathBuf::from(format!("{}.ready", extra_cfg.display()));
    for _ in 0..300 {
        if extra_ready.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(extra_ready.exists());
    let refused = rpc_start(50)
        .await
        .error()
        .expect("second unowned native mihomo must refuse")
        .clone();
    assert_eq!(refused.code, error_codes::FLCLASH_REFUSED);
    assert_eq!(
        refused.data.unwrap()["reasons"],
        serde_json::json!(["MODE_UNKNOWN"])
    );
    assert_eq!(rpc_status(51).await.mihomo_pid, Some(gen2_pid));
    let _ = other_mihomo.kill();
    let _ = other_mihomo.wait();

    // Clean stop via external authenticated Unix RPC.
    let stop_req = RpcRequest::with_typed_params(
        RpcId::Number(60),
        methods::TUNNEL_STOP,
        &TunnelStopParams { force: false },
    )
    .unwrap();
    assert!(
        send_unix_rpc_with_handshake(&sock_path, Some(token), &stop_req)
            .await
            .unwrap()
            .is_success()
    );

    shutdown_tx.send(true).unwrap();
    server.await.unwrap();
}

/// F-14: Conflict process enumeration failure in `tunnel.start` precheck fails closed (ALERT).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f14_conflict_enumeration_failure_blocks_tunnel_start_fail_closed() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let failing_env = Arc::new(MockEnvOps {
        fail_conflict_enumeration: true,
        ..MockEnvOps::clean()
    });
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        failing_env,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let err = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_rpc_error().code, error_codes::CONFLICT_DETECTED);
    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert_eq!(st.mihomo_pid, None);
}

/// F-17: IPC server enforces `max_concurrent_connections` semaphore and per-frame `read_timeout`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f17_ipc_max_concurrent_connections_and_idle_read_timeout() {
    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.ipc.max_concurrent_connections = 2;
    cfg.ipc.read_timeout = Duration::from_millis(200);

    let sock = PathBuf::from(&cfg.ipc.endpoint);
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
    let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

    // 1. Idle connection without newline is closed by server after read_timeout (~200ms).
    let mut idle_stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let mut probe_buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), idle_stream.read(&mut probe_buf))
        .await
        .expect("idle connection must be closed after read_timeout")
        .unwrap();
    assert_eq!(n, 0, "server should close idle connection on read timeout");

    // 2. Two held connections saturate semaphore (2); 3rd connection is immediately closed.
    let s1 = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let s2 = tokio::net::UnixStream::connect(&sock).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut s3 = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let n3 = tokio::time::timeout(Duration::from_millis(500), s3.read(&mut probe_buf))
        .await
        .expect("excess connection beyond semaphore cap must be rejected immediately")
        .unwrap();
    assert_eq!(n3, 0);

    // Dropping held connections releases permits so new RPC succeeds.
    drop(s1);
    drop(s2);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    assert!(resp.is_success());

    let _ = tx.send(true);
    let _ = srv.await;
}

/// F-19: Default IPC frame limit accommodates a valid near-8 MiB `personal_yaml` even after
/// JSON escaping expands the wire frame above 8 MiB.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f19_ipc_frame_limit_accepts_large_escaped_personal_yaml_near_8mib() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let sock = PathBuf::from(&cfg.ipc.endpoint);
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

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let listener = bind_unix_listener(&sock, 0o600).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

    // Build a valid ~7.6 MiB YAML with many newlines so JSON-escaped wire size exceeds 8 MiB!
    let mut big_yaml = String::with_capacity(7_800_000);
    big_yaml.push_str("rules:\n  - MATCH,DIRECT\n");
    // Pad with valid YAML comment lines containing quotes/newlines that expand under JSON escaping.
    let comment_line = "# \"padding-line-0123456789\"\n";
    while big_yaml.len() + comment_line.len() < 7_600_000 {
        big_yaml.push_str(comment_line);
    }
    assert!(big_yaml.len() < 8 * 1024 * 1024);

    let req = RpcRequest::with_typed_params(
        RpcId::Number(1),
        methods::SUBSCRIPTION_APPLY,
        &SubscriptionApplyParams {
            personal_yaml: big_yaml,
        },
    )
    .unwrap();
    let encoded_wire_len = serde_json::to_vec(&req).unwrap().len();
    assert!(
        encoded_wire_len > 8 * 1024 * 1024,
        "test must verify wire frame > 8 MiB (got {encoded_wire_len} bytes)"
    );

    let resp = send_unix_rpc(&sock, &req).await.unwrap();
    assert!(
        resp.is_success(),
        "valid <= 8 MiB YAML whose JSON wire frame exceeds 8 MiB must be accepted, got {resp:?}"
    );

    let _ = tx.send(true);
    let _ = srv.await;
}

/// F-23: Redacted `mihomo` stderr lines are captured on startup failure and exposed safely
/// without leaking embedded UUIDs, IPv4s, or URL tokens.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn f23_mihomo_stderr_redacted_in_startup_failure() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);

    // Replace mock mihomo with one that passes `-t` but writes a secret-bearing stderr line and exits 2 on run.
    let failing_mihomo = dir.path().join("bin").join("crash-stderr-mihomo");
    let script = r#"#!/usr/bin/env python3
import sys
if "-t" in sys.argv[1:]:
    print("configuration test is successful")
    sys.exit(0)
sys.stderr.write('level=fatal msg="tun device init failed id:11111111-2222-4333-8444-555555555555 https://u:pw@ex.test/s?token=topsecret99 203.0.113.10"\n')
sys.stderr.flush()
sys.exit(2)
"#;
    fs::write(&failing_mihomo, script).unwrap();
    fs::set_permissions(&failing_mihomo, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&failing_mihomo, "mihomo").unwrap();
    cfg.mihomo_bin = failing_mihomo;

    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let err = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    let err_str = err.to_string();
    assert!(
        err_str.contains("tun device init failed"),
        "expected redacted diagnostic hint in startup error, got {err_str}"
    );
    for secret in [
        "11111111-2222-4333-8444-555555555555",
        "topsecret99",
        "u:pw",
        "203.0.113.10",
    ] {
        assert!(
            !err_str.contains(secret),
            "startup error leaked secret `{secret}`: {err_str}"
        );
    }
}

/// R-03: Startup `load_persisted_teamkey` rejects permissive file modes (`0644`),
/// oversized files (> `MAX_TEAMKEY_FILE_BYTES`), and group/world-writable intermediate ancestors.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[test]
fn r03_startup_persisted_teamkey_rejects_bad_mode_oversized_and_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    // 1. Permissive 0644 persisted teamkey MUST be rejected at startup.
    {
        let dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        fs::write(&cfg.teamkey_path, sealed.as_bytes()).unwrap();
        fs::set_permissions(&cfg.teamkey_path, fs::Permissions::from_mode(0o644)).unwrap();

        let err = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps::clean()),
        )
        .err()
        .expect("0644 persisted teamkey must be rejected at startup");
        assert!(
            matches!(err, ServiceError::SecurityBoundary { .. }),
            "expected SecurityBoundary, got {err:?}"
        );
    }

    // 2. Oversized (> MAX_TEAMKEY_FILE_BYTES) persisted teamkey MUST be rejected fail-closed.
    {
        let dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let big = vec![b'A'; MAX_TEAMKEY_FILE_BYTES + 128];
        fs::write(&cfg.teamkey_path, &big).unwrap();
        fs::set_permissions(&cfg.teamkey_path, fs::Permissions::from_mode(0o600)).unwrap();

        let err = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps::clean()),
        )
        .err()
        .expect("oversized persisted teamkey must be rejected");
        assert!(
            matches!(err, ServiceError::SecurityBoundary { .. }),
            "expected SecurityBoundary for oversized teamkey, got {err:?}"
        );
    }

    // 3. Group/world-writable intermediate ancestor above teamkey_path MUST be rejected.
    {
        let dir = TempDir::new().unwrap();
        let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let bad_mid = dir.path().join("mid_writable");
        let leaf = bad_mid.join("tight_leaf");
        fs::create_dir_all(&leaf).unwrap();
        let tk_file = leaf.join("teamkey.bin");
        fs::write(&tk_file, sealed.as_bytes()).unwrap();
        fs::set_permissions(&tk_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&bad_mid, fs::Permissions::from_mode(0o777)).unwrap();
        cfg.teamkey_path = tk_file;

        let err = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            Arc::new(MockEnvOps::clean()),
        )
        .err()
        .expect("writable intermediate ancestor must be rejected");
        // Restore mode for TempDir cleanup.
        fs::set_permissions(&bad_mid, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(err, ServiceError::SecurityBoundary { .. }),
            "expected SecurityBoundary, got {err:?}"
        );
    }
}

/// R-04: Indeterminate hot-reload (TCP drop after apply) restores disk AND re-applies old config
/// to running `mihomo`; rollback failure locks `config_desync_locked` so healthy probes CANNOT
/// silently clear `Alert` back to `Ready`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r04_hot_reload_indeterminate_commit_reapplies_old_config_and_desync_lock_survives_healthy_probe(
) {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let reload_log_path = PathBuf::from(format!("{}.reloads.log", runtime_yaml_path.display()));

    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let personal_good = r#"
proxies:
  - name: "HK-01"
    type: ss
    server: 198.51.100.21
    port: 8388
    cipher: aes-256-gcm
    password: pass
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - HK-01
rules:
  - MATCH,Daily
"#;
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: Some(personal_good.into()),
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    let good_before = fs::read_to_string(&runtime_yaml_path).unwrap();

    // 1. Indeterminate commit (P0-B): mock mihomo receives `TriggerDropAfterApply` and closes TCP
    //    before replying (simulating client timeout / indeterminate ApplyConfig on server).
    //    `subscription.apply` MUST restore `good_before` on disk, MUST NOT leave the old kernel
    //    in `Ready`, and MUST lock `config_desync_locked` + stop the old kernel!
    let drop_yaml = r#"
proxies:
  - name: "TriggerDropAfterApply"
    type: ss
    server: 198.51.100.22
    port: 8388
    cipher: aes-256-gcm
    password: pass
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - TriggerDropAfterApply
rules:
  - MATCH,Daily
"#;
    let drop_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: drop_yaml.into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(drop_err, ServiceError::MihomoOperation(_)));
    assert_eq!(fs::read_to_string(&runtime_yaml_path).unwrap(), good_before);

    let reload_log = fs::read_to_string(&reload_log_path).unwrap();
    let reload_lines: Vec<&str> = reload_log.lines().collect();
    assert_eq!(
        reload_lines,
        vec!["TriggerDropAfterApply"],
        "indeterminate commit must NOT keep reusing the potentially-desynced old kernel"
    );
    let st_after_drop = svc.service_status().await;
    assert_eq!(
        st_after_drop.state,
        ServiceState::Alert,
        "indeterminate PUT /configs commit must NEVER stay Ready"
    );
    assert!(
        !st_after_drop.process_alive,
        "indeterminate PUT /configs commit must stop old mihomo kernel"
    );

    // Explicitly stop to clear desync lock, then restart cleanly for Part 2 (snapshot-missing fault lock).
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    let restarted = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: Some(personal_good.into()),
        })
        .await
        .unwrap();
    assert_eq!(restarted.state, ServiceState::Ready);

    // 2. Snapshot-missing fault lock: remove runtime.yaml while tunnel is running ->
    //    subscription.apply locks `config_desync_locked` and enters Alert.
    //    Subsequent healthy exit-IP patrol MUST NOT clear Alert back to Ready!
    fs::remove_file(&runtime_yaml_path).unwrap();
    let snap_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: personal_good.into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(snap_err, ServiceError::Io { .. }));
    assert_eq!(svc.service_status().await.state, ServiceState::Alert);

    // Run a healthy exit-IP patrol round while mihomo is still running -> MUST stay Alert!
    let patrol_dec = svc.run_probe_patrol_once().await.unwrap();
    assert_eq!(patrol_dec, ProbeDecision::Healthy);
    assert_eq!(
        svc.service_status().await.state,
        ServiceState::Alert,
        "healthy exit-IP probe MUST NOT clear config_desync_locked Alert back to Ready"
    );

    // Explicitly stopping resets the fault lock cleanly.
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    assert_eq!(svc.service_status().await.state, ServiceState::Stopped);
}

/// R-05: Once shutdown is latched (`begin_shutdown`), mutating RPCs (`tunnel.start`,
/// `subscription.apply`, `teamkey.import`) are immediately rejected and spawn no orphan mihomo.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r05_shutdown_latch_rejects_inflight_tunnel_start_and_prevents_orphan_mihomo() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    svc.begin_shutdown();

    let start_err = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert!(start_err.to_string().contains("shutting down"));

    let sub_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(sub_err.to_string().contains("shutting down"));

    let import_err = svc
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap_err();
    assert!(import_err.to_string().contains("shutting down"));

    let status = svc.service_status().await;
    assert_eq!(status.mihomo_pid, None);
    assert_eq!(status.state, ServiceState::Stopped);
}

/// R-06: If managed `mihomo` crashes during `tunnel.start`'s initial probe and is concurrently
/// reaped by `service.status`, `tunnel.start` MUST discard the stale `Matched` probe result,
/// preserve `Alert` + crash reason, and NEVER report `Ready`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r06_initial_probe_reaps_crashed_mihomo_and_never_commits_ready() {
    struct BlockingInitialProbe {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        expected: Ipv4Addr,
    }

    impl ExitProbeRunner for BlockingInitialProbe {
        fn run_round<'a>(
            &'a self,
            _probe_urls: &'a [String],
            _expected_exit_ip: Ipv4Addr,
        ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            let expected = self.expected;
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                ProbeRoundOutcome::Matched {
                    observed_ip: expected,
                    host: "probe-primary.example.test".into(),
                    attempts: Vec::new(),
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let probe = Arc::new(BlockingInitialProbe {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        expected: "198.51.100.95".parse().unwrap(),
    });

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc =
        Arc::new(GuardService::with_hooks(cfg, probe, Arc::new(MockEnvOps::clean())).unwrap());
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let svc_start = Arc::clone(&svc);
    let start_task = tokio::spawn(async move {
        svc_start
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
    });

    // Wait until mihomo is spawned and initial probe is in-flight.
    entered.notified().await;
    let st_during = svc.service_status().await;
    assert_eq!(st_during.state, ServiceState::Verifying);
    let pid = st_during
        .mihomo_pid
        .expect("mihomo must be running during VERIFYING");

    // Kill mihomo mid-probe and concurrently reap via `service.status`!
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let st_reaped = svc.service_status().await;
    assert_eq!(st_reaped.state, ServiceState::Alert);
    assert_eq!(st_reaped.mihomo_pid, None);

    // Release initial probe returning `Matched` -> tunnel.start MUST NOT overwrite Alert with Ready!
    release.notify_one();
    let start_res = start_task.await.unwrap().unwrap();
    assert!(!start_res.ok, "crashed start must not return ok=true");
    assert_eq!(start_res.state, ServiceState::Alert);

    let st_after = svc.service_status().await;
    assert_eq!(st_after.state, ServiceState::Alert);
    assert_eq!(st_after.mihomo_pid, None);
    assert!(!st_after.tun_up);
    assert!(
        st_after
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("异常退出")),
        "crash reason must be preserved: {:?}",
        st_after.last_error
    );
}

/// R-08: Guarded Unix socket bind prevents a second daemon instance from clobbering an active
/// socket, and inode-verified cleanup never removes a different socket inode.
#[cfg(unix)]
#[tokio::test]
async fn r08_guarded_unix_socket_prevents_second_instance_and_verifies_inode_on_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let sock_dir = dir.path().join("guarded_sock");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = sock_dir.join("claude-guard.sock");

    let bound1 = bind_unix_socket_guarded(&sock_path, 0o600, None, None).unwrap();
    assert!(sock_path.exists());

    // Second instance targeting the same socket path MUST fail with ConflictDetected.
    let err2 = bind_unix_socket_guarded(&sock_path, 0o600, None, None)
        .err()
        .expect("second daemon instance must not overwrite active socket");
    assert!(
        matches!(err2, ServiceError::ConflictDetected(_)),
        "expected ConflictDetected, got {err2:?}"
    );
    assert!(sock_path.exists());

    // Cleanup removes its own socket cleanly.
    bound1.cleanup_if_owned();
    assert!(!sock_path.exists());
}

/// R-11: Global aggregate in-flight frame byte budget rejects oversized requests cleanly and
/// releases reservation afterward so subsequent requests succeed.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r11_ipc_global_inflight_byte_budget_enforced_and_released() {
    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.ipc.max_frame_bytes = 2048;
    cfg.ipc.max_total_inflight_bytes = 2048;
    cfg.ipc.write_timeout = Duration::from_secs(2);

    let sock = PathBuf::from(&cfg.ipc.endpoint);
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
    let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

    // Request larger than budget is rejected cleanly with INVALID_REQUEST.
    let big_req = RpcRequest::with_typed_params(
        RpcId::Number(1),
        methods::SUBSCRIPTION_APPLY,
        &SubscriptionApplyParams {
            personal_yaml: "a".repeat(4096),
        },
    )
    .unwrap();
    let err_resp = send_unix_rpc(&sock, &big_req).await.unwrap();
    assert_eq!(err_resp.error().unwrap().code, error_codes::INVALID_REQUEST);

    // Budget was released; normal request immediately succeeds.
    let ok_resp = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(2), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    assert!(ok_resp.is_success());

    let _ = tx.send(true);
    let _ = srv.await;
}

/// R-14: `fetcher.expand_personal_subscription` rejects scalar-byte amplification bombs immediately
/// with `ServiceError::Fetch` rather than falling back to a second parse in `config-compiler`.
#[tokio::test]
async fn r14_fetcher_rejects_yaml_scalar_amplification_without_fallback() {
    let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
    // 1 MiB scalar anchor aliased 10 times -> 11 MiB > 8 MiB decoded scalar budget.
    let big = "X".repeat(1024 * 1024);
    let bomb = format!("a: &a \"{big}\"\nitems:\n{}", "  - *a\n".repeat(10));
    let err = fetcher
        .expand_personal_subscription(&bomb)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServiceError::Fetch(ref msg) if msg.contains("unsafe personal subscription YAML")),
        "expected immediate Fetch budget rejection without fallback, got {err:?}"
    );
}

/// N-01: Mutual v2 IPC handshake rejects missing `hello` timeout AND forged `client_proof` on
/// server side while accepting legitimate v2 mutual handshake.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn n01_mutual_v2_handshake_rejects_missing_hello_timeout_and_bad_client_proof() {
    use tokio::io::AsyncBufReadExt;

    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.ipc.read_timeout = Duration::from_millis(200);
    cfg.peer_auth.handshake_token = Some(Zeroizing::new(
        "synthetic-n01-mutual-token-0123456789abcdef".into(),
    ));
    let sock = PathBuf::from(&cfg.ipc.endpoint);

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
    let srv = tokio::spawn(serve_unix_listener(listener, svc, rx));

    // 1. Silent client (never sends `hello`) times out cleanly and receives UNAUTHORIZED_PEER.
    {
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let (r, _w) = tokio::io::split(stream);
        let mut reader = tokio::io::BufReader::new(r);
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("server must time out missing hello promptly")
            .unwrap();
        assert!(n > 0);
        let resp: shared_types::ipc::RpcResponse = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(resp.error().unwrap().code, error_codes::UNAUTHORIZED_PEER);
    }

    // 2. Client sends valid `hello`, ignores server_proof, sends forged `client_proof` -> server rejects!
    {
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = tokio::io::BufReader::new(r);
        let hello = serde_json::json!({
            "type": "hello",
            "v": 2,
            "client_nonce": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        });
        let mut bytes = serde_json::to_vec(&hello).unwrap();
        bytes.push(b'\n');
        w.write_all(&bytes).await.unwrap();
        w.flush().await.unwrap();

        let mut challenge_line = String::new();
        reader.read_line(&mut challenge_line).await.unwrap();
        let chal: serde_json::Value = serde_json::from_str(challenge_line.trim()).unwrap();
        assert_eq!(chal["type"], "challenge");
        assert_eq!(chal["v"], 2);

        let bad_auth = serde_json::json!({
            "type": "auth",
            "v": 2,
            "client_proof": "0000000000000000000000000000000000000000000000000000000000000000"
        });
        let mut auth_bytes = serde_json::to_vec(&bad_auth).unwrap();
        auth_bytes.push(b'\n');
        w.write_all(&auth_bytes).await.unwrap();
        w.flush().await.unwrap();

        let mut err_line = String::new();
        reader.read_line(&mut err_line).await.unwrap();
        let resp: shared_types::ipc::RpcResponse = serde_json::from_str(err_line.trim()).unwrap();
        assert_eq!(resp.error().unwrap().code, error_codes::UNAUTHORIZED_PEER);
    }

    let _ = tx.send(true);
    let _ = srv.await;
}

/// N-04: Advancing `SessionEpochState` (even switching away and switching BACK to the SAME UID!)
/// immediately revokes an existing idle IPC connection; subsequent RPCs on that connection fail
/// while a fresh connection on the new epoch succeeds.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn n04_session_epoch_bump_immediately_revokes_idle_connection_even_after_switch_back() {
    use tokio::io::AsyncBufReadExt;

    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let sock = PathBuf::from(&cfg.ipc.endpoint);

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
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let my_uid = unsafe { libc::geteuid() };
    let (session_tx, session_rx) = watch::channel(SessionEpochState {
        epoch: 0,
        active_unix_uid: Some(my_uid),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    let srv = tokio::spawn(serve_unix_listener_with_session_watch(
        listener,
        svc,
        shutdown_rx,
        session_rx,
    ));

    // Open a persistent connection on epoch 0 and execute one valid RPC.
    let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(r);

    let req1 = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
    let mut p1 = serde_json::to_vec(&req1).unwrap();
    p1.push(b'\n');
    w.write_all(&p1).await.unwrap();
    w.flush().await.unwrap();
    let mut line1 = String::new();
    reader.read_line(&mut line1).await.unwrap();
    let r1: shared_types::ipc::RpcResponse = serde_json::from_str(line1.trim()).unwrap();
    assert!(r1.is_success());

    // Simulate user switching AWAY (epoch 1) and immediately switching BACK to the SAME UID (epoch 2)!
    let _ = session_tx.send(SessionEpochState {
        epoch: 1,
        active_unix_uid: Some(my_uid.wrapping_add(1)),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    let _ = session_tx.send(SessionEpochState {
        epoch: 2,
        active_unix_uid: Some(my_uid),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });

    // The idle epoch-0 connection MUST immediately receive UNAUTHORIZED_PEER revocation!
    let mut rev_line = String::new();
    let rev_n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut rev_line))
        .await
        .expect("idle old-epoch connection must be revoked promptly")
        .unwrap();
    assert!(rev_n > 0);
    let rev_resp: shared_types::ipc::RpcResponse = serde_json::from_str(rev_line.trim()).unwrap();
    assert_eq!(
        rev_resp.error().unwrap().code,
        error_codes::UNAUTHORIZED_PEER
    );

    // A brand-new connection on epoch 2 succeeds cleanly.
    let fresh = send_unix_rpc(
        &sock,
        &RpcRequest::new(RpcId::Number(2), methods::SERVICE_STATUS, None),
    )
    .await
    .unwrap();
    assert!(fresh.is_success());

    let _ = shutdown_tx.send(true);
    let _ = srv.await;
}

/// N-06: Handle-level permission tampering (`0644`) on `runtime.yaml` with IDENTICAL bytes MUST
/// NOT be bypassed during `subscription.apply` failure/snapshot verification.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn n06_runtime_yaml_permission_tampering_not_bypassed_by_byte_equality() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);

    // Tamper permissions on runtime.yaml to 0644 WITHOUT changing its bytes.
    fs::set_permissions(&runtime_yaml_path, fs::Permissions::from_mode(0o644)).unwrap();

    // `subscription.apply` reads protected snapshot via handle-anchored `open_and_verify_protected_file`,
    // MUST reject `0644` with `SecurityBoundary` and engage `config_desync_locked` Alert!
    let err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServiceError::SecurityBoundary { .. }),
        "permissive runtime.yaml must fail SecurityBoundary even if bytes are identical, got {err:?}"
    );
    assert_eq!(svc.service_status().await.state, ServiceState::Alert);

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// N-08: Cancelling an in-flight `tunnel.stop` future mid-await does NOT drop supervisor ownership
/// of `RunningMihomo`; a subsequent `tunnel.stop(force=true)` still holds the child handle and
/// affirmatively confirms process exit.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn n08_cancelled_stop_retains_supervisor_ownership_and_final_stop_confirms_exit() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.mihomo_stop_grace_period = Duration::from_secs(2);

    // Build a mock mihomo that ignores SIGTERM so graceful stop waits up to grace_period.
    let slow_stop_bin = dir.path().join("bin").join("slow-stop-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let wrapper = orig_script.replace(
        "signal.signal(signal.SIGTERM, handle_term)",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    );
    assert_ne!(wrapper, orig_script, "mock mihomo SIGTERM patch must match");
    fs::write(&slow_stop_bin, wrapper).unwrap();
    fs::set_permissions(&slow_stop_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&slow_stop_bin, "mihomo").unwrap();
    cfg.mihomo_bin = slow_stop_bin;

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
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    let pid = svc.service_status().await.mihomo_pid.unwrap();

    // Start a graceful stop and ABORT the task mid-await!
    let svc_clone = Arc::clone(&svc);
    let stop_task = tokio::spawn(async move {
        svc_clone
            .tunnel_stop(TunnelStopParams { force: false })
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    stop_task.abort();
    let _ = stop_task.await;

    // N-08 + DEF-NP-02: Supervisor MUST still own `rt.running` (same PID, NOT silently dropped),
    // MUST immediately revoke `Ready` into `Alert` with `stop_unconfirmed == true`!
    let mid_status = svc.service_status().await;
    assert_eq!(
        mid_status.mihomo_pid,
        Some(pid),
        "cancelling stop future must not lose supervisor ownership of RunningMihomo"
    );
    assert_eq!(
        mid_status.state,
        ServiceState::Alert,
        "cancelled stop with unconfirmed exit must never remain Ready or report Stopped"
    );
    assert!(
        mid_status.stop_unconfirmed,
        "cancelled stop must expose stop_unconfirmed=true"
    );

    // Final forced stop affirmatively confirms exit and clears ownership.
    let final_stop = svc
        .tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    assert_eq!(final_stop.state, ServiceState::Stopped);
    assert_eq!(svc.service_status().await.mihomo_pid, None);
}

/// R3-03: If online handshake token rotation fails (e.g., symlink trap or unwritable path),
/// `GuardService` MUST fail closed by wiping the active in-memory secret and suspending new
/// handshakes (NEVER continuing to trust the stale secret), and recover cleanly once retried!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_03_rotation_failure_suspends_handshakes_fail_closed_and_recovers_on_retry() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let (_sk, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);

    let token_path = dir.path().join("ClaudeGuard").join("ipc-handshake.token");
    let initial_tok = guard_service::load_or_create_handshake_token_file(
        &token_path,
        &config_compiler::ProtectedFileAclPolicy::ServiceOnly,
    )
    .unwrap();
    cfg.peer_auth.handshake_token = Some(initial_tok.clone());
    cfg.peer_auth.handshake_token_path = Some(token_path.clone());
    let sock = PathBuf::from(&cfg.ipc.endpoint);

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
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_unix_listener(listener, Arc::clone(&svc), shutdown_rx));

    // Initial token works before rotation failure.
    let req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
    let ok1 = send_unix_rpc_with_handshake(&sock, Some(initial_tok.as_str()), &req)
        .await
        .unwrap();
    assert!(ok1.is_success());

    // Sabotage token file with a symlink so rotation fails closed!
    fs::remove_file(&token_path).unwrap();
    symlink("/etc/hosts", &token_path).unwrap();

    assert!(
        !svc.rotate_handshake_token_on_session_change(),
        "rotation over a symlink must fail closed"
    );
    assert!(svc.is_handshake_suspended());
    assert!(svc.current_handshake_token().is_none());

    // Connecting with the OLD token MUST be rejected immediately while suspended!
    let suspended_err = send_unix_rpc_with_handshake(&sock, Some(initial_tok.as_str()), &req)
        .await
        .unwrap_err();
    assert!(
        matches!(suspended_err, ServiceError::UnauthorizedPeer(ref m) if m.contains("suspended")),
        "old secret MUST NOT be accepted after failed rotation; got {suspended_err:?}"
    );

    // Fix the sabotage and retry rotation -> recovers with a brand-new secret!
    fs::remove_file(&token_path).unwrap();
    assert!(
        svc.rotate_handshake_token_on_session_change(),
        "retry after fixing sabotage must succeed"
    );
    assert!(!svc.is_handshake_suspended());
    let rotated_tok = fs::read_to_string(&token_path).unwrap().trim().to_string();
    assert_ne!(rotated_tok, initial_tok.as_str());

    // Old token is rejected (server_proof mismatch), new token succeeds!
    assert!(
        send_unix_rpc_with_handshake(&sock, Some(initial_tok.as_str()), &req)
            .await
            .is_err()
    );
    let ok2 = send_unix_rpc_with_handshake(&sock, Some(&rotated_tok), &req)
        .await
        .unwrap();
    assert!(ok2.is_success());

    let _ = shutdown_tx.send(true);
    let _ = srv.await;
}

/// R3-04: When an active user session epoch advances while a slow mutating RPC (`tunnel.start`)
/// is mid-flight, the RPC MUST abort cleanly at its pre-commit revocation checkpoint, stop any
/// spawned `mihomo` child, NOT commit `Ready`, and return `UNAUTHORIZED_PEER`!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_04_inflight_rpc_revoked_before_commit_on_session_epoch_change() {
    use tokio::sync::Notify;

    struct GatedProbeRunner {
        started: Arc<Notify>,
        release: Arc<Notify>,
        ip: Ipv4Addr,
    }

    impl ExitProbeRunner for GatedProbeRunner {
        fn run_round<'a>(
            &'a self,
            _probe_urls: &'a [String],
            _expected_ip: Ipv4Addr,
        ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                ProbeRoundOutcome::Matched {
                    observed_ip: self.ip,
                    host: "probe.example.test".into(),
                    attempts: Vec::new(),
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let sock = PathBuf::from(&cfg.ipc.endpoint);

    let probe_started = Arc::new(Notify::new());
    let probe_release = Arc::new(Notify::new());
    let svc = Arc::new(
        GuardService::with_hooks(
            cfg,
            Arc::new(GatedProbeRunner {
                started: Arc::clone(&probe_started),
                release: Arc::clone(&probe_release),
                ip: "198.51.100.95".parse().unwrap(),
            }),
            Arc::new(MockEnvOps::clean()),
        )
        .unwrap(),
    );

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let listener = bind_unix_listener(&sock, 0o600).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let my_uid = unsafe { libc::geteuid() };
    let (session_tx, session_rx) = watch::channel(SessionEpochState {
        epoch: 0,
        active_unix_uid: Some(my_uid),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    let srv = tokio::spawn(serve_unix_listener_with_session_watch(
        listener,
        Arc::clone(&svc),
        shutdown_rx,
        session_rx,
    ));

    // Kick off `tunnel.start` on an epoch-0 connection.
    let sock_for_client = sock.clone();
    let rpc_task = tokio::spawn(async move {
        let mut params = serde_json::Map::new();
        params.insert("personal_yaml_opt".into(), serde_json::Value::Null);
        let req = RpcRequest::new(RpcId::Number(42), methods::TUNNEL_START, Some(params));
        send_unix_rpc(&sock_for_client, &req).await
    });

    // Wait until `tunnel.start` has spawned `mihomo` and entered its initial exit-IP probe!
    tokio::time::timeout(Duration::from_secs(5), probe_started.notified())
        .await
        .expect("tunnel.start should reach initial probe");

    // Advance session epoch mid-RPC (user switched away) and release the probe gate!
    let _ = session_tx.send(SessionEpochState {
        epoch: 1,
        active_unix_uid: Some(my_uid.wrapping_add(1)),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    probe_release.notify_one();

    let resp = tokio::time::timeout(Duration::from_secs(5), rpc_task)
        .await
        .expect("in-flight tunnel.start must finish promptly after epoch revocation")
        .unwrap()
        .unwrap();
    assert_eq!(
        resp.error()
            .expect("revoked in-flight tunnel.start must fail")
            .code,
        error_codes::UNAUTHORIZED_PEER
    );

    // Unix SIGKILL confirms the exit but cannot prove the signal came from
    // this stop. The revoked call must retain crash protection.
    let final_status = svc.service_status().await;
    assert_eq!(final_status.state, ServiceState::Alert);
    assert!(final_status.killswitch_active);
    assert!(!final_status.process_alive && final_status.mihomo_pid.is_none());

    let _ = shutdown_tx.send(true);
    let _ = srv.await;
}

/// R3-07: An oversized `runtime.yaml` (`> MAX_RUNTIME_YAML_BYTES`) MUST cause `read_protected_snapshot`
/// to fail closed with `SecurityBoundary` (locking `Alert`) instead of silently truncating rollback data!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_07_oversized_runtime_yaml_snapshot_rejected_not_truncated() {
    use config_compiler::MAX_RUNTIME_YAML_BYTES;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);

    // Replace runtime.yaml with a 0600 file exceeding MAX_RUNTIME_YAML_BYTES.
    let oversized = vec![b'#'; MAX_RUNTIME_YAML_BYTES + 128];
    fs::write(&runtime_yaml_path, &oversized).unwrap();
    fs::set_permissions(&runtime_yaml_path, fs::Permissions::from_mode(0o600)).unwrap();

    let err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, ServiceError::SecurityBoundary { ref reason, .. } if reason.contains("MAX_RUNTIME_YAML_BYTES")),
        "oversized runtime.yaml snapshot must fail SecurityBoundary rather than silently truncating, got {err:?}"
    );
    assert_eq!(svc.service_status().await.state, ServiceState::Alert);

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// P0-1: Service-side fail-closed Kill-Switch covers all 4 triggers (`IpMismatch`, 2x `AllFailed`,
/// system proxy enabled during active tunnel, and `mihomo` crash) — hot-reloading a minimal REJECT
/// config when mihomo is alive, never auto-clearing on healthy probes, and invoking the fallback
/// `ManagedProcessTerminator` when mihomo crashes or reload fails.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_1_killswitch_triggers_on_ip_mismatch_all_failed_sysproxy_and_mihomo_crash() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    // --- Trigger 1: IpMismatch -> hot-reloads killswitch REJECT runtime.yaml, locks killswitch_active ---
    {
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let runtime_yaml_path = cfg.runtime_yaml_path.clone();
        let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
            ProbeRoundOutcome::Matched {
                observed_ip: expected,
                host: "probe-primary.example.test".into(),
                attempts: Vec::new(),
            },
            ProbeRoundOutcome::IpMismatch {
                observed_ip: "192.0.2.88".parse().unwrap(),
                expected_ip: expected,
                host: "probe-primary.example.test".into(),
                attempts: Vec::new(),
            },
            ProbeRoundOutcome::Matched {
                observed_ip: expected,
                host: "probe-primary.example.test".into(),
                attempts: Vec::new(),
            },
        ]));
        let terminator = Arc::new(MockProcessTerminator::new());
        let svc = GuardService::with_hooks_and_terminator(
            cfg,
            probe,
            Arc::new(MockEnvOps::clean()),
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap();
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        let started = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(started.state, ServiceState::Ready);

        // Patrol triggers IpMismatch -> Kill-Switch hot-reload!
        let d1 = svc.run_probe_patrol_once().await.unwrap();
        assert!(matches!(d1, ProbeDecision::Alert(_)));
        let st1 = svc.service_status().await;
        assert_eq!(st1.state, ServiceState::Alert);
        assert!(st1.killswitch_active);
        assert!(
            st1.process_alive,
            "mihomo stays alive in REJECT kill-switch mode when hot-reload succeeds"
        );
        let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
        assert!(
            ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"),
            "kill-switch runtime.yaml must block Claude domains with REJECT: {ks_yaml}"
        );
        assert!(
            ks_yaml.contains("IP-CIDR6,::/0,REJECT,no-resolve"),
            "kill-switch runtime.yaml must keep IPv6 REJECT rule"
        );
        assert!(
            ks_yaml.contains("sniffer:"),
            "kill-switch runtime.yaml must keep sniffer active"
        );
        assert!(
            st1.tun_interface_confirmed,
            "Kill-Switch replacement kernel must have confirmed TUN/route evidence"
        );
        assert!(
            terminator.call_count() >= 1,
            "P0-C: Kill-Switch handover must immediately terminate managed Claude apps before stopping old mihomo"
        );

        // Subsequent healthy probe MUST NOT clear kill-switch!
        let d2 = svc.run_probe_patrol_once().await.unwrap();
        assert_eq!(d2, ProbeDecision::Healthy);
        let st2 = svc.service_status().await;
        assert_eq!(st2.state, ServiceState::Alert);
        assert!(st2.killswitch_active);

        svc.tunnel_stop(TunnelStopParams { force: false })
            .await
            .unwrap();
    }

    // --- Trigger 2: System proxy enabled during active tunnel -> patrol engages Kill-Switch ---
    {
        let sub_dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&sub_dir, vk, vec![std::env::current_exe().unwrap()]);
        let runtime_yaml_path = cfg.runtime_yaml_path.clone();
        let env_ops = Arc::new(MockEnvOps::clean());
        let terminator = Arc::new(MockProcessTerminator::new());
        let svc = GuardService::with_hooks_and_terminator(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(expected)),
            Arc::clone(&env_ops) as Arc<dyn EnvOperations>,
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap();
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        let started = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(started.state, ServiceState::Ready);

        // Flip OS system proxy ON mid-session!
        env_ops.set_system_proxy_enabled(true);
        let d_sys = svc.run_probe_patrol_once().await.unwrap();
        assert!(matches!(d_sys, ProbeDecision::Alert(_)));
        let st = svc.service_status().await;
        assert_eq!(st.state, ServiceState::Alert);
        assert!(st.killswitch_active);
        let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
        assert!(ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"));

        svc.tunnel_stop(TunnelStopParams { force: false })
            .await
            .unwrap();
    }

    // --- Trigger 3: mihomo crash (SIGKILL) -> fallback invokes ManagedProcessTerminator ---
    {
        let sub_dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&sub_dir, vk, vec![std::env::current_exe().unwrap()]);
        let state_file = guard_service::mihomo_state_file_path(&cfg.data_dir);
        let terminator = Arc::new(MockProcessTerminator::new());
        let svc = GuardService::with_hooks_and_terminator(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(expected)),
            Arc::new(MockEnvOps::clean()),
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap();
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        let started = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(started.state, ServiceState::Ready);
        assert!(
            state_file.exists(),
            "mihomo.state.json must be persisted after tunnel.start"
        );

        let pid = svc.service_status().await.mihomo_pid.unwrap();
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        // Wait briefly for crash watcher / service_status reap.
        tokio::time::sleep(Duration::from_millis(350)).await;
        let st = svc.service_status().await;
        assert_eq!(st.state, ServiceState::Alert);
        assert!(st.killswitch_active);
        assert!(!st.process_alive);
        assert!(!st.tun_up);
        assert!(
            !state_file.exists(),
            "mihomo.state.json must be cleared after crash reap"
        );
        assert!(
            terminator.call_count() >= 1,
            "mihomo crash MUST invoke fallback ManagedProcessTerminator"
        );
    }
}

/// P0-2 + Review P1-#2: `tunnel.start` and `tunnel.stop` invoke DNS cache flush and expose
/// honest `process_alive`, `tun_interface_confirmed`, `exit_probe_generation`, and `stop_unconfirmed`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_2_tunnel_start_and_stop_flush_dns_cache_and_report_honest_status_fields() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let env_ops = Arc::new(MockEnvOps::clean());
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::clone(&env_ops) as Arc<dyn EnvOperations>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    assert_eq!(env_ops.dns_flush_count(), 0);
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    assert_eq!(
        env_ops.dns_flush_count(),
        1,
        "tunnel.start must flush DNS cache once Ready"
    );

    let st = svc.service_status().await;
    assert!(st.process_alive);
    assert!(st.tun_interface_confirmed);
    assert!(st.exit_probe_generation >= 1);
    assert!(!st.killswitch_active);
    assert!(!st.stop_unconfirmed);

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    assert_eq!(
        env_ops.dns_flush_count(),
        2,
        "tunnel.stop must flush DNS cache to clear stale fake-IP entries"
    );

    let stopped = svc.service_status().await;
    assert_eq!(stopped.state, ServiceState::Stopped);
    assert!(!stopped.process_alive);
    assert!(!stopped.tun_interface_confirmed);
    assert_eq!(stopped.exit_probe_generation, 0);
}

/// P1-3 + TeamKey switch cleanup: cold-start bad `personal_yaml_opt` MUST NOT pollute
/// `rt.personal_yaml`, and importing a new `.teamkey` MUST clear previously stored `personal_yaml`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_3_cold_start_bad_personal_yaml_does_not_pollute_state_and_teamkey_switch_clears_personal_yaml(
) {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk1 = sample_teamkey();
    let sealed1 =
        seal_teamkey_to_json_with_policy(&tk1, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let mut tk2 = sample_teamkey();
    tk2.member_name = "member-switched-2".into();
    let sealed2 =
        seal_teamkey_to_json_with_policy(&tk2, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed1.as_bytes()),
    })
    .await
    .unwrap();

    // 1. Cold start with invalid personal YAML fails, and MUST NOT pollute `rt.personal_yaml`!
    let bad_err = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: Some("proxies: [::invalid_yaml\n".into()),
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_err, ServiceError::ConfigCompile(_)));

    // Retry tunnel.start with `personal_yaml_opt: None` -> MUST SUCCEED cleanly (not poisoned!).
    let clean_start = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(clean_start.state, ServiceState::Ready);

    // Apply a valid personal subscription containing marker node `PersonalOnlyMarker`.
    svc.subscription_apply(SubscriptionApplyParams {
        personal_yaml: r#"
proxies:
  - name: "PersonalOnlyMarker"
    type: ss
    server: 198.51.100.55
    port: 8388
    cipher: aes-256-gcm
    password: secret-personal-pass
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - PersonalOnlyMarker
rules:
  - MATCH,Daily
"#
        .into(),
    })
    .await
    .unwrap();

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();

    // 2. Import new `.teamkey` -> MUST clear previous `personal_yaml`!
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed2.as_bytes()),
    })
    .await
    .unwrap();

    let restarted = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(restarted.state, ServiceState::Ready);
    let after_switch_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(
        !after_switch_yaml.contains("PersonalOnlyMarker"),
        "switching .teamkey must clear previous personal_yaml so stale nodes never carry over"
    );

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// Review P1-#2: Tri-state `DetectionState::Unknown` (for conflicts) and `DetectionState::Enabled`
/// (for system proxy) MUST block `tunnel.start` fail-closed.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn review_p1_2_unknown_env_and_enabled_sysproxy_block_tunnel_start_fail_closed() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    // 1. Enabled system proxy blocks tunnel.start!
    let env_sysproxy = Arc::new(MockEnvOps::clean());
    env_sysproxy.set_system_proxy_enabled(true);
    let cfg1 = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc1 = GuardService::with_hooks(
        cfg1,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        env_sysproxy,
    )
    .unwrap();
    svc1.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let err1 = svc1
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err1, ServiceError::ConflictDetected(ref m) if m.contains("系统代理")),
        "enabled system proxy must block tunnel.start fail-closed, got {err1:?}"
    );

    // 2. Unknown conflict detection state blocks tunnel.start fail-closed!
    let dir2 = TempDir::new().unwrap();
    let mut env_unknown = MockEnvOps::clean();
    env_unknown.conflict_detection_unknown = true;
    let cfg2 = build_test_service_config(&dir2, vk, vec![std::env::current_exe().unwrap()]);
    let svc2 = GuardService::with_hooks(
        cfg2,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(env_unknown),
    )
    .unwrap();
    svc2.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let err2 = svc2
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err2, ServiceError::ConflictDetected(ref m) if m.contains("Unknown")),
        "Unknown conflict detection state must block tunnel.start fail-closed, got {err2:?}"
    );
}

/// Zero-secret regression test for `diagnostics.bundle`: MUST NEVER leak relay IP, UUID, Reality
/// public_key, short_id, personal subscription URL, or personal proxy password.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_4_diagnostics_bundle_never_leaks_relay_ip_uuid_sub_url_or_proxy_password() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let relay_ip = tk.relay.server.clone();
    let relay_uuid = tk.relay.uuid.clone();
    let relay_pubkey = tk.relay.public_key.clone();
    let relay_short_id = tk.relay.short_id.clone();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let secret_proxy_pass = "SuperSecretAirportPass98765";
    let secret_sub_token = "airport-secret-token-xyz999";
    svc.tunnel_start(TunnelStartParams {
        personal_yaml_opt: Some(format!(
            r#"
proxies:
  - name: "HK-Secret-Node"
    type: ss
    server: 198.51.100.66
    port: 8388
    cipher: aes-256-gcm
    password: "{secret_proxy_pass}"
proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - HK-Secret-Node
rules:
  - DOMAIN-SUFFIX,example.org,Daily
  - MATCH,Daily
# https://my-airport.example.test/sub?token={secret_sub_token}
"#
        )),
    })
    .await
    .unwrap();

    let bundle = svc.diagnostics_bundle().await;
    let serialized = serde_json::to_string(&bundle).unwrap();
    for secret in [
        relay_ip.as_str(),
        relay_uuid.as_str(),
        relay_pubkey.as_str(),
        relay_short_id.as_str(),
        secret_proxy_pass,
        secret_sub_token,
        "super-secret-probe-token-1",
        "super-secret-probe-token-2",
    ] {
        assert!(
            !serialized.contains(secret),
            "diagnostics.bundle leaked secret `{secret}`: {serialized}"
        );
    }

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_start_retries_reports_missing_cidr_and_interrupts_on_stop_or_child_exit() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let env = Arc::new(MockEnvOps {
        item80_structured: true,
        ..MockEnvOps::clean()
    });
    let svc = Arc::new(
        GuardService::with_hooks(
            build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]),
            Arc::new(ScriptedProbeRunner::always_match(
                "198.51.100.95".parse().unwrap(),
            )),
            env.clone(),
        )
        .unwrap(),
    );
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let start = || {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move {
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap()
        })
    };
    let wait_for_pid = || async {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let pid = env.item80_observed_pid.load(Ordering::SeqCst);
                if pid > 0 {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    };

    env.tun_route_confirmed_override
        .store(false, Ordering::SeqCst);
    let delayed = start();
    wait_for_pid().await;
    assert_ne!(svc.service_status().await.state, ServiceState::Ready);
    env.tun_route_confirmed_override
        .store(true, Ordering::SeqCst);
    assert_eq!(delayed.await.unwrap().state, ServiceState::Ready);
    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();

    env.tun_route_confirmed_override
        .store(false, Ordering::SeqCst);
    env.item80_observed_pid.store(0, Ordering::SeqCst);
    let cancelled = start();
    wait_for_pid().await;
    tokio::time::timeout(
        Duration::from_secs(2),
        svc.tunnel_stop(TunnelStopParams { force: false }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(cancelled
        .await
        .unwrap()
        .warnings
        .iter()
        .any(|w| w.contains("取消")));

    env.item80_observed_pid.store(0, Ordering::SeqCst);
    let exited = start();
    let pid = wait_for_pid().await;
    // PID belongs to this test's pinned mock child and was observed by its verifier.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
    let exited = tokio::time::timeout(Duration::from_secs(2), exited)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exited.state, ServiceState::Alert);
    assert!(exited.warnings.iter().any(|w| w.contains("提前退出")));

    let timeout = start().await.unwrap();
    assert_eq!(timeout.state, ServiceState::Alert);
    let status = svc.service_status().await;
    assert!(!status.tun_interface_confirmed && status.killswitch_active && !status.process_alive);
    let failure = status.last_error.unwrap();
    assert!(failure.contains("收敛超时") && failure.contains("IPv4 缺失 CIDR=[1.1.1.0/24]"));
    assert!(failure.contains("expected_ipv6=true") && failure.contains("耗时="));
    assert!(timeout.warnings.contains(&failure));
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
async fn item80_r2_service(
    dir: &TempDir,
    env: Arc<MockEnvOps>,
    terminator: Arc<dyn guard_service::ManagedProcessTerminator>,
    probe: impl ExitProbeRunner + 'static,
    sink: impl FnMut(&str) + Send + 'static,
) -> GuardService {
    let (sk, vk) = generate_keypair().unwrap();
    let sealed = seal_teamkey_to_json_with_policy(
        &sample_teamkey(),
        &sk,
        ValidationPolicy::allow_documentation(),
    )
    .unwrap();
    let service = GuardService::with_hooks_and_terminator(
        build_test_service_config(dir, vk, vec![std::env::current_exe().unwrap()]),
        Arc::new(probe),
        env,
        terminator,
    )
    .unwrap()
    .with_tun_diagnostic_sink(sink);
    service
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
    service
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn scoped_uplink_start_refuses_unverified_paths_before_launch() {
    let links = include_str!("fixtures/air_scoped_ifconfig.txt");
    let routes = include_str!("fixtures/air_scoped_ipv4.txt");
    for (fixture, reason) in [
        (
            AirUplinkFixture {
                links: Some(links.replace("status: active", "status: inactive")),
                ..Default::default()
            },
            MacosUplinkError::LinkInactive,
        ),
        (
            AirUplinkFixture {
                links: Some(links.replace("inet 192.168.74.20", "inet6 fe80::20")),
                ..Default::default()
            },
            MacosUplinkError::NoIpv4,
        ),
        (
            AirUplinkFixture {
                lookup: Some("gateway: 192.168.74.2\ninterface: en0".into()),
                ..Default::default()
            },
            MacosUplinkError::GatewayMismatch,
        ),
        (
            AirUplinkFixture {
                lookup: Some("gateway: 192.168.74.1\ninterface: utun13".into()),
                ..Default::default()
            },
            MacosUplinkError::InterfaceMismatch,
        ),
        (
            AirUplinkFixture {
                routes: Some(format!("{routes}default 192.168.74.2 UGScI en0\n")),
                ..Default::default()
            },
            MacosUplinkError::ConflictingDefaults,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            air_uplink: Some(fixture),
            ..MockEnvOps::clean()
        });
        let svc = item80_r2_service(
            &dir,
            env,
            Arc::new(MockProcessTerminator::new()),
            ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
            |_| {},
        )
        .await;
        let error = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), ServiceError::from(reason).to_string());
        assert!(!svc.config().runtime_yaml_path.exists());
        let status = svc.service_status().await;
        assert_eq!(status.state, ServiceState::Alert);
        assert_eq!(status.mihomo_pid, None);
        assert!(
            !status.process_alive && !status.tun_interface_confirmed && status.killswitch_active
        );
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct AirCountedProbe {
    calls: Arc<AtomicUsize>,
    scripted: ScriptedProbeRunner,
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl ExitProbeRunner for AirCountedProbe {
    fn run_round<'a>(
        &'a self,
        urls: &'a [String],
        expected_ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.scripted.run_round(urls, expected_ip)
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn scoped_uplink_start_cancellation_does_not_wait_for_stalled_recheck() {
    use guard_service::peer_auth::RpcSessionContext;

    for after_probe in [false, true] {
        for interruption in ["stop", "shutdown", "revocation"] {
            let dir = TempDir::new().unwrap();
            let entered = Arc::new(tokio::sync::Notify::new());
            let (release, paused) = std::sync::mpsc::channel();
            // Each full proof queries the route twice. TUN confirmation also refreshes it.
            let lookup_number = if after_probe { 7 } else { 3 };
            let env = Arc::new(MockEnvOps {
                air_uplink: Some(AirUplinkFixture {
                    pause: Some(AirLookupPause {
                        lookup_number,
                        entered: entered.clone(),
                        release: StdMutex::new(paused),
                    }),
                    ..Default::default()
                }),
                ..MockEnvOps::clean()
            });
            let calls = Arc::new(AtomicUsize::new(0));
            let (events, mut logged) = tokio::sync::mpsc::unbounded_channel();
            let svc = Arc::new(
                item80_r2_service(
                    &dir,
                    env.clone(),
                    Arc::new(MockProcessTerminator::new()),
                    AirCountedProbe {
                        calls: calls.clone(),
                        scripted: ScriptedProbeRunner::always_match(
                            "198.51.100.95".parse().unwrap(),
                        ),
                    },
                    |_| {},
                )
                .await
                .with_tun_lifecycle_sink(move |record| {
                    let _ = events.send(record.to_owned());
                    Ok(())
                }),
            );
            let (session_tx, session_rx) = watch::channel(SessionEpochState::snapshot_live(0));
            let start = tokio::spawn({
                let svc = svc.clone();
                async move {
                    let ctx = RpcSessionContext::new(0, session_rx);
                    svc.handle_rpc_request_with_session(
                        RpcRequest::new(RpcId::Number(1), methods::TUNNEL_START, None),
                        Some(&ctx),
                    )
                    .await
                }
            });
            tokio::time::timeout(Duration::from_secs(3), entered.notified())
                .await
                .unwrap();
            let pending = svc.service_status().await;
            assert_eq!(
                pending.state,
                if after_probe {
                    ServiceState::Verifying
                } else {
                    ServiceState::Starting
                }
            );
            assert_eq!(pending.process_alive, after_probe);
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(after_probe));

            match interruption {
                "stop" => {
                    let stop = tokio::time::timeout(
                        Duration::from_secs(2),
                        svc.tunnel_stop(TunnelStopParams { force: false }),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert_eq!(stop.state, ServiceState::Stopped);
                }
                "shutdown" => svc.begin_shutdown(),
                "revocation" => {
                    session_tx.send_modify(|state| state.epoch = 1);
                }
                _ => unreachable!(),
            }
            let response = tokio::time::timeout(Duration::from_secs(2), start)
                .await
                .unwrap()
                .unwrap();
            if interruption == "revocation" {
                assert_eq!(
                    response.error().unwrap().code,
                    error_codes::UNAUTHORIZED_PEER
                );
            } else if after_probe {
                let result: TunnelStartResult =
                    serde_json::from_value(response.result().unwrap().clone()).unwrap();
                assert!(!result.ok);
                assert_eq!(result.state, ServiceState::Stopped);
            } else {
                assert!(response.error().is_some());
            }
            let stopped = svc.service_status().await;
            let expected_state = stopped.state;
            assert!(
                expected_state == ServiceState::Stopped
                    || (after_probe
                        && interruption == "revocation"
                        && expected_state == ServiceState::Alert),
                "{interruption} after_probe={after_probe}: {:?}",
                stopped.last_error
            );
            assert!(
                stopped.mihomo_pid.is_none()
                    && !stopped.process_alive
                    && !stopped.tun_interface_confirmed
            );
            assert_eq!(stopped.exit_probe_generation, 0);

            // A late successful result must never restore the canceled start.
            release.send(()).unwrap();
            let fixture = env.air_uplink.as_ref().unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while fixture.lookups.load(Ordering::SeqCst) <= lookup_number {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(svc.service_status().await.state, expected_state);
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(after_probe));
            if !after_probe {
                while let Ok(line) = logged.try_recv() {
                    assert_ne!(
                        serde_json::from_str::<serde_json::Value>(&line).unwrap()["event"],
                        "mihomo_spawn"
                    );
                }
            }
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn scoped_uplink_start_reaches_initial_probe_and_preserves_probe_gate() {
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let wrong = "192.0.2.48".parse().unwrap();
    let host = "probe-primary.example.test";
    let url = format!("https://{host}/ip");
    let attempt = |result| vec![ProbeAttempt::new(&url, result, Duration::ZERO)];
    for (outcome, decision, attempt_outcome, ready) in [
        (
            ProbeRoundOutcome::Matched {
                observed_ip: expected,
                host: host.into(),
                attempts: attempt(Ok(expected)),
            },
            "healthy",
            "matched",
            true,
        ),
        (
            ProbeRoundOutcome::IpMismatch {
                observed_ip: wrong,
                expected_ip: expected,
                host: host.into(),
                attempts: attempt(Ok(wrong)),
            },
            "alert",
            "ip_mismatch",
            false,
        ),
        (
            ProbeRoundOutcome::AllFailed {
                attempts: attempt(Err(ProbeError::Dns)),
            },
            "retry",
            "failed",
            false,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            air_uplink: Some(AirUplinkFixture::default()),
            ..MockEnvOps::clean()
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let svc = item80_r2_service(
            &dir,
            env.clone(),
            Arc::new(MockProcessTerminator::new()),
            ScriptedProbeRunner::sequence(vec![outcome]),
            |_| {},
        )
        .await
        .with_tun_lifecycle_sink(move |record| {
            let _ = tx.send(record.to_owned());
            Ok(())
        });
        let result = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(result.ok, ready);
        assert_eq!(
            result.state,
            if ready {
                ServiceState::Ready
            } else {
                ServiceState::Alert
            }
        );
        let (tun, probe) = tokio::time::timeout(Duration::from_secs(1), async {
            let mut tun = None;
            let mut binding = None;
            while let Some(line) = rx.recv().await {
                let Ok(record) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                if record["mode"] != "start" {
                    continue;
                }
                if record["event"] == "macos_uplink_verified" {
                    assert_eq!(record["detail"]["interface"], "en0");
                    assert_eq!(record["detail"]["scoped"], true);
                    binding = Some(record["pid"].clone());
                }
                if record["event"] == "tun_confirmed" {
                    assert_eq!(record["detail"]["interface"], "utun14");
                    tun = Some(record["pid"].clone());
                    assert_eq!(tun, binding);
                }
                if record["event"] == "exit_probe"
                    && record["detail"]["phase"] == "initial_attempt_1"
                {
                    return (tun.expect("TUN proof before probe"), record);
                }
            }
            panic!("missing initial probe event");
        })
        .await
        .unwrap();
        assert_eq!(tun, probe["pid"]);
        let binding = &probe["detail"]["route_binding"];
        assert_eq!(binding["kind"], "relay_route_inference");
        assert_eq!(binding["source"], "macos_scoped_route_get");
        assert_eq!(binding["selected_interface"], "en0");
        assert_eq!(binding["next_hop"], "192.168.74.1");
        assert!(binding["sampled_at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(
            probe["detail"]["attempts"][0]["evidence"]["connection"]["egress_interface"],
            "unknown"
        );
        assert_eq!(probe["detail"]["decision"], decision);
        assert_eq!(probe["detail"]["attempts"][0]["outcome"], attempt_outcome);
        if decision == "retry" {
            assert_eq!(probe["detail"]["attempts"][0]["error_kind"], "dns");
        }
        if ready {
            assert_eq!(probe["detail"]["observed_ip"], expected.to_string());
            assert_eq!(
                svc.service_status().await.mihomo_pid.map(u64::from),
                tun.as_u64()
            );
            let yaml = fs::read_to_string(&svc.config().runtime_yaml_path).unwrap();
            let config: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(
                config["proxies"][0]["server"].as_str(),
                Some("203.0.113.10")
            );
            assert_eq!(config["interface-name"].as_str(), Some("en0"));
            assert_eq!(
                config["tun"]["auto-detect-interface"].as_bool(),
                Some(false)
            );
            let before = env
                .air_uplink
                .as_ref()
                .unwrap()
                .lookups
                .load(Ordering::SeqCst);
            svc.subscription_apply(SubscriptionApplyParams {
                personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
            })
            .await
            .unwrap();
            assert_eq!(svc.service_status().await.state, ServiceState::Ready);
            assert!(
                env.air_uplink
                    .as_ref()
                    .unwrap()
                    .lookups
                    .load(Ordering::SeqCst)
                    > before
            );
        } else {
            let status = svc.service_status().await;
            assert!(status.killswitch_active && status.tun_interface_confirmed);
            assert_ne!(status.mihomo_pid.map(u64::from), tun.as_u64());
            let yaml = fs::read_to_string(&svc.config().runtime_yaml_path).unwrap();
            assert!(yaml.contains("interface-name: en0") && yaml.contains("proxies: []"));
        }
        svc.tunnel_stop(TunnelStopParams { force: true })
            .await
            .unwrap();
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn scoped_uplink_tun_confirmation_rejects_changed_route_or_public_conflict() {
    for changed in [true, false] {
        let dir = TempDir::new().unwrap();
        let routes = include_str!("fixtures/air_scoped_ipv4.txt");
        let env = Arc::new(MockEnvOps {
            air_uplink: Some(AirUplinkFixture {
                changed_during_tun: AtomicBool::new(changed),
                routes: (!changed).then(|| format!("{routes}1.1.1/24 link#25 US utun13\n")),
                ..Default::default()
            }),
            ..MockEnvOps::clean()
        });
        let svc = item80_r2_service(
            &dir,
            env,
            Arc::new(MockProcessTerminator::new()),
            ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
            |_| {},
        )
        .await;
        let result = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(result.state, ServiceState::Alert);
        let status = svc.service_status().await;
        assert!(!status.process_alive && !status.tun_interface_confirmed);
        let detail = status.last_error.unwrap();
        let reason = if changed {
            "作用域路由返回的网关不符"
        } else {
            "竞争路由 1.1.1.0/24 经 utun13"
        };
        assert!(detail.contains(reason), "{detail}");
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
fn item80_r2_mismatch_probe() -> ScriptedProbeRunner {
    let expected = "198.51.100.95".parse().unwrap();
    ScriptedProbeRunner::sequence(vec![
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe.example.test".into(),
            attempts: Vec::new(),
        },
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.48".parse().unwrap(),
            expected_ip: expected,
            host: "probe.example.test".into(),
            attempts: Vec::new(),
        },
    ])
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r2_competing_routes_reject_normal_and_killswitch_replacement() {
    for replacement in [false, true] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            item80_structured: true,
            ..MockEnvOps::clean()
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let svc = item80_r2_service(
            &dir,
            env.clone(),
            Arc::new(MockProcessTerminator::new()),
            item80_r2_mismatch_probe(),
            move |message| {
                let _ = tx.send(message.to_owned());
            },
        )
        .await;
        if replacement {
            let start = svc
                .tunnel_start(TunnelStartParams {
                    personal_yaml_opt: None,
                })
                .await
                .unwrap();
            assert_eq!(start.state, ServiceState::Ready);
        }
        env.item80_competing_route.store(true, Ordering::SeqCst);
        if replacement {
            assert!(matches!(
                svc.run_probe_patrol_once().await.unwrap(),
                ProbeDecision::Alert(_)
            ));
        } else {
            let start = svc
                .tunnel_start(TunnelStartParams {
                    personal_yaml_opt: None,
                })
                .await
                .unwrap();
            assert_eq!(start.state, ServiceState::Alert);
            assert!(!start.ok);
        }
        let status = svc.service_status().await;
        assert!(
            status.killswitch_active && !status.tun_interface_confirmed && !status.process_alive
        );
        for report in [
            status.last_error.unwrap(),
            tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap(),
        ] {
            assert!(report.contains("竞争路由 1.1.1.0/24 经 utun10"), "{report}");
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct Item80R2FailingTerminator;
#[cfg(all(unix, not(feature = "release-trust-root")))]
impl guard_service::ManagedProcessTerminator for Item80R2FailingTerminator {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        Err(ServiceError::Internal(
            "synthetic failed termination".into(),
        ))
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
async fn item80_r2_exercise_uplink_reload(unavailable: bool) {
    let expected = if unavailable { usize::MAX } else { 8 };
    let paths = [
        "subscription",
        "in-place",
        "replace",
        "subscription-in-place",
    ];
    for path in paths.into_iter().take(if unavailable { 4 } else { 3 }) {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps::clean());
        env.item80_uplink.store(1, Ordering::SeqCst);
        let term: Arc<dyn guard_service::ManagedProcessTerminator> = if path.ends_with("in-place") {
            Arc::new(Item80R2FailingTerminator)
        } else {
            Arc::new(MockProcessTerminator::new())
        };
        let probe = if path.starts_with("subscription") {
            ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap())
        } else {
            item80_r2_mismatch_probe()
        };
        let svc = item80_r2_service(&dir, env.clone(), term, probe, |_| {}).await;
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let status = svc.service_status().await;
        let read_binding = || {
            // Only inspect the synthetic config's two expected fields.
            let yaml = fs::read_to_string(&svc.config().runtime_yaml_path).unwrap();
            yaml.lines()
                .map(str::trim)
                .filter(|line| {
                    line.starts_with("interface-name:")
                        || line.starts_with("auto-detect-interface:")
                })
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read_binding(),
            ["interface-name: en0", "auto-detect-interface: false"]
        );
        env.item80_uplink.store(expected, Ordering::SeqCst);
        if path == "subscription" || path == "subscription-in-place" {
            let result = svc
                .subscription_apply(SubscriptionApplyParams {
                    personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
                })
                .await;
            assert_eq!(result.is_ok(), !unavailable, "{path}");
        } else {
            assert!(matches!(
                svc.run_probe_patrol_once().await.unwrap(),
                ProbeDecision::Alert(_)
            ));
        }
        let after = svc.service_status().await;
        if unavailable {
            assert_eq!(after.state, ServiceState::Alert, "{path}");
            assert!(
                after.killswitch_active && !after.tun_interface_confirmed,
                "{path}"
            );
            assert!(after.last_error.unwrap().contains("物理上联"), "{path}");
            assert_eq!(
                after.mihomo_pid,
                if path.ends_with("in-place") {
                    status.mihomo_pid
                } else {
                    None
                },
                "{path}"
            );
            assert_eq!(
                read_binding(),
                ["interface-name: en0", "auto-detect-interface: false"],
                "{path}"
            );
        } else {
            assert_eq!(
                read_binding(),
                ["interface-name: en7", "auto-detect-interface: false"],
                "{path}"
            );
            assert!(
                after.process_alive && after.tun_interface_confirmed,
                "{path}"
            );
            if path == "replace" {
                assert_ne!(after.mihomo_pid, status.mihomo_pid);
            } else {
                assert_eq!(after.mihomo_pid, status.mihomo_pid, "{path}");
            }
        }
        // In the intentionally failing terminator cases, release the mock via
        // explicit child exit before ordinary service cleanup.
        if path.ends_with("in-place") {
            if let Some(pid) = after.mihomo_pid {
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
                tokio::time::timeout(Duration::from_secs(2), async {
                    while svc.service_status().await.process_alive {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
            }
        } else {
            svc.tunnel_stop(TunnelStopParams { force: true })
                .await
                .unwrap();
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r2_hot_reload_and_killswitch_reselect_changed_uplink() {
    item80_r2_exercise_uplink_reload(false).await;
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r2_hot_reload_and_killswitch_fail_closed_with_only_vpn_uplink() {
    item80_r2_exercise_uplink_reload(true).await;
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
fn item80_r3_reload_params() -> SubscriptionApplyParams {
    SubscriptionApplyParams {
        personal_yaml: "rules:\n  - MATCH,DIRECT\n".into(),
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
fn item80_r3_reload_log(svc: &GuardService) -> PathBuf {
    PathBuf::from(format!(
        "{}.reloads.log",
        svc.config().runtime_yaml_path.display()
    ))
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct Item80R3HoldTermination {
    entered: Arc<tokio::sync::Notify>,
    release: StdMutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl guard_service::ManagedProcessTerminator for Item80R3HoldTermination {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        self.entered.notify_one();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        Ok(vec![90001])
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r3_uplink_change_revokes_proofs_when_pre_put_validation_fails() {
    for damage_integrity in [false, true] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps::clean());
        env.item80_uplink.store(1, Ordering::SeqCst);
        let entered = Arc::new(tokio::sync::Notify::new());
        let (release, blocked) = std::sync::mpsc::channel();
        let svc = Arc::new(
            item80_r2_service(
                &dir,
                env.clone(),
                Arc::new(Item80R3HoldTermination {
                    entered: entered.clone(),
                    release: StdMutex::new(blocked),
                }),
                ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
                |_| {},
            )
            .await,
        );
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        assert_ne!(svc.service_status().await.exit_probe_generation, 0);
        env.item80_uplink.store(8, Ordering::SeqCst);
        let mut params = item80_r3_reload_params();
        if damage_integrity {
            fs::write(
                svc.config().data_dir.join("geoip.metadb"),
                b"tampered synthetic Geo",
            )
            .unwrap();
        } else {
            // Ordinary YAML syntax errors are deliberately passed through
            // by the fetcher to the protected config compiler.
            params.personal_yaml = "rules: [\n".into();
        }
        let apply = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move { svc.subscription_apply(params).await }
        });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        let status = svc.service_status().await;
        assert_eq!(
            status.state,
            ServiceState::Alert,
            "integrity={damage_integrity}"
        );
        assert!(!status.tun_interface_confirmed);
        assert_eq!(status.exit_probe_generation, 0);
        assert!(status.killswitch_active && status.process_alive);
        assert!(!item80_r3_reload_log(&svc).exists());
        release.send(()).unwrap();
        let err = apply.await.unwrap().unwrap_err();
        if damage_integrity {
            assert!(matches!(err, ServiceError::Integrity { .. }), "{err}");
        } else {
            assert!(matches!(err, ServiceError::ConfigCompile(_)), "{err}");
        }
        assert!(!svc.service_status().await.process_alive);
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r3_competing_routes_after_put_reject_hot_reload_and_inplace_killswitch() {
    for inplace in [false, true] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            item80_structured: true,
            ..MockEnvOps::clean()
        });
        env.item80_uplink.store(1, Ordering::SeqCst);
        let svc = item80_r2_service(
            &dir,
            env.clone(),
            Arc::new(Item80R2FailingTerminator),
            item80_r2_mismatch_probe(),
            |_| {},
        )
        .await;
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let pid = svc.service_status().await.mihomo_pid.unwrap();
        env.item80_uplink.store(8, Ordering::SeqCst);
        env.item80_competing_route.store(true, Ordering::SeqCst);
        if inplace {
            assert!(matches!(
                svc.run_probe_patrol_once().await.unwrap(),
                ProbeDecision::Alert(_)
            ));
        } else {
            let err = svc
                .subscription_apply(item80_r3_reload_params())
                .await
                .unwrap_err();
            assert!(err.to_string().contains("1.1.1.0/24 经 utun10"));
        }
        let puts = fs::read_to_string(item80_r3_reload_log(&svc)).unwrap();
        assert_eq!(puts.lines().count(), if inplace { 1 } else { 2 });
        let status = svc.service_status().await;
        assert_eq!(status.state, ServiceState::Alert);
        assert!(status.killswitch_active && !status.tun_interface_confirmed);
        assert_eq!(status.exit_probe_generation, 0);
        assert_eq!(
            status.mihomo_pid,
            Some(pid),
            "unconfirmed app termination must preserve the old child"
        );
        assert!(status.last_error.unwrap().contains("1.1.1.0/24 经 utun10"));
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
        tokio::time::timeout(Duration::from_secs(2), async {
            while svc.service_status().await.process_alive {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct Item80R3GatedProbe {
    calls: AtomicUsize,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl ExitProbeRunner for Item80R3GatedProbe {
    fn run_round<'a>(
        &'a self,
        _urls: &'a [String],
        expected_ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        Box::pin(async move {
            if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            ProbeRoundOutcome::Matched {
                observed_ip: expected_ip,
                host: "probe.example.test".into(),
                attempts: Vec::new(),
            }
        })
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r3_hot_reload_ready_waits_for_fresh_route_and_exit_proofs() {
    let dir = TempDir::new().unwrap();
    let env = Arc::new(MockEnvOps {
        item80_structured: true,
        ..MockEnvOps::clean()
    });
    env.item80_uplink.store(1, Ordering::SeqCst);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let svc = Arc::new(
        item80_r2_service(
            &dir,
            env.clone(),
            Arc::new(MockProcessTerminator::new()),
            Item80R3GatedProbe {
                calls: AtomicUsize::new(0),
                entered: entered.clone(),
                release: release.clone(),
            },
            |_| {},
        )
        .await,
    );
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let before = svc.service_status().await;
    env.item80_uplink.store(8, Ordering::SeqCst);
    env.item80_observed_pid.store(0, Ordering::SeqCst);
    let apply = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.subscription_apply(item80_r3_reload_params()).await }
    });
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .unwrap();
    let pending = svc.service_status().await;
    assert_eq!(pending.state, ServiceState::Alert);
    assert!(!pending.tun_interface_confirmed);
    assert_eq!(pending.exit_probe_generation, 0);
    assert_eq!(
        Some(env.item80_observed_pid.load(Ordering::SeqCst) as u32),
        before.mihomo_pid
    );
    assert!(item80_r3_reload_log(&svc).exists());
    assert!(svc.run_probe_patrol_once().await.is_err());
    release.notify_one();
    assert!(apply.await.unwrap().unwrap().ok);
    let ready = svc.service_status().await;
    assert_eq!(ready.state, ServiceState::Ready);
    assert!(ready.tun_interface_confirmed);
    assert_eq!(ready.mihomo_pid, before.mihomo_pid);
    assert_ne!(ready.exit_probe_generation, before.exit_probe_generation);
    assert_ne!(ready.exit_probe_generation, 0);
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
fn item80_r4_node(name: &str) -> SubscriptionApplyParams {
    SubscriptionApplyParams {
        personal_yaml: format!(
            "proxies:\n  - name: {name}\n    type: socks5\n    server: 198.51.100.77\n    port: 1080\n\
             proxy-groups:\n  - name: Daily\n    type: select\n    proxies: [{name}]\nrules:\n  - MATCH,Daily\n"
        ),
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
async fn item80_r4_wait_gate(svc: &GuardService, phase: &str) -> PathBuf {
    let prefix = format!("{}.r4-{phase}", svc.config().runtime_yaml_path.display());
    let entered = PathBuf::from(format!("{prefix}-entered"));
    tokio::time::timeout(Duration::from_secs(3), async {
        while !entered.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    PathBuf::from(format!("{prefix}-release"))
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r4_revoked_rebind_before_put_protects_same_child_and_ignores_stale_owner() {
    use guard_service::peer_auth::RpcSessionContext;
    for scenario in [
        "revoked",
        "revoked-write-failure",
        "revoked-during-put",
        "stale-child",
    ] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps::clean());
        env.item80_uplink.store(1, Ordering::SeqCst);
        let terminator = Arc::new(MockProcessTerminator::new());
        let (svc, mut events) = probe_retry_logging::capture_stdout(
            item80_r2_service(
                &dir,
                env.clone(),
                terminator.clone(),
                ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
                |_| {},
            )
            .await,
        );
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let pid = svc.service_status().await.mihomo_pid.unwrap();
        let (session_tx, session_rx) = watch::channel(SessionEpochState {
            epoch: 0,
            active_unix_uid: Some(unsafe { libc::geteuid() }),
            active_unix_console_stamp: None,
            active_windows_sid: None,
            active_windows_session_id: None,
            active_windows_auth_id: None,
        });
        let in_put = scenario == "revoked-during-put";
        if !in_put {
            env.item80_uplink.store(8, Ordering::SeqCst);
        }
        let apply = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                let ctx = RpcSessionContext::new(0, session_rx);
                let params = item80_r4_node(if in_put {
                    "R4PutSuccess"
                } else {
                    "R4ValidateGate"
                });
                let req = RpcRequest::new(
                    RpcId::Number(4),
                    methods::SUBSCRIPTION_APPLY,
                    serde_json::to_value(params).unwrap().as_object().cloned(),
                );
                svc.handle_rpc_request_with_session(req, Some(&ctx)).await
            }
        });
        let release = item80_r4_wait_gate(&svc, if in_put { "put" } else { "validate" }).await;
        let status = svc.service_status().await;
        assert_eq!(status.state, ServiceState::Alert);
        assert!(!status.tun_interface_confirmed && status.exit_probe_generation == 0);
        assert_eq!(status.mihomo_pid, Some(pid));
        assert_eq!(terminator.call_count(), 0);
        assert_eq!(item80_r3_reload_log(&svc).exists(), in_put);

        if scenario == "revoked-write-failure" {
            // Replace the final target with a directory while mihomo -t is blocked.
            // The worker already created its temporary YAML; final persist must fail.
            fs::remove_file(&svc.config().runtime_yaml_path).unwrap();
            fs::create_dir(&svc.config().runtime_yaml_path).unwrap();
        }
        if scenario == "stale-child" {
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
            tokio::time::timeout(Duration::from_secs(2), async {
                while svc.service_status().await.process_alive || terminator.call_count() == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }
        session_tx.send_modify(|state| state.epoch = 1);
        if !in_put {
            fs::write(release, []).unwrap();
        }
        // For the in-flight PUT, deliberately leave the controller response
        // blocked; revocation must trigger protection without that response.
        let response = tokio::time::timeout(Duration::from_secs(2), apply)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error().unwrap().code,
            error_codes::UNAUTHORIZED_PEER
        );
        if scenario != "stale-child" {
            let stopped = probe_retry_logging::next_event(&mut events, "tunnel_stopped").await;
            assert_eq!(stopped["detail"]["reason"], "session_revoked");
            assert_eq!(stopped["detail"]["old_pid"], pid);
            assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
        }
        let puts = fs::read_to_string(item80_r3_reload_log(&svc)).unwrap_or_default();
        assert_eq!(puts.lines().count(), usize::from(in_put), "{scenario}");
        let status = svc.service_status().await;
        assert!(
            status.killswitch_active && !status.process_alive && !status.tun_interface_confirmed,
            "{scenario}"
        );
        assert_eq!(status.exit_probe_generation, 0);
        assert_eq!(
            terminator.call_count(),
            1,
            "stale cleanup must not terminate applications again"
        );
        let error = status.last_error.unwrap();
        let expected = match scenario {
            "revoked" => "写盘后会话",
            "revoked-write-failure" => "写入 runtime.yaml 失败",
            "revoked-during-put" => "PUT 失败",
            _ => "内核异常退出",
        };
        assert!(error.contains(expected), "{scenario}: {error}");
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r4_same_uplink_put_hides_proofs_and_revalidates_success_and_rollback() {
    for (reject, competing_rollback) in [(false, false), (true, false), (true, true)] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            item80_structured: true,
            ..MockEnvOps::clean()
        });
        env.item80_uplink.store(1, Ordering::SeqCst);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release_probe = Arc::new(tokio::sync::Notify::new());
        let terminator = Arc::new(MockProcessTerminator::new());
        let svc = Arc::new(
            item80_r2_service(
                &dir,
                env.clone(),
                terminator.clone(),
                Item80R3GatedProbe {
                    calls: AtomicUsize::new(0),
                    entered: entered.clone(),
                    release: release_probe.clone(),
                },
                |_| {},
            )
            .await,
        );
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let before = svc.service_status().await;
        let original_config = fs::read(&svc.config().runtime_yaml_path).unwrap();
        env.item80_observed_pid.store(0, Ordering::SeqCst);
        let apply = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                svc.subscription_apply(item80_r4_node(if reject {
                    "R4PutReject"
                } else {
                    "R4PutSuccess"
                }))
                .await
            }
        });
        let release = item80_r4_wait_gate(&svc, "put").await;
        let pending = svc.service_status().await;
        assert_eq!(pending.state, ServiceState::Alert);
        assert!(!pending.tun_interface_confirmed && pending.exit_probe_generation == 0);
        assert_eq!(pending.mihomo_pid, before.mihomo_pid);
        assert_eq!(env.item80_observed_pid.load(Ordering::SeqCst), 0);
        env.item80_competing_route
            .store(competing_rollback, Ordering::SeqCst);
        fs::write(release, []).unwrap();

        if !competing_rollback {
            tokio::time::timeout(Duration::from_secs(3), entered.notified())
                .await
                .unwrap();
            let probing = svc.service_status().await;
            assert_eq!(probing.state, ServiceState::Alert);
            assert!(!probing.tun_interface_confirmed && probing.exit_probe_generation == 0);
            assert_eq!(
                Some(env.item80_observed_pid.load(Ordering::SeqCst) as u32),
                before.mihomo_pid
            );
            release_probe.notify_one();
        }

        let result = apply.await.unwrap();
        let writes = fs::read_to_string(item80_r3_reload_log(&svc)).unwrap();
        assert_eq!(writes.lines().count(), if reject { 2 } else { 1 });
        assert_eq!(result.is_err(), reject);
        if reject {
            assert!(fs::read(&svc.config().runtime_yaml_path).unwrap() == original_config);
        }
        let status = svc.service_status().await;
        if competing_rollback {
            assert_eq!(status.state, ServiceState::Alert);
            assert!(
                !status.tun_interface_confirmed
                    && !status.process_alive
                    && status.killswitch_active
            );
            assert_eq!(status.exit_probe_generation, 0);
            assert_eq!(terminator.call_count(), 1);
            assert!(status.last_error.unwrap().contains("1.1.1.0/24 经 utun10"));
        } else {
            assert_eq!(status.state, ServiceState::Ready);
            assert!(status.tun_interface_confirmed);
            assert_ne!(status.exit_probe_generation, 0);
            assert_ne!(status.exit_probe_generation, before.exit_probe_generation);
            assert_eq!(status.mihomo_pid, before.mihomo_pid);
            svc.tunnel_stop(TunnelStopParams { force: true })
                .await
                .unwrap();
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
struct Item80R5UnconfirmedTermination(Arc<tokio::sync::Notify>);

#[cfg(all(unix, not(feature = "release-trust-root")))]
impl guard_service::ManagedProcessTerminator for Item80R5UnconfirmedTermination {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        self.0.notify_one();
        Err(ServiceError::Internal(
            "synthetic unconfirmed termination".into(),
        ))
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r5_revoked_inflight_put_orders_inplace_reject_or_leaves_protection_unconfirmed() {
    use guard_service::peer_auth::RpcSessionContext;
    for (complete_before_reject, competing) in [(false, false), (true, false), (true, true)] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            item80_structured: true,
            ..MockEnvOps::clean()
        });
        env.item80_uplink.store(1, Ordering::SeqCst);
        let termination = Arc::new(tokio::sync::Notify::new());
        let svc = Arc::new(
            item80_r2_service(
                &dir,
                env.clone(),
                Arc::new(Item80R5UnconfirmedTermination(termination.clone())),
                ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
                |_| {},
            )
            .await,
        );
        let target = svc.config().runtime_yaml_path.display();
        fs::write(format!("{target}.r5-track"), []).unwrap();
        let order_path = PathBuf::from(format!("{target}.r5-order.log"));
        let read_order = || fs::read_to_string(&order_path).unwrap();
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready,
        );
        let pid = svc.service_status().await.mihomo_pid.unwrap();
        let (session_tx, session_rx) = watch::channel(SessionEpochState {
            epoch: 0,
            active_unix_uid: Some(unsafe { libc::geteuid() }),
            active_unix_console_stamp: None,
            active_windows_sid: None,
            active_windows_session_id: None,
            active_windows_auth_id: None,
        });
        env.item80_observed_pid.store(0, Ordering::SeqCst);
        let apply = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                let params = item80_r4_node("R5OrdinaryPut");
                svc.handle_rpc_request_with_session(
                    RpcRequest::new(
                        RpcId::Number(5),
                        methods::SUBSCRIPTION_APPLY,
                        serde_json::to_value(params).unwrap().as_object().cloned(),
                    ),
                    Some(&RpcSessionContext::new(0, session_rx)),
                )
                .await
            }
        });
        let release = item80_r4_wait_gate(&svc, "r5-ordinary").await;
        session_tx.send_modify(|state| state.epoch = 1);
        tokio::time::timeout(Duration::from_secs(2), termination.notified())
            .await
            .unwrap();
        let revoked = svc.service_status().await;
        assert_eq!(revoked.state, ServiceState::Alert);
        assert_eq!(revoked.mihomo_pid, Some(pid));
        assert!(
            !revoked.tun_interface_confirmed
                && revoked.exit_probe_generation == 0
                && revoked.killswitch_active
        );
        assert_eq!(read_order(), "ordinary-start\n");

        env.item80_competing_route
            .store(competing, Ordering::SeqCst);
        if complete_before_reject {
            fs::write(&release, []).unwrap();
        }
        let reply = tokio::time::timeout(Duration::from_secs(3), apply)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.error().unwrap().code, error_codes::UNAUTHORIZED_PEER);
        let status = svc.service_status().await;
        assert_eq!(status.state, ServiceState::Alert);
        assert_eq!(status.mihomo_pid, Some(pid));
        assert_eq!(status.exit_probe_generation, 0);
        assert!(status.killswitch_active);

        if complete_before_reject {
            assert_eq!(
                read_order(),
                "ordinary-start\nordinary-complete\nreject\ndisconnect\n"
            );
            assert_eq!(env.item80_observed_pid.load(Ordering::SeqCst), pid as usize);
            assert_eq!(status.tun_interface_confirmed, !competing);
            if competing {
                assert!(status.last_error.unwrap().contains("1.1.1.0/24 经 utun10"));
            }
        } else {
            assert_eq!(read_order(), "ordinary-start\nreject\ndisconnect\n");
            assert_eq!(env.item80_observed_pid.load(Ordering::SeqCst), 0);
            assert!(!status.tun_interface_confirmed);
            assert!(status
                .last_error
                .unwrap()
                .contains("无法证明原地 REJECT 不会被覆写"));
            fs::write(release, []).unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !read_order().ends_with("ordinary-complete\n") {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                read_order(),
                "ordinary-start\nreject\ndisconnect\nordinary-complete\n"
            );
            let late = svc.service_status().await;
            assert!(!late.tun_interface_confirmed && late.exit_probe_generation == 0);
            assert_eq!(late.state, ServiceState::Alert);
        }

        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
        tokio::time::timeout(Duration::from_secs(2), async {
            while svc.service_status().await.process_alive {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r5_offline_apply_stop_or_shutdown_preserves_published_subscription() {
    for (shutdown, validator_rejects) in [(false, false), (true, false), (true, true)] {
        let dir = TempDir::new().unwrap();
        let svc = Arc::new(
            item80_r2_service(
                &dir,
                Arc::new(MockEnvOps::clean()),
                Arc::new(MockProcessTerminator::new()),
                ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
                |_| {},
            )
            .await,
        );
        svc.subscription_apply(item80_r4_node("R5OldSubscription"))
            .await
            .unwrap();
        let target = &svc.config().runtime_yaml_path;
        let previous = fs::read(target).unwrap();
        assert!(String::from_utf8_lossy(&previous).contains("R5OldSubscription"));

        let apply = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                let node = if validator_rejects {
                    "R4ValidateGate-MOCK_FAIL_VALIDATE"
                } else {
                    "R4ValidateGate"
                };
                svc.subscription_apply(item80_r4_node(node)).await
            }
        });
        let release = item80_r4_wait_gate(&svc, "validate").await;
        let stop = svc.tunnel_stop(TunnelStopParams { force: true });
        tokio::pin!(stop);
        if shutdown {
            svc.begin_shutdown();
        } else {
            // The first poll publishes cancellation before waiting for the lock
            // held by apply. Keep the same future for teardown after apply exits.
            let waiting = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(stop.as_mut().poll(cx).is_pending())
            })
            .await;
            assert!(waiting);
        }
        fs::write(release, []).unwrap();
        let err = apply.await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("subscription apply cancelled"),
            "{err}"
        );
        assert!(err.to_string().contains(if shutdown {
            "shutting down"
        } else {
            "tunnel.stop"
        }));
        assert!(fs::read(target).unwrap() == previous);
        assert!(!fs::read_dir(target.parent().unwrap())
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("runtime.yaml.tmp.")
            }));
        assert_eq!(svc.service_status().await.state, ServiceState::Stopped);
        if !shutdown {
            assert!(stop.await.unwrap().ok);
            assert_eq!(
                svc.tunnel_start(TunnelStartParams {
                    personal_yaml_opt: None
                })
                .await
                .unwrap()
                .state,
                ServiceState::Ready,
            );
            let restarted = fs::read_to_string(target).unwrap();
            assert!(
                restarted.contains("R5OldSubscription") && !restarted.contains("R4ValidateGate")
            );
            svc.tunnel_stop(TunnelStopParams { force: true })
                .await
                .unwrap();
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r3_stdout_lifecycle_records_success_and_redacted_failure() {
    for fail in [false, true] {
        let dir = TempDir::new().unwrap();
        let env = Arc::new(MockEnvOps {
            item80_structured: true,
            ..MockEnvOps::clean()
        });
        env.item80_competing_route.store(fail, Ordering::SeqCst);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let svc = Arc::new(
            item80_r2_service(
                &dir,
                env,
                Arc::new(MockProcessTerminator::new()),
                ScriptedProbeRunner::always_match("198.51.100.95".parse().unwrap()),
                |_| {},
            )
            .await
            .with_tun_lifecycle_sink(move |line| {
                let _ = tx.send(line.to_owned());
                Ok(())
            }),
        );
        if fail {
            let marker = format!(
                "{}.fixture_startup_events",
                svc.config().runtime_yaml_path.display()
            );
            fs::write(marker, []).unwrap();
        }
        let start = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                svc.tunnel_start(TunnelStartParams {
                    personal_yaml_opt: None,
                })
                .await
                .unwrap()
            }
        });
        // Consume lines in the order written by the single stdout writer.
        let mut pid = None;
        for event in [
            "mihomo_spawn",
            "mihomo_version_ready",
            "tun_observed",
            if fail { "tun_failed" } else { "tun_confirmed" },
        ] {
            let line = tokio::time::timeout(Duration::from_secs(4), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(line.len() < 16 * 1024);
            assert!(!line.contains("synthetic-private-value") && !line.contains("runtime.yaml"));
            let value: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["event"], event);
            assert_eq!(value["mode"], "start");
            let found_pid = value["pid"].as_u64().unwrap();
            assert_eq!(*pid.get_or_insert(found_pid), found_pid);
            if event == "tun_observed" && fail {
                svc.begin_shutdown();
            }
            if event == "tun_confirmed" {
                assert_eq!(value["detail"]["interface"], "utun11");
                assert_eq!(value["detail"]["attempts"], 1);
            }
            if event == "tun_failed" {
                let evidence = &value["detail"]["snapshot"]["candidates"][0];
                assert_eq!(evidence["interface"], "utun11");
                assert_eq!(evidence["missing_ipv4"][0], "1.1.1.0/24");
                assert_eq!(evidence["conflicts"][0]["interfaces"][0], "utun10");
                assert_eq!(value["detail"]["mihomo_events"][0], "TUN adapter listening");
            }
        }
        assert_eq!(
            start.await.unwrap().state,
            if fail {
                ServiceState::Alert
            } else {
                ServiceState::Ready
            }
        );
        if !fail {
            svc.tunnel_stop(TunnelStopParams { force: true })
                .await
                .unwrap();
        }
    }
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn item80_r2_blocked_log_sink_does_not_delay_failure_cleanup() {
    let dir = TempDir::new().unwrap();
    let env = Arc::new(MockEnvOps {
        item80_structured: true,
        ..MockEnvOps::clean()
    });
    env.item80_competing_route.store(true, Ordering::SeqCst);
    let (entered, wait_for_sink) = tokio::sync::oneshot::channel();
    let (release_sink, blocked) = std::sync::mpsc::channel::<()>();
    let mut entered = Some(entered);
    let (stdout_entered, wait_for_stdout) = tokio::sync::oneshot::channel();
    let (release_stdout, blocked_stdout) = std::sync::mpsc::channel::<()>();
    let mut stdout_entered = Some(stdout_entered);
    let svc = Arc::new(
        item80_r2_service(
            &dir,
            env.clone(),
            Arc::new(MockProcessTerminator::new()),
            item80_r2_mismatch_probe(),
            move |message| {
                if let Some(entered) = entered.take() {
                    let _ = entered.send(message.to_owned());
                }
                let _ = blocked.recv();
            },
        )
        .await
        .with_tun_lifecycle_sink(move |_| {
            if let Some(entered) = stdout_entered.take() {
                let _ = entered.send(());
            }
            let _ = blocked_stdout.recv();
            Ok(())
        }),
    );
    let task = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap()
        }
    });
    let pid = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let pid = env.item80_observed_pid.load(Ordering::SeqCst);
            if pid > 0 {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), wait_for_stdout)
        .await
        .unwrap()
        .unwrap();
    // Let the parser snapshot arrive before interrupting convergence. The
    // child is still live, so the service must actually terminate and reap it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
    svc.begin_shutdown();
    tokio::time::timeout(Duration::from_secs(1), async {
        let message = wait_for_sink.await.unwrap();
        assert!(message.contains("竞争路由 1.1.1.0/24 经 utun10"));
        assert_eq!(task.await.unwrap().state, ServiceState::Alert);
        let status = svc.service_status().await;
        assert!(
            !status.process_alive && !status.tun_interface_confirmed && status.killswitch_active
        );
        assert!(status
            .last_error
            .unwrap()
            .contains("竞争路由 1.1.1.0/24 经 utun10"));
        assert!(!guard_service::mihomo::mihomo_state_file_path(&svc.config().data_dir).exists());
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
    })
    .await
    .unwrap();
    let diag = svc.diagnostics_bundle().await;
    assert!(diag
        .checks
        .iter()
        .any(|check| check.name == "last_tun_confirmation_failure"
            && check.detail.contains("竞争路由 1.1.1.0/24 经 utun10")));
    drop(release_sink);
    drop(release_stdout);
}

/// DEF-NP-01: When mihomo controller `/version` returns HTTP 200 AND even if exit probe returns
/// `Matched`, missing TUN interface or missing TUN route takeover evidence MUST prevent entering
/// `Ready`, MUST keep `tun_up == false` and `tun_interface_confirmed == false`, and MUST surface
/// explicit missing TUN/route diagnostics in both `service.status` and `diagnostics.bundle`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn def_np_01_controller_ready_without_tun_interface_or_route_evidence_never_reports_ready_or_tun_up(
) {
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    // Case A: No active TUN interface (`tun_interfaces = []`) despite live `/version` 200 + matching probe!
    {
        let dir = TempDir::new().unwrap();
        let mut no_tun_env = MockEnvOps::clean();
        no_tun_env.tun_interfaces = Vec::new();
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let svc = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(expected)),
            Arc::new(no_tun_env),
        )
        .unwrap();

        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();

        let res = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert!(
            !res.ok,
            "tunnel.start must not report ok=true without TUN evidence"
        );
        assert_eq!(
            res.state,
            ServiceState::Alert,
            "missing TUN interface must fail closed into Alert, never Ready"
        );

        let st = svc.service_status().await;
        assert_ne!(st.state, ServiceState::Ready);
        assert_eq!(st.state, ServiceState::Alert);
        assert!(
            !st.tun_up,
            "tun_up MUST be false when TUN interface is absent"
        );
        assert!(!st.tun_interface_confirmed);
        assert!(
            st.last_error
                .as_deref()
                .is_some_and(|m| m.contains("TUN") && m.contains("tun_interface_confirmed=false")),
            "status last_error must explicitly identify missing TUN/route evidence: {:?}",
            st.last_error
        );

        let bundle = svc.diagnostics_bundle().await;
        let tun_check = bundle
            .checks
            .iter()
            .find(|c| c.name == "tun_interface")
            .expect("diagnostics.bundle must include tun_interface check");
        assert!(!tun_check.ok);
        assert!(
            tun_check.detail.contains("缺少活跃 TUN"),
            "unexpected tun_interface detail: {}",
            tun_check.detail
        );
        let state_check = bundle
            .checks
            .iter()
            .find(|c| c.name == "tunnel_state")
            .unwrap();
        assert!(!state_check.ok);
    }

    // Case B: TUN interface exists (`utun9`) BUT route takeover evidence is absent (`tun_route_confirmed = false`)!
    {
        let dir = TempDir::new().unwrap();
        let mut no_route_env = MockEnvOps::clean();
        no_route_env.tun_interfaces = vec!["utun9".into()];
        no_route_env.tun_route_confirmed = false;
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let svc = GuardService::with_hooks(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(expected)),
            Arc::new(no_route_env),
        )
        .unwrap();

        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();

        let res = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert!(!res.ok);
        assert_eq!(res.state, ServiceState::Alert);
        let st = svc.service_status().await;
        assert_eq!(st.state, ServiceState::Alert);
        assert!(!st.tun_up);
        assert!(!st.tun_interface_confirmed);
    }
}

/// DEF-NP-02: Cancelling an in-flight `tunnel.stop` future while managed `mihomo` has not yet
/// exited MUST immediately revoke `Ready` into `Alert` with `stop_unconfirmed == true` (NEVER
/// `Ready` or `Stopped`), expose a failing `stop_confirmation` check in `diagnostics.bundle`,
/// block any new `tunnel.start`, and only recover to `Stopped` once a follow-up `tunnel.stop`
/// affirmatively confirms process exit.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn def_np_02_cancelled_tunnel_stop_revokes_ready_latches_stop_unconfirmed_blocks_start_and_recovers_after_confirmed_stop(
) {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.mihomo_stop_grace_period = Duration::from_secs(2);

    // Patch mock mihomo to ignore SIGTERM so graceful stop waits in-flight while we abort it.
    let slow_stop_bin = dir.path().join("bin").join("def-np-02-slow-stop-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let wrapper = orig_script.replace(
        "signal.signal(signal.SIGTERM, handle_term)",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    );
    assert_ne!(wrapper, orig_script);
    fs::write(&slow_stop_bin, wrapper).unwrap();
    fs::set_permissions(&slow_stop_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&slow_stop_bin, "mihomo").unwrap();
    cfg.mihomo_bin = slow_stop_bin;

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
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    let pid = svc.service_status().await.mihomo_pid.unwrap();

    // Launch graceful stop and cancel it mid-await!
    let svc_clone = Arc::clone(&svc);
    let stop_handle = tokio::spawn(async move {
        svc_clone
            .tunnel_stop(TunnelStopParams { force: false })
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    stop_handle.abort();
    let _ = stop_handle.await;

    // 1. Immediately inspect `service.status`: MUST NOT be Ready and MUST NOT be Stopped!
    let mid_status = svc.service_status().await;
    assert_ne!(
        mid_status.state,
        ServiceState::Ready,
        "cancelled stop MUST immediately revoke Ready"
    );
    assert_ne!(
        mid_status.state,
        ServiceState::Stopped,
        "unconfirmed stop MUST NOT report Stopped"
    );
    assert_eq!(mid_status.state, ServiceState::Alert);
    assert!(
        mid_status.stop_unconfirmed,
        "cancelled stop MUST latch stop_unconfirmed=true"
    );
    assert_eq!(mid_status.mihomo_pid, Some(pid));
    assert!(mid_status.process_alive);

    // 2. Immediately inspect `diagnostics.bundle`: MUST flag `stop_confirmation` ok=false!
    let bundle = svc.diagnostics_bundle().await;
    let stop_check = bundle
        .checks
        .iter()
        .find(|c| c.name == "stop_confirmation")
        .expect("diagnostics.bundle must include explicit stop_confirmation check when stop_unconfirmed=true");
    assert!(!stop_check.ok);
    let state_check = bundle
        .checks
        .iter()
        .find(|c| c.name == "tunnel_state")
        .unwrap();
    assert!(!state_check.ok);
    assert!(state_check.detail.contains("stop_unconfirmed=true"));

    // 3. Attempting a new `tunnel.start` while `stop_unconfirmed == true` MUST be rejected fail-closed!
    let start_blocked = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(start_blocked, ServiceError::ConflictDetected(ref m) if m.contains("stop_unconfirmed=true")),
        "new tunnel.start must be blocked while stop_unconfirmed=true, got {start_blocked:?}"
    );

    // 4. Follow-up forced `tunnel.stop` confirms exit and cleanly restores `Stopped`!
    let confirmed = svc
        .tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    assert!(confirmed.ok);
    assert_eq!(confirmed.state, ServiceState::Stopped);

    let after = svc.service_status().await;
    assert_eq!(after.state, ServiceState::Stopped);
    assert!(!after.stop_unconfirmed);
    assert!(!after.process_alive);
    assert_eq!(after.mihomo_pid, None);
}

/// P1-1: Real Windows Named Pipe CI smoke test exercising `GuardService` + `run_ipc_server` +
/// `send_windows_pipe_rpc_with_handshake` over `\\.\pipe\claude-guard-ci-smoke-<id>` with real
/// v2 mutual-auth HMAC-SHA256 handshake, `service.status`, `teamkey.import`, `env.inspect`,
/// `tunnel.stop`, and wrong-token rejection.
#[cfg(all(windows, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_1_windows_named_pipe_ipc_smoke_mutual_handshake_and_rpcs() {
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use base64::Engine;
    use guard_service::{
        run_ipc_server, send_windows_pipe_rpc_with_handshake, GuardService, IpcConfig,
        PeerAuthConfig, ProbeConfig, ServiceConfig, DEFAULT_MAX_IPC_FRAME_BYTES,
        DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
    };
    use shared_types::ipc::{
        methods, EnvInspectResult, RpcId, RpcRequest, ServiceState, ServiceStatusResult,
        TeamKeyImportParams, TeamKeyImportResult, TunnelStopParams, TunnelStopResult,
    };
    use shared_types::{
        generate_keypair, seal_teamkey_to_json_with_policy, DnsProfile, RelayConfig,
        TeamConstraints, TeamKey, ValidationPolicy, DEFAULT_CLAUDE_DOMAINS, TEAMKEY_SCHEMA_VERSION,
    };
    use tokio::sync::watch;
    use uuid::Uuid;

    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    let data_dir = dir.path().join("data");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let mihomo_bin = bin_dir.join("mihomo.exe");
    let geoip_path = data_dir.join("geoip.metadb");
    let geosite_path = data_dir.join("geosite.dat");
    fs::write(&mihomo_bin, b"synthetic-windows-mihomo-exe").unwrap();
    fs::write(&geoip_path, b"synthetic-offline-geoip-metadb").unwrap();
    fs::write(&geosite_path, b"synthetic-offline-geosite-dat").unwrap();

    let (sk, vk) = generate_keypair().unwrap();
    let mut pk_bytes = [0u8; 32];
    for (i, b) in pk_bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(11).wrapping_add(7);
    }
    let tk = TeamKey {
        schema_version: TEAMKEY_SCHEMA_VERSION,
        member_name: "windows-ci-smoke-member".into(),
        issued_at: "2026-12-01T08:00:00Z".into(),
        dns_profile: DnsProfile::Cn,
        relay: RelayConfig {
            server: "203.0.113.10".into(),
            port: 443,
            uuid: Uuid::new_v4().to_string(),
            flow: "xtls-rprx-vision".into(),
            sni: "www.icloud.com".into(),
            fingerprint: "chrome".into(),
            public_key: URL_SAFE_NO_PAD.encode(pk_bytes),
            short_id: "0123abcd".into(),
        },
        constraints: TeamConstraints {
            expected_exit_ip: "198.51.100.95".into(),
            probe_urls: vec!["https://probe.example.test/ip".into()],
            claude_domains: DEFAULT_CLAUDE_DOMAINS
                .iter()
                .map(|d| (*d).to_string())
                .collect(),
        },
    };
    let sealed_json =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let pipe_name = format!(
        r"\\.\pipe\claude-guard-ci-smoke-{}",
        Uuid::new_v4().simple()
    );
    let valid_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let cfg = ServiceConfig {
        ipc: IpcConfig {
            endpoint: pipe_name.clone(),
            unix_socket_mode: 0o600,
            unix_socket_owner_uid: None,
            unix_socket_group: None,
            max_frame_bytes: DEFAULT_MAX_IPC_FRAME_BYTES,
            max_concurrent_connections: 16,
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            max_total_inflight_bytes: DEFAULT_MAX_TOTAL_INFLIGHT_IPC_BYTES,
        },
        peer_auth: PeerAuthConfig {
            allowed_executables: vec![std::env::current_exe().unwrap()],
            allowed_sids: None,
            handshake_token: Some(Zeroizing::new(valid_token.to_string())),
            handshake_token_path: None,
        },
        verifying_key: vk,
        validation_policy: ValidationPolicy::allow_documentation(),
        allow_documentation_ips_in_compiler: true,
        mihomo_bin: mihomo_bin.clone(),
        data_dir: data_dir.clone(),
        runtime_yaml_path: data_dir.join("runtime.yaml"),
        teamkey_path: state_dir.join("teamkey.bin"),
        integrity: IntegrityManifest {
            mihomo_sha256: compute_file_sha256(&mihomo_bin, "mihomo").unwrap(),
            geoip_metadb_sha256: compute_file_sha256(&geoip_path, "geoip").unwrap(),
            geosite_dat_sha256: Some(compute_file_sha256(&geosite_path, "geosite").unwrap()),
            require_geosite_dat: true,
            wintun_dll_sha256: None,
            require_wintun_dll: false,
            enforce_unix_permissions: false,
        },
        fetcher_policy: FetcherPolicy::strict(),
        probe: ProbeConfig::default(),
        mihomo_startup_timeout: Duration::from_secs(5),
        mihomo_stop_grace_period: Duration::from_secs(2),
        legacy_singbox_port: 17890,
        shell_profile_paths: Vec::new(),
        resolve_console_user_profiles: false,
        enforce_precheck_conflicts: true,
    };

    let (logs_tx, mut logs_rx) = tokio::sync::mpsc::unbounded_channel();
    let svc = Arc::new(
        GuardService::new(cfg)
            .unwrap()
            .with_tun_lifecycle_sink(move |line| {
                let _ = logs_tx.send(line.to_owned());
                Ok(())
            }),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { run_ipc_server(svc, shutdown_rx).await }
    });

    // Allow the Named Pipe server instance to bind before connecting.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. service.status with valid mutual-auth handshake token.
    let status_req = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
    let status_resp =
        send_windows_pipe_rpc_with_handshake(&pipe_name, Some(valid_token), &status_req)
            .await
            .unwrap();
    let status: ServiceStatusResult =
        serde_json::from_value(status_resp.result().unwrap().clone()).unwrap();
    assert_eq!(status.state, ServiceState::Stopped);
    assert!(!status.process_alive);
    assert!(!status.killswitch_active);

    // 2. teamkey.import over Named Pipe.
    let import_req = RpcRequest::new(
        RpcId::Number(2),
        methods::TEAMKEY_IMPORT,
        serde_json::to_value(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed_json.as_bytes()),
        })
        .unwrap()
        .as_object()
        .cloned(),
    );
    let import_resp =
        send_windows_pipe_rpc_with_handshake(&pipe_name, Some(valid_token), &import_req)
            .await
            .unwrap();
    let imported: TeamKeyImportResult =
        serde_json::from_value(import_resp.result().unwrap().clone()).unwrap();
    assert!(imported.ok);
    assert_eq!(imported.member_name, "windows-ci-smoke-member");

    // 3. env.inspect over Named Pipe (P0-D: real Windows read-only registry inspection no longer
    //    reports unconditional Unknown on interactive sessions).
    let env_req = RpcRequest::new(RpcId::Number(3), methods::ENV_INSPECT, None);
    let env_resp = send_windows_pipe_rpc_with_handshake(&pipe_name, Some(valid_token), &env_req)
        .await
        .unwrap();
    let env_res: EnvInspectResult =
        serde_json::from_value(env_resp.result().unwrap().clone()).unwrap();
    assert!(
        matches!(
            env_res.system_proxy_state,
            shared_types::ipc::DetectionState::Disabled
                | shared_types::ipc::DetectionState::Enabled
        ),
        "Windows env.inspect must resolve real proxy state from registry, got {:?}",
        env_res.system_proxy_state
    );

    // 4. tunnel.stop over Named Pipe.
    let stop_req = RpcRequest::new(
        RpcId::Number(4),
        methods::TUNNEL_STOP,
        serde_json::to_value(TunnelStopParams { force: false })
            .unwrap()
            .as_object()
            .cloned(),
    );
    let stop_resp = send_windows_pipe_rpc_with_handshake(&pipe_name, Some(valid_token), &stop_req)
        .await
        .unwrap();
    let stop_res: TunnelStopResult =
        serde_json::from_value(stop_resp.result().unwrap().clone()).unwrap();
    assert!(stop_res.ok);
    let line = tokio::time::timeout(Duration::from_secs(2), logs_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let stopped: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(stopped["event"], "tunnel_stopped");
    assert_eq!(stopped["detail"]["reason"], "user_stop");
    assert_eq!(stopped["detail"]["stop_outcome"], "not_running");
    assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
    assert_eq!(stop_res.state, ServiceState::Stopped);

    // 5. Wrong handshake token MUST be rejected by v2 mutual-auth handshake!
    let wrong_err = send_windows_pipe_rpc_with_handshake(
        &pipe_name,
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        &status_req,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(wrong_err, ServiceError::UnauthorizedPeer(_)),
        "wrong Windows Named Pipe handshake token must fail with UnauthorizedPeer, got {wrong_err:?}"
    );

    // Clean shutdown.
    let _ = shutdown_tx.send(true);
    server_handle.await.unwrap().unwrap();
}

/// P0-B: Kill-Switch transaction arbitration MUST serialize against `subscription.apply` via the
/// shared `operation_lock` AND abort an in-flight `subscription.apply` at its secondary checkpoint
/// so normal subscription config can NEVER overwrite Kill-Switch `runtime.yaml`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_b_killswitch_transaction_arbitration_blocks_concurrent_subscription_apply_overwrite() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let leaked: Ipv4Addr = "203.0.113.250".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();

    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe.example.test".into(),
            attempts: Vec::new(),
        },
        ProbeRoundOutcome::IpMismatch {
            observed_ip: leaked,
            expected_ip: expected,
            host: "probe.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = Arc::new(
        GuardService::with_hooks_and_terminator(
            cfg,
            probe,
            Arc::new(MockEnvOps::clean()),
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap(),
    );

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);

    // Hold mihomo -t while subscription.apply owns operation_lock and the
    // previous configuration remains active.
    let personal_yaml = r#"
proxies:
  - name: R4ValidateGate
    type: ss
    server: 198.51.100.22
    port: 8388
    cipher: aes-128-gcm
    password: test
proxy-groups:
  - name: Daily
    type: select
    proxies:
      - R4ValidateGate
rules:
  - MATCH,Daily
"#
    .to_string();

    // Kick off slow `subscription.apply` holding `operation_lock`.
    let svc_apply = Arc::clone(&svc);
    let apply_task = tokio::spawn(async move {
        svc_apply
            .subscription_apply(SubscriptionApplyParams { personal_yaml })
            .await
    });

    let release_validation = item80_r4_wait_gate(&svc, "validate").await;
    let svc_ks = Arc::clone(&svc);
    let ks_task = tokio::spawn(async move { svc_ks.run_probe_patrol_once().await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !svc.service_status().await.killswitch_active {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    fs::write(release_validation, []).unwrap();

    let apply_res = apply_task.await.unwrap();
    let ks_res = ks_task.await.unwrap().unwrap();
    assert!(matches!(ks_res, ProbeDecision::Alert(_)));
    assert!(
        matches!(apply_res, Err(ServiceError::ConflictDetected(_))),
        "concurrent subscription.apply MUST abort fail-closed when Kill-Switch latches, got {apply_res:?}"
    );

    // Final on-disk `runtime.yaml` MUST be Kill-Switch config (never overwritten by R4ValidateGate!).
    let final_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(
        !final_yaml.contains("R4ValidateGate"),
        "subscription.apply must NEVER overwrite Kill-Switch runtime.yaml with normal nodes"
    );
    assert!(final_yaml.contains("SRC-IP-CIDR,::/0,REJECT"));
    assert!(final_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"));
    assert!(final_yaml.contains("DOMAIN,probe-primary.example.test,REJECT"));
    assert!(final_yaml.contains("DOMAIN,probe-backup.example.test,REJECT"));

    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(st.killswitch_active);

    let _ = svc.tunnel_stop(TunnelStopParams { force: true }).await;
}

/// P0-B + P0-C: Kill-Switch MUST force-stop and confirm OS exit of the old `mihomo` process
/// (terminating all queued `PUT /configs` and all in-flight unregistered TCP/UDP dials) and spawn
/// a brand-new clean Kill-Switch `mihomo` instance; if spawning the new Kill-Switch kernel fails,
/// it MUST immediately invoke `ManagedProcessTerminator` fallback.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_b_and_p0_c_killswitch_terminates_old_mihomo_spawns_clean_killswitch_kernel_and_falls_back_on_spawn_failure(
) {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let leaked: Ipv4Addr = "203.0.113.251".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let fail_spawn_marker = PathBuf::from(format!(
        "{}.fail_killswitch_spawn",
        cfg.runtime_yaml_path.display()
    ));

    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        // Round 1 (start): Ready
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Round 2 (patrol 1): IpMismatch -> Kill-Switch kills old PID and spawns clean new PID
        ProbeRoundOutcome::IpMismatch {
            observed_ip: leaked,
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Round 3 (restart): Ready
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Round 4 (patrol 2): IpMismatch -> new Kill-Switch spawn fails -> ManagedProcessTerminator fallback
        ProbeRoundOutcome::IpMismatch {
            observed_ip: leaked,
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        probe,
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // Part 1: Normal Kill-Switch kills old PID (confirmed dead!) and spawns a brand-new PID serving Kill-Switch config.
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid = svc.service_status().await.mihomo_pid.unwrap();

    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    let st1 = svc.service_status().await;
    assert_eq!(st1.state, ServiceState::Alert);
    assert!(st1.killswitch_active);
    assert!(st1.process_alive);
    let ks_pid = st1.mihomo_pid.unwrap();
    assert_ne!(
        ks_pid, old_pid,
        "Kill-Switch must replace old mihomo process with a brand-new clean Kill-Switch instance"
    );
    assert_ne!(
        unsafe { libc::kill(old_pid as libc::pid_t, 0) },
        0,
        "old mihomo PID {old_pid} must be confirmed exited so zero in-flight PUTs or dials survive"
    );
    let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(ks_yaml.contains("proxies: []"));
    assert!(ks_yaml.contains("SRC-IP-CIDR,::/0,REJECT"));
    assert!(ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"));
    assert!(
        st1.tun_interface_confirmed,
        "Kill-Switch replacement kernel must have confirmed TUN/route evidence"
    );
    let calls_after_part1 = terminator.call_count();
    assert!(
        calls_after_part1 >= 1,
        "P0-C: Kill-Switch handover must immediately terminate managed Claude apps before stopping old mihomo"
    );

    // Part 2: Restart cleanly, inject Kill-Switch spawn failure -> old PID exits & ManagedProcessTerminator fires!
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_2 = svc.service_status().await.mihomo_pid.unwrap();
    fs::write(&fail_spawn_marker, b"fail").unwrap();

    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(st2.killswitch_active);
    assert!(
        !st2.process_alive,
        "failed clean Kill-Switch spawn must leave no running mihomo"
    );
    assert_ne!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, 0) },
        0,
        "old mihomo PID {old_pid_2} must be dead before fallback"
    );
    assert!(
        terminator.call_count() > calls_after_part1,
        "failed clean Kill-Switch spawn must invoke ManagedProcessTerminator fallback again"
    );
}

/// P0-D: Even when `subscription.apply` is the VERY FIRST caller to observe a crashed `mihomo`
/// (and immediately returns `Err(ConflictDetected)` due to `killswitch_active == true`), the
/// crash Kill-Switch fallback `ManagedProcessTerminator` MUST STILL execute without ever being skipped!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_d_subscription_apply_first_to_detect_mihomo_crash_still_invokes_process_terminator() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );

    // Kill mihomo externally with SIGKILL so `subscription.apply` is first to reap the crash!
    let pid = svc.service_status().await.mihomo_pid.unwrap();
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    let apply_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(apply_err, ServiceError::ConflictDetected(_)),
        "subscription.apply after crash must fail closed with ConflictDetected, got {apply_err:?}"
    );
    assert_eq!(
        terminator.call_count(),
        1,
        "crash fallback ManagedProcessTerminator MUST still fire when subscription.apply returns early"
    );

    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(st.killswitch_active);
    assert!(!st.process_alive);
}

/// P1-B: While `stop_unconfirmed == true` (cancelled/unconfirmed stop), `subscription.apply` AND
/// `proxies.select` MUST be rejected fail-closed with `ConflictDetected` (never modifying
/// `runtime.yaml` or hot-reloading an unconfirmed `mihomo`).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_b_stop_unconfirmed_blocks_subscription_apply_and_proxies_select() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.mihomo_stop_grace_period = Duration::from_secs(2);

    let slow_stop_bin = dir.path().join("bin").join("p1-b-slow-stop-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let wrapper = orig_script.replace(
        "signal.signal(signal.SIGTERM, handle_term)",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    );
    fs::write(&slow_stop_bin, wrapper).unwrap();
    fs::set_permissions(&slow_stop_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&slow_stop_bin, "mihomo").unwrap();
    cfg.mihomo_bin = slow_stop_bin;
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();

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
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let before_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();

    // Cancel graceful stop mid-await to latch `stop_unconfirmed == true`.
    let svc_clone = Arc::clone(&svc);
    let stop_handle = tokio::spawn(async move {
        svc_clone
            .tunnel_stop(TunnelStopParams { force: false })
            .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    stop_handle.abort();
    let _ = stop_handle.await;

    assert!(svc.service_status().await.stop_unconfirmed);

    let apply_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "proxies:\n  - name: JP-01\n    type: ss\n    server: 198.51.100.30\n    port: 8388\n    cipher: aes-128-gcm\n    password: test\nproxy-groups:\n  - name: Daily\n    type: select\n    proxies: [JP-01]\nrules:\n  - MATCH,Daily\n".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(apply_err, ServiceError::ConflictDetected(_)),
        "subscription.apply must be blocked when stop_unconfirmed=true, got {apply_err:?}"
    );
    assert_eq!(
        fs::read_to_string(&runtime_yaml_path).unwrap(),
        before_yaml,
        "blocked subscription.apply must not modify runtime.yaml"
    );

    let select_err = svc
        .proxies_select(ProxiesSelectParams {
            group: "Daily".into(),
            proxy: "JP-01".into(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(select_err, ServiceError::ConflictDetected(_)),
        "proxies.select must be blocked when stop_unconfirmed=true, got {select_err:?}"
    );

    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

/// P1-C: When startup orphan reclamation fails to confirm exit (e.g., malformed `mihomo.state.json`
/// or unreadable live PID identity), `GuardService` MUST preserve `mihomo.state.json`, enter
/// `Alert` (`orphan_unconfirmed`), expose `orphan_recovery` ok=false in diagnostics, and block
/// both `tunnel.start` and `subscription.apply` until the orphan exit is affirmatively confirmed!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_c_unconfirmed_orphan_preserves_state_file_and_blocks_next_tunnel_start() {
    use guard_service::{
        atomic_write_protected_file, mihomo_state_file_path, query_process_start_time_raw,
        save_mihomo_state, PersistedMihomoState, MIHOMO_STATE_SCHEMA_VERSION,
    };

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let state_path = mihomo_state_file_path(&cfg.data_dir);

    // Seed a malformed `mihomo.state.json` before daemon startup to force unconfirmed orphan state.
    atomic_write_protected_file(&state_path, b"{corrupted-orphan-state").unwrap();

    let svc = GuardService::with_hooks(
        cfg.clone(),
        Arc::new(ScriptedProbeRunner::always_match(
            "198.51.100.95".parse().unwrap(),
        )),
        Arc::new(MockEnvOps::clean()),
    )
    .unwrap();

    // 1. State file preserved, status is Alert + stop_unconfirmed=true, diagnostics flags orphan_recovery!
    assert!(
        state_path.exists(),
        "mihomo.state.json must be preserved fail-closed when startup orphan check fails"
    );
    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(st.stop_unconfirmed);
    let diag = svc.diagnostics_bundle().await;
    let orphan_chk = diag
        .checks
        .iter()
        .find(|c| c.name == "orphan_recovery")
        .expect("diagnostics must expose orphan_recovery check when orphan_unconfirmed=true");
    assert!(!orphan_chk.ok);

    // 2. Next `tunnel.start` MUST be rejected fail-closed AND MUST NOT clear `mihomo.state.json`!
    let start_err = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(start_err, ServiceError::ConflictDetected(_)),
        "tunnel.start must be blocked while orphan_unconfirmed=true, got {start_err:?}"
    );
    assert!(
        state_path.exists(),
        "blocked tunnel.start must NEVER wipe preserved mihomo.state.json"
    );

    // 3. `subscription.apply` and `tunnel.stop` also remain blocked while orphan state is unresolved!
    let apply_err = svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(apply_err, ServiceError::ConflictDetected(_)));
    assert!(svc
        .tunnel_stop(TunnelStopParams { force: true })
        .await
        .is_err());
    assert!(state_path.exists());

    // 4. Once the recorded orphan is confirmed dead/reused, `tunnel.stop` clears `orphan_unconfirmed`
    //    and normal `teamkey.import` + `tunnel.start` recover cleanly!
    let mut benign = std::process::Command::new("/bin/sleep")
        .arg("10")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let benign_pid = benign.id();
    let benign_start = query_process_start_time_raw(benign_pid).unwrap();
    save_mihomo_state(
        &state_path,
        &PersistedMihomoState {
            schema_version: MIHOMO_STATE_SCHEMA_VERSION,
            pid: benign_pid,
            process_start_time_raw: Some(benign_start.saturating_add(77)), // proved reused -> safe to clear
            process_start_time_secs: None,
            runtime_yaml_path: cfg.runtime_yaml_path.clone(),
            exe_path: cfg.mihomo_bin.clone(),
        },
    )
    .unwrap();

    let stopped = svc
        .tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
    assert_eq!(stopped.state, ServiceState::Stopped);
    assert!(!state_path.exists());
    let _ = benign.kill();
    let _ = benign.wait();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

/// P0-D: (1) Calling `tunnel.start` directly after a prior `mihomo` crash MUST STILL invoke
/// `ManagedProcessTerminator` rather than silently clearing the crashed handle; (2) a late-arriving
/// slow crash fallback task MUST check `crash_generation` and NEVER overwrite an explicit `Stopped`
/// or newer `Ready` session!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p0_d_implicit_tunnel_start_after_crash_still_invokes_terminator_and_late_fallback_respects_generation(
) {
    // This current-thread test must leave the wait status for the service's own reaper.
    fn crash_child(pid: u32) {
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::Interrupted,
                "waitid: {error}"
            );
        }
        assert_eq!(info.si_code, libc::CLD_KILLED);
        assert_eq!(unsafe { info.si_status() }, libc::SIGKILL);
    }

    #[cfg(target_os = "macos")]
    async fn verify_lost_refusal_refresh(
        svc: &GuardService,
        after_refusal: impl FnOnce(),
        retained_pid: Option<u32>,
        calls: impl Fn() -> usize,
        expected_calls: usize,
    ) {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let driver = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../apps/desktop/test-support/lost-start-response.mjs");
        let mut bridge = Command::new("node")
            .arg(driver)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut commands = BufReader::new(bridge.stdout.take().unwrap()).lines();
        let mut replies = bridge.stdin.take().unwrap();
        let next = |commands: &mut std::io::Lines<BufReader<std::process::ChildStdout>>| -> serde_json::Value {
                serde_json::from_str(&commands.next().unwrap().unwrap()).unwrap()
            };
        assert_eq!(next(&mut commands)["cmd"], "start_tunnel");
        let refusal = svc
            .handle_rpc_request(
                RpcRequest::with_typed_params(
                    RpcId::Number(20),
                    methods::TUNNEL_START,
                    &TunnelStartParams {
                        personal_yaml_opt: None,
                    },
                )
                .unwrap(),
            )
            .await;
        assert_eq!(refusal.error().unwrap().code, error_codes::FLCLASH_REFUSED);
        drop(refusal);
        after_refusal();
        writeln!(replies, "lost").unwrap();
        let refresh = next(&mut commands);
        assert_eq!(refresh["cmd"], "get_snapshot");
        assert_eq!(refresh["args"]["observeOnly"], true);
        for method in [methods::SERVICE_STATUS, methods::ENV_INSPECT] {
            let request = RpcRequest::with_typed_params(
                RpcId::Number(21),
                method,
                &serde_json::json!({"observe_only":refresh["args"]["observeOnly"]}),
            )
            .unwrap();
            let response = svc.handle_rpc_request(request).await;
            assert!(response.error().is_none());
            if method == methods::SERVICE_STATUS {
                assert_eq!(
                    response.result().unwrap()["mihomo_pid"],
                    serde_json::json!(retained_pid)
                );
                assert_eq!(response.result().unwrap()["process_alive"], false);
                assert_eq!(response.result().unwrap()["state"], "ALERT");
            }
            assert_eq!(calls(), expected_calls);
        }
        let after = svc
            .handle_rpc_request(
                RpcRequest::with_typed_params(
                    RpcId::Number(22),
                    methods::SERVICE_STATUS,
                    &serde_json::json!({"observe_only":true}),
                )
                .unwrap(),
            )
            .await;
        assert_eq!(
            after.result().unwrap()["mihomo_pid"],
            serde_json::json!(retained_pid)
        );
        println!(
            "fixture=lost-refusal retained_pid={retained_pid:?} terminator_attempts={}",
            calls()
        );
        writeln!(replies, "snapshot").unwrap();
        drop(replies);
        assert!(bridge.wait().unwrap().success());
    }

    fn refuse_second_start() -> MockEnvOps {
        MockEnvOps {
            #[cfg(target_os = "macos")]
            flclash_override: Some(Box::new(|index, sample| {
                if (2..4).contains(&index) {
                    sample.complete = false;
                }
            })),
            ..MockEnvOps::clean()
        }
    }

    struct GatedTerminator {
        entered: tokio::sync::Notify,
        release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        calls: AtomicUsize,
    }

    impl guard_service::ManagedProcessTerminator for GatedTerminator {
        fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            let release = self.release.lock().unwrap().take();
            if let Some(release) = release {
                // Dropping the sender on test failure also releases this blocking worker.
                let _ = release.blocking_recv();
            }
            Ok(vec![91001])
        }
    }

    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    // Part A: `mihomo` crashes -> caller immediately invokes `tunnel.start` directly ->
    // terminator MUST still fire AND fresh tunnel reaches Ready!
    {
        let dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let terminator = Arc::new(MockProcessTerminator::new());
        let svc = GuardService::with_hooks_and_terminator(
            cfg,
            Arc::new(ScriptedProbeRunner::always_match(expected)),
            Arc::new(refuse_second_start()),
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap();
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let crashed_pid = svc.service_status().await.mihomo_pid.unwrap();
        #[cfg(target_os = "macos")]
        verify_lost_refusal_refresh(
            &svc,
            || crash_child(crashed_pid),
            Some(crashed_pid),
            || terminator.call_count(),
            0,
        )
        .await;
        #[cfg(not(target_os = "macos"))]
        crash_child(crashed_pid);

        // Directly call `tunnel.start` WITHOUT calling `service.status` first!
        let restarted = svc
            .tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap();
        assert_eq!(restarted.state, ServiceState::Ready);
        assert_eq!(
            terminator.call_count(),
            1,
            "implicit tunnel.start after prior crash MUST still invoke ManagedProcessTerminator"
        );
        svc.tunnel_stop(TunnelStopParams { force: true })
            .await
            .unwrap();
    }

    // Part B: Slow crash fallback finishes AFTER explicit `tunnel.stop` -> MUST NOT re-latch Alert!
    {
        let dir = TempDir::new().unwrap();
        let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
        let (release, wait) = tokio::sync::oneshot::channel();
        let term = Arc::new(GatedTerminator {
            entered: tokio::sync::Notify::new(),
            release: std::sync::Mutex::new(Some(wait)),
            calls: AtomicUsize::new(0),
        });
        let (svc, mut events) = probe_retry_logging::capture_stdout(
            GuardService::with_hooks_and_terminator(
                cfg,
                Arc::new(ScriptedProbeRunner::always_match(expected)),
                Arc::new(refuse_second_start()),
                Arc::clone(&term) as Arc<dyn guard_service::ManagedProcessTerminator>,
            )
            .unwrap(),
        );
        svc.teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
        assert_eq!(
            svc.tunnel_start(TunnelStartParams {
                personal_yaml_opt: None,
            })
            .await
            .unwrap()
            .state,
            ServiceState::Ready
        );
        let pid = svc.service_status().await.mihomo_pid.unwrap();
        crash_child(pid);
        // Let the independent patrol claim the crash before the button runs.
        tokio::time::timeout(Duration::from_secs(5), term.entered.notified())
            .await
            .expect("crash fallback never entered the terminator");
        #[cfg(target_os = "macos")]
        verify_lost_refusal_refresh(&svc, || {}, None, || term.calls.load(Ordering::SeqCst), 1)
            .await;
        let reaped = probe_retry_logging::next_event(&mut events, "mihomo_exited").await;
        assert_eq!(reaped["pid"], pid);
        assert_eq!(reaped["detail"]["stage"], "reaped");

        let stopped = tokio::time::timeout(
            Duration::from_secs(5),
            svc.tunnel_stop(TunnelStopParams { force: true }),
        )
        .await
        .expect("stop blocked on the pending crash fallback")
        .unwrap();
        assert_eq!(stopped.state, ServiceState::Stopped);
        release
            .send(())
            .expect("terminator exited before stop completed");

        let completed = probe_retry_logging::next_event(&mut events, "mihomo_exited").await;
        assert_eq!(completed["pid"], pid);
        assert_eq!(
            completed["detail"]["generation"],
            reaped["detail"]["generation"]
        );
        assert_eq!(completed["detail"]["stage"], "fallback_completed");
        assert_eq!(completed["detail"]["managed_apps_terminated"], true);
        assert_eq!(term.calls.load(Ordering::SeqCst), 1);
        // The event is emitted under the runtime lock. This status read acquires
        // that same lock after the fallback has made its writeback decision.
        let final_st = svc.service_status().await;
        assert_eq!(
            final_st.state,
            ServiceState::Stopped,
            "late-arriving crash fallback MUST NOT overwrite explicit Stopped back to Alert"
        );
        assert!(
            !final_st.killswitch_active,
            "late-arriving crash fallback MUST NOT re-latch killswitch_active after explicit stop"
        );
    }
}

/// P1-B: Concurrent `tunnel.stop` and `proxies.select` MUST be serialized via `operation_lock`
/// so a `proxies.select` arriving mid-stop can NEVER bypass `stop_unconfirmed` and mutate the node!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_b_concurrent_tunnel_stop_and_proxies_select_serialized_by_operation_lock() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.mihomo_stop_grace_period = Duration::from_secs(2);

    let slow_stop_bin = dir.path().join("bin").join("p1-b-race-stop-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let wrapper = orig_script.replace(
        "signal.signal(signal.SIGTERM, handle_term)",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    );
    fs::write(&slow_stop_bin, wrapper).unwrap();
    fs::set_permissions(&slow_stop_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&slow_stop_bin, "mihomo").unwrap();
    cfg.mihomo_bin = slow_stop_bin;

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
    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );

    // Launch graceful stop (holds `operation_lock` and latches `stop_unconfirmed = true` before awaiting exit).
    let svc_stop = Arc::clone(&svc);
    let stop_handle = tokio::spawn(async move {
        svc_stop
            .tunnel_stop(TunnelStopParams { force: false })
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Launch concurrent `proxies.select` while `tunnel.stop` is in-flight!
    let svc_sel = Arc::clone(&svc);
    let select_handle = tokio::spawn(async move {
        svc_sel
            .proxies_select(ProxiesSelectParams {
                group: "Daily".into(),
                proxy: "JP-01".into(),
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Abort `tunnel.stop` mid-flight so `stop_unconfirmed = true` stays latched and `operation_lock` releases.
    stop_handle.abort();
    let _ = stop_handle.await;

    // Waiting `proxies.select` now enters `operation_lock` and MUST be rejected fail-closed!
    let sel_err = select_handle.await.unwrap().unwrap_err();
    assert!(
        matches!(sel_err, ServiceError::ConflictDetected(_)),
        "concurrent proxies.select serialized behind cancelled tunnel.stop must fail closed, got {sel_err:?}"
    );
    let proxies = svc.proxies_list().await.unwrap();
    let daily = proxies.groups.iter().find(|g| g.name == "Daily").unwrap();
    assert_eq!(
        daily.now, "HK-01",
        "blocked concurrent proxies.select must NEVER mutate the selected proxy in mihomo"
    );

    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

/// r3 P0-B: Indeterminate `PUT /configs` commit + Kill-Switch arbitration MUST NEVER drop
/// `ManagedProcessTerminator` under ANY lock interleaving:
/// 1. Direct `lock_config_desync_and_stop` path (even if a concurrent patrol latched right after
///    the initial check and later exits on stale `session_generation`): force-stops `old_pid`,
///    latches `Alert` + `killswitch_active`, and synchronously runs `ManagedProcessTerminator`.
/// 2. Concurrent slow indeterminate `PUT /configs` + patrol `IpMismatch` latching while waiting on
///    `operation_lock`: `old_pid` is confirmed dead, `state == Alert`, `killswitch_active == true`,
///    `ManagedProcessTerminator` runs, and any surviving process is ONLY a brand-new Kill-Switch
///    replacement PID (`proxies: []`), never `old_pid`.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_p0_b_indeterminate_put_with_concurrent_killswitch_latch_always_runs_terminator() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        // Part 1 tunnel.start
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 2 tunnel.start
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 2 concurrent patrol triggers IpMismatch -> latches killswitch_active and waits on operation_lock
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.99".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = Arc::new(
        GuardService::with_hooks_and_terminator(
            cfg,
            probe,
            Arc::new(MockEnvOps::clean()),
            Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
        )
        .unwrap(),
    );

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // --- Part 1: Direct `lock_config_desync_and_stop` teardown on indeterminate PUT drop ---
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_1 = svc.service_status().await.mihomo_pid.unwrap();
    let drop_yaml = r#"
proxies:
  - name: TriggerDropAfterApply
    type: socks5
    server: 198.51.100.76
    port: 1080
proxy-groups:
  - name: Daily
    type: select
    proxies:
      - TriggerDropAfterApply
rules:
  - MATCH,Daily
"#;
    assert!(
        svc.subscription_apply(SubscriptionApplyParams {
            personal_yaml: drop_yaml.into(),
        })
        .await
        .is_err(),
        "indeterminate PUT /configs drop must fail closed"
    );
    let st1 = svc.service_status().await;
    assert_eq!(st1.state, ServiceState::Alert);
    assert!(st1.killswitch_active);
    assert!(!st1.process_alive);
    assert_ne!(
        unsafe { libc::kill(old_pid_1 as libc::pid_t, 0) },
        0,
        "old mihomo PID {old_pid_1} must be dead after lock_config_desync_and_stop"
    );
    let calls_after_part1 = terminator.call_count();
    assert!(
        calls_after_part1 >= 1,
        "r3 P0-B: lock_config_desync_and_stop must synchronously invoke ManagedProcessTerminator when tearing down active TUN"
    );

    // --- Part 2: Concurrent slow indeterminate PUT + patrol IpMismatch race ---
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_2 = svc.service_status().await.mihomo_pid.unwrap();

    let slow_drop_yaml = r#"
proxies:
  - name: TriggerSlowDropPut
    type: socks5
    server: 198.51.100.77
    port: 1080
proxy-groups:
  - name: Daily
    type: select
    proxies:
      - TriggerSlowDropPut
rules:
  - MATCH,Daily
"#;
    let svc_apply = Arc::clone(&svc);
    let apply_handle = tokio::spawn(async move {
        svc_apply
            .subscription_apply(SubscriptionApplyParams {
                personal_yaml: slow_drop_yaml.into(),
            })
            .await
    });

    // A patrol starting during the unconfirmed PUT cannot consume an exit
    // probe or reclassify pending state as Ready. Failure owns app teardown.
    let release_put = item80_r4_wait_gate(&svc, "drop-put").await;
    let patrol_err = svc.run_probe_patrol_once().await.unwrap_err();
    assert!(patrol_err.to_string().contains("TUN 路由证明尚未确认"));
    fs::write(release_put, []).unwrap();

    let apply_res = apply_handle.await.unwrap();
    assert!(
        apply_res.is_err(),
        "concurrent indeterminate PUT /configs drop must fail closed"
    );
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(st2.killswitch_active);
    assert_ne!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, 0) },
        0,
        "old mihomo PID {old_pid_2} must be dead under concurrent PUT + Kill-Switch arbitration"
    );
    assert!(
        terminator.call_count() > calls_after_part1,
        "r3 P0-B: concurrent PUT + Kill-Switch arbitration must ALWAYS invoke ManagedProcessTerminator"
    );
    if st2.process_alive {
        // Patrol cleanly handed over to a brand-new Kill-Switch replacement kernel.
        assert_ne!(
            st2.mihomo_pid,
            Some(old_pid_2),
            "surviving process MUST be a brand-new Kill-Switch PID, never old_pid"
        );
        let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
        assert!(ks_yaml.contains("proxies: []"));
        assert!(ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"));
    }

    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

/// r3 P0-C: Kill-Switch clean replacement MUST:
/// 1. Invoke `ManagedProcessTerminator` before stopping old `mihomo` (handover protection).
/// 2. Verify OS TUN/route evidence for the replacement kernel; if unconfirmed, immediately
///    force-stop the replacement kernel and keep `tun_up = false, tun_interface_confirmed = false`.
/// 3. Attach a background crash watcher to the confirmed Kill-Switch replacement so a later
///    `SIGKILL` with ZERO incoming RPCs auto-reaps and runs `ManagedProcessTerminator` within <1s!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_p0_c_killswitch_replacement_tun_failure_stops_new_kernel_and_replacement_crash_auto_reaps_within_1s(
) {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        // Part 1 tunnel.start
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 1 patrol -> IpMismatch (replacement TUN verification fails)
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.55".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 2 tunnel.start
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 2 patrol -> IpMismatch (replacement TUN verification succeeds, then SIGKILL)
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.56".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let env_ops = Arc::new(MockEnvOps::clean());
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        probe,
        Arc::clone(&env_ops) as Arc<dyn EnvOperations>,
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // --- Part 1: Replacement kernel `/version` responds, but TUN/route evidence FAILS ---
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    env_ops
        .tun_route_confirmed_override
        .store(false, Ordering::SeqCst);
    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    let st1 = svc.service_status().await;
    assert_eq!(st1.state, ServiceState::Alert);
    assert!(st1.killswitch_active);
    assert!(
        !st1.process_alive,
        "r3 P0-C: replacement Kill-Switch kernel without confirmed TUN/route MUST be force-stopped"
    );
    assert!(!st1.tun_up);
    assert!(!st1.tun_interface_confirmed);
    assert!(
        terminator.call_count() >= 2,
        "expected handover terminator + TUN-failure fallback terminator, got {}",
        terminator.call_count()
    );

    // --- Part 2: Replacement kernel succeeds, then SIGKILL with zero RPCs -> auto-reap < 1s ---
    env_ops
        .tun_route_confirmed_override
        .store(true, Ordering::SeqCst);
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid = svc.service_status().await.mihomo_pid.unwrap();
    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(st2.killswitch_active);
    assert!(st2.process_alive);
    assert!(st2.tun_up);
    assert!(st2.tun_interface_confirmed);
    let ks_pid = st2.mihomo_pid.unwrap();
    assert_ne!(ks_pid, old_pid);

    let calls_before_crash = terminator.call_count();
    let rc = unsafe { libc::kill(ks_pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(rc, 0, "SIGKILL to Kill-Switch replacement kernel failed");

    // Do NOT send any RPC! Wait up to 900ms for the background crash watcher to detect the crash
    // and execute ManagedProcessTerminator automatically.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    while tokio::time::Instant::now() < deadline {
        if terminator.call_count() > calls_before_crash {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        terminator.call_count() > calls_before_crash,
        "r3 P0-C: background crash watcher must detect Kill-Switch replacement crash without any RPC and invoke ManagedProcessTerminator within <1s"
    );

    let st3 = svc.service_status().await;
    assert_eq!(st3.state, ServiceState::Alert);
    assert!(st3.killswitch_active);
    assert!(!st3.process_alive);
    assert!(!st3.tun_up);
    assert!(!st3.tun_interface_confirmed);
}

/// r3 P0-D: Calling `tunnel.start` implicitly while a previous `mihomo` is still ALIVE must NOT
/// misclassify the intentional stop as a crash (`terminator.call_count() == 0`), whereas if the
/// previous `mihomo` had ALREADY crashed before `tunnel.start` entered, the implicit stop MUST
/// detect `StopOutcome::AlreadyExited` and synchronously invoke `ManagedProcessTerminator`!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_p0_d_implicit_restart_live_vs_already_exited_mihomo_distinguishes_crash_fallback() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    // Long patrol interval so background patrol won't consume the crash before implicit tunnel.start!
    cfg.probe.patrol_interval = Duration::from_secs(3600);
    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // Case 1: Live mihomo -> implicit tunnel.start stops it intentionally (TerminatedByService) -> 0 terminator calls.
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(
        terminator.call_count(),
        0,
        "clean implicit restart of a live mihomo must NOT fire crash terminator"
    );

    // Case 2: Kill mihomo with SIGKILL so it is AlreadyExited BEFORE implicit tunnel.start runs!
    let doomed_pid = svc.service_status().await.mihomo_pid.unwrap();
    let rc = unsafe { libc::kill(doomed_pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(rc, 0, "SIGKILL to mihomo failed");
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Immediately call implicit `tunnel.start` WITHOUT calling `service.status` or patrol first!
    let restarted = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(restarted.state, ServiceState::Ready);
    assert_eq!(
        terminator.call_count(),
        1,
        "r3 P0-D: implicit tunnel.start observing AlreadyExited mihomo MUST synchronously run ManagedProcessTerminator!"
    );

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// r3 P1-A: If pre-spawn host interface baseline collection fails (`Err`), `tunnel.start` MUST
/// fail closed (`Alert`, `!tun_up`, `!process_alive`) and NEVER silently fall back to an empty set!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r3_p1_a_pre_spawn_baseline_failure_blocks_tunnel_start_fail_closed() {
    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let env_ops = Arc::new(MockEnvOps::clean());
    env_ops
        .fail_pre_spawn_snapshot
        .store(true, Ordering::SeqCst);
    let svc = GuardService::with_hooks(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::clone(&env_ops) as Arc<dyn EnvOperations>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let res = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert!(
        !res.ok,
        "tunnel.start must fail closed when pre-spawn interface baseline snapshot fails"
    );
    assert_eq!(res.state, ServiceState::Alert);
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("基线") || w.contains("pre-spawn")),
        "warnings should mention pre-spawn baseline failure: {:?}",
        res.warnings
    );

    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(!st.tun_up);
    assert!(!st.tun_interface_confirmed);
    assert!(!st.process_alive);
}

/// r4 P0-B: `lock_config_desync_and_stop` MUST execute `ManagedProcessTerminator` STRICTLY BEFORE
/// stopping the old `mihomo` TUN process (verified by observing `libc::kill(old_pid, 0) == 0`
/// INSIDE the terminator callback!). When the terminator returns `Err`, it MUST FIRST attempt
/// in-place Kill-Switch `PUT /configs` + `DELETE /connections` on the still-alive old kernel, and
/// THEN force-stop the old kernel to close indeterminate `PUT` tail work with an explicit warning!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r4_p0_b_desync_teardown_runs_terminator_strictly_before_stopping_old_tun_and_attempts_inplace_ks_on_term_err(
) {
    use std::sync::atomic::AtomicU32;

    struct OrderingCheckTerminator {
        watched_pid: AtomicU32,
        fail_next: AtomicBool,
        calls: AtomicUsize,
        pid_alive_during_term: AtomicBool,
    }

    impl guard_service::ManagedProcessTerminator for OrderingCheckTerminator {
        fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let pid = self.watched_pid.load(Ordering::SeqCst);
            if pid > 0 {
                let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
                self.pid_alive_during_term.store(alive, Ordering::SeqCst);
            }
            if self.fail_next.load(Ordering::SeqCst) {
                return Err(ServiceError::Internal(
                    "simulated terminator failure".into(),
                ));
            }
            Ok(vec![99001])
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let conn_log_path = PathBuf::from(format!("{}.connections.log", runtime_yaml_path.display()));
    let terminator = Arc::new(OrderingCheckTerminator {
        watched_pid: AtomicU32::new(0),
        fail_next: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        pid_alive_during_term: AtomicBool::new(false),
    });
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    let drop_yaml = r#"
proxies:
  - name: TriggerDropAfterApply
    type: socks5
    server: 198.51.100.76
    port: 1080
proxy-groups:
  - name: Daily
    type: select
    proxies:
      - TriggerDropAfterApply
rules:
  - MATCH,Daily
"#;

    // --- Part 1: Terminator returns Ok -> old PID MUST still be ALIVE during terminator, then dead ---
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_1 = svc.service_status().await.mihomo_pid.unwrap();
    terminator.watched_pid.store(old_pid_1, Ordering::SeqCst);
    terminator
        .pid_alive_during_term
        .store(false, Ordering::SeqCst);

    assert!(svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: drop_yaml.into(),
        })
        .await
        .is_err());
    assert!(
        terminator.pid_alive_during_term.load(Ordering::SeqCst),
        "r4 P0-B ORDERING: ManagedProcessTerminator MUST run strictly BEFORE old mihomo PID {old_pid_1} is stopped!"
    );
    let st1 = svc.service_status().await;
    assert_eq!(st1.state, ServiceState::Alert);
    assert!(st1.killswitch_active);
    assert!(!st1.process_alive);
    assert_ne!(
        unsafe { libc::kill(old_pid_1 as libc::pid_t, 0) },
        0,
        "old mihomo PID {old_pid_1} must be confirmed dead after terminator"
    );

    // --- Part 2: Terminator returns Err -> old PID alive during terminator, in-place Kill-Switch PUT + DELETE /connections attempted, AND old TUN MUST NOT be actively torn down! ---
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    let _ = fs::remove_file(&conn_log_path);
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_2 = svc.service_status().await.mihomo_pid.unwrap();
    terminator.watched_pid.store(old_pid_2, Ordering::SeqCst);
    terminator.fail_next.store(true, Ordering::SeqCst);
    terminator
        .pid_alive_during_term
        .store(false, Ordering::SeqCst);

    assert!(svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: drop_yaml.into(),
        })
        .await
        .is_err());
    assert!(
        terminator.pid_alive_during_term.load(Ordering::SeqCst),
        "r4/r5 P0-B ORDERING (Err path): ManagedProcessTerminator MUST run strictly BEFORE touching old mihomo PID {old_pid_2}!"
    );
    let conn_log = fs::read_to_string(&conn_log_path).unwrap_or_default();
    assert!(
        conn_log.contains("DELETE /connections"),
        "r4/r5 P0-B: when terminator fails, in-place Kill-Switch PUT + DELETE /connections must run on old TUN; log={conn_log:?}"
    );
    let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(
        ks_yaml.contains("proxies: []") && ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"),
        "r4/r5 P0-B: in-place Kill-Switch runtime.yaml must be written"
    );
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(st2.killswitch_active);
    assert!(
        st2.process_alive && st2.mihomo_pid == Some(old_pid_2),
        "r5 P0-B: when managed-app termination is unconfirmed, MUST NOT actively tear down still-live old TUN PID {old_pid_2}! status={st2:?}"
    );
    assert_eq!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, 0) },
        0,
        "preserved old TUN PID {old_pid_2} must remain alive while managed apps are unconfirmed"
    );
    assert!(
        st2.last_error
            .as_deref()
            .unwrap_or("")
            .contains("严禁主动撤掉存活旧 TUN"),
        "last_error must record refusal to tear down live old TUN: {:?}",
        st2.last_error
    );
    // Verify 200ms crash watcher is attached to preserved PID: SIGKILL old_pid_2 -> auto-reap + retry terminator!
    let calls_before_crash = terminator.calls.load(Ordering::SeqCst);
    assert_eq!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, libc::SIGKILL) },
        0
    );
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    while tokio::time::Instant::now() < deadline {
        if terminator.calls.load(Ordering::SeqCst) > calls_before_crash {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        terminator.calls.load(Ordering::SeqCst) > calls_before_crash,
        "r5 P0-B: 200ms background crash watcher must reap preserved old PID if it crashes on its own and retry terminator"
    );
}

/// r4 P0-C: When handover `ManagedProcessTerminator` returns `Err` during Kill-Switch:
/// 1. NEVER blindly tear down the old TUN! Apply in-place Kill-Switch `PUT /configs` +
///    `DELETE /connections` on the live old PID and preserve it in `Alert` mode.
/// 2. Only if in-place blocking ALSO fails (e.g. `DELETE /connections` returns 500), force-stop
///    the old kernel and remain in `Alert` with an explicit unconfirmed-protection warning
///    (never falsely claiming clean replacement succeeded!).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r4_p0_c_handover_terminator_error_preserves_old_tun_inplace_or_stops_on_inplace_failure() {
    use std::sync::atomic::AtomicU32;

    struct FailingOrderingTerminator {
        watched_pid: AtomicU32,
        calls: AtomicUsize,
        pid_alive_during_term: AtomicBool,
    }

    impl guard_service::ManagedProcessTerminator for FailingOrderingTerminator {
        fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let pid = self.watched_pid.load(Ordering::SeqCst);
            if pid > 0 {
                let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
                self.pid_alive_during_term.store(alive, Ordering::SeqCst);
            }
            Err(ServiceError::Internal(
                "simulated handover terminator failure".into(),
            ))
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let runtime_yaml_path = cfg.runtime_yaml_path.clone();
    let conn_log_path = PathBuf::from(format!("{}.connections.log", runtime_yaml_path.display()));
    let fail_close_marker = PathBuf::from(format!(
        "{}.fail_close_connections",
        runtime_yaml_path.display()
    ));
    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        // Part 1 start + IpMismatch
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.71".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        // Part 2 start + IpMismatch
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.72".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let terminator = Arc::new(FailingOrderingTerminator {
        watched_pid: AtomicU32::new(0),
        calls: AtomicUsize::new(0),
        pid_alive_during_term: AtomicBool::new(false),
    });
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        probe,
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    // --- Part 1: Handover terminator returns Err, old kernel responds to in-place Kill-Switch ---
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_1 = svc.service_status().await.mihomo_pid.unwrap();
    terminator.watched_pid.store(old_pid_1, Ordering::SeqCst);
    terminator
        .pid_alive_during_term
        .store(false, Ordering::SeqCst);

    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    assert!(
        terminator.pid_alive_during_term.load(Ordering::SeqCst),
        "r4 P0-C ORDERING: handover terminator must run while old PID {old_pid_1} is alive"
    );
    let st1 = svc.service_status().await;
    assert_eq!(st1.state, ServiceState::Alert);
    assert!(st1.killswitch_active);
    assert!(
        st1.process_alive && st1.mihomo_pid == Some(old_pid_1),
        "r4 P0-C: when handover terminator fails and in-place Kill-Switch succeeds, old TUN PID {old_pid_1} MUST be preserved instead of blindly torn down! status={st1:?}"
    );
    assert_eq!(
        unsafe { libc::kill(old_pid_1 as libc::pid_t, 0) },
        0,
        "preserved in-place Kill-Switch PID {old_pid_1} must remain alive"
    );
    let ks_yaml = fs::read_to_string(&runtime_yaml_path).unwrap();
    assert!(ks_yaml.contains("proxies: []"));
    assert!(ks_yaml.contains("DOMAIN-SUFFIX,claude.ai,REJECT"));
    let conn_log_1 = fs::read_to_string(&conn_log_path).unwrap_or_default();
    assert!(
        conn_log_1.contains("DELETE /connections"),
        "in-place Kill-Switch must flush existing connections via DELETE /connections"
    );
    assert!(
        st1.last_error
            .as_deref()
            .unwrap_or("")
            .contains("拒绝盲目撤旧 TUN"),
        "last_error should explain in-place Kill-Switch preservation: {:?}",
        st1.last_error
    );

    // --- Part 2: Handover terminator returns Err AND in-place DELETE /connections fails -> STILL MUST NOT actively tear down live old TUN! ---
    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
    let _ = fs::remove_file(&conn_log_path);
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid_2 = svc.service_status().await.mihomo_pid.unwrap();
    terminator.watched_pid.store(old_pid_2, Ordering::SeqCst);
    terminator
        .pid_alive_during_term
        .store(false, Ordering::SeqCst);
    fs::write(&fail_close_marker, b"fail").unwrap();

    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));
    assert!(
        terminator.pid_alive_during_term.load(Ordering::SeqCst),
        "r5 P0-C ORDERING (in-place failure): handover terminator must run while old PID {old_pid_2} is alive"
    );
    let conn_log_2 = fs::read_to_string(&conn_log_path).unwrap_or_default();
    assert!(
        conn_log_2.contains("DELETE /connections"),
        "in-place Kill-Switch must be attempted on old kernel"
    );
    let st2 = svc.service_status().await;
    assert_eq!(st2.state, ServiceState::Alert);
    assert!(st2.killswitch_active);
    assert!(
        st2.process_alive && st2.mihomo_pid == Some(old_pid_2),
        "r5 P0-C: even when in-place DELETE /connections fails while handover terminator is unconfirmed, MUST NOT actively tear down still-live old TUN PID {old_pid_2}! status={st2:?}"
    );
    assert_eq!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, 0) },
        0,
        "preserved old TUN PID {old_pid_2} must remain alive instead of being actively torn down"
    );
    assert!(
        st2.last_error
            .as_deref()
            .unwrap_or("")
            .contains("未确认保护告警")
            && st2
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("严禁主动撤掉存活旧 TUN"),
        "last_error must record explicit unconfirmed protection alert and refusal to tear down live TUN: {:?}",
        st2.last_error
    );

    // Verify 200ms crash watcher is attached to preserved old_pid_2: SIGKILL -> auto-reap + retry terminator!
    let calls_before_crash = terminator.calls.load(Ordering::SeqCst);
    assert_eq!(
        unsafe { libc::kill(old_pid_2 as libc::pid_t, libc::SIGKILL) },
        0
    );
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    while tokio::time::Instant::now() < deadline {
        if terminator.calls.load(Ordering::SeqCst) > calls_before_crash {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        terminator.calls.load(Ordering::SeqCst) > calls_before_crash,
        "r5 P0-C: 200ms crash watcher must reap preserved old PID on self-crash and retry terminator"
    );
}

/// r5 P0-D: When an old `mihomo` exits with a non-signal exit code (e.g. `exit 23` — identical to
/// an un-reaped zombie `Z` receiving `SIGTERM` `rc == 0` and returning `code=23, signal=None` from
/// `wait()`), implicit `tunnel.start` MUST conservatively classify the stop as `AlreadyExited` and
/// dispatch `ManagedProcessTerminator` rather than swallowing it as `TerminatedByService`!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r5_p0_d_implicit_tunnel_start_triggers_terminator_when_old_mihomo_exits_without_sigterm_signal(
) {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.probe.patrol_interval = Duration::from_secs(3600);

    // Build a mock mihomo whose SIGTERM handler exits with code 23 (signal=None), exercising the
    // exact OS wait status (`code=Some(23), signal=None`) returned when `kill(zombie, SIGTERM)==0`!
    let zombie_exit_bin = dir.path().join("bin").join("r5-p0-d-exit23-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let patched = orig_script.replace(
        "def handle_term(signum, frame):\n    signal.signal(signum, signal.SIG_DFL)\n    os.kill(os.getpid(), signum)",
        "def handle_term(signum, frame):\n    os._exit(23)",
    );
    assert_ne!(patched, orig_script, "failed patching mock mihomo script");
    fs::write(&zombie_exit_bin, patched).unwrap();
    fs::set_permissions(&zombie_exit_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&zombie_exit_bin, "mihomo").unwrap();
    cfg.mihomo_bin = zombie_exit_bin;

    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(terminator.call_count(), 0);

    // Implicit restart via `tunnel.start` receives exit status `code=Some(23), signal=None` after
    // `SIGTERM` rc==0 -> MUST conservatively classify as `AlreadyExited(Some(23))` and run terminator!
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(
        terminator.call_count(),
        1,
        "r5 P0-D: implicit tunnel.start observing non-signal exit status after SIGTERM rc==0 MUST conservatively invoke ManagedProcessTerminator"
    );

    svc.tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

/// r6 P0-B: If the first `ManagedProcessTerminator` call fails during `lock_config_desync_and_stop`
/// AND the old `mihomo` kernel exits BEFORE the 200ms crash watcher can be registered, the handover
/// lock MUST reap the crash AND immediately dispatch `run_crash_killswitch_fallback_inner` so the
/// terminator is retried within 900ms with consistent session generation and Alert writeback!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r6_p0_b_desync_old_kernel_exits_during_failing_terminator_dispatches_crash_fallback_within_900ms(
) {
    use std::sync::atomic::AtomicU32;

    struct KillKernelOnFirstFailureTerminator {
        target_pid: AtomicU32,
        calls: AtomicUsize,
    }

    impl guard_service::ManagedProcessTerminator for KillKernelOnFirstFailureTerminator {
        fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Simulate old mihomo crashing WHILE the first failing terminator is running
                // (strictly BEFORE lock_config_desync_and_stop registers any 200ms watcher!).
                let pid = self.target_pid.load(Ordering::SeqCst);
                if pid > 0 {
                    let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    std::thread::sleep(Duration::from_millis(60));
                }
                return Err(ServiceError::Internal(
                    "simulated first terminator failure".into(),
                ));
            }
            Ok(vec![99011])
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let terminator = Arc::new(KillKernelOnFirstFailureTerminator {
        target_pid: AtomicU32::new(0),
        calls: AtomicUsize::new(0),
    });
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid = svc.service_status().await.mihomo_pid.unwrap();
    terminator.target_pid.store(old_pid, Ordering::SeqCst);

    let drop_yaml = r#"
proxies:
  - name: TriggerDropAfterApply
    type: socks5
    server: 198.51.100.76
    port: 1080
proxy-groups:
  - name: Daily
    type: select
    proxies:
      - TriggerDropAfterApply
rules:
  - MATCH,Daily
"#;
    assert!(svc
        .subscription_apply(SubscriptionApplyParams {
            personal_yaml: drop_yaml.into(),
        })
        .await
        .is_err());

    // Wait up to 900ms for the crash fallback dispatched inside the handover lock to retry terminator!
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    while tokio::time::Instant::now() < deadline {
        if terminator.calls.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        terminator.calls.load(Ordering::SeqCst) >= 2,
        "r6 P0-B: old kernel exiting during failing terminator BEFORE watcher registration MUST dispatch crash fallback retry within 900ms (calls={})",
        terminator.calls.load(Ordering::SeqCst)
    );

    // Allow fallback writeback to settle and verify generation-consistent Alert state.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(st.killswitch_active);
    assert!(!st.process_alive);
    assert!(!st.tun_up);
    assert!(
        st.last_error
            .as_deref()
            .unwrap_or("")
            .contains("崩溃 Kill-Switch"),
        "crash fallback writeback must match final session_generation and append to last_error: {:?}",
        st.last_error
    );
}

/// r6 P0-C: If handover `ManagedProcessTerminator` fails during `engage_killswitch_inner` AND the
/// old `mihomo` kernel exits BEFORE the 200ms crash watcher can be registered, `engage_killswitch_inner`
/// MUST reap the crash AND immediately dispatch `run_crash_killswitch_fallback_inner` inside the
/// same `runtime` lock so the terminator is retried within 900ms!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r6_p0_c_killswitch_old_kernel_exits_during_failing_terminator_dispatches_crash_fallback_within_900ms(
) {
    use std::sync::atomic::AtomicU32;

    struct KillKernelOnFirstFailureTerminator {
        target_pid: AtomicU32,
        calls: AtomicUsize,
    }

    impl guard_service::ManagedProcessTerminator for KillKernelOnFirstFailureTerminator {
        fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let pid = self.target_pid.load(Ordering::SeqCst);
                if pid > 0 {
                    let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    std::thread::sleep(Duration::from_millis(60));
                }
                return Err(ServiceError::Internal(
                    "simulated handover terminator failure".into(),
                ));
            }
            Ok(vec![99022])
        }
    }

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let probe = Arc::new(ScriptedProbeRunner::sequence(vec![
        ProbeRoundOutcome::Matched {
            observed_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
        ProbeRoundOutcome::IpMismatch {
            observed_ip: "192.0.2.83".parse().unwrap(),
            expected_ip: expected,
            host: "probe-primary.example.test".into(),
            attempts: Vec::new(),
        },
    ]));
    let terminator = Arc::new(KillKernelOnFirstFailureTerminator {
        target_pid: AtomicU32::new(0),
        calls: AtomicUsize::new(0),
    });
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        probe,
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    let old_pid = svc.service_status().await.mihomo_pid.unwrap();
    terminator.target_pid.store(old_pid, Ordering::SeqCst);

    assert!(matches!(
        svc.run_probe_patrol_once().await.unwrap(),
        ProbeDecision::Alert(_)
    ));

    // Wait up to 900ms for the crash fallback dispatched inside the handover lock to retry terminator!
    let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
    while tokio::time::Instant::now() < deadline {
        if terminator.calls.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        terminator.calls.load(Ordering::SeqCst) >= 2,
        "r6 P0-C: old kernel exiting during failing handover terminator BEFORE watcher registration MUST dispatch crash fallback retry within 900ms (calls={})",
        terminator.calls.load(Ordering::SeqCst)
    );

    tokio::time::sleep(Duration::from_millis(40)).await;
    let st = svc.service_status().await;
    assert_eq!(st.state, ServiceState::Alert);
    assert!(st.killswitch_active);
    assert!(!st.process_alive);
    assert!(!st.tun_up);
    assert!(
        st.last_error
            .as_deref()
            .unwrap_or("")
            .contains("崩溃 Kill-Switch"),
        "crash fallback writeback must match final session_generation and append to last_error: {:?}",
        st.last_error
    );
}

/// r7 P0-D: When implicit `tunnel.start` stops a prior `mihomo` that ignores `SIGTERM` and
/// escalates to `SIGKILL`, `StopOutcome::ForceKilledUnconfirmedOrigin` MUST conservatively invoke
/// `ManagedProcessTerminator` (because POSIX cannot prove `SIGKILL` did not originate externally
/// between final `try_wait()` and `kill(SIGKILL)`)!
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn r7_p0_d_implicit_tunnel_start_sigkill_escalation_conservatively_invokes_terminator() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();
    let expected: Ipv4Addr = "198.51.100.95".parse().unwrap();

    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    cfg.probe.patrol_interval = Duration::from_secs(3600);
    cfg.mihomo_stop_grace_period = Duration::from_millis(120);

    // Mock mihomo ignoring SIGTERM so implicit `tunnel.start` escalates to SIGKILL.
    let ign_term_bin = dir.path().join("bin").join("r7-p0-d-ign-term-mihomo");
    let orig_script = fs::read_to_string(&cfg.mihomo_bin).unwrap();
    let patched = orig_script.replace(
        "signal.signal(signal.SIGTERM, handle_term)",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
    );
    assert_ne!(patched, orig_script, "failed patching mock mihomo script");
    fs::write(&ign_term_bin, patched).unwrap();
    fs::set_permissions(&ign_term_bin, fs::Permissions::from_mode(0o755)).unwrap();
    cfg.integrity.mihomo_sha256 = compute_file_sha256(&ign_term_bin, "mihomo").unwrap();
    cfg.mihomo_bin = ign_term_bin;

    let terminator = Arc::new(MockProcessTerminator::new());
    let svc = GuardService::with_hooks_and_terminator(
        cfg,
        Arc::new(ScriptedProbeRunner::always_match(expected)),
        Arc::new(MockEnvOps::clean()),
        Arc::clone(&terminator) as Arc<dyn guard_service::ManagedProcessTerminator>,
    )
    .unwrap();

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();

    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(terminator.call_count(), 0);

    // Implicit `tunnel.start` escalates SIGTERM -> SIGKILL -> `ForceKilledUnconfirmedOrigin`
    // -> MUST conservatively run `ManagedProcessTerminator`!
    assert_eq!(
        svc.tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap()
        .state,
        ServiceState::Ready
    );
    assert_eq!(
        terminator.call_count(),
        1,
        "r7 P0-D: implicit tunnel.start escalating to SIGKILL MUST conservatively run ManagedProcessTerminator"
    );

    svc.tunnel_stop(TunnelStopParams { force: true })
        .await
        .unwrap();
}

/// Step 5 SCM integration: `SERVICE_CONTROL_SESSIONCHANGE` (`WTS_SESSION_LOGOFF`) delivered to
/// `ScmRuntimeBridge` MUST immediately wake the IPC server via `SessionRefreshSignal`, rotate
/// the handshake token, advance `SessionEpochState`, and revoke open epoch-0 IPC connections in
/// <400ms (without waiting for the 2s fallback poll), and `SERVICE_CONTROL_SHUTDOWN` MUST
/// immediately latch `GuardService::begin_shutdown()` and exit the IPC server cleanly.
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn step5_scm_session_change_and_shutdown_wake_ipc_immediately() {
    use guard_service::windows_scm::{
        ScmLifecycleState, ScmRuntimeBridge, ScmStatusReport, DEFAULT_SCM_WAIT_HINT_MS, NO_ERROR,
        SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, WTS_SESSION_LOGOFF,
    };
    use guard_service::{serve_unix_listener_with_session_and_refresh, SessionRefreshSignal};
    use tokio::io::AsyncBufReadExt;

    let dir = TempDir::new().unwrap();
    let (_, vk) = generate_keypair().unwrap();
    let mut cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let token_path = dir.path().join("ClaudeGuard").join("ipc-handshake.token");
    let initial_tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    fs::write(&token_path, initial_tok).unwrap();
    cfg.peer_auth.handshake_token = Some(Zeroizing::new(initial_tok.to_string()));
    cfg.peer_auth.handshake_token_path = Some(token_path.clone());
    let sock = PathBuf::from(&cfg.ipc.endpoint);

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
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let session_refresh = SessionRefreshSignal::new();
    let recorded = Arc::new(std::sync::Mutex::new(Vec::<ScmStatusReport>::new()));
    let recorded_clone = Arc::clone(&recorded);
    let bridge = Arc::new(ScmRuntimeBridge::new(
        shutdown_tx,
        session_refresh.clone(),
        Box::new(move |st| {
            recorded_clone.lock().unwrap().push(st);
        }),
    ));
    bridge
        .report_start_pending(DEFAULT_SCM_WAIT_HINT_MS)
        .unwrap();
    bridge.attach_service(Arc::clone(&svc));
    bridge.report_running().unwrap();

    let initial_session = SessionEpochState::snapshot_live(0);
    let (session_tx, session_rx) = watch::channel(initial_session);
    let srv = tokio::spawn(serve_unix_listener_with_session_and_refresh(
        listener,
        Arc::clone(&svc),
        shutdown_rx,
        session_tx,
        session_rx,
        session_refresh,
    ));

    // Open persistent epoch-0 connection and complete v2 mutual handshake + one RPC.
    let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(r);

    let c_nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let hello = format!("{{\"type\":\"hello\",\"v\":2,\"client_nonce\":\"{c_nonce}\"}}\n");
    w.write_all(hello.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut challenge_line = String::new();
    reader.read_line(&mut challenge_line).await.unwrap();
    let challenge: serde_json::Value = serde_json::from_str(challenge_line.trim()).unwrap();
    let s_nonce = challenge["server_nonce"].as_str().unwrap();
    let s_proof = challenge["server_proof"].as_str().unwrap();
    assert!(guard_service::verify_server_handshake_proof(
        initial_tok,
        c_nonce,
        s_nonce,
        s_proof
    ));
    let proof =
        guard_service::compute_client_handshake_proof(initial_tok, s_nonce, c_nonce).unwrap();
    let auth = format!("{{\"type\":\"auth\",\"v\":2,\"client_proof\":\"{proof}\"}}\n");
    w.write_all(auth.as_bytes()).await.unwrap();
    w.flush().await.unwrap();

    let req1 = RpcRequest::new(RpcId::Number(1), methods::SERVICE_STATUS, None);
    let mut p1 = serde_json::to_vec(&req1).unwrap();
    p1.push(b'\n');
    w.write_all(&p1).await.unwrap();
    w.flush().await.unwrap();
    let mut line1 = String::new();
    reader.read_line(&mut line1).await.unwrap();
    let r1: shared_types::ipc::RpcResponse = serde_json::from_str(line1.trim()).unwrap();
    assert!(r1.is_success());

    // Deliver WTS_SESSION_LOGOFF via ScmRuntimeBridge -> MUST revoke epoch-0 connection immediately!
    let rc = bridge.handle_control(SERVICE_CONTROL_SESSIONCHANGE, WTS_SESSION_LOGOFF);
    assert_eq!(rc, NO_ERROR);

    let mut rev_line = String::new();
    let rev_n = tokio::time::timeout(Duration::from_millis(400), reader.read_line(&mut rev_line))
        .await
        .expect("WTS_SESSION_LOGOFF must immediately revoke open connection without 2s poll")
        .unwrap();
    assert!(rev_n > 0);
    let rev_resp: shared_types::ipc::RpcResponse = serde_json::from_str(rev_line.trim()).unwrap();
    assert_eq!(
        rev_resp.error().unwrap().code,
        error_codes::UNAUTHORIZED_PEER
    );

    // Handshake token on disk MUST also have rotated immediately.
    let rotated_tok = fs::read_to_string(&token_path).unwrap();
    assert_ne!(rotated_tok.trim(), initial_tok);

    // Deliver SERVICE_CONTROL_SHUTDOWN -> latches shutting_down & terminates IPC server promptly.
    assert_eq!(bridge.handle_control(SERVICE_CONTROL_SHUTDOWN, 0), NO_ERROR);
    assert!(svc.is_shutting_down());
    assert_eq!(bridge.current_state(), ScmLifecycleState::StopPending);
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("IPC server must exit promptly on SERVICE_CONTROL_SHUTDOWN")
        .unwrap();
    bridge.report_stopped(NO_ERROR, 0).unwrap();
    assert_eq!(bridge.current_state(), ScmLifecycleState::Stopped);
}

/// P1-03 regression: If the spawned IPC server task panics while a managed `mihomo` child is
/// running, `run_service_with_bounded_cleanup()` MUST still execute `force_shutdown_stop()`,
/// terminate & clean up the `mihomo` child/state, and map the IPC panic to
/// `SERVICE_EXIT_CODE_IPC_FAILED` (never `INIT_FAILED` or a lingering orphan child).
#[cfg(all(unix, not(feature = "release-trust-root")))]
#[tokio::test]
async fn p1_03_ipc_task_panic_still_runs_bounded_force_shutdown_stop_and_cleans_mihomo() {
    use guard_service::windows_scm::{
        compute_stopped_exit_codes, ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_IPC_FAILED,
    };
    use guard_service::{mihomo_state_file_path, run_service_with_bounded_cleanup};

    let dir = TempDir::new().unwrap();
    let (sk, vk) = generate_keypair().unwrap();
    let tk = sample_teamkey();
    let sealed =
        seal_teamkey_to_json_with_policy(&tk, &sk, ValidationPolicy::allow_documentation())
            .unwrap();

    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
    let data_dir = cfg.data_dir.clone();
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

    svc.teamkey_import(TeamKeyImportParams {
        raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
    })
    .await
    .unwrap();
    let started = svc
        .tunnel_start(TunnelStartParams {
            personal_yaml_opt: None,
        })
        .await
        .unwrap();
    assert_eq!(started.state, ServiceState::Ready);
    let before = svc.service_status().await;
    assert!(before.process_alive);
    let _child_pid = before.mihomo_pid.expect("mock mihomo PID should be active");
    assert!(mihomo_state_file_path(&data_dir).exists());

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (server_res, stop_res) = run_service_with_bounded_cleanup(
        Arc::clone(&svc),
        async move {
            panic!("injected IPC server panic for P1-03 cleanup regression");
            #[allow(unreachable_code)]
            Ok(())
        },
        shutdown_rx,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )
    .await;

    let server_err = server_res
        .as_ref()
        .expect_err("IPC panic must surface as Err");
    assert!(
        server_err.to_string().contains("panicked"),
        "unexpected IPC error: {server_err}"
    );
    assert!(
        stop_res.is_ok(),
        "force_shutdown_stop must succeed after IPC panic: {stop_res:?}"
    );
    assert_eq!(
        compute_stopped_exit_codes(true, server_res.is_ok(), stop_res.is_ok()),
        (ERROR_SERVICE_SPECIFIC_ERROR, SERVICE_EXIT_CODE_IPC_FAILED)
    );

    let after = svc.service_status().await;
    assert_eq!(after.state, ServiceState::Stopped);
    assert!(!after.process_alive);
    assert_eq!(after.mihomo_pid, None);
    assert!(
        !mihomo_state_file_path(&data_dir).exists(),
        "mihomo.state.json must be removed after bounded cleanup"
    );
}

/// R2-P1-03 regression: When SCM `STOP` fires while an IPC server task hangs indefinitely
/// ignoring shutdown, `run_service_with_bounded_cleanup()` aborts the hung IPC task within the
/// bounded grace deadline and completes `force_shutdown_stop()` within total STOP budget.
#[cfg(unix)]
#[tokio::test]
async fn r2_p1_03_stop_signal_aborts_hung_ipc_within_budget_and_runs_bounded_cleanup() {
    use guard_service::{default_builtin_verifying_key, run_service_with_bounded_cleanup};

    let dir = TempDir::new().unwrap();
    let vk = default_builtin_verifying_key().unwrap();
    let cfg = build_test_service_config(&dir, vk, vec![std::env::current_exe().unwrap()]);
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

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let killer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = shutdown_tx.send(true);
    });

    let started = std::time::Instant::now();
    let (server_res, stop_res) = run_service_with_bounded_cleanup(
        Arc::clone(&svc),
        async move {
            // Deliberately wedge forever ignoring shutdown_rx.
            std::future::pending::<Result<(), ServiceError>>().await
        },
        shutdown_rx,
        Duration::from_millis(250),
        Duration::from_secs(2),
    )
    .await;
    killer.await.unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "hung IPC must abort within bounded grace + stop budget, elapsed={:?}",
        started.elapsed()
    );
    let err = server_res.expect_err("aborted hung IPC task must report grace-period error");
    assert!(err.to_string().contains("STOP grace period"), "got {err}");
    assert!(
        stop_res.is_ok(),
        "bounded stop cleanup must succeed: {stop_res:?}"
    );
    assert!(svc.is_shutting_down());
}

/// P1-05 regression: `claude-guard-service --print-build-info` runs standalone without daemon
/// asset flags and prints valid machine-readable build & trust-root JSON.
#[test]
fn p1_05_cli_binary_print_build_info_emits_valid_json() {
    let bin = env!("CARGO_BIN_EXE_claude-guard-service");
    let out = std::process::Command::new(bin)
        .arg("--print-build-info")
        .output()
        .expect("spawn claude-guard-service --print-build-info");
    assert!(
        out.status.success(),
        "--print-build-info exited with {}: stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    assert_eq!(
        parsed["release_trust_root"].as_bool(),
        Some(cfg!(feature = "release-trust-root"))
    );
    assert_eq!(
        parsed["trust_root_mode"].as_str(),
        Some(if cfg!(feature = "release-trust-root") {
            "release"
        } else {
            "dev"
        })
    );
    assert_eq!(parsed["pubkey_sha256"].as_str().map(|s| s.len()), Some(64));
    assert!(!parsed["builtin_pubkey_b64"].as_str().unwrap().is_empty());
}

/// R2-P2-02 (1): In `release-trust-root` builds, `ServiceConfig::validate()` MUST reject any
/// foreign Ed25519 `VerifyingKey` that does not match the compile-time trust root, while
/// accepting the embedded compile-time key without relaxing any gate.
#[cfg(all(unix, feature = "release-trust-root"))]
#[test]
fn r2_p2_02_release_service_config_validate_rejects_foreign_verifying_key() {
    use guard_service::default_builtin_verifying_key;

    let dir = TempDir::new().unwrap();
    let (_, foreign_vk) = generate_keypair().unwrap();
    let foreign_cfg =
        build_test_service_config(&dir, foreign_vk, vec![std::env::current_exe().unwrap()]);
    let err = foreign_cfg
        .validate()
        .expect_err("release build MUST reject non-embedded VerifyingKey");
    assert!(
        err.to_string().contains("compiled-in trust root"),
        "unexpected validation error: {err}"
    );

    let builtin_vk = default_builtin_verifying_key().unwrap();
    let builtin_cfg =
        build_test_service_config(&dir, builtin_vk, vec![std::env::current_exe().unwrap()]);
    assert!(
        builtin_cfg.validate().is_ok(),
        "release build must accept compiled-in VerifyingKey"
    );
}

/// R2-P2-02 (2): In `release-trust-root` builds, the binary CLI MUST fail closed on
/// `--verifying-key-b64`, `--verifying-key-file`, and `CLAUDE_GUARD_ADMIN_PUBKEY_B64`.
#[cfg(all(unix, feature = "release-trust-root"))]
#[test]
fn r2_p2_02_release_cli_and_env_pubkey_overrides_fail_closed() {
    use guard_service::default_builtin_verifying_key;

    let bin = env!("CARGO_BIN_EXE_claude-guard-service");
    let dir = TempDir::new().unwrap();
    let builtin_vk = default_builtin_verifying_key().unwrap();
    let cfg = build_test_service_config(&dir, builtin_vk, vec![std::env::current_exe().unwrap()]);

    let (_, foreign_vk) = generate_keypair().unwrap();
    let foreign_b64 = BASE64.encode(foreign_vk.to_bytes());
    let key_file = dir.path().join("foreign.pub");
    fs::write(&key_file, &foreign_b64).unwrap();

    let common_args = [
        "--endpoint",
        &cfg.ipc.endpoint,
        "--mihomo-bin",
        cfg.mihomo_bin.to_str().unwrap(),
        "--mihomo-sha256",
        &cfg.integrity.mihomo_sha256,
        "--data-dir",
        cfg.data_dir.to_str().unwrap(),
        "--geoip-sha256",
        &cfg.integrity.geoip_metadb_sha256,
        "--geosite-sha256",
        cfg.integrity.geosite_dat_sha256.as_deref().unwrap(),
        "--runtime-yaml",
        cfg.runtime_yaml_path.to_str().unwrap(),
        "--teamkey-path",
        cfg.teamkey_path.to_str().unwrap(),
    ];

    let out_b64 = std::process::Command::new(bin)
        .args(common_args)
        .args(["--verifying-key-b64", &foreign_b64])
        .output()
        .unwrap();
    assert!(!out_b64.status.success());

    let out_file = std::process::Command::new(bin)
        .args(common_args)
        .args(["--verifying-key-file", key_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_file.status.success());

    let out_env = std::process::Command::new(bin)
        .args(common_args)
        .env("CLAUDE_GUARD_ADMIN_PUBKEY_B64", &foreign_b64)
        .output()
        .unwrap();
    assert!(!out_env.status.success());
}

/// R2-P2-02 (3): In `release-trust-root` builds, `--print-build-info` MUST report
/// `trust_root_mode = "release"` and a `pubkey_sha256` matching the compiled-in trust root.
#[cfg(feature = "release-trust-root")]
#[test]
fn r2_p2_02_release_print_build_info_reports_release_mode_and_compiled_pubkey_hash() {
    use guard_service::default_builtin_verifying_key;
    use sha2::{Digest, Sha256};

    let bin = env!("CARGO_BIN_EXE_claude-guard-service");
    let out = std::process::Command::new(bin)
        .arg("--print-build-info")
        .output()
        .expect("spawn --print-build-info");
    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["trust_root_mode"].as_str(), Some("release"));
    assert_eq!(parsed["release_trust_root"].as_bool(), Some(true));
    assert_eq!(parsed["is_placeholder_pubkey"].as_bool(), Some(false));

    let expected_sha = hex::encode(Sha256::digest(
        default_builtin_verifying_key().unwrap().as_bytes(),
    ));
    assert_eq!(
        parsed["pubkey_sha256"].as_str(),
        Some(expected_sha.as_str())
    );
}

#[cfg(all(unix, not(feature = "release-trust-root")))]
mod probe_retry_logging;
