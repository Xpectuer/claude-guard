"""Run native probes. Publish test names and source locations without runtime payloads."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from io import StringIO

# runas can start with a fresh process environment. Restore only build inputs
# for the restricted child. The parent writes no credentials into this file.
if len(sys.argv) == 4 and sys.argv[2] == "--standard-child":
    env_path = Path(sys.argv[3]).with_name("build-env.json")
    os.environ.update(json.loads(env_path.read_text(encoding="utf-8")))

TEMP = Path(os.environ["RUNNER_TEMP"])
STAGE = TEMP / "cg-pinned-assets"
BINARY = STAGE / ("mihomo.exe" if os.name == "nt" else "mihomo")
FIXTURE = TEMP / "cg-build-inputs.json"
KEY = "CLAUDE_GUARD_ADMIN_PUBKEY_B64"
DIGEST = "CLAUDE_GUARD_SERVICE_SHA256"
SVC = ["-p", "guard-service", "--features", "release-trust-root"]
UI = ["-p", "claude-guard-ui", "--features", "release-service-identity"]
EXCLUDED_TESTS = (
    "ipc_client::tests::t7_forged_server_proof_rejected_without_sending_auth_or_rpc",
    "ipc_client::tests::t7_unix_rogue_same_user_server_holding_valid_token_rejected_with_zero_frames",
    "ipc_client::tests::t7_windows_rogue_same_user_pipe_holding_valid_token_rejected_with_zero_frames",
)
SKIP = ["--exact"]
for excluded in EXCLUDED_TESTS:
    SKIP.extend(["--skip", excluded])
REQUIRED_UI = (
    "ipc_client::tests::t7_in_memory_untrusted_peer_verifier_rejects_with_zero_bytes_written",
    "ipc_client::tests::service_status_ipc_legacy_payload_cannot_claim_network_blocking",
    "tray::tests::exit_plan_reports_unconfirmed_killswitch_blocking",
    "tests::t7_in_memory_rejected_peer_transmits_zero_bytes_and_preserves_non_ready_ui_state",
    "tests::claude_scan_recovery_across_ready_blocks_live_instances_until_exit",
    "tests::claude_scan_recovery_across_ready_clears_uncertainty_on_empty",
    "tests::stopped_exit_warns_on_cli_scan_error_and_closes_managed_apps_without_stopping",
    "tests::exit_rejects_cli_scan_errors_with_any_tunnel_risk_and_confirmed_cli_when_stopped",
    "tray::tests::can_exit_without_tunnel_risk_matches_every_status_flag_combination",
    "tests::stopped_exit_blocks_confirmed_cli_with_scan_error_in_either_order",
    "tests::degraded_exit_rechecks_status_after_app_cleanup_and_preserves_window_on_drift",
)
# Require named libtest passes from the normal workspace run. A cfg change,
# ignored test or empty test binary cannot satisfy a platform's contract.
REQUIRED_REGRESSIONS = (
    "probe::tests::probe_errors_classify_http_body_dns_tls_connect_and_timeout_without_secrets",
    "tests::killswitch_alert_copy_reports_network_blocking_separately_from_the_launch_lock",
    "tests::service_status_network_blocking_defaults_to_false_for_older_payloads",
    "fs_trust::tests::service_storage_paths_keep_token_and_teamkey_outside_data",
    "os_proc::tests::macos_proc_errno_skips_esrch_rechecks_enoent_and_rejects_eperm_eacces_and_unknown",
    "os_proc::tests::macos_buffer_growth_and_proc_listpids_zero_or_missing_self_fail_closed",
    "os_proc::tests::macos_procargs2_exec_path_parser_uses_kernel_field_before_argv",
    "os_proc::tests::macos_truncated_proc_name_enoent_requires_matching_noncandidate_exec_path",
    "os_proc::tests::macos_truncated_candidate_prefix_cannot_be_excluded_by_launch_suffix",
    "os_proc::tests::post_signal_exit_status_recognizes_zombie_gone_after_sigkill_and_blocks_persistent_alive",
    "ipc::tests::invalid_challenge_proof_writes_only_hello",
    "tests::item80_compiler_owns_routes_exceptions_and_physical_binding",
    "mihomo::tests::item80_whitelisted_stdout_events_drop_secrets_and_bound_input",
    "tun_routes::tests::item80_darwin_eight_routes_cover_full_routable_ipv4_and_each_missing_prefix_fails",
    "tun_routes::tests::item80_tailscale_and_pinned_excluded_prefixes_coexist_without_vpn_uplink",
    "tun_routes::tests::item80_missing_small_public_prefix_and_ipv6_half_fail_closed",
    "tun_routes::tests::item80_baseline_bad_flags_and_gateway_cannot_attest_routes",
    "service::tests::item80_convergence_waits_for_delayed_routes_and_reports_exact_timeout",
    "service::tests::item80_convergence_interrupts_pending_snapshot_on_exit_or_stop",
    "env_inspect::tests::item80_r2_windows_effective_metrics_and_longest_prefix",
    "env_inspect::tests::item80_r2_linux_routes_apply_lpm_metrics_and_reject_unmodeled_policy",
    "tun_routes::tests::item80_r2_darwin_lpm_same_length_and_verified_local_lan",
    "service::tests::item80_r2_bounded_logger_counts_drops_while_sink_is_blocked",
    "tun_routes::tests::item80_r3_darwin_global_terminal_routes_win_lpm",
    "tun_routes::tests::item80_r3_stdout_snapshot_limits_lists_and_filters_free_form_fields",
    "env_inspect::tests::item80_r3_linux_local_table_accepts_only_typed_system_exemptions",
    "service::tests::item80_r3_logger_distinguishes_stderr_write_errors_from_enqueue_drops",
    "env_inspect::tests::item80_r4_linux_local_routes_require_same_snapshot_device_and_address",
    "ipc::tests::r3_09_client_rejects_unauthenticated_success_rpc_oversized_challenge_and_timeout",
    "flclash::tests::classifier_retains_unnamed_background_by_endpoints_management_connections_and_identity",
    "flclash::tests::classifier_excludes_normal_unrelated_processes_and_guard_rpc_client",
)
REQUIRED_UNIT = (
    "flclash::tests::classifier_retains_unnamed_background_by_endpoints_management_connections_and_identity",
    "flclash::tests::classifier_excludes_normal_unrelated_processes_and_guard_rpc_client",
)
if os.name == "posix":
    REQUIRED_REGRESSIONS += (
        "probe_retry_logging::initial_liveness_fault_confirms_managed_app_exit_before_stopping_forwarder",
        "probe_retry_logging::initial_liveness_fault_preserves_forwarder_and_attempts_reject_when_apps_unconfirmed",
        "probe_retry_logging::initial_liveness_fault_blocked_terminator_keeps_status_and_crash_watcher_live",
        "probe_retry_logging::initial_probe_transient_child_poll_error_keeps_round_and_hands_off_patrol",
        "probe_retry_logging::initial_probe_persistent_child_poll_error_stops_owned_forwarder",
        "probe_retry_logging::initial_probe_owns_stop_after_queued_stop_session_is_revoked",
        "probe_retry_logging::initial_probe_owned_stop_reaps_presignal_exit_and_dispatches_crash_protection_once",
        "probe_retry_logging::initial_retry_keeps_verifying_until_second_round_matches",
        "probe_retry_logging::initial_failed_retry_and_first_mismatch_fail_closed",
        "probe_retry_logging::initial_retry_backoff_is_preempted_by_stop_shutdown_revocation_and_child_exit",
        "probe_retry_logging::runtime_stdout_records_hot_reload_patrol_and_restart_lock_clear",
        "probe_retry_logging::runtime_stdout_saturation_never_blocks_killswitch_crash_fallback_or_stop",
    )
if sys.platform == "darwin":
    REQUIRED_UI += (
        "ipc_client::tests::macos_nonroot_client_verifies_real_root_socket_identity",
        "ipc_client::tests::macos_missing_audited_path_symbol_blocks_writes_and_keeps_ui_red",
        "ipc_client::tests::macos_socket_and_live_uid_mismatches_reject_before_writing",
        "ipc_client::tests::macos_peer_pid_or_version_drift_rejects_before_writing",
        "ipc_client::tests::macos_peer_query_errors_and_truncation_reject_with_diagnostics",
        "claude_launcher::tests::macos_claude_system_app_is_detected_and_requires_restart_before_ready",
        "claude_launcher::tests::macos_claude_user_app_is_detected",
        "claude_launcher::tests::macos_claude_executable_and_electron_helpers_require_the_bundle",
        "claude_launcher::tests::macos_claude_scan_is_empty_with_real_foreign_pid_and_unlinked_non_candidate",
        "claude_launcher::tests::macos_claude_scans_fail_closed_on_live_unlinked_binary_and_skip_gone_or_szomb",
        "tests::macos_claude_scan_failure_keeps_restart_and_surfaces_safe_diagnostics",
        "claude_launcher::tests::macos_cli_scan_skips_live_unlinked_noncandidates_with_16_to_30_byte_names",
        "claude_launcher::tests::macos_cli_scan_blocks_live_unlinked_candidates_case_insensitively",
        "chrome_launcher::tests::macos_chrome_scan_checks_live_truncated_kernel_exec_names_on_enoent",
        "tests::macos_cli_scan_enoent_and_active_cli_control_exit_plan_and_tunnel_stop",
        "tests::macos_stopped_exit_blocks_when_live_cli_and_unreadable_pid_share_scan",
    )
    REQUIRED_REGRESSIONS += (
        "chrome_launcher::tests::macos_chrome_scan_fails_closed_on_live_unlinked_binary_and_skips_gone_or_szomb",
        "os_proc::tests::macos_proc_path_rechecks_live_zombie_and_reaped_child",
        "fs_guard::tests::unix_open_verified_regular_file_supports_0755_and_macos_traverse_only_while_rejecting_writable_or_symlink",
        "fs_trust::tests::service_dir_0755_upgrade_preserves_data_dir_0700_and_validates_macos_var_run",
        "tests::service_storage_dir_validation_rejects_collisions_and_non_product_dirs_before_repair",
        "f2_unix_socket_mode_and_group_permissions_contract",
        "tun_routes::tests::item80_darwin_route_event_wakes_the_observer",
        "item80_r2_competing_routes_reject_normal_and_killswitch_replacement",
        "item80_r2_hot_reload_and_killswitch_reselect_changed_uplink",
        "item80_r2_hot_reload_and_killswitch_fail_closed_with_only_vpn_uplink",
        "item80_r2_blocked_log_sink_does_not_delay_failure_cleanup",
        "item80_r3_uplink_change_revokes_proofs_when_pre_put_validation_fails",
        "item80_r3_competing_routes_after_put_reject_hot_reload_and_inplace_killswitch",
        "item80_r3_hot_reload_ready_waits_for_fresh_route_and_exit_proofs",
        "item80_r3_stdout_lifecycle_records_success_and_redacted_failure",
        "item80_r4_revoked_rebind_before_put_protects_same_child_and_ignores_stale_owner",
        "item80_r4_same_uplink_put_hides_proofs_and_revalidates_success_and_rollback",
        "item80_r5_revoked_inflight_put_orders_inplace_reject_or_leaves_protection_unconfirmed",
        "item80_r5_offline_apply_stop_or_shutdown_preserves_published_subscription",
        "service::tests::item80_r5_offline_publication_rejects_cancelled_stage_and_preserves_memory",
        "item80_start_retries_reports_missing_cidr_and_interrupts_on_stop_or_child_exit",
        "flclash::tests::macos_production_enumeration_classifies_unrelated_unnamed_background_and_native_mihomo",
        "service::tests::flclash_native_mihomo_restarts_via_authenticated_rpc_and_production_enumeration",
        "flclash_owned_child_restarts_without_excluding_a_second_background_core",
    )
    REQUIRED_UNIT += (
        "flclash::tests::macos_production_enumeration_classifies_unrelated_unnamed_background_and_native_mihomo",
        "service::tests::flclash_native_mihomo_restarts_via_authenticated_rpc_and_production_enumeration",
    )
if os.name == "nt":
    REQUIRED_UI += (
        "chrome_launcher::tests::prelaunch_always_resets_tampered_doh_and_proxy_and_builds_required_args",
        "user_storage::tests::roundtrip_save_load_clear_and_rejects_oversized_or_teamkey",
        "user_storage::tests::load_rejects_invalid_utf8_and_oversized_on_disk",
        "fs_guard::tests::windows_write_atomic_enforces_strict_leaf_name_and_handles_existing_target",
        "win_proxy::tests::native_windows_hkcu_read_returns_known_state",
    )
CASE7 = "tests::case7_validation_atomic_write_permissions_redaction_drain_and_real_mihomo_t"
JOB_OBJECT = "mihomo::tests::windows_job_object_kill_on_close_terminates_child_within_3s"


def run(argv, env=None, *, separate_stderr=False):
    stderr = subprocess.PIPE if separate_stderr else subprocess.STDOUT
    result = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=stderr)
    output = result.stdout + (b"\n" + result.stderr if result.stderr else b"")
    log = output.decode("utf-8", errors="replace").replace("\r\n", "\n")
    return result.returncode, log


def tests(label, options, filters=(), env=None, expected=()):
    argv = ["cargo", "test", *options, "--", "--test-threads=1", *filters]
    print("Running", " ".join(argv), flush=True)
    # The service writes TUN failure evidence directly to stderr. Keep it
    # separate while capturing so it cannot split libtest's named stdout marker.
    code, log = run(argv, env, separate_stderr=True)
    # Arbitrary panic values may contain a user SID, proxy setting, or RPC data.
    # Keep libtest outcomes, compiler diagnostics and panic source locations.
    for line in log.splitlines():
        if (re.fullmatch(r"test [\w:]+ \.\.\. (?:ok|FAILED|ignored)", line)
                or line.startswith(("test result:", "running ", "   Doc-tests ", "error[E"))
                or re.match(r"^\s*Running (?:unittests|tests[/\\])", line)):
            print(line)
        elif match := re.search(r"panicked at (?:.*[/\\])?([\w.-]+\.rs:\d+:\d+)", line):
            print("panic location:", match[1])
        elif match := re.search(
            r"probe error class: (timeout|dns|tls|connect|http_status|redirect_blocked|"
            r"body_too_large|invalid_ipv4_body|stream_read_error|request_error)\b", line,
        ):
            print("expected probe error class:", match[1])
        elif match := re.search(r"(?:os error |code: )(-?\d+)", line):
            print("system error code:", match[1])
        elif match := re.search(r"\b(ProfileBoundary|SecurityBoundary|InvalidUtf8|PayloadTooLarge)\b", line):
            print("product error class:", match[1])
            for marker in ("diverged from verified target", "GetFinalPathNameByHandleW failed",
                           "GetFileInformationByHandle failed", "reparse point", "must be absolute"):
                if marker in line:
                    print("product diagnostic:", marker)
        elif line.startswith("error: could not compile"):
            print(line.split(" due to ")[0])
    count = len(re.findall(r"^test [\w:]+ \.\.\. ok$", log, re.M))
    print(f"{label} cargo_exit={code} named_passed={count}")
    lines = set(log.splitlines())
    for name in expected:
        if f"test {name} ... ok" not in lines:
            print(f"missing named pass: {name}")
            return code or 1
    return code


def make_inputs():
    js = """const c = require('node:crypto');
const { publicKey } = c.generateKeyPairSync('ed25519');
const x = publicKey.export({format:'jwk'}).x;
process.stdout.write(Buffer.from(x,'base64url').toString('base64'));"""
    public = subprocess.check_output(["node", "-e", js], text=True)
    digest = hashlib.sha256(os.urandom(32)).hexdigest()
    FIXTURE.write_text(json.dumps({KEY: public, DIGEST: digest}))
    return 0


def release_env():
    return {**os.environ, **json.loads(FIXTURE.read_text())}


def negative():
    source = Path("crates/guard-service/src/trust_root_validation.rs").read_text()
    placeholder = re.search(r'DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64: &str =\s*"([^"]+)"', source)[1]
    service_gate = "guard-service `release-trust-root` compile-time gate failed: "
    cases = [
        (SVC, KEY, None, service_gate + "CLAUDE_GUARD_ADMIN_PUBKEY_B64 must be set"),
        (SVC, KEY, placeholder, service_gate + "DEFAULT_PLACEHOLDER_ADMIN_PUBKEY_B64 is strictly forbidden"),
        (UI, DIGEST, None, "feature `release-service-identity` requires CLAUDE_GUARD_SERVICE_SHA256 to be set"),
        (UI, DIGEST, "0" * 64, "invalid CLAUDE_GUARD_SERVICE_SHA256: CLAUDE_GUARD_SERVICE_SHA256 cannot be all zeros"),
    ]
    ok = True
    for args, key, value, signature in cases:
        env = os.environ.copy()
        env.pop(key, None)
        if value is not None:
            env[key] = value
        code, log = run(["cargo", "check", "--all-targets", "--locked", *args], env)
        matched = signature in log
        print(f"{args[-1]} input={'missing' if value is None else 'forbidden'} cargo_exit={code} gate_matched={matched}", flush=True)
        ok = ok and code != 0 and matched
    return 0 if ok else 1


def config_test():
    # An extra, direct syntax check provides the positive kernel log that case7 captures internally.
    with tempfile.TemporaryDirectory(dir=TEMP) as scratch:
        data = Path(scratch)
        for name in ("geoip.metadb", "geosite.dat"):
            shutil.copyfile(STAGE / name, data / name)
        cfg = data / "smoke.yaml"
        cfg.write_text(
            "mode: rule\nipv6: true\ninterface-name: en7\n"
            "tun:\n  enable: true\n  stack: mixed\n  auto-route: true\n"
            "  auto-detect-interface: false\n  strict-route: true\n"
            "  inet4-route-address: [0.0.0.0/1, 128.0.0.0/1]\n"
            "  inet6-address: ['fdfe:dcba:9876::1/126']\n"
            "  inet6-route-address: ['::/1', '8000::/1']\n"
            "  route-exclude-address: [100.64.0.0/10, 100.100.100.100/32, 'fd7a:115c:a1e0::/48']\n"
            "rules:\n  - GEOIP,CN,DIRECT\n  - GEOSITE,cn,DIRECT\n  - MATCH,DIRECT\n",
            encoding="utf-8",
        )
        code, log = run([str(BINARY), "-t", "-d", str(data), "-f", str(cfg)])
        success = re.search(r"test is successful", log, re.I)
        offline = "start download" not in log.lower()
        print(f"mihomo -t exit={code} positive_marker={success[0] if success else 'absent'} offline={offline}")
        return 0 if code == 0 and success and offline else 1


def standard_user_probe(action):
    """The hosted Windows account can have an administrative token by default."""
    import ctypes

    if not ctypes.windll.shell32.IsUserAnAdmin():
        print(f"probe={action} administrative_token=False", flush=True)
        return main(action)
    # Use the built-in Normal User trust level. runas returns after launching
    # the child, so wait for its own exit record before publishing the outcome.
    with tempfile.TemporaryDirectory(dir=TEMP) as scratch:
        result = Path(scratch) / "result.json"
        env_keys = ("RUNNER_TEMP", "PATH", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
                    "CARGO_BUILD_TARGET", "CARGO_TERM_COLOR", "CARGO_INCREMENTAL",
                    "CARGO_PROFILE_TEST_DEBUG", "CARGO_PROFILE_DEV_DEBUG")
        result.with_name("build-env.json").write_text(
            json.dumps({k: os.environ[k] for k in env_keys if k in os.environ}), encoding="utf-8"
        )
        command = subprocess.list2cmdline(
            [sys.executable, str(Path(__file__).resolve()), action, "--standard-child", str(result)]
        )
        launched = subprocess.run(
            ["runas.exe", "/trustlevel:0x20000", command],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=45,
        )
        print(f"Normal User launch exit={launched.returncode}", flush=True)
        if launched.returncode:
            return launched.returncode
        deadline = time.monotonic() + 240
        while not result.exists() and time.monotonic() < deadline:
            time.sleep(0.5)
        if not result.exists():
            print("Normal User child supplied no completion record")
            return 1
        code, log = json.loads(result.read_text(encoding="utf-8"))
        print(log, end="")
        return code


def standard_child(action, result):
    import ctypes

    log = StringIO()
    with redirect_stdout(log):
        if ctypes.windll.shell32.IsUserAnAdmin():
            print("Administrative token still active; probe skipped")
            code = 1
        else:
            print(f"probe={action} administrative_token=False")
            try:
                os.chdir(Path(__file__).resolve().parents[2])
                code = main(action)
            except Exception as exc:
                print("Standard-user probe failed:", type(exc).__name__)
                code = 1
    pending = result.with_suffix(".pending")
    pending.write_text(json.dumps([code, log.getvalue()]), encoding="utf-8")
    pending.replace(result)
    return code


def main(action):
    if action == "inputs":
        return make_inputs()
    if action == "negative":
        return negative()
    if action == "unit":
        return tests(action, ["--workspace", "--lib", "--bins", "--locked"], SKIP, expected=REQUIRED_UNIT)
    if action == "workspace":
        return tests(action, ["--no-fail-fast", "--workspace", "--all-targets", "--locked"], SKIP,
                     expected=REQUIRED_UI + REQUIRED_REGRESSIONS)
    if action == "guard-windows":
        return tests(action, ["--no-fail-fast", "-p", "guard-service", "--all-targets", "--locked"],
                     expected=("p1_1_windows_named_pipe_ipc_smoke_mutual_handshake_and_rpcs",))
    if action == "job-object":
        return tests(action, ["-p", "guard-service", "--lib", "--locked", JOB_OBJECT], ["--exact"],
                     expected=(JOB_OBJECT,))
    if action == "doc":
        return tests(action, ["--workspace", "--doc", "--locked"])
    if action == "case7":
        env = {**os.environ, "CLAUDE_GUARD_REQUIRE_REAL_MIHOMO": "1", "MIHOMO_BIN": str(BINARY),
               "CLAUDE_GUARD_TEST_GEO_DIR": str(STAGE)}
        return tests(action, ["-p", "config-compiler", "--lib", "--locked", CASE7], ["--exact"], env, (CASE7,))
    if action == "kernel-log":
        return config_test()
    env = release_env()
    if action in ("service-positive", "ui-positive"):
        args, filters = (SVC, []) if action == "service-positive" else (UI, SKIP)
        return tests(action, ["--no-fail-fast", "--all-targets", "--locked", *args], filters, env,
                     REQUIRED_UI if action == "ui-positive" else ())
    if action == "dual":
        return subprocess.call(["cargo", "check", "--workspace", "--all-targets", "--locked", "--features",
                                "guard-service/release-trust-root,claude-guard-ui/release-service-identity"], env=env)
    if action == "package-binaries":
        # Bind the packaged UI to the actual service built on this runner.
        code = subprocess.call(["cargo", "build", "--locked", *SVC, "--bin", "claude-guard-service"], env=env)
        if code:
            return code
        service = Path("target") / env["CARGO_BUILD_TARGET"] / "debug/claude-guard-service.exe"
        env[DIGEST] = hashlib.sha256(service.read_bytes()).hexdigest()
        return subprocess.call(["cargo", "build", "--locked", *UI, "--bin", "claude-guard-ui"], env=env)
    raise ValueError("unknown native gate")


if __name__ == "__main__":
    action = sys.argv[1]
    if os.name == "nt" and action in ("kernel-log", "case7", "job-object"):
        if len(sys.argv) == 4 and sys.argv[2] == "--standard-child":
            sys.exit(standard_child(action, Path(sys.argv[3])))
        status = standard_user_probe(action)
    else:
        status = main(action)
    print(f"gate={sys.argv[1]} exit={status}", flush=True)
    sys.exit(status)
