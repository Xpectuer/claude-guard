use super::*;
use guard_service::peer_auth::RpcSessionContext;
use serde_json::Value;
use tokio::sync::mpsc;

struct InitialProbeScript {
    second: ProbeRoundOutcome,
    first: ProbeRoundOutcome,
    calls: AtomicUsize,
    first_probe_gate: std::sync::OnceLock<tokio::sync::Notify>,
}

impl ExitProbeRunner for InitialProbeScript {
    fn run_round<'a>(
        &'a self,
        _: &'a [String],
        _: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        Box::pin(async {
            match self.calls.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    if let Some(gate) = self.first_probe_gate.get() {
                        gate.notified().await;
                    }
                    self.first.clone()
                }
                1 => self.second.clone(),
                _ => panic!("initial probe executed more than two rounds"),
            }
        })
    }
}

fn outcome(observed_ip: Option<Ipv4Addr>) -> ProbeRoundOutcome {
    let expected_ip = Ipv4Addr::new(198, 51, 100, 95);
    let url = "https://user:private-value@probe.example.test/private-path?token=private-value";
    let host = "probe.example.test".into();
    let failures = vec![ProbeAttempt::new(
        url,
        Err(ProbeError::Dns),
        Duration::from_millis(3),
    )];
    let Some(observed_ip) = observed_ip else {
        return ProbeRoundOutcome::AllFailed { attempts: failures };
    };
    let attempts = vec![ProbeAttempt::new(
        url,
        Ok(observed_ip),
        Duration::from_millis(5),
    )];
    if observed_ip == expected_ip {
        ProbeRoundOutcome::Matched {
            observed_ip,
            host,
            attempts,
        }
    } else {
        ProbeRoundOutcome::IpMismatch {
            observed_ip,
            expected_ip,
            host,
            attempts,
        }
    }
}

async fn fixture(
    dir: &TempDir,
    retry_delay: Duration,
    first: ProbeRoundOutcome,
    second: ProbeRoundOutcome,
) -> (
    GuardService,
    Arc<InitialProbeScript>,
    Arc<MockProcessTerminator>,
) {
    let terminator = Arc::new(MockProcessTerminator::new());
    let (service, runner) =
        fixture_with_terminator(dir, retry_delay, first, second, terminator.clone()).await;
    (service, runner, terminator)
}

async fn fixture_with_terminator(
    dir: &TempDir,
    retry_delay: Duration,
    first: ProbeRoundOutcome,
    second: ProbeRoundOutcome,
    terminator: Arc<dyn guard_service::ManagedProcessTerminator>,
) -> (GuardService, Arc<InitialProbeScript>) {
    let (sk, vk) = generate_keypair().unwrap();
    let sealed = seal_teamkey_to_json_with_policy(
        &sample_teamkey(),
        &sk,
        ValidationPolicy::allow_documentation(),
    )
    .unwrap();
    let mut config = build_test_service_config(dir, vk, vec![std::env::current_exe().unwrap()]);
    config.probe.initial_retry_delay = retry_delay;
    let runner = Arc::new(InitialProbeScript {
        first,
        second,
        calls: AtomicUsize::new(0),
        first_probe_gate: std::sync::OnceLock::new(),
    });
    let service = GuardService::with_hooks_and_terminator(
        config,
        runner.clone(),
        Arc::new(MockEnvOps::clean()),
        terminator,
    )
    .unwrap();
    service
        .teamkey_import(TeamKeyImportParams {
            raw_bytes_b64: BASE64.encode(sealed.as_bytes()),
        })
        .await
        .unwrap();
    (service, runner)
}

pub(super) fn capture_stdout(
    service: GuardService,
) -> (Arc<GuardService>, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let service = service.with_tun_lifecycle_sink(move |line| {
        let _ = tx.send(line.to_owned());
        Ok(())
    });
    (Arc::new(service), rx)
}

pub(super) async fn next_event(
    receiver: &mut mpsc::UnboundedReceiver<String>,
    event: &str,
) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let line = receiver.recv().await.unwrap();
            assert!(line.len() < 16 * 1024 && !line.contains('\n'));
            for secret in [
                "private-value",
                "private-path",
                "synthetic-private-value",
                "runtime.yaml",
            ] {
                assert!(!line.contains(secret), "{line}");
            }
            let value: Value = serde_json::from_str(&line).unwrap();
            if value["event"] == event {
                return value;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {event} event"))
}

fn start_params() -> TunnelStartParams {
    TunnelStartParams {
        personal_yaml_opt: None,
    }
}

async fn start_with_pending_probe(
    service: &Arc<GuardService>,
    runner: &InitialProbeScript,
) -> (tokio::task::JoinHandle<TunnelStartResult>, u32) {
    runner
        .first_probe_gate
        .set(tokio::sync::Notify::new())
        .unwrap();
    let start = tokio::spawn({
        let service = service.clone();
        async move { service.tunnel_start(start_params()).await.unwrap() }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while runner.calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let status = service.service_status().await;
    assert_eq!(status.state, ServiceState::Verifying);
    assert_eq!(status.exit_probe_generation, 0);
    (start, status.mihomo_pid.unwrap())
}

fn assert_child_reaped(service: &GuardService, pid: u32) {
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    assert!(!service.config().data_dir.join("mihomo.state.json").exists());
}

#[tokio::test]
async fn initial_probe_transient_child_poll_error_keeps_round_and_hands_off_patrol() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (service, runner, terminator) =
        fixture(&dir, Duration::ZERO, outcome(Some(expected)), outcome(None)).await;
    let (injected, poll_error_seen) = tokio::sync::oneshot::channel();
    let injected = StdMutex::new(Some(injected));
    let poll_runner = runner.clone();
    let service = service.with_initial_probe_poll_check(move || {
        if poll_runner.calls.load(Ordering::SeqCst) == 1 {
            if let Some(injected) = injected.lock().unwrap().take() {
                let _ = injected.send(());
                return Err(ServiceError::MihomoOperation(
                    "transient synthetic child poll error".into(),
                ));
            }
        }
        Ok(())
    });
    let (service, mut events) = capture_stdout(service);
    let (start, pid) = start_with_pending_probe(&service, &runner).await;
    tokio::time::timeout(Duration::from_secs(2), poll_error_seen)
        .await
        .unwrap()
        .unwrap();
    assert!(!start.is_finished());
    runner.first_probe_gate.get().unwrap().notify_one();

    let finished = tokio::time::timeout(Duration::from_secs(2), start)
        .await
        .unwrap()
        .unwrap();
    assert!(finished.ok && finished.state == ServiceState::Ready);
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    let status = service.service_status().await;
    assert_eq!(status.mihomo_pid, Some(pid));
    assert!(status.exit_probe_generation > 0);
    assert_eq!(
        next_event(&mut events, "exit_probe").await["detail"]["decision"],
        "healthy"
    );

    // Let the patrol detect the exit on its own. A service.status call could reap it instead.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let fallback = next_event(&mut events, "killswitch_engaged").await;
    assert_eq!(fallback["detail"]["trigger_kind"], "mihomo_crashed");
    assert_eq!(fallback["detail"]["old_pid"], pid);
    assert_eq!(terminator.call_count(), 1);
    assert_child_reaped(&service, pid);
}

fn with_persistent_initial_poll_error(
    service: GuardService,
) -> (GuardService, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let arm = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicUsize::new(0));
    let service = service.with_initial_probe_poll_check({
        let arm = arm.clone();
        let errors = errors.clone();
        move || {
            if arm.load(Ordering::SeqCst) {
                errors.fetch_add(1, Ordering::SeqCst);
                return Err(ServiceError::MihomoOperation(
                    "persistent synthetic child poll error".into(),
                ));
            }
            Ok(())
        }
    });
    (service, arm, errors)
}

#[tokio::test]
async fn initial_probe_persistent_child_poll_error_stops_owned_forwarder() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (service, runner, terminator) =
        fixture(&dir, Duration::ZERO, outcome(Some(expected)), outcome(None)).await;
    let (service, arm, errors) = with_persistent_initial_poll_error(service);
    let (service, mut events) = capture_stdout(service);
    let (start, pid) = start_with_pending_probe(&service, &runner).await;
    arm.store(true, Ordering::SeqCst);
    let result = tokio::time::timeout(Duration::from_secs(2), start)
        .await
        .unwrap()
        .unwrap();
    assert!(errors.load(Ordering::SeqCst) >= 2);
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    assert!(!result.ok && result.state == ServiceState::Alert);
    let stopped = next_event(&mut events, "tunnel_stopped").await;
    assert_eq!(
        stopped["detail"]["reason"],
        "initial_probe_child_unconfirmed"
    );
    assert_eq!(stopped["detail"]["old_pid"], pid);
    assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
    assert_child_reaped(&service, pid);
    let status = service.service_status().await;
    assert!(!status.process_alive && status.mihomo_pid.is_none());
    assert!(status.killswitch_active && !status.killswitch_network_blocking);
    assert_eq!(terminator.call_count(), 1);
}

struct BlockedInitialTermination {
    entered: tokio::sync::Notify,
    release: StdMutex<std::sync::mpsc::Receiver<()>>,
    calls: AtomicUsize,
    watched_pid: AtomicUsize,
    pid_alive_at_confirmation: AtomicBool,
}

impl BlockedInitialTermination {
    fn new() -> (Arc<Self>, std::sync::mpsc::Sender<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        (
            Arc::new(Self {
                entered: tokio::sync::Notify::new(),
                release: StdMutex::new(rx),
                calls: AtomicUsize::new(0),
                watched_pid: AtomicUsize::new(0),
                pid_alive_at_confirmation: AtomicBool::new(false),
            }),
            tx,
        )
    }

    async fn wait_until_entered(&self) {
        tokio::time::timeout(Duration::from_secs(2), self.entered.notified())
            .await
            .expect("initial probe protection must start managed-app termination");
    }
}

impl guard_service::ManagedProcessTerminator for BlockedInitialTermination {
    fn terminate_managed_claude_apps(&self) -> Result<Vec<u32>, ServiceError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.entered.notify_one();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| {
                    ServiceError::Internal("termination fixture gate did not open".into())
                })?;
            let pid = self.watched_pid.load(Ordering::SeqCst) as libc::pid_t;
            self.pid_alive_at_confirmation
                .store(unsafe { libc::kill(pid, 0) } == 0, Ordering::SeqCst);
        }
        Ok(vec![90001])
    }
}

#[tokio::test]
async fn initial_liveness_fault_confirms_managed_app_exit_before_stopping_forwarder() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (terminator, release) = BlockedInitialTermination::new();
    let (service, runner) = fixture_with_terminator(
        &dir,
        Duration::ZERO,
        outcome(Some(expected)),
        outcome(None),
        terminator.clone(),
    )
    .await;
    let (service, arm, _) = with_persistent_initial_poll_error(service);
    let (service, mut events) = capture_stdout(service);
    let (start, pid) = start_with_pending_probe(&service, &runner).await;

    terminator.watched_pid.store(pid as usize, Ordering::SeqCst);
    arm.store(true, Ordering::SeqCst);
    terminator.wait_until_entered().await;
    // Verify the real child still answers controller requests while apps are
    // pending. The terminator also samples its PID just before confirming exit.
    tokio::time::timeout(Duration::from_secs(1), service.proxies_list())
        .await
        .unwrap()
        .unwrap();
    assert!(!start.is_finished());
    release.send(()).unwrap();

    let result = tokio::time::timeout(Duration::from_secs(3), start)
        .await
        .unwrap()
        .unwrap();
    assert!(terminator.pid_alive_at_confirmation.load(Ordering::SeqCst));
    assert!(!result.ok && result.state == ServiceState::Alert);
    let engaged = next_event(&mut events, "killswitch_engaged").await;
    assert_eq!(
        engaged["detail"]["trigger_kind"],
        "initial_probe_child_unconfirmed"
    );
    assert_eq!(engaged["detail"]["managed_apps_terminated"], true);
    let stopped = next_event(&mut events, "tunnel_stopped").await;
    assert_eq!(stopped["detail"]["old_pid"], pid);
    assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
    assert_child_reaped(&service, pid);
    let status = service.service_status().await;
    assert!(
        status.killswitch_active && !status.killswitch_network_blocking && !status.process_alive
    );
}

#[tokio::test]
async fn initial_liveness_fault_preserves_forwarder_and_attempts_reject_when_apps_unconfirmed() {
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    for reject_confirmed in [true, false] {
        let dir = TempDir::new().unwrap();
        let (service, runner) = fixture_with_terminator(
            &dir,
            Duration::ZERO,
            outcome(Some(expected)),
            outcome(None),
            Arc::new(Item80R2FailingTerminator),
        )
        .await;
        let runtime_yaml = service.config().runtime_yaml_path.clone();
        if !reject_confirmed {
            fs::write(
                format!("{}.fail_close_connections", runtime_yaml.display()),
                [],
            )
            .unwrap();
        }
        let (service, arm, _) = with_persistent_initial_poll_error(service);
        let (service, mut events) = capture_stdout(service);
        let (start, pid) = start_with_pending_probe(&service, &runner).await;
        arm.store(true, Ordering::SeqCst);

        let result = tokio::time::timeout(Duration::from_secs(3), start)
            .await
            .unwrap()
            .unwrap();
        assert!(!result.ok && result.state == ServiceState::Alert);
        let engaged = next_event(&mut events, "killswitch_engaged").await;
        assert_eq!(engaged["detail"]["mode"], "inplace_reject");
        assert_eq!(engaged["detail"]["managed_apps_terminated"], false);
        assert_eq!(
            engaged["detail"]["killswitch_network_blocking"],
            reject_confirmed
        );
        assert!(
            !fs::read_to_string(format!("{}.reloads.log", runtime_yaml.display()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fs::read_to_string(format!("{}.connections.log", runtime_yaml.display()))
                .unwrap()
                .trim(),
            "DELETE /connections"
        );
        assert!(fs::read_to_string(&runtime_yaml)
            .unwrap()
            .contains("DOMAIN-SUFFIX,claude.ai,REJECT"));
        let status = service.service_status().await;
        assert_eq!(status.state, ServiceState::Alert);
        assert_eq!(status.mihomo_pid, Some(pid));
        assert!(status.process_alive && status.killswitch_active && !status.stop_unconfirmed);
        assert_eq!(status.tun_interface_confirmed, reject_confirmed);
        assert_eq!(status.killswitch_network_blocking, reject_confirmed);
        assert_eq!(status.exit_probe_generation, 0);
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
        service
            .tunnel_stop(TunnelStopParams { force: true })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn initial_liveness_fault_blocked_terminator_keeps_status_and_crash_watcher_live() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (terminator, release) = BlockedInitialTermination::new();
    let (service, runner) = fixture_with_terminator(
        &dir,
        Duration::ZERO,
        outcome(Some(expected)),
        outcome(None),
        terminator.clone(),
    )
    .await;
    let (service, arm, _) = with_persistent_initial_poll_error(service);
    let (service, mut events) = capture_stdout(service);
    let (start, pid) = start_with_pending_probe(&service, &runner).await;

    terminator.watched_pid.store(pid as usize, Ordering::SeqCst);
    arm.store(true, Ordering::SeqCst);
    terminator.wait_until_entered().await;
    let status = tokio::time::timeout(Duration::from_millis(500), service.service_status())
        .await
        .expect("service.status must not wait on application termination");
    assert_eq!(status.state, ServiceState::Alert);
    assert_eq!(status.mihomo_pid, Some(pid));
    assert!(status.killswitch_active && !status.killswitch_network_blocking);
    assert_eq!(status.exit_probe_generation, 0);

    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    // No status call after SIGKILL: the watcher must actually observe the crash.
    let reaped = next_event(&mut events, "mihomo_exited").await;
    assert_eq!(reaped["pid"], pid);
    assert_eq!(reaped["detail"]["stage"], "reaped");
    let fallback = next_event(&mut events, "killswitch_engaged").await;
    assert_eq!(fallback["detail"]["trigger_kind"], "mihomo_crashed");
    assert_eq!(terminator.calls.load(Ordering::SeqCst), 2);
    assert!(!start.is_finished());
    let recovered = service.service_status().await;
    assert_child_reaped(&service, pid);

    release.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), start)
        .await
        .unwrap()
        .unwrap();
    assert!(!result.ok && result.state == ServiceState::Alert);
    let after_release = service.service_status().await;
    assert_eq!(after_release, recovered);
    assert!(!after_release.process_alive && !after_release.killswitch_network_blocking);
}

#[tokio::test]
async fn initial_probe_owns_stop_after_queued_stop_session_is_revoked() {
    use std::task::Poll;

    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (service, runner, terminator) =
        fixture(&dir, Duration::ZERO, outcome(Some(expected)), outcome(None)).await;
    let (service, mut events) = capture_stdout(service);
    let (start, pid) = start_with_pending_probe(&service, &runner).await;
    let (session_tx, session_rx) = watch::channel(SessionEpochState {
        epoch: 0,
        active_unix_uid: Some(unsafe { libc::geteuid() }),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    let stop_session = RpcSessionContext::new(0, session_rx);
    let request = RpcRequest::with_typed_params(
        RpcId::Number(19),
        methods::TUNNEL_STOP,
        &TunnelStopParams { force: false },
    )
    .unwrap();
    let mut stop =
        std::pin::pin!(service.handle_rpc_request_with_session(request, Some(&stop_session)));
    // Poll exactly once on the current-thread runtime. The stop has signalled
    // cancellation and is waiting for the operation lock still owned by start.
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    session_tx.send_modify(|state| state.epoch = 1);

    let (result, response) = tokio::time::timeout(Duration::from_secs(2), async {
        (start.await.unwrap(), stop.await)
    })
    .await
    .unwrap();
    assert_eq!(
        response.error().unwrap().code,
        error_codes::UNAUTHORIZED_PEER
    );
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    assert!(!result.ok && result.state == ServiceState::Stopped);
    let stopped = next_event(&mut events, "tunnel_stopped").await;
    assert_eq!(stopped["detail"]["reason"], "user_stop");
    assert_eq!(stopped["detail"]["stop_outcome"], "terminated_by_service");
    assert_eq!(terminator.call_count(), 0);
    assert_eq!(stopped["detail"]["old_pid"], pid);
    assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
    assert_child_reaped(&service, pid);
    assert_eq!(service.service_status().await.state, ServiceState::Stopped);
}

#[tokio::test]
async fn initial_probe_owned_stop_reaps_presignal_exit_and_dispatches_crash_protection_once() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (service, runner, terminator) =
        fixture(&dir, Duration::ZERO, outcome(Some(expected)), outcome(None)).await;
    let (entered, mut before_stop) = mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let service = service.with_before_owned_stop({
        let release = release.clone();
        move |pid| {
            let entered = entered.clone();
            let release = release.clone();
            async move {
                // The precheck already returned and the owned stop has not polled
                // or signalled the child yet.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
                entered.send(pid).unwrap();
                release.notified().await;
            }
        }
    });
    let (service, mut events) = capture_stdout(service);
    runner
        .first_probe_gate
        .set(tokio::sync::Notify::new())
        .unwrap();
    let (session_tx, session_rx) = watch::channel(SessionEpochState {
        epoch: 0,
        active_unix_uid: Some(unsafe { libc::geteuid() }),
        active_unix_console_stamp: None,
        active_windows_sid: None,
        active_windows_session_id: None,
        active_windows_auth_id: None,
    });
    let start = tokio::spawn({
        let service = service.clone();
        async move {
            let session = RpcSessionContext::new(0, session_rx);
            let request = RpcRequest::with_typed_params(
                RpcId::Number(23),
                methods::TUNNEL_START,
                &start_params(),
            )
            .unwrap();
            service
                .handle_rpc_request_with_session(request, Some(&session))
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while runner.calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let before = service.service_status().await;
    assert_eq!(before.state, ServiceState::Verifying);
    let pid = before.mihomo_pid.unwrap();
    session_tx.send_modify(|session| session.epoch += 1);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), before_stop.recv())
            .await
            .unwrap(),
        Some(pid),
    );

    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    // Wait for actual exit without consuming the wait status needed by stop.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WNOHANG | libc::WEXITED | libc::WNOWAIT,
                )
            };
            assert_eq!(result, 0);
            if info.si_code == libc::CLD_KILLED {
                assert_eq!(unsafe { info.si_status() }, libc::SIGKILL);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // A concurrent read must leave the wait status for the owned stop.
    let status = service.service_status().await;
    assert!(status.stop_unconfirmed && status.mihomo_pid == Some(pid));
    assert_eq!(terminator.call_count(), 0);
    release.notify_one();

    let response = tokio::time::timeout(Duration::from_secs(2), start)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        response.error().unwrap().code,
        error_codes::UNAUTHORIZED_PEER
    );
    let reaped = next_event(&mut events, "mihomo_exited").await;
    assert_eq!(reaped["pid"], pid);
    assert_eq!(reaped["detail"]["stage"], "reaped");
    assert_eq!(reaped["detail"]["stop_outcome"], "already_exited");
    assert_eq!(reaped["detail"]["signal"], libc::SIGKILL);
    let stopped = next_event(&mut events, "tunnel_stopped").await;
    assert_eq!(stopped["detail"]["reason"], "session_revoked");
    assert_eq!(stopped["detail"]["stop_outcome"], "already_exited");
    let fallback = next_event(&mut events, "mihomo_exited").await;
    assert_eq!(fallback["pid"], pid);
    assert_eq!(
        fallback["detail"]["generation"],
        reaped["detail"]["generation"]
    );
    assert_eq!(fallback["detail"]["stage"], "fallback_completed");
    assert_eq!(fallback["detail"]["managed_apps_terminated"], true);
    let engaged = next_event(&mut events, "killswitch_engaged").await;
    assert_eq!(engaged["detail"]["trigger_kind"], "mihomo_crashed");
    assert_eq!(engaged["detail"]["old_pid"], pid);

    let status = service.service_status().await;
    assert_eq!(status.state, ServiceState::Alert);
    assert!(status.killswitch_active && !status.killswitch_network_blocking);
    assert!(!status.process_alive && !status.stop_unconfirmed && status.mihomo_pid.is_none());
    assert_eq!(status.exit_probe_generation, 0);
    assert_eq!(terminator.call_count(), 1);
    assert_child_reaped(&service, pid);
}

#[tokio::test]
async fn initial_retry_keeps_verifying_until_second_round_matches() {
    let dir = TempDir::new().unwrap();
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let (service, runner, terminator) = fixture(
        &dir,
        Duration::from_millis(600),
        outcome(None),
        outcome(Some(expected)),
    )
    .await;
    let (service, mut events) = capture_stdout(service);
    let start = tokio::spawn({
        let service = service.clone();
        async move { service.tunnel_start(start_params()).await.unwrap() }
    });

    let first = next_event(&mut events, "exit_probe").await;
    assert_eq!(first["detail"]["phase"], "initial_attempt_1");
    assert_eq!(first["detail"]["decision"], "retry");
    assert_eq!(first["detail"]["attempts"][0]["host"], "probe.example.test");
    assert_eq!(first["detail"]["attempts"][0]["error_kind"], "dns");
    assert_eq!(first["detail"]["attempts"][0]["elapsed_ms"], 3);
    assert_eq!(first["detail"]["attempts"][0]["attempt"], 1);
    assert_eq!(
        first["detail"]["attempts"][0]["evidence"]["dns"]["source"],
        "request_error_chain"
    );
    assert_eq!(first["detail"]["route_binding"]["source"], "unknown");
    assert!(first["detail"]["route_binding"]["next_hop"].is_null());
    let status = service.service_status().await;
    assert_eq!(status.state, ServiceState::Verifying);
    assert_eq!(status.exit_probe_generation, 0);
    assert!(!status.killswitch_active);
    let diagnostic = status.initial_probe_diagnostic.as_ref().unwrap();
    assert!(diagnostic.retrying);
    assert_eq!(
        diagnostic.summary,
        "探针域名解析失败，尚未验证出口，正在重试"
    );
    assert_eq!(
        diagnostic.detail,
        "probe.example.test（DNS 解析失败，3 ms）"
    );
    assert!(status
        .last_error
        .unwrap()
        .contains("probe.example.test: dns"));

    assert_eq!(start.await.unwrap().state, ServiceState::Ready);
    let retry = next_event(&mut events, "exit_probe").await;
    assert_eq!(retry["detail"]["phase"], "initial_retry");
    assert_eq!(retry["detail"]["observed_ip"], expected.to_string());
    assert_eq!(retry["detail"]["decision"], "healthy");
    assert_eq!(retry["pid"], first["pid"]);
    assert_eq!(
        retry["detail"]["session_generation"],
        first["detail"]["session_generation"]
    );
    assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(terminator.call_count(), 0);
    let status = service.service_status().await;
    assert_eq!(
        retry["detail"]["session_generation"],
        status.exit_probe_generation
    );
    assert!(status.exit_probe_generation > 0);
    assert!(status.initial_probe_diagnostic.is_none());
    service
        .tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

#[tokio::test]
async fn initial_failed_retry_and_first_mismatch_fail_closed() {
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let wrong_ip = Ipv4Addr::new(192, 0, 2, 74);
    for (first, second, rounds) in [
        (None, None, 2),
        (None, Some(wrong_ip), 2),
        (Some(wrong_ip), Some(expected), 1),
    ] {
        let dir = TempDir::new().unwrap();
        let delay = if rounds == 1 {
            Duration::from_secs(30)
        } else {
            Duration::from_millis(10)
        };
        let (service, runner, terminator) =
            fixture(&dir, delay, outcome(first), outcome(second)).await;
        let (service, mut events) = capture_stdout(service);
        let start =
            tokio::time::timeout(Duration::from_secs(5), service.tunnel_start(start_params()))
                .await
                .expect("mismatch must not wait for the backoff")
                .unwrap();
        assert_eq!(start.state, ServiceState::Alert);
        assert!(!start.ok);
        assert_eq!(runner.calls.load(Ordering::SeqCst), rounds);
        assert_eq!(terminator.call_count(), 1);
        let status = service.service_status().await;
        assert!(status.killswitch_active && status.killswitch_network_blocking);
        assert!(status.process_alive && status.tun_interface_confirmed);
        assert_eq!(status.exit_probe_generation, 0);
        let diagnostic = status.initial_probe_diagnostic.unwrap();
        assert!(!diagnostic.retrying);
        if first.is_none() && second.is_none() {
            assert_eq!(diagnostic.summary, "探针域名解析失败，未能验证出口");
            assert_eq!(
                diagnostic.detail,
                "probe.example.test（DNS 解析失败，3 ms）"
            );
        } else {
            assert_eq!(diagnostic.summary, "探针返回的出口 IP 与预期不符");
            assert_eq!(
                diagnostic.detail,
                "probe.example.test（取得 IPv4 192.0.2.74，5 ms）；预期出口 198.51.100.95"
            );
        }
        let first = next_event(&mut events, "exit_probe").await;
        let decisive = if rounds == 2 {
            assert_eq!(first["detail"]["decision"], "retry");
            let retry = next_event(&mut events, "exit_probe").await;
            assert_eq!(retry["detail"]["phase"], "initial_retry");
            retry
        } else {
            first
        };
        assert_eq!(decisive["detail"]["decision"], "alert");
        let engaged = next_event(&mut events, "killswitch_engaged").await;
        assert_eq!(engaged["detail"]["trigger_kind"], "initial_probe_failed");
        assert_eq!(engaged["detail"]["mode"], "replacement_kernel");
        assert_eq!(engaged["detail"]["new_pid"], status.mihomo_pid.unwrap());
        assert_ne!(engaged["detail"]["old_pid"], engaged["detail"]["new_pid"]);
        assert_eq!(engaged["detail"]["managed_apps_terminated_count"], 2);
        assert_eq!(engaged["detail"]["killswitch_network_blocking"], true);

        service
            .tunnel_stop(TunnelStopParams { force: false })
            .await
            .unwrap();
        assert!(service
            .service_status()
            .await
            .initial_probe_diagnostic
            .is_none());
        let cleared = next_event(&mut events, "killswitch_cleared").await;
        assert_eq!(cleared["detail"]["reason"], "user_stop");
        assert_eq!(
            cleared["detail"]["previous_killswitch_network_blocking"],
            true
        );
        let stopped = next_event(&mut events, "tunnel_stopped").await;
        assert_eq!(stopped["detail"]["reason"], "user_stop");
        assert_eq!(stopped["detail"]["old_pid"], status.mihomo_pid.unwrap());
        assert_eq!(stopped["detail"]["stop_outcome"], "terminated_by_service");
        assert_eq!(stopped["detail"]["stop_unconfirmed"], false);
        assert_eq!(stopped["detail"]["dns_flush_ok"], true);
    }
}

#[tokio::test]
async fn initial_mixed_empty_and_backup_match_follow_the_existing_start_gate() {
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    let mixed = [
        ("dns.example.test", ProbeError::Dns),
        ("connect.example.test", ProbeError::Connect),
        ("tls.example.test", ProbeError::Tls),
        ("http.example.test", ProbeError::HttpStatus(503)),
    ]
    .map(|(host, error)| {
        ProbeAttempt::new(
            &format!("https://{host}/private-path?token=private-value"),
            Err(error),
            Duration::from_millis(7),
        )
    })
    .to_vec();
    let mut backup = mixed.clone();
    backup.push(ProbeAttempt::new(
        "https://backup.example.test",
        Ok(expected),
        Duration::from_millis(9),
    ));
    for (sample, detail) in [
        (ProbeRoundOutcome::AllFailed { attempts: mixed }, Some("dns.example.test（DNS 解析失败，7 ms）；connect.example.test（连接失败，7 ms）；tls.example.test（TLS 握手失败，7 ms）；http.example.test（HTTP 503，7 ms）")),
        (ProbeRoundOutcome::AllFailed { attempts: vec![] }, Some("无探针尝试记录")),
        (ProbeRoundOutcome::Matched {
            observed_ip: expected, host: "backup.example.test".into(), attempts: backup,
        }, None),
    ] {
        let dir = TempDir::new().unwrap();
        let (service, runner, _) = fixture(&dir, Duration::ZERO, sample.clone(), sample).await;
        let (service, mut events) = capture_stdout(service);
        let start = service.tunnel_start(start_params()).await.unwrap();
        let status = service.service_status().await;
        let first = next_event(&mut events, "exit_probe").await;
        if let Some(detail) = detail {
            assert!(!start.ok);
            assert_eq!(status.state, ServiceState::Alert);
            assert_eq!(status.exit_probe_generation, 0);
            assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
            let diagnostic = status.initial_probe_diagnostic.unwrap();
            assert_eq!(diagnostic.summary, "出口验证未完成");
            assert_eq!(diagnostic.detail, detail);
        } else {
            assert!(start.ok);
            assert_eq!(status.state, ServiceState::Ready);
            assert!(status.initial_probe_diagnostic.is_none());
            assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
            assert_eq!(first["detail"]["attempts"][4]["attempt"], 5);
            assert_eq!(first["detail"]["attempts"][4]["outcome"], "matched");
            assert_eq!(first["detail"]["decision"], "healthy");
        }
        service.tunnel_stop(TunnelStopParams { force: false }).await.unwrap();
    }
}

#[tokio::test]
async fn initial_probe_reason_persists_across_killswitch_handover() {
    let dir = TempDir::new().unwrap();
    let (terminator, release) = BlockedInitialTermination::new();
    let (service, _) = fixture_with_terminator(
        &dir,
        Duration::ZERO,
        outcome(None),
        outcome(None),
        terminator.clone(),
    )
    .await;
    let service = Arc::new(service);
    let start = tokio::spawn({
        let service = service.clone();
        async move { service.tunnel_start(start_params()).await.unwrap() }
    });
    terminator.wait_until_entered().await;
    let before = service.service_status().await;
    assert_eq!(before.state, ServiceState::Alert);
    assert!(before.killswitch_active && !before.killswitch_network_blocking);
    let diagnostic = before.initial_probe_diagnostic.unwrap();
    assert_eq!(diagnostic.summary, "探针域名解析失败，未能验证出口");
    release.send(()).unwrap();
    assert!(!start.await.unwrap().ok);
    let after = service.service_status().await;
    assert!(after.killswitch_network_blocking);
    assert_ne!(before.last_error, after.last_error);
    assert_eq!(after.initial_probe_diagnostic, Some(diagnostic));
    service
        .tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

#[tokio::test]
async fn initial_status_bounds_attempt_details_without_ignoring_late_non_dns_failure() {
    let dir = TempDir::new().unwrap();
    let label = "a".repeat(60);
    let host = format!("{label}.{label}.{label}.{label}.test");
    let mut attempts = vec![
        ProbeAttempt::new(
            &format!("https://{host}/private-path?token=private-value"),
            Err(ProbeError::Dns),
            Duration::from_millis(3),
        );
        12
    ];
    attempts.push(ProbeAttempt::new(
        "https://last.example.test",
        Err(ProbeError::Connect),
        Duration::from_millis(4),
    ));
    let outcome = ProbeRoundOutcome::AllFailed { attempts };
    let (service, runner, _) = fixture(&dir, Duration::ZERO, outcome.clone(), outcome).await;
    let (service, mut events) = capture_stdout(service);
    assert!(!service.tunnel_start(start_params()).await.unwrap().ok);
    let status = serde_json::to_value(service.service_status().await).unwrap();
    let diagnostic = &status["initial_probe_diagnostic"];
    let detail = diagnostic["detail"].as_str().unwrap();
    let displayed = detail.matches(&host).count();
    assert_eq!(diagnostic["summary"], "出口验证未完成");
    assert!(displayed > 0 && displayed < 8);
    assert!(detail.len() <= 1024);
    assert!(detail.ends_with(&format!("另有 {} 个端点已省略", 13 - displayed)));
    assert!(!detail.contains("private-value"));
    let first = next_event(&mut events, "exit_probe").await;
    assert_eq!(
        first["detail"]["attempts"][12]["diagnostic_error_kind"],
        "connect"
    );
    assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(status["exit_probe_generation"], 0);
    service
        .tunnel_stop(TunnelStopParams { force: false })
        .await
        .unwrap();
}

#[tokio::test]
async fn initial_retry_backoff_is_preempted_by_stop_shutdown_revocation_and_child_exit() {
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    for reason in ["user_stop", "shutdown", "session_revoked", "mihomo_crashed"] {
        let dir = TempDir::new().unwrap();
        let (service, runner, terminator) = fixture(
            &dir,
            Duration::from_secs(30),
            outcome(None),
            outcome(Some(expected)),
        )
        .await;
        if reason == "mihomo_crashed" {
            fs::write(
                format!(
                    "{}.fixture_stderr_tail",
                    service.config().runtime_yaml_path.display()
                ),
                [],
            )
            .unwrap();
        }
        let (service, mut events) = capture_stdout(service);
        let (session_tx, session_rx) = watch::channel(SessionEpochState {
            epoch: 0,
            active_unix_uid: Some(unsafe { libc::geteuid() }),
            active_unix_console_stamp: None,
            active_windows_sid: None,
            active_windows_session_id: None,
            active_windows_auth_id: None,
        });
        let start = tokio::spawn({
            let service = service.clone();
            async move {
                let session = RpcSessionContext::new(0, session_rx);
                let req = RpcRequest::with_typed_params(
                    RpcId::Number(17),
                    methods::TUNNEL_START,
                    &start_params(),
                )
                .unwrap();
                service
                    .handle_rpc_request_with_session(req, Some(&session))
                    .await
            }
        });
        assert_eq!(
            next_event(&mut events, "exit_probe").await["detail"]["decision"],
            "retry"
        );
        let pid = service.service_status().await.mihomo_pid.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), async {
            match reason {
                "user_stop" => {
                    service
                        .tunnel_stop(TunnelStopParams { force: false })
                        .await
                        .unwrap();
                }
                "shutdown" => {
                    service.begin_shutdown();
                    service.force_shutdown_stop().await.unwrap();
                }
                "session_revoked" => session_tx.send_modify(|session| session.epoch += 1),
                "mihomo_crashed" => {
                    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0)
                }
                _ => unreachable!(),
            }
            start.await.unwrap()
        })
        .await
        .expect("interruption must beat the configured backoff");
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1, "{reason}");
        if reason == "session_revoked" {
            assert_eq!(
                response.error().unwrap().code,
                error_codes::UNAUTHORIZED_PEER
            );
        } else {
            assert_eq!(response.result().unwrap()["ok"], false);
        }
        if reason == "mihomo_crashed" {
            let reaped = next_event(&mut events, "mihomo_exited").await;
            assert_eq!(reaped["pid"], pid);
            assert_eq!(reaped["detail"]["signal"], libc::SIGKILL);
            assert_eq!(reaped["detail"]["stage"], "reaped");
            assert_eq!(
                reaped["detail"]["stderr_tail"],
                serde_json::json!(["error"])
            );
            let fallback = next_event(&mut events, "mihomo_exited").await;
            assert_eq!(fallback["detail"]["stage"], "fallback_completed");
            assert_eq!(fallback["detail"]["managed_apps_terminated_count"], 2);
            let engaged = next_event(&mut events, "killswitch_engaged").await;
            assert_eq!(engaged["detail"]["mode"], "app_termination_only");
            assert_eq!(engaged["detail"]["killswitch_network_blocking"], false);
            let status = service.service_status().await;
            assert_eq!(status.state, ServiceState::Alert);
            assert!(
                !status.process_alive
                    && status.killswitch_active
                    && !status.killswitch_network_blocking
            );
            assert_eq!(status.exit_probe_generation, 0);
            assert_eq!(terminator.call_count(), 1);
        } else {
            let stopped = next_event(&mut events, "tunnel_stopped").await;
            assert_eq!(stopped["detail"]["old_pid"], pid);
            assert_eq!(stopped["detail"]["reason"], reason);
            let state = if reason == "session_revoked" {
                assert_eq!(
                    stopped["detail"]["stop_outcome"],
                    "force_killed_unconfirmed_origin"
                );
                let engaged = next_event(&mut events, "killswitch_engaged").await;
                assert_eq!(engaged["detail"]["trigger_kind"], "mihomo_crashed");
                assert_eq!(engaged["detail"]["old_pid"], pid);
                assert_eq!(terminator.call_count(), 1);
                ServiceState::Alert
            } else {
                assert_eq!(stopped["detail"]["stop_outcome"], "terminated_by_service");
                assert_eq!(terminator.call_count(), 0);
                ServiceState::Stopped
            };
            let status = service.service_status().await;
            assert_eq!(status.state, state);
            assert!(!status.process_alive && !status.killswitch_network_blocking);
        }
    }
}

#[tokio::test]
async fn runtime_stdout_saturation_never_blocks_killswitch_crash_fallback_or_stop() {
    let dir = TempDir::new().unwrap();
    let wrong_ip = Ipv4Addr::new(192, 0, 2, 74);
    let (service, _, terminator) =
        fixture(&dir, Duration::ZERO, outcome(Some(wrong_ip)), outcome(None)).await;
    let (entered, wait_for_sink) = tokio::sync::oneshot::channel();
    let mut entered = Some(entered);
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let service = Arc::new(service.with_tun_lifecycle_sink(move |_| {
        if let Some(entered) = entered.take() {
            let _ = entered.send(());
            let _ = blocked.recv();
        }
        Ok(())
    }));
    let start = tokio::spawn({
        let service = service.clone();
        async move { service.tunnel_start(start_params()).await.unwrap() }
    });
    wait_for_sink.await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(start.await.unwrap().state, ServiceState::Alert);
        let pid = service.service_status().await.mihomo_pid.unwrap();
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        while terminator.call_count() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        service
            .tunnel_stop(TunnelStopParams { force: true })
            .await
            .unwrap();
        assert_eq!(service.service_status().await.state, ServiceState::Stopped);
        // Termination entry is observable before fallback logs are enqueued.
        // Await stop so its own events have reached the still-blocked sink.
        let bundle = service.diagnostics_bundle().await;
        let stdout = bundle
            .checks
            .iter()
            .find(|check| check.name == "tun_lifecycle_stdout")
            .unwrap();
        assert!(
            !stdout.ok,
            "bounded queue must have dropped messages: {}",
            stdout.detail
        );
    })
    .await
    .expect("blocked stdout sink must not delay protection or cleanup");
    drop(release);
}

#[tokio::test]
async fn runtime_stdout_records_hot_reload_patrol_and_restart_lock_clear() {
    let expected = Ipv4Addr::new(198, 51, 100, 95);
    for phase in ["hot_reload", "patrol", "new_start_ready"] {
        let dir = TempDir::new().unwrap();
        let first_ip = if phase == "new_start_ready" {
            Ipv4Addr::new(192, 0, 2, 74)
        } else {
            expected
        };
        let (service, _, _) = fixture(
            &dir,
            Duration::ZERO,
            outcome(Some(first_ip)),
            outcome(Some(expected)),
        )
        .await;
        let (service, mut events) = capture_stdout(service);
        let start = service.tunnel_start(start_params()).await.unwrap();
        next_event(&mut events, "exit_probe").await;
        match phase {
            "hot_reload" => {
                assert!(start.ok);
                assert!(
                    service
                        .subscription_apply(item80_r4_node("P1RuntimeLogging"))
                        .await
                        .unwrap()
                        .ok
                );
            }
            "patrol" => {
                assert!(start.ok);
                assert_eq!(
                    service.run_probe_patrol_once().await.unwrap(),
                    ProbeDecision::Healthy
                );
            }
            _ => {
                assert!(!start.ok);
                let previous = service.service_status().await;
                assert!(previous.killswitch_network_blocking);
                assert!(service.tunnel_start(start_params()).await.unwrap().ok);
                let cleared = next_event(&mut events, "killswitch_cleared").await;
                assert_eq!(cleared["detail"]["reason"], "new_start_ready");
                assert_eq!(cleared["detail"]["old_pid"], previous.mihomo_pid.unwrap());
            }
        }
        let logged_phase = if phase == "new_start_ready" {
            "initial_attempt_1"
        } else {
            phase
        };
        let probe = next_event(&mut events, "exit_probe").await;
        assert_eq!(probe["detail"]["phase"], logged_phase);
        assert_eq!(probe["detail"]["decision"], "healthy");
        assert_eq!(probe["detail"]["attempts"][0]["outcome"], "matched");
        service
            .tunnel_stop(TunnelStopParams { force: true })
            .await
            .unwrap();
        let stopped = next_event(&mut events, "tunnel_stopped").await;
        assert_eq!(stopped["detail"]["reason"], "force_stop");
    }
}
