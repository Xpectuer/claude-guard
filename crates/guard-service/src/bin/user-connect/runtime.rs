use super::gateway::{self, Gateway};
use super::{
    chrome, cli,
    status::{Evidence, Outcome, Source},
};
use clap::Parser;
use guard_service::{
    default_builtin_verifying_key, verify_file_integrity, verify_loopback_listener_owned_by_pid,
    HttpExitProbeRunner, ProbeRoundOutcome,
};
use shared_types::entry_status::PROBE_INTERVAL_MS;
use shared_types::open_teamkey_from_bytes;
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    process::Command,
    sync::watch,
    task::JoinSet,
    time::{timeout, Instant},
};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error>;
const LEGACY_PATHS: &[&str] = &[
    "/Library/LaunchDaemons/com.claudeguard.service.plist",
    "/Library/LaunchDaemons/com.team.claude-guard.plist",
    guard_service::DEFAULT_UNIX_SOCKET_PATH,
    "/Library/Application Support/ClaudeGuard/data/mihomo.state.json",
];

#[derive(Parser)]
#[command(
    about = "Start an isolated macOS user-mode CONNECT session after migrating away from the legacy TUN"
)]
pub struct Options {
    /// User-owned signed team credential. Changing it terminates this generation.
    #[arg(long)]
    teamkey: PathBuf,
    /// Kernel matching the existing release manifest for this architecture.
    #[arg(long)]
    mihomo: PathBuf,
    /// Public loopback port. Zero selects an available port, reported on stdout.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Start an interactive Claude Code child after this generation's first exit check.
    #[arg(long)]
    pub launch_cli: bool,
    /// Reproduce dc372786 revocation on the first failed round for VM baseline measurement.
    #[arg(long)]
    qa_baseline: bool,
    /// Launch a verified Chrome instance using an empty private profile slot.
    #[arg(long, value_name = "PRIVATE_DIRECTORY", conflicts_with = "launch_cli")]
    pub launch_chrome: Option<PathBuf>,
}

fn migration_clear() -> io::Result<()> {
    for path in LEGACY_PATHS {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {
                return Err(io::Error::other(
                    "legacy installation present; stop TUN and complete its uninstall before starting user-connect",
                ));
            }
        }
    }
    Ok(())
}

/// A loaded launchd job may outlive removal of its plist. EX_NOSERVICE
/// (113) is the only accepted result; unknown state cannot authorize migration.
async fn legacy_jobs_absent() -> io::Result<()> {
    for label in [
        "system/com.claudeguard.service",
        "system/com.team.claude-guard",
    ] {
        let status = timeout(
            Duration::from_secs(2),
            Command::new("/bin/launchctl")
                .args(["print", label])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if status.code() != Some(113) {
            return Err(io::Error::other(
                "legacy launchd job present or state unknown; finish explicit migration",
            ));
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct FileVersion(u64, u64, u64, i64, i64, i64, i64);
fn version(m: &fs::Metadata) -> FileVersion {
    FileVersion(
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn read_credential(path: &Path) -> io::Result<(Zeroizing<Vec<u8>>, FileVersion)> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "expected user-owned non-writable-by-others credential",
        ));
    }
    let mut data = Zeroizing::new(Vec::new());
    f.take(1024 * 1024 + 1).read_to_end(&mut data)?;
    if data.len() > 1024 * 1024 || version(&fs::symlink_metadata(path)?) != version(&meta) {
        return Err(io::Error::other("oversized or changed credential"));
    }
    Ok((data, version(&meta)))
}

async fn bind(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
}

// Copy before verifying so the bytes exec'd are the bytes checked, even if
// someone concurrently replaces the caller-supplied source path.
fn pinned_kernel(src: &Path, dir: &Path) -> Result<PathBuf, Error> {
    let manifest: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../packaging/assets-manifest.json"
    ))?;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "darwin-arm64",
        "x86_64" => "darwin-amd64",
        _ => return Err("unsupported architecture".into()),
    };
    let digest = manifest["mihomo"]["targets"][arch]["binary_sha256"]
        .as_str()
        .ok_or("missing locked kernel digest")?;
    let dst = dir.join("mihomo");
    fs::copy(src, &dst)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o700))?;
    verify_file_integrity(&dst, digest, "user-mode kernel", true)?;
    Ok(dst)
}

fn classify(result: ProbeRoundOutcome) -> Outcome {
    match result {
        ProbeRoundOutcome::Matched { .. } => Outcome::Matched,
        ProbeRoundOutcome::IpMismatch { .. } => Outcome::Mismatch,
        result if result.only_missing_replies() => Outcome::Missing,
        _ => Outcome::Unavailable,
    }
}

pub async fn run(opts: Options) -> Result<u8, Error> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("run as the ordinary user".into());
    }
    migration_clear()?;
    legacy_jobs_absent().await?;
    let (sealed, original) = read_credential(&opts.teamkey)?;
    let signer = guard_service::validate_release_trust_root_bytes(
        default_builtin_verifying_key()?.as_bytes(),
    )?;
    let key = open_teamkey_from_bytes(&sealed, &signer)?;
    let listener = bind(opts.port).await?;
    let public = listener.local_addr()?;
    let dir = tempfile::Builder::new()
        .prefix("claude-guard-connect-")
        .tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let kernel = pinned_kernel(&opts.mihomo, dir.path())?;
    let port = bind(0).await?.local_addr()?.port();
    let password = hex::encode(rand::random::<[u8; 32]>());
    let yaml = Zeroizing::new(config_compiler::compiler::compile_connect_transport(
        &key, port, &password,
    )?);
    let mut child = Command::new(kernel)
        .args(["-f", "-", "-d"])
        .arg(dir.path())
        .env_clear()
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().ok_or("missing child PID")?;
    child
        .stdin
        .take()
        .ok_or("missing config pipe")?
        .write_all(yaml.as_bytes())
        .await?;
    timeout(Duration::from_secs(8), async {
        loop {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other("private relay exited during startup"));
            }
            if verify_loopback_listener_owned_by_pid(port, pid).is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    })
    .await??;
    let generation = rand::random();
    let proxy =
        reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))?.basic_auth("guard", &password);
    let gate = Arc::new(Gateway {
        domains: key
            .constraints
            .claude_domains
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        generation,
        backend_port: port,
        pid,
        password,
    });
    let expected = key.constraints.expected_exit_ip.parse()?;
    let (tx, rx) = watch::channel(None);
    let mut traffic = JoinSet::new();
    let mut checks: JoinSet<Outcome> = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(PROBE_INTERVAL_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut monitor = tokio::time::interval(Duration::from_millis(500));
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let urls = Arc::new(key.constraints.probe_urls);
    let current = || -> Result<(), Error> {
        migration_clear()?;
        if !fs::symlink_metadata(&opts.teamkey).is_ok_and(|m| version(&m) == original) {
            if opts.launch_cli || opts.launch_chrome.is_some() {
                return Err(cli::Denied::Credential.into());
            }
            return Err("credential generation changed; restart user-connect".into());
        }
        Ok(())
    };
    let profile = opts
        .launch_chrome
        .as_deref()
        .map(chrome::Profile::reserve)
        .transpose()?;
    if profile.is_some() && !gateway::allowed("claude.ai", &gate.domains) {
        return Err("目标清单未授权 claude.ai".into());
    }
    let entry = if profile.is_some() {
        "chrome"
    } else if opts.launch_cli {
        "cli"
    } else {
        "gateway"
    };
    let source = Source::open(generation)?;
    let mut evidence = Evidence::new(generation, entry, opts.qa_baseline);
    let mut chrome_pipe = None;
    let mut launch_pending = opts.launch_cli || profile.is_some();
    let mut app_child = None::<tokio::process::Child>;
    let mut exit_code = 0;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    println!("CONNECT http://{public} (pending exit verification)");
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    let session_result: Result<(), Error> = async {
        loop {
            tokio::select! {
                biased;
                _ = term.recv() => break,
                _ = &mut interrupt, if app_child.is_none() => break,
                status = async { app_child.as_mut().expect("guarded child").wait().await }, if app_child.is_some() => {
                    use std::os::unix::process::ExitStatusExt;
                    let status = status?;
                    exit_code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8;
                    break;
                }
                status = child.wait() => {
                    status?;
                    return Err("private relay exited".into());
                }
                _ = monitor.tick() => {
                    current()?;
                    if !opts.qa_baseline && verify_loopback_listener_owned_by_pid(port,pid).is_err(){
                        return Err("中继监听身份失效，已撤证".into());
                    }
                }
                Some(result) = checks.join_next(), if !checks.is_empty() => {
                    current()?;
                    let outcome = result?;
                    let next = evidence.finish(outcome, Instant::now(), chrono::Utc::now().timestamp_millis());
                    eprintln!("guard-round {}",serde_json::to_string(&evidence.status)?);
                    if launch_pending {
                        let owned = verify_loopback_listener_owned_by_pid(public.port(), std::process::id()).is_ok()
                            && verify_loopback_listener_owned_by_pid(port, pid).is_ok();
                        let credential_current = fs::symlink_metadata(&opts.teamkey)
                            .is_ok_and(|metadata| version(&metadata) == original);
                        if let Some(profile) = &profile {
                            let mut browser = cli::launch(owned, credential_current, next, generation, ||
                                chrome::Browser::spawn(profile, public.port(), false))?;
                            let attest = async {
                                let session = browser.verify(profile, &listener).await?;
                                current()?;
                                if !gateway::authorized(next, generation) {
                                    return Err::<(), Error>(cli::Denied::Expired.into());
                                }
                                verify_loopback_listener_owned_by_pid(port, pid)?;
                                browser.navigate(&session, "https://claude.ai/").await?;
                                Ok(())
                            };
                            tokio::select! {
                                biased;
                                _ = term.recv() => return Err("Chrome 启动已取消".into()),
                                _ = &mut interrupt => return Err("Chrome 启动已取消".into()),
                                status = child.wait() => return Err(format!("中继提前退出：{}",status?).into()),
                                result = timeout(Duration::from_secs(10), attest) => result.map_err(|_|"Chrome 实例或代理验证超时")??,
                            }
                            let (process, pipe) = browser.into_parts();
                            app_child = Some(process);
                            chrome_pipe = Some(pipe);
                        } else {
                            let mut command = cli::command(public.port(), std::env::vars_os());
                            let child = cli::launch(owned, credential_current, next, generation, || command.spawn())?;
                            eprintln!("Guard 已启动 Claude Code（PID {}，代理 {public}）。若 Guard 被强制杀死，旧 CLI 可能继续使用此地址且无法验证出口。请在原终端用 /exit 退出旧会话，再从 Guard 重新启动。", child.id().expect("freshly spawned CLI"));
                            app_child = Some(child);
                        }
                        launch_pending = false;
                    }
                    if next.is_none() {
                        traffic.abort_all();
                    }
                    tx.send_replace(next);
                }
                _ = tick.tick(), if checks.is_empty() => {
                    let urls = urls.clone();
                    let proxy = proxy.clone();
                    let round_id=evidence.status.round+1;
                    checks.spawn(async move {
                        if legacy_jobs_absent().await.is_err() || verify_loopback_listener_owned_by_pid(port,pid).is_err() {
                            return Outcome::Unavailable;
                        }
                        let runner = HttpExitProbeRunner::new(Duration::from_secs(4));
                        let observe=|host:&str, event:&str, elapsed_ms:u64| {
                            eprintln!("guard-endpoint {}",serde_json::json!({"generation":format!("{generation:032x}"),"round":round_id,"host":host,"event":event,"elapsed_ms":elapsed_ms,"utc_ms":chrono::Utc::now().timestamp_millis()}));
                        };
                        let round=runner.execute_via_proxy_observed(proxy,&urls,expected,&observe);
                        let result=timeout(Duration::from_secs(8),round).await;
                        if verify_loopback_listener_owned_by_pid(port,pid).is_err(){return Outcome::Unavailable}
                        match result {
                            Err(_) => Outcome::Missing,
                            Ok(result)=>classify(result),
                        }
                    });
                }
                ended = traffic.join_next(), if !traffic.is_empty() => {
                    if !opts.qa_baseline && matches!(ended,Some(Ok(Ok(gateway::ConnectionEnd::RelayUnavailable)))) {
                        tx.send_replace(None);
                        evidence.revoke_relay();
                        traffic.abort_all();
                        checks.shutdown().await;
                        eprintln!("guard-revoked {}",serde_json::to_string(&evidence.status)?);
                    }
                }
                Ok((socket,_)) = source.listener.accept() => {
                    current()?;
                    let mut view=evidence.status.clone();
                    view.valid &= !launch_pending && gateway::authorized(*rx.borrow(),generation)
                        && verify_loopback_listener_owned_by_pid(port,pid).is_ok();
                    if let Ok(mut socket)=socket.into_std() { let _=std::io::Write::write_all(&mut socket,&serde_json::to_vec(&view)?); }
                }
                accepted = listener.accept() => {
                    let (client, _) = accepted?;
                    current()?;
                    if traffic.len() < 64 {
                        traffic.spawn(gateway::serve(client, gate.clone(), rx.clone()));
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    // Converge SIGTERM, child exit and every ? in the event loop before
    // dismantling the relay. Keep the original failure if cleanup also fails.
    if let Err(error) = cli::stop_owned(app_child.as_mut()).await {
        eprintln!("本次 Guard 启动的应用未确认终止，请检查该终端：{error}");
        session_result?;
        return Err(error.into());
    }
    session_result?;
    drop(chrome_pipe);
    traffic.shutdown().await;
    checks.shutdown().await;
    child.kill().await?;
    if launch_pending {
        return Err("启动前已取消".into());
    }
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn occupied_port_is_not_replaced() {
        let first = bind(0).await.unwrap();
        assert_eq!(
            bind(first.local_addr().unwrap().port())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    #[test]
    fn mismatched_exit_never_issues_proof() {
        let wrong = ProbeRoundOutcome::IpMismatch {
            observed_ip: Ipv4Addr::new(192, 0, 2, 1),
            expected_ip: Ipv4Addr::new(192, 0, 2, 2),
            host: "probe.example".into(),
            attempts: vec![],
        };
        assert_eq!(classify(wrong), Outcome::Mismatch);
    }
}
