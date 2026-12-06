//! Launch gate for an interactive Claude Code session owned by this invocation.
use super::gateway::Proof;
use std::{ffi::OsString, io, time::Duration};
use thiserror::Error;
use tokio::{
    process::{Child, Command},
    time::{timeout, Instant},
};

#[derive(Debug, Error)]
pub enum Denied {
    #[error("本代代理监听身份无法确认，已拒绝启动受管应用")]
    Listener,
    #[error("凭据代次无法确认，当前代理会话不能继续")]
    Credential,
    #[error("本代出口未获匹配证明，已拒绝启动受管应用")]
    Exit,
    #[error("出口证明已过期，已拒绝启动受管应用")]
    Expired,
    #[error("无法创建受管应用子进程：{0}")]
    Spawn(io::Error),
}

impl Denied {
    pub fn code(&self) -> u8 {
        match self {
            Self::Listener => 69,
            Self::Credential => 77,
            Self::Exit => 75,
            Self::Expired => 76,
            Self::Spawn(_) => 71,
        }
    }
}

pub fn launch<T>(
    listener_owned: bool,
    credential_current: bool,
    proof: Option<Proof>,
    generation: u128,
    spawn: impl FnOnce() -> io::Result<T>,
) -> Result<T, Denied> {
    if !listener_owned {
        return Err(Denied::Listener);
    }
    if !credential_current {
        return Err(Denied::Credential);
    }
    let proof = proof
        .filter(|p| p.generation == generation)
        .ok_or(Denied::Exit)?;
    if proof.expires <= Instant::now() {
        return Err(Denied::Expired);
    }
    spawn().map_err(Denied::Spawn)
}

pub fn command(port: u16, environment: impl Iterator<Item = (OsString, OsString)>) -> Command {
    let mut cmd = Command::new("claude");
    // Start with an empty environment so mixed-case proxies, node hooks and
    // caller-supplied backend overrides cannot leak into the launcher.
    cmd.env_clear().kill_on_drop(true);
    for (key, value) in environment {
        if matches!(
            key.to_str(),
            Some(
                "HOME"
                    | "PATH"
                    | "TMPDIR"
                    | "TERM"
                    | "COLORTERM"
                    | "LANG"
                    | "LC_ALL"
                    | "LC_CTYPE"
                    | "USER"
                    | "LOGNAME"
                    | "SHELL"
                    | "ANTHROPIC_API_KEY"
                    | "CLAUDE_CODE_OAUTH_TOKEN"
            )
        ) {
            cmd.env(key, value);
        }
    }
    let proxy = format!("http://127.0.0.1:{port}");
    // The signed domain list is the gateway allowlist. It grants no direct bypass.
    cmd.env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("NO_PROXY", "");
    cmd.args(["--setting-sources", ""]);
    cmd
}

/// The handle is never reconstructed from a PID. An already reaped child has no ID.
pub async fn stop_owned(child: Option<&mut Child>) -> io::Result<()> {
    let Some(child) = child else { return Ok(()) };
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    // Send before awaiting; a dropped session future also has kill_on_drop.
    child.start_kill()?;
    timeout(Duration::from_secs(3), child.wait()).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{self, Entry};
    use std::{cell::Cell, time::Duration};

    #[tokio::test]
    async fn cli_audit_counts_failed_spawn_and_retry_and_isolates_concurrent_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let executable = bin.join("claude");
        std::fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cli = |path: &std::path::Path| {
            command(
                43210,
                [("PATH".into(), path.as_os_str().into())].into_iter(),
            )
        };
        let (first, mut retry) = audit::tests::file(Entry::Cli);
        let (second, mut concurrent) = audit::tests::file(Entry::Cli);
        let ((), ()) = tokio::join!(
            async {
                assert!(audit::spawn(&mut cli(dir.path()), Some(&mut retry)).is_err());
                let mut child = audit::spawn(&mut cli(&bin), Some(&mut retry)).unwrap();
                assert!(child.wait().await.unwrap().success());
                retry.finish(0).await;
            },
            async {
                let mut child = audit::spawn(&mut cli(&bin), Some(&mut concurrent)).unwrap();
                assert!(child.wait().await.unwrap().success());
                concurrent.finish(0).await;
            }
        );
        let (first, second) = tokio::join!(audit::tests::read(&first), audit::tests::read(&second));
        assert_ne!(first[0]["run_id"], second[0]["run_id"]);
        assert_eq!(first[2]["spawn"], "failed");
        assert_eq!(first.last().unwrap()["spawn_attempts"], 2);
        assert_eq!(second.last().unwrap()["spawn_attempts"], 1);

        let mut closed = audit::tests::closed(Entry::Cli);
        let status = audit::spawn(&mut cli(&bin), Some(&mut closed))
            .unwrap()
            .wait()
            .await
            .unwrap();
        assert!(status.success());
        closed.finish(0).await;
    }

    #[tokio::test]
    async fn launch_contract_zero_calls_and_positive_control() {
        let good = Proof {
            generation: 7,
            expires: Instant::now() + Duration::from_secs(30),
        };
        for (name, owned, current, proof, expected) in [
            ("listener", false, true, Some(good), 69),
            ("credential", true, false, Some(good), 77),
            ("unmatched", true, true, None, 75),
            (
                "wrong-generation",
                true,
                true,
                Some(Proof {
                    generation: 8,
                    ..good
                }),
                75,
            ),
            (
                "expired",
                true,
                true,
                Some(Proof {
                    expires: Instant::now(),
                    ..good
                }),
                76,
            ),
            ("matched", true, true, Some(good), 0),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let marker = dir.path().join("child-started");
            let calls = Cell::new(0);
            let result = launch(owned, current, proof, 7, || {
                calls.set(calls.get() + 1);
                Command::new("/usr/bin/touch").arg(&marker).spawn()
            });
            let code = match result {
                Ok(mut child) => {
                    assert!(child.wait().await.unwrap().success());
                    0
                }
                Err(error) => error.code(),
            };
            assert_eq!(marker.exists(), expected == 0);
            assert_eq!((code, calls.get()), (expected, u8::from(expected == 0)));
            println!(
                "{name} code={code} spawn_calls={} child_marker={}",
                calls.get(),
                marker.exists()
            );
        }
    }

    // The shell builtin read keeps the fixture alive without spawning a grandchild.
    #[tokio::test]
    async fn dropping_failed_session_closes_only_its_cli() {
        use std::{os::unix::fs::PermissionsExt, process::Stdio};
        use tokio::{io::AsyncReadExt, time::timeout};

        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("claude");
        std::fs::write(&executable, "#!/bin/sh\nprintf R\nread -r line\n").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spawn = || {
            command(
                43210,
                [("PATH".into(), dir.path().as_os_str().into())].into_iter(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
        };
        let mut owned = spawn();
        let mut other = spawn();
        let _keep_stdin_open = owned.stdin.take().unwrap();
        let mut stdout = owned.stdout.take().unwrap();
        assert_eq!(stdout.read_u8().await.unwrap(), b'R');
        assert_eq!(
            other.stdout.as_mut().unwrap().read_u8().await.unwrap(),
            b'R'
        );
        let test_pid = std::process::id();
        for (role, process) in [("owned", &owned), ("control", &other)] {
            let pid = process.id().unwrap();
            let record = std::process::Command::new("/bin/ps")
                .env("TZ", "UTC")
                .env("LC_ALL", "C")
                .args(["-p", &pid.to_string(), "-o", "ppid=,lstart="])
                .output()
                .unwrap();
            assert!(record.status.success());
            let row = std::str::from_utf8(&record.stdout).unwrap().trim();
            assert_eq!(
                row.split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<u32>()
                    .unwrap(),
                test_pid
            );
            println!(
                "role={role} pid={pid} ppid_and_start_utc={row} executable={}",
                executable.display()
            );
        }
        // Cancellation can drop the session future before its async epilogue runs.
        drop(owned);
        let closed = timeout(Duration::from_secs(3), stdout.read(&mut [0])).await;
        assert!(other.try_wait().unwrap().is_none());
        let control_pid = other.id().unwrap();
        other.kill().await.unwrap();
        assert!(other.id().is_none());
        println!("control pid={control_pid} survived owner cleanup; explicitly reaped by fixture");

        assert!(
            matches!(closed, Ok(Ok(0))),
            "the owned CLI survived session teardown"
        );
    }

    #[tokio::test]
    async fn shutdown_reaps_owned_cli_and_accepts_an_already_exited_cli() {
        let mut child = Command::new("/bin/sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        stop_owned(Some(&mut child)).await.unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
        assert!(child.id().is_none());
        stop_owned(Some(&mut child)).await.unwrap();
        let mut exited = Command::new("/usr/bin/false").spawn().unwrap();
        assert_eq!(exited.wait().await.unwrap().code(), Some(1));
        stop_owned(Some(&mut exited)).await.unwrap();
        assert_eq!(exited.try_wait().unwrap().unwrap().code(), Some(1));
    }

    #[test]
    fn launcher_replaces_proxy_environment() {
        let vars = [
            "HtTP_PrOxY",
            "https_proxy",
            "aLL_PrOxy",
            "NO_PROXY",
            "ANTHROPIC_BASE_URL",
            "NODE_OPTIONS",
            "PATH",
        ];
        let cmd = command(
            43210,
            vars.into_iter().map(|key| (key.into(), "conflict".into())),
        );
        let env: std::collections::BTreeMap<_, _> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| (k.to_str().unwrap(), v.unwrap().to_str().unwrap()))
            .collect();
        assert_eq!(
            env,
            [
                ("PATH", "conflict"),
                ("HTTP_PROXY", "http://127.0.0.1:43210"),
                ("HTTPS_PROXY", "http://127.0.0.1:43210"),
                ("NO_PROXY", "")
            ]
            .into_iter()
            .collect()
        );
    }
}
