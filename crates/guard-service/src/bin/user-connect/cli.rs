//! Launch gate for an interactive Claude Code session owned by this invocation.
use super::gateway::Proof;
use std::{ffi::OsString, io};
use thiserror::Error;
use tokio::{process::Command, time::Instant};

#[derive(Debug, Error)]
pub enum Denied {
    #[error("本代代理监听身份无法确认，已拒绝启动 Claude Code")]
    Listener,
    #[error("凭据代次无法确认，当前代理会话不能继续")]
    Credential,
    #[error("本代出口未获匹配证明，已拒绝启动 Claude Code")]
    Exit,
    #[error("出口证明已过期，已拒绝启动 Claude Code")]
    Expired,
    #[error("无法创建 Claude Code 子进程：{0}")]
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
    cmd.env_clear();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, time::Duration};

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
