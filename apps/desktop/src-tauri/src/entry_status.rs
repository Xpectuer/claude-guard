//! Read-only observations. No connection to the privileged service.
use serde::{Deserialize, Serialize};
use shared_types::entry_status::{
    EntryStatus, DISPLAY_INTERVAL_MS, PROBE_INTERVAL_MS, PROOF_LIFETIME_MS,
};

#[derive(Serialize)]
pub struct View {
    sessions: Vec<EntryStatus>,
    desktop: Desktop,
    delta_ms: u64,
    probe_ms: u64,
    ttl_ms: u64,
}
#[derive(Serialize)]
struct Desktop {
    pac: &'static str,
    bypass: bool,
}

#[tauri::command]
pub async fn get_entry_status() -> View {
    #[cfg(target_os = "macos")]
    let (sessions, desktop) = tokio::join!(crate::entry_observation::sessions(), mac::desktop());
    #[cfg(not(target_os = "macos"))]
    let (sessions, desktop) = (
        Vec::new(),
        Desktop {
            pac: "unobserved",
            bypass: false,
        },
    );
    View {
        sessions,
        desktop,
        delta_ms: DISPLAY_INTERVAL_MS,
        probe_ms: PROBE_INTERVAL_MS,
        ttl_ms: PROOF_LIFETIME_MS,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Entry {
    Cli,
    Chrome,
    Desktop,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Verified,
    Unverified,
    Bypass,
}
#[derive(Deserialize, Serialize)]
pub struct Rendered {
    entry: Entry,
    verdict: Verdict,
    generation: Option<String>,
}

/// QA captures this dedicated panel's stdout. Only accept the rendered enum and a bounded generation.
#[tauri::command]
pub fn record_entry_render(utc_ms: u64, rows: Vec<Rendered>) {
    let Ok(run) = std::env::var("GUARD_QA_RUN_ID") else {
        return;
    };
    if run.is_empty()
        || run.len() > 64
        || !run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || rows.len() > 66
        || rows.iter().any(|r| {
            r.generation
                .as_ref()
                .is_some_and(|g| g.len() != 32 || !g.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    {
        return;
    }
    println!(
        "guard-ui {}",
        serde_json::json!({"run":run,"utc_ms":utc_ms,"rows":rows})
    );
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::entry_observation::identity;
    use std::{
        net::{IpAddr, SocketAddr},
        time::Duration,
    };
    use tokio::{process::Command, time::timeout};

    async fn output(cmd: &str, args: &[&str]) -> Option<String> {
        let data = timeout(
            Duration::from_millis(250),
            Command::new(cmd).args(args).kill_on_drop(true).output(),
        )
        .await
        .ok()?
        .ok()?;
        if !data.status.success() || data.stdout.len() > 64 * 1024 {
            return None;
        }
        String::from_utf8(data.stdout).ok()
    }
    fn config<'a>(text: &'a str, key: &str) -> Option<&'a str> {
        text.lines()
            .filter_map(|l| l.trim().split_once(" : "))
            .find(|v| v.0 == key)
            .map(|v| v.1)
    }
    fn safe_pac(s: &str) -> Option<url::Url> {
        let u = url::Url::parse(s).ok()?;
        (u.scheme() == "http"
            && u.host_str() == Some("127.0.0.1")
            && u.port().is_some_and(|p| p >= 1024)
            && u.username().is_empty()
            && u.password().is_none()
            && u.path() == "/proxy.pac"
            && u.fragment().is_none())
        .then_some(u)
    }
    async fn pac_status(url: url::Url) -> &'static str {
        let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(300))
            .build()
        else {
            return "unobserved";
        };
        match client
            .get(url)
            .header("Cache-Control", "no-cache")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => "reachable",
            _ => "failed",
        }
    }
    fn public_connection(text: &str) -> bool {
        text.lines()
            .filter_map(|l| {
                l.strip_prefix('n')?
                    .split_once("->")?
                    .1
                    .parse::<SocketAddr>()
                    .ok()
            })
            .any(|a| match a.ip() {
                IpAddr::V4(ip) => shared_types::is_public_ipv4(ip),
                IpAddr::V6(ip) => {
                    ip.segments()[0] & 0xe000 == 0x2000
                        && !(ip.segments()[0] == 0x2001 && ip.segments()[1] == 0xdb8)
                }
            })
    }
    async fn bypass(pac: &str) -> bool {
        // Explicit operator observation of one process and one PAC round. Never enumerate apps.
        let Ok(approved) = std::env::var("GUARD_OBSERVE_PAC_URL") else {
            return false;
        };
        if approved != pac
            || !safe_pac(&approved)
                .is_some_and(|u| u.query_pairs().any(|(k, v)| k == "run" && !v.is_empty()))
        {
            return false;
        }
        let expected_proxy = std::env::var("GUARD_OBSERVE_PROXY")
            .ok()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        if !expected_proxy.is_some_and(|a| a.ip().is_loopback() && a.port() != 0) {
            return false;
        }
        let Some(pid) = std::env::var("GUARD_OBSERVE_DESKTOP_PID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            return false;
        };
        let Some(before) = identity(pid) else {
            return false;
        };
        if std::env::var("GUARD_OBSERVE_DESKTOP_STAMP").ok().as_deref() != Some(&before.0) {
            return false;
        }
        let Some(path) = before.1.to_str() else {
            return false;
        };
        if path != "/Applications/Claude.app/Contents/MacOS/Claude"
            && !(path.starts_with("/Applications/Claude.app/Contents/Frameworks/")
                && path.contains(".app/Contents/MacOS/Claude Helper"))
        {
            return false;
        }
        let args = [
            "-nP",
            "-a",
            "-p",
            &pid.to_string(),
            "-iTCP",
            "-sTCP:ESTABLISHED",
            "-Fn",
        ];
        output("/usr/sbin/lsof", &args)
            .await
            .is_some_and(|r| public_connection(&r))
            && identity(pid) == Some(before)
    }
    pub async fn desktop() -> Desktop {
        let mut d = Desktop {
            pac: "unobserved",
            bypass: false,
        };
        let Some(before) = output("/usr/sbin/scutil", &["--proxy"]).await else {
            return d;
        };
        if config(&before, "ProxyAutoConfigEnable") != Some("1") {
            d.pac = "inactive";
            return d;
        }
        let Some(raw) = config(&before, "ProxyAutoConfigURLString") else {
            return d;
        };
        let Some(url) = safe_pac(raw) else {
            return d;
        };
        let (status, observed) = tokio::join!(pac_status(url), bypass(raw));
        if output("/usr/sbin/scutil", &["--proxy"]).await.as_ref() != Some(&before) {
            return d;
        }
        d.pac = status;
        d.bypass = observed;
        d
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn attribution_and_pac_boundaries() {
            assert!(!public_connection("n127.0.0.1:52000->127.0.0.1:7890"));
            assert!(public_connection("n10.0.0.1:52000->160.79.104.10:443"));
            assert!(safe_pac("http://127.0.0.1:18900/proxy.pac").is_some());
            assert!(safe_pac("http://user@127.0.0.1:18900/proxy.pac").is_none());
            assert!(safe_pac("http://example.com:18900/proxy.pac").is_none());
        }
    }
}
