use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use config_compiler::{compile_runtime_config, validate_and_atomic_write, CompileOptions};
use guard_service::*;
use serde_json::{json, Value};
use shared_types::{ipc::*, *};
use std::{
    fs,
    future::Future,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::watch,
};

type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const PERSONAL: &str = "proxies:\n  - {name: fixture-a, type: ss, server: 192.0.2.24, port: 443, cipher: aes-128-gcm, password: fixture-only}\n  - {name: fixture-b, type: ss, server: 192.0.2.25, port: 443, cipher: aes-128-gcm, password: fixture-only}\nproxy-groups:\n  - {name: Daily, type: select, proxies: [fixture-a, fixture-b]}\nrules:\n  - MATCH,Daily\n";

fn record(out: &mut Vec<Value>, feature: &str, name: &str, expected: Value, actual: Value) {
    out.push(
        json!({"feature": feature, "name": name, "passed": expected == actual,
                    "expected": expected, "actual": actual}),
    );
}
fn required<T, E: std::error::Error + Send + Sync + 'static>(
    out: &mut Vec<Value>,
    feature: &str,
    name: &str,
    result: Result<T, E>,
) -> R<T> {
    record(out, feature, name, json!(true), json!(result.is_ok()));
    Ok(result?)
}
fn sample(profile: DnsProfile) -> TeamKey {
    TeamKey {
        schema_version: 1,
        member_name: "runtime-fixture".into(),
        issued_at: "2026-12-01T08:00:00Z".into(),
        dns_profile: profile,
        relay: RelayConfig {
            server: "203.0.113.24".into(),
            port: 443,
            uuid: uuid::Uuid::new_v4().to_string(),
            flow: "xtls-rprx-vision".into(),
            sni: "www.icloud.com".into(),
            fingerprint: "chrome".into(),
            public_key: URL_SAFE_NO_PAD.encode([24u8; 32]),
            short_id: "deadcafe".into(),
        },
        constraints: TeamConstraints {
            expected_exit_ip: "198.51.100.24".into(),
            probe_urls: vec!["https://probe.example.test/ip?token=fixture-token".into()],
            claude_domains: DEFAULT_CLAUDE_DOMAINS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
    }
}
fn options() -> CompileOptions {
    CompileOptions {
        controller_port: 39124,
        controller_secret: "fixture-controller-secret".into(),
        log_level: None,
        macos_uplink: None,
        allow_documentation_ips: true,
    }
}
fn yaml_json(raw: &str) -> R<Value> {
    Ok(serde_yaml::from_str(raw)?)
}
fn engine_copy(dir: &Path) -> R<PathBuf> {
    let path = dir.join("fixture-engine");
    fs::copy(std::env::current_exe()?, &path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(dir.join("geoip.metadb"), b"synthetic-geo-only")?;
    Ok(path)
}

async fn compiler(out: &mut Vec<Value>, dir: &Path) -> R<()> {
    let opts = options();
    for profile in [DnsProfile::Cn, DnsProfile::Global] {
        let team = sample(profile);
        let report = required(
            out,
            "F-0004",
            "合法团队夹具编译成功",
            compile_runtime_config(&team, None, &opts),
        )?;
        let doc = yaml_json(&report.runtime_yaml)?;
        let dns = if profile == DnsProfile::Cn {
            json!(["223.5.5.5", "119.29.29.29"])
        } else {
            json!(["1.1.1.1", "8.8.8.8"])
        };
        record(
            out,
            "F-0004",
            "地区 DNS 与无订阅 DIRECT 回退",
            json!([dns, "MATCH,DIRECT"]),
            json!([
                doc["dns"]["default-nameserver"],
                doc["rules"].as_array().and_then(|a| a.last())
            ]),
        );
        record(
            out,
            "F-0004",
            "顶层模板和 VLESS 字段按独立夹具映射",
            json!([
                "rule",
                false,
                false,
                true,
                false,
                false,
                "TEAM-CLAUDE-EXIT",
                "vless",
                "203.0.113.24",
                443,
                "xtls-rprx-vision"
            ]),
            json!([
                doc["mode"],
                doc["ipv6"],
                doc["allow-lan"],
                doc["tun"]["enable"],
                doc["geo-auto-update"],
                doc["dns"]["ipv6"],
                doc["proxies"][0]["name"],
                doc["proxies"][0]["type"],
                doc["proxies"][0]["server"],
                doc["proxies"][0]["port"],
                doc["proxies"][0]["flow"]
            ]),
        );
        let rules = doc["rules"].as_array().ok_or("missing rules")?;
        let correct = team.constraints.claude_domains.iter().all(|d| {
            let quic = json!(format!(
                "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT"
            ));
            let route = json!(format!("DOMAIN-SUFFIX,{d},TEAM-CLAUDE-EXIT"));
            match (
                rules.iter().position(|r| r == &quic),
                rules.iter().position(|r| r == &route),
            ) {
                (Some(q), Some(r)) => q < r,
                _ => false,
            }
        });
        record(
            out,
            "F-0004",
            "全部保护域 QUIC 在固定出口规则前且探针 DNS 受管",
            json!([
                true,
                "https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT",
                "IP-CIDR,203.0.113.24/32,DIRECT,no-resolve"
            ]),
            json!([
                correct,
                doc["dns"]["nameserver-policy"]["probe.example.test"],
                rules[0]
            ]),
        );
    }
    let personal = format!("{PERSONAL}\nipv6: true\nmixed-port: 7890\nproxy-providers:\n  unused: {{type: file, path: fixture-unused}}\n");
    let team = sample(DnsProfile::Cn);
    let report = required(
        out,
        "F-0005",
        "合法静态订阅夹具编译成功",
        compile_runtime_config(&team, Some(&personal), &opts),
    )?;
    let doc = yaml_json(&report.runtime_yaml)?;
    record(
        out,
        "F-0005",
        "保留个人组和规则并剥离端口与 provider",
        json!([3, "Daily", "MATCH,Daily", false, true, true, 1]),
        json!([
            doc["proxies"].as_array().map(Vec::len),
            doc["proxy-groups"][0]["name"],
            doc["rules"].as_array().and_then(|x| x.last()),
            doc["ipv6"],
            doc.get("mixed-port").is_none(),
            doc.get("proxy-providers").is_none(),
            report.stripped_proxy_providers_count
        ]),
    );
    record(
        out,
        "F-0005",
        "普通语法错误拒绝且 Debug 不回显敏感字段",
        json!([true, true]),
        json!([
            compile_runtime_config(&team, Some("proxies: ["), &opts).is_err(),
            !format!("{opts:?} {report:?}").contains("fixture-controller-secret")
                && !format!("{report:?}").contains("fixture-only")
        ]),
    );
    let engine = engine_copy(dir)?;
    let target = dir.join("runtime.fixture");
    required(
        out,
        "F-0006",
        "合法配置通过替身校验并原子写入",
        validate_and_atomic_write(&engine, dir, &target, &report.runtime_yaml),
    )?;
    let good = fs::read(&target)?;
    let rejected = validate_and_atomic_write(&engine, dir, &target, "broken: [");
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&target)?.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0;
    record(
        out,
        "F-0006",
        "替身校验后精确写入，错误 YAML 保留旧字节及 0600",
        json!([true, true, true, 384]),
        json!([
            good == report.runtime_yaml.as_bytes(),
            rejected.is_err(),
            fs::read(&target)? == good,
            mode
        ]),
    );
    let hash = compute_file_sha256(&engine, "fixture")?;
    let geo = compute_file_sha256(&dir.join("geoip.metadb"), "fixture")?;
    let manifest = IntegrityManifest {
        mihomo_sha256: hash,
        geoip_metadb_sha256: geo,
        geosite_dat_sha256: None,
        enforce_unix_permissions: true,
    };
    let valid = verify_integrity_manifest(&engine, dir, &manifest).is_ok();
    fs::write(dir.join("geoip.metadb"), b"different-synthetic-geo")?;
    record(
        out,
        "F-0017",
        "独立文件清单接受匹配摘要并拒绝不匹配 Geo",
        json!([true, true]),
        json!([
            valid,
            verify_integrity_manifest(&engine, dir, &manifest).is_err()
        ]),
    );
    Ok(())
}

struct FixtureProbe {
    count: AtomicUsize,
}
impl ExitProbeRunner for FixtureProbe {
    fn run_round<'a>(
        &'a self,
        _: &'a [String],
        ip: Ipv4Addr,
    ) -> Pin<Box<dyn Future<Output = ProbeRoundOutcome> + Send + 'a>> {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if n == 1 || n == 2 {
                ProbeRoundOutcome::AllFailed {
                    failures: vec!["fixture unavailable".into()],
                }
            } else {
                ProbeRoundOutcome::Matched {
                    observed_ip: ip,
                    host: "probe.example.test".into(),
                }
            }
        })
    }
}
struct FixtureEnv {
    disable: AtomicUsize,
    stop: AtomicUsize,
}
impl EnvOperations for FixtureEnv {
    #[cfg(target_os = "macos")]
    fn flclash_sample(&self, _: std::time::Instant) -> guard_service::flclash::Sample {
        guard_service::flclash::Sample {
            console: Some((501, 1, 1)),
            complete: true,
            ..Default::default()
        }
    }

    fn inspect(&self, _: Option<u32>, _: u16, _: &[PathBuf]) -> EnvInspectResult {
        EnvInspectResult {
            system_proxy_enabled: false,
            conflict_processes: vec![],
            tun_interfaces: vec!["fixture-tun".into()],
            legacy_rollout_findings: vec![],
        }
    }
    fn disable_system_proxy(&self) -> Result<(), ServiceError> {
        self.disable.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn stop_legacy_singbox(&self) -> Result<Vec<u32>, ServiceError> {
        self.stop.fetch_add(1, Ordering::SeqCst);
        Ok(vec![42424])
    }
}
fn config(dir: &Path, key: ed_key::Key, engine: PathBuf) -> R<ServiceConfig> {
    Ok(ServiceConfig {
        ipc: IpcConfig {
            endpoint: dir.join("ipc.sock").to_string_lossy().into(),
            ..IpcConfig::default()
        },
        peer_auth: PeerAuthConfig {
            allowed_executables: vec![std::env::current_exe()?],
        },
        verifying_key: key,
        validation_policy: ValidationPolicy::allow_documentation(),
        allow_documentation_ips_in_compiler: true,
        integrity: IntegrityManifest {
            mihomo_sha256: compute_file_sha256(&engine, "fixture")?,
            geoip_metadb_sha256: compute_file_sha256(&dir.join("geoip.metadb"), "fixture")?,
            geosite_dat_sha256: None,
            enforce_unix_permissions: true,
        },
        mihomo_bin: engine,
        data_dir: dir.into(),
        runtime_yaml_path: dir.join("runtime.fixture"),
        teamkey_path: dir.join("sealed.fixture"),
        fetcher_policy: FetcherPolicy::strict(),
        probe: ProbeConfig {
            patrol_interval: Duration::from_secs(3600),
            ..ProbeConfig::default()
        },
        mihomo_startup_timeout: Duration::from_secs(5),
        mihomo_stop_grace_period: Duration::from_secs(2),
        legacy_singbox_port: 1,
        shell_profile_paths: vec![],
        enforce_precheck_conflicts: true,
    })
}
// The concrete verifying-key type is the public API's own dependency type.
mod ed_key {
    pub type Key = ed25519_dalek::VerifyingKey;
}

#[cfg(unix)]
async fn rpc(path: &Path, method: &str, params: Option<Value>) -> R<Value> {
    let mut req = json!({"jsonrpc":"2.0", "id":24, "method":method});
    if let Some(p) = params {
        req["params"] = p;
    }
    let stream = tokio::net::UnixStream::connect(path).await?;
    let (read, mut write) = stream.into_split();
    write.write_all(format!("{req}\n").as_bytes()).await?;
    let mut line = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        BufReader::new(read).read_line(&mut line),
    )
    .await??;
    Ok(serde_json::from_str(&line)?)
}

#[cfg(unix)]
async fn ipc(out: &mut Vec<Value>, dir: &Path) -> R<()> {
    let (signing, verifying) = generate_keypair()?;
    let engine = engine_copy(dir)?;
    let cfg = config(dir, verifying, engine)?;
    let env = Arc::new(FixtureEnv {
        disable: AtomicUsize::new(0),
        stop: AtomicUsize::new(0),
    });
    let probe = Arc::new(FixtureProbe {
        count: AtomicUsize::new(0),
    });
    let svc = Arc::new(GuardService::with_hooks(
        cfg.clone(),
        probe.clone(),
        env.clone(),
    )?);
    let path = PathBuf::from(&cfg.ipc.endpoint);
    let listener = bind_unix_listener(&path, 0o600)?;
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_unix_listener(listener, svc.clone(), rx));
    // Cleanup runs on both the ordinary and error path.
    let result: R<()> = async {
        let status = rpc(&path, "service.status", None).await?;
        record(out, "F-0008", "真实 Unix IPC 保留 JSON-RPC id 和版本", json!(["2.0", 24]), json!([status["jsonrpc"],status["id"]]));
        record(out, "F-0009", "初始 STOPPED 无 TUN/进程/控制密钥", json!(["STOPPED",false,null,true]),
            json!([status["result"]["state"], status["result"]["tun_up"], status["result"]["mihomo_pid"], status["result"].get("controller_secret").is_none()]));
        let unknown = rpc(&path, "fixture.unknown", None).await?;
        let bad = rpc(&path, "teamkey.import", Some(json!({}))).await?;
        record(out, "F-0008", "未知方法及缺参各返回协议错误", json!([-32601,-32602]), json!([unknown["error"]["code"],bad["error"]["code"]]));
        let missing = rpc(&path, "tunnel.start", Some(json!({}))).await?;
        record(out, "F-0011", "未导入团队凭证不能启动", json!(-32002), missing["error"]["code"].clone());
        let team = sample(DnsProfile::Global);
        let sealed = seal_teamkey_to_json_with_policy(&team, &signing, ValidationPolicy::allow_documentation())?;
        let import = rpc(&path, "teamkey.import", Some(json!({"raw_bytes_b64":STANDARD.encode(&sealed)}))).await?;
        let reopened = GuardService::with_hooks(cfg.clone(), probe.clone(), env.clone())?;
        record(out, "F-0010", "验签导入持久化并由新服务读取相同成员", json!([true,"runtime-fixture",true,"runtime-fixture"]),
            json!([import["result"]["ok"], import["result"]["member_name"], fs::read(&cfg.teamkey_path)? == sealed.as_bytes(), reopened.service_status().await.active_member]));
        let rejected = rpc(&path, "teamkey.import", Some(json!({"raw_bytes_b64":STANDARD.encode("{}")}))).await?;
        record(out, "F-0010", "无效容器拒绝且保留已验签缓存", json!([true,true]),
            json!([rejected.get("error").is_some(), fs::read(&cfg.teamkey_path)? == sealed.as_bytes()]));
        let start = rpc(&path, "tunnel.start", Some(json!({"personal_yaml_opt":PERSONAL}))).await?;
        let status = rpc(&path, "service.status", None).await?;
        record(out, "F-0011", "替身控制器和注入探针成功后 READY", json!([true,"READY",true,true]),
            json!([start["result"]["ok"],start["result"]["state"],status["result"]["tun_up"],status["result"]["mihomo_pid"].is_number()]));
        let groups = rpc(&path, "proxies.list", None).await?;
        record(out, "F-0013", "仅公开个人 Selector 和可选成员", json!([{ "name":"Daily","type":"Selector","now":"fixture-a","all":["fixture-a","fixture-b"] }]), groups["result"]["groups"].clone());
        let selected = rpc(&path,"proxies.select",Some(json!({"group":"Daily","proxy":"fixture-b"}))).await?;
        let groups = rpc(&path,"proxies.list",None).await?;
        let denied = rpc(&path,"proxies.select",Some(json!({"group":"Daily","proxy":"TEAM-CLAUDE-EXIT"}))).await?;
        let unchanged = rpc(&path,"proxies.list",None).await?;
        record(out,"F-0013","切换个人成员可读回，拒绝保留目标且选择不变",json!([true,"fixture-b",-32003,"fixture-b"]),
            json!([selected["result"]["ok"],groups["result"]["groups"][0]["now"],denied["error"]["code"],unchanged["result"]["groups"][0]["now"]]));
        let apply = rpc(&path,"subscription.apply",Some(json!({"personal_yaml":PERSONAL.replace("fixture-only","fixture-updated")}))).await?;
        let before = fs::read(&cfg.runtime_yaml_path)?;
        let failed = rpc(&path,"subscription.apply",Some(json!({"personal_yaml":PERSONAL.replace("fixture-a","FixtureRejectReload")}))).await?;
        record(out,"F-0012","有效订阅更新落盘，替身明确拒绝重载后恢复旧字节",json!([true,true,true,true]),
            json!([apply["result"]["ok"],String::from_utf8_lossy(&before).contains("fixture-updated"),failed.get("error").is_some(),fs::read(&cfg.runtime_yaml_path)? == before]));
        let inspect = rpc(&path,"env.inspect",None).await?;
        record(out,"F-0014","env.inspect 返回注入环境快照",json!({"system_proxy_enabled":false,"conflict_processes":[],"tun_interfaces":["fixture-tun"],"legacy_rollout_findings":[]}),inspect["result"].clone());
        let disable = rpc(&path,"env.disable_system_proxy",None).await?;
        let stop = rpc(&path,"env.stop_legacy_singbox",None).await?;
        record(out,"F-0015","环境操作只调用合成 hook 各一次并返回结果",json!([true,[42424],1,1]),
            json!([disable["result"]["ok"],stop["result"]["stopped_pids"],env.disable.load(Ordering::SeqCst),env.stop.load(Ordering::SeqCst)]));
        let diagnostic = rpc(&path,"diagnostics.bundle",None).await?;
        let raw = diagnostic.to_string();
        let runtime = yaml_json(&String::from_utf8(before)?)?;
        let secrets = [&team.relay.uuid, &team.relay.public_key, &team.relay.short_id, "fixture-token", runtime["secret"].as_str().unwrap_or("")];
        record(out,"F-0016","诊断 7 类检查可解析且不含合成凭证/探针 token/控制密钥",json!([7,true,true]),
            json!([diagnostic["result"]["checks"].as_array().map(Vec::len),secrets.iter().all(|s| !raw.contains(*s)),raw.contains("新加坡固定出口")]));
        let first = svc.run_probe_patrol_once().await?;
        let first_state = svc.service_status().await.state;
        let second = svc.run_probe_patrol_once().await?;
        let second_state = svc.service_status().await.state;
        let recovery = svc.run_probe_patrol_once().await?;
        record(out,"F-0020","注入巡检两轮失败 ALERT，匹配恢复 READY",json!([true,"READY",true,"ALERT",true,"READY"]),
            json!([matches!(first,ProbeDecision::DegradedWarning(_)),first_state,matches!(second,ProbeDecision::Alert(_)),second_state,matches!(recovery,ProbeDecision::Healthy),svc.service_status().await.state]));
        let stopped = rpc(&path,"tunnel.stop",Some(json!({"force":false}))).await?;
        let status = rpc(&path,"service.status",None).await?;
        record(out,"F-0011","停止后 STOPPED 且无受管进程，回环控制器关闭",json!([true,"STOPPED",false,null,true]),
            json!([stopped["result"]["ok"],status["result"]["state"],status["result"]["tun_up"],status["result"]["mihomo_pid"],
                tokio::net::TcpStream::connect(runtime["external-controller"].as_str().ok_or("controller missing")?).await.is_err()]));
        Ok(())
    }.await;
    let cleanup = svc.tunnel_stop(TunnelStopParams { force: true }).await;
    let _ = tx.send(true);
    task.await?;
    cleanup?;
    result?;
    // Separate empty allowlist verifies a real peer rejection before dispatch.
    let mut cfg = cfg;
    cfg.peer_auth.allowed_executables.clear();
    let denied_path = dir.join("denied.sock");
    let denied = Arc::new(GuardService::with_hooks(cfg, probe, env)?);
    let (tx, rx) = watch::channel(false);
    let listener = bind_unix_listener(&denied_path, 0o600)?;
    let task = tokio::spawn(serve_unix_listener(listener, denied, rx));
    let stream = tokio::net::UnixStream::connect(&denied_path).await?;
    let mut line = String::new();
    let read = tokio::time::timeout(
        Duration::from_secs(3),
        BufReader::new(stream).read_line(&mut line),
    )
    .await;
    let _ = tx.send(true);
    task.await?;
    read??;
    let response: Value = serde_json::from_str(&line)?;
    record(
        out,
        "F-0008",
        "空允许列表拒绝真实 socket 对端",
        json!(-32001),
        response["error"]["code"].clone(),
    );
    Ok(())
}

async fn network(out: &mut Vec<Value>, dir: &Path) -> R<()> {
    // All numeric endpoints belong to this fixture. No domain resolution or external dial.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let mut bytes = [0; 4096];
            let n = conn.read(&mut bytes).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&bytes[..n]);
            let body = if raw.starts_with("GET /good ") {
                "198.51.100.24\n"
            } else {
                "unavailable"
            };
            let code = if raw.starts_with("GET /good ") {
                "200 OK"
            } else {
                "503 Unavailable"
            };
            let _ = conn
                .write_all(
                    format!(
                        "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    let result: R<()> = async {
        let fetcher = ConstrainedFetcher::new(FetcherPolicy::strict());
        let refused = fetcher
            .fetch_bytes(&format!("http://127.0.0.1:{port}/good"))
            .await;
        record(
            out,
            "F-0018",
            "生产下载策略拒绝 loopback 且夹具未收到连接",
            json!([true, 0]),
            json!([
                matches!(refused, Err(ServiceError::Fetch(_))),
                requests.load(Ordering::SeqCst)
            ]),
        );
        let expanded = fetcher.expand_personal_subscription(PERSONAL).await?;
        record(
            out,
            "F-0018",
            "无远程 provider 的静态订阅不发请求并保持语义",
            json!([true, 0, 0]),
            json!([
                yaml_json(&expanded.yaml)? == yaml_json(PERSONAL)?,
                expanded.expanded_proxy_providers,
                requests.load(Ordering::SeqCst)
            ]),
        );
        let runner = HttpExitProbeRunner::new(Duration::from_secs(2));
        let urls = vec![
            format!("http://127.0.0.1:{port}/bad"),
            format!("http://127.0.0.1:{port}/good"),
        ];
        let matched = runner.execute_round(&urls, "198.51.100.24".parse()?).await;
        record(
            out,
            "F-0020",
            "真实 HTTP 客户端主失败后备返回预期 IPv4",
            json!([true, 2]),
            json!([
                matches!(matched, ProbeRoundOutcome::Matched { .. }),
                requests.load(Ordering::SeqCst)
            ]),
        );
        let mismatch = runner
            .execute_round(&urls[1..], "198.51.100.25".parse()?)
            .await;
        record(
            out,
            "F-0020",
            "错误出口明确返回 IpMismatch",
            json!(true),
            json!(matches!(mismatch, ProbeRoundOutcome::IpMismatch { .. })),
        );
        let profile = dir.join("shell.fixture");
        fs::write(
            &profile,
            "# fixture\nexport HTTP_PROXY=http://127.0.0.1:17890\n",
        )?;
        let found = inspect_shell_profile_for_legacy_rollout(&profile, 17890);
        fs::write(&profile, "# no wrapper\n")?;
        let clear = inspect_shell_profile_for_legacy_rollout(&profile, 17890);
        record(
            out,
            "F-0014",
            "合成 profile 和系统输出解析识别正反样本",
            json!([true, true, true, false, ["Wi-Fi"], 1, 1]),
            json!([
                found.is_some(),
                clear.is_none(),
                parse_scutil_proxy_output("HTTPEnable : 1"),
                parse_scutil_proxy_output("HTTPEnable : 0"),
                parse_networksetup_services("An asterisk denotes disabled\nWi-Fi\n*Disabled\n"),
                parse_ps_conflicts(
                    "24 /Applications/Mihomo Party.app/Contents/MacOS/mihomo-party",
                    1,
                    None
                )
                .len(),
                parse_windows_tasklist_conflicts(
                    "\"sing-box.exe\",\"24\",\"Console\",\"1\",\"42 K\"",
                    1,
                    None
                )
                .len()
            ]),
        );
        Ok(())
    }
    .await;
    server.abort();
    let _ = server.await;
    result
}

// Independent harmless child process. Parses YAML and exposes a loopback controller;
// it never instantiates a TUN, edits routes/DNS/proxies, resolves or contacts a host.
async fn fixture_engine(args: &[String]) -> R<()> {
    let index = args.iter().position(|s| s == "-f").ok_or("missing -f")?;
    let path = PathBuf::from(args.get(index + 1).ok_or("missing path")?);
    let doc = yaml_json(&fs::read_to_string(&path)?)?;
    if args.iter().any(|s| s == "-t") {
        return Ok(());
    }
    let address = doc["external-controller"]
        .as_str()
        .ok_or("missing controller")?;
    if !address.starts_with("127.0.0.1:") {
        return Err("non-loopback controller".into());
    }
    let secret = doc["secret"].as_str().ok_or("missing secret")?;
    let listener = TcpListener::bind(address).await?;
    let mut selected = "fixture-a".to_string();
    loop {
        let (conn, _) = listener.accept().await?;
        let (read, mut write) = conn.into_split();
        let mut reader = BufReader::new(read);
        let mut first = String::new();
        reader.read_line(&mut first).await?;
        let mut auth = false;
        let mut len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                if key.eq_ignore_ascii_case("authorization") {
                    auth = value.trim() == format!("Bearer {secret}");
                }
                if key.eq_ignore_ascii_case("content-length") {
                    len = value.trim().parse()?;
                }
            }
        }
        if len > 8192 {
            return Err("fixture body limit".into());
        }
        let mut body = vec![0; len];
        reader.read_exact(&mut body).await?;
        let (status, response) = if !auth {
            (401, json!({"error":"unauthorized"}))
        } else if first.starts_with("GET /version ") {
            (200, json!({"version":"fixture-only"}))
        } else if first.starts_with("GET /proxies ") {
            (
                200,
                json!({"proxies":{
            "TEAM-CLAUDE-EXIT":{"type":"Vless"},"GLOBAL":{"type":"Selector","all":["DIRECT"]},
            "Daily":{"type":"Selector","now":selected,"all":["fixture-a","fixture-b","TEAM-CLAUDE-EXIT","DIRECT"]}}}),
            )
        } else if first.starts_with("PUT /proxies/Daily ") {
            selected = serde_json::from_slice::<Value>(&body)?["name"]
                .as_str()
                .ok_or("missing name")?
                .to_string();
            (200, json!({}))
        } else if first.starts_with("PUT /configs?") {
            if fs::read_to_string(&path)?.contains("FixtureRejectReload") {
                (500, json!({"error":"fixture rejection"}))
            } else {
                (200, json!({}))
            }
        } else {
            (404, json!({}))
        };
        let body = response.to_string();
        write.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await?;
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "-t" || s == "-d") {
        std::process::exit(if fixture_engine(&args).await.is_ok() {
            0
        } else {
            1
        });
    }
    let mut checks = vec![];
    let result: R<()> = if let (Some(suite), Some(dir)) = (args.first(), args.get(1)) {
        let dir = PathBuf::from(dir);
        match suite.as_str() {
            "compiler" => compiler(&mut checks, &dir).await,
            #[cfg(unix)]
            "ipc" => ipc(&mut checks, &dir).await,
            "network" => network(&mut checks, &dir).await,
            _ => Err("unsupported suite/platform".into()),
        }
    } else {
        Err("missing suite/directory".into())
    };
    let failed = checks.iter().any(|c| c["passed"] == false);
    let (status, code) = if failed {
        ("FAIL", 1)
    } else if result.is_err() || checks.is_empty() {
        ("UNVERIFIED", 2)
    } else {
        ("PASS", 0)
    };
    // Product errors are not dumped: they could contain runtime details. Check actuals above
    // retain non-sensitive contract observations; unexpected setup errors remain unverified.
    let reason = if result.is_err() {
        "夹具未完成全部观察；已完成断言保留，不计为通过"
    } else {
        ""
    };
    if let Err(err) = result {
        eprintln!("fixture error: {err}");
    }
    println!(
        "{}",
        json!({"status":status,"checks":checks,"reason":reason})
    );
    std::process::exit(code);
}
