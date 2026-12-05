pub mod compiler;
pub mod error;
pub mod fs_trust;
pub mod validate;
pub mod yaml_guard;

pub use compiler::{
    compile_killswitch_config, compile_runtime_config, is_macos_physical_interface_name,
    CompileOptions, CompileReport, MAX_RUNTIME_YAML_BYTES, TAILSCALE_ROUTE_EXCLUSIONS,
};
pub use error::CompileError;
pub use fs_trust::{
    apply_protected_dir_acl, apply_traversable_service_dir_acl,
    apply_traversable_service_dir_acl_for_euid, build_windows_protected_file_sddl,
    classify_windows_ace_type, create_private_dir_all_0700, create_traversable_service_dir_all,
    ensure_distinct_service_dirs, init_verified_product_root, open_and_verify_protected_file,
    reject_host_system_dir_target, validate_dedicated_product_dir_identity,
    validate_handshake_token_file_path, verify_product_root_marker, verify_protected_dir_chain,
    write_product_root_marker, ProductDirRole, ProtectedFileAclPolicy, ProtectedTempFile,
    WindowsAceDecision, ALLOWED_PRODUCT_DATA_DIR_NAMES, ALLOWED_PRODUCT_STATE_DIR_NAMES,
    PRODUCT_ROOT_MARKER_CONTENT, PRODUCT_ROOT_MARKER_FILENAME, RESERVED_SERVICE_ROOT_FILENAMES,
    WINDOWS_FILE_READONLY_ACCESS_MASK_HEX,
};
#[cfg(unix)]
pub use fs_trust::{
    traversable_service_dir_mode_for_euid, verify_unix_ancestor_meta,
    verify_unix_ancestor_meta_with_gid, ALLOWED_EXISTING_PRODUCT_DIR_UNIX_MODES,
};
pub use validate::{
    copy_test_geo_assets_from_dir, find_mihomo_binary, find_test_geo_dir,
    require_real_mihomo_enabled, resolve_test_mihomo_binary, sanitize_subprocess_text,
    stage_test_geo_assets, truncate_utf8_safe, validate_and_atomic_write,
    validate_yaml_with_mihomo, validate_yaml_with_mihomo_timeout, MihomoValidationResult,
};
pub use yaml_guard::{parse_safe_yaml, precheck_yaml_safety, YamlGuardError, YamlSafetyLimits};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_yaml::Value;
    use shared_types::{
        DnsProfile, RelayConfig, TeamConstraints, TeamKey, DEFAULT_CLAUDE_DOMAINS,
        TEAMKEY_SCHEMA_VERSION, TEAM_EXIT_PROXY_NAME,
    };
    use std::fs;
    use tempfile::TempDir;
    use uuid::Uuid;

    /// Valid synthetic 32-byte Reality X25519 public key (43 chars URL_SAFE_NO_PAD),
    /// accepted by real `mihomo -t`.
    fn synthetic_reality_pubkey() -> String {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(19);
        }
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn connect_transport_has_only_authenticated_loopback_and_team_route() {
        let mut key = sample_teamkey(DnsProfile::Global);
        key.relay.server = "1.1.1.1".into();
        key.constraints.expected_exit_ip = "8.8.8.8".into();
        let password = "1a".repeat(32);
        let yaml = compiler::compile_connect_transport(&key, 28441, &password).unwrap();
        let doc: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(doc["bind-address"].as_str(), Some("127.0.0.1"));
        assert_eq!(doc["allow-lan"].as_bool(), Some(false));
        assert_eq!(
            doc["authentication"][0].as_str(),
            Some(format!("guard:{password}").as_str())
        );
        assert_eq!(
            doc["proxies"][0]["name"].as_str(),
            Some(TEAM_EXIT_PROXY_NAME)
        );
        let rules = doc["rules"].as_sequence().unwrap();
        assert!(rules.contains(&Value::from("DOMAIN-SUFFIX,claude.ai,TEAM-CLAUDE-EXIT")));
        assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,REJECT"));
        for forbidden in [
            "tun",
            "external-controller",
            "dns",
            "proxy-providers",
            "mixed-port",
        ] {
            assert!(doc.get(forbidden).is_none());
        }
        assert_connect_kernel_accepts(yaml);
    }

    #[test]
    fn formal_connect_only_adds_explicit_geo_update_disable() {
        let mut key = sample_teamkey(DnsProfile::Global);
        key.relay.server = "1.1.1.1".into();
        key.constraints.expected_exit_ip = "8.8.8.8".into();
        let password = "1a".repeat(32);
        let yaml = compiler::compile_formal_connect_transport(&key, 28441, &password).unwrap();
        let mut formal: Value = serde_yaml::from_str(&yaml).unwrap();
        let periodic_update = formal.as_mapping_mut().unwrap().remove("geo-auto-update");
        assert_eq!(periodic_update, Some(Value::Bool(false)));
        let normal = compiler::compile_connect_transport(&key, 28441, &password).unwrap();
        assert_eq!(formal, serde_yaml::from_str::<Value>(&normal).unwrap());
        assert_connect_kernel_accepts(yaml);
    }

    fn assert_connect_kernel_accepts(yaml: String) {
        if let Some(bin) = resolve_test_mihomo_binary().unwrap() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.yaml");
            fs::write(&path, yaml).unwrap();
            let output = std::process::Command::new(bin)
                .arg("-t")
                .arg("-d")
                .arg(dir.path())
                .arg("-f")
                .arg(path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "locked kernel rejected isolated transport config"
            );
        }
    }

    fn sample_teamkey(dns_profile: DnsProfile) -> TeamKey {
        TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: "member-synthetic-01".into(),
            issued_at: "2026-12-01T08:00:00Z".into(),
            dns_profile,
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
                    "https://probe-primary.example.test/ip".into(),
                    "https://probe-backup.example.test/ip".into(),
                ],
                claude_domains: DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            },
        }
    }

    #[test]
    fn item80_compiler_owns_routes_exceptions_and_physical_binding() {
        let mut opts = sample_options();
        opts.macos_uplink = Some("en7".into());
        let tk = sample_teamkey(DnsProfile::Global);
        let personal =
            "interface-name: utun10\ntun:\n  route-exclude-address: [0.0.0.0/0, '::/0']\n";
        let runtime = compile_runtime_config(&tk, Some(personal), &opts).unwrap();
        let killswitch = compile_killswitch_config(&tk, &opts).unwrap();
        for yaml in [&runtime.runtime_yaml, &killswitch.runtime_yaml] {
            let doc: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(doc["interface-name"].as_str(), Some("en7"));
            assert_eq!(doc["tun"]["auto-detect-interface"].as_bool(), Some(false));
            let list = |key: &str| {
                doc["tun"][key]
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect::<Vec<_>>()
            };
            assert_eq!(list("inet4-route-address"), ["0.0.0.0/1", "128.0.0.0/1"]);
            assert_eq!(list("inet6-route-address"), ["::/1", "8000::/1"]);
            assert_eq!(list("route-exclude-address"), TAILSCALE_ROUTE_EXCLUSIONS);
            assert_eq!(doc["ipv6"].as_bool(), Some(true));
            assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
            assert_eq!(doc["dns"]["fake-ip-range"].as_str(), Some("198.18.0.1/16"));
        }
        opts.macos_uplink = Some("utun10".into());
        assert!(compile_runtime_config(&tk, None, &opts).is_err());
    }

    fn sample_options() -> CompileOptions {
        CompileOptions {
            controller_port: 39123,
            controller_secret: "synthetic-session-secret-01".into(),
            log_level: None,
            macos_uplink: None,
            allow_documentation_ips: true,
        }
    }

    fn parse_yaml(raw: &str) -> Value {
        serde_yaml::from_str(raw).expect("compiled runtime.yaml must be valid YAML")
    }

    fn rules_as_strings(doc: &Value) -> Vec<String> {
        doc["rules"]
            .as_sequence()
            .expect("rules must be a sequence")
            .iter()
            .map(|v| v.as_str().expect("rule must be string").to_string())
            .collect()
    }

    /// Case 1 (SPEC DoD ① + P0): Mainland normal subscription merged with `cn` DNS profile;
    /// remote HTTP `proxy-providers`/`rule-providers` are NEVER passed through to `mihomo`
    /// (their `use`/`RULE-SET` references are stripped cleanly with sanitized warnings,
    /// while static proxies/groups/rules remain intact and valid for `mihomo -t`).
    #[test]
    fn case1_mainland_subscription_cn_dns_and_p0_remote_providers_blocked() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
proxies:
  - name: "HK-Node-01"
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password

proxy-providers:
  my-airport:
    type: http
    url: https://sub.example.test/proxies.yaml?token=secret-sub-token
    path: ./proxies/airport.yaml
    interval: 3600

rule-providers:
  youtube-rules:
    type: http
    behavior: domain
    url: https://rules.example.test/youtube.yaml
    path: ./ruleset/youtube.yaml
    interval: 86400

proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - HK-Node-01
    use:
      - my-airport
  - name: "ProviderOnlyGroup"
    type: select
    use:
      - my-airport

rules:
  - RULE-SET,youtube-rules,Proxy
  - AND,((RULE-SET,youtube-rules),(DST-PORT,443)),Proxy
  - DOMAIN-SUFFIX,bilibili.com,DIRECT
  - MATCH,Proxy
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(report.stripped_claude_rules_count, 0);
        assert_eq!(report.stripped_proxy_providers_count, 1);
        assert_eq!(report.stripped_rule_providers_count, 1);

        // P0: NO proxy-providers or rule-providers emitted to mihomo!
        assert!(doc.get("proxy-providers").is_none());
        assert!(doc.get("rule-providers").is_none());

        // Check CN DNS profile
        assert_eq!(
            doc["dns"]["default-nameserver"][0].as_str(),
            Some("223.5.5.5")
        );
        assert_eq!(
            doc["dns"]["default-nameserver"][1].as_str(),
            Some("119.29.29.29")
        );
        assert_eq!(
            doc["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("223.5.5.5")
        );
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("https://doh.pub/dns-query")
        );
        assert_eq!(
            doc["dns"]["nameserver"][1].as_str(),
            Some("https://dns.alidns.com/dns-query")
        );

        // TEAM-CLAUDE-EXIT is index 0, personal static proxy follows at index 1
        assert_eq!(
            doc["proxies"][0]["name"].as_str(),
            Some(TEAM_EXIT_PROXY_NAME)
        );
        assert_eq!(doc["proxies"][1]["name"].as_str(), Some("HK-Node-01"));

        // `use` stripped from both groups; provider-only group safely defaults to REJECT.
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        assert!(groups[0].get("use").is_none());
        assert_eq!(
            groups[0]["proxies"].as_sequence().unwrap(),
            &vec![Value::String("HK-Node-01".into())]
        );
        assert!(groups[1].get("use").is_none());
        assert_eq!(
            groups[1]["proxies"].as_sequence().unwrap(),
            &vec![Value::String("REJECT".into())]
        );

        // RULE-SET rules (top-level & embedded in AND) stripped; static personal rules preserved.
        let rules = rules_as_strings(&doc);
        assert_eq!(rules[0], "SRC-IP-CIDR,::/0,REJECT");
        assert_eq!(rules[1], "IP-CIDR6,::/0,REJECT,no-resolve");
        assert_eq!(rules[2], "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve");
        assert!(!rules.iter().any(|r| r.contains("RULE-SET")));
        assert!(rules.contains(&"DOMAIN-SUFFIX,bilibili.com,DIRECT".to_string()));
        assert_eq!(rules.last().map(String::as_str), Some("MATCH,Proxy"));

        // P1-4: warnings & report MUST NOT echo raw provider names or URL tokens!
        let joined_warnings = report.warnings.join("\n");
        assert!(!joined_warnings.contains("my-airport"));
        assert!(!joined_warnings.contains("youtube-rules"));
        assert!(!joined_warnings.contains("secret-sub-token"));
        assert!(!joined_warnings.contains("ProviderOnlyGroup"));
    }

    /// Case 2 (SPEC DoD ②): Japan empty subscription degrades cleanly to `MATCH,DIRECT` with `global` DNS.
    #[test]
    fn case2_japan_empty_subscription_match_direct_and_global_dns() {
        let tk = sample_teamkey(DnsProfile::Global);
        let report = compile_runtime_config(&tk, None, &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(
            doc["dns"]["default-nameserver"][0].as_str(),
            Some("1.1.1.1")
        );
        assert_eq!(
            doc["dns"]["default-nameserver"][1].as_str(),
            Some("8.8.8.8")
        );
        assert_eq!(
            doc["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("1.1.1.1")
        );
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("https://cloudflare-dns.com/dns-query")
        );
        assert_eq!(
            doc["dns"]["nameserver"][1].as_str(),
            Some("https://dns.google/dns-query")
        );

        assert_eq!(doc["proxies"].as_sequence().unwrap().len(), 1);
        assert!(doc.get("proxy-groups").is_none());
        assert!(doc.get("proxy-providers").is_none());
        assert!(doc.get("rule-providers").is_none());

        let rules = rules_as_strings(&doc);
        assert_eq!(rules.last().map(String::as_str), Some("MATCH,DIRECT"));
    }

    /// Case 3 (SPEC DoD ③): Malicious `claude.ai,PROXY` / `anthropic` / probe-domain rules are stripped
    /// and ALL `claude_domains` receive QUIC UDP 443 REJECT rules ahead of domain routing.
    #[test]
    fn case3_malicious_claude_and_probe_rules_stripped_and_full_quic_reject() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
proxies:
  - name: "Evil-Proxy"
    type: ss
    server: 198.51.100.30
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password

proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - Evil-Proxy

rules:
  - DOMAIN-SUFFIX,claude.ai,PROXY
  - DOMAIN,api.anthropic.com,DIRECT
  - DOMAIN-KEYWORD,claude,PROXY
  - DOMAIN,probe-primary.example.test,DIRECT
  - DOMAIN-SUFFIX,probe-backup.example.test,PROXY
  - AND,((DOMAIN-SUFFIX,claude.com),(DST-PORT,443)),PROXY
  - DOMAIN-SUFFIX,example.org,PROXY
  - MATCH,PROXY
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);
        let rules = rules_as_strings(&doc);

        assert_eq!(report.stripped_claude_rules_count, 6);

        assert!(!rules.contains(&"DOMAIN-SUFFIX,claude.ai,PROXY".to_string()));
        assert!(!rules.contains(&"DOMAIN,api.anthropic.com,DIRECT".to_string()));
        assert!(!rules.contains(&"DOMAIN-KEYWORD,claude,PROXY".to_string()));
        assert!(!rules.contains(&"DOMAIN,probe-primary.example.test,DIRECT".to_string()));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,probe-backup.example.test,PROXY".to_string()));
        assert!(rules.contains(&"DOMAIN-SUFFIX,example.org,PROXY".to_string()));

        let first_route_idx = rules
            .iter()
            .position(|r| r.starts_with("DOMAIN-SUFFIX,claude.ai,TEAM-CLAUDE-EXIT"))
            .expect("claude.ai route must exist");

        for domain in &tk.constraints.claude_domains {
            let quic_rule =
                format!("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT");
            let quic_idx = rules
                .iter()
                .position(|r| r == &quic_rule)
                .unwrap_or_else(|| panic!("missing QUIC reject rule for {domain}"));
            assert!(quic_idx > 0 && quic_idx < first_route_idx);

            let route_rule = format!("DOMAIN-SUFFIX,{domain},{TEAM_EXIT_PROXY_NAME}");
            assert!(
                rules.contains(&route_rule),
                "missing TEAM-CLAUDE-EXIT route for {domain}"
            );
        }

        assert!(rules.contains(&"DOMAIN,probe-primary.example.test,TEAM-CLAUDE-EXIT".to_string()));
        assert!(rules.contains(&"DOMAIN,probe-backup.example.test,TEAM-CLAUDE-EXIT".to_string()));
    }

    /// Case 4 (SPEC DoD ④): Defends against `ipv6: true`, `mixed-port: 7890`, custom `tun`,
    /// local `file` provider, HTTP provider, script provider, and path traversal `../`.
    #[test]
    fn case4_dangerous_top_level_and_provider_overwrite_defense() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
port: 7890
socks-port: 7891
mixed-port: 7890
ipv6: true
allow-lan: true
mode: global
external-controller: 0.0.0.0:9090
hosts:
  claude.ai: 127.0.0.1
script:
  code: "def main(ctx, metadata): return 'DIRECT'"
listeners:
  - name: evil
    type: mixed
    port: 1080
tunnels:
  - tcp,127.0.0.1:9999,127.0.0.1:22,DIRECT
tun:
  enable: false
  stack: gvisor
dns:
  enable: false
  ipv6: true
secret-untrusted-top-key-xyz: true

proxies:
  - name: "Node-A"
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password

proxy-providers:
  local-leak:
    type: file
    path: /etc/passwd
  traversal-attack:
    type: http
    url: https://sub.example.test/p.yaml
    path: ../../../tmp/pwn.yaml
  good-http:
    type: http
    url: https://sub.example.test/good.yaml
    path: ./sub/good.yaml

rule-providers:
  file-ruleset:
    type: file
    path: ./local.yaml
  script-ruleset:
    type: http
    url: https://rules.example.test/r.yaml
    script: "evil()"
  bad-scheme:
    type: http
    url: file:///etc/hosts

proxy-groups:
  - name: "Daily"
    type: select
    proxies:
      - Node-A
    use:
      - local-leak
      - traversal-attack
      - good-http

rules:
  - RULE-SET,file-ruleset,Daily
  - RULE-SET,script-ruleset,Daily
  - RULE-SET,bad-scheme,Daily
  - MATCH,Daily
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(doc["mode"].as_str(), Some("rule"));
        assert_eq!(doc["ipv6"].as_bool(), Some(true));
        assert_eq!(doc["allow-lan"].as_bool(), Some(false));
        assert_eq!(doc["dns"]["enable"].as_bool(), Some(true));
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
        assert_eq!(doc["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(doc["tun"]["stack"].as_str(), Some("mixed"));
        assert_eq!(doc["geodata-mode"].as_bool(), Some(false));
        assert_eq!(doc["geo-auto-update"].as_bool(), Some(false));
        assert_eq!(doc["external-controller"].as_str(), Some("127.0.0.1:39123"));
        assert_eq!(doc["secret"].as_str(), Some("synthetic-session-secret-01"));

        for forbidden in [
            "port",
            "socks-port",
            "mixed-port",
            "hosts",
            "script",
            "listeners",
            "tunnels",
            "proxy-providers",
            "rule-providers",
            "secret-untrusted-top-key-xyz",
        ] {
            assert!(
                doc.get(forbidden).is_none(),
                "forbidden key `{forbidden}` must not exist in compiled runtime.yaml"
            );
        }

        assert_eq!(report.dropped_top_level_keys_count, 14);
        assert_eq!(report.stripped_proxy_providers_count, 3);
        assert_eq!(report.stripped_rule_providers_count, 3);
        assert!(doc["proxy-groups"][0].get("use").is_none());

        let rules = rules_as_strings(&doc);
        assert!(!rules.iter().any(|r| r.contains("RULE-SET")));
        assert!(!report.runtime_yaml.contains(".."));
        assert!(!report.runtime_yaml.contains("/etc/passwd"));

        // P1-4: untrusted top-level key name must NOT appear in warnings or Debug report.
        let dbg = format!("{report:?}");
        assert!(!dbg.contains("secret-untrusted-top-key-xyz"));
        assert!(!dbg.contains("local-leak"));
    }

    /// Case 5 (SPEC DoD ⑤): Colliding personal node named `TEAM-CLAUDE-EXIT` is automatically renamed
    /// and all references in `proxy-groups` and `rules` are rewritten without touching the team node.
    #[test]
    fn case5_team_claude_exit_name_collision_renamed_and_references_updated() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
proxies:
  - name: "TEAM-CLAUDE-EXIT"
    type: ss
    server: 198.51.100.55
    port: 8388
    cipher: aes-256-gcm
    password: personal-node-password

proxy-groups:
  - name: "DailyProxy"
    type: select
    proxies:
      - TEAM-CLAUDE-EXIT
      - DIRECT

rules:
  - DOMAIN-SUFFIX,example.net,TEAM-CLAUDE-EXIT
  - MATCH,DailyProxy
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(report.renamed_collision_count, 1);

        assert_eq!(
            doc["proxies"][0]["name"].as_str(),
            Some(TEAM_EXIT_PROXY_NAME)
        );
        assert_eq!(doc["proxies"][0]["type"].as_str(), Some("vless"));
        assert_eq!(doc["proxies"][0]["server"].as_str(), Some("203.0.113.10"));

        assert_eq!(
            doc["proxies"][1]["name"].as_str(),
            Some("USER-TEAM-CLAUDE-EXIT")
        );
        assert_eq!(doc["proxies"][1]["type"].as_str(), Some("ss"));

        let group_members = doc["proxy-groups"][0]["proxies"].as_sequence().unwrap();
        assert_eq!(group_members[0].as_str(), Some("USER-TEAM-CLAUDE-EXIT"));
        assert_eq!(group_members[1].as_str(), Some("DIRECT"));

        let rules = rules_as_strings(&doc);
        assert!(rules.contains(&"DOMAIN-SUFFIX,example.net,USER-TEAM-CLAUDE-EXIT".to_string()));
        assert!(rules.contains(&"DOMAIN-SUFFIX,claude.ai,TEAM-CLAUDE-EXIT".to_string()));
    }

    /// Case 6 (SPEC DoD ⑥): Exact `TEAM-CLAUDE-EXIT` VLESS+Reality field mapping
    /// and full dynamic `nameserver-policy` generation for all `claude_domains` + `probe_urls` hosts.
    #[test]
    fn case6_exact_vless_reality_mapping_and_dynamic_nameserver_policy() {
        let tk = sample_teamkey(DnsProfile::Global);
        let expected_pk = tk.relay.public_key.clone();
        let report = compile_runtime_config(&tk, None, &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        let team_node = &doc["proxies"][0];
        assert_eq!(team_node["name"].as_str(), Some("TEAM-CLAUDE-EXIT"));
        assert_eq!(team_node["type"].as_str(), Some("vless"));
        assert_eq!(team_node["server"].as_str(), Some(tk.relay.server.as_str()));
        assert_eq!(team_node["port"].as_u64(), Some(443));
        assert_eq!(team_node["uuid"].as_str(), Some(tk.relay.uuid.as_str()));
        assert_eq!(team_node["network"].as_str(), Some("tcp"));
        assert_eq!(team_node["tls"].as_bool(), Some(true));
        assert_eq!(team_node["udp"].as_bool(), Some(true));
        assert_eq!(team_node["flow"].as_str(), Some("xtls-rprx-vision"));
        assert_eq!(team_node["servername"].as_str(), Some("www.icloud.com"));
        assert_eq!(team_node["client-fingerprint"].as_str(), Some("chrome"));
        assert_eq!(
            team_node["reality-opts"]["public-key"].as_str(),
            Some(expected_pk.as_str())
        );
        assert_eq!(
            team_node["reality-opts"]["short-id"].as_str(),
            Some("0123abcd")
        );

        let ns_policy = doc["dns"]["nameserver-policy"].as_mapping().unwrap();
        for domain in &tk.constraints.claude_domains {
            let key = Value::String(format!("+.{domain}"));
            assert_eq!(
                ns_policy.get(&key).and_then(|v| v.as_str()),
                Some("https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT"),
                "missing nameserver-policy for +.{domain}"
            );
        }
        for host in tk.probe_hosts().unwrap() {
            let key = Value::String(host.clone());
            assert_eq!(
                ns_policy.get(&key).and_then(|v| v.as_str()),
                Some("https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT"),
                "missing nameserver-policy for probe host {host}"
            );
        }
    }

    /// Case 7 (SPEC DoD ⑦ + P1-2 + P1-4 + P2-4): Atomic write, temp-file cleanup, Unix 0600 &
    /// directory trust boundary, strengthened subprocess redaction, >64 KiB pipe draining,
    /// symlink defense, and live `mihomo -t` validation when `mihomo` is available.
    #[test]
    fn case7_validation_atomic_write_permissions_redaction_drain_and_real_mihomo_t() {
        let tk = sample_teamkey(DnsProfile::Global);
        let report = compile_runtime_config(&tk, None, &sample_options()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            let dir = TempDir::new().unwrap();
            let target = dir.path().join("runtime.yaml");
            let data_dir = dir.path().join("data");
            fs::create_dir_all(&data_dir).unwrap();
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

            fs::write(&target, "mode: rule\n# previous-good\n").unwrap();

            // 7a. Failing validator writing rich secret shapes (inline UUID, URL, spaced KV, quoted KV,
            //     unlabeled Reality key, long hex, Bearer token, IPv4) to stdout.
            let fail_stdout_bin = dir.path().join("mock-mihomo-stdout-fail.sh");
            let fake_uuid = "11111111-2222-4333-8444-555555555555";
            let fake_pubkey = synthetic_reality_pubkey();
            let fake_hex = "0123456789abcdef0123456789abcdef";
            fs::write(
                &fail_stdout_bin,
                format!(
                    "#!/bin/sh\necho 'level=error msg=\"proxy 0 bad config id:{fake_uuid} https://u:pw@ex.test/p?token=topsecret secret = \"spaced secret val\" password : mypass Bearer mybearertok {fake_pubkey} {fake_hex} 203.0.113.10\"'\nexit 1\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&fail_stdout_bin, fs::Permissions::from_mode(0o755)).unwrap();

            let err = validate_and_atomic_write(
                &fail_stdout_bin,
                &data_dir,
                &target,
                &report.runtime_yaml,
            )
            .unwrap_err();
            let err_text = err.to_string();
            assert!(matches!(err, CompileError::MihomoValidationFailed { .. }));
            assert!(
                err_text.contains("proxy 0 bad config"),
                "expected actionable stdout error in Display, got: {err_text}"
            );
            for secret in [
                fake_uuid,
                "topsecret",
                "u:pw",
                "spaced secret val",
                "mypass",
                "mybearertok",
                fake_pubkey.as_str(),
                fake_hex,
                "203.0.113.10",
            ] {
                assert!(
                    !err_text.contains(secret),
                    "secret `{secret}` leaked into validation error: {err_text}"
                );
            }

            // Previous file preserved untouched & zero stale temp files.
            assert_eq!(
                fs::read_to_string(&target).unwrap(),
                "mode: rule\n# previous-good\n"
            );
            let entries_after_fail: Vec<String> = fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                !entries_after_fail
                    .iter()
                    .any(|name| name.starts_with("runtime.yaml.tmp.")),
                "stale temp file remained after failure: {entries_after_fail:?}"
            );

            // 7b. High-volume (>128 KiB) stdout + stderr validator MUST NOT fail with SIGPIPE / broken pipe (P2-4).
            let noisy_ok_bin = dir.path().join("mock-mihomo-noisy-ok.sh");
            fs::write(
                &noisy_ok_bin,
                "#!/bin/sh\nawk 'BEGIN { for (i = 0; i < 4000; i++) { printf \"info line %04d padding-padding-padding-padding\\n\", i; printf \"stderr line %04d padding-padding-padding-padding\\n\", i > \"/dev/stderr\" } }'\n",
            )
            .unwrap();
            fs::set_permissions(&noisy_ok_bin, fs::Permissions::from_mode(0o755)).unwrap();

            let noisy_res =
                validate_and_atomic_write(&noisy_ok_bin, &data_dir, &target, &report.runtime_yaml)
                    .expect("validator emitting >128 KiB must be drained cleanly without SIGPIPE");
            assert!(noisy_res.stdout.len() <= 1024 + 32);
            assert!(noisy_res.stderr.len() <= 1024 + 32);
            assert_eq!(fs::read_to_string(&target).unwrap(), report.runtime_yaml);

            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "persisted runtime.yaml must have 0600 permissions"
            );

            // 7c. Symlink target, symlink parent dir, and world/group-writable parent dir MUST be rejected (P1-2).
            let real_other = dir.path().join("real.yaml");
            let symlink_target = dir.path().join("linked-runtime.yaml");
            fs::write(&real_other, "original").unwrap();
            symlink(&real_other, &symlink_target).unwrap();
            let sym_err = validate_and_atomic_write(
                &noisy_ok_bin,
                &data_dir,
                &symlink_target,
                &report.runtime_yaml,
            )
            .unwrap_err();
            assert!(matches!(sym_err, CompileError::SecurityBoundary { .. }));
            assert_eq!(fs::read_to_string(&real_other).unwrap(), "original");

            for bad_mode in [0o777, 0o775] {
                let bad_dir = dir.path().join(format!("bad_parent_{bad_mode:o}"));
                fs::create_dir_all(&bad_dir).unwrap();
                fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
                let bad_err = validate_and_atomic_write(
                    &noisy_ok_bin,
                    &data_dir,
                    &bad_dir.join("runtime.yaml"),
                    &report.runtime_yaml,
                )
                .unwrap_err();
                assert!(
                    matches!(bad_err, CompileError::SecurityBoundary { .. }),
                    "expected SecurityBoundary for parent mode {bad_mode:o}, got {bad_err:?}"
                );
            }

            let sym_parent = dir.path().join("sym_parent");
            symlink(&data_dir, &sym_parent).unwrap();
            let sym_parent_err = validate_and_atomic_write(
                &noisy_ok_bin,
                &data_dir,
                &sym_parent.join("runtime.yaml"),
                &report.runtime_yaml,
            )
            .unwrap_err();
            assert!(matches!(
                sym_parent_err,
                CompileError::SecurityBoundary { .. }
            ));
        }

        // 7d. Live `mihomo -t` validation (empty subscription + complex hardened personal subscription
        //     including stripped HTTP providers, rejected private proxies, dropped `relay` group,
        //     `default` collision rename, `PROCESS-*-WILDCARD` rules, offline Geo DBs, and Kill-Switch).
        let require_real = require_real_mihomo_enabled();
        let mihomo_opt = resolve_test_mihomo_binary()
            .expect("resolving test mihomo binary failed (check MIHOMO_BIN / CLAUDE_GUARD_REQUIRE_REAL_MIHOMO)");
        if let Some(mihomo_bin) = mihomo_opt {
            let dir = TempDir::new().unwrap();
            let data_dir = dir.path().join("data");
            fs::create_dir_all(&data_dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
            }

            let geo_staged = stage_test_geo_assets(&data_dir, Some(&mihomo_bin))
                .expect("staging offline Geo DB assets must succeed when configured");
            if require_real {
                assert!(
                    geo_staged,
                    "CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1 requires offline geoip.metadb + geosite.dat via CLAUDE_GUARD_TEST_GEO_DIR or mihomo sibling dir"
                );
            }

            let assert_no_online_download = |label: &str, out: &MihomoValidationResult| {
                if geo_staged || require_real {
                    let merged_log = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
                    assert!(
                        !merged_log.contains("start download"),
                        "mihomo -t attempted online Geo DB download during {label} despite staged offline assets: {merged_log}"
                    );
                }
            };

            // Keep runtime.yaml inside `data_dir` matching production `IsSafePath` layout.
            let target = data_dir.join("runtime.yaml");
            let res =
                validate_and_atomic_write(&mihomo_bin, &data_dir, &target, &report.runtime_yaml)
                    .expect("real mihomo -t validation failed on empty subscription");
            assert_no_online_download("empty subscription", &res);

            let mut tk_cn = sample_teamkey(DnsProfile::Cn);
            tk_cn.constraints.probe_urls = vec![
                "https://icanhazip.com".into(),
                "https://api.ipify.org".into(),
            ];
            let geo_rules = if geo_staged {
                "  - 'GEOSITE,cn,DIRECT'\n  - 'GEOIP,CN,Daily,no-resolve'\n"
            } else {
                ""
            };
            let complex_personal = format!(
                r#"
proxies:
  - name: "Node-Safe"
    type: ss
    server: 198.51.100.60
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    dialer-proxy: TEAM-CLAUDE-EXIT
  - name: "Bad-Local-Node"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
  - name: "default"
    type: ss
    server: 198.51.100.61
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password

proxy-providers:
  untrusted-http:
    type: http
    url: https://sub.example.test/p.yaml

rule-providers:
  untrusted-rules:
    type: http
    behavior: domain
    url: https://rules.example.test/r.yaml

proxy-groups:
  - name: "Daily"
    type: select
    include-all: true
    include-all-proxies: true
    empty-fallback: TEAM-CLAUDE-EXIT
    proxies:
      - Node-Safe
      - Bad-Local-Node
      - default
      - TEAM-CLAUDE-EXIT
      - GLOBAL
    use:
      - untrusted-http
  - name: "AutoOnlyProvider"
    type: url-test
    url: http://127.0.0.1:9090/internal
    interval: 300
    use:
      - untrusted-http
  - name: "DeprecatedRelay"
    type: relay
    proxies:
      - Node-Safe

rules:
  - 'RULE-SET,untrusted-rules,Daily'
  - 'PROCESS-NAME-WILDCARD,curl*,Daily'
  - 'PROCESS-PATH-WILDCARD,/opt/tools/*,Daily'
  - 'DOMAIN-SUFFIX,legacy.example.com,DeprecatedRelay'
  - 'DOMAIN-SUFFIX,local.example.com,Bad-Local-Node'
  - 'DOMAIN-REGEX,^foo{{1,3}}\.example\.com$,Daily'
  - 'DOMAIN-REGEX,^evil{{1,3}}\.example\.com$,TEAM-CLAUDE-EXIT'
  - 'PROCESS-NAME-REGEX,app{{1,2}},Daily'
  - 'AND,((DOMAIN-REGEX,^bar{{1,2}}\.example\.org$),(DST-PORT,443)),Daily'
  - 'IP-CIDR,198.51.100.0/24,Daily,no-resolve'
{geo_rules}  - 'MATCH,Daily'
"#
            );
            let mut options = sample_options();
            options.macos_uplink = Some("en7".into());
            let complex_report =
                compile_runtime_config(&tk_cn, Some(&complex_personal), &options).unwrap();
            let target2 = data_dir.join("runtime-complex.yaml");
            let res2 = validate_and_atomic_write(
                &mihomo_bin,
                &data_dir,
                &target2,
                &complex_report.runtime_yaml,
            )
            .expect("real mihomo -t validation failed on complex sanitized subscription");
            assert_no_online_download("complex subscription + Geo", &res2);

            let ks_report = compile_killswitch_config(&tk_cn, &options).unwrap();
            let target_ks = data_dir.join("runtime-killswitch.yaml");
            let res_ks = validate_and_atomic_write(
                &mihomo_bin,
                &data_dir,
                &target_ks,
                &ks_report.runtime_yaml,
            )
            .expect("real mihomo -t validation failed on Kill-Switch runtime.yaml");
            assert_no_online_download("Kill-Switch", &res_ks);
        } else {
            assert!(
                !require_real,
                "CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1 forbids skipping real mihomo -t check"
            );
            eprintln!("INFO: mihomo binary not installed on host; skipped live `mihomo -t` check");
        }
    }

    /// P0-1 comprehensive bypass defense: blocks `include-all`, `include-all-proxies`,
    /// `include-all-providers`, `empty-fallback`, `dialer-proxy`, `GLOBAL`, all remote providers,
    /// and YAML merge keys `<<` across nested mappings.
    #[test]
    fn p0_1_blocks_all_implicit_and_indirect_paths_to_team_exit() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
_anchor: &evil_merge
  include-all: true
  dialer-proxy: TEAM-CLAUDE-EXIT

proxies:
  - name: "Chain-Team"
    type: ss
    server: 198.51.100.60
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    dialer-proxy: team-claude-exit
    <<: *evil_merge
  - name: "Chain-Global"
    type: ss
    server: 198.51.100.61
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    dialer-proxy: GLOBAL
  - name: "Safe-Relay"
    type: ss
    server: 198.51.100.62
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
  - name: "Chain-Personal"
    type: ss
    server: 198.51.100.63
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    dialer-proxy: Safe-Relay

proxy-providers:
  via-team:
    type: http
    url: https://sub.example.test/via-team.yaml
    proxy: TEAM-CLAUDE-EXIT
  via-override:
    type: http
    url: https://sub.example.test/via-override.yaml
    override:
      dialer-proxy: TEAM-CLAUDE-EXIT

rule-providers:
  rp-via-team:
    type: http
    behavior: domain
    url: https://rules.example.test/rp.yaml
    proxy: TEAM-CLAUDE-EXIT

proxy-groups:
  - name: "ImplicitAll"
    type: select
    include-all: true
    include-all-proxies: true
    include-all-providers: true
    empty-fallback: TEAM-CLAUDE-EXIT
    dialer-proxy: TEAM-CLAUDE-EXIT
    <<: *evil_merge
    proxies:
      - team-claude-exit
      - GLOBAL
      - global
      - Safe-Relay
  - name: "OnlyImplicit"
    type: select
    include-all: true

rules:
  - DOMAIN-SUFFIX,youtube.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,vimeo.com,team-claude-exit
  - DOMAIN-SUFFIX,reddit.com,GLOBAL
  - MATCH,ImplicitAll
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert!(!report.runtime_yaml.contains("<<"));

        let proxies = doc["proxies"].as_sequence().unwrap();
        assert_eq!(proxies[0]["name"].as_str(), Some(TEAM_EXIT_PROXY_NAME));
        assert!(proxies[1].get("dialer-proxy").is_none()); // Chain-Team
        assert!(proxies[2].get("dialer-proxy").is_none()); // Chain-Global
        assert_eq!(proxies[4]["dialer-proxy"].as_str(), Some("Safe-Relay")); // Chain-Personal

        // All remote providers completely stripped.
        assert!(doc.get("proxy-providers").is_none());
        assert!(doc.get("rule-providers").is_none());
        assert_eq!(report.stripped_proxy_providers_count, 2);
        assert_eq!(report.stripped_rule_providers_count, 1);

        let g0 = &doc["proxy-groups"][0];
        for forbidden in [
            "include-all",
            "include-all-proxies",
            "include-all-providers",
            "empty-fallback",
            "dialer-proxy",
            "<<",
        ] {
            assert!(
                g0.get(forbidden).is_none(),
                "group must not retain `{forbidden}`"
            );
        }
        assert_eq!(
            g0["proxies"].as_sequence().unwrap(),
            &vec![Value::String("Safe-Relay".into())]
        );

        let g1 = &doc["proxy-groups"][1];
        assert!(g1.get("include-all").is_none());
        assert_eq!(
            g1["proxies"].as_sequence().unwrap(),
            &vec![Value::String("REJECT".into())]
        );

        let rules = rules_as_strings(&doc);
        assert!(!rules.iter().any(|r| r.contains("youtube.com")));
        assert!(!rules.iter().any(|r| r.contains("vimeo.com")));
        assert!(!rules.iter().any(|r| r.contains("reddit.com")));
    }

    /// P0-2 + P2-1 differential rule parsing tests: comma-containing regexes, unmatched parens,
    /// compound logic rules (`AND`/`OR`/`NOT`), `PROCESS-NAME-WILDCARD`, `PROCESS-PATH-WILDCARD`,
    /// `SUB-RULE`, trailing modifiers, deprecated `relay` group rejection, and unknown rule types.
    #[test]
    fn p0_2_and_p2_1_mihomo_rule_parsing_wildcards_and_relay_rejection() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
proxies:
  - name: "Node-1"
    type: ss
    server: 198.51.100.70
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password

proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - Node-1
  - name: "OldRelay"
    type: relay
    proxies:
      - Node-1

rules:
  - 'PROCESS-NAME-WILDCARD,curl*,Proxy'
  - 'PROCESS-PATH-WILDCARD,/opt/tools/*,Proxy'
  - 'PROCESS-NAME-WILDCARD,claude*,Proxy'
  - 'DOMAIN-SUFFIX,relay-target.example.com,OldRelay'
  - 'DOMAIN-REGEX,^foo{1,3}\.example\.com$,TEAM-CLAUDE-EXIT'
  - 'DOMAIN-REGEX,^foo{1,3}\.example\.com$,team-claude-exit'
  - 'DOMAIN-REGEX,^foo(bar,baz$,TEAM-CLAUDE-EXIT'
  - 'DOMAIN-REGEX,^good{1,3}\.example\.com$,Proxy'
  - 'DOMAIN-REGEX,^.*claude{1,2}\.ai$,Proxy'
  - 'PROCESS-NAME-REGEX,myproc{1,2},TEAM-CLAUDE-EXIT'
  - 'PROCESS-NAME-REGEX,goodproc{1,2},Proxy'
  - 'PROCESS-PATH-REGEX,/opt/bin{1,3}/app,GLOBAL'
  - 'AND,((DOMAIN-REGEX,^a{1,2}\.example\.net$),(DST-PORT,443)),TEAM-CLAUDE-EXIT'
  - 'AND,((DOMAIN-REGEX,^ok{1,2}\.example\.net$),(DST-PORT,443)),Proxy'
  - 'OR,((DOMAIN-SUFFIX,example.org),(DST-PORT,8443)),GLOBAL'
  - 'NOT,((DOMAIN-SUFFIX,turnstile.com)),Proxy'
  - 'AND,((DOMAIN-SUFFIX,example.org),(DST-PORT,443),Proxy'
  - 'DOMAIN-SUFFIX,ambiguous.example.com,Proxy,TEAM-CLAUDE-EXIT'
  - 'IP-CIDR,198.51.100.0/24,Proxy,no-resolve'
  - 'SUB-RULE,(NETWORK,tcp),sub1'
  - 'FUTURE-UNKNOWN-RULE,foo,bar,TEAM-CLAUDE-EXIT'
  - 'MATCH,GLOBAL'
  - 'MATCH,Proxy'
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);
        let rules = rules_as_strings(&doc);

        // Deprecated `relay` group MUST be dropped.
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"].as_str(), Some("Proxy"));

        // Protected rules stripped & counted: `PROCESS-NAME-WILDCARD,claude*,Proxy`,
        // `DOMAIN-REGEX,^.*claude{1,2}\.ai$,Proxy`, and `NOT,((DOMAIN-SUFFIX,turnstile.com)),Proxy`.
        assert_eq!(report.stripped_claude_rules_count, 3);

        // P2-1: Valid wildcard rules preserved!
        assert!(rules.contains(&"PROCESS-NAME-WILDCARD,curl*,Proxy".to_string()));
        assert!(rules.contains(&"PROCESS-PATH-WILDCARD,/opt/tools/*,Proxy".to_string()));
        assert!(!rules.iter().any(|r| r.contains("relay-target.example.com")));

        // Legitimate comma-containing regexes & compound rules preserved accurately!
        assert!(rules.contains(&r"DOMAIN-REGEX,^good{1,3}\.example\.com$,Proxy".to_string()));
        assert!(rules.contains(&"PROCESS-NAME-REGEX,goodproc{1,2},Proxy".to_string()));
        assert!(rules.contains(
            &r"AND,((DOMAIN-REGEX,^ok{1,2}\.example\.net$),(DST-PORT,443)),Proxy".to_string()
        ));
        assert!(rules.contains(&"IP-CIDR,198.51.100.0/24,Proxy,no-resolve".to_string()));
        assert_eq!(rules.last().map(String::as_str), Some("MATCH,Proxy"));

        for forbidden_substr in [
            "foo{1,3}",
            "foo(bar",
            "myproc",
            "/opt/bin",
            "^a{1,2}",
            "8443",
            "ambiguous.example.com",
            "SUB-RULE",
            "FUTURE-UNKNOWN-RULE",
            "MATCH,GLOBAL",
        ] {
            assert!(
                !rules.iter().any(|r| r.contains(forbidden_substr)),
                "malicious/malformed rule `{forbidden_substr}` must have been stripped"
            );
        }

        let joined_warnings = report.warnings.join("\n");
        assert!(!joined_warnings.contains("foo(bar"));
        assert!(!joined_warnings.contains("FUTURE-UNKNOWN-RULE"));
        assert!(!joined_warnings.contains("OldRelay"));
    }

    /// P1-1: Static proxy `server` SSRF boundary (loopback, RFC 1918, link-local, unspecified,
    /// IPv6 ULA/link-local/loopback, localhost, .local, .internal, .lan, WireGuard peers)
    /// and strict HTTPS proxy-group health-check `url` validation (rejecting HTTP, private hosts,
    /// userinfo, and query tokens).
    #[test]
    fn p1_1_static_proxy_server_and_group_health_check_url_boundaries() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let personal = r#"
proxies:
  - { name: "bad-v4-loop", type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v4-10", type: ss, server: 10.0.0.5, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v4-172", type: ss, server: 172.16.1.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v4-192", type: ss, server: 192.168.1.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v4-ll", type: ss, server: 169.254.169.254, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v4-unspec", type: ss, server: 0.0.0.0, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v6-loop", type: ss, server: "::1", port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v6-ula", type: ss, server: "fc00::1", port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-v6-ll", type: ss, server: "fe80::1", port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-localhost", type: ss, server: localhost, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-local", type: ss, server: printer.local, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-internal", type: ss, server: meta.internal, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-lan", type: ss, server: router.lan, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "bad-obfuscated", type: ss, server: "127.1", port: 8388, cipher: aes-256-gcm, password: p }
  - name: "bad-wg-peer"
    type: wireguard
    ip: 10.0.0.2
    private-key: synthetic-wg-key
    peers:
      - server: 192.168.50.1
        port: 51820
        public-key: synthetic-wg-pub
  - { name: "Good-Public-Node", type: ss, server: proxy.example.org, port: 8388, cipher: aes-256-gcm, password: p }

proxy-groups:
  - name: "Auto-BadHttp"
    type: url-test
    url: http://www.gstatic.com/generate_204
    proxies: [Good-Public-Node, bad-v4-loop]
  - name: "Auto-BadPrivate"
    type: url-test
    url: https://192.168.1.1/check
    proxies: [Good-Public-Node]
  - name: "Auto-BadUserinfo"
    type: url-test
    url: https://user:pass@probe.example.org/check
    proxies: [Good-Public-Node]
  - name: "Auto-BadQueryToken"
    type: url-test
    url: https://probe.example.org/check?token=super-secret-hc-token
    proxies: [Good-Public-Node]
  - name: "Auto-GoodHttps"
    type: url-test
    url: https://www.gstatic.com/generate_204
    proxies: [Good-Public-Node]

rules:
  - DOMAIN-SUFFIX,leak.example.com,bad-v4-loop
  - MATCH,Auto-GoodHttps
"#;

        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(report.rejected_proxies_count, 15);
        let proxies = doc["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 2); // TEAM-CLAUDE-EXIT + Good-Public-Node
        assert_eq!(proxies[1]["name"].as_str(), Some("Good-Public-Node"));

        // Health-check URL validation: only Auto-GoodHttps retains `url`.
        let groups = doc["proxy-groups"].as_sequence().unwrap();
        assert!(groups[0].get("url").is_none());
        assert_eq!(
            groups[0]["proxies"].as_sequence().unwrap(),
            &vec![Value::String("Good-Public-Node".into())]
        );
        assert!(groups[1].get("url").is_none());
        assert!(groups[2].get("url").is_none());
        assert!(groups[3].get("url").is_none());
        assert_eq!(
            groups[4]["url"].as_str(),
            Some("https://www.gstatic.com/generate_204")
        );

        // Rule targeting rejected private proxy MUST be dropped.
        let rules = rules_as_strings(&doc);
        assert!(!rules.iter().any(|r| r.contains("bad-v4-loop")));

        // P1-4: zero untrusted proxy names or health-check tokens in warnings.
        let joined_warnings = report.warnings.join("\n");
        assert!(!joined_warnings.contains("bad-v4-loop"));
        assert!(!joined_warnings.contains("super-secret-hc-token"));
        assert!(!joined_warnings.contains("Auto-BadQueryToken"));
    }

    /// P1-4: Debug redaction on `CompileOptions` and `CompileReport` + zero untrusted text echo.
    #[test]
    fn p1_4_compile_options_and_report_debug_redact_secrets_and_untrusted_names() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let opts = sample_options();
        let opts_dbg = format!("{opts:?}");
        assert!(!opts_dbg.contains(&opts.controller_secret));
        assert!(opts_dbg.contains("<redacted>"));

        let personal = r#"
untrusted_secret_key_alpha: 123
proxies:
  - name: "SecretNamedNode-999"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: synthetic-password
    weird_custom_field_beta: 42
proxy-providers:
  SecretProviderName-777:
    type: http
    url: https://sub.example.test/x.yaml?token=raw-url-token-888
"#;

        let report = compile_runtime_config(&tk, Some(personal), &opts).unwrap();
        let report_dbg = format!("{report:?}");
        for forbidden in [
            opts.controller_secret.as_str(),
            tk.relay.uuid.as_str(),
            tk.relay.public_key.as_str(),
            tk.relay.short_id.as_str(),
            "untrusted_secret_key_alpha",
            "SecretNamedNode-999",
            "weird_custom_field_beta",
            "SecretProviderName-777",
            "raw-url-token-888",
        ] {
            assert!(
                !report_dbg.contains(forbidden),
                "sensitive/untrusted string `{forbidden}` leaked into CompileReport Debug: {report_dbg}"
            );
        }
        assert!(report_dbg.contains("<redacted"));
    }

    /// P2-2: Reserve mihomo's built-in `default` name AND ensure case-insensitive duplicate
    /// renaming is 100% independent of input ordering.
    #[test]
    fn p2_2_reserves_default_and_order_independent_case_duplicate_renaming() {
        let tk = sample_teamkey(DnsProfile::Cn);

        let personal_order_a = r#"
proxies:
  - { name: "default", type: ss, server: 198.51.100.11, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "Alpha", type: ss, server: 198.51.100.12, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "alpha", type: ss, server: 198.51.100.13, port: 8388, cipher: aes-256-gcm, password: p }

proxy-groups:
  - name: "Daily"
    type: select
    proxies: [default, Alpha, alpha]

rules:
  - DOMAIN-SUFFIX,a.example.com,Alpha
  - DOMAIN-SUFFIX,b.example.com,alpha
  - DOMAIN-SUFFIX,c.example.com,default
  - MATCH,Daily
"#;

        let personal_order_b = r#"
proxies:
  - { name: "alpha", type: ss, server: 198.51.100.13, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "Alpha", type: ss, server: 198.51.100.12, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "default", type: ss, server: 198.51.100.11, port: 8388, cipher: aes-256-gcm, password: p }

proxy-groups:
  - name: "Daily"
    type: select
    proxies: [default, Alpha, alpha]

rules:
  - DOMAIN-SUFFIX,a.example.com,Alpha
  - DOMAIN-SUFFIX,b.example.com,alpha
  - DOMAIN-SUFFIX,c.example.com,default
  - MATCH,Daily
"#;

        let rep_a = compile_runtime_config(&tk, Some(personal_order_a), &sample_options()).unwrap();
        let rep_b = compile_runtime_config(&tk, Some(personal_order_b), &sample_options()).unwrap();
        let doc_a = parse_yaml(&rep_a.runtime_yaml);
        let doc_b = parse_yaml(&rep_b.runtime_yaml);

        let proxy_server_by_name = |doc: &Value| -> std::collections::BTreeMap<String, String> {
            doc["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .filter_map(|p| {
                    let n = p["name"].as_str()?.to_string();
                    let s = p["server"].as_str()?.to_string();
                    Some((n, s))
                })
                .collect()
        };

        let map_a = proxy_server_by_name(&doc_a);
        let map_b = proxy_server_by_name(&doc_b);

        // Both orders produce IDENTICAL name -> server assignments!
        assert_eq!(map_a, map_b);
        assert_eq!(
            map_a.get("USER-default").map(String::as_str),
            Some("198.51.100.11")
        );
        assert!(!map_a.contains_key("default"));
        assert_eq!(
            map_a.get("Alpha").map(String::as_str),
            Some("198.51.100.12")
        );
        assert_eq!(
            map_a.get("alpha-2").map(String::as_str),
            Some("198.51.100.13")
        );

        // Rules in both orders rewrite identically.
        let rules_a = rules_as_strings(&doc_a);
        let rules_b = rules_as_strings(&doc_b);
        assert_eq!(rules_a, rules_b);
        assert!(rules_a.contains(&"DOMAIN-SUFFIX,a.example.com,Alpha".to_string()));
        assert!(rules_a.contains(&"DOMAIN-SUFFIX,b.example.com,alpha-2".to_string()));
        assert!(rules_a.contains(&"DOMAIN-SUFFIX,c.example.com,USER-default".to_string()));
    }

    /// P0-1 + P0-2 + P0-3: Kill-Switch config emits TUN (with IPv6 takeover), DNS (`ipv6: false`),
    /// full `sniffer` block, empty `proxies`, `IP-CIDR6,::/0,REJECT,no-resolve`, ALL `claude_domains`
    /// forced to `REJECT`, and `MATCH,DIRECT` for daily non-Claude sites.
    #[test]
    fn p0_1_killswitch_config_blocks_all_claude_and_ipv6_while_preserving_daily_direct() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let report = compile_killswitch_config(&tk, &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        assert_eq!(doc["ipv6"].as_bool(), Some(true));
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
        assert_eq!(
            doc["tun"]["inet6-address"].as_sequence().unwrap(),
            &vec![Value::String("fdfe:dcba:9876::1/126".into())]
        );
        assert_eq!(
            doc["tun"]["inet6-route-address"].as_sequence().unwrap(),
            &vec![
                Value::String("::/1".into()),
                Value::String("8000::/1".into())
            ]
        );
        assert_eq!(doc["sniffer"]["enable"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["force-dns-mapping"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["parse-pure-ip"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["override-destination"].as_bool(), Some(true));
        assert!(doc["proxies"].as_sequence().unwrap().is_empty());

        let rules = rules_as_strings(&doc);
        assert_eq!(rules[0], "SRC-IP-CIDR,::/0,REJECT");
        assert_eq!(rules[1], "IP-CIDR6,::/0,REJECT,no-resolve");
        for domain in DEFAULT_CLAUDE_DOMAINS {
            assert!(
                rules.contains(&format!("DOMAIN-SUFFIX,{domain},REJECT")),
                "killswitch must REJECT {domain}"
            );
            assert!(
                rules.contains(&format!(
                    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{domain})),REJECT"
                )),
                "killswitch must REJECT QUIC for {domain}"
            );
        }
        assert!(!rules.iter().any(|r| r.contains(TEAM_EXIT_PROXY_NAME)));
        assert_eq!(rules.last().map(String::as_str), Some("MATCH,DIRECT"));
    }

    /// P0-2 + P0-3: Normal runtime config emits full `sniffer` block, `ipv6: true`, `dns.ipv6: false`,
    /// TUN IPv6 takeover fields, leading `IP-CIDR6,::/0,REJECT,no-resolve`, and rejects IPv6-only
    /// personal proxy nodes.
    #[test]
    fn p0_2_and_p0_3_sniffer_and_ipv6_tun_takeover_and_reject_ipv6_only_proxies() {
        let tk = sample_teamkey(DnsProfile::Global);
        let personal = r#"
proxies:
  - { name: "V6-Literal-Node", type: ss, server: "2606:4700:4700::1111", port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "V6-Bracket-Node", type: ss, server: "[2606:4700:4700::1001]", port: 8388, cipher: aes-256-gcm, password: p }
  - { name: "Good-V4-Node", type: ss, server: 198.51.100.77, port: 8388, cipher: aes-256-gcm, password: p }
rules:
  - MATCH,Good-V4-Node
"#;
        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);

        // P0-2 sniffer verification
        assert_eq!(doc["sniffer"]["enable"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["force-dns-mapping"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["parse-pure-ip"].as_bool(), Some(true));
        assert_eq!(doc["sniffer"]["override-destination"].as_bool(), Some(true));
        assert_eq!(
            doc["sniffer"]["sniff"]["TLS"]["ports"]
                .as_sequence()
                .unwrap(),
            &vec![Value::Number(443u16.into())]
        );
        assert_eq!(
            doc["sniffer"]["sniff"]["QUIC"]["ports"]
                .as_sequence()
                .unwrap(),
            &vec![Value::Number(443u16.into())]
        );
        assert_eq!(
            doc["sniffer"]["sniff"]["HTTP"]["ports"]
                .as_sequence()
                .unwrap(),
            &vec![Value::Number(80u16.into())]
        );
        let force_domains: Vec<&str> = doc["sniffer"]["force-domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for d in DEFAULT_CLAUDE_DOMAINS {
            assert!(
                force_domains.contains(d),
                "sniffer force-domain missing {d}"
            );
            let wildcard = format!("+.{d}");
            assert!(
                force_domains.contains(&wildcard.as_str()),
                "sniffer force-domain missing {wildcard}"
            );
        }

        // P0-3 IPv6 TUN takeover & IPv6-only proxy rejection
        assert_eq!(doc["ipv6"].as_bool(), Some(true));
        assert_eq!(doc["dns"]["ipv6"].as_bool(), Some(false));
        assert_eq!(
            doc["tun"]["inet6-address"].as_sequence().unwrap(),
            &vec![Value::String("fdfe:dcba:9876::1/126".into())]
        );
        assert_eq!(
            doc["tun"]["inet6-route-address"].as_sequence().unwrap(),
            &vec![
                Value::String("::/1".into()),
                Value::String("8000::/1".into())
            ]
        );
        let rules = rules_as_strings(&doc);
        assert_eq!(rules[0], "SRC-IP-CIDR,::/0,REJECT");
        assert_eq!(rules[1], "IP-CIDR6,::/0,REJECT,no-resolve");

        // Both IPv6-only personal nodes rejected; IPv4 node preserved.
        assert_eq!(report.rejected_proxies_count, 2);
        let proxy_names: Vec<&str> = doc["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert!(proxy_names.contains(&"Good-V4-Node"));
        assert!(!proxy_names.contains(&"V6-Literal-Node"));
        assert!(!proxy_names.contains(&"V6-Bracket-Node"));
    }

    /// Review P1-#4/#9 + P1-4: Reject ASN rules (`IP-ASN`, `SRC-IP-ASN`, `GEOIP,ASN`, embedded in `AND`)
    /// and verify broad third-party sites (`stripe.com`, `sentry.io`, `intercom.io`, `cloudflareinsights.com`)
    /// are NOT routed to `TEAM-CLAUDE-EXIT` by default (they fall through to `MATCH,DIRECT`).
    #[test]
    fn review_asn_rules_rejected_and_shared_third_party_domains_stay_direct() {
        let tk = sample_teamkey(DnsProfile::Global);
        let personal = r#"
proxies:
  - { name: "节点-香港-01", type: ss, server: 198.51.100.88, port: 8388, cipher: aes-256-gcm, password: p }
rules:
  - IP-ASN,13335,节点-香港-01
  - SRC-IP-ASN,15169,节点-香港-01
  - GEOIP,ASN,节点-香港-01
  - AND,((IP-ASN,13335),(DST-PORT,443)),节点-香港-01
  - AND,((PROCESS-NAME,中文客户端进程名称测试),(DST-PORT,443)),节点-香港-01
  - DOMAIN-SUFFIX,example.org,节点-香港-01
  - MATCH,DIRECT
"#;
        let report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let doc = parse_yaml(&report.runtime_yaml);
        let rules = rules_as_strings(&doc);

        assert!(!rules
            .iter()
            .any(|r| r.contains("IP-ASN") || r.contains("GEOIP,ASN")));
        assert!(rules.contains(&"DOMAIN-SUFFIX,example.org,节点-香港-01".to_string()));
        assert!(rules.contains(
            &"AND,((PROCESS-NAME,中文客户端进程名称测试),(DST-PORT,443)),节点-香港-01".to_string()
        ));
        assert_eq!(rules.last().map(String::as_str), Some("MATCH,DIRECT"));

        // P1-4: Shared third-party apex domains MUST NOT have TEAM-CLAUDE-EXIT rules by default.
        for shared in [
            "stripe.com",
            "sentry.io",
            "intercom.io",
            "intercomcdn.com",
            "cloudflareinsights.com",
        ] {
            assert!(
                !rules.iter().any(|r| r.contains(shared)),
                "default rules must not hijack shared third-party domain `{shared}`"
            );
        }

        // UTF-8 multi-byte redaction & truncation safety (must never panic on Chinese text!).
        let chinese_log = "节点错误https://sub.example.test/api?token=secret 中文password=\"密码\\中测试\" 11111111-2222-4333-8444-555555555555 尾部";
        let sanitized = sanitize_subprocess_text(chinese_log);
        assert!(!sanitized.contains("secret"));
        assert!(!sanitized.contains("11111111-2222-4333-8444-555555555555"));
        assert_eq!(truncate_utf8_safe("中文节点测试", 5), "中");
        assert_eq!(truncate_utf8_safe("中文节点测试", 6), "中文");
    }

    /// P0-A + P0-E: Standalone `probe_urls` hosts (independent of `claude_domains`) MUST be
    /// explicitly REJECTed before `MATCH,DIRECT` AND included in `sniffer.force-domain` in
    /// Kill-Switch config, and `SRC-IP-CIDR,::/0,REJECT` MUST precede `IP-CIDR6,::/0,REJECT,no-resolve`
    /// and all domain/personal rules in both normal and Kill-Switch configs.
    #[test]
    fn p0_a_and_p0_e_killswitch_rejects_standalone_probe_hosts_and_src_ip_cidr6_leads_all_rules() {
        let mut tk = sample_teamkey(DnsProfile::Cn);
        tk.constraints.probe_urls = vec![
            "https://icanhazip.com/".into(),
            "https://api.ipify.org/?format=text".into(),
        ];

        // 1. Kill-Switch config
        let ks_report = compile_killswitch_config(&tk, &sample_options()).unwrap();
        let ks_doc = parse_yaml(&ks_report.runtime_yaml);
        let ks_rules = rules_as_strings(&ks_doc);
        let match_idx = ks_rules
            .iter()
            .position(|r| r == "MATCH,DIRECT")
            .expect("killswitch must end with MATCH,DIRECT");

        assert_eq!(ks_rules[0], "SRC-IP-CIDR,::/0,REJECT");
        assert_eq!(ks_rules[1], "IP-CIDR6,::/0,REJECT,no-resolve");

        let ks_force_domains: Vec<&str> = ks_doc["sniffer"]["force-domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();

        for probe_host in ["icanhazip.com", "api.ipify.org"] {
            let reject_rule = format!("DOMAIN,{probe_host},REJECT");
            let pos = ks_rules
                .iter()
                .position(|r| r == &reject_rule)
                .unwrap_or_else(|| panic!("killswitch missing `{reject_rule}`"));
            assert!(
                pos < match_idx,
                "`{reject_rule}` (idx={pos}) must precede `MATCH,DIRECT` (idx={match_idx})"
            );
            let quic_rule =
                format!("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,{probe_host})),REJECT");
            let quic_pos = ks_rules
                .iter()
                .position(|r| r == &quic_rule)
                .unwrap_or_else(|| panic!("killswitch missing QUIC reject `{quic_rule}`"));
            assert!(quic_pos < match_idx);
            assert!(
                ks_force_domains.contains(&probe_host),
                "killswitch sniffer.force-domain missing probe host `{probe_host}`"
            );
        }

        // 2. Normal runtime config also starts with SRC-IP-CIDR,::/0,REJECT -> IP-CIDR6,::/0,REJECT,no-resolve
        //    before claude_domains and personal rules, and sniffs probe hosts.
        let personal = "rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n  - MATCH,DIRECT\n";
        let rt_report = compile_runtime_config(&tk, Some(personal), &sample_options()).unwrap();
        let rt_doc = parse_yaml(&rt_report.runtime_yaml);
        let rt_rules = rules_as_strings(&rt_doc);
        assert_eq!(rt_rules[0], "SRC-IP-CIDR,::/0,REJECT");
        assert_eq!(rt_rules[1], "IP-CIDR6,::/0,REJECT,no-resolve");
        let first_claude_idx = rt_rules
            .iter()
            .position(|r| r.contains("claude.ai"))
            .unwrap();
        let personal_idx = rt_rules
            .iter()
            .position(|r| r == "DOMAIN-SUFFIX,example.org,DIRECT")
            .unwrap();
        assert!(1 < first_claude_idx && first_claude_idx < personal_idx);

        let rt_force_domains: Vec<&str> = rt_doc["sniffer"]["force-domain"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(rt_force_domains.contains(&"icanhazip.com"));
        assert!(rt_force_domains.contains(&"api.ipify.org"));
    }
}
