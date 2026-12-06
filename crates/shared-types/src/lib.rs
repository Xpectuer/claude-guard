pub mod crypto;
pub mod error;
pub mod ipc;
pub mod managed_session;
pub mod teamkey;

pub use crypto::{
    build_signing_payload, decode_signing_key, decode_verifying_key, encode_signing_key,
    encode_verifying_key, generate_keypair, open_teamkey, open_teamkey_from_bytes,
    open_teamkey_from_bytes_with_policy, open_teamkey_from_json,
    open_teamkey_from_json_with_policy, open_teamkey_with_policy, seal_teamkey,
    seal_teamkey_to_json, seal_teamkey_to_json_with_policy, seal_teamkey_with_policy,
    TeamKeyEnvelope,
};
pub use ed25519_dalek::VerifyingKey;
pub use error::TeamKeyError;
pub use ipc::DetectionState;
pub use teamkey::{
    is_documentation_ipv4, is_public_ipv4, merge_claude_domains, parse_probe_host,
    redact_probe_url_host, validate_domain, validate_reality_public_key, validate_reality_short_id,
    DnsProfile, RelayConfig, TeamConstraints, TeamKey, TeamKeySummary, ValidationPolicy,
    ALLOWED_REALITY_FINGERPRINTS, ALLOWED_REALITY_FLOWS, DEFAULT_CLAUDE_DOMAINS,
    OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS, REQUIRED_CORE_CLAUDE_DOMAINS, TEAMKEY_CONTAINER_VERSION,
    TEAMKEY_SCHEMA_VERSION, TEAM_EXIT_PROXY_NAME,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::*;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use base64::Engine;
    use uuid::Uuid;

    /// Valid synthetic 32-byte Reality public key encoded with URL_SAFE_NO_PAD (43 chars).
    fn synthetic_reality_pubkey() -> String {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(11);
        }
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn sample_teamkey(dns_profile: DnsProfile) -> TeamKey {
        TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: "member-test-01".into(),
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
                    "https://probe-primary.example.test/ip?token=secret-query-1".into(),
                    "https://probe-backup.example.test/ip?api_key=secret-query-2".into(),
                ],
                claude_domains: DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            },
        }
    }

    #[test]
    fn seal_and_open_roundtrip_cn_and_global_with_multi_probe_urls() {
        let (sk, vk) = generate_keypair().expect("OS RNG must succeed");
        let policy = ValidationPolicy::allow_documentation();
        for profile in [DnsProfile::Cn, DnsProfile::Global] {
            let tk = sample_teamkey(profile);
            let sealed_json =
                seal_teamkey_to_json_with_policy(&tk, &sk, policy).expect("seal must succeed");
            let opened = open_teamkey_from_json_with_policy(&sealed_json, &vk, policy)
                .expect("open must succeed");
            assert_eq!(opened, tk);
            assert_eq!(
                opened.probe_hosts().unwrap(),
                vec![
                    "probe-primary.example.test".to_string(),
                    "probe-backup.example.test".to_string()
                ]
            );
        }
    }

    #[test]
    fn strict_production_validation_accepts_public_ip_and_rejects_private_loopback_and_doc_ips() {
        let mut tk = sample_teamkey(DnsProfile::Cn);
        // RFC 5737 doc IPs rejected under default strict production policy.
        assert!(matches!(
            tk.validate(),
            Err(TeamKeyError::Validation {
                field: "relay.server",
                ..
            })
        ));

        // Public IPv4 (well-known DNS IPs used solely as non-private syntax check) passes strict policy.
        tk.relay.server = "1.1.1.1".into();
        tk.constraints.expected_exit_ip = "8.8.8.8".into();
        assert!(tk.validate().is_ok());

        for bad_ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "198.18.0.1",
            "203.0.113.10",
            "198.51.100.95",
            "192.0.2.1",
        ] {
            let mut t = tk.clone();
            t.relay.server = bad_ip.into();
            assert!(
                matches!(
                    t.validate(),
                    Err(TeamKeyError::Validation {
                        field: "relay.server",
                        ..
                    })
                ),
                "strict policy must reject relay.server={bad_ip}"
            );

            let mut t2 = tk.clone();
            t2.constraints.expected_exit_ip = bad_ip.into();
            assert!(
                matches!(
                    t2.validate(),
                    Err(TeamKeyError::Validation {
                        field: "constraints.expected_exit_ip",
                        ..
                    })
                ),
                "strict policy must reject expected_exit_ip={bad_ip}"
            );
        }

        // Even under allow_documentation policy, private/loopback/link-local MUST still be rejected.
        let doc_policy = ValidationPolicy::allow_documentation();
        for bad_ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
        ] {
            let mut t = sample_teamkey(DnsProfile::Cn);
            t.relay.server = bad_ip.into();
            assert!(t.validate_with_policy(doc_policy).is_err());
        }
    }

    #[test]
    fn reality_parameters_strictly_validated_for_mihomo() {
        let policy = ValidationPolicy::allow_documentation();

        // Bad public_key: wrong length / padded / non-base64url / all-zero
        for bad_pk in [
            "SYNTHETIC_REALITY_PUBKEY_TEST",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // 32 zero bytes
            "mm5u3T4WMPpdQClVrTF6G5bzjK9zBnLJ7NjHPB9WShQ=", // padded
            "not!valid!base64",
            "",
        ] {
            let mut tk = sample_teamkey(DnsProfile::Cn);
            tk.relay.public_key = bad_pk.into();
            assert!(
                matches!(
                    tk.validate_with_policy(policy),
                    Err(TeamKeyError::Validation {
                        field: "relay.public_key",
                        ..
                    })
                ),
                "must reject invalid public_key `{bad_pk}`"
            );
        }

        // short_id: empty & even 2..=16 hex accepted; odd length / >16 / non-hex rejected
        for good_sid in ["", "ab", "0123abcd", "0123456789abcdef"] {
            let mut tk = sample_teamkey(DnsProfile::Cn);
            tk.relay.short_id = good_sid.into();
            assert!(
                tk.validate_with_policy(policy).is_ok(),
                "must accept valid short_id `{good_sid}`"
            );
        }
        for bad_sid in ["a", "abc", "0123456789abcdef00", "zzzz"] {
            let mut tk = sample_teamkey(DnsProfile::Cn);
            tk.relay.short_id = bad_sid.into();
            assert!(
                matches!(
                    tk.validate_with_policy(policy),
                    Err(TeamKeyError::Validation {
                        field: "relay.short_id",
                        ..
                    })
                ),
                "must reject invalid short_id `{bad_sid}`"
            );
        }

        // flow allowlist
        let mut bad_flow = sample_teamkey(DnsProfile::Cn);
        bad_flow.relay.flow = "xtls-rprx-direct".into();
        assert!(matches!(
            bad_flow.validate_with_policy(policy),
            Err(TeamKeyError::Validation {
                field: "relay.flow",
                ..
            })
        ));

        // fingerprint allowlist
        let mut bad_fp = sample_teamkey(DnsProfile::Cn);
        bad_fp.relay.fingerprint = "unknown-browser".into();
        assert!(matches!(
            bad_fp.validate_with_policy(policy),
            Err(TeamKeyError::Validation {
                field: "relay.fingerprint",
                ..
            })
        ));
    }

    #[test]
    fn missing_any_mandatory_core_claude_domain_fails_closed() {
        let policy = ValidationPolicy::allow_documentation();
        for required in REQUIRED_CORE_CLAUDE_DOMAINS {
            let mut tk = sample_teamkey(DnsProfile::Cn);
            tk.constraints
                .claude_domains
                .retain(|d| !d.eq_ignore_ascii_case(required));
            let err = tk.validate_with_policy(policy).unwrap_err();
            assert!(
                matches!(
                    err,
                    TeamKeyError::Validation {
                        field: "constraints.claude_domains",
                        ..
                    }
                ),
                "removing `{required}` must fail validation"
            );
        }
    }

    #[test]
    fn tamper_ciphertext_fails_signature_verification() {
        let (sk, vk) = generate_keypair().unwrap();
        let policy = ValidationPolicy::allow_documentation();
        let tk = sample_teamkey(DnsProfile::Cn);
        let mut env = seal_teamkey_with_policy(&tk, &sk, policy).unwrap();

        let mut ct = BASE64.decode(&env.ciphertext).unwrap();
        ct[0] ^= 0xFF;
        env.ciphertext = BASE64.encode(ct);

        let err = open_teamkey_with_policy(&env, &vk, policy).unwrap_err();
        assert!(matches!(err, TeamKeyError::InvalidSignature));
    }

    #[test]
    fn tamper_nonce_fails_signature_verification() {
        let (sk, vk) = generate_keypair().unwrap();
        let policy = ValidationPolicy::allow_documentation();
        let tk = sample_teamkey(DnsProfile::Cn);
        let mut env = seal_teamkey_with_policy(&tk, &sk, policy).unwrap();

        let mut nonce = BASE64.decode(&env.nonce).unwrap();
        nonce[0] ^= 0x01;
        env.nonce = BASE64.encode(nonce);

        let err = open_teamkey_with_policy(&env, &vk, policy).unwrap_err();
        assert!(matches!(err, TeamKeyError::InvalidSignature));
    }

    #[test]
    fn tamper_version_fails_signature_verification() {
        let (sk, vk) = generate_keypair().unwrap();
        let policy = ValidationPolicy::allow_documentation();
        let tk = sample_teamkey(DnsProfile::Global);
        let mut env = seal_teamkey_with_policy(&tk, &sk, policy).unwrap();
        env.v = 2;

        let err = open_teamkey_with_policy(&env, &vk, policy).unwrap_err();
        assert!(matches!(err, TeamKeyError::InvalidSignature));
    }

    #[test]
    fn wrong_verifying_key_fails_signature_verification() {
        let (sk1, _vk1) = generate_keypair().unwrap();
        let (_sk2, vk2) = generate_keypair().unwrap();
        let policy = ValidationPolicy::allow_documentation();
        let tk = sample_teamkey(DnsProfile::Cn);

        let env = seal_teamkey_with_policy(&tk, &sk1, policy).unwrap();
        let err = open_teamkey_with_policy(&env, &vk2, policy).unwrap_err();
        assert!(matches!(err, TeamKeyError::InvalidSignature));
    }

    #[test]
    fn missing_fields_and_invalid_dns_profile_fail_deserialization() {
        let missing_relay = r#"{
            "schema_version": 1,
            "member_name": "m1",
            "issued_at": "2026-12-01T08:00:00Z",
            "dns_profile": "cn",
            "constraints": {
                "expected_exit_ip": "198.51.100.95",
                "probe_urls": ["https://probe.example.test"],
                "claude_domains": ["claude.ai"]
            }
        }"#;
        assert!(serde_json::from_str::<TeamKey>(missing_relay).is_err());

        let bad_profile = r#"{
            "schema_version": 1,
            "member_name": "m1",
            "issued_at": "2026-12-01T08:00:00Z",
            "dns_profile": "mars",
            "relay": {
                "server": "203.0.113.10",
                "port": 443,
                "uuid": "11111111-2222-4333-8444-555555555555",
                "flow": "xtls-rprx-vision",
                "sni": "www.icloud.com",
                "fingerprint": "chrome",
                "public_key": "mm5u3T4WMPpdQClVrTF6G5bzjK9zBnLJ7NjHPB9WShQ",
                "short_id": "abcd1234"
            },
            "constraints": {
                "expected_exit_ip": "198.51.100.95",
                "probe_urls": ["https://probe.example.test"],
                "claude_domains": ["claude.ai"]
            }
        }"#;
        assert!(serde_json::from_str::<TeamKey>(bad_profile).is_err());
    }

    #[test]
    fn validation_rejects_empty_or_non_https_probe_urls_without_echoing_tokens() {
        let policy = ValidationPolicy::allow_documentation();

        let mut tk = sample_teamkey(DnsProfile::Cn);
        tk.constraints.probe_urls.clear();
        assert!(matches!(
            tk.validate_with_policy(policy),
            Err(TeamKeyError::Validation {
                field: "constraints.probe_urls",
                ..
            })
        ));

        let mut tk2 = sample_teamkey(DnsProfile::Cn);
        tk2.constraints.probe_urls =
            vec!["http://user:supersecret@insecure.example.test/ip?token=leakme".into()];
        let err = tk2.validate_with_policy(policy).unwrap_err();
        let err_str = err.to_string();
        assert!(!err_str.contains("supersecret"));
        assert!(!err_str.contains("leakme"));
        assert!(matches!(
            err,
            TeamKeyError::Validation {
                field: "constraints.probe_urls",
                ..
            }
        ));

        let mut tk3 = sample_teamkey(DnsProfile::Cn);
        tk3.constraints.claude_domains = vec!["https://claude.ai".into()];
        assert!(matches!(
            tk3.validate_with_policy(policy),
            Err(TeamKeyError::Validation {
                field: "constraints.claude_domains",
                ..
            })
        ));
    }

    #[test]
    fn teamkey_debug_and_redacted_summary_never_leak_secrets_or_probe_query_tokens() {
        let tk = sample_teamkey(DnsProfile::Cn);
        let debug_str = format!("{:?}", tk);
        assert!(!debug_str.contains(&tk.relay.uuid));
        assert!(!debug_str.contains(&tk.relay.public_key));
        assert!(!debug_str.contains(&tk.relay.short_id));
        assert!(!debug_str.contains(&tk.relay.server));
        assert!(!debug_str.contains("secret-query-1"));
        assert!(!debug_str.contains("secret-query-2"));
        assert!(debug_str.contains("probe-primary.example.test"));

        let summary = tk.redacted_summary();
        let summary_json = serde_json::to_string(&summary).unwrap();
        assert!(!summary_json.contains(&tk.relay.uuid));
        assert!(!summary_json.contains(&tk.relay.public_key));
        assert!(!summary_json.contains(&tk.relay.short_id));
        assert!(!summary_json.contains(&tk.relay.server));
        assert!(!summary_json.contains("secret-query-1"));
        assert!(!summary_json.contains("secret-query-2"));
        assert!(summary_json.contains("probe-primary.example.test"));
        assert!(summary_json.contains(&tk.member_name));
    }

    #[test]
    fn service_status_ipc_omits_controller_addr_and_secret() {
        let status = ServiceStatusResult {
            state: ServiceState::Ready,
            tun_up: true,
            mihomo_pid: Some(4242),
            active_member: Some("member-test-01".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            dns_profile: Some(DnsProfile::Cn),
            probe_urls: vec!["https://probe-primary.example.test/ip?tok=hidden".into()],
            last_error: None,
            process_alive: true,
            tun_interface_confirmed: true,
            initial_probe_diagnostic: None,
            exit_probe_generation: 1,
            killswitch_active: false,
            killswitch_network_blocking: false,
            stop_unconfirmed: false,
        };
        let serialized = serde_json::to_string(&status).unwrap();
        assert!(!serialized.contains("controller_addr"));
        assert!(!serialized.contains("controller_secret"));
        assert!(serialized.contains("\"READY\""));
        assert!(serialized.contains("\"killswitch_active\":false"));

        let debug_str = format!("{:?}", status);
        assert!(!debug_str.contains("hidden"));
        assert!(debug_str.contains("probe-primary.example.test"));

        let roundtrip: ServiceStatusResult = serde_json::from_str(&serialized).unwrap();
        assert_eq!(roundtrip, status);
    }

    #[test]
    fn service_status_network_blocking_defaults_to_false_for_older_payloads() {
        let mut payload = serde_json::json!({
            "state": "ALERT", "tun_up": true, "process_alive": true,
            "tun_interface_confirmed": true, "killswitch_active": true, "probe_urls": [],
        });
        let legacy: ServiceStatusResult = serde_json::from_value(payload.clone()).unwrap();
        assert!(legacy.killswitch_active);
        assert!(!legacy.killswitch_network_blocking);
        payload["killswitch_network_blocking"] = serde_json::Value::Bool(true);
        let current: ServiceStatusResult = serde_json::from_value(payload).unwrap();
        assert!(current.killswitch_active && current.killswitch_network_blocking);
    }

    #[test]
    fn p1_4_default_claude_domains_excludes_broad_shared_third_party_suffixes() {
        for broad in [
            "stripe.com",
            "sentry.io",
            "intercom.io",
            "intercomcdn.com",
            "cloudflareinsights.com",
        ] {
            assert!(
                !DEFAULT_CLAUDE_DOMAINS.contains(&broad),
                "DEFAULT_CLAUDE_DOMAINS must not include broad shared third-party suffix `{broad}`"
            );
            assert!(
                !REQUIRED_CORE_CLAUDE_DOMAINS.contains(&broad),
                "REQUIRED_CORE_CLAUDE_DOMAINS must not include `{broad}`"
            );
        }
        for core in REQUIRED_CORE_CLAUDE_DOMAINS {
            assert!(
                DEFAULT_CLAUDE_DOMAINS.contains(core),
                "DEFAULT_CLAUDE_DOMAINS must include core domain `{core}`"
            );
        }
        assert!(OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS.contains(&"js.stripe.com"));
        assert!(!OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS.contains(&"stripe.com"));
    }

    #[test]
    fn signing_payload_length_prefix_prevents_concatenation_ambiguity() {
        let p1 = build_signing_payload(1, b"ab", b"cd").unwrap();
        let p2 = build_signing_payload(1, b"a", b"bcd").unwrap();
        assert_ne!(p1, p2);
    }

    #[test]
    fn ipc_envelope_enforces_jsonrpc_2_0_strict_constraints() {
        let req = RpcRequest::with_typed_params(
            RpcId::Number(1),
            methods::PROXIES_SELECT,
            &ProxiesSelectParams {
                group: "Proxy".into(),
                proxy: "HK-01".into(),
            },
        )
        .unwrap();
        let raw = serde_json::to_string(&req).unwrap();
        let parsed: RpcRequest = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, req);
        assert_eq!(
            parsed.parse_typed().unwrap(),
            TypedRpcCall::ProxiesSelect(ProxiesSelectParams {
                group: "Proxy".into(),
                proxy: "HK-01".into(),
            })
        );

        // Reject wrong jsonrpc version
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"1.0","id":1,"method":"service.status"}"#
        )
        .is_err());

        // Omitted params succeeds for zero-param methods
        let omitted: RpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"service.status"}"#).unwrap();
        assert_eq!(omitted.params, None);
        assert_eq!(omitted.parse_typed().unwrap(), TypedRpcCall::ServiceStatus);

        // Empty object params succeeds for zero-param methods
        let empty_obj: RpcRequest = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"service.status","params":{}}"#,
        )
        .unwrap();
        assert!(empty_obj.params.is_some());
        assert_eq!(
            empty_obj.parse_typed().unwrap(),
            TypedRpcCall::ServiceStatus
        );

        // Explicit params: null MUST be rejected (even for zero-param or optional-param methods)
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"service.status","params":null}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"tunnel.start","params":null}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"service.status","params":[]}"#
        )
        .is_err());

        // Reject scalar params
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"service.status","params":"scalar"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":1,"method":"service.status","params":42}"#
        )
        .is_err());

        // Reject null request id
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"jsonrpc":"2.0","id":null,"method":"service.status"}"#
        )
        .is_err());

        // Valid success response roundtrip & accessors
        let resp = RpcResponse::success(
            RpcId::Number(1),
            serde_json::to_value(OkResult { ok: true }).unwrap(),
        );
        assert!(resp.is_success());
        assert!(!resp.is_error());
        assert_eq!(resp.id(), Some(&RpcId::Number(1)));
        assert_eq!(resp.jsonrpc(), JsonRpcVersion);
        let resp_raw = serde_json::to_string(&resp).unwrap();
        let resp_parsed: RpcResponse = serde_json::from_str(&resp_raw).unwrap();
        assert_eq!(resp_parsed, resp);

        // Valid id:null error response (e.g., parse error)
        let null_err = RpcResponse::parse_error("malformed JSON");
        assert!(null_err.is_error());
        assert!(!null_err.is_success());
        assert_eq!(null_err.id(), None);
        let null_err_raw = serde_json::to_string(&null_err).unwrap();
        assert!(null_err_raw.contains(r#""id":null"#));
        let null_err_parsed: RpcResponse = serde_json::from_str(&null_err_raw).unwrap();
        assert_eq!(null_err_parsed, null_err);

        // Reject response containing BOTH result and error
        assert!(serde_json::from_str::<RpcResponse>(
            r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true},"error":{"code":-32600,"message":"bad"}}"#
        )
        .is_err());

        // Reject response containing NEITHER result nor error
        assert!(serde_json::from_str::<RpcResponse>(r#"{"jsonrpc":"2.0","id":1}"#).is_err());

        // Reject success response with id:null
        assert!(serde_json::from_str::<RpcResponse>(
            r#"{"jsonrpc":"2.0","id":null,"result":{"ok":true}}"#
        )
        .is_err());

        // Reject response with wrong jsonrpc version
        assert!(serde_json::from_str::<RpcResponse>(
            r#"{"jsonrpc":"2.1","id":1,"result":{"ok":true}}"#
        )
        .is_err());
    }
}
pub mod entry_status;
