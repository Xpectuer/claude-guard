# `guard-service`

Privileged background daemon (`claude-guard-service`) for Claude Guard (新加坡固定出口), implementing SPEC v0.2 Sections 2, 3, 5, and 6:

- **Local IPC & Peer Auth (`ipc`, `peer_auth`)**: Unix Domain Socket (macOS/Unix, default `/var/run/claude-guard.sock`) and Windows Named Pipe (`\\.\pipe\claude-guard` with explicit protected DACL) serving all 11 JSON-RPC 2.0 methods with kernel peer PID & executable allowlist verification.
- **Credential & Serial State Machine (`service`)**: Ed25519 signature verification and AES-256-GCM decryption for `.teamkey` imports persisted with Unix `0600` / Windows protected DACL; global `tokio::sync::Mutex` serializing mutating lifecycle operations with hot-reload rollback.
- **Constrained Pre-Fetcher (`fetcher`)**: `.no_proxy()` HTTP/HTTPS fetcher enforcing hop-by-hop redirect validation, pre-dial DNS/IP public-unicast checks with IP pinning (`resolve_to_addrs`), redirect/timeout/body-size limits, and static expansion of remote `proxy-providers` / `rule-providers` into `config-compiler`.
- **`mihomo` Supervision & Hard-Filtered Controller Proxy (`integrity`, `mihomo`, `controller`)**: SHA-256 verification of `mihomo` and offline Geo databases (`geoip.metadb` / optional `geosite.dat`), random loopback controller port with `Zeroizing<String>` secret isolation, graceful stop & crash cleanup, and server-side hard filtering blocking `TEAM-CLAUDE-EXIT` and built-in targets.
- **Exit-IP Probe & Environment Inspection (`probe`, `env_inspect`)**: Primary/backup `.teamkey` `probe_urls` failover with 2-consecutive-round alert hysteresis, system proxy & conflict process detection, legacy `team-rollout` detection/remediation, and strictly redacted `diagnostics.bundle`.
