# Claude Guard

Cross-platform (`macOS` + `Windows x64`) dedicated routing client that isolates team Claude traffic onto a single fixed Singapore egress (`新加坡固定出口`) without setting proxy environment variables or OS-wide system proxies.

For the full architecture and acceptance specification (in Chinese), see [SPEC.md](SPEC.md). For internal beta installation, Gatekeeper/SmartScreen handling, and uninstall procedures (in Chinese), see [packaging/BETA-INSTALL-GUIDE.md](packaging/BETA-INSTALL-GUIDE.md).

---

## 1. Overview & Design Goals

Claude Guard replaces ad-hoc shell wrappers and manual Clash overrides with a locked single-tunnel client designed around four core goals:

1. **Single Fixed Egress (`DMIT -> WireGuard -> SG Fixed IPv4 Exit`)**:
   - All protected Claude and anti-bot domains (`claude_domains`) plus configured exit-IP probe hosts (`probe_urls`) route exclusively to one reserved proxy entry, `TEAM-CLAUDE-EXIT` (`VLESS + Reality` over TCP 443 -> Hong Kong DMIT transit relay running `sing-box` -> WireGuard `Table=100` -> Singapore fixed IPv4 exit).
   - No multi-node load balancing or automatic exit failover is performed on the client.
2. **Zero Proxy Environment Variables / Zero System Proxy**:
   - Never injects `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, or `--proxy-server` into Chrome, Claude Desktop, or Claude Code CLI.
   - Never enables an OS-level system proxy and never opens local `port` / `socks-port` / `mixed-port` listeners (`allow-lan: false`, TUN-only).
3. **Dual-Process Privilege Separation**:
   - **Unprivileged Desktop UI (`apps/desktop` / `claude-guard-ui`)**: Tauri v2 tray app (`420 × 580` px, four-block layout with Chinese traffic-light status such as `专线已就绪 · 新加坡固定出口` / `新加坡固定出口`) running under the interactive user's account.
   - **Privileged Background Daemon (`crates/guard-service` / `claude-guard-service`)**: Runs as a `root` LaunchDaemon on macOS or a `LocalSystem` Windows Service on Windows; validates `.teamkey` credentials, compiles `runtime.yaml`, verifies SHA-256 digests of `mihomo` and offline Geo databases, supervises `mihomo v1.19.34` (with `go:embed` Wintun on Windows), keeps the loopback `external-controller` secret isolated from the UI, and enforces the service-side fail-closed Kill-Switch.
4. **5-Layer Runtime Guardrails**:
   - **Zero-proxy launchers**: Launches an isolated Chrome profile (`--user-data-dir`, `--disable-quic`, and `dns_over_https.mode = "off"` preset in `Preferences`), launches unmodified Claude Desktop (tracking pre-`READY` launches to prompt a restart), and leaves `claude` CLI untouched without wrapper env vars.
   - **5-second OS system proxy monitoring**: Polls OS proxy state (`scutil --proxy` on macOS; read-only `HKEY_USERS\<console_sid>` in the daemon plus `HKCU` in the UI on Windows) and offers one-click remediation.
   - **Dual-TUN & legacy `team-rollout` preflight**: Scans for conflicting proxy processes (`clash-verge`, `mihomo-party`, `flclash`, `sing-box`, `ClashX`, etc.), legacy `127.0.0.1:17890` listeners, and residual shell profile wrappers before starting the tunnel.
   - **Periodic exit-IP verification & Kill-Switch**: Polls `.teamkey` `constraints.probe_urls` every 20 seconds using a `.no_proxy()` HTTPS client with primary/backup failover, triggering `ALERT` immediately on `IpMismatch` or after 2 consecutive `AllFailed` rounds and engaging the service-side fail-closed Kill-Switch.
   - **Tray minimize & exit interlock**: Closing the main window minimizes to the system tray without stopping the tunnel; quitting from the tray prompts and terminates only Claude Desktop and the isolated Chrome profile (matched precisely by `--user-data-dir`, preserving regular Chrome) and reminds the user to close active `claude` CLI sessions before stopping the TUN.

---

## 2. Repository Structure

| Path | Responsibility |
| :--- | :--- |
| [SPEC.md](SPEC.md) | Authoritative architecture, IPC/credential contract, and 10-item physical-machine acceptance specification (`v0.3`, Chinese). |
| [Cargo.toml](Cargo.toml), [Cargo.lock](Cargo.lock) | 5-member Rust workspace (`shared-types`, `teamkey-gen`, `config-compiler`, `guard-service`, `apps/desktop/src-tauri`) with locked dependencies. |
| `crates/shared-types/` | `.teamkey` v1 schema, Ed25519 signing + AES-256-GCM sealing/opening, strict `ValidationPolicy`, and JSON-RPC 2.0 IPC envelopes for all 11 daemon methods ([Cargo.toml](crates/shared-types/Cargo.toml)). |
| `crates/teamkey-gen/` | Offline administrator CLI (`keygen`, `issue`, `verify`) with atomic restricted file writes and redacted metadata output ([Cargo.toml](crates/teamkey-gen/Cargo.toml)). |
| `crates/config-compiler/` | Hardened YAML streaming parser (`yaml_guard.rs`), personal subscription sanitization, dynamic DNS/QUIC/IPv6 rule synthesis, `mihomo -t` validation and atomic replacement, and Kill-Switch config generation ([Cargo.toml](crates/config-compiler/Cargo.toml)). |
| `crates/guard-service/` | Privileged `claude-guard-service` daemon: local IPC + OS peer/session auth + v2 HMAC-SHA256 handshake, Windows SCM bridge, constrained `.no_proxy()` provider pre-fetcher, SHA-256 asset integrity checks, `mihomo` lifecycle/orphan recovery, hard-filtered controller proxy, exit-IP patrol, Kill-Switch engine, and redacted diagnostics ([Cargo.toml](crates/guard-service/Cargo.toml), [crates/guard-service/README.md](crates/guard-service/README.md)). |
| `apps/desktop/` | Tauri v2 desktop app (`claude-guard-ui`): zero-dependency HTML/CSS/JS frontend (`frontend/`, `scripts/build.mjs`, `test/frontend.test.mjs`) and Rust backend (`src-tauri/`) with OS server-identity checks, ancestor path trust guards, Chrome/Claude launchers, Windows `HKCU` proxy remediation, and tray interlock ([package.json](apps/desktop/package.json), [src-tauri/Cargo.toml](apps/desktop/src-tauri/Cargo.toml), [tauri.conf.json](apps/desktop/src-tauri/tauri.conf.json)). |
| `packaging/` | Beta install guide ([BETA-INSTALL-GUIDE.md](packaging/BETA-INSTALL-GUIDE.md)), pinned `mihomo v1.19.34` + Geo checksum manifest ([assets-manifest.json](packaging/assets-manifest.json)), offline asset verifier ([verify-assets-manifest.py](packaging/scripts/verify-assets-manifest.py)), macOS `.pkg` scripts & LaunchDaemon plist (`packaging/macos/`), and Windows NSIS installer/service/cleanup scripts (`packaging/windows/`). |
| `.github/` | Native macOS + Windows CI workflow ([ci.yml](.github/workflows/ci.yml)) and CI gate/packaging helpers ([native_gates.py](.github/scripts/native_gates.py), [pinned_assets.py](.github/scripts/pinned_assets.py), [windows-package.ps1](.github/scripts/windows-package.ps1)). |
| `scripts/runtime-check/` | Offline synthetic runtime checkers (`C-0001`–`C-0004`) and standalone Rust fixture workspace ([check_cli.py](scripts/runtime-check/check_cli.py), [check_rust.py](scripts/runtime-check/check_rust.py), [selftest_protocol.py](scripts/runtime-check/selftest_protocol.py)). |
| `docs/` | Non-privileged QA baseline plan/evidence ([TEST-PLAN.md](docs/qa/2026-12-01-baseline/TEST-PLAN.md), [EVIDENCE.txt](docs/qa/2026-12-01-baseline/EVIDENCE.txt)) and runtime-check feature maps & reports ([REPORT.md](docs/runtime-check/REPORT.md), [index.json](docs/runtime-check/index.json)). |
| [.gitignore](.gitignore) | Blocks local credentials (`*.teamkey`, `*.key`, `*.pem`, `teamkey.bin`, `claude-team-client.json`, `personal.yaml`, `runtime.yaml`), legacy `team-rollout*` archives, and build outputs. |

---

## 3. Key Security & Runtime Invariants

- **`.teamkey` Signing, Encryption & Compile-Time Release Gates**:
  - `.teamkey` containers (`v: 1`) wrap AES-256-GCM ciphertext with an offline Ed25519 signature over length-prefixed `(v, nonce, ciphertext)`.
  - `guard-service` compiled with `--features release-trust-root` requires `CLAUDE_GUARD_ADMIN_PUBKEY_B64` at compile time (`crates/guard-service/build.rs`), enforcing canonical curve encoding, `is_torsion_free()`, and rejecting placeholder keys, weak points, and `+/-B` (`trust_root_validation.rs`); release binaries also reject `--verifying-key-b64`, `--verifying-key-file`, runtime env overrides, and `--allow-dev-unpinned-assets`.
  - `claude-guard-ui` compiled with `--features release-service-identity` requires a non-zero 64-hex `CLAUDE_GUARD_SERVICE_SHA256` at compile time (`apps/desktop/src-tauri/build.rs`) and refuses to connect without a pinned server digest or code-signature verifier.
- **OS-Level IPC Authentication & Zero-Frame Rejection**:
  - **Client verifies server before sending any byte** (`apps/desktop/src-tauri/src/ipc_client.rs`): checks `LOCAL_PEERPID` / `LOCAL_PEERCRED` (`uid == 0`, executable path `/Library/Application Support/ClaudeGuard/bin/claude-guard-service`, and SHA-256) on macOS, or `GetNamedPipeServerProcessId` (`LocalSystem` `S-1-5-18`, executable path, and SHA-256) on Windows. Untrusted peers are rejected with zero frames written.
  - **Mutual v2 HMAC-SHA256 handshake & daemon peer auth**: uses a per-session CSPRNG secret (`ipc-handshake.token`) rotated on startup and console session switches (`peer_auth.rs`); Windows Named Pipe `\\.\pipe\claude-guard` enforces a protected DACL with client access mask `0x0012019b` (excluding `FILE_CREATE_PIPE_INSTANCE` and `GENERIC_WRITE`) and `SECURITY_IDENTIFICATION` open flags while binding peers to `TokenSessionId` and `AuthenticationId` LUID.
  - **Controller isolation**: `controller_addr` and `controller_secret` are never exposed via `service.status` or any IPC response; `proxies.list` and `proxies.select` hard-filter `TEAM-CLAUDE-EXIT` and built-in policy targets.
- **QUIC (UDP 443) Blocking & Protocol Sniffing**:
  - `config-compiler` emits `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,<domain>)),REJECT` for every domain in `.teamkey` `claude_domains` ahead of `TEAM-CLAUDE-EXIT` routes, paired with `sniffer` (`TLS`/`QUIC`/`HTTP`, `parse-pure-ip: true`, `override-destination: true`) and `--disable-quic` in isolated Chrome to prevent HTTP/3 bypass.
- **IPv6 Leak Prevention**:
  - Generated configs enforce top-level `ipv6: true` + `dns.ipv6: false` (no AAAA records), TUN IPv6 takeover (`fdfe:dcba:9876::1/126` and `inet6-route-address: ["::/1", "8000::/1"]`), and top-priority rules `SRC-IP-CIDR,::/0,REJECT` (immune to `sniffer.override-destination`) + `IP-CIDR6,::/0,REJECT,no-resolve`, while explicitly rejecting pure IPv6 literal proxy nodes in personal subscriptions.
- **Offline Geo Assets, Subscription Sanitization & `IsSafePath`**:
  - Pinned `mihomo v1.19.34` (with Wintun embedded via `sing-tun v0.4.29` `go:embed` + `memmod.LoadLibrary` inside `mihomo.exe`, requiring no external `wintun.dll`) and offline `geoip.metadb` + `geosite.dat` are SHA-256 verified before launch (`geodata-mode: false`, `geo-auto-update: false`).
  - `config-compiler` and `ConstrainedFetcher` allowlist top-level keys (`proxies`, `proxy-groups`, `rules`, plus pre-expanded HTTP/`inline` providers), block `file` providers, `.mrs` rulesets, `IP-ASN`/`SRC-IP-ASN`/`GEOIP,ASN`, deprecated `relay` groups, private/SSRF targets, and YAML alias bombs (`YamlSafetyLimits`), materialize dynamic `include-all*`/`use` selectors deterministically via bounded linear-time NFA, strip personal rules matching Claude or `probe_urls` domains or targeting reserved names, and validate `<data_dir>/runtime.yaml` (`IsSafePath`) with `mihomo -t` before atomic swap.
- **Service-Side Fail-Closed Kill-Switch**:
  - Triggered by `IpMismatch`, 2 consecutive `AllFailed` probe rounds, OS system proxy enabled during an active tunnel, or `mihomo` crash. Serialized via `operation_lock`, it terminates managed Chrome/Claude Desktop processes before kernel teardown, atomically writes a Kill-Switch `runtime.yaml` (`proxies: []`, IPv6 + all `claude_domains` + `probe_urls` hosts -> `REJECT`), confirms old kernel exit before spawning a clean Kill-Switch kernel, and locks `killswitch_active = true` until explicit `tunnel.stop` or a clean `tunnel.start`.
  - **Phase 1 boundary**: Claude Guard does not ship a kernel-mode firewall driver (no Windows WFP or macOS `NETransparentProxyProvider`). If the OS forcibly kills `claude-guard-service` itself or a user runs an unmanaged terminal `claude` CLI directly, enforcement relies on the transit relay (`sing-box` allowlist + final `reject`), exit firewall, and UI alerts.
- **Platform Service Boundaries**:

| Aspect | macOS | Windows (`x64`) |
| :--- | :--- | :--- |
| Service & identity | LaunchDaemon `com.claudeguard.service` (`root:wheel`) | Windows Service `ClaudeGuardService` (`LocalSystem`, `S-1-5-18`) |
| Protected dirs | `/Library/Application Support/ClaudeGuard/{bin,data}` | `%ProgramData%\ClaudeGuard\{bin,data}` (`UI` in `%ProgramFiles%\ClaudeGuard\`) |
| IPC transport | Unix Domain Socket `/var/run/claude-guard.sock` | Named Pipe `\\.\pipe\claude-guard` |
| System proxy control | Disabled by `root` daemon via `networksetup` | Read-only `HKEY_USERS\<console_sid>` check in daemon; `HKCU` + `InternetSetOption` disabled by UI |
| Lifecycle supervision | `launchctl` foreground daemon + signal shutdown | Win32 SCM (`ServiceMain`/`HandlerEx`, 14s STOP budget), WTS session watch, Job Object `KILL_ON_JOB_CLOSE` |

---

## 4. Build, Test & Packaging Commands

Run commands from the repository root unless noted otherwise:

```sh
# 1. Rust workspace checks, strict lints, unit/integration tests, and doctests
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --test-threads=1
cargo test --workspace --doc --locked

# Cross-check Intel macOS compilation on macOS hosts
cargo check --target x86_64-apple-darwin --workspace --all-targets --locked

# 2. Live offline `mihomo -t` compiler validation (requires staged v1.19.34 mihomo + Geo DBs)
CLAUDE_GUARD_REQUIRE_REAL_MIHOMO=1 \
MIHOMO_BIN=/path/to/mihomo \
CLAUDE_GUARD_TEST_GEO_DIR=/path/to/geo-dir \
cargo test -p config-compiler --lib --locked \
  tests::case7_validation_atomic_write_permissions_redaction_drain_and_real_mihomo_t -- --exact

# 3. Release compile-time gate tests (use non-placeholder 32B base64 Ed25519 pubkey & 64-hex SHA-256)
CLAUDE_GUARD_ADMIN_PUBKEY_B64=<32B_BASE64_ED25519_PUBKEY> \
cargo test -p guard-service --features release-trust-root --all-targets --locked

CLAUDE_GUARD_SERVICE_SHA256=<64_HEX_SERVICE_SHA256> \
cargo test -p claude-guard-ui --features release-service-identity --all-targets --locked

CLAUDE_GUARD_ADMIN_PUBKEY_B64=<32B_BASE64_ED25519_PUBKEY> \
CLAUDE_GUARD_SERVICE_SHA256=<64_HEX_SERVICE_SHA256> \
cargo check --workspace --all-targets --locked \
  --features guard-service/release-trust-root,claude-guard-ui/release-service-identity

# 4. Desktop frontend validation, build, and tests
(cd apps/desktop && npm run build && npm test)

# 5. Offline administrator .teamkey CLI
cargo run -p teamkey-gen --locked -- keygen --private-out <admin.key> --public-out <admin.pub>
cargo run -p teamkey-gen --locked -- issue \
  --private-key <admin.key> --output <member.teamkey> \
  --member-name <member-name> --dns-profile <cn|global> \
  --relay-server <RELAY_PUBLIC_IP> --uuid <MEMBER_UUID> \
  --reality-public-key <REALITY_PUBLIC_KEY> --short-id <SHORT_ID> \
  --expected-exit-ip <SG_EXIT_IPV4> --probe-url <HTTPS_PROBE_URL>
cargo run -p teamkey-gen --locked -- verify --public-key-file <admin.pub> --input <member.teamkey>

# 6. Packaging manifest & installer dry-run / build checks
python3 packaging/scripts/verify-assets-manifest.py \
  --target <darwin-arm64|darwin-amd64|windows-amd64|all> --stage-dir <STAGE_DIR>
bash packaging/macos/build-pkg.sh --arch <arm64|x86_64> --stage-dir <STAGE_DIR> --validate-only
```

Windows packaging scripts (PowerShell 5.1+ on Windows):

```powershell
.\.github\scripts\windows-package.ps1 -Mode Parse
.\packaging\windows\build-installer.ps1 `
  -StageDir <STAGE_DIR> `
  -ServiceBin <PATH_TO_CLAUDE_GUARD_SERVICE_EXE> `
  -UiBin <PATH_TO_CLAUDE_GUARD_UI_EXE> `
  [-ExpectedPubkeySha256 <64_HEX_PUBKEY_SHA256>]
```

Offline synthetic runtime checks (ordinary user on macOS/Linux; see [.agents/skills/runtime-check/SKILL.md](.agents/skills/runtime-check/SKILL.md)):

```sh
python3 .agents/skills/runtime-check/scripts/runtime_check.py validate \
  --root . --skill .agents/skills/runtime-check/SKILL.md
python3 .agents/skills/runtime-check/scripts/runtime_check.py run \
  --root . --checker C-0001 --authorized
```

---

## 5. Verification Status & Release Boundary

### User-Connect Launch Evidence

On macOS, the `user-connect` launch entries write one UTF-8 JSON object per line under the user's private observation directory. Chrome page events can carry an optional run-local `page` ordinal. Older files without this field remain readable at browser scope. The reader checks required fields, event types and state transitions before advancing its last validated UTC point. Damaged or incomplete evidence reports the original file line, zero-based byte offset and last validated UTC point when available. The interval after that point remains unknown. See the [launch evidence schema and offline replay commands](docs/qa/failclosed/launch-evidence.md).

### What Has Been Verified (Non-Privileged & CI)

- **Native Dual-Platform CI on Frozen Step 3–5 Candidate (`24ea65d`)**: GitHub Actions Run `46782756177` (probed on branch `ci/step3-windows-probe` at `28eabec`) passed both `macos-15 / aarch64-apple-darwin` and `windows-2025 / x86_64-pc-windows-msvc` across desktop asset builds/tests, pinned `mihomo v1.19.34` + Geo verification, macOS packaging lint + `--validate-only`, Windows script parsing + unsigned NSIS compilation, `cargo check`, strict `clippy -D warnings`, serial workspace tests (with the 3 live-socket/pipe `t7_*` tests excluded via `.github/scripts/native_gates.py`), doctests, offline `mihomo -t` (`case7`), Windows Job Object standard-token tests, 4 negative release-gate checks, positive `release-trust-root` / `release-service-identity` tests, and `x86_64-apple-darwin` cross-check.
- **Desktop Frontend Checks**: `cd apps/desktop && npm test` passes 4/4 tests verifying terminology redaction, 4-block layout order, strict CSP, validation bounds, snapshot sequencing, and traffic-light state formatting.
- **Earlier Step 1–3 Local Baselines**: [docs/qa/2026-12-01-baseline/TEST-PLAN.md](docs/qa/2026-12-01-baseline/TEST-PLAN.md) and [docs/runtime-check/REPORT.md](docs/runtime-check/REPORT.md) record non-privileged unit/integration and offline synthetic runtime-check (`C-0001`–`C-0004`, 48 assertions) results against the earlier Step 1–3 baseline (`70e42b6` / `6a5a203`) prior to integrating Step 4/5.
- **Native Dual-Platform CI Configuration on `main`**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) executes the `macos-15 / aarch64-apple-darwin` and `windows-2025 / x86_64-pc-windows-msvc` matrix on `main` pushes, pull requests, and `workflow_dispatch`, enforcing exact checkout (`HEAD`), a clean tracked worktree, tracked `Cargo.lock` (`--locked`), pinned `mihomo v1.19.34` + Geo verification (using optional `GITHUB_TOKEN` auth on `api.github.com` metadata/asset requests), and all non-privileged native Rust, frontend, and packaging gates (preserving the 3 `t7_*` `--skip` exclusions in [`.github/scripts/native_gates.py`](.github/scripts/native_gates.py)).

### Release Blocker Boundary (Not Yet Completed)

Do **not** treat passing compilation, unit/integration suites, or GitHub Actions runner builds as release sign-off:

- **Windows custom installation paths**: The installer rejects a state directory beneath an ancestor that grants unsafe modification rights. The Windows lifecycle fixture runs under a dedicated directory and exercises this rejection with an explicit ACL. See the [Windows installation guide](packaging/BETA-INSTALL-GUIDE.md).
- **Physical-Machine Acceptance Pending (`SPEC.md §10`)**: None of the 10 end-to-end physical-machine acceptance checks in [SPEC.md](SPEC.md) (§10) have been executed on real macOS or real Windows hosts.
- **Independent Intel `x86_64` Mac Gate**: Per [packaging/assets-manifest.json](packaging/assets-manifest.json) (`requires_intel_mac_10_item_physical_acceptance`) and [packaging/BETA-INSTALL-GUIDE.md](packaging/BETA-INSTALL-GUIDE.md), Intel `x86_64` `.pkg` builds are strictly gated and must pass all 10 [SPEC.md](SPEC.md) §10 checks on a physical Intel Mac before any member distribution.
- **Privileged Daemon, Wintun TUN & Installer Lifecycle**: Real elevated execution (`root` LaunchDaemon / `LocalSystem` SCM, `go:embed` Wintun TUN creation, dual-stack IPv6 leak validation, live `h2` vs `h3`/QUIC blocking, disconnect Kill-Switch, tray exit, and installer install/upgrade/uninstall recovery) has not yet been tested on physical hardware.
- **Ownership Marker & Unsigned Beta Installers**: Daemon/UI runtime does not yet automatically write `managed-network-state.json`; when absent, macOS/Windows uninstall scripts safely skip proxy/route mutation to preserve third-party network configurations. Installers are currently unsigned and require the one-time Gatekeeper/SmartScreen steps documented in [packaging/BETA-INSTALL-GUIDE.md](packaging/BETA-INSTALL-GUIDE.md).
