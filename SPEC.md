# Claude Guard 跨平台专用客户端架构设计文档（SPEC）

- **文档版本**：v0.3（Step 3 终审收口基线 · 含服务端 Kill-Switch、Sniffer/DNS 冲刷、IPv6 TUN 接管阻断与 Step 4/5 契约）
- **目标平台**：一期 macOS（Apple Silicon / Intel）+ Windows（x64）；iPhone 沿用 Shadowrocket 方案
- **核心技术栈**：Tauri v2（Rust + 极简前端）+ 独立 Rust 提权守护服务 + 内嵌 `mihomo` 内核
- **适用架构**：形态 1（融合单核 TUN —— 兼容中国大陆成员导入个人机场订阅访问 YouTube/国内直连，以及日本成员无个人订阅直接直连，同时锁死全员 Claude 流量走固定新加坡出口）

---

## 0. 现有新加坡生产链路基线（接手 Agent 必读）

客户端对接的是已经部署并端到端实测通过的新加坡双机固定出口链路，开发不得破坏现有服务端架构，且必须与服务端配置严格对齐：

```text
[日本/大陆成员终端: Claude Guard (mihomo TUN)]
        │ VLESS + Reality (TCP 443, xtls-rprx-vision, SNI: www.icloud.com)
        ▼
[中转机: DMIT 香港 HKG.AS3.Pro.TINY]
  - 运行 sing-box 1.12+，监听 TCP 443，每人独立 UUID
  - 路由规则：仅放行 Claude/CF/必要白名单走 out-wg，末尾强制 {"action": "reject"}
  - DNS：经 out-wg 解析，锁定 ipv4_only
  - WireGuard wg0：Table = 100 + fwmark 100 / from 10.10.0.2 + blackhole 兜底
        │ WireGuard UDP 51820 (实测延迟 ~30.9 ms，0% 丢包)
        ▼
[落地机: 新加坡固定出口节点 (当前唯一主节点，无备机)]
  - 操作系统：Debian 13
  - 固定出口 IPv4：<SG_EXIT_IPV4>
  - 归属信息：新加坡固定出口（详细运营商与运维地址见受控内部运维材料）
  - 防火墙：仅放行 SSH 与来自 DMIT 中转机的 UDP 51820
```

### 服务端关键约束与联动注意点
1. **单出口、无备机、不负载均衡**：当前只有 `<SG_EXIT_IPV4>` 这一台新加坡固定出口主落地机（未采购第二台备机）。客户端绝不做多落地负载均衡或自动故障切换。
2. **禁止夸大 IP 属性**：多库风险评分低但商业数据库对网络类型标签存在分歧，代码、UI 文案和文档中统一称为「**新加坡固定出口**」，不得宣称「已证实本地真家宽/双 ISP」或「保证零风控」。
3. **【关键联动】探针域名必须与 DMIT 服务端白名单一致**：
   - DMIT 当前 `/etc/sing-box/config.json` 规则末尾为 `{"action": "reject"}`，白名单中已包含 `ipinfo.io` 和 `iplocation.net`（**尚不包含 `icanhazip.com` / `api.ipify.org`**）。
   - 二选一对齐（必须在上线/真机测试前确认）：
     - **方案 1（推荐，不抢占同事日常 `ipinfo.io`）**：管理员在 DMIT `sing-box` 白名单新增探针域名（如 `icanhazip.com`、`api.ipify.org`）并重载，再签发对应 `probe_urls` 的 `.teamkey`；
     - **方案 2（零改服务端）**：`.teamkey` 的 `probe_urls` 先复用 DMIT 已有白名单域（如 `https://ipinfo.io/ip` 或已放行的纯文本 IP 端点）。
   - **客户端绝不可把探针域写死在代码里**，必须完全从 `.teamkey` 的 `constraints.probe_urls` 读取。
4. **凭证明文安全红线**：
   - 严禁在 Git 仓库、源码、单测 fixture、日志或诊断报告中硬编码真实 DMIT 公网 IP、成员 UUID、Reality 私钥/公钥或 Short ID。
   - 所有测试与示例均使用 `<PLACEHOLDER>` 或随机生成的测试 UUID/密钥对。

---

## 1. 背景、设计目标与非目标

### 1.1 解决的核心痛点
1. **消除代理特征暴露**：旧版桌面脚本通过 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 和 `--proxy-server` 启动 Claude Desktop / Claude Code CLI，容易被应用遥测（Telemetry）通过 `process.env`、`process.argv` 或系统代理状态采集到。
2. **消除非技术同事的操作负担与手滑风险**：替代终端命令、PowerShell 策略、手动导入 Clash 覆写脚本；提供“红绿灯 + 一键打开 Claude”的极简客户端。
3. **解决大陆同事与个人机场的共存矛盾**：一台机器不能同时开两个 TUN，且系统代理会覆盖 TUN；通过内置单一 `mihomo` 内核托管“锁死的团队 Claude 规则 + 同事个人订阅”，既保证其他网站绝不走中转，也保证国内网站和 YouTube 正常访问。
4. **补齐日本成员防裸连短板**：日本本土无墙可直接裸连 `claude.ai`，客户端退出或断隧时必须提供强提醒与进程联动保护。

### 1.2 核心约束（不可妥协）
- **单出口、不负载均衡**：Claude 相关流量只直指单个节点 `TEAM-CLAUDE-EXIT`（`VLESS + Reality` → 中转机 → WireGuard `Table=100` → 新加坡固定落地 IPv4），禁止加入测速/自动故障切换组。
- **三层 Fail-Closed 与诚实安全边界**：
  1. **客户端服务端侧 Kill-Switch（P0-1 / P0-A..D）**：规则无 fallback；当发生出口 IP 不匹配（`IpMismatch`）、连续 2 轮全部探针失败（2×`AllFailed`）、隧道运行期系统代理被开启、或 `mihomo` 异常崩溃时，`guard-service` 立即锁定 `killswitch_active = true` 与 `ALERT` 状态并通过全局 `operation_lock` 与 `subscription.apply`/`tunnel.start`/`proxies.select` 事务串行化——写出最小 Kill-Switch 配置（`proxies: []`，全量 Claude 域名及独立 `probe_urls` 主机直指 `REJECT`、保持 `SRC-IP-CIDR,::/0,REJECT` + `IP-CIDR6,::/0,REJECT,no-resolve` 与 `sniffer`），**强停并确认旧 `mihomo` 进程退出**（从进程边界彻底终止一切在途 `PUT /configs` 与未注册旧规则 TCP/UDP 拨号），确认退出后拉起全新干净的 Kill-Switch `mihomo` 实例接管日常 `MATCH,DIRECT`；若旧进程停止未确认、旧内核已崩溃或新 Kill-Switch 实例拉起失败，则立即回退调用 `ManagedProcessTerminator` 终止受管 `Claude Desktop` 与隔离 `chrome-profile` 进程。Kill-Switch 锁永不被后续健康探针自动解除，仅在显式确认 `tunnel.stop` 或全新 `tunnel.start` 后清除。
  2. **诚实声明一期能力边界**：一期不自研内核态防火墙/驱动（无 Windows WFP / macOS `NETransparentProxyProvider`），若操作系统强制杀死 `guard-service` 本身或用户在终端手动运行不受管 `claude` CLI，只能依靠中转机/落地机与状态告警兜底，不宣称具备“内核态防绕过防火墙”。
  3. **中转机与落地机边界**：中转机 `Table=100` + `blackhole` + 域名白名单末尾 `reject`；落地机防火墙仅对中转机开放 UDP `51820`。
- **0 代理环境变量 / 0 系统代理**：客户端绝不开启 OS 系统代理，也不向 Chrome / Claude Desktop / Claude Code CLI 注入任何代理环境变量或 `--proxy-server` 参数。
- **验收前置**：任何代码编译通过或规则语法检查通过均不等于验收完成，必须经 macOS 与 Windows 真机逐项完成 Web / Desktop / CLI / DNS / IPv6 / QUIC / 断隧阻断实测。

### 1.3 一期非目标（Non-Goals）
- 不自研内核态驱动（不做 Windows WFP/NDIS 驱动，不做 macOS `NETransparentProxyProvider` 系统扩展）。
- 不做复杂代理面板（不暴露规则编辑器、自定义脚本、测速图表，仅提供日常个人订阅的节点切换下拉框）。
- 本版的「关闭系统代理」不备份或自动恢复用户的原有设置。用户按 §10 第 4 项手动恢复。macOS 卸载对历史代理归属记录的处理见 §8.1。
- 不做自动多落地故障切换（主备切换仍由管理员侧手动下发新 `.teamkey` 或在中转机侧手动切换）。

---

## 2. 总体架构与双进程权限隔离

为避免“每次开关 TUN 弹管理员密码”以及“把整个 WebView 跑在 root/Admin 权限下”的安全与文件归属问题，采用 **双进程权限隔离架构**：

```text
┌────────────────────────────────────────────────────────────────────┐
│ 进程 1：claude-guard-ui（Tauri v2 桌面端，普通用户权限，托盘常驻）    │
│ - 状态机与红绿灯展示 / 系统代理冲突监控 / 出口 IP 定时探针            │
│ - 导入 .teamkey / 管理个人订阅 URL / 通过 IPC 切换个人日常代理组节点  │
│ - Windows 侧直接关闭当前用户 HKCU 系统代理                           │
│ - 一键启动隔离 Chrome（仅 --user-data-dir）与原版 Claude Desktop     │
└───────────────────────────────┬────────────────────────────────────┘
                                │ 本地 IPC（JSON-RPC 2.0）
                                │ macOS: /var/run/claude-guard.sock
                                │ Win:   \\.\pipe\claude-guard
┌───────────────────────────────▼────────────────────────────────────┐
│ 进程 2：claude-guard-service（独立 Rust 提权守护服务）               │
│ - macOS: LaunchDaemon (root)                                       │
│ - Windows: Windows Service (LocalSystem; mihomo 内嵌 go:embed Wintun) │
│ - 执行 Config Compiler，生成只读 runtime.yaml                       │
│ - 校验内嵌 mihomo 二进制及离线 Geo 数据库 SHA-256 后托管子进程       │
│ - 独占 mihomo external-controller secret，代理并过滤节点切换请求     │
│ - 负责 TUN 生命周期维护、异常拉起/清理、macOS 系统代理关闭           │
└───────────────────────────────┬────────────────────────────────────┘
                                │ 子进程托管（仅 TUN，无本地代理端口）
┌───────────────────────────────▼────────────────────────────────────┐
│ 进程 3：mihomo 内核（受控子进程）                                    │
│ - TUN 虚拟网卡接管全机流量与 53 端口 DNS                             │
│ - 固定节点 TEAM-CLAUDE-EXIT + 可选个人订阅节点                       │
│ - 仅在 127.0.0.1 随机高位端口开 external-controller（带随机 secret） │
└────────────────────────────────────────────────────────────────────┘
```

### 目录与文件权限规划

| 用途 | macOS 路径 | Windows 路径 | 权限要求 |
| :--- | :--- | :--- | :--- |
| 服务、内嵌 `mihomo` 与离线 Geo 库 | `/Library/Application Support/ClaudeGuard/bin/` 与 `data/` | `%ProgramData%\ClaudeGuard\bin\` 与 `data\` | 仅 `root` / `Administrators` 可写，普通用户只读执行；生产强制校验 `mihomo`、`geoip.metadb`、`geosite.dat` 三项 SHA-256（固定版 `mihomo v1.19.34` 在 Windows x64 通过 `sing-tun v0.4.29` `go:embed` 将 Wintun 内嵌于 `mihomo.exe` 并以 `memmod.LoadLibrary` 从内存加载，不依赖外置 `wintun.dll`，由 `mihomo.exe` SHA-256 一并锁定） |
| 编译后 `runtime.yaml`（`IsSafePath` 对齐） | `/Library/Application Support/ClaudeGuard/data/runtime.yaml` | `%ProgramData%\ClaudeGuard\data\runtime.yaml` | **必须位于 `mihomo -d <data_dir>` 目录内**（对齐 `mihomo v1.19.34` `IsSafePath` 热重载安全校验），仅服务可写（`0600`/受保护 DACL），防篡改 |
| 孤儿恢复状态 `mihomo.state.json` | `/Library/Application Support/ClaudeGuard/data/mihomo.state.json` | `%ProgramData%\ClaudeGuard\data\mihomo.state.json` | `ServiceOnly` 权限；schema v2 记录 `{ schema_version, pid, process_start_time_raw, runtime_yaml_path, exe_path }`（全精度 OS 启动时刻，未知不写 0），服务重启时核验进程路径与启动时间防 PID 复用误杀；旧版/未知/读取失败且 PID 仍存活时保留文件并阻断启动 |
| 团队凭证 `.teamkey` 与 IPC 握手密钥 | `/Library/Application Support/ClaudeGuard/teamkey.bin` 与 `ipc-handshake.token` | `%ProgramData%\ClaudeGuard\teamkey.bin` 与 `ipc-handshake.token` | `.teamkey` 仅 `ServiceOnly`；`ipc-handshake.token` 每次启动基于单次会话快照强制轮换，仅对当前交互控制台用户只读 |
| 个人订阅缓存 | `~/Library/Application Support/ClaudeGuard/personal.yaml` | `%LOCALAPPDATA%\ClaudeGuard\personal.yaml` | 普通用户区，仅存未合并的原始订阅 |
| 隔离 Chrome 数据目录 | `~/Library/Application Support/ClaudeGuard/chrome-profile` | `%LOCALAPPDATA%\ClaudeGuard\chrome-profile` | 普通用户读写，确保 Chrome 以普通权限运行 |

---

## 3. 本地 IPC 通信协议（UI ↔ Service）

### 3.1 传输与双向鉴权（防 `T7` 服务端假冒）
- **传输层**：
  - macOS：Unix Domain Socket `/var/run/claude-guard.sock`（`0660` 配合组权限或 `0666` 配合强制内核 peer 校验）。
  - Windows：Named Pipe `\\.\pipe\claude-guard`（受保护 DACL 仅允许 `SYSTEM`/`Administrators` 与当前活跃交互控制台用户 SID，client mask `0x0012019b` 明确排除 `FILE_CREATE_PIPE_INSTANCE` 与 `GENERIC_WRITE`，禁止非特权用户抢占或创建竞争管道实例；客户端打开强制带 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`）。
- **服务端校验客户端身份**：
  - 守护服务在连接建立时核验对端进程身份（macOS：`LOCAL_PEERPID` + `proc_pidpath` + console UID；Windows：先读首帧再 `ImpersonateNamedPipeClient` 核验同一句柄的客户端 PID/Executable/SID/`TokenSessionId`/`AuthenticationId` LUID），并在交互会话切换时立即递增会话 epoch、主动撤销旧连接并轮换握手密钥。
- **Step 4 桌面 UI 侧 OS 级服务端身份校验（`T7` 必须落地）**：
  - UI 连接本地 IPC 后、在发送任何敏感载荷前，必须执行 **OS 级服务端身份核验**：
    - Windows：调用 `GetNamedPipeServerProcessId` → `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` → 校验服务端进程 Token 为 `LocalSystem`（`S-1-5-18`）且 `QueryFullProcessImageNameW` 匹配预期安装路径及二进制签名/SHA-256；
    - macOS：调用 `getsockopt(..., LOCAL_PEERPID)` + `LOCAL_PEERCRED` → 校验服务端 UID 为 `0`（root）且 `proc_pidpath` 匹配 `/Library/Application Support/ClaudeGuard/bin/claude-guard-service` 及签名/SHA-256。
  - **v2 双向 HMAC-SHA256 握手作为纵深防御（Defense-in-Depth）**：`hello(client_nonce)` → `challenge(server_nonce, server_proof)` → `auth(client_proof)`，客户端在验证 `server_proof` 通过前绝不发送 `client_proof` 或任何 RPC；服务端启动时基于单次会话快照无条件轮换 256-bit 握手密钥并校验 Windows DACL 有效读权限。
- **最小权限边界**：
  - `guard-service` **不向 UI 暴露** `mihomo` 的 `controller_addr` 与 `controller_secret`，所有日常节点查询与切换均经由服务端代理 IPC 方法并硬过滤 `TEAM-CLAUDE-EXIT`。

### 3.2 核心 JSON-RPC 2.0 接口

| 方法名 | 入参 | 返回值 | 说明 |
| :--- | :--- | :--- | :--- |
| `service.status` | 无 | `{ state, tun_up, process_alive, tun_interface_confirmed, exit_probe_generation, killswitch_active, stop_unconfirmed, mihomo_pid, active_member, expected_exit_ip, dns_profile, probe_urls[], last_error }` | 诚实汇报内核存活、OS TUN 接口确认、已验证探针代次、Kill-Switch 锁定与未确认停止状态（不含 `controller_secret`） |
| `teamkey.import` | `{ raw_bytes_b64 }` | `{ ok, member_name, expected_exit_ip, dns_profile, issued_at }` | 验签并解密 `.teamkey`，落盘至受保护目录，并清空上一会话缓存的 `personal_yaml` 与故障锁 |
| `tunnel.start` | `{ personal_yaml_opt }` | `{ ok, state, warnings[] }` | 预检（冲突/系统代理三态 fail-closed）→ 完整性校验 → 受控展开/编译/`mihomo -t` 校验 → 拉起 `mihomo` 与写 `mihomo.state.json` → 出口 IP 探针验证 → 冲刷系统 DNS 缓存（客户端超时 ≥ 90s） |
| `tunnel.stop` | `{ force: bool }` | `{ ok, state }` | 立即撤销 `READY` 状态 → 终止 `mihomo` 并确认退出（未确认则保持 `ALERT` + `stop_unconfirmed=true`）→ 清理 `mihomo.state.json` → 冲刷系统 DNS 缓存 |
| `subscription.apply` | `{ personal_yaml }` | `{ ok, stripped_claude_rules_count, warnings[] }` | 校验并热重载 `mihomo`（含回滚快照校验与不一致故障锁；Kill-Switch 或故障锁期间拒绝热更新；客户端超时 ≥ 90s） |
| `proxies.list` | 无 | `{ groups: [{ name, type, now, all[] }] }` | 由服务查询 `mihomo` API，**服务端硬过滤** `TEAM-CLAUDE-EXIT` 及不可切换内置项 |
| `proxies.select` | `{ group, proxy }` | `{ ok }` | 切换个人日常策略组节点；若 `group` 或 `proxy` 触及 `TEAM-CLAUDE-EXIT` 直接拒绝 |
| `env.inspect` | 无 | `{ system_proxy_enabled, system_proxy_state, conflict_detection_state, conflict_processes[], tun_interfaces[], legacy_rollout_findings[] }` | 三态（`Enabled`/`Disabled`/`Unknown`）诚实回报系统代理与冲突进程检测结果及旧版 `team-rollout` 遗留 |
| `env.disable_system_proxy` | 无 | `{ ok }` | **仅 macOS 侧由 root 服务执行**（遍历已启用的网络服务并调用 `networksetup` 将代理置为 `off`）。Windows 由 UI 进程关闭当前用户 `HKCU` 系统代理，详见 §6.2 第 2 项 |
| `env.stop_legacy_singbox` | 无 | `{ ok, stopped_pids[] }` | 一键停止旧版 `team-rollout` 遗留的后台 `sing-box` 进程（及提示卸载旧 LaunchAgent/启动项） |
| `diagnostics.bundle` | 无 | `{ summary_text, checks[] }` | 生成脱敏诊断报告（绝不包含中转 IP / UUID / Reality 密钥 / 个人订阅链接 / 代理密码） |

---

## 4. 团队凭证规范（`.teamkey`）

### 4.1 明文数据结构（解密后）
```json
{
  "schema_version": 1,
  "member_name": "member-02-mac",
  "issued_at": "2026-12-01T08:00:00Z",
  "dns_profile": "cn",
  "relay": {
    "server": "<RELAY_PUBLIC_IP>",
    "port": 443,
    "uuid": "<MEMBER_UUID>",
    "flow": "xtls-rprx-vision",
    "sni": "www.icloud.com",
    "fingerprint": "chrome",
    "public_key": "<REALITY_PUBLIC_KEY>",
    "short_id": "<SHORT_ID>"
  },
  "constraints": {
    "expected_exit_ip": "<SG_EXIT_IPV4>",
    "probe_urls": [
      "https://icanhazip.com",
      "https://api.ipify.org"
    ],
    "claude_domains": [
      "claude.ai",
      "api.anthropic.com",
      "console.anthropic.com",
      "auth.anthropic.com",
      "anthropic.com",
      "claude.com",
      "claudeusercontent.com",
      "statsig.anthropic.com",
      "servd-anthropic-website.b-cdn.net",
      "challenges.cloudflare.com",
      "turnstile.com"
    ]
  }
}
```
- **收窄共享第三方域名范围（P1-4）**：默认 `claude_domains` 仅保留 Claude/Anthropic 核心域及 Cloudflare 人机校验域（`challenges.cloudflare.com`、`turnstile.com`），**不再默认劫持宽泛第三方父域**（`stripe.com`、`sentry.io`、`intercom.io`、`intercomcdn.com`、`cloudflareinsights.com`），避免非 Claude 日常网站流量误入新加坡中转机。若确需支付/客服子域，管理员可按需在 `.teamkey` 中显式下发精确主机名（如 `js.stripe.com`、`api.stripe.com`、`m.stripe.network`、`widget.intercom.io`、`api-iam.intercom.io`）。
- `dns_profile` 枚举：
  - `"cn"`：大陆成员，默认使用国内 DoH（`doh.pub` / `dns.alidns.com`）+ `default-nameserver` / `proxy-server-nameserver`（`223.5.5.5` / `119.29.29.29`）；
  - `"global"`：日本等海外成员，默认使用国际 DoH（`https://cloudflare-dns.com/dns-query` / `https://dns.google/dns-query`）+ `default-nameserver` / `proxy-server-nameserver`（`1.1.1.1` / `8.8.8.8`）。
- `probe_urls`：主备数组，至少 1 个 HTTPS 端点；Config Compiler 自动提取所有 `probe_urls` 的主机名加入 `TEAM-CLAUDE-EXIT` 置顶规则与 `nameserver-policy`，后续可随时无缝切换为自建 `/ip` 端点。
- *(注：默认不把 `accounts.google.com` / `googleapis.com` 放进全局 TUN 锁死列表，避免影响大陆同事在日常浏览器中使用个人 Google 账号或 YouTube；Claude 登录统一使用邮箱验证码。若确需 Google SSO，可在管理员侧按需在 `.teamkey` 中显式下发。)*

### 4.2 加密与签名封装
- **容器格式**：JSON 封装 `{ "v": 1, "nonce": "<base64>", "ciphertext": "<base64>", "signature": "<base64>" }`。
- **签名算法**：管理员离线持有 **Ed25519 私钥**，对定长/长度前缀编码后的 `(v, nonce, ciphertext)` 签名；客户端内置 **Ed25519 公钥**，导入与启动时强制验签，防止凭证被篡改。
- **加密算法**：AES-256-GCM（密钥派生自内置应用盐 + 团队发布密钥，主要防非技术同事误看/误发群聊明文，不替代服务端单人 UUID 吊销）。
- **人员离职吊销**：直接在中转机 `/etc/sing-box/config.json` 删除该成员 UUID 并重启 `sing-box` 即可即时失效。

---

## 5. 核心引擎：配置编译器（Config Compiler）

`claude-guard-service` 每次启动或更新个人订阅时，必须严格按以下流水线编译最终的 `runtime.yaml`：

### 5.1 输入清洗（处理不可信的个人机场订阅）
1. 若用户未提供个人订阅（例如日本同事）：直接跳过提取步骤，最终规则末尾追加 `MATCH,DIRECT`。
2. 若用户提供了个人订阅（YAML）：
   - **顶层白名单提取与编译输出边界**：仅识别个人静态配置 `proxies`、`proxy-groups`、`rules`；**编译器绝不向 `mihomo` 透传任何 `proxy-providers` 或 `rule-providers`（含 `type: http` / `type: file` / `inline`）**。
   - **强制丢弃**：订阅中的 `port`、`socks-port`、`mixed-port`、`tun`、`dns`、`ipv6`、`mode`、`external-controller`、`hosts`、`script`、`listeners`、`tunnels`、`sub-rules` 等所有其他顶层敏感字段，以及所有 YAML merge key（`<<`）和自定义 tag。
   - **彻底阻断远程 provider 透传（Step 2 剥离 + Step 3 受控预拉取与确定性展开）**：
     - `config-compiler` 收到包含 `proxy-providers` 或 `rule-providers` 的个人订阅时，一律剥离并记录脱敏 warning；同时自动清理个人策略组中的 `use` 引用与个人规则（含 `AND`/`OR`/`NOT` 复合规则）中的 `RULE-SET` 引用；若清理后某个个人策略组既无有效节点也无剩余成员，安全回退为 `REJECT`（fail-closed）并记录脱敏 warning，确保编译产物通过 `mihomo -t` 校验。
     - 远程 HTTP provider 与动态策略组选择器统一在 **Step 3** 由 `guard-service` 受约束下载器（`fetcher.rs`）预拉取并确定性展开后再送入 `config-compiler`：
       - **动态选择器展开（P1-3）**：对 `include-all` / `include-all-proxies` / `include-all-providers` / `use` 与 `filter` / `exclude-filter` 采用线性时间 Thompson NFA（防 ReDoS，严控长度与状态上限）在展开前校验成员预算与总截止时间并静态物化为 `proxies` 列表；
       - **`rule-providers` 边界**：支持 `type: http`（`yaml`/`text`）与 `type: inline`；**显式拒绝 `type: file`**（禁本地读文件）及 **`format: mrs` / `.mrs` URL**（不支持二进制规则集）；复合逻辑中的 `RULE-SET` 给出明确脱敏告警；
       - **Fake-IP（`198.18.0.0/15`）隧道活跃期保护**：当 TUN 已启用导致系统 DNS 返回 `198.18.0.0/15` 时，改用直连 DoH（`.no_proxy()` 且绑定公网 DoH IP）解析真实公网 IPv4，且**绝不放宽**对环回/RFC1918/链路本地的 SSRF 封禁；
       - **冷启动隔离**：`tunnel.start` 传入非法 `personal_yaml_opt` 失败时绝不污染 `rt.personal_yaml`。
   - **静态节点、ASN 与 IPv6 策略边界**：
     - 对个人静态代理节点的 `server`（含 WireGuard `peers[*].server`）做严格公网 IPv4 / 域名校验，拒绝内网/环回/链路本地/文档地址，并**显式拒绝纯 IPv6 字面量代理节点**（与全局 IPv6 阻断策略保持一致，纯 IPv6 机场节点不作为一期支持对象）；
     - 个人策略组仅允许 `mihomo v1.19.34` 现行类型（`select` / `url-test` / `fallback` / `load-balance`，拒绝已废弃 `relay`），剥离未展开的 `include-all*` / `empty-fallback` / `dialer-proxy`；若策略组含健康检查 `url`，必须为无 userinfo、无 query 参数的公网 `https://` URL，否则剥离；
     - **离线 Geo 与 ASN 规则边界（Review P1-#4）**：安装包强制离线内置 `geoip.metadb` 与 `geosite.dat`（禁用联网自动下载），不内置 `GeoLite2-ASN.mmdb`；因此编译器**显式拒绝 `IP-ASN`、`SRC-IP-ASN` 与 `GEOIP,ASN` 规则**（含复合逻辑内部），避免 `mihomo` 运行时下载 ASN 库或报错退出。
   - **节点与保留名防碰撞**：预留 `TEAM-CLAUDE-EXIT`、`GLOBAL`、`default` 及内核内置策略名，发生碰撞时确定性重命名并同步重写引用；大小写重名按与输入顺序无关的确定性策略消歧。
   - **规则防劫持**：按 `mihomo v1.19.34` 精确目标列语法（含 `PROCESS-NAME-WILDCARD`、`PROCESS-PATH-WILDCARD`、正则与逻辑复合规则）解析个人 `rules`，凡匹配字符串包含 `claude`、`anthropic`、核心保护域或任一 `probe_urls` 域名、或试图指向 `TEAM-CLAUDE-EXIT`/`GLOBAL`/`default` 的规则一律剥离，并仅以脱敏计数/索引形式记录诊断信息（绝不回显原始键名、节点名或 URL）。

### 5.2 强制覆写的顶层安全模板与固定节点映射

编译器将 `TeamKey.relay` 固定生成为 `proxies` 列表的第 1 项（个人订阅清洗后的 `proxies` 追加在其后）：

```yaml
proxies:
  - name: "TEAM-CLAUDE-EXIT"
    type: vless
    server: "<DMIT_PUBLIC_IP>"
    port: 443
    uuid: "<MEMBER_UUID>"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: "www.icloud.com"
    client-fingerprint: chrome
    reality-opts:
      public-key: "<REALITY_PUBLIC_KEY>"
      short-id: "<SHORT_ID>"
```

顶层安全模板如下：

```yaml
mode: rule
log-level: info
# P0-3: 开启顶层 ipv6 以便 TUN 接管全机 IPv6 流量并由首条规则 IP-CIDR6,::/0,REJECT,no-resolve 统一黑洞阻断，
# 同时保持 dns.ipv6: false 不下发 AAAA 记录，消除双栈网络下物理网卡 IPv6 绕过 TUN 泄漏风险。
ipv6: true
allow-lan: false
# 明确不监听任何 HTTP/SOCKS/Mixed 代理端口，彻底消除系统代理入口
external-controller: 127.0.0.1:<RANDOM_LOCAL_PORT>
secret: "<RANDOM_SESSION_SECRET>"

# 离线 Geo 数据库配置（随安装包内置 geoip.metadb + geosite.dat，禁止首次启动依赖 GitHub 下载）
geodata-mode: false
geo-auto-update: false

# P0-2: 协议嗅探（防止 Chrome DoH / 过期 DNS 缓存导致纯 IP 连接绕过 DOMAIN-SUFFIX 规则）
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    TLS:
      ports: [443]
    QUIC:
      ports: [443]
    HTTP:
      ports: [80]
  force-domain:
    - "claude.ai"
    - "+.claude.ai"
    # ... 其余全部 claude_domains 精确域与通配子域 ...

tun:
  enable: true
  stack: mixed          # 真机实测确认 macOS/Windows 在 mixed vs system 下的稳定性与性能
  auto-route: true
  auto-detect-interface: true
  strict-route: true
  inet4-route-address:
    - "0.0.0.0/1"
    - "128.0.0.0/1"
  route-exclude-address:
    - "100.64.0.0/10"
    - "100.100.100.100/32"
    - "fd7a:115c:a1e0::/48"
  inet6-address:
    - "fdfe:dcba:9876::1/126"
  inet6-route-address:
    - "::/1"
    - "8000::/1"
  dns-hijack:
    - "any:53"
    - "tcp://any:53"

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "localhost.ptlogin2.qq.com"
    - "+.stun.*.*"
    - "+.stun.*.*.*"
    - "time.*.com"
    - "ntp.*.com"
    - "*.msftconnecttest.com"
    - "*.msftncsi.com"
  # 以下按 .teamkey 的 dns_profile 动态生成：
  # [dns_profile == "cn"]
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://doh.pub/dns-query
    - https://dns.alidns.com/dns-query
  # [dns_profile == "global"]
  # default-nameserver: [1.1.1.1, 8.8.8.8]
  # proxy-server-nameserver: [1.1.1.1, 8.8.8.8]
  # nameserver: [https://cloudflare-dns.com/dns-query, https://dns.google/dns-query]

  # 以下由 Config Compiler 根据 .teamkey 的 claude_domains + probe_urls 主机名全量动态生成：
  nameserver-policy:
    "+.claude.ai": "https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT"
    "+.anthropic.com": "https://1.1.1.1/dns-query#TEAM-CLAUDE-EXIT"
    # ... 其余全部 claude_domains 与 probe_urls 主机名 ...
```
- **双栈 IPv6 接管与全量阻断（P0-3 / P0-E）**：通过顶层 `ipv6: true` + `dns.ipv6: false` + `tun.inet6-address: ["fdfe:dcba:9876::1/126"]` + `tun.inet6-route-address: ["::/1", "8000::/1"]` 配合置顶双保险规则 `SRC-IP-CIDR,::/0,REJECT`（免疫 `sniffer.override-destination: true` 清空 `DstIP` 的影响，精准命中经 TUN IPv6 源地址进入的全部 IPv6 流量而不误伤 IPv4）与 `IP-CIDR6,::/0,REJECT,no-resolve`，在双栈网络下将非例外 IPv6 流量吸入 TUN 并直接黑洞阻断，避免物理网卡直出泄漏。权衡：个人订阅中的纯 IPv6 字面量代理节点被显式拒绝。
- **受管路由覆盖与 Tailscale 共存**：TUN 接管两族的非例外目的地。唯一 Tailnet 例外由产品固定为上述三个前缀，订阅无法扩充它们。同属 `100.64.0.0/10` 的 MagicDNS `100.100.100.100/32` 单独列出。macOS 接管检查另外识别 RFC 1122 `0.0.0.0/8` 保留网段。验证器按目标前缀并集判断，非例外范围漏掉任意一段都不进入 READY。macOS 生产配置以活跃物理默认接口作为顶层 `interface-name`，并关闭 `tun.auto-detect-interface`。没有有效物理默认接口时拒绝启动。
- **TLS/QUIC/HTTP Sniffer + DNS 缓存冲刷（P0-2）**：`runtime.yaml` 与 Kill-Switch 配置均启用 `sniffer`（`parse-pure-ip: true`、`override-destination: true`），在 `tunnel.start` 进入 `READY` 后与 `tunnel.stop` 完成后由 `guard-service` 执行 OS DNS 缓存冲刷（macOS: `dscacheutil -flushcache` + `killall -HUP mDNSResponder`；Windows: `ipconfig /flushdns`），防止预缓存真实 IP 或残余 Fake-IP 导致绕过或断网。

### 5.3 强制置顶规则（Prepend Rules，严格按序）
```yaml
rules:
  # 0. P0-3 / P0-E: 全量阻断经 TUN 接管的 IPv6 流量（SRC-IP-CIDR 免疫 sniffer override-destination 清空 DstIP）
  - SRC-IP-CIDR,::/0,REJECT
  - IP-CIDR6,::/0,REJECT,no-resolve

  # 1. 防止中转机 IP 回环或误入个人机场
  - IP-CIDR,<RELAY_PUBLIC_IP>/32,DIRECT,no-resolve

  # 2. 拦截 .teamkey 中【全部】claude_domains 的 QUIC (UDP 443)，强制降级为 TCP/HTTPS 走隧道
  #    （由 Config Compiler 遍历 claude_domains 全量生成，包含 Cloudflare 挑战域）
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claudeusercontent.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,challenges.cloudflare.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,turnstile.com)),REJECT
  # ... 其余 claude_domains ...

  # 3. 团队锁死白名单：直指单节点 TEAM-CLAUDE-EXIT（无策略组、无 fallback）
  #    （由 Config Compiler 遍历 claude_domains 与 probe_urls 主机名全量生成）
  - DOMAIN-SUFFIX,claude.ai,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,anthropic.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,claude.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,claudeusercontent.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,challenges.cloudflare.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,turnstile.com,TEAM-CLAUDE-EXIT
  - DOMAIN,icanhazip.com,TEAM-CLAUDE-EXIT
  - DOMAIN,api.ipify.org,TEAM-CLAUDE-EXIT
  # ... 其余由 .teamkey 下发的必要域名（默认不再包含 stripe.com/sentry.io/intercom.io 等共享第三方父域） ...

  # 4. 以下追加经清洗后的同事个人订阅 rules；
  #    若无个人订阅（如日本成员），则末尾仅追加：
  # - MATCH,DIRECT
```

### 5.4 编译后校验、原子替换与 `IsSafePath` 对齐
编译输出先写入 `<data_dir>` 目录下的临时文件 → 调用内嵌 `mihomo -t -d <data_dir> -f <tmp>` 校验语法、规则与离线 Geo 库合法性 → 通过后原子重命名为 `<data_dir>/runtime.yaml` 并启动/重载；`ServiceConfig::validate()` 强制校验 `runtime_yaml_path` 位于 `data_dir` 内且无 `..` 路径穿越，确保 `mihomo v1.19.34` 的 `PUT /configs?force=true` 热重载满足 `IsSafePath` 约束。热重载失败则自动回滚并重新加载旧版；若快照/回滚/重载任一步无法确认一致性，立即进入配置不一致故障锁（`ALERT`）。

---

## 6. 状态机与 5 重“保约束”运行时护栏

### 6.1 客户端状态机
```text
[STOPPED] ──(点开启)──▶ [PRECHECK: 查冲突进程/系统代理/旧版 team-rollout 遗留]
                              │ (通过)
                              ▼
                        [STARTING: 编译配置并拉起 TUN]
                              │ (TUN 就绪)
                              ▼
                        [VERIFYING: 请求 probe_urls 校验出口 == <SG_EXIT_IPV4>]
                              │ (校验通过)
                              ▼
                        [READY 绿灯] ◀──(每 20s 后台巡检: 出口 IP + 系统代理 + TUN)──┐
                              │ (任一巡检失败)                                     │
                              ▼                                                   │
                        [ALERT 红灯: 禁用启动按钮 + 弹窗提示 + 提供一键修复] ────────┘
```

### 6.2 5 重运行时护栏
1. **零代理特征启动器（与 P0-2 Chrome 契约）**：
   - 点击「打开 Claude 网页版」：拉起系统 Chrome，传 `--user-data-dir=<隔离目录>`、`--disable-quic` 与 `https://claude.ai`（**绝不传 `--proxy-server`**）；同时在该隔离 Profile 的 `Preferences` 中预设 `dns_over_https.mode = "off"`（并在企业策略允许时配合 Managed Policy 禁用 DoH），结合服务端 TUN `sniffer`（`parse-pure-ip: true`、`override-destination: true`）与 UDP 443 REJECT 作为双保险，确保即使 Chrome 内部绕过 `Preferences` 发起 DoH 或缓存 IP 连接，仍 100% 由 SNI 嗅探路由至 `TEAM-CLAUDE-EXIT`。
   - 点击「打开 Claude 桌面端」：直接拉起原版 `Claude.app` / `Claude.exe`，**不设置任何 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `--proxy-server`**。Windows 侧复用多路径探测（`%LOCALAPPDATA%\AnthropicClaude\Claude.exe`、`app-*\Claude.exe`、`%ProgramFiles%\Anthropic\Claude\Claude.exe`、`%LOCALAPPDATA%\Programs\Claude\Claude.exe`，并兼容提示 MSIX 安装版）。若在非 READY 状态误开过直连 Claude Desktop，进入 READY 后提示/协助重启该进程以丢弃旧直连长连接。
   - **Claude Code CLI**：终端直接运行原版 `claude` 即可，无需任何 shell wrapper 或环境变量；若需要额外保护，可选提供极简只读 `claude-check` 命令（仅询问本地 IPC 是否处于 `READY` 绿灯状态，不设任何代理环境变量）。
2. **OS 系统代理冲突监控（每 5 秒）与分平台关闭**：
   - macOS 通过 `scutil --proxy` 检查 `HTTPEnable`、`HTTPSEnable`、`SOCKSEnable`、`ProxyAutoConfigEnable` 与 `ProxyAutoDiscoveryEnable`。root `guard-service` 的 `disable_system_proxy_os` 对 `networksetup -listallnetworkservices` 列出的已启用网络服务，将 HTTP、HTTPS、SOCKS、PAC 与代理自动发现置为 `off`。
   - Windows 由 `guard-service` **只读**查询当前交互控制台用户 `HKEY_USERS\<console_sid>\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 下的 `ProxyEnable` 与 `AutoConfigURL`，用于启动预检及运行期 Kill-Switch 巡检。桌面 UI 的 `disable_hkcu_system_proxy` 在当前用户 `HKCU` 下将 `ProxyEnable` 置 `0`、删除 `AutoConfigURL` 与 `ProxyServer`，调用 `InternetSetOptionW` 通知变更并刷新 WinINet，尝试广播 `WM_SETTINGCHANGE`，最后回读验证关闭。`LocalSystem` 服务不跨账户写入注册表。
   - 两个平台的关闭操作均不保存或备份旧值，也不提供自动恢复。检测到系统代理开启时，状态灯切红并提示可能绕过专线，提供「一键关闭系统代理」按钮。关闭前须明确提示该操作不提供自动恢复，并告知用户可在系统设置或第三方代理工具中手动重新开启，必要时重新填写代理地址或 PAC URL。
3. **双 TUN 冲突进程 & 旧版 `team-rollout` 遗留检测**：
   - 启动前扫描常见代理软件进程（`clash-verge`、`mihomo-party`、`flclash`、`sing-box`、`ClashX` 等），若在运行则阻止启动并给出清晰中文提示。
   - **旧版 `team-rollout` 迁移检测**：检测本机是否运行旧版 `sing-box`（或监听 `127.0.0.1:17890`）、以及 `~/.zshrc` / PowerShell `$PROFILE` 中是否残留注入 `HTTP_PROXY=http://127.0.0.1:17890` 的 `claude()` 函数；支持一键停止旧 `sing-box` 进程，并给出明确的一步步清理提示（删除旧 shell wrapper 与旧桌面快捷方式）。
4. **周期真实出口校验（主备容错 + 无代理直探）**：
   - 每 20 秒发起一次无缓存 HTTPS GET 到 `.teamkey` 中的 `probe_urls`（按序主备回退，HTTP 客户端显式配置 `.no_proxy()` 防止被残留环境变量干扰），严格校验返回 IP 等于 `expected_exit_ip`。
   - 仅当所有主备探针均失败且连续 2 轮失败时切红灯并推送桌面系统通知，消除单一免费公网接口偶发抖动导致的误报。
5. **退出与日本防裸连联动保护**：
   - 点击窗口关闭按钮（`×`）默认**最小化到系统托盘**，不中断 TUN。
   - 用户在托盘显式点击「退出 Claude Guard」时，先检测系统中是否正在运行：
     - `Claude` 桌面进程；
     - 命令行参数精准匹配 `--user-data-dir=<隔离目录>` 的隔离版 Chrome 进程（**绝不误杀同事的日常 Chrome**）；
     - 终端中运行中的 `claude`（Claude Code CLI）进程。
   - 若检测到以上任一进程正在运行，弹出二次确认：**「退出专线前将自动关闭 Claude 桌面端与工作浏览器（并提醒关闭终端中的 Claude CLI），防止切回本地宽带直连」**，确认后先优雅终止 Claude Desktop 与隔离 Chrome，再停止 TUN 服务。

---

## 7. 前端 UI 极简交互设计（单页 4 区块）

面向非技术同事，主窗口固定尺寸（约 `420 × 580 px`），不设多级复杂菜单：

1. **顶部状态卡（红/黄/绿灯）**：
   - 绿灯：`● 专线已就绪 · 新加坡固定出口 <SG_EXIT_IPV4>` + 总开关；
   - 红灯：直接展示具体原因（如「检测到 Clash Verge 正在运行」「检测到旧版 sing-box 遗留」「检测到系统代理已开启」「新加坡隧道中断，已阻止连接」）+ 对应的一键修复按钮。
2. **核心工作区（2 个大号按钮，仅绿灯可点）**：
   - `[ 打开 Claude 网页版（隔离 Chrome） ]`
   - `[ 打开 Claude 桌面端 ]`
3. **日常上网区（可折叠，大陆同事使用 / 日本同事留空）**：
   - 粘贴个人机场订阅 URL + `[ 同步订阅 ]` 按钮；
   - 日常代理组节点选择下拉框（调用 `guard-service` 的 `proxies.list` / `proxies.select` IPC 接口，**服务端已硬过滤 `TEAM-CLAUDE-EXIT`**，用户只能切自己原有的日常组，无法触碰 Claude 路由）。
4. **底部工具栏**：
   - 显示当前登录成员名（如 `member-02-mac`）+ `[ 导入团队密钥 ]` + `[ 一键诊断并复制报告 ]`。

---

## 8. 安装、提权与分发方案

### 8.1 macOS 分发（`.pkg` 安装包，推荐）
- 使用 `.pkg` 封装（区分 Apple Silicon `arm64` 与 Intel `x86_64` 的 `mihomo` 二进制及各自 SHA-256；默认打包桌面端应用，仅服务调试包须显式传 `--service-only`）：
  1. 将 `Claude Guard.app` 安装至 `/Applications/`；
  2. 将 `claude-guard-service` 与锁定 SHA-256 的 `mihomo` 安装至 `/Library/Application Support/ClaudeGuard/bin/`，将离线 `geoip.metadb` 与 `geosite.dat` 安装至 `/Library/Application Support/ClaudeGuard/data/`（与 `mihomo v1.19.34` `IsSafePath`、`ServiceConfig::validate()` 及 `packaging/macos/build-pkg.sh` / `com.claudeguard.service.plist` 一致）；
  3. 写入 `/Library/LaunchDaemons/com.claudeguard.service.plist`（服务标签 `system/com.claudeguard.service`，安装/卸载脚本同时兼容清理旧版遗留 `com.team.claude-guard`）并由 `launchctl bootstrap system` 启动。卸载脚本 `packaging/macos/uninstall.sh` 仅在 `/Library/Application Support/ClaudeGuard/data/managed-network-state.json` 存在经完整校验的历史代理归属记录，而且当前状态通过归属核对时，才按记录恢复相应前值。关闭按钮不创建恢复记录。无有效历史归属记录时，卸载不会恢复此次关闭前的设置；已有历史记录时，仅按上述归属核对规则处理。
- **未签名提示处理**：内部 5 人阶段若暂不购买 Apple Developer 证书，首次安装由管理员指引右键打开或运行 `xattr -dr com.apple.quarantine` 一次即可；安装完成后日常开关 0 密码弹窗（Intel `x86_64` 包须先通过 §10 全部物理真机验收后方可对外放行）。

### 8.2 Windows 分发（NSIS `.exe` 安装包）
- 安装包请求一次 UAC 管理员权限，经管理员独占暂存区与全路径/DACL 校验后完成：
  1. 安装 Tauri UI（`claude-guard-ui.exe`）与 `Uninstall.exe` 至 `%ProgramFiles%\ClaudeGuard\`，并写入系统「已安装的应用（ARP）」卸载注册表项；
  2. 安装 `claude-guard-service.exe` 与锁定 SHA-256 的 `mihomo.exe`（经 `sing-tun v0.4.29` `go:embed` 内嵌 Wintun，无需外置 `wintun.dll`）至 `%ProgramData%\ClaudeGuard\bin\`，安装离线 `geoip.metadb` 与 `geosite.dat` 至 `%ProgramData%\ClaudeGuard\data\`，并安装 `uninstall-cleanup.ps1` 至 `%ProgramData%\ClaudeGuard\scripts\`；
  3. 通过 `packaging/windows/install-service.ps1`（`New-Service` + `sc.exe config ClaudeGuardService start= auto obj= LocalSystem` 及故障恢复策略）注册并启动 `LocalSystem` 自动启动 Windows 服务 `ClaudeGuardService`（配合非管理员可交互 Named Pipe IPC 控制）；
  4. 创建桌面与开始菜单快捷方式，并区分两条卸载/清理路径（同时指引成员使用隔离桌面入口并清理旧版 `team-rollout` 遗留）：
     - **完整 NSIS 卸载**（`%ProgramFiles%\ClaudeGuard\Uninstall.exe` / 系统「已安装的应用」）：先通过管理员独占暂存区调用 `uninstall-cleanup.ps1` 停止并删除 `ClaudeGuardService`、确认进程退出并清理 `%ProgramData%\ClaudeGuard`（仅当 `%ProgramData%\ClaudeGuard\data\managed-network-state.json` 存在经完整校验的归属记录时清理对应受管 TUN 路由；当前非提权版尚不在运行时自动写入该记录，缺记录时安全跳过并保留现有第三方 VPN/TUN 与路由配置），再移除 `%ProgramFiles%\ClaudeGuard\claude-guard-ui.exe`、`Uninstall.exe`、桌面与开始菜单快捷方式以及 `HKLM` / ARP 卸载注册表项；
     - **手动后台清理脚本**（`%ProgramData%\ClaudeGuard\scripts\uninstall-cleanup.ps1`）：仅以管理员权限停止并删除 `ClaudeGuardService`、确认相关进程退出、按上述 `managed-network-state.json` 归属条件回收受管路由并清理 `%ProgramData%\ClaudeGuard`，**不**移除 `%ProgramFiles%\ClaudeGuard\claude-guard-ui.exe`、`Uninstall.exe`、快捷方式或 ARP 卸载注册表项。
- **SmartScreen 提示处理**：内部未签名阶段首次运行安装器点「更多信息 → 仍要运行」。

---

## 9. 工程目录规划（Monorepo）、安全卫生与分阶段里程碑

```text
claude-guard/
├── .gitignore                       # 必须忽略本地真实凭证：claude-team-client.json, *.teamkey, *.key, team-rollout.zip 等
├── SPEC.md                          # 本文档（开发基线）
├── Cargo.toml                       # Rust workspace
├── crates/
│   ├── shared-types/                # .teamkey 结构、加解密验签、IPC JSON-RPC 协议定义
│   ├── config-compiler/             # 个人订阅静态白名单清洗（禁透传远程 provider）、动态 DNS/QUIC 合并、runtime.yaml 生成与单测
│   ├── guard-service/               # 提权守护服务（LaunchDaemon / Windows Service + mihomo 托管 + 代理 IPC）
│   └── teamkey-gen/                 # 管理员离线 CLI：生成 Ed25519 密钥对与每人专属 .teamkey
├── apps/
│   └── desktop/                     # Tauri v2 前端（React/TypeScript 或纯轻量 HTML/TS）+ src-tauri
└── packaging/
    ├── macos/                       # LaunchDaemon plist 与 pkgbuild 脚本（含离线 Geo 库）
    └── windows/                     # NSIS 服务注册、内嵌 Wintun 的 mihomo.exe 与离线 Geo 库打包脚本
```

### 仓库安全卫生与工作区保留约定
- **严禁提交任何真实凭证或密钥**：`claude-team-client.json`、`*.teamkey`、Ed25519 私钥、`team-rollout.zip` 等必须纳入 `.gitignore`；单元测试一律使用合成假数据（`<PLACEHOLDER>` 或随机生成的测试 UUID/密钥对），日志与诊断输出对敏感字段做脱敏处理。
- **保留现有回退与运维材料勿删**：工作区中现有的旧版回退包（`team-rollout.zip` / `team-rollout/`）及历史运维/采购文档（如 `singapore-relay-procurement-plan.md`、`sop-jp-cn-claude-relay.md`）保持原样勿删；新项目 Rust Workspace 与 Tauri v2 直接建在当前 `claude-guard` 仓库根目录下。

### Agent 交接契约：推荐执行顺序与每步完成定义（DoD）

| 阶段 | 目标模块 | 必须通过的客观验收（DoD） |
| :--- | :--- | :--- |
| **Step 1** | `.gitignore` + Workspace + `crates/shared-types` + `crates/teamkey-gen` | `cargo test` 覆盖：正常签发/解包（含 `dns_profile`、`probe_urls`）、篡改密文验签失败、错误公钥验签失败、缺字段反序列化失败。 |
| **Step 2** | `crates/config-compiler` | `cargo test` 至少覆盖 7 个核心场景及安全回归：① 大陆正常静态订阅合并与 `cn` DNS，同时确认绝不向 `mihomo` 透传任何 `proxy-providers`/`rule-providers`（自动剥离 `use`/`RULE-SET` 并安全兜底空组）；② 日本空订阅退化 `MATCH,DIRECT` 与 `global` DNS；③ 含恶意 `claude.ai,PROXY` 规则剥离与全量 QUIC 拦截；④ 含 `ipv6: true` / `mixed-port: 7890` / 自定义 `tun` / 内网静态节点 `server` / 非法健康检查 URL / 废弃 `relay` 组覆写防御；⑤ 同名 `TEAM-CLAUDE-EXIT` / `GLOBAL` / `default` 碰撞与大小写重名确定性处理；⑥ `TEAM-CLAUDE-EXIT` VLESS+Reality 字段精确映射与 `nameserver-policy` 动态生成；⑦ 生成的 `runtime.yaml` 经真实 `mihomo -t` 校验通过（含 `PROCESS-*-WILDCARD`、权限边界与脱敏诊断）。 |
| **Step 3** | `crates/guard-service` | 本地 IPC 通信与双向鉴权、对端进程鉴权、`mihomo` 子进程拉起/停止/崩溃与孤儿回收（`mihomo.state.json` schema v2 全精度启动时间戳 + 旧版/未知/非 `NotFound` 保留阻断 + Windows 残余 Wintun 路由清理）、受管 TUN 严格双栈 IPv4/IPv6 完整路由与 `Up`/`Preferred`/新接口归属核验、服务端 fail-closed Kill-Switch（4 触发源 + 全局事务串行化 + 强停确认旧内核退出后拉起干净 Kill-Switch 新内核含独立 `probe_urls` 主机阻断 + 失败回退终止受管应用）、OS DNS 缓存冲刷、生产强制 `mihomo` + `geoip.metadb` + `geosite.dat` SHA-256 校验（Windows 固定版 `mihomo v1.19.34` 内嵌 `go:embed` Wintun 已由 `mihomo.exe` SHA-256 锁定）、`runtime.yaml` 置于 `data_dir`（`IsSafePath`）、受约束远程 HTTP/`inline` provider 展开与 `include-all`/`filter` 线性 NFA 物化（预去重、扫描预算与末批截止时间检查、拒 `file`/`mrs`、支持 Fake-IP 直连 DoH）、三态 `env.inspect`（含 Win64 符号扩展根句柄只读代理检测）与诚实 `service.status`；基线提交 `8f673b2` 已在原生 `windows-2025` CI 通过 85/85（含 Named Pipe smoke），本轮增量修复已完成跨平台 check/Clippy，待新提交在原生 `windows-2025` CI 复跑确认。 |
| **Step 4** | `apps/desktop`（Tauri v2） | 状态机、红绿灯展示（文案统一使用「新加坡固定出口」；明确区分 `killswitch_active`/`stop_unconfirmed`）、**OS 级服务端身份校验**（Windows `GetNamedPipeServerProcessId` + `LocalSystem` + 路径/签名哈希；macOS `LOCAL_PEERPID` + `proc_pidpath` + 签名/哈希，叠加 v2 HMAC 双向握手防 `T7`）、导入 `.teamkey`、同步个人订阅、通过 IPC 节点下拉切换、Windows UI 侧 `HKCU` 关闭系统代理、隔离 Chrome（`--disable-quic` + `Preferences` DoH off）/Claude Desktop 零代理启动、托盘精准退出联动（不误杀日常 Chrome + 提醒 CLI）。 |
| **Step 5** | `packaging/` + 真机验收 | Windows Service SCM（`ServiceMain`/`RegisterServiceCtrlHandlerExW`）正式服务化集成、出 macOS `.pkg` 与 Windows NSIS 包（含锁定 SHA-256 的 `mihomo`（Windows 内嵌 `go:embed` Wintun）及离线 `geoip.metadb` + `geosite.dat`），并交由人工完成 §10 全部真机验收。 |

### 接手 Agent 必须遵守的纪律
1. **不臆测 `mihomo` 版本语法**：先锁定具体 `mihomo` Release 版本号与各架构 SHA-256，实测 `mihomo -t -d <data_dir> -f runtime.yaml` 确认 `nameserver-policy`、`tun` 与离线 Geo 库完全兼容。
2. **不把单元测试当真机安全验收**：代码交付时明确区分“已完成单元测试/构建”与“待 macOS/Windows 真机验证项”。
3. **不泄露任何生产凭证**：任何提交、日志和诊断输出中对 DMIT 公网 IP、UUID、Reality 密钥、个人订阅 URL 做脱敏处理。

---

## 10. 上线前真机验收矩阵（macOS + Windows 必测）

在推送给其他非技术同事前，必须在 **至少 1 台 macOS + 1 台 Windows 真机** 上实测通过下表全部验收项。

| # | 验收项 | 验证方法 | 通过标准 |
| :--- | :--- | :--- | :--- |
| 1 | **0 代理环境变量** | 终端跑 `env \| grep -i proxy`；检查 Claude Desktop 进程参数与环境变量 | 无 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `--proxy-server` |
| 2 | **三端出口一致** | 隔离 Chrome、Claude Desktop、Claude Code CLI 访问/请求并对照 DMIT 日志 | 均经 `TEAM-CLAUDE-EXIT` 出口 `<SG_EXIT_IPV4>`，DMIT 日志显示正确 `[member-name]` |
| 3 | **日常网站不走中转** | 大陆测试机同时打开百度/B站 + YouTube（含 `rule-providers` 个人订阅），观察 DMIT `journalctl -u sing-box -f` | 国内直连正常、YouTube 走个人机场正常，DMIT 日志**零**相关流量记录 |
| 4 | **关闭系统代理与手动恢复** | 在无历史代理归属记录的环境中启用已知的第三方系统代理配置，查看关闭前提示并点击「关闭系统代理」，核对系统代理状态。分别检查停止专线、退出及卸载后的代理状态，再手动恢复 | 产品把系统代理置为 `off`，并在关闭前明确提示该操作不备份或自动恢复原设置。停止专线或退出不恢复此次关闭前的设置，无有效历史归属记录时卸载也不恢复。macOS 已有历史记录时，卸载仅按 §8.1 的归属核对规则处理。用户可在系统设置或第三方代理工具中手动重新开启，必要时重新填写代理地址或 PAC URL |
| 5 | **恶意/冲突订阅清洗** | 导入自带 `claude.ai,PROXY`、本地 `file` provider、`format: mrs`、`IP-ASN` 规则、纯 IPv6 代理节点、`mixed-port: 7890` 的测试订阅 | 编译/预拉取阶段自动剥离 Claude 规则、显式拒绝 `file`/`mrs`/`IP-ASN`/纯 IPv6 节点、保持 `ipv6: true` + `dns.ipv6: false` + 首两条 `SRC-IP-CIDR,::/0,REJECT` 与 `IP-CIDR6,::/0,REJECT,no-resolve` 且未监听 7890 |
| 6 | **DNS 防漏与离线 Geo** | 断公网 GitHub 环境下首次启动 + 抓包/检查隔离 Chrome DoH 关闭状态 + 查 DNS 出口与 DNS 缓存冲刷 | 离线 `geoip.metadb` + `geosite.dat` 正常启动；启动/停止冲刷系统 DNS 缓存；Claude 全量域名解析不走本地运营商直出，无 DNS 污染 |
| 7 | **IPv6 防漏** | 在开启双栈 IPv6 的网络下测试 `ipv6` 检测站与 `claude.ai` | TUN 接管 `::/1` + `8000::/1` 并在规则置顶由 `SRC-IP-CIDR,::/0,REJECT` 与 `IP-CIDR6,::/0,REJECT,no-resolve` 黑洞拦截（免疫 sniffer 改写 `DstIP`），Claude 仅走 IPv4 固定出口，无物理网卡 IPv6 逃逸泄漏 |
| 8 | **QUIC (UDP 443) 拦截** | Chrome DevTools Network 面板检查 `claude.ai` 及 Cloudflare 挑战域协议列 | 协议为 `h2`（TCP），不出现 `h3`（QUIC）绕过 |
| 9 | **断隧 Fail-Closed** | 落地机临时 `systemctl stop wg-quick@wg0` | 客户端在连续 2 轮主备探针失败后切红灯，Chrome/Desktop/CLI 均无法访问 Claude，不回退中转机 IP 或直连 |
| 10 | **退出/系统代理/旧版遗留防护** | 1) 手动开启系统代理；2) 开着日常 Chrome + 隔离 Chrome + Claude Desktop + `claude` CLI 点托盘「退出」；3) 模拟旧版 `sing-box`/17890 | 1) 5s 内红灯报警并可一键关闭（Win 正确改 `HKCU`，关闭与手动恢复按第 4 项验收）；2) 退出前精准只关隔离 Chrome 和 Claude Desktop（不误杀日常 Chrome）并提醒 CLI；3) Precheck 准确识别旧版遗留 |
| 11 | **日本无订阅模式** | 使用 `dns_profile: "global"` 且清空个人订阅，访问 Claude + 普通网站 | Claude 走 `<SG_EXIT_IPV4>`（新加坡固定出口），其他网站全部 `DIRECT` 且走国际 DNS |
