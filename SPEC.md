# Claude Guard 跨平台专用客户端架构设计文档（SPEC）

- **文档版本**：v0.2（评审拍板基线 · 含新加坡生产链路基线与交接契约）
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
- **三层 Fail-Closed**：
  1. 客户端规则无 fallback，断隧时请求失败；
  2. 中转机 `Table=100` + `blackhole` + 域名白名单末尾 `reject`；
  3. 落地机防火墙仅对中转机开放 UDP `51820`。
- **0 代理环境变量 / 0 系统代理**：客户端绝不开启 OS 系统代理，也不向 Chrome / Claude Desktop / Claude Code CLI 注入任何代理环境变量或 `--proxy-server` 参数。
- **验收前置**：任何代码编译通过或规则语法检查通过均不等于验收完成，必须经 macOS 与 Windows 真机逐项完成 Web / Desktop / CLI / DNS / IPv6 / QUIC / 断隧阻断实测。

### 1.3 一期非目标（Non-Goals）
- 不自研内核态驱动（不做 Windows WFP/NDIS 驱动，不做 macOS `NETransparentProxyProvider` 系统扩展）。
- 不做复杂代理面板（不暴露规则编辑器、自定义脚本、测速图表，仅提供日常个人订阅的节点切换下拉框）。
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
│ - Windows: Windows Service (LocalSystem, 同目录自带 wintun.dll)     │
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
| 服务、内嵌 `mihomo` 与离线 Geo 库 | `/Library/Application Support/ClaudeGuard/bin/` | `%ProgramData%\ClaudeGuard\bin\` | 仅 `root` / `Administrators` 可写，普通用户只读执行；含 `geoip.metadb`（及必要时 `geosite.dat`）与按架构区分的 SHA-256 清单 |
| 编译后 `runtime.yaml` | `/Library/Application Support/ClaudeGuard/runtime.yaml` | `%ProgramData%\ClaudeGuard\runtime.yaml` | 仅服务可写，防同事或第三方软件篡改 |
| 团队凭证 `.teamkey` | `~/Library/Application Support/ClaudeGuard/teamkey.bin` | `%LOCALAPPDATA%\ClaudeGuard\teamkey.bin` | 加密签名文件，导入时交服务验签并缓存受保护副本 |
| 个人订阅缓存 | `~/Library/Application Support/ClaudeGuard/personal.yaml` | `%LOCALAPPDATA%\ClaudeGuard\personal.yaml` | 普通用户区，仅存未合并的原始订阅 |
| 隔离 Chrome 数据目录 | `~/Library/Application Support/ClaudeGuard/chrome-profile` | `%LOCALAPPDATA%\ClaudeGuard\chrome-profile` | 普通用户读写，确保 Chrome 以普通权限运行 |

---

## 3. 本地 IPC 通信协议（UI ↔ Service）

### 3.1 传输与鉴权
- **传输层**：
  - macOS：Unix Domain Socket `/var/run/claude-guard.sock`（`0660` 或 `0666` 配合 peer 校验）。
  - Windows：Named Pipe `\\.\pipe\claude-guard`（DACL 仅允许 `SYSTEM` 与当前交互登录用户 `Authenticated Users` 连接）。
- **调用方鉴权**：
  - 守护服务在首次连接时核验对端进程身份（macOS 通过 `LOCAL_PEERPID` + `proc_pidpath`，Windows 通过 `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW`），结合握手校验，防止本地恶意网页或无关进程调用。
- **最小权限边界**：
  - `guard-service` **不向 UI 暴露** `mihomo` 的 `controller_addr` 与 `controller_secret`，所有日常节点查询与切换均经由服务端代理 IPC 方法并硬过滤 `TEAM-CLAUDE-EXIT`。

### 3.2 核心 JSON-RPC 2.0 接口

| 方法名 | 入参 | 返回值 | 说明 |
| :--- | :--- | :--- | :--- |
| `service.status` | 无 | `{ state, tun_up, mihomo_pid, active_member, expected_exit_ip, dns_profile, probe_urls[], last_error }` | 查询当前内核与 TUN 状态（不含 `controller_secret`） |
| `teamkey.import` | `{ raw_bytes_b64 }` | `{ ok, member_name, expected_exit_ip, dns_profile, issued_at }` | 验签并解密 `.teamkey`，落盘至受保护目录 |
| `tunnel.start` | `{ personal_yaml_opt }` | `{ ok, state, warnings[] }` | 触发 Config Compiler，编译 `runtime.yaml` 并拉起 `mihomo` TUN |
| `tunnel.stop` | `{ force: bool }` | `{ ok, state }` | 停止 `mihomo` 并释放 TUN 网卡与路由 |
| `subscription.apply` | `{ personal_yaml }` | `{ ok, stripped_claude_rules_count, warnings[] }` | 热重新编译 `runtime.yaml` 并热重载 `mihomo` |
| `proxies.list` | 无 | `{ groups: [{ name, type, now, all[] }] }` | 由服务查询 `mihomo` API，**服务端硬过滤** `TEAM-CLAUDE-EXIT` 及不可切换内置项 |
| `proxies.select` | `{ group, proxy }` | `{ ok }` | 切换个人日常策略组节点；若 `group` 或 `proxy` 触及 `TEAM-CLAUDE-EXIT` 直接拒绝 |
| `env.inspect` | 无 | `{ system_proxy_enabled, conflict_processes[], tun_interfaces[], legacy_rollout_findings[] }` | 检测系统代理、Clash Verge 等冲突进程及旧版 `team-rollout` 遗留 |
| `env.disable_system_proxy` | 无 | `{ ok }` | **仅 macOS 侧由 root 服务执行**（遍历活跃网络服务调 `networksetup`）；Windows 侧由 UI 进程直接在当前用户上下文修改 `HKCU` 并广播 `InternetSetOption` |
| `env.stop_legacy_singbox` | 无 | `{ ok, stopped_pids[] }` | 一键停止旧版 `team-rollout` 遗留的后台 `sing-box` 进程（及提示卸载旧 LaunchAgent/启动项） |
| `diagnostics.bundle` | 无 | `{ summary_text, checks[] }` | 生成脱敏诊断报告（绝不包含 UUID / Reality 私钥 / 个人订阅链接） |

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
      "anthropic.com",
      "claude.com",
      "claudeusercontent.com",
      "challenges.cloudflare.com",
      "cloudflareinsights.com",
      "turnstile.com",
      "sentry.io",
      "intercom.io",
      "intercomcdn.com",
      "stripe.com"
    ]
  }
}
```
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
   - **彻底阻断远程 provider 透传（Step 2 剥离 + Step 3 受控预拉取展开）**：
     - `config-compiler` 收到包含 `proxy-providers` 或 `rule-providers` 的个人订阅时，一律剥离并记录脱敏 warning；同时自动清理个人策略组中的 `use` 引用与个人规则（含 `AND`/`OR`/`NOT` 复合规则）中的 `RULE-SET` 引用；若清理后某个个人策略组既无有效节点也无剩余成员，安全回退为 `REJECT`（fail-closed）并记录脱敏 warning，确保编译产物通过 `mihomo -t` 校验。
     - 远程 HTTP provider 统一在 **Step 3** 由 `guard-service` 的受约束下载器（限制逐跳重定向、校验真实解析 IP 禁内网/环回/链路本地、限制响应体积与受控直连出口）预拉取并展开为静态节点/规则后，再进入同一套静态白名单清洗流水线，彻底消除内核自行拉取未清洗节点、劫持 `TEAM-CLAUDE-EXIT` 或触发 SSRF 的风险。
   - **静态节点与健康检查边界**：
     - 对个人静态代理节点的 `server`（含 WireGuard `peers[*].server`）做严格公网地址校验，拒绝指向 `127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`0.0.0.0/8`、`::1`、`fc00::/7`、`fe80::/10`、`localhost`、`.local`/`.internal`/`.lan` 等内网/本地地址的节点；
     - 个人策略组仅允许 `mihomo v1.19.34` 现行类型（`select` / `url-test` / `fallback` / `load-balance`，拒绝已废弃 `relay`），剥离 `include-all*` / `empty-fallback` / `dialer-proxy`；若策略组含健康检查 `url`，必须为无 userinfo、无 query 参数的公网 `https://` URL，否则剥离。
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
ipv6: false
allow-lan: false
# 明确不监听任何 HTTP/SOCKS/Mixed 代理端口，彻底消除系统代理入口
external-controller: 127.0.0.1:<RANDOM_LOCAL_PORT>
secret: "<RANDOM_SESSION_SECRET>"

# 离线 Geo 数据库配置（随安装包内置 geoip.metadb / geosite.dat，禁止首次启动依赖 GitHub 下载）
geodata-mode: false
geo-auto-update: false

tun:
  enable: true
  stack: mixed          # 真机实测确认 macOS/Windows 在 mixed vs system 下的稳定性与性能
  auto-route: true
  auto-detect-interface: true
  strict-route: true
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
- **双栈 IPv6 防泄漏说明**：除 `ipv6: false` 与 `dns.ipv6: false` 拦截 AAAA 外，真机验收（第 10 节 #7）必须验证双栈网络下无物理网卡 IPv6 绕过 TUN 的逃逸行为；若特定系统/网络环境下存在 IPv6 直连逃逸，在 TUN 层补充 IPv6 接管黑洞或路由封堵策略。
- *(注：`nameserver-policy` 带 `#TEAM-CLAUDE-EXIT` 的精确语法与无环路行为，需在目标 `mihomo` 版本上用 `mihomo -t -f runtime.yaml` 及真机抓包验证。)*

### 5.3 强制置顶规则（Prepend Rules，严格按序）
```yaml
rules:
  # 1. 防止中转机 IP 回环或误入个人机场
  - IP-CIDR,<RELAY_PUBLIC_IP>/32,DIRECT,no-resolve

  # 2. 拦截 .teamkey 中【全部】claude_domains 的 QUIC (UDP 443)，强制降级为 TCP/HTTPS 走隧道
  #    （由 Config Compiler 遍历 claude_domains 全量生成，包含 Cloudflare 挑战域与静态资源域）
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
  - DOMAIN-SUFFIX,cloudflareinsights.com,TEAM-CLAUDE-EXIT
  - DOMAIN-SUFFIX,turnstile.com,TEAM-CLAUDE-EXIT
  - DOMAIN,icanhazip.com,TEAM-CLAUDE-EXIT
  - DOMAIN,api.ipify.org,TEAM-CLAUDE-EXIT
  # ... 其余由 .teamkey 下发的必要域名 ...

  # 4. 以下追加经清洗后的同事个人订阅 rules；
  #    若无个人订阅（如日本成员），则末尾仅追加：
  # - MATCH,DIRECT
```

### 5.4 编译后校验与原子替换
编译输出先写入临时文件 `runtime.yaml.tmp` → 调用内嵌 `mihomo -t -d <data_dir> -f runtime.yaml.tmp` 校验语法、规则与离线 Geo 库合法性 → 通过后原子重命名为 `runtime.yaml` 并启动/重载，失败则保留上一可用版本并向 UI 返回可读错误。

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
1. **零代理特征启动器**：
   - 点击「打开 Claude 网页版」：拉起系统 Chrome，**仅传 `--user-data-dir=<隔离目录>` 和 `https://claude.ai`**，不传 `--proxy-server`；并在该隔离 Profile 的 `Preferences` 中预设关闭 Chrome 内置安全 DNS（`dns_over_https.mode = "off"`），确保 DNS 100% 进 TUN。
   - 点击「打开 Claude 桌面端」：直接拉起原版 `Claude.app` / `Claude.exe`，**不设置任何 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `--proxy-server`**。Windows 侧复用多路径探测（`%LOCALAPPDATA%\AnthropicClaude\Claude.exe`、`app-*\Claude.exe`、`%ProgramFiles%\Anthropic\Claude\Claude.exe`、`%LOCALAPPDATA%\Programs\Claude\Claude.exe`，并兼容提示 MSIX 安装版）。若在非 READY 状态误开过直连 Claude Desktop，进入 READY 后提示/协助重启该进程以丢弃旧直连长连接。
   - **Claude Code CLI**：终端直接运行原版 `claude` 即可，无需任何 shell wrapper 或环境变量；若需要额外保护，可选提供极简只读 `claude-check` 命令（仅询问本地 IPC 是否处于 `READY` 绿灯状态，不设任何代理环境变量）。
2. **OS 系统代理冲突监控（每 5 秒）与分平台关闭**：
   - macOS：读取 `scutil --proxy` 检查 `HTTPEnable` / `HTTPSEnable` / `SOCKSEnable` / `ProxyAutoConfigEnable`；一键关闭由 root `guard-service` 遍历活跃网络服务调用 `networksetup` 执行。
   - Windows：由 UI 进程读取当前用户 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 下的 `ProxyEnable` 与 `AutoConfigURL`；一键关闭由 UI 进程直接修改 `HKCU` 并调用 `InternetSetOption(INTERNET_OPTION_SETTINGS_CHANGED / REFRESH)`，避免 `LocalSystem` 改错账户注册表。
   - 一旦检测到开启 → 状态灯立即切红，弹窗提示「系统代理已开启，可能导致 Claude 绕过专线」，提供「一键关闭系统代理」按钮。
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
- 使用 `.pkg` 封装（区分 Apple Silicon `arm64` 与 Intel `x86_64` 的 `mihomo` 二进制及各自 SHA-256）：
  1. 将 `Claude Guard.app` 安装至 `/Applications/`；
  2. 将 `claude-guard-service`、锁定 SHA-256 的 `mihomo`、以及离线 `geoip.metadb`（及必要时 `geosite.dat`）安装至 `/Library/Application Support/ClaudeGuard/bin/`；
  3. 写入 `/Library/LaunchDaemons/com.team.claude-guard.plist` 并 `launchctl bootstrap system` 启动。
- **未签名提示处理**：内部 5 人阶段若暂不购买 Apple Developer 证书，首次安装由管理员指引右键打开或运行 `xattr -dr com.apple.quarantine` 一次即可；安装完成后日常开关 0 密码弹窗。

### 8.2 Windows 分发（NSIS `.exe` 安装包）
- 安装包请求一次 UAC 管理员权限，完成：
  1. 安装 Tauri UI 至 `%ProgramFiles%\ClaudeGuard\`；
  2. 安装 `claude-guard-service.exe`、`mihomo.exe`、`wintun.dll`、以及离线 `geoip.metadb`（及必要时 `geosite.dat`）至 `%ProgramData%\ClaudeGuard\bin\`；
  3. 通过 `sc.exe create ClaudeGuardService` 注册为 `auto` 或 `demand`（配合非管理员可交互 IPC 控制）Windows 服务；
  4. 创建桌面快捷方式，并提示移除原版 Claude 快捷方式与旧版 `team-rollout` 遗留。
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
    └── windows/                     # NSIS 服务注册、wintun.dll 与离线 Geo 库打包脚本
```

### 仓库安全卫生与工作区保留约定
- **严禁提交任何真实凭证或密钥**：`claude-team-client.json`、`*.teamkey`、Ed25519 私钥、`team-rollout.zip` 等必须纳入 `.gitignore`；单元测试一律使用合成假数据（`<PLACEHOLDER>` 或随机生成的测试 UUID/密钥对），日志与诊断输出对敏感字段做脱敏处理。
- **保留现有回退与运维材料勿删**：工作区中现有的旧版回退包（`team-rollout.zip` / `team-rollout/`）及历史运维/采购文档（如 `singapore-relay-procurement-plan.md`、`sop-jp-cn-claude-relay.md`）保持原样勿删；新项目 Rust Workspace 与 Tauri v2 直接建在当前 `claude-guard` 仓库根目录下。

### Agent 交接契约：推荐执行顺序与每步完成定义（DoD）

| 阶段 | 目标模块 | 必须通过的客观验收（DoD） |
| :--- | :--- | :--- |
| **Step 1** | `.gitignore` + Workspace + `crates/shared-types` + `crates/teamkey-gen` | `cargo test` 覆盖：正常签发/解包（含 `dns_profile`、`probe_urls`）、篡改密文验签失败、错误公钥验签失败、缺字段反序列化失败。 |
| **Step 2** | `crates/config-compiler` | `cargo test` 至少覆盖 7 个核心场景及安全回归：① 大陆正常静态订阅合并与 `cn` DNS，同时确认绝不向 `mihomo` 透传任何 `proxy-providers`/`rule-providers`（自动剥离 `use`/`RULE-SET` 并安全兜底空组）；② 日本空订阅退化 `MATCH,DIRECT` 与 `global` DNS；③ 含恶意 `claude.ai,PROXY` 规则剥离与全量 QUIC 拦截；④ 含 `ipv6: true` / `mixed-port: 7890` / 自定义 `tun` / 内网静态节点 `server` / 非法健康检查 URL / 废弃 `relay` 组覆写防御；⑤ 同名 `TEAM-CLAUDE-EXIT` / `GLOBAL` / `default` 碰撞与大小写重名确定性处理；⑥ `TEAM-CLAUDE-EXIT` VLESS+Reality 字段精确映射与 `nameserver-policy` 动态生成；⑦ 生成的 `runtime.yaml` 经真实 `mihomo -t` 校验通过（含 `PROCESS-*-WILDCARD`、权限边界与脱敏诊断）。 |
| **Step 3** | `crates/guard-service` | 本地 IPC 通信、对端进程鉴权、`mihomo` 子进程拉起/停止/崩溃清理、离线 Geo 库校验、受约束远程 HTTP provider 预拉取下载器（校验逐跳重定向、真实 DNS/IP 禁内网与体积上限，展开为静态配置后再送入 `config-compiler` 清洗流水线）、`proxies.list`/`proxies.select` 硬过滤代理（隐藏 `controller_secret`）、主备 `probe_urls` 探针、`env.inspect`（含旧版 `team-rollout` 检测）与分平台系统代理处理编译通过并有集成测试。 |
| **Step 4** | `apps/desktop`（Tauri v2） | 状态机、红绿灯展示（文案统一使用「新加坡固定出口」）、导入 `.teamkey`、同步个人订阅、通过 IPC 节点下拉切换、Windows UI 侧 `HKCU` 关闭系统代理、隔离 Chrome/Claude Desktop 零代理启动、托盘精准退出联动（不误杀日常 Chrome + 提醒 CLI）。 |
| **Step 5** | `packaging/` + 真机验收 | 出 macOS `.pkg` 与 Windows NSIS 包（含锁定 SHA-256 的 `mihomo` 与离线 `geoip.metadb`），并交由人工在真机完成全部 10 项真机验收。 |

### 接手 Agent 必须遵守的纪律
1. **不臆测 `mihomo` 版本语法**：先锁定具体 `mihomo` Release 版本号与各架构 SHA-256，实测 `mihomo -t -d <data_dir> -f runtime.yaml` 确认 `nameserver-policy`、`tun` 与离线 Geo 库完全兼容。
2. **不把单元测试当真机安全验收**：代码交付时明确区分“已完成单元测试/构建”与“待 macOS/Windows 真机验证项”。
3. **不泄露任何生产凭证**：任何提交、日志和诊断输出中对 DMIT 公网 IP、UUID、Reality 密钥、个人订阅 URL 做脱敏处理。

---

## 10. 上线前真机验收矩阵（macOS + Windows 必测）

在推送给其他非技术同事前，必须在 **至少 1 台 macOS + 1 台 Windows 真机** 上全部实测通过以下 10 项：

| # | 验收项 | 验证方法 | 通过标准 |
| :--- | :--- | :--- | :--- |
| 1 | **0 代理环境变量** | 终端跑 `env \| grep -i proxy`；检查 Claude Desktop 进程参数与环境变量 | 无 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `--proxy-server` |
| 2 | **三端出口一致** | 隔离 Chrome、Claude Desktop、Claude Code CLI 访问/请求并对照 DMIT 日志 | 均经 `TEAM-CLAUDE-EXIT` 出口 `<SG_EXIT_IPV4>`，DMIT 日志显示正确 `[member-name]` |
| 3 | **日常网站不走中转** | 大陆测试机同时打开百度/B站 + YouTube（含 `rule-providers` 个人订阅），观察 DMIT `journalctl -u sing-box -f` | 国内直连正常、YouTube 走个人机场正常，DMIT 日志**零**相关流量记录 |
| 4 | **日本无订阅模式** | 使用 `dns_profile: "global"` 且清空个人订阅，访问 Claude + 普通网站 | Claude 走 `<SG_EXIT_IPV4>`（新加坡固定出口），其他网站全部 `DIRECT` 且走国际 DNS |
| 5 | **恶意/冲突订阅清洗** | 导入自带 `claude.ai,PROXY`、本地 `file` provider、`ipv6: true`、`mixed-port: 7890` 的测试订阅 | 编译后自动剥离 Claude 规则与非法 provider、保持 `ipv6: false` 且未监听 7890 |
| 6 | **DNS 防漏与离线 Geo** | 断公网 GitHub 环境下首次启动 + 抓包/检查隔离 Chrome DoH 关闭状态 + 查 DNS 出口 | 离线 `geoip.metadb` 正常启动；Claude 全量域名解析不走本地运营商直出，无 DNS 污染 |
| 7 | **IPv6 防漏** | 在开启双栈 IPv6 的网络下测试 `ipv6` 检测站与 `claude.ai` | Claude 仅走 IPv4 固定出口，无物理网卡 IPv6 逃逸泄漏 |
| 8 | **QUIC (UDP 443) 拦截** | Chrome DevTools Network 面板检查 `claude.ai` 及 Cloudflare 挑战域协议列 | 协议为 `h2`（TCP），不出现 `h3`（QUIC）绕过 |
| 9 | **断隧 Fail-Closed** | 落地机临时 `systemctl stop wg-quick@wg0` | 客户端在连续 2 轮主备探针失败后切红灯，Chrome/Desktop/CLI 均无法访问 Claude，不回退中转机 IP 或直连 |
| 10 | **退出/系统代理/旧版遗留防护** | 1) 手动开启系统代理；2) 开着日常 Chrome + 隔离 Chrome + Claude Desktop + `claude` CLI 点托盘「退出」；3) 模拟旧版 `sing-box`/17890 | 1) 5s 内红灯报警并可一键关闭（Win 正确改 `HKCU`）；2) 退出前精准只关隔离 Chrome 和 Claude Desktop（不误杀日常 Chrome）并提醒 CLI；3) Precheck 准确识别旧版遗留 |
