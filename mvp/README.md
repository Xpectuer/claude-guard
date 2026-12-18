# Claude Guard MVP（macOS，MVP 分支 `mvp-0.3.6`）

> **维护线声明**：**2.x 线（`mvp/mac-tun`，最终版本 `mvp-0.2.13`）已冻结，不再发布修复包；后续仅维护 3.x 线（`mvp/cli`）。** 2.x 的全部路由、嗅探、IPv6 拒绝与代理/DNS 会话修复均已迁移并在 3.x 持续维护，现随 3.x 桌面界面改版统一发布 `0.3.6`（构建号 20）。

一句话：一个最小可用的 macOS 客户端，用 mihomo TUN 把 Claude 相关域名经 `VLESS + Reality`
转到已有的 DMIT 香港中转，再经新加坡固定出口落地；不开系统代理、不注入任何代理环境变量。

本目录是**全新实现**，没有复用旧产品（Tauri UI + guard-service + JSON-RPC）的代码路径，
旧 crates/apps/packaging 一律未改。

```
mvp/
├── cli/                            # CLI 入口、Swift 命令和管理员安装脚本
├── app/main.swift                  # 全部 App 逻辑（单文件，SwiftUI + CryptoKit）
├── app/Info.plist                  # bundle id com.claudeguard.mvp，min macOS 13
├── app/Resources/start-mihomo.sh   # root 启动脚本（固定路径，无参数）
├── app/Resources/stop-mihomo.sh    # root 停止脚本（固定路径，无参数）
├── build.sh                        # swiftc 直出 .app + 签名 + zip
├── tests/route_cleanup_test.py      # 桩测：网关与 scoped /32、双查询校验、全部 /1,/2、DNS session、TUN 清理
├── README.md                       # 本文件
├── EXPERIENCE.md                   # 既有链路/探测经验与本轮实测结论
└── VERIFY.md                       # 真机 5 步验收清单
```

## 0.3.6 桌面窗口与终端使用

构建号 20。桌面端升级为 380×360 pt 原生 SwiftUI/AppKit 浅深自适应单窗：仅展示状态图形与标题、两行核心信息（出口、团队密钥含行内「更换…」）及底部单一主操作，支持故障原位恢复；手动复核工具（最近结果、检查出口、快速自检、打开 iplocation.net ↗ 共四项）收进默认关闭的「帮助 → 诊断…」面板（Esc 关闭），原始日志与底层网络探针全部下沉至 CLI。入口脚本和复核进程均运行独立的 `Contents/Resources/cli/guard-cli`，不会调用 GUI 主程序。CLI 只把运行中的本轮 mihomo、tun.name、活动接口和 routes-owned 同时确认的前缀视为自有路由。启动前遇到外来短前缀仍拒绝连接。

保留 0.2.13 的 IPv6 防护。安装和卸载通过 macOS 系统授权框请求管理员权限，无需终端 TTY。请在已解锁的登录桌面运行，等待授权完成，密码只在系统授权框输入。若系统已有有效授权，可能直接继续。取消或失败时，CLI 返回非零状态，JSON 中的 `stage` 和 `code` 标明失败阶段与错误码。请勿在 CLI 参数或日志中提供密码。

连接时在本轮 utun 上安装 `::/1` 和 `8000::/1` 两条 IPv6 拒绝路由。IPv6-only 站点可能不可用。CLI 在当前用户的图形登录会话中注册临时 launchd 任务，避免随调用终端或 agent 命令结束而退出。启动时立即检查并在 5 秒后复查，收到两次通过记录后才返回成功。此后每 5 秒复查三个 IPv6 探针的接口和 REJECT 标志。失效时会尝试调用固定的 stop-helper 并恢复系统代理。手动 stop 时卸载任务，不在 LaunchAgents 目录安装登录项。若进程被强制终止，复核不会自动重启，请执行 status 检查 `ipv6Monitor`、`monitorPid`、`monitorChecks` 和 `ipv6Reject`，异常时执行 stop。

CLI、GUI 和独立验签程序使用同一份配置生成逻辑。VLESS 启用 UDP，让嗅探出 claude.ai 的 QUIC 流量命中 DomainSuffix 并走 PROXY。保留两条限制范围的 IP 兜底规则，详见下方 0.2.12 记录。

CLI 的 `start-helper` 通过 `session.sh` 使用随包生成的 `start-body`，与 GUI 共用 DNS 和代理主机路由判断。普通查询选中物理接口上的 `IFSCOPE` 路由时，无论直连或经网关，都不再误报 scoped only。普通查询与绑定接口查询必须同时通过。

**Air 由机主操作管理员授权。** 验收安装时无需启动 TUN。更新 app 不会替换已安装的 helper，旧版会话应先断开，再从 0.3.6 重新安装。

解压后，使用说明和验收清单分别位于 `ClaudeGuardMVP.app/Contents/Resources/docs/README.md` 和同目录的 `VERIFY.md`。以下命令假设已将 app 放到 /Applications。以登录桌面的用户在终端执行，首次安装和卸载需要该用户的管理员密码。Air 使用已有的本机密钥，导入时只保存验签通过的路径，和 GUI 共用偏好设置。

```sh
CLI="/Applications/ClaudeGuardMVP.app/Contents/Resources/cli/claude-guard-mvp"
"$CLI" --help
"$CLI" import-teamkey "$KEY_PATH" --json
"$CLI" env --json
"$CLI" preflight --json
"$CLI" dns-check --json
"$CLI" selftest --json
"$CLI" check --json
"$CLI" claude-trace --json
"$CLI" sniffer-ip-test 117.131.35.214 --json
# 机主授权安装，确认通过后再单独验收起停
"$CLI" install-helper --json
"$CLI" start --json
"$CLI" status --json
"$CLI" logs --tail 30 --json
"$CLI" stop --json
# 不再使用时
"$CLI" uninstall-helper --json
```

- 本地构建后也可用 `mvp/cli/claude-guard-mvp`。自定义位置用 `MVP_APP` 指向构建出的 .app。单次指定文件用 `start|selftest|check|sniffer-ip-test --teamkey PATH`。
- `--json` 的 stdout 为一行 JSON。失败返回非零，`ok` 表示命令是否成功。status、env、preflight 均输出只读快照，包含 `mihomo`、`tun`、`routes`（动态涵盖本轮 `routes-owned` 目标与网关）、`systemProxy`（覆盖全部网络服务）、`dnsSession`、`routesOwned`、`tailscaleDnsOverride` 和 `warnings`（含残留 `dns-session`/`routes-owned`/代理备份提示）。`dns-check`、`claude-trace`、`sniffer-ip-test` 可在不触及 GUI 主程序的前提下独立执行。check 只起本地 mixed 端口，验证出口与 Claude trace。logs 保留事件关键词、配置、备份与 `diagnosticsSaved` 状态，省略日志原文与配置内容。
- 失败证据保留：`start` 失败（含 helper 退出码 `10..20` 分阶段报错、路由/物理出口/IPv6 漂移或超时）及 `monitor` 触发自动停机前，均将脱敏快照（省略 `proxies:` 凭据段、脱敏 UUID、权限 `0600`）落盘至 `~/Library/Application Support/ClaudeGuardMVP/cli-last-diagnostics.txt`，避免停机清理后现场证据丢失。`start` 在监控就绪窗口完成后、返回成功前，会复查 `1.1.1.1`/`64.1.1.1`/`128.1.1.1`、物理路由与外来路由，任一漂移均拒绝绿灯并自动断开。
- 先断开 GUI 再使用 CLI，CLI 会话也用 CLI 断开。连接会暂时关闭已开启的系统代理开关，stop 按 CLI 独立备份恢复，回读开关和原先启用的 HTTP、HTTPS、SOCKS 地址与端口。校验失败会保留有效备份，核对设置后重试 stop。代理和 DNS 备份有 12 小时有效期；过期或损坏的 `cli-proxy.json` 在 `stop` 时不会套用，而是改名隔离为 `cli-proxy.json.stale` 并提示核对网络设置（避免永久阻塞后续 `start`）。命令意外中断后先执行 status 和 stop。
- 安装器只在管理员交互授权时执行。升级需先 stop，再用新版重新 install-helper。固定目录为 `/Library/Application Support/ClaudeGuardMVP/helper`。sudoers 仅授予安装时控制台用户两个绝对路径、无参数的 start-helper 和 stop-helper。运行时用 `sudo -n`，不会弹窗，也不会停止旧服务、修改 Tailscale 或代删外来路由。
- 用户写入权限 600 的 runtime.yaml 和临时加密文件。helper 校验控制台、属主及目录，以该用户身份读取输入，使用已安装的公钥重新验签并生成配置，与用户配置逐字节比较。root mihomo 只读 root 的 session 副本。CLI 的 PID、TUN、DNS、路由记录与 GUI 分开，日志和路由记录只给控制台用户读权限。卸载移除规则与 helper，保留诊断目录。

## 范围（MVP）

做到：
- 单个 TUN 入口，代理规则覆盖 Claude 域名、`ipinfo.io`、`iplocation.net` 及两条 IP 兜底规则，其余 `MATCH,DIRECT`。
- `.teamkey` 在本进程内验签 + 解密，明文只留在内存和 `chmod 600` 的运行时文件里。
- 连接前自动用 `mihomo -t` 校验生成的配置；连接后 60 秒内同时校验 `probe_urls` 出口、`claude.ai/cdn-cgi/trace` 的 `ip`/`loc`，以及 `0/1` + `128/1` 是否一直在 MVP TUN 上，三者都过才显示「已连接」。
- 系统代理、其它 TUN/utun、teamkey 缺失/非法都会在界面上直接警告；
  「关闭系统代理」会先备份各网络服务的代理状态，「恢复系统代理」可一键还原。
- 断开 = 用固定脚本 kill 掉跑我们 `runtime.yaml` 的那个 mihomo，并删除 `runtime.yaml`。

明确不做（MVP 范围外）：
- 只支持 macOS。没有 Windows 代码、CI、打包。
- 不做 FlClash/个人机场共存，不接管、不修改其它代理软件的配置，只检测并警告。
- 不做个人订阅合并、策略组、测速、自动故障切换、多落地负载均衡（服务端只有一个新加坡固定出口）。
- 不做 kill-switch 守护进程、launchd 常驻服务、IPC、`.pkg`/公证、自动更新。
- 会话内在 MVP utun 拒绝 IPv6 默认流量。IPv4 QUIC 通过嗅探后按域名分流。

## 构建

依赖（都不联网下载）：

- Xcode Command Line Tools（`swiftc` 5.10）
- mihomo 核心：默认取 `~/.claude-guard-admin/stage-arm64/mihomo`
  （v1.19.34，arm64，sha256 `a55a9073…033f34`；构建脚本会强制校验，不符即拒绝打包）
- 管理员公钥：默认取 `~/.claude-guard-admin/admin.pub`（只用于验签，随包放进 Resources）

```sh
cd mvp
./build.sh
```

产物：

```
~/Downloads/ClaudeGuardMVP-0.3.6/ClaudeGuardMVP.app
~/Downloads/ClaudeGuardMVP-0.3.6/ClaudeGuardMVP-0.3.6.zip   # 版本号取自 Info.plist，构建时打印 sha256
```

自定义路径：`MIHOMO_SRC=... ADMIN_PUB_SRC=... OUT_DIR=... ./build.sh`。

### 跨用户路径规则（0.2.1 起，构建期强制检查）

bundle 里**不能**出现构建机的绝对路径。历史 bug：0.2.0 的 `build.sh` 用 `$HOME` 生成
`RUNTIME_DIR` 再 `sed` 进两个 root helper，于是在 M1 上构建的 app 到别的用户机器上，
app 把 `runtime.yaml` 写进 `~zhengjy/…`，root helper 却去 `~zhengjiaye/…` 找，
启动直接 `runtime.yaml missing (12)`。现在的规则：

- 两个 helper 运行时用 `/usr/bin/stat -f '%Su' /dev/console` 取 GUI 控制台用户，
  再用 `dscl . -read /Users/<user> NFSHomeDirectory`（取不到则回退 `/Users/<user>`）
  推出 `RUNTIME_DIR`；Swift 侧用 `FileManager.homeDirectoryForCurrentUser`。两边一致。
- 取不到控制台用户（空 / `root` / 含非法字符）就 `exit 10`，不猜。
- 拿到 `runtime.yaml` 后先核对 owner 必须是控制台用户，否则 `exit 15` 拒绝执行
  （防止把别人写的配置交给 root 跑）。
- `build.sh` 装配后 grep 整个 bundle：命中字面 `/Users/<name>/`、命中本机 `$HOME`、
  或脚本里还留着 `__RUNTIME_DIR__` 占位符，一律 fail。

bundle 结构：

```
ClaudeGuardMVP.app/Contents/
├── Info.plist
├── MacOS/ClaudeGuardMVP
└── Resources/{mihomo, admin.pub, start-mihomo.sh, stop-mihomo.sh}
```

`codesign --force --deep -s -` 做 ad-hoc 签名；未公证，首次打开若被拦，右键「打开」一次即可。

## 首次连接（给机主）

1. 打开 app。若提示「检测到系统代理已开启」，点「关闭系统代理」。
2. 确认 teamkey 一行是绿色提示：`✓ <成员> · 出口 <IP> · 11 个 Claude 域`。
   用「导入 .teamkey…」可以换成其它文件（默认指向机主的 `.teamkey`）。
3. 点「连接」，在系统弹窗里输入管理员密码（**每次连接/断开各一次**，MVP 不做常驻 root 服务）。
4. 等到状态变成「已连接（出口 198.51.100.218）」，点「打开 iplocation.net」，
   页面显示的 IP 应是 `198.51.100.218`（新加坡固定出口）。
5. 用完点「断开」：会再次要密码，停掉 mihomo、删除 `runtime.yaml`、状态回到「未连接」。

详细判据见 [VERIFY.md](VERIFY.md)。

## 连接时具体做了什么

1. 读取 teamkey（Ed25519 验签 → AES-256-GCM 解密），明文只在内存。
2. 生成 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml`（`chmod 600`），内容：
   单个 `vless` 代理 `PROXY`（tcp + tls + `xtls-rprx-vision` + reality-opts，`udp: true`）、
   `tun`（`gvisor` / `auto-route: true` / `auto-detect-interface` / `mtu 1500` /
   `dns-hijack any:53` / `strict-route false`）、fake-ip DNS（`198.18.0.1/16`，直连解析走 `223.5.5.5`、`119.29.29.29`,
   `proxy-server-nameserver 223.5.5.5`、`ipv6: false`）、`sniffer`（0.2.3 起 TLS SNI / HTTP Host，
   0.2.9 起加 QUIC 443，`override-destination: true`）、规则（每个 Claude 域 +
   `ipinfo.io` + `iplocation.net` → `PROXY`，再检查两条 IP 兜底规则，末尾 `MATCH,DIRECT`）。
   不监听任何 mixed/socks/http 端口，不写 PAC。
3. 用 `mihomo -t` 校验配置；失败立刻报错并删掉 `runtime.yaml`。
4. `osascript … with administrator privileges` 执行 bundle 内的 `start-mihomo.sh`
   （脚本不接受任何用户参数；`RUNTIME_DIR` 在运行时由控制台用户推导，见上一节）；
   脚本自己再校验一次配置和 `runtime.yaml` 的 owner，以 root 起 mihomo，pid 写进
   `mihomo.pid`，日志写 `mihomo.log`。0.2.2 起用 `</dev/null >>"$LOG" 2>&1 &` 直接后台启动，
   **不再经过 `nohup`**（无 tty 下 macOS `nohup` 会 `can't detach from console` 并拒绝 exec），
   见「0.2.2」一节。0.2.3 起脚本还会显式装 `0.0.0.0/1` + `128.0.0.0/1` 路由并用
   `route -n get` 验收，装不上就直接失败退出（不留下半接管状态），见「0.2.3」一节。
   0.2.4 起给 DNS 上游和代理服务器装 /32 host route，并把接口名写进 `runtime.yaml` 的
   `dns.interface-name` / `proxies[].interface-name`；0.2.6 起 `tun.auto-route: true`
   由 mihomo 装 `0.0.0.0/1` + `128.0.0.0/1`，脚本轮询 `route -n get` 等两半都进 TUN 后，
   0.2.10 起先检查网关出口，必要时才补直连 `/32`，再装 DNS/代理 `/32` 并检查两种 scope，确保 `route -n get 223.5.5.5`（不带 ifscope）也是 en0；系统 DNS
   session 优先指到 TUN 的 `198.18.0.1`/`198.18.0.2`（fake-ip），探测失败则回退
   223.5.5.5/119.29.29.29，见「0.2.11」「0.2.10」「0.2.9」「0.2.7」「0.2.6」「0.2.5」「0.2.4」一节。
   0.2.7 起脚本在任何 DNS/进程变更之前先 `netstat` 检查外来路由；0.2.9 起覆盖
   **所有** `/1`、`/2`（含 64/2、192/2），命中就 fail closed（`exit 17`），绝不删别人的路由。
   启动成功时把本轮装过的 `0/1`、`128/1`、gateway /32、`/32` 写进 `routes-owned`，
   stop 只清这些（gateway /32 最后删）。
5. 每 2 秒请求一次 teamkey 的 `probe_urls`（URLSession，`connectionProxyDictionary = [:]`，
   完全绕开系统代理和代理环境变量），并同时请求 `https://claude.ai/cdn-cgi/trace`，
   最多 60 秒。只有三个条件同时满足才显示已连接：
   (a) `route -n get 1.1.1.1` 、`64.1.1.1` 和 `128.1.1.1` 都指向当前 MVP TUN；
   (b) ipinfo 出口等于 `expected_exit_ip`；
   (c) Claude trace 的 `ip` 等于 `expected_exit_ip`，`loc` 必须是 `SG`（CN/HK/其它出口都 FAIL）。
   60 秒内任何一次发现 `128/1` 离开 TUN 或 Claude trace 报 CN/非 SG，立刻调用 stop
   （kill mihomo、恢复 DNS/系统代理、清自己的路由），报「upper-half/Claude 泄漏」，
   不显示「已连接」。失败时把 `route -n get`、`netstat` 的 /1 显式条目、`scutil --dns`
   摘要、`mihomo.log` 尾部写进 `last-connect-diagnostics.txt` 并显示在窗口里（0.2.3）。

运行时文件（都在 `~/Library/Application Support/ClaudeGuardMVP/`）：

| 文件 | 权限 | 说明 |
| --- | --- | --- |
| `runtime.yaml` | 600 | 生成后立即校验；断开时删除 |
| `mihomo.pid` | 644 root | 只用来精确 kill 我们自己的进程；644 让 app 能读 |
| `mihomo.log` | 600，owner = 控制台用户 | mihomo 输出；root 创建后立即 `chown` 给控制台用户，界面才能显示尾部 |
| `last-connect-diagnostics.txt` | 600 | 0.2.3 起：连接失败那一刻的路由/DNS/日志尾部快照；0.2.4 增加 DNS/代理 IP 的实际路由；0.2.7 增加 `netstat` 的显式 /1 条目与外来路由 |
| `engine/` | 700 root | mihomo 的 `-d` 工作目录（cache.db 等） |
| `system-proxy-backup.json` | 600 | 本轮 session 的逐服务代理快照（含 session/createdAt）；恢复后删除；无 session 的旧文件改名 `.stale` |
| `tun.name` | 644 | 0.2.4 起：本进程创建的 TUN 接口名，stop/下次 start 据此证明归属 |
| `dns-session` | 600 | 0.2.5 起：本轮连接前的网络服务 DNS（service/created/dns…），stop 或启动失败时恢复并删除；过期/不符的旧文件改名 `.stale`，不应用 |
| `routes-owned` | 600 | 0.2.7 起：start 在成功报告前记录本轮装过的 `tun` / 物理接口 / `0/1`、`128/1` / `/32` host routes；stop 只删记录中且仍指向 MVP TUN 的路由，外来 en0 路由只报告不删。上一轮失败的记录改名 `.stale`，不会驱动删除 |
| `validate/` | 700 | 生成配置的 `mihomo -t` 校验目录 |

## 安全边界

- 不在仓库、文档、日志、界面里出现明文凭据；解密值只在内存。
- `admin.pub` 是验签公钥（非私密），从本机 admin 目录取，不进 git。
- 两个 helper 脚本不接受参数，只按写死路径操作；停止脚本只 kill 命令行里含
  `ClaudeGuardMVP/runtime.yaml` 的进程，不会误杀 FlClash/ClashX/旧 ClaudeGuard 守护进程。
- App 无 App Sandbox，ad-hoc 签名，仅供本机 MVP 使用，不对外分发。


## 0.2.13（2026-12-14）阻止 IPv6 默认路由绕过 TUN

- `ClaudeGuardMVP-0.2.13.zip` 构建号 16，SHA-256 为 `a397b59421a5668f0efbc43cce274d1037069bd34fa37f69714c826d2c628c6b`。
- 启动脚本只在新建的 MVP utun 上配置 `fdca:6a75:6172::1/128`，将 `::/1` 和 `8000::/1` 设为 REJECT。失败会回滚，遇到已有同前缀路由不会替换。接口消失时路由随之回收，残留接口只清理匹配本轮地址和接口的拒绝路由。
- 启动前后核对 Cloudflare、Claude 和 IPv6 高半区的实际路由。连接后每 5 秒复查，异常时保存诊断并尝试断开。Claude trace 仍须返回指定 SG 出口。裸 IPv6 目标由 mihomo 的 `IP-CIDR6,::/0,REJECT,no-resolve` 兜底。
- 代理开启时提示手动关闭。即使未启动 TUN，退出也恢复本次运行记录的代理状态。恢复后回读各服务，校验失败保留备份。测试边界和 Air 验收见 [VERIFY.md](VERIFY.md)。

## 0.2.12（2026-12-14）修复 Claude QUIC 直连

- `ClaudeGuardMVP-0.2.12.zip`，构建号 15，SHA-256 为 `6aa8185853512828b8a3894f564eef54f14a22d35e12718fd84452f56a64f7e3`。
- VLESS 开启 UDP，TLS、HTTP、QUIC 共享嗅探和域名规则。11 个 Claude 域优先匹配 PROXY。域名未命中时，[Anthropic 公布的入站段](https://platform.claude.com/docs/en/api/ip-addresses) `160.79.104.0/23` 走 PROXY。Air 的出口地址 `117.131.35.214/32` 只对没有域名的 80/443 流量兜底，这一小部分流量仍可能包含其他服务。两条规则均禁止主动解析。
- 连接自检继续使用无代理的系统网络栈访问 `https://claude.ai/cdn-cgi/trace`，允许协商 HTTP/3。CN 或其他错误出口触发断开，手动检查已运行的 MVP 时同样处理。仅命中 PROXY 不足以判定成功，仍需团队 IP 和 SG。
- 失败快照和 QUIC 复现步骤见 [VERIFY.md](VERIFY.md)。保留 0.2.11 的 DNS、代理 IFSCOPE 和外来路由检查。

## 0.2.11（2026-12-14）允许普通查询选中 scoped 路由

Air 上普通查询已选中 en0，0.2.10 却因返回值带 `IFSCOPE` 立即回滚。现在两个 DNS 和运行时代理地址都允许直连或经网关出站。普通查询选中物理接口时无需再补一条普通主机路由。绑定接口查询也须走该接口，切换 DNS 两秒后再核对两种查询。仍拒绝没有 `STATIC` 和 `IFSCOPE` 的临时 `WASCLONED` 条目。

网关复用、两半路由、64/2、60 秒出口检查、Claude trace 和代理会话恢复沿用原逻辑。真机复测见 [VERIFY.md](VERIFY.md)。

- 发布包 `ClaudeGuardMVP-0.2.11.zip`，构建号 13，SHA-256 为 `7865ae854dcff58d0c72d533b8b265f927e0c92678e8e834e6ef19919607f391`。
- 路由桩测 340 项全过，含新增 24 项。解压包的真实 IP + SNI/Host 测试 11 项全过，出口为 `198.51.100.218 / SG`。

## 0.2.10（2026-12-14）复用物理接口上的直连网关

TUN 接管后，脚本用普通 `route -n get` 查询物理网关。若已选中原物理接口，就复用现有路径，包括子网、默认路由或带 `IFSCOPE` 且无 `STATIC` 的邻居条目。否则尝试补直连主机路由并重新检查接口。只登记本次成功添加的路由。

两台 DNS 和运行时代理仍逐一验证普通查询与 `-ifscope` 查询，要求精确静态主机路由经物理网关出站。切换 DNS 后两秒再次检查。两半路由、64/2、60 秒出口检查和断开时的代理恢复保持原有逻辑。

- 发布包 `ClaudeGuardMVP-0.2.10.zip`，构建号 12，SHA-256 为 `3c1d5abe6686428aa2b61c0401949ef2d78e0a4102ab323e77f35ad246b96d3d`。
- 路由桩测 316 项全部通过，含三种网关场景新增的 30 项断言。本机真实 IP + SNI/Host 测试 11 项通过，出口为 `198.51.100.218 / SG`。Air 真机由机主按 [VERIFY.md](VERIFY.md) 验收。

## 0.2.9（2026-12-14）物理网关、Claude 域名识别与路由归属

Air 的 0.2.7 在两半探针通过后仍返回 CN。非正式 0.2.8 包的 scoped 查询通过，但两秒后普通查询又进入 utun13。该包已隔离。

- 启动前记录物理接口和 IPv4 网关，遇到外部 `/1` 或 `/2` 就停止。TUN 接管后先给网关添加直连主机路由，再为解析器和代理添加经该网关的 scoped 主机路由，按需补充 unscoped 路由。两种查询都要选中物理接口。DNS 设置完成后再等两秒复查，应用在出口探测前和变绿前复查普通查询。
- 已有的正确路由直接复用。冲突时拒绝连接，避免 `route change -host` 误改覆盖目标的父网段。只登记成功新增的主机路由，回滚与断开时核对接口、scope 和下一跳，最后移除本次新增的网关路由。
- TUN 和 mixed 共用 TLS、HTTP 和 QUIC 嗅探配置。用 `--sniffer-ip-test 117.131.35.214` 验证 SOCKS5 目标为 IP，TLS SNI 和 HTTP Host 仍为 claude.ai。日志须命中 `match DomainSuffix(claude.ai) using PROXY`，trace 须返回 `ip=198.51.100.218 loc=SG`。
- 系统 DNS 仅在探测到 fake-ip 应答时使用 TUN 地址，系统解析复核失败则回退到两台上游。断开恢复本次 DNS 和代理快照。

### 本机验证与交付物

| 检查 | 结果 |
| --- | --- |
| 路由与 DNS 桩测 | 286 项通过，覆盖 scoped 单独成功、延迟漂移、外来路由和清理 |
| `--selftest`、`mihomo -t`、签名验证 | 通过 |
| 代理备份、代理流程、trace、连接判定、预检、报错 | 分别通过 16、17、15、9、19、5 项 |
| `--core-path-check`、`--sniffer-ip-test` | 均为 198.51.100.218 / SG，嗅探 11 项通过 |
| Air 真机 TUN | 待机主按 [VERIFY.md](VERIFY.md) 验收 |

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.9.zip  (CFBundleVersion 11)
zip sha256         8c636db5545cfc4241510b387cd5545a055f9cc6c3356065ca01e2b152afa49f
主二进制 sha256    235582338a4ac36250f4f797fdb1a95c242c5e5a3ad857767982a025ef07e9a8
```

## 0.2.7（2026-12-14）：128/1 外来路由 fail-closed + Claude trace 自检 + stop 清自己的路由 + 连接前代理快照

### Air 上 0.2.6 的现场（机主 14:03）

- app 显示「已连接」，但 `route -n get 128.1.1.1` 是 **en0**；`netstat` 里只有
  `128.0/1 -> 10.26.0.1 en0`，没有 `0/1` 行。启动日志 13:59:09 还说 auto-route 两半
  都 -> utun13，之后 upper-half 被换成了 en0。
- Claude 实际 IP `160.79.104.10`（128/1 段）-> en0；`claude.ai/cdn-cgi/trace` 返回
  `ip=117.131.35.214 loc=CN`（上海直连）。app 自检只测 `ipinfo.io`（34.117.x，lower-half），
  返回 `198.51.100.218`，于是误报「已连接」。
- 连接期间系统代理被打开（HTTP/HTTPS/SOCKS `127.0.0.1:7890`）：
  `no-proxy ipinfo=198.51.100.218`，走系统代理=`103.135.100.189`；app 后来才弹
  「系统代理会绕过 TUN」。`system-proxy-backup.json` 14:04:38Z 写入的内容是
  `7890 enabled=true`，不是连接前的全关状态。
- 断开（第二次密码）后 mihomo 消失、utun13 消失、DNS 恢复、系统代理关；但 stop 后仍残留
  `128.0/1 -> 10.26.0.1 en0`。它不是 MVP 的 TUN 路由，但属于同一轮泄漏路径。
- 0.2.6 的 watcher 用 `ps -axo comm=` 带前导空格再 `grep -qx mihomo`，匹配不到；那是测试
  脚本问题，不是产品行为。

### 根因

1. **128/1 被外来/stale 路由占用**：旧 ClaudeGuard 服务的 killswitch 路由在 bootout 后
   不会自动删除，或 FlClash/系统代理留下了 `128/0/1 -> en0`。mihomo auto-route 先装上
   两半，之后这条 en0 路由替换了 upper-half。app 只看 lower-half 的 ipinfo，所以假绿。
2. **自检覆盖面不足**：只测 `ipinfo.io`（lower-half）；Claude 域名/upper-half 没有任何判据。
3. **系统代理 session 口径错**：连接前全关，但 app 复用了旧文件（或先关再快照），写出的
   备份是 7890，连接期间代理被打开，部分流量绕过 TUN。
4. **stop 没有清理自己装的路由**：128/1 残留（无论是否外来）没有被识别/报告。

### 1) start 前预检外来/stale 0/1、128/1，fail closed

- `start-mihomo.sh` 在任何 DNS 变更或启动之前读 `netstat -rn -f inet`，找显式的
  `0/1` / `128/1` 条目（`netstat` 打印成 `0/1`、`128.0/1`，长格式也接受）。
  `route -n get` 在“正常默认路由”和“外来 /1 路由”两种情况下都回答 en0，单看它无法区分；
  显式条目才是判据。
- 条目不在 MVP TUN（接口没有 `198.18.0.1`）时：**不删除、不重启、不杀进程**，打印
  `ERROR: 128/1 已被 en0 路由占用（可能旧服务 killswitch/FlClash），upper-half 会泄漏；
  请先清理该路由或重启后再试。` 并 `exit 17`。0/1 同理（报「无法完整接管」）。
- `route add` fallback 也加了同样的归属检查：如果 /1 在启动过程中被外来路由替换，
  只 abort 并报「未删除外来路由」，绝不 `route delete` 别人的条目。
- app 在弹管理员密码之前用同一判据预检，并在 idle 时把外来 /1 作为红色警告列出；
  清理命令只写在提示里（`sudo route delete -net 128.0.0.0/1` 或重启），由机主决定。

### 2) 自检必须覆盖 Claude / upper-half

- app 的出口自检不只看 `ipinfo.io`：新增 `https://claude.ai/cdn-cgi/trace`，必须能解析并
  返回；`ip` 必须等于 `expected_exit_ip`（`198.51.100.218`），`loc` 不能是 `CN`。
  返回 CN/本地 IP 判 FAIL，文案是「upper-half/Claude 泄漏」；HK/其它非 SG 出口同样 FAIL。
- 所有自检请求都走 `URLSessionConfiguration.ephemeral` + `connectionProxyDictionary = [:]`，
  系统代理开着也不会污染结果；同时 `refreshEnvironment` 用
  `networksetup -get*proxy` 检查**所有**网络服务，不只 `scutil --proxy` 的主服务。
- 连接后的 60 秒窗口内每一轮都重新读 `route -n get 1.1.1.1` / `128.1.1.1`：
  `128/1` 一旦回到 en0（Air 的形状），立刻 stop 并报泄漏，不显示「已连接」。
- 新增 `--claude-trace [expected_ip]`（只打印 ip/loc/verdict，退出码 0 只在 PASS）和
  `--claude-trace-test`（12 项解析/判定）、`--connect-guard-test`（8 项 60 秒窗口决策）。

### 3) stop 只清自己装的路由，外来路由只报告

- start 在最终 `route -n get` 验收通过后写 `routes-owned`（600）：
  `tun`、`iface`、`half: 0.0.0.0/1`、`half: 128.0.0.0/1`、每个 `host: <ip>`。
  写失败就 abort，不留下“没人知道该清什么”的隧道。
- stop 只删除记录中、且当前仍指向 MVP TUN（gateway `198.18.0.1` 或接口仍有 `198.18.0.1`）
  的 `0/1`、`128/1`；/32 只删记录中且仍在记录接口上的。TUN 退出时 macOS 已经自动删掉的
  两半会显式打印 `MVP route <net> already gone (TUN teardown)`，不是静默跳过。
  升级自 0.2.6 的会话没有记录时，
  仍按“可证明属于 MVP TUN”清理，但绝不碰外来路由。
- 发现外来 `128/1 -> en0` 时打印
  `WARN: 残留外来 128.0.0.0/1 -> en0 (gateway 10.26.0.1)，可能泄漏（不是 MVP 安装的，未删除；…）`
  并继续正常退出；只有自己那条 MVP 路由删不掉才 `exit 23`。这个 warning 会留在
  app 的 log tail 里，下一次连接也会被 fail-closed 拦住。

### 4) 系统代理 session 必须是连接前状态

- `connect()` 不再用 `disable(=先关再快照)`，也不复用启动时从磁盘读到的旧文件：
  先用 `SystemProxyControl.beginSession()` 在**任何代理变更之前**快照所有网络服务并写
  `system-proxy-backup.json`（新 session + 时间戳），然后才判断/关闭。
- 快照发现代理已开时不静默关闭：状态栏报
  「系统代理会绕过 TUN（Wi-Fi HTTPS 127.0.0.1:7890）；请先点「关闭系统代理」再连接」。机主点按钮后复用这份快照关闭；断开时恢复
  7890。连接前本来就全关时，备份就是全关，断开仍全关。
- 手工「关闭系统代理」只在本次运行已有快照时复用；启动时 adopt 的磁盘文件只用于
  「恢复系统代理」按钮，绝不作为 connect 的备份。
- `--proxy-session-flow-test`（17 项，stateful networksetup 桩）真跑两条流程：
  连接前全关 → 连接 → 断开 → 仍全关；连接前 7890 → 连接 → 断开 → 恢复 7890；
  另测旧文件会被 `beginSession` 覆盖，不会当作本轮备份。

### 本机验证（普通用户，未提权，未改真实路由/DNS/系统代理）

| 检查 | 方法 | 结果 |
| --- | --- | --- |
| start/stop 语法 | `sh -n` | 通过 |
| 0.2.7 桩测 | `python3 tests/route_cleanup_test.py` | **191 项全过**：新增外来 128/1 / 0/1 fail-closed `exit 17`、启动竞态不删外来路由、stop 只清 0/1 + 自有 /32 并报告外来 128/1；原有 auto-route full/half/off、`-ifscope`、DNS session、TUN 清理全保留 |
| `mihomo -t` 生成的 runtime.yaml | `--selftest` | PASS（77 行，`auto-route: true`） |
| Claude trace 解析/判定 | `--claude-trace-test` | **12 项全过**（SG 通过、Air 的 CN 形状判泄漏、`103.135.100.189` 判非 SG、缺字段/空响应为 unavailable） |
| 60 秒窗口决策 | `--connect-guard-test` | **8 项全过**（128/1 回 en0、0/1 回 en0、TUN 消失、CN trace 都判泄漏；无响应/出口未到继续等） |
| 代理 session 两条流程 | `--proxy-session-flow-test` | **17 项全过**（全关保持全关；7890 恢复 7890；旧文件不重用） |
| preflight 解析/旧服务 | `--preflight-test` | **14 项全过**（10 项 resolver/旧服务 + 4 项 netstat /1 归一化） |
| 失败文案解析 | `--failure-message-test` | 5 项全过 |
| 旧代理备份 | `--proxy-backup-test` | 16 项全过（无 session/过期/别的 session 不应用） |
| 免管理员核心链路 | `--core-path-check` | PASS，`exit ip: 198.51.100.218`，`claude trace: ok (ip=198.51.100.218 loc=SG)` |
| 直连对照（无 TUN） | `--claude-trace 198.51.100.218` | 本机直连返回 `loc=CN`、`ip=220.196.228.242`，被正确判为泄漏（rc=1）；说明 trace 判据确实区分「走 SG」和「直连」 |
| 签名 / bundle 路径 | `codesign --verify --deep --strict` / build grep | valid on disk；无 `/Users/<name>/`、无构建机 `$HOME` |
| 真实 root 起停 TUN / Air | — | **未在本机执行**（需密码且会改本机路由/DNS）；由机主在清理后的 Air 上验 |

交付物（不覆盖 0.2.6；0.2.6 的 zip 因本轮并行构建被重建过，主二进制 sha 未变，见其 REPORT 末尾备注）：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.7 (CFBundleVersion 9)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.7.zip
zip sha256         71b7df2d68a8f96ac40869906cf54b993a4b2ebf8b7c51b781fbcffca6a04d61
主二进制 sha256     199c13b8e6ee3e9232ac9228c481860452f6900bef43c313ba60e55037e1d9c5
```

### Air 复测入口（0.2.7）

机主现场先做（0.2.7 只检测、不代做）：`sudo launchctl bootout system/com.claudeguard.service`
（plist 保留），确认 `route -n get 128.1.1.1` 不再被显式 `128.0.0.0/1` 覆盖；
若 `netstat -rn -f inet` 仍有 `128.0/1` 或 `0/1` 行，按提示
`sudo route delete -net 128.0.0.0/1`（或 `0.0.0.0/1`），或者重启。FlClash 退出、系统代理关闭。

1. Taildrop 收到 `ClaudeGuardMVP-0.2.7.zip`（**不要再传 teamkey**），sha256 应为
   `71b7df2d…a04d61`，`CFBundleShortVersionString` 为 `0.2.7`。不覆盖 Air 上的 0.2.6 zip。
2. `$APP --env`：`explicit half routes:` 应为 none（或只有 MVP 自己的 utun）；
   `foreign half routes: none`；`legacy service: none`；`routes-owned: none`。
3. `$APP --selftest`、`$APP --core-path-check`；后者应打印
   `claude trace: ok (ip=198.51.100.218 loc=SG)`，退出码 0。
4. 点「连接」前如果系统代理开着，app 必须报
   「系统代理会绕过 TUN（…）；请先点「关闭系统代理」再连接」并且**不弹密码**；
   点「关闭系统代理」后重试。连接后 60 秒窗口内应显示
   「已连接（出口 198.51.100.218）」，`probeResult` 带 `Claude trace ip=… loc=SG`。
5. 连接后立刻（并在 60 秒窗口内反复）验证：

   ```sh
   route -n get 1.1.1.1   | grep interface:   # 新 utun
   route -n get 128.1.1.1 | grep interface:   # 新 utun（0.2.6 这里变成 en0）
   netstat -rn -f inet | grep -E '^(0/1|128\.0/1)'   # 两半都在，Netif 都是新 utun
   curl --noproxy '*' -sS https://claude.ai/cdn-cgi/trace | grep -E '^(ip|loc)='
   # 必须 ip=198.51.100.218, loc=SG（CN/HK 都算失败）
   ```

   `mihomo.log` 应有 `preflight lookups: …`、`auto-route took …`、
   `final lookup check: 1.1.1.1 + 128.1.1.1 -> utunN`、
   `owned routes recorded: 0.0.0.0/1 + 128.0.0.0/1 + host routes -> en0`。
6. 「断开」后：utun 消失、`route -n get 1.1.1.1`/`128.1.1.1` 回 en0（**没有**显式
   `128.0.0.0/1` 残留）、`dns-session`/`routes-owned`/`tun.name`/`runtime.yaml` 删除、
   系统代理回到连接前状态、`mihomo.log` 里没有外来 /1 残留。若看到
   `WARN: 残留外来 128.0.0.0/1 …`，把整行和 `netstat -rn -f inet | grep 128` 发回。

## 0.2.6（2026-12-14）：auto-route 交还 mihomo + 等查找生效再装 host route + preflight 不再误报 plist

### Air 上 0.2.5 的现场（机主 13:38–13:39）

- 13:38:13 mihomo 启动，TUN `utun13` up，sniffer loaded。
- 13:38:17 系统 DNS session 保存并设为 223.5.5.5 / 119.29.29.29；
  223.5.5.5 / 119.29.29.29 / 192.0.2.217 的 host route 都装了 `-ifscope en0`，
  日志有 `survived TUN takeover`。
- **`0.0.0.0/1` + `128.0.0.0/1` 从未装上**：13:39:06/14/26 的 `route -n get 1.1.1.1` 和
  `128.1.1.1` 都返回 en0；mihomo.log 在 host routes 之后既没有 0/1+128/1 成功行，也没有 ERROR 行。
- app 的 25 秒出口检查失败（116.237.168.77），自动断开；13:39:25 mihomo shutdown，
  DNS 恢复，utun13 消失。不是 watcher 抢跑（启动 20 秒后查找仍是 en0）。

### 根因

0.2.5 把 `tun.auto-route` 设为 false，让 `start-mihomo.sh` 自己装两半。Air 上这一段
既没生效也没报错，而 host routes（TUN 后加、带 `-ifscope`）和 DNS session 都正常，
说明问题集中在脚本的 0/1 + 128/1 安装路径（顺序/变量/静默失败/命令没执行）。
不再维护两套路由逻辑：mihomo 的 auto-route 在 0.2.3/0.2.4 上证明能装，交还给它，
脚本只负责“等查找真的选中 TUN”和“把 /32 钉在物理 NIC 上”。

### 1) 路由交还 mihomo，脚本等“查找生效”后再装 /32

- `runtime.yaml` 改回 `tun.auto-route: true`。
- 启动后轮询 `route -n get 1.1.1.1` / `128.1.1.1`（每 0.25 s，最多 10 s），两半都指向
  新 TUN 才算成功；**不看日志、不看 `netstat`**（0.2.2 的“表里有、查找不选”）。
- 成功后才装 /32 host route（0.2.5 已验证的 `-ifscope <物理接口>` + gateway-pin fallback），
  再逐个 `route -n get` 验收。顺序必须是 auto-route 之后，否则会被 auto-route 改道（0.2.4）。
- 10 秒后仍缺一半：`route add -net <net> -interface <tun>` 补；若报 “File exists” 先
  `route delete` 再 add；命令输出（stdout+stderr）写进 `mihomo.log` 和 app 的失败文案；
  仍不生效就 `exit 16`，照旧 kill mihomo、destroy 自己的 TUN、恢复 DNS。
- 删掉 0.2.5 的 `ensure_route` 和“脚本先装 0/1、auto-route false”路径，避免两套逻辑。

### 2) preflight 不再把“plist 还在”当成旧服务在跑

- start 脚本和 app 都改用 `launchctl print system/com.claudeguard.service` +
  `pgrep -f claude-guard-service`；`/Library/LaunchDaemons/com.claudeguard.service.plist`
  存在与否不再作为判据。
- `launchctl bootout` 后 plist 保留、服务未加载，不再警告；`--preflight-test` 新增
  “plist 存在但未加载 = 不警告”，以及“launchd 已加载 / 只有进程”仍警告。

### 3) 保留 0.2.5 已好的部分

系统 DNS session 保存/设置/恢复、start/stop/abort flush DNS、`-ifscope` + gateway-pin、
真实 ERROR 文案、TUN destroy/down fallback、25 秒诊断，均未改。

### 本机验证（普通用户，未提权，未动真实路由/系统代理/DNS）

| 检查 | 方法 | 结果 |
| --- | --- | --- |
| start/stop 语法 | `sh -n start-mihomo.sh stop-mihomo.sh` | 通过 |
| 0.2.6 桩测 | `python3 tests/route_cleanup_test.py` | **143 项全过**：auto-route full/half/off、10 s 等待、fallback add、静默失败 exit 16、命令输出 ERROR、booted-out plist 不警告，以及原有 `-ifscope` / DNS session / TUN 清理场景 |
| `mihomo -t` | 生成的 runtime.yaml | PASS（77 行，`auto-route: true`） |
| 配置/绑定/`mihomo -t` | `--selftest` | PASS：`tun auto-route: PASS (mihomo owns 0/1 + 128/1; script waits, then adds -ifscope host routes)`、`mihomo -t: PASS`、interface binding PASS |
| 免管理员核心链路 | `--core-path-check` | PASS，`exit ip: 198.51.100.218` |
| preflight 解析/旧服务 | `--preflight-test` | **10 项全过**（7 个 resolver + 3 个旧服务状态，含 plist-only 不警告） |
| 失败文案解析 | `--failure-message-test` | 5 项全过 |
| 签名 / bundle 无构建机路径 | `codesign --verify` / `build.sh` 内 grep | valid on disk；0 命中 |
| 真实 root 起停 TUN / Air | — | **未在本机执行**（需密码且会改本机路由/DNS）；按下面入口由机主在 Air 上验 |

交付物：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.6 (CFBundleVersion 8)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.6.zip    # 不覆盖 0.2.5
zip sha256         4e235078da2a800ab4f7c24388c188baff5ebc2ac09c97f26361724d16122f69
主二进制 sha256     87b2b454107233d769a6ff29395cde517d8d53ce6d80ae059526ad8bcda13e20
```

### Air 复测入口（0.2.6）

0. 停旧服务：`sudo launchctl bootout system/com.claudeguard.service`（**plist 保留**，测完用
   `sudo launchctl bootstrap system /Library/LaunchDaemons/com.claudeguard.service.plist` 恢复）。
   0.2.6 不应再因为 plist 还在而警告。
1. Taildrop 收到 `ClaudeGuardMVP-0.2.6.zip`（**不要再传 teamkey**），sha256 应为
   `4e235078…16122f69`，`CFBundleShortVersionString` 为 `0.2.6`。不覆盖 Air 上的 0.2.5 zip。
2. 系统 DNS 正常即可（0.2.5 的 `--dns-check` 已显示 Tailscale 只是 supplemental，不用关）。
3. `$APP --preflight-test` 应 10/10；`$APP --dns-check` 的 `legacy service:` 应为 none。
4. 点「连接」输密码。先验 `route -n get 1.1.1.1` / `128.1.1.1` 是新 utun；再验
   `route -n get 223.5.5.5` / `119.29.29.29` / `192.0.2.217` 是 en0，`dig ipinfo.io`、
   `curl --noproxy '*' -sS https://ipinfo.io/ip` 正常，出口 `198.51.100.218`。
   mihomo.log 应有 `auto-route took 0.0.0.0/1 + 128.0.0.0/1 -> utunN`，或
   `WARN: auto-route did not take both halves after 10s` 后跟 `fallback route installed`。
5. 「断开」后 DNS/route/TUN 恢复；把 mihomo.log 里上面那几行和 `last-connect-diagnostics.txt`
   （若失败）发回。

## 0.2.5（2026-12-14）：host route 绑接口 + 系统 DNS 按 session 接管 + 旧服务/Tailscale 预检

> 0.2.6 已撤回本节的路由方案：`tun.auto-route` 交还 mihomo，脚本只等查找生效后再装
> `-ifscope` /32；原因见上一节。这里保留 0.2.5 当时的设计与 Air 证据。

### Air 上 0.2.4 的现场（机主 13:11）

app 报「启动 mihomo 失败」，但 mihomo 其实已经起来，被启动脚本的 host-route 校验
`exit 16` 杀掉了。`pgrep -fl mihomo` 只剩旧 ClaudeGuard 服务（pid 549，也是 root，
`--mihomo-bin` 指向旧产品），MVP 自己的 mihomo 已不在。启动日志：

```
[start 13:11:02] physical default: en0 via 10.26.0.1
[start 13:11:02] host routes: 223.5.5.5 119.29.29.29 192.0.2.217 -> en0 via 10.26.0.1
Sniffer is loaded and working
[TUN] Tun adapter listening at: utun13([198.18.0.1/30]) ...
[start 13:11:05] TUN utun13 up, recorded in tun.name
[start 13:11:05] ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0
```

当时系统 DNS：`dig ipinfo.io` 默认走 `100.100.100.100#53`（Tailscale DNS），返回
`SERVFAIL` / `recursion requested but not available`；`curl` 报 `Could not resolve host`；
Tailscale 的上游 `192.168.24.132` / `10.18.6.254` 还是旧网段，当前 Wi-Fi 网关已是
`10.26.20.1`。脚本失败清理后 `route -n get 223.5.5.5` 全部 `not in table`。

### 根因

1. **host route 只写了下一跳，没绑接口**。`route add -host 223.5.5.5 10.26.0.1` 写的是
   “下一跳 10.26.0.1”；TUN 的 `0.0.0.0/1` 装上后，连网关 10.26.0.1 本身（0–127 段）都被
   0/1 送进 utun13，223.5.5.5 的 /32 也跟着变成 utun13。脚本检查到后 exit 16。
   而且 mihomo 的 `tun.auto-route: true` 会在 TUN 起来后重装 0/1 + 128/1，把 TUN 前装的
   /32 再改道一次。
2. **系统 DNS 仍走 Tailscale**。0.2.4 只给 mihomo 自己的 DNS 上游加 host route，没有改
   系统 resolver；app/浏览器/curl 仍然用 100.100.100.100，Tailscale 上游旧网段不可达
   → SERVFAIL。TUN 的 dns-hijack 看不到 100.64/10 的查询。
3. **环境干扰**。旧 `com.claudeguard.service`（pid 549/624）还在跑，也可能管路由/DNS。

### 1) `tun.auto-route` 关掉，host route 用 `-ifscope` 绑物理接口

- 生成的 `runtime.yaml` 改为 `tun.auto-route: false`：0/1、128/1 和 /32 都由
  `start-mihomo.sh` 在 TUN 起来之后统一装，避免 mihomo 二次改写。
- 顺序：TUN 起来 → 先装每个 DNS/代理目标的 /32 → 再装 `0.0.0.0/1`、`128.0.0.0/1`
  （`-interface <tun>`）→ 用 `route -n get` 逐个验收。
- /32 的首选写法是
  `route change -host <ip> <网关> -ifscope <物理接口>`（失败再 add）。若系统不接受
  `-ifscope`，或装了以后查找仍不选 en0，fallback 为：先把网关自己钉成 en0 的 interface
  route，再 `route add -host <ip> <网关>`。两条路径都以 `route -n get` 的结果为准。
- 验收失败时的错误会写清具体目标、实际接口和期望接口，例如
  `ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0 via 10.26.20.1`；
  失败路径照旧 kill mihomo、destroy 自己的 utun、恢复 DNS。

### 2) 系统 DNS 改成 session 级设置/恢复

- start 用 `route -n get default` 的接口 + `networksetup -listnetworkserviceorder` 找到承载
  默认路由的网络服务（Air 是 Wi-Fi/en0），先把该服务当前 DNS 写进
  `$RUNTIME_DIR/dns-session`（600，含 service/created/iface/dns 或 `empty: 1`），
  再 `networksetup -setdnsservers <service> 223.5.5.5 119.29.29.29`，
  `dscacheutil -flushcache` + `killall -HUP mDNSResponder`。
- stop（含 25 秒失败后的自动 stop）、start 失败（`abort_start`）只恢复**本轮**这个文件，
  恢复后删除；没有文件就什么都不做。**旧文件不自动应用**：超过 12 小时、没有 service、
  时间戳坏的 session 改名 `dns-session.stale` 并记 WARN。start 发现上一轮遗留的
  `dns-session` 也只改名、不应用，然后按当前 DNS 重新保存。
- start / stop / start-abort 都 flush DNS 缓存，避免“路由已回 en0，但 curl 还解析不了”。

### 3) Tailscale DNS 与旧服务：只预检、只提示，不自动改

- **Tailscale DNS**：`scutil --dns` 里若 `100.100.100.100` 是默认 resolver（不是
  Supplemental/Scoped、也没有 domain），TUN 的 dns-hijack 看不到它，解析会绕过隧道。
  0.2.5 不改 Tailscale，只在 `mihomo.log`/界面提示：
  「检测到 Tailscale DNS，会绕过 TUN；请临时关闭 Tailscale DNS 或把 Wi-Fi DNS 设为
  223.5.5.5」，并可用 `--dns-check` 自检。Air 测试时由机主手动关 Tailscale DNS。
- **旧 ClaudeGuard 服务**：`pgrep -f claude-guard-service` 或
  `launchctl list | grep com.claudeguard` 命中时，start 日志和 app 界面提示
  「旧 ClaudeGuard 服务在跑，可能与 TUN/路由冲突；请在干净环境或先停旧服务」。
  不自动杀、不 bootout；它是 root 服务，停不停由机主决定。

### 4) 失败文案与 25 秒诊断

- start 失败不再统一显示「启动 mihomo 失败」：app 从 osascript 的
  `execution error: …` 里取脚本自己的 `ERROR:` 行（如上面的 host-route 具体 IP/接口），
  再附「mihomo 未运行/已停止，无需清理」或「仍在运行，请点断开清理」。
- 25 秒出口检查失败仍保留 route/DNS/log 诊断，并新增：默认 resolver、Tailscale override、
  网络服务的 DNS、旧服务检测、`dns-session` 是否存在。

### 本机验证（普通用户，未提权，未动真实路由/系统代理/DNS）

| 检查 | 方法 | 结果 |
| --- | --- | --- |
| start/stop 语法 | `sh -n start-mihomo.sh stop-mihomo.sh` | 通过 |
| 0.2.5 桩测（-ifscope / DNS session / 预检） | `python3 tests/route_cleanup_test.py` | **111 项全过**（见下） |
| 失败文案解析 | `--failure-message-test` | **5 项全过**：osascript 前缀/退出码、多行取 ERROR、无 ERROR 前缀、空输出 |
| Tailscale resolver 解析 | `--preflight-test` | **7 项全过**：Air 默认 TS 形状 → override；supplemental/scoped/domain 形状 → 不 override |
| 配置/绑定/`mihomo -t` | `--selftest` | PASS，新增 `tun auto-route: PASS (script owns 0/1 + 128/1 + /32 host routes)` |
| 免管理员核心链路 | `--core-path-check` | PASS，`exit ip: 198.51.100.218` |
| 真实 DNS 自检（本机） | `--dns-check` | `Wi-Fi` 服务/en0 可映射；默认 resolver 223.5.5.5/223.6.6.6；`resolve ipinfo.io: 34.117.59.81`；本机 Tailscale 只是 supplemental，故 `override: NO`；旧服务 pid 624 被提示 |
| 签名 | `codesign --verify --deep --strict --verbose=2` | valid on disk / satisfies its Designated Requirement |
| bundle 无构建机路径 | `grep -R -a '/Users/<name>/' ClaudeGuardMVP.app` | 0 命中 |
| 真实 root 起停 TUN / Air 的 DNS | — | **未在本机执行**（需密码且会改本机路由/DNS）；按下面入口由机主在 Air 上验 |

桩测覆盖（111 项）：

- host route 在 0/1 之前装；`route` 调用里带 `-ifscope en0`；`-ifscope` 被拒绝、
  或被接受但查找不选它时，自动 gateway-pin fallback 仍让 `route -n get` 回 en0。
- `tun.auto-route` 关掉后 0/1 + 128/1 由脚本装；失败清理 TUN / tun.name / pid。
- DNS session：start 保存原 DNS（含 `Empty`）、设 223.5.5.5+119.29.29.29、stop 恢复并删除；
  abort 也恢复；过期文件不应用、遗留文件 start 不应用；flush 在 start/stop/abort 都有。
- 预检：Tailscale 默认 resolver 会警告但不阻断、supplemental 不误报；旧进程/launchd 标签
  会警告、不 kill、start 仍成功。
- Tailscale utun10、外来 0/1、destroy 报 SIOCIFDESTROY 时仍 rc=0。

交付物：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.5 (CFBundleVersion 7)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.5.zip    # 不覆盖 0.2.4
zip sha256         a9b7b60d2a6654436a993137b9ed35bae908d8f76cefae2600ef1548712f6de9
主二进制 sha256    82d03880e60c922845e1bc9b7ab1eb6d95ab1fcba5ddb50ea33d37c50530b252
```

### Air 复测入口（0.2.5）

0. Taildrop 收到 `ClaudeGuardMVP-0.2.5.zip`（**不要再传 teamkey**），sha256 应为
   `a9b7b60…712f6de9`（以本机重算为准），`CFBundleShortVersionString` 为 `0.2.5`。
   不覆盖/删除 Air 上的 0.2.4 zip。
1. 先停旧 `com.claudeguard.service`（Air 上是 pid 549）或在干净环境测；它可能也在管路由/DNS。
   0.2.5 只提示，不自动停。
2. Tailscale DNS 会绕过 TUN：测试时临时关闭 Tailscale DNS，或把 Wi-Fi DNS 设为
   223.5.5.5/119.29.29.29。0.2.5 只提示，不硬改 Tailscale。
3. 先 flush 系统 DNS，再跑 `--dns-check`：`dig ipinfo.io` 与
   `curl --noproxy '*' -sS https://ipinfo.io/ip` 都要正常（不报 Could not resolve host），
   且 `--dns-check` 退出码 0。`--env` 里不应出现 `Tailscale DNS override: YES`。
4. `APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`，跑 `$APP --selftest`
   （`tun auto-route: PASS`）和 `$APP --core-path-check`（应 PASS，出口 `198.51.100.218`）。
5. 点「连接」输密码。成功判据：
   - `route -n get 223.5.5.5` / `119.29.29.29` / `192.0.2.217` 的 `interface:` 仍是 `en0`
     （若出现 IFSCOPE 也行，只要查找结果是 en0）；
   - `route -n get 1.1.1.1` / `128.1.1.1` 是新 utun；
   - `dig ipinfo.io`、`curl --noproxy '*' -sS https://ipinfo.io/ip` 正常；
   - 出口 `198.51.100.218`；窗口状态「已连接」。
6. 「断开」：utun 消失/已 down、两条 /1 消失、`dig ipinfo.io` 仍正常、
   `networksetup -getdnsservers Wi-Fi` 回到连接前的值、`dns-session` 被删除。
   Air 若在连接前把 Wi-Fi DNS 改成 223.5.5.5，恢复后应还是 223.5.5.5。
7. 失败时把窗口 log tail / `last-connect-diagnostics.txt` 发回；如果错误是
   `DNS/proxy host route ... uses utunN`，说明两条 host-route 路径都没保住，
   请连同 `route -n get 223.5.5.5`、`netstat -rn -f inet | grep -E '^(0/1|128|223|119|140)'` 一起发。

## 0.2.4（2026-12-14）：DNS/代理不再被 TUN 回环，系统代理按 session 恢复，TUN 一定清理

### Air 上 0.2.3 的现场（机主 11:36–11:42）

0.2.3 修好的一半是真的：mihomo root pid 41564，`route -n get 1.1.1.1` 和
`route -n get 128.1.1.1` 都是 utun11，默认路由也是 utun11，日志
`Sniffer is loaded and working`、`sniffer_closed=0`。但**所有域名都解析不了**
（`curl` 报 `Could not resolve host`，`dig ipinfo.io` 为空），mihomo.log 里是：

```
Auto detect interface for 223.5.5.5 get same name with tun
Auto detect interface for 223.5.5.5 failed, return '<invalid>' to avoid lookback
dns resolve failed: all DNS requests failed, first error: dial udp ... interface not found
```

根因：TUN 成了默认路由后，mihomo 给 DNS 上游 `223.5.5.5`/`119.29.29.29` 自动探测出口接口，
探测到 TUN，为了防回环返回 `<invalid>`，于是 DNS 根本出不了网；域名规则、PROXY 都没机会匹配，
app 自检失败回到未连接。同一轮还有两个尾巴：stop/失败时应用了 **12-13 的旧
`system-proxy-backup.json`**，把系统代理 HTTP/HTTPS/SOCKS `127.0.0.1:7890` 打开了；
mihomo 退出后 **utun11 残留**，stop 没有删。

### 1) 先给 DNS 上游和代理服务器装 /32 host route

`start-mihomo.sh` 在装 `0.0.0.0/1`、`128.0.0.0/1` **之前**：

- 从 `route -n get default` **运行时**读物理接口和网关（Air 的网关从 `10.26.0.1` 变成
  `10.26.20.1`，不能写死）；默认路由在 `utun*`/`lo*`/`gif*`/`stf*` 上就 `exit 16`；
- 从 `runtime.yaml` 的 `nameserver` / `default-nameserver` / `proxy-server-nameserver`
  解析 DNS 上游，至少覆盖 `223.5.5.5`、`119.29.29.29`；
- 从 `proxies[].server` 解析代理服务器（当前是 DMIT IP）；如果写的是域名，在 TUN 起来前用
  系统 DNS 解析，解析不到就 `exit 16`；
- 对每个目标先 `route change -host <ip> <网关>`，失败再 `route add -host`；用
  `route -n get <ip>` 验收接口，不是物理接口就 `exit 16`；
- 装完 0/1、128/1 后**再验收一遍**：`223.5.5.5`、代理 IP 的 `interface:` 必须还是物理接口。

只加/改这些目标的 /32；en0 的其它路由、Tailscale `100.64/10` 一律不碰。

### 2) DNS 和 VLESS 出站显式绑定物理接口

mihomo v1.19.34 实测支持这些键（`mihomo -t` PASS；不支持就不加，只靠第 1 条的 host route）：

```yaml
dns:
  interface-name: "en0"
  auto-detect-interface: false
...
proxies:
  - name: PROXY
    ...
    interface-name: "en0"
```

app 在连接前（TUN 还没起来时）用 `route -n get default` 读物理接口，校验是
`en0`/`en1`/`anpi0` 这类名字且不是 `utun`，再写进配置；读不到就报错、不弹密码。
`tun.auto-detect-interface` 保持 `true` 不变，只让 DNS/出站不再被识别成 TUN。

### 3) 系统代理备份改成「本轮 session 快照」

- `system-proxy-backup.json` 新增 `session`（UUID）和 `createdAt`（ISO8601），每个服务保存原始
  HTTP/HTTPS/SOCKS/PAC/自动发现状态。
- 每次连接开始时都确保有本轮快照：手点过「关闭系统代理」就复用那份**关之前**的状态；
  没有就当场写一份（哪怕当前全关也写，不跳过）。
- stop/连接失败只恢复**本轮 session** 的快照，恢复后删除文件；文件没有 session、
  时间戳解析不了、超过 12 小时、或 session 不匹配，一律拒绝应用。
- app 启动时发现 0.2.3 或更早的无 session 备份，改名 `system-proxy-backup.json.stale`
  并忽略；「恢复系统代理」只在有可用 session 备份时显示。
- 12-13 那份 `127.0.0.1:7890` 的备份再也不会被应用回来。

### 4) TUN 接口清理（含 Air 的 SIOCIFDESTROY）

- start 找到 TUN 后写 `$RUNTIME_DIR/tun.name`（644，owner = 控制台用户）。
- start 的失败路径（exit 16 / mihomo 启动即退出）：先 kill mihomo，再 destroy 自己创建的
  `198.18.0.1` TUN，删 `tun.name`/`mihomo.pid`。
- stop 杀掉 mihomo 后，按 `tun.name`（没有就找仍带 `198.18.0.1` 的 utun）执行
  `ifconfig <tun> down` + `destroy`，再删 `tun.name`；只碰 utun 且地址必须是 198.18.0.1，
  Tailscale（100.x）绝不动。
- Air 实测 `ifconfig utun11 destroy` 会报 `SIOCIFDESTROY: Invalid argument`，down+destroy
  一样。**stop 不因此失败**：记一条 WARN、继续清路由，退出 0；接口已 down，不影响上网，
  重启回收。
- app 25 秒超时/自检失败会直接调用 stop（多一次管理员密码），不再留下无路由的 utun；
  「断开」在只剩残留 TUN、没有 mihomo 进程时也会走 root stop 去 down/destroy。

### 连接失败后没网，怎么恢复（按顺序）

1. 打开 app 点「断开」，输管理员密码。
2. 还不行，在 Terminal 直接跑
   `~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/Resources/stop-mihomo.sh`
   （会要一次密码；固定路径、无参数）。
3. 再不行，关掉 Wi-Fi，等 5 秒再打开。
4. 检查 `scutil --proxy`：如果 HTTP/HTTPS/SOCKS 还是 `127.0.0.1:7890` 且 FlClash 没开，
   就在 app 里点「关闭系统代理」，或者把 FlClash 打开。
5. 最后才重启。

stop 的 `ifconfig destroy` 可能报 `SIOCIFDESTROY`（Air 实测），脚本会 fallback 到 `down`，
删不掉不影响上网，等重启回收。**不要手改 0/1、128/1 路由，也不要删 Tailscale 路由。**

### 本机验证（普通用户，未提权，未动真实路由/系统代理）

| 检查 | 方法 | 结果 |
| --- | --- | --- |
| start/stop 语法 | `sh -n start-mihomo.sh stop-mihomo.sh` | 通过 |
| host route 顺序/解析/失败分支（桩） | `python3 tests/route_cleanup_test.py` | **53 项全过**：host route 在 0/1 之前；DNS+代理 IP 都走 en0；域名代理解析；无物理默认/解析失败/查找丢失/TUN 未出均 exit 16 并清 TUN；stop 在 destroy 失败（SIOCIFDESTROY）时 rc=0 + down；启动前已存在的 198.18.0.1 utun 不销毁；Tailscale utun10 与外来 128/1 不动 |
| 旧备份不应用（单元） | `--proxy-backup-test` | **16 项全过**：无 session/过期/session 不匹配都拒绝且 0 次 networksetup 调用；当前 session 应用后删文件；全关也写快照；遗留文件改名 `.stale` |
| 启动时不应用 12-13 旧备份（真路径） | 造一份无 session 的 `system-proxy-backup.json` → `--snapshot-ui` | 原文件被改名为 `.stale`，`scutil --proxy` 前后不变 |
| 配置/绑定/`mihomo -t` | `--selftest` | teamkey OK；72 行；`mihomo -t: PASS`；`sniffer: PASS`；`dns/proxy interface binding: PASS (en0)` |
| 接口绑定真的能出网（user 模式 mixed，无 TUN） | 给 mixed 配置加 `dns.interface-name: en0` + `auto-detect-interface: false` + proxy `interface-name: en0`，`curl -x 127.0.0.1:17911 https://ipinfo.io/ip` | `198.51.100.218`，mihomo.log 无 interface/DNS 报错 |
| 免管理员核心链路 | `--core-path-check` | PASS，`exit ip: 198.51.100.218` |
| 签名 | `codesign --verify --deep --strict --verbose=2` | valid on disk / satisfies its Designated Requirement |
| bundle 无构建机路径 | `grep -R -a '/Users/<name>/' ClaudeGuardMVP.app` | 0 命中 |
| 真实 root 起停 TUN / Air 的 DNS | — | **未在本机执行**（需密码且会改本机路由）；由机主在 Air 上验 |

交付物：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.4 (CFBundleVersion 6)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.4.zip    # 不覆盖 0.2.3
zip sha256  e239317afc4217efa22bf7a6410aefe96d5e5e86426a8f4c8b1ea496ed9ae6ca
主二进制 sha256 a7b88899961bce6ea2bc210587468a96fc9a1ab2c3d26783f240bb0d25e96b17
```

### Air 复测入口（0.2.4）

0. 0.2.3 的旧代理备份/utun 由 Air 机主（秘书局）先清：系统代理应全关，
   旧备份已改名 `.stale`，app 已退出。
1. Taildrop 收到 `ClaudeGuardMVP-0.2.4.zip`（**不要再传 teamkey**）；sha256 为上面的
   `e239317a…9ae6ca`，`CFBundleShortVersionString` 应为 `0.2.4`。同名旧文件可能还在，
   以 sha256 为准。
2. `APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`，先跑
   `$APP --selftest`（看 `dns/proxy interface binding: PASS`）和
   `$APP --core-path-check`（应 PASS，出口 `198.51.100.218`）。
3. 点「连接」输密码。成功后立刻验证 DNS 回来了，而不是只看绿灯：
   `dig ipinfo.io` 有应答（198.18.x.x 或真实 IP 都行）、`curl -s https://ipinfo.io/ip`
   无 `Could not resolve host`；再看 `route -n get 223.5.5.5` 和 `route -n get 192.0.2.217`
   的 `interface:` 必须是 en0（**不是 utun**）；`route -n get 1.1.1.1` / `128.1.1.1` 必须是新 utun。
   `mihomo.log` 里应有
   `physical default: en0 via <网关>`、`host routes: … -> en0`、
   `host routes survived TUN takeover: … -> en0`、`routes: 0.0.0.0/1 + 128.0.0.0/1 -> utunN`，
   且**不应**再有 `Auto detect interface ... get same name with tun` 或
   `dns resolve failed`。
4. 验收系统代理：连接前如果全关，断开后仍应全关；如果先点过「关闭系统代理」再连接，
   断开后应恢复成点按钮之前的状态，且 `system-proxy-backup.json` 已删除。
5. 点「断开」：`route -n get 1.1.1.1` 回 en0、`runtime.yaml`/`mihomo.pid`/`tun.name` 删除。
   若日志出现 `WARN: TUN utunN survived destroy (SIOCIFDESTROY)`，utun 可能还在但已 down，
   不影响上网，重启回收；「断开」仍应显示成功。
6. 任何一步不对，先按上面「连接失败后没网，怎么恢复」的顺序处理，再把
   `last-connect-diagnostics.txt`（现在包含 223.5.5.5/代理 IP 的实际路由）发回来。

## 0.2.3（2026-12-14）：TUN 路由真的接管 + sniffer 补域名 + 错误态可断开

### Air 上 0.2.2 的现场（机主 11:23 复测）

mihomo 确实起来了（root pid 36442、utun11 `198.18.0.1/30`），25 秒后 app 仍报「未确认出口 IP」：

| 观察 | 值 |
| --- | --- |
| `netstat -rn -f inet` | 只有 `128.0.0.0/1 -> 198.18.0.1 utun11`，**没有** `0.0.0.0/1` |
| `route -n get 1.1.1.1` / `128.1.1.1` | 都回 `en0`（默认网关 `10.26.0.1`） |
| mihomo 日志 | `Tun adapter listening … auto route: true`，没有 route add/error 行 |
| sniffer | 配置里没有该段，日志 `Sniffer is closed` |
| 系统 DNS | 仍是 Tailscale `100.100.100.100` 等，`dig ipinfo.io` 拿到真实 IP（不是 fake-ip） |
| 规则命中 | 每条连接都是 `match Match using DIRECT`，出口 `116.237.168.77`（本地） |

也就是说：mihomo 的 auto-route 只把一条带 scope 的网关路由写进表里，**查找从来不选它**，
`0.0.0.0/1` 干脆没装，流量根本没进 TUN；同时 DNS 被 Tailscale 接管，fake-ip 没生效，
域名规则没有域名可匹配，于是全部 DIRECT。不是 nohup/密码问题，也不是链路问题。

### 1) 启动脚本自己装路由，并用查找结果验收

`start-mihomo.sh` 在 mihomo 启动成功（`sleep 3` + `kill -0`）之后：

- 从 `ifconfig -a` 里按 `inet 198.18.0.1` 找 TUN（最多等 5 秒），找不到就 `exit 16`；
- 对 `0.0.0.0/1`、`128.0.0.0/1` 先 `route change -net … -interface <tun>`，失败再 `route add`；
- `route change` 会保留旧路由的 scope 标志（0.2.2 那条 128/1 就是这种），所以必须再用
  `route -n get` 验收：查找没选中 TUN 就 `route delete -net` + `route add` 重装，再验收；
- 仍不对就 `exit 16`，并按原有失败路径 `TERM`/`KILL` 掉刚起的 mihomo、删 pid、把日志尾部
  打到 stderr 返回给 app —— **宁可连不上，也不留半接管**。

`stop-mihomo.sh`：mihomo 停掉后 utun 消失，接口路由随之删除；脚本最多等 3 秒，只在路由仍
**可证明属于 MVP TUN**（接口还活着且拥有 `198.18.0.1`，或网关是 `198.18.0.1`）时才 `route delete`。
en0 默认路由、Tailscale 的 `100.64/10`、别的 VPN 的 utun 路由一律不碰；万一 0/1 是从别的 VPN
“接管”来的，我们也不去恢复它（对方重连时会自己装），这一点写进「已知限制」。

### 2) 生成配置里加 sniffer（域名从 TLS SNI 恢复）

保持 fake-ip/dns 配置不变、**不改系统 DNS、不动 Tailscale**，只加：

```yaml
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    TLS:
      ports: [443]
    HTTP:
      ports: [80]
```

这样即使系统 DNS 走 Tailscale 拿到真实 IP，连接进入 TUN 后也能按 SNI/Host 命中 Claude/
`ipinfo.io`/`iplocation.net` 的域名规则；`override-destination: true` 让 PROXY 出站用恢复出的域名
（服务端白名单是按域名放行的）。本机实测 mihomo v1.19.34：`-t` PASS，启动日志
`Sniffer is loaded and working`，不再出现 `Sniffer is closed`。

### 3) 「断开」在错误态不再被禁用

根因：mihomo 以 root 运行，普通用户 `kill(pid, 0)` 得到的是 `EPERM`（进程在，但没有信号权限），
而 0.2.2 的 `ourProcessRunning()` 只认 `kill(pid,0) == 0`，于是「25 秒未确认出口」时被当成
「未连接」，按钮被 `.disabled` —— 机主无法清理。0.2.3：

- `EPERM` 算「活着」；另外用 `ps -axo pid=,command=` 扫命令行里含我们 `runtime.yaml` 的进程，
  pid 文件丢了也能发现（Air 上 pid 文件是 root 写的，不该假定一定读得到）；
- 「断开」只在「连接中」禁用；点它时如果确实没有进程，就只清残留文件、**不弹管理员密码**；
- 真在运行时照旧 `osascript … stop-mihomo.sh`，失败时把脚本输出 + 路由诊断一起显示。

### 4) 超时诊断

25 秒超时会把 `route -n get 1.1.1.1` / `128.1.1.1` 的接口与网关、默认路由接口、
`scutil --dns` 的解析器摘要、`mihomo.log` 尾部写进 `last-connect-diagnostics.txt`（600），
同时显示在窗口里；命令行 `--diagnostics` / `--env` 也能随时打印同一份信息。

### 本机验证（普通用户，未提权，未动真实路由）

| 检查 | 命令 / 方法 | 结果 |
| --- | --- | --- |
| 两个 helper 语法 | `sh -n start-mihomo.sh stop-mihomo.sh` | 通过 |
| 路由逻辑（不动真路由） | 假 `ifconfig`/`route` 桩：0/1 缺失、128/1 是「在表里但查找不选」的 scoped 路由 | 22 项全过：装完两条都选中 utun；scoped 路由走 delete+add 兜底；无 TUN、装不上路由均退出 16 且 mihomo 被清掉 |
| 停止逻辑（桩） | 128/1 指向别的 VPN（utun9 / 网关 `100.64.0.7`） | 退出 0，未删该路由 |
| 真实解析 | 本机（Tailscale utun7，无 198.18.0.1）跑同一段 `tun_iface`/`route_iface` | TUN 判空、`1.1.1.1`/`128.1.1.1` 都是 en0（无误报） |
| 真实 `stop-mihomo.sh`（无 TUN、无 mihomo） | 直接运行 | `stopped (console user zhengjiaye), no MVP route left`，退出 0 |
| 签名 | `codesign --verify --deep --strict --verbose=2` | valid on disk / satisfies its Designated Requirement |
| 验签 + 配置 + `mihomo -t` | `--selftest` | teamkey OK，69 行配置，`mihomo -t: PASS`，`sniffer: PASS` |
| sniffer 真的生效 | user 模式 mixed + 同一段 sniffer 起 mihomo，走 `ipinfo.io` | 日志 `Sniffer is loaded and working`、无 `Sniffer is closed`，出口 `198.51.100.218` |
| 免管理员核心链路 | `--core-path-check` | PASS，`exit ip: 198.51.100.218`（启动到断言 < 5 s） |
| bundle 无构建机路径 | `grep -R -a '/Users/<name>/' ClaudeGuardMVP.app` | 0 命中（构建脚本内断言也执行了） |
| 错误态「断开」可点 | 无 pid 文件、用假进程命令行含 `runtime.yaml` 触发 `--snapshot-ui` | 窗口红字「检测到 mihomo 仍在运行，请点「断开」清理」，「断开」正常可点（`--env` 也扫到该 pid） |

**未在本机验证**：以 root 真实起停 TUN、真实路由接管后的上网、sniffer 在真实 TUN 下的域名命中 ——
都要管理员密码且会改本机路由，按约束不提权；由机主在 Air 上验。

交付物（本机当前）：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.3 (CFBundleVersion 5)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.3.zip
sha256 a7cd997f3a2830fbe40b3933b26f860d4745fb02cf1cb6bc2f7b1e5342b3b6aa
主二进制 sha256 c81d14eb9082eb98dc1fc20d9052c997839720b342ec0e2b99a7017172bd1c8f
```

### Air 复测入口（0.2.3）

0. Air 上 0.2.2 留下的 mihomo/TUN 由机主自己清理（我们不动 Air）：
   解压 0.2.3 后先跑一次 `ClaudeGuardMVP.app/Contents/Resources/stop-mihomo.sh`（会要一次密码），
   确认 `pgrep -f ClaudeGuardMVP/runtime.yaml` 无输出、`route -n get 1.1.1.1` 回到 en0。
1. Taildrop 收到 `ClaudeGuardMVP-0.2.3.zip`（**不要再传 teamkey**，Air 上已有）；
   sha256 应为上面的 `a7cd997f…b3b6aa`，`CFBundleShortVersionString` 应为 `0.2.3`。
2. `APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`；先跑 `$APP --selftest`（应看到
   `sniffer: PASS`）和 `$APP --core-path-check`（应 PASS 且出口 `198.51.100.218`）。
3. 点「连接」输密码。成功应看到「已连接（出口 198.51.100.218）」；此时终端里应能验证：
   `netstat -rn -f inet | grep -E '^0/1|^128'` 两条都在，且
   `route -n get 1.1.1.1`、`route -n get 128.1.1.1` 的 `interface:` 都是新 utun；
   `~/Library/Application Support/ClaudeGuardMVP/mihomo.log` 里应有
   `routes: 0.0.0.0/1 + 128.0.0.0/1 -> utunN (route -n get verified)`，且没有 `Sniffer is closed`。
4. 若失败：窗口应显示具体原因（`ERROR: route lookup for …` / `MVP TUN interface … not found` /
   出口不符），并把 `last-connect-diagnostics.txt` 发回来；「断开」此时**应当可点**。
5. 点「断开」：应看到 `未连接`、`stopped (console user …), no MVP route left`，
   `route -n get 1.1.1.1` 回到 en0、utun 消失、`runtime.yaml` 删除。

## 0.2.2（2026-12-14）：osascript 无 tty 下的启动失败修复

0.2.1 修好了跨用户路径，但 Air（用户 `zhengjy`）点「连接」、输完管理员密码后仍然起不来：
`mihomo.log` 只有一行

```
nohup: can't detach from console: Inappropriate ioctl for device
```

提权命令确实执行了（管理员密码没问题），是 `nohup` 自己在 exec 之前就退出。

根因（对 `/usr/bin/nohup` 反汇编确认，`shell_cmds-329`）：它在 `execvp` 之前**无条件**调用
`vproc_detach_from_console()`，失败就走 `err(127, "can't detach from console")`——
目标程序根本没被执行。`do shell script … with administrator privileges` 的 shell 有 console
关联但没有可 ioctl 的 tty，detach 返回 ENOTTY，就是 Air 日志那行；随后脚本 `kill -0` 失败，
按 0.2.1 的逻辑报 `ERROR: mihomo exited during startup` 并清掉 `runtime.yaml`。

修法（只动 `mvp/app/Resources/start-mihomo.sh` 的启动那一行）：

```sh
"$MIHOMO" -d "$ENGINE" -f "$CFG" </dev/null >>"$LOG" 2>&1 &
NEWPID=$!
```

- 不经过 `nohup`。非交互 shell 退出不会给后台子进程发 SIGHUP，子进程由 launchd 收养（实测 PPID=1）。
- `</dev/null` 让子进程在无 tty 时也不碰 console；stdout/stderr 直接落 `mihomo.log`，
  `do shell script` 不会等管道 EOF。
- 构建机 `command -v setsid` 无输出（macOS 不自带 `/usr/bin/setsid`），故不走 setsid；
  brew 的 setsid **不用**——那样 `$!` 是 wrapper 的 pid，`mihomo.pid` 和 `kill -0` 校验会错位。
- `sleep 3` + `kill -0`、PID 文件、`mihomo.log` 的 owner/权限、`stop-mihomo.sh` 全部不变。

本机验证（普通用户、mixed 配置、无 TUN、无 root、不改系统代理；运行时目录测试前备份、测试后恢复）：

| 检查 | 结果 |
| --- | --- |
| 旧写法失败复现 | 用 shim 让 `nohup` 按 Air 的方式失败后跑 0.2.1 脚本：`ERROR: mihomo exited during startup` + `nohup: can't detach from console: …(20)`，日志只有那一行、无进程 |
| 真实 `nohup`（本机非提权 osascript） | **不复现**：`nohup /bin/sleep 5 &` 与 0.2.1 脚本都正常——本会话没有 console 关联，`vproc_detach_from_console` 成功；Air 的失败只出现在提权路径 |
| 新写法，无 tty 启动 | `osascript -e 'do shell script "…/start-mihomo.sh"'` → `started pid 72549`，脚本返回后 mihomo 仍在跑（PPID=1），日志 700 字节，`127.0.0.1:17896` LISTEN |
| 幂等 | 同样的 osascript 再跑一次 → `already running pid 72549` |
| 新写法，无 tty 停止 | `stop-mihomo.sh` → `stopped (console user zhengjiaye)`；`runtime.yaml`/`engine/`/`mihomo.pid` 删除、无监听、无残留进程 |
| `sh -n` | 两个脚本语法通过 |

本机没有以 root 真实起停 TUN（按约束不提权），Air 上的 `连接/断开` 仍需机主验。

交付物（本机当前）：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.2 (CFBundleVersion 4)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.2.zip
sha256 43d966d7ea31a0ac3545ecf26958918a1e1e389523d6467e4d6d2a1c18f1b131
主二进制 sha256 2f704d2425e7c5787ac345dafbc8c025a0b0f2cff6863043bddab516723323ac
```

### Air 复测入口（0.2.2）

1. Taildrop 收到 `ClaudeGuardMVP-0.2.2.zip`（**不要再传 teamkey**，Air 上已有）；
   `sha256` 应为上面的 `43d966d7…18f1b131`，`CFBundleShortVersionString` 应为 `0.2.2`。
2. `APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`；先跑 `$APP --selftest`、
   `$APP --core-path-check`，都应 PASS 且出口 `198.51.100.218`。
3. 点「连接」输密码：**不应再出现 `nohup: can't detach from console`**；成功则
   「已连接（出口 198.51.100.218）」，失败则窗口里应能看到 `mihomo.log` 尾部。
4. 点「断开」，确认 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml` 消失、无残留 mihomo。

## 0.2.1（2026-12-14）：跨用户路径修复

0.2.0 的 app 只在构建它的那个用户下能用（见「跨用户路径规则」）：M1 上构建的 bundle
把 `/Users/<builder>/…` 写死在两个 root helper 里，Air（用户 `zhengjy`）点「连接」就报
`错误：启动 mihomo 失败 / 0:126: execution error: ERROR: runtime.yaml missing (12)`。
0.2.1 把 `RUNTIME_DIR` 改成运行时从控制台用户推导，并在 `build.sh` 里对 bundle 做路径断言。

交付物（0.2.1，历史记录；本机当前版本见上面的 0.2.2 一节）：

```
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app          # 0.2.1 (CFBundleVersion 3)
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.1.zip
sha256 2ed86f623b635ae920fdc40c17d6cb7f30c9da7a3f3ae3a8c148f2bc6e462e63
主二进制 sha256 e8e89c6bfe60f4b526c0abc26f5905bc8fd3b23bdd666675c562d4d7ef5085a2
```

本机验证（macOS 26.5.1 arm64，普通用户，未提权）：

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| 签名 | `codesign --verify --deep --strict --verbose=2` | valid on disk / satisfies Designated Requirement |
| 验签+解密+TUN 配置+`mihomo -t` | `--selftest <机主 teamkey>` | teamkey OK（jiaye，dns_profile cn，11 个 Claude 域，59 行配置），`mihomo -t: PASS` |
| 免管理员核心链路 | `--core-path-check <机主 teamkey>` | PASS，`127.0.0.1:17890` mixed → `ipinfo.io` → `198.51.100.218`，退出 0 |
| bundle 内构建机路径 | `grep -R -a '/Users/<builder>' ClaudeGuardMVP.app` | 0 命中（构建脚本里同类断言已在装配阶段执行） |
| helper 脚本真实执行 | 用 `--gen-test-config` 生成 mixed 配置放进运行时目录，再跑 bundle 里的两个脚本 | `started pid …` → 幂等 `already running` → `stopped`；`mihomo.pid` 为 644，`engine/`、`runtime.yaml`、`mihomo.log` 清理干净 |
| 跨用户模拟 | 把脚本里的控制台用户置为 `zhengjy`/`root`/`a b` | 分别 `runtime.yaml missing (looked in /Users/<console-user>/…)` 退出 12、`cannot determine console user` 退出 10 |

未在本机验证的：以 root 真实起停 TUN（要管理员密码，本轮约束不许提权），因此
`chown` 日志给控制台用户、`runtime.yaml` owner 校验这两条只在代码层核对过，需要在 Air 上跑一次「连接/断开」确认。

### Air 复测入口

1. Taildrop 收到 `ClaudeGuardMVP-0.2.1.zip`（**不要再传 teamkey**，Air 上已有）。
2. 解压到 `~/Downloads`，`sha256` 应为上面的 `2ed86f62…6e462e63`；首次打开若被拦，右键「打开」。
3. 先跑两条免管理员检查（`APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`）：
   `$APP --selftest`、`$APP --core-path-check`，都应 PASS 且出口 `198.51.100.218`。
4. 点「连接」输密码：修复后应不再出现 `runtime.yaml missing (12)`；成功时状态是
   「已连接（出口 198.51.100.218）」，失败时窗口里应有可读的 `mihomo.log` 尾部。
5. 点「断开」，确认 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml` 消失。

## 支持用 CLI（排障用）

```sh
APP=~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP
$APP --selftest [teamkey]     # 验签+解密+生成 TUN 配置+mihomo -t，打印脱敏摘要
$APP --env                    # 系统代理 / 默认路由 / MVP TUN / 两个探针 IP 的实际路由 / DNS / mihomo 进程
$APP --diagnostics           # 与超时诊断文件同一份内容（路由、DNS、日志尾部）
$APP --probe https://ipinfo.io/ip   # 不走代理的探测，直接打印出口 IP
$APP --core-path-check [teamkey]    # 免管理员快速自检：mixed 端口起 mihomo → 探针 → 比对出口 IP
$APP --proxy-status | --proxy-off | --proxy-restore   # session 快照状态/关闭/恢复
$APP --proxy-backup-test     # 内建桩测：旧备份不应用、session 匹配、恢复后删文件
$APP --dns-check             # 0.2.5：默认 resolver / 网络服务 DNS / Tailscale override / 旧服务 / 解析 ipinfo.io
$APP --preflight-test        # 内建桩测：Air 默认 TS / supplemental / scoped 的 resolver 解析
$APP --failure-message-test  # 内建桩测：从 osascript 输出里取脚本的 ERROR 行
$APP --gen-tun-config out.yaml [teamkey]   # 写出 app 真正会用的 TUN 配置（600），排障/核对 host route 解析用
$APP --snapshot-ui out.png [--with-quick-check]  # 进程内自绘窗口截图（无屏幕录制权限时也可用）
```

## 已知限制（2026-12-13 实测，2026-12-14 复核）

1. ~~机主自己的 UUID 目前不被服务器接受~~ **2026-12-14 复核已恢复**：同一台 DMIT、同一 Reality
   公钥下，`--core-path-check` 用机主 teamkey 实测 `exit ip: 198.51.100.218`（PASS，小于 2 s）。
   之前（2026-12-13）是 REALITY 认证通过、VLESS 首包后服务端直接关闭；服务端侧已修。
   仍缺的是**真实 TUN 形态的端到端复测**，留在 Air 上做。
2. **`iplocation.net` 对 QA 身份不在白名单**：经同一隧道访问在首包后被服务端关闭；
   机主身份恢复后按 SPEC 的白名单（含 `iplocation.net`）应可直连。客户端已把它写进 `PROXY` 规则。
3. 本构建环境**没有执行过一次真实 TUN 起停**：需要管理员密码，按任务约束没有尝试提权。
   0.2.2 在 Air 上已经能起 mihomo/utun，但路由没有被查找选中（见「0.2.3」）；
   0.2.3 的路由/sniffer 在 Air 上生效，但 DNS 被 TUN 回环（见「0.2.4」）；
   0.2.4 的 host route 被 TUN 的 auto-route 改道，系统 DNS 仍走 Tailscale（见「0.2.5」）；
   0.2.5 的 0/1 + 128/1 没装上（见「0.2.6」）；0.2.6 的 upper-half 被外来
   `128.0/1 -> en0` 替换，且自检只看 lower-half（见「0.2.7」）。
   0.2.7 的外来路由 fail-closed、Claude trace、stop 路由归属、代理 session 都由桩测/本机
   CLI 覆盖；真实 root 起停与 Air 现场要机主在清理后的机器上验。
4. DNS 固定用国内 `223.5.5.5 / 119.29.29.29`（MVP 简化，未按 `dns_profile` 切换）。
   0.2.5 起只在连接期间把承载默认路由的网络服务改成这两个、并按 `dns-session` 恢复；
   Tailscale 的默认 resolver（100.100.100.100）不会被改动，只在 `--dns-check`/界面提示。
5. IPv6-only 站点可能不可用。拒绝路由作用于普通系统路由查找，更具体的外来路由、绑定物理接口的套接字和已有连接须在双栈真机另验。未改动系统防火墙、Tailscale 或 FlClash。
6. 最多等待 60 秒确认出口，成功即可显示已连接。之后仅定时复核 IPv6 探针路由，完整出口可点「检查出口」。
7. 「关闭系统代理」不弹管理员授权，直接改各网络服务。0.2.4 起快照带 session：
   连接/断开只恢复本轮，启动时不会应用 0.2.3 及更早的旧文件；没有可用快照时
   「恢复系统代理」不可用。0.2.7 起在连接前先对**所有**网络服务做实时快照（不再先关再快照，
   也不复用启动时 adopt 的旧文件）；代理已开时先提示机主点「关闭系统代理」再连接。
8. 0.2.7 起接管前先检查显式 `0.0.0.0/1` / `128.0.0.0/1`（0.2.9 起同时覆盖 `64.0.0.0/2`）：若已存在且不在 MVP TUN 上，
   **直接 fail closed**，不覆盖、不删除别人的路由（旧服务 killswitch/FlClash 或 0.2.6 残留路由由机主清理）。
   接管成功后 stop 只删本 session 记录在 `routes-owned` 里、且仍指向 MVP TUN 的条目；
   外来 en0 路由只报告「可能泄漏」。同时运行的其它 VPN 仍会被「TUN 冲突」检测到，
   MVP 不鼓励共存。

## 待办（独立缺陷，不在 0.2.9 本轮修改）

- **0.2.6 系统代理入口刷新与断开恢复缺陷（独立排查/验证项）**：0.2.6 的 `connect()` 入口未刷新系统代理实时状态，断开时 `restore()` 又把 `127.0.0.1:7890` 重新打开。0.2.7 已在 `main.swift` 改为连接前调用 `SystemProxyControl.beginSession()` + `anyEnabled()`，但 0.2.9 聚焦路由脚本紧急修复，未再动 Swift 代理逻辑；后续需在真机 Air 上独立复核 `connect()` 入口状态刷新与 `restore()` 边界（确保全关进入、断开不误开 7890）。
