# 0.3.6 GUI 与 CLI 验收（macOS arm64）

> **维护线声明**：**2.x（`mvp/mac-tun`，最终版本 `mvp-0.2.13`）已冻结，不再发布修复包；后续仅维护 3.x（`mvp/cli`）。** 下方 0.2.13 章节仅作历史对照与现场口径参考。

1. 在构建机运行 `OUT_DIR=/tmp/cg-mvp-verify ./build.sh`（避免覆盖已有交付包）并用 `MVP_APP=/tmp/cg-mvp-verify/ClaudeGuardMVP.app python3 tests/cli_test.py` 验收。测试借用本机默认签名文件，在临时目录跑真实 visudo、替换安装路径和 sudo、校验回滚、输入篡改拒绝、脱敏失败快照落盘（`cli-last-diagnostics.txt`）、过期/损坏 `cli-proxy.json` `.stale` 隔离（同时保留待恢复的有效备份）、监控就绪后绿灯前路由漂移拦截，以及 `dns-check` / `claude-trace` / 状态告警。路由回归跑 `python3 tests/route_cleanup_test.py`（352 项）及 `python3 tests/route_cleanup_test.py --cli-bodies "$MVP_APP/Contents/Resources/cli"`（对打包生成的 `start-body`/`stop-body` 全量复跑 352 项）。CLI 测试还会比对包内 `start-body`/`stop-body` 与源码函数并断言无 `route change -host`。
   使用解压后的 0.3.6 运行 `python3 tests/air_trace_test.py "$MVP_APP/Contents/MacOS/ClaudeGuardMVP" --live`，其中 MVP_APP 指向解压的 .app。该测试需要支持 QUIC 的 OpenSSL。核对真实 QUIC Initial 回包及 DomainSuffix(claude.ai) using PROXY。它不覆盖完整 HTTP/3 请求，CLI check 的 SG 结果也不能单独证明 QUIC 走向。桌面界面回归另跑 `"$MVP_APP/Contents/MacOS/ClaudeGuardMVP" --ui-state-test` 并以 `--snapshot-ui` 核验浅深两态及「帮助 → 诊断…」四项面板。
2. Air 核对 ZIP 哈希和签名，按 README 设置 CLI 和 KEY_PATH。先跑 import-teamkey、preflight、selftest、check。检查旧服务、Tailscale DNS 和外来前缀告警，冲突由机主处理。
3. 由机主在已解锁的控制台桌面运行 `"$CLI" install-helper --json </dev/null`。确认出现 macOS 管理员授权框，CLI 等待操作。可先取消一次验证 `stage=cancelled` 且安装状态不变，随后重新执行并授权。成功须有 `installed=true` 和 `verified=true`。系统若已缓存有效授权，可能直接执行。授权时不要在命令行输入密码。用 `sudo visudo -cf /etc/sudoers`、`sudo -l` 核对生效规则。检查下列权限，安装验收至此即可，不要求启动 TUN。获准验证起停后再以普通用户运行 start，不应再次要求密码。
4. 核实 start 的 pid、tun、exitIP 和 claudeTraceSG。start 返回后 2 秒和 7 秒分别从新进程执行 status，此后每 5 秒复查，持续至少 60 秒。`monitorPid` 应对应 `guard-cli --mvp-cli __monitor`，`monitorChecks` 从至少 2 开始递增，进程列表中不应新增 GUI 主程序。记录为本轮 utun 自有的 64/2、128/1 不应出现在外来路由警告中。`ipv6Monitor` 应为 true，`ipv6Reject` 中三个目标均应为 true，另按下方步骤确认内核实际路由。1.1.1.1、64.1.1.1、128.1.1.1 应走该 utun，网关、223.5.5.5、119.29.29.29 和代理地址应走物理接口。普通查询带 IFSCOPE 也可通过，分别核对普通和绑定物理接口的查询，直连与经网关两种结果都应选中物理接口。用 `logs --tail 1000 --json` 查看脱敏日志。若出现 claude.ai 的 UDP 匹配行，应包含 PROXY，出现 DIRECT 视为失败。CLI 的日志在 `/Library/Application Support/ClaudeGuardMVP/session/mihomo.log`，与 GUI 日志分开。不要回传原始配置。
5. stop 后确认 `proxyRestored` 为 true，检查连接前启用的代理地址、端口和各开关均已恢复，确认本轮 IPv6 拒绝路由消失、复核进程在下一周期退出、PID 已退出、路由回到连接前、DNS 和代理恢复。检查外来路由仍在。卸载后确认两个入口和规则已移除，start 和 stop 返回需要授权的非零状态。

```sh
H="/Library/Application Support/ClaudeGuardMVP/helper"
for file in "$H" "$H/start-helper" "$H/stop-helper" "$H/mihomo"; do
  stat -f '%Su %Sg %Sp' "$file"   # root wheel 755
  test ! -w "$file" || exit 1
done
stat -f '%Su %Sg %Sp' /etc/sudoers.d/claudeguard-mvp  # root wheel 440
```

如需卸载，先 stop，再由机主执行 `"$CLI" uninstall-helper --json`，确认 `installed=false` 和 `verified=true`。如失败，保留 stage、code 和 error。console 表示登录用户发生变化，directories 或 access 表示目录或实际写权限校验失败，rule-syntax、rule-mode、sudoers、policy 分别表示候选规则、落盘规则、全局配置或生效授权检查失败。cleanup 表示需要管理员人工核对回滚结果。

以下为已冻结的 0.2.13（2.x 最终版）GUI 历史流程，不再出修复包，仅作对照参考。CLI 不自动执行这里的人工网络调整。

# 真机验收（5 步，macOS，0.2.13）

### 0.2.13 验证记录

M1 从 zip 解压后验证签名、`--selftest`、`mihomo -t` 和核心链路通过。路由桩测 352/352、预检 19/19、代理备份 17/17、代理会话 18/18、trace 20/20、连接保护 9/9、脚本报错 5/5。以下测试使用本机已签发的默认凭据，不启动 TUN。在 `mvp/` 下执行，QUIC 测试需要支持 `s_client -quic` 的 OpenSSL，可用 `OPENSSL` 指定路径。

```sh
APP="$HOME/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP"
"$APP" --sniffer-ip-test 117.131.35.214
"$APP" --sniffer-ip-test 160.79.104.10
python3 tests/air_trace_test.py "$APP" --live
```

两个地址的 TLS SNI 和 HTTP Host 各 11/11，均为 198.51.100.218 / SG。本机对照测试先复现禁用 UDP 导致的 DIRECT，再验证开启后的 QUIC、两个裸 IP 和两个无关目标。测试把公开地址的默认动作临时换成 REJECT，避免未命中时外发。`--live` 另经真实中转发送 QUIC Initial，检查回包和域名规则，未执行完整 HTTP/3 trace。

**Air 仍待机主验收**。先保留旧证据，获准重测后再执行下方步骤。检查 `~/Library/Application Support/ClaudeGuardMVP/mihomo.log` 中实际出现的 TCP/UDP `claude.ai:443` 均走 PROXY。任何 DIRECT 或 CN 都视为失败。失败后在下一次启动覆盖日志前保存该文件及 `last-connect-diagnostics.txt`。后者含路由、scutil DNS/代理、去掉代理凭据段的 runtime.yaml 和最多 2000 行、1 MiB 日志。请检查网络隐私信息后再回传，不发送原始配置。

### IPv6 验收（待获准后进行）

构建机没有可用的公网 IPv6 默认路由，未获管理员授权启动 TUN。免管理员测试通过 SOCKS5 向 `2607:6bc0::10` 发出 TLS SNI、HTTP Host 和 QUIC Initial。嗅探后经域名代理，两个 trace 均返回 SG / 198.51.100.218，QUIC 收到回包。裸 IPv6 UDP 命中 REJECT。未验证中转直接拨原生 IPv6 地址，当前采用内核拒绝方案，不依赖该能力。

保留 FlClash 和 Tailscale 现状。若旧服务或外来路由冲突，停止验收并记录。获准后分别在连接前、连接期间每 5 秒（至少 60 秒）、断开及退出后采集以下输出。

```sh
ifconfig | grep -E '(^utun|inet6 fdca:6a75:6172::1 )'
netstat -rn -f inet6
for addr in 2606:4700::1111 2607:6bc0::10 8000::1; do
  route -n get -inet6 "$addr"
done
scutil --proxy
```

会话内三个查询均应显示本轮 utun 和 REJECT。另核验当前 Claude AAAA，若走 en0 立即判失败并断开。确认拒绝路由后才做下列探测。IPv4 应返回 SG / 198.51.100.218，IPv6 应明确不可达，单纯超时无法证明拒绝。断开和退出分别测试一次，要求本轮拒绝路由消失、DNS 恢复，原 HTTP/HTTPS/SOCKS 为 ON 7890、PAC 为 OFF 时应全部复原，成功后备份消失。

```sh
curl -q --noproxy '*' -4 --max-time 10 https://claude.ai/cdn-cgi/trace
curl -q --noproxy '*' -6 --max-time 10 --resolve 'claude.ai:443:[2607:6bc0::10]' https://claude.ai/cdn-cgi/trace
curl -q --noproxy '*' -6 --max-time 10 -H 'Host: claude.ai' 'http://[2607:6bc0::10]/cdn-cgi/trace'
```

前置准备

- 在 Air 先启动路由监测，再打开本次压缩包解出的 `ClaudeGuardMVP.app`（未公证，首次可能要点右键「打开」）。
- 仅 0.2.13 GUI 原包的 SHA-256 应为 `a397b59421a5668f0efbc43cce274d1037069bd34fa37f69714c826d2c628c6b`，版本 0.2.13，构建号 16。
- 需要管理员密码（连接、断开各弹一次）。

---

### 1. 打开 app，处理系统代理警告

预期：
- 状态点是灰色，文字「未连接」。
- teamkey 一行显示 `✓ <成员名> · 出口 198.51.100.218 · 11 个 Claude 域`。
- 如果本机系统代理是开着的，出现红字「⚠️ 检测到系统代理已开启（…:7890），会绕过 TUN」
  和「关闭系统代理」按钮。

操作：点「关闭系统代理」。

预期：警告消失；此时 `scutil --proxy` 里 `HTTPEnable/HTTPSEnable/SOCKSEnable` 都变成 0。
（想还原就点「恢复系统代理」。0.2.4 起快照绑定本轮 session，恢复后文件删除；
没有 session 的旧备份在启动时会被改名为 `system-proxy-backup.json.stale`，不会被应用。）

0.2.7 起：如果代理开着就直接点「连接」，**不会弹管理员密码**，而是报
「系统代理会绕过 TUN（…）；请先点「关闭系统代理」再连接」。
这份备份是**点击连接那一刻**的全服务快照（不是先关再快照，也不复用旧文件）；
关闭后再连接，断开时恢复的仍是原状态（例如 7890）。连接前本来就全关，断开后仍全关。

### 2. 确认 teamkey

预期：第 1 步的 `✓` 行存在（默认读 `~/.claude-guard-admin/dist/ClaudeGuard-jiaye.teamkey`）。
换文件用「导入 .teamkey…」；文件不存在或被改过时显示红字
「找不到 .teamkey 文件」/「teamkey 验签失败」。

可选命令行复核（不打印任何明文凭据）：

```sh
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP --selftest
# 期望：mihomo -t: PASS / sniffer: PASS (TLS 443 / HTTP 80 / QUIC 443 …) /
#       rules: PASS (… Claude domains + probes before MATCH,DIRECT) …
```

### 2b. 免管理员快速自检（不弹密码、不起 TUN、不改系统代理）

先确认链路和出口。
它用当前选中的 `.teamkey`，以 **user 模式**在本机回环端口起一个临时 mihomo（mixed 端口），
探 teamkey 里第一条 `probe_urls` 比对 `expected_exit_ip`，**再探 `https://claude.ai/cdn-cgi/trace`**
要求 `ip == expected_exit_ip` 且 `loc == SG`，然后停进程、删临时配置。

操作：点「快速自检（免管理员）」按钮（在「检查出口」旁边）。

预期：
- 通过：按钮下方一行 `自检通过：出口 <expected_exit_ip>，Claude trace SG`。
- 失败：`自检失败：服务端未放行 / 链路不通`，或 `自检失败：出口 x.x.x.x（期望 y.y.y.y）`，
  或 `自检失败：upper-half/Claude 泄漏…`（trace 返回 CN / 非 SG）。
- 全程不弹管理员密码、不改系统代理、不新增 `utun`；「连接」按钮的状态不变。

命令行等价（退出码 0 只在 PASS）：

```sh
APP=~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP
$APP --core-path-check [teamkey 路径]   # 省略参数时用 app 当前选中的 teamkey
```

输出逐步一行：`teamkey: OK` → `mixed config: mode 600, 127.0.0.1:<port>` →
`mihomo -t: PASS` → `mihomo listening: 127.0.0.1:<port>` → `probe: <host>` →
`claude trace: https://claude.ai/cdn-cgi/trace` → `exit ip: …` →
`claude trace: ok (ip=198.51.100.218 loc=SG)` → `PASS`/`FAIL`。端口优先取 17890–17910
里第一个空闲的，被占用就顺延或改用临时端口；
临时配置在 `/tmp` 下（目录 700 / 文件 600），成功、失败、Ctrl-C 都会 kill 掉那个 mihomo PID 并删目录。

注意：这条只证明「客户端参数 + 中转 + 落地」这一段；**它不证明 TUN 能起**，真实 TUN 仍需第 3 步。
本机直连对照（0.2.7 的证据）：`$APP --claude-trace 198.51.100.218` 不经过隧道时应返回
`loc=CN` 并以 1 退出；如果直连也返回 SG，说明探测被系统代理污染了，先关代理再测。

### 2c. 连接前预检：外来 /1 路由、系统 DNS、Tailscale、旧 ClaudeGuard 服务（0.2.7 起）

Air 的 0.2.4 失败是两层：host route 被 TUN 改道，以及系统 resolver 还是 Tailscale 的
`100.100.100.100`（SERVFAIL）。连接前先确认：

```sh
APP=~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP
$APP --env | grep -E 'half routes|legacy service|routes-owned|MVP TUN'
netstat -rn -f inet | grep -E '^(0/1|128\.0/1)' || echo "no explicit /1 route"
$APP --dns-check; echo "rc=$?"
dig ipinfo.io +short
curl --noproxy '*' -sS https://ipinfo.io/ip
```

`--env` 期望：

```
MVP TUN: none
explicit half routes: none (both follow the default route)
foreign half routes: none
routes-owned: none
legacy service: none
```

有显式 `128.0/1 -> en0`（或任何非 MVP utun）时 `foreign half routes:` 会列出来；此时
连接会被拒绝，start 脚本也会 `exit 17`，**app 不会替你删它**。先按前置清理或重启。

`--dns-check` 期望 rc=0，并打印：

```
network service: Wi-Fi
service DNS: 223.5.5.5, 119.29.29.29       # 或机主自己设的值
default resolvers: 223.5.5.5, 119.29.29.29
tailscale DNS override: NO
legacy service: none
resolve ipinfo.io: 34.117.59.81
OK: 系统 resolver 正常应答，Tailscale DNS 未接管默认解析
```

- 若 `tailscale DNS override: YES`：**不要**在 app 里硬连。按提示临时关闭 Tailscale DNS
  （`tailscale set --accept-dns=false`），或把 Wi-Fi DNS 设为 223.5.5.5；0.2.6 不会改 Tailscale。
- 若 `legacy service:` 提示旧 `claude-guard-service` 在跑（Air 上是 pid 549）：先停旧服务，
  或在干净环境测；0.2.6 只提示，不自动 kill。
  0.2.6 的判据是 `launchctl print system/com.claudeguard.service` + `pgrep -f claude-guard-service`，
  **不再看 plist 文件**。Air 复测可先 `sudo launchctl bootout system/com.claudeguard.service`
  （plist 保留），此时 `legacy service: none`，不应再有误报；测完用
  `sudo launchctl bootstrap system /Library/LaunchDaemons/com.claudeguard.service.plist` 恢复。
  本机可用 `$APP --preflight-test` 先确认 14 项里包含 “plist present but booted out: no legacy warning”。
- 若 `resolve ipinfo.io: FAIL`：先 `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`，
  修好系统 DNS 再点连接。

### 2d. 无 root 证明「真实 IP + SNI/Host」能还原域名（0.2.9）

TUN 里 `claude.ai` 可能被解析成被污染的真实 IP（Air 的 117.131.35.214 属于
`64.0.0.0/2`）。这条不需要 root、不建 TUN、不改系统代理，用 mixed 端口复现
「目的地址是 IP、SNI/Host 仍是域名」：

```sh
APP=~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP
$APP --sniffer-ip-test 117.131.35.214      # 第二个参数可换 teamkey 路径
```

期望（退出码 0）：

```
  PASS  TLS 客户端发的是 IP 目标（SOCKS5 locally resolved）
  PASS  TLS IP+SNI trace 走团队出口（ip=198.51.100.218 loc=SG）
  PASS  HTTP IP+Host trace 走团队出口（ip=198.51.100.218 loc=SG）
  PASS  mihomo 日志：TLS SNI → DomainSuffix(claude.ai) using PROXY
  PASS  mihomo 日志：HTTP Host → DomainSuffix(claude.ai) using PROXY
  PASS  mihomo 日志没有落到裸 IP 的 MATCH,DIRECT
  log: … --> claude.ai:443 match DomainSuffix(claude.ai) using PROXY
```

若日志出现 `--> 117.131.35.214:443 match Match using DIRECT`，说明 sniffer 没生效；
先确认 `--selftest` 的 `sniffer:` 与 `rules:` 都是 PASS，再发回日志。
`mixedConfig` 现在带与 TUN 相同的 sniffer（TLS 443 / HTTP 80 / QUIC 443）。

### 3. 连接

点「连接」→ 系统弹窗里输入管理员密码。

预期：
- 状态先变「连接中…」，60 秒窗口内变成「已连接（出口 198.51.100.218）」，
  `probeResult` 同时带 `Claude trace ip=198.51.100.218 loc=SG`。
- 同一时间 `ifconfig | grep utun` 会多一个 utun 接口，`inet` 是 `198.18.0.1`。
- **默认路由不必变**（0.2.3 起只装 `0.0.0.0/1` + `128.0.0.0/1`，两条合起来覆盖全部 IPv4，
  比 default 更精确；0.2.6 起 `tun.auto-route: true` 由 mihomo 装这两条，脚本轮询
  `route -n get` 等**两半都选中新 utun** 后，才装 /32 host route），查找必须选中它：

  ```sh
  netstat -rn -f inet | grep -E '^(0/1|64\.0/2|128\.0/1)'  # 都应出现，Netif 都是新 utun
  route -n get 1.1.1.1   | grep interface:          # 必须是新 utun
  route -n get 64.1.1.1  | grep interface:          # 必须是新 utun（64–127 段）
  route -n get 128.1.1.1 | grep interface:          # 必须是新 utun（0.2.2/0.2.6 这里回 en0）
  curl --noproxy '*' -sS https://claude.ai/cdn-cgi/trace | grep -E '^(ip|loc)='
  # 0.2.9 主判据：必须 ip=198.51.100.218，loc=SG；CN/HK/其它都是泄漏
  ```

  **连接后的 60 秒内持续观察**，`1.1.1.1`、`64.1.1.1` 和 `128.1.1.1` 必须一直选中新 utun。0.2.6 的 Air 是启动日志
  正确、之后被外来 `128.0/1 -> en0` 替换；0.2.7 一旦发现它离开 TUN 就立刻停 mihomo、
  恢复 DNS/代理并报「upper-half/Claude 泄漏」，不会显示已连接。

  100.64/10（Tailscale）和局域网仍然走原接口，这是预期：MVP 只接管公网 IPv4。
- **0.2.4–0.2.6 的关键新验收：DNS/代理 IP 不能被 TUN 抓走，系统 DNS 不能还走 Tailscale**。
  连接成功后立刻：

  ```sh
  # 两种查询都应返回 interface: en0。允许 IFSCOPE、无 gateway 或经物理网关。
  for ip in 223.5.5.5 119.29.29.29 192.0.2.217; do  # 代理用实际服务器 IP
    route -n get "$ip" | grep -E 'gateway|interface|flags'
    route -n get -ifscope en0 "$ip" | grep -E 'gateway|interface|flags'
  done
  route -n get 10.26.0.1        | grep interface:              # 换成实际网关，只需 en0，允许 IFSCOPE 且无 STATIC
  networksetup -getdnsservers Wi-Fi                 # 0.2.9：优先 198.18.0.1 或 198.18.0.2（fake-ip），
                                                    # TUN DNS 不答时回退 223.5.5.5 / 119.29.29.29
  scutil --dns | head -20                          # 默认 resolver 不应是 100.100.100.100
  dig ipinfo.io +short                             # 必须有应答；空/超时说明 DNS 仍在回环
  curl --noproxy '*' -sS https://ipinfo.io/ip      # 不应是 Could not resolve host
  ```

  `mihomo.log` 里应有 `physical default: en0 via <网关>`、
  `preflight lookups: 1.1.1.1 -> en0, 128.1.1.1 -> en0`（默认路由正常答案，不是错误）、
  `auto-route took 0.0.0.0/1 + 128.0.0.0/1 -> utunN`（或先 `WARN: auto-route did not take
  both halves after 10s` 再 `fallback route installed: ...`），之后是
  `gateway route: <网关> -> en0 (existing)` 或 `(after add)`、
  `host routes: … -> en0 (physical gateway <网关>)`、
  （0.2.9 正常情况下）`system DNS: Wi-Fi -> 198.18.0.1 (tun-fakeip; session saved, stop restores it)`
  （个别内核会选 `198.18.0.2`；以日志为准）、
  `system resolver: claude.ai -> 198.18.x.x (fake-ip; …)`；TUN DNS 不答时则是
  `WARN: MVP TUN DNS …` + `system DNS: Wi-Fi -> 223.5.5.5 119.29.29.29 (upstream; …)`、
  `host routes survived TUN takeover: … -> en0`、
  `final lookup check: 1.1.1.1 + 128.1.1.1 -> utunN`、
  `owned routes recorded: 0.0.0.0/1 + 128.0.0.0/1 + host routes -> en0`、
  `routes: 0.0.0.0/1 + 128.0.0.0/1 -> utunN`，且**不应**再有
  `Auto detect interface … get same name with tun` / `dns resolve failed`。
  若出现 `WARN: Tailscale DNS 100.100.100.100 is still the default resolver`，
  说明 Tailscale DNS 没关；这时 DNS 可能仍坏，按第 2c 步处理，不要改 Tailscale 配置。
- `~/Library/Application Support/ClaudeGuardMVP/mihomo.log` 里应有
  `routes: 0.0.0.0/1 + 128.0.0.0/1 -> utunN (route -n get verified)`，且**不应**有
  `Sniffer is closed`；`netstat` 表里有路由但 `route -n get` 不选它属于失败（0.2.2 的 bug）。
- 失败时状态显示「错误：…」，界面下方会贴出路由/DNS/`mihomo.log` 尾部，
  完整一份在 `last-connect-diagnostics.txt`；此时「断开」必须可点。

失败时按顺序排查：
1. 系统代理是否还开着（回到第 1 步）。
2. 是否已有别的 TUN（FlClash/ClashX）占着默认路由 —— 界面会提示。
3. 检查 `last-connect-diagnostics.txt`。公网探针 `64.1.1.1` 应走新 utun，网关普通查询应走 en0。
   DNS 与代理 IP 的普通和 `-ifscope en0` 查询都应走 en0，允许直连或经物理网关。
4. 免管理员核心链路是否仍通过。

### 3b. 连接失败后没网，怎么恢复（按顺序）

1. 打开 app 点「断开」，输管理员密码。
2. 还不行，在 Terminal 跑
   `~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/Resources/stop-mihomo.sh`。
3. 再不行，关掉 Wi-Fi，等 5 秒再打开。
4. `scutil --proxy`：如果 HTTP/HTTPS/SOCKS 还是 `127.0.0.1:7890` 且 FlClash 没开，
   就在 app 里点「关闭系统代理」，或者把 FlClash 打开。
5. 最后才重启。

stop 的 `ifconfig destroy` 可能报 `SIOCIFDESTROY`，脚本会 fallback 到 `down`；
删不掉不影响上网，等重启回收。不要手改 0/1、128/1 路由，也不要删 Tailscale 路由。

### 4. 浏览器看出口

操作：点「打开 iplocation.net」。

预期：浏览器（默认浏览器，走 TUN）打开 `iplocation.net`，页面上的 IP 是 `198.51.100.218`，
归属新加坡。可再点一次「检查出口」，界面应显示「出口 198.51.100.218（符合预期）」。

> 若机主的身份还没恢复、临时用 QA teamkey 测试：`ipinfo.io` 能出 `198.51.100.218`，
> 但 `iplocation.net` 会被服务端关闭（QA 身份不在白名单），这是服务端限制，不是客户端问题。

### 5. 断开与清理

操作：点「断开」→ 再输一次管理员密码。

预期：
- 状态回到「未连接」。
- 新增的 `utun` 消失；`route -n get 1.1.1.1`、`route -n get 128.1.1.1` 回到 `en0`（或原物理网卡），
  `netstat -rn -f inet | grep -E '^(0/1|128)'` 不再有指向 MVP TUN 的条目。
- 0.2.4：`tun.name` 被删除；若日志出现
  `WARN: TUN utunN survived destroy (SIOCIFDESTROY), left down; reboot reclaims it`，
  utun 可能还在但已 down，不影响上网，重启回收，stop 仍应 rc=0。
- 0.2.5 的 DNS 恢复：`networksetup -getdnsservers Wi-Fi` 应回到连接前的值
  （连接前没有显式 DNS 时输出 `There aren't any DNS Servers set on Wi-Fi.`），
  `~/Library/Application Support/ClaudeGuardMVP/dns-session` 被删除，日志里应有
  `system DNS restored on Wi-Fi: <原值> (stop)`；若出现
  `WARN: ignored stale DNS session` 或 `cannot restore system DNS`，把 `dns-session` 留下来发回。
  断开后 `dig ipinfo.io`、`curl --noproxy '*'` 都应正常（缓存已 flush）。
- 系统代理回到「连接前」的状态：先点过「关闭系统代理」再连接，断开后应恢复；
  连接前本来就全关，断开后仍全关；`system-proxy-backup.json` 已删除。0.2.7 的备份是
  **连接前**的全服务快照，不会把连接期间的 7890 当成原状态。
- 0.2.7 的路由清理：`routes-owned` 被删除；`mihomo.log` 应有
  `owned routes from start: tun utunN, iface en0, halves 0.0.0.0/1 128.0.0.0/1, hosts …`、
  `removed MVP route 0.0.0.0/1` / `128.0.0.0/1`（或 `MVP route … already gone
  (TUN teardown)`）、`removed owned host routes: …`。
  `netstat -rn -f inet | grep -E '^(0/1|128\.0/1)'` 应该没有条目；若仍有一条指向 en0 的
  **外来** `128.0/1`，日志会打印
  `WARN: 残留外来 128.0.0.0/1 -> en0 … 可能泄漏（不是 MVP 安装的，未删除）`，
  把整行发回（0.2.7 不会替你删）。
- 窗口里应有 `stopped (console user …), no MVP route left`；
  `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml` 被删除，
  `mihomo.pid` 不存在，`engine/` 被清掉。
- 直接关窗口/退出 app 时：如果 TUN 还在跑，会先弹「TUN 可能仍在运行」，确认后尝试断开；
  断开失败会再提示一次，不会静默留下 root 进程。

收尾（可选）：确认系统代理状态符合预期，必要时点「恢复系统代理」。

---

## 本轮实际执行到哪一步（别过度声称）

| 项目 | 状态 |
| --- | --- |
| teamkey 验签+解密（机主 / QA 两份） | 已执行，通过 |
| 生成 TUN 配置 + `mihomo -t` 校验 | 已执行，PASS（机主 59 行 / QA 58 行） |
| 核心链路（user 模式 mixed 端口，无 TUN 无 root） | 已执行：QA 身份 `https://ipinfo.io/ip` → `198.51.100.218`；`https://claude.ai/login` → 403 + `cf-mitigated: challenge`；机主身份 → 首包后服务端关闭 |
| 系统代理关闭/恢复 | 已执行：`scutil --proxy` 关闭前后 + 恢复后与初始逐字节一致 |
| App 启动、窗口、UI 渲染 | 已执行：进程存活、CGWindowList 里 380×308 窗口在屏、`--snapshot-ui` 自绘截图 |
| 真实 TUN 起停（第 3、5 步） | **未执行**：需要管理员密码，本轮无免密 sudo，按约束没有尝试提权 |
| 免管理员快速自检（按钮 / `--core-path-check`） | 已执行：QA 身份 PASS（`198.51.100.218`），机主身份 FAIL（服务端关闭连接） |
| 0.2.3 路由接管逻辑（桩测，不动真路由） | 已执行：22 项全过（0/1 缺失、128/1 scoped、装路由失败退出 16、停止不删别的 VPN 路由） |
| 0.2.3 sniffer 生效 | 已执行：`mihomo -t` PASS，日志 `Sniffer is loaded and working`（无 `Sniffer is closed`），出口 `198.51.100.218` |
| 0.2.3 错误态「断开」可点 | 已执行：假进程 + 无 pid 文件 → 被扫描到，`--snapshot-ui` 里红字状态且「断开」可点 |
| 0.2.3 真实 TUN 路由接管后的上网 | Air 已执行：路由/sniffer 生效，但 DNS 被 TUN 回环（见 0.2.4） |
| 0.2.4 host route / 接口绑定（桩） | 已执行：`tests/route_cleanup_test.py` 53 项全过（顺序、解析、exit 16、TUN destroy/down、Tailscale 安全） |
| 0.2.4 旧系统代理备份不应用 | 已执行：`--proxy-backup-test` 16 项全过；真路径无 session 文件被改名 `.stale`，`scutil --proxy` 不变 |
| 0.2.4 `--selftest` / `--core-path-check` | 已执行：`mihomo -t` PASS、interface binding PASS；出口 `198.51.100.218` |
| 0.2.4 接口绑定实测（user 模式 mixed，无 TUN） | 已执行：bound DNS + proxy `interface-name: en0` 起 mixed，`curl https://ipinfo.io/ip` → `198.51.100.218` |
| 0.2.4 真实 TUN + DNS 恢复 | Air 已执行：mihomo 起来但 host-route 验收 exit 16，系统 DNS 仍走 Tailscale（见 0.2.5） |
| 0.2.5 `-ifscope` / gateway-pin fallback（桩） | 已执行：`route_cleanup_test.py` 111 项全过（`-ifscope` 被拒/被接受但不被查找选中都会 fallback 到 en0） |
| 0.2.5 DNS session 保存/恢复（桩） | 已执行：原 DNS（含 Empty）保存、set 223.5.5.5+119.29.29.29、stop/abort 恢复并删文件；过期/遗留 session 不应用；start/stop/abort 都 flush |
| 0.2.5 旧服务/Tailscale 预检（桩） | 已执行：TS 默认 resolver 警告但不阻断、supplemental 不误报；旧 pid/launchd 标签警告、不 kill、start 仍成功 |
| 0.2.5 失败文案解析 | 已执行：`--failure-message-test` 5 项全过（取脚本 ERROR 行，不显示通用文案） |
| 0.2.5 resolver 解析 | 已执行：`--preflight-test` 7 项全过（Air 默认 TS / supplemental / scoped / domain / 空输入） |
| 0.2.5 `--selftest` / `--core-path-check` | 已执行：`tun auto-route: PASS`、`mihomo -t: PASS`、interface binding PASS；出口 `198.51.100.218` |
| 0.2.5 真实 TUN + 系统 DNS + Air 预检 | Air 已执行：DNS session 与 `-ifscope` host route 成功，但 0/1 + 128/1 没装上且无 ERROR（见 0.2.6） |
| 0.2.6 auto-route 等待 / fallback（桩） | 已执行：`route_cleanup_test.py` **143 项全过**（full/half/off、10 s 轮询、`route add -net -interface` fallback、静默失败 exit 16、命令输出 ERROR） |
| 0.2.6 plist-only preflight（内置） | 已执行：`--preflight-test` **10 项全过**，含 “plist present but booted out: no legacy warning” |
| 0.2.6 `--selftest` / `--core-path-check` | 已执行：`tun auto-route: PASS`、`mihomo -t: PASS`、binding PASS；出口 `198.51.100.218` |
| 0.2.6 真实 TUN + Air 复测 | **未执行**：需机主先 bootout 旧服务（保留 plist），按第 2c、3、5 步验 |
| 0.2.7 外来 128/1 fail-closed（桩） | 已执行：`route_cleanup_test.py` **191 项全过**，含 128/1、0/1 外来路由 `exit 17`、启动竞态不删外来路由、stop 只清自有 0/1 + /32 并报告外来 128/1 |
| 0.2.7 Claude trace 判据 | 已执行：`--claude-trace-test` 12 项、`--connect-guard-test` 8 项全过；`--core-path-check` 返回 `ip=198.51.100.218 loc=SG`；本机直连返回 `loc=CN` 并被判泄漏 |
| 0.2.7 代理 session 两条流程 | 已执行：`--proxy-session-flow-test` 17 项全过（全关保持全关、7890 恢复 7890、旧文件不重用） |
| 0.2.7 真实 TUN + Air 复测 | **未执行**：需机主先 bootout 旧服务、清 stale 128/1（或重启），按前置与第 3、5 步验 |
| 0.2.9 外来 64/2 与全部 /1,/2（桩） | 已执行：`route_cleanup_test.py` **286 passed, 0 failed**，含 64/2、192/2 外来 `exit 17`、0.2.9 的 8 前缀表、gateway /32、双查询校验、延迟漂移失败回滚、DNS fake-ip/回退 |
| 0.2.9 真实 IP+SNI sniffer 证明 | 已执行：`--sniffer-ip-test` 11 项全过，117.131.35.214 + SNI/Host claude.ai → `DomainSuffix(claude.ai) using PROXY`，trace `ip=198.51.100.218 loc=SG` |
| 0.2.9 DNS fake-ip 兜底（桩） | 已执行：TUN DNS 应答时 Wi-Fi DNS = 198.18.0.1 且 system resolver 拿到 fake-ip；不答时回退 223.5.5.5/119.29.29.29；stop 恢复原 DNS |
| 0.2.9 真实 TUN + Air 复测 | Air 启动失败，网关选中 en0，但 IFSCOPE 且无 STATIC 触发误判并回滚，未进入出口验证 |
| 无 TUN 的浏览器证据（headless Chrome 走同一 mixed 端口） | 已执行：`https://ipinfo.io/json` 显示 `198.51.100.218` / Singapore；`https://claude.ai/login` 显示 Cloudflare 挑战页 |
| 浏览器打开 iplocation.net 看到新加坡 IP | **未执行**：依赖上一条 |
| 0.2.10 路由桩测 | 316 项通过，0 项失败。新增子网直连、复用 Air 邻居、新增后返回同样 flags 共 30 项通过 |
| 0.2.10 解压包 | 签名、自检、核心链路通过。嗅探 11 项，trace 15 项，连接保护 9 项，代理会话 17 项通过，真实 IP + SNI/Host 均为 198.51.100.218 / SG |
| 0.2.10 Air 真机 | 16:13:20 两半路由已由 utun13 接管，223.5.5.5 普通查询返回 en0 和 IFSCOPE，脚本误判后立即回滚，未进入 60 秒窗口 |
| 0.2.11 路由桩测 | 340 项通过，0 项失败。原有 316 项及新增 24 项覆盖 Air 直连和经网关的 IFSCOPE 查询、延迟复查、避免重复添加及断开清理 |
| 0.2.11 解压包 | 签名、自检、核心链路通过。预检 19 项、嗅探 11 项、trace 15 项、连接保护 9 项、代理会话 17 项全过。117.131.35.214 加 claude.ai SNI/Host 返回 198.51.100.218 / SG |
| 0.2.11 Air 真机 | 待机主连接后确认无 scoped only 误报，观察完整 60 秒窗口和 Claude trace SG，再断开核对 DNS、路由和代理恢复 |
