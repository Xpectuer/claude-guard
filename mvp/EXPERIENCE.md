# 经验总结：已有链路、踩过的坑、本轮实测

> 说明：原始那份「TUN 转发方案」附件在本轮不可用（任务里明确写了拿不到）。
> 下面的设计依据是仓库 `SPEC.md` §0/§5/§6 + `docs/qa/` 既有记录 + 本轮在本机的实测，
> 不把附件里的结论当事实。

## 1. 链路长什么样（来自 SPEC §0，未改动）

```
本机 mihomo TUN ──VLESS + Reality(TCP 443, xtls-rprx-vision, SNI www.icloud.com)──▶
DMIT 香港中转(sing-box 1.12+，每人独立 UUID，白名单路由 → out-wg，末尾 reject) ──WireGuard UDP 51820──▶
新加坡落地（唯一主节点，固定出口 198.51.100.218）
```

要点：

- **单出口、无备机、不负载均衡**。客户端不做多落地切换，也不该做。
- 白名单是**按身份/域名**的：只放行 Claude/Anthropic 相关域 + `ipinfo.io` + `iplocation.net`，
  其它一律被中转机关闭。所以「能连上 443」不等于「能出网」。
- 文案统一叫「新加坡固定出口」，不吹「本地家宽 / 零风控」。
- 探针域名必须来自 `.teamkey` 的 `constraints.probe_urls`，不能写死在代码里。

## 2. 凭证格式（复用格式知识，不复用旧代码）

- 容器：`{"v":1,"nonce":b64,"ciphertext":b64,"signature":b64}`。
- 验签：Ed25519，签名覆盖 `b"claude-guard.teamkey.v1\0" || u32be(v) || u32be(len(nonce)) ||
  nonce || u32be(len(ciphertext)) || ciphertext`，公钥是 base64 的 32 字节 raw key（`admin.pub`）。
- 解密：AES-256-GCM，key = HKDF-SHA256(ikm = `b"claude-guard:singapore-fixed-exit:release:v1"` || pubkey,
  salt = `b"claude-guard:teamkey:aes256gcm:salt:v1"`, info = `b"claude-guard-teamkey-cipher-v1"`, L=32)，
  AAD = `b"claude-guard.teamkey.v1\0" || u32be(v)`，密文尾部 16 字节是 GCM tag。
- 明文里 `relay` 给 VLESS+Reality 参数，`constraints` 给 `expected_exit_ip` / `probe_urls` /
  `claude_domains`。
- 本轮实测：用 CryptoKit（`Curve25519.Signing` + `HKDF<SHA256>` + `AES.GCM`）在 Swift 里
  一次性验签+解密成功，机主与 QA 两份 teamkey 都能解出来 —— 格式知识够用，不需要旧代码。

## 3. 踩过的坑 / 必须避开的做法（来自 SPEC §5/§6 与 docs/qa）

1. **走了系统代理就等于绕过 TUN**。旧方案用 `HTTP_PROXY` / `--proxy-server`，既暴露特征，
   又让「TUN 已连接」变成假绿灯。MVP 一律不开系统代理、不注入代理环境变量，探针显式 no-proxy。
   本机上系统代理指向 `127.0.0.1:7890` 而且是坏的 —— 这就是「必须先关系统代理」的原因。
2. **fake-ip 与 DNS 顺序**：`enhanced-mode: fake-ip` + `fake-ip-range 198.18.0.1/16` 时，
   系统解析会拿到 198.18.x.x，再由 TUN 按域名规则回填。中途改 DNS 设置或保留旧缓存会出现
   「已连接但打不开」。旧产品在启动/停止后 `dscacheutil -flushcache` + `killall -HUP mDNSResponder`；
   MVP 没做，重启浏览器或换 DNS 前请先「断开」再「连接」。
3. **TUN 需要 root**。本机没有免密 sudo，旧产品是 LaunchDaemon 常驻；MVP 用一次
   `osascript … with administrator privileges`，每次连接/断开各一次。
4. **别和宿主机上已有的 TUN/代理抢默认路由**。一台机器同时只有一个默认路由；
   旧产品在 precheck 里扫 clash-verge/mihomo-party/flclash/sing-box/ClashX。
   MVP 只做检测+警告（看默认路由是不是 `utun*`、命令行里有没有我们自己的 mihomo），
   不去杀别人的进程，也不碰旧 ClaudeGuard 守护进程。
5. **探针必须比出口 IP，而不是比「连上了」**。旧产品的护栏是：出口 IP 不匹配、连续两轮探针全失败、
   隧道期间系统代理被打开、mihomo 崩溃 → 进 Kill-Switch 红灯。MVP 只保留最有价值的一条：
   60 秒内同时拿到 `expected_exit_ip`、通过 Claude trace（`ip` = 团队出口，`loc` 非 CN）、
   且 `0/1` + `128/1` 一直在 MVP TUN 上才算绿，其它情况如实报红/报错
   （0.2.7 之前只看 ipinfo 的 lower-half，Air 上因此假绿过）。
6. **`icanhazip.com` 不在白名单**，`api.ipify.org` 在某些网络不通。当前 teamkey 用的探针是
   `https://ipinfo.io/ip`（机主一份 1 个端点，QA 一份 2 个端点）。
7. **不要臆测 mihomo 语法**：所有生成的配置都先过 `mihomo -t`（v1.19.34）再启动；
   MVP 只用 `tun` + `dns` + `sniffer` + 单 `proxies` + `rules`，不碰 `geodata`、
   `external-controller`、订阅/策略组。`sniffer` 是 0.2.3 才加的，加的理由见 §4b（DNS 不归我们管时，
   只靠 fake-ip 拿不到域名）。
8. **旧版遗留**：本机装过旧的 ClaudeGuard root 守护进程（launchd `system/com.claudeguard.service`，
   `/var/run/claude-guard.sock`）。MVP 不读它的 socket、不读它的 `runtime.yaml`、不启停它。

## 4. 本轮（2026-12-13）在本机的实测结论

环境：macOS，arm64，普通用户；系统代理开着但指向坏的 `127.0.0.1:7890`；
直接联网（unset 代理变量）可用；`icloud`/`claude.ai` 直连能通（`https://claude.ai/login` 直连 302），
所以下面的现象不是本地 DPI 干扰。

用同一台 DMIT（`140.…`）+ 同一 Reality 公钥 + 同一 SNI，用 mihomo v1.19.34 起
`mixed 127.0.0.1:17895`（user 模式，无 TUN、无 root）实测：

| 目标 | 机主 teamkey | QA teamkey（qa-A） |
| --- | --- | --- |
| REALITY 认证 | 通过（`Authentication: true`） | 通过 |
| `https://ipinfo.io/ip` | 首包后服务端关闭（curl 35） | **`198.51.100.218`** |
| `https://claude.ai/login` | 首包后关闭 | **403 + `cf-mitigated: challenge`（Cloudflare 挑战页）** |
| `https://iplocation.net` | 首包后关闭 | 首包后关闭（QA 身份不在白名单） |

诊断过程（记录下来免得下次重跑）：

- `nc -z 140.…:443` 通，说明端口没问题。
- mihomo debug 日志：`REALITY Authentication: true, AEAD: *gcm.GCM` → `XTLS Vision write padding`
  → 之后没有任何响应。改成不带 `flow`、改 `udp: true`、改 `client-fingerprint: safari`
  结果完全一样，耗时都 ~0.2–0.3 s。
- 把 UUID 换成一个明显假的（全 0）测试，症状与真实 UUID 一模一样。
- 结论：**服务器侧不再接受机主这个成员 UUID**（被撤销/配置被重写），不是 mihomo 参数问题；
  不能通过改客户端参数修好。QA 身份能出网，说明中转 → 新加坡这段是好的。
- 另：QA 身份的白名单里没有 `iplocation.net`（服务端按身份放行），所以「浏览器看 iplocation」
  这条只能在机主身份恢复后验证。

因此本轮交付的 app 是「链路参数正确、配置可校验、UI 可跑」，但**端到端要等服务器侧恢复机主 UUID**。

## 4b. Air 0.2.2 实测：路由“在表里”≠“被选中”，DNS 被 Tailscale 接管（2026-12-14）

0.2.2 在 Air 上 mihomo 确实起来了（root pid、utun11 `198.18.0.1/30`），但 25 秒后 app 报
「未确认出口 IP」，同时：

| 观察 | 值 |
| --- | --- |
| `netstat -rn -f inet` | 只有 `128.0.0.0/1 -> 198.18.0.1 utun11`，没有 `0.0.0.0/1` |
| `route -n get 1.1.1.1` / `128.1.1.1` | 都回 `en0`（默认网关 `10.26.0.1`） |
| mihomo 日志 | `Tun adapter listening … auto route: true`，无 route add/error 行 |
| sniffer | 无该段，日志 `Sniffer is closed` |
| 系统 DNS | 仍是 Tailscale `100.100.100.100` 等，`dig ipinfo.io` 得到真实 IP |
| 规则命中 | 每条连接 `match Match using DIRECT`，出口 `116.237.168.77`（本地） |

四条可以复用的经验：

1. **`netstat` 不能当接管证据**。macOS 上带 interface scope 的路由可以存在于表里，
   但不会给未绑定 scope 的普通 socket 用；唯一可信的验收是 `route -n get <目标>` 的
   `interface:`。这正是 0.2.2 那条 128/1：`netstat` 有、查找不选。0.2.3 因此把两条 /1 路由
   显式 `route change`/`add` + 查找验收，必要时 `delete`+`add` 重装。
2. **`0.0.0.0/1` 和 `128.0.0.0/1` 要成对**。只有 128/1 时，1.x/2.x/…/127.x 仍走默认路由，
   “看起来接管了”但一半 IPv4 没进 TUN。
3. **DNS 不归我们管时，fake-ip 是空转**。Air 的系统解析器是 Tailscale 的，`100.64/10` 比
   默认路由更精确，DNS 报文根本到不了 mihomo，拿到的就是真实 IP；`DOMAIN-SUFFIX` 规则没有域名
   可匹配 → 全 DIRECT。修法不是改系统 DNS（会碰 Tailscale），而是开 `sniffer`：连接进 TUN 后从
   TLS SNI / HTTP Host 恢复域名，`override-destination: true` 再用域名出站（服务端白名单按域名）。
4. **root 进程的存活判断不能用 `kill(pid,0)==0`**。mihomo 跑在 root，普通用户 `kill -0` 返回
   `EPERM`（进程在，没权限），0.2.2 把它当“没了”，于是错误态把「断开」禁用。要么把 `EPERM`
   算活着，要么去扫进程命令行（pid 文件是 root 写的，也不能假定总能读）。

## 4c. Air 0.2.3 实测：路由/sniffer 修好了，DNS 仍被 TUN 回环（2026-12-14 11:36–11:42）

`route -n get 1.1.1.1` / `128.1.1.1` / default 都选中 utun11，日志
`Sniffer is loaded and working`、`sniffer_closed=0`，但所有域名都解析失败
（`curl` 报 `Could not resolve host`，`dig ipinfo.io` 空）。mihomo.log 关键行：

```
Auto detect interface for 223.5.5.5 get same name with tun
Auto detect interface for 223.5.5.5 failed, return '<invalid>' to avoid lookback
dns resolve failed: all DNS requests failed, first error: dial udp ... interface not found
```

根因与修法（4 条可复用经验）：

1. **TUN 成为默认路由后，"给 DNS 上游自动选出口"会选到 TUN，然后被防回环逻辑拒绝**。
   mihomo 发现同一名字是 tun，返回 `'<invalid>'`，DNS 报文根本出不去；域名规则和 PROXY
   没有机会匹配，app 自检自然失败。修法不是改系统 DNS（会碰 Tailscale），而是双保险：
   `dns.interface-name` / `dns.auto-detect-interface: false` + 给 DNS 上游装 /32 host route。
2. **代理服务器自己也会被 TUN 抓走**。只给 DNS 装 host route 不够：VLESS 出站要连
   `192.0.2.217:443`，它同样需要 /32 走物理接口，并且 `proxies[].interface-name`
   要绑定物理网卡。mihomo v1.19.34 的 `dns.interface-name`、`dns.auto-detect-interface`、
   proxy `interface-name` 都过 `mihomo -t`（本机已验证），可以放心加。
3. **host route 要在 0/1、128/1 之前装，装完还要复查**。`route -n get` 才是唯一可信的验收；
   /32 比 /1 更具体，但 macOS 上"表里有"不等于"查找会选"（0.2.2 的教训）。
4. **物理网关不能写死**。Air 的默认网关从 `10.26.0.1` 变成 `10.26.20.1`，
   必须每次从 `route -n get default` 读 interface + gateway。

同一轮还暴露了两个尾巴：

- stop/失败时应用了 **12-13 的 `system-proxy-backup.json`**（没有 session 字段），
  把系统代理 HTTP/HTTPS/SOCKS `127.0.0.1:7890` 重新打开。修法：备份带 session + createdAt，
  只恢复本轮，旧文件启动时改名 `.stale`，永远不再应用。
- mihomo 退出后 **utun11 残留**。修法：start 写 `tun.name`，stop / 失败路径按名字
  destroy（只认 `198.18.0.1`），Air 上 `destroy` 报 `SIOCIFDESTROY` 时 fallback 到
  `down` 并继续，删不掉等重启回收。

## 4d. Air 0.2.4 实测：host route 被 auto-route 改道，系统 DNS 仍走 Tailscale（2026-12-14 13:11）

0.2.4 的 mihomo 起来了、TUN utun13 也建了，但启动脚本在 TUN 起来后的验收里
`exit 16` 把自己的 mihomo 杀了：

```
[start 13:11:02] host routes: 223.5.5.5 119.29.29.29 192.0.2.217 -> en0 via 10.26.0.1
[start 13:11:05] ERROR: DNS/proxy host route for 223.5.5.5 uses utun13 after TUN takeover, expected en0
```

同时 `dig ipinfo.io` 走 `100.100.100.100#53` 返回 SERVFAIL，`curl` 报
`Could not resolve host`。可复用经验：

1. **`route add -host <ip> <网关>` 不等于“这条路由走物理接口”**。它只记录下一跳；
   0/1 覆盖到网关本身（Air 网关 10.26.x 在 0–127 段）后，下一跳也被送进 TUN，
   /32 的目标跟着变成 utunN。必须 `-ifscope <物理接口>`；如果系统不接受，或装了以后
   `route -n get` 仍不选 en0，就先给网关加 `-interface en0` 的 /32，再 `via 网关`。
   **唯一可信的验收是 `route -n get`，不是 `netstat`。**
2. **`tun.auto-route: true` 会和脚本抢路由**。mihomo 在 TUN 起来后会重装 0/1 + 128/1，
   把先装的 /32 再改道一次；0.2.4 的“先装 /32、再起 TUN”顺序因此失效。0.2.5 改成
   `auto-route: false`，由脚本自己装；但这段在 Air 上没生效也没报错（见 4f）。0.2.6
   改回 `auto-route: true`，脚本轮询 `route -n get` 等两半都进 TUN 后，再装 /32。
3. **系统 resolver 不是 host route 能修的**。Tailscale 开“Override local DNS”时，
   `scutil --dns` 的默认 resolver 是 100.100.100.100；`100.64/10` 比默认路由更精确，
   DNS 报文根本不进 mihomo 的 TUN，`dns-hijack` 看不到。只给 mihomo 的 DNS 上游加 /32
   救不了 app/浏览器/curl。0.2.5 在连接期间把承载默认路由的网络服务 DNS 设为
   223.5.5.5/119.29.29.29，并保存 session 以便 stop 恢复；Tailscale 本身不改，只检测
   “100.100.100.100 是否是默认 resolver”并提示机主临时关掉。
4. **DNS 缓存/负缓存会晚于路由恢复**。Air 出现 `dig` 有答案而 `curl` 仍
   `Could not resolve host`。start、stop、start 失败都要
   `dscacheutil -flushcache` + `killall -HUP mDNSResponder`。
5. **旧 ClaudeGuard 服务可能也在管路由/DNS**。Air 上旧 `claude-guard-service`
   还在跑（`--mihomo-bin` 指向旧产品），`pgrep -fl mihomo` 只命中它。MVP 不能假定
   机器干净：start/app 都要预检并提示，**不要自动 kill**（root 服务，停不停是机主决定）。
6. **失败文案要保留脚本的 ERROR 行**。0.2.4 的 app 统一显示「启动 mihomo 失败」，
   机主看不到真正原因。osascript 会把 stderr 包成
   `0:137: execution error: ERROR: … (16)`，app 需要剥掉前缀/退出码，取出 `ERROR:` 行，
   并说明 mihomo 是否已停、要不要点「断开」。

## 4e. 连接失败后没网，怎么恢复（给机主的顺序）

1. 打开 app 点「断开」，输管理员密码。
2. 还不行，在 Terminal 跑
   `~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/Resources/stop-mihomo.sh`。
3. 再不行，关掉 Wi-Fi，等 5 秒再打开。
4. `scutil --proxy`：如果 HTTP/HTTPS/SOCKS 还是 `127.0.0.1:7890` 且 FlClash 没开，
   就在 app 里点「关闭系统代理」，或者把 FlClash 打开。
5. 最后才重启。

stop 的 `ifconfig destroy` 可能报 `SIOCIFDESTROY`（Air 实测），脚本会 fallback 到 `down`；
删不掉不影响上网，等重启回收。不要手改 0/1、128/1 路由，也不要删 Tailscale 路由。

## 4f. Air 0.2.5 实测：auto-route 关掉后 0/1 没装上，且没有报错（2026-12-14 13:38–13:39）

时间线（mihomo.log + 机主 `route -n get`）：

- 13:38:13 mihomo 启动，TUN `utun13` up，sniffer loaded。
- 13:38:17 系统 DNS session 保存并设为 223.5.5.5 / 119.29.29.29；
  223.5.5.5 / 119.29.29.29 / 192.0.2.217 的 /32 都装成 `-ifscope en0`，日志
  `survived TUN takeover`。
- **`0.0.0.0/1` + `128.0.0.0/1` 从未装上**：13:39:06/14/26 的 `route -n get 1.1.1.1` /
  `128.1.1.1` 都返回 en0；mihomo.log 在 host routes 之后既没有 0/1+128/1 成功行，
  也没有 ERROR 行。
- app 25 秒出口检查失败（116.237.168.77），自动断开；13:39:25 mihomo shutdown，
  DNS 恢复，utun13 消失。不是 watcher 抢跑：启动 20 秒后 1.1.1.1 / 128.1.1.1 仍是 en0。

可复用经验：

1. **不要让脚本维护“核心本来就会装”的路由**。0.2.5 把 `tun.auto-route` 关掉、自己装
   0/1 + 128/1，Air 上没生效也没报错；host routes 和 DNS session 却全对，说明问题
   就在这段私有路径。0.2.6 把 auto-route 交还 mihomo，脚本只做两件事：轮询
   `route -n get` 等它真的生效，再把 /32 用 `-ifscope` 钉在物理 NIC 上。
2. **“命令执行了”不等于“命令成功”，更不等于“查找选中”**。0.2.5 的失败无 ERROR，
   0.2.2 的失败是“netstat 有路由但 `route -n get` 不选”。唯一可信的验收始终是
   `route -n get`；超时后的 fallback 必须把命令 stdout/stderr 打进日志，仍失败就
   `exit 16`，不能静默继续。
3. **preflight 的“存在文件”不是“服务在跑”**。机主在 Air 上 `launchctl bootout` 后，
   `/Library/LaunchDaemons/com.claudeguard.service.plist` 仍然留着；任何只看文件
   是否存在的检测都会误报。0.2.6 明确用 `launchctl print system/<label>` + pgrep，
   并在 `--preflight-test` 里固定“plist 在但未加载 = 不警告”。


## 4g. Air 0.2.6 实测：128/1 被 en0 抢占，自检只测 lower-half 导致假绿（2026-12-14 14:03）

现场（机主 `route`/`netstat`/`curl` + app 窗口）：

- app 显示「已连接」，但 `route -n get 1.1.1.1` = utun13、`route -n get 128.1.1.1` = **en0**。
  `netstat -rn -f inet` 里只有 `128.0/1 -> 10.26.0.1 en0`，没有 `0/1` 行；启动日志
  13:59:09 曾打印 auto-route 两半都 -> utun13，之后 upper-half 被替换。
- Claude 实际 IP `160.79.104.10`（128/1 段）-> en0；`https://claude.ai/cdn-cgi/trace`
  返回 `ip=117.131.35.214 loc=CN`（上海直连）。app 只探 `ipinfo.io`（34.117.x，lower-half），
  拿到 `198.51.100.218`，于是误报。
- 连接期间系统代理被打开（HTTP/HTTPS/SOCKS `127.0.0.1:7890`）：
  no-proxy ipinfo `198.51.100.218`，走系统代理 `103.135.100.189`。
  `system-proxy-backup.json` 14:04:38Z 写入的内容是 `7890 enabled=true`，不是连接前全关。
- 断开后 mihomo/utun13/DNS/系统代理都恢复了，但 routing table 仍残留
  `128.0/1 -> 10.26.0.1 en0`；它不是 MVP TUN，但下一次连接会继续抢 upper-half。
- 0.2.6 的 watcher 用 `ps -axo comm=`（带前导空格）再 `grep -qx mihomo`，永远不匹配；
  这是测试脚本的问题，不是产品路径。

根因与 0.2.7 的对应：

1. **`route -n get` 的接口不是 /1 归属的证据**。正常默认路由和外来 `128.0/1` 都回答 en0；
   只有 `netstat` 里是否存在显式 `0/1` / `128/1` 条目、以及它的 Netif 能区分。0.2.7 在
   start 之前读这个，外来就 `exit 17`（fail closed），不删别人的路由；`route add` fallback
   发现 /1 被换到非 MVP 接口时也只 abort，不 delete。
2. **lower-half 的出口 IP 不能证明 upper-half**。`ipinfo.io` 在 0–127 段，`160.79.104.x`
   在 128–255 段；两半可以一真一假。0.2.7 连接后 60 秒窗口内同时看
   `route -n get 1.1.1.1` / `128.1.1.1`、ipinfo、以及 `claude.ai/cdn-cgi/trace`；
   trace 的 `ip` 必须是 `198.51.100.218`，`loc` 不是 CN，CN/HK/其它都 FAIL。
   直连对照：本机 `--claude-trace 198.51.100.218` 返回 `loc=CN`（rc=1），走 relay 的
   `--core-path-check` 返回 `ip=198.51.100.218 loc=SG`（rc=0），判据确实能区分。
3. **代理备份必须是“变更前”的状态，且不能跨 run 复用**。0.2.4 的 session 机制只解决了
   “不应用别的天的文件”，没解决“连接时复用启动时 adopt 的旧文件”。0.2.7 在 connect 的
   第一步就用 `beginSession()` 对所有网络服务做实时快照并覆盖写文件，之后才判断/关闭；
   代理本来开着时先提示机主点「关闭系统代理」，按钮复用这份快照，断开恢复 7890。
   两条流程有 stateful stubs：全关→全关、7890→7890。
4. **自己装的路由要有归属记录**。mihomo 的 auto-route 装的两半也算本 session 的；
   0.2.7 在成功前写 `routes-owned`（tun/iface/两个 half/所有 /32），stop 只删记录中且仍指向
   MVP TUN 的条目，外来 `128/1 -> en0` 只打印
   `WARN: 残留外来 128.0.0.0/1 … 可能泄漏（未删除）`。这既不会误删 FlClash/旧服务的路由，
   也不会再把残留悄悄留给下一次连接。
5. **测试脚本的 `ps` 前缀**：`ps -axo comm=` 在 macOS 上输出带前导空格，`grep -qx mihomo`
   不匹配。用 `grep -q '[[:space:]]mihomo$'` 或 `ps -axo comm= | sed 's/^ *//'`。

## 4h. Air 0.2.7 和非正式 0.2.8 现场（2026-12-14）

两半路由都在 utun13 时，Claude trace 仍可能返回 CN。仅凭这两条查询不能区分域名嗅探失败与更具体的路由绕过 TUN。117.131.35.214 位于 64/2，必须单独检查。0.2.9 的桩测还模拟了主机路由 change 误改父前缀的情况，启动脚本避免对未知归属的路由执行 change 或 delete。

另一次现场中，带 scope 的上游查询通过，两秒后普通查询却指向 198.18.0.1，mihomo 在第九秒退出。0.2.9 在切换 DNS 前先固定网关和上游，要求两种查询立即通过，随后再次检查。桩测让普通路由在首次 scoped 检查时消失，确认第二轮查询会阻止连接并恢复 DNS。

本机 mixed 测试以 117.131.35.214 为 SOCKS5 目标，分别用 TLS SNI 和 HTTP Host 传递 claude.ai。两次日志均命中 DomainSuffix(claude.ai) using PROXY，出口为 198.51.100.218 / SG。该测试覆盖域名恢复和中继链路。Air 的内核路由及真实 TUN 仍需机主验收。

## 4i. Air 0.2.9 网关误判（2026-12-14 15:41:25）

普通查询已选中 en0，脚本仍尝试给 10.26.0.1 加直连路由。再次查询得到 `<UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF,ROUTER>`，旧校验因缺少 STATIC 且带 IFSCOPE 中止并回滚。这里的 flags 描述直连邻居，单凭它们无法判定流量进入 TUN。

0.2.10 在添加前、添加后及延迟复查时只核对网关的实际出口。测试分别模拟子网直连、已有邻居、新增后仍返回同样 flags，检查 DNS 和代理双 scope 以及 stop 的清理范围。若上游普通查询进入 TUN，仍须回滚。

## 5. 旧代码里哪些路径故意没有复用

| 旧实现 | 为什么不复用 |
| --- | --- |
| Tauri v2 前端（`apps/desktop`） | MVP 要单文件、直接 `swiftc` 出包；不需要 WebView、不需要 npm |
| `guard-service`（root LaunchDaemon + JSON-RPC + peer 鉴权 + 事务锁） | 常驻 root 服务是旧产品的核心复杂度来源；MVP 只要一次性 `osascript` 提权 |
| `config-compiler`（订阅清洗、provider 剥离、策略组物化、IPv6/QUIC 拦截全量模板） | MVP 只放行固定白名单域名，不接个人订阅，没有不可信输入需要清洗 |
| 5 重运行时护栏 + Kill-Switch 状态机 | MVP 只做「连上后校验出口 IP」这一步，其余明确列为未做 |
| `mihomo.state.json` 孤儿回收、PID+启动时间校验 | MVP 用 pid 文件 + 命令行特征 kill，够 MVP 用；失效场景在 README 的「已知限制」里 |
| `packaging/`（pkg / NSIS / 服务安装 / 卸载恢复） | 本轮只交付一个 `.app` + zip，不做安装器 |
| 所有 Windows 代码/CI | 任务明确：只做 macOS |

保留复用的只有**格式与参数知识**：teamkey 的签名/加密格式、VLESS+Reality 参数组合、
mihomo v1.19.34 的 TUN/DNS 字段名、以及「探针走 ipinfo.io」这类经验。

## 6. 下次继续时的最短路径

1. 管理员在 DMIT 上确认机主 UUID 在 `sing-box` 的 vless inbound 里、且白名单含
   `ipinfo.io` + `iplocation.net` + `claude.ai`；必要时重新签发 teamkey（`teamkey-gen`）。
2. 机主先清掉 Air 上的遗留：`sudo launchctl bootout system/com.claudeguard.service`（plist 保留），
   确认无 `ClaudeGuardMVP/runtime.yaml` 进程；`netstat -rn -f inet | grep -E '^(0/1|128\.0/1)'`
   应无外来条目，必要时 `sudo route delete -net 128.0.0.0/1`（或 `0.0.0.0/1`）或重启；
   FlClash 退出、系统代理关闭。
3. 打开 0.2.7 app → 先跑 `--env`（foreign half routes / legacy service / routes-owned 应为 none）、
   `--preflight-test`（14 项）、`--dns-check`，再 `--selftest` + `--core-path-check`
   （后者要有 `claude trace: ok (ip=198.51.100.218 loc=SG)`），最后「连接」→ 输管理员密码。
4. 连接后 60 秒窗口内验证：`route -n get 1.1.1.1` / `128.1.1.1` 的 `interface` 都是新 utun
   （**两半都必须**），`netstat -rn -f inet | grep -E '^(0/1|128\.0/1)'` 两半都在，
   `curl --noproxy '*' -sS https://claude.ai/cdn-cgi/trace` 必须是
   `ip=198.51.100.218`、`loc=SG`；CN/HK 都算失败。再看
   `route -n get 223.5.5.5` / `192.0.2.217` 仍是 en0，以及 `dig ipinfo.io` 有无应答。
5. 绿了以后「打开 iplocation.net」确认 `198.51.100.218`；再点一次「检查出口」复核
   （现在会同时打印 Claude trace 的 ip/loc）。
6. 「断开」后再看两条 /1 路由是否消失、utun 是否消失（destroy 报 SIOCIFDESTROY 时 down 也算）、
   `tun.name`/`routes-owned`/`runtime.yaml` 是否被删、系统代理是否回到连接前的状态；
   若日志有 `WARN: 残留外来 128.0.0.0/1 …`，把整行和 netstat 发回。
7. 任何一步不对，先看 `last-connect-diagnostics.txt` 与窗口里的 log tail，
   再用 `--env` / `--diagnostics` / `--selftest` / `--claude-trace` 收集状态。

## 0.3.0 CLI（2026-12-14）

- 从 0.2.10 的 34314a3 生成同源起停逻辑，保留 on-link/scoped 网关判断。CLI 版剥离用户目录初始化、chown 和按进程命令行批量停止的兜底逻辑。用户可写的 YAML 单做属主检查不足以作为免密 root 的可信输入，故在 root 隔离目录用签名文件重新生成并比对。
- 本机旧服务在运行，未停止，也未修改系统代理、DNS、路由或 sudoers。用户态 check 得到 198.51.100.218，Claude trace SG 通过。实际管理员安装、免密起停和网络恢复仍需 Air 验收。
- macOS 自带 Bash 的 set -e 对独立的双括号条件没有可靠退出行为。关键授权判断显式退出，安装桩在最终校验失败时复核旧规则、旧 helper 和首次安装清理。真实 visudo 可用普通用户检查临时规则。
- 路由桩测并行复跑 38 个场景，316 项断言通过。CLI 测试同时覆盖真实 visudo 语法检查、安装/卸载拒绝时的 JSON、签名配置一致性和篡改拒绝。权限位在临时目录验证，真实 root 所有权和普通用户不可写性仍以 Air 验收为准。
- 交付包 ClaudeGuardMVP-0.3.0.zip 的 SHA-256 为 `f8dfdba19fe9d532bcb8d33114bc367b2d18c797e8f28e31adc1e22ac105a722`。
- 0.3.0 文档补包 `ClaudeGuardMVP-0.3.0-docs.zip` 的 SHA-256 为 `9cac538794884a8f013f2d1a1bb9b1cd59b8583e02d78ad9e29884b1a32c330a`。原始标签对应首包。补包把 README.md、VERIFY.md 放到签名范围内的 `Contents/Resources/docs/`，构建时从 ZIP 逐字节比对两份文档。解压后签名、CLI 帮助和 selftest 均通过。

## 0.2.11 · 普通查询也可能返回 IFSCOPE

Air 在 16:13:20 报 `expected en0 via 10.26.0.1 (unscoped; scoped only)`。当时 223.5.5.5 的实际出口已经是 en0。普通查询描述调用方式，结果里的 `IFSCOPE` 描述内核选中的路由，两者可以同时成立。

添加时仍优先经物理网关安装 scoped 主机路由，普通查询未选中物理接口时再补普通主机路由。验证时分别模拟普通 socket 和绑定物理接口的 socket，检查两者的实际出口。回归测试要区分普通查询能选中 scoped 路由和仅绑定查询能选中它的情况。后者若补路由失败，普通流量仍走 TUN，必须回滚。清理仍按记录的路由归属和下一跳核对。

## 0.3.1 CLI（2026-12-14）

- 合并 0.2.11 的 407566c。构建号 14，`ClaudeGuardMVP-0.3.1.zip` 的 SHA-256 为 `6bf97d0474d9ab5fe406c0c7b5272d7b79911f63faa5b93a974b9315be9837df`。
- 39 个路由场景共 340 项断言全过。另取解压包中的 start-body 和 stop-body，替换为临时目录、测试用户属主检查及模拟网络工具，复跑 Air 直连和经网关两种 IFSCOPE 场景，24 项均通过。CLI 测试比对四个路由函数与源码，防止旧 helper 混入。
- ZIP 解压、文档比对、签名、CLI 自检、安装回滚桩测通过。用户态 check 返回 198.51.100.218，Claude trace SG 通过。尚未实际安装 helper，等待 Air 完成 0.2.11 真机验收。

## 0.2.12 · 已识别域名的 QUIC 仍可能直连

Air 日志包内 app 版本为 0.3.1 build 14，仓库修复基线为 0.2.11。原始 mihomo.log 的 SHA-256 为 `231fe83b4391c9d325142e582bc324719d79b8dc17fa0bae92af554e76e1ef2e`。同一域名的 TCP 58839 命中 DomainSuffix，UDP 55176、50328 命中 Match using DIRECT。停机后 runtime.yaml 已删除，无法直接核实当时的全部配置。

用同一内核和 OpenSSL QUIC Initial 做对照，`udp: false` 时先嗅探出 claude.ai，随后出现 `PROXY UDP is not supported`，再落入 DIRECT。设为 true 后命中 DomainSuffix 并收到真实中转的 QUIC 回包。这个实验解释了为什么增加嗅探规则仍可能泄漏。trace 的 ip 字段代表被观察到的出口，不能单凭它反推 DNS。中转按域名放行，裸 IP 命中代理也可能被拒绝。

TUN 日志改为 debug。系统日志中的 `Claude trace window` 只表示探测期间出现的匹配行，并发请求可能共用该窗口。断开仍删除原始配置，失败快照另存不含 proxies 段的配置供复查。

## 0.3.2 CLI（2026-12-14）

- 合并 0.2.12 的 7f72f6e，构建号 16。交付包 `ClaudeGuardMVP-0.3.2.zip` 的 SHA-256 为 `018fbe1c28f982a4ddc29c7dea4c5ed2090e4bb30eb1ec8c1d4cdf4cbb396240`。
- 解压后签名、文档、CLI 桩测通过。独立验签程序接受新配置并拒绝改回 UDP 关闭的配置。CLI 探针使用 session 日志，脱敏测试确认保留 TCP、UDP、DomainSuffix 和 PROXY/DIRECT，省略原文。路由 340/340、预检 19/19、代理会话 17/17、trace 16/16、连接保护 9/9、两组 SNI/Host 各 11/11。
- 用户态 check 出口为 198.51.100.218，Claude trace SG 通过。QUIC 对照先复现 UDP 关闭时的 DIRECT，再用真实中转收到 1200 字节回包，日志命中 `DomainSuffix(claude.ai) using PROXY`。该测试仅检查 QUIC Initial 回包和分流，未完成 HTTP/3 trace。未执行真实安装，仍等 Air 0.2.12 验收。

## 0.2.13 · IPv4 验收遗漏双栈流量

Air 20:27 的 IPv4 三个探针均走 utun13，Claude trace 仍返回 IPv6 / CN。禁用 mihomo 的 AAAA 应答无法阻止系统缓存、其他解析器或应用直接使用 IPv6。原有 trace 检查正确阻止了连接成功。

本版在新 utun 建立两条 IPv6 拒绝路由。验证时同时读接口和 REJECT 标志，防止仅凭 utun 名称误判。mixed 端口实验还发现，嗅探出 claude.ai 后，域名会取代原 IPv6 目标，进入 PROXY 并返回 SG。因而裸 IP 规则只能兜底，双栈系统仍需在内核路由层拦截。M1 未起真实 TUN，Air 仍待授权验收。

20:34 观察到退出后系统代理已回 ON 7890、备份已删除，无法据此推断拒绝连接时是否有文件。代码中先写入快照再拒绝连接，本版删去对文件存在的提示，补齐只关闭代理就退出的恢复路径，并在恢复后回读校验。

## 0.3.3 CLI（2026-12-14）

- 合并 0.2.13 的 f31e8b3，构建号 17。交付包 `ClaudeGuardMVP-0.3.3.zip` 的 SHA-256 为 `c0011dd21474729aa0334693b52d20559600aac2d22b86826852cf69c923ff9f`。
- CLI 在返回连接成功前核验本轮 utun 的三个 IPv6 拒绝查询，启动随会话结束的普通用户复核进程。每五秒复查一次，异常时取得 CLI 锁并再对会话编号，避免停止新会话。安装目录中的起停逻辑和验签程序必须与当前包一致，旧 helper 需在获准后更新。
- 路由 40 个场景共 352 项通过。解压包起停脚本在桩环境中另跑 IPv6 冲突、接口逃逸、缺 REJECT 和正常起停，55 项通过。CLI 隔离测试覆盖健康一轮后撤销 REJECT、自动请求 stop、代理端口回读不符保留备份及重试。签名、文档、自检、预检 19 项、代理备份 17 项、代理会话 18 项、trace 20 项、连接保护 9 项、报错 5 项、两组 SNI/Host 各 11 项通过。
- 真实用户态 check 和 mixed IPv6 目标的 HTTP Host、TLS SNI 均返回 198.51.100.218 / SG，两次 QUIC Initial 各收到 1200 字节，裸 IPv6 UDP 命中 REJECT。未测完整 HTTP/3 或真实 root TUN，等待 Air 0.2.13 验收后再安装。

## 0.3.4 CLI（2026-12-14）

- Air 上的 0.3.3 两次安装均在 1–2 秒内返回通用错误，未出现系统授权框。原代码只调用 sudo -k，未配置 TTY 或图形授权机制，并且丢弃了命令错误。现改为同步调用 osascript，安装和卸载使用系统授权，脚本参数逐一引用。改用调用者 UID 核对控制台身份，提权后不再假设存在 SUDO_UID。start 和 stop 仍用 sudo -n。
- 验收包 `ClaudeGuardMVP-0.3.4.zip` 构建号 18，SHA-256 为 `a802d98a74ff0aeb2c280d49e3b6fb585ac15d239dc9385dd3f6e7384288c9fa`。解压签名、文档和 CLI 自检通过，用户态 check 为 198.51.100.218 / SG。
- 生产授权脚本通过 osacompile。临时测试副本移除实际提权，关闭标准输入，用真实 osascript 验证路径引用、等待、取消、安装和卸载。真实 visudo 校验临时规则，桩测覆盖 UID 不符、helper 和规则权限不符、可写性检查失败、全局配置校验失败及回滚。生产安装器在提交前还会以控制台用户检查实际写权限。未在本机或 Air 执行真实管理员安装，密码框和真实安装结果由机主验收。

## 0.3.5 CLI（2026-12-14）

- Air 上 0.3.4 的 CLI 复用了 GUI 的路由归属判断，读错了会话目录。现在只排除运行中 CLI 会话在 routes-owned 登记、且与活动 TUN 匹配的前缀。另一个接口上的同一前缀和同一接口上未登记的前缀仍报警。启动前存在冲突时仍拦截。
- 旧版复用 app 主程序派生复核进程，只检查过瞬时存活。代码在初始化 NSApplication 前分派 CLI，未发现显式打开旧版 GUI 的调用。缺少现场 PID 79369 的父进程、路径和启动参数，无法确认 0.2.13 GUI 的来源或旧复核进程消失的原因。
- 独立 guard-cli 通过当前用户的 launchd 登录会话运行每 5 秒一次的复核。启动要等两轮成功，状态核对会话、进程、命令行和心跳时效。隔离桩测使用真实的临时用户任务，模拟提权、网络与路由，覆盖安装、启动、独立 status、脱敏日志、手动停止、撤销 REJECT 后自动恢复和卸载。启动退出后 2 秒监控仍在，下一轮计数增长，GUI 进程集合未变，停止后无测试任务残留。
- 构建号 19 的 ClaudeGuardMVP-0.3.5.zip SHA-256 为 fe87900b9edd875a08017e6b1829ee22ea0cdf0d7b9da13c6fb1c176c276bf85。解压签名、文档一致性、自检通过，用户态 check 返回 198.51.100.218 / SG。真实管理员安装、TUN 及 Air 桌面会话仍待机主验收。

## 2.x 冻结与 3.x 跨版本迁移收口（2026-12-14）

- **维护线口径**：2.x 线（`mvp/mac-tun`，最终提交 `f31e8b3` / `mvp-0.2.13`）已冻结，不再发布修复包；后续仅在 3.x 线（`mvp/cli`）持续维护，待桌面界面整合后统一核定 `0.3.6`（构建号 20）。
- **迁移核对结论**：`mvp/app/Resources/{start,stop}-mihomo.sh` 与 `mvp/tests/{route_cleanup_test.py,air_trace_test.py}` 在 3.x 与 0.2.13 保持同源，`mvp/app/main.swift` 为 0.2.13 纯超集；3.x CLI 独立控制面补齐了 6 项缺口（Gap A–F）：(A) `start` 失败及 `monitor` 自动停机前落盘脱敏 `cli-last-diagnostics.txt`（0600，省略 `proxies:` 段并脱敏 UUID）；(B) 过期/损坏 `cli-proxy.json` 隔离为 `.stale` 而不套用，同时保留仍待恢复的有效备份；(C) 复用 `launchMonitor()` 既有等待窗口在返回成功前复查 `1.1.1.1`/`64.1.1.1`/`128.1.1.1`、物理路由与外来路由（不增固定等待）；(D) `AgentCLI` 补 `umask 077` 与 `0600` 权限、全服务代理校验、`status` 动态涵盖 `routes-owned` 目标与 `dnsSession`/`routesOwned`/`tailscaleDnsOverride`、残留会话告警、helper 退出码 `10..20` 分阶段提示，以及无头 `dns-check`/`claude-trace`/`sniffer-ip-test` 子命令；(E) `route_cleanup_test.py --cli-bodies` 对打包生成的真实 `start-body`/`stop-body` 全量复跑 2.x 路由/清理/DNS/IPv6 回归；(F) 文档明确 2.x 冻结、只维护 3.x。

## 0.3.6 GUI 改版与 3.x 统一发布（2026-12-14）

- 整合 3.x 桌面连接窗口改版与 2.x→3.x CLI 迁移收口（`ab2c7095`），构建号 20。桌面端采用 380×360 pt 原生 SwiftUI/AppKit 浅深自适应单窗，状态、出口、团队密钥（含行内「更换…」）与单一主操作按规格逐字文案与原位恢复落地；「帮助 → 诊断…」默认关闭且仅保留四项（最近结果、检查出口、快速自检、打开 iplocation.net ↗），手动网络探针与原始日志下沉 CLI，保留 CLI 全部功能与既有自动校验、授权、teamkey 导入更换及连接逻辑。
- 正式包 `~/Downloads/ClaudeGuardMVP-0.3.6/ClaudeGuardMVP-0.3.6.zip`（21639689 字节）SHA-256 为 `db8dedd932f059187e106a2d7385d0d2f7b789cfc6e3f9232442e3dbc2cf505d`，主二进制 SHA-256 为 `4add6328cbecf8c06a8021abf15dd9f5e34c8771cbf5bd63ef99968e5e73a863`。解压后 `Info.plist`（0.3.6 / 20）、ad-hoc 签名、无构建机路径与无敏感信息检查均通过，原有 0.3.5 包未覆盖。
- 回归结果：`--ui-state-test` 29/29、`--preflight-test` 19/19、`--claude-trace-test` 20/20、`--connect-guard-test` 9/9、`--proxy-backup-test` 17/17、`--proxy-session-flow-test` 18/18、`--failure-message-test` 5/5、`--selftest` PASS、`route_cleanup_test.py` 源码 352/352 与 `--cli-bodies` 352/352、`cli_test.py` 全过。真实 App 视图渲染覆盖浅色待机/已连接、深色连接中/断开失败、浅深诊断面板、高对比长警告、减动态与本机实态；真机管理员起停、VoiceOver 与键盘人工复核待 Air 验收。
