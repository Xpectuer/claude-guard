# 经验总结：已有链路、踩过的坑、本轮实测

> 说明：原始那份「TUN 转发方案」附件在本轮不可用（任务里明确写了拿不到）。
> 下面的设计依据是仓库 `SPEC.md` §0/§5/§6 + `docs/qa/` 既有记录 + 本轮在本机的实测，
> 不把附件里的结论当事实。

## 1. 链路长什么样（来自 SPEC §0，未改动）

```
本机 mihomo TUN ──VLESS + Reality(TCP 443, xtls-rprx-vision, SNI www.icloud.com)──▶
DMIT 香港中转(sing-box 1.12+，每人独立 UUID，白名单路由 → out-wg，末尾 reject) ──WireGuard UDP 51820──▶
新加坡落地（唯一主节点，固定出口 163.61.199.95）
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
   25 秒内拿到 `expected_exit_ip` 才算绿，其它情况如实报红/报错。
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
| `https://ipinfo.io/ip` | 首包后服务端关闭（curl 35） | **`163.61.199.95`** |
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
   `ipinfo.io` + `iplocation.net`；必要时重新签发 teamkey（`teamkey-gen`）。
2. 机主先清掉 Air 上 0.2.2 的残留：`ClaudeGuardMVP.app/Contents/Resources/stop-mihomo.sh`，
   确认无 `ClaudeGuardMVP/runtime.yaml` 进程、`route -n get 1.1.1.1` 回 en0。
3. 打开 0.2.3 app → 「连接」→ 输管理员密码。验收不看 `netstat`，看
   `route -n get 1.1.1.1` / `128.1.1.1` 的 `interface` 是否为新 utun，
   以及日志里有没有 `routes: … (route -n get verified)`。
4. 绿了以后「打开 iplocation.net」确认 `163.61.199.95`；再点一次「检查出口」复核。
5. 「断开」后再看两条 /1 路由是否消失、utun 是否消失、`runtime.yaml` 是否被删。
6. 任何一步不对，先看 `last-connect-diagnostics.txt` 与窗口里的 log tail，
   再用 `--diagnostics` / `--env` / `--selftest` 收集状态。
