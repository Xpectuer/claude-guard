# Claude Guard MVP（macOS，MVP 分支 `mvp-0.1`）

一句话：一个最小可用的 macOS 客户端，用 mihomo TUN 把 Claude 相关域名经 `VLESS + Reality`
转到已有的 DMIT 香港中转，再经新加坡固定出口落地；不开系统代理、不注入任何代理环境变量。

本目录是**全新实现**，没有复用旧产品（Tauri UI + guard-service + JSON-RPC）的代码路径，
旧 crates/apps/packaging 一律未改。

```
mvp/
├── app/main.swift                  # 全部 App 逻辑（单文件，SwiftUI + CryptoKit）
├── app/Info.plist                  # bundle id com.claudeguard.mvp，min macOS 13
├── app/Resources/start-mihomo.sh   # root 启动脚本（固定路径，无参数）
├── app/Resources/stop-mihomo.sh    # root 停止脚本（固定路径，无参数）
├── build.sh                        # swiftc 直出 .app + 签名 + zip
├── README.md                       # 本文件
├── EXPERIENCE.md                   # 既有链路/探测经验与本轮实测结论
└── VERIFY.md                       # 真机 5 步验收清单
```

## 范围（MVP）

做到：
- 单个 TUN 入口，规则只放行 Claude 域名 + `ipinfo.io` + `iplocation.net`，其余 `MATCH,DIRECT`。
- `.teamkey` 在本进程内验签 + 解密，明文只留在内存和 `chmod 600` 的运行时文件里。
- 连接前自动用 `mihomo -t` 校验生成的配置；连接后 25 秒内轮询出口 IP 并比对 `expected_exit_ip`。
- 系统代理、其它 TUN/utun、teamkey 缺失/非法都会在界面上直接警告；
  「关闭系统代理」会先备份各网络服务的代理状态，「恢复系统代理」可一键还原。
- 断开 = 用固定脚本 kill 掉跑我们 `runtime.yaml` 的那个 mihomo，并删除 `runtime.yaml`。

明确不做（MVP 范围外）：
- 只支持 macOS。没有 Windows 代码、CI、打包。
- 不做 FlClash/个人机场共存，不接管、不修改其它代理软件的配置，只检测并警告。
- 不做个人订阅合并、策略组、测速、自动故障切换、多落地负载均衡（服务端只有一个新加坡固定出口）。
- 不做 kill-switch 守护进程、launchd 常驻服务、IPC、`.pkg`/公证、自动更新。
- 不做 IPv6 接管（`ipv6: false`），也不做 QUIC 拦截；见「已知限制」。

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
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app.zip   # 构建时打印 sha256
```

自定义路径：`MIHOMO_SRC=... ADMIN_PUB_SRC=... OUT_DIR=... ./build.sh`。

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
4. 等到状态变成「已连接（出口 163.61.199.95）」，点「打开 iplocation.net」，
   页面显示的 IP 应是 `163.61.199.95`（新加坡固定出口）。
5. 用完点「断开」：会再次要密码，停掉 mihomo、删除 `runtime.yaml`、状态回到「未连接」。

详细判据见 [VERIFY.md](VERIFY.md)。

## 连接时具体做了什么

1. 读取 teamkey（Ed25519 验签 → AES-256-GCM 解密），明文只在内存。
2. 生成 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml`（`chmod 600`），内容：
   单个 `vless` 代理 `PROXY`（tcp + tls + `xtls-rprx-vision` + reality-opts，`udp: false`）、
   `tun`（`gvisor` / `auto-route` / `auto-detect-interface` / `mtu 1500` / `dns-hijack any:53` /
   `strict-route false`）、fake-ip DNS（`198.18.0.1/16`，直连解析走 `223.5.5.5`、`119.29.29.29`,
   `proxy-server-nameserver 223.5.5.5`、`ipv6: false`）、规则（每个 Claude 域 +
   `ipinfo.io` + `iplocation.net` → `PROXY`，末尾 `MATCH,DIRECT`）。
   不监听任何 mixed/socks/http 端口，不写 PAC。
3. 用 `mihomo -t` 校验配置；失败立刻报错并删掉 `runtime.yaml`。
4. `osascript … with administrator privileges` 执行 bundle 内的 `start-mihomo.sh`
   （脚本内路径构建时写死，不接受任何用户参数）；脚本自己再校验一次配置，
   以 root 起 mihomo，pid 写进 `mihomo.pid`，日志写 `mihomo.log`。
5. 每 2 秒请求一次 teamkey 的 `probe_urls`（URLSession，`connectionProxyDictionary = [:]`，
   完全绕开系统代理和代理环境变量），最多约 25 秒；等于 `expected_exit_ip` 才显示已连接。

运行时文件（都在 `~/Library/Application Support/ClaudeGuardMVP/`）：

| 文件 | 权限 | 说明 |
| --- | --- | --- |
| `runtime.yaml` | 600 | 生成后立即校验；断开时删除 |
| `mihomo.pid` | root | 只用来精确 kill 我们自己的进程 |
| `mihomo.log` | 600 | mihomo 输出，界面在错误时显示尾部几行 |
| `engine/` | 700 root | mihomo 的 `-d` 工作目录（cache.db 等） |
| `system-proxy-backup.json` | 600 | 「关闭系统代理」前的逐服务快照，「恢复系统代理」后删除 |
| `validate/` | 700 | 生成配置的 `mihomo -t` 校验目录 |

## 安全边界

- 不在仓库、文档、日志、界面里出现明文凭据；解密值只在内存。
- `admin.pub` 是验签公钥（非私密），从本机 admin 目录取，不进 git。
- 两个 helper 脚本不接受参数，只按写死路径操作；停止脚本只 kill 命令行里含
  `ClaudeGuardMVP/runtime.yaml` 的进程，不会误杀 FlClash/ClashX/旧 ClaudeGuard 守护进程。
- App 无 App Sandbox，ad-hoc 签名，仅供本机 MVP 使用，不对外分发。

## 支持用 CLI（排障用）

```sh
APP=~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP
$APP --selftest [teamkey]     # 验签+解密+生成 TUN 配置+mihomo -t，打印脱敏摘要
$APP --env                    # 系统代理 / 默认路由接口 / TUN 冲突 / mihomo 是否在跑
$APP --probe https://ipinfo.io/ip   # 不走代理的探测，直接打印出口 IP
$APP --core-path-check [teamkey]    # 免管理员快速自检：mixed 端口起 mihomo → 探针 → 比对出口 IP
$APP --proxy-status | --proxy-off | --proxy-restore
$APP --snapshot-ui out.png [--with-quick-check]  # 进程内自绘窗口截图（无屏幕录制权限时也可用）
```

## 已知限制（2026-12-13 实测）

1. **机主自己的 UUID 目前不被服务器接受**：REALITY 认证通过，VLESS 首包后服务端直接关闭连接
   （带/不带 `xtls-rprx-vision` 都一样）。同一台服务器、同一 Reality 公钥下用 QA 身份实测
   `https://ipinfo.io/ip` → `163.61.199.95`、`https://claude.ai/login` → 403（Cloudflare 挑战），
   说明链路本身正常，问题在服务器上的成员 UUID。需要管理员在 DMIT 上恢复/重签后再试。
2. **`iplocation.net` 对 QA 身份不在白名单**：经同一隧道访问在首包后被服务端关闭；
   机主身份恢复后按 SPEC 的白名单（含 `iplocation.net`）应可直连。客户端已把它写进 `PROXY` 规则。
3. 本构建环境**没有执行过一次真实 TUN 起停**：需要管理员密码，按任务约束没有尝试提权。
   首次「连接/断开」由机主本人完成。
4. DNS 固定用国内 `223.5.5.5 / 119.29.29.29`（MVP 简化，未按 `dns_profile` 切换）。
5. 没有 IPv6 接管、没有 QUIC 拦截：`ipv6: false` 时 mihomo 不建 IPv6 路由，双栈网络下
   非 Claude 的 IPv6 流量走物理网卡直连（对 Claude 站点影响取决于站点是否启用 IPv6）。
6. 只有一轮探测、没有后台巡检：断开或隧道中途失效时界面不会自动变红，需要手动「检查出口」。
7. 「关闭系统代理」不弹管理员授权，直接改各网络服务；它只备份自己改之前的快照，
   不做「退出时自动恢复」——需要恢复时点「恢复系统代理」。
