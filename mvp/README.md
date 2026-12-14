# Claude Guard MVP（macOS，MVP 分支 `mvp-0.2.2`）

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
~/Downloads/ClaudeGuardMVP-20261213/ClaudeGuardMVP-0.2.2.zip   # 版本号取自 Info.plist，构建时打印 sha256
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
   （脚本不接受任何用户参数；`RUNTIME_DIR` 在运行时由控制台用户推导，见上一节）；
   脚本自己再校验一次配置和 `runtime.yaml` 的 owner，以 root 起 mihomo，pid 写进
   `mihomo.pid`，日志写 `mihomo.log`。0.2.2 起用 `</dev/null >>"$LOG" 2>&1 &` 直接后台启动，
   **不再经过 `nohup`**（无 tty 下 macOS `nohup` 会 `can't detach from console` 并拒绝 exec），
   见「0.2.2」一节。
5. 每 2 秒请求一次 teamkey 的 `probe_urls`（URLSession，`connectionProxyDictionary = [:]`，
   完全绕开系统代理和代理环境变量），最多约 25 秒；等于 `expected_exit_ip` 才显示已连接。

运行时文件（都在 `~/Library/Application Support/ClaudeGuardMVP/`）：

| 文件 | 权限 | 说明 |
| --- | --- | --- |
| `runtime.yaml` | 600 | 生成后立即校验；断开时删除 |
| `mihomo.pid` | 644 root | 只用来精确 kill 我们自己的进程；644 让 app 能读 |
| `mihomo.log` | 600，owner = 控制台用户 | mihomo 输出；root 创建后立即 `chown` 给控制台用户，界面才能显示尾部 |
| `engine/` | 700 root | mihomo 的 `-d` 工作目录（cache.db 等） |
| `system-proxy-backup.json` | 600 | 「关闭系统代理」前的逐服务快照，「恢复系统代理」后删除 |
| `validate/` | 700 | 生成配置的 `mihomo -t` 校验目录 |

## 安全边界

- 不在仓库、文档、日志、界面里出现明文凭据；解密值只在内存。
- `admin.pub` 是验签公钥（非私密），从本机 admin 目录取，不进 git。
- 两个 helper 脚本不接受参数，只按写死路径操作；停止脚本只 kill 命令行里含
  `ClaudeGuardMVP/runtime.yaml` 的进程，不会误杀 FlClash/ClashX/旧 ClaudeGuard 守护进程。
- App 无 App Sandbox，ad-hoc 签名，仅供本机 MVP 使用，不对外分发。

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
   `$APP --core-path-check`，都应 PASS 且出口 `163.61.199.95`。
3. 点「连接」输密码：**不应再出现 `nohup: can't detach from console`**；成功则
   「已连接（出口 163.61.199.95）」，失败则窗口里应能看到 `mihomo.log` 尾部。
4. 点「断开」，确认 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml` 消失、无残留 mihomo。

## 0.2.1（2026-12-14）：跨用户路径修复

0.2.0 的 app 只在构建它的那个用户下能用（见「跨用户路径规则」）：M1 上构建的 bundle
把 `/Users/zhengjiaye/…` 写死在两个 root helper 里，Air（用户 `zhengjy`）点「连接」就报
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
| 免管理员核心链路 | `--core-path-check <机主 teamkey>` | PASS，`127.0.0.1:17890` mixed → `ipinfo.io` → `163.61.199.95`，退出 0 |
| bundle 内构建机路径 | `grep -R -a '/Users/zhengjiaye' ClaudeGuardMVP.app` | 0 命中（构建脚本里同类断言已在装配阶段执行） |
| helper 脚本真实执行 | 用 `--gen-test-config` 生成 mixed 配置放进运行时目录，再跑 bundle 里的两个脚本 | `started pid …` → 幂等 `already running` → `stopped`；`mihomo.pid` 为 644，`engine/`、`runtime.yaml`、`mihomo.log` 清理干净 |
| 跨用户模拟 | 把脚本里的控制台用户置为 `zhengjy`/`root`/`a b` | 分别 `runtime.yaml missing (looked in /Users/zhengjy/…)` 退出 12、`cannot determine console user` 退出 10 |

未在本机验证的：以 root 真实起停 TUN（要管理员密码，本轮约束不许提权），因此
`chown` 日志给控制台用户、`runtime.yaml` owner 校验这两条只在代码层核对过，需要在 Air 上跑一次「连接/断开」确认。

### Air 复测入口

1. Taildrop 收到 `ClaudeGuardMVP-0.2.1.zip`（**不要再传 teamkey**，Air 上已有）。
2. 解压到 `~/Downloads`，`sha256` 应为上面的 `2ed86f62…6e462e63`；首次打开若被拦，右键「打开」。
3. 先跑两条免管理员检查（`APP=…/ClaudeGuardMVP.app/Contents/MacOS/ClaudeGuardMVP`）：
   `$APP --selftest`、`$APP --core-path-check`，都应 PASS 且出口 `163.61.199.95`。
4. 点「连接」输密码：修复后应不再出现 `runtime.yaml missing (12)`；成功时状态是
   「已连接（出口 163.61.199.95）」，失败时窗口里应有可读的 `mihomo.log` 尾部。
5. 点「断开」，确认 `~/Library/Application Support/ClaudeGuardMVP/runtime.yaml` 消失。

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

## 已知限制（2026-12-13 实测，2026-12-14 复核）

1. ~~机主自己的 UUID 目前不被服务器接受~~ **2026-12-14 复核已恢复**：同一台 DMIT、同一 Reality
   公钥下，`--core-path-check` 用机主 teamkey 实测 `exit ip: 163.61.199.95`（PASS，小于 2 s）。
   之前（2026-12-13）是 REALITY 认证通过、VLESS 首包后服务端直接关闭；服务端侧已修。
   仍缺的是**真实 TUN 形态的端到端复测**，留在 Air 上做。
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
