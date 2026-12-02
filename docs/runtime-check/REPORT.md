# Runtime Check 报告

本轮交付 **4 张地图、26 项功能、4 个 CLI checker、自足项目技能/helper 及脱敏运行证据**。
授权试跑 C-0001～4 全部 PASS，合计 48 条断言；19 项功能有自动检查，另 7 项 UNVERIFIED。
这只覆盖下表声明的夹具判据，产品 QA 仍未完成。本阶段按需运行，未加入 CI。

## 输入与基线

- 项目根：`/Users/zhengjiaye/orca/workspaces/claude-guard/claude-guard-qa-ci`，分支 `Xpectuer/claude-guard-qa-ci`。
- HEAD：`6a5a20322dc653c7f08966a21f704bdc8fdd37f6`；产品源码基线：
  `70e42b63c2a40cdd8821e490c7b5d78ee127f587`。两者差异只有原 QA 计划、EVIDENCE 与 CI workflow。
  相对 HEAD 的产品代码、SPEC、Cargo.toml/Cargo.lock 与 workflow 无改动。
- 上次 runtime 基线：无。无旧地图/索引/同名无关技能。首次完整功能挖掘，保留以后增量维护的稳定编号。
  [inventory-before.json](evidence/inventory-before.json) 的 baseline=missing、recheck_all=true，
  原因为缺索引及追加产物排除范围；36 项当前工作树文本全部纳入。
- 首次默认 inventory 的 38 项中，`docs/qa` 两份旧派生产物不是功能来源，后续显式
  `inventory --exclude docs/qa` 与 `index.scope.exclude=["docs/qa"]` 一致。
  QA 文档仍读取以核对证据，未隐藏任何项目源码/产品文档。
- 实际排除：`.git`、`target`（VCS/构建）；`docs/qa`（旧 QA 产物）；
  `docs/runtime-check`、`scripts/runtime-check`、`.agents/skills/runtime-check`（自身产物）。
  无未读取项、二进制资料、越界链接或源文件删除。默认其他排除目录完整列表在 inventory JSON。
- 初始工作树干净；交付包含未提交的运行时资产和 TEST-PLAN v2。完整输入逐文件、入口注册与实现链见
  [SOURCE-REVIEW.md](SOURCE-REVIEW.md)。输入清单 SHA-256 与资产摘要见 [index.json](index.json)；
  不把“完整挖掘”解释为完整分支审计或全部运行覆盖。
- fixture 是独立 Cargo workspace，引用当前仓库的真实库，未新增产品 workspace 成员。
  fixture Cargo.lock 的 registry 包版本/校验和均为产品锁文件子集，无联网安装/升级。

## Feature Map 变化

- 新增：F-0001～F-0026，共 26 项。
- 修改（三字段前后差异）：无；移除：无；移动：无；未变旧条目：无；退役编号：无。
- 地图：[团队凭证](maps/credentials.md)、[配置编译](maps/compiler.md)、
  [本地服务与 IPC](maps/service.md)、[下载、探针与系统集成](maps/network.md)。
- 每项恰好 feature/reach/proof；运行结论只在本报告。文档声明但缺实现的 UI/安装器不伪造入口。

## Checker 变化

全部为首次新增；修改旧 checker：无；移除：无。

| Checker | 项目根下实际命令 | 独立夹具与可观察结果 |
| --- | --- | --- |
| C-0001 | `python3 scripts/runtime-check/check_cli.py` | 真实 teamkey-gen 子命令的文件、退出码、JSON 摘要、覆盖拒绝；daemon 绝对路径前置错误 |
| C-0002 | `python3 scripts/runtime-check/check_rust.py compiler` | 真实编译 API 的 YAML 结构/顺序，校验程序替身下的原子替换与保留旧字节，Geo 摘要匹配/拒绝 |
| C-0003 | `python3 scripts/runtime-check/check_rust.py ipc` | 真实 Unix socket/peer 检查/11 方法分发；合成 EnvOperations、probe、受管子进程与回环控制器 |
| C-0004 | `python3 scripts/runtime-check/check_rust.py network` | 严格 fetcher 拒绝且 0 连接、静态输入语义不变、真实回环 HTTP 探针主备/错误出口、文本/profile 正反样本 |

共有脚本为 [common.py](../../scripts/runtime-check/common.py)，Rust 夹具为
[fixture/src/main.rs](../../scripts/runtime-check/fixture/src/main.rs)，协议控制样本为
[selftest_protocol.py](../../scripts/runtime-check/selftest_protocol.py)。不引用外部技能或测试私有函数，
也不把源码字符串/文件存在/HTTP 200/进程启动本身当作功能成功。

## 试跑

本次所有者明确授权隔离且可清理的试跑，每次使用 `--authorized`。工作目录下表的 ROOT
均指上述项目根。工具为 Python 3.13.1、Rust 1.94.0、Cargo 1.94.0；主机为
macOS 26.5.1 arm64 普通用户。PyYAML 6.0.3 只用于 validate。
无所需凭据环境变量；子进程设置 CARGO_NET_OFFLINE、CARGO_TERM_COLOR、CARGO_TARGET_DIR，
移除代理变量、MIHOMO_BIN、CARGO_BUILD_TARGET，不记录完整环境。

下表 H 指实际项目内 helper 命令
`python3 .agents/skills/runtime-check/scripts/runtime_check.py`。
每份 JSON 都含完整命令数组、绝对 cwd、工具版本、起止 UTC、源/检查器基线及逐条 expected/actual。

| Checker | 命令 | 工作目录 | 目标（非敏感） | 工具版本 | 环境变量名 | 超时 | 起止（UTC 2026-12-01） | 退出码 | 结果 | 失败判据或未验证原因 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C-0001 | H run --root . --checker C-0001 --authorized | ROOT | 临时合成 key/container + CLI | 同上 | requires_env=[] | 300s | 14:32:39.343～14:32:39.842 | 0 | PASS | 无；13 条断言，[证据](evidence/C-0001.json) |
| C-0002 | H run --root . --checker C-0002 --authorized | ROOT | 临时 YAML/Geo + 无网络校验替身 | 同上 | requires_env=[] | 300s | 14:32:39.858～14:32:44.392 | 0 | PASS | 无；14 条断言，[证据](evidence/C-0002.json) |
| C-0003 | H run --root . --checker C-0003 --authorized | ROOT | 临时 Unix sockets + 自有回环控制器 | 同上 | requires_env=[] | 300s | 14:32:44.393～14:32:49.385 | 0 | PASS | 无；16 条断言，[证据](evidence/C-0003.json) |
| C-0004 | H run --root . --checker C-0004 --authorized | ROOT | 自有 127.0.0.1 HTTP + 合成文本/profile | 同上 | requires_env=[] | 300s | 14:32:49.386～14:32:49.666 | 0 | PASS | 无；5 条断言，[证据](evidence/C-0004.json) |

首次运行 41 条通过；随后加强 checker 的合法命令/编译失败归类，补足显式断言及错误保留后进行上表最终复跑。
没有产品失败、没有为变绿修改判据。默认拒绝文档 IP、错误公钥、无效容器/YAML、空允许列表、
禁止的选择、替身重载拒绝均属于预期负样本；正确拒绝是判据通过，不是产品 FAIL。

本次试跑副作用仅为本轮临时目录/子进程/socket/回环端口以及 `target/runtime-check` 编译缓存。
Python 临时目录清理合成私钥、容器和 YAML；服务结束时停止受管替身、结束 listener，HTTP 任务终止；
helper finally 回收进程组。正常终止检查与本轮临时目录清理证据见
[final-checks.json](evidence/final-checks.json)。强制 SIGKILL/机器异常情况下须按项目技能核对本轮目录，
本次没有发生该情况。未使用网络沙箱；安全范围来自已审阅的固定命令、数值回环目标及注入 hook。

### 功能逐项结果与支持范围

| 功能 | Checker | 结果 | 本轮证据/限制 |
| --- | --- | --- | --- |
| F-0001 | C-0001 | PASS | 32 字节密钥可解码、公钥相同、0600、无 force 拒绝覆盖、临时目录清理 |
| F-0002 | C-0001 | PASS | strict 拒绝文档 IP；显式离线策略生成 v1 加密签名容器及 0600 |
| F-0003 | C-0001 | PASS | 合成成员/DNS/出口/probe host 摘要一致、敏感字段不回显、错误公钥/缺字段拒绝 |
| F-0004 | C-0002 | PASS | cn/global DNS、DIRECT 回退、模板及固定节点所列字段、全保护域 QUIC 顺序/探针 DNS；仅 YAML 产物 |
| F-0005 | C-0002 | PASS | 普通静态订阅保留、顶层/provider 剥离、语法错误拒绝、Debug 脱敏；完整边界见 F-0024/25 |
| F-0006 | C-0002 | PASS | 替身 -t 成功后字节一致/0600，失败保留旧内容；不是 mihomo 语法验证 |
| F-0007 | C-0001 | PASS | 真实 daemon CLI 拒绝相对内核路径且未绑 socket；未启动真实生产 daemon |
| F-0008 | C-0003 | PASS | 真 Unix socket 对端 PID/exe 及请求分发；仅当前普通用户上下文，无跨权限/握手证明 |
| F-0009 | C-0003 | PASS | STOPPED/无 PID/无 TUN 状态与 controller_secret 缺席 |
| F-0010 | C-0003 | PASS | 合法导入/缓存精确写入/新实例重读；无效导入保留旧字节 |
| F-0011 | C-0003 | PASS | 未导入拒启、替身 READY、有 PID，停止后无 PID 且控制器端口关闭；无真实 TUN |
| F-0012 | C-0003 | PASS | 有效订阅更新、替身拒绝重载后磁盘字节回滚；未证明真实内核运行态回滚 |
| F-0013 | C-0003 | PASS | 个人 Selector/member 过滤、选择读回、拒绝团队目标后不变 |
| F-0014 | C-0003/4 | PASS | 注入环境快照与合成 Unix/Windows 文本和 profile 解析；不等同 OS 探测 |
| F-0015 | C-0003 | PASS | 两个环境 IPC 只委托合成 hook 各一次；没有改系统代理或停止真实遗留进程 |
| F-0016 | C-0003 | PASS | 7 类诊断结构、中文摘要与合成敏感值不回显；未穷尽错误分支 |
| F-0017 | C-0002 | PASS | 独立临时二进制/Geo 摘要接受匹配、拒绝不匹配；没有发布资源证明 |
| F-0018 | C-0004 | PASS | 数字 loopback URL 拒绝且服务计数 0；静态订阅无 HTTP 请求 |
| F-0019 | 无 | UNVERIFIED | 正常远程 provider 成功/逐跳 DNS pinning/预算的完整链路未运行；生产策略不允许 loopback，专用测试 hook 为 cfg(test) 私有；未绕过策略或外连 |
| F-0020 | C-0003/4 | PASS | 真实回环 HTTP 主失败备成功/错误出口；注入巡检连败 ALERT、匹配 READY；不证 HTTPS/TLS、真实固定出口或后台 20 秒调度 |
| F-0021 | 无 | UNVERIFIED | 无受信任 v1.19.34/Geo/Wintun 发布资源、冻结安装包与获批真实网络环境；未运行 -t/TUN |
| F-0022 | 无 | UNVERIFIED | 真实系统代理与进程停止有副作用，当前任务不允许系统网络改变；未提权 |
| F-0023 | 无 | UNVERIFIED | 当前不是 Windows；helper 在 Windows 拒绝启动，未验证 Named Pipe/DACL/LocalSystem |
| F-0024 | 无 | UNVERIFIED | 现有源码与旧 EX-03 有复杂清洗回归背景，本轮没有新增完整独立 runtime 判据执行；留给冻结候选 |
| F-0025 | 无 | UNVERIFIED | 节点/健康检查/嵌套 YAML 完整边界本轮未运行；没有生成攻击复现或资源耗尽样本 |
| F-0026 | 无 | UNVERIFIED | 崩溃回收源码已追到 watcher/reap；本轮只验正常停止，未运行异常退出恢复 |

### 协议与拒跑控制样本

`python3 scripts/runtime-check/selftest_protocol.py` 退出 0，7 个控制样本通过，见
[protocol-controls.json](evidence/protocol-controls.json)：
独立相等/不等比较分别生成 PASS/0 与 FAIL/1，并保留不同 expected/actual；
坏 JSON、空 PASS、退出码不一致被拒绝；缺 --authorized 实际返回 UNVERIFIED/2 且 executed=false。
Windows 拒跑只模拟 helper 的平台分支并断言不调用 execute，**不是 Windows 执行证据**。
这些是 checker 判定机制证据，未混入产品的 48 条断言或功能 PASS 计数。

## 项目技能

- 技能：[.agents/skills/runtime-check/SKILL.md](../../.agents/skills/runtime-check/SKILL.md)；
  helper：[runtime_check.py](../../.agents/skills/runtime-check/scripts/runtime_check.py)。
- helper 从调用技能复制，保持原协议实现；项目技能已替换模板示例为实际路径、环境、命令、副作用与维护规则。
- 实际 validate：
  `python3 .agents/skills/runtime-check/scripts/runtime_check.py validate --root . --skill .agents/skills/runtime-check/SKILL.md`。
  退出 0，4 maps / 26 features / 4 checkers、frontmatter 有效，无 violations；
  [validate.json](evidence/validate.json)。
- **结构校验通过，未实测 harness 发现**。当前会话未动态加载该新技能，不能宣称已注册/发现。
- 无需作者机器上的技能缓存。无生产凭据变量或秘密值；地图/checker 关系与全部资产摘要均在索引。
  完整输入核对后推进 36 项 inputs；7 项运行缺口保持 UNVERIFIED，不伪装成输入未读或行为通过。

## 冲突与覆盖缺口

- 人工修改冲突：无；并发产品输入变化：无；不兼容旧资产：无；尚未落盘文件：无。
- **当前源码只含 Step 1/2/3 四 crate。** 无 apps/desktop：UI、状态灯、订阅 URL 同步前端、
  Windows 交互用户 HKCU 操作、Chrome/Claude 零代理启动器、5 秒 UI 监控、托盘/退出联动未实现。
  无 packaging、LaunchDaemon 安装文件、SCM 服务注册、pkg/NSIS 或锁定资源清单；Step 4/5 不可验收。
- 源码有 Windows Named Pipe/peer PID/exe、部分 DACL 与非 Unix 停止分支；
  **当前没有 WTS 交互用户解析、Job Object 或完整 SCM 实现**，也没有完整的 IPC 会话握手/服务身份验证。
  Windows AU DACL 声明不能证明“仅当前交互用户”。不把修复工作区 6840126 的摘要当当前实现。
- 当前默认验签公钥包含占位 fallback，发布信任根尚需明确锁定；controller health_check 只看成功状态。
  环境枚举错误会返回空/false；stop_legacy 依名称选进程等跨用户风险本轮未执行。
  这些是源码边界/历史冻结回归输入，不是本轮已复现的产品 FAIL。
- F-0012 仅证模拟控制器拒绝后的磁盘恢复；完整内核回滚、失败回滚错误路径、旧代次/新会话隔离、
  资源预算/身份拒绝时无副作用等仍需 TC-FROZEN 独立证据。本轮不构造利用程序。
- 本轮没有真实 -t，也没有建立 TUN、关闭系统代理、调用提权/服务安装/系统网络命令、
  外部 DNS/HTTP、生产配置读写、外网下载、部署、推送、PR 或提交。所有 IP/成员/UUID/密钥均合成。
- Linux helper/fixture 有 POSIX 支持路径但未试跑；macOS Intel 也未验证。
  Windows helper 当前不支持安全运行；不能用修改平台分支绕过它执行。

## 与 QA、CI 和冻结候选的关系

[TEST-PLAN v2](../qa/2026-12-01-baseline/TEST-PLAN.md) 保留原 QA/CI 交付与 EX-01～06，
新增 TC-RUNTIME 及地图/checker/技能引用。三类证据分别归属：

| 层 | 已取得的证据 | 尚缺 |
| --- | --- | --- |
| 本机 U/I + runtime | 原 QA 的 macOS 45 测试及本轮独立 checker 48 断言；产品源码均归 70e42b6 | 不能代替完整产品或双平台通过 |
| 原生 CI | workflow 与既有静态配置校验证据；本轮没有触发 runner | macOS/Windows 两个真实 run URL、冻结 SHA、host、数量与退出码；TC-NATIVE 仍未运行 |
| 双平台真机 R | 本轮无 | 冻结候选与包 hash、真实内核/Geo、权限与 IPC、Windows 普通用户/LocalSystem、Step 4/5、SPEC §10 十项及网络恢复 |

后续源码/依赖变化先 inventory 扩大关联条目复核，再对冻结 SHA 复跑适用 checker 并补足上述缺口。
TC-RUNTIME 不关闭旧审查缺陷，不替代 TC-FROZEN、TC-WIN、TC-PRIV、TC-MIHOMO、TC-R01～10，
也不构成部署/分发门禁通过。本阶段仅按需运行 runtime-check，不改 CI 自动执行范围。

## 未完成

- F-0019、F-0021～26 的运行缺口共 7 项；无占位 checker。
- 正常成功下载链路、完整清洗/崩溃边界、真实 mihomo/TUN/系统权限、Windows、UI/安装器及冻结候选回归。
- 项目技能 harness 发现未实测；原生 CI 未运行；双平台真机未运行。
- 本次明确要求的地图、索引、checkers、技能/helper、报告、validate 与授权隔离试跑已交付。
  所有 runtime 资产与 QA v2 均未提交，后续提交/产品修复/发布不在本任务范围。

