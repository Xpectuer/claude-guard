---
title: "Claude Guard QA 计划与双平台 CI 基线"
artifact_contract: 2
task: "qa-ci-baseline"
status: 执行中
result: 未完成
version: v2
updated: "2026-12-01"
spec: "SPEC.md（v0.2）"
spec_status: ""
code_baseline: "70e42b63c2a40cdd8821e490c7b5d78ee127f587"
environment: "macOS 26.5.1 (25F80), arm64, Rust/Cargo 1.94.0, Python 3.13.1, 普通用户"
source: "SPEC 第 9 节 Step DoD、第 10 节；当前源码与本次执行记录；历史审查仅供覆盖缺口参考"
---

# 范围、基线与结论边界

本次完成的是本地 QA 计划、最小原生双平台 CI 配置、macOS 自动化基线检查，以及所有者追加的按需 runtime check。产品 QA 仍为**未完成**，不能放行安装包、上线或向同事分发。冻结候选的 QA 必须在研发交付后另行启动。

- 指定基线、执行开始时 HEAD 与本地 `main` 均为 `70e42b63c2a40cdd8821e490c7b5d78ee127f587`，无基线差异。该提交题名为 `feat(guard-service): implement Step 3 privileged daemon service and tests`。
- 隔离工作区：`/Users/zhengjiaye/orca/workspaces/claude-guard/claude-guard-qa-ci`；分支 `Xpectuer/claude-guard-qa-ci`。Orca 已为此任务创建本机隔离工作区，`baseRef=70e42b6`、`isMainWorktree=false`，复用该隔离区，不另建重复工作区。
- 初始工作区干净。执行证据 EX-01～EX-04 绑定上述产品源码 SHA；随后新增的文件仅为 workflow、计划与脱敏证据。交付提交 SHA 以交接消息为准，不能将它混称为已执行测试的源码 SHA。若产品源码或锁文件改变，旧证据对新版本失效，新增 EX/RV 记录并复跑受影响范围。
- SPEC 正文明确标记 v0.2、“评审拍板基线”，没有 YAML frontmatter、`status` 或 `AC-*` 编号；上方 `spec_status` 留空反映事实，不伪造批准字段，不改 SPEC。SPEC Git blob 为 `0d9fcc69a9069752c2e423afb24bba852132d459`，Cargo.lock 为 `2f4b3a77aa8396b37308e60ea1a801b388e5e8d1`。
- 仓库没有落盘的 `AGENTS.md`、`docs/tasks/.current`、已有 TEST-PLAN、`.github/workflows` 或 `rust-toolchain*`；遵守任务中的中文约定、SPEC §9 安全卫生和 `.gitignore`。已有 Cargo.lock，因此所有 Cargo 门禁使用 `--locked`。
- 只读读取 git worktree/refs 信息及指定 `/tmp` 摘要；没有进入、编辑、测试或合并 Step 3 修复工作区。其引用的 `6840126b44f17d8719ca5862ff0f2c9f5d99ad2f` 不属于本次执行基线。
- 范围外：产品修复、新增攻击/利用载荷、生产配置/网络操作、提权、真实 TUN、推送、PR、main 修改、GitHub 设置、发布和部署。本轮没有新增产品测试，现有合成 fixture 已足以建立该基线；缺口留给冻结候选及其必要回归。

## 证据层与状态含义

| 层 | 环境与可证明范围 | 不能据此认定 |
| --- | --- | --- |
| U/I | 普通用户运行 Rust 单元/集成测试，临时目录、合成凭证、回环 mock HTTP、Python mock mihomo；macOS 的 Unix socket 是真实本地 IPC | root/LocalSystem 权限、真实远端网络策略、mihomo v1.19.34、TUN 或网络恢复 |
| N | GitHub 原生 macOS / Windows runner 的 check、严格 clippy、test；Windows 明确 MSVC x64；每个平台记录 SHA、镜像、rustc host、测试数和跳过分支 | 在 macOS 交叉 check 等同 Windows 原生链接；Windows Server CI 等同桌面普通用户/LocalSystem、WTS 会话及 Wintun 实测 |
| R | 冻结候选在至少一台 macOS 与一台 Windows 真机，普通 UI + root LaunchDaemon / LocalSystem 服务，真实锁定 mihomo 与离线 Geo | 单平台代替另一平台；源码或 mock 的推断代替现场观察 |

“通过”仅针对表中指定 TC/环境；验收行需要的层和平台未齐时保留“未运行”或“阻塞”。“未运行”包含尚未实现/尚无冻结候选；“阻塞”表示已知缺前置条件。历史审查不是当前通过证据。没有任何真机验收项被标记通过。

## 当前实现盘点

| Step | 当前基线真实范围 | 当前缺口与下一阶段 |
| --- | --- | --- |
| 1 | 四成员 workspace 已存在；shared-types、teamkey-gen 及其测试已实现 | macOS fixture 已跑；Windows 原生门禁尚未执行 |
| 2 | config-compiler 12 个用例已存在 | `case7` 中真实 mihomo 分支可静默跳过；未发现版本/各架构 SHA-256 发布清单和离线 Geo 资源，DoD ⑦ 尚不满足 |
| 3 | IPC、peer 路径鉴权、下载器、控制器、探针和环境检测已有实现；本机 4 单元 + 8 集成通过 | 未完成完整跨权限/跨平台验收；当前没有 WTS 交互用户解析与 Job Object 实现；Windows SCM 亦未实现；历史审查存在未闭环问题 |
| 4 | 无 `apps/desktop`，无 Tauri UI | 状态灯、真实启动器、HKCU UI 操作、托盘联动均尚未实现；等待研发交付 |
| 5 | 无 `packaging/`、安装器和资源清单 | pkg/NSIS、系统服务安装/卸载、各架构资源、真机十项和恢复验收尚未实现/执行 |

# AC 覆盖

SPEC 无 AC 编号，使用稳定本地追踪标识 `QA-10-NN` 和 `QA-SN-NN`；它们只存在于本计划，每行保留原章节。已有 ID 不重排、不复用。表中“证据/缺口”区分 EX 本次执行和 SRC 源码盘点；SRC 不能令行为验收通过。每行的放行条件还需满足文末统一门禁。

## SPEC §10：两平台各执行一次的十项真机验收

以下全部为高风险 R 层，操作系统均为 macOS + Windows（分别登记机器/架构、候选 SHA、安装包 hash、内核版本）。TC-R01～TC-R10 与行号一一对应；当前全部未运行，必须等冻结候选、Step 4/5 和受控真机环境。操作仅由获批测试操作者在隔离测试链路执行，证据只保存脱敏判断，不记录真实出口、成员标识、密钥或订阅链接。

| AC | 原规格 | TC | 可观察判据/防御性操作 | 层/OS | 风险 | 结论 | 证据/缺口 | 放行条件 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA-10-01 | §10 #1；§6.2 #1 | TC-R01 | 检查测试终端、启动的 Chrome/Desktop/CLI 环境与参数，仅记录代理字段存在性；零 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY，零 proxy-server | R / 双平台 | 高 | 未运行 | Step 4 未实现；不导出完整 env | 三端与实际启动路径均无注入，系统代理关闭 |
| QA-10-02 | §10 #2；§0 白名单 | TC-R02 | 三端请求后与受控服务端审计比对，只记录出口匹配及测试成员归属布尔值 | R / 双平台 | 高 | 未运行 | 无真实测试链路/冻结候选 | 三端均经固定团队出口，成员归属正确；探针白名单已对齐 |
| QA-10-03 | §10 #3；§5.1 | TC-R03 | cn 模式同时访问国内与国际日常测试站，使用含 HTTP rule-provider 的合成个人配置，核对路由归属计数 | R / 双平台 | 高 | 未运行 | EX-03 仅静态清洗/回环展开 | 国内直连、国际走个人节点；受控中转无相关日常流量 |
| QA-10-04 | §10 #4；§5.1/5.2 | TC-R04 | global 模式不提供个人订阅，分别观察 Claude 与普通站点/DNS 出口 | R / 双平台 | 高 | 未运行 | EX-03 case2 仅生成文本 | Claude 固定出口，其他 DIRECT，国际 DNS 生效 |
| QA-10-05 | §10 #5；§5.1 | TC-R05 | 复用仓库合成冲突字段样例，导入后检查脱敏编译差异、provider 不透传、端口未监听 | R / 双平台 | 高 | 未运行 | EX-03 case1/3/4；未运行真实内核 | 受保护规则不被改写，非法 provider 被拒绝/剥离，IPv6 关闭，无个人代理监听端口 |
| QA-10-06 | §10 #6；§5.2 | TC-R06 | 受控环境阻断 GitHub 访问后首次启动；核对包内 Geo hash、Chrome DoH off 和脱敏 DNS 路径分类 | R / 双平台 | 高 | 未运行 | 无离线资源/真实 mihomo；EX-04 跳过 | 无在线 Geo 下载依赖；全量 Claude/探针域按策略解析，无运营商直出/污染 |
| QA-10-07 | §10 #7；§5.2 | TC-R07 | 在双栈测试网络分别观察 TUN 与物理接口 IPv6 计数和 Claude 路由结果 | R / 双平台 | 高 | 未运行 | 仅生成 ipv6 false 的 U 层证据 | Claude 仅走固定 IPv4；物理接口无 Claude IPv6 逃逸 |
| QA-10-08 | §10 #8；§5.3 | TC-R08 | 浏览器协议列与受控流量计数覆盖全部保护域及挑战域，记录 h2/h3 分类 | R / 双平台 | 高 | 未运行 | EX-03 case3 仅 QUIC 规则文本 | 使用 h2/TCP；无 h3/UDP 443 绕过 |
| QA-10-09 | §10 #9；§6.2 #4 | TC-R09 | 经批准在专用测试链路中断隧道，按主备探针轮次计时；三端请求只记录成功/失败，随后恢复链路并复验 | R / 双平台 | 高 | 未运行 | EX-03 仅回环探针与 FakeProbeRunner | 连续两轮全部探针失败切红，三端失败且无其他出口；恢复后重新验证才能 READY |
| QA-10-10 | §10 #10；§6.2 #2/#3/#5 | TC-R10 | 手动开启测试账户系统代理；同时打开日常 Chrome/隔离 Chrome/Desktop/CLI；用可识别测试遗留状态执行 Precheck 和托盘退出 | R / 双平台 | 高 | 未运行 | UI/托盘不存在；解析器测试不是系统行为 | 5s 内红灯；Win 只改当前 UI 用户 HKCU；只关隔离 Chrome/Desktop、提醒 CLI；保留日常 Chrome；遗留识别正确；完成下文恢复检查 |

## SPEC §9：各 Step DoD

“N 双平台待执行”适用于下表所有 U/I 行。本次 EX-03 的成功只证明 macOS 上列出的 fixture，不能将整个跨平台 DoD 改为通过。

| AC | 原规格 | TC/已有测试定位 | 可观察判据 | 层/OS | 风险 | 结论 | 本次证据/缺口 | 放行条件 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| QA-S1-01 | §9 Step 1；§4 | TC-F01 / shared-types roundtrip、teamkey-gen CLI | cn/global、多个 probe_urls 正常签发/解包，CLI 退出成功且诊断脱敏 | U/I、N / 双平台 | 高 | 未运行 | EX-03：14 + 6 + 1 用例包含该路径 | 双平台 fixture 通过；生成物仅合成数据 |
| QA-S1-02 | §9 Step 1 | TC-F01 / tamper_ciphertext、nonce/version | 合成密文/封装改变后验签失败，不落入可用状态 | U、N / 双平台 | 高 | 未运行 | EX-03 macOS 通过 | 双平台拒绝契约通过 |
| QA-S1-03 | §9 Step 1 | TC-F01 / wrong_verifying_key | 错误测试公钥被拒绝 | U、N / 双平台 | 高 | 未运行 | EX-03 macOS 通过 | 双平台通过；发布信任根另设门禁 |
| QA-S1-04 | §9 Step 1 | TC-F01 / missing_fields_and_invalid_dns_profile | 必填字段缺失、dns_profile 非法时反序列化失败 | U、N / 双平台 | 高 | 未运行 | EX-03 macOS 通过 | 双平台通过 |
| QA-S2-01 | §9 Step 2 ①；§5.1 | TC-F02 / case1、p0_1 | cn DNS、正常静态合并；无 provider/use/RULE-SET 透传，空组 REJECT | U、N / 双平台 | 高 | 未运行 | EX-03 对应 fixture 通过 | 双平台相同防御契约通过 |
| QA-S2-02 | §9 Step 2 ② | TC-F02 / case2 | 空订阅为 MATCH,DIRECT、global DNS | U、N / 双平台 | 高 | 未运行 | EX-03 case2 通过 | 双平台生成契约通过；真网络见 QA-10-04 |
| QA-S2-03 | §9 Step 2 ③ | TC-F02 / case3 | 移除覆盖受保护域的个人规则；全 claude_domains QUIC 拦截 | U、N / 双平台 | 高 | 未运行 | EX-03 case3 通过 | 双平台通过；真实协议见 QA-10-08 |
| QA-S2-04 | §9 Step 2 ④ | TC-F02 / case4、p1_1、p0_2 | 丢弃个人 ipv6/port/tun；拒绝内网节点、非法健康检查、废弃 relay 组 | U、N / 双平台 | 高 | 未运行 | EX-03 fixture 通过 | 双平台通过；不以样例推断所有输入安全 |
| QA-S2-05 | §9 Step 2 ⑤ | TC-F02 / case5、p2_2 | TEAM/GLOBAL/default 碰撞与大小写重名确定性消歧、引用一致 | U、N / 双平台 | 高 | 未运行 | EX-03 fixture 通过 | 双平台结果确定性通过 |
| QA-S2-06 | §9 Step 2 ⑥ | TC-F02 / case6 | VLESS/Reality 字段精确映射；域名和探针 DNS policy 动态完整 | U、N / 双平台 | 高 | 未运行 | EX-03 case6 通过 | 双平台通过；敏感字段只用合成输入 |
| QA-S2-07 | §9 Step 2 ⑦；§5.4 | TC-F02、TC-MIHOMO / case7 | 原子替换失败保留旧文件；权限/脱敏正确；真实 v1.19.34 对空订阅与复杂规则执行 -t 成功 | U/I、N、R / 双平台 | 高 | 阻塞 | EX-03 mock 部分通过；EX-04 确认真实分支跳过 | 锁定真实二进制/Geo hash；两平台执行 `mihomo -t -d <test-data> -f <synthetic-runtime>`；记录版本、退出码；不能以用例名替代证据 |
| QA-S3-01 | §9 Step 3：IPC；§3.2 | TC-F03、TC-WIN、TC-PRIV | 11 个方法正常响应/拒绝、未知方法/非法帧失败；停止后不再接受状态变更 | I、N、R / 双平台 | 高 | 未运行 | EX-03 Unix socket fixture；Windows 管道未跑 | 双平台原生编译/链接与协议契约通过；权限会话另验 |
| QA-S3-02 | §9 Step 3：对端鉴权；§3.1 | TC-F03、TC-WIN、TC-PRIV | 允许的普通 UI 可连；非授权用户/进程被拒绝且状态不变；身份/握手绑定当前会话 | I、N、R / 双平台 | 高 | 未运行 | EX-03 同用户 exe 鉴权；SRC 不含 UID/SID/握手完整实现 | root↔普通用户及 LocalSystem↔普通用户实际验证；登录切换旧会话失效 |
| QA-S3-03 | §9 Step 3：拉起/停止/崩溃；§6 | TC-F03、TC-WIN、TC-RECOVERY | 启停/重复停机/崩溃有明确结果，无孤儿子进程，错误不伪报 READY | I、N、R / 双平台 | 高 | 未运行 | EX-03 Python mock；当前无 Job Object，尚无真实清理证据 | 关闭确认有界且错误可见；真实 mihomo/TUN/路由恢复全部通过 |
| QA-S3-04 | §9 Step 3：离线 Geo；§2/5.2 | TC-F03、TC-MIHOMO | hash 匹配才启动；合成改动/链接文件被拒；离线环境首次启动成功 | U/I、N、R / 双平台 | 高 | 未运行 | EX-03 完整性 fixture；无实际发布资源 | 按架构核验 manifest 与二进制/Geo 内容，断 GitHub 环境启动通过 |
| QA-S3-05 | §9 Step 3：下载器；§5.1 | TC-F04、TC-FROZEN | 每跳重定向和实际解析地址均受约束，超限/超时拒绝且不接入状态；展开后重新清洗、无远程 provider 透传 | U/I、N / 双平台 | 高 | 未运行 | EX-03 4 单元 + strict fixture；现有覆盖非完整安全证明 | 冻结候选补齐域名规范化/解析绑定、累计预算、取消及合法 YAML 兼容性防御性回归；不构造利用载荷 |
| QA-S3-06 | §9 Step 3：proxies.list/select；§3.2 | TC-F03 | 团队节点与内置项不出现在 UI 列表；禁止的选择不会到达控制器 | I、N / 双平台 | 高 | 未运行 | EX-03 controller_hard_filters 通过 | 双平台契约通过；真实控制面身份见 TC-FROZEN |
| QA-S3-07 | §9 Step 3：隐藏 secret；§3/4 | TC-F01、TC-F02、TC-F03 | 状态/错误/诊断/Debug 不含控制密钥、真实凭证或完整订阅；控制器仅对受管会话可用 | U/I、N、R / 双平台 | 高 | 未运行 | EX-03 脱敏样例通过；控制面身份未证实 | 新错误分支及最终安装包诊断都脱敏；不得公开 runtime/teamkey/原始抓包 |
| QA-S3-08 | §9 Step 3：主备探针；§6.2 #4 | TC-F03、TC-FROZEN、TC-R09 | probe_urls 来自团队数据，主备回退，两轮全失败 Alert；无代理干扰、旧会话结果不写新状态 | I、N、R / 双平台 | 高 | 未运行 | EX-03 回环探针及 FakeProbeRunner；代次/初始提交待冻结回归 | 双平台并发状态回归、真实三端断隧和恢复通过 |
| QA-S3-09 | §9 Step 3：env.inspect/遗留；§6.2 #3 | TC-F03、TC-WIN、TC-R10 | 冲突/旧端口/profile 可观察；枚举失败不能误报安全；只处理测试所属旧进程 | U/I、N、R / 双平台 | 高 | 未运行 | EX-03 文本解析/临时 profile；当前无 WTS，未验多用户/本地化 | 正确交互用户上下文、含空格/本地化系统信息、跨用户不误操作 |
| QA-S3-10 | §9 Step 3：分平台代理；§6.2 #2 | TC-PRIV、TC-R10 | macOS 服务操作活跃网络服务；Windows daemon 不改 LocalSystem HKCU，UI 操作当前用户 HKCU 并广播 | U/I、N、R / 双平台 | 高 | 未运行 | macOS parser 已跑；真实系统操作未跑，Windows UI 缺失 | 双平台实际关闭/通知/5s 告警通过；恢复用户原状态 |
| QA-S3-11 | §9 Step 3：编译与集成；§5.4/6 | TC-MAC、TC-NATIVE、TC-FROZEN | check/clippy/test 严格通过；失败重载保留可用配置，磁盘与内核运行态一致 | I、N、R / 双平台 | 高 | 未运行 | EX-01～03 仅 macOS；回滚错误路径覆盖不完整 | 两平台原生三门禁 + 重载/关闭并发回归 + 真实内核一致性 |
| QA-S4-01 | §9 Step 4：状态机/灯；§6.1/7 | TC-UI | STOPPED→PRECHECK→STARTING→VERIFYING→READY/ALERT 可观察；只有 READY 启用启动按钮；文案“新加坡固定出口” | I/R / 双平台 | 高 | 未运行 | 无 apps/desktop | 状态异常/恢复/关闭窗口到托盘均有 UI 验证 |
| QA-S4-02 | §9 Step 4：导入密钥 | TC-UI | 合法合成密钥导入成功，非法/错误签名拒绝且原状态保持 | I/R / 双平台 | 高 | 未运行 | UI 未实现；库验签不能代替 UI | 完整 UI→IPC 流程通过，错误可理解且脱敏 |
| QA-S4-03 | §9 Step 4：同步订阅 | TC-UI | 合成订阅同步成功；无效输入/受限下载失败可见，保留可用配置 | I/R / 双平台 | 高 | 未运行 | UI 未实现 | 取消、重试、失败回滚与错误展示通过 |
| QA-S4-04 | §9 Step 4：节点下拉 | TC-UI | 下拉仅显示个人组；经 IPC 切换成功，团队节点不可选择 | I/R / 双平台 | 高 | 未运行 | UI 未实现 | UI 与服务双重约束通过 |
| QA-S4-05 | §9 Step 4：Windows HKCU | TC-UI、TC-WIN | 当前交互用户系统代理关闭并通知应用；其他用户/LocalSystem hive 不变 | R / Windows；macOS 对应 QA-S3-10 | 高 | 未运行 | UI 未实现 | 非管理员 UI 实际账户验证通过 |
| QA-S4-06 | §9 Step 4：零代理启动器 | TC-UI、TC-R01 | Chrome 仅隔离 profile + URL、DoH off；原版 Desktop/CLI 无代理；已有直连 Desktop 提示重启 | I/R / 双平台 | 高 | 未运行 | 启动器未实现 | Windows 多路径/MSIX 提示、macOS app 均验；普通权限运行 |
| QA-S4-07 | §9 Step 4：托盘退出 | TC-UI、TC-R10、TC-RECOVERY | 关闭窗口留托盘；退出需确认，精确匹配隔离 profile，只关闭工作进程并提醒 CLI，再停 TUN | I/R / 双平台 | 高 | 未运行 | 托盘未实现 | 不误关日常 Chrome；顺序、取消退出和网络恢复通过 |
| QA-S5-01 | §9 Step 5；§8.1 | TC-PKG、TC-PRIV | arm64/x86_64 pkg 含 UI、服务、锁定 mihomo/Geo；LaunchDaemon 安装/启动/升级/卸载正确 | N/R / macOS | 高 | 未运行 | packaging/UI/资源均缺；当前 CI 仅覆盖 macOS arm64 | 各架构产物 hash、属主权限、普通 UI 通信、卸载恢复都有证据 |
| QA-S5-02 | §9 Step 5；§8.2 | TC-PKG、TC-WIN | NSIS x64 安装 UI/服务/mihomo/wintun/Geo，SCM 正确启停；首次 UAC 后日常无需提权 | N/R / Windows | 高 | 未运行 | packaging/SCM/UI/资源均缺 | 服务生命周期、ACL、普通用户 IPC、升级卸载和恢复通过 |
| QA-S5-03 | §9 Step 5；§10 全部 | TC-R01～TC-R10、TC-RECOVERY | 两平台全部十项与停机恢复实际通过，记录候选与安装包关联 | R / 双平台 | 高 | 未运行 | 尚无冻结候选/安装包 | 全十项通过且阻断缺陷关闭，才进入单独获批分发步骤 |

# 测试用例与复现入口

| TC | 关联 AC | 层级 | 风险 | 预期/入口 | 状态 |
| --- | --- | --- | --- | --- | --- |
| TC-MAC | QA-S3-11 | 集成 | 高 | 本机全 workspace check、clippy -D warnings、test --locked，退出码都为 0 | 通过 |
| TC-F01 | QA-S1-01～04、QA-S3-07 | 单元/集成 | 高 | EX-03 中 shared-types 14、teamkey-gen 6、CLI 1，全为合成数据 | 通过 |
| TC-F02 | QA-S2-01～07、QA-S3-07 | 单元/集成 | 高 | EX-03 中 compiler 12；通过只指 fixture，不包括可选真实 mihomo 分支 | 通过 |
| TC-F03 | QA-S3-01～04、06～11 | 集成 | 高 | EX-03 中 guard-service/tests/integration.rs 8；回环/临时文件/Python mock | 通过 |
| TC-F04 | QA-S3-05 | 单元/集成 | 高 | EX-03 fetcher 4；另有 strict_production_fetcher 集成用例；不外连生产服务 | 通过 |
| TC-MIHOMO | QA-S2-07、QA-S3-04 | 集成/人工 | 高 | 锁定 mihomo v1.19.34/离线 Geo 后，两平台验证合成 runtime，禁止隐藏跳过 | 阻塞 |
| TC-NATIVE | 所有 U/I DoD、QA-S3-11 | 集成 | 高 | `.github/workflows/ci.yml` 两矩阵 job 原生执行三门禁 | 未运行 |
| TC-WIN | QA-S3-01～03、09、QA-S4-05、QA-S5-02 | 集成/人工 | 高 | 下表 Win32 分层计划，冻结候选后补原生 fixture 及真实权限记录 | 未运行 |
| TC-PRIV | QA-S3-01～04、10、QA-S5-01 | 人工 | 高 | root LaunchDaemon/LocalSystem + 普通 UI，权限和服务控制独立证据 | 未运行 |
| TC-FROZEN | QA-S3-05、07、08、11 | 集成 | 高 | 冻结 SHA 上复验防御性状态/资源/回滚/身份契约及历史未闭环问题 | 未运行 |
| TC-UI | QA-S4-01～07 | 端到端 | 高 | 实际桌面 UI 正常、错误、取消/重复、恢复与非 READY 禁用路径 | 未运行 |
| TC-PKG | QA-S5-01～02 | 人工 | 高 | 安装/升级/卸载、资源 hash、签发公钥注入与权限验证 | 未运行 |
| TC-RECOVERY | QA-S3-03、QA-S4-07、QA-S5-03、QA-10-09/10 | 人工 | 高 | 下文停机、崩溃、卸载及网络恢复检查 | 未运行 |
| TC-R01～TC-R10 | QA-10-01～10 | 端到端/人工 | 高 | 第 10 节矩阵逐项、逐平台运行，独立记录两份证据 | 未运行 |
| TC-CI-CONFIG | 本任务 CI 交付 | 集成 | 中 | actionlint + YAML/矩阵/低权限/锁文件/失败传播配置静态核对；不代表 runner 成功 | 通过 |
| TC-RUNTIME | QA-S1-01～04、QA-S2-01～07、QA-S3-01～11 的有限夹具子集 | 运行时集成 | 高 | [索引](../../runtime-check/index.json) 选 C-0001～4，以独立合成夹具调用真实 CLI、库 API、Unix IPC 与回环 HTTP；逐条判据和未验证范围见 [REPORT](../../runtime-check/REPORT.md) | 通过（仅声明的夹具判据） |

## Windows：编译覆盖与权限证据必须分开

| 主题 | 当前 70e42b6 源码范围 | 原生 Windows CI 可以提供 | 冻结候选/真机必须另证 |
| --- | --- | --- | --- |
| Named Pipe / Win32 FFI | ipc.rs 使用受保护 SDDL、first instance、拒绝 remote client；peer_auth.rs 查询 PID/exe；当前不含完整会话/握手授权 | `cfg(windows)` 类型检查、clippy、链接；只运行 Windows 下实际编入的测试并登记数量 | 普通 UI 可连；非授权身份拒绝且无副作用；客户端权限不授予额外服务实例创建；UI 认证服务身份；登录切换撤销旧连接；结构布局/错误路径/句柄生命周期另验 |
| WTS / 交互用户 | 当前没有 WTS 实现；profile 仍依赖环境；6840126 摘要提到的新模块不能计入此基线 | 此基线 N 即使成功，也**不能**称为 WTS 编译通过；未来提交必须点名新增 cfg 路径、符号/链接与相关测试 | LocalSystem 获取当前交互用户 token/profile；无用户、切换会话、重定向 Documents；缓冲区对齐/长度、对象身份一致与失败关闭 |
| Job Object / 进程停止 | 当前无 Job Object；非 Unix stop 路径强制终止；完整 SCM 缺失 | 编译/链接已存在 Windows 分支；未来 Job 实现需随冻结 SHA 重新验证 | 子进程加入 Job 失败必须拒启且清理；服务异常退出无孤儿；停止结果真实可确认；Wintun、路由、DNS 恢复；SCM 与真实内核组合 |
| ACL / 状态文件 | mihomo.rs、config-compiler/validate.rs 有 Windows DACL/重解析检查；macOS tests 的 Unix 权限断言不覆盖它 | 函数编译与链接，不自动执行所有 ACL 分支；普通 runner 临时目录测试只证明其 token 上下文 | 系统目录全链所有权/有效 ACL，普通用户不可写服务/内核/Geo/runtime；受保护缓存读写、重解析拒绝、原子替换后权限；管理员与交互用户分离 |

源码中的 `cfg(unix)` 排除了 Windows 上的 Unix socket/mock 生命周期测试。Windows 测试数量较少不是自动缺陷，但必须逐项解释编入/跳过范围；N 为绿也不得把缺失测试算作通过。之前 macOS→MSVC 的 `ring`/SDK 阻塞只属历史资料，本轮没有重跑交叉编译，也不把它写成当前 Windows 执行结果。

## 真机前置、恢复与证据卫生

冻结输入必须包含：产品/锁文件 SHA、SPEC v0.2 对应差异说明、修复项清单、两平台安装包及 SHA-256、mihomo **v1.19.34** 各架构二进制 hash、离线 Geo 与 Windows wintun 来源/hash、测试签发信任根、支持的 OS/架构、服务安装/卸载方式、两平台原生 CI 运行链接。Apple Silicon 与 Intel 是不同产物；当前仅 arm64 CI，Intel 需增加独立验证后才分发对应包。

真机测试用独立测试账户与合成团队/个人配置；只有获批专用链路才能执行真实网络验证。公开 runner 不保存或获取生产密钥/订阅。受控管理员需预先确认 probe_urls 与中转白名单一致（SPEC §0 二选一），这里只登记“已匹配/未匹配”，不替管理员改服务端。

TC-RECOVERY 在每台机器记录启动前、正常停止后、内核崩溃后、服务停止/异常退出后、卸载后的状态比较：受管子进程是否退出；TUN/Wintun 是否移除；新增路由和 DNS 接管是否撤销；系统代理是否按用户确认恢复；普通日常网络是否恢复。关闭工作端后再退出专线，保留日常 Chrome；不将网络恢复与 Claude 断隧 fail-closed 混为一项。异常导致未确认清理必须失败并保留恢复步骤，不能仅看到 UI 绿灯就结束。恢复动作仅针对本次测试创建的资源。

现场证据记版本/hash、UTC 时间、轮次/耗时、成功/拒绝/不变、接口和路由差异计数、测试账户角色，不记真实值。只用固定合成 fixture；禁止提交完整 env、runtime.yaml、teamkey、个人订阅、原始服务端日志/抓包。必要截图先脱敏。本计划不提供漏洞复现、资源耗尽样本或任何外部目标攻击自动化。

# 执行证据

EX-01～04 的完整命令、UTC 时间、退出码和保留输出见同目录 [EVIDENCE.txt](EVIDENCE.txt)。所有 Cargo 命令使用本隔离区独有 `CARGO_TARGET_DIR=<QA_WORKTREE>/target`、`CARGO_TERM_COLOR=never`；未复用其他审查目录的测试结果。测试进程移除 `MIHOMO_BIN`；PATH 中没有 mihomo。

| 记录 | TC | 时间（UTC 2026-12-01） | 代码版本 | 环境 | 命令/步骤 | 退出码/观察 | 结果摘要 | 有效性 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| EX-01 | TC-MAC | 14:07:32 | 70e42b63c2a40cdd8821e490c7b5d78ee127f587 | 本机 macOS arm64 | `cargo check --workspace --all-targets --locked` | 0；13.55s | 全 workspace all-targets check 成功 | 有效 |
| EX-02 | TC-MAC | 14:07:45 | 同 EX-01 | 同上 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0；2.23s | 严格 lint 成功，无放宽 | 有效 |
| EX-03 | TC-MAC、TC-F01～04 | 14:07:48 | 同 EX-01 | 同上；合成 fixture | `cargo test --workspace --locked` | 0；16.60s | 45 passed，0 failed，0 ignored；12 compiler + 4 service unit + 8 service integration + 14 shared + 6 gen unit + 1 CLI | 有效 |
| EX-04 | TC-F02、TC-MIHOMO | 14:08:04 | 同 EX-01 | 同上；未安装 mihomo | `cargo test -p config-compiler --locked case7_validation_atomic_write_permissions_redaction_drain_and_real_mihomo_t -- --nocapture` | 0；6.71s；明确打印 skipped live mihomo -t | 1 fixture pass，真实内核分支未运行；TC-MIHOMO 阻塞 | 有效 |
| EX-05 | TC-CI-CONFIG | 本日初检，未单独记时 | 70e42b6 + 文档初稿 | Python 结构检查 | 校验计划相对链接 | 1；文档链接多一层父目录 | 已更正文档路径，非产品缺陷 | 已失效 |
| EX-06 | TC-CI-CONFIG | 见 EVIDENCE.txt | 70e42b6 + 仅本任务新增文件 | actionlint 1.7.12 / PyYAML | `actionlint .github/workflows/ci.yml`；结构检查；`git diff --check` | 见 EVIDENCE.txt | 静态配置通过；GitHub runners 尚未执行 | 有效 |

没有失败的产品测试、没有本轮新增产品 DEF 或 RV；这不表示历史缺陷关闭。文档初检 EX-05 的链接错误已更正并由 EX-06 复验。`cargo test` 的 0 ignored 不涵盖用例内部的条件跳过，EX-04 是独立证据，真实内核/TUN 仍未验证。

## 历史审查归属与待冻结复验

| 来源 | 归属 | 本计划使用方式 |
| --- | --- | --- |
| `/tmp/claude-guard-step3-review-REVIEW.md` | 70e42b6 的旧只读审查；报告 2 P1、8 P2、13 P3，Windows/真机未证实 | 作为风险清单，尤其下载地址规范化、root↔UI IPC、身份/状态目录、退出/回滚；不把旧构建日志重复计入 EX |
| `/tmp/claude-guard-step3-fixes-REPORT.md` | 6840126 的研发修复摘要，声称 79 测试通过 | 仅识别计划中的新覆盖需求；79 与本次 45 属于不同源码，不能移植结论 |
| `/tmp/claude-guard-step3-rereview-REVIEW.md` | 6840126 的独立复审，仍“需修改” | R-01～R-14 作为冻结候选复验输入，状态路径/IPC、Job/退出、启动状态、回滚、控制面身份、YAML 资源预算等仍须闭环 |

冻结 QA 必须让研发逐项提供处置及精确 SHA。验证以防御性预期为准：身份拒绝时无状态变化、资源预算拒绝前不产生外部副作用、失败回滚后磁盘/内核运行态一致、旧会话不改变新状态、停止确认失败可见。不得把“修复摘要写已修复”当作独立验收，也不在本分支实现修复或构造利用程序。未关闭 P0/P1，以及复审明确列为阻断的身份/生命周期/回滚等缺陷，均阻止候选放行；本轮没有接受风险决定。

# CI 配置与后续打包/发布接入点

## 按需 runtime check 与冻结候选回归

追加任务在同工作区的 `6a5a20322dc653c7f08966a21f704bdc8fdd37f6` 上执行；该提交相对原产品基线 `70e42b6` 仅新增本计划、EVIDENCE 与 workflow，产品源码/SPEC/Cargo.lock 一致。运行时检查产物及本计划 v2 均保持未提交，没有改 CI、产品代码或 main。后续冻结候选不是该基线时，必须先 inventory 比较当前工作树输入再重新核对，不能沿用本轮通过结论。

交付路径：[Feature Maps](../../runtime-check/maps/service.md)（同目录另有 credentials/compiler/network）、[索引](../../runtime-check/index.json)、[CLI checkers](../../../scripts/runtime-check/)、[项目技能](../../../.agents/skills/runtime-check/SKILL.md) 及其本地 helper、[运行报告](../../runtime-check/REPORT.md)。首次 inventory 的 36 项输入与 [逐文件入口核对](../../runtime-check/SOURCE-REVIEW.md) 已落盘，地图共 26 项，19 项有自动 checker，7 项仍为 UNVERIFIED；编号后续增量维护。

本机 C-0001～4 的 48 条断言通过（13/14/16/5），包含签发验签、地区 DNS/固定规则的编译输出、替身校验后的原子替换、Unix IPC 11 方法分发、缓存重读、内核替身启停、磁盘回滚、个人节点过滤、合成环境 hook、脱敏诊断与回环主备探针。每项 expected/actual、UTC 时间、退出码、工具版本和源码/检查器摘要见 REPORT 所链 JSON。无产品 FAIL；不完整观察、缺条件或未覆盖项保持 UNVERIFIED，不能从 48 条通过推导全部 AC 通过。

| 证据层 | 本轮实际取得 | 与冻结回归的关系 |
| --- | --- | --- |
| 本机按需 runtime check | macOS arm64 普通用户，独立临时目录与随机合成凭证；只访问本轮 Unix socket / 127.0.0.1；无真实 mihomo/TUN、系统代理修改、提权或外网 | 为 TC-FROZEN 提供可重复的起点；F-0012 仅证磁盘字节回滚，控制面身份、完整内核运行态回滚、代次并发及失败关闭仍须补回归 |
| 原生 CI | 原有 EX-06 仅证配置静态校验；本轮仍未触发 GitHub macOS/Windows runners | TC-NATIVE 需要两个真实运行链接、冻结 SHA、host/退出码/测试数；runtime-check 本阶段按需运行，未接入 CI 门禁 |
| 双平台真机 | 本轮未运行；Linux 也未试跑本套 checker | 真实 v1.19.34 与离线 Geo、root/LaunchDaemon、LocalSystem/Named Pipe/DACL、WTS/Job/SCM、UI/安装包及 §10 十项仍分别需要证据；Windows helper 会在启动前拒绝运行，文本解析与模拟平台分支均不算 Windows 真机 |

TC-FROZEN 应读取当前报告的覆盖缺口：F-0019 的正常远程 provider、F-0021/22/23 的真实系统与 Windows、F-0024/25 的完整清洗边界、F-0026 的崩溃回收未形成新增 runtime 证据。原有 EX-03 的测试记录仍属于其原始 SHA/环境，不被重新算作本轮这些条目通过。历史审查问题依然要求研发逐项处置；只用防御性预期验证，不新增攻击复现。旧会话不污染新状态、磁盘/内核一致、非授权身份无副作用等不因本轮正常路径通过而关闭。

结构校验通过，未实测 harness 发现。运行与维护命令、单次 `--authorized`、离线构建、清理及 PASS/FAIL/UNVERIFIED 协议见项目技能；不提交或部署 runtime-check 产物。

工作流路径：[`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml)。新增单个 matrix job：`macos-15 / aarch64-apple-darwin`、`windows-2025 / x86_64-pc-windows-msvc`。Runner 标签按 2026-12-01 查询的 [GitHub 官方支持表](https://github.com/actions/runner-images#available-images) 选择；不使用漂移的 latest 标签。固定 Rust 1.94.0 与本地实际项目工具链一致，使用 runner 自带 rustup 安装最小工具链及 clippy，`RUSTUP_TOOLCHAIN` 选择完整 host 名、`CARGO_BUILD_TARGET` 固定 target，并断言 `rustc -vV` host 等于目标，Windows 再断言 MSVC x64。[rustup 官方覆盖顺序](https://rust-lang.github.io/rustup/overrides.html) 支持这一配置。

触发器只有 `pull_request`、main 的 `push`、`workflow_dispatch`；`contents: read`，不引用 secrets，不使用 pull_request_target/workflow_run、不提权/部署/建立 TUN。唯一外部 Action checkout 固定 v6.0.3 完整 SHA，`persist-credentials: false`；其行为见 [官方 checkout 文档](https://github.com/actions/checkout/tree/v6.0.3)。不新增缓存或 artifact 上传，避免把运行配置/测试凭证打包。

`strategy.fail-fast: false` 保留另一平台结果。三门禁在工具链成功后分别执行，即使上一门禁失败仍继续后两项；不用 continue-on-error、不吞退出码、不放松 -D warnings。工具链失败/取消使相关检查跳过，整个 job 仍失败/取消，不能解释为通过。30 分钟 job 超时有界。预计所需原生 C 工具由 hosted 镜像提供，最终是否满足只以首次 runner 结果为准。

| 接入点 | 当前状态 | 后续硬门禁/产物约束 |
| --- | --- | --- |
| 原生构建基础 | 已落地配置、尚未运行 GitHub | 两 matrix check 必须成功且对应候选 SHA；每项退出码和测试/跳过范围可查；不得通过删测试/放宽 lint 变绿 |
| 非发布打包 job | 本轮不添加；apps/desktop、packaging、资源/manifest 缺失 | 待 Step 4/5 完成后单独添加 `needs: rust` 且仅成功运行；`cargo build --release --locked` 只能产出当前 Rust CLI/服务，不能称完整客户端安装包；UI/pkg/NSIS 须按真实新增脚本接入 |
| 包内容及信任根 | 未就绪 | 锁定 v1.19.34、macOS 两架构/Windows x64、Geo/wintun hash；受控注入发布验签公钥，验证缺失/非法配置 fail-closed；私钥永不进入公共 CI；只上传明确列出的安装产物及 hash 清单，不上传整个工作区 |
| 安装包候选 QA | 未开始 | 包 hash 绑定源码 SHA/CI；两平台真机十项、权限、升级卸载和恢复；Intel 对应产物另验证；阻断缺陷关闭 |
| 经批准发布 | 本轮无工作流/权限/动作 | 明确批准具体候选与已验包 hash 后，另建独立受控发布流程/人工门禁，只发布已验证的同一产物；所需签名/发布凭据只由经批准流程管理；不从 PR artifact 自动发布 |

尚未触发 GitHub Actions、推送或改任何 GitHub 设置；以上接入点是计划，不是已运行或已获发布授权。

# 静态校验适用性、放行与交接

QA 技能的 `check_test_plan.py` 只识别规格中的数字 `AC-<number>`，要求 SPEC 原始 status 为“草案/已确认”。本 SPEC 无这些字段；直接执行会把缺少元数据误报为本计划覆盖错误，因此**不运行该不适用校验器、不改 SPEC 配合它**。改为只校验本计划的稳定 ID 唯一性、§10 十项和五 Step 行覆盖、TC/EX 引用与状态及文档链接，并使用 actionlint 校验真实 Actions 配置；结构通过不构成产品通过证据。

本轮自动化 TC-MAC/TC-F01～04 通过，TC-MIHOMO 阻塞，TC-NATIVE/TC-WIN/TC-PRIV/TC-FROZEN/TC-UI/TC-PKG/TC-RECOVERY 与十项真机均未运行。产品 AC 中没有完整双平台通过项。既有审查风险未在此轮闭环，故 `result=未完成`、`status=执行中`；本地计划与 CI 交付本身已完成。

候选放行要求：冻结 SHA/包 hash 不变；原生双平台三门禁都通过；每项 DoD 和十项真机标准均有对应环境当前证据；缺失/跳过不算通过；无未关闭 P0/P1 和既定阻断项；恢复已验证；证据已脱敏。源码或依赖改变要废止相关旧证据并复验，不能引用这份基线计划直接放行新版本。

交接给研发/协调者：按矩阵补齐 Step 3 风险闭环及 Windows 平台测试，交付 Step 4/5 与冻结候选后另启 QA；评审本次 diff 重点为 CI 权限、Windows host 硬断言、失败传播、工具链与锁文件、证据归属及覆盖遗漏。本报告不代表最终评审通过、PM 完成、合并或部署。

变更记录：v1 / 2026-12-01，新增本计划、原生双平台 CI 和本机基线证据；未修改产品代码、SPEC、Cargo 配置/锁文件及历史运维/回退材料。

变更记录：v2 / 2026-12-01，追加 TC-RUNTIME、Feature Map/checker/自足技能引用及冻结回归关系；保留 v1 原始 QA/CI 交付和证据，产品 QA 仍未完成。
