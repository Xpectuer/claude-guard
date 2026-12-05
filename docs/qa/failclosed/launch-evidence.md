# 启动证据

## 入口与证据边界

- 本次实现覆盖 macOS 的 `user-connect --launch-cli` 和 `user-connect --launch-chrome`。两者经 `runtime::LaunchCheck::launch` 读取原有监听持有者、凭据代次及出口证明，再由 `cli::launch` 做启动判定。通过后，`audit::spawn` 紧邻两入口实际使用的 `Command::spawn` 计数。Chrome 的 profile 与 CDP 准备先于这个创建边界。
- 正式托盘的 `MENU_ID_OPEN_CHROME → perform_launch_isolated_chrome → launch_isolated_chrome_managed_gated → pre_spawn_verify → spawn_isolated_chrome_prepared` 仍使用 READY/TUN 和持久 profile。它属于 AC1 产品范围，当前未覆盖本代证明、取证计数与 CDP 读回，由正式集成事项 210 继续。Desktop/PAC 与 600 秒标准沿用既有约定。

## 本地证据记录

普通用户在 `/private/tmp/claude-guard-observe-<uid>/launch/<run_id>.jsonl` 读取本轮记录。文件以权限 0600 独立创建，按 QA 保存周期管理。每次选择有效的 CLI 或 Chrome 入口各分配一个随机 run ID。help、参数解析失败及纯 gateway 调用停在入口选择边界之外。

所有记录只含事件名、run ID、入口、序号和 UTC 毫秒。启动记录带 Guard PID 和 `qa_baseline`。取得代次后记 `generation`，到达启动判定时复制原 `guard-round` 的轮号、结论与毫秒时间。终局汇总采用**启动判定所见轮次**，不拿应用启动后的巡检轮次替代。早拒的代次或启动轮次可以为空。新字段均采用固定类型或事件白名单；参数、URL、路径、环境、CDP target 与 request 原始标识均不写入新证据。

- `not_reached` 表示未进入子进程准备或创建阶段，包括迁移限制、凭据无效、profile 拒绝和门槛拒绝，创建计数为 0。
- `setup_failed` 表示通过门槛后，创建前的子进程准备出错，该次准备不增加创建计数。
- `spawn_attempt` 表示进入目标创建调用，成功和失败都增加 1。`spawn_result` 记 `started` 或 `failed`，成功时记子进程 PID。私有中继、启动检查 helper 和 Chromium 后续 helper 不进入这个计数。
- `end` 汇总次数、最后的创建状态、代次、启动轮次、结论与原退出码。使用 `python3 docs/qa/failclosed/check-launch-evidence.py <file>` 检查完整性。缺记录、混轮、序号断裂、半行和缺终局均无效；没有文件也无法签零。每行须通过必填字段、事件白名单和状态转移校验后，才推进最后有效 UTC 点。坏行、截断或无效事件的诊断包含原文件 1 起算行号、0 起算字节偏移和最后有效时间（若存在）。此后的受影响区间未知。

文件写入由独立线程处理。启动循环使用非阻塞入队。队列最多 128 条，每轮最多 4096 条，拥塞后停止取证。文件关闭、写失败与半行保留不完整证据；应用清理和退出结果先确定，随后最多给写端 50 ms 收尾。既有 stderr 诊断采用尽力写入，关闭时仍走原门槛与清理流程。验收另保留原始 stderr，按代次、轮号、时间与 outcome 核对，缺独立 `guard-round` 原件时标记关联未验证。

## CLI 旧会话

`runtime` 只用 `cli::command` 按 PATH 创建新的交互子进程。Guard 未发现给旧 CLI 发送 resume、open、终端输入或 IPC 的入口，源码也没有可达的旧 CLI 接收边界。Desktop 的 `open -a` 面向 Claude Desktop，CLI 扫描用来盘点进程。观察用 Unix socket 只回状态，CONNECT 只接代理流量。用户直接启动的 Claude、第三方 CLI 内部会话恢复或终端/系统交付均在这条 Guard 路径外，实际收件未验证。

专机可用授权的 Endpoint Security 观测 fork/exec，通过 Guard PID、子进程 PID、进程起始实例、父子关系、时间区间及 run ID 关联。先用真实批准入口的阳性校准一个直接 CLI 子进程或一个初始浏览器进程，再为拒启取独立基线。把 mihomo、系统工具与 Chrome helper 分别归类，检查观测序列和丢失。进程创建见证不能证明旧 CLI 已收到或未收到消息，PATH 夹具也不能签实际收件。

## Chrome 观察窗

Guard 仅在经原校验验证 profile、代理及 SingletonLock 持有者，且已排队原启动导航后，通过同一条继承 CDP 管道启用只读观察。订阅响应与事件由同一个 NUL 帧读端处理。初始清单按 target 身份去重，额外页记 `page_target_discovered` 并订阅；其创建时间及订阅前覆盖未知。启动导航和订阅就绪前的动作不具备连续覆盖。

同一实例用 `run_id`、`instance_pid` 与 `spawn_result.child_pid` 对照。发现新 page 后，Guard 在原管道上用扁平会话附着，只订阅 Page 和 Network，无暂停、调试端口或控制命令。用会话和主框架身份归因，区分 `navigation_requested`、`navigation_started`、`document_request`、`navigation_committed`、`same_document_committed` 与有对应主文档请求的 `document_request_canceled`。打开意图 `window_open_requested` 归打开方；`page_target_created` 归新 page。提交必须来自已关联会话的提交事件。

同一 JSONL 格式为 page 事件新增可选 `page`，0 代表初始 page，正整数为本轮额外 page 的序号。浏览器级开始、丢失、结束依旧无 `page`；旧文件缺此字段仍可按原粒度读回，无需迁移。每页从发现起独立等待 3 秒完成附着和订阅。仅在 `page_observation_started` 后才有已就绪窗口，正常观测结束标 `page_observation_ended`。超时仅记录一次该页的 `page_observation_unavailable`，迟到回复不会恢复它。附着失败、页面崩溃或未获就绪的 page 均有覆盖缺口。已证取消只对应捕获到的请求。对于已就绪的校准区间，可报告窗口中未见提交，保留对订阅前、操作系统交付和独立实例的限制。

只在 `observation_started` 之后、结束之前解释窗口中的记录。断帧、超限、无效响应、订阅超时、目标脱离、管道断开或浏览器退出与未读数据竞争都会使窗口相应证据不可用。结束标记是 Guard 停止接收的边界；它不保证已排空外部事件。使用校验脚本的 `--chrome-window` 可要求订阅已就绪且无已检测丢失；它不证明上游事件无缺漏。拒启第二次调用时，应在仍持有原专属实例管道的首次 run 上观察，并另存第二次 run 的终局。只有确认真实请求/接收路径覆盖，才能签完全零。当前只支持所见 CDP 事件的结论，浏览器完整收件零未验证。

以下命令离线复验事项 211 的 `overlap-b` 和坏行场景。第一条使用回应附着与订阅的合成端，验证新页提交、已取消与附着失败三种结果。原采集端在新 target 建立时立即发送导航，它不提供新订阅应答；原件只适用于回读兼容和已知观测缺口，无法补签当时缺失的会话证据。

```sh
cargo test --locked -p guard-service --bin user-connect cdp::tests::new_targets_distinguish_commit_cancel_and_unobserved_on_one_pipe -- --exact
cargo test --locked -p guard-service --bin user-connect cdp::tests::initial_target_inventory_deduplicates_primary_and_observes_existing_page -- --exact
cargo test --locked -p guard-service --bin user-connect cdp::tests::page_attach_and_subscription_timeouts_do_not_restore_late_pages -- --exact
python3 docs/qa/failclosed/test_launch_evidence.py
# QA 指向事项 211 的原件根目录
python3 docs/qa/failclosed/check-launch-evidence.py "$QA/signed-scope/overlap-b/audit.jsonl" --chrome-window
python3 docs/qa/failclosed/check-launch-evidence.py "$QA/signed-scope/overlap-b/audit-bad-copy.jsonl"
python3 docs/qa/failclosed/check-launch-evidence.py "$QA/signed-scope/overlap-b/audit-truncated-copy.jsonl"
```

两份损坏副本预期返回 1，定位原文件第 20 行、字节 3019，并给出最后有效 UTC 点及其后未知区间。真实 Chrome 的导航与 target 连续性仍待专机校准。

## 正式构建与 QA 夹具

按冻结入口 `1ce9e7e3`，占端口只覆盖绑定失败，不能确定性构造监听就绪后的持有者身份错误。每次成功进入会话的启动创建新代，冷启动或重复启动不能确定性复现旧证明过期。此次正式默认 `user-connect` 的这两项现场结论相同。身份分支仍由内核 socket 表核验，过期分支仍比对同代 `Instant`，两者均有真实拒绝逻辑。

运行 `bash docs/qa/failclosed/check-launch-builds.sh`。脚本以普通默认特性构建 release `user-connect`，校验帮助、参数拒绝、符号和产物摘要；再分别启用 `qa-baseline` 检查历史撤证选项、启用 `qa-launch-deadline` 检查独立的 release 期限测试程序和正反对照。没有安装包生成步骤。

身份错误使用同版 `cli::launch` 门槛夹具，返回 69 且零创建。到期对照的屏障只编译进指定特性的测试程序，位于共享 `runtime::LaunchCheck::launch` 内，在同代 `Evidence::finish` 生成证明后，使用原单调截止前释放或等到真实截止。两边共用实际监听者查询、证明门槛、CLI 命令构造及创建计数。截止前创建一次，达到截止返回 76 且零创建。匹配出口作为夹具前提，不代表正式环境的端到端探针。两条均为**夹具级证据，尚无冻结包黑盒实测**。

默认构建无条件执行中继身份与断连撤证检查，稳定字段 `qa_baseline` 和 `baseline` 固定为 false。历史 600 秒基线需要单独启用 `qa-baseline` feature 后显式传入 `--qa-baseline` 并记录独立 run ID。用于门槛证据的到期夹具只启用 `qa-launch-deadline`。将 `user-connect` 纳入正式 `com.team.claude-guard` 包后，仍需从正式包重跑两个入口负检查。

代码检查、Rust/Python UT 与正式/QA 可执行文件检查属于本次开发证据。当前未做候选装配、专机 ES、旧 CLI 真实接收、Chrome 完整请求流或 B 同轮独立出口见证。
