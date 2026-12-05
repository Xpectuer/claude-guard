# macOS user-mode 会话与退出合同

合同版本 1。设计基线为 R4，SHA-256
`039a7adefd6235913b254cf49b364275ccc29a433e8a6c52aa596a0bf1841e36`。
本文定义正式入口的运行接口；共享门槛、创建事件与独立证据接入以 PR #37 合入 main 后的实现为准。

## 进程与传输

- 托盘从实际运行的正式签名 bundle 核验同目录 `Contents/MacOS/user-connect`，直接创建子进程并持有 OS 子进程句柄至 reap。每次请求分配独立随机 run ID（128 位小写十六进制）。user-connect 在自己的运行中分配监听 generation（同格式），同一个 run 只接受一个已绑定 generation。子进程启动前后读取 PID 与起始时间以绑定身份，后续任何 PID 信号都需要原句柄仍持有且未 reap、身份仍可核验。
- 父子仅为本次受管 Chrome 请求继承匿名单向管道，UI 持读端，直系 user-connect 独占写端。其他描述符保持 close-on-exec。user-connect 在创建 mihomo、Chrome 或 CLI 前对写端恢复 close-on-exec。写端不可交给其他进程，UI 关读端后子进程应收到 EPIPE，忽略 SIGPIPE 默认终止并进入正常回收。写端需限长、非阻塞，写不完整或消费者失去响应也按证据中断回收。前端、状态文件和本地面板无权发布该流。会话接口无新增监听。
- 流为 UTF-8 的逐行 JSON。每行最大 4096 字节（含 LF）；必含 `version: 1`、`run_id`、`generation`（尚无监听时为 null）、`seq`（从 1 起的连续 u64）和 `event`。第一帧 `hello` 具有子进程 PID、起始时间和入口；`listener_bound` 首次发布 generation 并固定后续关联。心跳每秒一帧，即使状态无变化；UI 在 3 秒没有完整有效帧时显示证据中断，这个时限不延长 proof 的有效期。EOF、超长帧、解析或版本错误、序号或身份不符具有同样效果。唯一终局之后仅允许 EOF。帧和日志不得携带凭据内容。
- CLI 从同一路径绑定正式 edition，显式提供当前用户的已验证签名凭据或选择当前用户已导入凭据；使用同 bundle 的 mihomo 和 Geo。终端直接执行 `user-connect --launch-cli`，保持 stdin、stdout、stderr 和 TTY 的前台交互。无需 UI、管道参数或全局 PATH 修改。独立同代证据仍来自运行者和系统观察；终端文本与退出状态不能单独确证启动结果或清理完成。

## 创建与状态

| 事件 | 来源与 UI 约束 |
| --- | --- |
| `hello`、`heartbeat` | 只表明该 user-connect 写端的新鲜活性。第一帧不足以确认监听、门槛或创建。 |
| `listener_bound` | 由运行者持有的监听句柄和独立系统观察给出地址与端口、owner PID 和起始时间。监听身份须与实际监听代一致。 |
| `proof_verified` | 只报告创建边界已读取的真实 proof。报告引用其 generation、证明轮次与有效期，并关联实际监听身份。监听、凭据、出口、TTL 及 profile 约束由共享 gate 在实际创建边界检查。 |
| `proof_lost` | 由运行者报告当代证明撤销，UI 立即显示未验证。后续刷新必须来自同代真实证明，心跳只维持状态流的新鲜度。 |
| `target_created` | 创建边界取得目标 OS 句柄，报告 PID、起始时间以及由独立进程证据可关联的创建 ID。Chrome 初始为受管空白页，状态为“已创建，待放行”。 |
| `target_released` | Chrome 将同代空白页的身份和目标链核对后完成真实转交；CLI 在门槛后完成实际创建及终端交付。只有成功放行才写首用标记。 |
| `target_held` | 已创建目标，但后置门槛或转交失败。UI 显示“已创建，未放行”，进一步报告回收是否证实。无法观察转交结果时显示未知。 |
| `stopping`、`finished` | 开始停止及一次终局。终局携带 `creation`（`absent` / `created` / `unknown`）、`delivery`（`withheld` / `released` / `unknown`）、`cleanup`（`confirmed` / `unconfirmed`）和机器可读原因。 |

首用确认前只核非授权类前置条件，例如签名 bundle 和 Chrome 的可执行路径、用户凭据和持久目录是否可读。确认后新起当代并走共享 gate。UI 预检、任何状态文案或历史 proof 都不能投入门槛。只在返回完整创建前拒启证据并独立观察覆盖创建边界时显示“未创建”；缺帧、超时、异常退出、含混的 spawn 返回和未覆盖的独立观察应显示“创建未证实”。既已观察到创建时始终保留该事实。“关闭未证实”独立叠加于创建与放行结果。

正式 Chrome 固定 `ManagedPersistent`；QA Chrome 固定 `QaTemporary`，独立于目录内容。会话同时为 UI 提供 profile 路径、首用和锁状态。正常退出或保留资料的卸载重装保持首用标记；显式安全重置验证所有权及无占用后清除。旁路栏只采本代、该入口且可关联 PID 与起始时间的独立系统连接证据。证据缺失时标未观测；连接尝试与无法归因的流量不足以显示旁路。日常 Chrome 无受管会话。

## 退出与独立确认

1. UI 显式停止发送 TERM 给仍持有的 user-connect 子进程，并保留子进程句柄与管道读端。“退出 Guard”必须等待会话关闭确认。CLI 处理 TERM、HUP、终端关闭和前台 INT；正常子进程退出也进入相同收尾。终端消失（HUP 或独立终端已关闭证据）必须收回该会话，同时让正常终端交互信号传递到受管 CLI。
2. user-connect 使该代授权失效，关闭监听及活跃中继，回收已归属的浏览器及网络子进程、受管 CLI 和内核并 wait。使用实际子进程句柄及按 PID、起始时间与当代关联的 OS 证据确认各目标退出；独立验证原监听 owner 已释放、Chrome holder 已退出及版型锁可独占。PID 被复用、身份歧义和观测断档时停止破坏性操作，保留 profile 与锁归属记录。只在所有证据齐备后释放本代锁。
3. 子进程最终报告 `finished`，UI 仍需 reap 原句柄，并独立重读原进程身份、监听及锁/holder 证据。终局、退出码、信号发送和 UI 关闭本身都不足以证明清理。超出关闭等待期限或证据缺失时显示“关闭未证实”，禁止自动重启、自动重置和将卸载标为可执行。
4. UI 崩溃时独占读端关闭，最迟在下一次心跳写入失败后 user-connect 应按退出流程停止。若 user-connect 或整组进程意外消失，下次启动须独立复核旧 run 的浏览器和网络子进程、运行者、内核、监听、profile holder、锁及目录归属。任一未知保持拒绝；齐备后才以新 run ID 和新 generation 重试。从旧帧恢复显示或从崩溃推断未创建均不成立。
