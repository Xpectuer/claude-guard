# 第二步验收 · 只读候选

**首项（硬门槛）□ 候选安装前存在有效独立批准。** 机主为指定发布批准人，Dev 只产出构建，二局执行，QA 核验。角色不得由同一构建账号代行。当前批准记录：缺失。本轮系统安装验收不成立。所有机器只编译、静态检查，不执行 admin.sh、bootstrap 系统服务或请求 root。第一步原生六项通过；当时执行方核对的是 Dev README 给出的值，无独立批准人、渠道或批准时间。01:55:46 仅是核对开始时间。

**范围：零 PAC 写入。Desktop 跟随、事务与升级均不在本次放行内。** 此候选服务端只答 observe。授权为本轮批准的 UID × 单一服务 UUID，生产 Guard 客户端及真实产品授权库尚未接入。

## 最小独立批准流程（尚待机主建立）

1. 机主独占一把专用于发布批准的 SSH 签名密钥，在机主控制的私有库/共享目录发布 approval.json 和 detached signature；Dev 对该渠道没有写权限，二局和 QA 只读。机主通过独立于构建消息的已知身份渠道（当面或原有管理渠道）向 QA 核对公钥指纹；管理员在 guest 把该公钥作为 pac-owner 放入 /Library/GuardPACApproval/allowed_signers。信任目录、策略、公钥和记录须 root 所有、无普通用户写 ACL，无符号链接。禁止从候选包读入信任根。公钥轮换也走同一核准。
2. 机主或其指定的独立 QA 从固定源码提交重新取件，在隔离目录核源代码/构建输入，计算实际 ZIP、安装器 SHA-256、两支最终 Mach-O 的 CDHash，核签名/架构；机主据此决定是否授权。核准人要能拒绝，不接受仅转发构建方的摘要。批准记录必含 owner 身份、UTC 时间、渠道、记录编号、源码 commit、架构、包与安装器摘要、两端 CDHash、目标 guest 平台 UUID、UID、服务 UUID、授权动作和截止时间。guest 平台 UUID 和 UID 只走私有批准渠道。
3. 记录字段：approver=pac-owner、action=install-stage2-observe、record_id、channel、issued_epoch、expires_epoch、commit、arch、zip_sha256、installer_sha256、client_cdhash、helper_cdhash、vm_uuid、uid、service_uuid。机主用 ssh-keygen -Y sign，namespace 为 guard-pac-stage2-install，签署原始 JSON 字节；批准窗口最长 24 小时。QA 保存原文、签名、公钥指纹、独立记录链接、验签输出和核对时间。换包、变更 helper/客户端、换 VM、过期或撤销，均重新批准。默认无记录。不可为补齐表格事后倒签。
4. 仅在机主实际签发并明确准许安装后，管理员按核准 commit 取件到受保护的 /Library/GuardPACObservation-Staging，手工比对安装器摘要后才执行。安装器从独立的 /Library/GuardPACApproval 读取原文和签名并复验。安装脚本自校验不能替代执行前的独立比对。管理员须在安装前确认记录仍有效、未撤销、未用于本轮以外；该验证包未实现在线撤销服务。任一步缺失/不符，保留原件，该轮不成立。

## 现在可做

在本目录执行 `bash build.sh "/新的绝对路径"` 编译；`plutil -lint helper.plist`、`bash -n admin.sh`、`bash -n record.sh`、`codesign --verify --strict <二进制>`、`otool -L <helper>` 作静态检查。构建只写输出目录。stage2.zip 含 helper、client、helper.plist。QA 从固定提交取得 admin.sh、record.sh。管理员不应把 Dev 提供的值当成批准记录。

## 另行批准后才执行的清单

- □ 唯一 label 为 org.claudeguard.qa.pac-observe-v2。管理员运行受保护目录内的 admin.sh install <UID> <服务UUID>；记录安装前后目录属主、模式、ACL 及 launchctl print。首个请求前应注册但无运行 PID。无 KeepAlive/RunAtLoad，不连接旧 guard-service。
- □ 普通 GUI 控制台账户逐请求运行 `bash record.sh /Library/GuardPACObservation/client <服务UUID> observe <已存在的证据目录>`。每次生成新 UUID 目录，包含 request.uuid、输入、UTC 起止、client.stdout、client.stderr、**client.exit** 和 classification。正例为 0；错 UUID、未知动作、原样复制到别处的客户端均应 77，每项另起一次、保存独立退出码。
- □ 按每个 UUID 单独保存系统日志原件：`/usr/bin/log show --last 10m --style ndjson --predicate 'subsystem == "org.claudeguard.qa.pac-observe-v2" AND category == "requests" AND eventMessage CONTAINS "<本次UUID>"'`。业务正例/拒绝须有 helper 进程、该 UUID 与对应 decision；不能用客户端回显填服务端日志。取不到日志或多条矛盾则未验。helper 通过每条 XPC 消息关联的 audit token 验代码和路径；客户端通过 system Mach service 和固定 helper CDHash 要求验服务端。
- □ 区分四类结果。0=服务端观察通过；77=已收到服务端授权拒绝；70=没有有效传输回复或传输超时；72=客户端对端身份约束设置失败或系统明确报告服务端身份不匹配；71=回复格式/UUID 不符。70 或 72 可无服务端业务判定，须留传输错误与服务状态，不能签“服务端已拒绝”。如 OS 仅给通用中断，不推断证书/身份错误。对双向身份需加错误服务端 pin 对照，再用正确 pin 做阳性，记录两个独立 UUID；此对照仍待专机准备及授权。
- □ 30 秒无成功业务后退出；用 launchctl print 核实 PID 消失但注册保留。下次独立正例应启动新 PID。记录失败/退出/重启的时序；重复请求不能使用上一轮 UUID。
- □ 管理员以 admin.sh uninstall <已批准 ZIP 摘要> 做精确卸载，记录 bootout、原 label 与文件消失。再发同一动作，用新 UUID 核 70；与已加载时的 77 对照。复核系统代理快照、无 PAC 字段写入、无旧服务改动。
- □ 全部进程遵循现场授权；不得从干净编译、静态检查或脚本总退出码推定系统安装、双向鉴权、空闲退出或卸载已通过。
