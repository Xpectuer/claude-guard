# 第一步 · 无副作用 XPC 调用者验证

测试候选（arm64）ZIP SHA-256 为 f754b50eb9e6b7aa6c02edcfb7e88baa2161c7eea7df0ff442d3b22c919821a2，批准的 GuardCaller CDHash 为 d2891d1e51fb8f22441fbd64329a94f403640d5c。开发机 macOS 26.5.1 普通账户的真实 XPC 收发见 developer-output.txt。观察端只返回判定，不含 PAC 写入、特权操作或系统 helper。只在用户 GUI 域临时注册观察端，结束后 bootout。

## 专用 VM

管理员必须经独立审批渠道复核归档和允许的 CDHash，每个新构建（各实际分发架构）重新核准；不能从现场任意客户端计算后直接放行。机主准备专用 root 所有的受保护目录，例如 /Library/GuardIdentityQA，部署 ZIP 内原始文件；父路径、可执行文件及依赖不可由测试用户或其组通过模式、ACL 或链接替换。请用 ls -lde 逐层记录并人工复核 ACL。机主预置后签出管理账户，执行人进入普通 GUI 测试会话。仓库脚本需要 Python 3。没有独立批准、受保护部署或 GUI 测试窗口，记录未验，不改用仅路径或 PID 的检查。

```sh
shasum -a 256 candidate-arm64.zip
codesign -dvvv /Library/GuardIdentityQA/approved/GuardCaller 2>&1
python3 run.py /Library/GuardIdentityQA d2891d1e51fb8f22441fbd64329a94f403640d5c
```

应依次得到 observe-ok、code-rejected（同 UID、同名不同构建）、installation-rejected（原样复制到可写目录）、service-denied（已批准代码请求未授权 UUID）、stale-connection（同一连接在测试代次撤销后）、observe-ok（新连接阳性）。保存包摘要、OS、UID、ACL、原始 stdout/stderr、退出码及前后代理状态。异常立即停止。本夹具未实现管理员授权库或真实产品客户端接线；测试服务 UUID 仅模拟已有授权。零特权写入是本阶段的硬边界；不运行系统代理设置、恢复工具或安装系统 helper。

## 如何区分同 CDHash 副本

观察端从每条已收到的 XPC 消息调用 SecCodeCreateWithXPCMessage，以系统附加的 audit token 取得动态 SecCode，执行 CDHash 代码要求。再从该对象取安装路径，与预先核准的规范路径及启动时保存的设备号/inode 比较，并要求普通文件及单链接。路径与 inode 取自磁盘，不能声称取得了内核中不可替换的运行映像句柄；抗普通用户替换依赖整条安装路径受保护及检查期间无安装升级。生产若并发换版，应先撤旧代并隔离安装事务。原版从另一目录执行的副本，与原版同哈希，靠第二步拒绝。从规范安装副本再次启动的另一个进程仍可满足这组条件；它不能证明唯一 GUI 实例或某次点击的真实意愿。若将来要求“只有指定一次启动”必须另验由可信启动方绑定实例与会话的能力。在 VM 仍须核运行时代码完整性、不能由用户可控插件/环境改写受信调用者的行为。该夹具自身为固定原生可执行文件，不能把其结果外推到完整 Guard 应用、Tauri 或其他加载器。旧连接本次测代次作废，实际跨版本吊销尚未实现。

## 报告须分别列出的残余风险

1. 首装批准了错误包：本地校验会忠实接受错误基线。
2. 批准渠道失陷：攻击者可让错误制品进入允许列表；发布与批准需独立受控。
3. 合法客户端被操纵代理发令：活体代码身份仍可能正确，不能作为操作者授权或真实意愿的充分证据。
4. root 或已授权管理员：可替换安装根和策略，超出对普通本地用户的保证。

本报告只含开发机结果。专用 VM、真实 Guard 调用者以及产品进程完整性若缺任一项，就不能签 A 产品准入。本步不安排 Desktop 跟随 PAC、生产 helper、事务与升级。
