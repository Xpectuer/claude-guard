# 首次输入与入口核对

本轮从 inventory 的 36 项文本输入逐文件建立关系，再沿 CLI/IPC 注册、分发和公共接口追到实现及结果。
这是功能挖掘，不声称完成所有源码分支的安全审计或运行覆盖。初始默认 inventory 还包含两份旧 QA 派生产物；
按契约将 docs/qa 同时加入 inventory --exclude 与 index.scope.exclude，仅把它用于证据归属核对。
无旧地图、无旧索引、无同名占位技能；首次新增 F-0001～F-0026，后续保留编号。

| 输入 | 核对入口/内容及归属 |
| --- | --- |
| SPEC.md | §0/1 生产边界与非目标；§2/3 双进程及 11 RPC；§4 凭证；§5 编译；§6 状态/护栏；§7/8/9/10 UI、打包、DoD 与真机。只有已实现入口进地图，Step 4/5 待实现放 REPORT |
| .gitignore | 敏感配置/运行产物/target 排除；不是产品功能 |
| .github/workflows/ci.yml | 双原生矩阵 check/clippy/test；配置不是已运行证据，runtime-check 本轮不接 CI |
| Cargo.toml | 四成员 workspace、共享依赖及版本；所有功能的共享变化触发器 |
| Cargo.lock | registry 包版本/校验和；独立 fixture 锁文件没有新增 registry 包或版本 |
| crates/shared-types/Cargo.toml | 加密/序列化/URL 依赖入口 |
| crates/shared-types/src/lib.rs | 公开导出与 14 个现有单测；不把测试名称当运行通过 |
| crates/shared-types/src/teamkey.rs | TeamKey/Relay/Constraints、strict/documentation 策略、probe host/domain、脱敏摘要；F-0002/3/4/10 |
| crates/shared-types/src/crypto.rs | keygen→seal/open、Ed25519 验签先于解密、版本/nonce/长度前缀；F-0001/2/3/10 |
| crates/shared-types/src/error.rs | 验签/解密/字段错误结果；F-0002/3/10 |
| crates/shared-types/src/ipc.rs | JSON-RPC 2.0 envelope→TypedRpcCall 的 11 方法及 error_codes，响应/状态类型；F-0008～16/20/23 |
| crates/teamkey-gen/Cargo.toml | 实际 CLI crate 与依赖 |
| crates/teamkey-gen/src/main.rs | keygen/issue/verify 三分发及输出/退出码；F-0001～3 |
| crates/teamkey-gen/src/lib.rs | clap 参数、template override、校验策略、输入输出冲突、原子写/Unix 与 Windows 权限；F-0001～3；深层路径/Windows 权限未在本轮重做完整运行验收 |
| crates/teamkey-gen/tests/cli_e2e.rs | 现有真实 CLI roundtrip，作为先前 QA 的覆盖背景；本轮用独立输入 |
| crates/config-compiler/Cargo.toml | 编译库与 serde_yaml/tempfile 依赖 |
| crates/config-compiler/src/lib.rs | 公开编译/校验 API，12 场景及内部真实 mihomo 条件跳过；F-0004～6/24/25 |
| crates/config-compiler/src/compiler.rs | compile_runtime_config→sanitize/build DNS/TUN/team/rules；碰撞 plan、规则目标列、节点/组约束和嵌套值清洗；F-0004/5/24/25 |
| crates/config-compiler/src/validate.rs | -t 子进程→有界输出/错误脱敏→安全目录与原子替换；Unix mode 与 Windows DACL；F-0006/21 |
| crates/config-compiler/src/error.rs | 编译/语法/超时/权限错误输出；F-0005/6 |
| crates/guard-service/Cargo.toml | daemon 二进制注册与 Unix libc/HTTP/tokio 依赖 |
| crates/guard-service/README.md | 五组已实现能力声明，与实际分发核对；root/LocalSystem 等声明不直接当验收证据 |
| crates/guard-service/src/lib.rs | 服务、控制器、下载、探针、环境及 Unix 测试客户端等公开导出 |
| crates/guard-service/src/main.rs | clap→ServiceConfig→GuardService::new→run_ipc_server；Ctrl-C 停止；F-0007/8/11 |
| crates/guard-service/src/config.rs | 绝对路径前置校验、允许列表、默认探针、占位公钥、默认 profile；F-0007/8/10/20；默认公钥不可当发布信任根 |
| crates/guard-service/src/ipc.rs | newline frame→RpcRequest→handle_rpc_request；Unix parent/mode/peer；Windows Named Pipe SDDL/first-instance/reject-remote；F-0008/23 |
| crates/guard-service/src/peer_auth.rs | Unix LOCAL_PEERPID/proc_pidpath 与 Linux SO_PEERCRED、Windows client PID/exe→路径允许列表；F-0008/23；无完整会话握手 |
| crates/guard-service/src/service.rs | 11 TypedRpcCall；操作锁、导入、编译/启动、apply 磁盘回滚、诊断、巡检、崩溃回收；F-0009～16/20/26 |
| crates/guard-service/src/error.rs | ServiceError→RPC 错误码/文本；F-0008～18 |
| crates/guard-service/src/mihomo.rs | 端口/secret、子进程 spawn/readiness/stop、protected file；F-0006/10/11/12/21/26；无 Windows Job Object |
| crates/guard-service/src/integrity.rs | regular/no-follow、hash、父目录权限、Geo manifest；F-0017 |
| crates/guard-service/src/controller.rs | loopback HTTP、Bearer、GET list→过滤→PUT select、reload；F-0011/12/13；health_check 只看成功状态，不证明服务身份 |
| crates/guard-service/src/fetcher.rs | URL→逐跳 resolve/IP 校验→读取预算→provider 静态展开→清理引用；F-0018/19；正常远程成功与 DNS pinning 本轮不外连验证 |
| crates/guard-service/src/probe.rs | no_proxy HTTP client 主备轮次→IPv4 判定→ProbeTracker 连败/恢复；F-0020 |
| crates/guard-service/src/env_inspect.rs | 文本解析/legacy profile、OS inspect、networksetup、旧进程停止；F-0014/15/22；真实 OS 操作未执行 |
| crates/guard-service/tests/integration.rs | 现有 8 集成测试的入口/fixture/断言关系；本轮独立 fixture 不 import/执行此测试文件 |

所有输入都可读，无二进制资料或越界链接覆盖缺口。未实现项、仅源码核对项及真实平台缺口见 REPORT；
不把这份文件的“已核对”解释为行为通过。inputs 保存输入 SHA-256，artifacts 保存产物 SHA-256。

