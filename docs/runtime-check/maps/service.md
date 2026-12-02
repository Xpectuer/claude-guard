# 本地服务与 IPC

## F-0007

- feature: daemon CLI 配置前置校验
- reach: claude-guard-service --mihomo-bin <path> --mihomo-sha256 <hash> --data-dir <dir> --geoip-sha256 <hash> --runtime-yaml <path> --teamkey-path <path>
- proof: 相对 mihomo 路径返回失败并说明必须为绝对路径，且尚未绑定 IPC

## F-0008

- feature: Unix JSON-RPC 请求分发及可执行路径允许列表鉴权
- reach: 临时 Unix socket → guard_service::serve_unix_listener → GuardService::handle_rpc_request
- proof: 允许对端的响应保留 jsonrpc=2.0 和 id；未知方法 -32601、缺参 -32602；空允许列表在分发前返回 -32001

## F-0009

- feature: 查询服务状态并隐藏控制器秘密
- reach: IPC service.status
- proof: 新服务 STOPPED、tun_up=false、mihomo_pid=null；响应不含 controller_secret

## F-0010

- feature: 验签导入和受保护缓存重读
- reach: IPC teamkey.import {raw_bytes_b64}；新 GuardService 初始化读取缓存
- proof: 合法合成凭证返回预期成员并精确持久化，新实例读取同一成员；无效容器被拒绝且原缓存字节不变

## F-0011

- feature: 服务受管子进程启动与停止；本轮可使用内核与探针替身
- reach: IPC tunnel.start {personal_yaml_opt} / tunnel.stop {force}
- proof: 未导入凭证拒绝启动；控制器和出口探针成功后 READY、有受管 PID；停止后 STOPPED、无 PID、tun_up=false 且替身控制器端口关闭

## F-0012

- feature: 个人订阅重载和拒绝时磁盘回滚；本轮可使用控制器替身
- reach: IPC subscription.apply {personal_yaml}
- proof: 成功更新将新订阅编译内容写盘；控制器明确拒绝重载时返回错误并恢复旧 runtime 字节；完整真实内核运行态回滚另验

## F-0013

- feature: 代理个人节点查询和切换
- reach: IPC proxies.list / proxies.select {group,proxy}
- proof: 列表只含个人 Selector 与可选个人成员；选中成员能读回；团队/内置目标请求拒绝且当前选择不变

## F-0014

- feature: 环境检查分发与环境文本解析
- reach: IPC env.inspect；parse_scutil_proxy_output、parse_networksetup_services、parse_ps_conflicts、parse_windows_tasklist_conflicts、inspect_shell_profile_for_legacy_rollout
- proof: 注入环境快照如实返回；独立文本及临时 shell profile 正反样本识别代理开关、活跃服务、带空格的进程路径及旧 wrapper

## F-0015

- feature: 环境处理 IPC 委托；注入 EnvOperations 可隔离操作
- reach: IPC env.disable_system_proxy / env.stop_legacy_singbox，经 GuardService::with_hooks
- proof: 只调用对应 hook 各一次，返回 ok 和 hook 提供的 stopped_pids；真实系统变更不属于此夹具判据

## F-0016

- feature: 生成脱敏诊断
- reach: IPC diagnostics.bundle
- proof: 返回七类可解析检查与新加坡固定出口摘要；不含合成 UUID、Reality 字段、probe query token 或控制密钥

## F-0017

- feature: 启动前校验内核与离线 Geo 摘要
- reach: guard_service::verify_integrity_manifest，由 tunnel.start 和 diagnostics.bundle 调用
- proof: 当前用户可信临时文件的摘要匹配时接受，Geo 内容与既定摘要不匹配时拒绝

## F-0023

- feature: Windows Named Pipe 请求传输与对端鉴权
- reach: Windows run_ipc_server → 受保护命名管道 → GetNamedPipeClientProcessId / QueryFullProcessImageNameW
- proof: 允许的普通用户客户端得到合法响应，未授权进程与远程客户端被拒绝；仅对真实 Windows 身份/ACL 上下文有效

## F-0026

- feature: 受管内核意外退出后的状态回收
- reach: GuardService::service_status 或后台 crash watcher → reap_crashed_mihomo_locked
- proof: 受管子进程退出后清除 PID 与 tun_up、状态进入 ALERT、错误可见且取消旧巡检；真实系统网络回收另验

