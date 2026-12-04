# macOS 双 TUN 物理上联验收

## 现场证据

16:58 的启动 RPC 报错发生在 FlClash 于 16:59 启动之前。17:05 的 Air 路由快照是后续独立观察，IPv4 默认路由依次为 `UScg utun13`（FlClash）、`UGScIg en0`（物理接口）、`UCSIg utun12`（Tailscale）。测试夹具保留接口名和标志，替换网关及接口地址，并补入用于测试转发覆盖的直连及排除路由。启动后的 Claude Guard 双栈接管行是合成数据。

## Air 验收步骤

1. 在机主授权窗口核对待测安装包 SHA-256、对应提交、Full CI 的 macOS 与 Windows 结论和独立 Review 的提交。记录 Air 系统版本、受管内核版本、初始应用状态，以及脱敏的 `ifconfig`、`netstat -rn -f inet` 和 `netstat -rn -f inet6`。确认双 TUN、物理接口及网关，记录 Tailscale 分域和既有排除项。
2. 从桌面点击「开启专线」，记录 RPC 时间与结果。如果已有冲突进程或系统代理预检拒绝启动，记录原判定及其发生位置。FlClash 仍受 F-14 进程门禁约束，命中门禁的试次无法确认物理上联。所有现场变更由机主授权。
3. 分别记录物理上联预检、普通内核的初始 HTTPS 探针、最终状态。核对受保护配置的 `interface-name`、`auto-detect-interface` 以及同一个绑定对应的双栈 TUN 取证。只转录绑定字段与脱敏证据。关联同一普通内核 PID 的 `macos_uplink_verified`、`tun_confirmed` 和 `exit_probe.phase=initial_attempt_1`，记录该轮 HTTPS 正文 IPv4、`attempt.outcome=matched`、`decision=healthy` 和服务状态 `READY`。探针 DNS 失败时，只记上联预检通过，并继续跟踪 #112。出口不匹配时记录实际探针判定和保护状态。
4. 对比启动前后双栈路由，核对 `100.64.0.0/10`、`100.100.100.100/32` 和 `fd7a:115c:a1e0::/48` 三条排除，以及 Tailscale 分域仍能工作。核对系统代理设置与全局 DNS。测试后按授权停止专线并恢复现场，补采脱敏快照。
