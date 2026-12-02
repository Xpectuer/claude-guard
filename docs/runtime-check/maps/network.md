# 下载、探针与系统集成

## F-0018

- feature: 严格下载策略及静态订阅预处理
- reach: ConstrainedFetcher::fetch_bytes / expand_personal_subscription，经 tunnel.start 与 subscription.apply 调用
- proof: 生产策略拒绝数字 loopback URL 且本轮监听器未收到连接；不含 provider 的静态订阅保持语义且不发 HTTP 请求

## F-0019

- feature: HTTP provider 受约束预拉取与静态展开
- reach: ConstrainedFetcher::fetch_subscription_url / expand_personal_subscription；IPC tunnel.start 或 subscription.apply 的 provider 输入
- proof: 允许目标经过逐跳 DNS/IP 和体积/超时检查，HTTP provider 展开为静态节点/规则并清理 use/RULE-SET；最终编译产物无远程 provider

## F-0020

- feature: 主备出口探针与连续失败状态更新
- reach: HttpExitProbeRunner::execute_round；GuardService::run_probe_patrol_once / 后台巡检
- proof: 回环 HTTP 夹具中主失败后备返回预期 IPv4 得 Matched，错误出口得 IpMismatch；服务注入探针两轮全失败进入 ALERT，匹配恢复 READY；真实出口另验

## F-0021

- feature: 真实锁定 mihomo 校验、TUN 生命周期与固定出口路由
- reach: 装配受信任 mihomo v1.19.34、离线 Geo 的 daemon → tunnel.start/stop
- proof: 真实 -t 接受配置；双平台 TUN/DNS/IPv6/QUIC、断隧不回退以及停止后网络恢复满足 SPEC §10，对应候选与安装包 hash 不变

## F-0022

- feature: 真实系统环境处理和遗留进程停止
- reach: macOS IPC env.disable_system_proxy → networksetup；IPC env.stop_legacy_singbox → 系统进程操作
- proof: 获批测试账户的活跃网络服务代理关闭；只停止所属测试遗留进程并确认退出；Windows daemon 拒绝代替交互用户修改 HKCU

