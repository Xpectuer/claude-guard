# build42 696 · 方案 A 的 CLI 消费端

仅验证构建 42 系统代理的 CLI 逻辑。仓库根执行

```sh
sh mvp/tests/build42/proxyCLI/run.sh
```

脚本静查 AgentCLI 的旧入口和 setter，抽取 warnings、status、logs、rejection、文件清理、helper 错误映射、stop 和 start。用 mktemp 编译临时 Swift，退出清除。把 Never 出口改为返回内存结果，移除诊断 trace 调用，等待分支压成一轮超时。所有文件、helper、进程、代理、时钟期限、命令和网络观察用合成值。Shell 只接受 tail 标签，旧代理路径存在性查询会使测试失败。UT 不自举子进程，无真实读写、监听、授权或系统探测。断言用 fatalError，优化版仍执行。

## 逐案对照

以下顺序每个动作各一次，重复项显式列出。W 表示读 off、写 input、写 runtime、helper start、删 input。C 表示 helper stop、删 monitor、删 input、删 runtime、退本代 monitor。无原会话时省去退代。所有行代理写 0 次。状态变化由外部输入队列给出，表中实得覆盖普通和优化两版。

|案例与初态|预期顺序和结果|实得|
|---|---|---|
|S1 15:14，同 PID、14:21 三服务 7890 旧快照标签，15:12 重连，实际 off|W → 超时诊断 → C → off，核心干净，启动失败|一致，保留超时与旧标签|
|S2 15:19 on，旧快照标签保留|读 on 拒绝并提示运行 `claude-guard-mvp --proxy-off`（包内也可用 `guard-cli --proxy-off`），外部给 off 后 W → launch → off 成功，手断 C → off，次日再给 on、off 重试|两轮均拒绝后可连，断开后 off|
|S3 本地、远端、其他端口、混合、PAC、发现、部分关闭后仍 on|各读 on 一次，不写配置、不派 helper|7 组均拒绝|
|S4 uid、console、helper、runtime、父锁|按序短路到首败，另核全过|6 条轨迹一致，未改锁|
|S4 已有 CLI、GUI、版本、外来路由、TUN 冲突、物理接口、配置无效|代理读取前拒绝|7 组均无写入|
|S4 input 或 runtime 写失败|off → 写到失败项 → 删 input 与 runtime → off|两组失败，文件清空|
|S4 start 返回 1、10–18、20、99|W → 诊断 → 再删 input、删 runtime → off，保留错误码|12 组失败，17 仍为 foreign-route|
|S4 IPv6、物理路由、泄漏、launch、就绪漂移、拒绝路由复核失败|W，后三项派 launch，末项多读一次 off，随后诊断 → C → off|6 组均仅停一次，启动失败|
|S4 stop 返回 1、15、18|helper stop 后立即失败|原文件不动，无代理读写|
|S4 stop 返回 22、23|删 input 与 runtime，保留 monitor 文件，读 off，失败。22 换代另退旧 job|同代不退，换代退一次|
|S4 monitor 失败入口|C 后失败退出，无后续 status|一致，文件清理先于退代|
|S5 缺失、损坏、过期、同代、全关、链接、已有隔离件标签|off 可启动且可停，旧件集合不变|7 组一致，未构造真实链接|
|S5 HTTP、HTTPS、SOCKS、PAC、发现异常、清单漂移、取消后未证|各读 unknown 一次拒绝，不建议直接关闭|7 组无配置写入|
|S5 off/on/unknown 各测 status、logs、无会话 stop|status 一读，JSON 分别 false/true/null。logs 不读代理。stop 一读，仅 off 成功|三态与日志键一致，proxyRestored 恒 false|
|S5 就绪前后改 on 或 unknown|W → launch → 非 off → C → off，仍失败|两组均不报连接成功|
|S5 连接后改 on 或 unknown|正常启动，C → 非 off|两组核心干净，整体失败，保持后改|
|S5 DNS、路由、TUN、PID 文件或存活核心|helper 返回 0，读 off 仍失败|5 组 coreClean 为 false|
|S5 input、runtime、monitor 删除失败或 GUI 活动|核心干净，读 off，整体失败|4 组各余对应文件，GUI 活动保留共享 runtime|
|S5 成功启动后 input 无法删除|W → C → off|整体失败，余 input|
|S6 两窗各交叉无监听、预期、其他、未知与 IPv4/IPv6 回环及通配|独立 7890 标签不影响 S1/S2|32 格一致，不推断可用性|

## 证据边界

宿主静核确认 monitor 仍走原锁和代检查，父锁与 helper 脚本均未改。原 session.sh 对 mihomo.pid、routes-owned、dns-session、tun.name 的残留拒绝仍在。用户 runtime.yaml 与 GUI 共用，清理时见 GUI 运行则保留并报未清理，未证明并发换件安全。原诊断、实际进程归属、文件权限和 unlink 系统调用未实测。cli_test.py 只迁移并静读，未执行。未编译产品，合树类型检查由 Dev 负责。共享 inspect 的逐服务解析、显式关闭及取消、命令分派（另见 ../proxyEntry/README.md）、GUI、真实网络与现场均未证。未验证父锁交接。

## 首败与资源

首次编译与运行无失败。复核发现 helper 失败时应在诊断前立即移除 input，恢复父版顺序后同步收紧断言，两版重跑均输出 `proxyCLI S1–S6 PASS 319 checks`。最终 /usr/bin/time -l 仅量 UT 进程，-Onone 与 -O 各 0.01 秒，最大 RSS 分别 7,487,488 / 7,127,040 字节，峰值 footprint 2,474,416 / 2,294,192 字节，块输入输出均 0。未计编译器，不代表产品资源。
