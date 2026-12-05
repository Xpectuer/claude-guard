# Guard-QA guest · Desktop 系统 PAC 观测

本轮签收单位为 macOS 版本 × Desktop 版本 × 入口 × 域清单。依次测普通启动、登录跳转、对话流、助手请求；每个入口取正常、故障、恢复正常对照。回环代理直接连目标，仅供验证 Desktop 的代理选择。登录、发消息需测试账号与机主授权。只操作隔离 guest，记录时间用 UTC。

**进入前。** 确认 guest 控制台、普通 qa 账户、Desktop 安装在 /Applications/Claude.app、系统和客户端版本、干净关机快照、可用的恢复窗口。guardadmin 核对 Guard-QA 唯一服务名、UUID 与当前活动网络接口，保留原始有效代理状态及服务读回（含原 URL 的记录仅保存在其私有目录）。核对其他 HTTP/SOCKS 代理、TUN、VPN 和强制策略。存在竞争路径时只能签观测到的连接。Python 3.9+，guest 有 Swift 工具链或由二局从同提交预编译的 arm64 工具。qa 与 guardadmin 各用自己核过摘要的程序。管理员仅做该服务的 PAC 变更与恢复。

**1 · qa 自检。** 在本文件所在目录运行。正例使用回环上游替身与普通 Python 客户端。用例检查四元组、真实客户端 PID 和可执行路径，HTTPS 隧道建立与 502 分得开；日志无测试凭据和正文。故障用例检查 PAC 503、停监听、CONNECT 记录器仍在，零命中得到不可观测。预期 2 项 OK。自检目录与正式记录分离。

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_guest
```

**2 · qa 启动一轮。** 在普通用户专用终端执行。每轮使用新目录、随机两个端口和唯一 URL。记录入口、版本与窗口。屏幕打印的本轮 URL 通过现场渠道交给 guardadmin。

```sh
umask 077
D=$(mktemp -d "$HOME/Desktop/desktop-pac.XXXXXX")
python3 guest_observer.py "$D/run" >"$D/url" 2>"$D/errors" & LAB=$!
sleep 1
cat "$D/url"
```

**3 · guardadmin 设置（等待机主单独授权）。** 当前工具使用 SCPreferencesCreate，修改系统网络服务 PAC 需要有效 UID 0。只有机主批准本轮专用 guest、Guard-QA 服务及 apply/restore 的有限 sudo 窗口，并收到秘书局确认，才执行本步与步骤 6 的写操作。普通 Aqua 管理员终端仍以非 root UID 运行；launchctl asuser 不能授予 root。可从 guardadmin 的 SSH 会话运行 sudo，若 sudo 策略要求交互认证，需分配 TTY。qa 的观察器与 Desktop 继续在普通用户的 Aqua 会话运行。

 在 guest 的独立管理员终端中填入现场核实的 UUID 与 qa 提供的本轮 URL。使用已核对的二进制，或照下方编译。程序限制服务名、UUID、URL；以配置锁比较并提交，日志的旧值保存在管理员私有目录。错误时保留日志，停下交 QA 判断。

```sh
umask 077
A=$(mktemp -d "$HOME/Desktop/guard-pac-admin.XXXXXX")
swiftc GuestPAC.swift -o "$A/GuestPAC"
S='<现场 UUID>'
U='<本轮输出的完整回环 URL>'
networksetup -getautoproxyurl Guard-QA > "$A/before.txt"
scutil --proxy > "$A/effective-before.txt"
sudo -- "$A/GuestPAC" apply "$S" "$U" Guard-QA "$A/original.plist" &&
networksetup -getautoproxyurl Guard-QA && scutil --proxy
```

预期 candidate PAC keys verified 且有效读回 URL 与本轮匹配。若 guest 拒绝该管理员会话的配置锁或提交，记权限/恢复未验，停止操作。保留原事务日志；不要另起 apply。

**4 · qa 做一个入口动作。** 完整退出旧 Desktop 后普通启动，不传代理参数。记录动作起止 UTC、是否报错、是否由外部浏览器处理。正常组需本轮 PAC 200 和同一窗口的目标 CONNECT。相同 cid 关联开始、身份、建立、结束。反向匹配两次存活 TCP 四元组并用 proc_pidpath 读取 PID 对应路径。字段 role 分 main、bundle 内 Helper、其他、不可观测；包内 Helper 的路径只证该可执行映像，不能据此确认父进程、某条消息或系统 PAC 获取进程。短连接、权限不足或归因不唯一记 unknown。无 TLS 解密、UA、消息、URL 查询或凭据采集。

**5 · 故障对照。** 完成下方恢复与停机，再从授权干净 guest 快照或经核验的冷缓存基线开始；新 URL 本身不能排除全局缓存和旧连接。重复步骤 2，用下面第一行替换启动命令；该轮从未提供过成功 PAC，可观察实际 503 抓取。若专测完全失联，在管理员设这轮 URL 之前在对应 qa 终端执行第二行，只关 PAC 监听。记录器始终运行。对完全停监听的轮次只能证明端口无监听，客户端实际发起抓取还需要独立证据。不要在动作窗口用 curl 造一条抓取。

```sh
python3 guest_observer.py "$D/run" --mode 503 >"$D/url" 2>"$D/errors" & LAB=$!
# 完全停监听对照才执行
kill -HUP "$LAB"
```

**6 · guardadmin 精确恢复，然后 qa 停止。** 在原管理员终端用同一份日志运行。恢复只允许本轮自有值或已恢复原值，逐键保留原值缺失与关闭的区别。外部改写、服务改变、有效读回不符或提交失败，保留现场，记「未恢复」；按预先核准的 guest 快照流程处理。不要用简单 off 冒充恢复。恢复完成前保持记录器运行。

```sh
sudo -- "$A/GuestPAC" restore "$S" "$U" Guard-QA "$A/original.plist" &&
networksetup -getautoproxyurl Guard-QA >"$A/after.txt" &&
scutil --proxy >"$A/effective-after.txt" &&
diff -u "$A/before.txt" "$A/after.txt" &&
diff -u "$A/effective-before.txt" "$A/effective-after.txt"
```

预期 original PAC keys verified、两个 diff 为空。由 qa 在步骤 2 的终端执行：

```sh
kill -TERM "$LAB"
wait "$LAB" && python3 guest_observer.py "$D/run" --summary
(cd "$D/run" && shasum -a 256 events.jsonl summary.json > SHA256SUMS)
```

**权限备选。** 若机主不采用 sudo，可另行评审 Authorization Services 与 SCPreferencesCreateWithAuthorization 的实现，在交互会话请求所需授权。现有工具未实现此路径。

**如何裁定。** events.jsonl、summary.json、摘要在每轮的 run 下。complete 表示记录器正常收尾。desktop_main_observed=false 是观测窗口未命中本体；同时检查 bundled_helper_observed、逐条 pid/path、established 和身份未知行。连接级证据不能定位复用隧道内的请求。界面错误可以登记为「该动作报错」，不能签其他请求未外发。

| 问题 | 签收条件 |
|---|---|
| 目标到过本机代理吗？ | 同 cid 的目标 CONNECT；另查 established 是否为 true。 |
| 谁发起？ | 四元组与活进程路径匹配。主程序、包内 Helper、外部浏览器分列。 |
| 故障时直连了吗？ | 须有同入口同请求的独立路径证据，例如应用侧请求 ID 与目标端同 ID 接收记录、可区分直连和代理的出口，并排除其他代理。夹具自身会直连上游，因而相同公网 IP 或共享 CDN 的 IP:443 都不足以区分。 |
| 失败关闭了吗？ | 仅在该请求有明确被阻断的处置记录且覆盖重试/备用路径时可签。无独立观测则 summary 保留「不可观测」。另附 QA 裁定、关联 ID、两端证据摘要，不改写原始 summary。 |

若本轮仅能签主程序或 Helper 经代理建立连接，可继续将该入口列入候选；故障态仍不可观测的入口保留未签。XPC 六项属于单独验收。
