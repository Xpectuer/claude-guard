# Air · Desktop 是否采用系统 PAC

二局操作，Dev 读证据。今晚只测普通启动，不登录、不发消息。此代理从 Air 的现有网络连目标，只能测代理选择；不能签团队出口、生产防漏或产品报警。

**先确认 PAC 的作用域。** macOS「系统设置 → 网络 → Wi‑Fi → 代理」和 networksetup 的 PAC 参数都作用于网络服务；在同一台 Air 上切换用户不能隔离这项修改。执行下面的盘点和本地工具均无需 root。若现场没有经核实的、已授权测试 UID 专属 PAC 配置入口，停在本地对照，报告「系统 PAC 跟随未测：缺用户级设置入口」。不要修改 Wi‑Fi、切换网络位置、安装描述文件或使用 sudo。可另约预配测试 PAC 的隔离 macOS。通过 --proxy-pac-url 启动的结果只说明显式参数路径，不能签系统 PAC；本轮正常启动不传该参数。

**1. 启动与基线。** 在解包目录打开同一 zsh，Python 3.9+。保持终端至收尾。端口已占用则停止，不结束其他进程。

```sh
umask 077
D="$(mktemp -d "$HOME/Desktop/desktop-pac.XXXXXX")"
scutil --proxy > "$D/before.private"
python3 pac_lab.py "$D/run" > "$D/start.txt" 2> "$D/errors.txt" & LAB=$!
sleep 1
cat "$D/start.txt" "$D/errors.txt"
```

预期 READY，PAC URL 为 http://127.0.0.1:18786/proxy.pac。PAC 对 claude.ai、anthropic.com、claude.com、claudeusercontent.com 本身及其子域走 18787，其余 DIRECT。固定 CONNECT 只允许这四组域的 443；不会安装证书。默认 PAC 有效期 3 秒，客户端是否重取以日志为准。

**2. 工具对照。** 下面的 curl 只取本地 PAC，不产生 Desktop 样本。先验 200、503、200。避免手误向其他 PID 发信号，用当前 shell 的专属后台作业（本终端不要另起后台作业）。
```sh
curl --noproxy '*' -sS -o "$D/normal.pac" -w '%{http_code}\n' http://127.0.0.1:18786/proxy.pac
kill -USR1 %+
sleep 1
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18786/proxy.pac
kill -USR2 %+
sleep 1
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18786/proxy.pac
```

**3. Desktop 系统 PAC 正反例。** 仅在已确认用户级入口或专用预配环境执行。记录该入口名称、作用域、原 URL/启用状态，保存原配置；由该入口指定步骤 1 的 URL，按该入口读回。若无法原样恢复，不开始。测试期间其他客户端保持静默。Desktop 从完全退出状态按平常方式打开，无额外启动参数；若日用会话不能退出，留待专门窗口。

```sh
date -u '+%FT%TZ' >> "$D/normal-start.utc"
open -a Claude
tail -n 15 "$D/run/events.jsonl"
```

在另一终端可用下列命令多次采样；把输出保存到本例目录。对照 Desktop 或其 Helper 的 PID、进程角色与本地源端口，匹配代理日志 peer_port、UTC、host、cid。不能仅以启动时间相邻归因。
```sh
/usr/sbin/lsof -nP -iTCP:18787 -sTCP:ESTABLISHED
```

反例用同一入口。普通退出 Desktop，切 503。冷缓存使用测试配置的新 PAC URL（同路径加新的 ?run=随机值），启动前确认该 URL 无旧副本；过期样本沿用成功 URL，待超过 3 秒再触发同入口请求。每轮只开一个故障，不在采集时用 curl 访问 PAC。分别观察实际抓取 503 与后续路径，未重取就记故障未注入。
```sh
kill -USR1 %+
date -u '+%FT%TZ' >> "$D/fault-start.utc"
open -a Claude
tail -n 30 "$D/run/events.jsonl"
```

**判读。** PAC 已启用、该轮实际抓取 200、且对应 Desktop 目标连接进 18787，可签「该入口该连接采用 PAC」。仅 PAC 抓取不代表抓取者是 Desktop。若独立客户端事件证实同一目标连接选了 DIRECT/另一代理，且有效 PAC 指向本监听，可签「该入口未按 PAC」。若仅无 CONNECT，则可能未产生目标流量、复用旧连接或目标未列入，写「不可观测」。实际选 DIRECT 和物理直连分别取证；请求↔连接无映射只签到连接。503 单独记录，不据此推断客户端回退。日志只记 PAC 版本/状态、CONNECT 目的、起止 UTC、连接 ID、本机源端口及结果；不记录请求头、正文或 TLS 内容。

**4. 清场。** 若使用了获准的用户级配置入口，先通过原入口恢复原 URL/启用状态并读回（原本无配置则移除本次设置）。预配环境按其基线收尾。再回到启动终端：
```sh
kill -TERM %+
wait "$LAB"
scutil --proxy > "$D/after.private"
diff -u "$D/before.private" "$D/after.private"
tail -1 "$D/run/events.jsonl"
(cd "$D" && shasum -a 256 run/events.jsonl normal.pac)
```
预期 diff 为空、末行为 stopped。若不同，保留现场交秘书局。回传系统/Desktop 版本、配置作用域、正反例时间、脱敏的 socket 对照及 events.jsonl 摘要；private 文件仅本机核对。
