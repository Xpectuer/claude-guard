# 744 · build48 离线验收及隔离观察

基线为 2a9f4229。仅支持一个固定登录控制台 UID。禁止快速用户切换、旧 GUI、旧 CLI、旧 helper 及旧授权在途并用。假定控制台用户非对抗，源文件无预开写 FD。运行期固定 SHA 不能防御授权前整个应用被替换。配置仅在同卷迁移期间由 root 接管。核心、CLI 两个 body 和两个 helper 保持 b46 字节。session.sh 已更改。使用 CLI 前必须用同版 install-helper 重装并比对安装件。未安装 CLI 的 GUI 可独立使用。

## 可复跑的离线检查

在仓库根目录、不提权执行以下命令。夹具只使用临时目录。禁止把产品脚本直接当作测试入口。

```sh
bash mvp/tests/build48/GUI.sh
python3 -B mvp/tests/build48/CLI48.py
python3 -B mvp/tests/build48/SwiftRun.py
bash mvp/tests/build48/Versions.sh
python3 -B mvp/tests/build48/Recovery.py
bash mvp/tests/build44/ProbeUT.sh
```

GUI.sh 使用真实文件系统、FD 锁和重命名，替换 root 属主变更、日志 ACL 写入、进程和作业查询，不运行核心。CLI48.py 取真实打包派生片段和实际 GUI 脚本，与 b46 四件逐字节比较，另取 session 前置代码做替身测试。Recovery.py 复用 44 回放，两处退出无锁删配置的期望改为零删除。Versions.sh 在普通和优化模式比较 46 和 48，覆盖混版、逆序、截点、历史标签和旧读者。CLI 不产 GUI 派停事件。

## 异常与恢复

- GUI 写前在本人 cli.lock 内排他创建 gui-start.pending。授权迟回、超时、进程退出或来源不明时，不重写或自动撤销。明确未派发、可证取消或本次成功才撤本次标记。已打开的标记描述符和配置 inode 只用于同用户协调。
- root.lock 是永久文件，锁释放不删除。内层 lock 目录兼容安装器。起停中断留下目录或未决授权时禁止重试和按时间猜删。必须由机主确认原入口及授权已完全结束，必要时在独立维护窗口核实系统作业、进程、CLI 会话和接管标记后恢复。对无主活进程或旧 PID 缺启动指纹的情况不发送信号。
- 已有责任优先由同版本显式停止。只有在锁内已确认作业与进程都消失后，才能撤配置和 plist，最后撤 config.present。未知状态或失败保留证据。若用户未决标记仍在，须由维护人员在排除在途授权和全部 root 责任、取得用户锁并逐项确认归属后处置，当前无自动解锁。不得回传配置、原始日志或完整进程表。

## 另批隔离观察，当前未执行

使用可弃 macOS、合成配置、隔离网络、独立控制台及可恢复基线。机主本人授权。先核核心摘要、包签名、安装件以及旧作业不存在。记录初始系统作业与文件状态。一次连接后核 system/com.claudeguard.mvp.core 的来源、参数、运行 PID 与创建时间，再由获批操作员在隔离台面本地用 launchctl procinfo 核作业树和 pressured-exit capable=0，比较 PGID。只记一致性结果。授权父作业自然结束后须再次核同一代存活，不能用单一 PGID 或直接杀父进程替代。核日志仅当前用户可读，其他账户拒读。显式断开及隔离故障回滚分别核 job、核心、plist、配置和责任标记均消失且无自动重启。确认网络恢复并回读基线。任一不明立即停止保全。离线验证不能证明系统实际回收时存活或 Air 历史根因。
