# Build 50 离线集成复验

基线为 build 49 的 `5fc79116ec053bcc9f64b0a866c176fee16ad197`，树为 `6760e5b453ade460ea66972cd37932bde80f0621`。在有历史对象的本地 macOS 工作树根目录运行。各入口先检查提取后实际执行的片段。Swift 用普通和优化编译，事务测试用普通和优化 Python 驱动，Perl 和 shell 片段保持一致。

```sh
set -eu
cd mvp/tests/build50
/usr/bin/python3 -B Front.py
/usr/bin/python3 -B FrontStage.py
/usr/bin/python3 -B FrontStage.py --optimized
/usr/bin/python3 -B Versions.py
/usr/bin/python3 -B VersionRecovery.py
for suite in Install.py Runtime50.py Integration.py; do
    /usr/bin/python3 -B "$suite" -v
    /usr/bin/python3 -OB "$suite" -v
done
```

- Front 与 FrontStage 覆盖合成目录、ACL、清单枚举、替换、写前复核、阶段文案及 49 的回滚与刷新场景。GUI 只在 helper 明确缺失或严格可信且完整枚举为空时走未安装路径。CLI 始终要求完整安装。前端按包比对八个可读文件，对 account 只核元数据。root 入口再核 account 内容。
- Install 检查空目录和冷启动、八件 0755、account 0600、规则 0440、双锁、保留已有项和中断。Runtime50 检查两个 root 入口的共同片段、元数据、旧服务、锁继承及 finalize48。Integration 让合成新装产物原样通过 GUI 和 CLI 的 root 门控，验证两边争用同一永久 root.lock，获得外锁后才可创建 lock 目录。50 三个入口统一用 flock，不依赖旧 lockf 程序。Runtime50-log.txt 是分线留样，本次结果以冻结归档复跑日志为准。
- Versions 读取本地历史对象，验证 40、43 至 49 的兼容、旧读者拒绝 50、跨版拒拼和报告覆盖。VersionRecovery 复用 49 的保全场景，在临时目录内验证真实 Recorder 只写 50、历史槽轮转、中断续办、重复损坏和拒绝路径。保全目录名和扩展属性仍沿用 49。

## 安装与验证边界

仅支持管理员独立核符完整发布件、确保副本及路径在调用期间稳定后，显式调用该副本的 install.sh 进行全新安装。AgentCLI 不提供本次安装能力，也不对其提权入口或可替换路径作安全背书。历史和同版维护均支持零个版本。任何非空 helper 均拒绝重装和卸载，已有安装需另批维护窗和备份。无新增持久清单。

测试不运行产品或真实安装器。账户、属主、ACL、服务和授权均用合成输入。离线结果不证明实机权限、系统服务、网络或现场恢复，现场目录是否纯空仍未知。
