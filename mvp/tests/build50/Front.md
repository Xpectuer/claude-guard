# Build 50 前端离线复验

基线为 5fc79116ec053bcc9f64b0a866c176fee16ad197，树为 6760e5b453ade460ea66972cd37932bde80f0621。在独立工作树根目录执行以下命令。

```sh
python3 -B mvp/tests/build50/Front.py
python3 -B mvp/tests/build50/FrontStage.py
python3 -B mvp/tests/build50/FrontStage.py --optimized
```

Front.py 先对原生接口片段和替换后的执行片段做 Fence 检查。原生接口片段仅类型检查，执行片段把文件描述符、目录、ACL、进程及服务查询全部替换为内存数据。执行时 PATH 为空。两种编译模式分别输出以下结果。

```text
Fence passed. All descriptor calls redirected. GUI write and dispatch order verified.
Front50 passed 234 synthetic checks
Front50 passed 234 synthetic checks
```

矩阵包括父链、数字属主及组、附加权限位、allow 与 deny、拒读、链接、枚举中途失败、锁内设备或 inode 替换、空目录出现隐藏项、逐个缺件和八件内容错版。还检查 CLI 拒绝空安装、旧服务和会话残留拦截、提示保留清理警告、拒绝任意原因字符串进入提示。account 仅核元数据，测试替身若收到其内容读取请求会失败。

FrontStage.py 适配 build49/Stage.swift 原场景，使用合成目录核验结果和真实的 requireFree 分支。普通及优化模式均得到以下输出。

```text
Fence passed for all three fragments
Stage49 passed 24 connection cases including typed decision and summary checks
Stage49 passed 14 startup rollback cases, 24 file reappearances and 4 read races
Stage49 passed 18 disconnectObserved cases
Stage49 passed 24 marker/yaml/pid-only disconnect cases without core or TUN
Stage49 passed 12 fresh recovery cases with repeated refresh and resolve
Stage49 passed 12 boot and non-rollback refresh cases
Menu036CoreUT passed
```

本组不执行产品、安装器或授权命令。真实 macOS 权限及 ACL、受限 account 内容、gui-run 内部 engine、root 双锁复核、CLI 提权路径及现场恢复均不在本组验证范围内。未修改 AgentCLI 或 UI 模型。
