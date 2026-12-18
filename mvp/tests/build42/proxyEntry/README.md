# build42 代理命令入口

历史基线 `07a8efb3d76abf0fd0e40a2e5e17a53cc00a3f74`。在仓库根目录执行

```sh
python3 mvp/tests/build42/proxyEntry/run.py
```

脚本在临时目录抽取 main.swift 的实际 @main、编译条件、参数分派和三个代理分支，分别以 AGENT_CLI 和不定义 AGENT_CLI 编译。其他内部 case 替为 fatalError，GUI 激活点、AgentCLI、selftest 和代理控制层仅输出调用记录。原包装器复制到临时目录，同目录 guard-cli 替身用 NUL 分隔记录所有参数，再转交相同的 Swift 测试入口。逐案核退出码、输出顺序、次数和完整转参，包括空串与含空格的参数。测试不调用产品或系统代理命令。

## 首败与复核

基线静核的首个阻断点是 @main 白名单，直接传 `--proxy-status` 或 `--proxy-off` 会退出 2。包装器加上 `--mvp-cli` 后会先进入 AgentCLI.run，普通路径初始化 recorder，无法到达原代理分支。没有运行基线产品。修复后首次普通和优化 UT 均通过 222 案。增加包装器逐参数记录后仍各通过 222 案。

|路径|预期与实得|
|---|---|
|直接、带前缀、包装器三路 status|off/on/unknown 各 inspect 一次，原态输出，退出 0/0/1，零 disable|
|三路 off|先提示，再 disable 一次，合成 off/on 返回 off 和 0，unknown 报错退出 1|
|三路 restore|提示不支持，退出 1，零控制层和 AgentCLI 调用|
|重复、混合、start 附带、selftest 附带、GUI 代理参数|退出 2，零代理、AgentCLI、selftest 和激活调用。混合导出只在 Swift 两种入参形式验证|
|普通参数|帮助、导出、start 和 selftest 子命令原样到 AgentCLI。顶层 selftest 使用默认或指定路径。直接内部选项拒绝，GUI 无参到激活点|

使用 proxyControl README 的 sed 命令静比，三个分支抽取结果与基线逐字节相同。未证真实读写、授权、平台输出、GUI 激活、recorder 落盘、导出或连接后续行为、包装器查找回退、完整产品编译及正式入口冒烟。合树类型检查和独立 QA 留待后续。
