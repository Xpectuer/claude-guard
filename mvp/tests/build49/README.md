# 747 · 0.3.6 (49) 诊断与连接阶段离线验收

基线为 57d4e3fb7a535e0fcc7009d292deb8cb4ce6b3df。只改诊断编解码与记录器、Info.plist、main.swift 和 Menu036Core.swift。未实施事项 748 的目录信任或安装器迁移。48 会拒绝的历史目录和不匹配的 helper 在 49 仍会被拒绝。

## 在独立本地仓库中运行

需要本地已有 Versions.py 所列的历史提交及 macOS arm64 工具链。每个入口编译前均对实际提取的 Swift 片段运行 build48/Fence.py 或调用其自测与检查，测试程序仅使用合成数据及临时目录。禁止运行应用、调用真实授权、查询系统网络或用旧脚本绕过 Fence。

```sh
set -eu
python3 -B mvp/tests/build49/Versions.py
for mode in --normal --optimized; do
  /usr/bin/python3 -B mvp/tests/build49/Recovery.py "$mode" --baseline
  /usr/bin/python3 -B mvp/tests/build49/Recovery.py "$mode"
  python3 -B mvp/tests/build49/Stage.py "$mode"
done
```

- Versions 以历史编解码器验证 40、43 至 48 旧读者拒绝 49，覆盖混版、物理逆序、缺口、重复、代次及未回执截点。47 仅接收与 46 同构的规范记录，不恢复内部探针。完整性不足时导出的 coverageNote 标明本次证据不足，旧事件仍按原值保留。无可读事件时沿用原导出器的空记录失败，不能凭空生成报告。
- Recovery 用 48 与 49 各自的嵌入 plist 和记录器测试工厂对照同一批 47 单槽及四槽数据。检查 runOpen、首次配置失败、报告模型和下一次冷启动。另测坏头、坏行、四种中断、容量边界、重复损坏及锁、链接、权限和超额。49 还提取真实交接发布失败分支与 Trace.decision，验证 Recorder、Event 编解码和 Report 中的 guard 决策，无 helper.start、dropped 或 invalid，另测内部事件禁令。该单测不调用系统账户查询、真实 Publisher 或 Finder。
- Stage 提取连接和断开逻辑，以替身核对 24 个连接场景、18 个常规断开场景及 24 个仅存在 GUI 标记、runtime.yaml 或 mihomo.pid 的断开场景的阶段及动作顺序，并复跑 Menu036CoreUT。锁或交接前检查失败记录 preflight/preflight，配置生成或写入失败记录 config/config。校验通过后发布交接信息失败记录 guard 的 attempt/start 决策，此时尚未派发 helper，不能写 helper 启动事件。最近结果、主窗口和辅助功能使用同一提示。停止成功后重新核对三项文件，仅明确缺失且回滚读回干净才显示已断开。另测 12 个首次出现或未知的文件场景，覆盖两种恢复态和三种文件。每次退出恢复前均重新核实文件，多次刷新检查主窗、辅助功能和最近结果。干净后取消或授权未确认只保留原提示，停止失败不能据后续文件消失宣称已断开。取消、无法确认授权、未进入核验、超时、出口不符、保护检查失败分开处理。

启动回滚还覆盖超时和明确出口不符的 14 个文件读回场景、24 个 idle 或 connectFailed 后文件重现或未知的场景、4 个两次读回不一致的场景，以及 12 个首次检查与未执行回滚的刷新场景。两次读回均明确缺失且停止成功、原读回干净才立即确认。文件重现时撤回已断开提示，保留原失败阶段，重新核清后按回滚证据恢复提示。

## 保全边界

每源仍为四个 256 KiB 槽，沿用最旧槽正常轮转。受损源按整目录保留，同源好行也不再导出。目录位于原 Diagnostics40 根下 Preserved49-加来源名，每源只允许一份，数据总量至多 3 MiB。目录扩展属性 com.claudeguard.recovery49 每份上限 512 字节，保存准备阶段、run 上界及身份信息。持独占锁校验后写入并同步，再同根排他改名，目录名和权限表示后续阶段。文件 0400、目录 0500，重开时检查并续办，中断保留原件。只读模式不提供对恶意所有者的防篡改保证。

已有保全会持续标注 rotated。无可信段头且无完整规范事件可证明 run 上界、归属异常、跨源重复序号无法归责、二次损坏或无法安全续办时，拒绝覆盖并降级诊断。不得手工删除或放宽权限。未验证真实断电、实机授权、VoiceOver、现场 ACL 和网络。离线结果不证明 Air 当次连接失败原因。
