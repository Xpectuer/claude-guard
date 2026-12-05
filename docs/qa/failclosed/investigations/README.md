# 待查列表

## 开放 · 旧 TUN 崩溃恢复测试偶发失败

PR #28 head `f87705006aee56958c6fd3e3736a5cc9efb42aef`。首次在 macOS arm64 的 **Test workspace serially** 步骤，guard-service integration 的 `p0_d_implicit_tunnel_start_after_crash_still_invokes_terminator_and_late_fallback_respects_generation` 失败，Cargo 101，集成测试 93 过 1 败。原始门禁输出只公布测试名和汇总，没有具体 panic 行或左右值。测试同时覆盖崩溃后立即重启调用终止器、延迟回退不得覆盖显式停止。当前证据不能判定失败出自哪个断言。[首跑](https://github.com/Xpectuer/claude-guard/actions/runs/47514586398/job/145657200412) · [受审源码](https://github.com/Xpectuer/claude-guard/blob/f87705006aee56958c6fd3e3736a5cc9efb42aef/crates/guard-service/tests/integration.rs#L7520)

同 SHA 重跑该测试通过，工作区 Cargo 0。本地同 SHA 逐次独立调度同一 exact 测试，3/3 通过。保留首跑、重跑及三份本地日志的原文摘录于 [tun-crash-28](tun-crash-28/)。这项待查保持开放。本版后在相同 runner 记录具体断言、子进程退出、终止器调用与代次的先后顺序，再判断是产品状态机还是夹具时序。[重跑](https://github.com/Xpectuer/claude-guard/actions/runs/47514586398/job/145659783333)
