---
name: runtime-check
description: >-
  Claude Guard 运行检查与增量维护：从 docs/runtime-check/index.json 和 Feature Map 选择
  CLI checker，在离线合成环境验证签发验签、编译、Unix IPC 与回环探针，解释 PASS/FAIL/UNVERIFIED。
  用于「跑 runtime check」「验证功能可用性」「入口变了同步地图」「哪个 checker 覆盖该功能」；
  本阶段按需运行，不接入 CI 门禁，不修产品代码，不提交或部署。
---

# runtime-check

先读 `docs/runtime-check/index.json`。地图为 `docs/runtime-check/maps/*.md`，每个条目只有
feature/reach/proof 三字段；运行结果只写 `docs/runtime-check/REPORT.md`，脱敏 JSON 证据放
`docs/runtime-check/evidence/`。检查器在 `scripts/runtime-check/`，独立 Rust 夹具在
`scripts/runtime-check/fixture/`。helper 已复制到
`.agents/skills/runtime-check/scripts/runtime_check.py`，本技能无需外部技能缓存。

## 前提与边界

从项目根执行。需 Python 3.10+、本地 Rust/Cargo 与已经缓存的锁文件依赖；本次验证版本为
Python 3.13.1、Rust/Cargo 1.94.0。`validate` 另需 PyYAML >=6,<7；缺失返回 2，不自动安装。
`inventory/run` helper 自身只用 Python 标准库。checkers 仅允许普通用户 macOS/Linux，
Windows helper 因无法保证进程组清理，在启动前返回 UNVERIFIED；Linux 代码路径未在本轮实测。

所有 checker 的 `requires_env` 为空，不注入生产凭据。构建强制 `--offline --locked`、
`CARGO_NET_OFFLINE=true`、`CARGO_TARGET_DIR=<项目根>/target/runtime-check`，
移除子进程环境中的代理变量、MIHOMO_BIN 和 CARGO_BUILD_TARGET。不会查找或执行真实 mihomo。
独立 fixture 锁文件中的 registry 包版本/校验和必须与产品 Cargo.lock 一致；产品依赖变化时先同步核对，
不得联网更新依赖以让检查变绿。

本轮授权仅涵盖合成、可清理环境。临时目录由 Python TemporaryDirectory 管理；私钥、UUID、容器和
runtime 只在其中生成，结束后清理，不写到证据。保留的 target/runtime-check 仅是编译缓存。
Rust 夹具将自身复制成内核替身：解析 YAML、校验 Bearer 并提供 127.0.0.1 随机端口控制器，
不创建 TUN、不改网络或 DNS、不访问外网。IPC 使用临时 Unix socket。
EnvOperations 为合成 hook，不调用 networksetup/taskkill 或真实 shell profile。
探针只连本轮 127.0.0.1 HTTP 夹具；团队的 .example.test HTTPS URL 只作为数据，从不解析。

服务夹具在成功及错误路径停止受管子进程、结束 listener；HTTP 夹具结束时 abort。
通过 helper 运行后，它还会回收完整进程组。内部构建预算 180s、夹具 60s，外层预算 300s，
是执行预算而非业务 SLO。SIGKILL/机器中断可能遗留 cg-rc-cli-* 或 cg-rc-fixture-* 临时目录；
只在确认本次进程已结束后清理本次目录，禁止通配删除其他会话资源。

## 选择与运行

通过 `features[F-ID].map` 定位判据，`features[F-ID].checkers` 找 checker。
空列表表示没有可交付自动断言，记录 UNVERIFIED，不建立恒定成功或占位 checker。

| Checker | 真实命令 | 范围 |
| --- | --- | --- |
| C-0001 | python3 scripts/runtime-check/check_cli.py | teamkey-gen 三子命令；daemon 配置拒绝路径 |
| C-0002 | python3 scripts/runtime-check/check_rust.py compiler | 编译结果、替身 -t 文件事务、独立摘要校验 |
| C-0003 | python3 scripts/runtime-check/check_rust.py ipc | 真实 Unix IPC，合成环境/探针/内核下的 11 方法 |
| C-0004 | python3 scripts/runtime-check/check_rust.py network | 严格下载拒绝、静态输入、回环探针和环境解析 |

统一通过 helper 执行，确保进程组清理；不直接跳过它运行长期子进程：

```bash
python3 .agents/skills/runtime-check/scripts/runtime_check.py inventory --root .
python3 .agents/skills/runtime-check/scripts/runtime_check.py validate --root . --skill .agents/skills/runtime-check/SKILL.md
python3 .agents/skills/runtime-check/scripts/runtime_check.py run --root . --checker C-0001 --authorized
python3 .agents/skills/runtime-check/scripts/runtime_check.py run --root . --checker C-0002 --authorized
python3 .agents/skills/runtime-check/scripts/runtime_check.py run --root . --checker C-0003 --authorized
python3 .agents/skills/runtime-check/scripts/runtime_check.py run --root . --checker C-0004 --authorized
```

用户要求建立/更新检查包含可隔离检查器的本轮试跑授权；`--authorized` 每次单独传，不持久化。
只生成、不允许运行时不试跑；缺环境/授权返回 UNVERIFIED。真实 TUN、提权、外部下载、生产写入和
真实敏感值超出本技能当前支持范围，不执行。

## 解释与记录

stdout 是一个 JSON 对象，日志写 stderr。原生命令退出码须适配后解释：

- PASS / 0：至少一条真实断言，所有 passed=true，覆盖声明的所有 F-ID。
- FAIL / 1：至少一条 false，保留 expected/actual；并存的未验证项不能隐藏。
- UNVERIFIED / 2：环境缺失、坏 JSON、崩溃、超时或未完整观察；必须有 reason。

合法输入被产品拒绝、字段不符、错误后原状态被改等属于 FAIL，不能改判据、删断言或换实际值为预期。
只有 checker 自身判错才修 checker 并复跑；记录此前错误和作废原因。编译或夹具不能启动属于
UNVERIFIED。保留脱敏 stderr，不导出原始 teamkey、runtime、订阅或完整环境。

报告记录 checker、实际命令/工作目录、非敏感目标、工具版本、环境变量名、预算、UTC 起止、
退出码、各条断言和缺口。本机夹具、GitHub 原生 CI、冻结候选双平台真机的证据分别登记。
C-0003 的 READY/tun_up 是服务状态和替身结果，不证明真实 TUN 或网络恢复。
Windows 文本解析不是 Named Pipe/DACL/LocalSystem/WTS 真机证据。
项目结构校验通过，未实测 harness 发现；不能将 validate 当成技能加载证明。

## 增量维护

`inventory` 比较当前工作树所有文本（含未跟踪），不能仅比较 HEAD。
当前附加排除仅 `docs/qa`，这是旧 QA 派生计划/证据，不能作为产品功能来源；
默认排除 .git、target、依赖缓存及 runtime-check 自身资产。首次范围证据和逐文件核对见
`docs/runtime-check/evidence/inventory-before.json` 与 `docs/runtime-check/SOURCE-REVIEW.md`。
非默认生成目录必须同时加 inventory --exclude 与 index.scope.exclude，不能隐藏项目输入。

1. 检查 changes、recheck_all、recheck_reasons、excluded、unreadable；无变化不重写地图/checker。
   缺索引、共享接口/依赖变化等扩大核对；读取失败或无法收敛时保留旧基线并报告缺口。
2. 地图按功能域维护，已有 F-ID 不重排或复用；改名/移动保留编号。删除前查其他入口，
   无法确定保留；退役 ID 留在 used_feature_ids。文档超前能力列入 REPORT 待实现，不伪造入口。
3. 修改受影响 checker、features.sources 以及双向 features/checkers 关系；本项目依赖文件是共享输入，
   任一 Cargo.toml/Cargo.lock 变化应全量复核。人工修改先比较 artifacts 摘要并合并，冲突不覆盖。
4. 完整核对后更新 inputs、used_feature_ids；地图/checkers/fixture 锁文件/技能/helper 落盘后计算
   artifacts SHA-256（不含 index 自身）。索引最后写入；未读、写入失败或并发变化保留此前有效基线，
   明确未落盘范围。运行缺口与源码未读须区分，不能将未验证功能标为通过。
5. 更新 REPORT 的新增/修改/移除/移动/未变（空项写“无”）、运行结果和未完成项。
   在 docs/qa/2026-12-01-baseline/TEST-PLAN.md 维护 TC-RUNTIME 与冻结回归关系。

不得用本轮 runtime-check 代替 TC-FROZEN、双平台原生 CI、真实 mihomo 或 SPEC §10。
本阶段按需运行；修改 CI 或发布门禁需另行任务，不提交生成产物、不改产品代码、不部署。
