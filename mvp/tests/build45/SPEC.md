# 729 · 0.3.6 (45) · MCP 动态子域

基线 3bc40d2。仅 main.swift、Info.plist、Diagnostics40.swift、Diagnostics40Recorder.swift。新客户端对所有已验签的存量和新签 v1 配置补充一条固定规则。保留 build44 的诊断能力。无签发、验签、helper、网络写入、代理、采样、授权或恢复逻辑变更。

1. GUI、CLI、独立校验与 mixed 生成共用规则。仅完整 ASCII DNS 子标签（1–63 字符，可多级、大小写和单一根尾点）命中 MCP 后缀。裸域仅沿用既有授权。预览、近似域及其他域不新增。IPv6 拒绝、原域名、IP 和最终兜底次序不变。
2. 用新旧客户端和合成有效签件交叉验证最终 YAML。缺字段、签名失败及非法参数不生成，错误规则由原有内核预检拒绝。随包固定摘要核心仅离线 -t。独立固定规则表加首匹配替身覆盖负例，区分语法检查和真实流量。旧 helper 与新 CLI 不匹配仍拒绝，需按原流程更新。
3. 45 读取 40、43、44、45，历史标签不改。44/45 GUI 保持同格式，同一次操作不跨版本或代次合成，取消后手动断开分列。旧端拒绝 45。覆盖 CLI、缺字段、裁剪与脱敏。
4. L1 对照基线限制 diff，三目标编译并封存。QA 与 Review 并行终审。无 Air、生产凭据、自动真机或外网请求。未证实际组件恢复、实际出口及服务端许可。

## Dev 验证

方案 A 已实施，待同树 QA / Review。仓库根目录运行 python3 -B mvp/tests/build45/Rules.py、python3 -B mvp/tests/build45/Boundary.py、bash mvp/tests/build45/Versions.sh 和 bash mvp/tests/build44/CodecUT.sh。依赖本地已核摘要的 mihomo 及基线 Git 对象。签件全部为临时测试密钥生成的 v1，仅替换读取公钥的位置。两组签件模拟新旧域表，无签件协议升级。没有使用生产签件。

首轮老菜单测试仍期待旧规则表，更新独立字面量后重跑。新版本夹具首次未设私有目录模式，记录器按预期拒绝，改为 0700 后重跑。首匹配为离线替身，随包内核只做配置检查。已有 claude.ai 后缀对其预览子域的覆盖不变。

## Review 增量

显式 (?i)，首匹配替身不再传 re.I。定向复验必须提供 MIHOMO_SOURCE（MetaCubeX/mihomo 0455d0d28c4526937380505153e65a843d8612e8 的 rules/common/domain_regex.go 和 constant/metadata.go，校验 SHA256）及已缓存的 github.com/dlclark/regexp2 v1.12.0，执行 MIHOMO_SOURCE="$src" python3 -B mvp/tests/build45/Rules.py。CoreMatch.py 关闭 Go 联网，直接编译固定源码的 DomainRegex 与 RuleHost，Base 和无关类型以最小替身提供。使用实际渲染的规则字段测试 Host、SniffHost 和不传外部选项的 regexp2。该版本原生编译选项为 IgnoreCase。此证据限规则求值，不声称执行完整内核流量或实机。
