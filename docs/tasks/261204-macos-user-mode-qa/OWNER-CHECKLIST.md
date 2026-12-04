# 二局 · VirtualBuddy guest 权限与恢复交机单

二局仅在 M4 Air 宿主 shell 发起 SSH。网络命令全部在本轮授权的 macOS guest 中运行。机主操作 VirtualBuddy 窗口，开启 guest 的 Remote Login，交接 SSH 入口，断线时协助保全现场。Desktop 纳入本版；系统 PAC 跟随仍未测。

### 机主交接

- [ ] 正常关机并封存的干净母本名/版本 ______，macOS 构建 ______，Desktop 版本 ______，普通本地账号/UID ______，独立管理员账号/UID 或缺项 ______，Remote Login 可用 ______。
- [ ] 机主对**每轮**使用 VirtualBuddy **Duplicate/APFS 克隆**创建独立新副本，仅启动对应副本。登记轮次 ______、母本 ______、副本名 ______、持久盘标识/根卷 UUID ______、guest SSH 地址及主机指纹 ______、本轮执行授权时段与机主 ______。普通 P0、管理员对照、R1、R2、R3 各用独立副本。
- [ ] 专用活动服务名称 Guard-QA，交接 UUID ______，接口 ______；独占 guest，无其他 PAC 写入者、Guard 已退出、无真实 pending。Ethernet 可能是显示值。UUID 只接受机主交接值和夹具枚举交叉核对；不从 Ethernet、enX 或其他名字推断，也不自动改名。
- [ ] 普通 P0 授权人/窗口 ______；允许的唯一尝试为本单的 networksetup 命令。管理员对照单独授权/窗口 ______；夹具 R2/R3 的后续授权 ______。机主确认两轮在相同策略、系统版本和母本上比较，拒绝为通过测试临时赋权。
- [ ] 独立证据卷及访问人 ______、副本外导出核验人 ______。仅在导出、核验后删除测试副本，保留关机母本。异常强停若另获授权，仅从**同一副本、同一盘**重启，签“虚机异常停止”。物理断电、真实 Wi-Fi、宿主机恢复未验。

### 预置附件（机主，封存关机母本前）

从交付回执复制完整提交 SHA 到下方提示。由机主在建母本时执行，目标目录须不存在。此步骤只取件、核摘要和解包，不运行夹具。若 guest 无仓库访问，可在有读权限的交付机执行取件和解包，再将整个目录原样复制到 guest 的同一路径，在 guest 复核两份清单。机主预置 Remote Login、普通测试身份（若另做管理员对照，再准备管理员身份）和独立外部卷入口，复核完成后正常关机、封存母本。两种账户应可读预置附件并执行包内程序。

```bash
bash -e <<'FETCH'
read -r -p '粘贴交付提交的完整 SHA：' SHA </dev/tty
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]]
BASE=/Users/Shared/Guard-QA-194
umask 022
mkdir -m 755 "$BASE"
cd "$BASE"
git init -q repo
git -C repo fetch --depth=1 https://github.com/Xpectuer/claude-guard.git "$SHA"
src=docs/tasks/261204-macos-user-mode-qa
for f in SHA256SUMS.owner OWNER-CHECKLIST.md pac-bounded.pl pac-p0.sh pac-p0-review.py test-pac-p0-review.py pac-owner.sh pac-evidence.py pac-recovery-qa-arm64-194.zip TEST-PLAN.md MATRIX.md; do
    git -C repo show "$SHA:$src/$f" > "$f"
done
shasum -a 256 -c SHA256SUMS.owner
mkdir dev
ditto -x -k pac-recovery-qa-arm64-194.zip dev
(cd dev && shasum -a 256 -c SHA256SUMS)
FETCH
```

Dev 压缩包 SHA-256 为 `fbbfedd3cba5b424bc87f2b1bd689ee138560254a08e17f6a31a0c94f5cc0402`。包内五项含两支 arm64 程序、两份 Swift 源码及《准备与验收.md》。

### 每轮入口与只读取证

**Air 宿主 shell**：用本轮身份直接 Remote Login。先用机主提供的副本名、IP、SSH 主机指纹及唯一已开机副本确认目标。管理员对照直接以另一个获准的本地管理员账号 SSH 登录。全程禁止 sudo、su、输入管理员密码或在普通会话内切换身份。

```sh
printf '本轮测试账号@已确认的guest地址：'; read -r TARGET
ssh -t "$TARGET"
```

**guest SSH 首条只读命令**：

```sh
/Users/Shared/Guard-QA-194/dev/pac-fixture list
```

仅当输出中恰好有一个 Guard-QA，且其 UUID 与机主交接值逐字相同，才可继续。任何不匹配即停。以下均在同一 **guest SSH** 中执行；E 是本批次在副本外卷上已经建好的绝对路径。每次更换副本重新核对入口、盘和实际 UUID。

```sh
cd /Users/Shared/Guard-QA-194/dev
printf '机主交接的 Guard-QA UUID：'; read -r S
printf '独立卷上的证据父目录：'; read -r E
scutil --nwi
networksetup -listnetworkserviceorder
diskutil info /
```

### R1 权限判定（脚本原名 P0）

现场所称 **R1 权限判定**对应 `pac-p0.sh standard`，证据目录沿用 P0-standard，测普通账户能否写入本轮 URL。恢复矩阵原 **R1/none** 对应 `pac-owner.sh R1`，只测无待恢复记录时的行为。两项各用独立副本，均可在获准时段仅经 SSH 完成。**GUI 授权弹窗的存在与否不由 R1 判定**。

**本轮已判定 PASS。** 普通账户经 `networksetup` 写 Guard-QA PAC 需要管理员授权，本次不可写。现场 `completion=exited`、`exit=14`，stdout 为 `** Error: Command requires admin privileges.`，stderr 为空。同一 UUID 原始 URL、enable 两键均缺失，持久与有效读回各自未变。原 `1186ef37` 分类器记“未验”，本次按双通道诊断修订；以下命令供后续获准复测。恢复 none、管理员对照均未执行，R2/R3 继续关闭。

1. **普通账户副本，guest SSH**：执行下行。脚本首先留存 UID、本地账户记录、组与 admin 成员身份、排除 root、SSH 入口、UTC 时间、系统版本、盘、母本/副本及还原基线、按 UUID 的完整原始 plist 和有效配置。在写前提示处核对上述证据以及 original.plist 中两个 PAC 键的有无、类型和值。旧 URL 必须与 marker.txt 不同。确认后脚本再次核对服务唯一性及原值，只调用一次 `/usr/sbin/networksetup -setautoproxyurl Guard-QA "$url"`，其中 url 为本轮唯一的本地回环事务标记；无其他网络写入。

   ```sh
   bash ../pac-p0.sh standard "$S" "$E/P0-standard"
   ```

2. 采集器在 30 秒到期后终止本次命令，保留退出码或信号、结束原因、两路原文，再立即按 UUID 读取 after.plist 及有效配置。超时、中断、SSH 断线或缺读回记未验；保留本副本，只读补采，禁止重试、输入密码、sudo 或绕过。原始证据见 stdout、stderr、exit.txt、child-status.txt、completion.txt。
3. **可选管理员对照**：在单独获准的独立副本、原生管理员 SSH 会话中使用普通轮的相同 URL 和参数采集，对照结果单列。普通 R1 独立判定，不等待管理员轮。

   ```sh
   bash ../pac-p0.sh admin "$S" "$E/P0-admin"
   ```

| P0 判定 | 必须具备的现场证据 |
| --- | --- |
| 可写 | 正常退出 0、无错误或未解释诊断；非 root、非 admin 的普通账户，在同一 UUID 的完整持久字典中，URL 从不同原值变成本轮指定字符串。核对启用位及无关字段，保存操作前后原始 plist。 |
| 需管理员授权 | 非零正常退出、stdout 或 stderr 的原始诊断明确指出需要管理员权限，同一 UUID 持久配置与有效配置各自读回不变。记录实际码和逐字原文。 |
| 不可写 | 非零正常退出、stdout 或 stderr 的原始诊断明确指出当前策略禁止写入，同一 UUID 持久配置与有效配置各自读回不变。结论限本身份、服务、系统与命令。 |
| 未验/阻塞 | 仅有通用退出码、Permission denied 等不足以区分原因的文字、任一通道未知或相互冲突的诊断、零退出而 URL 未改、意外字段变化、挂起/中断、读回不全等。保留实际码与全部原文，不推断管理员是否有权。 |

**执行记录**：普通轮证据 ______，原/新 URL 与 enable 的存在性、类型和值 ______，无关字段及有效配置差异 ______，实际退出码 ______，stdout 原文 ______，stderr 原文 ______，可选管理员对照 ______，结论/签署人 ______。在取证端运行 `python3 pac-p0-review.py --classify "$E/P0-standard"`。脚本分别保留两路原文和实际退出码，只接受非空通道均给出相同类别的明确诊断，对其他措辞保留原文供复核。管理员结果不能代签普通用户，networksetup 的结果只覆盖该调用路径。

### 每轮证据导出与原值核验

**guest SSH**：将本轮的时间、版本、UUID、盘/副本及 SSH 入口、命令/输出/退出码或信号、原始和读回 plist、scutil --proxy 留在副本外的受控卷。R2/R3 还保留 before、installed、失败现场、属于本轮的 pending.json 和元数据。失败、部分写入或无法读回时，保留副本并逐项记缺，不手删事务、不用命令反写原值。SSH 不可用由机主从 VirtualBuddy 窗口保全并导出。禁止保存密码或令牌。

```sh
printf '本轮 P0-standard/P0-admin/R1/R2/R3：'; read -r N
(cd "$E/$N" && test ! -e EXPORT.sha256 && find . -type f ! -name EXPORT.sha256 -exec shasum -a 256 {} + > EXPORT.sha256 && shasum -a 256 -c EXPORT.sha256)
```

**取证端**在同一份导出目录执行 `shasum -a 256 -c EXPORT.sha256`，核对完整性后仅对外提供脱敏副本。机主正常关机测试副本，核验后可删除；保留母本，从关机母本 Duplicate 得到新的干净副本。在新副本按交接值核对系统盘、首条 list 和 UUID，再在 **guest SSH** 运行如下复核，读回字典与有效配置应等于测试前 original。原始证据保留，复核数据另存 reset-*。强停验收绝不能用此更换副本流程代签。

```sh
printf '刚完成的轮次：'; read -r N
bash ../pac-owner.sh verify-reset "$S" "$E/$N"
```

**取证端（Python 3）**：普通轮核对版本、服务和原始读回后，执行下列只读核验并保存普通用户凭据。仅在脚本通过且机主核对同一母本及授权后进入 R2/R3。权限不明、缺证或复原差异时保持门禁关闭。不得用管理员轮记录签发该凭据。

```sh
(set -C; python3 pac-p0-review.py "$E/P0-standard" > "$E/P0-standard/ordinary.pass")
```

### 恢复工具三例

二局在各自新副本的 **guest SSH** 执行，每次先核对入口、服务、盘与账户。恢复 R1/none 可仅经 SSH 独立执行。仅 R2/R3 的现场写入遵循各自授权和观察安排。R2/R3 取相同普通账户、系统构建、母本、UUID 和新的专用副本，每次只运行当前例，再按上节导出和复原读回。

| 例 | 命令 | 验收要求 |
| --- | --- | --- |
| R1 | `bash ../pac-owner.sh R1 "$S" "$E/R1"` | 无 pending 时退出 0，输出“无待恢复记录”，原始字典与有效配置未变。 |
| R2 | `bash ../pac-owner.sh R2 "$S" "$E/R2"` | missing 在同 UUID 构造两键缺失、合法 pending 和本轮 installed。工具恢复后两键均缺失，其余字段及类型不变。 |
| R3 | `bash ../pac-owner.sh R3 "$S" "$E/R3"` | off 构造旧 URL 和整数 0。恢复后旧 URL、启用位的存在性、值及类型全部一致。 |

R2/R3 的 installed URL 含本轮小写 UUID，启用位为整数 1。恢复目录 0700、记录 0600、属同一 UID、单链接普通文件。遇已有真实事务、外部改写、权限拒绝或授权提示即停。**取证端**运行 `python3 pac-evidence.py "$E/R1" "$E/R2" "$E/R3"` 核验完整 plist、事务和复原证据。R1 ______，R2 ______，R3 ______，证据索引 ______。
