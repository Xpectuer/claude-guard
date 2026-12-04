# 二局 · VirtualBuddy guest 权限与恢复交机单

二局仅在 M4 Air 宿主 shell 发起 SSH。网络命令全部在本轮授权的 macOS guest 中运行。机主操作 VirtualBuddy 窗口，开启 guest 的 Remote Login，全程观察并取消授权框，SSH 断线时负责保全现场。Desktop 纳入本版；系统 PAC 跟随仍未测。

### 机主交接

- [ ] 正常关机并封存的干净母本名/版本 ______，macOS 构建 ______，Desktop 版本 ______，普通本地账号/UID ______，独立管理员账号/UID 或缺项 ______，Remote Login 可用 ______。
- [ ] 机主对**每轮**使用 VirtualBuddy **Duplicate/APFS 克隆**创建独立新副本，仅启动对应副本。登记轮次 ______、母本 ______、副本名 ______、持久盘标识/根卷 UUID ______、guest SSH 地址及主机指纹 ______、观察窗口与机主 ______。普通 P0、管理员对照、R1、R2、R3 各用独立副本。
- [ ] 专用活动服务名称 Guard-QA，交接 UUID ______，接口 ______；独占 guest，无其他 PAC 写入者、Guard 已退出、无真实 pending。Ethernet 可能是显示值。UUID 只接受机主交接值和夹具枚举交叉核对；不从 Ethernet、enX 或其他名字推断，也不自动改名。
- [ ] 普通 P0 授权人/窗口 ______；允许的唯一尝试为本单的 networksetup 命令。管理员对照单独授权/窗口 ______；夹具 R2/R3 的后续授权 ______。机主确认两轮在相同策略、系统版本和母本上比较，拒绝为通过测试临时赋权。
- [ ] 独立证据卷及访问人 ______、副本外导出核验人 ______。仅在导出、核验后删除测试副本，保留关机母本。异常强停若另获授权，仅从**同一副本、同一盘**重启，签“虚机异常停止”。物理断电、真实 Wi-Fi、宿主机恢复未验。

### 预置附件（机主，封存关机母本前）

从交付回执复制完整提交 SHA 到下方提示。由机主在建母本时执行，目标目录须不存在。此步骤只取件、核摘要和解包，不运行夹具。若 guest 无仓库访问，可在有读权限的交付机执行取件和解包，再将整个目录原样复制到 guest 的同一路径，在 guest 复核两份清单。机主预置 Remote Login、两个测试身份和独立外部卷入口，复核完成后正常关机、封存母本。两种账户应可读预置附件并执行包内程序。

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
for f in SHA256SUMS.owner OWNER-CHECKLIST.md pac-p0.sh pac-p0-review.py pac-owner.sh pac-evidence.py pac-recovery-qa-arm64-194.zip TEST-PLAN.md MATRIX.md; do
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

**Air 宿主 shell**：用本轮身份直接 Remote Login。先用机主提供的副本名、IP、SSH 主机指纹及唯一已开机窗口确认目标。管理员对照直接以另一个获准的本地管理员账号 SSH 登录。全程禁止 sudo、su、输入管理员密码或在普通会话内切换身份。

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

### P0 首写与对照

1. **普通账户副本，guest SSH**：执行下行。脚本首先留存 UID、本地账户记录、组与 admin 成员身份、排除 root、SSH 入口、UTC 时间、系统版本、盘、母本/副本及还原基线、按 UUID 的完整原始 plist 和有效配置。机主须从 VirtualBuddy 窗口观察至工具退出。在写前提示处核对上述证据以及 original.plist 中两个 PAC 键的有无、类型和值。旧 URL 必须与 marker.txt 不同。确认后脚本再次核对服务唯一性及原值，只调用一次 `/usr/sbin/networksetup -setautoproxyurl Guard-QA "$url"`，其中 url 为本轮唯一的本地回环事务标记；无其他网络写入。

   ```sh
   bash ../pac-p0.sh standard "$S" "$E/P0-standard"
   ```

2. 弹框即由机主取消，本轮立即停止，只做只读取证。机主全程看见窗口且确认无框才能记 no；无窗口、SSH 断线或中断记 unknown/阻塞，切勿靠 SSH 静默推断。不要重试或续跑其他用例。命令返回后立即按 UUID 读回 after.plist、scutil --proxy，保留 stdout、stderr、原始退出码、观察时间、UI 原文/截图与取消动作。SSH 中断时机主保留当前副本，只读补采字典、有效代理及现场时间，缺失的退出码或 UI 记未知。
3. **管理员对照**：前轮触发停止或没有独立管理员时，本轮填“对照待测”。需要时由现场协调另开授权轮，从同一关机母本 Duplicate，按本单的 SSH 首步重新核对。管理员使用自己的独立证据目录，机主将普通轮 marker.txt 的完整 URL 原样交给对照轮，不传普通账户凭据。确认 command.txt、服务 UUID、原始 plist、系统、策略及母本相同，才能比较。脚本只发出与普通轮相同的命令和参数；弹框仍取消并停止。

   ```sh
   bash ../pac-p0.sh admin "$S" "$E/P0-admin"
   ```

| P0 判定 | 必须具备的现场证据 |
| --- | --- |
| 可写 | 非 root、非 admin 的本地普通 SSH 身份，机主确认无提示，退出 0，两个输出均无报错。同一 UUID 的持久字典从不同旧值变为本轮 URL 字符串，启用位保持原键/类型/值或变为整数 1，其余字段完全相同。另列有效配置；仅凭退出 0 或有效配置不足以签。 |
| 需管理员授权 | 普通轮明确出现系统管理员授权框并被取消，记录原文及是否零写入；或普通轮有明确权限拒绝、独立管理员对照同命令同标记无提示成功且读回吻合。仅管理员成功时，普通账号结论仍待测。 |
| 不可写 | 两轮输入、服务、基线、窗口、账户和观察链完整，有明确且可归因的禁止写入策略或两种获准身份均受同一明确写入限制，两轮持久字典都未变。限定此次配置和调用路径。 |
| 待测/阻塞 | 缺设备、缺对照、无回读、参数/环境错误、意外取消、中断、不可观测、部分变更或只有退出码。出现授权框并取消时可按上行权限提示判定授权需求，另核对零写入。退出 0 同时报告错误须保留两路原文并按原因判定。 |

**机主记录**：普通轮证据/窗口观察 ______，原/新 URL 与 enable 的存在性、类型和值 ______，无关字段及有效配置差异 ______，管理员对照证据/待测原因 ______，调用路径结论/签署人 ______。出现意外或部分变更即记缺陷并保全。管理员身份无提示成功不能放行 R2/R3。networksetup 的结论只适用于该命令、该账户和服务；夹具与产品的 SystemConfiguration 路径仍需分别验证。

### 每轮证据导出与原值核验

**guest SSH**：将本轮的时间、版本、UUID、盘/副本及 SSH 入口、命令/输出/退出码、UI 观察、原始和读回 plist、scutil --proxy 留在副本外的受控卷。R2/R3 还保留 before、installed、失败现场、属于本轮的 pending.json 和元数据。失败、部分写入或无法读回时，保留副本并逐项记缺，不手删事务、不用命令反写原值。SSH 不可用由机主从 VirtualBuddy 窗口保全并导出。封存前记录 UI 目击结果，不保存密码或令牌。

```sh
printf '本轮 P0-standard/P0-admin/R1/R2/R3：'; read -r N
(cd "$E/$N" && test ! -e EXPORT.sha256 && find . -type f ! -name EXPORT.sha256 -exec shasum -a 256 {} + > EXPORT.sha256 && shasum -a 256 -c EXPORT.sha256)
```

**取证端**在同一份导出目录执行 `shasum -a 256 -c EXPORT.sha256`，核对完整性后仅对外提供脱敏副本。机主正常关机测试副本，核验后可删除；保留母本，从关机母本 Duplicate 得到新的干净副本。在新副本按交接值核对系统盘、首条 list 和 UUID，再在 **guest SSH** 运行如下复核，读回字典与有效配置应等于测试前 original。原始证据保留，复核数据另存 reset-*。强停验收绝不能用此更换副本流程代签。

```sh
printf '刚完成的轮次：'; read -r N
bash ../pac-owner.sh verify-reset "$S" "$E/$N"
```

**取证端（Python 3）**：普通轮人工核对观察、版本/服务与证据后，执行下列只读核验并保存普通用户凭据。仅在脚本通过且机主核对同一母本及授权后进入 R2/R3。诊断输出、缺证、未知 UI、复原差异一律停在门禁。不得用管理员轮记录签发该凭据。

```sh
(set -C; python3 pac-p0-review.py "$E/P0-standard" > "$E/P0-standard/ordinary.pass")
```

### 恢复工具三例

二局在各自新副本的 **guest SSH** 执行，每次先核对入口、服务、盘与账户。R1 可独立执行。R2/R3 取相同普通账户、系统构建、母本、UUID 和新的专用副本，每次只运行当前例，再按上节导出和复原读回。

| 例 | 命令 | 验收要求 |
| --- | --- | --- |
| R1 | `bash ../pac-owner.sh R1 "$S" "$E/R1"` | 无 pending 时退出 0，输出“无待恢复记录”，原始字典与有效配置未变。 |
| R2 | `bash ../pac-owner.sh R2 "$S" "$E/R2"` | missing 在同 UUID 构造两键缺失、合法 pending 和本轮 installed。工具恢复后两键均缺失，其余字段及类型不变。 |
| R3 | `bash ../pac-owner.sh R3 "$S" "$E/R3"` | off 构造旧 URL 和整数 0。恢复后旧 URL、启用位的存在性、值及类型全部一致。 |

R2/R3 的 installed URL 含本轮小写 UUID，启用位为整数 1。恢复目录 0700、记录 0600、属同一 UID、单链接普通文件。遇已有真实事务、外部改写、权限拒绝或授权提示即停。**取证端**运行 `python3 pac-evidence.py "$E/R1" "$E/R2" "$E/R3"` 核验完整 plist、事务和复原证据。R1 ______，R2 ______，R3 ______，证据索引 ______。
