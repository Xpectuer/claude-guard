# 二局 · M4 Air 专用 macOS guest 交机单

本版纳入 Claude Desktop。二局在 **guest 本地控制台**执行 R1–R3。本单交付 Dev 194 e2525 的 arm64 恢复子项候选，完整产品包及 Desktop 系统 PAC 跟随另行验收。三例仅用专用账户和独立服务。网络变更均留在 guest；产品共享 PAC 写入保持关闭。

### 机主交接（逐项勾选并留值）

- [ ] M4 Air 上全新 Apple Silicon macOS guest；guest 名 ______，macOS 版本/构建 ______，Desktop 版本 ______。独立本地控制台进入方式 ______，断网仍可登录的原账户/UID ______。
- [ ] 授权人/时段 ______，准许在 guest 的 Guard-QA 服务模拟 PAC、普通用户运行恢复工具、取证后还原 ______。机主准备权限；夹具写入需账户能取得 SystemConfiguration 设置锁并提交、应用，恢复工具在同一普通账户运行。任何提权请求均停测，不用 sudo。强停独立授权范围 ______。
- [ ] 专用服务名 **Guard-QA**，机主交接 UUID ______，实际承载流量的虚拟接口 ______。已暂停其他 PAC 写入者及 Guard 主应用，原账户没有真实待恢复记录；还原窗口内独占 guest ______。
- [ ] 独立持久系统盘标识（虚拟磁盘 UUID/宿主盘文件）______，guest 根卷 UUID ______。原网络配置已保存，干净还原点名/时间 ______。测试委托人确认物理专机使用时已有经验证的等效整机还原点 ______。
- [ ] 独立受控外部证据卷挂载路径 ______，访问人 ______。**每例分别从同一干净还原点开机，先将原始证据导出并核验，再允许复位。** 强停另行排窗，强停前后同一持久系统盘核对值 ______ / ______，首次登录前不回滚快照。
- [ ] 执行人 ______，恢复子项包 SHA-256 ______，完整产品版本/摘要（待交付可留空）______。Desktop 测试账号与团队中继观测窗口 ______；不登记密码、令牌、对话正文。
- [ ] VM 强停仅签“虚机异常停止”。物理断电、真实 Wi-Fi、宿主机恢复均未验。Desktop 跟随结果须在真实 Desktop 入口另签。

### 预置附件（机主，创建干净还原点前）

从交付回执复制完整提交 SHA 到下方提示。在 guest 的普通账户执行，目标目录须不存在。此步骤只取件、核摘要和解包，不运行夹具。若 guest 无仓库访问，可在有读权限的交付机执行取件和解包，再将整个目录原样复制到 guest 的同一路径，在 guest 复核两份清单。随后保存干净还原点。外部证据卷单独挂载，不纳入快照。

```bash
bash -e <<'FETCH'
read -r -p '粘贴交付提交的完整 SHA：' SHA </dev/tty
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]]
BASE=/Users/Shared/Guard-QA-194
mkdir -m 700 "$BASE"
cd "$BASE"
git init -q repo
git -C repo fetch --depth=1 https://github.com/Xpectuer/claude-guard.git "$SHA"
src=docs/tasks/261204-macos-user-mode-qa
for f in SHA256SUMS.owner OWNER-CHECKLIST.md pac-owner.sh pac-evidence.py pac-recovery-qa-arm64-194.zip TEST-PLAN.md MATRIX.md; do
    git -C repo show "$SHA:$src/$f" > "$f"
done
shasum -a 256 -c SHA256SUMS.owner
mkdir dev
ditto -x -k pac-recovery-qa-arm64-194.zip dev
(cd dev && shasum -a 256 -c SHA256SUMS)
FETCH
```

Dev 压缩包 SHA-256 为 `fbbfedd3cba5b424bc87f2b1bd689ee138560254a08e17f6a31a0c94f5cc0402`。包内五项含两支 arm64 程序、两份 Swift 源码及《准备与验收.md》。

### 二局现场执行

**第一条只读命令**（每次从还原点启动后，在 guest 本地控制台）：

```sh
/Users/Shared/Guard-QA-194/dev/pac-fixture list
```

先将输出中 `Guard-QA` 的完整 UUID 与机主交接值逐字核对。缺失、重名、UUID 不符、窗口外或控制台在宿主上，立即停止。在同一终端执行以下准备，输入现场交接值。每次快照复位后重新执行第一条命令及准备块。R1、R2、R3 的证据目录均由脚本新建；E 填独立证据卷上已建的本轮专属父目录。

```sh
cd /Users/Shared/Guard-QA-194/dev
printf 'Guard-QA 交接 UUID：'; read -r S
printf '外部证据父目录绝对路径：'; read -r E
scutil --nwi
networksetup -listnetworkserviceorder
diskutil info /
```

核实活动接口和系统盘与交接值一致。下面三行**分三次开机执行**，每次仅复制当前用例的一行。

| 用例 | 在解包目录执行 | 候选运行后的判据 |
| --- | --- | --- |
| R1 无记录 | `bash ../pac-owner.sh R1 "$S" "$E/R1"` | `none` 确认无 pending；候选退出 0、提示“无待恢复记录”。原始字典和有效配置不变。 |
| R2 两键缺失 | `bash ../pac-owner.sh R2 "$S" "$E/R2"` | `missing` 在同一 UUID 上构造真实缺键基线、v1 记录和本次 installed；恢复后 URL 与 enable 都缺失。 |
| R3 URL 存在且显式关闭 | `bash ../pac-owner.sh R3 "$S" "$E/R3"` | `off` 构造基线原 URL `http://127.0.0.1:18786/original.pac` 和整数 0，再写本次 installed；恢复后两键都存在，值和类型与基线相同。 |

脚本直接调用 Dev 的 `none/missing/off/read/compare`，以普通用户执行 `"$HOME/Library/Application Support/ClaudeGuard/PAC-Recovery/guard-pac-recover"`。R2/R3 的 installed URL 含本轮小写事务 UUID，enable 为整数 1；恢复目录 0700，单链接普通文件 pending.json 为 0600，均属原账户。写入之前必须无记录且恢复目录不存在。若已有真实记录、第三方更改或失败，停写并保留现场，不删除事务、不覆盖原值。夹具没有 PAC 监听，现场可能暂时断网。

**每例结束后**，在外部卷确认时间、服务 UUID、系统及候选版次、原始/基线/installed/恢复后 plist、有效配置、stdout/stderr、退出码，以及本例生成的 pending.json、属主和模式均已导出。R1 没有基线写入及 pending；中途失败可能尚未生成后续文件，登记缺项并保留 failure.plist 和 failure-effective.txt。记录改写或第三方数据时先由机主确认保全与脱敏范围。证据卷仅供授权人员访问，对外仅交脱敏副本。重复运行用新的证据父目录。

在 guest 的外部证据目录生成证物清单（将 `N` 设为本例），在卷外的取证端对同一份导出运行 `shasum -a 256 -c EXPORT.sha256`。核对成功并确认无其他用户新数据后，机主从本地控制台还原到交接时的干净快照或已验证的等效还原点。恢复工具还原的是夹具构造的基线，此次复位才恢复测试前真实原值。

```sh
printf '本例 R1/R2/R3：'; read -r N
(cd "$E/$N" && test ! -e EXPORT.sha256 && find . -type f ! -name EXPORT.sha256 -exec shasum -a 256 {} + > EXPORT.sha256 && shasum -a 256 -c EXPORT.sha256)
```

复位后再次完成第一条只读命令和准备块，核对原盘、原 UUID，输入刚完成的例号。下列命令重新读取实际字典与有效配置，并同外部卷上的 original.plist、original-effective.txt 比较。失败则保留现场并停止后续用例。

```sh
printf '刚复位的例号：'; read -r N
bash ../pac-owner.sh verify-reset "$S" "$E/$N"
```

三例证据齐全后，在具备 Python 3 的取证端运行 `python3 pac-evidence.py "$E/R1" "$E/R2" "$E/R3"`。它按完整 plist 比较键的存在性、类型、值及无关字段，并核验记录 schema、事务唯一性和复位读回。现场签署人另核对 metadata、命令日志、有效配置及观察时间。R1 ______，R2 ______，R3 ______，证据索引 ______。
