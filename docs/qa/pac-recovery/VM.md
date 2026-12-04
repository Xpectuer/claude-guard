# Guest-QA 专用 guest 执行单

原恢复包保持原摘要。随执行单另附的 arm64 夹具仅将允许的专用服务名从 Guard-QA 改为 Guest-QA，恢复程序仍取原包。无需在 guest 安装编译器。使用 ../guest/pac-fixture-guest list 输出逐行 UUID/服务名，须找到唯一且完整匹配 Guest-QA 的行。

每项记「通过／失败／未验」及证物路径。每种有写入的场景使用独立的干净快照，先导出证物再回滚。仅在机主确认此 VM、网络服务和时间窗后执行写操作；普通用户，要求提权即停止。不得在宿主或 Air 执行写操作。下述命令按同一 zsh 会话执行，任何非预期输出停在当步。

- [ ] 核签发消息的远端 ref、完整 commit 和 ZIP SHA-256。进入取件目录后：

```sh
ditto -x -k pac-recovery-guest-kit.zip guest
(cd guest && shasum -a 256 -c SHA256SUMS)
ditto -x -k pac-recovery-qa-arm64-194.zip kit
cd kit
shasum -a 256 -c SHA256SUMS
sw_vers; uname -m; id -u
../guest/pac-fixture-guest list
networksetup -listnetworkserviceorder
scutil --nwi
scutil --proxy
```

- [ ] 五行 OK、架构 arm64，UID 非 0。交叉核对 Guest-QA 的 UUID、网卡、当前有效接口和默认路由（用 `route -n get default`）。管理人员预设专用真实网络服务名 Guest-QA。没有唯一映射、普通用户不能写、外部工具正在改代理或无快照时停止。不要改名日用服务凑条件。
- [ ] 安装及证物基线。仅替换 S 为上步真实 UUID，命令返回非零则停止。干净基线不得已有恢复目录。

```sh
S='<现场 UUID>'
N=Guest-QA
R="$HOME/Library/Application Support/ClaudeGuard/PAC-Recovery"
E=$(mktemp -d "$HOME/Desktop/PAC-QA.XXXXXX")
umask 077
test ! -e "$R" && install -d -m 700 "$R" && install -m 700 guard-pac-recover "$R/guard-pac-recover"
../guest/pac-fixture-guest read "$S" > "$E/original.plist"
networksetup -getautoproxyurl "$N" > "$E/service-before.txt"
scutil --proxy > "$E/effective-before.txt"
```

- [ ] **无记录**：`../guest/pac-fixture-guest none && "$R/guard-pac-recover"`。预期退出 0、输出「无待恢复记录」。运行 `../guest/pac-fixture-guest read "$S" > "$E/after.plist" && ../guest/pac-fixture-guest compare "$E/original.plist" "$E/after.plist"`，预期退出 0。留证、还原快照。
- [ ] **原值不存在**：新快照重做准备，取 MODE=missing。**原值存在但关闭**：另一新快照取 MODE=off。两例分别执行以下命令，每步预期 0。

```sh
MODE=missing  # 在第三例改为 off
../guest/pac-fixture-guest "$MODE" "$S" > "$E/before.plist" &&
../guest/pac-fixture-guest read "$S" > "$E/installed.plist" &&
networksetup -getautoproxyurl "$N" > "$E/service-installed.txt" &&
scutil --proxy > "$E/effective-installed.txt" &&
stat -f '%Su %Sp %l %N' "$R" "$R/pending.json" &&
cp "$R/pending.json" "$E/journal.json" &&
"$R/guard-pac-recover" &&
../guest/pac-fixture-guest read "$S" > "$E/after.plist" &&
../guest/pac-fixture-guest compare "$E/before.plist" "$E/after.plist" &&
networksetup -getautoproxyurl "$N" &&
scutil --proxy
```

- [ ] installed.plist 与已登记的唯一 URL 完全一致且启用位为整数 1。missing 恢复后 URL 与启用键均缺失；off 恢复后 URL 为 http://127.0.0.1:18786/original.pac、启用位为整数 0。两例 before/after 原始字典相等，其他字段保留。恢复目录属测试用户、0700；记录属同用户、0600、单链接。read 子进程的原始字典是键存在性证据；networksetup 用于人读，scutil 用于当前有效值。
- [ ] **单列 networksetup 写入/恢复对照**：仅在上述有记录例刚完成、原 UUID/原基线未变化、事务记录仍在、同一 VM 无其他写入者的窗口执行。使用同一事务原已登记的 URL 回放，不能新造 URL 或按别的服务名写。业务入口关闭。若不满足写前条件，将本项记未验。

```sh
(
  set -eu
  ../guest/pac-fixture-guest read "$S" > "$E/pre-cli.plist"
  ../guest/pac-fixture-guest compare "$E/before.plist" "$E/pre-cli.plist"
  u=$(plutil -extract installed.url raw -o - "$R/pending.json")
  networksetup -setautoproxyurl "$N" "$u"
  networksetup -getautoproxyurl "$N"
  ../guest/pac-fixture-guest read "$S" > "$E/cli-installed.plist"
  ../guest/pac-fixture-guest compare "$E/installed.plist" "$E/cli-installed.plist"
  scutil --proxy > "$E/cli-effective.txt"
  "$R/guard-pac-recover"
  ../guest/pac-fixture-guest read "$S" > "$E/cli-restored.plist"
  ../guest/pac-fixture-guest compare "$E/before.plist" "$E/cli-restored.plist"
  networksetup -getautoproxyurl "$N"
  scutil --proxy > "$E/cli-effective-after.txt"
)
```

设置 URL 本身会启用 PAC。单独 `networksetup -setautoproxystate Guest-QA off` 仅关闭启用位，无法精确恢复“原键不存在”，也不能代替恢复程序。回放中断时保留快照和输出，用离线工具复核或回退专用快照，不盲目重发写命令。

- [ ] 实际普通权限写入、原始读回、有效值、独立恢复、外部改写保留均逐一记录。
- [ ] 强退、断电、登录恢复、Desktop 四入口及主动报警单列，未实际执行均记未验。仅恢复工具成功不能给这些项目签字。
