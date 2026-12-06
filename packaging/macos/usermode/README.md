# macOS 用户模式版构建与切换

产品身份为 `com.team.claude-guard`，安装到 `/Applications/Claude Guard.app`。独立收据为
`com.claudeguard.pkg.usermode`。签名 Info.plist 包含 `ClaudeGuardEdition=user-mode`、
`ClaudeGuardEditionSchema=1`、`ClaudeGuardReceipt` 和 `ClaudeGuardDeveloperTeam`。
发布记录同时绑定 `CFBundleVersion`、`CFBundleShortVersionString`、发行团队、收据、签名和 BOM。

## Release 构建和验证

每种架构使用相应的 macOS 构建机、冻结提交、Cargo.lock、已发布的资产钉扎清单和已获准的 Ed25519 公钥。
准备钉扎的 mihomo 解压二进制、原始归档及同源 `Mihomo-LICENSE.txt`。构建器按原始字节检查许可文本。
Release 归档对应源码的发布位置和版本，随签名包记录所分发 mihomo 的版本与来源。
[资产校验器](../../scripts/verify-assets-manifest.py) · [钉扎版 GPL 文本](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/LICENSE)
将 `CLAUDE_GUARD_ADMIN_PUBKEY_B64` 设为正式验证公钥。下列变量由 Release 按本次发布填写，
构建号应大于既有 user-mode 发行版，输出目录为仓库外一个尚不存在的位置。

`release.py check-builds --team "$DEVELOPER_TEAM_ID"` 用独立 target 目录执行 L1 和 L2，校验正式、
到期刺激和历史基线的 feature 与参数边界。历史基线实机 600 秒证据由 QA 用独立 run 记录。

```sh
python3 packaging/macos/usermode/release.py build \
  --arch "$ARCH" --stage "$ASSET_STAGE" --output "$RELEASE_OUTPUT" \
  --version "$VERSION" --build-number "$BUILD_NUMBER" --team "$DEVELOPER_TEAM_ID" \
  --application-identity "$DEVELOPER_ID_APPLICATION" --installer-identity "$DEVELOPER_ID_INSTALLER"
```

构建器从内向外签两个嵌套 Mach-O 和 app，最后用 Developer ID Installer 签包。保留冻结源、
工具链、feature 图、strip 命令、同次编译未 strip 的 user-connect、三个正式二进制摘要以及
mihomo 的源版本和 GPL 文本。构建器对实际 pkg 重新展开校验，运行解包内的参数检查并核符号和字符串。
签前的 UI 摘要存于 app 内，最终签后的 UI、user-connect 和 mihomo 摘要存于外部发布清单。

仅在批准的放行流程中提交并装订公证。使用已配置的 Xcode Keychain profile，保存输出为
最终发布记录，再按同一个 pkg 的 SHA 归档。公证和 Gatekeeper 检验均以装订后的包为准。

```sh
python3 packaging/macos/usermode/release.py notarize "$PACKAGE" \
  --unstripped "$RELEASE_OUTPUT/user-connect.unstripped" --team "$DEVELOPER_TEAM_ID" \
  --keychain-profile "$NOTARY_PROFILE"
python3 packaging/macos/usermode/release.py verify "$PACKAGE" \
  --unstripped "$RELEASE_OUTPUT/user-connect.unstripped" --team "$DEVELOPER_TEAM_ID" --require-ticket
```

[Apple 安装包签名](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
· [Apple 公证流程](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow/)

## R5 的 Geo 边界

正式 user-mode 包的载荷、清单与 BOM 移除了两份 Geo 文件。CONNECT 保持域名判定和末尾拒绝，
原有 DNS 和路由保持原样。`geo-auto-update: false` 关闭定时更新。按需加载与补下载由配置约束，
正式 CONNECT 不启用 Geo 匹配器、Geo DNS fallback 或 Geo 规则提供方。旧版和独立 QA
继续使用各自签收的资产。

工件验证核解包及安装读回的载荷、BOM、签名和清单。正式运行验收使用同一签名 pkg，在获批的干净环境从
启动前追踪到正常退出。按进程身份独立核文件打开及失败尝试，并独立核归属外联、DNS 及失败的连接尝试。
两条观察都要覆盖初始化、正常 CONNECT、校准拒绝和退出，且包含各自可验证的正例。观测断档时标未验证。

## 从 legacy 切换

1. 在管理员和使用者共同确认前，先记录旧包 SHA、版本、来源、收据 BOM、签名和对应的随包卸载脚本。
   保留同版原包及私有备份，目录 0700，凭据 0600。备份旧 teamkey、可恢复的设置、由该版启动参数
   证实的隔离资料路径与属主／ACL，以及脱敏日志。记录旧 job、PID 及网络状态。活动 socket 和临时
   mihomo 状态仅记录身份，回退时由旧版重新创建。
2. 核已备份的原签名凭据格式、发行信任根与交接授权。可交接时，从已核签名和摘要的新候选解包到
   私有临时目录，经当前用户显式执行签名 user-connect 的 `--import-legacy-teamkey`。
   用户侧会独立验签并以 no-replace 提交。未获授权、签名不匹配或交接失败时，由发行方签发该用户的新凭据。
   原版备份须能按已验证的恢复操作复原，随后归档临时解包件。
3. 获批后正常停止旧版保护，按当前已装版本执行配套卸载器，并复查旧 job、两个 plist、socket、状态、
   app 和收据。清理或网络恢复出现异常时保留现场。核实已清场后安装独立 user-mode pkg，
   对账收据、版型、BOM、实际签名、资产和保留的用户资料。

预检明确发现旧版时返回 78；路径、签名、收据或 job 无法核清时返回 74。安装器命令行只承诺
非零，脚本输出的 `CG_USERMODE_LEGACY_PRESENT` 或 `CG_USERMODE_LEGACY_UNKNOWN` 保留在安装日志。
GUI 错误语义须由验收矩阵在目标 macOS 上确认。旧版 pkg 直接覆盖新版属于不支持态。

## 退回

正常结束新版受管会话并退出托盘，独立确认浏览器及网络子进程、受管 CLI、内核、监听与 profile 锁已退出。
新版卸载采用独立收据、启动卷、标准 app、签名和版型联合核验。默认保留已导入的凭据、用户资料及
脱敏日志。混装或证据不齐时保存两套收据、BOM、签名和进程证据，由机主选择恢复的版型。

从已核摘要和签名的 pkg 提取其签名产品资源 `Resources/usermode-uninstall.sh`。管理员先执行
`--check`，确认后执行 `--remove` 并按交互提示输入 `REMOVE`。卸载器给出隔离备份位置，
保留 app 原件以便核对失败或回退，成功清理的收据只属于 user-mode 版。若需清除个人 Chrome
资料，在卸载前由该当前用户单独确认“重置隔离资料”。

卸载器用同一个签名 runner 在原位置和暂存位置只读核验系统空闲，app 与 runner 的设备号、inode
以及预期收据在移动期间须一致。活动受管进程、既有资料锁被占用或清理记录未确认时拒绝卸载。
Guard 确认受管 CLI 未创建，或从执行前起核实该进程退出且未派生后代时，可在本次开机继续卸载检查。
如果观察缺失或启动方式派生了无法逐一确认退出的后代，结束会话后须重启本机，再执行卸载检查。
暂存后核验失败且原位空闲、原收据和暂存身份仍可信时恢复原位，保留收据。Chrome 异常退出时，
先在相应用户的托盘执行「重新检查占用」，再核对卸载条件。

核实新版 app 和收据移除后，重新安装原来对应的 legacy pkg，按该版已验证的恢复步骤读入备份。
新装失败或导入失败同样按此顺序回退。复核真实旧服务、socket owner、凭据验证、路由／代理、
隔离资料与日志后才确认回退完成。

### 内部 Beta 身份核对

`release.py build-internal-beta` 只构建 arm64 未签名安装包。安装前管理员须从独立可信渠道取得预期整包 SHA-256，核对后才运行 Installer。每一版都重新核准。ad-hoc 签名能核对内容，无法识别发布者。首次手工放行 Gatekeeper 仅影响系统启动许可。内部 Beta 的卸载脚本位于展开后的组件包 `Scripts/usermode-uninstall.sh`。

安装脚本把本次 App 的精确 CDHash 写入 root 管理的 `/private/var/db/com.claudeguard.usermode-beta.cdhash`。Beta UI 与 runner 在标准安装位置核对该值、bundle 标识和代码资源封印；签名凭据仍由编译时的管理员公钥验证。复制或重签替换件无法通过同一组校验。管理员、首装批准渠道与安装包摘要均属信任前提。普通用户应从 UI 选择其有权读取的已签原件。

正式打包使用 `release.py build`，保留 Developer ID Application 与 Installer 核验；正式 runner 的 `--print-build-info` 标识 `developer-id`，内部件标识 `internal-beta`。切换校验模式需要重新编译。

### 隔离 Chrome 的关闭与恢复（构建 384）

点击「重新检查占用」或以登录用户运行包内 `user-connect --recover-chrome-profile`。普通调用缺少资料目录时返回非零。首次使用可显式加 `--allow-uninitialized`，仅在父目录可信、前后两次确认资料目录缺席且进程清单证实无占用时成功。取证失败可重新执行，每次重新核验。传入会话身份时始终核对该会话的关闭或启动前拒绝证据。操作取得资料槽独占锁，保留资料、首次放行记录和凭据。成功后仍须重新走启动门槛。若显示 socket 仍可连接、进程仍在、端口被占或资料归属不匹配，保留现场；不要手动移除 active 或 Singleton 文件。

记录在用户私有的 `ClaudeGuardUserMode/com.team.claude-guard` 目录。新版 `managed-chrome.active` 在 reserve 时包含 run、generation、profile 归属、runner 和 mihomo 的 PID 与启动戳、两个回环端口；spawn 前原子改为 Spawning，创建后原子补 Chrome PID 与启动戳。进程核对不确定或端口无法重新绑定时停止。

正常结束先回收目标和中继，释放监听，核原进程、两端口、资料与 Singleton，再写 `closed-<run>`，最后清匹配的 active。外部确认还需要原 runner 已退出。进入上述持久化收尾阶段后发生的首个进程/端口、Singleton、回执写入或 active 删除错误尽力写入 `close-failure-<run>`；更早的异常或无法落盘时可能没有该文件。恢复重跑可复用内容相符的回执。成功恢复还写 `recovered-<run>`，记录依据。只移除经过核对、位于 profile 内的三个失效符号链接，不删除外部 socket 文件。

383 的 active 缺端口和中继身份。保留原件，获准后正常重启**同一 guest**，再点击「重新检查占用」。以 guest 内核开机时间晚于旧记录和原 runner 启动时间为额外依据，仍检查当前实例及 Singleton 是否活跃。此例只记 `legacy_after_reboot` 的恢复回执。新版若恰在 Spawning 与写入子进程身份之间崩溃，也需跨开机再核查，记录 `reboot_after_spawn_gap`。中断的资料重置（reset-pending）仍须单独处理。

构建 385 起，profile 归属记录、首次放行记录和新 active 的 profile 均记录 macOS boot session UUID 和文件系统卷 UUID。同次启动严格核 st_dev；跨启动仍核 UID、inode、规范路径和已有的卷 UUID，允许挂载设备号变化。383/384 的旧记录没有 UUID，使用内核开机时间与记录修改时间判断；旧 active 还要求原 runner 的启动戳早于本次开机。缺乏跨启动依据时仍要求设备号相同。升级后的恢复在独占锁内刷新 owner 及已存在的 first-release，保留登录数据。恢复回执的 recorded_profile 和 profile 分别给出旧、新身份，boot_relation 与 identity_rule 给出本轮采用的依据。旧卷 UUID 从未记录，不能追溯验证。若重启时系统已清掉外部 SingletonSocket，只核剩余链接和当前占用，不宣称保留了已不存在的外部实体。
