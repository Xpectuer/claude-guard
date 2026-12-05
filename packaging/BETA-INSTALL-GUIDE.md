# Claude Guard 内测未签名安装与使用指引（macOS / Windows）

> 内部测试阶段安装包暂未加签 Apple Developer ID / Windows Authenticode 代码签名证书（Item #7 决策 #4），请按下方一次性指引完成安装。安装后日常开关专线**无需再次输入管理员密码或提权**。

---

## 安装与使用前必读


> #### 1. 等待亮绿灯后再启动 Claude
> 打开应用并点「开启专线」，等顶部状态灯变绿并显示「专线已就绪」后再用。
> 不要在亮绿灯前于终端直接运行 `claude`，也不要用桌面端启动，否则会走本机直连。
>
> #### 2. 从菜单栏托盘退出应用
> 点击屏幕顶部菜单栏托盘图标，选择「退出 Claude Guard」来退出。
> 点窗口红叉只会隐藏到托盘；主菜单「退出」与 `⌘Q` 当前会跳过退出检查（已知问题，下版修复），请勿使用。
>
> #### 3. 备份原代理设置后再点「关闭系统代理」
> 优先用你原来的代理客户端关闭系统代理，尽量不用本工具清理。
> 先记下或备份原有代理地址、端口或 PAC，再点「关闭系统代理」（界面按钮名「关闭冲突系统代理」）——本工具不备份也不自动恢复。
> 误点后到「系统设置 → 网络」手动恢复原设置。
>
> #### 4. 被「冲突代理软件」拦下时按原客户端退出
> 确认自己安装过哪个代理客户端（如 FlClash、ClashX 等），从菜单栏彻底退出后再重新检测（稍等数秒自动刷新，或先点重置再点开启）。
> 核对时以你下载安装的原程序名称为准，界面上显示的软件名可能不准。
>
> #### 5. 看到 `RPC error (-32603)` 时忽略错误码、只看中文
> 忽略 `RPC error (-32603)` 这类内部错误码，它不需要你处理。
> 按后面那句中文说明检查网络或断开其他 VPN 后重试。
> 注意此时**本次专线未建立，Guard 尚未确认网络阻断**，不要按已保护状态使用 Claude。

## 一、macOS 安装指引（`.pkg`）

1. **选择对应芯片版本与安装包形态**
   - Apple Silicon（M1/M2/M3/M4）：`ClaudeGuard-<version>-macos-arm64.pkg`
   - Intel Mac（`x86_64`）：`ClaudeGuard-<version>-macos-x86_64.pkg`
     > **放行门禁（Item #7 决策 #2）**：Intel `x86_64` 安装包必须先在物理 Intel Mac 真机完成 `SPEC.md` §10 全部验收后才对成员发放。
   - **包类型说明**：
     - 完整内测安装包：`ClaudeGuard-<version>-macos-<arch>.pkg`（构建脚本 `build-pkg.sh` 默认要求传入 `--app-bundle` 同时打包 `/Applications/Claude Guard.app` 与守护进程）；
     - 仅服务调试包：`ClaudeGuard-service-only-<version>-macos-<arch>.pkg`（仅显式指定 `--service-only` 时生成）；
     - 本地未密封信任根测试包：`*-dev.pkg`（仅 `--allow-dev-service` 生成，严禁外发）。
2. **绕过未签名 Gatekeeper 提示（一次性）**
   - **图形界面方式**：在 Finder 中**按住 Control 键点击（或右键）** `.pkg` 文件 → 选择「**打开**」→ 在弹出框点击「**仍要打开**」（若 macOS Sequoia 阻止，可前往「系统设置 → 隐私与安全性」底部点击「仍要打开」）。
   - **命令行方式**（在下载目录执行）：
     ```bash
     xattr -dr com.apple.quarantine ./ClaudeGuard-*.pkg
     sudo installer -pkg ./ClaudeGuard-*.pkg -target /
     ```
3. **验证目录布局与后台服务已启动**
   - LaunchDaemon Plist：`/Library/LaunchDaemons/com.claudeguard.service.plist`（标签：`system/com.claudeguard.service`）
   - 二进制目录（`bin/`）：`/Library/Application Support/ClaudeGuard/bin/`（存放受管 `claude-guard-service` 与 `mihomo` 可执行文件）
   - 数据与配置目录（`data/`）：`/Library/Application Support/ClaudeGuard/data/`（存放离线 `geoip.metadb`、`geosite.dat` 与编译生成的 `runtime.yaml`）
   ```bash
   sudo launchctl print system/com.claudeguard.service | head -n 25
   ls -la /var/run/claude-guard.sock
   ```
4. **卸载（如需彻底清理）**
   请运行随 `.pkg` 安装到受控目录的**同版本已渲染卸载脚本**（已由 `build-pkg.sh` 注入与安装包一致的正式 Ed25519 公钥与离线资产 SHA-256 摘要）：
   ```bash
   sudo /bin/bash "/Library/Application Support/ClaudeGuard/scripts/uninstall.sh"
   ```
   若受控目录已被部分清理，请改用与安装包同一构建产物目录输出的随包卸载脚本（切勿直接运行源码模板 `packaging/macos/uninstall.sh`，未注入正式公钥的模板会报错退出）：
   ```bash
   sudo /bin/bash "./ClaudeGuard-<version>-macos-<arch>-uninstall.sh"
   ```
   > 卸载脚本会先通过精确路径与启动时间确认 `com.claudeguard.service` 与受管 `mihomo` 退出后再清理文件；仅当 `/Library/Application Support/ClaudeGuard/data/managed-network-state.json` 存在经完整 schema 校验的代理归属记录（含稳定 `network_service_id`、`hardware_port`、`written_state` 与 `previous_state`）且当前代理配置仍与 `written_state` 一致时才会恢复对应前值，任一步查询或写入失败都会非零退出并保留记录供重试。注：当前非提权版本尚未在守护进程/UI 运行时自动写入该 `managed-network-state.json`，因此未检测到记录时会安全跳过并保留第三方系统代理配置。

---

## 二、Windows x64 安装指引（NSIS `.exe`）

**已知安装限制。** 若出现 `Security boundary violation (StateDir ancestor)`，错误里的路径是权限检查失败的上级目录。例如，若该目录向「经过身份验证的用户」授予 `Modify`，安装器会拒绝继续，即使应用目录本身仅管理员可写。以管理员身份重试也会执行同一检查。

记下报错中的目录、权限与 SID，用 `icacls "报错中的目录"` 只读核对。新装优先选用默认的 `%ProgramData%\ClaudeGuard`；自定义路径需由管理员确认各级父目录的权限。已有安装或默认路径报错时，把原始错误交给管理员核查，保留现有数据。请勿为通过检查而修改整个工作区或盘根的权限。

1. **构建方式与防开发包误发门禁**
   - 发布构建统一通过 `packaging/windows/build-installer.ps1` 调用 `makensis.exe`，在编译期核验 `claude-guard-service.exe --print-build-info` 为 `release` 模式并注入 `EXPECTED_SERVICE_SHA256`；开发测试包仅在显式传入 `-AllowDevService` 时生成 `ClaudeGuard-<version>-windows-x64-dev-setup.exe`。
2. **绕过 SmartScreen 未知发布者提示（一次性）**
   - 双击 `ClaudeGuard-<version>-windows-x64-setup.exe`；
   - 若出现「Windows 已保护你的电脑」蓝色弹窗，点击左侧「**更多信息**」→ 点击右下角「**仍要运行**」；
   - 在 UAC 提权弹窗中点击「是」（用于原子新建管理员独占暂存区、逐层校验 `%ProgramData%\ClaudeGuard` 与 `%ProgramFiles%\ClaudeGuard`、注册 `ClaudeGuardService` 并收紧 ACL）。
3. **内核与目录布局**
   - 二进制目录（`bin/`）：`%ProgramData%\ClaudeGuard\bin\`（存放锁定 SHA-256 的 `claude-guard-service.exe` 与 `mihomo.exe`，其中 `mihomo v1.19.34` 通过 `sing-tun v0.4.29` `go:embed` 内嵌 Wintun，**无需外置 `wintun.dll`**）；
   - 数据与配置目录（`data/`）：`%ProgramData%\ClaudeGuard\data\`（存放离线 `geoip.metadb`、`geosite.dat` 与编译生成的 `runtime.yaml`）。
4. **验证后台服务已启动**
   ```powershell
   sc.exe query ClaudeGuardService
   ```
   状态应为 `RUNNING`。
5. **卸载（如需彻底清理）**
   - **完整卸载（推荐）**：在「设置 → 应用 → 已安装的应用」选择 **Claude Guard**（或以管理员运行 `%ProgramFiles%\ClaudeGuard\Uninstall.exe`），完整清理服务、`%ProgramData%\ClaudeGuard`、`claude-guard-ui.exe`、快捷方式与 ARP「已安装的应用」注册表项。
   - **手动后台清理脚本（仅清理服务与状态目录）**：若需仅卸载后台服务并保留/手动排查安装包注册项，可以管理员 PowerShell 运行：
     ```powershell
     & "$env:ProgramData\ClaudeGuard\scripts\uninstall-cleanup.ps1" -InstallDir "$env:ProgramFiles\ClaudeGuard"
     ```
     > 注意：`uninstall-cleanup.ps1` 仅停止并删除 `ClaudeGuardService`、确认相关进程退出并删除 `%ProgramData%\ClaudeGuard`，**不会**移除 `%ProgramFiles%\ClaudeGuard\claude-guard-ui.exe`、快捷方式或 ARP 卸载注册表项。此外，当前非提权实现仅具备卸载端对 `%ProgramData%\ClaudeGuard\data\managed-network-state.json` 的严格归属校验与路由回收能力，服务/UI 运行时**尚不会自动写入**该记录；当未检测到归属记录时，卸载会安全保留现有第三方 VPN/TUN 与路由配置。上述 Windows 安装、升级与卸载流程尚未在物理 Windows 真机上执行提权验收。

---

## 三、首次使用检查

> **关闭系统代理。** 此操作会关闭系统的 HTTP、HTTPS 和 SOCKS 代理开关。「关闭系统代理」只会把系统代理置为关闭，不会保存也不会自动恢复你原有的代理设置；需要上网时请自行在系统设置或代理客户端里重新开启。
>
> **Windows 用户请先记录原值。** 此操作会清除注册表里的代理服务器地址和自动配置（PAC）地址，且不会备份这些值。如果你手工配置过代理或使用公司 PAC，请在点击前记下原值，以便之后重新配置。
>
> **点击即生效。** 本版没有关闭前的二次确认，确认提示已列入 Backlog。Windows 用户请在点击前完成原值记录。

1. 启动桌面端 **Claude Guard**，点击底部「**导入团队密钥**」导入管理员发放的个人 `.teamkey` 文件；
2. 如有个人机场订阅（大陆成员），在「日常上网区」填入订阅地址并同步；日本成员保持空订阅即可；
3. 点击总开关启动专线，等待状态卡变为绿灯「**专线已就绪 · 新加坡固定出口**」后，再通过界面按钮启动隔离 Chrome 或 Claude 桌面端。
