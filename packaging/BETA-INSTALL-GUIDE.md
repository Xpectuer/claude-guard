# Claude Guard 内测未签名安装与使用指引（macOS / Windows）

> 内部测试阶段安装包暂未加签 Apple Developer ID / Windows Authenticode 代码签名证书（Item #7 决策 #4），请按下方一次性指引完成安装。安装后日常开关专线**无需再次输入管理员密码或提权**。

---

## 一、macOS 安装指引（`.pkg`）

1. **选择对应芯片版本与安装包形态**
   - Apple Silicon（M1/M2/M3/M4）：`ClaudeGuard-<version>-macos-arm64.pkg`
   - Intel Mac（`x86_64`）：`ClaudeGuard-<version>-macos-x86_64.pkg`
     > **放行门禁（Item #7 决策 #2）**：Intel `x86_64` 安装包必须先在物理 Intel Mac 真机完成 `SPEC.md` §10 全部 10 项验收后才对成员发放。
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
   ```bash
   sudo bash packaging/macos/uninstall.sh
   ```
   > 卸载脚本会先通过精确路径与启动时间确认 `com.claudeguard.service` 与受管 `mihomo` 退出后再清理文件；仅当受管 `data/` 目录中存在经校验的 `managed-network-state.json` 所有权记录且当前代理配置仍与记录一致时才会恢复对应前值，否则保留第三方代理配置。

---

## 二、Windows x64 安装指引（NSIS `.exe`）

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
   - 在「设置 → 应用 → 已安装的应用」选择 **Claude Guard** 卸载；
   - 或以管理员 PowerShell 运行 `%ProgramData%\ClaudeGuard\scripts\uninstall-cleanup.ps1`。
   > 卸载程序会先确认 `ClaudeGuardService` 删除与受管进程退出再移除文件与卸载注册项；当前非提权构建仅在 `%ProgramData%\ClaudeGuard\data\managed-network-state.json` 存在经校验的受管状态记录且与实际接口 GUID/LUID 及 `(DestinationPrefix, NextHop)` 精确匹配时才回收对应网络路由，否则保留现有第三方 VPN/TUN 与路由配置。上述 Windows 安装、升级与卸载流程尚未在物理 Windows 真机上执行提权验收。

---

## 三、首次使用检查

1. 启动桌面端 **Claude Guard**，点击底部「**导入团队密钥**」导入管理员发放的个人 `.teamkey` 文件；
2. 如有个人机场订阅（大陆成员），在「日常上网区」填入订阅地址并同步；日本成员保持空订阅即可；
3. 点击总开关启动专线，等待状态卡变为绿灯「**专线已就绪 · 新加坡固定出口**」后，再通过界面按钮启动隔离 Chrome 或 Claude 桌面端。
