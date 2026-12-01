# Claude Guard 内测未签名安装与使用指引（macOS / Windows）

> 内部测试阶段安装包暂未加签 Apple Developer ID / Windows Authenticode 代码签名证书（Item #7 决策 #4），请按下方一次性指引完成安装。安装后日常开关专线**无需再次输入管理员密码或提权**。

---

## 一、macOS 安装指引（`.pkg`）

1. **选择对应芯片版本**
   - Apple Silicon（M1/M2/M3/M4）：`ClaudeGuard-<version>-macos-arm64.pkg`
   - Intel Mac（`x86_64`）：`ClaudeGuard-<version>-macos-x86_64.pkg`
     > **放行门禁（Item #7 决策 #2）**：Intel `x86_64` 安装包必须先在物理 Intel Mac 真机完成 `SPEC.md` §10 全部 10 项验收后才对成员发放。
2. **绕过未签名 Gatekeeper 提示（一次性）**
   - **图形界面方式**：在 Finder 中**按住 Control 键点击（或右键）** `.pkg` 文件 → 选择「**打开**」→ 在弹出框点击「**仍要打开**」（若 macOS Sequoia 阻止，可前往「系统设置 → 隐私与安全性」底部点击「仍要打开」）。
   - **命令行方式**（在下载目录执行）：
     ```bash
     xattr -dr com.apple.quarantine ./ClaudeGuard-*.pkg
     sudo installer -pkg ./ClaudeGuard-*.pkg -target /
     ```
3. **验证后台服务已启动**
   ```bash
   sudo launchctl print system/com.claudeguard.service | head -n 25
   ls -la /var/run/claude-guard.sock
   ```
4. **卸载（如需彻底清理）**
   ```bash
   sudo bash packaging/macos/uninstall.sh
   ```

---

## 二、Windows x64 安装指引（NSIS `.exe`）

1. **绕过 SmartScreen 未知发布者提示（一次性）**
   - 双击 `ClaudeGuard-<version>-windows-x64-setup.exe`；
   - 若出现「Windows 已保护你的电脑」蓝色弹窗，点击左侧「**更多信息**」→ 点击右下角「**仍要运行**」；
   - 在 UAC 提权弹窗中点击「是」（用于注册 `ClaudeGuardService` 并收紧 `%ProgramData%\ClaudeGuard` ACL）。
2. **内核说明**
   - 安装包内置锁定 SHA-256 的 `mihomo.exe`（`v1.19.34`，通过 `sing-tun v0.4.29` `go:embed` 内嵌 Wintun，**无需外置 `wintun.dll`**）及离线 `geoip.metadb` + `geosite.dat`。
3. **验证后台服务已启动**
   ```powershell
   sc.exe query ClaudeGuardService
   ```
   状态应为 `RUNNING`。
4. **卸载（如需彻底清理）**
   - 在「设置 → 应用 → 已安装的应用」选择 **Claude Guard** 卸载；
   - 或以管理员 PowerShell 运行 `%ProgramData%\ClaudeGuard\scripts\uninstall-cleanup.ps1`。

---

## 三、首次使用检查

1. 启动桌面端 **Claude Guard**，点击底部「**导入团队密钥**」导入管理员发放的个人 `.teamkey` 文件；
2. 如有个人机场订阅（大陆成员），在「日常上网区」填入订阅地址并同步；日本成员保持空订阅即可；
3. 点击总开关启动专线，等待状态卡变为绿灯「**专线已就绪 · 新加坡固定出口**」后，再通过界面按钮启动隔离 Chrome 或 Claude 桌面端。
