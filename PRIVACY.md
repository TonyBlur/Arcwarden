# Privacy Policy / 隐私政策

**Last updated / 最后更新:** 2027-01-02

Arcwarden is an independent, open-source native Windows 11 desktop client for Bitwarden and Vaultwarden password vaults. **Arcwarden does not collect, sell, share, or transmit telemetry, analytics, crash reports, advertising identifiers, or personal vault data to the Arcwarden maintainer or any third-party analytics service.**

## 1. Data Stored Locally on Your Device

Arcwarden stores only the data necessary to operate your vault locally inside the application's per-user Windows storage directory (`LocalState` for MSIX builds, or your configured data directory for unpackaged builds):

- **Encrypted offline vault snapshot & pending offline edits** — Authenticated and encrypted using keys derived from your vault key; your master password is never stored on disk.
- **Encrypted session tokens, generator options, and alias provider credentials** — Protected with Windows DPAPI (bound to your Windows user account) and keys derived from your vault key.
- **Unlock verifiers** — Optional PIN verifiers and hardware-backed Windows Hello restart-unlock envelopes are protected with Windows DPAPI and TPM/NGC (`KeyCredentialManager`), never storing your master password.
- **App preferences & local crash diagnostics** — Non-secret UI preferences (theme, language, shortcuts, window sizes) and optional local zero-secret crash stack traces (`crash.log`), which never leave your device unless you manually share them.

## 2. Network Connections Made Directly by the App

Arcwarden connects directly from your device only to endpoints you configure or actions you explicitly trigger:

- **Your configured Bitwarden or Vaultwarden server** (`bitwarden.com`, `bitwarden.eu`, or your self-hosted server URLs) for authentication, vault sync, real-time SignalR notifications, attachments, and Bitwarden Send.
- **Website icon service** — When website icons are enabled, the hostname of saved login URLs is sent to the official Bitwarden icon service or your configured self-hosted icon endpoint.
- **Have I Been Pwned (opt-in)** — Password breach checks run only when you explicitly request a check or opt into automatic checks, using k-anonymity (sending only the first 5 characters of the SHA-1 hash over HTTPS).
- **Email alias providers (opt-in)** — Requests are sent to SimpleLogin, Addy.io, Firefox Relay, Fastmail, Forward Email, or DuckDuckGo only when you generate an alias with that provider.
- **GitHub Releases update check (GitHub sideload builds only)** — GitHub-distributed builds query the public GitHub Releases API to check for newer Arcwarden versions. Microsoft Store builds disable this check because updates are delivered through the Microsoft Store.

## 3. Windows Integrations (Opt-In)

Optional Windows integrations—including **Windows Passkey Provider**, **Browser extension biometric unlock & lock sync** (Chrome, Edge, Firefox), **Windows OpenSSH Agent**, **Launch at startup**, and **Screen capture access**—are disabled by default and operate strictly locally on your device when enabled.

## 4. Data Removal

Signing out of an account clears its encrypted tokens, cached vault data, PIN verifier, and restart-unlock key material. Uninstalling Arcwarden via Windows Settings or `Uninstall.ps1` removes the package's local storage directory; `Uninstall.ps1` also cleans up any browser native-messaging registry registrations created by Arcwarden.

## 5. Contact

For privacy questions or security reports, please open an issue at <https://github.com/TonyBlur/Arcwarden/issues> or follow [SECURITY.md](SECURITY.md) for private security disclosures.

---

## 简体中文摘要

Arcwarden 是一款面向 Bitwarden 与 Vaultwarden 的独立开源 Windows 11 原生客户端。**Arcwarden 不会向作者或任何第三方统计服务收集、上传、出售或共享遥测数据、使用行为分析、崩溃报告或您的密码库内容。**

- **本地存储**：所有离线密码库快照、离线待同步修改、会话令牌、生成器配置与别名凭据均以加密形式保存在当前 Windows 用户的本地应用数据目录中，并结合密码库派生密钥及 Windows DPAPI / TPM 硬件绑定保护；应用从不保存您的主密码。本地崩溃日志（`crash.log`）经过零机密脱敏且仅留在本地，不会自动上传。
- **直接网络连接**：应用仅直接连接您配置的 Bitwarden / Vaultwarden 服务器；网站图标功能仅在启用时向图标服务请求站点域名；密码泄露检查（Have I Been Pwned）与邮箱别名生成仅在您主动操作或显式开启时触发，且泄露检查仅发送 SHA-1 哈希前 5 位；仅 GitHub 侧载版会查询 GitHub Releases 公开接口检查新版本（Microsoft Store 版本默认禁用此请求）。
- **可选系统集成**：Windows 原生通行密钥提供程序、浏览器扩展生物识别解锁、OpenSSH 代理、开机自启与允许截屏均默认关闭，启用后也仅在本地设备运行。
- **数据清除**：退出账户会清除该账户的本地令牌、离线缓存与解锁凭据；通过 Windows 设置或 `Uninstall.ps1` 卸载可彻底清除本地应用数据与浏览器注册项。
