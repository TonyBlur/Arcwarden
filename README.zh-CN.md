<p align="center">
  <img src="src/Bytewarden/Assets/Bytewarden.png" width="96" height="96" alt="Bytewarden 盾牌">
</p>

<h1 align="center">Bytewarden</h1>

<p align="center">面向 Bitwarden 和 Vaultwarden 的 Windows 11 原生密码管理器。</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong><br>
  <a href="#从源码构建">从源码构建</a> · <a href="#兼容范围">兼容范围</a> · <a href="LICENSE">MIT 许可证</a>
</p>

Bytewarden 是使用 .NET、WinUI 3 和 Microsoft UI Reactor 开发的独立客户端。Windows 应用直接连接配置的服务器。Bitwarden 和 Vaultwarden 是独立项目。

## 功能

- **密码库** — 登录 bitwarden.com、bitwarden.eu 或可自定义服务地址的自托管 HTTPS 服务器。支持新增、克隆和编辑个人项目，管理附件，按名称或日期排序，以及批量归档和删除。解锁时可自动同步。
- **Windows 集成** — 支持云母、亚克力和纯色背景。保存窗口位置和大小，支持开机自启动、后台运行及系统托盘菜单。
- **安全** — 自定义会话超时条件和锁定或退出登录动作。PIN 和 Windows Hello 按账户保存。应用重启后首次解锁需要主密码。项目可开启再次验证主密码，在查看、编辑或复制前进行验证，关闭访问范围或锁定后撤销授权。
- **生成器与 TOTP** — 生成密码、密码短语、用户名和电子邮箱地址。从已有 TOTP 密钥的登录项目复制动态验证码。
- **Send** — 通过限时链接分享加密文本或文件。支持搜索、按类型筛选、编辑、停用、私密备注，以及独立的自定义到期和删除日期。编辑保留原链接和访问密码；移除密码需要单独确认。
- **导入与导出** — 导入 Bitwarden JSON 和 CSV、浏览器 CSV、LastPass CSV、带列标题的 1Password CSV 及 KeePass 2 XML。验证主密码后，可将个人项目导出为 JSON、CSV、两种 Bitwarden 加密 JSON 或含附件的 ZIP。CSV 导出包含登录和安全笔记。

## 从源码构建

需要 **Windows 11 x64**、**.NET 10 SDK** 和 PowerShell。在仓库根目录构建并启动：

```powershell
.\build.ps1 -Dotnet (Get-Command dotnet).Source -CacheRoot 'D:\DevCache\Bytewarden' -Run
```

省略 `-Run` 时仅构建。请选择有足够空间的盘存放 NuGet 缓存、临时文件和产物。脚本默认使用 `D:\DevTools\dotnet\dotnet.exe`，缓存根目录默认为 `D:\DevCache\Bytewarden`。

可执行文件位于缓存目录下的 `artifacts\bin\Bytewarden\debug_win-x64\Bytewarden.exe`。

## 安全与隐私

- 同步到应用的密码库记录保持加密，活跃密钥由 Windows 在当前进程内保护。显示、编辑或复制字段时会临时解密。具备足够权限的 Windows 进程仍可能读取正在使用的数据。
- 应用不在磁盘保留密码库缓存、主密码或会话令牌。主动导出密码库或下载附件时，文件按所选格式保存。选择加密 JSON 可保护导出的密码库。PIN 校验信息由当前 Windows 用户保护。锁定密码库或退出应用时会清除生成器历史。
- 网站图标会把网站域名发送给 Bitwarden 图标服务或配置的自托管图标服务。复制机密时，内容会进入 Windows 剪贴板。

## 兼容范围

目前支持使用旧版 AES-CBC 加密、PBKDF2 或 Argon2id 的个人密码库。V2 加密、组织密码库、SSO 和通行密钥认证尚未实现。Send 文件上传和接收者验证取决于服务器版本与账户策略。

Chrome 和 Edge 的浏览器连接使用传统原生消息协议，需要同一账户并经 Windows Hello 确认。现有 Bitwarden 宿主注册优先。新版 Bitwarden SDK IPC 和实际浏览器扩展解锁仍需验证。

[功能覆盖清单](docs/feature-coverage.md)记录了当前实现与官方客户端的剩余差距。目前尚未实现全部功能对齐。

## 回归验证

在 Windows 上使用系统 .NET SDK 运行 Send 协议检查：

```powershell
dotnet run --project tests/Bytewarden.Core.Tests --artifacts-path 'D:\DevCache\Bytewarden\checks'
```

测试使用合成 HTTP 处理器，不连接真实服务器。覆盖当前和旧版 Send 格式、加密请求、链接与密码保护、日期、并发编辑、文件元数据、项目主密码复验范围、权限拒绝、取消和锁定行为，并输出大型合成密码库的索引查询耗时。真实服务器兼容性需要另外验证。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| [src/Bytewarden](src/Bytewarden) | WinUI 界面、Windows 安全和托盘集成、浏览器宿主 |
| [src/Bytewarden.Core](src/Bytewarden.Core) | 密码库协议、加密、Send 和 TOTP |
| [build.ps1](build.ps1) | 使用系统 SDK 构建并指定缓存盘 |

## 许可证与致谢

Bytewarden 采用 [MIT 许可证](LICENSE)。应用使用 [Microsoft UI Reactor](https://github.com/microsoft/microsoft-ui-reactor)、[Windows App SDK](https://github.com/microsoft/WindowsAppSDK) 和 [Konscious.Security.Cryptography](https://github.com/kmaragon/Konscious.Security.Cryptography)。密码短语使用 [EFF 长词表](https://www.eff.org/dice)，采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。

协议和设计参考了 [Bitwarden 桌面客户端](https://github.com/bitwarden/clients)和 [Bitwarden Android](https://github.com/bitwarden/android)。
