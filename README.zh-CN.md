<p align="center">
  <img src="src/Arcwarden/Assets/Arcwarden.png" width="96" height="96" alt="Arcwarden 盾牌">
</p>

<h1 align="center">Arcwarden</h1>

<p align="center">面向 Bitwarden 和 Vaultwarden 的 Windows 11 原生密码管理器。</p>

<p align="center">
  <a href="https://github.com/TonyBlur/Arcwarden/releases"><img src="https://img.shields.io/github/v/release/TonyBlur/Arcwarden?include_prereleases&label=Release&color=0078D4" alt="GitHub 发布版本" height="20"></a>
  <a href="#从源码构建"><img src="https://img.shields.io/badge/Windows-11%20x64-0078D4" alt="Windows 11 x64" height="20"></a>
  <a href="#从源码构建"><img src="https://img.shields.io/badge/.NET-11-512BD4?logo=dotnet" alt=".NET 11" height="20"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-238636" alt="MIT 许可证" height="20"></a>
  <a href="https://crowdin.com/project/arcwarden"><img src="https://badges.crowdin.net/arcwarden/localized.svg" alt="Crowdin 翻译进度" height="20"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong><br>
  <a href="#界面截图">界面截图</a> · <a href="#安装">下载与安装</a> · <a href="#从源码构建">从源码构建</a> · <a href="#兼容范围">兼容范围</a> · <a href="PRIVACY.md">隐私政策</a> · <a href="LICENSE">MIT 许可证</a>
</p>

Arcwarden 是使用 .NET、WinUI 3 和 Microsoft UI Reactor 开发的独立客户端。Windows 应用直接连接配置的服务器。Bitwarden 和 Vaultwarden 是独立项目；Arcwarden 与 Bitwarden Inc. 无任何隶属、背书或赞助关系。

## 功能亮点

- **完整的 Bitwarden / Vaultwarden 密码库** — 支持官方美区/欧区及自托管服务器、传统与 V2 加密、多账户切换、组织共享文件夹、多种两步验证与通行密钥登录，以及全部 8 类条目、拖拽附件与安全类型转换。
- **独立悬浮命令面板与弹出窗口** — 在任意应用中通过全局快捷键（`Ctrl+Shift+Space`）呼出命令面板，支持中文拼音首字母与 `>` 高级检索、`@` 实时验证码、`/` 快捷设置、一键生成密码，以及支持尺寸记忆与置顶的独立查看/编辑窗口。
- **深度 Windows 11 原生集成** — 基于 WinUI 3 与 Native AOT 构建，支持云母/亚克力材质、最小 `420×500` DIPs 贴靠布局、全套可自定义全局快捷键、Windows 原生通行密钥提供程序、浏览器扩展生物识别解锁与锁态同步、OpenSSH 代理、任务栏跳转列表与自动后台内存回收。
- **Windows Hello 与安全防护** — 按账户配置 PIN 与 Windows Hello（支持硬件级重启后免主密码解锁）、单项目主密码复验、防截屏保护、剪贴板自动清理以及应用内修改主密码。
- **离线优先访问与编辑** — 断网时仍可解锁本地加密副本并正常查看、复制、生成验证码以及新增/编辑个人项目，待同步修改加密保存在本地缓存中，联网后自动上传。
- **生成器、TOTP 与密码健康** — 字符着色密码/短语生成器、6 家转发邮箱别名服务、动态验证码与二维码导出，以及带安全评分卡和泄露检测的密码健康中心（支持在独立窗口中一键修复）。
- **Bitwarden Send 与迁移导入导出** — 创建并管理加密文本、文件与密码库项目 Send（支持二维码分享）；支持从 25+ 主流密码管理器与浏览器导入，以及 JSON / CSV / 加密 JSON / 含附件 ZIP 导出。

完整功能细则、支持的导入格式清单与开发进度请查看 [docs/feature-coverage.md](docs/feature-coverage.md)。

## 界面截图

以下为使用合成演示数据的 Windows 原生界面。点击图片可查看原图。

[![密码库列表与项目详情](docs/screenshots/zh-CN/vault.png)](docs/screenshots/zh-CN/vault.png)

| 生成器 | 设置 |
| --- | --- |
| [![密码生成器与选项](docs/screenshots/zh-CN/generator.png)](docs/screenshots/zh-CN/generator.png) | [![启动、后台运行、语言与外观设置](docs/screenshots/zh-CN/settings.png)](docs/screenshots/zh-CN/settings.png) |

<p align="center">
  <a href="docs/screenshots/zh-CN/command-palette.png"><img src="docs/screenshots/zh-CN/command-palette.png" width="560" alt="独立悬浮命令面板"></a><br>
  <sub>独立悬浮命令面板（<code>Ctrl+Shift+Space</code>）</sub>
</p>

## 从源码构建

需要 **Windows 11 x64**、**.NET 11 SDK** 和 PowerShell。当前通过 [global.json](global.json) 固定使用正式版 **11.0.100**。在仓库根目录构建并启动：

```powershell
.\build.ps1 -Run
```

省略 `-Run` 时仅构建。脚本从 PATH 查找 SDK，默认在 Windows 本地应用数据目录下使用当前用户的构建缓存。可通过 `-Dotnet` 或 `-CacheRoot` 指定其他位置，并选择有足够空间的磁盘存放包、临时文件和产物。本机默认值可写入 `.arcwarden-build.local.json` 的 `dotnet` 和 `cacheRoot` 字段，该文件已被 Git 忽略；命令行参数优先。本地构建不会发布 GitHub Release。

可执行文件位于缓存目录下的 `artifacts\bin\Arcwarden\debug_win-x64\Arcwarden.exe`。

本地构建通过目录联接复用所选的系统 .NET 安装，直接打开可执行文件无需再复制一份运行时。可将 `ARCWARDEN_APPDATA_DIR` 设为绝对目录，把偏好设置、头像和加密离线密码库放到指定磁盘。缓存写入会保留至少 1 GB 可用空间，保存失败时保留原有副本。

## 安装

前往 [GitHub Releases](https://github.com/TonyBlur/Arcwarden/releases) 下载最新签名的 **Native AOT MSIX**（推荐）或 **Managed MSIX** 压缩包，解压后在 Windows PowerShell 中运行 `Install.ps1`（`powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1`）。Arcwarden 同时也支持 Microsoft Store 分发渠道，渠道差异详见 [Windows 分发说明](docs/msix-packaging.md#store-and-github-distribution)，Microsoft Store 与 WinGet 上架清单见 [商店提交指南](docs/store-submission.md)。

## 卸载

退出 Arcwarden 后，按 [MSIX 完整卸载步骤](docs/msix-packaging.md#uninstall-and-local-data) 清除本地应用数据和桌面浏览器连接。

## 安全与隐私

- 同步到应用的密码库记录保持加密，活跃密钥由 Windows 在当前进程内保护。显示、编辑或复制字段时会临时解密。具备足够权限的 Windows 进程仍可能读取正在使用的数据。
- 应用会保存经过认证加密的离线快照和加密会话令牌。密码解锁元数据通过 DPAPI 绑定当前 Windows 用户；快照和令牌还需要由密码库密钥派生的密钥才能解密，主密码不会被保存。离线数据与权限以上次成功同步为准，服务器端更改会在重新连接后生效。主动导出密码库或下载附件时，文件按所选格式保存。选择加密 JSON 可保护导出的密码库。PIN 校验信息由当前 Windows 用户保护。锁定密码库或退出应用时会清除生成器历史。生成选项使用账户的密码库密钥在本地加密，解锁后恢复，注销时清除。成功生成别名后，应用会用当前已解锁账户的密码库派生密钥加密保存提供商设置。已保存的 API 密钥仅用于原提供商和服务器，可在生成器中移除。
- 网站图标会把网站域名发送给 Bitwarden 图标服务或配置的自托管图标服务。复制机密时，内容会进入 Windows 剪贴板。
- 完整隐私声明见 [PRIVACY.md](PRIVACY.md)，安全漏洞披露流程见 [SECURITY.md](SECURITY.md)。

## 兼容范围

目前支持使用旧版 AES-CBC 加密、PBKDF2 或 Argon2id 的个人密码库。这些账户也可以查看和编辑使用 XAES-256-GCM COSE 密钥的字段加密项目，并读取支持的整项加密项目。组织密码库已支持部分 RSA 密钥格式、集合筛选，以及带权限校验的创建、克隆、编辑和集合调整。支持将个人项目及其附件转移到组织。V2 账户支持主密码登录、加密离线解锁、同步，以及个人整项加密项目的新增、编辑、克隆和加密附件。个人密码库也支持收藏、归档、回收站、恢复、永久删除和加密文件夹。在 V2 账户中编辑并保存有完整性校验的旧版个人项目时，该项目会升级为整项加密，并保留原有附件。没有完整性校验的旧项目内容仍为只读。V2 个人密码库可导出为账户限制或密码保护的加密 JSON、明文 JSON 或 CSV，以及含附件的 ZIP。个人导入支持明文、账户限制和密码保护的 Bitwarden JSON、Bitwarden CSV，以及已支持的浏览器和密码管理器格式。导入和导出均遵守组织策略，包括所有权和项目类型限制。V2 账户也可以创建、编辑和撤销文本、文件和密码库项目 Send。V2 账户也可以在使用现有带完整性校验的字段加密的组织中新增、编辑、克隆和整理共享项目，操作受项目和集合权限限制。旧版和 V2 账户都可以向有管理权限的组织集合导入受支持的备份。上传前会重新同步，核对目标权限和密钥。V2 账户可将受支持的个人项目转移到组织共享集合，保留项目 ID、密码历史、通行密钥和具有独立密钥的附件。遇到不支持的记录格式时会停止转移。企业 SSO 的受信设备和密钥连接器解密仍在开发中。Send 文件上传和接收者验证取决于服务器版本与账户策略。

Chrome、Edge 和 Firefox 的浏览器连接支持旧版原生消息协议，以及 Bitwarden SDK IPC 使用的 P-256 Noise 通道，支持 15+ 款 Chromium/Gecko 浏览器的 Windows Hello 窗口识别，并提供可选开启的桌面端 ↔ 浏览器扩展锁定状态同步（开启前自动校验服务端 `/api/config` 支持状态）。在「设置 → 连接」中用一个开关管理这三个浏览器注册并支持一键修复。解锁请求支持旧版和 V2 账户，需要同一账户并经 Windows Hello 确认。替换其他桌面客户端正在使用的注册前，Arcwarden 会先让你确认。已在真实 Microsoft Edge 与官方 Bitwarden 浏览器扩展下完成端到端 Windows Hello 生物识别解锁联调。

[功能覆盖清单](docs/feature-coverage.md)记录了当前实现与官方客户端的剩余差距。目前尚未实现全部功能对齐。

## 回归验证

在 Windows 上使用系统 .NET SDK 运行协议与安全回归检查：

```powershell
dotnet run --project tests/Arcwarden.Core.Tests --artifacts-path artifacts/checks
```

Windows CI 会在拉取请求和推送到 main 时构建 x64 解决方案、运行核心回归套件并验证本地化资源。可用 `-- --list` 列出套件，或用 `-- --filter Browser` 运行匹配的套件。运行器结束前会汇总所有失败。

测试使用合成 HTTP 处理器，不连接真实服务器。覆盖当前和旧版 Send 格式、加密请求、链接与密码保护、日期、并发编辑、文件元数据、项目主密码复验范围、组织密钥与集合权限、加密创建与克隆、所有权策略、取消和锁定行为。新增检查覆盖银行账户、驾照和护照的全部字段、证件日期加密、快捷复制权限，以及两种受支持用户密钥下的 JSON/ZIP 导出与重新导入，并输出大型合成密码库的索引查询耗时。真实服务器兼容性需要另外验证。

附件检查覆盖加密上传下载、独立文件密钥、同名文件、独立删除权限、排队期间的权限变化、取消、锁定后重新解锁，以及上传失败时的清理。

离线缓存检查覆盖 PBKDF2 和 Argon2id、两种受支持的用户密钥长度、本地主密码验证、组织密钥和 TOTP、只读限制、加密令牌刷新、元数据与密文篡改、账户和服务地址绑定、取消、低空间保护及注销清理。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| [src/Arcwarden](src/Arcwarden) | 按功能组织的 WinUI 页面。独立次级窗口位于 [Windows](src/Arcwarden/Windows)，共享样式及弹窗标题在 [Controls](src/Arcwarden/Controls)，Windows API 集成在 [Desktop](src/Arcwarden/Desktop)，翻译资源在 [Strings](src/Arcwarden/Strings)。 |
| [src/Arcwarden.Core](src/Arcwarden.Core) | 协议、加密、密码库操作与存储。[Transfer](src/Arcwarden.Core/Transfer) 管理导入、导出及备份格式。新的文件解析器放在 [Transfer/Importers](src/Arcwarden.Core/Transfer/Importers)。 |
| [tests/Arcwarden.Core.Tests](tests/Arcwarden.Core.Tests) | 按功能归类的回归测试。合成数据位于 [Fixtures](tests/Arcwarden.Core.Tests/Fixtures)。 |
| [docs](docs) 和 [scripts](scripts) | 功能覆盖、本地化指南、界面截图及资源检查脚本。 |

打开 [Arcwarden.slnx](Arcwarden.slnx) 即可查看应用、核心库和回归测试。共用 WinUI 控件放在 Controls，密码库权限判断和加密逻辑放在核心库。

## 参与贡献与本地化

欢迎参与代码、Windows 原生界面、无障碍、文档和翻译改进。

- **反馈问题或建议功能：** 在 [Issues](https://github.com/TonyBlur/Arcwarden/issues) 中提供复现步骤、应用与 Windows 版本、服务器类型和预期行为。截图与日志应先脱敏，不要提交密码、验证码、会话令牌或真实密码库导出文件。发现疑似安全漏洞时，请遵循 [SECURITY.md](SECURITY.md) 私密上报，不要提交公开 Issue。
- **提交改进：** 请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [行为准则](CODE_OF_CONDUCT.md)，先查看[功能覆盖清单](docs/feature-coverage.md)，较大改动先通过 Issue 讨论，每个 PR 聚焦一个问题。使用系统 .NET SDK 构建，运行相关[回归验证](#回归验证)，并说明行为变化及验证方式。自动化测试使用合成账户和数据。
- **更新应用版本。** 交付应用改动时更新统一版本号。修复、新功能及不兼容变更的递增方式见[版本规则](docs/msix-packaging.md#increment-the-version)。
- **参与本地化。** 前往 [Arcwarden 的 Crowdin 项目](https://crowdin.com/project/arcwarden)，选择目标语言并提交翻译建议。也可以通过 GitHub 修改或新增语言资源，步骤见[本地化指南](docs/localization.zh-CN.md)。
- **同步维护文档：** 修改共用说明或功能描述时，请同步更新[英文 README](README.md) 与本文件，默认 README 保持英文。贡献适用项目的 [MIT 许可证](LICENSE)，并须保留第三方许可证和署名。

## 许可证与致谢

Arcwarden 采用 [MIT 许可证](LICENSE)，完整第三方许可署名见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。应用使用 [Microsoft UI Reactor](https://github.com/microsoft/microsoft-ui-reactor)、[Windows App SDK](https://github.com/microsoft/WindowsAppSDK)、[Microsoft Fluent UI System Icons](licenses/fluentui-system-icons.txt)、[BouncyCastle.Cryptography](licenses/BouncyCastle.Cryptography.md)、[zxcvbn-core](licenses/zxcvbn-core.txt)、[SSH.NET](licenses/SSH.NET.txt)、[System.Formats.Cbor](https://www.nuget.org/packages/System.Formats.Cbor) 和 [ASP.NET Core SignalR](https://github.com/dotnet/aspnetcore)。密码短语使用 [EFF 长词表](https://www.eff.org/dice)，采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。

协议和设计参考了 [Bitwarden 桌面客户端](https://github.com/bitwarden/clients)和 [Bitwarden Android](https://github.com/bitwarden/android)。
