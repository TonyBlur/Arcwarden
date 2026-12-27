<p align="center">
  <img src="src/Arcwarden/Assets/Arcwarden.png" width="96" height="96" alt="Arcwarden 盾牌">
</p>

<h1 align="center">Arcwarden</h1>

<p align="center">面向 Bitwarden 和 Vaultwarden 的 Windows 11 原生密码管理器。</p>

<p align="center">
  <a href="#从源码构建"><img src="https://img.shields.io/badge/Windows-11%20x64-0078D4" alt="Windows 11 x64" height="20"></a>
  <a href="#从源码构建"><img src="https://img.shields.io/badge/.NET-11-512BD4?logo=dotnet" alt=".NET 11" height="20"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-238636" alt="MIT 许可证" height="20"></a>
  <a href="https://crowdin.com/project/arcwarden"><img src="https://badges.crowdin.net/arcwarden/localized.svg" alt="Crowdin 翻译进度" height="20"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong><br>
  <a href="#界面截图">界面截图</a> · <a href="#从源码构建">从源码构建</a> · <a href="#兼容范围">兼容范围</a> · <a href="#参与贡献与本地化">参与贡献与本地化</a> · <a href="LICENSE">MIT 许可证</a>
</p>

Arcwarden 是使用 .NET、WinUI 3 和 Microsoft UI Reactor 开发的独立客户端。Windows 应用直接连接配置的服务器。Bitwarden 和 Vaultwarden 是独立项目；Arcwarden 与 Bitwarden Inc. 无任何隶属、背书或赞助关系。

## 功能

- **密码库** — 登录 bitwarden.com、bitwarden.eu 或可自定义服务地址的自托管 HTTPS 服务器。企业单点登录在默认浏览器中完成身份验证，随后使用主密码解锁受支持的密码库。兼容服务器上的已注册通行密钥可以通过 Windows WebAuthn 登录，为密码库加密配置的通行密钥，在同步加密密钥后也能在本机解锁已登录的会话。两步验证可在账户已启用的 WebAuthn 安全密钥、身份验证器、邮件验证码、YubiKey 一次性密码或 Duo Universal Prompt 中选择。支持新增、克隆、安全类型转换和编辑登录、支付卡、身份、安全笔记、SSH 密钥、银行账户、驾照和护照；管理附件（支持从 Windows 资源管理器直接拖拽上传），通过项目菜单或可选快速复制按钮复制字段，自由显示「修改日期 / 添加日期」列并固定两侧横向滚动，按名称或日期排序，以及批量归档和删除。解锁时可自动同步。较新的项目类型需要服务器版本支持。
- **密码健康** — 符合条件的 Bitwarden Premium 账户不仅会在登录详情中看到弱密码和重复密码提示及内联泄露检查按钮，还可在侧栏「工具 → 密码健康」中查看带有**密码库安全评分概览卡**的全局报告，覆盖弱密码、重复密码、不安全网址（`http://`）和已泄露密码；可直接打开网站或在**独立弹出窗口**中一键编辑修复问题项，不打断当前排查进度。支持对单个项目或整个密码库手动检查泄露，也可在设置中按账户开启单个项目的自动检查。发送给 Have I Been Pwned 的查询只包含密码 SHA-1 哈希的前五个十六进制字符。
- **主密码** — 在「设置 → 安全」中更改受支持的 Bitwarden 或 Vaultwarden 账户主密码，提供本地实时密码强度提示、当前组织策略要求展示以及新主密码的可选泄露检查。现有项目继续使用原加密密钥。保存后，使用新密码联网重新登录。
- **SSH 代理** — 在「设置 → 连接」中为 Windows OpenSSH 启用 SSH 代理。当前密码库解锁后，可运行 `ssh-add -L` 列出可用密钥。客户端请求 Ed25519 或 RSA SHA-2 签名时，Arcwarden 默认弹窗确认。可在「SSH 授权」中记住指定密钥和范围的授权直到锁定，也可自动允许已验证的请求。启用主密码复验的项目始终要求验证。
- **密码库搜索、独立命令面板与独立弹出窗口** — 在当前分类内按名称、ID、用户名、主机名、备注或**中文拼音首字母**搜索。以 `>` 开头可使用高级语法，例如 `>login.uris:9443` 或 `>+name:work -name:old`，支持通配符和模糊匹配。通过全局快捷键（即使在开始菜单或浏览器输入框内也可稳定触发）呼出**独立命令面板窗口**（默认 `Ctrl+Shift+Space`），并在设置中使用 PowerToys 风格键帽录制器自定义**打开 Arcwarden**、**命令面板**、**锁定/解锁密码库**与**退出 Arcwarden** 全局快捷键（自动检测系统冲突并在托盘右键菜单实时展示）。支持始终置顶、未置顶失焦自动关闭以及 `>` 指令 / `@` 实时验证码 / `/` 快捷设置前缀模式；查看与编辑面板支持一键弹出为**独立窗口**（支持窗口尺寸记忆、单窗口置顶、通过链接分享、可选默认在独立窗口打开项目与锁定时自动关闭）。追求极致轻量的用户也可以在「设置 → 快捷键」中彻底停用命令面板以注销全局热键并减少前后台资源占用。
- **Windows 集成** — 支持云母、亚克力和纯色背景。保存窗口位置和大小，支持最小 `420×500` DIPs 的 Windows 11 贴靠布局（含 `< 680` DIPs 自动浮层侧栏与 `Ctrl+Shift+C` **紧凑窄栏模式**），支持开机自启动、带自动效率模式与后台内存回收的托盘后台运行、展示全局快捷键的系统托盘菜单，以及适配深浅主题的 Windows 11 任务栏与开始菜单跳转列表（新建登录 / 打开生成器 / 打开设置 / 锁定全部密码库）。侧栏的密码库与工具为同级独立折叠分组，可在设置中选择显示的分类和工具并直接拖拽排序；记住折叠状态，并区分可滚动菜单与固定的账户和设置入口。
- **安全** — 自定义会话超时条件和锁定或退出登录动作。PIN 和 Windows Hello 按账户保存。应用重启后默认需要主密码解锁；也可在设置中按需开启**重启后直接用 Windows Hello 解锁**（通过 Windows Hello 硬件 `KeyCredentialManager` TPM/NGC 签名 + HKDF-SHA256 + AES-256-GCM + DPAPI 双层保护解锁密钥）。项目可开启再次验证主密码，在查看、编辑或复制前进行验证，关闭访问范围或锁定后撤销授权。
- **离线优先访问与编辑** — 无需连接服务器，即可用主密码（或已启用的硬件保护 Windows Hello）解锁上次同步的密码库。本地主密码、PIN 或 Windows Hello 解锁后均会立即尝试同步一次，不受定时同步开关影响。离线或弱网状态下仍可正常查看、搜索、复制、生成验证码，并对个人项目进行新增、编辑、收藏、归档、移至回收站或恢复操作——待同步更改会认证加密保存在本地 `.vault` 缓存中，网络恢复后自动上传同步。本地密码库和会话令牌采用认证加密，密码解锁元数据由 Windows 保护。注销时删除本地缓存。
- **生成器与 TOTP** — 生成支持字符分类着色与实时本地强度评估的密码，以及密码短语、用户名和电子邮箱地址。支持通过 SimpleLogin、Addy.io、Firefox Relay、Fastmail、Forward Email 和 DuckDuckGo 创建转发别名。编辑登录项目时可直接使用同一套用户名和密码生成器。附加地址和 Catch-all 地址支持随机标识，也可以在编辑项目时使用登录网址的主机名。独立生成器和项目编辑器共享该账户记住的生成选项。从已有 TOTP 密钥的登录项目复制动态验证码，或一键展示 `otpauth://` 矢量二维码方便迁移到手机验证器。
- **Send** — 通过限时链接分享加密文本或文件（支持拖拽文件快速选择），并可将任意有效 Send 链接一键生成二维码供手机扫码打开。支持搜索、按类型筛选、编辑、停用、私密备注，以及独立的自定义到期和删除日期。离线时可查看已同步的 Send，并复制仍有效的链接。编辑已有 Send 时可更换访问方式、密码或接收者，原链接继续有效。将受限 Send 改为任何持有链接的人可访问时需要确认。可从项目菜单或详情窗格分享符合条件的密码库项目，设置链接有效期和仅一次访问，并管理有效链接。接收者验证邮箱后即可查看加密快照。
- **导入与导出** — 导入 Bitwarden JSON 和 CSV、浏览器 CSV、Apple 密码／Safari CSV、NordPass CSV、LastPass 密码库和旧版表单资料 CSV、Passbolt 的 LastPass 兼容 CSV、Zoho Vault、RememBear 和 True Key CSV、Passky JSON、Delinea Secret Server 的 CSV 或 XML、Kaspersky Password Manager 文本、Dashlane 的 CSV、ZIP 或旧版 JSON、Enpass JSON 或 CSV、Keeper JSON 或 CSV、Password Boss JSON、RoboForm、mSecure 和 Myki CSV、1Password CSV（含 Mac 版 6 和 7）、旧版 Windows .sv 和 .1pif、1Password 8 的 .1pux 或 export.data、KeePassX／KeePassXC CSV、KeePass 2 XML 或加密 KDBX、Password Safe、SafeInCloud 和 Sticky Password 的 XML，以及 Proton Pass JSON 或 ZIP。验证主密码后，可将个人项目导出为 JSON、CSV、两种 Bitwarden 加密 JSON 格式，或含附件的 ZIP。同步后，可将有权管理的集合中符合条件的项目导出为 JSON 或 CSV。CSV 包含登录和安全笔记。

## 界面截图

以下为使用合成演示数据的 Windows 原生界面。点击图片可查看原图。

[![密码库列表与项目详情](docs/screenshots/zh-CN/vault.png)](docs/screenshots/zh-CN/vault.png)

| 生成器 | 设置 |
| --- | --- |
| [![密码生成器与选项](docs/screenshots/zh-CN/generator.png)](docs/screenshots/zh-CN/generator.png) | [![启动、后台运行、语言与外观设置](docs/screenshots/zh-CN/settings.png)](docs/screenshots/zh-CN/settings.png) |

## 从源码构建

需要 **Windows 11 x64**、**.NET 11 SDK** 和 PowerShell。当前通过 [global.json](global.json) 固定使用正式版 **11.0.100**。在仓库根目录构建并启动：

```powershell
.\build.ps1 -Run
```

省略 `-Run` 时仅构建。脚本从 PATH 查找 SDK，默认在 Windows 本地应用数据目录下使用当前用户的构建缓存。可通过 `-Dotnet` 或 `-CacheRoot` 指定其他位置，并选择有足够空间的磁盘存放包、临时文件和产物。本机默认值可写入 `.arcwarden-build.local.json` 的 `dotnet` 和 `cacheRoot` 字段，该文件已被 Git 忽略；命令行参数优先。本地构建不会发布 GitHub Release。

可执行文件位于缓存目录下的 `artifacts\bin\Arcwarden\debug_win-x64\Arcwarden.exe`。

本地构建通过目录联接复用所选的系统 .NET 安装，直接打开可执行文件无需再复制一份运行时。可将 `ARCWARDEN_APPDATA_DIR` 设为绝对目录，把偏好设置、头像和加密离线密码库放到指定磁盘。缓存写入会保留至少 1 GB 可用空间，保存失败时保留原有副本。

## 安装

Arcwarden 支持 Microsoft Store 和签名的 GitHub MSIX 安装包。渠道差异和 GitHub ZIP 安装流程见 [Windows 分发说明](docs/msix-packaging.md#store-and-github-distribution)，Microsoft Store 与 WinGet 上架清单见 [商店提交指南](docs/store-submission.md)。

## 卸载

退出 Arcwarden 后，按 [MSIX 完整卸载步骤](docs/msix-packaging.md#uninstall-and-local-data) 清除本地应用数据和桌面浏览器连接。

## 安全与隐私

- 同步到应用的密码库记录保持加密，活跃密钥由 Windows 在当前进程内保护。显示、编辑或复制字段时会临时解密。具备足够权限的 Windows 进程仍可能读取正在使用的数据。
- 应用会保存经过认证加密的离线快照和加密会话令牌。密码解锁元数据通过 DPAPI 绑定当前 Windows 用户；快照和令牌还需要由密码库密钥派生的密钥才能解密，主密码不会被保存。离线数据与权限以上次成功同步为准，服务器端更改会在重新连接后生效。主动导出密码库或下载附件时，文件按所选格式保存。选择加密 JSON 可保护导出的密码库。PIN 校验信息由当前 Windows 用户保护。锁定密码库或退出应用时会清除生成器历史。生成选项使用账户的密码库密钥在本地加密，解锁后恢复，注销时清除。成功生成别名后，应用会用当前已解锁账户的密码库派生密钥加密保存提供商设置。已保存的 API 密钥仅用于原提供商和服务器，可在生成器中移除。
- 网站图标会把网站域名发送给 Bitwarden 图标服务或配置的自托管图标服务。复制机密时，内容会进入 Windows 剪贴板。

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

Arcwarden 采用 [MIT 许可证](LICENSE)，完整第三方许可署名见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。应用使用 [Microsoft UI Reactor](https://github.com/microsoft/microsoft-ui-reactor)、[Windows App SDK](https://github.com/microsoft/WindowsAppSDK)、[BouncyCastle.Cryptography](licenses/BouncyCastle.Cryptography.md)、[zxcvbn-core](licenses/zxcvbn-core.txt)、[SSH.NET](licenses/SSH.NET.txt)、[System.Formats.Cbor](https://www.nuget.org/packages/System.Formats.Cbor) 和 [ASP.NET Core SignalR](https://github.com/dotnet/aspnetcore)。密码短语使用 [EFF 长词表](https://www.eff.org/dice)，采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。

协议和设计参考了 [Bitwarden 桌面客户端](https://github.com/bitwarden/clients)和 [Bitwarden Android](https://github.com/bitwarden/android)。
