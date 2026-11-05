# Bytewarden

Bytewarden 是面向 Bitwarden 和 Vaultwarden 的 Windows 桌面客户端。界面使用 WinUI 3 和 Microsoft UI Reactor，应用逻辑在同一进程中使用 C# 实现。

## 构建和启动

需要 Windows 11 x64 和 .NET 10 SDK。默认使用安装在 `D:\DevTools\dotnet` 的 SDK，NuGet 缓存、临时文件和构建产物存放在 `D:\DevCache\Bytewarden`。

```powershell
.\build.ps1 -Run
```

在其他机器上可以用 `-Dotnet` 指定系统 SDK 的完整路径，用 `-CacheRoot` 选择构建盘。省略 `-Run` 只编译。默认生成的程序位于 `D:\DevCache\Bytewarden\artifacts\bin\Bytewarden\debug_win-x64\Bytewarden.exe`。

## 当前功能

- 可折叠的 WinUI 导航栏及宽窗口下的双列设置。窗口大小和位置、侧栏状态与设置都会保存。
- 简体中文和英语界面、浅色和深色主题、跟随系统主题，以及 Mica、亚克力和纯色背景。托盘菜单共享外观设置。
- 登录 Windows 时启动、关闭窗口后在后台运行和隐藏托盘图标。隐藏图标时关闭窗口会退出应用，再显示图标后会恢复原先的后台运行偏好。
- 登录界面支持 Bitwarden 美国区、欧洲区和自托管 HTTPS 地址。账户邮箱及服务器保存在本机，可从账户页或标题区切换及管理。

服务器认证、保险库同步、Windows Hello 解锁和官方浏览器扩展解锁仍待接入。应用目前只保存账户配置，不收集主密码或连接服务器。

## 项目结构

- `src/Bytewarden` 包含 Reactor 界面、WinUI 入口和 Windows 集成。
- `src/Bytewarden.Core` 包含账户配置与验证逻辑。

界面参考 [Microsoft 的 WinUI 桌面应用指南](https://learn.microsoft.com/en-us/windows/apps/develop/ui/windows-app-sdk-app-structure) 和 [Windows 材质指南](https://learn.microsoft.com/en-us/windows/apps/develop/ui/materials)。服务器选项参考 [Bitwarden 客户端环境文档](https://bitwarden.com/help/change-client-environment/)。
