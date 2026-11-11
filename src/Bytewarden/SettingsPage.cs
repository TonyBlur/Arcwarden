using System.Reflection;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private const string PinGlyph = "\uE75F";
    private const string HelloGlyph = "\uE928";
    private const double SettingsRowHeight = 72;

    private sealed record SecuritySettings(bool HelloEnabled, bool PinEnabled, bool Idle, bool Unlocked,
        int Revision, Action<bool> ChangeHello, Action<bool> ChangePin, Action ChangeShortcut,
        Action<Func<Preferences, Preferences>> Save,
        bool CapturePolicyFailed, int CaptureRevision, Action<bool> ChangeScreenCapture);

    private static Element SettingsPage(UiText t, Preferences preferences, Action<Preferences> save,
        StartupState startup, Action<bool> changeStartup, BrowserRegistrations browsers, Action<BrowserFamily, bool> changeBrowser,
        SecuritySettings security)
    {
        var canEditSecurity = security.Unlocked && security.Idle;
        var startupHelp = startup switch
        {
            StartupState.OtherInstallation => t.Choose("Windows 启动项指向另一份 Bytewarden。", "The startup entry points to another Bytewarden installation."),
            StartupState.Unavailable => t.Choose("无法访问 Windows 启动项。", "The Windows startup entry is unavailable."),
            _ => t.Choose("登录 Windows 时自动打开 Bytewarden。", "Open Bytewarden when you sign in to Windows."),
        };
        var trayHelp = preferences.HideTrayIcon
            ? t.Choose("再次启动 Bytewarden 可恢复后台窗口。", "Launch Bytewarden again to reopen the window.")
            : t.Choose("通过任务栏通知区域打开窗口或操作密码库。", "Open the window and manage the vault from the notification area.");
        Element BrowserRow(BrowserFamily family, string label)
        {
            var registration = browsers[family];
            var help = registration switch
            {
                BrowserRegistration.Conflict => t.Choose("此连接已被其他 Bitwarden 桌面端占用。每个浏览器只能使用一个桌面连接。",
                    "Another Bitwarden desktop app owns this connection. Each browser can use one desktop connection at a time."),
                BrowserRegistration.Unavailable => t.Choose("无法访问浏览器的桌面连接设置。", "The browser's desktop connection settings are unavailable."),
                _ => t.Choose("允许官方 Bitwarden 扩展请求使用 Windows Hello 解锁。", "Allow the official Bitwarden extension to request Windows Hello unlock."),
            };
            return Row("\uE774", label, help, Switch(label, registration == BrowserRegistration.On, enabled => changeBrowser(family, enabled))
                .IsEnabled(canEditSecurity && registration is BrowserRegistration.On or BrowserRegistration.Off));
        }

        return ScrollView(VStack(22, Title(t.Choose("设置", "Settings")),
            Section(t.Choose("启动与后台", "Startup and background"),
                Row("\uE7E8", t.Choose("开机自启动", "Launch at startup"), startupHelp,
                    Switch(t.Choose("开机自启动", "Launch at startup"), startup == StartupState.On, changeStartup)
                        .IsEnabled(startup is StartupState.On or StartupState.Off)),
                Row("\uE7F4", t.Choose("后台运行", "Run in the background"),
                    t.Choose("关闭窗口时保留 Bytewarden 进程。", "Keep Bytewarden running when its window closes."),
                    Switch(t.Choose("后台运行", "Run in the background"), preferences.CloseToTray,
                        enabled => save(preferences with { CloseToTray = enabled }))),
                Row("\uE91C", t.Choose("隐藏托盘图标", "Hide tray icon"), trayHelp,
                    Switch(t.Choose("隐藏托盘图标", "Hide tray icon"), preferences.HideTrayIcon,
                        enabled => save(preferences with { HideTrayIcon = enabled })))),
            Section(t.Choose("语言与外观", "Language and appearance"),
                Row("\uE775", t.Choose("显示语言", "Display language"), null,
                    Choice(t.Choose("显示语言", "Display language"), ["简体中文", "English", t.Choose("跟随系统", "Follow system")],
                        (int)preferences.Language, index => save(preferences with { Language = (Language)index }))),
                ExpandableSettings("\uE790", t.Choose("外观", "Appearance"),
                    t.Choose("主题与背景材质", "Theme and background material"),
                Row("\uE790", t.Choose("主题", "Theme"), null,
                    Choice(t.Choose("主题", "Theme"), [t.Choose("跟随系统", "Follow system"), t.Choose("浅色", "Light"), t.Choose("深色", "Dark")],
                        (int)preferences.Appearance, index => save(preferences with { Appearance = (Appearance)index }))),
                Row("\uE81E", t.Choose("背景材质", "Background material"),
                    t.Choose("应用于窗口、头像菜单和托盘菜单。", "Applies to the window, account menu, and tray menu."),
                    Choice(t.Choose("背景材质", "Background material"), [t.Choose("云母", "Mica"), t.Choose("亚克力", "Acrylic"), t.Choose("纯色", "Solid")],
                        (int)preferences.Material, index => save(preferences with { Material = (Material)index }))))),
            Section(t.Choose("侧栏", "Sidebar"), SidebarSettings(t, preferences, save)),
            Section(t.Choose("安全", "Security"),
                security.Unlocked ? null : Description(t.Choose("解锁密码库后可更改安全设置、快速锁定快捷键和浏览器集成。",
                    "Unlock the vault to change security settings, the quick lock shortcut, and browser integration.")),
                Row("\uE917", t.Choose("会话超时时间", "Session timeout"), TimeoutHelp(t, preferences.SessionTimeoutMinutes),
                    Choice(t.Choose("会话超时时间", "Session timeout"), Preferences.TimeoutOptions.Select(minutes => TimeoutLabel(t, minutes)).ToArray(),
                        Array.IndexOf(Preferences.TimeoutOptions, preferences.SessionTimeoutMinutes),
                        index => security.Save(current => current with { SessionTimeoutMinutes = Preferences.TimeoutOptions[index] }))
                        .IsEnabled(canEditSecurity)),
                preferences.SessionTimeoutMinutes != Preferences.CustomTimeout ? null :
                    Row("\uE916", t.Choose("自定义时长", "Custom duration"), t.Choose("以分钟为单位，1–1440。", "1–1440 minutes."),
                        NumberBox(preferences.CustomTimeoutMinutes, value =>
                        {
                            if (value is >= 1 and <= 1440) security.Save(current => current with { CustomTimeoutMinutes = (int)value });
                        }).Set(control => { control.Minimum = 1; control.Maximum = 1440; control.SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline; })
                            .AutomationName(t.Choose("自定义分钟数", "Custom minutes")).Width(160).IsEnabled(canEditSecurity)),
                Row("\uE72E", t.Choose("超时动作", "Timeout action"), null,
                    Choice(t.Choose("超时动作", "Timeout action"), [t.Choose("锁定密码库", "Lock vault"), t.Choose("退出登录", "Sign out")],
                        (int)preferences.SessionTimeoutAction, index => security.Save(current => current with { SessionTimeoutAction = (TimeoutAction)index }))
                        .IsEnabled(canEditSecurity && preferences.SessionTimeoutMinutes != 0)),
                Row(PinGlyph, t.Choose("使用 PIN 解锁", "Unlock with PIN"),
                    t.Choose("6–12 位数字。连续输错五次后需要主密码。", "6–12 digits. The master password is required after five failed attempts."),
                    Switch(t.Choose("使用 PIN 解锁", "Unlock with PIN"), security.PinEnabled, security.ChangePin)
                        .IsEnabled(canEditSecurity).WithKey($"pin-{security.Revision}")),
                Row(HelloGlyph, t.Choose("使用 Windows Hello 解锁", "Unlock with Windows Hello"),
                    t.Choose("按账户保存。每次启动后首次解锁使用主密码。", "Saved per account. Use the master password for the first unlock after startup."),
                    Switch(t.Choose("使用 Windows Hello 解锁", "Unlock with Windows Hello"), security.HelloEnabled, security.ChangeHello)
                        .IsEnabled(canEditSecurity).WithKey($"hello-{security.Revision}")),
                Row("\uE722", t.Choose("允许屏幕截图", "Allow screen capture"),
                    security.CapturePolicyFailed
                        ? t.Choose("Windows 未能应用截图设置。", "Windows could not apply the screen capture setting.")
                        : t.Choose("关闭后，Bytewarden 窗口会从 Windows 截图、录屏和屏幕共享中排除。",
                            "When off, Windows excludes the Bytewarden window from screenshots, recordings, and screen sharing."),
                    Switch(t.Choose("允许屏幕截图", "Allow screen capture"), preferences.AllowScreenCapture,
                        security.ChangeScreenCapture).IsEnabled(canEditSecurity).WithKey($"screen-capture-{security.CaptureRevision}"))),
            Section(t.Choose("快捷键", "Keyboard shortcuts"),
                Row("\uE92E", t.Choose("快速锁定密码库", "Quick lock vault"),
                    t.Choose("即使窗口在后台，组合键也能锁定密码库。", "Lock the vault even when the window is in the background."),
                    Button(preferences.QuickLockShortcut?.Label ?? t.Choose("设置快捷键", "Set shortcut"), security.ChangeShortcut)
                        .AutomationName(t.Choose("设置快速锁定快捷键", "Set quick lock shortcut")).CornerRadius(Radius)
                        .IsEnabled(canEditSecurity))),
            Section(t.Choose("连接", "Connections"),
                Row("\uE895", t.Choose("自动同步", "Automatic sync"),
                    t.Choose("解锁和网络恢复后会自动同步。此开关仅控制每 15 分钟的定时同步。", "The vault syncs after unlock and when the connection returns. This switch controls the 15-minute sync interval."),
                    Switch(t.Choose("自动同步", "Automatic sync"), preferences.AutomaticSync,
                        enabled => save(preferences with { AutomaticSync = enabled }))),
                BrowserRow(BrowserFamily.Chromium, t.Choose("Chrome 和 Edge 扩展", "Chrome and Edge extensions")),
                BrowserRow(BrowserFamily.Firefox, t.Choose("Firefox 扩展", "Firefox extension"))),
            Section(t.Choose("关于", "About"), AboutCard(t)))
            .Padding(24));
    }

    private static Element AboutCard(UiText t)
    {
        var assembly = typeof(VaultWindow).Assembly;
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
            ?? assembly.GetName().Version?.ToString(3) ?? "—";
        var header = HStack(12, Image(Logo).Width(28).Height(28).AccessibilityHidden().VAlign(VerticalAlignment.Center),
            VStack(3, BodyStrong("Bytewarden"), Caption(t.Choose($"版本 {version}", $"Version {version}"))
                .Foreground(Theme.SecondaryText)).VAlign(VerticalAlignment.Center)).Margin(0, 10);
        return Expander("Bytewarden", VStack(6,
                Description("© 2026 Bytewarden contributors · MIT"),
                Link(t.Choose("项目源码", "Source code"), "https://github.com/TonyBlur/Bytewarden"),
                Link(t.Choose("MIT 许可证", "MIT license"), "https://github.com/TonyBlur/Bytewarden/blob/main/LICENSE"),
                BodyStrong(t.Choose("开源项目与资料", "Open-source projects and references")).Margin(0, 10, 0, 0),
                Link("Microsoft UI Reactor · MIT", "https://github.com/microsoft/microsoft-ui-reactor"),
                Link("WinUI / Windows App SDK · Microsoft", "https://github.com/microsoft/WindowsAppSDK"),
                Link("Konscious.Security.Cryptography · MIT", "https://github.com/kmaragon/Konscious.Security.Cryptography"),
                Link("BouncyCastle.Cryptography · MIT", "https://www.bouncycastle.org/csharp/"),
                Link("System.Formats.Cbor · MIT", "https://www.nuget.org/packages/System.Formats.Cbor"),
                Link("EFF Long Wordlist · CC BY 4.0", "https://www.eff.org/dice"),
                Link("Bitwarden Desktop · API reference", "https://github.com/bitwarden/clients"),
                Link("Bitwarden Android · UI reference", "https://github.com/bitwarden/android"))
                .HAlign(HorizontalAlignment.Left).Margin(48, 0, 0, 0))
            .HeaderTemplate(header).CornerRadius(Radius).MinHeight(SettingsRowHeight).HAlign(HorizontalAlignment.Stretch)
            .Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch);
    }

    private static Element SidebarSettings(UiText t, Preferences preferences, Action<Preferences> save)
    {
        Element Visibility(string label, string glyph, string tag) => Row(glyph, label, null,
            Switch(t.Choose($"在侧栏显示{label}", $"Show {label} in sidebar"), ShowSidebarItem(preferences, tag), enabled =>
                save(preferences with
                {
                    HiddenSidebarItems = enabled ? preferences.HiddenSidebarItems.Where(key => key != tag).ToArray()
                        : [.. preferences.HiddenSidebarItems, tag],
                })));
        return ExpandableSettings("\uE700", t.Choose("自定义侧栏", "Customize sidebar"),
            t.Choose("选择显示的分类和工具。自动记住折叠状态；隐藏分类中的项目仍可在所有项目中找到。",
                "Choose visible categories and tools. Group expansion is remembered; hidden categories remain in All items."),
            VStack(5,
                Subtitle(t.Choose("密码库分类", "Vault categories")),
                Visibility(t.Choose("收藏", "Favorites"), "\uE734", Favorites),
                Visibility(t.Choose("动态验证码", "Verification codes"), "\uE916", VerificationCodes),
                VStack(5, VaultTypes.Select(type => Visibility(ItemType(t, type), ItemGlyph(type), TypePrefix + type)
                    .WithKey(TypePrefix + type)).ToArray()),
                Visibility(t.Choose("归档", "Archive"), "\uE7B8", Archive),
                Visibility(t.Choose("回收站", "Trash"), "\uE74D", Trash),
                Subtitle(t.Choose("工具", "Tools")).Margin(0, 12, 0, 0),
                Visibility("Send", "\uE724", Send),
                Visibility(t.Choose("生成器", "Generator"), "\uE72C", Generator),
                Visibility(t.Choose("导入", "Import"), "\uE898", Import),
                Visibility(t.Choose("导出", "Export"), "\uE896", Export),
                Button(t.Choose("恢复侧栏默认设置", "Reset sidebar defaults"), () => save(preferences with
                {
                    HiddenSidebarItems = [], CollapsedSidebarGroups = new Preferences().CollapsedSidebarGroups,
                })).AutomationName(t.Choose("恢复侧栏默认设置", "Reset sidebar defaults"))
                    .CornerRadius(Radius).HAlign(HorizontalAlignment.Left)));
    }

    private static Element Section(string title, params Element?[] rows) => VStack(8, BodyStrong(title), VStack(5, rows));

    private static Element ExpandableSettings(string glyph, string title, string description, params Element[] rows) =>
        Expander(title, VStack(5, rows))
            .HeaderTemplate(HStack(16, Glyph(glyph, 20).VAlign(VerticalAlignment.Center),
                VStack(3, BodyStrong(title), Description(description))).Margin(0, 8))
            .CornerRadius(Radius).MinHeight(SettingsRowHeight).HAlign(HorizontalAlignment.Stretch)
            .Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch);

    private static Element Row(string glyph, string title, string? help, Element action) =>
        Surface(Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Glyph(glyph, 20).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            VStack(3, BodyStrong(title).TextWrapping(), help is null ? null : Description(help))
                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
            action.HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2))
            .VAlign(VerticalAlignment.Center) with { ColumnSpacing = 16 }, 16).MinHeight(SettingsRowHeight);

    private static Element Link(string label, string address) =>
        HyperlinkButton(new Command { Label = label }).NavigateUri(new Uri(address))
            .AutomationName(label).HAlign(HorizontalAlignment.Left);

    private static ComboBoxElement Choice(string title, string[] labels, int index, Action<int> change) =>
        ComboBox(labels, index, next => { if (next >= 0 && next < labels.Length) change(next); })
            .Width(180).CornerRadius(Radius).AutomationName(title);

    private static ToggleSwitchElement Switch(string label, bool isOn, Action<bool> change) =>
        // The WinUI template reserves 12 pixels after the track for the status label.
        ToggleSwitch(isOn, change, onContent: "", offContent: "").AutomationName(label).MinWidth(0).Margin(0, 0, -12, 0);

    private static string TimeoutLabel(UiText t, int minutes) => minutes switch
    {
        Preferences.WhenSystemIdle => t.Choose("系统空闲时", "On system idle"),
        Preferences.WhenSystemSleeps => t.Choose("系统睡眠时", "On system sleep"),
        Preferences.WhenSystemLocks => t.Choose("系统锁定时", "On system lock"),
        Preferences.WhenAppRestarts => t.Choose("重启应用时", "On app restart"),
        Preferences.CustomTimeout => t.Choose("自定义", "Custom"),
        0 => t.Choose("从不", "Never"),
        60 => t.Choose("1 小时", "1 hour"),
        240 => t.Choose("4 小时", "4 hours"),
        _ => t.Choose($"{minutes} 分钟", $"{minutes} min"),
    };

    private static string TimeoutHelp(UiText t, int minutes) => minutes switch
    {
        Preferences.WhenSystemIdle => t.Choose("Windows 连续 5 分钟无输入后触发。", "Triggers after 5 minutes without Windows input."),
        Preferences.WhenAppRestarts => t.Choose("完全退出 Bytewarden 时结束会话。", "Ends the session when Bytewarden fully exits."),
        Preferences.WhenSystemSleeps => t.Choose("Windows 进入睡眠时执行超时动作。", "Applies the timeout action when Windows goes to sleep."),
        Preferences.WhenSystemLocks => t.Choose("Windows 锁定时执行超时动作。", "Applies the timeout action when Windows locks."),
        0 => t.Choose("不会因空闲或系统状态自动锁定或退出。", "Inactivity and system events won’t automatically lock or sign out."),
        _ => t.Choose("按 Bytewarden 内无操作的时间计时。", "Counts inactivity in Bytewarden."),
    };
}
