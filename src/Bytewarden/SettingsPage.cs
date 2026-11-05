using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private static Element SettingsPage(UiText t, Preferences preferences, bool wide,
        Action<Preferences> save, StartupState startup, Action<bool> changeStartup)
    {
        var startupHelp = startup switch
        {
            StartupState.OtherInstallation => t.Choose("Windows 启动项指向另一份 Bytewarden。", "The startup entry points to another Bytewarden installation."),
            StartupState.Unavailable => t.Choose("无法访问当前用户的 Windows 启动项。", "The Windows startup entry is unavailable."),
            _ => t.Choose("登录 Windows 时启动 Bytewarden。", "Start Bytewarden when you sign in to Windows."),
        };
        var appearance = Surface(VStack(16,
            SettingsHeading("\uE790", t.Choose("外观", "Appearance")),
            ComboBox([t.Choose("跟随系统", "Use system setting"), t.Choose("浅色", "Light"), t.Choose("深色", "Dark")],
                (int)preferences.Appearance, index =>
                {
                    if (Enum.IsDefined((Appearance)index)) save(preferences with { Appearance = (Appearance)index });
                })
                .Header(t.Choose("应用主题", "App theme")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
            ComboBox(["Mica", t.Choose("亚克力", "Acrylic"), t.Choose("纯色", "Solid")],
                (int)preferences.Material, index =>
                {
                    if (Enum.IsDefined((Material)index)) save(preferences with { Material = (Material)index });
                })
                .Header(t.Choose("背景材质", "Background material")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
            Description(t.Choose("窗口与托盘菜单共用主题和背景材质。", "The window and tray menu use the same theme and material."))));

        var language = Surface(VStack(16,
            SettingsHeading("\uE774", t.Choose("语言", "Language")),
            ComboBox(["简体中文", "English"], (int)preferences.Language, index =>
                {
                    if (Enum.IsDefined((Language)index)) save(preferences with { Language = (Language)index });
                })
                .Header(t.Choose("显示语言", "Display language")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
            Description(t.Choose("更改会立即应用。", "Changes take effect immediately."))));

        var tray = Surface(VStack(12,
            SettingsHeading("\uE8B8", t.Choose("托盘图标", "Tray icon")),
            SettingSwitch(t, t.Choose("关闭窗口后在后台运行", "Keep running when the window closes"),
                preferences.RunsInTray, enabled => save(preferences with { CloseToTray = enabled }))
                .IsEnabled(!preferences.HideTrayIcon),
            SettingSwitch(t, t.Choose("隐藏托盘图标", "Hide tray icon"),
                preferences.HideTrayIcon, hide => save(preferences with { HideTrayIcon = hide })),
            Description(preferences.HideTrayIcon
                ? t.Choose("图标隐藏时，关闭窗口会退出 Bytewarden。", "Closing the window exits Bytewarden while the tray icon is hidden.")
                : t.Choose("右键点击托盘图标可打开窗口、锁定保险库或退出。", "Right-click the tray icon to open Bytewarden, lock the vault, or exit."))));

        var launch = Surface(VStack(12,
            SettingsHeading("\uE7E8", t.Choose("启动", "Startup")),
            SettingSwitch(t, t.Choose("开机自启动", "Launch at startup"), startup == StartupState.On, changeStartup)
                .IsEnabled(startup is StartupState.On or StartupState.Off),
            Description(startupHelp)));

        Element sections = wide
            ? Grid(columns: [GridSize.Star(), GridSize.Star()], rows: [GridSize.Auto],
                VStack(14, appearance, tray).Grid(row: 0, column: 0),
                VStack(14, language, launch).Grid(row: 0, column: 1)) with { ColumnSpacing = 14 }
            : VStack(14, appearance, language, tray, launch);

        return ScrollView(VStack(18, Title(t.Choose("设置", "Settings")), sections).Padding(24));
    }

    private static Element SettingsHeading(string glyph, string title) => HStack(12,
        Tile(glyph, 36), Subtitle(title).VAlign(VerticalAlignment.Center));

    private static ToggleSwitchElement SettingSwitch(UiText t, string label, bool isOn, Action<bool> change) =>
        ToggleSwitch(isOn, change, onContent: t.Choose("开", "On"), offContent: t.Choose("关", "Off"), header: label)
            .AutomationName(label);
}
