using System.Reflection;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Bytewarden.UiStyle;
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
        StartupState startup, Action<bool> changeStartup, BrowserRegistrations browsers, Action<bool> changeBrowser, Action requestBrowserSwitch,
        SecuritySettings security, AccountProfile account, Action<Func<AccountProfile, AccountProfile>> saveAccount)
    {
        var canEditSecurity = security.Unlocked && security.Idle;
        var startupHelp = startup switch
        {
            StartupState.OtherInstallation => t.Get("Settings.StartupRegistrationConflict"),
            StartupState.Unavailable => t.Get("Settings.TheWindowsStartupEntryIsUnavailable"),
            _ => t.Get("Settings.OpenBytewardenWhenYouSignInToWindows"),
        };
        var trayHelp = preferences.HideTrayIcon
            ? t.Get("Settings.LaunchBytewardenAgainToReopenTheWindow")
            : t.Get("Settings.TrayVisibilityHint");
        Element BrowserRow()
        {
            var label = t.Get("Settings.BrowserExtensionConnection");
            var registration = browsers.Combined;
            var help = registration switch
            {
                BrowserRegistration.Repair => t.Get("Settings.BrowserHostRepairHint"),
                BrowserRegistration.Conflict => t.Get("Settings.BrowserHostConflictHint"),
                BrowserRegistration.Unavailable => t.Get("Settings.BrowserHostSettingsUnavailable"),
                _ => t.Get("Settings.BrowserIntegrationHint"),
            };
            Element action = registration switch
            {
                BrowserRegistration.Repair => Button(t.Get("Settings.RepairBrowserHost"), () => changeBrowser(true))
                    .AutomationName(t.Get("Settings.RepairBrowserHost")).CornerRadius(Radius).IsEnabled(canEditSecurity),
                BrowserRegistration.Conflict => Button(t.Get("Settings.SwitchBrowserHost"), requestBrowserSwitch)
                    .AutomationName(t.Get("Settings.SwitchBrowserHost")).CornerRadius(Radius).IsEnabled(canEditSecurity),
                _ => Switch(label, registration == BrowserRegistration.On, changeBrowser)
                    .IsEnabled(canEditSecurity && registration is BrowserRegistration.On or BrowserRegistration.Off),
            };
            return Row("\uE774", label, help, action);
        }

        return ScrollView(VStack(22, Title(t.Get("Common.Settings")),
            Section(t.Get("Settings.StartupAndBackground"),
                Row("\uE7E8", t.Get("Settings.LaunchAtStartup"), startupHelp,
                    Switch(t.Get("Settings.LaunchAtStartup"), startup == StartupState.On, changeStartup)
                        .IsEnabled(startup is StartupState.On or StartupState.Off)),
                Row("\uE7F4", t.Get("Settings.RunInTheBackground"),
                    t.Get("Settings.BackgroundRunningHint"),
                    Switch(t.Get("Settings.RunInTheBackground"), preferences.CloseToTray,
                        enabled => save(preferences with { CloseToTray = enabled }))),
                Row("\uE91C", t.Get("Settings.HideTrayIcon"), trayHelp,
                    Switch(t.Get("Settings.HideTrayIcon"), preferences.HideTrayIcon,
                        enabled => save(preferences with { HideTrayIcon = enabled })))),
            Section(t.Get("Settings.LanguageAndAppearance"),
                Row("\uE775", t.Get("Settings.DisplayLanguage"), null,
                    LanguageChoice(t, preferences, save)),
                ExpandableSettings("\uE790", t.Get("Settings.Appearance"),
                    t.Get("Settings.ThemeBackgroundAndZoom"),
                Row("\uE790", t.Get("Settings.Theme"), null,
                    Choice(t.Get("Settings.Theme"), [t.Get("Common.FollowSystem"), t.Get("Settings.Light"), t.Get("Settings.Dark")],
                        (int)preferences.Appearance, index => save(preferences with { Appearance = (Appearance)index }))),
                Row("\uE81E", t.Get("Settings.BackgroundMaterial"),
                    t.Get("Settings.AppearanceHint"),
                    Choice(t.Get("Settings.BackgroundMaterial"), [t.Get("Settings.Mica"), t.Get("Settings.Acrylic"), t.Get("Settings.Solid")],
                        (int)preferences.Material, index => save(preferences with { Material = (Material)index }))),
                Row("\uE71E", t.Get("Settings.DisplayZoom"), null,
                    Choice(t.Get("Settings.DisplayZoom"), Preferences.ZoomOptions.Select(percent => t.Format("Settings.ZoomPercent", percent)).ToArray(),
                        Array.IndexOf(Preferences.ZoomOptions, preferences.ZoomPercent),
                        index => save(preferences with { ZoomPercent = Preferences.ZoomOptions[index] }))))),
            Section(t.Get("Settings.Sidebar"), SidebarSettings(t, preferences, save)),
            Section(t.Get("Settings.Security"),
                security.Unlocked ? null : Description(t.Get("Settings.UnlockToChangeSecurityHint")),
                Row("\uE917", t.Get("Settings.SessionTimeout"), TimeoutHelp(t, preferences.SessionTimeoutMinutes),
                    Choice(t.Get("Settings.SessionTimeout"), Preferences.TimeoutOptions.Select(minutes => TimeoutLabel(t, minutes)).ToArray(),
                        Array.IndexOf(Preferences.TimeoutOptions, preferences.SessionTimeoutMinutes),
                        index => security.Save(current => current with { SessionTimeoutMinutes = Preferences.TimeoutOptions[index] }))
                        .IsEnabled(canEditSecurity)),
                preferences.SessionTimeoutMinutes != Preferences.CustomTimeout ? null :
                    Row("\uE916", t.Get("Settings.CustomDuration"), t.Get("Settings.CustomTimeoutRange"),
                        NumberBox(preferences.CustomTimeoutMinutes, value =>
                        {
                            if (value is >= 1 and <= 1440) security.Save(current => current with { CustomTimeoutMinutes = (int)value });
                        }).Set(control => { control.Minimum = 1; control.Maximum = 1440; control.SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline; })
                            .AutomationName(t.Get("Settings.CustomMinutes")).Width(160).IsEnabled(canEditSecurity)),
                Row("\uE72E", t.Get("Settings.TimeoutAction"), null,
                    Choice(t.Get("Settings.TimeoutAction"), [t.Get("Settings.LockVault"), t.Get("Settings.SignOut")],
                        (int)preferences.SessionTimeoutAction, index => security.Save(current => current with { SessionTimeoutAction = (TimeoutAction)index }))
                        .IsEnabled(canEditSecurity && preferences.SessionTimeoutMinutes != 0)),
                Row(PinGlyph, t.Get("Accounts.UnlockWithPIN"),
                    t.Get("Settings.PinRequirements"),
                    Switch(t.Get("Accounts.UnlockWithPIN"), security.PinEnabled, security.ChangePin)
                        .IsEnabled(canEditSecurity).WithKey($"pin-{security.Revision}")),
                Row(HelloGlyph, t.Get("Accounts.UnlockWithWindowsHello"),
                    t.Get("Settings.WindowsHelloStartupHint"),
                    Switch(t.Get("Accounts.UnlockWithWindowsHello"), security.HelloEnabled, security.ChangeHello)
                        .IsEnabled(canEditSecurity).WithKey($"hello-{security.Revision}")),
                Row("\uE722", t.Get("Settings.AllowScreenCapture"),
                    security.CapturePolicyFailed
                        ? t.Get("Settings.ScreenCaptureSettingFailed")
                        : t.Get("Settings.ScreenCaptureHint"),
                    Switch(t.Get("Settings.AllowScreenCapture"), preferences.AllowScreenCapture,
                        security.ChangeScreenCapture).IsEnabled(canEditSecurity).WithKey($"screen-capture-{security.CaptureRevision}"))),
            Section(t.Get("Settings.AccountPreferences"),
                Row("\uE77F", t.Get("Settings.ClearClipboard"), t.Get("Settings.ClearClipboardHint"),
                    Choice(t.Get("Settings.ClearClipboard"), Preferences.ClipboardClearOptions.Select(seconds => ClipboardDelay(t, seconds)).ToArray(),
                        Array.IndexOf(Preferences.ClipboardClearOptions, account.ClipboardClearSeconds),
                        index => saveAccount(profile => profile with { ClipboardClearSeconds = Preferences.ClipboardClearOptions[index] }))),
                Row("\uE921", t.Get("Settings.MinimizeOnCopy"), t.Get("Settings.MinimizeOnCopyHint"),
                    Switch(t.Get("Settings.MinimizeOnCopy"), account.MinimizeOnCopy,
                        enabled => saveAccount(profile => profile with { MinimizeOnCopy = enabled })))),
            Section(t.Get("Settings.KeyboardShortcuts"),
                Row("\uE92E", t.Get("Settings.QuickLockVault"),
                    t.Get("Settings.QuickLockHint"),
                    Button(preferences.QuickLockShortcut?.Label ?? t.Get("Settings.SetShortcut"), security.ChangeShortcut)
                        .AutomationName(t.Get("Settings.SetQuickLockShortcut")).CornerRadius(Radius)
                        .IsEnabled(canEditSecurity))),
            Section(t.Get("Settings.Connections"),
                Row("\uE895", t.Get("Settings.AutomaticSync"),
                    t.Get("Settings.AutoSyncHint"),
                    Switch(t.Get("Settings.AutomaticSync"), preferences.AutomaticSync,
                        enabled => save(preferences with { AutomaticSync = enabled }))),
                BrowserRow()),
            Section(t.Get("Settings.About"), AboutCard(t)))
            .Padding(24));
    }

    private static Element LanguageChoice(UiText t, Preferences preferences, Action<Preferences> save)
    {
        var choices = AppLanguages.Choices;
        var tags = choices.Select(culture => culture.Name).Prepend(AppLanguages.System).ToArray();
        var labels = choices.Select(AppLanguages.DisplayName).Prepend(t.Get("Common.FollowSystem")).ToArray();
        return Choice(t.Get("Settings.DisplayLanguage"), labels, Math.Max(0, Array.IndexOf(tags, preferences.Language)),
            index => save(preferences with { Language = tags[index] }));
    }

    private static Element AboutCard(UiText t)
    {
        var assembly = typeof(VaultWindow).Assembly;
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
            ?? assembly.GetName().Version?.ToString(3) ?? "—";
        var header = HStack(12, Image(Logo).Width(28).Height(28).AccessibilityHidden().VAlign(VerticalAlignment.Center),
            VStack(3, BodyStrong("Bytewarden"), Caption(t.Format("Settings.Version", version))
                .Foreground(Theme.SecondaryText)).VAlign(VerticalAlignment.Center)).Margin(0, 10);
        return Expander("Bytewarden", VStack(6,
                Description(t.Get("Settings.Copyright")),
                Link(t.Get("Settings.SourceCode"), "https://github.com/TonyBlur/Bytewarden"),
                Link(t.Get("Settings.MITLicense"), "https://github.com/TonyBlur/Bytewarden/blob/main/LICENSE"),
                BodyStrong(t.Get("Settings.OpenSourceProjectsAndReferences")).Margin(0, 10, 0, 0),
                Link("Microsoft UI Reactor · MIT", "https://github.com/microsoft/microsoft-ui-reactor"),
                Link("WinUI / Windows App SDK · Microsoft", "https://github.com/microsoft/WindowsAppSDK"),
                Link("Konscious.Security.Cryptography · MIT", "https://github.com/kmaragon/Konscious.Security.Cryptography"),
                Link("BouncyCastle.Cryptography · MIT", "https://www.bouncycastle.org/csharp/"),
                Link("System.Formats.Cbor · MIT", "https://www.nuget.org/packages/System.Formats.Cbor"),
                Link("EFF Long Wordlist · CC BY 4.0", "https://www.eff.org/dice"),
                Link(t.Get("Settings.BitwardenDesktopReference"), "https://github.com/bitwarden/clients"),
                Link(t.Get("Settings.BitwardenAndroidReference"), "https://github.com/bitwarden/android"))
                .HAlign(HorizontalAlignment.Left).Margin(48, 0, 0, 0))
            .HeaderTemplate(header).CornerRadius(Radius).MinHeight(SettingsRowHeight).HAlign(HorizontalAlignment.Stretch)
            .Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch);
    }

    private static Element SidebarSettings(UiText t, Preferences preferences, Action<Preferences> save)
    {
        Element Visibility(string label, string glyph, string tag) => Row(glyph, label, null,
            Switch(t.Format("Settings.ShowSidebarItem", label), ShowSidebarItem(preferences, tag), enabled =>
                save(preferences with
                {
                    HiddenSidebarItems = enabled ? preferences.HiddenSidebarItems.Where(key => key != tag).ToArray()
                        : [.. preferences.HiddenSidebarItems, tag],
                })));
        return ExpandableSettings("\uE700", t.Get("Settings.CustomizeSidebar"),
            t.Get("Settings.SidebarCustomizationHint"),
            VStack(5,
                Subtitle(t.Get("Settings.VaultCategories")),
                Visibility(t.Get("Settings.Favorites"), "\uE734", Favorites),
                Visibility(t.Get("Settings.VerificationCodes"), "\uE916", VerificationCodes),
                VStack(5, VaultTypes.Select(type => Visibility(ItemType(t, type), ItemGlyph(type), TypePrefix + type)
                    .WithKey(TypePrefix + type)).ToArray()),
                Visibility(t.Get("Vault.Folders"), "\uE8B7", FolderGroup),
                Visibility(t.Get("Settings.Archive"), "\uE7B8", Archive),
                Visibility(t.Get("Settings.Trash"), "\uE74D", Trash),
                Subtitle(t.Get("Settings.Tools")).Margin(0, 12, 0, 0),
                Visibility(t.Get("Common.Send"), "\uE724", Send),
                Visibility(t.Get("Generator.Generator"), "\uE72C", Generator),
                Visibility(t.Get("Settings.Import"), "\uE898", Import),
                Visibility(t.Get("Settings.Export"), "\uE896", Export),
                Button(t.Get("Settings.ResetSidebarDefaults"), () => save(preferences with
                {
                    HiddenSidebarItems = [], CollapsedSidebarGroups = new Preferences().CollapsedSidebarGroups,
                })).AutomationName(t.Get("Settings.ResetSidebarDefaults"))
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

    private static string ClipboardDelay(UiText t, int seconds) => seconds switch
    {
        0 => t.Get("Send.Never"),
        < 60 => t.Format("Settings.ClipboardSeconds", seconds),
        60 => t.Get("Settings.ClipboardOneMinute"),
        _ => t.Format("Settings.TimeoutMinutes", seconds / 60),
    };

    private static string TimeoutLabel(UiText t, int minutes) => minutes switch
    {
        Preferences.WhenSystemIdle => t.Get("Settings.OnSystemIdle"),
        Preferences.WhenSystemSleeps => t.Get("Settings.OnSystemSleep"),
        Preferences.WhenSystemLocks => t.Get("Settings.OnSystemLock"),
        Preferences.WhenAppRestarts => t.Get("Settings.OnAppRestart"),
        Preferences.CustomTimeout => t.Get("Send.Custom"),
        0 => t.Get("Send.Never"),
        60 => t.Get("Common.OneHour"),
        240 => t.Get("Settings.FourHours"),
        _ => t.Format("Settings.TimeoutMinutes", minutes),
    };

    private static string TimeoutHelp(UiText t, int minutes) => minutes switch
    {
        Preferences.WhenSystemIdle => t.Get("Settings.IdleTimeoutHint"),
        Preferences.WhenAppRestarts => t.Get("Settings.EndsTheSessionWhenBytewardenFullyExits"),
        Preferences.WhenSystemSleeps => t.Get("Settings.SleepTimeoutHint"),
        Preferences.WhenSystemLocks => t.Get("Settings.LockTimeoutHint"),
        0 => t.Get("Settings.NeverTimeoutHint"),
        _ => t.Get("Settings.CountsInactivityInBytewarden"),
    };
}
