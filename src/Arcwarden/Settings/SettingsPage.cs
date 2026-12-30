using System.Reflection;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private const string PinGlyph = AppIcons.PinPad;
    private const string HelloGlyph = AppIcons.Fingerprint;
    private const double SettingsRowHeight = 72;

    private sealed record SecuritySettings(bool HelloEnabled, bool HelloRestartEnabled, bool PinEnabled, bool PinEnrollmentBlocked, bool Idle, bool Unlocked,
        int Revision, Action<bool> ChangeHello, Action<bool> ChangeHelloRestart, Action<bool> ChangePin,
        Action ChangeOpenWindowShortcut, Action ChangeShortcut, Action ChangeCommandPaletteShortcut, Action ChangeExitAppShortcut, Action OpenShortcutsDialog,
        SessionTimeoutSettings Timeout, SessionTimeoutPolicy TimeoutPolicy,
        Action<Func<SessionTimeoutSettings, SessionTimeoutSettings>> SaveTimeout,
        bool CapturePolicyFailed, int CaptureRevision, Action<bool> ChangeScreenCapture, Action ReviewDeviceLogins,
        Action? ChangeMasterPassword, Action? ManagePasskeys);

    private sealed record UpdateCheckUiState(bool Checking, UpdateCheckResult? Result, Action Check);
    private sealed record DiagnosticsUiState(bool HasCrashLog, Action OpenLogLocation, Action ClearCrashLog);
    private sealed record BrowserLockSyncUiState(bool Connected, bool Checking, int Revision, Action<bool> Change);

    private static Element SettingsPage(UiText t, Preferences preferences, Action<Preferences> save,
        StartupState startup, Action<bool> changeStartup, BrowserRegistrations browsers, int browserToggleRevision, Action<bool> changeBrowser,
        BrowserLockSyncUiState browserLockSync,
        bool sshAgentUnavailable, Action<bool> changeSshAgent, Action<SshAgentPrompt> changeSshPrompt,
        SecuritySettings security, Action? manageSitePasskeys, AccountProfile account, PageScrollPosition scrollPosition, HashSet<string> expandedSections,
        SidebarDrag sidebarDrag, Action<Func<Preferences, Preferences>> saveSidebar, Action<Func<AccountProfile, AccountProfile>> saveAccount,
        UpdateCheckUiState? updateCheck = null, DiagnosticsUiState? diagnostics = null)
    {
        var canEditSecurity = security.Unlocked && security.Idle;
        var timeout = security.Timeout;
        var timeoutPolicy = security.TimeoutPolicy;
        var timeoutOptions = SessionTimeoutSettings.Options.Where(timeoutPolicy.AllowsOption).ToArray();
        var timeoutHelp = timeoutPolicy.Limit switch
        {
            > 0 and var limit => t.Format("Settings.ManagedTimeoutMaximum", TimeoutLabel(t, limit)),
            < 0 and var trigger => t.Format("Settings.ManagedTimeoutEvent", TimeoutLabel(t, trigger)),
            _ => TimeoutHelp(t, timeout.Option),
        };
        var timeoutActionHelp = timeoutPolicy.RequiredAction is not null ? t.Get(timeout.SignsOut
            ? "Settings.ManagedTimeoutSignsOut" : "Settings.ManagedTimeoutAction")
            : timeout.SignsOut ? t.Get("Settings.TimeoutSignsOutHint") : null;
        var startupHelp = startup switch
        {
            StartupState.OtherInstallation => t.Get("Settings.StartupRegistrationConflict"),
            StartupState.Unavailable => t.Get("Settings.TheWindowsStartupEntryIsUnavailable"),
            StartupState.WindowsManagedOn or StartupState.WindowsManagedOff => t.Get("Settings.WindowsManagesStartup"),
            _ => t.Get("Settings.OpenArcwardenWhenYouSignInToWindows"),
        };
        var trayHelp = preferences.HideTrayIcon
            ? t.Get("Settings.LaunchArcwardenAgainToReopenTheWindow")
            : t.Get("Settings.TrayVisibilityHint");
        Element BrowserRow()
        {
            var label = t.Get("Settings.BrowserExtensionConnection");
            var registration = browsers.Combined;
            var help = registration switch
            {
                BrowserRegistration.Repair => t.Get("Settings.BrowserHostRepairHint"),
                BrowserRegistration.Unavailable => t.Get("Settings.BrowserHostSettingsUnavailable"),
                _ => t.Get("Settings.BrowserIntegrationHint"),
            };
            var toggle = Switch(label, registration is BrowserRegistration.On or BrowserRegistration.Repair, changeBrowser)
                .IsEnabled(canEditSecurity && registration != BrowserRegistration.Unavailable)
                .WithKey("browser-integration:" + browserToggleRevision);
            Element action = registration == BrowserRegistration.Repair
                ? HStack(8,
                    Button(t.Get("Settings.RepairBrowserHost"), () => changeBrowser(true))
                        .AutomationName(t.Get("Settings.RepairBrowserHost"))
                        .CornerRadius(Radius).IsEnabled(canEditSecurity)
                        .VAlign(VerticalAlignment.Center),
                    toggle.VAlign(VerticalAlignment.Center))
                : toggle;
            return Row(AppIcons.Globe, label, help, action);
        }

        return ToolPage(VStack(22, Title(t.Get("Common.Settings")),
            Section(t.Get("Settings.StartupAndBackground"),
                Row(AppIcons.Power, t.Get("Settings.LaunchAtStartup"), startupHelp,
                    Switch(t.Get("Settings.LaunchAtStartup"), startup is StartupState.On or StartupState.WindowsManagedOn, changeStartup)
                        .IsEnabled(startup is StartupState.On or StartupState.Off)),
                Row(AppIcons.Desktop, t.Get("Settings.RunInTheBackground"),
                    t.Get("Settings.BackgroundRunningHint"),
                    Switch(t.Get("Settings.RunInTheBackground"), preferences.CloseToTray,
                        enabled => save(preferences with { CloseToTray = enabled }))),
                Row(AppIcons.TrayIcon, t.Get("Settings.HideTrayIcon"), trayHelp,
                    Switch(t.Get("Settings.HideTrayIcon"), preferences.HideTrayIcon,
                        enabled => save(preferences with { HideTrayIcon = enabled })))),
            Section(t.Get("Settings.LanguageAndAppearance"),
                Row(AppIcons.Language, t.Get("Settings.DisplayLanguage"), null,
                    LanguageChoice(t, preferences, save)),
                RememberExpansion(ExpandableSettings(AppIcons.Palette, t.Get("Settings.Appearance"),
                    t.Get("Settings.ThemeBackgroundAndZoom"),
                Row(AppIcons.Theme, t.Get("Settings.Theme"), null,
                    Choice(t.Get("Settings.Theme"), [t.Get("Common.FollowSystem"), t.Get("Settings.Light"), t.Get("Settings.Dark")],
                        (int)preferences.Appearance, index => save(preferences with { Appearance = (Appearance)index }))),
                Row(AppIcons.Layers, t.Get("Settings.BackgroundMaterial"),
                    t.Get("Settings.AppearanceHint"),
                    Choice(t.Get("Settings.BackgroundMaterial"), [t.Get("Settings.Mica"), t.Get("Settings.Acrylic"), t.Get("Settings.Solid")],
                        (int)preferences.Material, index => save(preferences with { Material = (Material)index }))),
                Row(AppIcons.ZoomIn, t.Get("Settings.DisplayZoom"), null,
                    Choice(t.Get("Settings.DisplayZoom"), Preferences.ZoomOptions.Select(percent => t.Format("Settings.ZoomPercent", percent)).ToArray(),
                        Array.IndexOf(Preferences.ZoomOptions, preferences.ZoomPercent),
                        index => save(preferences with { ZoomPercent = Preferences.ZoomOptions[index] })))), expandedSections, "appearance"),
                Row(AppIcons.Copy, t.Get("Settings.ShowVaultQuickCopy"), t.Get("Settings.ShowVaultQuickCopyHint"),
                    Switch(t.Get("Settings.ShowVaultQuickCopy"), preferences.ShowVaultQuickCopy,
                        enabled => save(preferences with { ShowVaultQuickCopy = enabled }))),
                Row(AppIcons.PopoutWindow, t.Get("Settings.OpenItemsInNewWindow"), t.Get("Settings.OpenItemsInNewWindowHint"),
                    Switch(t.Get("Settings.OpenItemsInNewWindow"), preferences.OpenItemsInNewWindow,
                        enabled => save(preferences with { OpenItemsInNewWindow = enabled })))),
            Section(t.Get("Settings.Sidebar"), RememberExpansion(SidebarSettings(t, preferences, sidebarDrag, saveSidebar), expandedSections, "sidebar")),
            Section(t.Get("Settings.Security"),
                security.Unlocked ? null : SettingsDescription(t.Get("Settings.UnlockToChangeSecurityHint")),
                Row(AppIcons.Stopwatch, t.Get("Settings.SessionTimeout"), timeoutHelp,
                    Choice(t.Get("Settings.SessionTimeout"), timeoutOptions.Select(minutes => TimeoutLabel(t, minutes)).ToArray(),
                        Array.IndexOf(timeoutOptions, timeout.Option),
                        index => security.SaveTimeout(current => current with { Option = timeoutOptions[index] }))
                        .IsEnabled(canEditSecurity && timeoutOptions.Length > 1)),
                timeout.Option != SessionTimeoutSettings.CustomTimeout ? null :
                    Row(AppIcons.Timer, t.Get("Settings.CustomDuration"), timeoutPolicy.Limit is > 0
                        ? t.Format("Settings.ManagedCustomTimeoutRange", timeoutPolicy.CustomMaximum) : t.Get("Settings.CustomTimeoutRange"),
                        NumberBox(timeout.CustomMinutes, value =>
                        {
                            if (value >= 1 && value <= timeoutPolicy.CustomMaximum)
                                security.SaveTimeout(current => current with { CustomMinutes = (int)value });
                        }).Set(control =>
                        {
                            control.Minimum = 1;
                            control.Maximum = timeoutPolicy.CustomMaximum;
                            control.SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline;
                        }).CornerRadius(Radius).AutomationName(t.Get("Settings.CustomMinutes")).Width(160).IsEnabled(canEditSecurity)),
                Row(AppIcons.Lock, t.Get("Settings.TimeoutAction"), timeoutActionHelp,
                    Choice(t.Get("Settings.TimeoutAction"), [t.Get("Settings.LockVault"), t.Get("Settings.SignOut")],
                        (int)timeout.Action, index => security.SaveTimeout(current => current with { Action = (TimeoutAction)index }))
                        .IsEnabled(canEditSecurity && timeout.Option != SessionTimeoutSettings.Never && timeoutPolicy.RequiredAction is null)),
                Row(PinGlyph, t.Get("Accounts.UnlockWithPIN"),
                    t.Get(security.PinEnrollmentBlocked
                        ? security.PinEnabled ? "Settings.ManagedPinExisting" : "Settings.ManagedPinDisabled"
                        : "Settings.PinRequirements"),
                    Switch(t.Get("Accounts.UnlockWithPIN"), security.PinEnabled, security.ChangePin)
                        .IsEnabled(canEditSecurity && (!security.PinEnrollmentBlocked || security.PinEnabled))
                        .WithKey($"pin-{security.Revision}")),
                Row(HelloGlyph, t.Get("Accounts.UnlockWithWindowsHello"),
                    t.Get(security.HelloRestartEnabled ? "Settings.WindowsHelloRestartActiveHint" : "Settings.WindowsHelloStartupHint"),
                    Switch(t.Get("Accounts.UnlockWithWindowsHello"), security.HelloEnabled, security.ChangeHello)
                        .IsEnabled(canEditSecurity).WithKey($"hello-{security.Revision}")),
                !security.HelloEnabled ? null : Row(AppIcons.Restore, t.Get("Settings.UnlockWithHelloOnRestart"),
                    t.Get(timeout.SignsOut ? "Settings.UnlockWithHelloOnRestartSignOutHint" : "Settings.UnlockWithHelloOnRestartHint"),
                    Switch(t.Get("Settings.UnlockWithHelloOnRestart"), security.HelloRestartEnabled, security.ChangeHelloRestart)
                        .IsEnabled(canEditSecurity && !timeout.SignsOut).WithKey($"hello-restart-{security.Revision}")),
                Row(AppIcons.Camera, t.Get("Settings.AllowScreenCapture"),
                    security.CapturePolicyFailed
                        ? t.Get("Settings.ScreenCaptureSettingFailed")
                        : t.Get("Settings.ScreenCaptureHint"),
                    Switch(t.Get("Settings.AllowScreenCapture"), preferences.AllowScreenCapture,
                        security.ChangeScreenCapture).IsEnabled(canEditSecurity).WithKey($"screen-capture-{security.CaptureRevision}")),
                security.ChangeMasterPassword is null ? null : SettingsLinkRow(AppIcons.KeyReset, t.Get("MasterPassword.Change"),
                    t.Get("MasterPassword.SettingsHint"), t.Get("MasterPassword.Change"), security.ChangeMasterPassword).IsEnabled(canEditSecurity),
                security.ManagePasskeys is null ? null : SettingsLinkRow(AppIcons.Passkey, t.Get("AccountPasskeys.Title"),
                    t.Get("AccountPasskeys.SettingsHint"), t.Get("AccountPasskeys.Title"), security.ManagePasskeys).IsEnabled(canEditSecurity),
                SettingsLinkRow(AppIcons.Devices, t.Get("DeviceLogin.Devices"), t.Get("DeviceLogin.SettingsHint"),
                    t.Get("DeviceLogin.Devices"), security.ReviewDeviceLogins).IsEnabled(canEditSecurity)),
            Section(t.Get("Settings.AccountPreferences"),
                Row(AppIcons.Warning, t.Get("Settings.CheckPasswordExposure"), t.Get("Settings.CheckPasswordExposureHint"),
                    Switch(t.Get("Settings.CheckPasswordExposure"), account.CheckPasswordExposureAutomatically,
                        enabled => saveAccount(profile => profile with { CheckPasswordExposureAutomatically = enabled })).IsEnabled(canEditSecurity)),
                Row(AppIcons.Paste, t.Get("Settings.ClearClipboard"), t.Get("Settings.ClearClipboardHint"),
                    Choice(t.Get("Settings.ClearClipboard"), Preferences.ClipboardClearOptions.Select(seconds => ClipboardDelay(t, seconds)).ToArray(),
                        Array.IndexOf(Preferences.ClipboardClearOptions, account.ClipboardClearSeconds),
                        index => saveAccount(profile => profile with { ClipboardClearSeconds = Preferences.ClipboardClearOptions[index] }))),
                Row(AppIcons.Minimize, t.Get("Settings.MinimizeOnCopy"), t.Get("Settings.MinimizeOnCopyHint"),
                    Switch(t.Get("Settings.MinimizeOnCopy"), account.MinimizeOnCopy,
                        enabled => saveAccount(profile => profile with { MinimizeOnCopy = enabled }))),
                Row(AppIcons.Link, t.Get("Settings.DefaultUriMatch"), t.Get("Settings.DefaultUriMatchHint"),
                    Choice(t.Get("Settings.DefaultUriMatch"), UriMatchLabels(t),
                        account.DefaultUriMatch is >= 0 and < 6 ? account.DefaultUriMatch : 0,
                        index => saveAccount(profile => profile with { DefaultUriMatch = index })))),
            Section(t.Get("Settings.KeyboardShortcuts"),
                Row(AppIcons.OpenExternal, t.Get("Settings.OpenWindowShortcut"),
                    t.Get("Settings.OpenWindowShortcutHint"),
                    ShortcutControl(t, preferences.EffectiveOpenWindowShortcut, t.Get("Settings.OpenWindowShortcut"),
                        security.ChangeOpenWindowShortcut, canEditSecurity)),
                Row(AppIcons.Flash, t.Get("Settings.CommandPaletteEnabled"),
                    t.Get("Settings.CommandPaletteEnabledHint"),
                    Switch(t.Get("Settings.CommandPaletteEnabled"), preferences.CommandPaletteEnabled,
                        enabled => save(preferences with { CommandPaletteEnabled = enabled }))),
                !preferences.CommandPaletteEnabled ? null : Row(AppIcons.CommandShortcut, t.Get("Settings.CommandPaletteShortcut"),
                    t.Get("Settings.CommandPaletteShortcutHint"),
                    ShortcutControl(t, preferences.EffectiveCommandPaletteShortcut, t.Get("Settings.CommandPaletteShortcut"),
                        security.ChangeCommandPaletteShortcut, canEditSecurity)),
                !preferences.CommandPaletteEnabled ? null : Row(AppIcons.EyeOff, t.Get("Settings.CommandPaletteAutoClose"),
                    t.Get("Settings.CommandPaletteAutoCloseHint"),
                    Switch(t.Get("Settings.CommandPaletteAutoClose"), preferences.CommandPaletteAutoClose,
                        enabled => save(preferences with { CommandPaletteAutoClose = enabled }))),
                Row(AppIcons.Lock, t.Get("Settings.QuickLockVault"),
                    t.Get("Settings.QuickLockHint"),
                    ShortcutControl(t, preferences.EffectiveQuickLockShortcut, t.Get("Settings.SetQuickLockShortcut"),
                        security.ChangeShortcut, canEditSecurity)),
                Row(AppIcons.Exit, t.Get("Settings.ExitAppShortcut"),
                    t.Get("Settings.ExitAppShortcutHint"),
                    ShortcutControl(t, preferences.EffectiveExitAppShortcut, t.Get("Settings.ExitAppShortcut"),
                        security.ChangeExitAppShortcut, canEditSecurity)),
                SettingsLinkRow(AppIcons.Keyboard, t.Get("Settings.DesktopShortcuts"), t.Get("Settings.DesktopShortcutsHint"),
                    t.Get("Settings.DesktopShortcuts"), security.OpenShortcutsDialog)),
            Section(t.Get("Settings.Connections"),
                Row(AppIcons.Sync, t.Get("Settings.AutomaticSync"),
                    t.Get("Settings.AutoSyncHint"),
                    Switch(t.Get("Settings.AutomaticSync"), preferences.AutomaticSync,
                        enabled => save(preferences with { AutomaticSync = enabled }))),
                BrowserRow(),
                Row(AppIcons.Unlock, t.Get("Settings.BrowserLockSync"),
                    t.Get(!preferences.BrowserLockSync
                        ? "Settings.BrowserLockSyncHint"
                        : browserLockSync.Connected ? "Settings.BrowserLockSyncConnected" : "Settings.BrowserLockSyncWaiting"),
                    HStack(8,
                        browserLockSync.Checking ? BusyRing().VAlign(VerticalAlignment.Center) : null,
                        Switch(t.Get("Settings.BrowserLockSync"), preferences.BrowserLockSync, browserLockSync.Change)
                            .IsEnabled(canEditSecurity && !browserLockSync.Checking
                                && browsers.Combined is BrowserRegistration.On or BrowserRegistration.Repair)
                            .WithKey("browser-lock-sync:" + browserLockSync.Revision).VAlign(VerticalAlignment.Center))),
                manageSitePasskeys is null ? null : Row(AppIcons.Passkey, t.Get("SitePasskeys.Title"), t.Get("SitePasskeys.Summary"),
                    Button(t.Get("SitePasskeys.Manage"), manageSitePasskeys).CornerRadius(Radius).IsEnabled(canEditSecurity)),
                Row(AppIcons.Console, t.Get("SshAgent.Enable"),
                    t.Get(preferences.SshAgentEnabled && sshAgentUnavailable ? "SshAgent.Unavailable" : "SshAgent.EnableHint"),
                    Switch(t.Get("SshAgent.Enable"), preferences.SshAgentEnabled, changeSshAgent).IsEnabled(canEditSecurity)),
                Row(AppIcons.ShieldLock, t.Get("SshAgent.Prompt"),
                    t.Get(preferences.SshAgentPromptMode == SshAgentPrompt.Never ? "SshAgent.NeverHint" : "SshAgent.PromptHint"),
                    Choice(t.Get("SshAgent.Prompt"), [t.Get("SshAgent.Always"), t.Get("SshAgent.UntilLocked"), t.Get("SshAgent.Never")],
                        (int)preferences.SshAgentPromptMode, index => changeSshPrompt((SshAgentPrompt)index))
                        .Width(225).IsEnabled(canEditSecurity && preferences.SshAgentEnabled))),
            Section(t.Get("Settings.About"), RememberExpansion(AboutCard(t, updateCheck, diagnostics), expandedSections, "about"))))
            .Set(control => scrollPosition.Attach(control));
    }

    private static Element LanguageChoice(UiText t, Preferences preferences, Action<Preferences> save)
    {
        var choices = AppLanguages.Choices;
        var tags = choices.Select(culture => culture.Name).Prepend(AppLanguages.System).ToArray();
        var labels = choices.Select(AppLanguages.DisplayName).Prepend(t.Get("Common.FollowSystem")).ToArray();
        return Choice(t.Get("Settings.DisplayLanguage"), labels, Math.Max(0, Array.IndexOf(tags, preferences.Language)),
            index => save(preferences with { Language = tags[index] }));
    }

    private static ExpanderElement AboutCard(UiText t, UpdateCheckUiState? updateCheck, DiagnosticsUiState? diagnostics = null)
    {
        var assembly = typeof(VaultWindow).Assembly;
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
            ?? assembly.GetName().Version?.ToString(3) ?? "—";
        var subtitle = t.Format("Settings.Version", version);

        Element? updateActions = null;
        if (updateCheck is not null)
        {
            Element? statusBadge = updateCheck.Result switch
            {
                { Status: UpdateCheckStatus.UpToDate } result => HStack(6,
                    Glyph(AppIcons.CheckmarkCircle, 14).Foreground(Theme.Ref("SystemFillColorSuccessBrush")).VAlign(VerticalAlignment.Center),
                    Caption(t.Format("Settings.UpToDate", result.LatestVersion ?? version))
                        .Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis)
                        .VAlign(VerticalAlignment.Center)).VAlign(VerticalAlignment.Center),
                { Status: UpdateCheckStatus.UpdateAvailable, LatestVersion: { } latest } => HStack(6,
                    Glyph(AppIcons.Warning, 14).Foreground(Theme.Ref("SystemFillColorCautionBrush")).VAlign(VerticalAlignment.Center),
                    Caption(t.Format("Settings.UpdateAvailable", latest))
                        .Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis)
                        .VAlign(VerticalAlignment.Center)).VAlign(VerticalAlignment.Center),
                { Status: UpdateCheckStatus.Failed } => HStack(6,
                    Glyph(AppIcons.ErrorCircle, 14).Foreground(Theme.Ref("SystemFillColorCriticalBrush")).VAlign(VerticalAlignment.Center),
                    Caption(t.Get("Settings.UpdateCheckFailed"))
                        .Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis)
                        .VAlign(VerticalAlignment.Center)).VAlign(VerticalAlignment.Center),
                _ => null,
            };
            Element? releaseLink = updateCheck.Result is { Status: UpdateCheckStatus.UpdateAvailable, ReleaseUrl: { } releaseUrl }
                ? Link(t.Get("Settings.DownloadUpdate"), releaseUrl.AbsoluteUri).VAlign(VerticalAlignment.Center)
                : null;
            var buttonLabel = t.Get(updateCheck.Checking ? "Settings.CheckingForUpdates" : "Settings.CheckForUpdates");
            var checkButton = Button(HStack(8, updateCheck.Checking ? BusyRing() : null, Body(buttonLabel)), updateCheck.Check)
                .AccentButton()
                .AutomationName(buttonLabel).CornerRadius(Radius).IsEnabled(!updateCheck.Checking)
                .VAlign(VerticalAlignment.Center);
            updateActions = HStack(10, statusBadge, releaseLink, checkButton).VAlign(VerticalAlignment.Center);
        }

        var header = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Image(Logo).Width(28).Height(28).AccessibilityHidden().VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            VStack(3, BodyStrong("Arcwarden"), Caption(subtitle).TextWrapping().TextTrimming(TextTrimming.None)
                .Foreground(Theme.SecondaryText)).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
            updateActions?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2))
            .HAlign(HorizontalAlignment.Stretch).Margin(0, 10) with { ColumnSpacing = 12 };

        Element? diagnosticsBlock = diagnostics is null ? null : VStack(6,
            HStack(8,
                Button(HStack(6, Glyph(AppIcons.Folder, 14), Body(t.Get(diagnostics.HasCrashLog ? "Settings.OpenCrashLog" : "Settings.OpenDataFolder"))),
                    diagnostics.OpenLogLocation)
                    .AutomationName(t.Get(diagnostics.HasCrashLog ? "Settings.OpenCrashLog" : "Settings.OpenDataFolder"))
                    .CornerRadius(Radius),
                diagnostics.HasCrashLog
                    ? Button(HStack(6, Glyph(AppIcons.Delete, 14), Body(t.Get("Settings.ClearCrashLog"))), diagnostics.ClearCrashLog)
                        .AutomationName(t.Get("Settings.ClearCrashLog")).SubtleButton().CornerRadius(Radius)
                    : null),
            Caption(t.Get("Settings.CrashLogPrivacyHint")).Foreground(Theme.SecondaryText)
                .TextWrapping().TextTrimming(TextTrimming.None)).Margin(0, 6, 0, 0);

        return Expander("Arcwarden", VStack(6,
                SettingsDescription(t.Get("Settings.Copyright")),
                HStack(16,
                    Link(t.Get("Settings.SourceCode"), "https://github.com/TonyBlur/Arcwarden"),
                    Link(t.Get("Settings.MITLicense"), "https://github.com/TonyBlur/Arcwarden/blob/main/LICENSE")),
                diagnosticsBlock)
                .HAlign(HorizontalAlignment.Left).Margin(48, 0, 0, 0))
            .HeaderContent(header).CornerRadius(Radius).MinHeight(SettingsRowHeight).HAlign(HorizontalAlignment.Stretch)
            .WholeCardHover()
            .Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch);
    }

    private static ExpanderElement SidebarSettings(UiText t, Preferences preferences, SidebarDrag sidebarDrag,
        Action<Func<Preferences, Preferences>> save)
    {
        Element Group(string groupKey, string heading, SidebarEntry[] entries, bool separated)
        {
            var order = entries.Select(entry => entry.Tag).ToArray();
            var byTag = entries.ToDictionary(entry => entry.Tag, StringComparer.Ordinal);
            var rows = ResolveSidebarOrder(order, preferences.SidebarItemOrder);
            return VStack(5, Subtitle(heading).TextWrapping().Margin(0, separated ? 12 : 0, 0, 0),
                VStack(5, rows.Select(tag =>
                {
                    var entry = byTag[tag];
                    var label = entry.Label;
                    var grip = ActionGlyph(t.Format("Settings.ReorderSidebarItem", label), AppIcons.Reorder)
                        .ToolTip(t.Get("Settings.DragToReorderHint"))
                        .VAlign(VerticalAlignment.Center)
                        .Set(button => sidebarDrag.BindGrip(button, groupKey, tag, step =>
                        {
                            var moved = false;
                            save(current =>
                            {
                                var next = MoveSidebarItem(current, order, tag, step);
                                moved = !ReferenceEquals(next, current);
                                return next;
                            });
                            return moved;
                        }));
                    var toggle = Switch(t.Format("Settings.ShowSidebarItem", label), ShowSidebarItem(preferences, tag), enabled =>
                        save(current =>
                        {
                            if (ShowSidebarItem(current, tag) == enabled) return current;
                            return current with
                            {
                                HiddenSidebarItems = enabled ? current.HiddenSidebarItems.Where(key => key != tag).ToArray()
                                    : [.. current.HiddenSidebarItems, tag],
                            };
                        }));
                    var content = Grid(columns: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        grip.Grid(row: 0, column: 0),
                        Glyph(entry.Glyph, 18).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                        BodyStrong(label).TextWrapping().TextTrimming(TextTrimming.None).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2),
                        toggle.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3)) with { ColumnSpacing = 10 };
                    return Border(content).Padding(12).CornerRadius(Radius)
                        .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"))
                        .MinHeight(56).WithKey(tag)
                        .Set(border => sidebarDrag.BindRow(border, groupKey, tag, targetTag =>
                            save(current => MoveSidebarItemTo(current, order, tag, targetTag))));
                }).ToArray()));
        }

        return ExpandableSettings(AppIcons.SidebarMenu, t.Get("Settings.CustomizeSidebar"), t.Get("Settings.SidebarCustomizationHint"),
            Group("vault", t.Get("Settings.VaultCategories"), VaultSidebarEntries(t), separated: false),
            Group("types", t.Get("Vault.ItemTypes"), VaultTypes.Select(type =>
                new SidebarEntry(TypePrefix + type, ItemType(t, type), ItemGlyph(type))).ToArray(), separated: true),
            Group("tools", t.Get("Settings.Tools"), ToolSidebarEntries(t), separated: true),
            Button(t.Get("Settings.ResetSidebarDefaults"), () => save(current => current with
            {
                HiddenSidebarItems = [], SidebarItemOrder = [], CollapsedSidebarGroups = new Preferences().CollapsedSidebarGroups,
            })).AutomationName(t.Get("Settings.ResetSidebarDefaults"))
                .CornerRadius(Radius).HAlign(HorizontalAlignment.Left));
    }

    private static Preferences MoveSidebarItem(Preferences current, string[] defaults, string tag, int step)
    {
        var order = ResolveSidebarOrder(defaults, current.SidebarItemOrder);
        var index = Array.IndexOf(order, tag);
        var target = index + step;
        if (index < 0 || target < 0 || target >= order.Length) return current;
        return MoveSidebarItemTo(current, defaults, tag, order[target]);
    }

    private static Preferences MoveSidebarItemTo(Preferences current, string[] defaults, string sourceTag, string targetTag)
    {
        if (sourceTag == targetTag) return current;
        var order = ResolveSidebarOrder(defaults, current.SidebarItemOrder).ToList();
        var from = order.IndexOf(sourceTag);
        var to = order.IndexOf(targetTag);
        if (from < 0 || to < 0 || from == to) return current;
        order.RemoveAt(from);
        order.Insert(to, sourceTag);
        return current with
        {
            SidebarItemOrder = [.. current.SidebarItemOrder.Where(key => !defaults.Contains(key, StringComparer.Ordinal)), .. order],
        };
    }
    private static ExpanderElement RememberExpansion(ExpanderElement expander, HashSet<string> sections, string name) =>
        (expander with { IsExpanded = sections.Contains(name) }).IsExpandedChanged(expanded =>
        {
            if (expanded) sections.Add(name);
            else sections.Remove(name);
        });

    private static Element Section(string title, params Element?[] rows) =>
        VStack(8, BodyStrong(title).TextWrapping().TextTrimming(TextTrimming.None), VStack(5, rows));

    private static TextBlockElement SettingsDescription(string text) =>
        Description(text).TextTrimming(TextTrimming.None);

    private static ExpanderElement ExpandableSettings(string glyph, string title, string description, params Element[] rows) =>
        Expander(title, VStack(5, rows))
            .HeaderContent(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                Glyph(glyph, 20).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                VStack(3, BodyStrong(title).TextWrapping().TextTrimming(TextTrimming.None), SettingsDescription(description))
                    .Grid(row: 0, column: 1)).Margin(0, 8) with { ColumnSpacing = 12 })
            .CornerRadius(Radius).MinHeight(SettingsRowHeight).HAlign(HorizontalAlignment.Stretch)
            .WholeCardHover()
            .Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch);

    private static Element Row(string glyph, string title, string? help, Element action) =>
        Row(Glyph(glyph, 20), title, help, action);

    private static Element Row(Element leading, string title, string? help, Element action) =>
        Surface(SettingsRowContent(leading, title, help, action, stackBelow: action is ToggleSwitchElement ? 260 : 440), 16)
            .MinHeight(SettingsRowHeight);

    private static ButtonElement SettingsLinkRow(string glyph, string title, string? help, string automationName, Action open,
        Element? badge = null)
    {
        var chevron = Glyph(AppIcons.ChevronRight, 12).AccessibilityHidden().VAlign(VerticalAlignment.Center);
        return Button(SettingsRowContent(Glyph(glyph, 20), title, help, badge is null ? chevron : HStack(8, badge, chevron)), open)
            .AutomationName(automationName).SubtleButton().CornerRadius(Radius)
            .MinHeight(SettingsRowHeight).Padding(16).HAlign(HorizontalAlignment.Stretch)
            .HorizontalContentAlignment(HorizontalAlignment.Stretch)
            .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
            .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));
    }

    private static Element SettingsRowContent(Element leading, string title, string? help, Element action, double stackBelow = 0) =>
        TrailingActionRow(leading, VStack(3, BodyStrong(title).TextWrapping().TextTrimming(TextTrimming.None), help is null ? null : SettingsDescription(help)),
            action, stackBelow).VAlign(VerticalAlignment.Center);

    private static Element Link(string label, string address) =>
        HyperlinkButton(new Command { Label = label }).NavigateUri(new Uri(address))
            .AutomationName(label).HAlign(HorizontalAlignment.Left);

    private static ComboBoxElement Choice(string title, string[] labels, int index, Action<int> change) =>
        ComboBox(labels, index, next => { if (next >= 0 && next < labels.Length) change(next); })
            .Width(180).CornerRadius(Radius).AutomationName(title);

    private static ToggleSwitchElement Switch(string label, bool isOn, Action<bool> change) =>
        // The WinUI template reserves 12 pixels after the track for the status label.
        ToggleSwitch(isOn, change, onContent: "", offContent: "").AutomationName(label).MinWidth(0).Margin(0, 0, -12, 0);

    private static string[] UriMatchLabels(UiText t) =>
    [
        t.Get("Editor.BaseDomain"),
        t.Get("Editor.Host"),
        t.Get("Editor.StartsWith"),
        t.Get("Editor.Exact"),
        t.Get("Editor.RegularExpression"),
        t.Get("Send.Never"),
    ];

    private static Element ShortcutControl(UiText t, LockShortcut? shortcut, string label, Action edit, bool enabled)
    {
        Element keycaps = shortcut is null
            ? Caption(t.Get("Shortcuts.NotSet")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center).Margin(0, 0, 4, 0)
            : HStack(4, shortcut.KeyParts.Select(part => KeycapBadge(part, accent: true).WithKey(part)).ToArray())
                .VAlign(VerticalAlignment.Center);
        return Button(
            HStack(8,
                keycaps,
                Glyph(AppIcons.Edit, 13).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)),
            edit)
            .SubtleButton().CornerRadius(Radius).Padding(6, 4)
            .AutomationName(shortcut is null ? $"{label}: {t.Get("Shortcuts.NotSet")}" : $"{label}: {shortcut.Label}")
            .IsEnabled(enabled);
    }

    private static string ClipboardDelay(UiText t, int seconds) => seconds switch
    {
        0 => t.Get("Send.Never"),
        < 60 => t.Format("Settings.ClipboardSeconds", seconds),
        60 => t.Get("Settings.ClipboardOneMinute"),
        _ => t.Format("Settings.TimeoutMinutes", seconds / 60),
    };

    private static string TimeoutLabel(UiText t, int minutes) => minutes switch
    {
        SessionTimeoutSettings.WhenSystemIdle => t.Get("Settings.OnSystemIdle"),
        SessionTimeoutSettings.WhenSystemSleeps => t.Get("Settings.OnSystemSleep"),
        SessionTimeoutSettings.WhenSystemLocks => t.Get("Settings.OnSystemLock"),
        SessionTimeoutSettings.WhenAppRestarts => t.Get("Settings.OnAppRestart"),
        SessionTimeoutSettings.CustomTimeout => t.Get("Send.Custom"),
        0 => t.Get("Send.Never"),
        1 => t.Get("Settings.ClipboardOneMinute"),
        60 => t.Get("Common.OneHour"),
        240 => t.Get("Settings.FourHours"),
        _ => t.Format("Settings.TimeoutMinutes", minutes),
    };

    private static string TimeoutHelp(UiText t, int minutes) => minutes switch
    {
        SessionTimeoutSettings.WhenSystemIdle => t.Get("Settings.IdleTimeoutHint"),
        SessionTimeoutSettings.WhenAppRestarts => t.Get("Settings.EndsTheSessionWhenArcwardenFullyExits"),
        SessionTimeoutSettings.WhenSystemSleeps => t.Get("Settings.SleepTimeoutHint"),
        SessionTimeoutSettings.WhenSystemLocks => t.Get("Settings.LockTimeoutHint"),
        0 => t.Get("Settings.NeverTimeoutHint"),
        _ => t.Get("Settings.CountsInactivityInArcwarden"),
    };
}
