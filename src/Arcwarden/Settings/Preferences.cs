using System.Text.Json;
using System.Text.Json.Serialization;
using Arcwarden.Core;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace Arcwarden;

internal enum Appearance { System, Light, Dark }
internal enum Material { Mica, Acrylic, Solid }
internal sealed record Preferences
{
    internal static readonly int[] ClipboardClearOptions = [0, 10, 20, 30, 60, 120, AccountProfile.DefaultClipboardClearSeconds];
    internal const int DefaultZoom = 100;
    internal const int ZoomStep = 10;
    internal static readonly int[] ZoomOptions = [80, 90, DefaultZoom, 110, 120, 130, 140];
    private const int DefaultTimeout = SessionTimeoutSettings.DefaultMinutes;
    private static readonly string DirectoryPath = AppStorage.DirectoryPath;
    internal static string StorageDirectory => DirectoryPath;
    private static readonly string FilePath = Path.Combine(DirectoryPath, AppStorage.PreferencesFileName);

    public Appearance Appearance { get; init; }
    public Material Material { get; init; }
    [JsonConverter(typeof(LanguagePreferenceConverter))]
    public string Language { get; init; } = AppLanguages.System;
    public bool CloseToTray { get; init; } = true;
    public bool HideTrayIcon { get; init; }
    public bool PaneOpen { get; init; } = true;
    public string[] HiddenSidebarItems { get; init; } = [];
    public string[] SidebarItemOrder { get; init; } = [];
    public Dictionary<string, Guid[]> PinnedSharedFolders { get; init; } = [];
    public string[] CollapsedSidebarGroups { get; init; } = ["sidebar:types", "sidebar:vaults", "vault:folders"];
    public double? VaultPaneWidth { get; init; }
    public VaultSortField VaultSortField { get; init; }
    public bool VaultSortDescending { get; init; }
    public int ZoomPercent { get; init; } = DefaultZoom;
    public bool AutomaticSync { get; init; } = true;
    public bool BrowserLockSync { get; init; }
    public bool SshAgentEnabled { get; init; }
    public SshAgentPrompt SshAgentPromptMode { get; init; }
    public bool AllowScreenCapture { get; init; }
    public bool ShowVaultQuickCopy { get; init; }
    public bool ShowVaultModifiedColumn { get; init; }
    public bool ShowVaultCreatedColumn { get; init; }
    public bool OpenItemsInNewWindow { get; init; }
    public int? PopoutWindowWidth { get; init; }
    public int? PopoutWindowHeight { get; init; }
    public int? CommandPaletteWindowWidth { get; init; }
    public int? CommandPaletteWindowHeight { get; init; }
    // Older profiles store one timeout for all accounts. Load copies it to each existing account.
    public int SessionTimeoutMinutes { get; init; } = DefaultTimeout;
    public int CustomTimeoutMinutes { get; init; } = DefaultTimeout;
    public TimeoutAction SessionTimeoutAction { get; init; }
    internal static readonly LockShortcut DefaultOpenWindowShortcut = new(Modifiers: 2 | 4, Key: 0x41);
    internal static readonly LockShortcut DefaultCommandPaletteShortcut = new(Modifiers: 2 | 4, Key: 0x20);
    internal static readonly LockShortcut DefaultQuickLockShortcut = new(Modifiers: 2 | 4, Key: 0x4C);
    internal static readonly LockShortcut DefaultExitAppShortcut = new(Modifiers: 1 | 2 | 4, Key: 0x51);

    public LockShortcut? OpenWindowShortcut { get; init; } = DefaultOpenWindowShortcut;
    public bool OpenWindowShortcutDisabled { get; init; }
    public LockShortcut? QuickLockShortcut { get; init; } = DefaultQuickLockShortcut;
    public bool QuickLockShortcutDisabled { get; init; }
    public LockShortcut? ExitAppShortcut { get; init; } = DefaultExitAppShortcut;
    public bool ExitAppShortcutDisabled { get; init; }
    public bool CommandPaletteEnabled { get; init; } = true;
    public LockShortcut? CommandPaletteShortcut { get; init; } = DefaultCommandPaletteShortcut;
    public bool CommandPaletteShortcutDisabled { get; init; }
    public bool CommandPaletteAlwaysOnTop { get; init; } = true;
    public bool CommandPaletteAutoClose { get; init; } = true;

    [JsonIgnore]
    internal LockShortcut? EffectiveOpenWindowShortcut =>
        OpenWindowShortcutDisabled ? null
        : OpenWindowShortcut?.IsValid() == true ? OpenWindowShortcut : DefaultOpenWindowShortcut;

    [JsonIgnore]
    internal LockShortcut? EffectiveQuickLockShortcut =>
        QuickLockShortcutDisabled ? null
        : QuickLockShortcut?.IsValid() == true ? QuickLockShortcut : DefaultQuickLockShortcut;

    [JsonIgnore]
    internal LockShortcut? EffectiveExitAppShortcut =>
        ExitAppShortcutDisabled ? null
        : ExitAppShortcut?.IsValid() == true ? ExitAppShortcut : DefaultExitAppShortcut;

    [JsonIgnore]
    internal LockShortcut? EffectiveCommandPaletteShortcut =>
        !CommandPaletteEnabled || CommandPaletteShortcutDisabled ? null
        : CommandPaletteShortcut?.IsValid() == true ? CommandPaletteShortcut : DefaultCommandPaletteShortcut;
    public string? RememberedEmail { get; init; }
    public Dictionary<string, RememberedTwoFactorToken> RememberedTwoFactor { get; init; } = [];
    public Guid DeviceId { get; init; } = Guid.NewGuid();
    public AccountProfile[] Accounts { get; init; } = [];

    public Guid? ActiveAccountId { get; init; }

    internal SessionTimeoutSettings TimeoutFor(AccountProfile? account) =>
        (account?.SessionTimeout ?? new(SessionTimeoutMinutes, CustomTimeoutMinutes, SessionTimeoutAction)).Normalize();

    internal Preferences WithRememberedTwoFactor(string key, RememberedTwoFactorToken? token)
    {
        if (RememberedTwoFactor.GetValueOrDefault(key) == token) return this;
        var updated = new Dictionary<string, RememberedTwoFactorToken>(RememberedTwoFactor);
        if (token is null) updated.Remove(key);
        else updated[key] = token;
        return this with { RememberedTwoFactor = updated };
    }

    [JsonIgnore]
    public ElementTheme Theme => Appearance switch
    {
        Appearance.Light => ElementTheme.Light,
        Appearance.Dark => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    internal BackdropKind WindowBackdrop => Material switch
    {
        Material.Mica => BackdropKind.Mica,
        Material.Acrylic => BackdropKind.DesktopAcrylic,
        _ => BackdropKind.None,
    };

    public SystemBackdrop? CreateBackdrop() => Material switch
    {
        Material.Mica => new MicaBackdrop(),
        Material.Acrylic => new DesktopAcrylicBackdrop(),
        _ => null,
    };

    public static Preferences Load() => Load(out _);

    public static Preferences Load(out bool loadedFromDisk)
    {
        loadedFromDisk = false;
        try
        {
            if (File.Exists(FilePath) && JsonSerializer.Deserialize(File.ReadAllText(FilePath), PreferencesJsonContext.Default.Preferences) is { } saved)
            {
                loadedFromDisk = true;
                var accounts = (saved.Accounts ?? []).Where(account => account is not null && account.IsValid())
                    .DistinctBy(account => account.Id)
                    .Select(account => account with
                    {
                        ClipboardClearSeconds = ClipboardClearOptions.Contains(account.ClipboardClearSeconds)
                            ? account.ClipboardClearSeconds : AccountProfile.DefaultClipboardClearSeconds,
                        DefaultUriMatch = account.DefaultUriMatch is >= 0 and <= 5 ? account.DefaultUriMatch : 0,
                        SessionTimeout = saved.TimeoutFor(account),
                    }).ToArray();
                var now = DateTimeOffset.UtcNow;
                return saved with
                {
                    RememberedTwoFactor = (saved.RememberedTwoFactor ?? [])
                        .Where(pair => pair.Value is { } token && token.ExpiresAt > now).ToDictionary(),
                    Appearance = Enum.IsDefined(saved.Appearance) ? saved.Appearance : Appearance.System,
                    Material = Enum.IsDefined(saved.Material) ? saved.Material : Material.Mica,
                    SshAgentPromptMode = Enum.IsDefined(saved.SshAgentPromptMode) ? saved.SshAgentPromptMode : SshAgentPrompt.Always,
                    Language = AppLanguages.Normalize(saved.Language),
                    HiddenSidebarItems = NormalizeSidebarKeys(saved.HiddenSidebarItems),
                    SidebarItemOrder = NormalizeSidebarKeys(saved.SidebarItemOrder),
                    PinnedSharedFolders = (saved.PinnedSharedFolders ?? [])
                        .Where(pair => pair.Key.Length == 64 && pair.Key.All(Uri.IsHexDigit) && pair.Value is { Length: > 0 })
                        .ToDictionary(pair => pair.Key, pair => pair.Value.Where(id => id != Guid.Empty).Distinct().ToArray()),
                    CollapsedSidebarGroups = NormalizeSidebarKeys(saved.CollapsedSidebarGroups),
                    VaultPaneWidth = saved.VaultPaneWidth is > 0 and <= 8192 ? saved.VaultPaneWidth : null,
                    PopoutWindowWidth = saved.PopoutWindowWidth is >= 420 and <= 3840 ? saved.PopoutWindowWidth : null,
                    PopoutWindowHeight = saved.PopoutWindowHeight is >= 480 and <= 2160 ? saved.PopoutWindowHeight : null,
                    CommandPaletteWindowWidth = saved.CommandPaletteWindowWidth is >= 440 and <= 3840 ? saved.CommandPaletteWindowWidth : null,
                    CommandPaletteWindowHeight = saved.CommandPaletteWindowHeight is >= 380 and <= 2160 ? saved.CommandPaletteWindowHeight : null,
                    VaultSortField = Enum.IsDefined(saved.VaultSortField) ? saved.VaultSortField : VaultSortField.Name,
                    VaultSortDescending = Enum.IsDefined(saved.VaultSortField) && saved.VaultSortDescending,
                    ZoomPercent = ZoomOptions.Contains(saved.ZoomPercent) ? saved.ZoomPercent : DefaultZoom,
                    SessionTimeoutMinutes = DefaultTimeout,
                    CustomTimeoutMinutes = DefaultTimeout,
                    SessionTimeoutAction = TimeoutAction.Lock,
                    OpenWindowShortcut = saved.OpenWindowShortcutDisabled ? null
                        : saved.OpenWindowShortcut?.IsValid() == true ? saved.OpenWindowShortcut : DefaultOpenWindowShortcut,
                    OpenWindowShortcutDisabled = saved.OpenWindowShortcutDisabled,
                    QuickLockShortcut = saved.QuickLockShortcutDisabled ? null
                        : saved.QuickLockShortcut?.IsValid() == true ? saved.QuickLockShortcut : DefaultQuickLockShortcut,
                    QuickLockShortcutDisabled = saved.QuickLockShortcutDisabled,
                    ExitAppShortcut = saved.ExitAppShortcutDisabled ? null
                        : saved.ExitAppShortcut?.IsValid() == true ? saved.ExitAppShortcut : DefaultExitAppShortcut,
                    ExitAppShortcutDisabled = saved.ExitAppShortcutDisabled,
                    CommandPaletteEnabled = saved.CommandPaletteEnabled,
                    CommandPaletteShortcut = saved.CommandPaletteShortcutDisabled ? null
                        : saved.CommandPaletteShortcut?.IsValid() == true ? saved.CommandPaletteShortcut : DefaultCommandPaletteShortcut,
                    CommandPaletteShortcutDisabled = saved.CommandPaletteShortcutDisabled,
                    CommandPaletteAlwaysOnTop = saved.CommandPaletteAlwaysOnTop,
                    CommandPaletteAutoClose = saved.CommandPaletteAutoClose,
                    DeviceId = saved.DeviceId == Guid.Empty ? Guid.NewGuid() : saved.DeviceId,
                    Accounts = accounts,

                    ActiveAccountId = accounts.Any(account => account.Id == saved.ActiveAccountId) ? saved.ActiveAccountId : null,
                };
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { }

        return new Preferences();
    }

    public bool TrySave()
    {
        var temporary = $"{FilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            Directory.CreateDirectory(DirectoryPath);
            File.WriteAllText(temporary, JsonSerializer.Serialize(this, PreferencesJsonContext.Default.Preferences));
            File.Move(temporary, FilePath, overwrite: true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            try { File.Delete(temporary); }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
            return false;
        }
    }

    private static string[] NormalizeSidebarKeys(string[]? keys) => (keys ?? [])
        .Where(key => !string.IsNullOrWhiteSpace(key) && key.Length <= 128)
        .Distinct(StringComparer.Ordinal).Take(64).ToArray();
}

[JsonSerializable(typeof(Preferences))]
internal sealed partial class PreferencesJsonContext : JsonSerializerContext;
