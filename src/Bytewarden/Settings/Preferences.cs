using System.Text.Json;
using System.Text.Json.Serialization;
using Bytewarden.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace Bytewarden;

internal enum Appearance { System, Light, Dark }
internal enum Material { Mica, Acrylic, Solid }
internal enum TimeoutAction { Lock, SignOut }

internal sealed record Preferences
{
    internal const int WhenSystemIdle = -1;
    internal const int WhenSystemSleeps = -2;
    internal const int WhenSystemLocks = -3;
    internal const int WhenAppRestarts = -4;
    internal const int CustomTimeout = -5;
    internal static readonly int[] TimeoutOptions = [1, 5, 15, 30, 60, 240,
        WhenSystemIdle, WhenSystemSleeps, WhenSystemLocks, WhenAppRestarts, 0, CustomTimeout];
    internal static readonly int[] ClipboardClearOptions = [0, 10, 20, 30, 60, 120, AccountProfile.DefaultClipboardClearSeconds];
    internal const int DefaultZoom = 100;
    internal const int ZoomStep = 10;
    internal static readonly int[] ZoomOptions = [80, 90, DefaultZoom, 110, 120, 130, 140];
    private const int DefaultTimeout = 15;
    private static readonly string DirectoryPath = AppStorage.DirectoryPath;
    internal static string StorageDirectory => DirectoryPath;
    private static readonly string FilePath = Path.Combine(DirectoryPath, "preferences.json");

    public Appearance Appearance { get; init; }
    public Material Material { get; init; }
    [JsonConverter(typeof(LanguagePreferenceConverter))]
    public string Language { get; init; } = AppLanguages.System;
    public bool CloseToTray { get; init; } = true;
    public bool HideTrayIcon { get; init; }
    public bool PaneOpen { get; init; } = true;
    public string[] HiddenSidebarItems { get; init; } = [];
    public string[] CollapsedSidebarGroups { get; init; } = ["sidebar:types", "sidebar:vaults", "vault:folders"];
    public double? VaultPaneWidth { get; init; }
    public int ZoomPercent { get; init; } = DefaultZoom;
    public bool AutomaticSync { get; init; } = true;
    public bool AllowScreenCapture { get; init; }
    public int SessionTimeoutMinutes { get; init; } = DefaultTimeout;
    public int CustomTimeoutMinutes { get; init; } = DefaultTimeout;
    public TimeoutAction SessionTimeoutAction { get; init; }
    public LockShortcut? QuickLockShortcut { get; init; }
    public string? RememberedEmail { get; init; }
    public Guid DeviceId { get; init; } = Guid.NewGuid();
    public AccountProfile[] Accounts { get; init; } = [];
    public Guid? ActiveAccountId { get; init; }

    [JsonIgnore]
    public ElementTheme Theme => Appearance switch
    {
        Appearance.Light => ElementTheme.Light,
        Appearance.Dark => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    public SystemBackdrop? CreateBackdrop() => Material switch
    {
        Material.Mica => new MicaBackdrop(),
        Material.Acrylic => new DesktopAcrylicBackdrop(),
        _ => null,
    };

    public static Preferences Load()
    {
        try
        {
            if (File.Exists(FilePath) && JsonSerializer.Deserialize<Preferences>(File.ReadAllText(FilePath)) is { } saved)
            {
                var accounts = (saved.Accounts ?? []).Where(account => account is not null && account.IsValid())
                    .DistinctBy(account => account.Id)
                    .Select(account => ClipboardClearOptions.Contains(account.ClipboardClearSeconds) ? account
                        : account with { ClipboardClearSeconds = AccountProfile.DefaultClipboardClearSeconds }).ToArray();
                return saved with
                {
                    Appearance = Enum.IsDefined(saved.Appearance) ? saved.Appearance : Appearance.System,
                    Material = Enum.IsDefined(saved.Material) ? saved.Material : Material.Mica,
                    Language = AppLanguages.Normalize(saved.Language),
                    HiddenSidebarItems = NormalizeSidebarKeys(saved.HiddenSidebarItems),
                    CollapsedSidebarGroups = NormalizeSidebarKeys(saved.CollapsedSidebarGroups),
                    VaultPaneWidth = saved.VaultPaneWidth is > 0 and <= 8192 ? saved.VaultPaneWidth : null,
                    ZoomPercent = ZoomOptions.Contains(saved.ZoomPercent) ? saved.ZoomPercent : DefaultZoom,
                    SessionTimeoutMinutes = TimeoutOptions.Contains(saved.SessionTimeoutMinutes) ? saved.SessionTimeoutMinutes : DefaultTimeout,
                    CustomTimeoutMinutes = Math.Clamp(saved.CustomTimeoutMinutes, 1, 1440),
                    SessionTimeoutAction = Enum.IsDefined(saved.SessionTimeoutAction) ? saved.SessionTimeoutAction : TimeoutAction.Lock,
                    QuickLockShortcut = saved.QuickLockShortcut?.IsValid() == true ? saved.QuickLockShortcut : null,
                    DeviceId = saved.DeviceId == Guid.Empty ? Guid.NewGuid() : saved.DeviceId,
                    Accounts = accounts,
                    ActiveAccountId = accounts.Any(account => account.Id == saved.ActiveAccountId) ? saved.ActiveAccountId : null,
                };
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException) { }

        try
        {
            // Carry forward the theme from the earlier prototype.
            var legacy = File.ReadAllText(Path.Combine(DirectoryPath, "appearance.txt")).Trim();
            if (Enum.TryParse<Appearance>(legacy, out var appearance) && Enum.IsDefined(appearance))
                return new Preferences { Appearance = appearance };
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        return new Preferences();
    }

    public bool TrySave()
    {
        var temporary = $"{FilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            Directory.CreateDirectory(DirectoryPath);
            File.WriteAllText(temporary, JsonSerializer.Serialize(this));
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
