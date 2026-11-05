using System.Text.Json;
using System.Text.Json.Serialization;
using Bytewarden.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;

namespace Bytewarden;

internal enum Appearance { System, Light, Dark }
internal enum Material { Mica, Acrylic, Solid }
internal enum Language { Chinese, English }

internal readonly record struct UiText(Language Language)
{
    public string Choose(string chinese, string english) => Language == Language.English ? english : chinese;
}

internal sealed record Preferences
{
    private static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bytewarden");
    private static readonly string FilePath = Path.Combine(DirectoryPath, "preferences.json");

    public Appearance Appearance { get; init; }
    public Material Material { get; init; }
    public Language Language { get; init; }
    public bool CloseToTray { get; init; } = true;
    public bool HideTrayIcon { get; init; }
    public bool PaneOpen { get; init; } = true;
    public AccountProfile[] Accounts { get; init; } = [];
    public Guid? ActiveAccountId { get; init; }

    [JsonIgnore]
    public bool RunsInTray => CloseToTray && !HideTrayIcon;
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
                    .DistinctBy(account => account.Id).ToArray();
                return saved with
                {
                    Appearance = Enum.IsDefined(saved.Appearance) ? saved.Appearance : Appearance.System,
                    Material = Enum.IsDefined(saved.Material) ? saved.Material : Material.Mica,
                    Language = Enum.IsDefined(saved.Language) ? saved.Language : Language.Chinese,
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
}
