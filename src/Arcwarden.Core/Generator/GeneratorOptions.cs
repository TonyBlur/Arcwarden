using System.Text.Json;
using System.Text.Json.Serialization;

namespace Arcwarden.Core;

internal sealed record GeneratorOptions
{
    internal static readonly GeneratorOptions Default = new();
    internal const int MinimumPasswordLength = 5;
    internal const int MaximumPasswordLength = 128;
    internal const int MinimumWordCount = 3;
    internal const int MaximumWordCount = 20;

    public int Version { get; init; } = 1;
    public int StandaloneTab { get; init; }
    public int PasswordTab { get; init; }
    public int PasswordLength { get; init; } = 20;
    public bool Uppercase { get; init; } = true;
    public bool Lowercase { get; init; } = true;
    public bool Digits { get; init; } = true;
    public bool Symbols { get; init; } = true;
    public int MinimumDigits { get; init; } = 1;
    public int MinimumSymbols { get; init; } = 1;
    public bool AvoidSimilar { get; init; } = true;
    public int WordCount { get; init; } = 6;
    public string Separator { get; init; } = "-";
    public bool CapitalizeWords { get; init; }
    public bool IncludePhraseNumber { get; init; }
    public int UsernameType { get; init; }
    public bool CapitalizeUsername { get; init; }
    public bool IncludeUsernameNumber { get; init; }
    public string? PlusEmail { get; init; }
    public string? CatchAllDomain { get; init; }
    public bool PlusWebsite { get; init; }
    public bool CatchAllWebsite { get; init; }
    public AliasProvider AliasProvider { get; init; }

    internal GeneratorOptions Normalize()
    {
        if (Version != 1) throw new JsonException("Unsupported generator settings version.");
        var length = Math.Clamp(PasswordLength, MinimumPasswordLength, MaximumPasswordLength);
        return this with
        {
            StandaloneTab = StandaloneTab is >= 0 and <= 2 ? StandaloneTab : 0,
            PasswordTab = PasswordTab is 0 or 1 ? PasswordTab : 0,
            PasswordLength = length,
            MinimumDigits = Math.Clamp(MinimumDigits, 0, length),
            MinimumSymbols = Math.Clamp(MinimumSymbols, 0, length),
            WordCount = Math.Clamp(WordCount, MinimumWordCount, MaximumWordCount),
            Separator = ValidText(Separator, 4) ?? "-",
            UsernameType = UsernameType is >= 0 and <= 3 ? UsernameType : 0,
            PlusEmail = ValidText(PlusEmail, 254),
            CatchAllDomain = ValidText(CatchAllDomain, 254),
            AliasProvider = Enum.IsDefined(AliasProvider) ? AliasProvider : AliasProvider.SimpleLogin,
        };
    }

    private static string? ValidText(string? value, int maxLength) =>
        value is not null && value.Length <= maxLength && !value.Any(char.IsControl) ? value : null;
}

[JsonSerializable(typeof(GeneratorOptions))]
internal sealed partial class GeneratorOptionsJsonContext : JsonSerializerContext { }
