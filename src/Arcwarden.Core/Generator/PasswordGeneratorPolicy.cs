using System.Text.Json;

namespace Arcwarden.Core;

internal readonly record struct PasswordGeneratorPolicy(int? RequiredMode, int MinimumLength, int MinimumDigits,
    int MinimumSymbols, int MinimumWords, bool RequiresUppercase, bool RequiresLowercase,
    bool RequiresCapitalization, bool RequiresPhraseNumber)
{
    internal const int Type = 2;

    internal int ModeFor(int preferred) => preferred == 2 ? preferred : RequiredMode ?? preferred;

    internal bool SupportsMode(int mode) => mode switch
    {
        0 => MinimumLength <= GeneratorOptions.MaximumPasswordLength
            && (long)MinimumDigits + MinimumSymbols + (RequiresUppercase ? 1 : 0) + (RequiresLowercase ? 1 : 0)
                <= GeneratorOptions.MaximumPasswordLength,
        1 => MinimumWords <= GeneratorOptions.MaximumWordCount,
        _ => true,
    };

    internal bool AffectsMode(int mode) => mode < 2 && (RequiredMode is not null || mode switch
    {
        0 => MinimumLength > GeneratorOptions.MinimumPasswordLength || MinimumDigits > 0 || MinimumSymbols > 0
            || RequiresUppercase || RequiresLowercase,
        1 => MinimumWords > GeneratorOptions.MinimumWordCount || RequiresCapitalization || RequiresPhraseNumber,
        _ => false,
    });

    internal GeneratorOptions Apply(GeneratorOptions preferred)
    {
        var upper = RequiresUppercase || preferred.Uppercase;
        var lower = RequiresLowercase || preferred.Lowercase;
        var digits = MinimumDigits > 0 || preferred.Digits;
        var symbols = MinimumSymbols > 0 || preferred.Symbols;
        if (!upper && !lower && !digits && !symbols) upper = lower = true;
        var effective = preferred with
        {
            Uppercase = upper,
            Lowercase = lower,
            Digits = digits,
            Symbols = symbols,
            MinimumDigits = Math.Max(MinimumDigits, preferred.Digits ? preferred.MinimumDigits : 0),
            MinimumSymbols = Math.Max(MinimumSymbols, preferred.Symbols ? preferred.MinimumSymbols : 0),
            WordCount = Math.Max(preferred.WordCount, MinimumWords),
            CapitalizeWords = preferred.CapitalizeWords || RequiresCapitalization,
            IncludePhraseNumber = preferred.IncludePhraseNumber || RequiresPhraseNumber,
        };
        if (SupportsMode(0))
        {
            var overflow = RequiredLength(effective) - GeneratorOptions.MaximumPasswordLength;
            if (overflow > 0)
            {
                var trimSymbols = Math.Min(overflow, Math.Max(0, effective.MinimumSymbols - MinimumSymbols));
                effective = effective with { MinimumSymbols = effective.MinimumSymbols - trimSymbols };
                overflow -= trimSymbols;
            }
            if (overflow > 0)
            {
                var trimDigits = Math.Min(overflow, Math.Max(0, effective.MinimumDigits - MinimumDigits));
                effective = effective with { MinimumDigits = effective.MinimumDigits - trimDigits };
                overflow -= trimDigits;
            }
            if (overflow > 0 && effective.Lowercase && !RequiresLowercase)
            {
                effective = effective with { Lowercase = false };
                overflow--;
            }
            if (overflow > 0 && effective.Uppercase && !RequiresUppercase)
            {
                effective = effective with { Uppercase = false };
            }
        }
        var length = Math.Max(preferred.PasswordLength, RequiredLength(effective));
        if (SupportsMode(0) && length > GeneratorOptions.MaximumPasswordLength)
            length = GeneratorOptions.MaximumPasswordLength;
        return effective with { PasswordLength = length };
    }

    internal int RequiredLength(GeneratorOptions effective)
    {
        var requiredCharacters = (long)effective.MinimumDigits + effective.MinimumSymbols
            + (effective.Uppercase ? 1 : 0) + (effective.Lowercase ? 1 : 0);
        return (int)Math.Min(int.MaxValue, Math.Max(Math.Max(GeneratorOptions.MinimumPasswordLength, MinimumLength), requiredCharacters));
    }

    internal PasswordGeneratorPolicy Merge(JsonElement data)
    {
        bool Required(string name) => data.Field(name).ValueKind == JsonValueKind.True;

        // Current sync fields take the same meaning as the older policy options.
        var mode = data.Text("overridePasswordType") switch { "password" => 0, "passphrase" => 1, _ => (int?)null };
        var minDigits = Math.Max(data.Number("minNumbers"), data.Number("numberCount"));
        var minSymbols = Math.Max(data.Number("minSpecial"), data.Number("specialCount"));

        return new(RequiredMode == 0 || mode == 0 ? 0 : RequiredMode ?? mode,
            Math.Max(MinimumLength, data.Number("minLength")),
            Math.Max(MinimumDigits, Math.Max(minDigits, Required("useNumbers") ? 1 : 0)),
            Math.Max(MinimumSymbols, Math.Max(minSymbols, Required("useSpecial") ? 1 : 0)),
            Math.Max(MinimumWords, data.Number("minNumberWords")),
            RequiresUppercase || Required("useUpper") || Required("useUppercase"),
            RequiresLowercase || Required("useLower") || Required("useLowercase"),
            RequiresCapitalization || Required("capitalize"),
            RequiresPhraseNumber || Required("includeNumber"));
    }
}

public sealed partial class VaultSession
{
    private PasswordGeneratorPolicy _generatorPolicy;

    internal PasswordGeneratorPolicy GeneratorPolicy { get { lock (_state) return _generatorPolicy; } }

    // Called while the session's synchronized snapshot is stable.
    private void RefreshGeneratorPolicy()
    {
        _generatorPolicy = default;
        foreach (var policy in _snapshot.Body.Array("policies"))
            if (policy.Number("type") == PasswordGeneratorPolicy.Type && PolicyApplies(policy, exemptOwners: false, exemptAdmins: false))
                _generatorPolicy = _generatorPolicy.Merge(policy.Object("data"));
    }
}
