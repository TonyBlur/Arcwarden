using System.Collections.Frozen;
using System.Globalization;
using System.Reflection;
using System.Xml.Linq;

namespace Bytewarden;

internal static class AppLanguages
{
    internal const string Default = "en-US";
    internal const string System = "system";
    private const string Prefix = "Bytewarden.Strings/";
    private const string Suffix = "/App.resw";
    private static readonly Assembly Assembly = typeof(AppLanguages).Assembly;
    private static readonly Lazy<FrozenDictionary<string, CultureInfo>> Installed = new(() =>
        Assembly.GetManifestResourceNames()
            .Where(name => name.StartsWith(Prefix, StringComparison.Ordinal) && name.EndsWith(Suffix, StringComparison.Ordinal))
            .Select(name => ParseCulture(name[Prefix.Length..^Suffix.Length]))
            .OfType<CultureInfo>()
            .ToFrozenDictionary(culture => culture.Name, StringComparer.OrdinalIgnoreCase));
    private static readonly Lazy<FrozenDictionary<string, Lazy<FrozenDictionary<string, string>>>> Catalogs = new(() =>
        Installed.Value.Keys.ToFrozenDictionary(tag => tag,
            tag => new Lazy<FrozenDictionary<string, string>>(() => ReadCatalog(tag)), StringComparer.OrdinalIgnoreCase));

    private static readonly Lazy<CultureInfo[]> SortedChoices = new(() => Installed.Value.Values
        .OrderBy(DisplayName, StringComparer.Ordinal).ToArray());

    internal static IReadOnlyList<CultureInfo> Choices => SortedChoices.Value;

    internal static string DisplayName(CultureInfo culture) => culture.Name switch
    {
        Default => "English",
        "zh-CN" => "中文 (简体)",
        _ => culture.NativeName,
    };

    internal static CultureInfo Resolve(string? selection, CultureInfo systemCulture)
    {
        var requested = Normalize(selection);
        if (requested != System) return Installed.Value[requested];
        for (var candidate = systemCulture; !string.IsNullOrEmpty(candidate.Name); candidate = candidate.Parent)
            if (Installed.Value.TryGetValue(candidate.Name, out var match)) return match;

        // Prefer the closest script or language when Windows uses an unshipped region.
        // Keep the previous Simplified Chinese fallback for Chinese system locales.
        var language = systemCulture.TwoLetterISOLanguageName;
        return Installed.Value.Values.Where(culture => culture.TwoLetterISOLanguageName == language)
            .OrderByDescending(culture => culture.Parent.Name.Length > 0
                && systemCulture.Name.StartsWith(culture.Parent.Name + "-", StringComparison.OrdinalIgnoreCase))
            .ThenBy(culture => culture.Name, StringComparer.Ordinal).FirstOrDefault() ?? Installed.Value[Default];
    }

    internal static string Normalize(string? value) =>
        value is not null && Installed.Value.TryGetValue(value, out var culture) ? culture.Name : System;

    private static CultureInfo? ParseCulture(string tag)
    {
        try
        {
            var culture = CultureInfo.GetCultureInfo(tag);
            return culture.Name == tag && tag.Length > 0 ? culture : null;
        }
        catch (CultureNotFoundException) { return null; }
    }

    internal static string Lookup(CultureInfo culture, string key, string fallback)
    {
        for (var candidate = culture; !string.IsNullOrEmpty(candidate.Name); candidate = candidate.Parent)
            if (Catalogs.Value.TryGetValue(candidate.Name, out var local) && local.Value.TryGetValue(key, out var translated))
                return translated;

        return Catalogs.Value[Default].Value.GetValueOrDefault(key, fallback);
    }

    private static FrozenDictionary<string, string> ReadCatalog(string tag)
    {
        using var stream = Assembly.GetManifestResourceStream(Prefix + tag + Suffix)
            ?? throw new InvalidOperationException("The language resource is missing.");
        return XDocument.Load(stream, LoadOptions.PreserveWhitespace).Root!.Elements("data")
            .Where(entry => !string.IsNullOrWhiteSpace(entry.Element("value")?.Value))
            .ToFrozenDictionary(entry => (string)entry.Attribute("name")!, entry => entry.Element("value")!.Value, StringComparer.Ordinal);
    }

}

internal readonly record struct UiText
{
    internal UiText(string selection) : this(selection, CultureInfo.CurrentUICulture) { }

    internal UiText(string selection, CultureInfo systemCulture) => Culture = AppLanguages.Resolve(selection, systemCulture);

    internal CultureInfo Culture { get; }
    internal string Get(string key) => GetOrDefault(key, key);
    internal string GetOrDefault(string key, string fallback) => AppLanguages.Lookup(Culture, key, fallback);
    internal string Format(string key, params object?[] args) => string.Format(Culture, Get(key), args);

    // English item-kind titles are sentence-cased in action labels.
    internal string InSentence(string value) => Culture.TwoLetterISOLanguageName == "en" ? value.ToLower(Culture) : value;
}
