using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record VaultSearchFields(string? Subtitle, string? Notes, string[] Hosts);
internal sealed record VaultSearchResult(IReadOnlyList<VaultItem> Scope, string Term, int Revision, VaultItem[] Items);

internal sealed class VaultBasicSearch
{
    private static readonly CompareInfo Compare = CultureInfo.InvariantCulture.CompareInfo;
    private const CompareOptions Options = CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace;
    private readonly string[] _terms;

    public VaultBasicSearch(string text) => _terms = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    public bool Matches(VaultItem item, VaultSearchFields? extra = null)
    {
        foreach (var term in _terms)
        {
            if (Contains(item.Name, term) || Contains(item.UserName, term)
                || (term.Length >= 8 && HasIdPrefix(item.Id, term))) continue;
            if (extra is null || !(Contains(extra.Subtitle, term) || Contains(extra.Notes, term)
                || extra.Hosts.Any(host => Contains(host, term)))) return false;
        }
        return true;
    }

    private static bool Contains(string? text, string term) => text is not null
        && (Compare.IndexOf(text, term, Options) >= 0 || ChinesePinyin.ContainsInitials(text, term));

    private static bool HasIdPrefix(Guid id, string term)
    {
        Span<char> value = stackalloc char[36];
        return id.TryFormat(value, out var written, "D")
            && value[..written].StartsWith(term, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed partial class VaultSession
{
    internal Task<VaultItem[]?> SearchItemsAsync(VaultItems view, IReadOnlyList<VaultItem> items, string text,
        CancellationToken cancellation, VaultSearchResult? previousResult = null)
    {
        text = text.Trim();
        if (!IsAdvancedSearch(text))
        {
            var previous = previousResult?.Term == text ? previousResult : null;
            return Task.Run(() => SearchItems(view, items, new VaultBasicSearch(text), previous, cancellation), cancellation);
        }

        var generation = Volatile.Read(ref _advancedSearchGeneration);
        return Task.Run(() => SearchAdvancedItemsAsync(view, items, text[1..].Trim(), generation, cancellation), cancellation);
    }

    internal bool IsCurrentSearchView(VaultItems view)
    {
        lock (_state) return IsSearchViewCurrent(view);
    }

    private bool IsSearchViewCurrent(VaultItems view) =>
        _key is not null && _displayedItems is { } displayed && displayed.Revision == _revision
        && displayed.Items.TryGetTarget(out var current) && ReferenceEquals(view, current);

    private VaultItem[]? SearchItems(VaultItems view, IReadOnlyList<VaultItem> items, VaultBasicSearch query,
        VaultSearchResult? previous, CancellationToken cancellation)
    {
        if (!IsCurrentSearchView(view)) return null;
        var previousMatches = previous is null ? null : ReadPreviousMatches(previous, cancellation);
        var matches = new List<VaultItem>();
        for (var index = 0; index < items.Count;)
            if (!ReadSearchBatch(view, items, ref index, matches, Match, cancellation)) return null;

        cancellation.ThrowIfCancellationRequested();
        return IsCurrentSearchView(view) ? matches.ToArray() : null;

        VaultItem? Match(VaultItem item, JsonElement cipher, Func<byte[]?> openKey)
        {
            if (previousMatches?.TryGetValue(item, out var matched) == true) return matched ? item : null;
            if (query.Matches(item)) return item;
            var type = cipher.Number("type");
            return CanSearchItemContent(cipher, type) && openKey() is { } key
                && MatchesSearchFields(query, item, cipher, type, key) ? item : null;
        }
    }

    private static Dictionary<VaultItem, bool> ReadPreviousMatches(VaultSearchResult previous, CancellationToken cancellation)
    {
        // Only reuse the exact display row. A cipher or access change creates a new row,
        // even if its decrypted name and other visible fields are unchanged.
        var matches = new Dictionary<VaultItem, bool>(previous.Scope.Count, ReferenceEqualityComparer.Instance);
        foreach (var item in previous.Scope)
        {
            cancellation.ThrowIfCancellationRequested();
            matches.TryAdd(item, false);
        }
        foreach (var item in previous.Items)
        {
            cancellation.ThrowIfCancellationRequested();
            matches[item] = true;
        }
        return matches;
    }

    private bool ReadSearchBatch<T>(VaultItems view, IReadOnlyList<VaultItem> items, ref int index, List<T> results,
        Func<VaultItem, JsonElement, Func<byte[]?>, T?> read, CancellationToken cancellation) where T : class
    {
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!IsSearchViewCurrent(view)) return false;
            byte[]? key = null;
            Func<byte[]?> openKey = () => key ??= _key?.Open();
            try
            {
                // Release the session gate between small groups so locking and
                // interactive item access can proceed during large searches.
                var start = Stopwatch.GetTimestamp();
                var end = Math.Min(items.Count, index + 32);
                do
                {
                    cancellation.ThrowIfCancellationRequested();
                    var item = items[index++];
                    if (_cipherIndex.TryGetValue(item.Id, out var cipher) && read(item, cipher, openKey) is { } entry)
                        results.Add(entry);
                }
                while (index < end && Stopwatch.GetElapsedTime(start) < TimeSpan.FromMilliseconds(4));
                return true;
            }
            finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
        }
    }

    private bool CanSearchItemContent(JsonElement cipher, int type) =>
        IsSupportedItemType(type) && ItemReprompt(cipher) == 0 && HasReadPermission(cipher);

    private bool MatchesSearchFields(VaultBasicSearch query, VaultItem item, JsonElement cipher, int type, byte[] key)
    {
        try
        {
            using var content = OpenCipherContent(cipher, key, type);
            var requireUriChecksum = _accountSecurityVersion >= 2 && !content.IsBlob;
            var fields = ReadSearchFields(content, type, CanViewPasswords(cipher), requireUriChecksum, item.Website);
            return query.Matches(item, fields);
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
        {
            return false;
        }
    }

    private static VaultSearchFields ReadSearchFields(CipherContent content, int type, bool canViewSecrets,
        bool requireUriChecksum, string? legacyWebsite) =>
        new(SearchSubtitle(content, type, canViewSecrets), ReadSearchText(content, content.Properties.Text("notes")),
            type == 1 ? ReadSearchUris(content, requireUriChecksum, legacyWebsite)
                .Where(uri => !uri.IsRegex).SelectMany(uri => SearchHosts(ParseSearchUri(uri.Address))).ToArray() : []);

    private static string? SearchSubtitle(CipherContent content, int type, bool canViewSecrets)
    {
        var data = content.TypeData(type);
        return type switch
        {
            3 => CardSubtitle(),
            4 => Join(" ", Read(data.Text("firstName")), Read(data.Text("lastName"))),
            5 => Read(content.Text(data, "keyFingerprint")),
            6 => Read(data.Text("bankName")),
            7 => Join(", ", Join(" ", Read(data.Text("firstName")), Read(data.Text("lastName"))), Read(data.Text("issuingState"))),
            8 => Join(", ", Join(" ", Read(data.Text("givenName")), Read(data.Text("surname"))), Read(data.Text("issuingCountry"))),
            _ => null,
        };
        string? Read(string? value) => ReadSearchText(content, value);

        string? CardSubtitle()
        {
            var brand = Read(data.Text("brand"));
            var number = canViewSecrets ? Read(data.Text("number")) : null;
            if (number is not { Length: >= 4 }) return brand;
            var count = number.Length >= 5 && (number.StartsWith("34", StringComparison.Ordinal)
                || number.StartsWith("37", StringComparison.Ordinal)) ? 5 : 4;
            return Join(", ", brand, number[^count..]);
        }

    }

    private static string? ReadSearchText(CipherContent content, string? value, bool separatelyEncrypted = false)
    {
        try { return separatelyEncrypted ? content.ReadEncrypted(value) : content.Read(value); }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { return null; }
    }

    private static IEnumerable<(string Address, bool IsRegex)> ReadSearchUris(CipherContent content,
        bool requireChecksum, string? legacyWebsite)
    {
        var hasUriEntries = false;
        foreach (var entry in content.TypeData(1).Array("uris"))
        {
            hasUriEntries = true;
            string? address;
            try { address = content.ReadUri(entry, requireChecksum); }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { continue; }
            if (!string.IsNullOrWhiteSpace(address)) yield return (address, entry.Number("match") == 4);
        }

        if (!hasUriEntries && !requireChecksum && !string.IsNullOrWhiteSpace(legacyWebsite))
            yield return (legacyWebsite, false);
    }

    private static string Join(string separator, string? first, string? second) => string.IsNullOrEmpty(first)
        ? second ?? "" : string.IsNullOrEmpty(second) ? first : first + separator + second;

    private static Uri? ParseSearchUri(string address)
    {
        var candidate = address.Trim();
        if (candidate.Length == 0 || candidate[0] is '/' or '\\' ||
            candidate.StartsWith("file:", StringComparison.OrdinalIgnoreCase) ||
            candidate.StartsWith("about:", StringComparison.OrdinalIgnoreCase) ||
            candidate.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
            candidate.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) ||
            candidate.StartsWith("sms:", StringComparison.OrdinalIgnoreCase))
            return null;
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var absolute) && absolute.Host.Length != 0 && !absolute.IsFile)
            return absolute;

        // Bare hosts can have a port or path. Never reinterpret a malformed URL with a scheme.
        return !candidate.Contains("://", StringComparison.Ordinal)
            && Uri.TryCreate("https://" + candidate, UriKind.Absolute, out var host)
            && host.Host.Length != 0 && host.UserInfo.Length == 0 ? host : null;
    }

    private static IEnumerable<string> SearchHosts(Uri? uri)
    {
        if (uri is null) yield break;
        string ascii;
        try { ascii = uri.IdnHost; }
        catch (UriFormatException) { ascii = uri.Host; }
        if (string.IsNullOrEmpty(ascii)) yield break;
        yield return ascii;
        if (uri.HostNameType != UriHostNameType.Dns || !ascii.Contains("xn--", StringComparison.OrdinalIgnoreCase))
            yield break;

        string unicode;
        try { unicode = new IdnMapping().GetUnicode(ascii); }
        catch (ArgumentException) { yield break; }
        if (!unicode.Equals(ascii, StringComparison.OrdinalIgnoreCase)) yield return unicode;
    }
}
