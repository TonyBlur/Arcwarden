using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Bytewarden.Core;

internal sealed record VaultSearchFields(string? Subtitle, string? Notes, string[] Hosts);

internal sealed class VaultBasicSearch
{
    private static readonly CompareInfo Compare = CultureInfo.InvariantCulture.CompareInfo;
    private const CompareOptions Options = CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace;
    private readonly string[] _terms;

    public VaultBasicSearch(string text) => _terms = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    public bool Matches(VaultItem item, IReadOnlyDictionary<Guid, VaultSearchFields> fields)
    {
        if (_terms.Length == 0) return true;
        var extra = fields.GetValueOrDefault(item.Id);
        return _terms.All(term => Contains(item.Name, term) || Contains(item.UserName, term)
            || (term.Length >= 8 && HasIdPrefix(item.Id, term))
            || (extra is not null && (Contains(extra.Subtitle, term) || Contains(extra.Notes, term)
                || extra.Hosts.Any(host => Contains(host, term)))));
    }

    private static bool Contains(string? text, string term) => text is not null && Compare.IndexOf(text, term, Options) >= 0;

    private static bool HasIdPrefix(Guid id, string term)
    {
        Span<char> value = stackalloc char[36];
        return id.TryFormat(value, out var written, "D")
            && value[..written].StartsWith(term, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed partial class VaultSession
{
    private static VaultSearchFields ReadSearchFields(CipherContent content, int type, bool canViewSecrets, bool requireUriChecksum, string? legacyWebsite)
    {
        var data = content.TypeData(type);
        var subtitle = type switch
        {
            3 => CardSubtitle(),
            4 => Join(" ", Read(data.Text("firstName")), Read(data.Text("lastName"))),
            5 => Read(content.Text(data, "keyFingerprint")),
            6 => Read(data.Text("bankName")),
            7 => Join(", ", Join(" ", Read(data.Text("firstName")), Read(data.Text("lastName"))), Read(data.Text("issuingState"))),
            8 => Join(", ", Join(" ", Read(data.Text("givenName")), Read(data.Text("surname"))), Read(data.Text("issuingCountry"))),
            _ => null,
        };
        return new(subtitle, Read(content.Properties.Text("notes")), type == 1 ? LoginHosts() : []);

        string? Read(string? value)
        {
            try { return content.Read(value); }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { return null; }
        }

        string? CardSubtitle()
        {
            var brand = Read(data.Text("brand"));
            var number = canViewSecrets ? Read(data.Text("number")) : null;
            if (number is not { Length: >= 4 }) return brand;
            var count = number.Length >= 5 && (number.StartsWith("34", StringComparison.Ordinal)
                || number.StartsWith("37", StringComparison.Ordinal)) ? 5 : 4;
            return Join(", ", brand, number[^count..]);
        }

        string[] LoginHosts()
        {
            var hosts = new List<string>();
            var hasUriEntries = false;
            foreach (var entry in data.Array("uris"))
            {
                hasUriEntries = true;
                // Regex URI rules are patterns rather than addresses.
                if (entry.Number("match") == 4) continue;
                try
                {
                    if (SearchHost(content.ReadUri(entry, requireUriChecksum)) is { } host) hosts.Add(host);
                }
                catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { }
            }
            if (!hasUriEntries && !requireUriChecksum && SearchHost(legacyWebsite) is { } fallback) hosts.Add(fallback);
            return hosts.ToArray();
        }
    }

    private static string Join(string separator, string? first, string? second) => string.IsNullOrEmpty(first)
        ? second ?? "" : string.IsNullOrEmpty(second) ? first : first + separator + second;

    private static string? SearchHost(string? address)
    {
        if (string.IsNullOrWhiteSpace(address)) return null;
        var candidate = address.Trim();
        if (candidate.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("about:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("data:", StringComparison.OrdinalIgnoreCase)) return null;
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var absolute) && absolute.Host.Length != 0)
            return absolute.IdnHost;
        if (!candidate.Contains("://", StringComparison.Ordinal)
            && Uri.TryCreate("https://" + candidate, UriKind.Absolute, out var host)
            && host.Host.Length != 0 && host.UserInfo.Length == 0) return host.IdnHost;
        return null;
    }
}
