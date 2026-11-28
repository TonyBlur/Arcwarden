using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Lunr;
using LunrIndex = Lunr.Index;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static readonly string[] AdvancedTextFields =
        ["shortid", "name", "subtitle", "notes", "login.username", "fields_joined", "attachments_joined", "organizationid"];
    private static readonly string[] AdvancedListFields = ["login.uris", "fields", "attachments"];
    private static readonly string[] AdvancedFieldNames = [.. AdvancedTextFields, .. AdvancedListFields];
    private static readonly Regex SearchAccents = new(@"[\u0300-\u036f]", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex SearchPort = new(@":([0-9]+)(?=[/?#]|$)", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private readonly SemaphoreSlim _advancedSearchGate = new(1);
    private int _advancedSearchGeneration;
    private (IReadOnlyList<VaultItem> Scope, LunrIndex Index)? _advancedSearchIndex;

    internal static bool IsAdvancedSearch(string text) => text.Length > 1 && text[0] == '>';

    internal void ClearAdvancedSearchIndex()
    {
        lock (_state)
        {
            _advancedSearchGeneration++;
            _advancedSearchIndex = null;
        }
    }

    private async Task<VaultItem[]?> SearchAdvancedItemsAsync(VaultItems view, IReadOnlyList<VaultItem> items,
        string text, CancellationToken cancellation)
    {
        if (!IsCurrentSearchView(view)) return null;
        var query = ParseAdvancedSearch(text);
        if (query is null) return [];

        await _advancedSearchGate.WaitAsync(cancellation).ConfigureAwait(false);
        LunrIndex? index;
        int generation;
        try
        {
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                if (!IsSearchViewCurrent(view)) return null;
                generation = _advancedSearchGeneration;
                index = _advancedSearchIndex is { } existing && ReferenceEquals(existing.Scope, items) ? existing.Index : null;
            }

            if (index is null)
            {
                index = await BuildAdvancedIndexAsync(view, items, cancellation).ConfigureAwait(false);
                lock (_state)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (index is null || generation != _advancedSearchGeneration || !IsSearchViewCurrent(view)) return null;
                    _advancedSearchIndex = (items, index);
                }
            }
        }
        finally { _advancedSearchGate.Release(); }

        var matches = new HashSet<Guid>();
        await foreach (var match in index.Query(parsed =>
        {
            foreach (var clause in query.Clauses) parsed.AddClause(clause);
        }, cancellation).ConfigureAwait(false))
        {
            if (Guid.TryParse(match.DocumentReference, out var id)) matches.Add(id);
        }

        cancellation.ThrowIfCancellationRequested();
        return IsCurrentSearchView(view) ? items.Where(item => matches.Contains(item.Id)).ToArray() : null;
    }

    private static Query? ParseAdvancedSearch(string text)
    {
        try
        {
            var query = new QueryParser(NormalizeSearchAccents(text).ToLowerInvariant(), new Query(AdvancedFieldNames), CultureInfo.InvariantCulture).Parse();
            // Lunr expands fuzzy terms before matching and does not observe cancellation within that expansion.
            return query.Clauses.Count > 0 && query.Clauses.All(clause => clause.EditDistance <= 3) ? query : null;
        }
        catch (Exception error) when (error is QueryParserException or ArgumentException or InvalidOperationException or RegexMatchTimeoutException)
        {
            return null;
        }
    }

    private async Task<LunrIndex?> BuildAdvancedIndexAsync(VaultItems view, IReadOnlyList<VaultItem> items,
        CancellationToken cancellation)
    {
        var builder = new Builder(new Pipeline(), new Pipeline(), new VaultSearchTokenizer());
        foreach (var field in AdvancedTextFields)
            builder.AddField(field, field switch { "shortid" => 100, "name" => 10, "subtitle" => 5, _ => 1 });
        foreach (var field in AdvancedListFields)
            builder.AddField(new Field<string[]>(field, field == "login.uris" ? 2 : 1));

        var documents = new List<Document>(32);
        for (var cursor = 0; cursor < items.Count;)
        {
            if (!ReadSearchBatch(view, items, ref cursor, documents, ReadAdvancedDocument, cancellation)) return null;
            foreach (var document in documents)
            {
                cancellation.ThrowIfCancellationRequested();
                await builder.Add(document, culture: CultureInfo.InvariantCulture, cancellationToken: cancellation).ConfigureAwait(false);
            }
            documents.Clear();
        }

        cancellation.ThrowIfCancellationRequested();
        return IsCurrentSearchView(view) ? builder.Build() : null;
    }

    private Document ReadAdvancedDocument(VaultItem item, JsonElement cipher, Func<byte[]?> openKey)
    {
        var id = item.Id.ToString("D");
        var document = new Document
        {
            ["id"] = id,
            ["shortid"] = id[..8],
            ["name"] = NormalizeSearchAccents(item.Name),
            ["login.username"] = NormalizeSearchAccents(item.UserName ?? ""),
            ["organizationid"] = item.OrganizationId?.ToString("D") ?? "",
            ["subtitle"] = "",
            ["notes"] = "",
            ["fields"] = Array.Empty<string>(),
            ["fields_joined"] = "",
            ["attachments"] = Array.Empty<string>(),
            ["attachments_joined"] = "",
            ["login.uris"] = Array.Empty<string>(),
        };

        var type = cipher.Number("type");
        if (!CanSearchItemContent(cipher, type) || openKey() is not { } key) return document;

        try
        {
            using var content = OpenCipherContent(cipher, key, type);
            var canViewSecrets = CanViewPasswords(cipher);
            var subtitle = type == 1 ? item.UserName : SearchSubtitle(content, type, canViewSecrets);
            document["subtitle"] = NormalizeSearchAccents((type == 3 ? subtitle?.Replace("*", "") : subtitle) ?? "");
            document["notes"] = NormalizeSearchAccents(ReadSearchText(content, content.Properties.Text("notes")) ?? "");
            if (type == 1)
                document["login.uris"] = AdvancedUriTokens(content, _accountSecurityVersion >= 2 && !content.IsBlob, item.Website);

            var fields = new List<string>();
            foreach (var field in content.Properties.Array("fields"))
            {
                if (ReadSearchText(content, field.Text("name")) is { Length: > 0 } name) fields.Add(name);
                if (OptionalNumber(field, "type") == (int)VaultFieldType.Text
                    && ReadSearchText(content, field.Text("value")) is { Length: > 0 } value) fields.Add(value);
            }
            document["fields"] = fields.ToArray();
            document["fields_joined"] = string.Join(' ', fields);

            if (canViewSecrets)
            {
                var attachments = cipher.Array("attachments").Where(value => ValidAttachmentId(value.Text("id")))
                    .Select(value => ReadSearchText(content, value.Text("fileName"), separatelyEncrypted: true))
                    .OfType<string>().Where(name => name.Length > 0).ToArray();
                document["attachments"] = attachments;
                document["attachments_joined"] = string.Join(' ',
                    attachments.Select(name => name.LastIndexOf('.') is var dot && dot >= 0 ? name[..dot] : name));
            }
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException
            or ArgumentException or RegexMatchTimeoutException) { }

        return document;
    }

    private static string[] AdvancedUriTokens(CipherContent content, bool requireChecksum, string? legacyWebsite)
    {
        var tokens = new List<string>();
        foreach (var (address, isRegex) in ReadSearchUris(content, requireChecksum, legacyWebsite))
        {
            if (isRegex)
            {
                tokens.Add(address);
                continue;
            }
            if (SearchHost(address) is { } host)
            {
                tokens.Add(host);
                if (SearchPort.Match(address) is { Success: true } port)
                {
                    var number = port.Groups[1].Value;
                    tokens.Add(host + ":" + number);
                    tokens.Add(number);
                }
            }
            var start = address.IndexOf("://", StringComparison.Ordinal);
            var searchable = address.AsSpan(start < 0 ? 0 : start + 3);
            var suffix = searchable.IndexOfAny('?', '&', '#');
            if (suffix >= 0) searchable = searchable[..suffix];
            if (!searchable.IsEmpty) tokens.Add(searchable.ToString());
        }
        return tokens.ToArray();
    }

    private static string NormalizeSearchAccents(string value) =>
        SearchAccents.Replace(value.Normalize(NormalizationForm.FormD), "");

    private sealed class VaultSearchTokenizer : ITokenizer
    {
        private readonly Tokenizer _tokenizer = new();

        public IEnumerable<Token> Tokenize(object value, TokenMetadata metadata, CultureInfo culture,
            Func<char, bool>? separator = null) => value is string[] items
                ? items.Select(item => new Token(item.ToLower(culture), metadata))
                : _tokenizer.Tokenize(value, metadata, culture, separator);
    }
}
