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
    private readonly SemaphoreSlim _advancedSearchGate = new(1);
    private int _advancedSearchGeneration;
    private AdvancedSearchWork? _advancedSearchWork;

    private sealed record AdvancedSearchWork(VaultItems View, IReadOnlyList<VaultItem> Scope,
        Task<AdvancedSearchIndex?> Index, CancellationTokenSource Lifetime);

    private sealed record AdvancedSearchIndex(LunrIndex Index, IReadOnlyList<VaultItem> Rows);

    internal static bool IsAdvancedSearch(string text) => text.Length > 1 && text[0] == '>';

    internal void ClearAdvancedSearchIndex()
    {
        lock (_state) ClearAdvancedSearchIndexLocked();
    }

    private void ClearAdvancedSearchIndexLocked()
    {
        Interlocked.Increment(ref _advancedSearchGeneration);
        RetireAdvancedSearchLocked();
    }

    private void RetireAdvancedSearchLocked()
    {
        if (_advancedSearchWork is not { } work) return;
        _advancedSearchWork = null;
        _ = CancelAdvancedSearchAsync(work);
    }

    private static async Task CancelAdvancedSearchAsync(AdvancedSearchWork work)
    {
        using var lifetime = work.Lifetime;
        try { await Task.WhenAll(lifetime.CancelAsync(), work.Index).ConfigureAwait(false); }
        catch (Exception)
        {
            // The retired scope no longer has to surface its cancellation or build errors.
        }
    }

    private async Task<VaultItem[]?> SearchAdvancedItemsAsync(VaultItems view, IReadOnlyList<VaultItem> items,
        string text, int generation, CancellationToken cancellation)
    {
        if (!IsCurrentSearchView(view)) return null;
        var query = ParseAdvancedSearch(text);
        if (query is null) return [];

        AdvancedSearchWork work;
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (generation != _advancedSearchGeneration || !IsSearchViewCurrent(view)) return null;
            if (_advancedSearchWork is { } existing && ReferenceEquals(existing.View, view)
                && ReferenceEquals(existing.Scope, items) && !existing.Index.IsFaulted && !existing.Index.IsCanceled)
                work = existing;
            else
            {
                RetireAdvancedSearchLocked();
                var lifetime = new CancellationTokenSource();
                var buildCancellation = lifetime.Token;
                var build = Task.Run(async () =>
                {
                    await _advancedSearchGate.WaitAsync(buildCancellation).ConfigureAwait(false);
                    try { return await BuildAdvancedIndexAsync(view, items, buildCancellation).ConfigureAwait(false); }
                    finally { _advancedSearchGate.Release(); }
                }, buildCancellation);
                work = _advancedSearchWork = new(view, items, build, lifetime);
            }
        }

        // A new query can stop waiting without discarding work for the same scope.
        AdvancedSearchIndex? index;
        try { index = await work.Index.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { return null; }
        if (index is null) return null;
        lock (_state)
            if (!ReferenceEquals(_advancedSearchWork, work) || !IsSearchViewCurrent(view)) return null;

        var matches = new List<(int Position, double Score)>();
        await foreach (var match in index.Index.Query(parsed =>
        {
            foreach (var clause in query.Clauses) parsed.AddClause(clause);
        }, cancellation).ConfigureAwait(false))
        {
            if (int.TryParse(match.DocumentReference, NumberStyles.None, CultureInfo.InvariantCulture, out var position)
                && position < index.Rows.Count)
                matches.Add((position, match.Score));
        }

        matches.Sort(static (left, right) =>
        {
            var score = right.Score.CompareTo(left.Score);
            return score != 0 ? score : left.Position.CompareTo(right.Position);
        });
        var results = matches.Select(match => index.Rows[match.Position]).ToArray();
        cancellation.ThrowIfCancellationRequested();
        lock (_state)
            return ReferenceEquals(_advancedSearchWork, work) && IsSearchViewCurrent(view) ? results : null;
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

    private async Task<AdvancedSearchIndex?> BuildAdvancedIndexAsync(VaultItems view, IReadOnlyList<VaultItem> items,
        CancellationToken cancellation)
    {
        var builder = new Builder(new Pipeline(), new Pipeline(), new VaultSearchTokenizer());
        foreach (var field in AdvancedTextFields)
            builder.AddField(field, field switch { "shortid" => 100, "name" => 10, "subtitle" => 5, _ => 1 });
        foreach (var field in AdvancedListFields)
            builder.AddField(new Field<string[]>(field, field == "login.uris" ? 2 : 1));

        // References are positions in the indexed rows. An index owns its row
        // order and can resolve matches without rescanning the source scope.
        var indexedRows = new List<VaultItem>(items.Count);
        var documents = new List<Document>(32);
        for (var cursor = 0; cursor < items.Count;)
        {
            if (!ReadSearchBatch(view, items, ref cursor, documents, IndexRow, cancellation)) return null;
            foreach (var document in documents)
            {
                cancellation.ThrowIfCancellationRequested();
                await builder.Add(document, culture: CultureInfo.InvariantCulture, cancellationToken: cancellation).ConfigureAwait(false);
            }
            documents.Clear();
        }

        cancellation.ThrowIfCancellationRequested();
        return IsCurrentSearchView(view) ? new AdvancedSearchIndex(builder.Build(), indexedRows) : null;

        Document IndexRow(VaultItem item, JsonElement cipher, Func<byte[]?> openKey)
        {
            var document = ReadAdvancedDocument(item, cipher, openKey, indexedRows.Count);
            indexedRows.Add(item);
            return document;
        }
    }

    private Document ReadAdvancedDocument(VaultItem item, JsonElement cipher, Func<byte[]?> openKey, int position)
    {
        Span<char> itemId = stackalloc char[32];
        _ = item.Id.TryFormat(itemId, out _, "N");
        var document = new Document
        {
            ["id"] = position.ToString(CultureInfo.InvariantCulture),
            ["shortid"] = new string(itemId[..8]),
            ["name"] = item.Name,
            ["login.username"] = item.UserName ?? "",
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
            document["subtitle"] = (type == 3 ? subtitle?.Replace("*", "") : subtitle) ?? "";
            document["notes"] = ReadSearchText(content, content.Properties.Text("notes")) ?? "";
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
            if (ParseSearchUri(address) is not { } uri) continue;
            var port = ExplicitSearchPort(uri);
            if (port is not null) tokens.Add(port);

            // Use parsed components so credentials, query parameters and fragments stay out of the index.
            var path = SearchablePath(uri.AbsolutePath);
            var displayPath = SearchablePath(uri.GetComponents(UriComponents.Path | UriComponents.KeepDelimiter, UriFormat.SafeUnescaped));
            foreach (var host in SearchHosts(uri))
            {
                var addressHost = uri.HostNameType == UriHostNameType.IPv6 ? $"[{host.Trim('[', ']')}]" : host;
                var authority = port is null ? addressHost : $"{addressHost}:{port}";
                tokens.Add(host);
                if (port is not null) tokens.Add(authority);
                if (path.Length != 0) tokens.Add(authority + path);
                if (displayPath.Length != 0 && displayPath != path) tokens.Add(authority + displayPath);
            }
        }
        return tokens.ToArray();
    }

    private static string SearchablePath(string path)
    {
        var ampersand = path.IndexOf('&');
        return ampersand < 0 ? path : path[..ampersand];
    }

    private static string? ExplicitSearchPort(Uri uri)
    {
        var original = uri.OriginalString.AsSpan();
        var scheme = original.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) return null;
        var authority = original[(scheme + 3)..];
        var end = authority.IndexOfAny("/\\?#");
        if (end >= 0) authority = authority[..end];
        authority = authority[(authority.LastIndexOf('@') + 1)..];
        var colon = authority.LastIndexOf(':');
        if (colon < 0 || colon < authority.LastIndexOf(']')) return null;
        var port = authority[(colon + 1)..];
        return ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && uri.Port == parsed
            ? parsed.ToString(CultureInfo.InvariantCulture) : null;
    }

    private static string NormalizeSearchAccents(string value) =>
        SearchAccents.Replace(value.Normalize(NormalizationForm.FormD), "");

    private sealed class VaultSearchTokenizer : ITokenizer
    {
        private readonly Tokenizer _tokenizer = new();

        public IEnumerable<Token> Tokenize(object value, TokenMetadata metadata, CultureInfo culture,
            Func<char, bool>? separator = null) => value is string[] items
                ? items.Select(item => new Token(NormalizeSearchAccents(item).ToLower(culture), metadata))
                : _tokenizer.Tokenize(value is string text ? NormalizeSearchAccents(text) : value, metadata, culture, separator);
    }
}
