using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private readonly SemaphoreSlim _advancedSearchGate = new(1);
    private int _advancedSearchGeneration;
    private AdvancedSearchWork? _advancedSearchWork;

    private sealed record AdvancedSearchWork(VaultItems View, IReadOnlyList<VaultItem> Scope,
        Task<AdvancedSearchIndex?> Index, CancellationTokenSource Lifetime);

    private sealed record AdvancedSearchIndex(VaultSearchEngine Engine, IReadOnlyList<VaultItem> Rows);

    private sealed record AdvancedDocumentRow(
        int Position,
        string ShortId,
        string Name,
        string Subtitle,
        string Notes,
        string Username,
        string FieldsJoined,
        string AttachmentsJoined,
        string OrganizationId,
        string[] Uris,
        string[] Fields,
        string[] Attachments);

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
        var clauses = VaultSearchEngine.ParseQuery(text);
        if (clauses is null) return [];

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
                    try { return BuildAdvancedIndex(view, items, buildCancellation); }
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

        var matches = index.Engine.Search(clauses, cancellation);
        var results = new VaultItem[matches.Count];
        for (var i = 0; i < matches.Count; i++)
            results[i] = index.Rows[matches[i].Position];
        cancellation.ThrowIfCancellationRequested();
        lock (_state)
            return ReferenceEquals(_advancedSearchWork, work) && IsSearchViewCurrent(view) ? results : null;
    }

    private AdvancedSearchIndex? BuildAdvancedIndex(VaultItems view, IReadOnlyList<VaultItem> items,
        CancellationToken cancellation)
    {
        var builder = new VaultSearchEngine.Builder(items.Count);

        // References are positions in the indexed rows. An index owns its row
        // order and can resolve matches without rescanning the source scope.
        var indexedRows = new List<VaultItem>(items.Count);
        var documents = new List<AdvancedDocumentRow>(32);
        for (var cursor = 0; cursor < items.Count;)
        {
            if (!ReadSearchBatch(view, items, ref cursor, documents, IndexRow, cancellation)) return null;
            foreach (var doc in documents)
            {
                cancellation.ThrowIfCancellationRequested();
                builder.AddDocument(doc.Position, doc.ShortId, doc.Name, doc.Subtitle, doc.Notes, doc.Username,
                    doc.FieldsJoined, doc.AttachmentsJoined, doc.OrganizationId, doc.Uris, doc.Fields, doc.Attachments);
            }
            documents.Clear();
        }

        cancellation.ThrowIfCancellationRequested();
        return IsCurrentSearchView(view) ? new AdvancedSearchIndex(builder.Build(), indexedRows) : null;

        AdvancedDocumentRow IndexRow(VaultItem item, JsonElement cipher, Func<byte[]?> openKey)
        {
            var document = ReadAdvancedDocument(item, cipher, openKey, indexedRows.Count);
            indexedRows.Add(item);
            return document;
        }
    }

    private AdvancedDocumentRow ReadAdvancedDocument(VaultItem item, JsonElement cipher, Func<byte[]?> openKey, int position)
    {
        Span<char> itemId = stackalloc char[32];
        _ = item.Id.TryFormat(itemId, out _, "N");
        var shortId = new string(itemId[..8]);
        var username = item.UserName ?? "";
        var organizationId = item.OrganizationId?.ToString("D") ?? "";
        var subtitle = "";
        var notes = "";
        var fields = Array.Empty<string>();
        var fieldsJoined = "";
        var attachments = Array.Empty<string>();
        var attachmentsJoined = "";
        var uris = Array.Empty<string>();

        var type = cipher.Number("type");
        if (CanSearchItemContent(cipher, type) && openKey() is { } key)
        {
            try
            {
                using var content = OpenCipherContent(cipher, key, type);
                var canViewSecrets = CanViewPasswords(cipher);
                var rawSubtitle = type == 1 ? item.UserName : SearchSubtitle(content, type, canViewSecrets);
                subtitle = (type == 3 ? rawSubtitle?.Replace("*", "") : rawSubtitle) ?? "";
                notes = ReadSearchText(content, content.Properties.Text("notes")) ?? "";
                if (type == 1)
                    uris = AdvancedUriTokens(content, _accountSecurityVersion >= 2 && !content.IsBlob, item.Website);

                var fieldList = new List<string>();
                foreach (var field in content.Properties.Array("fields"))
                {
                    if (ReadSearchText(content, field.Text("name")) is { Length: > 0 } name) fieldList.Add(name);
                    if (OptionalNumber(field, "type") == (int)VaultFieldType.Text
                        && ReadSearchText(content, field.Text("value")) is { Length: > 0 } value) fieldList.Add(value);
                }
                fields = fieldList.ToArray();
                fieldsJoined = string.Join(' ', fields);

                if (canViewSecrets)
                {
                    attachments = cipher.Array("attachments").Where(value => ValidAttachmentId(value.Text("id")))
                        .Select(value => ReadSearchText(content, value.Text("fileName"), separatelyEncrypted: true))
                        .OfType<string>().Where(name => name.Length > 0).ToArray();
                    attachmentsJoined = string.Join(' ',
                        attachments.Select(name => name.LastIndexOf('.') is var dot && dot >= 0 ? name[..dot] : name));
                }
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException
                or ArgumentException) { }
        }

        return new(position, shortId, item.Name, subtitle, notes, username, fieldsJoined, attachmentsJoined,
            organizationId, uris, fields, attachments);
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
}
