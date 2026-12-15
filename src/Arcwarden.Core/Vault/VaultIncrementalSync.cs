using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record VaultIncrementalChanges(IReadOnlyList<Guid> CipherIds, IReadOnlyList<Guid> FolderIds,
    IReadOnlyDictionary<Guid, Guid>? CipherOrganizations = null)
{
    public Guid? OrganizationFor(Guid cipher) =>
        CipherOrganizations is not null && CipherOrganizations.TryGetValue(cipher, out var organization) ? organization : null;
}

public sealed partial class VaultSession
{
    internal const int IncrementalChangeBatchLimit = 8;
    private const int IncrementalChangesLimit = 128;
    private JsonElement[]? _updatedFolders;
    private int _folderChangesSinceSync;
    private static readonly HashSet<string> PersonalMetadataFields = new(StringComparer.OrdinalIgnoreCase)
        { "object", "revisionDate", "favorite", "folderId", "archivedDate" };

    private static readonly string[] SharedCipherAccessFields =
        ["edit", "viewPassword", "permissions", "reprompt", "organizationUseTotp", "deletedDate"];

    private readonly record struct PersonalCipherMetadata(bool Favorite, Guid? FolderId, DateTimeOffset? Archived);

    private IEnumerable<JsonElement> CurrentFolderRecords => _updatedFolders ?? _snapshot.Body.Array("folders");

    internal Task<bool> TrySyncPersonalCiphersAsync(IReadOnlyList<Guid> ids, CancellationToken cancellation) =>
        TrySyncIncrementalChangesAsync(new(ids, []), cancellation);

    internal async Task<bool> TrySyncIncrementalChangesAsync(VaultIncrementalChanges batch, CancellationToken cancellation)
    {
        var (cipherIds, folderIds, organizations) = batch;
        var count = cipherIds.Count + folderIds.Count;
        if (count is < 1 or > IncrementalChangeBatchLimit || cipherIds.Distinct().Count() != cipherIds.Count
            || folderIds.Distinct().Count() != folderIds.Count || folderIds.Contains(Guid.Empty)
            || organizations?.Any(entry => entry.Value == Guid.Empty || !cipherIds.Contains(entry.Key)) == true)
            return false;
        long epoch;
        string? refreshToken;
        lock (_state)
        {
            if (_key is null || _offline || _disposed || _cipherChangesSinceSync + _folderChangesSinceSync + count > IncrementalChangesLimit
                || cipherIds.Any(id => id == Guid.Empty || !MatchesCipherOrganization(FindCipher(id), batch.OrganizationFor(id))
                    || _unindexedCiphers.Any(cipher => Guid.TryParse(cipher.Text("id"), out var duplicate) && duplicate == id)))
                return false;
            epoch = _itemAccessEpoch;
            refreshToken = _refreshToken;
        }

        try
        {
            var applied = false;
            await WithAccessAsync<(Dictionary<Guid, JsonElement> Ciphers, Dictionary<Guid, JsonElement> Folders)?>(async token =>
            {
                // Fetch both kinds before applying either. A newly created folder can
                // be referenced by a cipher from the same notification batch.
                var folders = new Dictionary<Guid, JsonElement>(folderIds.Count);
                foreach (var id in folderIds)
                {
                    var folder = await _client.FetchFolderDetailsAsync(_account, token, id, cancellation).ConfigureAwait(false);
                    if (!Guid.TryParse(folder.Text("id"), out var returnedId) || id != returnedId
                        || ItemDate(folder.Text("revisionDate")) is null)
                        return null;
                    folders.Add(id, folder);
                }
                var ciphers = new Dictionary<Guid, JsonElement>(cipherIds.Count);
                foreach (var id in cipherIds)
                {
                    var cipher = await _client.FetchCipherDetailsAsync(_account, token, id, cancellation).ConfigureAwait(false);
                    if (!Guid.TryParse(cipher.Text("id"), out var returnedId) || id != returnedId
                        || !MatchesCipherOrganization(cipher, batch.OrganizationFor(id))
                        || ItemDate(cipher.Text("revisionDate")) is null || !IsSupportedItemType(cipher.Number("type")))
                        return null;
                    ciphers.Add(id, cipher);
                }
                return (Ciphers: ciphers, Folders: folders);
            }, cancellation, changes =>
            {
                if (changes is { } result)
                    applied = ApplyIncrementalChanges(batch, result.Ciphers, result.Folders, epoch, refreshToken, cancellation);
            }, allowOffline: true, allowV2: true).ConfigureAwait(false);
            return applied;
        }
        catch (Exception error) when (error is HttpRequestException or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
            || error is OperationCanceledException && !cancellation.IsCancellationRequested)
        {
            return false;
        }
    }

    private bool ApplyIncrementalChanges(VaultIncrementalChanges batch, Dictionary<Guid, JsonElement> ciphers,
        Dictionary<Guid, JsonElement> folders, long epoch,
        string? previousRefreshToken, CancellationToken cancellation)
    {
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (_disposed || _offline || epoch != _itemAccessEpoch
                || _cipherChangesSinceSync + _folderChangesSinceSync + ciphers.Count + folders.Count > IncrementalChangesLimit
                || _key?.Open() is not { } vaultKey)
                return false;
            try
            {
                if (!TryMergeFolderRecords(folders, vaultKey, out var mergedFolders))
                    return false;
                var folderRecords = mergedFolders ?? CurrentFolderRecords;
                var updated = new List<(DisplayItemChange Change, JsonElement Cipher)>(ciphers.Count);
                foreach (var (id, cipher) in ciphers)
                {
                    var current = FindCipher(id);
                    var currentRevision = ItemDate(current.Text("revisionDate"));
                    var revision = ItemDate(cipher.Text("revisionDate"))!.Value;
                    var organization = batch.OrganizationFor(id);
                    if (!HasReadPermission(cipher) || !MatchesCipherOrganization(current, organization)
                        || organization is not null && !HasSameSharedAccess(current, cipher)
                        || _unindexedCiphers.Any(unindexed => Guid.TryParse(unindexed.Text("id"), out var duplicate) && duplicate == id)
                        || cipher.Text("folderId") is { } folder && !folderRecords
                            .Any(entry => string.Equals(entry.Text("id"), folder, StringComparison.OrdinalIgnoreCase)))
                        return false;
                    if (currentRevision > revision) continue;
                    if (currentRevision == revision)
                    {
                        // Some servers change per-user metadata without revising the encrypted cipher.
                        if (!HasSameCipherFields(current, cipher) || !HasSameCipherFields(cipher, current)
                            || !TryReadPersonalMetadata(current, out var previous) || !TryReadPersonalMetadata(cipher, out var next))
                            return false;
                        if (previous == next) continue;
                    }

                    using var content = OpenCipherContent(cipher, vaultKey, cipher.Number("type"));
                    if (content.Read(content.Properties.Text("name")) is null) return false;
                    updated.Add((new(id, current.ValueKind != JsonValueKind.Undefined), cipher));
                }

                foreach (var (change, cipher) in updated)
                {
                    _cipherIndex[change.Id] = cipher;
                    InvalidateItemAccess(change.Id);
                }
                if (mergedFolders is not null)
                {
                    _updatedFolders = mergedFolders;
                    _folderChangesSinceSync += folders.Count;
                }
                _cipherChangesSinceSync += updated.Count;
                if (updated.Count > 0 || mergedFolders is not null || _refreshToken != previousRefreshToken)
                {
                    ClearAdvancedSearchIndexLocked();
                    CaptureDisplayDelta(updated.Select(entry => entry.Change), mergedFolders is not null);
                }
                return true;
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
            {
                return false;
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private bool HasSameSharedAccess(JsonElement current, JsonElement updated) =>
        HasReadPermission(current)
        && SharedCipherAccessFields.All(field => EquivalentField(current.Field(field), updated.Field(field)))
        && TryReadCollections(current, out var oldCollections)
        && TryReadCollections(updated, out var newCollections)
        && oldCollections.SetEquals(newCollections);

    private static bool TryReadCollections(JsonElement cipher, out HashSet<Guid> collections)
    {
        collections = [];
        if (cipher.Field("collectionIds") is not { ValueKind: JsonValueKind.Array } values) return false;
        foreach (var value in values.EnumerateArray())
        {
            if (value.ValueKind != JsonValueKind.String || !Guid.TryParse(value.GetString(), out var id)
                || id == Guid.Empty || !collections.Add(id))
                return false;
        }
        return true;
    }

    private static bool EquivalentField(JsonElement left, JsonElement right)
    {
        if (left.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return right.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;
        return right.ValueKind != JsonValueKind.Undefined && JsonElement.DeepEquals(left, right);
    }

    private static bool HasSameCipherFields(JsonElement source, JsonElement comparison)
    {
        foreach (var property in source.EnumerateObject())
        {
            if (PersonalMetadataFields.Contains(property.Name)) continue;
            if (!EquivalentField(property.Value, comparison.Field(property.Name))) return false;
        }
        return true;
    }

    private static bool TryReadPersonalMetadata(JsonElement cipher, out PersonalCipherMetadata metadata)
    {
        var favorite = cipher.Field("favorite");
        var folder = cipher.Field("folderId");
        var archive = cipher.Field("archivedDate");
        var folderId = Guid.TryParse(cipher.Text("folderId"), out var id) && id != Guid.Empty ? id : (Guid?)null;
        var archiveDate = ItemDate(cipher.Text("archivedDate"));
        metadata = new(favorite.ValueKind == JsonValueKind.True, folderId, archiveDate);
        return (favorite.ValueKind is JsonValueKind.True or JsonValueKind.False || Missing(favorite))
            && (folderId is not null || Missing(folder))
            && (archiveDate is not null || Missing(archive));

        static bool Missing(JsonElement value) => value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;
    }

    private bool TryMergeFolderRecords(Dictionary<Guid, JsonElement> changes, byte[] vaultKey, out JsonElement[]? updated)
    {
        updated = null;
        if (changes.Count == 0) return true;
        var records = CurrentFolderRecords.ToList();
        var positions = new Dictionary<Guid, int>(changes.Count);
        for (var index = 0; index < records.Count; index++)
        {
            if (Guid.TryParse(records[index].Text("id"), out var id) && changes.ContainsKey(id)
                && !positions.TryAdd(id, index)) return false;
        }

        var changed = false;
        foreach (var (id, folder) in changes)
        {
            var name = folder.Text("name");
            if (BitwardenCrypto.DecryptText(name, vaultKey) is not { Length: > 0 }) return false;
            if (positions.TryGetValue(id, out var position))
            {
                var previous = records[position];
                var oldRevision = ItemDate(previous.Text("revisionDate"));
                var revision = ItemDate(folder.Text("revisionDate"))!.Value;
                if (oldRevision > revision) continue;
                if (oldRevision == revision)
                {
                    // Same-version conflicting data is ambiguous. Let full sync reconcile it.
                    if (previous.Text("name") != name) return false;
                    continue;
                }
                records[position] = folder;
            }
            else
            {
                records.Add(folder);
            }
            changed = true;
        }

        if (changed) updated = records.ToArray();
        return true;
    }

    private static bool MatchesCipherOrganization(JsonElement cipher, Guid? organization) =>
        organization is { } expected
            ? Guid.TryParse(cipher.Text("organizationId"), out var actual) && actual == expected
            : cipher.Field("organizationId").ValueKind is JsonValueKind.Undefined or JsonValueKind.Null;
}
