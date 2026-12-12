using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record VaultIncrementalChanges(IReadOnlyList<Guid> CipherIds, IReadOnlyList<Guid> FolderIds);

public sealed partial class VaultSession
{
    internal const int IncrementalChangeBatchLimit = 8;
    private const int IncrementalChangesLimit = 128;
    private JsonElement[]? _updatedFolders;
    private int _folderChangesSinceSync;

    private IEnumerable<JsonElement> CurrentFolderRecords => _updatedFolders ?? _snapshot.Body.Array("folders");

    internal Task<bool> TrySyncPersonalCiphersAsync(IReadOnlyList<Guid> ids, CancellationToken cancellation) =>
        TrySyncPersonalChangesAsync(new(ids, []), cancellation);

    internal async Task<bool> TrySyncPersonalChangesAsync(VaultIncrementalChanges batch, CancellationToken cancellation)
    {
        var (cipherIds, folderIds) = batch;
        var count = cipherIds.Count + folderIds.Count;
        if (count is < 1 or > IncrementalChangeBatchLimit || cipherIds.Distinct().Count() != cipherIds.Count
            || folderIds.Distinct().Count() != folderIds.Count || folderIds.Contains(Guid.Empty)) return false;
        long epoch;
        string? refreshToken;
        lock (_state)
        {
            if (_key is null || _offline || _disposed || _cipherChangesSinceSync + _folderChangesSinceSync + count > IncrementalChangesLimit
                || cipherIds.Any(id => id == Guid.Empty || IsOrganizationCipher(FindCipher(id))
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
                        || IsOrganizationCipher(cipher)
                        || ItemDate(cipher.Text("revisionDate")) is null || !IsSupportedItemType(cipher.Number("type")))
                        return null;
                    ciphers.Add(id, cipher);
                }
                return (Ciphers: ciphers, Folders: folders);
            }, cancellation, changes =>
            {
                if (changes is { } result)
                    applied = ApplyPersonalChanges(result.Ciphers, result.Folders, epoch, refreshToken, cancellation);
            }, allowOffline: true, allowV2: true).ConfigureAwait(false);
            return applied;
        }
        catch (Exception error) when (error is HttpRequestException or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
            || error is OperationCanceledException && !cancellation.IsCancellationRequested)
        {
            return false;
        }
    }

    private bool ApplyPersonalChanges(Dictionary<Guid, JsonElement> ciphers, Dictionary<Guid, JsonElement> folders, long epoch,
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
                    if (!HasReadPermission(cipher) || IsOrganizationCipher(current)
                        || _unindexedCiphers.Any(unindexed => Guid.TryParse(unindexed.Text("id"), out var duplicate) && duplicate == id)
                        || cipher.Text("folderId") is { } folder && !folderRecords
                            .Any(entry => string.Equals(entry.Text("id"), folder, StringComparison.OrdinalIgnoreCase)))
                        return false;
                    if (currentRevision is { } known && known >= revision) continue;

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
                    _displayDelta = (++_revision, updated.Select(entry => entry.Change).ToArray(), mergedFolders is not null);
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

    private static bool IsOrganizationCipher(JsonElement cipher) =>
        cipher.Field("organizationId").ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null);
}
