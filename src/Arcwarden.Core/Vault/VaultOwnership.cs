using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed class VaultOperationCommittedException(Exception inner) : Exception("The change was saved; synchronization failed.", inner);

public sealed class VaultOwnershipMoveIncompleteException(int moved, int total, bool unconfirmed, Exception inner)
    : Exception("The organization transfer did not complete.", inner)
{
    public int Moved { get; } = moved;
    public int Total { get; } = total;
    public bool Unconfirmed { get; } = unconfirmed;
}

public sealed class VaultCollectionAssignmentIncompleteException(Exception inner)
    : Exception("The collection assignment may have been partially saved.", inner);

public sealed partial class VaultSession
{
    public Task UpdateItemCollectionsAsync(Guid id, DateTimeOffset? revision, IReadOnlyList<Guid> collections,
        CancellationToken cancellation)
    {
        if (collections.Count > 500) throw new VaultInputException();
        collections = collections.ToArray();
        string fingerprint;
        HashSet<Guid> originalCollections;
        long epoch;
        lock (_state)
        {
            var cipher = RequireOwnershipSource(id, personal: false);
            if (ItemDate(cipher.Text("revisionDate")) != revision) throw new VaultInputException();
            fingerprint = EditFingerprint(cipher);
            originalCollections = CollectionIds(cipher).ToHashSet();
            epoch = _itemAccessEpoch;
        }
        return WithAccessAsync(async token =>
        {
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            JsonObject payload;
            lock (_state)
            {
                var cipher = RequireOwnershipSource(id, personal: false);
                if (epoch != _itemAccessEpoch || EditFingerprint(cipher) != fingerprint
                    || !originalCollections.SetEquals(CollectionIds(cipher))) throw new VaultInputException();
                ValidateCollectionChanges(cipher, collections);
                payload = new JsonObject { ["collectionIds"] = GuidArray(collections) };
            }
            cancellation.ThrowIfCancellationRequested();
            try
            {
                try
                {
                    await _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{id}/collections_v2", payload,
                        cancellation, expectJson: false).ConfigureAwait(false);
                }
                catch (HttpRequestException error) when (error.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
                {
                    await _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{id}/collections", payload,
                        cancellation, expectJson: false).ConfigureAwait(false);
                }
            }
            // A successful collection update may remove our final assignment. Evict
            // the old full copy before fetching the authoritative access decision.
            finally { ForgetOwnershipSource(id); }
            await RefreshAfterOwnershipWriteAsync(token, cancellation).ConfigureAwait(false);
            return true;
        }, cancellation, allowV2: true);
    }

    public Task MoveItemToOrganizationAsync(Guid id, DateTimeOffset? revision, Guid organization,
        IReadOnlyList<Guid> collections, CancellationToken cancellation)
    {
        if (collections.Count is < 1 or > 500) throw new VaultInputException();
        collections = collections.ToArray();
        string fingerprint;
        long epoch;
        lock (_state)
        {
            var cipher = RequireOwnershipSource(id, personal: true);
            if (ItemDate(cipher.Text("revisionDate")) != revision) throw new VaultInputException();
            fingerprint = EditFingerprint(cipher); epoch = _itemAccessEpoch;
        }
        return WithAccessAsync(async token =>
        {
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            await TransferOwnershipAsync(token, id, organization, collections, fingerprint, epoch, cancellation).ConfigureAwait(false);
            await RefreshAfterOwnershipWriteAsync(token, cancellation).ConfigureAwait(false);
            return true;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    public Task MoveItemsToOrganizationAsync(IReadOnlyList<(Guid Id, DateTimeOffset? Revision)> items, Guid organization,
        IReadOnlyList<Guid> collections, CancellationToken cancellation)
    {
        var targets = items.ToArray();
        if (targets.Length is < 1 or > 500 || targets.Select(item => item.Id).Distinct().Count() != targets.Length
            || collections.Count is < 1 or > 500) throw new VaultInputException();
        if (targets.Length == 1)
            return MoveItemToOrganizationAsync(targets[0].Id, targets[0].Revision, organization, collections, cancellation);

        var destination = collections.ToArray();
        var fingerprints = new Dictionary<Guid, string>(targets.Length);
        long epoch;
        lock (_state)
        {
            epoch = _itemAccessEpoch;
            foreach (var (id, revision) in targets)
            {
                var cipher = RequireOwnershipSource(id, personal: true);
                if (ItemDate(cipher.Text("revisionDate")) != revision) throw new VaultInputException();
                fingerprints.Add(id, EditFingerprint(cipher));
            }
        }
        return WithAccessAsync(async token =>
        {
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                var userKey = RequireVaultKey();
                try { CryptographicOperations.ZeroMemory(OrganizationDestinationKey(organization, destination, userKey)); }
                finally { CryptographicOperations.ZeroMemory(userKey); }
                foreach (var target in targets) ValidateSource(target);
            }

            var moved = 0;
            var attempted = false;
            try
            {
                foreach (var target in targets)
                {
                    lock (_state) ValidateSource(target);
                    await TransferOwnershipAsync(token, target.Id, organization, destination, fingerprints[target.Id], epoch,
                        cancellation, () => attempted = true).ConfigureAwait(false);
                    moved++;
                    attempted = false;
                }
            }
            catch (Exception error) when ((moved > 0 || attempted) && error is
                (VaultInputException or BitwardenException or HttpRequestException or OperationCanceledException
                or CryptographicException or FormatException or IOException or UnauthorizedAccessException))
            {
                // Never replay an ownership request after a lost response or a partial write.
                var unconfirmed = attempted && error is not HttpRequestException { StatusCode: >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError };
                throw new VaultOwnershipMoveIncompleteException(moved, targets.Length, unconfirmed, error);
            }
            await RefreshAfterOwnershipWriteAsync(token, cancellation).ConfigureAwait(false);
            return true;

            void ValidateSource((Guid Id, DateTimeOffset? Revision) target)
            {
                var cipher = RequireOwnershipSource(target.Id, personal: true);
                if (epoch != _itemAccessEpoch || ItemDate(cipher.Text("revisionDate")) != target.Revision
                    || EditFingerprint(cipher) != fingerprints[target.Id]) throw new VaultInputException();
            }
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    public Task AssignItemsToCollectionsAsync(IReadOnlyList<(Guid Id, DateTimeOffset? Revision)> items, Guid organization,
        IReadOnlyList<Guid> addToCollections, Guid? removeFromCollection, CancellationToken cancellation)
    {
        var targets = items.ToArray();
        var additions = addToCollections.ToArray();
        if (targets.Length is < 2 or > 500 || targets.Select(target => target.Id).Distinct().Count() != targets.Length
            || organization == Guid.Empty || additions.Length > 500 || additions.Distinct().Count() != additions.Length
            || additions.Contains(Guid.Empty) || removeFromCollection == Guid.Empty
            || (removeFromCollection is { } removed ? additions.Contains(removed) : additions.Length == 0))
            throw new VaultInputException();

        var fingerprints = new Dictionary<Guid, (bool Personal, string Content)>(targets.Length);
        long epoch;
        lock (_state)
        {
            epoch = _itemAccessEpoch;
            foreach (var (id, revision) in targets)
            {
                var personal = FindCipher(id).Text("organizationId") is null;
                var cipher = ReadSource(id, revision, personal);
                fingerprints.Add(id, (personal, EditFingerprint(cipher)));
            }
        }

        var personalTargets = targets.Where(target => fingerprints[target.Id].Personal).ToArray();
        var sharedTargets = targets.Where(target => !fingerprints[target.Id].Personal).ToArray();
        if (sharedTargets.Length == 0 || personalTargets.Length > 0 && additions.Length == 0)
            throw new VaultInputException();

        return WithAccessAsync(async token =>
        {
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            lock (_state)
            {
                foreach (var target in personalTargets) _ = ValidateSource(target);
                if (personalTargets.Length > 0)
                {
                    var userKey = RequireVaultKey();
                    try { CryptographicOperations.ZeroMemory(OrganizationDestinationKey(organization, additions, userKey)); }
                    finally { CryptographicOperations.ZeroMemory(userKey); }
                }
                ValidateSharedTargets();
            }

            var wrote = false;
            var attempted = false;
            var sharedNeedsRefresh = false;
            try
            {
                foreach (var target in personalTargets)
                {
                    lock (_state) _ = ValidateSource(target);
                    await TransferOwnershipAsync(token, target.Id, organization, additions, fingerprints[target.Id].Content, epoch,
                        cancellation, () => attempted = true).ConfigureAwait(false);
                    wrote = true;
                    attempted = false;
                }

                if (additions.Length > 0) await WriteCollectionsAsync(additions, remove: false).ConfigureAwait(false);
                if (removeFromCollection is { } collection)
                    await WriteCollectionsAsync([collection], remove: true).ConfigureAwait(false);
            }
            catch (Exception error) when ((wrote || attempted && !WasRejected(error))
                && error is (VaultInputException or BitwardenException or HttpRequestException or OperationCanceledException
                    or CryptographicException or FormatException or IOException or UnauthorizedAccessException))
            {
                throw new VaultCollectionAssignmentIncompleteException(error);
            }
            finally
            {
                if (sharedNeedsRefresh)
                    foreach (var target in sharedTargets) ForgetOwnershipSource(target.Id);
            }

            await RefreshAfterOwnershipWriteAsync(token, cancellation).ConfigureAwait(false);
            return true;

            async Task WriteCollectionsAsync(Guid[] collections, bool remove)
            {
                lock (_state) ValidateSharedTargets();
                cancellation.ThrowIfCancellationRequested();
                var payload = new JsonObject
                {
                    ["organizationId"] = organization,
                    ["cipherIds"] = GuidArray(sharedTargets.Select(target => target.Id)),
                    ["collectionIds"] = GuidArray(collections),
                    ["removeCollections"] = remove,
                };
                attempted = true;
                try
                {
                    await _client.SendAsync(_account, token, HttpMethod.Post, "ciphers/bulk-collections", payload, cancellation,
                        expectJson: false).ConfigureAwait(false);
                }
                catch (Exception error) when (!WasRejected(error))
                {
                    sharedNeedsRefresh = true;
                    throw;
                }
                sharedNeedsRefresh = wrote = true;
                attempted = false;
            }
        }, cancellation, allowV2: true, accessEpoch: epoch);

        static bool WasRejected(Exception error) => error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
            or HttpRequestException { StatusCode: >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError };

        JsonElement ReadSource(Guid id, DateTimeOffset? revision, bool personal)
        {
            var cipher = RequireOwnershipSource(id, personal);
            if (ItemDate(cipher.Text("revisionDate")) != revision || cipher.Text("archivedDate") is not null
                || !personal && (!Guid.TryParse(cipher.Text("organizationId"), out var owner) || owner != organization))
                throw new VaultInputException();
            return cipher;
        }

        JsonElement ValidateSource((Guid Id, DateTimeOffset? Revision) target)
        {
            if (epoch != _itemAccessEpoch) throw new VaultInputException();
            var expected = fingerprints[target.Id];
            var cipher = ReadSource(target.Id, target.Revision, expected.Personal);
            if (EditFingerprint(cipher) != expected.Content) throw new VaultInputException();
            return cipher;
        }

        void ValidateSharedTargets()
        {
            var collectionRecords = _snapshot.Body.Array("collections")
                .Where(collection => Guid.TryParse(collection.Text("id"), out _))
                .GroupBy(collection => Guid.Parse(collection.Text("id")!)).Where(group => group.Count() == 1)
                .ToDictionary(group => group.Key, group => group.Single());
            bool IsDefault(Guid id) => collectionRecords.GetValueOrDefault(id).Number("type") == 1;
            var addsDefault = additions.Any(IsDefault);
            foreach (var id in removeFromCollection is { } from ? additions.Append(from) : additions)
            {
                var collection = collectionRecords.GetValueOrDefault(id);
                if (!CanReassignCollection(collection) || !Guid.TryParse(collection.Text("organizationId"), out var owner)
                    || owner != organization) throw new VaultInputException();
            }

            foreach (var target in sharedTargets)
            {
                var cipher = ValidateSource(target);
                var current = CollectionIds(cipher);
                if (removeFromCollection is { } from && !current.Contains(from)
                    || addsDefault && current.Length > 0 && !current.Any(IsDefault)
                    || current.Union(additions).Count() > 500) throw new VaultInputException();
            }
        }
    }

    private async Task TransferOwnershipAsync(string token, Guid id, Guid organization, IReadOnlyList<Guid> collections,
        string fingerprint, long epoch, CancellationToken cancellation, Action? beforeShare = null)
    {
        ValidateTransferState(id, organization, collections, fingerprint, epoch);
        var upgraded = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            string? legacy;
            lock (_state)
            {
                var cipher = RequireOwnershipSource(id, personal: true);
                legacy = cipher.Array("attachments")
                    .FirstOrDefault(attachment => string.IsNullOrEmpty(attachment.Text("key"))).Text("id");
                if (_v2Keys is not null && legacy is not null) throw new VaultInputException();
            }
            if (legacy is null) break;
            if (!upgraded.Add(legacy)) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            await UpgradeLegacyAttachmentAsync(token, id, legacy, fingerprint, epoch, cancellation).ConfigureAwait(false);
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            ValidateTransferState(id, organization, collections, fingerprint, epoch);
        }

        JsonObject payload;
        lock (_state)
        {
            var cipher = RequireOwnershipSource(id, personal: true);
            var userKey = RequireVaultKey();
            byte[]? sourceKey = null;
            byte[]? destinationKey = null;
            var itemKey = RandomNumberGenerator.GetBytes(64);
            try
            {
                destinationKey = OrganizationDestinationKey(organization, collections, userKey);
                sourceKey = ItemKey(cipher, userKey);
                var fieldKey = sourceKey ?? userKey;
                payload = CopyProperties(cipher, EditableRequestFields);
                payload.Remove("collectionIds");
                if (BitwardenCipherBlob.IsPresent(cipher))
                {
                    var type = cipher.Number("type");
                    using var blob = BitwardenCipherBlob.Open(cipher.Text("data")!, fieldKey, TypeNames[type - 1]);
                    var clear = blob.CloneContent();
                    if (clear.Any(field => field.Key is not ("name" or "notes" or "fields" or "passwordHistory" or "typeData")))
                        throw new VaultInputException();
                    WritePlainBlobContent(payload, clear, type);
                    TransformItem(payload, itemKey, encrypt: true);
                }
                else
                {
                    if (_v2Keys is not null && fieldKey.Length == 32) throw new VaultInputException();
                    ReencryptOwnershipFields(payload, fieldKey, itemKey, requireAuthenticated: _v2Keys is not null);
                }
                payload["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, destinationKey);
                payload["organizationId"] = organization.ToString();
                payload["encryptedFor"] = _snapshot.UserId;
                payload["lastKnownRevisionDate"] = cipher.Text("revisionDate");
                var attachments = new JsonObject();
                foreach (var attachment in cipher.Array("attachments"))
                {
                    var attachmentId = attachment.Text("id");
                    if (!ValidAttachmentId(attachmentId) || attachments.ContainsKey(attachmentId!)) throw new VaultInputException();
                    var wrappedFileKey = attachment.Text("key") ?? throw new VaultInputException();
                    var encryptedName = attachment.Text("fileName") ?? throw new VaultInputException();
                    if (_v2Keys is not null && (wrappedFileKey.StartsWith("0.", StringComparison.Ordinal)
                        || encryptedName.StartsWith("0.", StringComparison.Ordinal))) throw new VaultInputException();
                    var fileKey = BitwardenCrypto.UnwrapSymmetricKey(wrappedFileKey, fieldKey);
                    try
                    {
                        if (fileKey.Length != 64) throw new VaultInputException();
                        attachments[attachmentId!] = new JsonObject
                        {
                            ["fileName"] = EncryptVaultText(BitwardenCrypto.DecryptText(encryptedName, fieldKey)
                                ?? throw new VaultInputException(), itemKey),
                            ["key"] = BitwardenCrypto.WrapSymmetricKey(fileKey, itemKey),
                        };
                    }
                    finally { CryptographicOperations.ZeroMemory(fileKey); }
                }
                if (attachments.Count > 0) payload["attachments2"] = attachments;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(userKey); CryptographicOperations.ZeroMemory(itemKey);
                if (sourceKey is not null) CryptographicOperations.ZeroMemory(sourceKey);
                if (destinationKey is not null) CryptographicOperations.ZeroMemory(destinationKey);
            }
        }
        cancellation.ThrowIfCancellationRequested();
        ValidateTransferState(id, organization, collections, fingerprint, epoch);
        beforeShare?.Invoke();
        try { await _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{id}/share", new JsonObject
        {
            ["cipher"] = payload, ["collectionIds"] = GuidArray(collections),
        }, cancellation, expectJson: false).ConfigureAwait(false); }
        finally { ForgetOwnershipSource(id); }
    }

    private JsonElement RequireOwnershipSource(Guid id, bool personal)
    {
        var cipher = FindCipher(id);
        if (_key is null || !CanReadSecrets(cipher) || !CanEditVaultItem(cipher, cipher.Number("type"))
            || cipher.Text("deletedDate") is not null || (cipher.Text("organizationId") is null) != personal
            || personal && cipher.Text("archivedDate") is not null) throw new VaultInputException();
        return cipher;
    }

    private async Task RefreshOwnershipSnapshotAsync(string token, CancellationToken cancellation)
    {
        long epoch;
        bool modern;
        lock (_state)
        {
            epoch = _itemAccessEpoch;
            modern = _v2Keys is not null;
        }
        var result = await _client.FetchAuthenticatedVaultAsync(_account, token, modern, cancellation).ConfigureAwait(false);
        ApplySnapshot(result.Snapshot, result.Keys, epoch, cancellation);
    }

    private async Task RefreshAfterOwnershipWriteAsync(string token, CancellationToken cancellation)
    {
        try { await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false); }
        catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException)
        { throw new VaultOperationCommittedException(error); }
    }

    private void ForgetOwnershipSource(Guid id)
    {
        lock (_state)
        {
            if (_cipherIndex.Remove(id)) _cipherChangesSinceSync++;
            InvalidateItemAccess(id);
            ClearAdvancedSearchIndexLocked();
            _revision++;
        }
    }

    private void ValidateTransferState(Guid id, Guid organization, IReadOnlyList<Guid> collections, string fingerprint, long epoch)
    {
        lock (_state)
        {
            if (epoch != _itemAccessEpoch || EditFingerprint(RequireOwnershipSource(id, personal: true)) != fingerprint)
                throw new VaultInputException();
            var userKey = RequireVaultKey();
            try { CryptographicOperations.ZeroMemory(OrganizationDestinationKey(organization, collections, userKey)); }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }
    }

    private JsonElement FindCollection(Guid id)
    {
        var matches = _snapshot.Body.Array("collections").Where(collection => Guid.TryParse(collection.Text("id"), out var current)
            && current == id).Take(2).ToArray();
        return matches.Length == 1 ? matches[0] : default;
    }

    private void ValidateCollectionChanges(JsonElement cipher, IReadOnlyList<Guid> selected)
    {
        if (selected.Count > 500 || selected.Distinct().Count() != selected.Count) throw new VaultInputException();
        var current = CollectionIds(cipher).ToHashSet();
        var next = selected.ToHashSet();
        var owner = Guid.Parse(cipher.Text("organizationId")!);
        foreach (var id in current.Except(next).Concat(next.Except(current)))
        {
            var collection = FindCollection(id);
            if (!Guid.TryParse(collection.Text("organizationId"), out var organization) || organization != owner
                || !CanReassignCollection(collection)) throw new VaultInputException();
        }
        if (current.Count > 0 && !current.Any(id => FindCollection(id).Number("type") == 1)
            && selected.Any(id => FindCollection(id).Number("type") == 1)) throw new VaultInputException();
    }

    private static bool CanReassignCollection(JsonElement collection) => CanAddToCollection(collection)
        && collection.Field("hidePasswords").ValueKind is JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined;

    private static JsonArray GuidArray(IEnumerable<Guid> ids) => new(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());

    private static void ReencryptOwnershipFields(JsonObject payload, byte[] oldKey, byte[] newKey, bool requireAuthenticated)
    {
        foreach (var property in new[] { "name", "notes" }.Concat(SecretParts))
            if (payload[property] is { } node) Transform(node, replacement => payload[property] = replacement);
        void Transform(JsonNode node, Action<JsonNode?> replace)
        {
            if (node is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 2 && text[1] == '.' && char.IsAsciiDigit(text[0]))
            {
                if (text[0] is not ('0' or '2' or '7') || requireAuthenticated && text[0] == '0')
                    throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
                var clear = BitwardenCrypto.DecryptTextBytes(text, oldKey);
                try { replace(JsonValue.Create(BitwardenCrypto.EncryptText(clear, newKey))); }
                finally { CryptographicOperations.ZeroMemory(clear); }
            }
            else if (node is JsonObject fields)
            {
                foreach (var pair in fields.ToArray()) if (pair.Value is { } child) Transform(child, replacement => fields[pair.Key] = replacement);
            }
            else if (node is JsonArray array)
            {
                for (var i = 0; i < array.Count; i++) { var index = i; if (array[index] is { } child) Transform(child, replacement => array[index] = replacement); }
            }
        }
    }

    private async Task UpgradeLegacyAttachmentAsync(string token, Guid id, string attachment, string fingerprint, long epoch,
        CancellationToken cancellation)
    {
        if (!ValidAttachmentId(attachment)) throw new VaultInputException();
        byte[]? legacyKey = null;
        string fileName;
        var fileKey = RandomNumberGenerator.GetBytes(64);
        string? allocated = null;
        try
        {
            lock (_state)
            {
                var cipher = RequireOwnershipSource(id, personal: true);
                if (epoch != _itemAccessEpoch || EditFingerprint(cipher) != fingerprint) throw new VaultInputException();
                var record = cipher.Array("attachments").Single(a => a.Text("id") == attachment);
                // Legacy v1 file bytes were encrypted with the user key, including
                // projects which were subsequently upgraded to a per-project key.
                legacyKey = RequireVaultKey();
                byte[]? itemKey = null;
                try
                {
                    itemKey = ItemKey(cipher, legacyKey);
                    fileName = BitwardenCrypto.DecryptText(record.Text("fileName"), itemKey ?? legacyKey) ?? throw new VaultInputException();
                }
                finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
            }
            var location = await _client.SendAsync(_account, token, HttpMethod.Get, $"ciphers/{id}/attachment/{attachment}", null, cancellation).ConfigureAwait(false);
            if (location.Text("id") != attachment) throw new VaultInputException();
            await using var source = await _client.FetchAttachmentFileAsync(_account, location.Text("url"), cancellation).ConfigureAwait(false);
            await using var encrypted = await SendFile.ReencryptAsync(source, legacyKey, fileKey, cancellation).ConfigureAwait(false);
            JsonObject payload;
            lock (_state)
            {
                var cipher = RequireOwnershipSource(id, personal: true);
                if (epoch != _itemAccessEpoch || EditFingerprint(cipher) != fingerprint) throw new VaultInputException();
                var userKey = RequireVaultKey();
                byte[]? itemKey = null;
                try
                {
                    itemKey = ItemKey(cipher, userKey);
                    payload = new JsonObject
                    {
                        ["fileName"] = EncryptVaultText(fileName, itemKey ?? userKey),
                        ["key"] = BitwardenCrypto.WrapSymmetricKey(fileKey, itemKey ?? userKey),
                        ["fileSize"] = encrypted.Length, ["lastKnownRevisionDate"] = cipher.Text("revisionDate"),
                    };
                }
                finally { CryptographicOperations.ZeroMemory(userKey); if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
            }
            cancellation.ThrowIfCancellationRequested();
            var allocation = await _client.SendAsync(_account, token, HttpMethod.Post, $"ciphers/{id}/attachment/v2", payload, cancellation).ConfigureAwait(false);
            allocated = allocation.Text("attachmentId");
            if (!ValidAttachmentId(allocated)) throw new VaultInputException();
            lock (_state) if (_key is null || epoch != _itemAccessEpoch) throw new VaultInputException();
            cancellation.ThrowIfCancellationRequested();
            await _client.UploadAttachmentFileAsync(_account, token, id, allocated!, allocation, encrypted, cancellation).ConfigureAwait(false);
            // Keep the uploaded copy if deleting the old file fails. The original
            // file is never removed before its encrypted replacement is uploaded.
            allocated = null;
            lock (_state) if (_key is null || epoch != _itemAccessEpoch) throw new VaultInputException();
            cancellation.ThrowIfCancellationRequested();
            await _client.SendAsync(_account, token, HttpMethod.Delete, $"ciphers/{id}/attachment/{attachment}", null, cancellation, expectJson: false).ConfigureAwait(false);
        }
        finally
        {
            if (legacyKey is not null) CryptographicOperations.ZeroMemory(legacyKey);
            CryptographicOperations.ZeroMemory(fileKey);
            if (ValidAttachmentId(allocated))
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try { await _client.SendAsync(_account, token, HttpMethod.Delete, $"ciphers/{id}/attachment/{allocated}", null, cleanup.Token, expectJson: false).ConfigureAwait(false); }
                catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException) { }
            }
        }
    }
}
