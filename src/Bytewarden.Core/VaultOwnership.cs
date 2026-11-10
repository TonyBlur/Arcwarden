using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed class VaultOperationCommittedException(Exception inner) : Exception("The change was saved; synchronization failed.", inner);

public sealed partial class VaultSession
{
    public Task UpdateItemCollectionsAsync(Guid id, DateTimeOffset? revision, IReadOnlyList<Guid> collections,
        CancellationToken cancellation)
    {
        if (collections.Count > 500) throw new VaultInputException();
        collections = collections.ToArray();
        string fingerprint;
        long epoch;
        lock (_state)
        {
            var cipher = RequireOwnershipSource(id, personal: false);
            if (ItemDate(cipher.Text("revisionDate")) != revision) throw new VaultInputException();
            fingerprint = EditFingerprint(cipher); epoch = _itemAccessEpoch;
        }
        return WithAccessAsync(async token =>
        {
            await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            JsonObject payload;
            lock (_state)
            {
                var cipher = RequireOwnershipSource(id, personal: false);
                if (epoch != _itemAccessEpoch || EditFingerprint(cipher) != fingerprint) throw new VaultInputException();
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
        }, cancellation);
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
            ValidateTransferState(id, organization, collections, fingerprint, epoch);
            var upgraded = new HashSet<string>(StringComparer.Ordinal);
            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                string? legacy;
                lock (_state)
                    legacy = RequireOwnershipSource(id, personal: true).Array("attachments")
                        .FirstOrDefault(attachment => string.IsNullOrEmpty(attachment.Text("key"))).Text("id");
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
                    payload = CopyProperties(cipher, EditableRequestFields);
                    payload.Remove("collectionIds");
                    ReencryptOwnershipFields(payload, sourceKey ?? userKey, itemKey);
                    payload["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, destinationKey);
                    payload["organizationId"] = organization.ToString();
                    payload["lastKnownRevisionDate"] = cipher.Text("revisionDate");
                    var attachments = new JsonObject();
                    foreach (var attachment in cipher.Array("attachments"))
                    {
                        var attachmentId = attachment.Text("id");
                        if (!ValidAttachmentId(attachmentId) || attachments.ContainsKey(attachmentId!)) throw new VaultInputException();
                        var fileKey = BitwardenCrypto.UnwrapSymmetricKey(attachment.Text("key") ?? throw new VaultInputException(), sourceKey ?? userKey);
                        try
                        {
                            if (fileKey.Length != 64) throw new VaultInputException();
                            attachments[attachmentId!] = new JsonObject
                            {
                                ["fileName"] = EncryptVaultText(BitwardenCrypto.DecryptText(attachment.Text("fileName"), sourceKey ?? userKey)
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
            try { await _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{id}/share", new JsonObject
            {
                ["cipher"] = payload, ["collectionIds"] = GuidArray(collections),
            }, cancellation, expectJson: false).ConfigureAwait(false); }
            finally { ForgetOwnershipSource(id); }
            await RefreshAfterOwnershipWriteAsync(token, cancellation).ConfigureAwait(false);
            return true;
        }, cancellation);
    }

    private JsonElement RequireOwnershipSource(Guid id, bool personal)
    {
        var cipher = FindCipher(id);
        if (_key is null || !CanReadSecrets(cipher) || !CanEdit(cipher, cipher.Number("type")) || cipher.Text("deletedDate") is not null
            || (cipher.Text("organizationId") is null) != personal) throw new VaultInputException();
        return cipher;
    }

    private async Task RefreshOwnershipSnapshotAsync(string token, CancellationToken cancellation) =>
        ApplySnapshot(await _client.FetchVaultAsync(_account, token, cancellation).ConfigureAwait(false), keys: null);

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
            if (_snapshot.Body.ValueKind == JsonValueKind.Object)
            {
                var body = JsonNode.Parse(_snapshot.Body.GetRawText())!.AsObject();
                if (body["ciphers"] is JsonArray ciphers)
                    for (var index = ciphers.Count - 1; index >= 0; index--)
                        if (Guid.TryParse(ciphers[index]?["id"]?.ToString(), out var existing) && existing == id) ciphers.RemoveAt(index);
                using var document = JsonDocument.Parse(body.ToJsonString());
                _snapshot = new VaultSnapshot(_snapshot.UserId, document.RootElement.Clone());
            }
            _cipherIndex.Remove(id);
            _itemGrantCounts.Remove(id);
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

    private static void ReencryptOwnershipFields(JsonObject payload, byte[] oldKey, byte[] newKey)
    {
        foreach (var property in new[] { "name", "notes" }.Concat(SecretParts))
            if (payload[property] is { } node) Transform(node, replacement => payload[property] = replacement);
        void Transform(JsonNode node, Action<JsonNode?> replace)
        {
            if (node is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 2 && text[1] == '.' && char.IsAsciiDigit(text[0]))
            {
                if (text[0] is not ('0' or '2' or '7')) throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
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
