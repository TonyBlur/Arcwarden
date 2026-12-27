using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private bool WritesPersonalBlobs => _accountSecurityVersion >= 2;

    public bool CanCreatePersonalBlobItems
    {
        get { lock (_state) return WritesPersonalBlobs && AllowsPersonalOwnership; }
    }

    private bool CanEditVaultItem(JsonElement cipher, int type)
    {
        if (_v2Keys is null) return CanEdit(cipher, type);
        if (cipher.Field("organizationId").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
            return Guid.TryParse(cipher.Text("organizationId"), out var organization)
                && SupportsOrganizationWrites(organization) && CanEdit(cipher, type);
        return WritesPersonalBlobs && IsSupportedItemType(type)
            && (BitwardenCipherBlob.IsPresent(cipher) ? HasEditPermission(cipher) : CanEdit(cipher, type));
    }

    private Task<Guid> CreatePersonalBlobAsync(VaultEditDraft draft, string name, CancellationToken cancellation, bool requireId, SitePasskeyWrite? sitePasskey)
    {
        var vaultKey = RequireVaultKey();
        var itemKey = RandomNumberGenerator.GetBytes(64);
        JsonObject payload;
        long accessEpoch;
        try
        {
            lock (_state)
            {
                if (_key is null || !CanCreatePersonalBlobItems || draft.OrganizationId is not null
                    || sitePasskey is { } registration && registration.Epoch != _itemAccessEpoch
                    || draft.CollectionIds is { Count: > 0 }) throw new VaultInputException();
                accessEpoch = _itemAccessEpoch;
                var type = new JsonObject { ["type"] = TypeNames[draft.Type - 1] };
                if (draft.Type == 2) type["secureNoteType"] = 0;
                if (draft.CloneSource is { } source)
                {
                    var original = FindCipher(source);
                    if (!CloneSourceMatches(original, draft.Type, draft.Revision, draft.ContentFingerprint))
                        throw new VaultInputException();
                    using var content = OpenCipherContent(original, vaultKey, draft.Type);
                    if (!content.IsBlob && !content.HasAuthenticatedFieldKey) throw new VaultInputException();
                    if (draft.Type == 1)
                        foreach (var (property, value) in CopyProperties(content.TypeData(1), ["autofillOnPageLoad", "httpAuthenticationEnabled"]))
                            type[property] = value?.DeepClone();
                }
                var blob = new JsonObject { ["name"] = name, ["typeData"] = type };
                ApplyBlobDraft(blob, type, draft, name);
                if (sitePasskey is not null) ApplySitePasskey(type, sitePasskey, encryptionKey: null);
                if (draft.Type == 5)
                    foreach (var field in new[] { "privateKey", "publicKey", "fingerprint" })
                        if (type[field] is null) type[field] = "";
                var wrapped = BitwardenCrypto.WrapSymmetricKey(itemKey, vaultKey);
                payload = PersonalBlobPayload(draft, default, vaultKey, wrapped,
                    BitwardenCipherBlob.Seal(blob, itemKey));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        return SendCreatedItemAsync(draft, payload, cancellation, requireId, allowV2: true, accessEpoch: accessEpoch,
            allowOffline: sitePasskey is null);
    }

    private Task UpdatePersonalBlobAsync(VaultEditDraft draft, string name, CancellationToken cancellation, SitePasskeyWrite? sitePasskey)
    {
        var vaultKey = RequireVaultKey();
        byte[]? itemKey = null, replacementKey = null;
        ArrayBufferWriter<byte>? legacyBuffer = null;
        JsonObject payload;
        long accessEpoch;
        try
        {
            lock (_state)
            {
                var cipher = FindCipher(draft.Id);
                var existingType = cipher.Number("type");
                var typeChanged = existingType != draft.Type;
                if (!CanReadSecrets(cipher) || !CanEditVaultItem(cipher, existingType) || !IsSupportedItemType(draft.Type)
                    || (typeChanged && sitePasskey is not null)
                    || sitePasskey is { } registration && registration.Epoch != _itemAccessEpoch
                    || sitePasskey is SitePasskeyCounterWrite counter && !counter.Matches(cipher)
                    || (cipher.Text("revisionDate") != draft.Revision && draft.ContentFingerprint != EditFingerprint(cipher))
                    || draft.OrganizationId is not null || draft.CollectionIds is { Count: > 0 })
                    throw new VaultInputException();
                accessEpoch = _itemAccessEpoch;
                itemKey = ItemKey(cipher, vaultKey);
                var key = itemKey ?? vaultKey;
                var existingBlob = BitwardenCipherBlob.IsPresent(cipher);
                if (!existingBlob && key.Length == 32) throw new VaultInputException();
                using var blob = existingBlob ? BitwardenCipherBlob.Open(cipher.Text("data")!, key, TypeNames[existingType - 1]) : null;
                var edited = blob?.CloneContent() ?? MigrateLegacyContent(cipher, key, existingType);
                using var legacy = existingBlob ? null : SnapshotMigrationContent(edited, legacyBuffer = new());
                var previous = blob?.Content ?? legacy!.RootElement;
                if (typeChanged && existingType == 1 && previous.Object("typeData").Array("fido2Credentials").Any())
                    throw new VaultInputException();
                JsonObject type;
                if (typeChanged)
                {
                    type = new JsonObject { ["type"] = TypeNames[draft.Type - 1] };
                    if (draft.Type == 2) type["secureNoteType"] = 0;
                    edited["typeData"] = type;
                }
                else
                {
                    type = edited["typeData"]!.AsObject();
                }
                var onlyCounter = sitePasskey is SitePasskeyCounterWrite;
                if (!onlyCounter) ApplyBlobDraft(edited, type, draft, name, typeChanged);
                if (typeChanged && draft.Type == 5)
                    foreach (var field in new[] { "privateKey", "publicKey", "fingerprint" })
                        if (type[field] is null) type[field] = "";
                if (sitePasskey is not null) ApplySitePasskey(type, sitePasskey, encryptionKey: null);
                if (!onlyCounter) RecordPasswordChanges(previous, existingType == 1 ? previous.Object("typeData") : default, edited, draft.Type == 1 ? type : null, draft, key: null);
                // Older field-based records without an item key used the user key.
                if (!existingBlob && itemKey is null)
                    replacementKey = RandomNumberGenerator.GetBytes(64);
                var wrapped = replacementKey is null ? cipher.Text("key") : BitwardenCrypto.WrapSymmetricKey(replacementKey, vaultKey);
                var sealedData = BitwardenCipherBlob.Seal(edited, replacementKey ?? key);
                if (sitePasskey is SitePasskeyCounterWrite counted) counted.EncryptedReceipt = sealedData;
                payload = PersonalBlobPayload(draft, cipher, vaultKey, wrapped, sealedData,
                    replacementKey is null ? null : (key, replacementKey));
            }
        }
        finally
        {
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
            if (replacementKey is not null) CryptographicOperations.ZeroMemory(replacementKey);
            legacyBuffer?.Clear();
            CryptographicOperations.ZeroMemory(vaultKey);
        }

        if (sitePasskey is SitePasskeyCounterWrite expected)
        {
            return WithAccessAsync(token =>
            {
                lock (_state)
                {
                    var current = FindCipher(draft.Id);
                    if (!expected.Matches(current) || !CanUseSitePasskey(current)
                        || !CanEditVaultItem(current, draft.Type)) throw new VaultInputException();
                }
                cancellation.ThrowIfCancellationRequested();
                return _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{draft.Id}", payload,
                    cancellation, expectJson: false);
            }, cancellation, allowV2: true, accessEpoch: accessEpoch);
        }

        return SendPersonalBlobUpdateAsync(draft.Id, payload, cancellation, accessEpoch);
    }

    private async Task SendPersonalBlobUpdateAsync(Guid id, JsonObject payload, CancellationToken cancellation, long accessEpoch)
    {
        if (IsOffline)
        {
            CommitOfflineUpdate(id, payload, allowV2: true, accessEpoch, isPersonalBlob: true);
            return;
        }
        try
        {
            await WriteVaultRequestAsync(HttpMethod.Put, $"ciphers/{id}", payload, cancellation, allowV2: true, accessEpoch: accessEpoch).ConfigureAwait(false);
        }
        catch (Exception error) when (IsNetworkFailure(error, cancellation))
        {
            CommitOfflineUpdate(id, payload, allowV2: true, accessEpoch, isPersonalBlob: true);
        }
    }

    private static JsonDocument SnapshotMigrationContent(JsonObject content, ArrayBufferWriter<byte> buffer)
    {
        using (var writer = new Utf8JsonWriter(buffer)) content.WriteTo(writer);
        return JsonDocument.Parse(buffer.WrittenMemory);
    }

    private JsonObject PersonalBlobPayload(VaultEditDraft draft, JsonElement original, byte[] vaultKey, string? itemKey,
        string data, (byte[] Previous, byte[] Next)? attachmentKeys = null)
    {
        var payload = CopyProperties(original, ["favorite", "reprompt", "archivedDate"]);
        payload["encryptedFor"] = _snapshot.UserId;
        payload["encryptedByKeyId"] = BitwardenCoseCrypto.KeyId(vaultKey);
        payload["type"] = draft.Type;
        payload["folderId"] = draft.FolderId;
        payload["key"] = itemKey;
        payload["data"] = data;
        if (draft.Favorite is { } favorite) payload["favorite"] = favorite;
        if (draft.RequireMasterPassword is { } reprompt) payload["reprompt"] = reprompt ? 1 : 0;
        if (original.Text("revisionDate") is { } revision) payload["lastKnownRevisionDate"] = revision;

        if (original.Field("attachments").ValueKind == JsonValueKind.Array)
        {
            var attachments = new JsonObject();
            foreach (var attachment in original.Array("attachments"))
            {
                var id = attachment.Text("id");
                if (!ValidAttachmentId(id) || attachments.ContainsKey(id!)) throw new VaultInputException();
                attachments[id!] = attachmentKeys is { } keys
                    ? RewrapAttachmentMetadata(attachment, keys.Previous, keys.Next)
                    : CopyProperties(attachment, ["fileName", "key"]);
            }
            payload["attachments2"] = attachments;
        }

        return payload;
    }

    private static void SetChangedText(JsonObject target, string property, string text)
    {
        var existing = Property(target, property);
        if (existing is JsonValue value && value.TryGetValue<string>(out var previous) ? previous == text
            : existing is null && text.Length == 0) return;
        SetProperty(target, property, text);
    }

    private static void ApplyBlobDraft(JsonObject blob, JsonObject type, VaultEditDraft draft, string name, bool typeChanged = false)
    {
        SetProperty(blob, "name", name.Trim());
        if (draft.Fields.TryGetValue("notes", out var notes)) SetChangedText(blob, "notes", notes);
        var fieldsToWrite = !typeChanged && draft is { Type: 5, Id: var id } && id != Guid.Empty ? Array.Empty<string>() : TypeFields[draft.Type - 1];
        foreach (var field in fieldsToWrite)
            if (draft.Fields.TryGetValue(field, out var value))
                SetChangedText(type, field == "keyFingerprint" ? "fingerprint" : field, value);
        if (draft.CustomFields is { } fields) ApplyCustomFields(blob, fields, key: null);
        if (draft.Type != 1) return;
        if (draft.Websites is { } websites) ApplyWebsites(type, websites, key: null);
        else if (draft.Fields.TryGetValue("uri", out var uri)) ReplacePrimaryUri(type, uri.Trim(), key: null);
        if (typeChanged || draft.RemovedPasskeys is not { Count: > 0 } removed) return;
        if (Property(type, "fido2Credentials") is not JsonArray passkeys
            || removed.Any(index => index < 0 || index >= passkeys.Count)) throw new VaultInputException();
        foreach (var index in removed.OrderDescending()) passkeys.RemoveAt(index);
    }
}
