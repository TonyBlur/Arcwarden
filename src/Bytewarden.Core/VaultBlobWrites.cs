using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private bool WritesPersonalBlobs => _accountSecurityVersion >= 2;

    public bool CanCreatePersonalBlobItems
    {
        get { lock (_state) return WritesPersonalBlobs && !_offline && AllowsPersonalOwnership; }
    }

    private bool CanEditVaultItem(JsonElement cipher, int type) => _v2Keys is null ? CanEdit(cipher, type)
        : WritesPersonalBlobs && IsSupportedItemType(type) && cipher.Text("organizationId") is null
            && HasEditPermission(cipher) && BitwardenCipherBlob.IsPresent(cipher);

    private Task<Guid> CreatePersonalBlobAsync(VaultEditDraft draft, string name, CancellationToken cancellation, bool requireId)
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
                    || draft.CollectionIds is { Count: > 0 }) throw new VaultInputException();
                accessEpoch = _itemAccessEpoch;
                var type = new JsonObject { ["type"] = TypeNames[draft.Type - 1] };
                if (draft.Type == 2) type["secureNoteType"] = 0;
                if (draft.CloneSource is { } source)
                {
                    var original = FindCipher(source);
                    if (!CanReadSecrets(original) || !CanEditVaultItem(original, draft.Type) || original.Text("deletedDate") is not null
                        || original.Number("type") != draft.Type || original.Text("revisionDate") != draft.Revision)
                        throw new VaultInputException();
                    using var content = OpenCipherContent(original, vaultKey, draft.Type);
                    if (draft.Type == 1)
                        foreach (var (property, value) in CopyProperties(content.TypeData(1), ["autofillOnPageLoad", "httpAuthenticationEnabled"]))
                            type[property] = value?.DeepClone();
                }
                var blob = new JsonObject { ["name"] = name, ["typeData"] = type };
                ApplyBlobDraft(blob, type, draft, name);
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
        return SendCreatedItemAsync(draft, payload, cancellation, requireId, allowV2: true, accessEpoch: accessEpoch);
    }

    private Task UpdatePersonalBlobAsync(VaultEditDraft draft, string name, CancellationToken cancellation)
    {
        var vaultKey = RequireVaultKey();
        byte[]? itemKey = null;
        JsonObject payload;
        long accessEpoch;
        try
        {
            lock (_state)
            {
                var cipher = FindCipher(draft.Id);
                if (!CanReadSecrets(cipher) || !CanEditVaultItem(cipher, draft.Type) || cipher.Number("type") != draft.Type
                    || (cipher.Text("revisionDate") != draft.Revision && draft.ContentFingerprint != EditFingerprint(cipher))
                    || draft.OrganizationId is not null || draft.CollectionIds is { Count: > 0 })
                    throw new VaultInputException();
                accessEpoch = _itemAccessEpoch;
                itemKey = ItemKey(cipher, vaultKey);
                var key = itemKey ?? vaultKey;
                using var blob = BitwardenCipherBlob.Open(cipher.Text("data")!, key, TypeNames[draft.Type - 1]);
                var edited = blob.CloneContent();
                var type = edited["typeData"]!.AsObject();
                ApplyBlobDraft(edited, type, draft, name);
                RecordPasswordChanges(blob.Content, blob.TypeData, edited, type, draft, key: null);
                payload = PersonalBlobPayload(draft, cipher, vaultKey, cipher.Text("key"),
                    BitwardenCipherBlob.Seal(edited, key));
            }
        }
        finally
        {
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }

        return WriteVaultRequestAsync(HttpMethod.Put, $"ciphers/{draft.Id}", payload, cancellation, allowV2: true, accessEpoch: accessEpoch);
    }

    private JsonObject PersonalBlobPayload(VaultEditDraft draft, JsonElement original, byte[] vaultKey, string? itemKey, string data)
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
                attachments[id!] = CopyProperties(attachment, ["fileName", "key"]);
            }
            payload["attachments2"] = attachments;
        }

        return payload;
    }

    private static void ApplyBlobDraft(JsonObject blob, JsonObject type, VaultEditDraft draft, string name)
    {
        SetProperty(blob, "name", name.Trim());
        if (draft.Fields.TryGetValue("notes", out var notes)) SetProperty(blob, "notes", notes);
        foreach (var field in TypeFields[draft.Type - 1])
            if (draft.Fields.TryGetValue(field, out var value))
                SetProperty(type, field == "keyFingerprint" ? "fingerprint" : field, value);
        if (draft.CustomFields is { } fields) ApplyCustomFields(blob, fields, key: null);
        if (draft.Type != 1) return;
        if (draft.Websites is { } websites) ApplyWebsites(type, websites, key: null);
        else if (draft.Fields.TryGetValue("uri", out var uri)) ReplacePrimaryUri(type, uri.Trim(), key: null);
        if (draft.RemovedPasskeys is not { Count: > 0 } removed) return;
        if (Property(type, "fido2Credentials") is not JsonArray passkeys
            || removed.Any(index => index < 0 || index >= passkeys.Count)) throw new VaultInputException();
        foreach (var index in removed.OrderDescending()) passkeys.RemoveAt(index);
    }
}
