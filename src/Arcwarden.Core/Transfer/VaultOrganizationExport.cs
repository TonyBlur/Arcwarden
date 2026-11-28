using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    public async Task ExportOrganizationVaultAsync(Guid organizationId, VaultExportFormat format, string masterPassword,
        string? backupPassword, Stream output, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (organizationId == Guid.Empty || format is not (VaultExportFormat.Json or VaultExportFormat.Csv
            or VaultExportFormat.AccountRestrictedJson or VaultExportFormat.PasswordProtectedJson))
            throw new VaultInputException();

        long epoch;
        lock (_state)
        {
            if (_key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
            epoch = _itemAccessEpoch;
        }
        if (!await VerifyMasterPasswordAsync(masterPassword, cancellation).ConfigureAwait(false))
            throw new VaultInputException();

        // A fresh sync is required for shared exports so cached permissions cannot authorize a disconnected export.
        await SyncAsync(cancellation).ConfigureAwait(false);
        int revision;
        lock (_state)
        {
            revision = _revision;
            EnsureOrganizationExportAccess(epoch, revision);
        }

        var result = format switch
        {
            VaultExportFormat.PasswordProtectedJson => await ProtectExportAsync(backupPassword ?? "",
                () => ExportOrganizationItems(organizationId, epoch, revision, false, cancellation), cancellation).ConfigureAwait(false),
            VaultExportFormat.Csv => WriteCsv(ExportOrganizationItems(organizationId, epoch, revision, false, cancellation), organization: true),
            _ => ExportOrganizationItems(organizationId, epoch, revision, format == VaultExportFormat.AccountRestrictedJson, cancellation).ToJsonString(),
        };
        EnsureOrganizationExportAccess(epoch, revision);
        await WriteExportAsync(output, result, cancellation).ConfigureAwait(false);
        EnsureOrganizationExportAccess(epoch, revision);
    }

    private void EnsureOrganizationExportAccess(long epoch, int revision)
    {
        lock (_state)
        {
            if (_disposed || _key is null || _itemAccessEpoch != epoch)
                throw new BitwardenException(BitwardenProblem.SessionExpired);
            if (_offline || _revision != revision) throw new VaultInputException();
        }
    }

    private JsonObject ExportOrganizationItems(Guid organizationId, long epoch, int revision, bool encrypted, CancellationToken cancellation)
    {
        JsonElement snapshot;
        HashSet<int> restrictedTypes;
        byte[] organizationKey;
        lock (_state)
        {
            EnsureOrganizationExportAccess(epoch, revision);
            var vaultKey = RequireVaultKey();
            try
            {
                EnsureOrganizationKeys(vaultKey);
                if (!_organizationKeys.TryGetValue(organizationId, out var protectedKey) || protectedKey.Open() is not { } key)
                    throw new VaultInputException();
                organizationKey = key;
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
            snapshot = _snapshot.Body;
            restrictedTypes = RestrictedPersonalItemTypes();
        }
        try
        {
            var collections = new JsonArray();
            var eligible = new HashSet<Guid>();
            foreach (var group in snapshot.Array("collections").Where(row => Guid.TryParse(row.Text("id"), out _))
                .GroupBy(row => Guid.Parse(row.Text("id")!)))
            {
                cancellation.ThrowIfCancellationRequested();
                if (group.Count() != 1 || group.Key == Guid.Empty) continue;
                var row = group.Single();
                if (!Guid.TryParse(row.Text("organizationId"), out var owner) || owner != organizationId
                    || !CanExportCollection(row) || row.Text("name") is not { Length: > 0 } name) continue;
                eligible.Add(group.Key);
                collections.Add((JsonNode)new JsonObject
                {
                    ["id"] = group.Key.ToString(), ["organizationId"] = organizationId.ToString(),
                    ["name"] = encrypted ? name : BitwardenCrypto.DecryptText(name, organizationKey) ?? throw new VaultInputException(),
                    ["externalId"] = row.Text("externalId"),
                });
            }
            if (eligible.Count == 0) throw new VaultInputException();
            var items = new JsonArray();
            foreach (var cipher in IndexCiphers(snapshot).Indexed.Values)
            {
                cancellation.ThrowIfCancellationRequested();
                var type = cipher.Number("type");
                if (!Guid.TryParse(cipher.Text("organizationId"), out var owner) || owner != organizationId
                    || cipher.Text("deletedDate") is not null || restrictedTypes.Contains(type) || !CanViewPasswords(cipher)
                    || cipher.Field("partialData").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                    continue;
                var ids = CollectionIds(cipher).Where(eligible.Contains).ToArray();
                if (ids.Length == 0) continue;
                if (!IsSupportedItemType(type) || ItemReprompt(cipher) is not (0 or 1)) throw new VaultInputException();
                var item = ExportOrganizationItem(cipher, organizationKey, type, encrypted);
                item["organizationId"] = organizationId.ToString();
                item["collectionIds"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id.ToString())).ToArray());
                items.Add((JsonNode)item);
            }
            var result = new JsonObject { ["encrypted"] = encrypted, ["collections"] = collections, ["items"] = items };
            if (encrypted)
                result["encKeyValidation_DO_NOT_EDIT"] = EncryptVaultText(Guid.NewGuid().ToString(), organizationKey);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(organizationKey); }
    }

    private static JsonObject ExportOrganizationItem(JsonElement cipher, byte[] organizationKey, int type, bool encrypted)
    {
        var envelope = cipher.Text("key");
        if (BitwardenCipherBlob.IsPresent(cipher) && encrypted)
            throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);

        var itemKey = envelope is not null ? BitwardenCrypto.UnwrapSymmetricKey(envelope, organizationKey) : null;
        try
        {
            var key = itemKey ?? organizationKey;
            if (BitwardenCipherBlob.IsPresent(cipher))
            {
                using var content = BitwardenCipherBlob.Open(cipher.Text("data")!, key, TypeNames[type - 1]);
                var expanded = CopyProperties(cipher, ExportMetadata);
                expanded.Remove("folderId");
                WritePlainBlobContent(expanded, content.CloneContent(), type);
                return expanded;
            }
            if (cipher.Text("name") is null) throw new VaultInputException();
            var item = CopyProperties(cipher, ExportProperties);
            item.Remove("folderId");
            if (encrypted)
            {
                if (envelope is not null) item["key"] = envelope;
            }
            else TransformItem(item, key, encrypt: false);
            return item;
        }
        finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
    }
}
