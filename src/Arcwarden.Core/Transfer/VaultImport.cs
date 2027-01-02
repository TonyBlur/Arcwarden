using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public enum VaultImportFormat
{
    BitwardenJson, BitwardenCsv, BrowserCsv, LastPassCsv, OnePasswordCsv, KeePassXml, ProtonPassJson,
    OnePassword1Pux, DashlaneCsv, DashlaneJson, KeePassKdbx, ApplePasswordsCsv, NordPassCsv, EnpassJson,
    EnpassCsv, RoboFormCsv, KeeperCsv, KeeperJson, PasswordSafeXml, SafeInCloudXml, StickyPasswordXml, OnePassword1Pif, MykiCsv, MSecureCsv, KeePassXCsv, PasswordBossJson, KasperskyTxt, PassboltCsv, ZohoVaultCsv, RememBearCsv,
    TrueKeyCsv, PasskyJson, OnePasswordWindowsSv, DelineaCsv, DelineaXml,
}

public sealed class VaultImportUnconfirmedException(Exception inner)
    : Exception("The server may have imported the backup. Sync and check the vault before importing again.", inner);

public sealed partial class VaultSession
{
    public bool CanImportPersonalVault
    {
        get { lock (_state) return !_offline && AllowsPersonalOwnership && (_v2Keys is null || WritesPersonalBlobs); }
    }

    public Task<int> ImportBackupAsync(byte[] data, bool csv, string? password, CancellationToken cancellation) =>
        ImportBackupAsync(data, csv ? VaultImportFormat.BitwardenCsv : VaultImportFormat.BitwardenJson, password, cancellation);

    public Task<int> ImportBackupAsync(byte[] data, VaultImportFormat format, string? password, CancellationToken cancellation) =>
        ImportBackupAsync(data, format, password, destinationFolderId: null, cancellation);

    public Task<int> ImportBackupAsync(byte[] data, VaultImportFormat format, string? password, Guid? destinationFolderId,
        CancellationToken cancellation) =>
        ImportBackupCoreAsync(data, format, password, destinationFolderId, null, cancellation);

    public Task<int> ImportOrganizationBackupAsync(byte[] data, VaultImportFormat format, string? password, Guid organizationId,
        Guid collectionId, CancellationToken cancellation) =>
        ImportBackupCoreAsync(data, format, password, null, (organizationId, collectionId), cancellation);

    public const int MaxKeePassKeyFileBytes = KeePassKdbx.MaxKeyFileBytes;

    public Task<int> ImportKeePassDatabaseAsync(byte[] data, string? password, byte[]? keyFile, Guid? destinationFolderId,
        CancellationToken cancellation) =>
        ImportBackupCoreAsync(data, VaultImportFormat.KeePassKdbx, password, destinationFolderId, null, cancellation, keyFile);

    public Task<int> ImportOrganizationKeePassDatabaseAsync(byte[] data, string? password, byte[]? keyFile, Guid organizationId,
        Guid collectionId, CancellationToken cancellation) =>
        ImportBackupCoreAsync(data, VaultImportFormat.KeePassKdbx, password, null, (organizationId, collectionId), cancellation, keyFile);

    private async Task<int> ImportBackupCoreAsync(byte[] data, VaultImportFormat format, string? password, Guid? destinationFolderId,
        (Guid OrganizationId, Guid CollectionId)? collection, CancellationToken cancellation, byte[]? keyFile = null)
    {
        cancellation.ThrowIfCancellationRequested();
        if (data.Length is <= 0 or > MaxTransferBytes) throw new VaultInputException();
        byte[] vaultKey;
        long epoch;
        Guid userId;
        bool useBlob;
        HashSet<int> restrictedTypes;
        ImportFolder? destination = null;
        OrganizationImportTarget? organization = null;
        lock (_state)
        {
            if (_offline) throw new BitwardenException(BitwardenProblem.Offline);
            if (collection is null && !CanImportPersonalVault) throw new VaultInputException();
            epoch = _itemAccessEpoch;
            userId = _snapshot.UserId;
            useBlob = WritesPersonalBlobs;
            restrictedTypes = RestrictedPersonalItemTypes();
            if (collection is { } selected)
                organization = FindOrganizationImportTarget(selected.OrganizationId, selected.CollectionId) ?? throw new VaultInputException();
            if (destinationFolderId is { } id)
            {
                var encryptedName = ImportFolderName(id) ?? throw new VaultInputException();
                destination = new(id, encryptedName);
            }
            vaultKey = RequireVaultKey();
        }
        byte[]? decrypted = null;
        byte[]? backupKey = null;
        byte[]? organizationKey = null;
        JsonObject payload;
        try
        {
            var json = format switch
            {
                VaultImportFormat.BitwardenJson => ParseJson(data),
                VaultImportFormat.BitwardenCsv => ParseCsv(data, cancellation),
                VaultImportFormat.BrowserCsv => ParseExternalCsv(data, cancellation),
                VaultImportFormat.OnePasswordCsv or VaultImportFormat.OnePasswordWindowsSv =>
                    ParseOnePasswordDelimited(data, format == VaultImportFormat.OnePasswordWindowsSv, cancellation),
                VaultImportFormat.ApplePasswordsCsv or VaultImportFormat.NordPassCsv or VaultImportFormat.LastPassCsv
                    or VaultImportFormat.RoboFormCsv or VaultImportFormat.MykiCsv or VaultImportFormat.MSecureCsv or VaultImportFormat.KeePassXCsv
                    or VaultImportFormat.ZohoVaultCsv or VaultImportFormat.RememBearCsv or VaultImportFormat.TrueKeyCsv =>
                    ParseVendorCsv(data, format, cancellation),
                VaultImportFormat.KeeperCsv => ParseKeeperCsv(data, cancellation),
                VaultImportFormat.KeeperJson => ParseKeeperJson(data, cancellation),
                VaultImportFormat.PasswordBossJson => ParsePasswordBossJson(data, cancellation),
                VaultImportFormat.KasperskyTxt => ParseKasperskyText(data, cancellation),
                VaultImportFormat.PassboltCsv => ParseVendorCsv(data, VaultImportFormat.LastPassCsv, cancellation),
                VaultImportFormat.KeePassXml => ParseKeePassXml(data, cancellation),
                VaultImportFormat.PasswordSafeXml => ParsePasswordSafeXml(data, cancellation),
                VaultImportFormat.SafeInCloudXml => ParseSafeInCloudXml(data, cancellation),
                VaultImportFormat.DelineaCsv => ParseDelineaCsv(data, cancellation),
                VaultImportFormat.DelineaXml => ParseDelineaXml(data, cancellation),
                VaultImportFormat.StickyPasswordXml => ParseStickyPasswordXml(data, cancellation),
                VaultImportFormat.KeePassKdbx => ParseKeePassKdbx(data, password, keyFile, cancellation),
                VaultImportFormat.ProtonPassJson => ParseProtonPass(data, cancellation),
                VaultImportFormat.PasskyJson => ParsePassky(data, cancellation),
                VaultImportFormat.EnpassJson => ParseEnpassJson(data, cancellation),
                VaultImportFormat.EnpassCsv => ParseEnpassCsv(data, cancellation),
                VaultImportFormat.OnePassword1Pux => ParseOnePassword(data, cancellation),
                VaultImportFormat.OnePassword1Pif => ParseOnePasswordPif(data, cancellation),
                VaultImportFormat.DashlaneCsv or VaultImportFormat.DashlaneJson =>
                    ParseDashlane(data, legacyJson: format == VaultImportFormat.DashlaneJson, cancellation),
                _ => throw new VaultInputException(),
            };
            var accountRestricted = false;
            if (json["encrypted"]?.GetValue<bool>() == true)
            {
                var original = json;
                if (json["passwordProtected"]?.GetValue<bool>() == true)
                {
                    if (string.IsNullOrEmpty(password) || json["salt"]?.GetValue<string>() is not { } salt)
                        throw new VaultInputException();
                    backupKey = await BackupKeyAsync(password, new(json["kdfType"]?.GetValue<int>() ?? -1,
                        json["kdfIterations"]?.GetValue<int>() ?? 0, json["kdfMemory"]?.GetValue<int>() ?? 0,
                        json["kdfParallelism"]?.GetValue<int>() ?? 0, salt)).ConfigureAwait(false);
                    CheckBackupKey(original, backupKey);
                    var encrypted = original["data"]?.GetValue<string>() ?? throw new VaultInputException();
                    decrypted = BitwardenCrypto.Decrypt(encrypted, backupKey);
                    json = ParseJson(decrypted);
                }
                else
                {
                    accountRestricted = true;
                }
            }
            cancellation.ThrowIfCancellationRequested();
            if (organization is not null)
            {
                lock (_state)
                {
                    if (_itemAccessEpoch != epoch || FindOrganizationImportTarget(organization.OrganizationId, organization.CollectionId) != organization)
                        throw new VaultInputException();
                    organizationKey = OrganizationDestinationKey(organization.OrganizationId, [organization.CollectionId], vaultKey);
                }
                var organizationRestricted = accountRestricted && Property(json, "collections") is JsonArray;
                if (accountRestricted) CheckBackupKey(json, organizationRestricted ? organizationKey : vaultKey);
                payload = EncodeOrganizationImport(json, vaultKey, organizationKey, accountRestricted, organizationRestricted,
                    userId, restrictedTypes, organization, foldersAsCollections: format != VaultImportFormat.BitwardenJson, cancellation);
            }
            else
            {
                if (accountRestricted) CheckBackupKey(json, vaultKey);
                payload = EncodeImport(json, vaultKey, accountRestricted, useBlob, userId, restrictedTypes, destination, cancellation);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted);
            if (backupKey is not null) CryptographicOperations.ZeroMemory(backupKey);
            if (organizationKey is not null) CryptographicOperations.ZeroMemory(organizationKey);
        }
        var ciphers = payload["ciphers"]!.AsArray();
        var importedTypes = ciphers.Select(item => item!["type"]!.GetValue<int>()).ToHashSet();
        _ = await WithAccessAsync(async token =>
        {
            if (organization is not null)
                await RefreshOwnershipSnapshotAsync(token, cancellation).ConfigureAwait(false);
            lock (_state)
            {
                var validDestination = organization is null
                    ? CanImportPersonalVault && (destination is null || ImportFolderName(destination.Id) == destination.EncryptedName)
                    : FindOrganizationImportTarget(organization.OrganizationId, organization.CollectionId) == organization;
                if (!validDestination || epoch != _itemAccessEpoch || useBlob != WritesPersonalBlobs
                    || RestrictedPersonalItemTypes().Overlaps(importedTypes))
                    throw new VaultInputException();
            }
            cancellation.ThrowIfCancellationRequested();
            try
            {
                var path = organization is null ? "ciphers/import" : $"ciphers/import-organization?organizationId={organization.OrganizationId:D}";
                return await _client.SendAsync(_account, token, HttpMethod.Post, path, payload, cancellation,
                    expectJson: false).ConfigureAwait(false);
            }
            catch (Exception error) when (error is HttpRequestException network
                && (network.StatusCode is null || (int)network.StatusCode >= 500)
                || error is OperationCanceledException)
            {
                throw new VaultImportUnconfirmedException(error);
            }
        }, cancellation, allowV2: useBlob, accessEpoch: epoch).ConfigureAwait(false);
        return ciphers.Count;
    }

    private sealed record ImportFolder(Guid Id, string EncryptedName);

    private string? ImportFolderName(Guid id)
    {
        foreach (var folder in CurrentFolderRecords)
            if (Guid.TryParse(folder.Text("id"), out var candidate) && candidate == id)
                return folder.Text("name");
        return null;
    }

    private static JsonObject EncodeImport(JsonObject document, byte[] userKey, bool accountRestricted, bool useBlob,
        Guid userId, HashSet<int> restrictedTypes, ImportFolder? destination, CancellationToken cancellation)
    {
        if (document["items"] is not JsonArray items || items.Count > 10000)
            throw new VaultInputException();
        var sourceFolders = document["folders"] switch
        {
            null => new JsonArray(),
            JsonArray arr when arr.Count <= 10000 => arr,
            _ => throw new VaultInputException(),
        };
        var folders = new JsonArray();
        string? parent = null;
        if (destination is not null)
        {
            parent = BitwardenCrypto.DecryptText(destination.EncryptedName, userKey);
            if (string.IsNullOrWhiteSpace(parent)) throw new VaultInputException();
            folders.Add((JsonNode)new JsonObject { ["id"] = destination.Id, ["name"] = destination.EncryptedName });
        }

        var relationships = new JsonArray();
        var positions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in sourceFolders)
        {
            cancellation.ThrowIfCancellationRequested();
            if (folder is not JsonObject value || Property(value, "id")?.ToString() is not { Length: > 0 } id ||
                Property(value, "name") is not JsonValue nameVal || !nameVal.TryGetValue<string>(out var name)
                || name.Length == 0 || positions.ContainsKey(id))
                throw new VaultInputException();
            if (accountRestricted) name = BitwardenCrypto.DecryptText(name, userKey) ?? throw new VaultInputException();
            if (parent is not null)
            {
                name = $"{parent}/{name}";
                if (Encoding.UTF8.GetByteCount(name) > MaxFolderNameLength) throw new VaultInputException();
            }
            positions[id] = folders.Count;
            folders.Add((JsonNode)new JsonObject { ["name"] = EncryptVaultText(name, userKey) });
        }
        var userKeyId = useBlob ? BitwardenCoseCrypto.KeyId(userKey) : null;
        var ciphers = new JsonArray();
        foreach (var node in items)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonObject item || Property(item, "organizationId") is not null
                || Property(item, "type") is not JsonValue typeVal || !typeVal.TryGetValue<int>(out var type)
                || !IsSupportedItemType(type))
                throw new VaultInputException();
            if (Property(item, "deletedDate") is not null || restrictedTypes.Contains(type)) continue;

            var content = ReadImportContent(item, type, userKey, accountRestricted, useBlob);
            var cipher = SealImportedItem(item, content, type, userKey, userId, userKeyId);
            if (Property(item, "folderId")?.ToString() is { } folder && positions.TryGetValue(folder, out var position))
                AddRelationship(relationships, ciphers.Count, position);
            else if (destination is not null)
                AddRelationship(relationships, ciphers.Count, 0);
            ciphers.Add((JsonNode)cipher);
        }
        if (ciphers.Count == 0 && positions.Count == 0) throw new VaultInputException();
        return new JsonObject { ["ciphers"] = ciphers, ["folders"] = folders, ["folderRelationships"] = relationships };
    }

    private static JsonObject ReadImportContent(JsonObject item, int type, byte[] sourceKey, bool accountRestricted, bool useBlob)
    {
        var content = accountRestricted ? OpenRestrictedImportItem(item, type, sourceKey, useBlob)
            : useBlob ? ReadPlainImportBlob(item, type) : CopyImportItem(item);
        if (Property(content, "name") is not JsonValue contentName || !contentName.TryGetValue<string>(out var itemName)
            || string.IsNullOrWhiteSpace(itemName))
            throw new VaultInputException();
        return content;
    }

    private static JsonObject CopyImportItem(JsonObject item)
    {
        var content = new JsonObject();
        foreach (var property in EditableRequestFields)
            if (property is not ("key" or "folderId" or "organizationId" or "collectionIds") && Property(item, property) is { } value)
                content[property] = value.DeepClone();
        return content;
    }

    private static JsonObject SealImportedItem(JsonObject original, JsonObject content, int type, byte[] userKey, Guid userId, string? userKeyId)
    {
        var itemKey = RandomNumberGenerator.GetBytes(64);
        try
        {
            if (userKeyId is null)
            {
                if (type == 2 && content["secureNote"] is null) content["secureNote"] = new JsonObject { ["type"] = 0 };
                if (content[TypeNames[type - 1]] is not JsonObject) throw new VaultInputException();
                TransformItem(content, itemKey, encrypt: true);
                content["encryptedFor"] = userId;
                content["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, userKey);
                return content;
            }

            var payload = new JsonObject
            {
                ["type"] = type,
                ["encryptedFor"] = userId,
                ["encryptedByKeyId"] = userKeyId,
                ["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, userKey),
                ["data"] = BitwardenCipherBlob.Seal(content, itemKey),
            };
            foreach (var field in new[] { "favorite", "reprompt", "archivedDate" })
                if (Property(original, field) is { } value) payload[field] = value.DeepClone();
            return payload;
        }
        finally { CryptographicOperations.ZeroMemory(itemKey); }
    }
}
