using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private sealed record OrganizationImportTarget(Guid OrganizationId, Guid CollectionId,
        string EncryptedName, string WrappedKey, bool IsDefault);

    public bool CanImportOrganizationVault
    {
        get { lock (_state) return _key is not null && !_offline && (_v2Keys is null || WritesPersonalBlobs); }
    }

    private OrganizationImportTarget? FindOrganizationImportTarget(Guid organizationId, Guid collectionId)
    {
        if (!CanImportOrganizationVault || organizationId == Guid.Empty || collectionId == Guid.Empty) return null;
        var matches = _snapshot.Body.Array("collections").Where(collection =>
            Guid.TryParse(collection.Text("id"), out var id) && id == collectionId).Take(2).ToArray();
        if (matches.Length != 1 || !Guid.TryParse(matches[0].Text("organizationId"), out var owner)
            || owner != organizationId || !CanManageCollection(matches[0])
            || matches[0].Text("name") is not { Length: > 0 } name
            || !HasOrganizationAccess(matches[0]) || !SupportsOrganizationWrites(organizationId)) return null;
        var memberships = _snapshot.Body.Object("profile").Array("organizations").Where(entry =>
            Guid.TryParse(entry.Text("id"), out var id) && id == organizationId).Take(2).ToArray();
        if (memberships.Length != 1 || memberships[0].Field("enabled").ValueKind == JsonValueKind.False
            || memberships[0].Number("status") != 2 || memberships[0].Text("key") is not { Length: > 0 } key) return null;
        return new(organizationId, collectionId, name, key, matches[0].Number("type") == 1);
    }

    private static JsonObject EncodeOrganizationImport(JsonObject document, byte[] userKey, byte[] organizationKey,
        bool accountRestricted, bool organizationRestricted, Guid userId, HashSet<int> restrictedTypes, OrganizationImportTarget destination,
        bool foldersAsCollections, CancellationToken cancellation)
    {
        if (document["items"] is not JsonArray { Count: > 0 and <= 10000 } items) throw new VaultInputException();
        var sourceFolders = ImportGroups(document, "folders");
        var sourceCollections = ImportGroups(document, "collections");
        if (sourceFolders.Count > 10000 || sourceCollections.Count > 10000
            || organizationRestricted && sourceFolders.Count > 0) throw new VaultInputException();

        var parent = BitwardenCrypto.DecryptText(destination.EncryptedName, organizationKey);
        if (string.IsNullOrWhiteSpace(parent)) throw new VaultInputException();
        var collections = new JsonArray(new JsonObject
        {
            ["id"] = destination.CollectionId, ["name"] = destination.EncryptedName,
        });
        var folders = new JsonArray();
        var collectionPositions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var folderPositions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var node in sourceCollections)
            AddGrouping(node, collectionPositions, usePersonalFolder: destination.IsDefault,
                encryptionKey: organizationRestricted ? organizationKey : null);
        var moveFolders = foldersAsCollections && !destination.IsDefault;
        foreach (var node in sourceFolders)
            AddGrouping(node, folderPositions, usePersonalFolder: !moveFolders, encryptionKey: accountRestricted ? userKey : null);

        var ciphers = new JsonArray();
        var collectionRelationships = new JsonArray();
        var folderRelationships = new JsonArray();
        foreach (var node in items)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonObject item || Property(item, "type")?.GetValue<int>() is not { } type || !IsSupportedItemType(type)
                || accountRestricted && !organizationRestricted && Property(item, "organizationId") is not null
                || organizationRestricted && (!Guid.TryParse(Property(item, "organizationId")?.ToString(), out var owner)
                    || owner != destination.OrganizationId)) throw new VaultInputException();
            if (Property(item, "deletedDate") is not null || restrictedTypes.Contains(type)) continue;

            var content = ReadImportContent(item, type, organizationRestricted ? organizationKey : userKey, accountRestricted, useBlob: false);
            var cipher = SealImportedItem(item, content, type, organizationKey, userId, userKeyId: null);
            cipher["organizationId"] = destination.OrganizationId;
            var positions = ImportGroups(item, "collectionIds")
                .Select(value => value?.GetValue<string>())
                .Where(id => id is not null && collectionPositions.ContainsKey(id))
                .Select(id => collectionPositions[id!]).Distinct().ToArray();
            if (destination.IsDefault && positions.Length > 1) throw new VaultInputException();

            int? sourceFolder = Property(item, "folderId")?.ToString() is { } folder
                && folderPositions.TryGetValue(folder, out var folderPosition) ? folderPosition : null;
            if (moveFolders && sourceFolder is { } nested)
                AddRelationship(collectionRelationships, ciphers.Count, nested);
            else if (destination.IsDefault || positions.Length == 0)
                AddRelationship(collectionRelationships, ciphers.Count, 0);
            else foreach (var index in positions) AddRelationship(collectionRelationships, ciphers.Count, index);

            if (!moveFolders && sourceFolder is { } personal)
                AddRelationship(folderRelationships, ciphers.Count, personal);
            else if (destination.IsDefault && positions.Length == 1)
                AddRelationship(folderRelationships, ciphers.Count, positions[0]);
            ciphers.Add((JsonNode)cipher);
        }
        if (ciphers.Count == 0) throw new VaultInputException();
        return new JsonObject
        {
            ["ciphers"] = ciphers, ["collections"] = collections, ["collectionRelationships"] = collectionRelationships,
            ["folders"] = folders, ["folderRelationships"] = folderRelationships,
        };

        void AddGrouping(JsonNode? node, Dictionary<string, int> positions, bool usePersonalFolder, byte[]? encryptionKey)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonObject value || Property(value, "id")?.ToString() is not { Length: > 0 } id
                || Property(value, "name")?.GetValue<string>() is not { Length: > 0 } name) throw new VaultInputException();
            if (encryptionKey is not null) name = BitwardenCrypto.DecryptText(name, encryptionKey) ?? throw new VaultInputException();
            var output = usePersonalFolder ? folders : collections;
            var path = usePersonalFolder ? name : $"{parent}/{name}";
            if (Encoding.UTF8.GetByteCount(path) > MaxFolderNameLength || !positions.TryAdd(id, output.Count))
                throw new VaultInputException();
            output.Add((JsonNode)new JsonObject { ["name"] = EncryptVaultText(path, usePersonalFolder ? userKey : organizationKey) });
        }
    }

    private static JsonArray ImportGroups(JsonObject document, string property) => Property(document, property) switch
    {
        null => [],
        JsonArray entries => entries,
        _ => throw new VaultInputException(),
    };

    private static void AddRelationship(JsonArray relationships, int item, int group) =>
        relationships.Add((JsonNode)new JsonObject { ["key"] = item, ["value"] = group });
}
