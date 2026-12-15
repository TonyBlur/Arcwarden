using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed record VaultOrganization(Guid Id, string Name, bool CanCreateCollections = false, bool CanViewUnassigned = false);
public sealed record VaultCollection(Guid Id, Guid OrganizationId, string Name, bool CanAddItems = false,
    bool CanReassignItems = false, bool IsDefault = false, bool CanManage = false, bool CanExport = false,
    bool CanDelete = false, bool CanEdit = false);
public sealed record VaultItemPermissions(bool Favorite, bool Archive, bool Delete, bool Restore, bool Attachments, bool Secrets = true);

public sealed partial class VaultSession
{
    private readonly Dictionary<Guid, ProcessProtectedKey> _organizationKeys = [];
    private readonly Dictionary<Guid, JsonElement> _organizations = [];
    private bool _organizationKeysLoaded;

    public bool AllowsPersonalOwnership
    {
        get
        {
            lock (_state) return _key is not null && !_snapshot.Body.Array("policies")
                .Any(policy => policy.Number("type") == 5 && PolicyApplies(policy));
        }
    }

    private bool PolicyApplies(JsonElement policy, bool exemptOwners = true, bool exemptAdmins = true)
    {
        if (policy.Field("enabled").ValueKind != JsonValueKind.True) return false;
        if (!Guid.TryParse(policy.Text("organizationId"), out var organizationId)) return true;
        var matching = _snapshot.Body.Object("profile").Array("organizations")
            .Where(owner => Guid.TryParse(owner.Text("id"), out var id) && id == organizationId).ToArray();
        if (matching.Length != 1) return true;
        var organization = matching[0];
        if (organization.Field("enabled").ValueKind == JsonValueKind.False
            || organization.Field("usePolicies").ValueKind == JsonValueKind.False) return false;
        var status = organization.Field("status");
        if (status.ValueKind == JsonValueKind.Number && status.TryGetInt32(out var membership) && membership is not (1 or 2)) return false;
        var role = organization.Field("type");
        var roleExempt = role.ValueKind == JsonValueKind.Number && role.TryGetInt32(out var value)
            && (value == 0 && exemptOwners || value == 1 && exemptAdmins);
        return !roleExempt && !Guid.TryParse(organization.Text("providerId"), out _);
    }

    // Bitwarden currently uses authenticated field encryption for organizations even
    // when the signed-in account writes whole-item blobs to its personal vault.
    private bool SupportsOrganizationWrites(Guid organization) =>
        _v2Keys is null || _organizationKeys.GetValueOrDefault(organization) is { Length: 64 };

    private bool SupportsCollectionWrite(JsonElement organization) =>
        Guid.TryParse(organization.Text("id"), out var id) && SupportsOrganizationWrites(id);

    private void ClearOrganizationKeys()
    {
        foreach (var key in _organizationKeys.Values) key.Dispose();
        _organizationKeys.Clear();
        _organizations.Clear();
        _organizationKeysLoaded = false;
    }

    // Called under _state. Only encrypted key material lives in the snapshot;
    // cached organization keys receive the same process protection as the user key.
    private void EnsureOrganizationKeys(byte[] userKey)
    {
        if (_organizationKeysLoaded) return;
        _organizationKeysLoaded = true;
        var profile = _snapshot.Body.Object("profile");
        var entries = profile.Array("organizations").Where(entry => Guid.TryParse(entry.Text("id"), out _))
            .GroupBy(entry => Guid.Parse(entry.Text("id")!)).Where(group => group.Count() == 1)
            .Select(group => group.Single()).ToArray();
        if (entries.Length == 0) return;
        try
        {
            using var rsa = OpenAccountPrivateKey(userKey);
            if (rsa is null || rsa.KeySize != 2048) return;
            foreach (var entry in entries)
            {
                var status = entry.Field("status");
                var enabled = entry.Field("enabled").ValueKind;
                if (enabled is not (JsonValueKind.True or JsonValueKind.Null or JsonValueKind.Undefined)
                    || (status.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                        && (status.ValueKind != JsonValueKind.Number || !status.TryGetInt32(out var value) || value != 2))) continue;
                byte[]? key = null;
                try
                {
                    var encrypted = entry.Text("key");
                    if (encrypted is not { Length: > 2 } || encrypted[1] != '.' || encrypted.Contains('|')) continue;
                    var padding = encrypted[0] switch
                    {
                        '3' => RSAEncryptionPadding.OaepSHA256,
                        '4' => RSAEncryptionPadding.OaepSHA1,
                        _ => null,
                    };
                    if (padding is null) continue;
                    key = rsa.Decrypt(Convert.FromBase64String(encrypted[2..]), padding);
                    if (ProcessProtectedKey.Seal(key) is not { } protectedKey) continue;
                    var id = Guid.Parse(entry.Text("id")!);
                    _organizationKeys.Add(id, protectedKey);
                    _organizations.Add(id, entry);
                }
                catch (Exception error) when (error is CryptographicException or FormatException) { }
                finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
            }
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { }
    }

    private bool HasOrganizationAccess(JsonElement cipher)
    {
        var owner = cipher.Field("organizationId");
        if (owner.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return true;
        if (!_organizationKeysLoaded && _key?.Open() is { } userKey)
        {
            try { EnsureOrganizationKeys(userKey); }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }
        return Guid.TryParse(cipher.Text("organizationId"), out var id) && _organizationKeys.ContainsKey(id);
    }

    private byte[]? ItemKey(JsonElement cipher, byte[] userKey)
    {
        if (cipher.Field("organizationId").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return cipher.Text("key") is { Length: > 0 } personalWrapped ? BitwardenCrypto.UnwrapSymmetricKey(personalWrapped, userKey) : null;
        EnsureOrganizationKeys(userKey);
        if (!Guid.TryParse(cipher.Text("organizationId"), out var id)
            || !_organizationKeys.TryGetValue(id, out var protectedKey) || protectedKey.Open() is not { } organizationKey)
            throw new VaultInputException();
        if (cipher.Text("key") is not { Length: > 0 } wrapped) return organizationKey;
        try { return BitwardenCrypto.UnwrapSymmetricKey(wrapped, organizationKey); }
        finally { CryptographicOperations.ZeroMemory(organizationKey); }
    }

    private IReadOnlyList<VaultCollection> ReadCollections(IReadOnlySet<Guid>? only = null)
    {
        var collections = new List<VaultCollection>();
        foreach (var group in _snapshot.Body.Array("collections").Where(c => Guid.TryParse(c.Text("id"), out var id)
            && (only is null || only.Contains(id)))
            .GroupBy(c => Guid.Parse(c.Text("id")!)).Where(group => group.Count() == 1))
        {
            var collection = group.Single();
            if (!Guid.TryParse(collection.Text("organizationId"), out var organization)
                || !_organizationKeys.TryGetValue(organization, out var protectedKey) || protectedKey.Open() is not { } key) continue;
            try
            {
                var canWrite = SupportsOrganizationWrites(organization);
                if (BitwardenCrypto.DecryptText(collection.Text("name"), key) is { Length: > 0 } name)
                    collections.Add(new(group.Key, organization, name, canWrite && CanAddToCollection(collection),
                        canWrite && CanReassignCollection(collection), collection.Number("type") == 1, CanManageCollection(collection),
                        CanExportCollection(collection), CanDeleteOrganizationCollection(collection, organization),
                        CanEditOrganizationCollection(collection, organization)));
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        return collections.OrderBy(collection => collection.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private bool CanViewUnassigned(Guid organizationId)
    {
        if (!_organizations.TryGetValue(organizationId, out var organization)
            || !TryGetCollectionMembership(organization, out _, out var role, requireWriteAccess: false)) return false;
        return role is 0 or 1
            || role == 4
                && organization.Object("permissions").Field("editAnyCollection").ValueKind == JsonValueKind.True;
    }

    private static Guid? UnassignedOwner(JsonElement cipher) =>
        cipher.Field("collectionIds") is { ValueKind: JsonValueKind.Array } collections && collections.GetArrayLength() == 0
        && Guid.TryParse(cipher.Text("organizationId"), out var owner) && owner != Guid.Empty ? owner : null;

    private static Guid[] CollectionIds(JsonElement cipher) => cipher.Array("collectionIds")
        .Where(value => value.ValueKind == JsonValueKind.String && Guid.TryParse(value.GetString(), out _))
        .Select(value => Guid.Parse(value.GetString()!)).Distinct().ToArray();

    private static bool CanAddToCollection(JsonElement collection) =>
        (collection.Field("manage").ValueKind == JsonValueKind.True || collection.Field("readOnly").ValueKind == JsonValueKind.False)
        && collection.Field("hasEnabledAccessRule").ValueKind is JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined;

    private static bool CanManageCollection(JsonElement collection) =>
        collection.Field("manage").ValueKind == JsonValueKind.True && CanAddToCollection(collection);

    private static bool CanExportCollection(JsonElement collection) => CanManageCollection(collection)
        && collection.Field("hidePasswords").ValueKind is JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined;

    private byte[] OrganizationDestinationKey(Guid organization, IReadOnlyList<Guid>? selected, byte[] userKey)
    {
        EnsureOrganizationKeys(userKey);
        if (selected is not { Count: > 0 and <= 500 } || selected.Distinct().Count() != selected.Count
            || !SupportsOrganizationWrites(organization) || !_organizationKeys.TryGetValue(organization, out var protectedKey)) throw new VaultInputException();
        foreach (var id in selected)
        {
            var matches = _snapshot.Body.Array("collections").Where(collection => collection.Text("id") is { } value
                && Guid.TryParse(value, out var collectionId) && collectionId == id).ToArray();
            if (matches.Length != 1 || !Guid.TryParse(matches[0].Text("organizationId"), out var owner) || owner != organization
                || !CanAddToCollection(matches[0])) throw new VaultInputException();
        }
        return protectedKey.Open() ?? throw new VaultInputException();
    }

    private bool AllowsMutation(JsonElement cipher, VaultMutation change)
    {
        if (!HasReadPermission(cipher)) return false;
        // These operations update the signed-in user's metadata, including for shared items.
        if (change is VaultMutation.Favorite or VaultMutation.Archive or VaultMutation.Unarchive) return true;
        var permission = change == VaultMutation.Restore ? "restore" : "delete";
        var explicitPermission = cipher.Object("permissions").Field(permission);
        if (explicitPermission.ValueKind is JsonValueKind.True or JsonValueKind.False)
            return explicitPermission.ValueKind == JsonValueKind.True;
        if (explicitPermission.ValueKind is not JsonValueKind.Undefined) return false;
        if (!Guid.TryParse(cipher.Text("organizationId"), out var organization))
            return cipher.Field("edit").ValueKind != JsonValueKind.False;
        // Older servers have no per-cipher delete/restore flags. Do not infer
        // deletion rights from edit access when the organization limits deletion.
        return CanViewPasswords(cipher) && cipher.Field("edit").ValueKind == JsonValueKind.True
            && _organizations.TryGetValue(organization, out var owner)
            && owner.Field("limitItemDeletion").ValueKind != JsonValueKind.True;
    }

    private static bool CanViewPasswords(JsonElement cipher) => cipher.Field("viewPassword").ValueKind
        is JsonValueKind.True or JsonValueKind.Null or JsonValueKind.Undefined;
}
