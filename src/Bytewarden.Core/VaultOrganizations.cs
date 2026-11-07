using System.Security.Cryptography;
using System.Text.Json;

namespace Bytewarden.Core;

public sealed record VaultOrganization(Guid Id, string Name);
public sealed record VaultCollection(Guid Id, Guid OrganizationId, string Name);
public sealed record VaultItemPermissions(bool Favorite, bool Archive, bool Delete, bool Restore, bool Attachments, bool Secrets = true);

public sealed partial class VaultSession
{
    private readonly Dictionary<Guid, ProcessProtectedKey> _organizationKeys = [];
    private readonly Dictionary<Guid, JsonElement> _organizations = [];
    private bool _organizationKeysLoaded;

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
        byte[]? privateKey = null;
        try
        {
            var wrapped = profile.Object("accountKeys").Object("publicKeyEncryptionKeyPair").Text("wrappedPrivateKey")
                ?? profile.Text("privateKey");
            if (string.IsNullOrEmpty(wrapped)) return;
            privateKey = BitwardenCrypto.Decrypt(wrapped, userKey);
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(privateKey, out var consumed);
            if (consumed != privateKey.Length || rsa.KeySize != 2048) return;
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
        finally { if (privateKey is not null) CryptographicOperations.ZeroMemory(privateKey); }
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
            return cipher.Text("key") is { Length: > 0 } personalWrapped ? BitwardenCrypto.Decrypt(personalWrapped, userKey) : null;
        EnsureOrganizationKeys(userKey);
        if (!Guid.TryParse(cipher.Text("organizationId"), out var id)
            || !_organizationKeys.TryGetValue(id, out var protectedKey) || protectedKey.Open() is not { } organizationKey)
            throw new VaultInputException();
        if (cipher.Text("key") is not { Length: > 0 } wrapped) return organizationKey;
        try { return BitwardenCrypto.Decrypt(wrapped, organizationKey); }
        finally { CryptographicOperations.ZeroMemory(organizationKey); }
    }

    private IReadOnlyList<VaultCollection> ReadCollections()
    {
        var collections = new List<VaultCollection>();
        foreach (var group in _snapshot.Body.Array("collections").Where(c => Guid.TryParse(c.Text("id"), out _))
            .GroupBy(c => Guid.Parse(c.Text("id")!)).Where(group => group.Count() == 1))
        {
            var collection = group.Single();
            if (!Guid.TryParse(collection.Text("organizationId"), out var organization)
                || !_organizationKeys.TryGetValue(organization, out var protectedKey) || protectedKey.Open() is not { } key) continue;
            try
            {
                if (BitwardenCrypto.DecryptText(collection.Text("name"), key) is { Length: > 0 } name)
                    collections.Add(new(group.Key, organization, name));
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        return collections.OrderBy(collection => collection.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    private static Guid[] CollectionIds(JsonElement cipher) => cipher.Array("collectionIds")
        .Where(value => value.ValueKind == JsonValueKind.String && Guid.TryParse(value.GetString(), out _))
        .Select(value => Guid.Parse(value.GetString()!)).Distinct().ToArray();

    private bool AllowsMutation(JsonElement cipher, VaultMutation change)
    {
        if (!HasReadPermission(cipher)) return false;
        if (change == VaultMutation.Favorite) return true;
        if (change is VaultMutation.Archive or VaultMutation.Unarchive) return cipher.Text("organizationId") is null;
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
