using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class VaultCollectionEditUnconfirmedException(Exception? inner = null)
    : Exception("Sync to confirm the updated shared folder.", inner);

public sealed partial class VaultSession
{
    private bool CanEditOrganizationCollection(JsonElement collection, Guid organizationId)
    {
        if (collection.Number("type") == 1 || !string.IsNullOrEmpty(collection.Text("defaultUserCollectionEmail"))
            || !_organizations.TryGetValue(organizationId, out var organization)
            || !TryGetCollectionMembership(organization, out _, out var role)) return false;

        return CanManageCollection(collection)
            || organization.Object("permissions").Field("editAnyCollection").ValueKind == JsonValueKind.True
            || (role is 0 or 1 && organization.Field("allowAdminAccessToAllCollectionItems").ValueKind == JsonValueKind.True);
    }

    internal static bool IsCollectionEditParent(VaultCollection folder, VaultCollection candidate) =>
        candidate.OrganizationId == folder.OrganizationId && candidate.Id != folder.Id && !candidate.IsDefault
        && candidate.CanManage && !candidate.Name.StartsWith(folder.Name + "/", StringComparison.Ordinal);

    internal static string? CollectionParentPath(string path)
    {
        var lastSlash = path.LastIndexOf('/');
        return lastSlash > 0 ? path[..lastSlash] : null;
    }

    internal async Task<string> EditOrganizationCollectionAsync(VaultCollection expected, string name, bool keepParent,
        VaultCollection? parent, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var parentName = keepParent ? CollectionParentPath(expected.Name) : parent?.Name;
        var updatedName = CollectionPath(name.Trim(), parentName);
        if (expected.Id == Guid.Empty || expected.OrganizationId == Guid.Empty || expected.IsDefault
            || !IsValidNewCollectionName(name, parentName) || updatedName == expected.Name
            || (parent is not null && (keepParent || !IsCollectionEditParent(expected, parent))))
            throw new VaultInputException();

        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return await WithAccessAsync(async token =>
        {
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                var userKey = RequireVaultKey();
                try { EnsureOrganizationKeys(userKey); }
                finally { CryptographicOperations.ZeroMemory(userKey); }

                var ids = new HashSet<Guid> { expected.Id };
                if (parent is not null) ids.Add(parent.Id);
                var targets = ReadCollections(ids);
                if (targets.SingleOrDefault(folder => folder.Id == expected.Id) is not { CanEdit: true } current
                    || current.OrganizationId != expected.OrganizationId || current.Name != expected.Name
                    || (parent is not null && (targets.SingleOrDefault(folder => folder.Id == parent.Id) is not { } currentParent
                        || currentParent.Name != parent.Name || !IsCollectionEditParent(current, currentParent))))
                    throw new VaultInputException();
            }

            var route = $"organizations/{expected.OrganizationId:D}/collections/{expected.Id:D}";
            var details = await _client.SendAsync(_account, token, HttpMethod.Get, route + "/details", null, cancellation)
                .ConfigureAwait(false);
            var externalId = details.Field("externalId");
            if (!IsCollectionEditResponse(details, expected) ||
                externalId.ValueKind is not (JsonValueKind.Null or JsonValueKind.String))
                throw new VaultInputException();

            string encrypted;
            lock (_state)
            {
                if (epoch != _itemAccessEpoch || _key is null
                    || !_organizationKeys.TryGetValue(expected.OrganizationId, out var protectedKey)
                    || protectedKey.Open() is not { } organizationKey) throw new VaultInputException();
                try
                {
                    if (BitwardenCrypto.DecryptText(details.Text("name"), organizationKey) != expected.Name)
                        throw new VaultInputException();
                    encrypted = EncryptVaultText(updatedName, organizationKey) ?? throw new VaultInputException();
                }
                finally { CryptographicOperations.ZeroMemory(organizationKey); }
            }

            var payload = new JsonObject
            {
                ["name"] = encrypted,
                ["externalId"] = externalId.ValueKind == JsonValueKind.String ? externalId.GetString() : null,
            };
            // Vaultwarden requires both lists on PUT. Use the freshly read selections, including their permission flags.
            if (_account.Server == AccountServer.SelfHosted)
            {
                var grants = ReadCollectionGrants(details);
                payload["groups"] = CollectionGrantsJson(grants, CollectionPrincipalKind.Group);
                payload["users"] = CollectionGrantsJson(grants, CollectionPrincipalKind.User);
            }

            cancellation.ThrowIfCancellationRequested();
            JsonElement response;
            try
            {
                response = await _client.SendAsync(_account, token, HttpMethod.Put, route, payload, cancellation)
                    .ConfigureAwait(false);
            }
            catch (Exception error) when (error is OperationCanceledException or IOException
                or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
                || error is HttpRequestException network && (network.StatusCode is null || (int)network.StatusCode >= 500))
            {
                throw new VaultCollectionEditUnconfirmedException(error);
            }
            if (!IsCollectionEditResponse(response, expected) || response.Text("name") != encrypted)
                throw new VaultCollectionEditUnconfirmedException();
            return updatedName;
        }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }

    private static bool IsCollectionEditResponse(JsonElement value, VaultCollection expected) =>
        Guid.TryParse(value.Text("id"), out var id) && id == expected.Id
        && Guid.TryParse(value.Text("organizationId"), out var organization) && organization == expected.OrganizationId
        && value.Number("type") != 1 && string.IsNullOrEmpty(value.Text("defaultUserCollectionEmail"));
}
