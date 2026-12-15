using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    internal static bool IsValidNewCollectionName(string name, string? parentName = null)
    {
        var leaf = name.Trim();
        return leaf.Length > 0 && !leaf.Contains('/') &&
            Encoding.UTF8.GetByteCount(CollectionPath(leaf, parentName)) <= MaxFolderNameLength;
    }

    internal static string CollectionPath(string name, string? parentName) =>
        parentName is null ? name : $"{parentName}/{name}";

    private bool TryGetCollectionMembership(JsonElement organization, out Guid member, out int roleId, bool requireWriteAccess = true)
    {
        member = Guid.Empty;
        roleId = -1;
        if (requireWriteAccess && (_offline || !SupportsCollectionWrite(organization)) || !Guid.TryParse(organization.Text("organizationUserId"), out member)
            || member == Guid.Empty || organization.Field("isProviderUser").ValueKind == JsonValueKind.True)
            return false;

        if (organization.Text("userId") is { } user
            && (!Guid.TryParse(user, out var userId) || userId != _snapshot.UserId)) return false;
        var role = organization.Field("type");
        return role.ValueKind == JsonValueKind.Number && role.TryGetInt32(out roleId) && roleId is >= 0 and <= 4;
    }

    private Guid? CollectionCreatorMembership(JsonElement organization)
    {
        if (!TryGetCollectionMembership(organization, out var member, out var roleId)) return null;
        if (roleId is 0 or 1 || organization.Object("permissions").Field("createNewCollections").ValueKind == JsonValueKind.True)
            return member;

        var limit = organization.Field("limitCollectionCreation");
        if (limit.ValueKind == JsonValueKind.Undefined) limit = organization.Field("limitCollectionCreationDeletion");
        return limit.ValueKind == JsonValueKind.False ? member : null;
    }

    internal async Task<Guid> CreateOrganizationCollectionAsync(Guid organizationId, VaultCollection? parent,
        string name, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (organizationId == Guid.Empty || !IsValidNewCollectionName(name, parent?.Name)
            || parent is not null && (parent.OrganizationId != organizationId || parent.IsDefault))
            throw new VaultInputException();

        var path = CollectionPath(name.Trim(), parent?.Name);
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return await WithAccessAsync(async token =>
        {
            JsonObject payload;
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                var userKey = RequireVaultKey();
                try { EnsureOrganizationKeys(userKey); }
                finally { CryptographicOperations.ZeroMemory(userKey); }

                if (!_organizations.TryGetValue(organizationId, out var organization)
                    || CollectionCreatorMembership(organization) is not { } member)
                    throw new VaultInputException();
                if (parent is not null)
                {
                    var current = ReadCollections(new HashSet<Guid> { parent.Id }).SingleOrDefault();
                    if (current is null || current.IsDefault || current.OrganizationId != organizationId || current.Name != parent.Name)
                        throw new VaultInputException();
                }

                if (!_organizationKeys.TryGetValue(organizationId, out var protectedKey) || protectedKey.Open() is not { } key)
                    throw new VaultInputException();
                try
                {
                    payload = new JsonObject
                    {
                        ["name"] = EncryptVaultText(path, key),
                        ["groups"] = new JsonArray(),
                        ["users"] = new JsonArray(new JsonObject
                        {
                            ["id"] = member, ["manage"] = true, ["readOnly"] = false, ["hidePasswords"] = false,
                        }),
                    };
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }

            cancellation.ThrowIfCancellationRequested();
            JsonElement response;
            try
            {
                response = await _client.SendAsync(_account, token, HttpMethod.Post,
                    $"organizations/{organizationId:D}/collections", payload, cancellation).ConfigureAwait(false);
            }
            catch (Exception error) when (error is OperationCanceledException
                or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
                || error is HttpRequestException network && (network.StatusCode is null || (int)network.StatusCode >= 500))
            {
                throw new VaultCreationUnconfirmedException(error);
            }
            if (!Guid.TryParse(response.Text("id"), out var id) || id == Guid.Empty ||
                !Guid.TryParse(response.Text("organizationId"), out var owner) || owner != organizationId)
                throw new VaultCreationUnconfirmedException();
            return id;
        }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }
}
