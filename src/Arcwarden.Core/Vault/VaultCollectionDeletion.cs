
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class VaultCollectionDeletionUnconfirmedException(Exception inner, bool isBatch)
    : Exception("Sync to check which shared folders are still visible.", inner)
{
    internal bool IsBatch { get; } = isBatch;
}

public sealed partial class VaultSession
{
    private bool CanDeleteOrganizationCollection(JsonElement collection, Guid organizationId)
    {
        if (collection.Number("type") == 1 || !_organizations.TryGetValue(organizationId, out var organization)
            || !TryGetCollectionMembership(organization, out _, out var role)) return false;

        if (organization.Object("permissions").Field("deleteAnyCollection").ValueKind == JsonValueKind.True)
            return true;
        var isAdmin = role is 0 or 1;
        if (isAdmin && organization.Field("allowAdminAccessToAllCollectionItems").ValueKind == JsonValueKind.True)
            return true;

        var limit = organization.Field("limitCollectionDeletion");
        if (limit.ValueKind == JsonValueKind.Undefined) limit = organization.Field("limitCollectionCreationDeletion");
        return CanManageCollection(collection) && (isAdmin || limit.ValueKind == JsonValueKind.False);
    }

    internal Task DeleteOrganizationCollectionAsync(VaultCollection expected, CancellationToken cancellation) =>
        DeleteOrganizationCollectionsAsync([expected], cancellation);

    internal async Task DeleteOrganizationCollectionsAsync(IReadOnlyList<VaultCollection> selection, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var targets = selection.ToArray();
        if (targets.Length == 0) throw new VaultInputException();
        var organization = targets[0].OrganizationId;
        if (organization == Guid.Empty || targets.Any(target => target.Id == Guid.Empty || target.IsDefault
            || target.OrganizationId != organization)) throw new VaultInputException();
        var ids = targets.Select(target => target.Id).ToHashSet();
        if (ids.Count != targets.Length) throw new VaultInputException();
        var isBatch = targets.Length > 1;

        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        await WithAccessAsync(async token =>
        {
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                var userKey = RequireVaultKey();
                try { EnsureOrganizationKeys(userKey); }
                finally { CryptographicOperations.ZeroMemory(userKey); }

                var current = ReadCollections(ids).ToDictionary(folder => folder.Id);
                foreach (var target in targets)
                {
                    if (current.GetValueOrDefault(target.Id) is not { CanDelete: true, IsDefault: false } actual
                        || actual.OrganizationId != organization || actual.Name != target.Name) throw new VaultInputException();
                }
            }

            cancellation.ThrowIfCancellationRequested();
            try
            {
                var route = $"organizations/{organization:D}/collections";
                var payload = isBatch
                    ? new JsonObject { ["ids"] = new JsonArray(targets.Select(target => (JsonNode?)JsonValue.Create(target.Id)).ToArray()) }
                    : null;
                return await _client.SendAsync(_account, token, HttpMethod.Delete,
                    isBatch ? route : $"{route}/{targets[0].Id:D}", payload, cancellation,
                    expectJson: false, allowMissingDelete: false).ConfigureAwait(false);
            }
            catch (Exception error) when (error is OperationCanceledException or IOException
                || error is HttpRequestException network && (isBatch || network.StatusCode is null || (int)network.StatusCode >= 500))
            {
                // The server can delete selected collections one at a time. A failed batch can have committed a prefix.
                throw new VaultCollectionDeletionUnconfirmedException(error, isBatch);
            }
        }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }
}
