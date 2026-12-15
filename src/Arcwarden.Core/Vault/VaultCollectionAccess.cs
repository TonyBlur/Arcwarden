using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal enum CollectionPrincipalKind { User, Group }
internal readonly record struct CollectionPrincipalId(CollectionPrincipalKind Kind, Guid Id);
internal sealed record CollectionPrincipal(CollectionPrincipalId Id, string Name, string? Email, bool HasOrganizationAccess);
internal sealed record CollectionGrant(CollectionPrincipalId Principal, bool ReadOnly, bool HidePasswords, bool Manage);
internal sealed record CollectionAccessEntry(VaultCollection Folder, CollectionGrant[] Grants);
internal sealed record CollectionAccessSnapshot(CollectionAccessEntry[] Entries, CollectionPrincipal[] Directory,
    bool RequiresManager, long AccessEpoch)
{
    internal CollectionGrant[] Grants => Entries.Length == 1 ? Entries[0].Grants : [];
}
internal sealed class CollectionAccessBatchIncompleteException(int confirmed, int total, Exception inner)
    : Exception("Only some of the selected shared folders could be confirmed.", inner)
{
    internal int Confirmed { get; } = confirmed;
    internal int Total { get; } = total;
}
internal sealed class CollectionAccessChangedException() : Exception("Shared folder access changed since it was opened.");
internal sealed class CollectionAccessUnconfirmedException(Exception? inner = null)
    : Exception("Reopen the shared folder to confirm access.", inner);

public sealed partial class VaultSession
{
    internal Task<CollectionAccessSnapshot> ReadCollectionAccessAsync(VaultCollection folder, CancellationToken cancellation) =>
        ReadCollectionAccessAsync([folder], cancellation);

    internal Task<CollectionAccessSnapshot> ReadCollectionAccessAsync(IReadOnlyList<VaultCollection> selection,
        CancellationToken cancellation)
    {
        var folders = selection.ToArray();
        if (folders.Length == 0 || folders.Select(folder => folder.Id).Distinct().Count() != folders.Length
            || folders.Any(folder => folder.OrganizationId != folders[0].OrganizationId)) throw new VaultInputException();
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return WithAccessAsync(async token =>
        {
            JsonElement organization;
            lock (_state)
            {
                organization = RequireCollectionAccess(folders[0], epoch);
                foreach (var folder in folders.Skip(1)) _ = RequireCollectionAccess(folder, epoch);
            }
            var entries = new CollectionAccessEntry[folders.Length];
            for (var index = 0; index < folders.Length; index++)
            {
                var folder = folders[index];
                var details = await ReadVerifiedCollectionDetailsAsync(folder, token, epoch, cancellation).ConfigureAwait(false);
                entries[index] = new(folder, ReadCollectionGrants(details));
            }
            var directory = await ReadCollectionDirectoryAsync(folders[0].OrganizationId, organization, token, cancellation).ConfigureAwait(false);
            lock (_state)
            {
                foreach (var folder in folders) _ = RequireCollectionAccess(folder, epoch);
            }
            return new CollectionAccessSnapshot(entries, directory, RequiresManager(organization), epoch);
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    internal Task SaveCollectionAccessAsync(CollectionAccessSnapshot baseline, IReadOnlyList<CollectionGrant> selection,
        CancellationToken cancellation, bool keepExisting = false)
    {
        var proposed = selection.ToArray();
        var entries = baseline.Entries;
        var bulk = entries.Length > 1;
        var unique = proposed.Select(grant => grant.Principal).ToHashSet();
        if (entries.Length == 0 || unique.Count != proposed.Length
            || proposed.Any(grant => grant.Principal.Id == Guid.Empty
                || grant.Principal.Kind is not (CollectionPrincipalKind.User or CollectionPrincipalKind.Group))
            || bulk && proposed.Length == 0 || !bulk && proposed.ToHashSet().SetEquals(baseline.Grants))
            throw new VaultInputException();

        var choices = proposed.ToDictionary(grant => grant.Principal);
        var next = entries.Select(entry => bulk ? ApplyCollectionGrants(entry.Grants, choices, keepExisting) : proposed).ToArray();
        var principalsToCheck = bulk ? unique : unique.Except(baseline.Grants.Select(grant => grant.Principal)).ToHashSet();
        if (principalsToCheck.Any(id => !CanGrant(id, baseline.Directory))) throw new VaultInputException();
        var epoch = baseline.AccessEpoch;
        return WithAccessAsync(async token =>
        {
            JsonElement organization;
            lock (_state)
            {
                organization = RequireCollectionAccess(entries[0].Folder, epoch);
                foreach (var entry in entries.Skip(1)) _ = RequireCollectionAccess(entry.Folder, epoch);
            }
            if (RequiresManager(organization) && next.Any(grants => !grants.Any(grant => grant.Manage)))
                throw new VaultInputException();
            if (principalsToCheck.Count != 0)
            {
                var directory = await ReadCollectionDirectoryAsync(entries[0].Folder.OrganizationId, organization, token, cancellation)
                    .ConfigureAwait(false);
                if (principalsToCheck.Any(id => !CanGrant(id, directory))) throw new CollectionAccessChangedException();
            }

            // Validate all baselines before the first write, then recheck each folder as it is committed.
            async Task<JsonElement> ReadUnchangedAsync(CollectionAccessEntry entry)
            {
                var details = await ReadVerifiedCollectionDetailsAsync(entry.Folder, token, epoch, cancellation).ConfigureAwait(false);
                if (!ReadCollectionGrants(details).ToHashSet().SetEquals(entry.Grants)) throw new CollectionAccessChangedException();
                return details;
            }
            if (bulk)
            {
                foreach (var entry in entries) await ReadUnchangedAsync(entry).ConfigureAwait(false);
            }

            var confirmed = 0;
            var written = false;
            try
            {
                for (var index = 0; index < entries.Length; index++)
                {
                    var entry = entries[index];
                    var details = await ReadUnchangedAsync(entry).ConfigureAwait(false);
                    if (!bulk || !next[index].ToHashSet().SetEquals(entry.Grants))
                    {
                        await CommitCollectionAccessAsync(entry.Folder, details, next[index], token, epoch, cancellation)
                            .ConfigureAwait(false);
                        written = true;
                    }
                    confirmed++;
                }
            }
            catch (Exception error) when (bulk && (written || error is CollectionAccessUnconfirmedException) &&
                error is HttpRequestException or BitwardenException or VaultInputException or CryptographicException
                    or FormatException or OperationCanceledException or IOException or CollectionAccessChangedException
                    or CollectionAccessUnconfirmedException)
            {
                // Do not replay a batch that has already changed the server.
                throw new CollectionAccessBatchIncompleteException(confirmed, entries.Length, error);
            }
            return true;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    internal static CollectionGrant[] ApplyCollectionGrants(IReadOnlyList<CollectionGrant> existing,
        IReadOnlyDictionary<CollectionPrincipalId, CollectionGrant> selected, bool keepExisting)
    {
        var granted = existing.Select(grant => grant.Principal).ToHashSet();
        return [.. existing.Select(grant => keepExisting ? grant : selected.GetValueOrDefault(grant.Principal, grant)),
            .. selected.Values.Where(grant => !granted.Contains(grant.Principal))];
    }

    private static bool CanGrant(CollectionPrincipalId id, CollectionPrincipal[] directory) =>
        directory.Any(principal => principal.Id == id && !principal.HasOrganizationAccess);

    private async Task CommitCollectionAccessAsync(VaultCollection folder, JsonElement details, CollectionGrant[] proposed,
        string token, long epoch, CancellationToken cancellation)
    {
        var payload = new JsonObject
        {
            ["name"] = details.Text("name"),
            ["externalId"] = details.Text("externalId"),
            ["groups"] = CollectionGrantsJson(proposed, CollectionPrincipalKind.Group),
            ["users"] = CollectionGrantsJson(proposed, CollectionPrincipalKind.User),
        };
        cancellation.ThrowIfCancellationRequested();
        try
        {
            await _client.SendAsync(_account, token, HttpMethod.Put, CollectionRoute(folder), payload, cancellation,
                expectJson: false).ConfigureAwait(false);
        }
        catch (Exception error) when (error is OperationCanceledException or IOException
            || error is HttpRequestException network && (_account.Server == AccountServer.SelfHosted
                || network.StatusCode is null || (int)network.StatusCode >= 500))
        {
            throw new CollectionAccessUnconfirmedException(error);
        }

        try
        {
            var saved = await ReadVerifiedCollectionDetailsAsync(folder, token, epoch, cancellation).ConfigureAwait(false);
            if (!ReadCollectionGrants(saved).ToHashSet().SetEquals(proposed))
                throw new CollectionAccessUnconfirmedException();
        }
        catch (Exception error) when (error is HttpRequestException or BitwardenException or VaultInputException
            or CryptographicException or FormatException or OperationCanceledException or IOException or CollectionAccessChangedException)
        {
            throw new CollectionAccessUnconfirmedException(error);
        }
    }

    private static bool RequiresManager(JsonElement organization) =>
        organization.Field("allowAdminAccessToAllCollectionItems").ValueKind != JsonValueKind.True;

    private async Task<CollectionPrincipal[]> ReadCollectionDirectoryAsync(Guid organization, JsonElement policy, string token,
        CancellationToken cancellation)
    {
        var users = ReadDirectoryAsync(CollectionPrincipalKind.User, "users/mini-details");
        var groups = policy.Field("useGroups").ValueKind == JsonValueKind.False
            ? Task.FromResult(Array.Empty<CollectionPrincipal>()) : ReadDirectoryAsync(CollectionPrincipalKind.Group, "groups");
        await Task.WhenAll(users, groups).ConfigureAwait(false);
        return [.. await users.ConfigureAwait(false), .. await groups.ConfigureAwait(false)];

        async Task<CollectionPrincipal[]> ReadDirectoryAsync(CollectionPrincipalKind kind, string suffix)
        {
            JsonElement response;
            try
            {
                response = await _client.SendAsync(_account, token, HttpMethod.Get,
                    $"organizations/{organization:D}/{suffix}", null, cancellation).ConfigureAwait(false);
            }
            catch (HttpRequestException error) when (error.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden)
            {
                // Assigned managers can inspect grants on some servers without listing the organization directory.
                return [];
            }

            return response.Array("data")
                .Where(entry => entry.Field("organizationId").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
                    || Guid.TryParse(entry.Text("organizationId"), out var owner) && owner == organization)
                .Where(entry => Guid.TryParse(entry.Text("id"), out var id) && id != Guid.Empty
                    && (kind == CollectionPrincipalKind.Group || entry.Number("status") is 0 or 1 or 2))
                .GroupBy(entry => Guid.Parse(entry.Text("id")!)).Where(group => group.Count() == 1)
                .Select(group =>
                {
                    var entry = group.Single();
                    return new CollectionPrincipal(new(kind, group.Key), entry.Text("name") ?? "", entry.Text("email"),
                        entry.Field("accessAll").ValueKind == JsonValueKind.True
                            || kind == CollectionPrincipalKind.User && entry.Number("type") is 0 or 1 && !RequiresManager(policy));
                }).ToArray();
        }
    }

    private async Task<JsonElement> ReadVerifiedCollectionDetailsAsync(VaultCollection folder, string token, long epoch,
        CancellationToken cancellation)
    {
        lock (_state) _ = RequireCollectionAccess(folder, epoch);
        var details = await _client.SendAsync(_account, token, HttpMethod.Get, CollectionRoute(folder) + "/details",
            null, cancellation).ConfigureAwait(false);
        if (!IsCollectionEditResponse(details, folder)
            || details.Field("externalId").ValueKind is not (JsonValueKind.Null or JsonValueKind.String))
            throw new VaultInputException();

        lock (_state)
        {
            _ = RequireCollectionAccess(folder, epoch);
            var key = _organizationKeys[folder.OrganizationId].Open() ?? throw new VaultInputException();
            try
            {
                if (BitwardenCrypto.DecryptText(details.Text("name"), key) != folder.Name)
                    throw new CollectionAccessChangedException();
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        return details;
    }

    private JsonElement RequireCollectionAccess(VaultCollection folder, long epoch)
    {
        if (epoch != _itemAccessEpoch || folder.Id == Guid.Empty || folder.OrganizationId == Guid.Empty || folder.IsDefault)
            throw new VaultInputException();
        var userKey = RequireVaultKey();
        try { EnsureOrganizationKeys(userKey); }
        finally { CryptographicOperations.ZeroMemory(userKey); }
        var raw = FindCollection(folder.Id);
        if (!Guid.TryParse(raw.Text("organizationId"), out var owner) || owner != folder.OrganizationId
            || !CanEditOrganizationCollection(raw, owner) || !_organizationKeys.ContainsKey(owner))
            throw new VaultInputException();
        return _organizations[owner];
    }

    private static string CollectionRoute(VaultCollection folder) =>
        $"organizations/{folder.OrganizationId:D}/collections/{folder.Id:D}";

    private static CollectionGrant[] ReadCollectionGrants(JsonElement details) =>
        [.. ReadCollectionGrants(details, "users", CollectionPrincipalKind.User),
         .. ReadCollectionGrants(details, "groups", CollectionPrincipalKind.Group)];

    private static List<CollectionGrant> ReadCollectionGrants(JsonElement details, string property, CollectionPrincipalKind kind)
    {
        var values = details.Field(property);
        if (values.ValueKind != JsonValueKind.Array) throw new VaultInputException();
        var ids = new HashSet<Guid>();
        var result = new List<CollectionGrant>(values.GetArrayLength());
        foreach (var entry in values.EnumerateArray())
        {
            var readOnly = entry.Field("readOnly").ValueKind;
            var hidePasswords = entry.Field("hidePasswords").ValueKind;
            var manage = entry.Field("manage").ValueKind;
            if (!Guid.TryParse(entry.Text("id"), out var id) || id == Guid.Empty || !ids.Add(id)
                || readOnly is not (JsonValueKind.True or JsonValueKind.False)
                || hidePasswords is not (JsonValueKind.True or JsonValueKind.False)
                || manage is not (JsonValueKind.True or JsonValueKind.False)) throw new VaultInputException();
            result.Add(new(new(kind, id), readOnly == JsonValueKind.True, hidePasswords == JsonValueKind.True, manage == JsonValueKind.True));
        }
        return result;
    }

    private static JsonArray CollectionGrantsJson(IEnumerable<CollectionGrant> grants, CollectionPrincipalKind kind)
    {
        var result = new JsonArray();
        foreach (var grant in grants.Where(grant => grant.Principal.Kind == kind))
            result.Add((JsonNode)new JsonObject
            {
                ["id"] = grant.Principal.Id, ["readOnly"] = grant.ReadOnly, ["hidePasswords"] = grant.HidePasswords, ["manage"] = grant.Manage,
            });
        return result;
    }
}
