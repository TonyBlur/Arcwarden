namespace Arcwarden.Core;

internal sealed record VaultSharedFolderTree(VaultOrganization Organization, IReadOnlyList<VaultFolderNode> Roots);

internal static class VaultSharedFolders
{
    public static IReadOnlyList<VaultSharedFolderTree> Build(VaultItems vault, StringComparer comparer)
    {
        var byOrganization = vault.Collections.Where(folder => !folder.IsDefault).ToLookup(folder => folder.OrganizationId);
        return vault.Organizations.Select(organization => new VaultSharedFolderTree(organization,
            VaultFolderHierarchy.Build(byOrganization[organization.Id].DistinctBy(folder => folder.Id)
                .Select(folder => new VaultFolder(folder.Id, folder.Name)).ToArray(), comparer))).ToArray();
    }

    public static VaultCollection? FindVisible(VaultItems vault, Guid id)
    {
        var folder = vault.Collections.FirstOrDefault(value => value.Id == id);
        return folder is not null && vault.Organizations.Any(value => value.Id == folder.OrganizationId) ? folder : null;
    }

    public static bool IsInPinnedBranch(VaultItems vault, IReadOnlyList<Guid> pinned, Guid rootId, VaultCollection child)
    {
        if (!pinned.Contains(rootId) || FindVisible(vault, rootId) is not { IsDefault: false } root
            || child.IsDefault || root.OrganizationId != child.OrganizationId) return false;
        if (root.Id == child.Id) return true;

        var path = root.Name.Trim('/');
        return path.Length > 0 && child.Name.Trim('/').StartsWith(path + "/", StringComparison.Ordinal);
    }

    public static IReadOnlyDictionary<Guid, int> CountActiveItems(IReadOnlyList<VaultSharedFolderTree> trees,
        IReadOnlyList<VaultItem> items)
    {
        var destinations = new Dictionary<Guid, (Guid Root, Guid Organization)>();
        var totals = new Dictionary<Guid, int>();
        foreach (var tree in trees)
        {
            foreach (var root in tree.Roots)
            {
                totals.TryAdd(root.Folder.Id, 0);
                Index(root, root.Folder.Id, tree.Organization.Id);
            }
        }

        var counted = new HashSet<Guid>();
        foreach (var item in items)
        {
            if (item.IsArchived || item.IsDeleted || item.OrganizationId is not { } organization
                || item.CollectionIds is not { Count: > 0 } collections) continue;

            counted.Clear();
            foreach (var id in collections)
                if (destinations.TryGetValue(id, out var target) && target.Organization == organization && counted.Add(target.Root))
                    totals[target.Root]++;
        }
        return totals;

        void Index(VaultFolderNode node, Guid root, Guid organization)
        {
            destinations.TryAdd(node.Folder.Id, (root, organization));
            foreach (var child in node.Children) Index(child, root, organization);
        }
    }

    public static bool ContainsItem(VaultCollection collection, VaultItem item) =>
        item.OrganizationId == collection.OrganizationId && item.CollectionIds?.Contains(collection.Id) == true;
}
