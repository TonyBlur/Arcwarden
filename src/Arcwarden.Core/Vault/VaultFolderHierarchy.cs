namespace Arcwarden.Core;

internal sealed record VaultFolderNode(VaultFolder Folder, string Label, List<VaultFolderNode> Children);

internal static class VaultFolderHierarchy
{
    public static string ChildNamePrefix(VaultFolder parent)
    {
        var name = parent.Name.Trim('/');
        return name.Length == 0 ? "" : name + "/";
    }

    public static IReadOnlyList<VaultFolderNode> FindPath(IReadOnlyList<VaultFolderNode> roots, Guid id)
    {
        var path = new List<VaultFolderNode>();
        Find(roots);
        return path;

        bool Find(IReadOnlyList<VaultFolderNode> nodes)
        {
            foreach (var node in nodes)
            {
                path.Add(node);
                if (node.Folder.Id == id || Find(node.Children)) return true;
                path.RemoveAt(path.Count - 1);
            }
            return false;
        }
    }

    public static IReadOnlyDictionary<Guid, int> CountActiveItems(IReadOnlyList<VaultFolderNode> roots, IReadOnlyList<VaultItem> items)
    {
        var directCounts = new Dictionary<Guid, int>();
        foreach (var item in items)
        {
            if (item.FolderId is { } folder && !item.IsArchived && !item.IsDeleted)
                directCounts[folder] = directCounts.GetValueOrDefault(folder) + 1;
        }

        var totals = new Dictionary<Guid, int>();
        foreach (var root in roots) Count(root);
        return totals;

        int Count(VaultFolderNode node)
        {
            var count = directCounts.GetValueOrDefault(node.Folder.Id);
            foreach (var child in node.Children) count += Count(child);
            totals.Add(node.Folder.Id, count);
            return count;
        }
    }

    public static IReadOnlyList<VaultFolderNode> Build(IReadOnlyList<VaultFolder> folders, StringComparer comparer)
    {
        var sorted = folders.OrderBy(folder => folder.Name, comparer).Select(folder =>
        {
            return (Folder: folder, Path: folder.Name.Trim('/'), Children: new List<VaultFolderNode>());
        }).ToArray();

        var childrenByPath = new Dictionary<string, List<VaultFolderNode>>(StringComparer.Ordinal);
        foreach (var entry in sorted) childrenByPath.TryAdd(entry.Path, entry.Children);

        var roots = new List<VaultFolderNode>();
        foreach (var entry in sorted)
        {
            var children = roots;
            var labelStart = 0;
            // Keep missing parent segments in the label, under the nearest existing ancestor.
            for (var slash = entry.Path.LastIndexOf('/'); slash > 0; slash = entry.Path.LastIndexOf('/', slash - 1))
            {
                if (!childrenByPath.TryGetValue(entry.Path[..slash], out var siblings)) continue;
                children = siblings;
                labelStart = slash + 1;
                break;
            }
            children.Add(new(entry.Folder, entry.Path.Length == 0 ? entry.Folder.Name : entry.Path[labelStart..], entry.Children));
        }
        return roots;
    }
}
