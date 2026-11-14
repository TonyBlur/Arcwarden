namespace Bytewarden.Core;

internal sealed record VaultFolderNode(VaultFolder Folder, string Label, List<VaultFolderNode> Children);

internal static class VaultFolderHierarchy
{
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
