namespace Arcwarden.Core;

internal sealed record VaultListFilters
{
    public static VaultListFilters None { get; } = new();

    public int? Type { get; init; }
    public bool Favorites { get; init; }
    public bool MyItems { get; init; }
    // An empty GUID represents the personal vault or an item with no folder.
    public Guid[] Vaults { get; init; } = [];
    public Guid[] SharedFolders { get; init; } = [];
    public Guid[] Folders { get; init; } = [];

    public bool IsEmpty => Type is null && !Favorites && !MyItems
        && Vaults.Length == 0 && SharedFolders.Length == 0 && Folders.Length == 0;

    public bool Matches(VaultItem item, Guid? defaultCollection)
    {
        if (Type is { } type && item.Type != type || Favorites && !item.Favorite) return false;
        if (Vaults.Length > 0 && !Vaults.Contains(item.OrganizationId ?? Guid.Empty)) return false;
        if (Folders.Length > 0 && !Folders.Contains(item.FolderId ?? Guid.Empty)) return false;
        if (MyItems && defaultCollection is { } personal && item.CollectionIds?.Contains(personal) != true) return false;
        if (SharedFolders.Length == 0) return true;
        if (item.CollectionIds is not { } collectionIds) return false;
        foreach (var id in collectionIds)
            if (SharedFolders.Contains(id)) return true;
        return false;
    }

    public static Guid[] SetSelection(Guid[] current, Guid id, bool selected)
    {
        if (current.Contains(id) == selected) return current;
        return selected ? [.. current, id] : current.Where(value => value != id).ToArray();
    }
}
