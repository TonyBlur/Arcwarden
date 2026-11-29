using Arcwarden.Core;

internal static class VaultListFilterChecks
{
    public static void Run()
    {
        var team = Guid.NewGuid();
        var otherTeam = Guid.NewGuid();
        var collection = Guid.NewGuid();
        var otherCollection = Guid.NewGuid();
        var personalCollection = Guid.NewGuid();
        var folder = Guid.NewGuid();
        var moved = Guid.NewGuid();

        var personal = Item(type: 1, favorite: true, folder: folder);
        var shared = Item(type: 1, favorite: true, owner: team, collections: [collection, personalCollection]);
        var other = Item(type: 1, favorite: true, owner: otherTeam, folder: folder, collections: [otherCollection]);
        var note = Item(type: 2, favorite: true, owner: team, collections: [collection]);
        var unfavorited = Item(type: 1, favorite: false, owner: team, collections: [collection]);
        var misplaced = Item(type: 1, favorite: true, owner: team, folder: moved, collections: [collection]);

        var items = new[] { personal, shared, other, note, unfavorited, misplaced };
        var filters = new VaultListFilters { Type = 1, Favorites = true, Vaults = [Guid.Empty, team], Folders = [folder, Guid.Empty] };
        Require(items.Where(item => filters.Matches(item, null)).SequenceEqual(new[] { personal, shared }),
            "Selections within a dimension should be alternatives, but different dimensions must intersect.");

        var sharedOnly = filters with { Vaults = [], SharedFolders = [collection, otherCollection] };
        Require(items.Where(item => sharedOnly.Matches(item, null)).SequenceEqual(new[] { shared, other }),
            "Multiple shared folders should match without including personal items.");

        var myItems = new VaultListFilters { MyItems = true };
        Require(items.Where(item => myItems.Matches(item, personalCollection)).SequenceEqual(new[] { shared }),
            "My items should constrain the selected organization's default collection.");
        Require(items.All(item => myItems.Matches(item, null)), "My items must not filter contexts without a default collection.");
        Require(VaultListFilters.None.IsEmpty && items.All(item => VaultListFilters.None.Matches(item, null)),
            "Clearing chips must remove their predicates.");

        var selected = Array.Empty<Guid>();
        Require(ReferenceEquals(selected, VaultListFilters.SetSelection(selected, folder, false)), "An unset option should be a no-op.");
        selected = VaultListFilters.SetSelection(selected, folder, true);
        Require(ReferenceEquals(selected, VaultListFilters.SetSelection(selected, folder, true)), "Selecting the same option must not add duplicates.");
        selected = VaultListFilters.SetSelection(selected, team, true);
        Require(VaultListFilters.SetSelection(selected, folder, false).SequenceEqual(new[] { team }),
            "Removing one option must retain the other choices.");
        Console.WriteLine("PASS: combined vault filters, OR within dimensions, personal/unfiled items, shared-folder memberships and default collection scope.");
    }

    private static VaultItem Item(int type, bool favorite, Guid? owner = null, Guid? folder = null, IReadOnlyList<Guid>? collections = null) =>
        new(Guid.NewGuid(), "Synthetic", type, null, null, false, false, favorite, folder, false, false, false, false,
            OrganizationId: owner, CollectionIds: collections);

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
