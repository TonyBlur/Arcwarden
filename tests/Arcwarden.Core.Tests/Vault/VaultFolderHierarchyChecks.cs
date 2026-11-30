using Arcwarden.Core;

internal static class VaultFolderHierarchyChecks
{
    public static void Run()
    {
        var names = new[] { "Work/Client/Meetings", "Missing/Office/Records", "Work", "Work/Reports/April",
            "Work/Client", "/Work/Client/Projects/", "Missing/Office", "Work", "work/Legal", "///", "////" };
        var folders = names.Select(name => new VaultFolder(Guid.NewGuid(), name)).ToArray();
        var roots = VaultFolderHierarchy.Build(folders, StringComparer.OrdinalIgnoreCase);
        var work = roots.Single(node => node.Folder.Id == folders[2].Id);
        var duplicate = roots.Single(node => node.Folder.Id == folders[7].Id);
        Require(work.Label == "Work" && duplicate.Label == "Work" && duplicate.Children.Count == 0);
        Require(work.Children.Select(node => node.Label).SequenceEqual(new[] { "Client", "Reports/April" }));
        var client = work.Children[0];
        Require(client.Folder.Id == folders[4].Id);
        Require(client.Children.Select(node => node.Label).Order().SequenceEqual(new[] { "Meetings", "Projects" }));
        Require(client.Children.Single(node => node.Label == "Projects").Folder.Name == "/Work/Client/Projects/");
        var missing = roots.Single(node => node.Label == "Missing/Office");
        Require(missing.Children.Single().Label == "Records");
        Require(roots.Any(node => node.Label == "work/Legal") && roots.Any(node => node.Label == "///") && roots.Any(node => node.Label == "////"));
        Require(VaultFolderHierarchy.Build([], StringComparer.Ordinal).Count == 0);

        var meetingsPath = VaultFolderHierarchy.FindPath(roots, folders[0].Id);
        Require(meetingsPath.Select(node => node.Label).SequenceEqual(new[] { "Work", "Client", "Meetings" }));
        Require(VaultFolderHierarchy.FindPath(roots, folders[7].Id).Single() == duplicate);
        Require(VaultFolderHierarchy.FindPath(roots, Guid.Empty).Count == 0);
        Require(VaultFolderHierarchy.ChildNamePrefix(folders[5]) == "Work/Client/Projects/");

        VaultItem Item(Guid? folder, bool archived = false, bool deleted = false) =>
            new(Guid.NewGuid(), "Note", 2, null, null, false, false, false, folder, archived, deleted, true, true);
        var totals = VaultFolderHierarchy.CountActiveItems(roots,
            [Item(folders[2].Id), Item(folders[0].Id), Item(folders[3].Id),
             Item(folders[4].Id, archived: true), Item(folders[5].Id, deleted: true), Item(Guid.NewGuid()), Item(null)]);
        Require(totals[folders[2].Id] == 3 && totals[folders[4].Id] == 1
            && totals[folders[5].Id] == 0 && totals[folders[7].Id] == 0);

        var afterRemoval = VaultFolderHierarchy.Build(folders.Where(folder => folder.Id != client.Folder.Id).ToArray(), StringComparer.OrdinalIgnoreCase);
        var promoted = afterRemoval.Single(node => node.Folder.Id == folders[2].Id);
        Require(promoted.Children.Any(node => node.Label == "Client/Meetings")
            && promoted.Children.Any(node => node.Label == "Client/Projects"));
        Console.WriteLine("Folder hierarchy checks passed.");
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("The folder hierarchy lost a path, parent, or ID.");
    }
}
