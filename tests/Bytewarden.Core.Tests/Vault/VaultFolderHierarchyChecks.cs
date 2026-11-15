using Bytewarden.Core;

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
