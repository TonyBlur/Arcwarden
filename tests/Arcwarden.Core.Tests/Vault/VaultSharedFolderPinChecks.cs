using Arcwarden.Core;

internal static class VaultSharedFolderPinChecks
{
    public static void Run()
    {
        var first = new VaultOrganization(Guid.NewGuid(), "First team");
        var second = new VaultOrganization(Guid.NewGuid(), "Second team");
        var invisible = Guid.NewGuid();
        var parent = new VaultCollection(Guid.NewGuid(), first.Id, "Research");
        var child = new VaultCollection(Guid.NewGuid(), first.Id, "Research/Fieldwork");
        var sibling = new VaultCollection(Guid.NewGuid(), first.Id, "Research/Reports");
        var other = new VaultCollection(Guid.NewGuid(), second.Id, "Research/Secrets");
        var unavailable = new VaultCollection(Guid.NewGuid(), invisible, "Restricted");
        var vault = new VaultItems([], [], 0)
        {
            Collections = [parent, child, sibling, other, unavailable],
            Organizations = [first, second],
        };
        Guid[] stored = [parent.Id, child.Id, child.Id, unavailable.Id];
        var originalTrees = VaultSharedFolders.Build(vault, StringComparer.Ordinal);
        var pins = VaultSharedFolderPins.Resolve(originalTrees, stored, StringComparer.Ordinal);
        Require(pins.Select(pin => pin.Folder.Id).SequenceEqual(new[] { child.Id, parent.Id }),
            "Pinned children may appear separately, but repeated IDs and inaccessible folders must not.");
        Require(pins[1].Children.Select(folder => folder.Folder.Id).SequenceEqual(new[] { child.Id, sibling.Id }),
            "A pinned folder should include only descendants from its organization.");
        var revoked = vault with { Collections = [parent, sibling, other] };
        var remaining = VaultSharedFolderPins.Resolve(VaultSharedFolders.Build(revoked, StringComparer.Ordinal), stored, StringComparer.Ordinal);
        Require(remaining.Count == 1 && remaining[0].Children.Single().Folder.Id == sibling.Id,
            "A revoked folder should disappear both as a pin and as a child.");
        Require(VaultSharedFolderPins.Resolve(originalTrees, stored, StringComparer.Ordinal).Count == 2,
            "An available folder should reappear after access is granted again.");
        Require(VaultSharedFolderPins.Resolve(VaultSharedFolders.Build(vault, StringComparer.Ordinal), [], StringComparer.Ordinal).Count == 0,
            "An empty pin list should hide the section.");

        var defaultFolder = new VaultCollection(Guid.NewGuid(), first.Id, "My items", IsDefault: true);
        var nearMatch = new VaultCollection(Guid.NewGuid(), first.Id, "Research for next year");
        var catalog = vault with { Collections = [.. vault.Collections, defaultFolder, nearMatch] };
        var trees = VaultSharedFolders.Build(catalog, StringComparer.Ordinal);
        Require(trees.Single(tree => tree.Organization == first).Roots.Select(node => node.Folder.Id)
            .SequenceEqual(new[] { parent.Id, nearMatch.Id }), "Show only visible shared roots and exclude My items.");
        Require(VaultSharedFolders.FindVisible(catalog, unavailable.Id) is null, "Do not resolve inaccessible collections.");
        Require(VaultSharedFolders.IsInPinnedBranch(catalog, stored, parent.Id, child)
            && VaultSharedFolders.IsInPinnedBranch(catalog, stored, parent.Id, parent)
            && !VaultSharedFolders.IsInPinnedBranch(catalog, stored, child.Id, parent)
            && !VaultSharedFolders.IsInPinnedBranch(catalog, stored, parent.Id, other)
            && !VaultSharedFolders.IsInPinnedBranch(catalog, stored, parent.Id, nearMatch)
            && !VaultSharedFolders.IsInPinnedBranch(catalog, [defaultFolder.Id], defaultFolder.Id, defaultFolder),
            "Shortcut routing must stay inside the pinned branch and organization.");

        VaultItem Item(Guid? owner, Guid[] ids, bool archived = false, bool deleted = false) =>
            new(Guid.NewGuid(), "Note", 2, null, null, false, false, false, null, archived, deleted, true, true,
                OrganizationId: owner, CollectionIds: ids);
        var allowed = Item(first.Id, [parent.Id, child.Id, sibling.Id, nearMatch.Id, child.Id, other.Id]);
        var wrongOwner = Item(second.Id, [child.Id]);
        var totals = VaultSharedFolders.CountActiveItems(trees,
            [allowed, wrongOwner, Item(first.Id, [sibling.Id]), Item(second.Id, [other.Id]),
             Item(first.Id, [child.Id], archived: true), Item(first.Id, [child.Id], deleted: true),
             Item(first.Id, [defaultFolder.Id]), Item(invisible, [unavailable.Id]), Item(null, [parent.Id])]);
        Require(totals.Count == 3 && totals[parent.Id] == 2 && totals[nearMatch.Id] == 1 && totals[other.Id] == 1,
            "Count each active item once per shared root and only under its actual organization.");
        Require(VaultSharedFolders.ContainsItem(child, allowed) && !VaultSharedFolders.ContainsItem(child, wrongOwner),
            "Only show matching organization items on a shared folder page.");

        var user = Guid.NewGuid();
        var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://vault.example.invalid");
        var scope = VaultSharedFolderPins.ScopeKey(account, user);
        Require(scope == VaultSharedFolderPins.ScopeKey(account with { Id = Guid.NewGuid(), Email = "renamed@example.invalid" }, user),
            "Signing back in to the same server account should restore the pins.");
        Require(scope != VaultSharedFolderPins.ScopeKey(account, Guid.NewGuid())
            && scope != VaultSharedFolderPins.ScopeKey(account with { ServerUrl = "https://other.example.invalid" }, user)
            && scope != VaultSharedFolderPins.ScopeKey(account with { Endpoints = new ServerOverrides(null, null, "https://other.example.invalid", null, null) }, user),
            "Pinned IDs must stay bound to the authenticated account and server endpoints.");
        Console.WriteLine("PASS: pinned shared-folder hierarchy, access revocation and restoration, duplicates, and device/account isolation.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
