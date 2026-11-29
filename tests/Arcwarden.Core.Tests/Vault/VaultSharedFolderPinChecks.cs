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
        var pins = VaultSharedFolderPins.Resolve(vault, stored, StringComparer.Ordinal);
        Require(pins.Select(pin => pin.Folder.Id).SequenceEqual(new[] { child.Id, parent.Id }),
            "Pinned children may appear separately, but repeated IDs and inaccessible folders must not.");
        Require(pins[1].Children.Select(folder => folder.Folder.Id).SequenceEqual(new[] { child.Id, sibling.Id }),
            "A pinned folder should include only descendants from its organization.");
        var revoked = vault with { Collections = [parent, sibling, other] };
        var remaining = VaultSharedFolderPins.Resolve(revoked, stored, StringComparer.Ordinal);
        Require(remaining.Count == 1 && remaining[0].Children.Single().Folder.Id == sibling.Id,
            "A revoked folder should disappear both as a pin and as a child.");
        Require(VaultSharedFolderPins.Resolve(vault, stored, StringComparer.Ordinal).Count == 2,
            "An available folder should reappear after access is granted again.");
        Require(VaultSharedFolderPins.Resolve(vault, [], StringComparer.Ordinal).Count == 0,
            "An empty pin list should hide the section.");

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
