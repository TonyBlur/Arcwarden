using Arcwarden.Core;

internal static class CollectionBulkAccessChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture();
        var second = server.AddCollection("Operations");
        var third = server.AddCollection("Research");
        var restricted = server.AddCollection("Read only", manage: false);
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var vault = server.Open(new BitwardenClient(http), account);
        var folders = vault.ReadItems().Collections.ToDictionary(folder => folder.Id);
        var parent = folders[server.Parent];
        var other = folders[second];
        var last = folders[third];
        Task<CollectionAccessSnapshot> Load() => vault.ReadCollectionAccessAsync([parent, other, last], default);

        await Expect<VaultInputException>(() => vault.ReadCollectionAccessAsync([parent, parent], default));
        await Expect<VaultInputException>(() => vault.ReadCollectionAccessAsync([parent, folders[restricted]], default));
        await Expect<VaultInputException>(() => vault.ReadCollectionAccessAsync([parent, other with { OrganizationId = Guid.NewGuid() }], default));

        // Give the new member an existing edit grant on only one selected folder.
        server.CollectionUsers(second).Add(new System.Text.Json.Nodes.JsonObject
        {
            ["id"] = server.NewAccessMember, ["readOnly"] = false, ["hidePasswords"] = false, ["manage"] = false,
        });
        var basis = await Load();
        var user = new CollectionPrincipalId(CollectionPrincipalKind.User, server.NewAccessMember);
        var newGrant = new CollectionGrant(user, ReadOnly: true, HidePasswords: true, Manage: false);
        Task Save(bool keepExisting, params CollectionGrant[] grants) =>
            vault.SaveCollectionAccessAsync(basis, grants, default, keepExisting);

        server.CollectionGroups(third)[0]!["hidePasswords"] = false;
        await Expect<CollectionAccessChangedException>(() => Save(true, newGrant));
        Check(server.Puts == 0, "A stale last folder must abort before any updates.");

        basis = await Load();
        var manager = basis.Entries[0].Grants.Single(grant => grant.Manage);
        await Expect<VaultInputException>(() => Save(false, manager with { Manage = false, ReadOnly = true }));
        Check(server.Puts == 0, "A bulk permission change cannot remove the last manager.");

        server.OmitNewAccessMember = true;
        await Expect<CollectionAccessChangedException>(() => Save(true, newGrant));
        server.OmitNewAccessMember = false;
        Check(server.Puts == 0, "A revoked candidate must be rejected before the first update.");

        await Save(true, newGrant);
        var result = await Load();
        Check(server.Puts == 2 && For(result, server.Parent) == newGrant && For(result, third) == newGrant
            && For(result, second) is { ReadOnly: false, HidePasswords: false }
            && result.Entries.All(entry => entry.Grants.Count(grant => grant.Principal != user) == 2),
            "Keep existing should update missing grants only and preserve unrelated assignments.");
        basis = result;
        await Save(false, newGrant);
        result = await Load();
        Check(server.Puts == 3 && result.Entries.All(entry => For(result, entry.Folder.Id) == newGrant),
            "Applying the selected level must update only a folder that differs.");

        basis = result;
        var updated = newGrant with { ReadOnly = false, HidePasswords = true };
        server.AccessWritten = id =>
        {
            if (id == server.Parent) server.CollectionGroups(second)[0]!["hidePasswords"] = false;
        };
        var interrupted = await Expect<CollectionAccessBatchIncompleteException>(() => Save(false, updated));
        result = await Load();
        Check(interrupted.Confirmed == 1 && interrupted.Total == 3 && server.Puts == 4
            && For(result, server.Parent) == updated && For(result, second) == newGrant && For(result, third) == newGrant,
            "A concurrent edit during the batch must stop subsequent updates and report the confirmed count.");

        server.AccessWritten = null;
        basis = result;
        server.DropAccessReplyFor = second;
        interrupted = await Expect<CollectionAccessBatchIncompleteException>(() => Save(false, updated));
        result = await Load();
        Check(interrupted.Confirmed == 1 && interrupted.Total == 3 && server.Puts == 5
            && For(result, second) == updated && For(result, third) == newGrant,
            "The client must not replay a batch after a lost response.");
        Console.WriteLine("PASS: same-organization bulk access, preservation, explicit updates, full preflight, conflicts and uncertain writes.");
    }

    private static CollectionGrant For(CollectionAccessSnapshot access, Guid folder) =>
        access.Entries.Single(entry => entry.Folder.Id == folder).Grants.Single(grant => grant.Principal.Kind == CollectionPrincipalKind.User
            && !grant.Manage);

    private static async Task<T> Expect<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T error) { return error; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
