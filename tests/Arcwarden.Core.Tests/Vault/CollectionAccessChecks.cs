using Arcwarden.Core;

internal static class CollectionAccessChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture();
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var vault = server.Open(new BitwardenClient(http), account);
        VaultCollection Folder() => vault.ReadItems().Collections.Single();
        Task<CollectionAccessSnapshot> Load() => vault.ReadCollectionAccessAsync(Folder(), default);
        var basis = await Load();
        var manager = basis.Grants.Single(grant => grant.Manage);
        var group = basis.Grants.Single(grant => grant.Principal.Kind == CollectionPrincipalKind.Group);
        var candidate = basis.Directory.Single(principal => principal.Name == "New member");
        Check(basis.Directory.Length == 3 && basis.RequiresManager, "Current managers and the eligible member are present.");
        var newGrant = new CollectionGrant(candidate.Id, ReadOnly: true, HidePasswords: true, Manage: false);
        Task Save(params CollectionGrant[] grants) => vault.SaveCollectionAccessAsync(basis, grants, default);

        await Expect<VaultInputException>(() => Save(group));
        await Expect<VaultInputException>(() => Save(manager, group, newGrant, newGrant));
        await Expect<VaultInputException>(() => Save(manager, group, newGrant with { Principal = new(CollectionPrincipalKind.User, Guid.NewGuid()) }));
        Check(server.Puts == 0, "Missing manager, duplicate, and unknown principal must not write.");

        server.Groups[0]!["hidePasswords"] = false;
        await Expect<CollectionAccessChangedException>(() => Save(manager, newGrant));
        Check(server.Puts == 0, "A concurrent grant edit must not be overwritten.");
        basis = await Load();
        server.OmitNewAccessMember = true;
        await Expect<CollectionAccessChangedException>(() => Save(manager, newGrant));
        Check(server.Puts == 0, "A removed candidate may not be granted access.");
        server.OmitNewAccessMember = false;
        await Save(manager, newGrant);
        var saved = await Load();
        Check(server.Puts == 1 && saved.Grants.ToHashSet().SetEquals([manager, newGrant])
            && server.ReadName(server.LastEdit!["name"]) == "Engineering" && server.LastEdit["externalId"]!.ToString() == server.ExternalId,
            "One write replaces only the selected grants and preserves encrypted metadata.");

        basis = saved;
        server.DropEditReply = true;
        await Expect<CollectionAccessUnconfirmedException>(() => Save(manager, group));
        Check(server.Puts == 2 && (await Load()).Grants.ToHashSet().SetEquals([manager, group]),
            "A lost response must be reported without replay after server commit.");
        server.DropEditReply = false;
        basis = await Load();
        server.ManageParent = false;
        await vault.SyncAsync(default);
        await Expect<VaultInputException>(() => Load());
        await Expect<VaultInputException>(() => Save(manager, newGrant));
        Check(server.Puts == 2, "A revoked manager must be refused before any write.");
        Console.WriteLine("PASS: collection grants, checked directory, stale changes, manager retention, metadata preservation and uncertain write handling.");
    }

    private static async Task Expect<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
