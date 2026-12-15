using Arcwarden.Core;

internal static class UnassignedCollectionChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture { MembershipRole = 0 };
        var assigned = server.AddSharedNote();
        var unassigned = server.AddSharedNote(unassigned: true, name: "Unassigned note");
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var vault = server.Open(new BitwardenClient(http), account);
        var original = vault.ReadItemsForDisplay();
        Check(original.Organizations.Single().CanViewUnassigned && original.Items.Single(item => item.Id == unassigned)
            is { IsUnassignedOrganizationItem: true, CanRead: true, Editable: true }, "The owner can recover the unassigned project.");
        Check(!original.Items.Single(item => item.Id == assigned).IsUnassignedOrganizationItem, "An assigned project is recognized.");
        Check(vault.ReadItemDetails(unassigned) is not null, "The authorized owner can read the project directly.");

        server.MembershipRole = 2;
        await vault.SyncAsync(default);
        var regular = vault.ReadItemsForDisplay();
        Check(!regular.Organizations.Single().CanViewUnassigned && regular.Items.Single().Id == assigned
            && vault.ReadItemDetails(unassigned) is null, "An ordinary member cannot read an unassigned project even if the response includes it.");

        server.MembershipRole = 4;
        server.EditAny = true;
        await vault.SyncAsync(default);
        Check(vault.ReadItemsForDisplay().Organizations.Single().CanViewUnassigned && vault.ReadItemDetails(unassigned) is not null,
            "The explicitly authorized custom role can browse unassigned projects.");
        server.MismatchedUser = true;
        await vault.SyncAsync(default);
        Check(!vault.ReadItemsForDisplay().Organizations.Single().CanViewUnassigned && vault.ReadItemDetails(unassigned) is null,
            "A foreign membership binding cannot authorize inspection.");

        server.MismatchedUser = false;
        server.MembershipRole = 1;
        await vault.SyncAsync(default);
        var source = vault.ReadItemsForDisplay().Items.Single(item => item.Id == unassigned);
        await vault.UpdateItemCollectionsAsync(unassigned, source.Modified, [server.Parent], default);
        var recovered = vault.ReadItemsForDisplay().Items.Single(item => item.Id == unassigned);
        Check(server.CollectionUpdates == 1 && !recovered.IsUnassignedOrganizationItem && recovered.CollectionIds!.SequenceEqual(new[] { server.Parent }),
            "The existing reassignment flow reclassifies the updated item after sync.");
        Console.WriteLine("PASS: unassigned project classification, scoped role and identity guards, refresh after revocation, and reassignment.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
